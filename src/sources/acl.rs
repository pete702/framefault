//! Read-only AppContainer ACL checks for Chromium/Electron install folders.
//!
//! A Chromium/Electron app can crash with STATUS_BREAKPOINT (0x80000003) when
//! its install directory grants a specific AppContainer SID but not ALL
//! APPLICATION PACKAGES (S-1-15-2-1). The same condition is checked by
//! Chromium's `install_dir_access.cc`.

use std::collections::HashSet;
use std::path::{Component, Path, PathBuf, Prefix};

use crate::model::Signal;

const ALL_APPLICATION_PACKAGES: &str = "S-1-15-2-1";
/// Lower-case form used to recognise `S-1-15-2-<n>` case-insensitively.
const APP_CONTAINER_PREFIX: &str = "s-1-15-2-";

// ACCESS_MASK bits that matter for loading an app from the install folder.
const FILE_READ_DATA: u32 = 0x0000_0001;
const FILE_EXECUTE: u32 = 0x0000_0020;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_EXECUTE: u32 = 0x2000_0000;
const GENERIC_ALL: u32 = 0x1000_0000;

// ACE types that carry an allow/deny decision and an SID.
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
const ACCESS_ALLOWED_OBJECT_ACE_TYPE: u8 = 5;
const ACCESS_DENIED_OBJECT_ACE_TYPE: u8 = 6;
const ACCESS_ALLOWED_CALLBACK_ACE_TYPE: u8 = 9;
const ACCESS_DENIED_CALLBACK_ACE_TYPE: u8 = 10;
const ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE: u8 = 11;
const ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE: u8 = 12;

/// ACE_HEADER.AceFlags: the ACE only applies to child objects, never to the
/// object that owns the DACL.
const INHERIT_ONLY_ACE: u8 = 0x08;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AceKind {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedAce {
    kind: AceKind,
    mask: u32,
    /// ACE_HEADER.AceFlags, e.g. INHERIT_ONLY_ACE.
    flags: u8,
    /// Textual SID, upper-cased on Windows and normalised by comparison helpers.
    sid: String,
}

fn is_all_application_packages(sid: &str) -> bool {
    sid.trim().eq_ignore_ascii_case(ALL_APPLICATION_PACKAGES)
}

/// Any `S-1-15-2-<n>` except `S-1-15-2-1` itself.
fn is_specific_appcontainer_sid(sid: &str) -> bool {
    let lower = sid.trim().to_ascii_lowercase();
    let Some(rest) = lower.strip_prefix(APP_CONTAINER_PREFIX) else {
        return false;
    };
    !rest.is_empty() && rest != "1" && rest.bytes().all(|byte| byte.is_ascii_digit())
}

fn grants_read_or_execute(mask: u32) -> bool {
    mask & (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE | GENERIC_ALL) != 0
}

/// True only when the DACL grants a specific AppContainer package usable access
/// while ALL APPLICATION PACKAGES is not effectively granted. A deny ACE wins
/// for both the specific SID and ALL APPLICATION PACKAGES, mirroring Windows
/// DACL evaluation.
fn missing_app_packages_from_aces(aces: &[ParsedAce]) -> bool {
    // INHERIT_ONLY ACEs belong to child objects only; they neither grant nor
    // deny access to the folder whose DACL we are reading.
    let aces: Vec<&ParsedAce> = aces
        .iter()
        .filter(|ace| ace.flags & INHERIT_ONLY_ACE == 0)
        .collect();
    let specific_allowed = aces.iter().any(|allow| {
        allow.kind == AceKind::Allow
            && is_specific_appcontainer_sid(&allow.sid)
            && allow.mask != 0
            && !aces.iter().any(|deny| {
                deny.kind == AceKind::Deny && deny.sid.trim().eq_ignore_ascii_case(allow.sid.trim())
            })
    });
    let all_packages_allowed = aces.iter().any(|ace| {
        ace.kind == AceKind::Allow
            && is_all_application_packages(&ace.sid)
            && grants_read_or_execute(ace.mask)
    });
    let all_packages_denied = aces
        .iter()
        .any(|ace| ace.kind == AceKind::Deny && is_all_application_packages(&ace.sid));
    let all_packages_effectively_allowed = all_packages_allowed && !all_packages_denied;

    specific_allowed && !all_packages_effectively_allowed
}

/// True only for a local absolute drive path such as `C:\Games\Game.exe`.
/// UNC (`\\server\share`), device (`\\?\`, `\\.\`), drive-relative (`C:...`)
/// and plain relative paths are rejected: reading their DACL would reach a
/// network share or a different machine, or has no folder to inspect.
fn local_absolute_path(raw: &str) -> Option<PathBuf> {
    let path = Path::new(raw);
    match path.components().next() {
        Some(Component::Prefix(prefix)) if matches!(prefix.kind(), Prefix::Disk(_)) => {}
        _ => return None,
    }
    path.is_absolute().then_some(path.to_path_buf())
}

/// First AppPath/ModulePath whose parent is not a Windows system directory.
fn app_dir_for_signal(signal: &Signal) -> Option<PathBuf> {
    for field in ["AppPath", "ModulePath"] {
        let Some(raw_path) = signal.get(field) else {
            continue;
        };
        let raw_path = raw_path.trim().trim_matches('"');
        if raw_path.is_empty() {
            continue;
        }
        let Some(path) = local_absolute_path(raw_path) else {
            continue;
        };
        let Some(dir) = path.parent() else {
            continue;
        };
        if is_system_dir(dir) {
            continue;
        }
        return Some(dir.to_path_buf());
    }
    None
}

fn is_system_dir(dir: &Path) -> bool {
    dir.components().any(|component| {
        let name = component.as_os_str().to_string_lossy();
        name.eq_ignore_ascii_case("system32")
            || name.eq_ignore_ascii_case("syswow64")
            || name.eq_ignore_ascii_case("windows")
    })
}

/// Turn matching 0x80000003 crash signals into one ACL signal per unique app
/// folder. The DACL read is read-only and never requires administrator rights.
pub fn crash_acl_signals(signals: &[Signal]) -> Vec<Signal> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for signal in signals {
        let Some(code) = signal
            .get("ExceptionCode")
            .and_then(crate::codes::parse_exception_code)
        else {
            continue;
        };
        if code != 0x8000_0003 {
            continue;
        }
        let Some(dir) = app_dir_for_signal(signal) else {
            continue;
        };
        let key = dir.to_string_lossy().to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        if !check_missing_app_packages_acl(&dir) {
            continue;
        }

        let provider = signal
            .get("FaultingApplicationName")
            .or_else(|| signal.get("AppName"))
            .map(crate::sources::evt::sanitize_invisible)
            .or_else(|| {
                dir.file_name()
                    .map(|name| crate::sources::evt::sanitize_invisible(&name.to_string_lossy()))
            })
            .unwrap_or_else(|| "AppContainer app".to_owned());
        let mut acl = Signal::new("acl", signal.t);
        acl.provider = provider;
        acl.detail = crate::sources::evt::sanitize_invisible(&format!(
            "Sandbox ACL missing ALL APPLICATION PACKAGES (S-1-15-2-1) on {} (specific AppContainer SID present)",
            dir.display()
        ));
        out.push(acl);
    }
    out
}

/// Windows drive types relevant to a read-only local scan.
#[cfg(windows)]
const DRIVE_REMOVABLE: u32 = 2;
#[cfg(windows)]
const DRIVE_FIXED: u32 = 3;

/// Only local media may be inspected. `DRIVE_REMOTE` (4) is a mapped network
/// drive such as `Z:\ -> \\server\share`: opening its DACL starts an SMB
/// session and can leak NTLM credentials, so it must be rejected.
#[cfg(windows)]
fn drive_type_allowed(drive_type: u32) -> bool {
    matches!(drive_type, DRIVE_FIXED | DRIVE_REMOVABLE)
}

/// Resolve the drive root (`C:\`).
#[cfg(windows)]
fn drive_root(letter: u8) -> [u16; 4] {
    [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0]
}

/// Windows drive type of the root of `dir` (`C:\`), if resolvable.
#[cfg(windows)]
fn drive_type(dir: &Path) -> Option<u32> {
    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDriveTypeW;

    let Some(Component::Prefix(prefix)) = dir.components().next() else {
        return None;
    };
    let Prefix::Disk(letter) = prefix.kind() else {
        return None;
    };
    let root = drive_root(letter);
    Some(unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) })
}

/// True only for a local fixed/removable drive root.
#[cfg(windows)]
fn is_local_drive(dir: &Path) -> bool {
    drive_type(dir).is_some_and(drive_type_allowed)
}

#[cfg(windows)]
pub fn check_missing_app_packages_acl(dir: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;

    use windows::core::{BOOL, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, ERROR_SUCCESS, HLOCAL};
    use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        AclSizeInformation, GetAce, GetAclInformation, GetSecurityDescriptorDacl, ACL,
        ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };

    if !is_local_drive(dir) {
        return false;
    }

    let wide: Vec<u16> = dir
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut descriptor = PSECURITY_DESCRIPTOR::default();
    let status = unsafe {
        GetNamedSecurityInfoW(
            PCWSTR(wide.as_ptr()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut descriptor,
        )
    };
    if status != ERROR_SUCCESS {
        return false;
    }

    let mut present: BOOL = BOOL(0);
    let mut defaulted: BOOL = BOOL(0);
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let aces = unsafe {
        if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted).is_err()
            || !present.as_bool()
            || dacl.is_null()
        {
            None
        } else {
            let mut size = ACL_SIZE_INFORMATION::default();
            if GetAclInformation(
                dacl,
                &mut size as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
            .is_err()
            {
                None
            } else {
                let mut found = Vec::new();
                let mut ok = true;
                for index in 0..size.AceCount {
                    let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                    if GetAce(dacl, index, &mut ace).is_err() {
                        ok = false;
                        break;
                    }
                    let Some(parsed) = parse_ace(ace) else {
                        // Unknown ACE type or malformed SID: never claim a
                        // positive ACL diagnosis from an incomplete walk.
                        ok = false;
                        break;
                    };
                    found.push(parsed);
                }
                ok.then_some(found)
            }
        }
    };

    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    aces.is_some_and(|aces| missing_app_packages_from_aces(&aces))
}

/// Parse an ACE into its allow/deny decision, access mask and SID. Simple and
/// callback ACEs keep the SID at offset 8; object ACEs add an optional GUID
/// pair after the flags. Unknown or malformed ACEs are rejected.
#[cfg(windows)]
unsafe fn parse_ace(ace: *mut core::ffi::c_void) -> Option<ParsedAce> {
    use windows::Win32::Security::{ACE_HEADER, PSID};

    if ace.is_null() {
        return None;
    }
    let header = &*(ace as *const ACE_HEADER);
    if header.AceSize < 8 {
        return None;
    }
    let base = ace as *const u8;
    let (kind, sid_offset) = match header.AceType {
        ACCESS_ALLOWED_ACE_TYPE => (AceKind::Allow, 8usize),
        ACCESS_DENIED_ACE_TYPE => (AceKind::Deny, 8usize),
        ACCESS_ALLOWED_CALLBACK_ACE_TYPE => (AceKind::Allow, 8usize),
        ACCESS_DENIED_CALLBACK_ACE_TYPE => (AceKind::Deny, 8usize),
        ACCESS_ALLOWED_OBJECT_ACE_TYPE => {
            (AceKind::Allow, object_ace_sid_offset(base, header.AceSize)?)
        }
        ACCESS_DENIED_OBJECT_ACE_TYPE => {
            (AceKind::Deny, object_ace_sid_offset(base, header.AceSize)?)
        }
        ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE => {
            (AceKind::Allow, object_ace_sid_offset(base, header.AceSize)?)
        }
        ACCESS_DENIED_CALLBACK_OBJECT_ACE_TYPE => {
            (AceKind::Deny, object_ace_sid_offset(base, header.AceSize)?)
        }
        _ => return None,
    };
    let mask = *(base.add(4) as *const u32);
    if sid_offset + 8 > header.AceSize as usize {
        return None;
    }
    // A SID is revision (1) + sub-authority count (1) + authority (6) plus
    // 4 bytes per sub-authority. Bound the whole SID by this ACE's size so a
    // malformed ACE cannot make ConvertSidToStringSidW read past it.
    let sid_ptr = base.add(sid_offset);
    if *sid_ptr != 1 {
        return None;
    }
    let sub_authorities = *sid_ptr.add(1) as usize;
    if sub_authorities > 15 {
        return None;
    }
    let sid_len = 8 + sub_authorities * 4;
    if sid_offset + sid_len > header.AceSize as usize {
        return None;
    }
    let sid = sid_to_string(PSID(sid_ptr as *mut core::ffi::c_void))?;
    Some(ParsedAce {
        kind,
        mask,
        flags: header.AceFlags,
        sid,
    })
}

/// Object ACEs store an optional object-type GUID and inherited-object-type
/// GUID after the flags.
#[cfg(windows)]
unsafe fn object_ace_sid_offset(base: *const u8, ace_size: u16) -> Option<usize> {
    if ace_size < 12 {
        return None;
    }
    let flags = *(base.add(8) as *const u32);
    let mut offset = 12usize;
    if flags & 1 != 0 {
        offset += 16;
    }
    if flags & 2 != 0 {
        offset += 16;
    }
    Some(offset)
}

#[cfg(windows)]
unsafe fn sid_to_string(sid: windows::Win32::Security::PSID) -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::{LocalFree, HLOCAL};
    use windows::Win32::Security::Authorization::ConvertSidToStringSidW;

    let mut text = PWSTR::null();
    if ConvertSidToStringSidW(sid, &mut text).is_err() {
        return None;
    }
    let result = text.to_string().ok();
    let _ = LocalFree(Some(HLOCAL(text.0 as *mut core::ffi::c_void)));
    result
}

#[cfg(not(windows))]
pub fn check_missing_app_packages_acl(_dir: &Path) -> bool {
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const READ_EXECUTE: u32 = 0x0000_0001 | 0x0000_0020;
    const WRITE_ONLY: u32 = 0x0000_0002;
    const GENERIC_READ_ONLY: u32 = 0x8000_0000;

    fn allow(mask: u32, sid: &str) -> ParsedAce {
        ParsedAce {
            kind: AceKind::Allow,
            mask,
            flags: 0,
            sid: sid.to_owned(),
        }
    }

    fn deny(mask: u32, sid: &str) -> ParsedAce {
        ParsedAce {
            kind: AceKind::Deny,
            mask,
            flags: 0,
            sid: sid.to_owned(),
        }
    }

    fn allow_inherit_only(mask: u32, sid: &str) -> ParsedAce {
        ParsedAce {
            flags: INHERIT_ONLY_ACE,
            ..allow(mask, sid)
        }
    }

    fn deny_inherit_only(mask: u32, sid: &str) -> ParsedAce {
        ParsedAce {
            flags: INHERIT_ONLY_ACE,
            ..deny(mask, sid)
        }
    }

    #[test]
    fn specific_appcontainer_without_all_packages_triggers() {
        assert!(missing_app_packages_from_aces(&[allow(
            READ_EXECUTE,
            "S-1-15-2-123"
        )]));
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-5-32-544"),
            allow(READ_EXECUTE, "s-1-15-2-123"),
        ]));
    }

    #[test]
    fn all_application_packages_disables_the_warning() {
        assert!(!missing_app_packages_from_aces(&[allow(
            READ_EXECUTE,
            "S-1-15-2-1"
        )]));
        assert!(!missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            allow(GENERIC_READ_ONLY, "S-1-15-2-1"),
        ]));
    }

    #[test]
    fn ordinary_acl_without_appcontainer_sids_is_ignored() {
        assert!(!missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-5-18"),
            allow(READ_EXECUTE, "S-1-5-32-544"),
            allow(READ_EXECUTE, "S-1-5-11"),
        ]));
        assert!(!missing_app_packages_from_aces(&[]));
    }

    #[test]
    fn deny_for_a_specific_appcontainer_sid_is_not_a_grant() {
        assert!(!missing_app_packages_from_aces(&[deny(
            READ_EXECUTE,
            "S-1-15-2-123"
        )]));
    }

    #[test]
    fn deny_for_the_same_specific_sid_blocks_the_grant() {
        assert!(!missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            deny(READ_EXECUTE, "S-1-15-2-123"),
        ]));

        // A deny for a different package must not invalidate this grant.
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            deny(READ_EXECUTE, "S-1-15-2-456"),
        ]));
    }

    #[test]
    fn deny_for_all_application_packages_overrides_an_allow() {
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            allow(READ_EXECUTE, "S-1-15-2-1"),
            deny(READ_EXECUTE, "S-1-15-2-1"),
        ]));
    }

    #[test]
    fn inherit_only_aces_do_not_affect_the_folder_itself() {
        // A grant or deny that only applies to child objects must be ignored.
        assert!(!missing_app_packages_from_aces(&[allow_inherit_only(
            READ_EXECUTE,
            "S-1-15-2-123"
        )]));
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            allow_inherit_only(READ_EXECUTE, "S-1-15-2-1"),
        ]));
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            deny_inherit_only(READ_EXECUTE, "S-1-15-2-123"),
        ]));
    }

    #[test]
    fn unc_relative_and_device_app_paths_are_ignored() {
        let mut signal = Signal::new("eventlog", chrono::Local::now());
        for raw in [
            r"\\192.0.2.1\share\Game.exe",
            r"//host/share/x.exe",
            r"\\?\UNC\host\share\Game.exe",
            r"\\?\C:\Games\Game.exe",
            r"Game.exe",
            r"\Games\Game.exe",
            r"C:Games\Game.exe",
        ] {
            signal.fields.insert("AppPath".to_owned(), raw.to_owned());
            signal.fields.remove("ModulePath");
            assert_eq!(
                app_dir_for_signal(&signal),
                None,
                "path must be rejected: {raw}"
            );
        }

        signal
            .fields
            .insert("AppPath".to_owned(), r"D:\Games\Game\Game.exe".to_owned());
        assert_eq!(
            app_dir_for_signal(&signal),
            Some(PathBuf::from(r"D:\Games\Game"))
        );
    }

    #[test]
    fn all_application_packages_needs_read_or_execute() {
        // WRITE-only or zero access does not let the sandbox load the app.
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            allow(WRITE_ONLY, "S-1-15-2-1"),
        ]));
        assert!(missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            allow(0, "S-1-15-2-1"),
        ]));
        assert!(!missing_app_packages_from_aces(&[
            allow(READ_EXECUTE, "S-1-15-2-123"),
            allow(READ_EXECUTE, "S-1-15-2-1"),
        ]));
    }

    #[test]
    fn module_path_is_used_when_app_path_is_system() {
        let mut signal = Signal::new("eventlog", chrono::Local::now());
        signal.fields.insert(
            "AppPath".to_owned(),
            r"C:\Windows\System32\Game.exe".to_owned(),
        );
        signal.fields.insert(
            "ModulePath".to_owned(),
            r"D:\Games\Game\Game.dll".to_owned(),
        );

        assert_eq!(
            app_dir_for_signal(&signal),
            Some(PathBuf::from(r"D:\Games\Game"))
        );
    }

    #[test]
    fn non_system_app_path_wins_over_module_path_and_system_only_is_none() {
        let mut signal = Signal::new("eventlog", chrono::Local::now());
        signal
            .fields
            .insert("AppPath".to_owned(), r"D:\Apps\Game\Game.exe".to_owned());
        signal
            .fields
            .insert("ModulePath".to_owned(), r"E:\Other\Game.dll".to_owned());
        assert_eq!(
            app_dir_for_signal(&signal),
            Some(PathBuf::from(r"D:\Apps\Game"))
        );

        signal.fields.insert(
            "AppPath".to_owned(),
            r"C:\Windows\System32\Game.exe".to_owned(),
        );
        signal
            .fields
            .insert("ModulePath".to_owned(), r"C:\Windows\Game.dll".to_owned());
        assert_eq!(app_dir_for_signal(&signal), None);
    }

    #[cfg(windows)]
    #[test]
    fn unsupported_ace_type_is_rejected() {
        use windows::Win32::Security::ACE_HEADER;

        let header = ACE_HEADER {
            AceType: 99,
            AceFlags: 0,
            AceSize: 8,
        };
        let ace = &header as *const _ as *mut core::ffi::c_void;
        assert!(unsafe { parse_ace(ace) }.is_none());
    }

    #[cfg(windows)]
    #[test]
    fn parse_ace_reads_kind_mask_and_sid() {
        // Minimal ACE for S-1-5-18: header (4) + mask (4) + SID (12).
        fn ace_bytes(ace_type: u8, ace_flags: u8, mask: u32) -> (Vec<u8>, *mut core::ffi::c_void) {
            let sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0];
            let size = 8 + sid.len();
            let mut bytes = vec![0u8; size];
            bytes[0] = ace_type;
            bytes[1] = ace_flags;
            bytes[2..4].copy_from_slice(&(size as u16).to_le_bytes());
            bytes[4..8].copy_from_slice(&mask.to_le_bytes());
            bytes[8..].copy_from_slice(&sid);
            let pointer = bytes.as_mut_ptr() as *mut core::ffi::c_void;
            (bytes, pointer)
        }

        let (allow_bytes, allow_pointer) =
            ace_bytes(ACCESS_ALLOWED_ACE_TYPE, INHERIT_ONLY_ACE, FILE_READ_DATA);
        let allow = unsafe { parse_ace(allow_pointer) }.expect("allowed ACE");
        assert_eq!(allow.kind, AceKind::Allow);
        assert_eq!(allow.mask, FILE_READ_DATA);
        assert_eq!(allow.flags, INHERIT_ONLY_ACE);
        assert_eq!(allow.sid, "S-1-5-18");
        drop(allow_bytes);

        let (deny_bytes, deny_pointer) = ace_bytes(ACCESS_DENIED_ACE_TYPE, 0, FILE_EXECUTE);
        let deny = unsafe { parse_ace(deny_pointer) }.expect("denied ACE");
        assert_eq!(deny.kind, AceKind::Deny);
        assert_eq!(deny.mask, FILE_EXECUTE);
        assert_eq!(deny.flags, 0);
        assert_eq!(deny.sid, "S-1-5-18");
        drop(deny_bytes);
    }

    #[cfg(windows)]
    #[test]
    fn only_local_fixed_or_removable_drives_are_inspected() {
        assert!(drive_type_allowed(DRIVE_FIXED));
        assert!(drive_type_allowed(DRIVE_REMOVABLE));
        assert!(
            !drive_type_allowed(4),
            "DRIVE_REMOTE (mapped network drive) must be rejected"
        );
        for other in [0u32, 1, 5, 6] {
            assert!(
                !drive_type_allowed(other),
                "drive type {other} must be rejected"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn is_local_drive_accepts_the_system_drive() {
        // Regression guard: GetDriveTypeW needs "C:\", never "C\".
        assert_eq!(
            drive_root(b'C'),
            [u16::from(b'C'), u16::from(b':'), u16::from(b'\\'), 0]
        );

        // The Windows system drive is always local, even when the tests
        // themselves are started from a mapped network drive.
        let system_root = std::env::var_os("SystemRoot")
            .or_else(|| std::env::var_os("SystemDrive"))
            .map(PathBuf::from)
            .expect("SystemRoot/SystemDrive");
        assert!(
            is_local_drive(&system_root),
            "the Windows system drive must be local: {}",
            system_root.display()
        );

        // current_dir() may be a mapped drive: only assert what its type says.
        if let Ok(cwd) = std::env::current_dir() {
            match drive_type(&cwd) {
                Some(4) => assert!(
                    !is_local_drive(&cwd),
                    "DRIVE_REMOTE must be rejected: {}",
                    cwd.display()
                ),
                Some(kind) if drive_type_allowed(kind) => {
                    assert!(is_local_drive(&cwd), "{}", cwd.display())
                }
                _ => {}
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn truncated_sid_inside_ace_is_rejected() {
        // ACE header (4) + mask (4) + SID header (8) = 16 bytes. The SID
        // claims 15 sub-authorities (68 bytes) but the ACE ends at 16.
        let mut bytes = vec![0u8; 16];
        bytes[0] = ACCESS_ALLOWED_ACE_TYPE;
        bytes[2..4].copy_from_slice(&16u16.to_le_bytes());
        bytes[8] = 1; // SID revision
        bytes[9] = 15; // SubAuthorityCount
        bytes[10..16].copy_from_slice(&[0, 0, 0, 0, 0, 1]);
        let pointer = bytes.as_mut_ptr() as *mut core::ffi::c_void;
        assert!(unsafe { parse_ace(pointer) }.is_none());
    }
}
