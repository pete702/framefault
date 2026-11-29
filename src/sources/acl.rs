//! Read-only AppContainer ACL checks for Chromium/Electron install folders.
//!
//! A Chromium/Electron app can crash with STATUS_BREAKPOINT (0x80000003) when
//! its install directory grants a specific AppContainer SID but not ALL
//! APPLICATION PACKAGES (S-1-15-2-1). The same condition is checked by
//! Chromium's `install_dir_access.cc`.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AceKind {
    Allow,
    Deny,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedAce {
    kind: AceKind,
    mask: u32,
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
        let Some(dir) = Path::new(raw_path).parent() else {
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
            .map(str::to_owned)
            .or_else(|| {
                dir.file_name()
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_else(|| "AppContainer app".to_owned());
        let mut acl = Signal::new("acl", signal.t);
        acl.provider = provider;
        acl.detail = format!(
            "Sandbox ACL missing ALL APPLICATION PACKAGES (S-1-15-2-1) on {} (specific AppContainer SID present)",
            dir.display()
        );
        out.push(acl);
    }
    out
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
    let sid = sid_to_string(PSID(base.add(sid_offset) as *mut core::ffi::c_void))?;
    Some(ParsedAce { kind, mask, sid })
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
            sid: sid.to_owned(),
        }
    }

    fn deny(mask: u32, sid: &str) -> ParsedAce {
        ParsedAce {
            kind: AceKind::Deny,
            mask,
            sid: sid.to_owned(),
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
        fn ace_bytes(ace_type: u8, mask: u32) -> (Vec<u8>, *mut core::ffi::c_void) {
            let sid = [1u8, 1, 0, 0, 0, 0, 0, 5, 0x12, 0, 0, 0];
            let size = 8 + sid.len();
            let mut bytes = vec![0u8; size];
            bytes[0] = ace_type;
            bytes[2..4].copy_from_slice(&(size as u16).to_le_bytes());
            bytes[4..8].copy_from_slice(&mask.to_le_bytes());
            bytes[8..].copy_from_slice(&sid);
            let pointer = bytes.as_mut_ptr() as *mut core::ffi::c_void;
            (bytes, pointer)
        }

        let (allow_bytes, allow_pointer) = ace_bytes(ACCESS_ALLOWED_ACE_TYPE, FILE_READ_DATA);
        let allow = unsafe { parse_ace(allow_pointer) }.expect("allowed ACE");
        assert_eq!(allow.kind, AceKind::Allow);
        assert_eq!(allow.mask, FILE_READ_DATA);
        assert_eq!(allow.sid, "S-1-5-18");
        drop(allow_bytes);

        let (deny_bytes, deny_pointer) = ace_bytes(ACCESS_DENIED_ACE_TYPE, FILE_EXECUTE);
        let deny = unsafe { parse_ace(deny_pointer) }.expect("denied ACE");
        assert_eq!(deny.kind, AceKind::Deny);
        assert_eq!(deny.mask, FILE_EXECUTE);
        assert_eq!(deny.sid, "S-1-5-18");
        drop(deny_bytes);
    }
}
