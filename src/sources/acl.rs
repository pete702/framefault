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
const APP_CONTAINER_PREFIX: &str = "S-1-15-2-";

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

/// True only when the DACL has some specific AppContainer SID but not
/// ALL APPLICATION PACKAGES. Normal user/group DACLs never trigger this.
fn missing_app_packages_from_sids<I, S>(sids: I) -> bool
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut specific = false;
    let mut all_packages = false;
    for sid in sids {
        let sid = sid.as_ref().trim().to_ascii_uppercase();
        if sid == ALL_APPLICATION_PACKAGES {
            all_packages = true;
        } else if sid.starts_with(APP_CONTAINER_PREFIX) {
            specific = true;
        }
    }
    specific && !all_packages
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
    let sids = unsafe {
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
                    let Some(sid) = sid_from_ace(ace) else {
                        // Unknown ACE type or malformed SID: never claim a
                        // positive ACL diagnosis from an incomplete walk.
                        ok = false;
                        break;
                    };
                    let Some(text) = sid_to_string(sid) else {
                        ok = false;
                        break;
                    };
                    found.push(text);
                }
                ok.then_some(found)
            }
        }
    };

    unsafe {
        let _ = LocalFree(Some(HLOCAL(descriptor.0)));
    }
    sids.is_some_and(missing_app_packages_from_sids)
}

/// Extract the SID from an ACE. Simple and callback ACEs keep the SID at
/// offset 8; object ACEs add an optional GUID pair after the flags.
#[cfg(windows)]
unsafe fn sid_from_ace(ace: *mut core::ffi::c_void) -> Option<windows::Win32::Security::PSID> {
    use windows::Win32::Security::{ACE_HEADER, PSID};

    if ace.is_null() {
        return None;
    }
    let header = &*(ace as *const ACE_HEADER);
    if header.AceSize < 8 {
        return None;
    }
    let base = ace as *const u8;
    let offset = match header.AceType {
        // ACCESS_ALLOWED/DENIED/AUDIT/ALARM and simple callback ACEs.
        0..=3 | 9 | 10 | 13 | 15 => 8usize,
        // Object and callback-object ACEs: header + mask + flags + optional GUIDs.
        5..=8 | 11 | 12 | 14 | 16 => {
            if header.AceSize < 12 {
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
            offset
        }
        _ => return None,
    };
    if offset + 8 > header.AceSize as usize {
        return None;
    }
    Some(PSID(base.add(offset) as *mut core::ffi::c_void))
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

    #[test]
    fn specific_appcontainer_without_all_packages_triggers() {
        assert!(missing_app_packages_from_sids(["S-1-15-2-123"]));
        assert!(missing_app_packages_from_sids([
            "S-1-5-32-544",
            "s-1-15-2-123"
        ]));
    }

    #[test]
    fn all_application_packages_disables_the_warning() {
        assert!(!missing_app_packages_from_sids(["S-1-15-2-1"]));
        assert!(!missing_app_packages_from_sids([
            "S-1-15-2-123",
            "S-1-15-2-1"
        ]));
    }

    #[test]
    fn ordinary_acl_without_appcontainer_sids_is_ignored() {
        assert!(!missing_app_packages_from_sids([
            "S-1-5-18",
            "S-1-5-32-544",
            "S-1-5-11"
        ]));
        assert!(!missing_app_packages_from_sids(std::iter::empty::<&str>()));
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
        assert!(unsafe { sid_from_ace(ace) }.is_none());
    }
}
