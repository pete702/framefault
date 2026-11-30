use std::fs;
use std::path::{Path, PathBuf};

use serde::Deserialize;

#[derive(Debug, Deserialize)]
pub struct RuleSet {
    pub version: u8,
    pub window_sec: i64,
    pub rules: Vec<Rule>,
    /// Non-fatal warnings from optional external rule files.
    #[serde(skip)]
    pub warnings: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct Rule {
    pub id: String,
    pub source: String,
    /// Also match these sources in addition to `source` (e.g. Unity Player.log).
    pub source_any: Option<Vec<String>>,
    pub channel: Option<String>,
    pub provider: Option<String>,
    pub provider_any: Option<Vec<String>>,
    pub event_id: Option<u16>,
    pub event_id_any: Option<Vec<u16>>,
    pub match_field: Option<String>,
    pub match_value: Option<String>,
    pub match_contains: Option<String>,
    pub match_any: Option<Vec<String>>,
    pub weight: i32,
    pub verdict: String,
    pub confidence: String,
    #[serde(default)]
    pub next_steps: Vec<String>,
    pub link: Option<String>,
    pub note: Option<String>,
}

impl Rule {
    pub fn matches(&self, signal: &crate::model::Signal) -> bool {
        let source_ok = self.source == signal.source
            || self
                .source_any
                .as_ref()
                .is_some_and(|sources| sources.iter().any(|s| s.as_str() == signal.source));
        if !source_ok {
            return false;
        }
        if let Some(channel) = &self.channel {
            if signal.get("channel") != Some(channel.as_str()) {
                return false;
            }
        }
        if let Some(provider) = &self.provider {
            if !signal.provider.eq_ignore_ascii_case(provider) {
                return false;
            }
        }
        if let Some(providers) = &self.provider_any {
            if !providers
                .iter()
                .any(|p| signal.provider.eq_ignore_ascii_case(p))
            {
                return false;
            }
        }
        if let Some(id) = self.event_id {
            if signal.event_id != Some(id) {
                return false;
            }
        }
        if let Some(ids) = &self.event_id_any {
            if signal.event_id.is_none_or(|v| !ids.contains(&v)) {
                return false;
            }
        }

        if self.match_field.as_deref() == Some("LoadedModule") {
            return self.match_loaded_modules(signal);
        }

        // A named field is strict: a missing bIsOOM must not fall back to the
        // whole detail and match an unrelated "IsEnsure=true".
        let haystack = match self.match_field.as_deref() {
            None | Some("detail") => &signal.detail,
            Some(field) => match signal.get(field) {
                Some(value) => value,
                None => return false,
            },
        }
        .to_ascii_lowercase();

        if let Some(value) = &self.match_value {
            if !haystack.contains(&value.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(value) = &self.match_contains {
            if !haystack.contains(&value.to_ascii_lowercase()) {
                return false;
            }
        }
        if let Some(values) = &self.match_any {
            if !values
                .iter()
                .any(|v| haystack.contains(&v.to_ascii_lowercase()))
            {
                return false;
            }
        }
        true
    }

    fn match_loaded_modules(&self, signal: &crate::model::Signal) -> bool {
        let Some(names) = &self.match_any else {
            return false;
        };
        signal.loaded_modules.iter().any(|path| {
            let name = path.rsplit(['\\', '/']).next().unwrap_or("");
            if !names.iter().any(|n| n.eq_ignore_ascii_case(name)) {
                return false;
            }
            // CORRECT: system32/SysWOW64 dxgi.dll / d3d*.dll are NOT overlays.
            !(crate::sources::wer::is_system_dll_name(name)
                && crate::sources::wer::is_system_dll_path(path))
        })
    }

    pub fn verdict_for(&self, signal: &crate::model::Signal) -> String {
        if self.id == "application_error_1000" || self.id == "application_hang_1002" {
            return headline(signal).unwrap_or_else(|| self.verdict.clone());
        }
        if self.id == "dmp_crash" {
            return headline(signal).unwrap_or_else(|| self.verdict.clone());
        }
        if self.id == "kernel_dmp_bsod" {
            return bugcheck_headline(signal).unwrap_or_else(|| self.verdict.clone());
        }
        // Kernel-Power 41 is a BSOD only when Windows recorded a non-zero
        // bugcheck code. Code 0 (or no code) is a plain sudden power loss
        // and must keep the rule's own verdict.
        if self.id == "kernel_power_41" {
            return match bugcheck_code(signal) {
                Some(code) if code != 0 => {
                    bugcheck_headline(signal).unwrap_or_else(|| self.verdict.clone())
                }
                _ => self.verdict.clone(),
            };
        }
        if self.id == "bugcheck_1001" {
            return bugcheck_headline(signal).unwrap_or_else(|| self.verdict.clone());
        }
        if self.id == "unexpected_shutdown_6008" {
            // Classic EventLog 6008 stores the shutdown time and date in two
            // unnamed <Data> elements (parsed as Data[0]/Data[1]).
            if let (Some(time), Some(date)) = (
                detail_data_value(&signal.detail, 0),
                detail_data_value(&signal.detail, 1),
            ) {
                return format!("Unexpected shutdown at {time} {date} (Event 6008)");
            }
            return self.verdict.clone();
        }
        if self.id == "storage_io_fault" {
            if let Some(device) = detail_data_value(&signal.detail, 0) {
                return format!("Storage I/O fault on {device} (check drive/cable)");
            }
            return self.verdict.clone();
        }
        if self.id == "nvidia_gpu_err_13_14" {
            if let Some(id) = signal.event_id {
                return format!("NVIDIA GPU error (nvlddmkm Event {id})");
            }
            return self.verdict.clone();
        }
        self.verdict.clone()
    }
}

/// Unnamed `<Data>` fields arrive from `evt::parse_xml` as `Data[N]=value`
/// lines. Invisible bidi/zero-width marks are stripped before the value is
/// used in a human title.
fn detail_data_value(detail: &str, index: usize) -> Option<String> {
    let prefix = format!("Data[{index}]=");
    detail.lines().find_map(|line| {
        let value = line.trim().strip_prefix(&prefix)?;
        let value = crate::sources::evt::sanitize_invisible(value)
            .trim()
            .to_owned();
        (!value.is_empty()).then_some(value)
    })
}

/// File name of an app path, the part a user recognises in a hang title.
fn app_basename(raw: &str) -> Option<String> {
    let raw = raw.trim().trim_matches('"');
    if raw.is_empty() {
        return None;
    }
    let name = std::path::Path::new(raw)
        .file_name()?
        .to_string_lossy()
        .into_owned();
    (!name.is_empty()).then_some(name)
}

fn detail_field(detail: &str, label: &str) -> Option<String> {
    let from = detail.find(label)? + label.len();
    let rest = detail[from..].trim_start();
    let end = rest.find([',', '\n', '\r', ';']).unwrap_or(rest.len());
    Some(rest[..end].trim().to_owned())
}

/// Short, human headline for Application Error 1000: process, code, module.
pub fn headline(signal: &crate::model::Signal) -> Option<String> {
    if signal.source == "dmp" {
        if signal.get("BugcheckCode").is_some() {
            return bugcheck_headline(signal);
        }
        return dmp_headline(signal);
    }
    if signal.event_id == Some(1002) {
        let app = signal
            .get("AppName")
            .map(|app| crate::sources::evt::sanitize_invisible(app.trim()))
            .filter(|app| !app.is_empty())
            .or_else(|| signal.get("ExePath").and_then(app_basename))
            .or_else(|| {
                detail_data_value(&signal.detail, 0).and_then(|value| app_basename(&value))
            })?;
        return Some(format!("{app} - Application Hang (Not Responding)"));
    }
    let app = signal
        .get("FaultingApplicationName")
        .or_else(|| signal.get("ApplicationName"))
        .or_else(|| signal.get("AppName"))
        .map(str::to_owned)
        .or_else(|| detail_field(&signal.detail, "Faulting application name:"));
    let module = signal
        .get("FaultingModuleName")
        .or_else(|| signal.get("ModuleName"))
        .or_else(|| signal.get("FaultingModule"))
        .map(str::to_owned)
        .or_else(|| detail_field(&signal.detail, "Faulting module name:"));
    let code = signal
        .get("ExceptionCode")
        .map(|value| {
            if value.starts_with("0x") || value.starts_with("0X") {
                value.to_owned()
            } else {
                format!("0x{value}")
            }
        })
        .or_else(|| detail_field(&signal.detail, "Exception code:"));

    if app.is_none() && module.is_none() && code.is_none() {
        return None;
    }
    let process = app.unwrap_or_else(|| "?".to_owned());
    let module = module.unwrap_or_else(|| "?".to_owned());
    if let Some(raw_code) = code {
        if let Some(value) = crate::codes::parse_code(&raw_code) {
            let (name, _) = crate::codes::decode_exception(value);
            return Some(format!("{process} - 0x{value:08X} {name} ({module})"));
        }
        return Some(format!("{process} - {raw_code} ({module})"));
    }
    Some(format!("{process} - ? ({module})"))
}

/// Minidump headline uses the same `{process} - 0x{code} {name} ({module})`
/// template as Application Error 1000, so both sources merge into one finding.
fn dmp_headline(signal: &crate::model::Signal) -> Option<String> {
    let raw = signal.get("ExceptionCode")?;
    let code = crate::codes::parse_exception_code(raw)?;
    let (name, _) = crate::codes::decode_exception(code);
    let process = signal.get("AppName").unwrap_or("?");
    let module = signal.get("FaultingModule").unwrap_or("?");
    Some(format!("{process} - 0x{code:08X} {name} ({module})"))
}

/// Normalized identity used to merge a minidump with the matching Application
/// Error 1000 even when their module strings differ (or one is unknown).
#[derive(Clone, Debug)]
pub struct CrashIdentity {
    pub process: String,
    pub code: u32,
    pub module: Option<String>,
}

impl CrashIdentity {
    pub fn group_key(&self) -> String {
        format!("{}:0x{:08X}", self.process.to_ascii_lowercase(), self.code)
    }

    pub fn has_informative_module(&self) -> bool {
        self.module.as_deref().is_some_and(is_informative_module)
    }

    /// The same process/code/module headline as a normal crash finding.
    pub fn headline(&self) -> String {
        let module = self.module.as_deref().unwrap_or("?");
        let (name, _) = crate::codes::decode_exception(self.code);
        format!("{} - 0x{:08X} {name} ({module})", self.process, self.code)
    }
}

fn is_informative_module(module: &str) -> bool {
    let module = module.trim();
    !module.is_empty() && module != "?" && !module.eq_ignore_ascii_case("unknown")
}

/// Extract the process/code pair for dmp + Event 1000 grouping. A missing
/// process or unparseable code keeps the old verdict-string grouping.
pub fn crash_identity(signal: &crate::model::Signal) -> Option<CrashIdentity> {
    if signal.source == "dmp" {
        let process = signal.get("AppName")?.trim();
        if process.is_empty() {
            return None;
        }
        let code = crate::codes::parse_exception_code(signal.get("ExceptionCode")?)?;
        return Some(CrashIdentity {
            process: process.to_owned(),
            code,
            module: signal.get("FaultingModule").map(str::to_owned),
        });
    }

    let process = signal
        .get("FaultingApplicationName")
        .or_else(|| signal.get("ApplicationName"))
        .or_else(|| signal.get("AppName"))
        .map(str::to_owned)
        .or_else(|| detail_field(&signal.detail, "Faulting application name:"))?
        .trim()
        .to_owned();
    if process.is_empty() {
        return None;
    }
    let raw_code = signal
        .get("ExceptionCode")
        .map(|value| {
            if value.starts_with("0x") || value.starts_with("0X") {
                value.to_owned()
            } else {
                format!("0x{value}")
            }
        })
        .or_else(|| detail_field(&signal.detail, "Exception code:"))?;
    let code = crate::codes::parse_code(&raw_code)?;
    Some(CrashIdentity {
        process,
        code,
        module: signal
            .get("FaultingModuleName")
            .or_else(|| signal.get("ModuleName"))
            .or_else(|| signal.get("FaultingModule"))
            .map(str::to_owned)
            .or_else(|| detail_field(&signal.detail, "Faulting module name:")),
    })
}

/// Decimal code after an explicit BugcheckCode label; `=` and `:` are valid
/// separators in Event XML, a space in wevtutil text output.
fn labelled_bugcheck(text: &str) -> Option<u32> {
    ["BugcheckCode", "BugCheckCode", "Bugcheck code"]
        .iter()
        .find_map(|label| {
            let index = text.find(label)?;
            let rest = text[index + label.len()..]
                .trim_start_matches(|c: char| c == '=' || c == ':' || c.is_whitespace());
            let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
            digits.parse::<u32>().ok().filter(|code| *code > 0)
        })
}

/// Short, human headline for a bugcheck: decoded stop code.
///
/// Only signals that are actually bugchecks may be decoded: BugCheck 1001,
/// Kernel-Power 41, or a kernel dump that carries an explicit BugcheckCode.
/// Any other signal (storage 153, Winlogon, a GPU driver event) can contain
/// arbitrary `0x...` addresses in its text and must not become a fake BSOD.
fn is_bugcheck_signal(signal: &crate::model::Signal) -> bool {
    signal.event_id == Some(1001)
        || signal.event_id == Some(41)
        || (signal.source == "dmp" && signal.get("BugcheckCode").is_some())
}

pub fn bugcheck_code(signal: &crate::model::Signal) -> Option<u32> {
    if !is_bugcheck_signal(signal) {
        return None;
    }
    // The explicit field is authoritative. BugcheckParameter1=0x... must never
    // win over BugcheckCode=59.
    if let Some(raw) = signal.get("BugcheckCode") {
        let raw = raw.trim();
        return raw
            .parse::<u32>()
            .ok()
            .or_else(|| crate::codes::parse_code(raw))
            .filter(|code| *code > 0);
    }
    if let Some(code) = labelled_bugcheck(&signal.detail) {
        return Some(code);
    }
    crate::codes::parse_code(&signal.detail)
}

pub fn bugcheck_headline(signal: &crate::model::Signal) -> Option<String> {
    let code = bugcheck_code(signal)?;
    let headline = crate::codes::format_bugcheck(code);
    match signal.get("FaultingModule") {
        Some(module) if !module.is_empty() => Some(format!("{headline} ({module})")),
        _ => Some(headline),
    }
}

pub fn is_safe_link(link: &str) -> bool {
    let lower = link.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://"))
        && link.is_ascii()
        && !link
            .chars()
            .any(|c| c.is_ascii_control() || c.is_whitespace())
}

fn sanitize_links(set: &mut RuleSet) {
    for rule in &mut set.rules {
        if rule.link.as_deref().is_some_and(|link| !is_safe_link(link)) {
            rule.link = None;
        }
    }
}

fn builtin_rules() -> RuleSet {
    let set: RuleSet =
        toml::from_str(include_str!("../rules.toml")).expect("rules.toml must be valid");
    assert_eq!(set.version, 1, "unsupported rules.toml version");
    set
}

fn external_rule_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let direct = dir.join("rules.toml");
    if direct.is_file() {
        files.push(direct);
    }
    let rules_dir = dir.join("rules.d");
    if let Ok(entries) = fs::read_dir(rules_dir) {
        let mut extra: Vec<PathBuf> = entries
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .is_some_and(|ext| ext.to_string_lossy().eq_ignore_ascii_case("toml"))
            })
            .collect();
        extra.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        files.extend(extra);
    }
    files
}

fn merge_external_rules(base: &mut RuleSet, dir: &Path) -> Vec<String> {
    let mut warnings = Vec::new();
    for path in external_rule_files(dir) {
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) => {
                warnings.push(format!(
                    "Ignored external rules {}: {error}",
                    path.display()
                ));
                continue;
            }
        };
        let external: RuleSet = match toml::from_str(&text) {
            Ok(ruleset) => ruleset,
            Err(error) => {
                warnings.push(format!(
                    "Ignored external rules {}: invalid TOML ({error})",
                    path.display()
                ));
                continue;
            }
        };
        if external.version != 1 {
            warnings.push(format!(
                "Ignored external rules {}: unsupported version {}",
                path.display(),
                external.version
            ));
            continue;
        }
        for mut rule in external.rules {
            if rule.link.as_deref().is_some_and(|link| !is_safe_link(link)) {
                warnings.push(format!("Ignored unsafe link in external rule {}", rule.id));
                rule.link = None;
            }
            if let Some(position) = base.rules.iter().position(|known| known.id == rule.id) {
                base.rules[position] = rule;
            } else {
                base.rules.push(rule);
            }
        }
    }
    warnings
}

fn load_from_dir(dir: &Path) -> RuleSet {
    let mut set = builtin_rules();
    sanitize_links(&mut set);
    set.warnings = merge_external_rules(&mut set, dir);
    set
}

pub fn load() -> RuleSet {
    match std::env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
    {
        Some(dir) => load_from_dir(&dir),
        None => {
            let mut set = builtin_rules();
            sanitize_links(&mut set);
            set
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_rules_dir(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_nanos();
        std::env::temp_dir().join(format!(
            "framefault-rules-{}-{nanos}-{name}",
            std::process::id()
        ))
    }

    #[test]
    fn invalid_external_toml_is_ignored_with_a_warning() {
        let dir = temp_rules_dir("invalid");
        std::fs::create_dir_all(&dir).expect("create rules dir");
        std::fs::write(dir.join("rules.toml"), "not = [valid").expect("write invalid toml");

        let set = load_from_dir(&dir);
        let _ = std::fs::remove_dir_all(&dir);

        assert!(set.rules.iter().any(|rule| rule.id == "tdr_nvidia_153"));
        assert!(!set.warnings.is_empty(), "invalid TOML must be reported");
    }

    #[test]
    fn external_rules_override_add_and_drop_unsafe_links() {
        let dir = temp_rules_dir("external");
        let rules_d = dir.join("rules.d");
        std::fs::create_dir_all(&rules_d).expect("create rules.d");
        std::fs::write(
            dir.join("rules.toml"),
            r#"
version = 1
window_sec = 15

[[rules]]
id = "tdr_nvidia_153"
source = "eventlog"
weight = 99
verdict = "external override"
confidence = "High"
link = "file:///C:/calc.exe"
"#,
        )
        .expect("write override");
        std::fs::write(
            rules_d.join("10-custom.toml"),
            r#"
version = 1
window_sec = 15

[[rules]]
id = "custom_test_rule"
source = "eventlog"
weight = 1
verdict = "custom"
confidence = "Info"
link = "https://example.com/rules"
"#,
        )
        .expect("write custom");

        let set = load_from_dir(&dir);
        let _ = std::fs::remove_dir_all(&dir);

        let overridden = set
            .rules
            .iter()
            .find(|rule| rule.id == "tdr_nvidia_153")
            .expect("built-in rule missing");
        assert_eq!(overridden.weight, 99);
        assert_eq!(overridden.verdict, "external override");
        assert_eq!(overridden.link, None, "unsafe link must be dropped");

        let custom = set
            .rules
            .iter()
            .find(|rule| rule.id == "custom_test_rule")
            .expect("custom rule missing");
        assert_eq!(custom.link.as_deref(), Some("https://example.com/rules"));
        assert!(is_safe_link("http://example.com"));
        assert!(!is_safe_link("ms-settings:display"));
        assert!(!is_safe_link("file:///C:/calc.exe"));
    }

    #[test]
    fn safe_links_reject_whitespace_control_and_non_ascii() {
        assert!(is_safe_link("https://example.com/rules?x=1"));
        assert!(is_safe_link("http://example.com"));
        assert!(!is_safe_link("https://example.com/a b"));
        assert!(!is_safe_link("https://example.com\nhttps://evil.example"));
        assert!(!is_safe_link("https://example.com/\u{0007}"));
        assert!(!is_safe_link("https://example.com/\u{200E}"));
        assert!(!is_safe_link("https://example.com/тест"));
        assert!(!is_safe_link("ms-settings:display"));
        assert!(!is_safe_link("file:///C:/calc.exe"));
    }

    #[test]
    fn bugcheck_is_decoded_only_for_real_bugcheck_signals() {
        use crate::model::Signal;

        let now = chrono::Local::now();

        // Storage 153 with a block address that looks like a stop code.
        let mut disk = Signal::new("eventlog", now);
        disk.provider = "stornvme".to_owned();
        disk.event_id = Some(153);
        disk.detail =
            "The IO operation at logical block address 0x9b6c04 for Disk 0 was retried.".to_owned();
        assert_eq!(bugcheck_code(&disk), None);
        assert_eq!(bugcheck_headline(&disk), None);

        // Winlogon 1002 is not a bugcheck even with a BugcheckCode field.
        let mut winlogon = Signal::new("eventlog", now);
        winlogon.provider = "Microsoft-Windows-Winlogon".to_owned();
        winlogon.event_id = Some(1002);
        winlogon.detail = "BugcheckCode=59\n".to_owned();
        assert_eq!(bugcheck_code(&winlogon), None);

        // Kernel-Power 41 and BugCheck 1001 are allowed.
        let mut power = Signal::new("eventlog", now);
        power.event_id = Some(41);
        power.detail = "BugcheckCode 159".to_owned();
        assert_eq!(bugcheck_code(&power), Some(159));

        let mut bugcheck = Signal::new("eventlog", now);
        bugcheck.event_id = Some(1001);
        bugcheck.detail = "BugcheckCode=59".to_owned();
        assert_eq!(bugcheck_code(&bugcheck), Some(59));

        // A kernel dump is allowed only with an explicit BugcheckCode field.
        let mut dump = Signal::new("dmp", now);
        dump.fields
            .insert("BugcheckCode".to_owned(), "59".to_owned());
        assert_eq!(bugcheck_code(&dump), Some(59));

        let mut dump_without_code = Signal::new("dmp", now);
        dump_without_code
            .fields
            .insert("ExceptionCode".to_owned(), "c0000005".to_owned());
        assert_eq!(bugcheck_code(&dump_without_code), None);
    }
}
