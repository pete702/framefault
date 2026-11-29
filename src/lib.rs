pub mod advisor;
pub mod app;
pub mod card;
#[cfg(feature = "cli")]
pub mod cli;
pub mod codes;
pub mod correlate;
pub mod model;
pub mod redact;
pub mod report;
pub mod rules;
pub mod sources;

use std::path::Path;

use crate::model::{Analysis, SystemContext};

pub fn context() -> SystemContext {
    sources::registry::read_context()
}

pub fn analyze(root: &Path) -> Analysis {
    analyze_with_context(root, &context())
}

/// Scan using a context that was already collected (once, off the UI thread).
pub fn analyze_with_context(root: &Path, ctx: &SystemContext) -> Analysis {
    let ruleset = rules::load();
    let mut signals = sources::evt::read_recent();
    signals.extend(sources::wer::scan(root));
    signals.extend(sources::ue::scan(root));
    signals.extend(sources::gamelog::scan(root));
    signals.extend(sources::dmp::scan(root));
    // A 0x80000003 crash can be caused by a Chromium/Electron install folder
    // whose DACL lacks ALL APPLICATION PACKAGES while granting another
    // AppContainer SID. This is a read-only DACL check, never an admin action.
    let acl_signals = sources::acl::crash_acl_signals(&signals);
    signals.extend(acl_signals);

    #[cfg(feature = "evtx")]
    if root.is_file()
        && root
            .extension()
            .map(|e| e.eq_ignore_ascii_case("evtx"))
            .unwrap_or(false)
    {
        signals.extend(sources::evt::scan_evtx(root));
    }

    let mut analysis = correlate::run(&signals, &ruleset);
    if let Analysis::Results { incidents, .. } = &mut analysis {
        advisor::enrich_with_context(incidents, ctx);
    }
    attach_analysis_note(&mut analysis, &ruleset, &ctx.log_reach);
    analysis
}

/// Attach the ring-buffer caveat and external-rule warnings. `Empty` keeps the
/// note only when there is something to report: before the first scan the UI
/// must not show a ring-buffer caveat, but a malformed external rule must never
/// disappear just because the scan found no crash signals.
fn attach_analysis_note(analysis: &mut Analysis, ruleset: &rules::RuleSet, log_reach: &str) {
    let mut note = format!(
        "Event Log ring buffer: {log_reach}. If the crash is older than this, absence of events is NOT evidence of absence."
    );
    if !ruleset.warnings.is_empty() {
        note.push_str("\nExternal rules: ");
        note.push_str(&ruleset.warnings.join("; "));
    }
    match analysis {
        Analysis::Results { note: slot, .. } | Analysis::NoAnchor { note: slot } => {
            *slot = Some(note);
        }
        Analysis::Empty { note: slot } => {
            if !ruleset.warnings.is_empty() {
                *slot = Some(note);
            }
        }
    }
}

pub fn self_test() -> Result<(), String> {
    let ruleset = rules::load();
    if ruleset.rules.is_empty() {
        return Err("no rules loaded".to_owned());
    }
    let sample = model::Analysis::Results {
        incidents: vec![model::Incident {
            title: "self-test".to_owned(),
            time: chrono::Local::now(),
            findings: vec![model::Finding {
                verdict: "self".to_owned(),
                score: 1,
                confidence: "Info".to_owned(),
                source_count: 1,
                evidence: vec!["C:\\Users\\alice\\192.168.0.1".to_owned()],
                next_steps: Vec::new(),
                link: None,
                note: None,
            }],
            repeat_count: 1,
            first_seen: None,
        }],
        note: None,
    };
    // No registry / Event Log reads: CI must get the same result everywhere.
    let report = report::markdown_with_context(&sample, &model::SystemContext::default());
    if report.contains("alice") || report.contains("192.168") {
        return Err("redaction leaked".to_owned());
    }
    if !report.contains("[REDACTED-USER]") {
        return Err("profile user was not redacted".to_owned());
    }
    // Do not look for the literal product name: if USERNAME/COMPUTERNAME is
    // "FrameFault", redaction legitimately replaces it with [REDACTED-*].
    if !report.contains("Read-only | 0 Admin | No Drivers.") || !report.contains("Evidence chain:")
    {
        return Err("report structure missing".to_owned());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ruleset_with(warnings: Vec<String>) -> rules::RuleSet {
        rules::RuleSet {
            version: 1,
            window_sec: 15,
            rules: Vec::new(),
            warnings,
        }
    }

    #[test]
    fn external_rule_warnings_survive_an_empty_analysis() {
        // This is the warning `rules::load` produces for a malformed external
        // rules.toml. An empty scan must not silently drop it.
        let ruleset = ruleset_with(vec![
            "Ignored external rules C:\\tools\\rules.toml: invalid TOML".to_owned(),
        ]);
        let mut analysis = Analysis::Empty { note: None };

        attach_analysis_note(&mut analysis, &ruleset, "System -> 1h | Application -> 2h");

        let Analysis::Empty { note } = &analysis else {
            panic!("expected Empty, got {analysis:?}");
        };
        let note = note.as_deref().expect("warning note must survive");
        assert!(note.contains("External rules:"), "{note}");
        assert!(note.contains("invalid TOML"), "{note}");

        let md = report::markdown_with_context(&analysis, &SystemContext::default());
        assert!(md.contains("Nothing to analyse yet."), "{md}");
        assert!(
            md.contains("invalid TOML"),
            "external-rule warning missing from report: {md}"
        );
    }

    #[test]
    fn empty_analysis_without_warnings_has_no_note() {
        let ruleset = ruleset_with(Vec::new());
        let mut analysis = Analysis::Empty { note: None };

        attach_analysis_note(&mut analysis, &ruleset, "System -> 1h");

        assert!(
            matches!(&analysis, Analysis::Empty { note: None }),
            "a pre-scan Empty must not grow a ring-buffer note: {analysis:?}"
        );
    }
}
