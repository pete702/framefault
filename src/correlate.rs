use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Local};

use crate::model::{Analysis, Finding, Incident, Signal};
use crate::rules::RuleSet;

/// System events that are a crash on their own, even without a WER report or
/// an Event 1000 next to them. Storage/GPU-driver faults and unexpected
/// shutdowns become fallback anchors instead of disappearing.
const CRITICAL_IDS: &[u16] = &[
    1001, 41, 17, 18, 19, 153, 4101, 2004, 13, 14, 7, 11, 51, 129, 6008,
];

fn group_anchors(anchors: Vec<&Signal>, window: i64) -> Vec<Vec<&Signal>> {
    let mut groups: Vec<Vec<&Signal>> = Vec::new();
    for anchor in anchors {
        if let Some(group) = groups.last_mut() {
            if (anchor.t - group[0].t).num_seconds().abs() <= window {
                group.push(anchor);
                continue;
            }
        }
        groups.push(vec![anchor]);
    }
    groups
}

/// All signals belonging to one crash window: the anchors themselves plus
/// anything within `window_sec` of the whole anchor range, not just the
/// first anchor. `skip` keeps fallback groups from duplicating signals
/// already claimed by a primary group.
fn expand_group<'a>(
    anchors: &[&'a Signal],
    signals: &'a [Signal],
    ruleset: &RuleSet,
    skip: &HashSet<*const Signal>,
) -> Vec<&'a Signal> {
    let earliest = anchors
        .iter()
        .map(|s| s.t)
        .min()
        .expect("empty anchor group");
    let latest = anchors
        .iter()
        .map(|s| s.t)
        .max()
        .expect("empty anchor group");
    let span = chrono::Duration::seconds(ruleset.window_sec);
    let lower = earliest - span;
    let upper = latest + span;
    let mut nearby: Vec<&Signal> = anchors.to_vec();
    for signal in signals.iter().filter(|s| s.t >= lower && s.t <= upper) {
        if skip.contains(&(signal as *const Signal)) {
            continue;
        }
        if !nearby
            .iter()
            .any(|existing| std::ptr::eq(*existing, signal))
        {
            nearby.push(signal);
        }
    }
    nearby.sort_by_key(|s| s.t);
    nearby
}

/// Drop anchors already claimed by an earlier group, then return the newest
/// remaining anchor and its full window. This prevents overlapping primary
/// groups from putting the same signal into two incidents.
fn take_group<'a>(
    group: Vec<&'a Signal>,
    signals: &'a [Signal],
    ruleset: &RuleSet,
    consumed: &HashSet<*const Signal>,
) -> Option<(Vec<&'a Signal>, &'a Signal)> {
    let anchors: Vec<&Signal> = group
        .into_iter()
        .filter(|signal| !consumed.contains(&(*signal as *const Signal)))
        .collect();
    let newest = *anchors.last()?;
    let nearby = expand_group(&anchors, signals, ruleset, consumed);
    Some((nearby, newest))
}

/// Per-finding metadata used by the incident title selector.
#[derive(Clone, Copy, Debug, Default)]
struct FindingFlags {
    /// The finding describes the crashing process itself (dmp/Event 1000,
    /// Application Hang, UE/Unity).
    is_process: bool,
    /// A decoded Kernel-Power 41 BSOD with a non-zero bugcheck code.
    is_power_bsod: bool,
}

/// When a dump and Application Error 1000 belong to one crash, prefer the
/// informative dump headline (or the first known module) so an Event 1000
/// `unknown` module cannot become the visible card title.
fn merged_dmp_title(signals: &[&Signal]) -> Option<String> {
    if !signals
        .iter()
        .any(|signal| signal.source == "eventlog" && signal.event_id == Some(1000))
    {
        return None;
    }
    signals
        .iter()
        .copied()
        .filter(|signal| {
            signal.source == "dmp" || (signal.source == "eventlog" && signal.event_id == Some(1000))
        })
        .filter_map(|signal| {
            let identity = crate::rules::crash_identity(signal)?;
            let rank = (identity.has_informative_module(), signal.source == "dmp");
            Some((rank, identity.headline()))
        })
        .max_by_key(|(rank, _)| *rank)
        .map(|(_, headline)| headline)
}

/// Groups signals into incidents. Primary anchors (WER, UE/Unity/game logs,
/// user-mode minidumps, Event 1000) are preferred; critical system events that
/// did not fall into any primary window become fallback anchors instead of
/// being dropped.
pub fn run(signals: &[Signal], ruleset: &RuleSet) -> Analysis {
    if signals.is_empty() {
        return Analysis::Empty { note: None };
    }

    let mut primary: Vec<&Signal> = signals
        .iter()
        .filter(|s| {
            s.source == "wer"
                || s.source == "ue_xml"
                || s.source == "unity_log"
                || s.source == "game_log"
                || s.source == "dmp"
                || (s.source == "eventlog"
                    && (s.event_id == Some(1000)
                        || (s.event_id == Some(1002)
                            && s.provider.eq_ignore_ascii_case("Application Hang"))))
        })
        .collect();
    primary.sort_by_key(|s| s.t);

    let mut secondary: Vec<&Signal> = signals
        .iter()
        .filter(|s| {
            s.source == "eventlog" && matches!(s.event_id, Some(id) if CRITICAL_IDS.contains(&id))
        })
        .collect();
    secondary.sort_by_key(|s| s.t);

    if primary.is_empty() && secondary.is_empty() {
        return Analysis::NoAnchor { note: None };
    }

    let window = ruleset.window_sec * 2;
    let mut work: Vec<_> = Vec::new();
    let mut consumed: HashSet<*const Signal> = HashSet::new();

    for group in group_anchors(primary, window) {
        if let Some((nearby, newest)) = take_group(group, signals, ruleset, &consumed) {
            for signal in &nearby {
                consumed.insert(*signal as *const Signal);
            }
            work.push((nearby, newest.t, false));
        }
    }

    let leftover: Vec<&Signal> = secondary
        .into_iter()
        .filter(|s| !consumed.contains(&(*s as *const Signal)))
        .collect();
    for group in group_anchors(leftover, window) {
        if let Some((nearby, newest)) = take_group(group, signals, ruleset, &consumed) {
            for signal in &nearby {
                consumed.insert(*signal as *const Signal);
            }
            work.push((nearby, newest.t, true));
        }
    }

    let mut incidents = Vec::new();
    for (nearby, time, is_fallback) in work {
        let ranked = findings_from(&nearby, ruleset);
        if ranked.is_empty() {
            continue;
        }
        let first_flags = ranked[0].1;
        let first_verdict = ranked[0].0.verdict.clone();
        let first_confidence = ranked[0].0.confidence.clone();

        // The process crash/hang keeps its own readable headline. A companion
        // event (6008, storage, WHEA, TDR, BSOD) may outrank it, but a pure
        // Info app crash must never steal the title from a Medium/High signal.
        let process_title = merged_dmp_title(&nearby).or_else(|| {
            nearby.iter().find_map(|signal| {
                crate::rules::headline(signal).or_else(|| crate::rules::bugcheck_headline(signal))
            })
        });
        let title = if is_fallback || first_flags.is_power_bsod {
            // A fallback group is anchored by a system event, and a decoded
            // Kernel-Power 41 BSOD keeps its stop-code headline even next to
            // a generic Event 6008 or an Info companion.
            first_verdict
        } else if first_flags.is_process {
            process_title.unwrap_or(first_verdict)
        } else if confidence_rank(&first_confidence) >= 2 {
            first_verdict
        } else {
            process_title.unwrap_or(first_verdict)
        };

        let findings: Vec<Finding> = ranked.into_iter().map(|(finding, _)| finding).collect();
        incidents.push(Incident {
            title,
            time,
            findings,
            repeat_count: 1,
            first_seen: None,
        });
    }

    incidents.sort_by_key(|incident| std::cmp::Reverse(incident.time));
    if incidents.is_empty() {
        return Analysis::NoAnchor { note: None };
    }
    Analysis::Results {
        incidents,
        note: None,
    }
}

fn findings_from(signals: &[&Signal], ruleset: &RuleSet) -> Vec<(Finding, FindingFlags)> {
    let mut grouped: HashMap<String, Finding> = HashMap::new();
    let mut sources: HashMap<String, HashSet<&'static str>> = HashMap::new();
    // (is_dmp, has_informative_module) for the displayed dmp/Event 1000 verdict.
    let mut display: HashMap<String, (bool, bool)> = HashMap::new();
    // Title-selection flags per group key (process crash, decoded 41 BSOD).
    let mut finding_flags: HashMap<String, FindingFlags> = HashMap::new();
    // A non-zero Kernel-Power 41 bugcheck earns a one-time score bonus per
    // finding, so duplicate 41 events cannot inflate it repeatedly.
    let mut bsod_bonus: HashSet<String> = HashSet::new();

    for signal in signals {
        for rule in &ruleset.rules {
            if !rule.matches(signal) {
                continue;
            }
            let verdict = rule.verdict_for(signal);
            let identity = if rule.id == "dmp_crash" || rule.id == "application_error_1000" {
                crate::rules::crash_identity(signal)
            } else {
                None
            };
            let group_key = identity
                .as_ref()
                .map(|identity| format!("crash:{}", identity.group_key()))
                .unwrap_or_else(|| verdict.clone());
            let power_bsod = (rule.id == "kernel_power_41" || signal.event_id == Some(41))
                && crate::rules::bugcheck_code(signal).is_some_and(|code| code != 0);
            let flags = FindingFlags {
                is_process: identity.is_some()
                    || matches!(
                        rule.id.as_str(),
                        "application_hang_1002"
                            | "ue_oom_flag"
                            | "ue_out_of_video_memory"
                            | "ue_fatal_or_ensure"
                            | "unity_crash"
                    ),
                is_power_bsod: power_bsod,
            };
            finding_flags
                .entry(group_key.clone())
                .and_modify(|existing| {
                    existing.is_process |= flags.is_process;
                    existing.is_power_bsod |= flags.is_power_bsod;
                })
                .or_insert(flags);
            sources
                .entry(group_key.clone())
                .or_default()
                .insert(signal.source);
            let evidence = format!(
                "{} | {} | {} | {}",
                signal.t.format("%Y-%m-%d %H:%M:%S"),
                signal.source,
                signal.provider,
                crate::sources::evt::excerpt(
                    &crate::redact::redact(&signal.detail),
                    crate::sources::evt::DETAIL_LIMIT,
                )
            );

            let entry = grouped.entry(group_key.clone()).or_insert_with(|| Finding {
                verdict: verdict.clone(),
                score: 0,
                confidence: rule.confidence.clone(),
                source_count: 0,
                evidence: Vec::new(),
                next_steps: rule.next_steps.clone(),
                link: rule.link.clone(),
                note: rule.note.clone(),
            });
            if let Some(identity) = &identity {
                let informative = identity.has_informative_module();
                let is_dmp = signal.source == "dmp";
                let state = display.entry(group_key.clone()).or_insert((false, false));
                let improve = informative && !state.1;
                let prefer_dmp = is_dmp && informative && !state.0;
                state.0 |= is_dmp && informative;
                state.1 |= informative;
                if improve || prefer_dmp {
                    entry.verdict = verdict;
                }
            }
            entry.score += rule.weight;
            if power_bsod && bsod_bonus.insert(group_key.clone()) {
                // A real decoded BSOD must outrank the generic Event 6008
                // (weight 20): 10 + 20 = 30.
                entry.score += 20;
            }
            if !entry.evidence.contains(&evidence) {
                entry.evidence.push(evidence);
            }
            if rule.id == "kernel_power_41" {
                // A recorded non-zero bugcheck is a real BSOD: the generic
                // "check the PSU" steps must give way to the decoded stop code.
                match crate::rules::bugcheck_code(signal) {
                    Some(code) if code != 0 => {
                        entry.next_steps = vec![crate::codes::decode(code).1.to_owned()];
                    }
                    _ => entry.next_steps = rule.next_steps.clone(),
                }
            } else if matches!(rule.id.as_str(), "bugcheck_1001" | "kernel_dmp_bsod")
                && entry.next_steps.is_empty()
            {
                if let Some(code) = crate::rules::bugcheck_code(signal) {
                    entry
                        .next_steps
                        .push(crate::codes::decode(code).1.to_owned());
                }
            }
            if rule.id == "application_error_1000" && entry.next_steps.is_empty() {
                if let Some(raw) = signal.get("ExceptionCode") {
                    if let Some(code) = crate::codes::parse_exception_code(raw) {
                        entry
                            .next_steps
                            .push(crate::codes::decode_exception(code).1.to_owned());
                    }
                }
            }
            if rule.id == "dmp_crash" {
                if let Some(raw) = signal.get("ExceptionCode") {
                    if let Some(code) = crate::codes::parse_exception_code(raw) {
                        let advice = crate::codes::decode_exception(code).1;
                        if !entry.next_steps.iter().any(|step| step == advice) {
                            entry.next_steps.push(advice.to_owned());
                        }
                    }
                }
            }
            if entry.next_steps.is_empty() {
                entry.next_steps = rule.next_steps.clone();
            }
            if entry.link.is_none() {
                entry.link = rule.link.clone();
            }
        }
    }

    for (verdict, set) in sources {
        if let Some(finding) = grouped.get_mut(&verdict) {
            finding.source_count = set.len();
            // Confidence is derived from corroboration, but it must never drop
            // below the confidence already assigned by the matching rule.
            // Two independent sources are enough to call a verdict High;
            // a single source keeps the rule's own confidence (e.g. a lone
            // BugCheck 1001 stays High, a lone overlay stays Medium/Info).
            if finding.source_count >= 2 {
                finding.confidence = "High".to_owned();
            }
        }
    }

    let mut findings: Vec<(String, Finding)> = grouped.into_iter().collect();
    findings.sort_by_key(|(_, finding)| {
        (
            std::cmp::Reverse(confidence_rank(&finding.confidence)),
            std::cmp::Reverse(finding.score),
            finding.verdict.clone(),
        )
    });
    findings.truncate(12);
    findings
        .into_iter()
        .map(|(key, finding)| {
            let flags = finding_flags.get(&key).copied().unwrap_or_default();
            (finding, flags)
        })
        .collect()
}

/// Confidence ordering for the visible first finding: High > Medium > Info.
fn confidence_rank(confidence: &str) -> u8 {
    if confidence.eq_ignore_ascii_case("High") {
        3
    } else if confidence.eq_ignore_ascii_case("Medium") {
        2
    } else {
        1
    }
}

/// Stable "app / family" part of a title. Normal crash titles keep the text
/// before " - "; dynamic verdict titles (Event 6008 time/date, storage device)
/// collapse to a family so repeats still count and hiding works across them.
pub fn title_app_key(title: &str) -> String {
    let head = title.split(" - ").next().unwrap_or(title).trim();
    let lower = head.to_ascii_lowercase();
    if lower.starts_with("unexpected shutdown at ")
        || lower.starts_with("windows did not shut down cleanly")
    {
        return "Unexpected shutdown (Event 6008)".to_owned();
    }
    if lower.starts_with("storage i/o fault") {
        return "Storage I/O fault".to_owned();
    }
    head.to_owned()
}

/// Stable verdict key for frequency counting (same collapsing as titles).
fn stable_verdict_key(verdict: &str) -> String {
    let trimmed = verdict.trim();
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("unexpected shutdown at ")
        || lower.starts_with("windows did not shut down cleanly")
    {
        return "unexpected shutdown (event 6008)".to_owned();
    }
    if lower.starts_with("storage i/o fault") {
        return "storage i/o fault".to_owned();
    }
    trimmed.to_owned()
}

/// App part of a title: everything before " - ", lowercased, with dynamic
/// verdict families collapsed.
fn repeated_app_key(title: &str) -> String {
    title_app_key(title).to_lowercase()
}

/// Counts repeated (app, primary verdict) crashes across the incident list
/// that is already filtered by the selected day window, without merging any
/// chronological rows. Call this after the day filter but before UI-only
/// filters (hidden apps, category, search), so the count matches the window
/// the user sees and search cannot change it.
pub fn attach_frequencies(incidents: &mut [Incident]) {
    let mut groups: HashMap<(String, String), (usize, DateTime<Local>)> = HashMap::new();
    for incident in incidents.iter() {
        let app = repeated_app_key(&incident.title);
        let verdict = incident
            .findings
            .first()
            .map(|finding| stable_verdict_key(&finding.verdict))
            .unwrap_or_default();
        let entry = groups.entry((app, verdict)).or_insert((0, incident.time));
        entry.0 += 1;
        if incident.time < entry.1 {
            entry.1 = incident.time;
        }
    }

    for incident in incidents.iter_mut() {
        let app = repeated_app_key(&incident.title);
        let verdict = incident
            .findings
            .first()
            .map(|finding| stable_verdict_key(&finding.verdict))
            .unwrap_or_default();
        let Some((count, earliest)) = groups.get(&(app, verdict)) else {
            continue;
        };
        incident.repeat_count = *count;
        incident.first_seen = if *count > 1 { Some(*earliest) } else { None };
    }
}
