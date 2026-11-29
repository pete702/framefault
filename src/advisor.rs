//! Context-aware advice added after correlation.
//!
//! The base rules are deliberately generic. This module removes advice that
//! contradicts the live machine context and adds signatures that need the
//! current CPU, registry and loaded-module picture.

use std::collections::HashSet;

use crate::model::{Finding, Incident, SystemContext};

const MPO_DISABLED_STEP: &str = "MPO is already disabled (5) — focus on driver/VRAM/power checks.";
const TDR_DISABLED_STEP: &str = "TdrLevel=0 detected in registry: Windows GPU recovery is disabled, causing hard freezes. Restore default TdrLevel.";
const LONG_UPTIME_STEP: &str = "System uptime is >7 days (Fast Startup may retain stale driver state) — perform a full Restart (not Shut down).";
const RAPTOR_LAKE_STEP: &str = "Intel 13th/14th Gen CPU detected: UE5/DX12 shader decompression or 0xC0000005 crashes are a known Raptor Lake instability symptom — check BIOS microcode updates (0x129/0x12B+).";
const DLSS_FRAME_GEN_STEP: &str = "DLSS Frame Generation (sl.dlssg.dll) crashed with HAGS Enabled — test disabling Frame Gen or HAGS.";

fn finding_text(finding: &Finding) -> String {
    let mut text = finding.verdict.clone();
    text.push('\n');
    for line in &finding.evidence {
        text.push_str(line);
        text.push('\n');
    }
    text
}

fn is_gpu_or_oom(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "gpu",
        "display",
        "dxgi",
        "tdr",
        "vram",
        "out of video memory",
        "out-of-memory",
        "out of memory",
        "d3d device",
        "vulkan",
        "shader",
        "nvlddmkm",
        "amdkmd",
        "igfx",
        "igdkmd",
        "low virtual memory",
        "pagefile",
        "commit",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn is_oom_or_pagefile(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    [
        "out of video memory",
        "out-of-memory",
        "out of memory",
        "vram",
        "low virtual memory",
        "pagefile",
        "2004",
    ]
    .iter()
    .any(|marker| lower.contains(marker))
}

fn step_mentions_disable_mpo(step: &str) -> bool {
    let lower = step.to_ascii_lowercase();
    lower.contains("mpo")
        && (lower.contains("disable") || lower.contains("disabling") || lower.contains("turn off"))
}

fn step_mentions_disable_hags(step: &str) -> bool {
    let lower = step.to_ascii_lowercase();
    lower.contains("hags")
        && (lower.contains("disable") || lower.contains("disabling") || lower.contains("turn off"))
}

fn is_intel_13_14(cpu: &str) -> bool {
    let lower = cpu.to_ascii_lowercase();
    if lower.contains("xeon") {
        return false;
    }
    if lower.contains("13th gen") || lower.contains("14th gen") {
        return true;
    }
    ["i5-13", "i7-13", "i9-13", "i5-14", "i7-14", "i9-14"]
        .iter()
        .any(|model| lower.contains(model))
}

fn is_raptor_lake_signature(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    if lower.contains("nvwgf2umx.dll") {
        return true;
    }
    let unreal = lower.contains("unreal") || lower.contains("ue_xml") || lower.contains("ue_");
    let vram = lower.contains("vram")
        || lower.contains("out of video memory")
        || lower.contains("out-of-memory")
        || lower.contains("out of memory")
        || lower.contains("ue_oom_flag");
    let access = lower.contains("0xc0000005") || lower.contains("access_violation");
    unreal && (vram || access)
}

fn add_step(finding: &mut Finding, step: &str, first: bool) {
    if finding.next_steps.iter().any(|existing| existing == step) {
        return;
    }
    if first {
        finding.next_steps.insert(0, step.to_owned());
    } else {
        finding.next_steps.push(step.to_owned());
    }
}

fn dedupe_steps(finding: &mut Finding) {
    let mut seen = HashSet::new();
    finding.next_steps.retain(|step| seen.insert(step.clone()));
}

/// Apply registry, hardware and load-module context to already-correlated
/// findings. The base rules stay useful on their own; this only removes
/// contradictions and adds evidence-backed next steps.
pub fn enrich_with_context(incidents: &mut [Incident], ctx: &SystemContext) {
    let mpo_disabled = ctx.mpo.to_ascii_lowercase().starts_with("disabled");
    let hags_disabled = ctx.hags.eq_ignore_ascii_case("disabled");
    let hags_enabled = ctx.hags.eq_ignore_ascii_case("enabled");
    let tdr_disabled = ctx
        .tdr_note
        .as_deref()
        .is_some_and(|note| note.to_ascii_lowercase().contains("tdrlevel=0"));
    let intel_13_14 = is_intel_13_14(&ctx.cpu);

    for incident in incidents {
        for finding in &mut incident.findings {
            let text = finding_text(finding);
            let lower = text.to_ascii_lowercase();
            let gpu_or_oom = is_gpu_or_oom(&text);

            if gpu_or_oom {
                if mpo_disabled {
                    for step in &mut finding.next_steps {
                        if step_mentions_disable_mpo(step) {
                            *step = MPO_DISABLED_STEP.to_owned();
                        }
                    }
                }
                if hags_disabled {
                    finding
                        .next_steps
                        .retain(|step| !step_mentions_disable_hags(step));
                }
                if tdr_disabled {
                    add_step(finding, TDR_DISABLED_STEP, true);
                }
                if ctx.uptime_hours >= 168 {
                    add_step(finding, LONG_UPTIME_STEP, false);
                }
                if ctx.disk_warn.is_some() && is_oom_or_pagefile(&text) {
                    if let Some(warning) = &ctx.disk_warn {
                        add_step(
                            finding,
                            &format!(
                                "Free space on the affected drive: {warning}. Pagefile/VRAM allocation can fail when the disk is full."
                            ),
                            false,
                        );
                    }
                }
            }

            if intel_13_14 && is_raptor_lake_signature(&text) {
                add_step(finding, RAPTOR_LAKE_STEP, false);
            }
            if hags_enabled && lower.contains("sl.dlssg.dll") {
                add_step(finding, DLSS_FRAME_GEN_STEP, false);
            }

            dedupe_steps(finding);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Local;

    fn incident(verdict: &str, evidence: &[&str], steps: &[&str]) -> Incident {
        Incident {
            title: verdict.to_owned(),
            time: Local::now(),
            findings: vec![Finding {
                verdict: verdict.to_owned(),
                score: 50,
                confidence: "High".to_owned(),
                source_count: 1,
                evidence: evidence.iter().map(|line| (*line).to_owned()).collect(),
                next_steps: steps.iter().map(|step| (*step).to_owned()).collect(),
                link: None,
                note: None,
            }],
            repeat_count: 1,
            first_seen: None,
        }
    }

    fn steps(incident: &Incident) -> &[String] {
        &incident.findings[0].next_steps
    }

    #[test]
    fn mpo_already_disabled_replaces_disable_advice() {
        let mut incidents = vec![incident(
            "NVIDIA GPU driver timeout (TDR)",
            &["2026-11-25 10:00:00 | eventlog | nvlddmkm | GPUID=10de:1b06"],
            &["Try disabling MPO", "Update the driver"],
        )];
        let ctx = SystemContext {
            mpo: "Disabled (5)".to_owned(),
            ..Default::default()
        };

        enrich_with_context(&mut incidents, &ctx);

        assert!(steps(&incidents[0])
            .iter()
            .any(|step| step == MPO_DISABLED_STEP));
        assert!(!steps(&incidents[0])
            .iter()
            .any(|step| step.to_ascii_lowercase().contains("disabling mpo")));
    }

    #[test]
    fn tdr_level_zero_is_first_step() {
        let mut incidents = vec![incident(
            "GPU driver timeout",
            &["DXGI_ERROR_DEVICE_REMOVED"],
            &["Update the driver"],
        )];
        let ctx = SystemContext {
            tdr_note: Some("TdrLevel=0 (recovery disabled!)".to_owned()),
            ..Default::default()
        };

        enrich_with_context(&mut incidents, &ctx);

        assert_eq!(steps(&incidents[0])[0], TDR_DISABLED_STEP);
    }

    #[test]
    fn intel_13th_14th_gen_ue_oom_gets_raptor_lake_advice_but_xeon_does_not() {
        let mut incidents = vec![incident(
            "UE VRAM allocation failed",
            &["2026-11-25 10:00:00 | ue_xml | Game | Out of video memory"],
            &["Check pagefile"],
        )];
        let intel = SystemContext {
            cpu: "13th Gen Intel(R) Core(TM) i9-14900K".to_owned(),
            ..Default::default()
        };
        enrich_with_context(&mut incidents, &intel);
        assert!(steps(&incidents[0])
            .iter()
            .any(|step| step == RAPTOR_LAKE_STEP));

        let mut oom_flag = vec![incident(
            "Unreal flagged an out-of-memory condition",
            &["2026-11-25 10:00:00 | ue_xml | Game | bisoom=true"],
            &[],
        )];
        enrich_with_context(&mut oom_flag, &intel);
        assert!(steps(&oom_flag[0])
            .iter()
            .any(|step| step == RAPTOR_LAKE_STEP));

        let mut xeon_incidents = vec![incident(
            "UE VRAM allocation failed",
            &["2026-11-25 10:00:00 | ue_xml | Game | Out of video memory"],
            &["Check pagefile"],
        )];
        let xeon = SystemContext {
            cpu: "Intel(R) Xeon(R) Gold 6448Y".to_owned(),
            ..Default::default()
        };
        enrich_with_context(&mut xeon_incidents, &xeon);
        assert!(!steps(&xeon_incidents[0])
            .iter()
            .any(|step| step == RAPTOR_LAKE_STEP));
    }

    #[test]
    fn dlss_frame_generation_with_hags_enabled_gets_a_specific_step() {
        let mut incidents = vec![incident(
            "WER overlay/proxy DLL",
            &["2026-11-25 10:00:00 | wer | WER | LoadedModule[1]=D:\\Game\\sl.dlssg.dll"],
            &["Update the driver"],
        )];
        let ctx = SystemContext {
            hags: "Enabled".to_owned(),
            ..Default::default()
        };

        enrich_with_context(&mut incidents, &ctx);

        assert!(steps(&incidents[0])
            .iter()
            .any(|step| step == DLSS_FRAME_GEN_STEP));
    }

    #[test]
    fn hags_disabled_removes_disable_hags_advice() {
        let mut incidents = vec![incident(
            "GPU driver timeout",
            &["DXGI_ERROR_DEVICE_HUNG"],
            &["Try disabling HAGS", "Update the driver"],
        )];
        let ctx = SystemContext {
            hags: "Disabled".to_owned(),
            ..Default::default()
        };

        enrich_with_context(&mut incidents, &ctx);

        assert!(!steps(&incidents[0])
            .iter()
            .any(|step| step.to_ascii_lowercase().contains("hags")));
    }
}
