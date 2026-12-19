// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in cleanup deadline over the admitted synthetic state model only.
use crate::analysis::region_cleanup::{Decision, Summary, TimeRange};
use crate::analysis::region_cleanup_replay::{Replay, Verification};
use crate::capture::reader::{default_limits, read_capture_os};
use crate::cli::durations::parse_duration_ns_with_millis;
use crate::cli::report::write_stderr;
use crate::platform::stdout::write_stdout;
use std::ffi::OsStr;
use std::fmt::Write;

#[path = "profile_residence.rs"]
mod residence;

fn fail() -> i64 {
    if write_stderr("memveil profile cleanup: invalid request or capture\n").is_err() {
        1
    } else {
        2
    }
}

fn duration_pair(value: Option<TimeRange>) -> String {
    value.map_or_else(
        || "null".into(),
        |v| {
            format!(
                "{{\"earliest\":\"{}\",\"latest\":\"{}\"}}",
                v.earliest_ns, v.latest_ns
            )
        },
    )
}

fn summary_json(s: &Summary) -> String {
    let optional = |v: Option<u64>| v.map_or_else(|| "null".into(), |n| format!("\"{n}\""));
    let retained = s.retained_byte_ns.map_or_else(
        || "null".to_string(),
        |(lo, hi)| format!("{{\"lower\":\"{lo}\",\"upper\":\"{hi}\"}}"),
    );
    let mut out = format!(
        "{{\"evidence_through_ns\":\"{}\",\"preexisting_shared_bytes\":\"{}\",         \"cohort_bytes\":\"{}\",\"uncertain_membership_bytes\":\"{}\",         \"restored_bytes\":\"{}\",\"pending_bytes\":\"{}\",         \"uncertain_restoration_bytes\":\"{}\",\"within_limit_bytes\":\"{}\",         \"beyond_limit_bytes\":\"{}\",\"completed_delay_ns\":{},         \"pending_delay_lower_ns\":{},\"retained_byte_ns\":{},         \"shared_at_horizon_bytes\":\"{}\",\"private_at_horizon_bytes\":\"{}\",         \"unknown_at_horizon_bytes\":\"{}\",\"failure_results\":[",
        s.evidence_through_ns,
        s.preexisting_shared_bytes,
        s.cohort_bytes,
        s.uncertain_membership_bytes,
        s.restored_bytes,
        s.pending_bytes,
        s.uncertain_restoration_bytes,
        s.within_limit_bytes,
        s.beyond_limit_bytes,
        duration_pair(s.completed_delay_ns),
        optional(s.pending_delay_lower_ns),
        retained,
        s.shared_at_horizon_bytes,
        s.private_at_horizon_bytes,
        s.unknown_at_horizon_bytes,
    );
    for (i, (code, count)) in s.failure_results.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let code = code.map_or_else(|| "null".into(), |n| format!("\"{n}\""));
        let _ = write!(out, "{{\"native_result\":{code},\"count\":\"{count}\"}}");
    }
    out.push_str("]}");
    out
}

pub(crate) fn run(args: &[String], describe: bool) -> i64 {
    let mut path = None;
    let mut expectation = None;
    let mut deadline = None;
    let mut format = None;
    let mut strict = false;
    let mut iter = args.iter();
    while let Some(word) = iter.next() {
        match word.as_str() {
            "--strict" if !describe && !strict => strict = true,
            "--expect" if !describe && expectation.is_none() => expectation = iter.next(),
            "--deadline" if !describe && deadline.is_none() => deadline = iter.next(),
            "--format" if format.is_none() => {
                let Some(v) = iter.next() else {
                    return fail();
                };
                format = Some(v);
            }
            s if s.starts_with('-') => return fail(),
            _ if path.is_none() => path = Some(word),
            _ => return fail(),
        }
    }
    let duration = if describe {
        // The deadline-independent view uses no policy classification fields.
        0
    } else {
        if expectation.map(String::as_str) != Some("temporary-private") {
            return fail();
        }
        let Some(ns) = deadline.and_then(|s| parse_duration_ns_with_millis(s).ok()) else {
            return fail();
        };
        ns
    };
    let json = match format.map(String::as_str) {
        None | Some("text") => false,
        Some("json") => true,
        _ => return fail(),
    };
    let Some(path) = path else {
        return fail();
    };
    let mut capture = match read_capture_os(OsStr::new(path), false, default_limits()) {
        Ok(v) => v,
        Err(_) => return fail(),
    };
    let mut replay = Replay::default();
    loop {
        match capture.has_more() {
            Ok(false) => break,
            Ok(true) => match capture.next_event() {
                Ok(event) => replay.consume(&event),
                Err(_) => return fail(),
            },
            Err(_) => return fail(),
        }
    }
    let synthetic_declared = capture.session.synthetic;
    let synthetic = if capture.commitment_verified
        && capture.session.commitment.version
            == crate::model::integrity::WORKLOAD_COMMITMENT_VERSION
    {
        if synthetic_declared { "true" } else { "false" }
    } else {
        "null"
    };
    let synthetic_provenance = if synthetic == "null" {
        "unbound-declaration"
    } else {
        "committed-declaration"
    };
    let result = replay.finish(
        &capture.session,
        Verification {
            events: capture.integrity_verified,
            metadata: capture.commitment_verified,
            recovered: capture.partial || capture.checkpoint_prefix,
        },
        duration,
    );
    let (decision, reason, summary, code) = match &result {
        Ok(model) => {
            let verdict = match model.summary.decision {
                Decision::WithinLimit => ("within-limit", 0),
                Decision::BeyondLimit => ("beyond-limit", if strict { 5 } else { 0 }),
                Decision::Inconclusive => ("inconclusive", if strict { 4 } else { 0 }),
                Decision::NoEligibleCohort => ("no-eligible-cohort", if strict { 4 } else { 0 }),
            };
            (
                verdict.0,
                "supported-synthetic-model",
                Some(&model.summary),
                verdict.1,
            )
        }
        Err(reason) => (
            "inconclusive",
            reason.code(),
            None,
            if strict { 4 } else { 0 },
        ),
    };
    let next_step = match reason {
        "no-qualified-live-region-source" => {
            "Live region state is unavailable. A qualified source must establish physical identity and generation, baseline, transition continuity and terminal settlement. Conversion results and resource release alone cannot establish state."
        }
        "state-capture-not-verified" | "workload-boundary-not-proved" => {
            "Use a fully verified capture with a committed completion boundary and repeat the control."
        }
        "state-baseline-not-proved" | "state-detail-incomplete" | "state-terminal-incomplete" => {
            "Restore the missing baseline, continuity or terminal evidence before retrying."
        }
        "supported-synthetic-model" => {
            "Use this result only for the synthetic control; it does not qualify live hardware."
        }
        _ => "Inspect the reason and restore the required evidence before retrying.",
    };
    if describe {
        let out = residence::render(
            summary,
            reason,
            next_step,
            residence::Provenance {
                synthetic,
                declared: synthetic_declared,
                label: synthetic_provenance,
                follow_up: capture
                    .session
                    .workload_boundary
                    .as_ref()
                    .filter(|_| synthetic_provenance == "committed-declaration")
                    .map(|w| w.follow_up_complete()),
            },
            json,
        );
        return if write_stdout(&out).is_ok() { 0 } else { 1 };
    }
    let scope = if summary.is_some() {
        "synthetic-temporary-regions"
    } else {
        "unavailable"
    };
    let text = if json {
        let detail = summary.map_or_else(|| "null".into(), summary_json);
        format!(
            "{{\"format\":\"cleanup-policy-v1\",\"expectation\":\"temporary-private\",                 \"scope\":\"{scope}\",\"synthetic\":{synthetic},\"synthetic_declared\":{synthetic_declared},\"synthetic_provenance\":\"{synthetic_provenance}\",                 \"deadline_ns\":\"{duration}\",\"decision\":\"{decision}\",                 \"reason\":\"{reason}\",\"next_step\":\"{next_step}\",\"summary\":{detail},                 \"limitations\":\"Synthetic state model only; not a safety verdict or evidence of live guest state.\"}}\n"
        )
    } else {
        let mut out = format!(
            "cleanup: {decision} ({reason}); expectation temporary-private, deadline {duration} ns\n             scope: {scope}; not live guest state or a safety verdict\n"
        );
        let _ = writeln!(out, "next: {next_step}");
        if let Some(s) = summary {
            let _ = writeln!(
                out,
                "cohort {} bytes; restored {}; pending {}; uncertain restoration {}; uncertain membership {}; preexisting shared {}",
                s.cohort_bytes,
                s.restored_bytes,
                s.pending_bytes,
                s.uncertain_restoration_bytes,
                s.uncertain_membership_bytes,
                s.preexisting_shared_bytes
            );
            let _ = writeln!(
                out,
                "within deadline {} bytes; proved beyond deadline {} bytes",
                s.within_limit_bytes, s.beyond_limit_bytes
            );
            match s.completed_delay_ns {
                Some(range) => {
                    let _ = writeln!(
                        out,
                        "first restoration delay: {}..{} ns (completed only)",
                        range.earliest_ns, range.latest_ns
                    );
                }
                None => out
                    .push_str("first restoration delay: unavailable (no completed observation)\n"),
            }
            if let Some(lower) = s.pending_delay_lower_ns {
                let _ = writeln!(
                    out,
                    "open episode: still shared at least {lower} ns after workload completion; not a completed duration"
                );
            }
            let _ = writeln!(
                out,
                "current at evidence horizon (guest clock): shared {} bytes, private {} bytes, unknown {} bytes",
                s.shared_at_horizon_bytes, s.private_at_horizon_bytes, s.unknown_at_horizon_bytes
            );
            match s.retained_byte_ns {
                Some((lo, hi)) => {
                    let _ = writeln!(
                        out,
                        "continuous cohort retention: {lo}..{hi} byte-ns (not current occupancy)"
                    );
                }
                None => out.push_str("continuous cohort retention: unavailable\n"),
            }
            for (native, count) in &s.failure_results {
                match native {
                    Some(code) => {
                        let _ = writeln!(
                            out,
                            "native failure {code}: {count} observations; rollback is not assumed"
                        );
                    }
                    None => {
                        let _ = writeln!(
                            out,
                            "native failure with unknown code: {count} observations; rollback is not assumed"
                        );
                    }
                }
            }
        }
        out
    };
    if write_stdout(&text).is_ok() { code } else { 1 }
}
