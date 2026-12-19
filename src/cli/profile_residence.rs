// SPDX-License-Identifier: GPL-3.0-or-later
//! Descriptive view of admitted state; deliberately no deadline or policy decision.
use super::{Summary, duration_pair};
use std::fmt::Write;

fn nullable(n: Option<u64>) -> String {
    n.map_or_else(|| "null".to_owned(), |v| format!("\"{v}\""))
}

fn human_ns(n: Option<u64>) -> String {
    n.map_or_else(|| "unavailable".to_owned(), |v| format!("{v} ns"))
}

pub(super) struct Provenance<'a> {
    pub synthetic: &'a str,
    pub declared: bool,
    pub label: &'a str,
    pub follow_up: Option<bool>,
}

fn episodes(s: &Summary) -> String {
    let e = &s.episodes;
    let value = |v: u128| {
        if e.qualified_bytes == 0 {
            "null".to_owned()
        } else {
            format!("\"{v}\"")
        }
    };
    format!(
        concat!(
            "{{\"qualified_bytes\":\"{}\",\"excluded_bytes\":\"{}\",\"window_ns\":\"{}\",\"reached_analysis_cut\":{},",
            "\"inherited_byte_ns\":{},\"acquired_byte_ns\":{},\"union_shared_byte_ns\":{},",
            "\"completed_byte_episodes\":{},\"repeated_acquired_bytes\":{},\"open_inherited_bytes\":{},\"open_acquired_bytes\":{},",
            "\"open_max_elapsed_lower_ns\":{},\"completed_p50_ns\":{},\"completed_p95_ns\":{},\"completed_max_ns\":{},",
            "\"quantile_budget_exceeded\":{},\"quantile_weight\":\"bytes-per-completed-acquired-episode\"}}"
        ),
        e.qualified_bytes,
        e.excluded_bytes,
        e.window_ns,
        e.reached_requested_end,
        value(e.inherited_byte_ns),
        value(e.acquired_byte_ns),
        value(e.inherited_byte_ns + e.acquired_byte_ns),
        value(e.completed_byte_episodes),
        value(e.repeated_acquired_bytes.into()),
        value(e.open_inherited_bytes.into()),
        value(e.open_acquired_bytes.into()),
        nullable(e.open_max_elapsed_ns),
        nullable(e.completed_p50_ns),
        nullable(e.completed_p95_ns),
        nullable(e.completed_max_ns),
        e.quantile_budget_exceeded
    )
}

pub(super) fn render(
    summary: Option<&Summary>,
    reason: &str,
    next: &str,
    provenance: Provenance,
    json: bool,
) -> String {
    let follow = provenance
        .follow_up
        .map_or("null", |v| if v { "true" } else { "false" });
    let scope = if summary.is_some() {
        "admitted-synthetic-state"
    } else {
        "unavailable"
    };
    if json {
        let ep = summary.map_or_else(|| "null".to_owned(), episodes);
        let handoff=summary.map_or_else(||"null".into(),|s|format!(concat!(
            "{{\"temporary_shared_at_completion_bytes\":\"{}\",\"uncertain_membership_bytes\":\"{}\",",
            "\"restored_bytes\":\"{}\",\"open_bytes\":\"{}\",\"uncertain_restoration_bytes\":\"{}\",",
            "\"completed_first_delay_ns\":{},\"open_delay_lower_ns\":{},\"current_shared_bytes\":\"{}\"}}"),
            s.cohort_bytes,s.uncertain_membership_bytes,s.restored_bytes,s.pending_bytes,s.uncertain_restoration_bytes,
            duration_pair(s.completed_delay_ns),nullable(s.pending_delay_lower_ns),s.shared_at_horizon_bytes));
        return format!(
            concat!(
                "{{\"format\":\"region-residence-v1\",\"scope\":\"{}\",\"policy_decision\":null,",
                "\"synthetic\":{},\"synthetic_declared\":{},\"synthetic_provenance\":\"{}\",\"reason\":\"{}\",\"next_step\":\"{}\",",
                "\"controller_requested_follow_up_reached\":{},\"episode_history\":{},\"handoff\":{},\"limitations\":\"Byte-weighted durations of completed acquired episodes only; open intervals are censored. An inherited episode has an unknown start. No identity across runs, data content, host access, or live state qualification.\"}}\n"
            ),
            scope,
            provenance.synthetic,
            provenance.declared,
            provenance.label,
            reason,
            next,
            follow,
            ep,
            handoff
        );
    }
    let mut out =
        format!("State residence: {scope} ({reason}). No cleanup deadline or policy verdict.\n");
    let _ = writeln!(
        out,
        "Controller-requested follow-up reached: {}.",
        if follow == "null" {
            "unavailable"
        } else {
            follow
        }
    );
    if let Some(s) = summary {
        let e = &s.episodes;
        let _ = writeln!(
            out,
            "Exact state histories: {} admitted bytes, {} excluded; {} ns from baseline to evidence cutoff. Reached analysis cutoff: {}.",
            e.qualified_bytes, e.excluded_bytes, e.window_ns, e.reached_requested_end
        );
        if e.qualified_bytes > 0 {
            let _ = writeln!(
                out,
                "Union of admitted shared spans: {} byte-ns ({} inherited, {} acquired). Bytes with repeated acquired episodes: {}.",
                e.inherited_byte_ns + e.acquired_byte_ns,
                e.inherited_byte_ns,
                e.acquired_byte_ns,
                e.repeated_acquired_bytes
            );
            let _ = writeln!(
                out,
                "Completed acquired episodes: {} byte-episodes in the distribution; p50/p95/maximum {} / {} / {} (byte weighted, not object counts).",
                e.completed_byte_episodes,
                human_ns(e.completed_p50_ns),
                human_ns(e.completed_p95_ns),
                human_ns(e.completed_max_ns)
            );
            let _ = writeln!(
                out,
                "Still open at cutoff: {} inherited bytes, {} acquired bytes; longest acquired elapsed lower bound {} (not a completed duration).",
                e.open_inherited_bytes,
                e.open_acquired_bytes,
                human_ns(e.open_max_elapsed_ns)
            );
        }
        let _ = writeln!(
            out,
            "At work completion: {} temporary shared bytes; {} membership unknown. First restoration: {} bytes restored, {} still open, {} uncertain.",
            s.cohort_bytes,
            s.uncertain_membership_bytes,
            s.restored_bytes,
            s.pending_bytes,
            s.uncertain_restoration_bytes
        );
    }
    let _ = writeln!(
        out,
        "Next: {next}\nSynthetic state only. Resource lifetimes and mapping size-time are not physical shared-state evidence."
    );
    out
}
