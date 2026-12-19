// SPDX-License-Identifier: GPL-3.0-or-later
//! Descriptive view of two independent native synthetic state summaries.
use crate::analysis::region_cleanup::EpisodeSummary;
use crate::analysis::region_compare::{COMPATIBLE, Comparison, Context, Side, compare};
use crate::cli::compare::DeclaredWork;
use std::fmt::Write as _;

const LIMIT: &str = "Synthetic state only. Deltas compare matched scopes, not objects across runs, data content, host access, or a regression verdict.";

fn context(work: &DeclaredWork, matches: bool) -> Context<'_> {
    Context {
        workload_and_epoch_match: matches,
        input_classes: (
            work.reference_input_class.as_deref(),
            work.candidate_input_class.as_deref(),
        ),
        completed_bytes: (work.reference_bytes, work.candidate_bytes),
    }
}

fn compare_state(a: &Side, b: &Side, work: &DeclaredWork, matches: bool) -> Comparison {
    if let Some(reason) = work.context.refusal() {
        return Comparison {
            reason,
            duration_reason: reason,
        };
    }
    compare(a, b, context(work, matches))
}

type Field = (&'static str, Option<u128>);

fn fields(e: &EpisodeSummary, durations: bool) -> [Field; 10] {
    let value = |n: u128| (e.qualified_bytes > 0).then_some(n);
    let duration = |n: Option<u64>| n.filter(|_| durations).map(u128::from);
    [
        (
            "union_shared_byte_ns",
            value(e.inherited_byte_ns + e.acquired_byte_ns),
        ),
        ("inherited_byte_ns", value(e.inherited_byte_ns)),
        ("acquired_byte_ns", value(e.acquired_byte_ns)),
        (
            "open_inherited_bytes",
            value(u128::from(e.open_inherited_bytes)),
        ),
        (
            "open_acquired_bytes",
            value(u128::from(e.open_acquired_bytes)),
        ),
        (
            "repeated_acquired_bytes",
            value(u128::from(e.repeated_acquired_bytes)),
        ),
        ("completed_byte_episodes", value(e.completed_byte_episodes)),
        ("completed_p50_ns", duration(e.completed_p50_ns)),
        ("completed_p95_ns", duration(e.completed_p95_ns)),
        ("completed_max_ns", duration(e.completed_max_ns)),
    ]
}

fn opt_dec(v: Option<u128>) -> String {
    v.map_or_else(|| "null".into(), |v| format!("\"{v}\""))
}

fn raw(side: &Side) -> String {
    let values = side.history.as_ref().map_or_else(|| "null".into(), |e| {
        let mut out = format!(
            "{{\"qualified_bytes\":\"{}\",\"excluded_bytes\":\"{}\",\"analysis_window_ns\":\"{}\",\"open_max_elapsed_lower_ns\":{}",
            e.qualified_bytes, e.excluded_bytes, e.window_ns,
            opt_dec(e.open_max_elapsed_ns.map(u128::from))
        );
        for (field, value) in fields(e, true) {
            let _ = write!(out, ",\"{field}\":{}", opt_dec(value));
        }
        out.push('}');
        out
    });
    format!(
        "{{\"reason\":\"{}\",\"episode_history\":{values}}}",
        side.reason
    )
}

fn delta(a: &EpisodeSummary, b: &EpisodeSummary, durations: bool) -> String {
    let mut out = String::new();
    for ((field, a), (_, b)) in fields(a, durations).into_iter().zip(fields(b, durations)) {
        out.push(if out.is_empty() { '{' } else { ',' });
        let value = a.zip(b).map_or_else(
            || "null".into(),
            |(a, b)| format!("\"{}\"", super::signed_difference(a, b)),
        );
        let _ = write!(out, "\"{field}\":{value}");
    }
    out.push('}');
    out
}

pub(super) fn json(a: &Side, b: &Side, work: &DeclaredWork, matches: bool) -> String {
    let c = compare_state(a, b, work, matches);
    let delta = if c.reason == COMPATIBLE {
        a.history.as_ref().zip(b.history.as_ref()).map_or_else(
            || "null".into(),
            |(a, b)| delta(a, b, c.duration_reason == COMPATIBLE),
        )
    } else {
        "null".into()
    };
    format!(
        concat!(
            "{{\"format\":\"region-residence-comparison-v1\",\"scope\":\"admitted-synthetic-state\",",
            "\"workload_context\":\"caller-asserted\",\"reason\":\"{}\",\"completed_duration_reason\":\"{}\",",
            "\"reference\":{},\"candidate\":{},\"delta\":{delta},\"policy_decision\":null,\"limitations\":\"{LIMIT}\"}}"
        ),
        c.reason,
        c.duration_reason,
        raw(a),
        raw(b),
        delta = delta,
        LIMIT = LIMIT
    )
}

pub(super) fn text(a: &Side, b: &Side, work: &DeclaredWork, matches: bool) -> String {
    let c = compare_state(a, b, work, matches);
    let mut out = format!(
        "state residence: {} (descriptive; synthetic model only)\n",
        c.reason
    );
    for (name, side) in [("reference", a), ("candidate", b)] {
        if let Some(e) = side.history.as_ref().filter(|e| e.qualified_bytes > 0) {
            let _ = writeln!(
                out,
                "  {name}: {} shared byte-ns in admitted union; {} inherited and {} acquired bytes open at cut",
                e.inherited_byte_ns + e.acquired_byte_ns,
                e.open_inherited_bytes,
                e.open_acquired_bytes,
            );
            let d = |ns: Option<u64>| ns.map_or_else(|| "-".into(), |n| n.to_string());
            let _ = writeln!(
                out,
                "    completed acquired p50/p95/max ns: {}/{}/{}",
                d(e.completed_p50_ns),
                d(e.completed_p95_ns),
                d(e.completed_max_ns)
            );
        } else {
            let _ = writeln!(out, "  {name}: {} (no admitted duration)", side.reason);
        }
    }
    if c.reason == COMPATIBLE
        && let (Some(a), Some(b)) = (&a.history, &b.history)
    {
        let _ = writeln!(
            out,
            "  union delta: {} shared byte-ns",
            super::signed_difference(
                a.inherited_byte_ns + a.acquired_byte_ns,
                b.inherited_byte_ns + b.acquired_byte_ns
            ),
        );
        if c.duration_reason == COMPATIBLE {
            let difference = |a: Option<u64>, b: Option<u64>| {
                a.zip(b).map_or_else(
                    || "-".into(),
                    |(a, b)| super::signed_difference(u128::from(a), u128::from(b)),
                )
            };
            let _ = writeln!(
                out,
                "  completed acquired p50/p95/max delta ns: {}/{}/{}",
                difference(a.completed_p50_ns, b.completed_p50_ns),
                difference(a.completed_p95_ns, b.completed_p95_ns),
                difference(a.completed_max_ns, b.completed_max_ns)
            );
        } else {
            let _ = writeln!(
                out,
                "  completed duration deltas withheld: {}",
                c.duration_reason
            );
        }
    }
    out
}
