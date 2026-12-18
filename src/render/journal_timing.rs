// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in JSON for original callback intervals, leaving normal reports intact.

use crate::analysis::journal_conversions::JournalReport;
use crate::analysis::journal_timing::{Distribution, GROUP_LABELS as JOURNAL_LABELS};
use crate::analysis::lifetime_timing::{GROUP_LABELS as LIFETIME_LABELS, LifetimeTiming};
use crate::model::report::Report;
use crate::render::json::escape_json as q;
use std::fmt::Write as _;

pub(crate) const CONVERSION_TIMING_FORMAT: &str = "conversion-timing";

fn ns(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_string(), |v| format!("\"{v}\""))
}

fn interval(value: Option<(u64, u64)>) -> String {
    value.map_or_else(
        || "null".to_string(),
        |(lo, hi)| format!("{{\"lower\":\"{lo}\",\"upper\":\"{hi}\"}}"),
    )
}

fn groups(out: &mut String, labels: &[(&str, &str)], outcomes: &[Distribution]) {
    out.push('[');
    for (i, ((dir, outcome), dist)) in labels.iter().zip(outcomes).enumerate() {
        if i != 0 {
            out.push(',');
        }
        let extrema = dist.extrema();
        // Writing to a String cannot fail.
        let _ = write!(
            out,
            concat!(
                "{{\"direction\":{},\"native_outcome\":{},\"samples\":\"{}\",",
                "\"min_ns\":{},\"max_ns\":{},\"p50_ns\":{},\"p95_ns\":{}}}"
            ),
            q(dir),
            q(outcome),
            dist.samples,
            ns(extrema.map(|pair| pair.0)),
            ns(extrema.map(|pair| pair.1)),
            interval(dist.percentile(50)),
            interval(dist.percentile(95)),
        );
    }
    out.push(']');
}

fn journal_view(out: &mut String, reduced: &JournalReport, profile: &str) -> Option<()> {
    let timing = reduced.timing.as_deref()?;
    let rep = &reduced.report;
    let journal = &reduced.summary;
    let censored = if rep.integrity_status == "checkpoint_prefix" {
        None
    } else {
        journal.censored
    };
    let censoring = if rep.integrity_status == "checkpoint_prefix" {
        "checkpoint-open"
    } else if censored.is_some() {
        "session-counter"
    } else {
        "unknown"
    };
    let _ = write!(
        out,
        concat!(
            "{{\"profile_id\":{},\"journal_verdict\":{},\"matched_operations\":\"{}\",",
            "\"untimed_matched\":\"{}\",\"unmatched_exits\":\"{}\",",
            "\"unmatched_by_direction\":{{\"decrypt\":\"{}\",\"encrypt\":\"{}\"}},",
            "\"censored_operations\":{},\"censoring\":{},\"groups\":"
        ),
        q(profile),
        q(&rep.verdict.name),
        journal.requests,
        timing.untimed_matched,
        journal.unmatched_exits,
        timing.unmatched_by_direction[0],
        timing.unmatched_by_direction[1],
        ns(censored),
        q(censoring),
    );
    groups(out, &JOURNAL_LABELS, &timing.outcomes);
    out.push('}');
    Some(())
}

fn lifetime_view(out: &mut String, timing: &LifetimeTiming) {
    let _ = write!(
        out,
        concat!(
            "{{\"coverage_status\":{},\"records\":\"{}\",\"unknown_entry\":\"{}\",",
            "\"outside_scope\":\"{}\",\"not_classifiable\":\"{}\",\"groups\":"
        ),
        q(timing.status),
        timing.records,
        timing.unknown_entry,
        timing.outside_scope,
        timing.not_classifiable,
    );
    groups(out, &LIFETIME_LABELS, &timing.outcomes);
    out.push('}');
}

/// The two sources are independent observations. A combined capture never
/// nets their counts, even when both refer to the same kernel operation.
pub(crate) fn render(
    rep: &Report,
    journal: Option<(&JournalReport, &str)>,
    lifetimes: Option<&LifetimeTiming>,
) -> Option<String> {
    if journal.is_none() && lifetimes.is_none() {
        return None;
    }
    let mut out = format!(
        concat!(
            "{{\"schema_version\":\"0.1.0\",\"kind\":\"conversion-timing\",",
            "\"engine_version\":{},\"synthetic\":{},\"experimental\":true,",
            "\"scope\":\"retained-conversion-wrapper-callbacks\",",
            "\"quantiles\":\"nearest-rank-inclusive-bounds\",",
            "\"integrity\":{},\"commitment\":{},\"verified_events\":\"{}\",",
            "\"journal\":"
        ),
        q(&rep.engine_version),
        rep.synthetic,
        q(&rep.integrity_status),
        q(&rep.commitment_status),
        rep.verified_events,
    );
    if let Some((journal, profile)) = journal {
        journal_view(&mut out, journal, profile)?;
    } else {
        out.push_str("null");
    }
    out.push_str(",\"object_lifetimes\":");
    if let Some(timing) = lifetimes {
        lifetime_view(&mut out, timing);
    } else {
        out.push_str("null");
    }
    out.push_str("}\n");
    Some(out)
}
