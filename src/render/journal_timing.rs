// SPDX-License-Identifier: GPL-3.0-or-later
//! A separate opt-in JSON view of journal timing. Legacy report formats
//! and the event/session wire contracts are unchanged.

use crate::analysis::journal_conversions::JournalReport;
use crate::analysis::journal_timing::GROUP_LABELS;
use crate::render::json::escape_json as q;
use std::fmt::Write as _;

pub(crate) const JOURNAL_TIMING_FORMAT: &str = "journal-timing";

fn ns(value: Option<u64>) -> String {
    value.map_or_else(|| "null".to_string(), |v| format!("\"{v}\""))
}

fn interval(value: Option<(u64, u64)>) -> String {
    value.map_or_else(
        || "null".to_string(),
        |(lo, hi)| format!("{{\"lower\":\"{lo}\",\"upper\":\"{hi}\"}}"),
    )
}

pub(crate) fn render(reduced: &JournalReport, profile: &str) -> Option<String> {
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
    let mut out = format!(
        concat!(
            "{{\"schema_version\":\"0.1.0\",\"kind\":\"journal-timing\",",
            "\"engine_version\":{},\"profile_id\":{},\"synthetic\":{},",
            "\"experimental\":true,",
            "\"scope\":\"retained-journal-wrapper-callbacks\",",
            "\"quantiles\":\"nearest-rank-inclusive-bounds\",",
            "\"integrity\":{},\"commitment\":{},\"verified_events\":\"{}\",",
            "\"journal_verdict\":{},\"matched_operations\":\"{}\",",
            "\"untimed_matched\":\"{}\",\"unmatched_exits\":\"{}\",",
            "\"unmatched_by_direction\":{{\"decrypt\":\"{}\",\"encrypt\":\"{}\"}},",
            "\"censored_operations\":{},\"censoring\":{},\"groups\":["
        ),
        q(&rep.engine_version),
        q(profile),
        rep.synthetic,
        q(&rep.integrity_status),
        q(&rep.commitment_status),
        rep.verified_events,
        q(&rep.verdict.name),
        journal.requests,
        timing.untimed_matched,
        journal.unmatched_exits,
        timing.unmatched_by_direction[0],
        timing.unmatched_by_direction[1],
        ns(censored),
        q(censoring),
    );
    for (i, ((dir, outcome), dist)) in GROUP_LABELS.iter().zip(&timing.outcomes).enumerate() {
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
    out.push_str("]}\n");
    Some(out)
}
