// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in JSON for original callback intervals, leaving normal reports intact.

use crate::analysis::journal_conversions::JournalReport;
use crate::analysis::journal_timing::{Distribution, GROUP_LABELS as JOURNAL_LABELS};
use crate::analysis::lifetime_timing::{
    BoundaryDistances, GROUP_LABELS as LIFETIME_LABELS, LifetimeTiming,
};
use crate::analysis::tdx_phase_timing::{TdxTiming, WITHHELD_RECORD_LABELS};
use crate::model::exposure::ExposureObject;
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

fn duration_group(
    out: &mut String,
    direction: &str,
    outcome: &str,
    requested_pages_band: Option<&str>,
    dist: &Distribution,
) {
    let _ = write!(
        out,
        "{{\"direction\":{},\"native_outcome\":{},",
        q(direction),
        q(outcome),
    );
    if let Some(band) = requested_pages_band {
        let _ = write!(out, "\"requested_pages_band\":{},", q(band));
    }
    let extrema = dist.extrema();
    let _ = write!(
        out,
        concat!(
            "\"samples\":\"{}\",\"min_ns\":{},\"max_ns\":{},",
            "\"p50_ns\":{},\"p95_ns\":{}}}"
        ),
        dist.samples,
        ns(extrema.map(|pair| pair.0)),
        ns(extrema.map(|pair| pair.1)),
        interval(dist.percentile(50)),
        interval(dist.percentile(95)),
    );
}

fn groups(out: &mut String, labels: &[(&str, &str)], outcomes: &[Distribution]) {
    out.push('[');
    for (i, ((dir, outcome), dist)) in labels.iter().zip(outcomes).enumerate() {
        if i != 0 {
            out.push(',');
        }
        duration_group(out, dir, outcome, None, dist);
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
    out.push_str(",\"requested_size_bands\":[");
    for (i, (direction, outcome, band, dist)) in timing.requested_size_bands().enumerate() {
        if i != 0 {
            out.push(',');
        }
        duration_group(out, direction, outcome, Some(band), dist);
    }
    out.push_str("]}");
    Some(())
}

fn admitted_status(status: &str, open_prefix: bool) -> &str {
    // Completeness of an open capture cannot follow from a copied
    // per-source label. The positively observed pairs still stand.
    if open_prefix && status == "available" {
        "partial"
    } else {
        status
    }
}

fn lifetime_view(
    out: &mut String,
    timing: &LifetimeTiming,
    open_prefix: bool,
    qualified_window: bool,
    objects: &[ExposureObject],
) {
    let _ = write!(
        out,
        concat!(
            "{{\"coverage_status\":{},\"records\":\"{}\",\"unknown_entry\":\"{}\",",
            "\"outside_scope\":\"{}\",\"not_classifiable\":\"{}\",\"groups\":"
        ),
        q(admitted_status(timing.status, open_prefix)),
        timing.records,
        timing.unknown_entry,
        timing.outside_scope,
        timing.not_classifiable,
    );
    groups(out, &LIFETIME_LABELS, &timing.outcomes);
    out.push_str(",\"paired_callback_gap\":");
    lifetime_gap_view(out, timing, open_prefix, qualified_window, objects);
    out.push('}');
}

fn lifetime_gap_view(
    out: &mut String,
    timing: &LifetimeTiming,
    open_prefix: bool,
    qualified_window: bool,
    objects: &[ExposureObject],
) {
    // A verified open prefix can prove individual callbacks, but a
    // suffix can add a competitor. Source binding also needs a verified
    // commitment: event integrity alone does not seal scope metadata.
    let summary = if open_prefix {
        Err("open-prefix")
    } else if !qualified_window {
        Err("unverified-window")
    } else {
        timing.gap_summary(objects)
    };
    match summary {
        Ok(summary) => {
            let _ = write!(
                out,
                concat!(
                    "{{\"status\":\"retained-scope\",\"samples\":\"{}\",",
                    "\"missing_share\":\"{}\",\"missing_restore\":\"{}\",",
                    "\"ambiguous\":\"{}\",\"unqualified\":\"{}\",",
                    "\"native_failure\":\"{}\",",
                    "\"boundary\":\"share-return-to-restore-entry\",\"gap_ns\":"
                ),
                summary.gaps.samples,
                summary.missing_share,
                summary.missing_restore,
                summary.ambiguous,
                summary.unqualified,
                summary.native_failure,
            );
            phase(out, &summary.gaps);
            out.push_str(",\"unpaired_boundary_distances_ns\":{\"source_start_to_restore_entry\":");
            boundary_distances(out, &summary.source_start_to_restore_entry);
            out.push_str(",\"share_return_to_source_end\":");
            boundary_distances(out, &summary.share_return_to_source_end);
            out.push_str("}}");
        }
        Err(reason) => {
            let _ = write!(
                out,
                "{{\"status\":{},\"samples\":null,\"gap_ns\":null,\"unpaired_boundary_distances_ns\":null}}",
                q(reason)
            );
        }
    }
}

fn boundary_distances(out: &mut String, distance: &BoundaryDistances) {
    let _ = write!(
        out,
        "{{\"samples\":\"{}\",\"min_ns\":{},\"max_ns\":{}}}",
        distance.samples,
        ns(distance.extrema.map(|x| x.0)),
        ns(distance.extrema.map(|x| x.1)),
    );
}

fn phase(out: &mut String, dist: &Distribution) {
    let extrema = dist.extrema();
    let _ = write!(
        out,
        "{{\"min_ns\":{},\"max_ns\":{},\"p50_ns\":{},\"p95_ns\":{}}}",
        ns(extrema.map(|x| x.0)),
        ns(extrema.map(|x| x.1)),
        interval(dist.percentile(50)),
        interval(dist.percentile(95))
    );
}

/// Separate observed prepare/finish callbacks from the interval between
/// them. An inactive or over-budget source has no measured zero pairs.
fn tdx_view(out: &mut String, timing: &TdxTiming, open_prefix: bool) -> bool {
    let summary = timing.summarize();
    let rows = summary.as_ref();
    let status = admitted_status(timing.status, open_prefix);
    let _ = write!(
        out,
        concat!(
            "{{\"coverage_status\":{},\"records\":\"{}\",\"invalid_records\":{},",
            "\"complete_pairs\":{},\"missing_prepare\":{},\"missing_finish\":{},",
            "\"ambiguous\":{},\"overlap_or_direction\":{},\"withheld_records\":"
        ),
        q(status),
        timing.records,
        ns(rows.map(|_| timing.invalid_records)),
        ns(rows.map(|x| x.complete_pairs)),
        ns(rows.map(|x| x.missing_prepare)),
        ns(rows.map(|x| x.missing_finish)),
        ns(rows.map(|x| x.ambiguous)),
        ns(rows.map(|x| x.overlap_or_direction))
    );
    if rows.is_some() {
        out.push('{');
        for (i, (name, count)) in WITHHELD_RECORD_LABELS
            .iter()
            .zip(timing.withheld_records)
            .enumerate()
        {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(out, "{}:\"{}\"", q(name), count);
        }
        out.push('}');
    } else {
        out.push_str("null");
    }
    out.push_str(",\"groups\":");
    if let Some(rows) = rows {
        out.push('[');
        for (i, (direction, outcome, group)) in rows.groups().enumerate() {
            if i != 0 {
                out.push(',');
            }
            let _ = write!(
                out,
                "{{\"direction\":{},\"native_outcome\":{},\"samples\":\"{}\",\"prepare\":",
                q(direction),
                q(outcome),
                group.envelope.samples
            );
            phase(out, &group.prepare);
            for (name, dist) in [
                ("between", &group.between),
                ("finish", &group.finish),
                ("envelope", &group.envelope),
            ] {
                let _ = write!(out, ",{}:", q(name));
                phase(out, dist);
            }
            out.push('}');
        }
        out.push(']');
    } else {
        out.push_str("null");
    }
    out.push('}');
    status != "available"
        || timing.invalid_records != 0
        || rows.is_none_or(|rows| rows.incomplete())
}

/// Sources are independent observations; this view never nets them, even
/// when different sources may refer to the same kernel operation.
pub(crate) fn render(
    rep: &Report,
    journal: Option<(&JournalReport, &str)>,
    lifetimes: Option<&LifetimeTiming>,
    tdx: Option<&TdxTiming>,
    objects: &[ExposureObject],
) -> Option<(String, bool)> {
    if journal.is_none() && lifetimes.is_none() && tdx.is_none() {
        return None;
    }
    let open_prefix = rep.integrity_status == "checkpoint_prefix";
    let mut out = format!(
        concat!(
            "{{\"schema_version\":\"0.1.0\",\"kind\":\"conversion-timing\",",
            "\"engine_version\":{},\"synthetic\":{},\"experimental\":true,",
            "\"scope\":\"retained-conversion-wrapper-callbacks\",",
            "\"quantiles\":\"nearest-rank-inclusive-bounds\",",
            "\"integrity\":{},\"commitment\":{},\"verified_events\":\"{}\",",
            "\"pair_accounting\":{},",
            "\"journal\":"
        ),
        q(&rep.engine_version),
        rep.synthetic,
        q(&rep.integrity_status),
        q(&rep.commitment_status),
        rep.verified_events,
        if open_prefix {
            "\"open-prefix-not-terminal\""
        } else {
            "\"retained-observations-only\""
        },
    );
    if let Some((journal, profile)) = journal {
        journal_view(&mut out, journal, profile)?;
    } else {
        out.push_str("null");
    }
    out.push_str(",\"object_lifetimes\":");
    if let Some(timing) = lifetimes {
        let qualified_window =
            rep.integrity_status == "verified" && rep.commitment_status == "verified";
        lifetime_view(&mut out, timing, open_prefix, qualified_window, objects);
    } else {
        out.push_str("null");
    }
    out.push_str(",\"tdx_conversions\":");
    let tdx_incomplete = if let Some(timing) = tdx {
        tdx_view(&mut out, timing, open_prefix)
    } else {
        out.push_str("null");
        false
    };
    out.push_str("}\n");
    Some((
        out,
        open_prefix || tdx_incomplete || lifetimes.is_some_and(LifetimeTiming::incomplete),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::Event;
    use crate::model::exposure::{
        CAP_HOST_INTERFACES, CoverageSource, WINDOW_CLOCK_DOMAIN, example_quality,
    };

    #[test]
    fn quiet_qualified_lifetime_scope_explicitly_reports_zero_pairs() {
        let c = CoverageSource {
            source_id: "object-lineage".into(),
            capability: crate::model::exposure::CAP_OBJECT_LIFETIMES.into(),
            address_namespace: "session_token".into(),
            profile_id: "test-life".into(),
            phase: "observed".into(),
            status: "available".into(),
            window_start_ns: 10,
            window_end_ns: 300,
            quality: example_quality(),
            ..CoverageSource::example()
        };
        let timing = LifetimeTiming::new(&[c]).unwrap();
        let rep = Report {
            integrity_status: "verified".into(),
            commitment_status: "verified".into(),
            ..Report::default()
        };
        let (json, _) = render(&rep, None, Some(&timing), None, &[]).unwrap();
        assert!(json.contains(r#""paired_callback_gap":{"status":"retained-scope","samples":"0""#));
        assert!(
            json.contains(r#""gap_ns":{"min_ns":null,"max_ns":null,"p50_ns":null,"p95_ns":null}"#)
        );
        assert!(json.contains(r#""unpaired_boundary_distances_ns":{"source_start_to_restore_entry":{"samples":"0","min_ns":null,"max_ns":null},"share_return_to_source_end":{"samples":"0","min_ns":null,"max_ns":null}}"#));
        // Even a declared complete source is not a qualified cohort in
        // an open checkpoint or with unverified source binding.
        for (integrity, commitment, withheld) in [
            ("checkpoint_prefix", "verified", "open-prefix"),
            ("verified", "absent", "unverified-window"),
        ] {
            let rep = Report {
                integrity_status: integrity.into(),
                commitment_status: commitment.into(),
                ..Report::default()
            };
            let (json, _) = render(&rep, None, Some(&timing), None, &[]).unwrap();
            assert!(json.contains(&format!(
                r#""paired_callback_gap":{{"status":"{withheld}","samples":null,"gap_ns":null,"unpaired_boundary_distances_ns":null}}"#
            )));
        }
    }

    #[test]
    fn unavailable_source_does_not_report_invalid_records_as_measured_zero() {
        let source = CoverageSource {
            source_id: "tdx-conversions".to_string(),
            capability: CAP_HOST_INTERFACES.to_string(),
            phase: "observed".to_string(),
            status: "unavailable".to_string(),
            ..CoverageSource::example()
        };
        let timing = TdxTiming::new(&[source]).unwrap();
        let (json, incomplete) =
            render(&Report::default(), None, None, Some(&timing), &[]).unwrap();
        assert!(incomplete);
        assert!(json.contains(r#""coverage_status":"unavailable""#));
        assert!(json.contains(r#""invalid_records":null"#));
        assert!(json.contains(r#""withheld_records":null"#));
        assert!(json.contains(r#""groups":null"#));
    }

    #[test]
    fn open_prefix_keeps_positive_callback_evidence_without_terminal_claim() {
        let source = CoverageSource {
            source_id: "tdx-conversions".to_string(),
            capability: CAP_HOST_INTERFACES.to_string(),
            phase: "observed".to_string(),
            status: "available".to_string(),
            profile_id: "test-tdx".to_string(),
            window_start_ns: 100,
            window_end_ns: 2000,
            quality: example_quality(),
            ..CoverageSource::example()
        };
        let mut timing = TdxTiming::new(&[source]).unwrap();
        let mut event = Event {
            has_fact: true,
            source_profile_id: "test-tdx".to_string(),
            source_hook: "host:interfaces".to_string(),
            source_backend: "fentry_fexit".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            ..Event::default()
        };
        event.fact.source_id = "tdx-conversions".to_string();
        event.fact.epoch = 1;
        event.fact.operation_id = "inert-pair".to_string();
        event.fact.clock_domain = WINDOW_CLOCK_DOMAIN.to_string();
        event.fact.direction = "share".to_string();
        event.fact.native_result = Some(0);
        event.fact.kind = "conversion-request".to_string();
        event.fact.semantics = "request".to_string();
        event.fact.observed_start = 100;
        event.fact.observed_end = 200;
        event.ts_ns = 200;
        timing.observe(&event);
        event.fact.kind = "conversion-result".to_string();
        event.fact.semantics = "result".to_string();
        event.fact.observed_start = 300;
        event.fact.observed_end = 400;
        event.ts_ns = 400;
        timing.observe(&event);
        event.fact.kind = "conversion-request".to_string();
        event.fact.semantics = "request".to_string();
        event.fact.operation_id = "inert-suffix".to_string();
        event.fact.observed_start = 500;
        event.fact.observed_end = 600;
        event.ts_ns = 600;
        timing.observe(&event);
        let rep = Report {
            integrity_status: "checkpoint_prefix".to_string(),
            ..Report::default()
        };
        let (json, incomplete) = render(&rep, None, None, Some(&timing), &[]).unwrap();
        assert!(incomplete);
        assert!(json.contains(r#""pair_accounting":"open-prefix-not-terminal""#));
        assert!(json.contains(r#""coverage_status":"partial""#));
        assert!(json.contains(r#""complete_pairs":"1""#));
        assert!(json.contains(r#""missing_finish":"1""#));
        assert!(json.contains(r#""samples":"1""#));
        assert!(!json.contains("inert-pair"));
        assert!(!json.contains("inert-suffix"));
    }
}
