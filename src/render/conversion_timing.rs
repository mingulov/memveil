// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in JSON for original callback intervals, leaving normal reports intact.

use crate::analysis::distribution::Distribution;
use crate::analysis::lifetime_timing::{
    BoundaryDistances, GROUP_LABELS as LIFETIME_LABELS, LifetimeTiming,
};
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

fn duration_group(out: &mut String, direction: &str, outcome: &str, dist: &Distribution) {
    let _ = write!(
        out,
        "{{\"direction\":{},\"native_outcome\":{},",
        q(direction),
        q(outcome),
    );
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
        duration_group(out, dir, outcome, dist);
    }
    out.push(']');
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

/// Durations of the wrapper callbacks that object lifetimes retained.
pub(crate) fn render(
    rep: &Report,
    timing: &LifetimeTiming,
    objects: &[ExposureObject],
) -> (String, bool) {
    let open_prefix = rep.integrity_status == "checkpoint_prefix";
    let mut out = format!(
        concat!(
            "{{\"schema_version\":\"0.1.0\",\"kind\":\"conversion-timing\",",
            "\"engine_version\":{},\"synthetic\":{},\"experimental\":true,",
            "\"scope\":\"retained-conversion-wrapper-callbacks\",",
            "\"quantiles\":\"nearest-rank-inclusive-bounds\",",
            "\"integrity\":{},\"commitment\":{},\"verified_events\":\"{}\",",
            "\"pair_accounting\":{},",
            "\"object_lifetimes\":"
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
    let qualified_window =
        rep.integrity_status == "verified" && rep.commitment_status == "verified";
    lifetime_view(&mut out, timing, open_prefix, qualified_window, objects);
    out.push_str("}\n");
    (out, open_prefix || timing.incomplete())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{CoverageSource, example_quality};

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
        let (json, _) = render(&rep, &timing, &[]);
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
            let (json, _) = render(&rep, &timing, &[]);
            assert!(json.contains(&format!(
                r#""paired_callback_gap":{{"status":"{withheld}","samples":null,"gap_ns":null,"unpaired_boundary_distances_ns":null}}"#
            )));
        }
    }
}
