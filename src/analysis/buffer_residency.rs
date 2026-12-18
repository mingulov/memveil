// SPDX-License-Identifier: GPL-3.0-or-later
//! Retained DMA-BUF export/final-release cohorts. No holder or byte inference.

use std::collections::BTreeMap;

use crate::capture::buffer_ledger::{BF_FACT_BUFFER_TRANSITION, BF_SOURCE};
use crate::model::exposure::{ChannelQuality, DETAIL, ExposureFact, IDENTITY};
use crate::model::report::Report;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Residency {
    pub paired: usize,
    pub export_only: usize,
    pub release_only: usize,
    pub unresolved: usize,
    pub unqualified: usize,
    pub median_ns: Option<(u64, u64)>,
    pub longest_ns: Option<(u64, u64)>,
    pub peak_overlap: Option<usize>,
}

#[derive(Clone, Copy)]
struct Endpoint {
    start: u64,
    end: u64,
    epoch: u64,
    source_row: usize,
}

#[derive(Default)]
struct Lineage {
    export: Option<Endpoint>,
    release: Option<Endpoint>,
    ambiguous: bool,
    qualified_object: Option<bool>,
}

fn proved(quality: &ChannelQuality) -> bool {
    quality.status == "complete_for_scope" && quality.loss == Some(0)
}

fn qualified_endpoint(rep: &Report, fact: &ExposureFact) -> Option<Endpoint> {
    let span = fact.observed_end.checked_sub(fact.observed_start)?;
    if fact.semantics != "result"
        || fact.native_result != Some(0)
        || fact.clock_domain != "guest_monotonic_active"
        || fact.observed_uncertainty != span
        || !proved(&fact.quality[DETAIL])
        || !proved(&fact.quality[IDENTITY])
    {
        return None;
    }
    // A degraded row is still a competing claim to this window.
    // Establish a unique row before checking whether it admits identity.
    let mut covering = rep.exposure.sources.iter().enumerate().filter(|(_, row)| {
        row.source_id == BF_SOURCE
            && row.address_namespace == "session_token"
            && row.window_start_ns <= fact.observed_start
            && fact.observed_end < row.window_end_ns
    });
    let (source_row, row) = covering.next()?;
    if covering.next().is_some() || row.status != "available" || !proved(&row.quality[IDENTITY]) {
        return None;
    }
    Some(Endpoint {
        start: fact.observed_start,
        end: fact.observed_end,
        epoch: fact.epoch,
        source_row,
    })
}

type SweepPoint = ((usize, u64), u64, bool);

fn peak_witness(mut points: Vec<SweepPoint>) -> Option<usize> {
    // False (end) sorts before true (start) at a tie. A span is
    // half open; touching observations do not prove coexistence.
    points.sort_unstable();
    let mut active = 0usize;
    let mut peak = 0usize;
    let mut previous_scope = None;
    for (scope, _, starts) in points {
        if previous_scope != Some(scope) {
            debug_assert_eq!(active, 0);
            previous_scope = Some(scope);
        }
        if starts {
            active += 1;
            peak = peak.max(active);
        } else {
            // Generated only for a positive span whose start is earlier
            // in this same scope, even when other spans share an endpoint.
            active -= 1;
        }
    }
    (peak > 0).then_some(peak)
}

/// Analyze retained export/final-release evidence only. A positive span
/// covers the time after the last possible export observation and before
/// the earliest possible final release, within one coverage row and
/// epoch. Missing or conflicting endpoints never extend a span to a
/// capture edge. Measurements do not claim a population, byte occupancy,
/// user reference ownership, or a physical sharing interval.
pub(crate) fn summarize(rep: &Report) -> Option<Residency> {
    let mut summary = Residency::default();
    let mut lines: BTreeMap<(&str, u64), Lineage> = BTreeMap::new();
    for fact in &rep.exposure_facts {
        if fact.source_id != BF_SOURCE || fact.kind != BF_FACT_BUFFER_TRANSITION {
            continue;
        }
        let export = match fact.direction.as_str() {
            "born" => Some(true),
            "released" => Some(false),
            "unknown-origin" | "unknown-unlinked-release" => None,
            // Neither FD installation nor a get/put ends a lineage.
            _ => continue,
        };
        let Some(token) =
            fact.object_token.value.as_deref().filter(|token| {
                fact.object_token.present && !token.is_empty() && fact.generation != 0
            })
        else {
            summary.unqualified += 1;
            continue;
        };
        let line = lines.entry((token, fact.generation)).or_default();
        let Some((export, endpoint)) = export
            .and_then(|export| qualified_endpoint(rep, fact).map(|endpoint| (export, endpoint)))
        else {
            summary.unqualified += 1;
            line.ambiguous = true;
            continue;
        };
        let slot = if export {
            &mut line.export
        } else {
            &mut line.release
        };
        if slot.replace(endpoint).is_some() {
            line.ambiguous = true;
        }
    }
    if lines.is_empty() && summary.unqualified == 0 {
        return None;
    }
    for object in rep.exposure.objects.iter().filter(|object| {
        object.origin_source == BF_SOURCE
            && object.object_class == "buffer"
            && object.namespace == "session_token"
    }) {
        let Some(line) = lines.get_mut(&(object.object_token.as_str(), object.generation)) else {
            continue;
        };
        if line.qualified_object.is_some() {
            line.ambiguous = true;
        }
        let doubt = &object.uncertainty;
        line.qualified_object = Some(
            object.lifecycle_status == "released"
                && !doubt.alias_unknown
                && !doubt.reuse_unknown
                && !doubt.loss_unknown
                && !doubt.events_missed,
        );
    }

    let mut lows = Vec::new();
    let mut highs = Vec::new();
    let mut sweep = Vec::new();
    for line in lines.into_values() {
        if line.ambiguous {
            summary.unresolved += 1;
            continue;
        }
        match (line.export, line.release) {
            (Some(export), Some(release))
                if line.qualified_object == Some(true)
                    && export.epoch == release.epoch
                    && export.source_row == release.source_row
                    && export.end <= release.start =>
            {
                let low = release.start - export.end;
                lows.push(low);
                highs.push(release.end - export.start);
                if low > 0 {
                    let scope = (export.source_row, export.epoch);
                    sweep.push((scope, export.end, true));
                    sweep.push((scope, release.start, false));
                }
            }
            (Some(_), None) => summary.export_only += 1,
            (None, Some(_)) => summary.release_only += 1,
            _ => summary.unresolved += 1,
        }
    }
    summary.paired = lows.len();
    if let Some(rank) = summary.paired.checked_sub(1).map(|n| n / 2) {
        // Nearest-rank median bounds follow from monotonicity of order
        // statistics, even when the lower/upper orders differ.
        summary.longest_ns = lows.iter().max().copied().zip(highs.iter().max().copied());
        summary.median_ns = Some((
            *lows.select_nth_unstable(rank).1,
            *highs.select_nth_unstable(rank).1,
        ));
    }
    summary.peak_overlap = peak_witness(sweep);
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{CoverageSource, ExposureFact, ExposureObject, example_quality};
    use crate::model::session::SessionExposure;

    const SOURCE: &str = "heap-dmabuf-objects";

    fn source(from: u64, until: u64) -> CoverageSource {
        CoverageSource {
            source_id: SOURCE.to_string(),
            capability: "shared-buffers".to_string(),
            address_namespace: "session_token".to_string(),
            subject_id: "guest-kernel-allocator".to_string(),
            phase: "observed".to_string(),
            status: "available".to_string(),
            reason: "none".to_string(),
            window_start_ns: from,
            window_end_ns: until,
            quality: example_quality(),
            ..CoverageSource::example()
        }
    }

    fn generation(token: &str) -> ExposureObject {
        ExposureObject {
            object_token: token.to_string(),
            lifecycle_status: "released".to_string(),
            state: "released".to_string(),
            ..ExposureObject::example()
        }
    }

    fn event(token: &str, epoch: u64, role: &str, from: u64, until: u64) -> ExposureFact {
        let mut fact = ExposureFact::example("synthetic-observation", SOURCE, epoch);
        fact.kind = "buffer-transition".to_string();
        fact.direction = role.to_string();
        fact.semantics = "result".to_string();
        fact.object_token.value = Some(token.to_string());
        fact.observed_start = from;
        fact.observed_end = until;
        fact.observed_uncertainty = until - from;
        fact
    }

    fn report(facts: Vec<ExposureFact>, tokens: &[&str]) -> Report {
        Report {
            exposure_facts: facts,
            exposure: SessionExposure {
                sources: vec![source(100, 500)],
                objects: tokens.iter().copied().map(generation).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn pairs_bound_dwell_and_overlap_without_extending_censored_lines() {
        let mut facts = vec![
            event("long", 1, "born", 110, 120),
            event("long", 1, "released", 350, 365),
            event("short", 1, "born", 160, 169),
            event("short", 1, "released", 200, 215),
            event("third", 1, "born", 200, 205),
            event("third", 1, "released", 275, 280),
            event("open", 1, "born", 150, 153),
            event("open", 1, "importer-ref", 240, 240),
            event("pre-existing", 1, "released", 380, 390),
        ];
        facts.reverse(); // Ingest/emit ordering is not the lifetime axis.
        let rep = report(facts, &["long", "short", "third"]);
        assert_eq!(
            summarize(&rep),
            Some(Residency {
                paired: 3,
                export_only: 1,
                release_only: 1,
                median_ns: Some((70, 80)),
                longest_ns: Some((230, 255)),
                peak_overlap: Some(2),
                ..Residency::default()
            })
        );
    }

    #[test]
    fn duplicate_cross_epoch_or_uncertain_pairs_never_raise_the_peak() {
        let mut facts = vec![
            event("duplicate", 1, "born", 120, 130),
            event("duplicate", 1, "born", 135, 140),
            event("duplicate", 1, "released", 280, 290),
            event("epoch-reset", 1, "born", 120, 130),
            event("epoch-reset", 2, "released", 280, 290),
            event("no-order", 1, "born", 120, 185),
            event("no-order", 1, "released", 180, 190),
            event("bad-object", 1, "born", 120, 130),
            event("bad-object", 1, "released", 280, 290),
            event("ambiguous", 1, "born", 120, 130),
            event("ambiguous", 1, "released", 280, 290),
        ];
        facts[9].quality[crate::model::exposure::IDENTITY].loss = None;
        let mut rep = report(
            facts,
            &[
                "duplicate",
                "epoch-reset",
                "no-order",
                "bad-object",
                "ambiguous",
            ],
        );
        rep.exposure.objects[3].uncertainty.reuse_unknown = true;
        assert_eq!(
            summarize(&rep),
            Some(Residency {
                unresolved: 5,
                unqualified: 1,
                ..Residency::default()
            })
        );
    }

    #[test]
    fn overlap_requires_a_common_epoch_and_half_open_proved_time() {
        let rep = report(
            vec![
                event("a", 1, "born", 110, 120),
                event("a", 1, "released", 200, 206),
                event("b", 1, "born", 191, 200),
                event("b", 1, "released", 270, 280),
                event("c", 2, "born", 150, 160),
                event("c", 2, "released", 260, 265),
            ],
            &["a", "b", "c"],
        );
        let answer = summarize(&rep).expect("retained lifetimes");
        assert_eq!(answer.paired, 3);
        assert_eq!(answer.peak_overlap, Some(1));
    }

    #[test]
    fn native_unknown_endpoints_remain_unqualified_not_quiet() {
        let mut unlinked = event("no-token", 1, "unknown-unlinked-release", 180, 181);
        unlinked.object_token.value = None;
        let rep = report(
            vec![
                event("unclassified", 1, "unknown-origin", 123, 130),
                unlinked,
                event("unclassified", 1, "born", 140, 150),
                event("unclassified", 1, "released", 200, 201),
            ],
            &["unclassified"],
        );
        let answer = summarize(&rep).expect("typed unknown endpoints were retained");
        assert_eq!(answer.unqualified, 2);
        assert_eq!(answer.unresolved, 1);
        assert_eq!(answer.paired, 0);
    }

    #[test]
    fn peak_matches_independent_grouped_point_sample_oracle() {
        let mut random = 0x7cee_58b0_4534_0021u64;
        for _ in 0..128 {
            let mut rows = Vec::new();
            for index in 0..32 {
                random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
                let from = (random >> 27) % 40;
                let width = (random >> 39) % 8;
                if width > 0 {
                    rows.push(((index % 2, index as u64 % 3), from, from + width));
                }
            }
            let expected = rows
                .iter()
                .map(|(scope, time, _)| {
                    rows.iter()
                        .filter(|(other, from, until)| {
                            scope == other && from <= time && time < until
                        })
                        .count()
                })
                .max();
            let points = rows
                .iter()
                .flat_map(|&(scope, from, until)| [(scope, from, true), (scope, until, false)])
                .collect();
            assert_eq!(peak_witness(points), expected);
        }
    }

    #[test]
    fn full_retention_budget_separates_holders_from_churn() {
        use std::{hint::black_box, time::Instant};

        let mut facts = Vec::new();
        let mut objects = Vec::new();
        for index in 0..2048 {
            let name = format!("fixture-{index}");
            let (start, end) = if index < 32 {
                (100 + index, 80_000 + index)
            } else {
                let step = index - 32;
                let start = 1000 + (step / 32) * 200 + step % 32;
                (start, start + 64)
            };
            facts.push(event(&name, 1, "born", start, start));
            facts.push(event(&name, 1, "released", end, end));
            objects.push(generation(&name));
        }
        let rep = Report {
            exposure_facts: facts,
            exposure: SessionExposure {
                sources: vec![source(1, 100_000)],
                objects,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut times = Vec::new();
        for _ in 0..5 {
            let start = Instant::now();
            let answer = black_box(summarize(black_box(&rep))).unwrap();
            times.push(start.elapsed().as_micros());
            assert_eq!(answer.paired, 2048);
            assert_eq!(answer.median_ns, Some((64, 64)));
            assert_eq!(answer.longest_ns, Some((79_900, 79_900)));
            assert_eq!(answer.peak_overlap, Some(64));
        }
        times.sort_unstable();
        eprintln!(
            "4096 retained facts, 2048 paired lifetimes, peak 64, in-memory reducer median {} us",
            times[2]
        );
    }

    #[test]
    fn conflicting_source_windows_do_not_admit_a_pair() {
        let mut rep = report(
            vec![
                event("a", 1, "born", 121, 125),
                event("a", 1, "released", 280, 290),
            ],
            &["a"],
        );
        let mut overlapping = source(114, 300);
        overlapping.status = "partial".to_string();
        rep.exposure.sources.push(overlapping);
        let answer = summarize(&rep).expect("typed facts were present");
        assert_eq!(answer.paired, 0);
        assert_eq!(answer.unresolved, 1);
        assert_eq!(answer.unqualified, 2);
    }
}
