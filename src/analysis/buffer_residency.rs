// SPDX-License-Identifier: GPL-3.0-or-later
//! Retained DMA-BUF lifetime and reference cohorts. No holder or byte inference.

use std::collections::BTreeMap;

use crate::capture::buffer_ledger::{
    BF_CALLER_UNOBSERVED, BF_FACT_BUFFER_TRANSITION, BF_FACT_EDGE_TRANSITION,
    BF_FACT_SCAN_AGREEMENT, BF_REF_GET, BF_REF_LEGACY, BF_REF_PUT, BF_SOURCE,
};
use crate::capture::buffers::{BUFFERS_CAPABILITY, BUFFERS_PHASE, BUFFERS_SUBJECT_ID};
use crate::model::exposure::{BASELINE, ChannelQuality, DETAIL, ExposureFact, IDENTITY};
use crate::model::report::Report;
use crate::model::workload::WorkloadBoundary;
use crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE;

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
    pub clipped: Option<TurnoverClip>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TurnoverClip {
    Candidates(usize),
    Unclassified,
}

/// Only an explicitly unrelated, decoded record can be omitted from
/// this accounting. An unclassified row or producer label may conceal
/// an endpoint or a competing assertion, even if it is not qualified
/// to produce timing itself.
pub(crate) fn withheld_fact_may_affect_turnover(fact: Option<&ExposureFact>) -> bool {
    let Some(fact) = fact else { return true };
    if fact.source_id.is_empty() || fact.kind.is_empty() {
        return true;
    }
    if fact.source_id != BF_SOURCE {
        return false;
    }
    match fact.kind.as_str() {
        BF_FACT_EDGE_TRANSITION | BF_FACT_SCAN_AGREEMENT => false,
        BF_FACT_BUFFER_TRANSITION => !matches!(
            fact.direction.as_str(),
            "alloc-confirmed"
                | "live-observation"
                | "unknown-unjoined-fd"
                | "use-observed"
                | "use-unknown"
                | "unknown-unlinked-use"
                | "unknown-unlinked-put"
                | BF_REF_GET
                | BF_REF_PUT
                | BF_REF_LEGACY
        ),
        _ => true,
    }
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

fn qualified_endpoint(rep: &Report, index: usize, fact: &ExposureFact) -> Option<Endpoint> {
    let span = fact.observed_end.checked_sub(fact.observed_start)?;
    if !rep
        .native_buffer_transition_witnesses
        .get(index)
        .copied()
        .unwrap_or(false)
        || fact.semantics != "result"
        || fact.native_result != Some(0)
        || fact.caller_class != BF_CALLER_UNOBSERVED
        || fact.peer_class != "none-observed"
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
    if covering.next().is_some()
        || row.capability != BUFFERS_CAPABILITY
        || row.subject_id != BUFFERS_SUBJECT_ID
        || row.phase != BUFFERS_PHASE
        || row.status != "available"
        || !proved(&row.quality[IDENTITY])
    {
        return None;
    }
    Some(Endpoint {
        start: fact.observed_start,
        end: fact.observed_end,
        epoch: fact.epoch,
        source_row,
    })
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ReferenceActivity {
    pub qualified: usize,
    pub unqualified: usize,
    pub generations: usize,
    pub max_per_generation: Option<usize>,
    pub generations_with_both_roles: usize,
    pub iterator_excluded: bool,
}

struct ReferenceLine {
    scope: (usize, u64),
    count: usize,
    seen_get: bool,
    seen_put: bool,
    scope_conflict: bool,
    qualified_object: Option<bool>,
}

/// Count successful typed reference rows only in established native
/// scopes, without reconstructing the reference balance or holder set.
/// The identity index grows with retained reference rows, not objects.
pub(crate) fn reference_activity(rep: &Report) -> Option<ReferenceActivity> {
    let candidate = |fact: &ExposureFact| {
        fact.source_id == BF_SOURCE
            && fact.kind == BF_FACT_BUFFER_TRANSITION
            && fact.semantics == "result"
            && fact.native_result == Some(0)
            && matches!(fact.direction.as_str(), BF_REF_GET | BF_REF_PUT)
    };
    if !rep.exposure_facts.iter().any(candidate) {
        return None;
    }
    let mut unique_evidence = BTreeMap::new();
    for fact in rep
        .exposure_facts
        .iter()
        .filter(|fact| fact.source_id == BF_SOURCE)
    {
        unique_evidence
            .entry(fact.evidence_id.as_str())
            .and_modify(|unique| *unique = false)
            .or_insert(true);
    }
    let mut result = ReferenceActivity::default();
    let mut lines = BTreeMap::new();
    for (index, fact) in rep
        .exposure_facts
        .iter()
        .enumerate()
        .filter(|(_, fact)| candidate(fact))
    {
        if unique_evidence.get(fact.evidence_id.as_str()) != Some(&true) {
            result.unqualified += 1;
            continue;
        }
        let token =
            fact.object_token.value.as_deref().filter(|token| {
                fact.object_token.present && !token.is_empty() && fact.generation != 0
            });
        let Some((token, endpoint)) = token.zip(qualified_endpoint(rep, index, fact)) else {
            result.unqualified += 1;
            continue;
        };
        let scope = (endpoint.source_row, endpoint.epoch);
        let line = lines
            .entry((token, fact.generation))
            .or_insert(ReferenceLine {
                scope,
                count: 0,
                seen_get: false,
                seen_put: false,
                scope_conflict: false,
                qualified_object: None,
            });
        line.count += 1;
        line.seen_get |= fact.direction == BF_REF_GET;
        line.seen_put |= fact.direction == BF_REF_PUT;
        line.scope_conflict |= line.scope != scope;
    }
    for object in
        rep.exposure.objects.iter().filter(|object| {
            object.origin_source == BF_SOURCE && object.namespace == "session_token"
        })
    {
        if let Some(line) = lines.get_mut(&(object.object_token.as_str(), object.generation)) {
            let doubt = &object.uncertainty;
            line.qualified_object = Some(
                line.qualified_object.is_none()
                    && object.object_class == "buffer"
                    && !matches!(object.lifecycle_status.as_str(), "unknown" | "quarantined")
                    && !doubt.alias_unknown
                    && !doubt.reuse_unknown
                    && !doubt.loss_unknown
                    && !doubt.events_missed,
            );
        }
    }

    let mut only_events_scopes = true;
    for line in lines.into_values() {
        if line.scope_conflict || line.qualified_object != Some(true) {
            result.unqualified += line.count;
            continue;
        }
        result.qualified += line.count;
        result.generations += 1;
        result.generations_with_both_roles += usize::from(line.seen_get && line.seen_put);
        result.max_per_generation = result.max_per_generation.max(Some(line.count));
        let row = &rep.exposure.sources[line.scope.0];
        only_events_scopes &= row.profile_id == BUFFERS_EVENTS_ONLY_PROFILE
            && row.quality[BASELINE].status == "unavailable"
            && row.quality[BASELINE].loss.is_none();
    }
    let mut scope = rep
        .env
        .evidence
        .iter()
        .filter(|item| item.source == "heap-dmabuf-objects.observation_scope");
    result.iterator_excluded = result.qualified > 0
        && only_events_scopes
        && scope.next().is_some_and(|item| {
            item.item_type == "provenance"
                && item.interpretation == "events-only; baseline enumeration not requested"
        })
        && scope.next().is_none();
    Some(result)
}

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ImporterGap {
    pub paired: usize,
    pub unresolved: usize,
    pub unqualified: usize,
    pub clipped: bool,
    pub anonymous_observation: bool,
    pub median_ns: Option<(u64, u64)>,
}

struct ImporterLine {
    generation: u64,
    steps: [Option<Endpoint>; 4],
    ambiguous: bool,
}

/// Time between the two callbacks of a uniquely ordered retained
/// attachment cycle. This does not measure continuous mapping state,
/// DMA access, importer ownership, or a full population. Repeated
/// episodes are left unresolved rather than paired by arrival order.
pub(crate) fn importer_gap(rep: &Report) -> Option<ImporterGap> {
    let candidates = || {
        rep.exposure_facts
            .iter()
            .enumerate()
            .filter(|(_, fact)| fact.source_id == BF_SOURCE && fact.kind == BF_FACT_EDGE_TRANSITION)
    };
    candidates().next()?;
    let mut result = ImporterGap::default();
    if rep.exposure_facts_withheld != 0 {
        result.clipped = true;
        return Some(result);
    }
    let mut unique_evidence = BTreeMap::new();
    for fact in rep
        .exposure_facts
        .iter()
        .filter(|fact| fact.source_id == BF_SOURCE)
    {
        unique_evidence
            .entry(fact.evidence_id.as_str())
            .and_modify(|unique| *unique = false)
            .or_insert(true);
    }
    let mut edges = BTreeMap::new();
    for (index, fact) in candidates() {
        let token = fact
            .object_token
            .value
            .as_deref()
            .filter(|token| fact.object_token.present && !token.is_empty());
        let Some(token) = token else {
            result.unqualified += 1;
            result.anonymous_observation = true;
            continue;
        };
        let line = edges.entry(token).or_insert(ImporterLine {
            generation: fact.generation,
            steps: [None; 4],
            ambiguous: false,
        });
        let step = match fact.direction.as_str() {
            "edge-attached" | "edge-attached-dynamic" => Some(0),
            "edge-mapped" => Some(1),
            "edge-unmapped" => Some(2),
            "edge-detached" => Some(3),
            _ => None,
        };
        let link = step.zip(qualified_endpoint(rep, index, fact)).filter(|_| {
            fact.generation != 0
                && fact.generation == line.generation
                && unique_evidence.get(fact.evidence_id.as_str()) == Some(&true)
        });
        let Some((step, endpoint)) = link else {
            line.ambiguous = true;
            result.unqualified += 1;
            continue;
        };
        if line.steps[step].replace(endpoint).is_some() {
            line.ambiguous = true;
        }
    }
    if result.anonymous_observation {
        result.unresolved = edges.len();
        return Some(result);
    }
    let mut lows = Vec::new();
    let mut highs = Vec::new();
    for line in edges.into_values() {
        match line.steps {
            [Some(attach), Some(map), Some(unmap), Some(detach)]
                if !line.ambiguous
                    && [map, unmap, detach].iter().all(|edge| {
                        edge.source_row == attach.source_row && edge.epoch == attach.epoch
                    })
                    && attach.end < map.start
                    && map.end < unmap.start
                    && unmap.end < detach.start =>
            {
                lows.push(unmap.start - map.end);
                highs.push(unmap.end - map.start);
            }
            _ => result.unresolved += 1,
        }
    }
    result.paired = lows.len();
    if let Some(rank) = result.paired.checked_sub(1).map(|n| n / 2) {
        result.median_ns = Some((
            *lows.select_nth_unstable(rank).1,
            *highs.select_nth_unstable(rank).1,
        ));
    }
    Some(result)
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
    summarize_with(rep, |_, _| {})
}

/// Positive observations only. A missing final release is not a persistence
/// witness. The two maxima may be supplied by different retained pairs.
#[derive(Default)]
pub(crate) struct Handoff {
    pub pairs: u64,
    pub longest_lower_ns: u64,
    pub longest_upper_ns: u64,
}

/// The caller verifies the marked capture and its committed source window.
pub(crate) fn handoff(rep: &Report, window: &WorkloadBoundary) -> Result<Handoff, &'static str> {
    let completion = window
        .receipt
        .filter(|_| {
            window
                .validate(rep.window_start_ns, rep.window_end_ns)
                .is_ok()
        })
        .ok_or("workload-boundary-not-proved")?;
    let mut out = Handoff::default();
    let history = summarize_with(rep, |export, release| {
        if export.start >= window.readiness_ns
            && export.end < completion.completion_earliest_ns
            && release.start > completion.completion_latest_ns
            && release.end < window.active_end_ns
        {
            out.pairs += 1;
            out.longest_lower_ns = out
                .longest_lower_ns
                .max(release.start - completion.completion_latest_ns);
            out.longest_upper_ns = out
                .longest_upper_ns
                .max(release.end - completion.completion_earliest_ns);
        }
    })
    .ok_or("no-retained-buffer-endpoints")?;
    if history.clipped.is_some() {
        Err("buffer-endpoints-clipped")
    } else if out.pairs > 0 {
        Ok(out)
    } else if !window.follow_up_complete() {
        Err("insufficient-follow-up-without-qualified-pair")
    } else {
        Err("no-qualified-pair-spanning-completion")
    }
}

// Call only after every retained claim and object has been checked for
// competing endpoints. Never join a convenient prefix of the stream.
fn summarize_with(rep: &Report, mut observe: impl FnMut(Endpoint, Endpoint)) -> Option<Residency> {
    let mut summary = Residency::default();
    if rep.exposure_facts_withheld != 0 {
        summary.clipped = match rep.turnover_candidates_withheld {
            Some(0) => None,
            Some(count) if count <= rep.exposure_facts_withheld => {
                Some(TurnoverClip::Candidates(count))
            }
            _ => Some(TurnoverClip::Unclassified),
        };
        if summary.clipped.is_some() {
            // Do not announce DMA-BUF data for a capture carrying no
            // such source or retained observations at all.
            return (rep
                .exposure
                .sources
                .iter()
                .any(|row| row.source_id == BF_SOURCE)
                || rep
                    .exposure_facts
                    .iter()
                    .any(|fact| fact.source_id == BF_SOURCE))
            .then_some(summary);
        }
    }
    let mut lines: BTreeMap<(&str, u64), Lineage> = BTreeMap::new();
    for (index, fact) in rep.exposure_facts.iter().enumerate() {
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
        let Some((export, endpoint)) = export.and_then(|export| {
            qualified_endpoint(rep, index, fact).map(|endpoint| (export, endpoint))
        }) else {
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
                observe(export, release);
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
        fact.caller_class = BF_CALLER_UNOBSERVED.into();
        fact.object_token.value = Some(token.to_string());
        fact.observed_start = from;
        fact.observed_end = until;
        fact.observed_uncertainty = until - from;
        fact
    }

    fn report(facts: Vec<ExposureFact>, tokens: &[&str]) -> Report {
        Report {
            native_buffer_transition_witnesses: vec![true; facts.len()],
            exposure_facts: facts,
            exposure: SessionExposure {
                sources: vec![source(100, 500)],
                objects: tokens.iter().copied().map(generation).collect(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn reference(token: &str, epoch: u64, role: &str, from: u64, until: u64) -> ExposureFact {
        ExposureFact {
            evidence_id: format!("fixture-{from}"),
            ..event(token, epoch, role, from, until)
        }
    }

    #[test]
    fn handoff_requires_an_ordered_final_release_after_the_whole_completion_interval() {
        use crate::analysis::first_run::project;
        use crate::model::{
            session::Session,
            workload::{WorkloadBoundary, WorkloadReceipt},
        };
        for case in [
            "ordered",
            "short-positive",
            "missing-release",
            "reuse",
            "epoch",
            "clipped",
            "export-tie",
            "release-tie",
            "pre-ready",
            "drain",
            "unverified",
            "ambiguous",
            "lost-identity",
            "legacy",
            "multiple",
        ] {
            let mut rep = report(
                vec![
                    event("a", 1, "born", 120, 130),
                    reference("a", 1, BF_REF_GET, 140, 140),
                    reference("a", 1, BF_REF_GET, 150, 150),
                    // The first holder drops its reference before completion.
                    reference("a", 1, BF_REF_PUT, 170, 170),
                    event("a", 1, "released", 310, 340),
                ],
                &["a"],
            );
            rep.window_start_ns = 100;
            rep.window_end_ns = 500;
            rep.has_exposure = true;
            rep.synthetic = true;
            rep.integrity_status = "verified".into();
            rep.commitment_status = "verified".into();
            let mut w = WorkloadBoundary {
                readiness_ns: 110,
                active_end_ns: 400,
                requested_follow_up_ns: 100,
                rejected: false,
                receipt: Some(WorkloadReceipt {
                    completion_earliest_ns: 200,
                    completion_latest_ns: 220,
                    received_ns: 220,
                }),
            };
            match case {
                "ordered" | "legacy" => {}
                "short-positive" => w.requested_follow_up_ns = 300,
                "missing-release" => {
                    rep.exposure_facts.pop();
                }
                "reuse" => rep.exposure_facts[4].generation += 1,
                "epoch" => rep.exposure_facts[4].epoch += 1,
                "clipped" => {
                    rep.exposure_facts_withheld = 1;
                    rep.turnover_candidates_withheld = Some(1);
                }
                "export-tie" => rep.exposure_facts[0] = event("a", 1, "born", 120, 200),
                "release-tie" => rep.exposure_facts[4] = event("a", 1, "released", 220, 340),
                "pre-ready" => w.readiness_ns = 125,
                "drain" => w.active_end_ns = 330,
                "unverified" => rep.commitment_status = "absent".into(),
                "ambiguous" => rep.exposure.sources.push(source(100, 500)),
                "lost-identity" => rep.exposure.objects[0].uncertainty.loss_unknown = true,
                "multiple" => {
                    rep.exposure.objects.push(generation("b"));
                    rep.exposure_facts.push(event("b", 1, "born", 150, 160));
                    rep.exposure_facts.push(event("b", 1, "released", 300, 360));
                    rep.native_buffer_transition_witnesses.extend([true, true]);
                }
                _ => unreachable!(),
            }
            let mut s = Session {
                synthetic: true,
                finalized: true,
                has_integrity: true,
                has_commitment: true,
                has_exposure: true,
                exposure: rep.exposure.clone(),
                workload_boundary: Some(w),
                window_start_ns: 100,
                window_end_ns: 500,
                ..Default::default()
            };
            s.commitment.version = if case == "legacy" { "3" } else { "4" }.into();
            let rows = project(&rep, &s);
            let row = rows
                .iter()
                .find(|r| r.question == "dma-buf-handoff")
                .unwrap();
            if matches!(case, "ordered" | "short-positive" | "multiple") {
                assert_eq!(row.outcome, "observed", "{case}");
                let (pairs, upper) = if case == "multiple" {
                    (2, 160)
                } else {
                    (1, 140)
                };
                assert_eq!(
                    row.observations,
                    [
                        ("pairs-spanning-completion", pairs),
                        ("longest-release-delay-lower-ns", 90),
                        ("longest-release-delay-upper-ns", upper)
                    ],
                    "{case}"
                );
            } else {
                assert_eq!(row.outcome, "unknown", "{case}");
                assert!(row.observations.is_empty(), "{case}");
            }
        }
    }

    #[test]
    fn turnover_unclassified_truncation_does_not_certify_an_ordered_pair() {
        let mut rep = report(
            vec![
                event("a", 1, "born", 120, 125),
                event("a", 1, "released", 140, 145),
            ],
            &["a"],
        );
        assert_eq!(summarize(&rep).unwrap().median_ns, Some((15, 25)));
        rep.exposure_facts_withheld = 1;
        let withheld = summarize(&rep).unwrap();
        assert_eq!(
            (withheld.paired, withheld.median_ns, withheld.peak_overlap),
            (0, None, None)
        );
        assert_eq!(withheld.clipped, Some(TurnoverClip::Unclassified));
        rep.turnover_candidates_withheld = Some(0);
        assert_eq!(summarize(&rep).unwrap().median_ns, Some((15, 25)));
        rep.turnover_candidates_withheld = Some(1);
        assert_eq!(
            summarize(&rep).unwrap().clipped,
            Some(TurnoverClip::Candidates(1))
        );
        rep.turnover_candidates_withheld = Some(2);
        assert_eq!(
            summarize(&rep).unwrap().clipped,
            Some(TurnoverClip::Unclassified)
        );
    }

    #[test]
    fn turnover_clipped_fact_classifier_keeps_unknown_as_possible_endpoint() {
        let mut fact = event("a", 1, "born", 110, 115);
        for (role, may_affect) in [
            ("born", true),
            ("released", true),
            ("unknown-unlinked-release", true),
            ("unknown-origin", true),
            ("unknown", true),
            ("future-role", true),
            ("use-observed", false),
            (BF_REF_LEGACY, false),
        ] {
            fact.direction = role.into();
            assert_eq!(
                withheld_fact_may_affect_turnover(Some(&fact)),
                may_affect,
                "{role}"
            );
        }
        fact.kind = BF_FACT_EDGE_TRANSITION.into();
        assert!(!withheld_fact_may_affect_turnover(Some(&fact)));
        fact.kind = "future-buffer-kind".into();
        assert!(withheld_fact_may_affect_turnover(Some(&fact)));
        fact.source_id = "dma-virtio-paths".into();
        assert!(!withheld_fact_may_affect_turnover(Some(&fact)));
        fact.source_id.clear();
        assert!(withheld_fact_may_affect_turnover(Some(&fact)));
        assert!(withheld_fact_may_affect_turnover(None));
    }

    #[test]
    fn importer_gap_requires_one_ordered_native_attachment_cycle() {
        let chain = |token, epoch, from| {
            [
                "edge-attached",
                "edge-mapped",
                "edge-unmapped",
                "edge-detached",
            ]
            .into_iter()
            .enumerate()
            .map(move |(step, role)| {
                let start = from + step as u64 * 20;
                ExposureFact {
                    kind: "buffer-edge-transition".into(),
                    evidence_id: format!("fixture-edge-{start}"),
                    ..event(token, epoch, role, start, start + 5)
                }
            })
        };
        let facts: Vec<_> = chain("a", 1, 120).chain(chain("b", 1, 250)).collect();
        let rep = report(facts, &[]);
        let got = importer_gap(&rep).unwrap();
        assert_eq!(
            (got.paired, got.unresolved, got.unqualified, got.median_ns),
            (2, 0, 0, Some((15, 25)))
        );
        for (case, expected) in [
            ("overlap", 1),
            ("cross-epoch", 1),
            ("duplicate-step", 1),
            ("missing-detach", 1),
            ("wrong-envelope", 1),
            ("cross-generation", 1),
            ("duplicate-evidence", 0),
            ("unattributed", 0),
            ("clipped", 0),
            ("duplicate-scope", 0),
        ] {
            let mut changed = rep.clone();
            match case {
                "overlap" => {
                    changed.exposure_facts[2].observed_start =
                        changed.exposure_facts[1].observed_end;
                    changed.exposure_facts[2].observed_uncertainty = changed.exposure_facts[2]
                        .observed_end
                        - changed.exposure_facts[2].observed_start;
                }
                "cross-epoch" => changed.exposure_facts[2].epoch = 2,
                "duplicate-step" => {
                    let mut duplicate = changed.exposure_facts[1].clone();
                    duplicate.evidence_id = "repeat-map".into();
                    changed.exposure_facts.push(duplicate);
                    changed.native_buffer_transition_witnesses.push(true);
                }
                "missing-detach" => {
                    changed.exposure_facts.remove(3);
                    changed.native_buffer_transition_witnesses.remove(3);
                }
                "wrong-envelope" => changed.native_buffer_transition_witnesses[1] = false,
                "cross-generation" => changed.exposure_facts[1].generation += 1,
                "duplicate-evidence" => {
                    changed.exposure_facts[1].evidence_id =
                        changed.exposure_facts[5].evidence_id.clone()
                }
                "unattributed" => {
                    changed.exposure_facts[1].object_token.present = false;
                    changed.exposure_facts[1].object_token.value = None;
                }
                "clipped" => changed.exposure_facts_withheld = 1,
                "duplicate-scope" => changed.exposure.sources.push(source(100, 500)),
                _ => unreachable!(),
            }
            let got = importer_gap(&changed).unwrap();
            assert_eq!(got.paired, expected, "{case}");
            assert_eq!(got.median_ns, (expected != 0).then_some((15, 25)), "{case}");
        }
        assert_eq!(importer_gap(&report(Vec::new(), &[])), None);
    }

    #[test]
    fn native_importer_gap_from_the_unchanged_sealed_example() {
        use crate::analysis::engine::Analyzer;
        use crate::capture::reader::{default_limits, read_capture};

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/ordinary-buffers-synthetic");
        let mut capture = read_capture(root.to_str().unwrap(), false, default_limits()).unwrap();
        let mut events = Vec::new();
        while capture.has_more().unwrap() {
            events.push(capture.next_event().unwrap());
        }
        assert!(capture.integrity_verified && capture.commitment_verified);
        let end = capture.session.window_end_ns;
        let mut good = Analyzer::new(capture.session.clone());
        let mut different_profile = Analyzer::new(capture.session.clone());
        for mut row in events {
            good.consume(&row).unwrap();
            if row.has_fact && row.fact.direction == "edge-unmapped" {
                row.source_profile_id = "unrelated-fixture".into();
            }
            different_profile.consume(&row).unwrap();
        }
        let good = importer_gap(&good.finish(end, false).unwrap()).unwrap();
        assert_eq!(
            (good.paired, good.median_ns),
            (1, Some((240_000_000, 260_000_000)))
        );
        let withheld = importer_gap(&different_profile.finish(end, false).unwrap()).unwrap();
        assert_eq!(
            (
                withheld.paired,
                withheld.unresolved,
                withheld.unqualified,
                withheld.median_ns
            ),
            (0, 1, 1, None)
        );
    }

    #[test]
    fn buffer_reference_activity_distinguishes_role_cooccurrence_with_equal_totals() {
        let summarize = |first_tail, second_head| {
            let rep = report(
                vec![
                    reference("a", 1, BF_REF_GET, 110, 110),
                    reference("a", 1, first_tail, 120, 120),
                    reference("b", 1, second_head, 130, 130),
                    reference("b", 1, BF_REF_PUT, 140, 140),
                ],
                &["a", "b"],
            );
            reference_activity(&rep).unwrap()
        };
        let mixed = summarize(BF_REF_PUT, BF_REF_GET);
        let separated = summarize(BF_REF_GET, BF_REF_PUT);
        for summary in [&mixed, &separated] {
            assert_eq!(
                (
                    summary.qualified,
                    summary.generations,
                    summary.max_per_generation
                ),
                (4, 2, Some(2))
            );
        }
        assert_eq!(mixed.generations_with_both_roles, 2);
        assert_eq!(separated.generations_with_both_roles, 0);
    }

    #[test]
    fn buffer_reference_activity_qualifies_and_groups_only_retained_rows() {
        let mut rep = report(
            vec![
                reference("a", 1, "ref-get-observed", 110, 115),
                reference("a", 1, "ref-put-observed", 120, 122),
                reference("a", 1, "ref-put-observed", 130, 133),
                reference("b", 1, "ref-get-observed", 131, 135),
                reference("b", 1, "ref-put-observed", 140, 140),
                reference("b", 1, "importer-ref", 141, 141),
                reference("b", 1, "unknown-unlinked-put", 145, 145),
                reference("c", 1, "ref-put-observed", 150, 150),
            ],
            &["a", "b"],
        );
        rep.native_buffer_transition_witnesses[4] = false;
        let got = reference_activity(&rep).unwrap();
        assert_eq!(
            (
                got.qualified,
                got.unqualified,
                got.generations,
                got.max_per_generation
            ),
            (4, 2, 2, Some(3))
        );
        assert!(!got.iterator_excluded);
        assert_eq!(got.generations_with_both_roles, 1);
        let evidence = rep.exposure_facts[2].evidence_id.clone();
        rep.exposure_facts[2].evidence_id = rep.exposure_facts[0].evidence_id.clone();
        let duplicated = reference_activity(&rep).unwrap();
        assert_eq!(
            (
                duplicated.qualified,
                duplicated.unqualified,
                duplicated.max_per_generation
            ),
            (2, 4, Some(1))
        );
        assert_eq!(duplicated.generations_with_both_roles, 0);
        rep.exposure_facts[2].evidence_id = evidence;

        rep.exposure.objects.push(generation("a"));
        let ambiguous = reference_activity(&rep).unwrap();
        assert_eq!(
            (
                ambiguous.qualified,
                ambiguous.unqualified,
                ambiguous.generations,
                ambiguous.max_per_generation
            ),
            (1, 5, 1, Some(1))
        );
        assert_eq!(ambiguous.generations_with_both_roles, 0);
        rep.exposure.sources.push(source(100, 500));
        let duplicate = reference_activity(&rep).unwrap();
        assert_eq!(
            (
                duplicate.qualified,
                duplicate.unqualified,
                duplicate.max_per_generation
            ),
            (0, 6, None)
        );
        rep.exposure.sources.pop();
        rep.exposure.sources[0].subject_id = "guest-driver-dma".into();
        assert_eq!(reference_activity(&rep).unwrap(), duplicate);
        rep.exposure.sources.clear();
        assert_eq!(reference_activity(&rep).unwrap(), duplicate);
    }

    #[test]
    fn buffer_reference_activity_rejects_reuse_across_scopes_and_lost_identity() {
        let mut rep = report(
            vec![
                reference("a", 1, "ref-get-observed", 110, 115),
                reference("a", 2, "ref-put-observed", 520, 525),
                reference("b", 2, "ref-get-observed", 514, 519),
            ],
            &["a", "b"],
        );
        rep.exposure.sources.push(source(500, 600));
        let got = reference_activity(&rep).unwrap();
        assert_eq!(
            (got.qualified, got.unqualified, got.max_per_generation),
            (1, 2, Some(1))
        );
        rep.exposure.objects[1].uncertainty.reuse_unknown = true;
        let got = reference_activity(&rep).unwrap();
        assert_eq!(
            (got.qualified, got.unqualified, got.max_per_generation),
            (0, 3, None)
        );
        rep.exposure_facts.clear();
        assert_eq!(reference_activity(&rep), None);
    }

    #[test]
    fn native_turnover_requires_observed_direct_envelope_and_allocator_role() {
        use crate::analysis::engine::Analyzer;
        use crate::capture::reader::{default_limits, read_capture};
        use crate::model::{encode::encode_event_line, event::parse_event};

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("examples/ordinary-buffers-synthetic");
        let mut capture = read_capture(root.to_str().unwrap(), false, default_limits()).unwrap();
        let mut events = Vec::new();
        while capture.has_more().unwrap() {
            events.push(capture.next_event().unwrap());
        }
        assert!(capture.integrity_verified && capture.commitment_verified);
        let release = events
            .iter()
            .position(|ev| ev.has_fact && ev.fact.direction == "released")
            .unwrap();

        // These are in-memory controls, never rewritten/resealed captures.
        // Each alternate envelope still passes the actual model parser.
        for change in [
            "none",
            "derived",
            "estimated",
            "unpaired",
            "hook",
            "profile",
            "backend",
            "subject",
            "phase",
            "caller",
        ] {
            let mut session = capture.session.clone();
            let mut rows = events.clone();
            let ev = &mut rows[release];
            match change {
                "none" => {}
                "derived" | "estimated" => ev.source_measurement = change.into(),
                "unpaired" => ev.source_correlation = change.into(),
                "hook" => ev.source_hook = "buffers:inventory".into(),
                "profile" => ev.source_profile_id = "other-profile".into(),
                "backend" => ev.source_backend = "debugfs".into(),
                "subject" => session.exposure.sources[0].subject_id = "guest-driver-dma".into(),
                "phase" => session.exposure.sources[0].phase = "pre_attach".into(),
                "caller" => ev.fact.caller_class = "allocator".into(),
                _ => unreachable!(),
            }
            session.exposure.sources[0].validate().unwrap();
            let line = encode_event_line(ev).unwrap();
            *ev = parse_event(&line).unwrap();
            let end = session.window_end_ns;
            let mut analysis = Analyzer::new(session);
            for row in &rows {
                analysis.consume(row).unwrap();
            }
            let report = analysis.finish(end, false).unwrap();
            // The input fact stays available to generic reports even if
            // this narrow analysis declines to pair it.
            assert_eq!(
                report.exposure_facts.len(),
                rows.iter().filter(|row| row.has_fact).count()
            );
            assert!(
                report
                    .exposure_facts
                    .iter()
                    .any(|f| f.direction == "released")
            );
            let observed = summarize(&report).expect("retained endpoints are not quiet");
            if change == "none" {
                assert_eq!(observed.paired, 1);
                assert_eq!(observed.median_ns, Some((475_000_000, 490_000_000)));
            } else {
                assert_eq!(observed.paired, 0, "{change}: {observed:?}");
                assert!(
                    observed.unresolved > 0 && observed.unqualified > 0,
                    "{change}: {observed:?}"
                );
                assert!(observed.median_ns.is_none() && observed.peak_overlap.is_none());
            }
        }
    }

    #[test]
    fn absent_witness_withholds_instead_of_certifying_quiet() {
        let mut rep = report(
            vec![
                event("tok", 1, "born", 110, 115),
                event("tok", 1, "released", 200, 201),
            ],
            &["tok"],
        );
        rep.native_buffer_transition_witnesses.clear();
        let data = summarize(&rep).expect("retained but unqualified");
        assert_eq!(data.paired, 0);
        assert_eq!(data.unresolved, 1);
        assert_eq!(data.unqualified, 2);
        assert!(data.median_ns.is_none());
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
            native_buffer_transition_witnesses: vec![true; facts.len()],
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
