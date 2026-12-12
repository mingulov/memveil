// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes resolver: normalized transitions plus journal
//! corroboration into qualified identity lines.
//!
//! The resolver is pure userspace over normalized lifetime
//! transitions (the `lifetimes` wire decode), journal result
//! corroboration (epoch, direction, pages, interval, native
//! result, evidence id), the capture window, and the census
//! interval fallback (co-recorded sample windows plus the
//! traversal enc-marked delta). It emits [`ExposureObject`]
//! lines keyed by `(token, generation)` plus one [`ExposureFact`]
//! detail line per resolved transition. Offline replay stays in
//! `analysis::exposure_lineage`; this module mirrors its contract
//! (reuse ⇒ new generation, ambiguous joins fail, capture-end ≠
//! teardown, failed restore ⇒ quarantine) over live capture
//! inputs instead of duplicating it.
//!
//! Join rule (exact, no tolerance): an observation links a journal
//! row iff same `(epoch, direction, pages)`, overlapping
//! `[entry_ns, exit_ns]` intervals, equal native results, and the
//! pairing is a bidirectional singleton. Linked rows cite the
//! journal evidence id; unique-key-but-disagreeing rows quarantine
//! with a contradiction; non-singleton rows stay unlinked with
//! wire-derived status and no journal citation. Journal-only input
//! mints no line. Out-of-window observations drop counted, never
//! silently.
//!
//! Census reconciliation (interval fallback): an object span
//! inside a co-recorded sample window cites that sample's
//! evidence id (temporal co-location only, never observation
//! proof), and the directional cross-check (net shares against
//! the enc-marked delta sign) reports `consistent`, `diverged`,
//! or `unknown`. Diverged never forces either side.

use crate::model::exposure::{
    ChannelQuality, ExpectedBoundary, ExposureFact, ExposureObject, Maybe, Quality, Uncertainty,
    example_quality, is_opaque_id,
};
use std::collections::BTreeMap;

/// Wire transition: created.
pub const LT_CREATED: u16 = 1;
/// Wire transition: live observation.
pub const LT_LIVE: u16 = 2;
/// Wire transition: released.
pub const LT_RELEASED: u16 = 3;
/// Wire transition: quarantined.
pub const LT_QUARANTINED: u16 = 4;
/// Wire direction: share (decrypt).
pub const LT_DIR_SHARE: u16 = 1;
/// Wire direction: restore (encrypt).
pub const LT_DIR_RESTORE: u16 = 2;

/// Deferred fact kind for lifetime transitions.
pub const LT_FACT_KIND: &str = "lifetime-transition";
/// Deferred share direction label.
pub const LT_FACT_SHARE: &str = "share";
/// Deferred restore direction label.
pub const LT_FACT_RESTORE: &str = "restore";
/// Deferred object state: no outstanding transition.
pub const LT_STATE_STEADY: &str = "steady";
/// Deferred object state: shared, restore not yet observed.
pub const LT_STATE_RESTORE_PENDING: &str = "restore-pending";
/// Deferred object state: quarantined with a native failure.
pub const LT_STATE_RESTORE_FAILED: &str = "restore-failed";
/// Deferred caller class: the probe captures no callers.
pub const LT_CALLER_UNOBSERVED: &str = "unobserved";
/// Boundary reference for lines awaiting restore.
pub const LT_BOUNDARY_RESTORE: &str = "restore";
/// Boundary type for lines awaiting restore.
pub const LT_BOUNDARY_REVERT: &str = "revert_boundary";

/// One normalized lifetime transition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LifetimeObservation {
    /// Capture admission epoch.
    pub epoch: u64,
    /// Direction: [`LT_DIR_SHARE`] or [`LT_DIR_RESTORE`].
    pub direction: u16,
    /// Signed native requested pages.
    pub pages: i32,
    /// Entry kernel timestamp.
    pub entry_ns: u64,
    /// Exit kernel timestamp.
    pub exit_ns: u64,
    /// Signed native wrapper result.
    pub native_result: i32,
    /// Opaque object token (nonzero; the producer drops markers).
    pub token: u64,
    /// Reuse generation.
    pub generation: u64,
    /// Transition: `LT_CREATED`..`LT_QUARANTINED`.
    pub transition: u16,
    /// Per-CPU wire sequence number: a struct-side diagnostic
    /// only, never identity or order (sequences repeat across
    /// CPUs by construction).
    pub seq: u64,
    /// Capture-wide ingest ordinal in ring order: the unique
    /// observation identity and the order tiebreak.
    pub ordinal: u64,
}

/// One journal result for corroboration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalCorroboration {
    /// Capture admission epoch.
    pub epoch: u64,
    /// Direction: [`LT_DIR_SHARE`] or [`LT_DIR_RESTORE`].
    pub direction: u16,
    /// Signed native requested pages.
    pub pages: i32,
    /// Entry kernel timestamp (point at exit when unmatched).
    pub entry_ns: u64,
    /// Exit kernel timestamp.
    pub exit_ns: u64,
    /// Signed native result.
    pub native_result: i32,
    /// Journal evidence handle (`jr-{token}-{cpu}-{seq}`).
    pub evidence_id: String,
}

/// One co-recorded census sample window for containment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusWindow {
    /// Sample start in nanoseconds (capture clock).
    pub start_ns: u64,
    /// Sample end in nanoseconds (capture clock).
    pub end_ns: u64,
    /// Session-unique sample handle cited on containment.
    pub evidence_id: String,
}

/// Resolver input for one capture window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolverInput {
    /// Normalized transitions in ring order.
    pub observations: Vec<LifetimeObservation>,
    /// Journal corroboration rows.
    pub journal: Vec<JournalCorroboration>,
    /// Capture window start, inclusive.
    pub window_start_ns: u64,
    /// Capture window end, exclusive.
    pub window_end_ns: u64,
    /// True when any counter-indicated loss struck the window.
    pub transport_loss: bool,
    /// Co-recorded census sample windows (empty when census did
    /// not co-record or close ran before census completed).
    pub census_windows: Vec<CensusWindow>,
    /// Exact traversal enc-marked-slot delta over the capture;
    /// `None` when either side is incomplete (unknown, never a
    /// netted partial).
    pub enc_delta: Option<i64>,
}

/// Directional cross-check verdict: both sides agree.
pub const CROSSCHECK_CONSISTENT: &str = "consistent";
/// Directional cross-check verdict: sides disagree (failure
/// evidence, never a proved transition).
pub const CROSSCHECK_DIVERGED: &str = "diverged";
/// Directional cross-check verdict: no enc delta to judge by.
pub const CROSSCHECK_UNKNOWN: &str = "unknown";

/// Resolved identity lines plus detail facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLifetimes {
    /// Identity lines sorted by `(token, generation)`.
    pub objects: Vec<ExposureObject>,
    /// Detail facts in observation order.
    pub facts: Vec<ExposureFact>,
    /// Observations dropped outside the window.
    pub dropped_out_of_window: u64,
    /// Directional cross-check verdict over kept observations.
    pub crosscheck: String,
}

/// Session-opaque token rendering.
fn render_token(token: u64) -> String {
    format!("lt-{token}")
}

/// Session-unique fact handle for one observation: the
/// capture-wide ordinal keeps cross-CPU observations
/// distinct where the per-CPU wire sequence collides.
fn fact_id(token: u64, generation: u64, ordinal: u64) -> String {
    format!("lt-{token}-{generation}-{ordinal}")
}

/// Operation handle grouping one line's facts.
fn operation_id(token: u64, generation: u64) -> String {
    format!("op-lt-{token}-{generation}")
}

/// True when two observation intervals overlap.
fn overlaps(first_entry: u64, first_exit: u64, second_entry: u64, second_exit: u64) -> bool {
    first_entry <= second_exit && second_entry <= first_exit
}

/// Journal candidates for one observation: same key, overlapping
/// interval. Native-result agreement is checked by the caller so
/// disagreement quarantines instead of silently unlinking.
/// Unknown-entry observations take no part: no overlap claim
/// without an interval.
fn candidates<'a>(
    obs: &LifetimeObservation,
    journal: &'a [JournalCorroboration],
) -> Vec<&'a JournalCorroboration> {
    if obs.entry_ns == 0 {
        return Vec::new();
    }
    journal
        .iter()
        .filter(|row| {
            row.epoch == obs.epoch
                && row.direction == obs.direction
                && row.pages == obs.pages
                && overlaps(row.entry_ns, row.exit_ns, obs.entry_ns, obs.exit_ns)
        })
        .collect()
}

/// Observation candidates for one journal row (the backward leg).
/// Unknown-entry observations take no part either: a lost entry
/// cannot support or break a singleton either way.
fn back_candidates<'a>(
    row: &JournalCorroboration,
    observations: &'a [LifetimeObservation],
) -> Vec<&'a LifetimeObservation> {
    observations
        .iter()
        .filter(|obs| {
            obs.entry_ns != 0
                && obs.epoch == row.epoch
                && obs.direction == row.direction
                && obs.pages == row.pages
                && overlaps(obs.entry_ns, obs.exit_ns, row.entry_ns, row.exit_ns)
        })
        .collect()
}

/// Directional cross-check over kept observations: shares clear
/// enc markings and restores set them, so net shares and the enc
/// delta carry opposite signs when both sides agree. Unknown
/// directions never move the net; a missing delta stays unknown.
fn crosscheck_verdict(kept: &[&LifetimeObservation], enc_delta: Option<i64>) -> String {
    let mut net: i64 = 0;
    for obs in kept {
        if obs.direction == LT_DIR_SHARE {
            net = net.saturating_add(1);
        } else if obs.direction == LT_DIR_RESTORE {
            net = net.saturating_sub(1);
        }
    }
    match enc_delta {
        None => CROSSCHECK_UNKNOWN.to_string(),
        Some(delta) => {
            if net.signum() == -delta.signum() {
                CROSSCHECK_CONSISTENT.to_string()
            } else {
                CROSSCHECK_DIVERGED.to_string()
            }
        }
    }
}

/// Per-fact quality: clean windows measure zero loss; transport
/// loss degrades detail and identity with unknown counts.
fn fact_quality(transport_loss: bool) -> Quality {
    if !transport_loss {
        return example_quality();
    }
    let mut quality = example_quality();
    quality[0] = ChannelQuality {
        status: "partial".to_string(),
        loss: None,
    };
    quality[2] = ChannelQuality {
        status: "partial".to_string(),
        loss: None,
    };
    quality
}

/// Build one detail fact for a resolved observation.
fn build_fact(
    obs: &LifetimeObservation,
    token: &str,
    transport_loss: bool,
    epoch: u64,
) -> ExposureFact {
    let direction = if obs.direction == LT_DIR_SHARE {
        LT_FACT_SHARE
    } else {
        LT_FACT_RESTORE
    };
    ExposureFact {
        evidence_id: fact_id(obs.token, obs.generation, obs.ordinal),
        source_id: "object-lineage".to_string(),
        epoch,
        operation_id: operation_id(obs.token, obs.generation),
        parent_operation_id: Maybe {
            present: false,
            value: None,
            reason: String::new(),
        },
        kind: LT_FACT_KIND.to_string(),
        direction: direction.to_string(),
        object_token: Maybe {
            present: true,
            value: Some(token.to_string()),
            reason: String::new(),
        },
        generation: obs.generation,
        offset: 0,
        length_bytes: (obs.pages.max(0) as u64).saturating_mul(4096),
        native_result: Some(i64::from(obs.native_result)),
        native_result_reason: String::new(),
        caller_class: LT_CALLER_UNOBSERVED.to_string(),
        peer_class: "none-observed".to_string(),
        clock_domain: "guest_monotonic_active".to_string(),
        observed_start: obs.entry_ns,
        observed_end: obs.exit_ns,
        observed_uncertainty: obs.exit_ns.saturating_sub(obs.entry_ns),
        semantics: "lifecycle".to_string(),
        quality: fact_quality(transport_loss),
    }
}

/// Resolve one capture window into identity lines and facts.
pub fn resolve_lifetimes(input: &ResolverInput) -> ResolvedLifetimes {
    let mut dropped = 0u64;
    let mut kept: Vec<&LifetimeObservation> = Vec::new();
    for obs in &input.observations {
        // An entry of zero is explicitly unknown (an unmatched
        // exit), never a below-floor timestamp: the observation
        // is kept when its exit sits in the window, and the
        // fact persists the unknown entry as observed.
        let entry_ok = obs.entry_ns == 0 || obs.entry_ns >= input.window_start_ns;
        let exit_ok = obs.exit_ns >= input.window_start_ns && obs.exit_ns < input.window_end_ns;
        if entry_ok && exit_ok {
            kept.push(obs);
        } else {
            dropped += 1;
        }
    }
    // Bidirectional-singleton links, computed per observation:
    // exactly one journal candidate and exactly one backward
    // candidate, with agreeing native results, links; a unique
    // forward candidate with disagreeing results contradicts
    // (quarantine); anything else stays unlinked.
    let mut linked: BTreeMap<(u64, u64, u64), String> = BTreeMap::new();
    let mut contradicted: BTreeMap<(u64, u64, u64), bool> = BTreeMap::new();
    for obs in &kept {
        let key = (obs.token, obs.generation, obs.ordinal);
        let cands = candidates(obs, &input.journal);
        if cands.len() != 1 {
            continue;
        }
        let back = back_candidates(cands[0], &input.observations);
        if back.len() != 1 {
            continue;
        }
        if cands[0].native_result == obs.native_result {
            linked.insert(key, cands[0].evidence_id.clone());
        } else {
            contradicted.insert(key, true);
        }
    }
    // Group kept observations into (token, generation) lines.
    let mut lines: BTreeMap<(u64, u64), Vec<&LifetimeObservation>> = BTreeMap::new();
    for obs in &kept {
        lines
            .entry((obs.token, obs.generation))
            .or_default()
            .push(obs);
    }
    let mut objects = Vec::new();
    let mut facts = Vec::new();
    for ((token, generation), mut rows) in lines {
        // Chronology-preserving order: exit time first, the
        // capture-wide ingest ordinal breaks exit ties
        // deterministically. The per-CPU wire sequence never
        // orders (it rewinds across CPUs by construction).
        rows.sort_by_key(|obs| (obs.exit_ns, obs.ordinal));
        let failed = rows.iter().any(|obs| obs.native_result != 0);
        let wire_quarantine = rows.iter().any(|obs| obs.transition == LT_QUARANTINED);
        let contradicted = rows
            .iter()
            .any(|obs| contradicted.contains_key(&(obs.token, obs.generation, obs.ordinal)));
        let quarantined = failed || wire_quarantine || contradicted;
        let status = if quarantined {
            "quarantined"
        } else {
            match rows.last().map(|obs| obs.transition) {
                Some(LT_CREATED) => "created",
                Some(LT_LIVE) => "live",
                Some(LT_RELEASED) => "released",
                _ => "unknown",
            }
        };
        let state = if quarantined {
            LT_STATE_RESTORE_FAILED
        } else if status == "released" {
            LT_STATE_STEADY
        } else {
            LT_STATE_RESTORE_PENDING
        };
        let name = render_token(token);
        let mut evidence = Vec::new();
        for obs in &rows {
            let fact = build_fact(obs, &name, input.transport_loss, obs.epoch);
            evidence.push(fact.evidence_id.clone());
            facts.push(fact);
        }
        for obs in &rows {
            if let Some(id) = linked.get(&(obs.token, obs.generation, obs.ordinal)) {
                evidence.push(id.clone());
            }
        }
        // Census containment: the line span inside a sample
        // window cites that sample (temporal co-location only).
        // Invalid handles never cite; each sample cites once.
        let span_start = rows.iter().map(|obs| obs.entry_ns).min().unwrap_or(0);
        let span_end = rows.iter().map(|obs| obs.exit_ns).max().unwrap_or(0);
        for window in &input.census_windows {
            if window.start_ns <= span_start
                && span_end <= window.end_ns
                && is_opaque_id(&window.evidence_id)
                && !evidence.contains(&window.evidence_id)
            {
                evidence.push(window.evidence_id.clone());
            }
        }
        let expected_boundary = if state == LT_STATE_STEADY {
            None
        } else {
            Some(ExpectedBoundary {
                boundary_type: LT_BOUNDARY_REVERT.to_string(),
                reference: LT_BOUNDARY_RESTORE.to_string(),
            })
        };
        objects.push(ExposureObject {
            object_token: name,
            generation,
            object_class: "mapping".to_string(),
            namespace: "session_token".to_string(),
            origin_source: "object-lineage".to_string(),
            lifecycle_status: status.to_string(),
            state: state.to_string(),
            state_evidence: evidence,
            expected_boundary,
            uncertainty: Uncertainty {
                alias_unknown: false,
                reuse_unknown: false,
                loss_unknown: input.transport_loss || quarantined,
                events_missed: input.transport_loss,
            },
        });
    }
    // Facts follow observation order (lines iterate sorted, rows
    // per line iterate by exit time then ordinal); the
    // producer feeds ring order and tests pin per-line order
    // only.
    let crosscheck = crosscheck_verdict(&kept, input.enc_delta);
    ResolvedLifetimes {
        objects,
        facts,
        dropped_out_of_window: dropped,
        crosscheck,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn obs(
        token: u64,
        generation: u64,
        seq: u64,
        transition: u16,
        direction: u16,
        entry_ns: u64,
        exit_ns: u64,
        native_result: i32,
    ) -> LifetimeObservation {
        // The default ordinal mirrors the wire sequence;
        // cross-CPU tests override it explicitly.
        LifetimeObservation {
            epoch: 7,
            direction,
            pages: 4,
            entry_ns,
            exit_ns,
            native_result,
            token,
            generation,
            transition,
            seq,
            ordinal: seq,
        }
    }

    fn input(observations: Vec<LifetimeObservation>) -> ResolverInput {
        ResolverInput {
            observations,
            journal: Vec::new(),
            window_start_ns: 50,
            window_end_ns: 1000,
            transport_loss: false,
            census_windows: Vec::new(),
            enc_delta: None,
        }
    }

    #[test]
    fn token_renders_session_opaque() {
        assert_eq!(render_token(7), "lt-7");
        assert_eq!(fact_id(7, 2, 3), "lt-7-2-3");
        assert_eq!(operation_id(7, 2), "op-lt-7-2");
    }

    #[test]
    fn cross_cpu_rewound_sequence_keeps_chronology() {
        // A share with wire sequence 10 on one CPU followed
        // by its restore with wire sequence 0 on another:
        // exit times order the line, so the object releases
        // instead of stranding restore-pending.
        let share = LifetimeObservation {
            seq: 10,
            ordinal: 0,
            ..obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0)
        };
        let restore = LifetimeObservation {
            seq: 0,
            ordinal: 1,
            ..obs(7, 1, 0, LT_RELEASED, LT_DIR_RESTORE, 160, 200, 0)
        };
        let out = resolve_lifetimes(&input(vec![share, restore]));
        assert_eq!(out.objects.len(), 1);
        assert_eq!(out.objects[0].lifecycle_status, "released");
        assert_eq!(out.objects[0].state, LT_STATE_STEADY);
        assert_eq!(out.facts.len(), 2);
        assert_eq!(out.facts[0].direction, LT_FACT_SHARE);
        assert_eq!(out.facts[1].direction, LT_FACT_RESTORE);
    }

    #[test]
    fn cross_cpu_equal_sequences_stay_distinct() {
        // Equal wire sequences on two CPUs share one line
        // but mint distinct fact handles via the ordinal,
        // and exit times still order them.
        let first = LifetimeObservation {
            seq: 5,
            ordinal: 0,
            ..obs(7, 1, 0, LT_CREATED, LT_DIR_SHARE, 100, 150, 0)
        };
        let second = LifetimeObservation {
            seq: 5,
            ordinal: 1,
            ..obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 160, 200, 0)
        };
        let out = resolve_lifetimes(&input(vec![first, second]));
        assert_eq!(out.objects.len(), 1);
        assert_eq!(out.facts.len(), 2);
        assert_eq!(out.facts[0].evidence_id, "lt-7-1-0");
        assert_eq!(out.facts[1].evidence_id, "lt-7-1-1");
        assert_eq!(out.objects[0].lifecycle_status, "live");
    }

    #[test]
    fn unknown_entry_kept_when_exit_in_window() {
        // An entry of zero is explicitly unknown, not
        // below-floor: the observation is kept when its
        // exit sits in the window, and the fact persists
        // the unknown entry as observed.
        let out = resolve_lifetimes(&input(vec![obs(
            7,
            1,
            0,
            LT_QUARANTINED,
            LT_DIR_RESTORE,
            0,
            200,
            0,
        )]));
        assert_eq!(out.dropped_out_of_window, 0);
        assert_eq!(out.objects.len(), 1);
        assert_eq!(out.objects[0].lifecycle_status, "quarantined");
        assert_eq!(out.facts.len(), 1);
        assert_eq!(out.facts[0].observed_start, 0);
        assert_eq!(out.facts[0].observed_end, 200);
        // An exit outside the window still drops, unknown
        // entry or not.
        let out = resolve_lifetimes(&input(vec![
            obs(7, 1, 0, LT_QUARANTINED, LT_DIR_RESTORE, 0, 20, 0),
            obs(7, 1, 1, LT_QUARANTINED, LT_DIR_RESTORE, 0, 1000, 0),
        ]));
        assert_eq!(out.dropped_out_of_window, 2);
        assert!(out.objects.is_empty());
    }

    #[test]
    fn unknown_entry_links_neither_leg() {
        // Forward leg: an unknown-entry observation never
        // links, however well its exit overlaps.
        let mut forward = input(vec![obs(8, 1, 0, LT_QUARANTINED, LT_DIR_SHARE, 0, 140, 0)]);
        forward.journal = vec![jr_like(105, 145)];
        let out = resolve_lifetimes(&forward);
        assert_eq!(out.objects.len(), 1);
        assert!(
            !out.objects[0]
                .state_evidence
                .iter()
                .any(|id| id.starts_with("jr-")),
            "unknown entry stays unlinked: {:?}",
            out.objects[0].state_evidence
        );
        // Backward leg: an unknown-entry observation neither
        // supports nor breaks a singleton elsewhere.
        let matched = obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0);
        let unknown = obs(7, 1, 1, LT_LIVE, LT_DIR_SHARE, 0, 140, 0);
        let mut backward = input(vec![matched, unknown]);
        backward.journal = vec![jr_like(105, 145)];
        let out = resolve_lifetimes(&backward);
        let only = out
            .objects
            .iter()
            .find(|o| o.object_token == "lt-7")
            .expect("line");
        assert!(
            only.state_evidence.iter().any(|id| id.starts_with("jr-")),
            "matched observation still links: {:?}",
            only.state_evidence
        );
    }

    fn jr_like(entry_ns: u64, exit_ns: u64) -> JournalCorroboration {
        JournalCorroboration {
            epoch: 7,
            direction: LT_DIR_SHARE,
            pages: 4,
            entry_ns,
            exit_ns,
            native_result: 0,
            evidence_id: "jr-1-0-1".to_string(),
        }
    }

    #[test]
    fn exit_ties_break_by_ordinal() {
        // Same exit timestamp on two CPUs: ring order
        // (the ordinal) decides deterministically.
        let first = LifetimeObservation {
            seq: 9,
            ordinal: 0,
            ..obs(7, 1, 0, LT_CREATED, LT_DIR_SHARE, 100, 150, 0)
        };
        let second = LifetimeObservation {
            seq: 1,
            ordinal: 1,
            ..obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0)
        };
        let out = resolve_lifetimes(&input(vec![second, first]));
        assert_eq!(out.facts.len(), 2);
        assert_eq!(out.facts[0].evidence_id, "lt-7-1-0");
        assert_eq!(out.facts[1].evidence_id, "lt-7-1-1");
    }

    #[test]
    fn window_edges_drop_counted() {
        // Entry below start drops; exit at end drops (half-open).
        let out = resolve_lifetimes(&input(vec![
            obs(7, 1, 0, LT_CREATED, LT_DIR_SHARE, 49, 60, 0),
            obs(7, 1, 1, LT_LIVE, LT_DIR_SHARE, 60, 1000, 0),
            obs(7, 1, 2, LT_LIVE, LT_DIR_SHARE, 60, 999, 0),
        ]));
        assert_eq!(out.dropped_out_of_window, 2);
        assert_eq!(out.objects.len(), 1);
        assert_eq!(out.facts.len(), 1);
    }

    #[test]
    fn transport_loss_degrades_quality_and_uncertainty() {
        let mut with_loss = input(vec![obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0)]);
        with_loss.transport_loss = true;
        let out = resolve_lifetimes(&with_loss);
        assert!(out.objects[0].uncertainty.loss_unknown);
        assert!(out.objects[0].uncertainty.events_missed);
        assert_eq!(out.facts[0].quality[0].status, "partial");
        assert_eq!(out.facts[0].quality[0].loss, None);
        assert_eq!(out.facts[0].quality[1].status, "complete_for_scope");
    }

    #[test]
    fn length_scales_pages_without_overflow() {
        let out = resolve_lifetimes(&input(vec![obs(
            7,
            1,
            0,
            LT_LIVE,
            LT_DIR_SHARE,
            100,
            150,
            0,
        )]));
        assert_eq!(out.facts[0].length_bytes, 16384);
        assert_eq!(out.facts[0].observed_uncertainty, 50);
        assert_eq!(out.facts[0].semantics, "lifecycle");
        assert_eq!(out.facts[0].caller_class, "unobserved");
    }

    #[test]
    fn invalid_sample_handles_never_cite() {
        let mut with_census = input(vec![obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0)]);
        with_census.census_windows = vec![
            CensusWindow {
                start_ns: 50,
                end_ns: 1000,
                evidence_id: String::new(),
            },
            CensusWindow {
                start_ns: 50,
                end_ns: 1000,
                evidence_id: "not an id!".to_string(),
            },
            CensusWindow {
                start_ns: 50,
                end_ns: 1000,
                evidence_id: "census-sweep-bytes".to_string(),
            },
        ];
        let out = resolve_lifetimes(&with_census);
        assert_eq!(
            out.objects[0].state_evidence,
            vec!["lt-7-1-0".to_string(), "census-sweep-bytes".to_string()]
        );
    }

    #[test]
    fn unknown_directions_never_move_the_net() {
        let mut input = input(vec![obs(7, 1, 0, LT_LIVE, 9, 100, 150, 0)]);
        input.enc_delta = Some(0);
        assert_eq!(resolve_lifetimes(&input).crosscheck, "consistent");
        input.enc_delta = Some(3);
        assert_eq!(resolve_lifetimes(&input).crosscheck, "diverged");
    }
}
