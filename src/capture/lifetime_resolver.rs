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
//! pairing is a bidirectional singleton. An unmatched return
//! from either source can block a possible overlap but never
//! prove one. An exit earlier than the other observed entry
//! rules the unmatched row out as a competitor.
//! Linked rows cite the journal evidence id; unique-key-but-disagreeing rows quarantine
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
#[derive(Clone, PartialEq, Eq)]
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
    /// First page of the range, `addr >> 12`: a page of the mapping the
    /// caller named. For memory only: never stored, logged or shown.
    pub start_page: u64,
}

impl std::fmt::Debug for LifetimeObservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LifetimeObservation")
            .field("epoch", &self.epoch)
            .field("direction", &self.direction)
            .field("pages", &self.pages)
            .field("entry_ns", &self.entry_ns)
            .field("exit_ns", &self.exit_ns)
            .field("native_result", &self.native_result)
            .field("token", &self.token)
            .field("generation", &self.generation)
            .field("transition", &self.transition)
            .field("seq", &self.seq)
            .field("ordinal", &self.ordinal)
            .field("start_page", &format_args!("<hidden>"))
            .finish()
    }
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
    /// Entry kernel timestamp; zero means unmatched, not time zero.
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

type PairKey = (u64, u16, i32);

struct Prefix {
    start: u64,
    best_end: u64,
    best_index: usize,
    second_end: u64,
}

/// Exact singleton queries over closed intervals, by compatibility key.
/// In the prefix with start <= query end, keep the two greatest end
/// occurrences (ties are separate rows). Zero, one or multiple overlaps
/// are distinguished without enumerating dense candidate sets.
struct SingletonIndex(BTreeMap<PairKey, Vec<Prefix>>);

impl SingletonIndex {
    fn new(rows: impl IntoIterator<Item = (PairKey, u64, u64, usize)>) -> Self {
        let mut groups = BTreeMap::<_, Vec<Prefix>>::new();
        for (key, start, end, index) in rows {
            groups.entry(key).or_default().push(Prefix {
                start,
                best_end: end,
                best_index: index,
                second_end: 0,
            });
        }
        for rows in groups.values_mut() {
            rows.sort_unstable_by_key(|row| row.start);
            let mut best: Option<(u64, usize)> = None;
            let mut second_end = 0;
            for row in rows {
                if let Some((best_end, best_index)) = best {
                    if row.best_end > best_end {
                        second_end = best_end;
                    } else {
                        second_end = second_end.max(row.best_end);
                        row.best_end = best_end;
                        row.best_index = best_index;
                    }
                }
                best = Some((row.best_end, row.best_index));
                row.second_end = second_end;
            }
        }
        Self(groups)
    }

    fn singleton(&self, key: PairKey, start: u64, end: u64) -> Option<usize> {
        let group = self.0.get(&key)?;
        let seen = group.partition_point(|row| row.start <= end);
        let last = group[..seen].last()?;
        if last.best_end < start || (seen > 1 && last.second_end >= start) {
            None
        } else {
            Some(last.best_index)
        }
    }
}

fn observation_key(obs: &LifetimeObservation) -> PairKey {
    (obs.epoch, obs.direction, obs.pages)
}

fn journal_key(row: &JournalCorroboration) -> PairKey {
    (row.epoch, row.direction, row.pages)
}

// These are the only two resolver outputs an open checkpoint publishes.
// Keep window membership and the directional fold identical to final close.
fn in_window(obs: &LifetimeObservation, start: u64, end: u64) -> bool {
    // An unmatched exit has entry zero, i.e. unknown, not before start.
    (obs.entry_ns == 0 || obs.entry_ns >= start) && obs.exit_ns >= start && obs.exit_ns < end
}
fn add_direction(net: i64, obs: &LifetimeObservation) -> i64 {
    match obs.direction {
        LT_DIR_SHARE => net.saturating_add(1),
        LT_DIR_RESTORE => net.saturating_sub(1),
        _ => net,
    }
}
fn directional_verdict(net: i64, enc_delta: Option<i64>) -> &'static str {
    match enc_delta {
        None => CROSSCHECK_UNKNOWN,
        Some(delta) if net.signum() == -delta.signum() => CROSSCHECK_CONSISTENT,
        Some(_) => CROSSCHECK_DIVERGED,
    }
}

/// Project only the provenance used before closing facts are committed.
/// No identity, pairing, evidence or terminal state is reconstructed.
pub(super) fn checkpoint_projection(
    observations: &[LifetimeObservation],
    start: u64,
    end: u64,
    enc_delta: Option<i64>,
) -> (u64, &'static str) {
    let (mut dropped, mut net) = (0, 0);
    for obs in observations {
        if in_window(obs, start, end) {
            net = add_direction(net, obs);
        } else {
            dropped += 1;
        }
    }
    (dropped, directional_verdict(net, enc_delta))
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
        if in_window(obs, input.window_start_ns, input.window_end_ns) {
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
    if !kept.is_empty() && !input.journal.is_empty() {
        let forward = SingletonIndex::new(input.journal.iter().enumerate().map(|(i, row)| {
            // For an unknown start, zero leaves the start-side bound
            // unconstrained; the known exit can exclude a possibility.
            // That row blocks ambiguity but is never a positive witness.
            (journal_key(row), row.entry_ns, row.exit_ns, i)
        }));
        let mut reverse = None;
        for obs in &kept {
            if obs.entry_ns == 0 {
                continue;
            }
            let Some(i) = forward.singleton(observation_key(obs), obs.entry_ns, obs.exit_ns) else {
                continue;
            };
            let row = &input.journal[i];
            if row.entry_ns == 0 {
                continue;
            }
            let reverse =
                reverse.get_or_insert_with(|| {
                    // In the reverse leg every observation competes, even
                    // outside the window. An unknown start leaves the
                    // start-side bound unconstrained, same as the forward
                    // leg; the check above prevents it as a positive row.
                    SingletonIndex::new(input.observations.iter().enumerate().map(|(i, other)| {
                        (observation_key(other), other.entry_ns, other.exit_ns, i)
                    }))
                });
            if reverse
                .singleton(journal_key(row), row.entry_ns, row.exit_ns)
                .is_none()
            {
                continue;
            }
            let key = (obs.token, obs.generation, obs.ordinal);
            if row.native_result == obs.native_result {
                linked.insert(key, row.evidence_id.clone());
            } else {
                contradicted.insert(key, true);
            }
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
    let net = kept.iter().fold(0, |net, obs| add_direction(net, obs));
    let crosscheck = directional_verdict(net, input.enc_delta).to_string();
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
            start_page: 0x47000,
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
    fn unknown_lifetime_entry_affects_only_possible_overlap() {
        let known = obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0);
        for (direction, exit, linked) in [
            (LT_DIR_SHARE, 104, true),
            (LT_DIR_SHARE, 105, false),
            (LT_DIR_SHARE, 140, false),
            (LT_DIR_RESTORE, 140, true),
        ] {
            let other = obs(8, 1, 1, LT_QUARANTINED, direction, 0, exit, 0);
            let mut i = input(vec![known.clone(), other]);
            i.journal = vec![jr_like(105, 145)];
            let out = resolve_lifetimes(&i);
            let kept = out
                .objects
                .iter()
                .find(|o| o.object_token == "lt-7")
                .unwrap();
            let unmatched = out
                .objects
                .iter()
                .find(|o| o.object_token == "lt-8")
                .unwrap();
            assert_eq!(kept.state_evidence.len(), if linked { 2 } else { 1 });
            assert_eq!(unmatched.state_evidence, ["lt-8-1-1"]);
        }
    }

    #[test]
    fn unknown_journal_entry_proves_neither_link_nor_contradiction() {
        let observation = obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0);
        let mut i = input(vec![observation]);
        for native_result in [0, -5] {
            i.journal = vec![JournalCorroboration {
                native_result,
                ..jr_like(0, 170)
            }];
            let out = resolve_lifetimes(&i);
            assert_eq!(out.objects[0].lifecycle_status, "live");
            assert_eq!(out.objects[0].state_evidence, ["lt-7-1-0"]);
        }
    }

    #[test]
    fn unknown_journal_entry_blocks_only_a_possible_overlap() {
        let observation = obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0);
        let mut i = input(vec![observation]);
        for (exit, linked) in [(99, true), (100, false), (170, false)] {
            i.journal = vec![jr_like(105, 145), jr_like(0, exit)];
            let out = resolve_lifetimes(&i);
            assert_eq!(
                out.objects[0].state_evidence.len(),
                if linked { 2 } else { 1 }
            );
        }
    }

    #[test]
    fn singleton_index_matches_every_brute_force_query_in_small_grid() {
        let a = (7, LT_DIR_SHARE, 4);
        let b = (7, LT_DIR_RESTORE, 4);
        let c = (8, LT_DIR_SHARE, 4);
        for case in 0..96u64 {
            let groups = [a, b, c];
            let rows: Vec<_> = (0..(case % 31) as usize)
                .map(|i| {
                    let k = groups[(i + case as usize / 5) % groups.len()];
                    let l = (i as u64 * 5 + case) % 17;
                    let r = l + (i as u64 + case * 3) % 9;
                    (k, l, r, i)
                })
                .collect();
            let index = SingletonIndex::new(rows.iter().copied());
            for key in groups {
                for start in 0..=26 {
                    for end in start..=26 {
                        let mut filtered = rows
                            .iter()
                            .filter(|(k, l, r, _)| *k == key && *l <= end && start <= *r);
                        let first = filtered.next().map(|row| row.3);
                        let exact = if filtered.next().is_none() {
                            first
                        } else {
                            None
                        };
                        assert_eq!(index.singleton(key, start, end), exact);
                    }
                }
            }
        }
        let ties = SingletonIndex::new([(a, 0, 0, 0), (a, 0, 0, 1)]);
        assert_eq!(
            ties.singleton(a, 0, 0),
            None,
            "ties are separate occurrences"
        );
    }

    #[test]
    fn outside_window_observations_can_prevent_backward_singleton() {
        let in_window = obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 100, 150, 0);
        let before = obs(8, 1, 1, LT_LIVE, LT_DIR_SHARE, 99, 121, 0);
        let mut i = input(vec![in_window, before]);
        i.window_start_ns = 100;
        i.journal = vec![jr_like(105, 145)];
        let out = resolve_lifetimes(&i);
        assert_eq!(out.dropped_out_of_window, 1);
        assert_eq!(out.objects[0].state_evidence, ["lt-7-1-0"]);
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
    fn retained_checkpoint_projection_matches_full_resolution_at_every_cut() {
        let observations = [
            obs(7, 1, 0, LT_LIVE, LT_DIR_SHARE, 49, 50, 0),
            obs(7, 1, 1, LT_LIVE, LT_DIR_SHARE, 0, 50, 0),
            obs(8, 1, 2, LT_LIVE, 99, 50, 51, -5),
            obs(8, 2, 3, LT_LIVE, LT_DIR_RESTORE, 100, 150, -5),
            obs(7, 1, 4, LT_LIVE, LT_DIR_RESTORE, 100, 199, 0),
            obs(7, 1, 5, LT_LIVE, LT_DIR_SHARE, 200, 201, 0),
        ];
        for count in 0..=observations.len() {
            for end in [50, 51, 150, 200, 202] {
                for delta in [None, Some(-2), Some(0), Some(2)] {
                    let mut data = input(observations[..count].to_vec());
                    data.window_end_ns = end;
                    data.enc_delta = delta;
                    data.journal.push(jr_like(100, 200));
                    let full = resolve_lifetimes(&data);
                    let projected = checkpoint_projection(&data.observations, 50, end, delta);
                    assert_eq!(
                        projected,
                        (full.dropped_out_of_window, full.crosscheck.as_str())
                    );
                }
            }
        }
        // Independent expected cut: reject a straddling entry and an exit
        // at the right boundary; keep the unknown entry and unknown direction.
        assert_eq!(
            checkpoint_projection(&observations[..4], 50, 150, Some(-1)),
            (2, "consistent")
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
