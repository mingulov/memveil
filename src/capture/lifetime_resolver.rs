// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes resolver: normalized transitions into qualified identity lines.
//!
//! The resolver is pure userspace over normalized lifetime
//! transitions (the `lifetimes` wire decode), the capture window, and the census
//! interval fallback (co-recorded sample windows plus the
//! traversal enc-marked delta). It emits [`ExposureObject`]
//! lines keyed by `(token, generation)` plus one [`ExposureFact`]
//! detail line per resolved transition. Reuse ⇒ new generation,
//! capture-end ≠ teardown, failed restore ⇒ quarantine.
//! Out-of-window observations drop counted, never silently.
//!
//! Census reconciliation (interval fallback): an object span
//! inside a co-recorded sample window cites that sample's
//! evidence id (temporal co-location only, never observation
//! proof), and the directional cross-check (net shares against
//! the enc-marked delta sign) reports `consistent`, `diverged`,
//! or `unknown`. Diverged never forces either side.

use crate::model::exposure::{
    ChannelQuality, ExposureFact, ExposureObject, FactNumbers, Quality, Uncertainty,
    example_quality, is_opaque_id,
};
use crate::model::session::MAX_OBJECT_STATE_EVIDENCE;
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
#[cfg(test)]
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
/// State when no call failed, but not every call was seen.
pub const LT_STATE_UNKNOWN: &str = "unknown";
/// Deferred caller class: the probe captures no callers.
pub const LT_CALLER_UNOBSERVED: &str = "unobserved";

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
    /// Key of the caller's stack, or why there is none. For memory only.
    pub stack: u64,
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
            .field("stack", &format_args!("<hidden>"))
            .finish()
    }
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
    /// Capture window start, inclusive.
    pub window_start_ns: u64,
    /// Capture window end, exclusive.
    pub window_end_ns: u64,
    /// True when any counter-indicated loss struck the window.
    pub transport_loss: bool,
    /// Co-recorded census sample windows (empty when census did
    /// not co-record or close ran before census completed).
    pub census_windows: Vec<CensusWindow>,
    /// The facts of the observations before this ordinal are already stored.
    pub stored_below: u64,
}

/// Resolved identity lines plus detail facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLifetimes {
    /// Identity lines sorted by `(token, generation)`.
    pub objects: Vec<ExposureObject>,
    /// Detail facts in observation order.
    pub facts: Vec<ExposureFact>,
    /// Observations dropped outside the window.
    pub dropped_out_of_window: u64,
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

// The only resolver output an open checkpoint publishes.
// Keep window membership identical to final close.
fn in_window(obs: &LifetimeObservation, start: u64, end: u64) -> bool {
    // An unmatched exit has entry zero, i.e. unknown, not before start.
    (obs.entry_ns == 0 || obs.entry_ns >= start) && obs.exit_ns >= start && obs.exit_ns < end
}

/// Observations outside the window, before closing facts are committed.
pub(super) fn dropped_out_of_window(
    observations: &[LifetimeObservation],
    start: u64,
    end: u64,
) -> u64 {
    observations
        .iter()
        .filter(|obs| !in_window(obs, start, end))
        .count() as u64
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
        source_id: "object-lifetimes".to_string(),
        epoch,
        operation_id: operation_id(obs.token, obs.generation),
        kind: LT_FACT_KIND.to_string(),
        direction: direction.to_string(),
        object_token: Some(token.to_string()),
        generation: obs.generation,
        length_bytes: Some((obs.pages.max(0) as u64).saturating_mul(4096)),
        length_bytes_reason: String::new(),
        numbers: FactNumbers::None,
        native_result: Some(i64::from(obs.native_result)),
        caller_class: LT_CALLER_UNOBSERVED.to_string(),
        peer_class: "none-observed".to_string(),
        observed_start: (obs.entry_ns != 0).then_some(obs.entry_ns),
        observed_end: obs.exit_ns,
        semantics: "lifecycle".to_string(),
        quality: fact_quality(transport_loss),
    }
}

/// Facts of an open recording: what is known of each observation now.
pub(super) fn facts_so_far(
    observations: &[LifetimeObservation],
    start: u64,
    transport_loss: bool,
) -> Vec<ExposureFact> {
    let kept = observations
        .iter()
        .filter(|obs| in_window(obs, start, u64::MAX));
    kept.map(|obs| build_fact(obs, &render_token(obs.token), transport_loss, obs.epoch))
        .collect()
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
        let quarantined = failed || wire_quarantine;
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
        let state = if failed {
            LT_STATE_RESTORE_FAILED
        } else if quarantined {
            LT_STATE_UNKNOWN
        } else if status == "released" {
            LT_STATE_STEADY
        } else {
            LT_STATE_RESTORE_PENDING
        };
        let name = render_token(token);
        for obs in rows.iter().filter(|obs| obs.ordinal >= input.stored_below) {
            facts.push(build_fact(obs, &name, input.transport_loss, obs.epoch));
        }
        // The newest ones where a session has no room for all.
        let room = MAX_OBJECT_STATE_EVIDENCE.saturating_sub(input.census_windows.len());
        let newest = rows.iter().skip(rows.len().saturating_sub(room));
        let mut evidence: Vec<String> = newest
            .map(|obs| fact_id(obs.token, obs.generation, obs.ordinal))
            .collect();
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
        objects.push(ExposureObject {
            object_token: name,
            generation,
            object_class: "mapping".to_string(),
            origin_source: "object-lifetimes".to_string(),
            lifecycle_status: status.to_string(),
            state: state.to_string(),
            state_evidence: evidence,
            uncertainty: Uncertainty {
                loss_unknown: input.transport_loss || quarantined,
                events_missed: input.transport_loss,
            },
        });
    }
    // Facts follow observation order (lines iterate sorted, rows
    // per line iterate by exit time then ordinal); the
    // producer feeds ring order and tests pin per-line order
    // only.
    ResolvedLifetimes {
        objects,
        facts,
        dropped_out_of_window: dropped,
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
            stack: 0,
        }
    }

    fn input(observations: Vec<LifetimeObservation>) -> ResolverInput {
        ResolverInput {
            observations,
            window_start_ns: 50,
            window_end_ns: 1000,
            transport_loss: false,
            census_windows: Vec::new(),
            stored_below: 0,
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
        // exit sits in the window, and the fact says
        // that its start is not known.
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
        assert_eq!(out.facts[0].observed_start, None);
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
        assert_eq!(out.facts[0].length_bytes, Some(16384));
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
    fn checkpoint_drops_match_full_resolution_at_every_cut() {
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
                let mut data = input(observations[..count].to_vec());
                data.window_end_ns = end;
                assert_eq!(
                    dropped_out_of_window(&data.observations, 50, end),
                    resolve_lifetimes(&data).dropped_out_of_window
                );
            }
        }
        // Independent expected cut: reject a straddling entry and an exit
        // at the right boundary; keep the unknown entry and unknown direction.
        assert_eq!(dropped_out_of_window(&observations[..4], 50, 150), 2);
    }

    #[test]
    fn an_object_names_its_newest_4096_calls_and_every_call_is_a_fact() {
        let mut seen: Vec<LifetimeObservation> = Vec::new();
        for ordinal in 0..5000 {
            let (start, end) = (100 + ordinal, 101 + ordinal);
            seen.push(obs(7, 1, ordinal, LT_CREATED, LT_DIR_SHARE, start, end, 0));
        }
        let mut given = input(seen);
        given.window_end_ns = 10_000;
        given.census_windows = vec![CensusWindow {
            start_ns: 0,
            end_ns: 9_000,
            evidence_id: "sweep-1".to_string(),
        }];
        given.stored_below = 4_990;
        let out = resolve_lifetimes(&given);
        let ids = &out.objects[0].state_evidence;
        assert_eq!(ids.len(), MAX_OBJECT_STATE_EVIDENCE);
        assert_eq!(ids[0], "lt-7-1-905");
        assert_eq!(ids[4094], "lt-7-1-4999");
        assert_eq!(ids[4095], "sweep-1");
        // The first 4,990 are in the file already.
        assert_eq!(out.facts.len(), 10);
        assert_eq!(out.facts[0].evidence_id, "lt-7-1-4990");
    }
}
