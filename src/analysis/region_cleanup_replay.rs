// SPDX-License-Identifier: GPL-3.0-or-later
//! Fail-closed capture admission for workload-relative state cleanup.
//!
//! Only the sealed synthetic state model can currently reach the
//! reducer. No shipping capture profile qualifies live physical
//! state. The caller must pass verification outcomes from the reader
//! which supplied every event, after its checked EOF.

use crate::analysis::region_cleanup::{
    Change, MAX_ROWS, Observation, Refusal, Span, State, Summary, TimeRange, Window, reduce,
};
use crate::model::event::Event;
use crate::model::integrity::WORKLOAD_COMMITMENT_VERSION;
use crate::model::session::{Capability, Channel, Session};

const PAGE_BYTES: u64 = 4096;

/// The sole synthetic fixture profile supported by the adapter.
pub const PROFILE: &str = "synthetic-regions-1";
/// The exact source hook in the model's committed events.
pub const HOOK: &str = "synthetic:transition";
/// Baseline provenance for those same sealed synthetic inputs.
pub const BASELINE_PROVENANCE: &str = "synthetic-cleanup-050";

/// Evidence that the retained stream and its own session reached checked EOF.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verification {
    /// Event digest verified at EOF.
    pub events: bool,
    /// Metadata commitment verified at EOF.
    pub metadata: bool,
    /// Checkpoint or otherwise recovered input.
    pub recovered: bool,
}

/// Why the synthetic model did not support a cleanup decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CaptureRefusal {
    /// No qualified physical-state source currently ships.
    NoQualifiedLiveSource,
    /// Missing, insufficient-version, or unverified durable metadata.
    UnverifiedCapture,
    /// A valid source-scoped baseline was not established.
    BaselineNotProved,
    /// Capture source is not the exact synthetic model.
    SourceNotAdmitted,
    /// A loss or coverage ambiguity could hide state transitions.
    DetailNotComplete,
    /// Terminal evidence did not settle.
    TerminalNotComplete,
    /// The workload boundary was not accepted and sealed.
    BoundaryNotProved,
    /// Reduction withholds results rather than selecting a valid prefix.
    Reduction(Refusal),
}

impl CaptureRefusal {
    /// Stable reason code for a withheld cleanup observation.
    pub fn code(self) -> &'static str {
        match self {
            Self::NoQualifiedLiveSource => "no-qualified-live-region-source",
            Self::UnverifiedCapture => "state-capture-not-verified",
            Self::BaselineNotProved => "state-baseline-not-proved",
            Self::SourceNotAdmitted => "state-source-not-admitted",
            Self::DetailNotComplete => "state-detail-incomplete",
            Self::TerminalNotComplete => "state-terminal-incomplete",
            Self::BoundaryNotProved => "workload-boundary-not-proved",
            Self::Reduction(Refusal::InvalidWindow) => "state-window-invalid",
            Self::Reduction(Refusal::InvalidObservation) => "state-observation-invalid",
            Self::Reduction(Refusal::AmbiguousGeneration) => "state-lineage-generation-ambiguous",
            Self::Reduction(Refusal::Budget) => "state-reducer-budget-exhausted",
            Self::Reduction(Refusal::Overflow) => "state-total-overflow",
        }
    }
}

/// Results from an explicitly synthetic model. It is not hardware evidence.
#[derive(Debug, PartialEq, Eq)]
pub struct SyntheticCleanup {
    /// Conditional cleanup results within the admitted synthetic scope.
    pub summary: Summary,
}

struct Transition {
    identity: String,
    generation: u64,
    offset: u64,
    length: u64,
    at_ns: u64,
    change: Change,
}

impl Transition {
    fn from_event(event: &Event) -> Option<Self> {
        let t = &event.transition;
        if event.source_hook != HOOK
            || event.source_backend != "synthetic"
            || event.source_profile_id != PROFILE
            || event.source_measurement != "observed"
            || event.source_correlation != "direct"
            || !t.has_resolution
            || t.resolution != "resolved"
            || !t.has_address_space
            || t.address_space != "guest_physical"
            || t.region_id.is_empty()
            || t.length == 0
            || !t.length.is_multiple_of(PAGE_BYTES)
            || !t.offset.is_multiple_of(PAGE_BYTES)
            || t.offset.checked_add(t.length).is_none()
        {
            return None;
        }
        let generation = u64::try_from(t.generation).ok().filter(|g| *g > 0)?;
        let native_result = t.has_return_code.then_some(t.return_code);
        let change = match (t.success, native_result, t.requested_state.as_str()) {
            (true, Some(0), "shared") => Change::Shared,
            (true, Some(0), "private") => Change::Private,
            (false, result, "shared" | "private") if result != Some(0) => Change::Failed(result),
            _ => return None,
        };
        Some(Self {
            identity: t.region_id.clone(),
            generation,
            offset: t.offset,
            length: t.length,
            at_ns: event.ts_ns,
            change,
        })
    }

    fn observation(&self) -> Observation<'_> {
        Observation {
            span: Span {
                identity: &self.identity,
                generation: self.generation,
                offset: self.offset,
                length: self.length,
            },
            time: TimeRange {
                earliest_ns: self.at_ns,
                latest_ns: self.at_ns,
            },
            change: self.change,
        }
    }
}

/// Bounded consumer of the state observations relevant to synthetic cleanup.
#[derive(Default)]
pub struct Replay {
    observed: Vec<Transition>,
    observation_session: Option<String>,
    refusal: Option<CaptureRefusal>,
    saw_gap: bool,
}

impl Replay {
    /// Inspect a fully validated event from the same reader.
    pub fn consume(&mut self, event: &Event) {
        if event.kind == "gap" {
            if matches!(
                event.gap.channel.as_str(),
                "baseline" | "detail" | "correlation" | "terminal"
            ) {
                self.saw_gap = true;
            }
            return;
        }
        if event.kind != "transition_result" || self.refusal.is_some() {
            return;
        }
        if self.observed.len() == MAX_ROWS {
            self.refusal = Some(CaptureRefusal::Reduction(Refusal::Budget));
            return;
        }
        if self
            .observation_session
            .as_ref()
            .is_some_and(|id| id != &event.session_id)
        {
            self.refusal = Some(CaptureRefusal::SourceNotAdmitted);
            return;
        }
        if self.observation_session.is_none() {
            self.observation_session = Some(event.session_id.clone());
        }
        match Transition::from_event(event) {
            Some(transition) => self.observed.push(transition),
            None => self.refusal = Some(CaptureRefusal::SourceNotAdmitted),
        }
    }

    /// Finish only after the reader verified the 0.3.4/v4 input at EOF.
    pub fn finish(
        self,
        session: &Session,
        verified: Verification,
        deadline_ns: u64,
    ) -> Result<SyntheticCleanup, CaptureRefusal> {
        if !session.synthetic || session.capture_mode != "synthetic" {
            return Err(CaptureRefusal::NoQualifiedLiveSource);
        }
        if !verified.events
            || !verified.metadata
            || verified.recovered
            || !session.has_integrity
            || !session.has_commitment
            || session.commitment.version != WORKLOAD_COMMITMENT_VERSION
            || !session.finalized
        {
            return Err(CaptureRefusal::UnverifiedCapture);
        }
        if !model_source(&session.cap_region_state)
            || !model_source(&session.cap_conversion_results)
            || self
                .observation_session
                .as_ref()
                .is_some_and(|id| id != &session.session_id)
            || session.has_filter_device
            || session.filter_matched_key
        {
            return Err(CaptureRefusal::SourceNotAdmitted);
        }
        if !session.baseline_complete
            || !complete_zero(&session.q_baseline)
            || (session.has_baseline_start_ns
                && session.baseline_start_ns != session.window_start_ns)
        {
            return Err(CaptureRefusal::BaselineNotProved);
        }
        if !complete_zero(&session.q_detail) || self.saw_gap {
            return Err(CaptureRefusal::DetailNotComplete);
        }
        if !complete_zero(&session.q_terminal)
            || session.stop.outcome != "complete"
            || !session.stop.admission_closed
            || !session.stop.quiescence_observed
        {
            return Err(CaptureRefusal::TerminalNotComplete);
        }
        if let Some(reason) = self.refusal {
            return Err(reason);
        }

        let boundary = session
            .workload_boundary
            .ok_or(CaptureRefusal::BoundaryNotProved)?;
        if boundary.readiness_ns != session.window_start_ns || boundary.rejected {
            return Err(CaptureRefusal::BoundaryNotProved);
        }
        boundary
            .validate(session.window_start_ns, session.window_end_ns)
            .map_err(|_| CaptureRefusal::BoundaryNotProved)?;
        let receipt = boundary.receipt.ok_or(CaptureRefusal::BoundaryNotProved)?;

        let baseline = session
            .baseline_regions
            .iter()
            .map(|seed| {
                if seed.address_space != "guest_physical" || seed.provenance != BASELINE_PROVENANCE
                {
                    return Err(CaptureRefusal::BaselineNotProved);
                }
                let generation = u64::try_from(seed.generation)
                    .ok()
                    .filter(|g| *g > 0)
                    .ok_or(CaptureRefusal::BaselineNotProved)?;
                let state = match seed.state.as_str() {
                    "shared" => State::Shared,
                    "private" => State::Private,
                    "unknown" => State::Unknown,
                    _ => return Err(CaptureRefusal::BaselineNotProved),
                };
                let span = Span {
                    identity: &seed.region_id,
                    generation,
                    offset: seed.offset,
                    length: seed.length,
                };
                Ok((span, state))
            })
            .collect::<Result<Vec<_>, _>>()?;

        if self
            .observed
            .iter()
            .any(|row| row.at_ns < boundary.readiness_ns || row.at_ns >= session.window_end_ns)
        {
            return Err(CaptureRefusal::Reduction(Refusal::InvalidObservation));
        }

        if !baseline_covers(&baseline, &self.observed, boundary.active_end_ns) {
            return Err(CaptureRefusal::BaselineNotProved);
        }

        // The independently committed synthetic source is complete
        // through the active-loop horizon. Events after that horizon
        // are not part of this workload-relative measurement.
        let rows: Vec<_> = self
            .observed
            .iter()
            .filter(|row| row.at_ns <= boundary.active_end_ns)
            .map(Transition::observation)
            .collect();
        let summary = reduce(
            Window {
                baseline_ns: boundary.readiness_ns,
                completion: TimeRange {
                    earliest_ns: receipt.completion_earliest_ns,
                    latest_ns: receipt.completion_latest_ns,
                },
                observe_until_ns: boundary.active_end_ns,
                continuous_through_ns: boundary.active_end_ns,
                granularity_bytes: PAGE_BYTES,
            },
            &baseline,
            &rows,
            deadline_ns,
        )
        .map_err(CaptureRefusal::Reduction)?;
        Ok(SyntheticCleanup { summary })
    }
}

// The synthetic profile admits disjoint offsets inside one lineage.
// Distinct tokens are not physical disjointness proof. Until a producer
// binds such proof, refuse cross-token unions or unseeded active spans.
fn baseline_covers(
    baseline: &[(Span<'_>, State)],
    observations: &[Transition],
    active_end_ns: u64,
) -> bool {
    let Some((first, _)) = baseline.first() else {
        return false;
    };
    let mut intervals = Vec::with_capacity(baseline.len());
    for (span, _) in baseline {
        if span.identity != first.identity || span.generation != first.generation {
            return false;
        }
        let Some(end) = span.offset.checked_add(span.length) else {
            return false;
        };
        intervals.push((span.offset, end));
    }
    intervals.sort_unstable();
    let mut union: Vec<(u64, u64)> = Vec::with_capacity(intervals.len());
    for (start, end) in intervals {
        if let Some((_, previous_end)) = union.last_mut()
            && start <= *previous_end
        {
            *previous_end = (*previous_end).max(end);
        } else {
            union.push((start, end));
        }
    }
    observations
        .iter()
        .filter(|row| row.at_ns <= active_end_ns)
        .all(|row| {
            if row.identity != first.identity || row.generation != first.generation {
                return false;
            }
            let idx = union.partition_point(|(start, _)| *start <= row.offset);
            // Transition::from_event already validated the half-open end.
            idx > 0 && union[idx - 1].1 >= row.offset + row.length
        })
}

fn model_source(cap: &Capability) -> bool {
    cap.status == "verified"
        && cap.has_profile_id
        && cap.profile_id == PROFILE
        && cap.hooks == [HOOK]
}

fn complete_zero(channel: &Channel) -> bool {
    channel.status == "complete_for_scope" && channel.has_loss_count && channel.loss_count == 0
}

#[cfg(test)]
#[path = "region_cleanup_replay_tests.rs"]
mod tests;
