// SPDX-License-Identifier: GPL-3.0-or-later
//! Compatibility for descriptive residence measurements. Only the native
//! admitted synthetic reducer can mint a side; no object joins across runs.
use super::region_cleanup::{EpisodeSummary, Summary};
use super::region_cleanup_replay::{Replay, Verification};
use crate::model::session::Session;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Geometry {
    // The adapter admits exactly one lineage with fixed namespace and page
    // geometry. Offsets and initial states describe that model's shape;
    // session-local region IDs and generations are not cross-run identities.
    baseline: Vec<(u64, u64, String)>,
    profile: String,
    producer: String,
    declared_platform: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Phase {
    readiness_to_completion_ns: u64,
    completion_to_cut_ns: u64,
    requested_follow_up_ns: u64,
}

#[derive(Debug)]
pub(crate) struct Side {
    pub(crate) history: Option<EpisodeSummary>,
    pub(crate) reason: &'static str,
    geometry: Option<Geometry>,
    phase: Option<Phase>,
}

impl Default for Side {
    fn default() -> Self {
        Self {
            history: None,
            reason: "no-qualified-live-region-source",
            geometry: None,
            phase: None,
        }
    }
}

impl Side {
    pub(crate) fn finish(
        replay: Option<Replay>,
        session: &Session,
        verified: Verification,
    ) -> Self {
        let Some(replay) = replay else {
            return Self::default();
        };
        // The reducer also calculates an optional deadline decision. We
        // discard it entirely; this is a descriptive state comparison.
        match replay.finish(session, verified, 0) {
            Ok(model) => Self::admitted(session, model.summary),
            Err(reason) => Self {
                reason: reason.code(),
                ..Self::default()
            },
        }
    }

    fn admitted(session: &Session, summary: Summary) -> Self {
        let e = &summary.episodes;
        let history_complete = e.qualified_bytes > 0
            && e.excluded_bytes == 0
            && e.reached_requested_end
            && summary.failure_results.is_empty()
            && summary.unknown_at_horizon_bytes == 0
            && summary.uncertain_membership_bytes == 0
            && summary.uncertain_restoration_bytes == 0;
        let (phase, phase_reason) = phase(session, e.window_ns);
        let reason = if phase_reason == "state-phase-uncertain" {
            phase_reason
        } else if !history_complete {
            "state-history-incomplete"
        } else {
            phase_reason
        };
        let geometry = (reason == "admitted-synthetic-state").then(|| {
            let mut baseline: Vec<_> = session
                .baseline_regions
                .iter()
                .map(|r| (r.offset, r.length, r.state.clone()))
                .collect();
            baseline.sort_unstable();
            Geometry {
                baseline,
                profile: session.cap_region_state.profile_id.clone(),
                producer: session.product_version.clone(),
                declared_platform: session.env_mode.clone(),
            }
        });
        Self {
            history: Some(summary.episodes),
            reason,
            geometry,
            phase,
        }
    }
}

fn phase(session: &Session, evidence_duration: u64) -> (Option<Phase>, &'static str) {
    let Some((b, receipt)) = session
        .workload_boundary
        .and_then(|b| b.receipt.map(|r| (b, r)))
    else {
        return (None, "workload-boundary-not-proved");
    };
    if receipt.completion_earliest_ns != receipt.completion_latest_ns {
        return (None, "state-phase-uncertain");
    }
    if !b.follow_up_complete() {
        return (None, "state-follow-up-incomplete");
    }
    let at = receipt.completion_earliest_ns;
    let Some((before, after)) = at
        .checked_sub(b.readiness_ns)
        .zip(b.active_end_ns.checked_sub(at))
    else {
        return (None, "state-phase-uncertain");
    };
    if before == 0 || before.checked_add(after) != Some(evidence_duration) {
        return (None, "state-phase-uncertain");
    }
    (
        Some(Phase {
            readiness_to_completion_ns: before,
            completion_to_cut_ns: after,
            requested_follow_up_ns: b.requested_follow_up_ns,
        }),
        "admitted-synthetic-state",
    )
}

pub(crate) struct Context<'a> {
    pub(crate) workload_and_epoch_match: bool,
    pub(crate) input_classes: (Option<&'a str>, Option<&'a str>),
    pub(crate) completed_bytes: (Option<u64>, Option<u64>),
}

pub(crate) struct Comparison {
    pub(crate) reason: &'static str,
    pub(crate) duration_reason: &'static str,
}

pub(crate) const COMPATIBLE: &str = "compatible-model-observations";

pub(crate) fn compare(a: &Side, b: &Side, context: Context<'_>) -> Comparison {
    let reason = compatibility(a, b, &context);
    let duration_reason = if reason == COMPATIBLE {
        a.history
            .as_ref()
            .zip(b.history.as_ref())
            .map_or("state-history-incomplete", |(a, b)| {
                if a.open_acquired_bytes > 0 || b.open_acquired_bytes > 0 {
                    "open-acquired-censored"
                } else if a.completed_byte_episodes == 0 || b.completed_byte_episodes == 0 {
                    "no-completed-acquired-episodes"
                } else if a.quantile_budget_exceeded || b.quantile_budget_exceeded {
                    "bounded-duration-distribution-unavailable"
                } else {
                    COMPATIBLE
                }
            })
    } else {
        reason
    };
    Comparison {
        reason,
        duration_reason,
    }
}

fn compatibility(a: &Side, b: &Side, c: &Context<'_>) -> &'static str {
    if !c.workload_and_epoch_match {
        return "workload-or-epoch-mismatch";
    }
    match c.input_classes {
        (Some(a), Some(b)) if a == b => (),
        (Some(_), Some(_)) => return "input-class-mismatch",
        _ => return "input-class-not-declared",
    }
    match c.completed_bytes {
        (Some(a), Some(b)) if a > 0 && b > 0 && a == b => (),
        (Some(a), Some(b)) if a > 0 && b > 0 => return "completed-units-mismatch",
        _ => return "completed-units-not-declared",
    }
    if a.geometry.is_none() {
        return a.reason;
    }
    if b.geometry.is_none() {
        return b.reason;
    }
    if a.geometry != b.geometry {
        return "state-geometry-or-profile-mismatch";
    }
    if a.phase.is_none() || a.phase != b.phase {
        return "state-phase-window-mismatch";
    }
    COMPATIBLE
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{session::parse_session, workload::WorkloadBoundary};

    fn session() -> Session {
        parse_session(include_bytes!(
            "../../examples/cleanup-050/fast/session.json"
        ))
        .unwrap()
    }

    fn side(session: &Session) -> Side {
        let span = session.workload_boundary.unwrap();
        Side::admitted(
            session,
            Summary {
                episodes: EpisodeSummary {
                    qualified_bytes: 4096,
                    window_ns: span.active_end_ns - span.readiness_ns,
                    reached_requested_end: true,
                    ..EpisodeSummary::default()
                },
                ..Summary::default()
            },
        )
    }

    fn context() -> Context<'static> {
        Context {
            workload_and_epoch_match: true,
            input_classes: (Some("generated-shape"), Some("generated-shape")),
            completed_bytes: (Some(4096), Some(4096)),
        }
    }

    #[test]
    fn only_geometry_and_relative_phases_match_across_independent_sessions() {
        let a = session();
        let mut b = a.clone();
        let mut marker = b.workload_boundary.unwrap();
        let mut receipt = marker.receipt.unwrap();
        // Rebase all times to a different guest epoch; current window
        // durations do not change. Session/region IDs are never matched.
        let shift = 17_111;
        receipt.completion_earliest_ns += shift;
        receipt.completion_latest_ns += shift;
        receipt.received_ns += shift;
        marker.readiness_ns += shift;
        marker.active_end_ns += shift;
        b.workload_boundary = Some(WorkloadBoundary {
            receipt: Some(receipt),
            ..marker
        });
        b.session_id = "independent-session".into();
        for r in &mut b.baseline_regions {
            r.region_id = "independent-region".into();
            r.generation = 55;
        }
        assert_eq!(compare(&side(&a), &side(&b), context()).reason, COMPATIBLE);

        b.baseline_regions[0].length += 4096;
        assert_eq!(
            compare(&side(&a), &side(&b), context()).reason,
            "state-geometry-or-profile-mismatch"
        );
        b.baseline_regions[0].length -= 4096;
        b.workload_boundary.as_mut().unwrap().active_end_ns -= 1;
        assert_eq!(
            compare(&side(&a), &side(&b), context()).reason,
            "state-phase-window-mismatch"
        );
    }

    #[test]
    fn follow_up_shortfall_is_not_rescued_by_a_complete_active_cut() {
        let a = session();
        let mut b = a.clone();
        let m = b.workload_boundary.as_mut().unwrap();
        m.active_end_ns = m.receipt.unwrap().completion_latest_ns + 1;
        let s = side(&b);
        assert!(s.history.as_ref().unwrap().reached_requested_end);
        assert_eq!(
            compare(&side(&a), &s, context()).reason,
            "state-follow-up-incomplete"
        );
    }
}
