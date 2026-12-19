// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::region_cleanup::{Decision, TimeRange};
use crate::model::regions::RegionObservation;
use crate::model::session::{Capability, Channel, StopState};
use crate::model::workload::{WorkloadBoundary, WorkloadReceipt};

const MS: u64 = 1_000_000;
const PAGE: u64 = 4096;
const VERIFIED: Verification = Verification {
    events: true,
    metadata: true,
    recovered: false,
};

fn channel() -> Channel {
    Channel {
        status: "complete_for_scope".into(),
        has_loss_count: true,
        ..Channel::default()
    }
}

fn capability() -> Capability {
    Capability {
        status: "verified".into(),
        has_profile_id: true,
        profile_id: PROFILE.into(),
        hooks: vec![HOOK.into()],
        ..Capability::default()
    }
}

fn baseline(offset: u64, length: u64, state: &str) -> RegionObservation {
    RegionObservation {
        region_id: "r1".into(),
        address_space: "guest_physical".into(),
        provenance: BASELINE_PROVENANCE.into(),
        state: state.into(),
        offset,
        length,
        generation: 1,
    }
}

fn session() -> Session {
    let mut s = Session {
        synthetic: true,
        capture_mode: "synthetic".into(),
        has_integrity: true,
        has_commitment: true,
        finalized: true,
        window_start_ns: MS,
        window_end_ns: 81 * MS + 1,
        baseline_complete: true,
        baseline_region_count: 2,
        baseline_regions: vec![
            baseline(0, PAGE, "shared"),
            baseline(PAGE, 2 * PAGE, "private"),
        ],
        cap_region_state: capability(),
        cap_conversion_results: capability(),
        q_baseline: channel(),
        q_detail: channel(),
        q_terminal: channel(),
        stop: StopState {
            outcome: "complete".into(),
            admission_closed: true,
            quiescence_observed: true,
            counters_valid: true,
            ..StopState::default()
        },
        workload_boundary: Some(WorkloadBoundary {
            readiness_ns: MS,
            active_end_ns: 81 * MS,
            requested_follow_up_ns: 70 * MS,
            receipt: Some(WorkloadReceipt {
                completion_earliest_ns: 11 * MS,
                completion_latest_ns: 11 * MS,
                received_ns: 11 * MS,
            }),
            rejected: false,
        }),
        ..Session::default()
    };
    s.commitment.version = "4".into();
    s
}

fn state_event(offset: u64, length: u64, at_ms: u64, requested: &str) -> Event {
    let mut e = Event {
        kind: "transition_result".into(),
        ts_ns: at_ms * MS,
        source_hook: HOOK.into(),
        source_backend: "synthetic".into(),
        source_profile_id: PROFILE.into(),
        source_measurement: "observed".into(),
        source_correlation: "direct".into(),
        ..Event::default()
    };
    e.transition.region_id = "r1".into();
    e.transition.address_space = "guest_physical".into();
    e.transition.has_address_space = true;
    e.transition.resolution = "resolved".into();
    e.transition.has_resolution = true;
    e.transition.requested_state = requested.into();
    e.transition.success = true;
    e.transition.has_return_code = true;
    e.transition.offset = offset;
    e.transition.length = length;
    e
}

fn fast() -> [Event; 3] {
    [
        state_event(PAGE, 2 * PAGE, 3, "shared"),
        state_event(PAGE, PAGE, 9, "private"),
        state_event(2 * PAGE, PAGE, 13, "private"),
    ]
}

fn replay(
    session: &Session,
    verified: Verification,
    rows: &[Event],
) -> Result<SyntheticCleanup, CaptureRefusal> {
    let mut replay = Replay::default();
    for row in rows {
        replay.consume(row);
    }
    replay.finish(session, verified, 10 * MS)
}

#[test]
fn admits_only_complete_verified_synthetic_fixture() {
    let result = replay(&session(), VERIFIED, &fast()).unwrap().summary;
    assert_eq!(result.decision, Decision::WithinLimit);
    assert_eq!(
        result.completed_delay_ns,
        Some(TimeRange {
            earliest_ns: 2 * MS,
            latest_ns: 2 * MS
        })
    );
}

#[test]
fn an_event_digest_or_v3_commitment_does_not_bind_baseline() {
    let valid = session();
    assert_eq!(
        replay(
            &valid,
            Verification {
                metadata: false,
                ..VERIFIED
            },
            &fast()
        ),
        Err(CaptureRefusal::UnverifiedCapture)
    );
    let mut stale = valid;
    stale.commitment.version = "3".into();
    assert_eq!(
        replay(&stale, VERIFIED, &fast()),
        Err(CaptureRefusal::UnverifiedCapture)
    );
}

#[test]
fn labels_and_digests_cannot_qualify_live_physical_state() {
    let mut s = session();
    s.synthetic = false;
    s.capture_mode = "live".into();
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::NoQualifiedLiveSource)
    );
}

#[test]
fn mixed_or_unresolved_events_do_not_disappear_from_cleanup() {
    let mut rows = fast();
    rows[2].source_profile_id = "different-profile".into();
    assert_eq!(
        replay(&session(), VERIFIED, &rows),
        Err(CaptureRefusal::SourceNotAdmitted)
    );
    let mut rows = fast();
    rows[2].transition.resolution = "unresolved".into();
    assert_eq!(
        replay(&session(), VERIFIED, &rows),
        Err(CaptureRefusal::SourceNotAdmitted)
    );
}

#[test]
fn a_committed_gap_is_not_a_proved_coverage_end_marker() {
    let mut rows = fast().to_vec();
    let mut gap = Event {
        kind: "gap".into(),
        ts_ns: 12 * MS,
        ..Event::default()
    };
    gap.gap.channel = "detail".into();
    gap.gap.window_start_ns = MS;
    gap.gap.window_end_ns = 12 * MS;
    rows.push(gap);
    assert_eq!(
        replay(&session(), VERIFIED, &rows),
        Err(CaptureRefusal::DetailNotComplete)
    );
}

#[test]
fn partial_baseline_or_terminal_cannot_qualify_cleanup() {
    let mut s = session();
    s.q_baseline.has_loss_count = false;
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::BaselineNotProved)
    );
    let mut s = session();
    s.stop.quiescence_observed = false;
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::TerminalNotComplete)
    );
}

#[test]
fn receipt_rejection_or_missing_receipt_withholds_cleanup() {
    let mut s = session();
    s.workload_boundary.as_mut().unwrap().rejected = true;
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::BoundaryNotProved)
    );
    s.workload_boundary = None;
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::BoundaryNotProved)
    );
}

#[test]
fn active_horizon_is_not_extended_by_later_events_in_the_capture() {
    let mut s = session();
    s.workload_boundary.as_mut().unwrap().active_end_ns = 12 * MS;
    let r = replay(&s, VERIFIED, &fast()).unwrap().summary;
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.evidence_through_ns, 12 * MS);
    assert_eq!(r.completed_delay_ns, None);
    assert_eq!(r.pending_delay_lower_ns, Some(MS));
}

#[test]
fn does_not_union_two_tokens_without_physical_disjointness_proof() {
    let mut s = session();
    let mut uncertain = baseline(0, PAGE, "private");
    uncertain.region_id = "another-token".into();
    s.baseline_regions.push(uncertain);
    s.baseline_region_count += 1;
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::BaselineNotProved)
    );
}

#[test]
fn does_not_admit_a_state_change_outside_the_committed_baseline() {
    let mut s = session();
    s.baseline_regions[1].length = PAGE;
    assert_eq!(
        replay(&s, VERIFIED, &fast()),
        Err(CaptureRefusal::BaselineNotProved)
    );
}

#[test]
fn independent_non_state_events_cannot_complete_a_cleanup_obligation() {
    let mut rows = fast();
    rows[2].kind = "unmap".into();
    let result = replay(&session(), VERIFIED, &rows).unwrap().summary;
    assert_eq!(result.decision, Decision::BeyondLimit);
    assert_eq!(result.completed_delay_ns, None);
    assert_eq!(result.pending_delay_lower_ns, Some(70 * MS));
}

#[test]
fn foreign_stream_rows_do_not_borrow_its_verified_session() {
    let mut rows = fast();
    rows[1].session_id = "foreign-session".into();
    assert_eq!(
        replay(&session(), VERIFIED, &rows),
        Err(CaptureRefusal::SourceNotAdmitted)
    );
}
