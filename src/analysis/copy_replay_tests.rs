// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::model::event::parse_event;
use crate::model::session::{Capability, Channel, StopState, parse_session};
use crate::model::workload::{WorkloadBoundary, WorkloadReceipt};

const OK: Verification = Verification {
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

fn capture() -> Session {
    let mut s = Session {
        synthetic: true,
        capture_mode: "synthetic".into(),
        session_id: "controlled-copy".into(),
        window_start_ns: 1,
        window_end_ns: 101,
        has_commitment: true,
        finalized: true,
        copy_capability_binding: true,
        cap_copy_bytes: Capability {
            status: "verified".into(),
            has_profile_id: true,
            profile_id: "controlled-copy-test".into(),
            hooks: vec!["fentry:swiotlb_bounce".into()],
            ..Capability::default()
        },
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
            readiness_ns: 2,
            active_end_ns: 51,
            requested_follow_up_ns: 20,
            rejected: false,
            receipt: Some(WorkloadReceipt {
                completion_earliest_ns: 20,
                completion_latest_ns: 30,
                received_ns: 31,
            }),
        }),
        ..Session::default()
    };
    s.commitment.version = "4".into();
    s
}

fn copy(at: u64, direction: &str, bytes: u64) -> Event {
    let mut e = Event {
        session_id: "controlled-copy".into(),
        kind: "copy".into(),
        ts_ns: at,
        source_hook: "fentry:swiotlb_bounce".into(),
        source_backend: "synthetic".into(),
        source_profile_id: "controlled-copy-test".into(),
        source_measurement: "observed".into(),
        source_correlation: "unpaired".into(),
        ..Event::default()
    };
    e.copy.direction = direction.into();
    e.copy.bytes = bytes;
    e
}

fn replay(s: &Session, evidence: Verification, rows: &[Event]) -> CopyReadout {
    let mut activity = CopyReplay::new(s);
    for e in rows {
        activity.observe(e);
    }
    activity.finish(s, evidence)
}

#[test]
fn recorded_copy_rows_supply_directional_descriptions() {
    let s = parse_session(include_bytes!("../../examples/lifecycle-copy/session.json")).unwrap();
    let mut r = CopyReplay::new(&s);
    for line in include_bytes!("../../examples/lifecycle-copy/events.ndjson").split(|b| *b == b'\n')
    {
        if !line.is_empty() {
            r.observe(&parse_event(line).unwrap());
        }
    }
    let out = r.finish(&s, Verification::default());
    assert_eq!(
        out.capture.retained,
        Some(DirectionalCopies {
            original_to_bounce_records: 168,
            bounce_to_original_records: 100,
            original_to_bounce_bytes: 688_128,
            bounce_to_original_bytes: 409_600,
        })
    );
    assert_eq!(out.capture.refusal, Some(CopyRefusal::WindowUnverified));
}

#[test]
fn unsupported_ordinary_source_is_unavailable_not_zero() {
    let mut s = capture();
    s.cap_copy_bytes = Capability::default();
    let out = replay(&s, OK, &[]);
    assert_eq!(out.capture.retained, None);
    assert_eq!(out.capture.refusal, Some(CopyRefusal::SourceUnavailable));
}

#[test]
fn every_row_of_the_capture_window_is_counted() {
    let rows = [
        copy(31, "bounce_to_original", 800),
        copy(20, "original_to_bounce", 9),
        copy(19, "original_to_bounce", 700),
        copy(1, "original_to_bounce", 10),
        copy(30, "bounce_to_original", 11),
        copy(49, "original_to_bounce", 900),
        copy(50, "bounce_to_original", 12),
    ];
    let r = replay(&capture(), OK, &rows);
    assert_eq!(r.capture.retained.unwrap().original_to_bounce_bytes, 1619);
    assert_eq!(r.capture.retained.unwrap().bounce_to_original_bytes, 823);
}

#[test]
fn explicit_detail_gap_unqualifies_without_dropping_facts() {
    let mut g = Event {
        kind: "gap".into(),
        session_id: "controlled-copy".into(),
        ts_ns: 19,
        ..Event::default()
    };
    g.gap.channel = "detail".into();
    let out = replay(&capture(), OK, &[copy(12, "original_to_bounce", 1024), g]);
    assert_eq!(out.capture.retained.unwrap().original_to_bounce_bytes, 1024);
    assert_eq!(out.capture.refusal, Some(CopyRefusal::CoverageIncomplete));
}

#[test]
fn qualified_zero_and_missing_source_are_distinct() {
    let out = replay(&capture(), OK, &[]);
    assert_eq!(out.capture.retained, Some(DirectionalCopies::default()));
    assert_eq!(out.capture.refusal, None);
}

#[test]
fn changing_an_estimate_does_not_change_executed_copy_bytes() {
    let measured = copy(31, "original_to_bounce", 4096);
    let mut estimated = copy(32, "original_to_bounce", u64::MAX);
    estimated.source_measurement = "inferred".into();
    let r = replay(&capture(), OK, &[measured, estimated]);
    assert_eq!(r.capture.retained.unwrap().original_to_bounce_bytes, 4096);
    assert_eq!(r.capture.refusal, Some(CopyRefusal::SourceMismatch));
}

#[test]
fn an_empty_capture_window_is_not_a_measured_zero() {
    let mut s = capture();
    s.window_end_ns = s.window_start_ns;
    s.workload_boundary = None;
    let r = replay(&s, OK, &[]);
    assert_eq!(r.capture.retained, None);
    assert_eq!(r.capture.refusal, Some(CopyRefusal::WindowMismatch));
}

#[test]
fn older_v4_copy_metadata_cannot_qualify_the_descriptive_rows() {
    let mut s = capture();
    s.copy_capability_binding = false;
    let r = replay(&s, OK, &[copy(31, "original_to_bounce", 4096)]);
    assert_eq!(r.capture.retained.unwrap().original_to_bounce_bytes, 4096);
    assert_eq!(r.capture.refusal, Some(CopyRefusal::CapabilityUnbound));
}

#[test]
fn first_run_retains_repeated_copy_work_without_attributing_pool_state_or_enabling_pass() {
    use crate::analysis::first_run::project_copy;
    use crate::model::report::Report;

    let mut s = capture();
    s.q_detail.status = "partial".into();
    s.q_detail.loss_count = 64;
    let rep = Report {
        session_id: s.session_id.clone(),
        synthetic: true,
        integrity_status: "verified".into(),
        commitment_status: "verified".into(),
        window_start_ns: 1,
        window_end_ns: 101,
        ..Report::default()
    };
    // Two distinct executed event rows, same operation lineage. Both are
    // work. Neither is equivalent to another conversion or unique data.
    let mut first = copy(12, "original_to_bounce", 40 * 1024);
    first.copy.operation_id = "same-operation".into();
    first.seq = 1;
    let mut second = first.clone();
    second.seq = 2;
    second.ts_ns = 13;
    let measured = replay(&s, OK, &[first.clone(), second]);
    let rows = project_copy(&rep, &s, Some(&measured));
    assert_eq!(
        rows[0].observations,
        vec![("retained-records", 2), ("retained-copy-bytes", 80 * 1024)]
    );
    assert_eq!(rows[0].outcome, "retained-lower-bound");
    assert_eq!(rows[0].scope, "guest-wide.retained-copy-records");
    assert_eq!(rows[1].outcome, "unknown");
    assert!(rows[1].observations.is_empty());
    assert_eq!(
        measured.capture.refusal,
        Some(CopyRefusal::CoverageIncomplete)
    );

    for (device, matched_key) in [(true, false), (true, true), (false, true)] {
        let mut filtered = s.clone();
        filtered.has_filter_device = device;
        filtered.filter_matched_key = matched_key;
        let reverse = copy(16, "bounce_to_original", 1024);
        let counts = replay(&filtered, OK, &[first.clone(), reverse]);
        for row in project_copy(&rep, &filtered, Some(&counts)) {
            assert_eq!(row.scope, "guest-wide.retained-copy-records");
            assert_eq!(row.outcome, "observed");
        }
    }

    let one = replay(&s, OK, std::slice::from_ref(&first));
    assert_eq!(
        project_copy(&rep, &s, Some(&one))[0].observations[1].1,
        40 * 1024
    );
    // Missing binding keeps raw notes descriptive even if the bytes are
    // locally verified. A complete recorder plus no events is not exercise.
    let mut unbound = s.clone();
    unbound.copy_capability_binding = false;
    let retained = replay(&unbound, OK, &[first]);
    assert_eq!(
        project_copy(&rep, &unbound, Some(&retained))[0].outcome,
        "observed"
    );
    let s = capture();
    let quiet = replay(&s, OK, &[]);
    assert_eq!(quiet.capture.refusal, None);
    assert!(
        project_copy(&rep, &s, Some(&quiet))
            .iter()
            .all(|r| r.outcome == "unknown")
    );
}

#[test]
fn bound_native_copy_supports_only_retained_observations() {
    let mut s = capture();
    s.synthetic = false;
    s.capture_mode = "live".into();
    s.cap_copy_bytes.status = "partial".into();
    let mut event = copy(19, "original_to_bounce", 81920);
    event.source_backend = "tracing".into();
    let read = |s: &Session| replay(s, OK, std::slice::from_ref(&event));
    assert!(!read(&s).positive_capture_bound);
    s.cap_copy_bytes.hooks.push("fexit:swiotlb_bounce".into());
    let bound = read(&s);
    assert!(bound.positive_capture_bound);
    assert!(bound.capture.refusal.is_some());
    assert!(!replay(&s, OK, &[]).positive_capture_bound);
    assert!(
        !replay(
            &s,
            Verification {
                recovered: true,
                ..OK
            },
            std::slice::from_ref(&event)
        )
        .positive_capture_bound
    );
    s.q_detail.loss_count = 1;
    s.stop.quiescence_observed = false;
    assert!(read(&s).positive_capture_bound);
    let mut bad = event.clone();
    bad.source_profile_id = "other".into();
    assert!(!replay(&s, OK, &[bad]).positive_capture_bound);
    for change in [
        |s: &mut Session| s.cap_copy_bytes.hooks.reverse(),
        |s: &mut Session| s.copy_capability_binding = false,
        |s: &mut Session| s.has_filter_device = true,
        |s: &mut Session| s.cap_copy_bytes.status = "unavailable".into(),
        |s: &mut Session| s.synthetic = true,
        |s: &mut Session| s.workload_boundary = None,
    ] {
        let mut bad = s.clone();
        change(&mut bad);
        assert!(!read(&bad).positive_capture_bound);
    }
}
