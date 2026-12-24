// SPDX-License-Identifier: GPL-3.0-or-later
//! The pool and event-count sweep of a capture's end.

use memveil::capture::exposure_census::{SweepInput, sweep_census};
use memveil::model::exposure::{DETAIL, TERMINAL};

fn sweep_input() -> SweepInput {
    SweepInput {
        pool_used_bytes: Some(1024),
        pool_capacity_bytes: Some(4096),
        pool_hiwater_bytes: Some(2048),
        pool_residual: String::new(),
        attempts: Some(10),
        bounced_bytes: Some(40960),
        bounced_overflowed: false,
        maps: Some(7),
        unmaps: Some(6),
        copies: Some(3),
        loss_measured: Some(0),
        session_detail_complete: true,
        terminal_status: "complete_for_scope".to_string(),
        terminal_loss: Some(0),
        profile_id: "prof-1".to_string(),
        platform_cell: "ordinary-linux".to_string(),
        window_start_ns: 100,
        window_end_ns: 200,
    }
}

#[test]
fn sweep_full_window_is_available() {
    let out = sweep_census(&sweep_input());
    assert_eq!(out.coverage.status, "available");
    assert_eq!(out.coverage.reason, "none");
    assert_eq!(out.coverage.source_id, "sharing-census");
    assert_eq!(out.coverage.capability, "census");
    assert_eq!(out.samples.len(), 2);
    assert_eq!(out.samples[0].units, "bytes");
    assert_eq!(out.samples[0].counts.len(), 4);
    assert_eq!(out.samples[0].visited, 4);
    assert_eq!(out.samples[0].returned, 4);
    assert_eq!(out.samples[1].units, "count");
    assert_eq!(out.samples[1].counts.len(), 4);
    assert_eq!(out.samples[1].returned, 4);
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_census_only_run_is_partial_without_channels() {
    // No event channels ran: pool classes known, event
    // classes unknown with the channel residual. Nothing
    // is zeroed.
    let mut input = sweep_input();
    input.attempts = None;
    input.bounced_bytes = None;
    input.maps = None;
    input.unmaps = None;
    input.copies = None;
    input.loss_measured = None;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "partial");
    assert_eq!(out.coverage.reason, "channel-not-recorded");
    assert_eq!(out.samples[0].counts.len(), 3);
    assert_eq!(out.samples[0].returned, 3);
    assert!(out.samples[1].counts.is_empty());
    assert_eq!(out.samples[1].returned, 0);
    assert_eq!(out.samples[1].visited, 4);
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_denied_pool_maps_residual_first() {
    // Unreadable pool halves omit their classes; the first
    // class in sweep order names the coverage residual.
    let mut input = sweep_input();
    input.pool_used_bytes = None;
    input.pool_capacity_bytes = None;
    input.pool_hiwater_bytes = None;
    input.pool_residual = "denied".to_string();
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "partial");
    assert_eq!(out.coverage.reason, "access-denied");
    assert_eq!(out.samples[0].counts.len(), 1);
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_without_a_tracked_peak_is_partial() {
    let mut input = sweep_input();
    let all = sweep_census(&input).samples[0].counts.len();
    input.pool_hiwater_bytes = None;
    input.pool_residual = "untracked".to_string();
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "partial");
    assert_eq!(out.coverage.reason, "no-safe-source");
    // Only the peak is missing.
    assert_eq!(out.samples[0].counts.len(), all - 1);
    out.coverage.validate().expect("coverage validates");
}

#[test]
fn sweep_byte_overflow_quarantines() {
    // Counted attempts with unsummable bytes mean the sum
    // overflowed: the class is held out, never wrapped.
    let mut input = sweep_input();
    input.bounced_bytes = None;
    input.bounced_overflowed = true;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "partial");
    assert_eq!(out.coverage.reason, "quarantined");
    assert!(
        !out.samples[0]
            .counts
            .iter()
            .any(|(name, _)| name == "bounced-bytes")
    );
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_attempts_without_lifecycle_omit_bounced() {
    // Attempts ran but outcomes were never recorded: the
    // bounced class stays unknown with the channel
    // residual, never requested bytes, never quarantined.
    let mut input = sweep_input();
    input.bounced_bytes = None;
    input.bounced_overflowed = false;
    input.maps = None;
    input.unmaps = None;
    input.copies = None;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "partial");
    assert_eq!(out.coverage.reason, "channel-not-recorded");
    assert!(
        !out.samples[0]
            .counts
            .iter()
            .any(|(name, _)| name == "bounced-bytes")
    );
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_unknown_loss_degrades_detail() {
    // Every class known but the loss legs unresolved:
    // coverage stays available (every class produced a
    // value) while detail and aggregate degrade to
    // partial with unknown loss. Zero is never claimed
    // from unmeasured legs.
    let mut input = sweep_input();
    input.loss_measured = None;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "available");
    assert_eq!(out.coverage.quality[DETAIL].status, "partial");
    assert_eq!(out.coverage.quality[DETAIL].loss, None);
    for sample in &out.samples {
        assert_eq!(sample.quality[DETAIL].loss, None);
    }
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_positive_loss_degrades_detail() {
    // Every class known with measured-positive loss:
    // detail carries the count under partial, never
    // complete.
    let mut input = sweep_input();
    input.loss_measured = Some(3);
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "available");
    assert_eq!(out.coverage.quality[DETAIL].status, "partial");
    assert_eq!(out.coverage.quality[DETAIL].loss, Some(3));
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_open_session_detail_degrades_detail() {
    // Every class known with measured-zero loss, but the
    // session detail never closed (lower bounds,
    // unverified liveness, silent hooks): the census
    // cannot out-claim the detail accounting, so detail
    // stays partial even at loss zero.
    let mut input = sweep_input();
    input.session_detail_complete = false;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "available");
    assert_eq!(out.coverage.quality[DETAIL].status, "partial");
    assert_eq!(out.coverage.quality[DETAIL].loss, Some(0));
    for sample in &out.samples {
        assert_eq!(sample.quality[DETAIL].status, "partial");
    }
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_terminal_copies_session() {
    // The census terminal never claims better settlement
    // than the capture proved: an unsettled session
    // yields an unsettled census terminal on coverage
    // and on both samples.
    let mut input = sweep_input();
    input.terminal_status = "partial".to_string();
    input.terminal_loss = None;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.quality[TERMINAL].status, "partial");
    assert_eq!(out.coverage.quality[TERMINAL].loss, None);
    for sample in &out.samples {
        assert_eq!(sample.quality[TERMINAL].status, "partial");
    }
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_nothing_known_is_unavailable() {
    let mut input = sweep_input();
    input.pool_used_bytes = None;
    input.pool_capacity_bytes = None;
    input.pool_hiwater_bytes = None;
    input.pool_residual = "absent".to_string();
    input.attempts = None;
    input.bounced_bytes = None;
    input.maps = None;
    input.unmaps = None;
    input.copies = None;
    input.loss_measured = None;
    let out = sweep_census(&input);
    assert_eq!(out.coverage.status, "unavailable");
    assert_eq!(out.coverage.reason, "no-safe-source");
    assert!(out.samples[0].counts.is_empty());
    assert!(out.samples[1].counts.is_empty());
    out.coverage.validate().expect("coverage validates");
    for sample in &out.samples {
        sample.validate().expect("sample validates");
    }
}

#[test]
fn sweep_phase_freeze_keeps_pre_attach() {
    // Frozen meanings: the close-time pool sweep keeps its
    // historical wire ids (source/subject/phase) byte for
    // byte; only the documented meaning is re-frozen as a
    // close-time interval sweep, never a true pre-attach
    // baseline. The true baseline is direct-map-census.
    use memveil::capture::exposure_census::{
        SWEEP_NAMESPACE, SWEEP_PHASE, SWEEP_SCOPE, SWEEP_SOURCE_ID, SWEEP_SUBJECT_ID,
    };
    assert_eq!(SWEEP_SOURCE_ID, "sharing-census");
    assert_eq!(SWEEP_SUBJECT_ID, "guest-direct-map");
    assert_eq!(SWEEP_PHASE, "pre_attach");
    assert_eq!(SWEEP_NAMESPACE, "guest_physical");
    assert_eq!(SWEEP_SCOPE, "guest-view");
    let out = sweep_census(&sweep_input());
    assert_eq!(out.coverage.phase, "pre_attach");
}

#[test]
fn traversal_source_accepted_under_census() {
    // The reserved-id direct-map traversal source reads as
    // census-owned. Regresses if the model drops it.
    use memveil::model::exposure::source_capability;
    assert_eq!(source_capability("direct-map-census"), Some("census"));
}

#[test]
fn synthetic_pressure_sweep_is_exact_nonzero() {
    // Explicit scripted attempts and a pool sample exercise the same
    // nonzero sweep classes without claiming a live workload.
    use memveil::capture::reader::{default_limits, read_capture};
    use memveil::model::session::parse_session;
    let path = "tests/fixtures/reader/census-pressure-synthetic";
    let bytes = std::fs::read(format!("{path}/session.json")).expect("fixture reads");
    let session = parse_session(&bytes).expect("synthetic session parses");
    assert!(session.synthetic);
    let bytes_sample = session
        .exposure
        .samples
        .iter()
        .find(|sample| sample.sample_id == "census-sweep-bytes")
        .expect("byte sample recorded");
    let get = |name: &str| {
        bytes_sample
            .counts
            .iter()
            .find(|(other, _)| other == name)
            .unwrap_or_else(|| panic!("class {name} recorded"))
            .1
    };
    assert_eq!(get("pool-capacity-bytes"), 67108864);
    assert_eq!(get("pool-hiwater-bytes"), 4096);
    assert_eq!(get("pool-used-bytes"), 4096);
    let count_sample = session
        .exposure
        .samples
        .iter()
        .find(|sample| sample.sample_id == "census-sweep-count")
        .expect("count sample recorded");
    let attempts = count_sample
        .counts
        .iter()
        .find(|(name, _)| name == "bounce-attempts")
        .expect("attempts recorded")
        .1;
    assert_eq!(attempts, 300);

    let mut replay = read_capture(path, false, default_limits()).expect("open synthetic capture");
    let (mut replayed_attempts, mut pool_samples) = (0, 0);
    while replay.has_more().expect("check replay") {
        let event = replay.next_event().expect("replay event");
        match event.kind.as_str() {
            "bounce_attempt" => replayed_attempts += 1,
            "pool_sample" => pool_samples += 1,
            kind => panic!("unexpected fixture event {kind}"),
        }
    }
    assert_eq!((replayed_attempts, pool_samples), (attempts, 1));
    assert!(replay.integrity_verified && replay.commitment_verified);
}

#[test]
fn old_pre_attach_capture_replays_recorded_meanings() {
    // Backward replay: the recorded 0.3.0 capture keeps its
    // sweep row under the recorded wire meanings.
    use memveil::model::session::parse_session;
    let bytes = std::fs::read("tests/fixtures/reader/exposure-030-live-a/session.json")
        .expect("fixture reads");
    let session = parse_session(&bytes).expect("recorded session parses");
    assert!(session.has_exposure);
    assert_eq!(session.exposure.sources.len(), 1);
    let source = &session.exposure.sources[0];
    assert_eq!(source.source_id, "sharing-census");
    assert_eq!(source.phase, "pre_attach");
    assert_eq!(session.exposure.samples.len(), 2);
}
