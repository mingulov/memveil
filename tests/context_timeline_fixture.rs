// SPDX-License-Identifier: GPL-3.0-or-later
//! Sealed synthetic context timeline; no data from a measured guest.
use memveil::capture::reader::{default_limits, read_capture};
use memveil::capture::writer::CommittedStream;
use memveil::model::encode::{canonical_commitment, encode_event_line, encode_session};
use memveil::model::event::Event;
use memveil::model::exposure::{ExposureFact, example_quality};
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;
use std::path::Path;

#[test]
fn ordinary_timeline_fixture_is_synthetic_and_reproducible() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/reader/context-timeline-synthetic");
    let mut session = parse_session(include_bytes!("fixtures/reader/exposure-030/session.json"))
        .expect("known synthetic seed");
    assert!(session.synthetic && !session.has_boot_id);
    session.session_id = "synthetic-context-timeline".into();
    session.devices.clear();
    session.cap_attempt_trace.status = "unavailable".into();
    session.cap_attempt_trace.reason = "not sampled by this synthetic control fixture".into();
    session.cap_attempt_trace.hooks.clear();
    session.has_baseline_start_ns = false;
    let start = session.window_start_ns;
    session.window_end_ns = start + 2100;
    let row = &mut session.exposure.sources[0];
    row.source_id = "exposure-context".into();
    row.capability = "exposure-context".into();
    row.subject_id = "guest-configuration".into();
    row.address_namespace = "not_applicable".into();
    row.phase = "observed".into();
    row.status = "partial".into();
    row.reason = "no-safe-source".into();
    row.window_start_ns = start + 20;
    // The instant of the batch is the last one inside; the fourth tick is outside.
    row.window_end_ns = start + 1821;
    row.quality = example_quality();
    session.exposure.samples.clear();

    let mut stream = CommittedStream::new();
    let mut lines = Vec::new();
    let mut seq = 0;
    for (tick, offset) in [100, 350, 1300, 1821].into_iter().enumerate() {
        let mut kinds = vec!["dump-strict", "hibernation-permissive", "module-permissive"];
        if tick == 0 || tick == 2 {
            kinds.push("swap-partition-unknown-resolved-inert");
        }
        for kind in kinds {
            let at = start + offset;
            let mut fact =
                ExposureFact::example(&format!("synthetic-context-{seq}"), "exposure-context", 1);
            fact.operation_id = format!("exposure-context-sample-{tick}");
            fact.kind = kind.into();
            fact.direction = "none".into();
            fact.object_token = Default::default();
            fact.generation = 0;
            fact.length_bytes = Some(0);
            fact.caller_class = "exposure-context-scanner".into();
            fact.observed_start = at;
            fact.observed_end = at;
            fact.observed_uncertainty = 0;
            fact.semantics = "state".into();
            let event = Event {
                session_id: session.session_id.clone(),
                seq,
                ts_ns: start + 1820, // One instant for the entire batch.
                kind: "exposure_fact".into(),
                source_hook: "exposure-context:snapshot".into(),
                source_backend: "snapshot".into(),
                source_correlation: "direct".into(),
                has_fact: true,
                fact,
                ..Event::default()
            };
            let line = encode_event_line(&event).expect("synthetic event encodes");
            stream
                .commit(&line, &event.kind)
                .expect("integrity advances");
            lines.extend(line);
            seq += 1;
        }
    }
    session.integrity = stream.snapshot();
    let canonical = canonical_commitment(&session).expect("canonical commitment");
    session.commitment = sha256_hex(canonical.as_bytes());
    let encoded = encode_session(&session).expect("session encodes");
    if std::env::var_os("MEMVEIL_WRITE_SYNTHETIC_CONTEXT_TIMELINE").is_some() {
        std::fs::create_dir_all(&dir).expect("create synthetic fixture");
        std::fs::write(dir.join("session.json"), &encoded).expect("write synthetic session");
        std::fs::write(dir.join("events.ndjson"), &lines).expect("write synthetic events");
    }
    assert_eq!(
        std::fs::read_to_string(dir.join("session.json")).unwrap(),
        encoded
    );
    assert_eq!(std::fs::read(dir.join("events.ndjson")).unwrap(), lines);
    let mut reader = read_capture(dir.to_str().unwrap(), false, default_limits()).unwrap();
    assert!(reader.session.synthetic && !reader.session.has_boot_id);
    let mut count = 0;
    while reader.has_more().expect("checked read") {
        reader.next_event().expect("valid synthetic event");
        count += 1;
    }
    assert_eq!(count, 14);
    assert!(reader.integrity_verified && reader.commitment_verified);
}
