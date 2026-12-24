// SPDX-License-Identifier: GPL-3.0-or-later
//! Sealed inert reader fixtures for denied census and mixed ordinary context.
use memveil::capture::direct_map::{
    TraversalOutcome, build_traversal_coverage, build_traversal_sample,
};
use memveil::capture::reader::{default_limits, read_capture};
use memveil::capture::writer::CommittedStream;
use memveil::model::encode::{canonical_commitment, encode_event_line, encode_session};
use memveil::model::event::Event;
use memveil::model::exposure::ExposureFact;
use memveil::model::session::{Session, parse_session};
use memveil::platform::hash::sha256_hex;
use std::path::Path;

const PROFILE: &str = "synthetic-ordinary-fixture";
const SEED: &[u8] = include_bytes!("fixtures/reader/exposure-030/session.json");

fn envelope(id: &str) -> Session {
    let mut session = parse_session(SEED).expect("known synthetic seed parses");
    assert!(session.synthetic && !session.has_boot_id);
    session.session_id = id.to_string();
    session.devices.clear();
    session.cap_bounce_attempts.status = "unavailable".to_string();
    session.cap_bounce_attempts.reason = "not recorded in this synthetic fixture".to_string();
    session.cap_bounce_attempts.hooks.clear();
    session.cap_bounce_attempts.has_profile_id = false;
    session.exposure.sources[0].profile_id = PROFILE.to_string();
    session
}

fn denied() -> (Session, Vec<Event>) {
    let mut session = envelope("synthetic-census-denied");
    let start = session.window_start_ns;
    for (sample, from, through) in [
        ("direct-map-baseline", start + 310, start + 320),
        ("direct-map-close", start + 610, start + 623),
    ] {
        let outcome = TraversalOutcome::refused("access-denied", from, through);
        session.exposure.sources.push(build_traversal_coverage(
            &outcome,
            PROFILE,
            "ordinary-linux",
            sample,
        ));
        session
            .exposure
            .samples
            .push(build_traversal_sample(&outcome, sample));
    }
    (session, Vec::new())
}

fn mixed() -> (Session, Vec<Event>) {
    let mut session = envelope("synthetic-mapping-context");
    let start = session.window_start_ns + 700;
    let end = start + 80;
    let mapping = &mut session.exposure.sources[0];
    mapping.source_id = "mapping-inventory-scan".to_string();
    mapping.capability = "mapping-inventory".to_string();
    mapping.subject_id = "guest-kernel-memory-management".to_string();
    mapping.phase = "observed".to_string();
    mapping.window_start_ns = start;
    mapping.window_end_ns = end + 1;
    let mut context = mapping.clone();
    context.source_id = "egress-controls".to_string();
    context.capability = "exposure-context".to_string();
    context.subject_id = "guest-configuration".to_string();
    context.address_namespace = "not_applicable".to_string();
    context.status = "partial".to_string();
    context.reason = "no-safe-source".to_string();
    session.exposure.sources.push(context);

    let mapping = &mut session.exposure.samples[0];
    mapping.sample_id = "mapping-sweep-count".to_string();
    mapping.source_id = "mapping-inventory-scan".to_string();
    mapping.start_time = start;
    mapping.end_time = end;
    mapping.scope = "guest-view".to_string();
    mapping.units = "count".to_string();
    mapping.counts = vec![
        ("mmio-entries".to_string(), 2),
        ("dax-devices".to_string(), 0),
        ("pci-devices".to_string(), 7),
    ];
    mapping.returned = 3;
    let mut context = mapping.clone();
    context.sample_id = "context-resample-count".to_string();
    context.source_id = "egress-controls".to_string();
    context.returned = 2;
    context.counts = vec![("swap-facts".to_string(), 1), ("dump-facts".to_string(), 1)];
    session.exposure.samples.push(context);

    let mut events = Vec::new();
    for (source, hook, kind, semantics) in [
        (
            "mapping-inventory-scan",
            "mapping:snapshot",
            "mmio-entry",
            "inventory",
        ),
        (
            "mapping-inventory-scan",
            "mapping:snapshot",
            "mmio-entry",
            "inventory",
        ),
        (
            "egress-controls",
            "context:snapshot",
            "swap-observed",
            "state",
        ),
        (
            "egress-controls",
            "context:snapshot",
            "dump-observed",
            "state",
        ),
    ] {
        let seq = events.len() as u64;
        let ts = start + seq;
        let mut fact = ExposureFact::example(&format!("synthetic-fact-{seq}"), source, 1);
        fact.kind = kind.to_string();
        fact.semantics = semantics.to_string();
        fact.object_token = Default::default();
        fact.generation = 0;
        fact.length_bytes = Some(0);
        fact.observed_start = ts;
        fact.observed_end = ts;
        events.push(Event {
            session_id: session.session_id.clone(),
            seq,
            ts_ns: ts,
            kind: "exposure_fact".to_string(),
            source_hook: hook.to_string(),
            source_backend: "snapshot".to_string(),
            source_profile_id: PROFILE.to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            exposure_version: true,
            has_fact: true,
            fact,
            ..Event::default()
        });
    }
    (session, events)
}

fn encode(mut session: Session, events: &[Event]) -> (String, Vec<u8>) {
    let mut stream = CommittedStream::new();
    let mut lines = Vec::new();
    for event in events {
        let line = encode_event_line(event).expect("synthetic event encodes");
        stream
            .commit(&line, &event.kind)
            .expect("integrity advances");
        lines.extend(line);
    }
    session.integrity = stream.snapshot();
    session.commitment.version = "3".to_string();
    let canonical = canonical_commitment(&session).expect("synthetic metadata canonicalizes");
    session.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
    session.has_commitment = true;
    (
        encode_session(&session).expect("synthetic session encodes"),
        lines,
    )
}

#[test]
fn inert_ordinary_fixtures_are_reproducible_and_verified() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reader");
    for (dir, (session, events)) in [
        ("census-denied-040-synthetic", denied()),
        ("context-030-synthetic", mixed()),
    ] {
        let (encoded, lines) = encode(session, &events);
        let target = root.join(dir);
        if std::env::var_os("MEMVEIL_WRITE_SYNTHETIC_ORDINARY_FIXTURES").is_some() {
            std::fs::create_dir_all(&target).expect("create synthetic fixture directory");
            std::fs::write(target.join("session.json"), &encoded).expect("write synthetic session");
            std::fs::write(target.join("events.ndjson"), &lines).expect("write synthetic events");
        }
        assert_eq!(
            std::fs::read_to_string(target.join("session.json")).unwrap(),
            encoded
        );
        assert_eq!(std::fs::read(target.join("events.ndjson")).unwrap(), lines);
        let mut reader =
            read_capture(target.to_str().unwrap(), false, default_limits()).expect("reader opens");
        assert!(reader.session.synthetic && !reader.session.has_boot_id);
        let mut count = 0;
        while reader.has_more().expect("checked read") {
            reader.next_event().expect("valid synthetic event");
            count += 1;
        }
        assert_eq!(count, events.len());
        assert!(reader.integrity_verified && reader.commitment_verified);
    }
}

#[test]
fn lines_carry_the_version_of_their_session() {
    let ordinary = "\"bounce_attempt\"";
    for (name, own, other, why) in [
        (
            "exposure-030",
            "0.3.0",
            "0.1.2",
            "event/session schema mode mismatch",
        ),
        (
            "sealed-complete",
            "0.1.2",
            "0.3.0",
            "exposure line without exposure session",
        ),
    ] {
        let from = Path::new("tests/fixtures/reader").join(name);
        let events = std::fs::read_to_string(from.join("events.ndjson")).expect("events");
        for version in [own, other] {
            let lines: Vec<String> = events
                .lines()
                .map(|line| match line.contains(ordinary) {
                    true => line.replacen(own, version, 1),
                    false => line.to_string(),
                })
                .collect();
            assert_eq!(
                lines.join("\n") == events.trim_end(),
                version == own,
                "{name}"
            );
            let dir = std::env::temp_dir().join(format!(
                "memveil-line-version-{name}-{version}-{}",
                std::process::id()
            ));
            std::fs::create_dir(&dir).expect("directory");
            std::fs::copy(from.join("session.json"), dir.join("session.json")).expect("session");
            std::fs::write(dir.join("events.ndjson"), lines.join("\n") + "\n").expect("events");
            let mut reader =
                read_capture(dir.to_str().expect("utf8"), false, default_limits()).expect("opens");
            let mut read = Ok(());
            while read.is_ok() && reader.has_more().unwrap_or(false) {
                read = reader.next_event().map(|_| ());
            }
            std::fs::remove_dir_all(&dir).expect("removed");
            match read {
                Ok(()) => assert_eq!(version, own, "{name}"),
                Err(err) => {
                    assert_eq!(version, other, "{name}: {}", err.message);
                    assert!(err.message.contains(why), "{name}: {}", err.message);
                }
            }
        }
    }
}
