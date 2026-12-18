// SPDX-License-Identifier: GPL-3.0-or-later
//! Deterministic, fully synthetic fixtures for the portable comparison example.
//! No real capture, host identity, payload, or address is used.
use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::exposure::example_quality;
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;
use std::path::Path;
use std::process::Command;

const SESSION: &str = include_str!("fixtures/reader/exposure-030/session.json");
const EVENTS: &str = include_str!("fixtures/reader/exposure-030/events.ndjson");
const OLD_ID: &str = "attempts-3-session";

fn mint(name: &str, used: Option<u64>) -> (String, String) {
    let mut session = parse_session(SESSION.as_bytes()).expect("synthetic base parses");
    assert!(session.synthetic);
    assert_eq!(session.capture_mode, "synthetic");
    session.session_id = format!("example-{name}");
    let events = EVENTS.replace(OLD_ID, &session.session_id).replace(
        "\"schema_version\": \"0.1.1\"",
        "\"schema_version\": \"0.3.0\"",
    );
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    session.q_terminal.status = "complete_for_scope".to_string();
    session.q_terminal.has_loss_count = true;
    session.q_terminal.loss_count = 0;
    let start = session.window_start_ns + 100;
    let end = start + 100;
    let row = &mut session.exposure.sources[0];
    row.window_start_ns = start;
    row.window_end_ns = end;
    row.quality = example_quality();
    let sample = &mut session.exposure.samples[0];
    sample.start_time = start;
    sample.end_time = end;
    sample.scope = "guest-view".to_string();
    sample.bounded = false;
    sample.quality = example_quality();
    sample.counts = match used {
        Some(value) => vec![("pool-used-bytes".to_string(), value)],
        None => vec![("pool-capacity-bytes".to_string(), 65536)],
    };
    session.commitment.version = "3".to_string();
    let canonical = canonical_commitment(&session).expect("synthetic metadata canonicalizes");
    session.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
    session.has_commitment = true;
    (
        encode_session(&session).expect("synthetic session encodes"),
        events,
    )
}

#[test]
fn examples_are_reproducible_and_cli_reports_exact_or_missing() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/observations-compare");
    let cases = [
        ("reference", Some(0)),
        ("changed", Some(4096)),
        ("missing", None),
    ];
    for (name, value) in cases {
        let (session, events) = mint(name, value);
        let dir = root.join(name);
        if std::env::var_os("MEMVEIL_WRITE_SYNTHETIC_EXAMPLES").is_some() {
            std::fs::create_dir_all(&dir).expect("create example directory");
            std::fs::write(dir.join("session.json"), &session).expect("write session");
            std::fs::write(dir.join("events.ndjson"), &events).expect("write events");
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("session.json")).expect("session"),
            session
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("events.ndjson")).expect("events"),
            events
        );
    }
    let bin = env!("CARGO_BIN_EXE_memveil");
    for (right, expected_code, expected_delta) in [
        ("reference", 0, Some("compatible compatible 0 bytes")),
        ("changed", 0, Some("compatible compatible 4096 bytes")),
        ("missing", 4, None),
    ] {
        let output = Command::new(bin)
            .arg("compare")
            .arg(root.join("reference"))
            .arg(root.join(right))
            .args([
                "--left-role",
                "baseline",
                "--right-role",
                "candidate",
                "--left-workload",
                "synthetic-demo",
                "--right-workload",
                "synthetic-demo",
                "--left-epoch",
                "1",
                "--right-epoch",
                "1",
                "--metric",
                "pool-used-bytes",
            ])
            .output()
            .expect("compare runs");
        assert_eq!(
            output.status.code(),
            Some(expected_code),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let text = String::from_utf8_lossy(&output.stdout);
        if let Some(delta) = expected_delta {
            assert!(text.contains(delta), "{text}");
        } else {
            assert!(text.contains("unavailable"), "{text}");
        }
    }
}
