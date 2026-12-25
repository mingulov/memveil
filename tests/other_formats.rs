// SPDX-License-Identifier: GPL-3.0-or-later
//! A recording of another format is refused in one line that names the program
//! that made it.

use std::path::{Path, PathBuf};
use std::process::Command;

fn root(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(path)
}

/// Every command that opens a recording refuses `session` with `why`.
fn refused(tag: &str, session: &str, why: &str) {
    let dir = std::env::temp_dir().join(format!("memveil-gone-{tag}-{}", std::process::id()));
    std::fs::create_dir(&dir).expect("directory");
    let old = dir.join("old");
    std::fs::create_dir(&old).expect("recording");
    let events = root("tests/fixtures/reader/exposure-030/events.ndjson");
    std::fs::copy(events, old.join("events.ndjson")).expect("events");
    std::fs::write(old.join("session.json"), session).expect("session");
    let out = dir.join("out");
    let (old, out) = (old.to_str().unwrap(), out.to_str().unwrap());
    for args in [
        &["report", old][..],
        &["top", old],
        &["activity", old],
        &["shared", "--output", out, "--since", old],
    ] {
        let got = Command::new(env!("CARGO_BIN_EXE_memveil"))
            .args(args)
            .output()
            .expect("runs");
        let text = String::from_utf8_lossy(&got.stderr);
        assert_eq!(got.status.code(), Some(2), "{args:?}: {text}");
        assert!(got.stdout.is_empty(), "{args:?}");
        assert_eq!(text.lines().count(), 1, "{args:?}: {text}");
        let end = format!(": session.json: {why}\n");
        assert!(text.ends_with(&end), "{args:?}: {text}");
    }
    std::fs::remove_dir_all(&dir).expect("removed");
}

/// The example recording with other texts in place of some of its own.
fn edited(edits: &[(&str, &str)]) -> String {
    let path = root("tests/fixtures/reader/exposure-030/session.json");
    let mut text = std::fs::read_to_string(path).expect("fixture");
    for (from, to) in edits {
        assert!(text.contains(from), "{from}");
        text = text.replace(from, to);
    }
    text
}

const VERSION: &str = "\"version\": \"0.1.0\"";
const OURS: &str = concat!("memveil-", env!("CARGO_PKG_VERSION"));

fn made_by(maker: &str, tail: &str) -> String {
    format!("made by {maker}, this is {OURS}: read it with that version{tail}")
}

#[test]
fn an_earlier_recording_names_its_program() {
    let made = (VERSION, "\"version\": \"memveil-0.6.1\"");
    for format in ["0.1.7", "0.2.0", "0.3.2", "0.3.3", "0.3.4"] {
        let old = format!("\"schema_version\": \"{format}\"");
        let session = edited(&[made, ("\"schema_version\": \"0.7\"", &old)]);
        refused(format, &session, &made_by("memveil-0.6.1", ""));
    }
    // A real one of 0.2.0.
    let real = root("tests/fixtures/reader/exposure-030-live-a/session.json");
    let real = std::fs::read_to_string(real).expect("recording");
    refused("real", &real, &made_by("memveil-0.2.0", ""));
}

#[test]
fn a_later_recording_names_its_program_and_the_field() {
    let edits = [
        (VERSION, "\"version\": \"memveil-0.7.99\""),
        ("\"sample_id\":", "\"colour\":"),
    ];
    let why = made_by("memveil-0.7.99", " or a newer one");
    refused(
        "field",
        &edited(&edits),
        &format!("unknown field colour: {why}"),
    );
}

#[test]
fn a_program_that_is_none_is_not_repeated() {
    let edits = [
        (VERSION, "\"version\": \"/secret path\""),
        ("\"schema_version\": \"0.7\"", "\"schema_version\": \"9\""),
    ];
    let why = format!("not a recording that {OURS} can read");
    refused("no-version", &edited(&edits), &why);
}
