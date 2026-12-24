// SPDX-License-Identifier: GPL-3.0-or-later
//! A recording of a source that is gone is refused in one line that names the
//! version that recorded it.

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

#[test]
fn a_conversion_journal_names_its_version() {
    let head = "\"schema_version\": \"0.3.2\",";
    let why = "recorded by MemVeil 0.6.1 with the conversion journal, \
               which this version no longer has: read it with MemVeil 0.6.1";
    let made = (VERSION, "\"version\": \"memveil-0.6.1\"");
    // Alone, and with other sources.
    for schema in ["0.2.0", "0.3.3"] {
        let new = format!("\"schema_version\": \"{schema}\", \"journal\": {{\"epoch\": \"1\"}},");
        refused(
            &format!("journal-{schema}"),
            &edited(&[made, (head, &new)]),
            why,
        );
    }
}

#[test]
fn a_shared_buffers_recording_names_its_version() {
    let edits = [
        (VERSION, "\"version\": \"memveil-0.6.0\""),
        ("\"sharing-census\"", "\"heap-dmabuf-objects\""),
    ];
    let why = "recorded by MemVeil 0.6.0 with the source shared-buffers, \
               which this version no longer has: read it with MemVeil 0.6.0";
    refused("buffers", &edited(&edits), why);
}

#[test]
fn a_host_interfaces_recording_names_its_version() {
    let why = "recorded by MemVeil 0.6.1 with the source host-interfaces, \
               which this version no longer has: read it with MemVeil 0.6.1";
    for source in [
        "ghcb-exceptions",
        "tdx-conversions",
        "tdx-ve-metadata",
        "vmbus-channels",
    ] {
        let new = format!("\"{source}\"");
        let made = (VERSION, "\"version\": \"memveil-0.6.1\"");
        let session = edited(&[made, ("\"sharing-census\"", &new)]);
        refused(source, &session, why);
    }
}

#[test]
fn a_version_that_is_none_is_not_repeated() {
    let edits = [
        (VERSION, "\"version\": \"/secret path\""),
        ("\"sharing-census\"", "\"vmbus-channels\""),
    ];
    let why = "recorded by an earlier MemVeil with the source host-interfaces, \
               which this version no longer has: read it with the MemVeil that made it";
    refused("no-version", &edited(&edits), why);
}
