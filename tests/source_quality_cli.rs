// SPDX-License-Identifier: GPL-3.0-or-later
//! Native installed-entry control for the opt-in source qualifier.

use std::process::{Command, Output};

fn report(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("report")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn source_quality_qualified_aggregate_does_not_change_the_global_verdict_or_detail() {
    use memveil::model::encode::{canonical_commitment, encode_session};
    use memveil::model::session::parse_session;
    use memveil::platform::hash::sha256_hex;
    use std::{fs, path::Path};

    // The same synthetic recording with a partial global terminal.
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/ordinary-dma-synthetic");
    let mut session = parse_session(&fs::read(base.join("session.json")).unwrap()).unwrap();
    session.q_terminal.status = "partial".into();
    session.q_terminal.has_loss_count = false;
    session.commitment.sealed_sha256 =
        sha256_hex(canonical_commitment(&session).unwrap().as_bytes());
    let tmp = std::env::temp_dir().join(format!(
        "memveil-test-source-quality-global-{}",
        std::process::id()
    ));
    fs::create_dir(&tmp).unwrap();
    fs::write(tmp.join("session.json"), encode_session(&session).unwrap()).unwrap();
    fs::copy(base.join("events.ndjson"), tmp.join("events.ndjson")).unwrap();
    let dir = tmp.to_str().unwrap();
    let ordinary = report(&["--strict", "--format", "json", dir]);
    assert_eq!(ordinary.status.code(), Some(4));
    assert!(!String::from_utf8_lossy(&ordinary.stdout).contains("\"kind\":\"source-quality\""));

    for (channels, code, verdict) in [
        ("aggregate,terminal", 0, "requirements-met"),
        ("detail,terminal", 4, "withheld"),
    ] {
        let scoped = report(&[
            "--format=source-quality",
            "--source",
            "dma-virtio-paths",
            "--source-profile=ordinary-dma-synthetic",
            "--require-channels",
            channels,
            dir,
        ]);
        assert_eq!(scoped.status.code(), Some(code), "{:?}", scoped.stderr);
        assert!(scoped.stderr.is_empty());
        let body = String::from_utf8(scoped.stdout).unwrap();
        assert!(
            body.contains(&format!("\"verdict\":\"{verdict}\"")),
            "{body}"
        );
        assert!(body.contains("\"capture_verified\":true"), "{body}");
        assert!(
            body.contains(r#""synthetic":true,"provenance":"unbound-declaration""#),
            "{body}"
        );
        assert!(
            body.contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":null}"),
            "{body}"
        );
    }
    fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn source_quality_flags_are_not_silently_accepted_by_other_report_formats() {
    let out = report(&["--source", "dma-virtio-paths", "missing-capture"]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("source quality options require --format source-quality")
    );
}

#[test]
fn whole_report_success_cannot_certify_a_source_with_unknown_terminal_loss() {
    use memveil::model::encode::{canonical_commitment, encode_session};
    use memveil::model::exposure::TERMINAL;
    use memveil::model::session::parse_session;
    use memveil::platform::hash::sha256_hex;
    use std::{fs, path::Path};

    // Weaken only a source in an explicitly synthetic session. The events,
    // declared workload and global terminal status do not change.
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/ordinary-dma-synthetic");
    let mut session = parse_session(&fs::read(base.join("session.json")).unwrap()).unwrap();
    assert!(session.synthetic);
    assert_eq!(session.exposure.sources.len(), 1);
    let channel = &mut session.exposure.sources[0].quality[TERMINAL];
    assert_eq!(channel.loss, Some(0));
    channel.loss = None;
    session.commitment.sealed_sha256 =
        sha256_hex(canonical_commitment(&session).unwrap().as_bytes());
    let dir = std::env::temp_dir().join(format!(
        "memveil-test-source-quality-{}",
        std::process::id()
    ));
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("session.json"), encode_session(&session).unwrap()).unwrap();
    fs::copy(base.join("events.ndjson"), dir.join("events.ndjson")).unwrap();
    let path = dir.to_str().unwrap();
    let global = report(&["--strict", "--format", "json", path]);
    let scoped = report(&[
        "--format",
        "source-quality",
        "--source",
        "dma-virtio-paths",
        "--require-channels",
        "terminal",
        path,
    ]);
    fs::remove_dir_all(&dir).unwrap();
    assert_eq!(global.status.code(), Some(0), "{:?}", global.stderr);
    assert_eq!(scoped.status.code(), Some(4), "{:?}", scoped.stderr);
    let body = String::from_utf8(scoped.stdout).unwrap();
    assert!(
        body.contains(r#""reason":"requested-channel-unproved""#),
        "{body}"
    );
    assert!(body.contains(r#""synthetic":true"#), "{body}");
}
