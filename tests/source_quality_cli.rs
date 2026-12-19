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
    let dir = "examples/ordinary-buffers-synthetic";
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
            "heap-dmabuf-objects",
            "--source-profile=ordinary-buffers-synthetic",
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
