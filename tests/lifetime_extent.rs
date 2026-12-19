// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline completed-mapping extent-time, strictly opt-in.
use std::process::{Command, Output};

fn report(fixture: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["report", "--format", "json"])
        .args(extra)
        .arg(fixture)
        .output()
        .unwrap()
}

#[test]
fn extent_time_historical_completed_total_is_exact_and_opt_in() {
    let output = report("examples/lifecycle-copy", &["--long-lived-after", "1s"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(
        out.contains("mapping_extent_time_qualified_pairs"),
        "extent-time row missing"
    );
    assert!(out.contains(
        r#""name": "mapping_extent_time_qualified_pairs", "value": "208", "unit": "count""#
    ));
    assert!(out.contains("41508286502982 byte-ns total"));
    assert!(out.contains("41067514703872 byte-ns from 1 pair(s) at or above 1000000000 ns"));
    assert!(out.contains(
        "208 qualified pair(s), 0 unqualified completed pair(s), 0 unresolved observed birth(s)"
    ));
    assert!(out.contains("not unique bytes or physical residency"));
    let short = report("examples/lifecycle-copy", &["--long-lived-after", "1ms"]);
    assert_eq!(short.status.code(), Some(0));
    let out = String::from_utf8(short.stdout).unwrap();
    assert!(out.contains("41503708633932 byte-ns from 3 pair(s) at or above 1000000 ns"));
    let plain = report("examples/lifecycle-copy", &[]);
    assert_eq!(plain.status.code(), Some(0));
    assert!(
        !String::from_utf8(plain.stdout)
            .unwrap()
            .contains("mapping_extent_time_qualified_pairs")
    );
}

#[test]
fn extent_time_missing_mapping_evidence_is_not_a_measured_zero() {
    let output = report("examples/real-capture", &["--long-lived-after", "1s"]);
    assert_eq!(output.status.code(), Some(0));
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("mapping_extent_time_qualified_pairs"));
    assert!(out.contains(r#""name": "mapping_extent_time_qualified_pairs", "value": null"#));
    assert!(out.contains("unavailable: no qualified completed pairs"));
    assert!(!out.contains("0 byte-ns total"));
}
