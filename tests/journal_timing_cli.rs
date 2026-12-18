// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline journal timing through the public report command.

use std::process::{Command, Output};

fn report(dir: &str, extra: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .args(["report", "--format", "conversion-timing"])
        .args(extra)
        .arg(dir)
        .output()
        .expect("run report")
}

fn output(out: Output, exit: i32) -> String {
    assert_eq!(out.status.code(), Some(exit), "{:?}", out.stderr);
    String::from_utf8(out.stdout).expect("UTF-8 stdout")
}

#[test]
fn verified_matched_wrapper_timing_is_not_a_state_measurement() {
    let body = output(report("tests/fixtures/journal/success", &[]), 0);
    assert!(body.contains("\"kind\":\"conversion-timing\""));
    assert!(body.contains("\"experimental\":true"));
    assert!(body.contains("\"synthetic\":true"));
    assert!(body.contains("\"integrity\":\"verified\""));
    assert!(
        body.contains("\"direction\":\"decrypt\",\"native_outcome\":\"success\",\"samples\":\"1\"")
    );
    assert!(body.contains("\"min_ns\":\"90\",\"max_ns\":\"90\""));
    assert!(body.contains("\"p95_ns\":{\"lower\":\"90\",\"upper\":\"90\"}"));
    assert!(!body.contains("operation_token"));
    assert!(!body.contains("shared_bytes"));
}

#[test]
fn checkpoint_keeps_timing_but_never_terminal_censoring() {
    let body = output(
        report(
            "tests/fixtures/journal/open-checkpoint",
            &["--allow-partial"],
        ),
        4,
    );
    assert!(body.contains("\"integrity\":\"checkpoint_prefix\""));
    assert!(body.contains("\"verified_events\":\"1\""));
    assert!(body.contains("\"censored_operations\":null"));
    assert!(body.contains("\"samples\":\"1\""));
}

#[test]
fn mixed_capture_uses_only_journal_pairs_and_whole_capture_integrity() {
    let body = output(
        report("tests/fixtures/reader/lifetimes-combined-040-a", &[]),
        0,
    );
    assert!(body.contains("\"verified_events\":\"4\""));
    assert_eq!(body.matches("\"samples\":\"1\"").count(), 1);
    assert!(!body.contains("sharing-census"));
}

#[test]
fn non_journal_capture_cannot_be_a_measured_zero() {
    let out = report("tests/fixtures/attempts", &[]);
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires a conversion journal"));
}

#[test]
fn encrypt_pair_does_not_require_a_known_prior_region() {
    let body = output(report("tests/fixtures/journal/orphan-encrypt", &[]), 0);
    assert!(body.contains("\"matched_operations\":\"1\""));
    assert!(body.contains("\"unmatched_exits\":\"0\""));
    assert!(
        body.contains("\"direction\":\"encrypt\",\"native_outcome\":\"success\",\"samples\":\"1\"")
    );
    assert_eq!(body.matches("\"p95_ns\":null").count(), 3);
}

#[test]
fn scope_rejects_an_ordinary_only_option_without_ignoring_it() {
    let out = report(
        "tests/fixtures/journal/success",
        &["--long-lived-after", "1s"],
    );
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&out.stderr).contains("cannot be combined"));
}
