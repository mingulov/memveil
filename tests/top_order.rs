// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline replay scope and retained-before-horizon comparison.
use std::process::{Command, Output};

fn top(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .arg("top")
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn existing_refresh_explicitly_names_file_order_scope() {
    let output = top(&[
        "--full",
        "--no-wait",
        "--interval",
        "25ms",
        "--refresh-range",
        "23000ms:23025ms",
        "examples/lifecycle-copy",
    ]);
    assert_eq!(output.status.code(), Some(0));
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("integrity: unverified replay prefix (file order)"));
    assert!(out.contains("copy_original_to_bounce_bytes = 19378 bytes"));
    assert!(out.contains("copy_original_to_bounce_bytes = 35002 bytes"));
}

#[test]
fn one_horizon_compares_prefix_and_event_time_after_checked_eof() {
    let output = top(&["examples/lifecycle-copy", "--compare-at=23000ms"]);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(out.contains("23000000000 ns from capture start"));
    assert!(out.contains("bounce attempts: 207 / 207 / 0"));
    assert!(out.contains("requested bounce bytes: 34448 / 34448 / 0"));
    assert!(out.contains("executed copy records: 91 / 410 / 319"));
    assert!(out.contains("original-to-bounce bytes: 19378 / 34960 / 15582"));
    assert!(out.contains("bounce-to-original bytes: 9040 / 24720 / 15680"));
    assert!(out.contains("legacy-unverified"));
    assert!(!out.contains("--- refresh"));
}

#[test]
fn unmeasured_source_and_input_failures_are_explicit() {
    let a = top(&["--compare-at", "1s", "examples/real-capture"]);
    assert_eq!(a.status.code(), Some(0));
    let out = String::from_utf8(a.stdout).unwrap();
    assert!(out.contains("executed copy records: not measured"));
    assert!(!out.contains("executed copy records: 0 / 0 / 0"));
    for args in [
        &["--compare-at", "999h", "examples/real-capture"][..],
        &[
            "--compare-at",
            "0",
            "--allow-partial",
            "tests/fixtures/reader/corrupt-tail",
        ],
        &["--compare-at", "1s", "--full", "examples/real-capture"],
    ] {
        let o = top(args);
        assert_eq!(
            o.status.code(),
            Some(2),
            "{args:?} {:?}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert!(o.stdout.is_empty(), "{args:?}");
    }
}

#[test]
fn sealed_and_recovered_sources_are_not_conflated_with_legacy_input() {
    let sealed = top(&["--compare-at", "0", "tests/fixtures/reader/sealed-complete"]);
    assert_eq!(
        sealed.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&sealed.stderr)
    );
    assert!(
        String::from_utf8(sealed.stdout)
            .unwrap()
            .contains("Archive: verified;")
    );
    let recovered = top(&[
        "--compare-at",
        "0",
        "--allow-partial",
        "tests/fixtures/reader/partial-tail",
    ]);
    assert_eq!(
        recovered.status.code(),
        Some(4),
        "{}",
        String::from_utf8_lossy(&recovered.stderr)
    );
    assert!(
        String::from_utf8(recovered.stdout)
            .unwrap()
            .contains("recovered records only")
    );
}

#[test]
fn compare_at_locates_gap_by_payload_not_by_marker_arrival_time() {
    let witness = "tests/fixtures/reader/detail-gap";
    for (offset, line) in [
        (
            "100ms",
            "0 overlapping (0 outside file prefix, 0 with unspecified loss); 1 outside cut; 0 unlocated",
        ),
        (
            "120ms",
            "1 overlapping (1 outside file prefix, 0 with unspecified loss); 0 outside cut; 0 unlocated",
        ),
        (
            "150ms",
            "1 overlapping (1 outside file prefix, 0 with unspecified loss); 0 outside cut; 0 unlocated",
        ),
        (
            "151ms",
            "1 overlapping (0 outside file prefix, 0 with unspecified loss); 0 outside cut; 0 unlocated",
        ),
    ] {
        let o = top(&[witness, "--compare-at", offset]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let out = String::from_utf8(o.stdout).unwrap();
        assert!(out.contains(line), "cut {offset}: {out}");
    }
}

#[test]
fn compare_at_keeps_unknown_detail_loss_and_non_detail_gaps_distinct() {
    for (witness, line) in [
        (
            "tests/fixtures/reader/detail-gap-unknown",
            "1 overlapping (1 outside file prefix, 1 with unspecified loss); 0 outside cut; 0 unlocated",
        ),
        (
            "tests/fixtures/reader/f8-aggregate-gap",
            "0 overlapping (0 outside file prefix, 0 with unspecified loss); 0 outside cut; 0 unlocated",
        ),
    ] {
        let o = top(&[witness, "--compare-at", "120ms"]);
        assert_eq!(
            o.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        let out = String::from_utf8(o.stdout).unwrap();
        assert!(out.contains(line), "{witness}: {out}");
        assert!(out.contains("not counts of lost records"));
    }
}

#[test]
fn compare_at_many_cuts_match_ascending_single_cut_bytes() {
    // All cuts are deliberately given in user order, not output order.
    for (archive, given, ascending) in [
        (
            "examples/lifecycle-copy",
            &["23s", "22950ms", "24s", "22925ms"][..],
            &["22925ms", "22950ms", "23s", "24s"][..],
        ),
        (
            "tests/fixtures/reader/detail-gap-unknown",
            &["151ms", "150ms", "100ms", "0", "120ms"][..],
            &["0", "100ms", "120ms", "150ms", "151ms"][..],
        ),
    ] {
        let mut expected = Vec::new();
        for offset in ascending {
            let single = top(&[archive, "--compare-at", offset]);
            assert_eq!(single.status.code(), Some(0));
            expected.extend(single.stdout);
        }
        let mut args = vec![archive];
        for cut in given {
            args.extend(["--compare-at", cut]);
        }
        let batch = top(&args);
        assert_eq!(
            batch.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&batch.stderr)
        );
        assert_eq!(batch.stdout, expected, "{archive}");
    }
}

#[test]
fn compare_at_refuses_duplicates_over_budget_and_one_invalid_cut_atomically() {
    let capture = "examples/lifecycle-copy";
    for args in [
        vec![capture, "--compare-at=1000ms", "--compare-at", "1s"],
        vec![capture, "--compare-at=1s", "--compare-at", "999h"],
    ] {
        let result = top(&args);
        assert_eq!(result.status.code(), Some(2));
        assert!(result.stdout.is_empty());
    }
    let many: Vec<_> = (0..17).map(|i| format!("--compare-at={i}ms")).collect();
    let mut at_limit = vec![capture];
    at_limit.extend(many[..16].iter().map(String::as_str));
    let result = top(&at_limit);
    assert_eq!(result.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&result.stdout)
            .lines()
            .filter(|line| line.starts_with("Replay comparison at "))
            .count(),
        16
    );
    let mut args = vec![capture];
    args.extend(many.iter().map(String::as_str));
    let result = top(&args);
    assert_eq!(result.status.code(), Some(2));
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("at most 16"));
}
