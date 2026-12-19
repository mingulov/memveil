// SPDX-License-Identifier: GPL-3.0-or-later
//! Native, unprivileged activity analysis on the shipped, immutable captures.
use std::process::Command;

fn run(capture: &str, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_memveil"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(["activity", capture])
        .args(extra)
        .output()
        .unwrap()
}

#[test]
fn historical_retained_burst_and_directional_copy_are_visible() {
    // Independent enumeration of the historical 150.175546150s capture:
    // of 208 attempts, 200 occur in bin 3/16. Their 19,600 requested
    // bytes are distinct from the 43,296 bytes actually copied there.
    let out = run(
        "examples/lifecycle-copy",
        &["--bins", "16", "--format", "json"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(
        json.contains(r#""integrity":"legacy-unverified""#),
        "{json}"
    );
    assert!(json.contains(r#""terminal":"partial""#));
    assert!(json.contains(r#""attempts":208,"requested_bytes":"34490","outbound_bytes":"35002","inbound_bytes":"24784""#));
    assert!(json.contains(r#""peak_attempt_bin":3,"peak_copy_bin":3"#));
    assert!(json.contains(r#""attempts":200,"requested_bytes":"19600","outbound_bytes":"19600","inbound_bytes":"23696""#));
    // Independent exact sliding-window enumeration over 208 retained
    // attempts and 412 copy records gives 66,629,694 and 12,620,531,934 ns.
    // These bounded-memory ranges contain both exact answers.
    assert!(json.contains(r#""attempts":{"lower_ns":"58906369","upper_ns":"67630291""#));
    assert!(
        json.contains(
            r#""executed_copy_bytes":{"lower_ns":"12612811024","upper_ns":"12621025220""#
        )
    );
    assert!(json.contains(r#""active_attempt_bins":4"#));
}

#[test]
fn unselected_copy_never_becomes_a_measured_zero() {
    let a = run("examples/real-capture", &["--format", "json"]);
    assert_eq!(a.status.code(), Some(0));
    let json = String::from_utf8(a.stdout).unwrap();
    assert!(json.contains(
        r#""attempts":30,"requested_bytes":"2940","outbound_bytes":null,"inbound_bytes":null"#
    ));
    assert!(json.contains(r#""peak_attempt_bin":2,"peak_copy_bin":null"#));
    let b = run("examples/ordinary-buffers-synthetic", &["--format", "json"]);
    assert_eq!(b.status.code(), Some(4));
    let json = String::from_utf8(b.stdout).unwrap();
    assert!(json.contains(r#""integrity":"verified""#));
    assert!(json.contains(
        r#""attempts":null,"requested_bytes":null,"outbound_bytes":null,"inbound_bytes":null"#
    ));
    let invalid = run("examples/real-capture", &["--bins", "0"]);
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
}

#[test]
fn pool_windows_retain_cross_channel_late_copies_without_pool_attribution() {
    let output = run(
        "examples/lifecycle-copy",
        &["--pool-windows", "--format", "json"],
    );
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let json = String::from_utf8(output.stdout).unwrap();
    assert!(json.contains(
        r#""pool_windows":{"status":"available","scope":"capture-wide-copy-not-pool-attribution""#
    ));
    assert!(json.contains(r#""endpoints":"equal-used-and-capacity","reported_hiwater":"equal","copy_status":"positive-retained","copy_records":400,"outbound_bytes":"19600","inbound_bytes":"19600","arrived_after_right_sample":319"#));
    assert!(json.contains(r#""endpoints":"equal-used-and-capacity","reported_hiwater":"equal","copy_status":"positive-retained","copy_records":2,"outbound_bytes":"42","inbound_bytes":"64","arrived_after_right_sample":2"#));
    assert!(json.contains(r#""right_sample_ns":null,"endpoints":"right-sample-not-observed""#));
    assert!(json.contains(r#""copy_status":"no-retained-copy-witness""#));
    assert!(
        !String::from_utf8(run("examples/lifecycle-copy", &["--format", "json"]).stdout)
            .unwrap()
            .contains(r#""pool_windows""#)
    );
}

#[test]
fn missing_pool_samples_are_not_zero_utilization_or_no_copy() {
    let out = run(
        "examples/real-capture",
        &["--pool-windows", "--format", "json"],
    );
    assert_eq!(out.status.code(), Some(0));
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(json.contains(
        r#""pool_windows":{"status":"unavailable","reason":"no-supported-pool-samples"}"#
    ));
    assert!(!json.contains(r#""scope":"capture-wide-copy-not-pool-attribution""#));
    let sealed = run(
        "examples/ordinary-buffers-synthetic",
        &["--pool-windows", "--format", "json"],
    );
    assert_eq!(sealed.status.code(), Some(4));
    let json = String::from_utf8(sealed.stdout).unwrap();
    assert!(json.contains(r#""integrity":"verified""#));
    assert!(json.contains(
        r#""pool_windows":{"status":"unavailable","reason":"no-supported-pool-samples"}"#
    ));
}

#[test]
fn ordinary_context_only_distinguishes_sampling_from_io_activity() {
    // Four authored ticks with three control facts each and two extra swap
    // rows. The last three control records are at the excluded source end.
    let out = run(
        "tests/fixtures/reader/context-timeline-synthetic",
        &["--format", "json", "--bins", "4"],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8(out.stdout).unwrap();
    assert!(
        json.contains(r#""sampling_ticks":3,"positive_fact_records":11,"unplaced_fact_records":3"#),
        "{json}"
    );
    assert!(json.contains(r#""attempts":null,"requested_bytes":null"#));
    assert!(json.contains(r#""source_status":"partial""#));
    let text = run(
        "tests/fixtures/reader/context-timeline-synthetic",
        &["--bins", "4"],
    );
    assert!(
        String::from_utf8(text.stdout)
            .unwrap()
            .contains("3 sampler ticks; 11 positive fact records; 3 unplaced")
    );
}

#[test]
fn ordinary_sampling_timing_uses_observation_not_record_envelope_stamps() {
    // Three accepted observation offsets (100, 350, 1300 ns), all emitted
    // in the later batch at +1820 ns. The +1600 ns source edge is excluded.
    let input = "tests/fixtures/reader/context-timeline-synthetic";
    for bins in ["1", "4", "128"] {
        let output = run(input, &["--format", "json", "--bins", bins]);
        assert_eq!(output.status.code(), Some(0));
        let json = String::from_utf8(output.stdout).unwrap();
        assert!(json.contains(concat!(
            r#""retained_point_timing":{"distinct_timestamps":3,"first_offset_ns":"100","last_offset_ns":"1300","after_last_to_capture_end_ns":"800","#,
            r#""longest_between_points":{"from_offset_ns":"350","to_offset_ns":"1300","elapsed_ns":"950"}}"#,
        )), "{json}");
    }
    let output = run(input, &["--bins", "4"]);
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.contains("longest spacing between retained points 950 ns"),
        "{text}"
    );
    assert!(
        text.contains("not evidence of collector downtime"),
        "{text}"
    );
}
