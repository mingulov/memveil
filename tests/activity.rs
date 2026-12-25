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
fn recorded_burst_and_directional_copy_are_visible() {
    // Independent enumeration of the 60 s recording: of 168
    // attempts, 4 writes are in bin 2, the 100 disk reads in bin 5
    // with one copy in each direction, and 64 writes in bin 7.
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
    assert!(json.contains(r#""integrity":"verified""#), "{json}");
    assert!(json.contains(r#""terminal":"complete_for_scope""#));
    assert!(json.contains(r#""attempts":"168","requested_bytes":"688128","outbound_bytes":"688128","inbound_bytes":"409600""#));
    assert!(json.contains(r#""peak_attempt_bin":"5","peak_copy_bin":"5""#));
    assert!(json.contains(r#""attempts":"100","requested_bytes":"409600","outbound_bytes":"409600","inbound_bytes":"409600""#));
    assert!(json.contains(r#""attempts":"64","requested_bytes":"262144","outbound_bytes":"262144","inbound_bytes":"0""#));
    // Independent exact sliding-window enumeration over 168 retained
    // attempts and 268 copy records gives 10,054,849,578 and
    // 10,055,287,797 ns.
    // These bounded-memory ranges contain both exact answers.
    assert!(json.contains(r#""attempts":{"lower_ns":"10050975207","upper_ns":"10054849578""#));
    assert!(
        json.contains(
            r#""executed_copy_bytes":{"lower_ns":"10055244515","upper_ns":"10058502064""#
        )
    );
    assert!(json.contains(r#""active_attempt_bins":"3""#));
}

#[test]
fn unselected_copy_never_becomes_a_measured_zero() {
    let a = run("examples/real-capture", &["--format", "json"]);
    assert_eq!(a.status.code(), Some(0));
    let json = String::from_utf8(a.stdout).unwrap();
    assert!(json.contains(
        r#""attempts":"30","requested_bytes":"122880","outbound_bytes":null,"inbound_bytes":null"#
    ));
    assert!(json.contains(r#""peak_attempt_bin":"2","peak_copy_bin":null"#));
    let b = run(
        "tests/fixtures/reader/census-denied-040-synthetic",
        &["--format", "json"],
    );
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
fn pool_windows_show_copies_between_equal_samples_without_pool_attribution() {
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
    // Each of the three bursts lies between two samples of an empty pool.
    assert!(json.contains(r#""endpoints":"equal-used-and-capacity","reported_hiwater":"not-comparable","copy_status":"positive-retained","copy_records":"4","outbound_bytes":"16384","inbound_bytes":"0","arrived_after_right_sample":"0""#));
    assert!(json.contains(r#""endpoints":"equal-used-and-capacity","reported_hiwater":"not-comparable","copy_status":"positive-retained","copy_records":"200","outbound_bytes":"409600","inbound_bytes":"409600","arrived_after_right_sample":"0""#));
    assert!(json.contains(r#""endpoints":"equal-used-and-capacity","reported_hiwater":"not-comparable","copy_status":"positive-retained","copy_records":"64","outbound_bytes":"262144","inbound_bytes":"0","arrived_after_right_sample":"0""#));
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
    let sealed = run(
        "tests/fixtures/reader/census-denied-040-synthetic",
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
        json.contains(
            r#""sampling_ticks":"3","positive_fact_records":"11","unplaced_fact_records":"3""#
        ),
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
            r#""retained_point_timing":{"distinct_timestamps":"3","first_offset_ns":"100","last_offset_ns":"1300","after_last_to_capture_end_ns":"800","#,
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

#[test]
fn lost_records_make_the_counts_a_lower_bound() {
    const LOST: &str = "tests/fixtures/reader/f8-detail-producer-loss";
    let text = String::from_utf8(run(LOST, &["--bins", "1"]).stdout).unwrap();
    assert!(text.contains(" (9 records known to be lost), "), "{text}");
    let line = "\nThe attempts are at least so many; 9 records were lost.\n";
    assert!(text.contains(line), "{text}");
    let json = String::from_utf8(run(LOST, &["--format", "json"]).stdout).unwrap();
    assert!(json.contains(r#""at_least":["attempts"]"#), "{json}");
    let whole = run("examples/lifecycle-copy", &["--format", "json"]);
    let json = String::from_utf8(whole.stdout).unwrap();
    let want = r#""end_reason":"duration","one_of":null,"at_least":[]"#;
    assert!(json.contains(want), "{json}");
}

#[test]
fn a_sample_is_named_and_its_counts_are_a_lower_bound() {
    const SAMPLED: &str = "tests/fixtures/lifecycle/sampled";
    let line = "\nmappings and copies: 1 of 3\n";
    let text = String::from_utf8(run(SAMPLED, &[]).stdout).unwrap();
    assert!(text.contains(line), "{text}");
    assert!(!text.contains("at least so many"), "{text}");
    let json = String::from_utf8(run(SAMPLED, &["--format", "json"]).stdout).unwrap();
    assert!(
        json.contains(r#""one_of":"3","at_least":["copies","maps"]"#),
        "{json}"
    );
    let whole = "tests/fixtures/lifecycle/mapping-levels";
    let text = String::from_utf8(run(whole, &[]).stdout).unwrap();
    assert!(!text.contains("mappings and copies"), "{text}");
}

#[test]
fn the_page_says_when_and_by_what_it_was_recorded() {
    let page = "tests/fixtures/reader/ev012";
    let text = String::from_utf8(run(page, &[]).stdout).unwrap();
    let line = "\nrecorded  2026-12-25 04:10:00 UTC by memveil 0.1.0\n";
    assert!(text.contains(line), "{text}");
    let json = String::from_utf8(run(page, &["--format", "json"]).stdout).unwrap();
    let want = r#""basis":"retained-events","recorded_by":"memveil 0.1.0","#;
    assert!(json.contains(want), "{json}");
}

#[test]
fn the_json_has_the_head_of_a_report_and_no_bare_number() {
    let head = format!(
        concat!(
            r#"{{"format":"memveil-activity","format_version":"0.7","program_version":"{}","#,
            r#""recorded_at":"2026-12-25T04:10:00Z","session_id":""#
        ),
        env!("CARGO_PKG_VERSION")
    );
    for page in ["ev012", "context-timeline-synthetic", "detail-gap"] {
        let page = format!("tests/fixtures/reader/{page}");
        let args = ["--format", "json", "--pool-windows", "--bins", "2"];
        let json = String::from_utf8(run(&page, &args).stdout).unwrap();
        assert!(json.starts_with(&head), "{json}");
        // No string here has an escaped quote.
        let bare: String = json.split('"').step_by(2).collect();
        assert!(!bare.contains(|c: char| c.is_ascii_digit()), "{bare}");
    }
}

#[test]
fn gap_records_count_as_in_the_report() {
    let page = |name: &str, extra: &[&str]| {
        let out = run(&format!("tests/fixtures/reader/{name}"), extra);
        String::from_utf8(out.stdout).unwrap()
    };
    let json = page("detail-gap", &["--format", "json"]);
    for want in [
        r#""detail":"partial","detail_loss":"2","#,
        r#""at_least":["attempts"]"#,
    ] {
        assert!(json.contains(want), "{json}");
    }
    let json = page("detail-gap-unknown", &["--format", "json"]);
    for want in [
        r#""detail":"partial","detail_loss":null,"#,
        r#""at_least":["attempts"]"#,
    ] {
        assert!(json.contains(want), "{json}");
    }
    let text = page("detail-gap-unknown", &[]);
    let line = "The attempts are at least so many; it is not known how many records were lost.";
    assert!(text.contains(line), "{text}");
}
