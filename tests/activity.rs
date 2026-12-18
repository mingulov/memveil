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
    assert!(json.contains(r#""attempts":{"lower_ns":"0","upper_ns":"77938414""#));
    assert!(json.contains(r#""executed_copy_bytes":{"lower_ns":"10026249088","upper_ns":"12622171429""#));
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
