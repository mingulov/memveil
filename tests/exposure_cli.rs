// SPDX-License-Identifier: GPL-3.0-or-later
//! CLI capability selection and compare-verb exits: contract tests.
//!
//! The module resolves through the wired library as
//! `cli::compare`. Each test mirrors one golden
//! fixture under tests/exposure/fixtures/cli/ and names its
//! case id; the Python golden suite checks that coupling so
//! the two sides cannot drift apart.

use memveil::cli::compare::{
    CompareRequest, MetricVerdict, RunOutcome, SelectionOutcome, SelectionRequest,
    exit_for_outcome, resolve_cli_selection, resolve_compare,
};

fn request(caps: Option<&str>, device: Option<&str>, legacy: bool) -> SelectionRequest {
    SelectionRequest {
        capabilities: caps.map(str::to_string),
        device: device.map(str::to_string),
        legacy,
    }
}

fn expect_selected(
    outcome: &SelectionOutcome,
    selected: &[&str],
    hook: bool,
    device: Option<&str>,
) {
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_OK);
    assert_eq!(outcome.reason, None);
    assert_eq!(
        outcome.selected,
        selected
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(outcome.requires_attempt_hook, hook);
    assert_eq!(outcome.device, device.map(str::to_string));
}

fn expect_channel_refusal(outcome: &SelectionOutcome, selected: &[&str], hook: bool) {
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_REFUSAL);
    assert_eq!(outcome.reason.as_deref(), Some("no-record-channel"));
    assert_eq!(
        outcome.selected,
        selected
            .iter()
            .map(|name| name.to_string())
            .collect::<Vec<_>>()
    );
    assert_eq!(outcome.requires_attempt_hook, hook);
}

fn expect_parse_refusal(outcome: &SelectionOutcome, reason: &str) {
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some(reason));
    assert!(outcome.selected.is_empty());
    assert!(!outcome.requires_attempt_hook);
    assert_eq!(outcome.device, None);
}

// case: default-selection
#[test]
fn absent_list_selects_the_default_channel() {
    let outcome = resolve_cli_selection(&request(None, None, false));
    expect_selected(&outcome, &["attempt-trace"], true, None);
}

// case: legacy-default
#[test]
fn legacy_default_keeps_the_attempt_dependency() {
    let outcome = resolve_cli_selection(&request(None, None, true));
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_OK);
    assert_eq!(outcome.selected, vec!["attempt-trace".to_string()]);
    assert!(outcome.requires_attempt_hook);
}

// case: all-channels
#[test]
fn all_expands_to_the_ordinary_channels_only() {
    let outcome = resolve_cli_selection(&request(Some("all"), None, false));
    expect_selected(
        &outcome,
        &["attempt-trace", "mapping-lifecycle", "copy-actual"],
        true,
        None,
    );
}

// case: attempt-alone
#[test]
fn attempt_channel_selects_alone() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), None, false));
    expect_selected(&outcome, &["attempt-trace"], true, None);
}

// case: lifecycle-alone
#[test]
fn lifecycle_without_attempt_refuses() {
    let outcome = resolve_cli_selection(&request(Some("mapping-lifecycle"), None, false));
    expect_parse_refusal(&outcome, "attempt-trace-required");
}

// case: copy-alone
#[test]
fn copy_without_attempt_refuses() {
    let outcome = resolve_cli_selection(&request(Some("copy-actual"), None, false));
    expect_parse_refusal(&outcome, "attempt-trace-required");
}

// case: duplicates-first-wins
#[test]
fn repeated_names_collapse_to_first_order() {
    let outcome = resolve_cli_selection(&request(
        Some("attempt-trace,attempt-trace,mapping-lifecycle"),
        None,
        false,
    ));
    expect_selected(
        &outcome,
        &["attempt-trace", "mapping-lifecycle"],
        true,
        None,
    );
}

// case: strict-no-spaces
#[test]
fn spaced_items_are_unknown() {
    let outcome = resolve_cli_selection(&request(
        Some("attempt-trace, mapping-lifecycle"),
        None,
        false,
    ));
    expect_parse_refusal(&outcome, "unknown-capability");
}

// case: journal-alone
#[test]
fn journal_channel_parses_without_the_hook() {
    let outcome = resolve_cli_selection(&request(Some("conversion-journal"), None, false));
    expect_channel_refusal(&outcome, &["conversion-journal"], false);
}

// case: observe-alone
#[test]
fn observe_channel_parses_without_the_hook() {
    let outcome = resolve_cli_selection(&request(Some("conversion-observe"), None, false));
    expect_channel_refusal(&outcome, &["conversion-observe"], false);
}

// case: journal-pair
#[test]
fn journal_pair_parses_without_the_hook() {
    let outcome = resolve_cli_selection(&request(
        Some("conversion-journal,conversion-observe"),
        None,
        false,
    ));
    expect_channel_refusal(
        &outcome,
        &["conversion-journal", "conversion-observe"],
        false,
    );
}

// case: mixed-ordinary-journal
#[test]
fn mixed_list_keeps_the_attempt_dependency() {
    let outcome = resolve_cli_selection(&request(
        Some("attempt-trace,conversion-journal"),
        None,
        false,
    ));
    expect_channel_refusal(&outcome, &["attempt-trace", "conversion-journal"], true);
}

// case: attempt-required-beats-channel
#[test]
fn missing_attempt_beats_the_channel_refusal() {
    let outcome = resolve_cli_selection(&request(
        Some("mapping-lifecycle,conversion-journal"),
        None,
        false,
    ));
    expect_parse_refusal(&outcome, "attempt-trace-required");
}

// case: unknown-capability
#[test]
fn invented_names_refuse_as_unknown() {
    let outcome = resolve_cli_selection(&request(Some("census-2"), None, false));
    expect_parse_refusal(&outcome, "unknown-capability");
}

// case: dma-selected
#[test]
fn shipped_dma_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("dma-paths"), None, false));
    expect_selected(&outcome, &["dma-paths"], false, None);
}

// case: shared-buffers-selected
#[test]
fn shipped_shared_buffers_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("shared-buffers"), None, false));
    expect_selected(&outcome, &["shared-buffers"], false, None);
}

// case: mixed-ordinary-host
#[test]
fn mixed_ordinary_host_selects_with_hook() {
    let outcome =
        resolve_cli_selection(&request(Some("attempt-trace,host-interfaces"), None, false));
    expect_selected(&outcome, &["attempt-trace", "host-interfaces"], true, None);
}

// case: census-selected
#[test]
fn shipped_census_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("census"), None, false));
    expect_selected(&outcome, &["census"], false, None);
}

// case: mixed-ordinary-census
#[test]
fn mixed_ordinary_census_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,census"), None, false));
    expect_selected(&outcome, &["attempt-trace", "census"], true, None);
}

// case: mixed-ordinary-dma
#[test]
fn mixed_ordinary_dma_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,dma-paths"), None, false));
    expect_selected(&outcome, &["attempt-trace", "dma-paths"], true, None);
}

// case: mixed-ordinary-shared-buffers
#[test]
fn mixed_ordinary_shared_buffers_selects_with_hook() {
    let outcome =
        resolve_cli_selection(&request(Some("attempt-trace,shared-buffers"), None, false));
    expect_selected(&outcome, &["attempt-trace", "shared-buffers"], true, None);
}

// case: mapping-selected
#[test]
fn shipped_mapping_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("mapping-inventory"), None, false));
    expect_selected(&outcome, &["mapping-inventory"], false, None);
}

// case: mixed-ordinary-mapping
#[test]
fn mixed_ordinary_mapping_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(
        Some("attempt-trace,mapping-inventory"),
        None,
        false,
    ));
    expect_selected(
        &outcome,
        &["attempt-trace", "mapping-inventory"],
        true,
        None,
    );
}

// case: context-selected
#[test]
fn shipped_context_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("exposure-context"), None, false));
    expect_selected(&outcome, &["exposure-context"], false, None);
}

// case: mixed-ordinary-context
#[test]
fn mixed_ordinary_context_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(
        Some("attempt-trace,exposure-context"),
        None,
        false,
    ));
    expect_selected(&outcome, &["attempt-trace", "exposure-context"], true, None);
}

// case: host-selected
#[test]
fn shipped_host_selects_cleanly() {
    // host-interfaces shipped its adapter: every planned
    // id selects cleanly now, and the unwired loop it once
    // pinned retires with no unwired id left.
    let outcome = resolve_cli_selection(&request(Some("host-interfaces"), None, false));
    expect_selected(&outcome, &["host-interfaces"], false, None);
    for id in [
        "census",
        "object-lifetimes",
        "dma-paths",
        "shared-buffers",
        "host-interfaces",
        "mapping-inventory",
        "exposure-context",
    ] {
        let outcome = resolve_cli_selection(&request(Some(id), None, false));
        expect_selected(&outcome, &[id], false, None);
    }
}

// case: bad-list-empty-item
#[test]
fn trailing_comma_refuses() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,"), None, false));
    expect_parse_refusal(&outcome, "bad-capability-list");
}

// case: explicit-empty-list
#[test]
fn explicit_empty_list_refuses() {
    let outcome = resolve_cli_selection(&request(Some(""), None, false));
    expect_parse_refusal(&outcome, "empty-capability-list");
}

// case: unknown-beats-device
#[test]
fn unknown_name_beats_a_bad_device() {
    let outcome = resolve_cli_selection(&request(Some("bogus"), Some(""), false));
    expect_parse_refusal(&outcome, "unknown-capability");
}

// case: device-accepted
#[test]
fn device_filter_selects_with_ordinary_channels() {
    let outcome =
        resolve_cli_selection(&request(Some("attempt-trace"), Some("0000:00:1f.2"), false));
    expect_selected(&outcome, &["attempt-trace"], true, Some("0000:00:1f.2"));
}

// case: device-256-chars
#[test]
fn longest_device_name_selects() {
    let name = "d".repeat(256);
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some(&name), false));
    expect_selected(&outcome, &["attempt-trace"], true, Some(&name));
}

// case: device-empty
#[test]
fn empty_device_refuses() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some(""), false));
    expect_parse_refusal(&outcome, "invalid-device");
}

// case: device-too-long
#[test]
fn overlong_device_refuses() {
    let name = "d".repeat(257);
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some(&name), false));
    expect_parse_refusal(&outcome, "invalid-device");
}

// case: device-hides-global
#[test]
fn device_filter_refuses_journal_channels() {
    let outcome = resolve_cli_selection(&request(Some("conversion-journal"), Some("eth0"), false));
    expect_parse_refusal(&outcome, "device-hides-global-evidence");
}

// case: legacy-ordinary
#[test]
fn legacy_input_selects_ordinary_channels() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), None, true));
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_OK);
    assert!(outcome.requires_attempt_hook);
}

// case: legacy-journal
#[test]
fn legacy_input_refuses_journal_channels() {
    let outcome = resolve_cli_selection(&request(Some("conversion-journal"), None, true));
    expect_parse_refusal(&outcome, "legacy-input");
}

fn valid_outcome() -> RunOutcome {
    RunOutcome {
        inputs_valid: true,
        collection_missing: false,
        recovered: false,
        refused_metrics: false,
        strict: false,
        policy_violation_proved: false,
        evidence_complete: true,
    }
}

// case: outcome-invalid
#[test]
fn invalid_input_exits_two() {
    let outcome = RunOutcome {
        inputs_valid: false,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_INVALID
    );
}

// case: outcome-missing
#[test]
fn missing_collection_exits_three() {
    let outcome = RunOutcome {
        collection_missing: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_REFUSAL
    );
}

// case: outcome-invalid-beats-missing
#[test]
fn invalid_beats_missing() {
    let outcome = RunOutcome {
        inputs_valid: false,
        collection_missing: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_INVALID
    );
}

// case: outcome-recovered
#[test]
fn recovered_capture_exits_four() {
    let outcome = RunOutcome {
        recovered: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_PARTIAL
    );
}

// case: outcome-recovered-beats-strict
#[test]
fn recovered_beats_a_strict_violation() {
    let outcome = RunOutcome {
        recovered: true,
        strict: true,
        policy_violation_proved: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_PARTIAL
    );
}

// case: outcome-ordinary-valid
#[test]
fn ordinary_valid_report_exits_zero() {
    assert_eq!(
        exit_for_outcome(&valid_outcome()),
        memveil::cli::compare::EXIT_OK
    );
}

// case: outcome-ordinary-policy-nonstrict
#[test]
fn non_strict_policy_result_exits_zero() {
    let outcome = RunOutcome {
        policy_violation_proved: true,
        ..valid_outcome()
    };
    assert_eq!(exit_for_outcome(&outcome), memveil::cli::compare::EXIT_OK);
}

// case: outcome-strict-violation
#[test]
fn strict_proved_violation_exits_five() {
    let outcome = RunOutcome {
        strict: true,
        policy_violation_proved: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_POLICY_VIOLATION
    );
}

// case: outcome-strict-incomplete
#[test]
fn strict_incomplete_evidence_exits_four() {
    let outcome = RunOutcome {
        strict: true,
        evidence_complete: false,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_PARTIAL
    );
}

// case: outcome-strict-violation-beats-incomplete
#[test]
fn strict_violation_beats_incomplete_evidence() {
    let outcome = RunOutcome {
        strict: true,
        policy_violation_proved: true,
        evidence_complete: false,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_POLICY_VIOLATION
    );
}

// case: outcome-strict-clean
#[test]
fn strict_complete_clean_result_exits_zero() {
    let outcome = RunOutcome {
        strict: true,
        ..valid_outcome()
    };
    assert_eq!(exit_for_outcome(&outcome), memveil::cli::compare::EXIT_OK);
}

// case: outcome-missing-beats-recovered
#[test]
fn missing_beats_recovered() {
    let outcome = RunOutcome {
        collection_missing: true,
        recovered: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_REFUSAL
    );
}

// case: outcome-refused-beats-violation
#[test]
fn refused_metrics_beat_a_strict_violation() {
    let outcome = RunOutcome {
        refused_metrics: true,
        strict: true,
        policy_violation_proved: true,
        ..valid_outcome()
    };
    assert_eq!(
        exit_for_outcome(&outcome),
        memveil::cli::compare::EXIT_PARTIAL
    );
}

fn verdicts(pairs: &[(&str, &str)]) -> Vec<MetricVerdict> {
    pairs
        .iter()
        .map(|(id, compatibility)| MetricVerdict {
            metric_id: id.to_string(),
            compatibility: compatibility.to_string(),
        })
        .collect()
}

fn compare_request(rows: Vec<MetricVerdict>) -> CompareRequest {
    CompareRequest {
        left_valid: true,
        right_valid: true,
        collection_missing: false,
        recovered: false,
        rows,
        strict: false,
        policy_violation_proved: false,
        evidence_complete: true,
    }
}

// case: compare-clean
#[test]
fn compatible_rows_compare_clean() {
    let request = compare_request(verdicts(&[
        ("shared-bytes", "compatible"),
        ("queue-count", "compatible"),
    ]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_OK);
    assert_eq!(outcome.reason, None);
}

// case: compare-incompatible
#[test]
fn incompatible_row_makes_the_run_partial() {
    let request = compare_request(verdicts(&[
        ("shared-bytes", "compatible"),
        ("queue-count", "incompatible"),
    ]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_PARTIAL);
    assert_eq!(outcome.reason, None);
}

// case: compare-unavailable
#[test]
fn unavailable_row_makes_the_run_partial() {
    let request = compare_request(verdicts(&[("shared-bytes", "unavailable")]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_PARTIAL);
    assert_eq!(outcome.reason, None);
}

// case: compare-invalid-capture
#[test]
fn invalid_capture_beats_row_shape() {
    let request = CompareRequest {
        left_valid: false,
        rows: verdicts(&[
            ("shared-bytes", "compatible"),
            ("shared-bytes", "compatible"),
        ]),
        ..compare_request(Vec::new())
    };
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some("invalid-capture"));
}

// case: compare-invalid-beats-missing
#[test]
fn invalid_capture_beats_missing_collection() {
    let request = CompareRequest {
        right_valid: false,
        collection_missing: true,
        ..compare_request(verdicts(&[("shared-bytes", "compatible")]))
    };
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some("invalid-capture"));
}

// case: compare-missing-beats-refused
#[test]
fn missing_collection_beats_refused_rows() {
    let request = CompareRequest {
        collection_missing: true,
        ..compare_request(verdicts(&[("shared-bytes", "incompatible")]))
    };
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_REFUSAL);
    assert_eq!(outcome.reason, None);
}

// case: compare-strict-violation
#[test]
fn strict_proved_violation_compares_to_five() {
    let request = CompareRequest {
        strict: true,
        policy_violation_proved: true,
        ..compare_request(verdicts(&[("shared-bytes", "compatible")]))
    };
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_POLICY_VIOLATION);
    assert_eq!(outcome.reason, None);
}

// case: compare-empty-rows
#[test]
fn empty_request_refuses() {
    let outcome = resolve_compare(&compare_request(Vec::new()));
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some("no-requested-metrics"));
}

// case: compare-duplicate-metric
#[test]
fn repeated_metric_refuses() {
    let request = compare_request(verdicts(&[
        ("shared-bytes", "compatible"),
        ("shared-bytes", "compatible"),
    ]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some("duplicate-metric"));
}

// case: compare-unknown-label
#[test]
fn unknown_verdict_label_refuses() {
    let request = compare_request(verdicts(&[("shared-bytes", "close-enough")]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some("unknown-compatibility"));
}

// case: compare-duplicate-beats-label
#[test]
fn repeated_metric_beats_a_bad_label() {
    let request = compare_request(verdicts(&[
        ("shared-bytes", "compatible"),
        ("shared-bytes", "close-enough"),
    ]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_INVALID);
    assert_eq!(outcome.reason.as_deref(), Some("duplicate-metric"));
}

// case: compare-legacy-pair-refused
#[test]
fn legacy_pair_reports_partial_through_its_rows() {
    let request = compare_request(verdicts(&[
        ("shared-bytes", "incompatible"),
        ("queue-count", "incompatible"),
    ]));
    let outcome = resolve_compare(&request);
    assert_eq!(outcome.exit, memveil::cli::compare::EXIT_PARTIAL);
    assert_eq!(outcome.reason, None);
}

// Compare-verb wiring tests (W6-W10, W16): each case runs the
// real binary once against minted capture directories.

use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::exposure::{BaselineSample, CoverageSource, example_quality};
use memveil::model::session::{Session, parse_session};
use memveil::platform::hash::sha256_hex;
use std::path::PathBuf;
use std::process::Command;

const LIVE_A_SESSION: &str = include_str!("fixtures/reader/exposure-030-live-a/session.json");
const LIVE_A_EVENTS: &str = include_str!("fixtures/reader/exposure-030-live-a/events.ndjson");
const LIVE_A_SESSION_ID: &str = "cap-3171267791822893-2169098";

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Mint one compare capture directory from the recorded live
/// session: distinct session id, caller edits, settled terminal
/// and version-3 seal on request, re-stamped event lines with a
/// recomputed digest.
fn mint_compare_capture(
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    let mut session = parse_session(LIVE_A_SESSION.as_bytes()).expect("base parses");
    session.session_id = format!("w-{tag}");
    session.synthetic = true;
    edit(&mut session);
    if settle {
        session.q_terminal.status = "complete_for_scope".to_string();
        session.q_terminal.has_loss_count = true;
        session.q_terminal.loss_count = 0;
    }
    assert_eq!(
        LIVE_A_EVENTS
            .matches("\"schema_version\":\"0.1.1\"")
            .count(),
        6
    );
    let mut events = LIVE_A_EVENTS.replace(
        "\"schema_version\":\"0.1.1\"",
        "\"schema_version\":\"0.3.0\"",
    );
    assert_eq!(events.matches(LIVE_A_SESSION_ID).count(), 6);
    events = events.replace(LIVE_A_SESSION_ID, &session.session_id);
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    if seal_v3 {
        session.commitment.version = "3".to_string();
        let bytes = canonical_commitment(&session).expect("v3 bytes");
        session.commitment.sealed_sha256 = sha256_hex(bytes.as_bytes());
        session.has_commitment = true;
    } else {
        session.has_commitment = false;
    }
    let text = encode_session(&session).expect("session encodes");
    let dir = std::env::temp_dir().join(format!("memveil-compare-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("session.json"), text).expect("write session");
    std::fs::write(dir.join("events.ndjson"), events).expect("write events");
    dir
}

/// Point-sample state for one side: a mapping row plus its
/// count sample under the capture's own census profile.
fn add_mapping_state(session: &mut Session, entries: u64) {
    let profile = session
        .exposure
        .sources
        .iter()
        .find(|source| source.source_id == "sharing-census")
        .expect("census row")
        .profile_id
        .clone();
    let start = session.window_start_ns + 100;
    let end = session.window_start_ns + 200;
    session.exposure.sources.push(CoverageSource {
        source_id: "mapping-inventory-scan".to_string(),
        capability: "mapping-inventory".to_string(),
        profile_id: profile,
        subject_id: "guest-kernel-memory-management".to_string(),
        platform_cell: "ordinary-linux".to_string(),
        address_namespace: "guest_physical".to_string(),
        phase: "observed".to_string(),
        status: "available".to_string(),
        reason: "none".to_string(),
        window_start_ns: start,
        window_end_ns: end,
        quality: example_quality(),
    });
    session.exposure.samples.push(BaselineSample {
        sample_id: "mapping-sweep-count".to_string(),
        source_id: "mapping-inventory-scan".to_string(),
        start_time: start,
        end_time: end,
        scope: "guest-view".to_string(),
        counts: vec![("mmio-entries".to_string(), entries)],
        units: "count".to_string(),
        visited: 8,
        returned: 1,
        bounded: false,
        atomicity: "interval".to_string(),
        quality: example_quality(),
    });
}

fn set_used_bytes(session: &mut Session, value: u64) {
    let sample = session
        .exposure
        .samples
        .iter_mut()
        .find(|sample| sample.sample_id == "census-sweep-bytes")
        .expect("bytes sample");
    let count = sample
        .counts
        .iter_mut()
        .find(|(name, _)| name == "pool-used-bytes")
        .expect("used count");
    count.1 = value;
}

fn run_compare(args: &[String]) -> std::process::Output {
    Command::new(bin())
        .arg("compare")
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("run binary")
}

fn compare_args(left: &std::path::Path, right: &std::path::Path, extra: &[&str]) -> Vec<String> {
    let mut args = vec![
        left.to_string_lossy().into_owned(),
        right.to_string_lossy().into_owned(),
        "--left-role".to_string(),
        "baseline".to_string(),
        "--right-role".to_string(),
        "candidate".to_string(),
        "--left-workload".to_string(),
        "io-batch-7".to_string(),
        "--right-workload".to_string(),
        "io-batch-7".to_string(),
        "--left-epoch".to_string(),
        "9".to_string(),
        "--right-epoch".to_string(),
        "9".to_string(),
    ];
    args.extend(extra.iter().map(|item| item.to_string()));
    args
}

// W6: two independently captured, sealed, settled inputs under
// one authored workload produce exact nonzero deltas.
//
// RED: no compare verb exists.
#[test]
fn compare_cli_sealed_settled_pair_exact_nonzero_deltas() {
    let left = mint_compare_capture("w6-left", true, true, |session| {
        set_used_bytes(session, 100);
        add_mapping_state(session, 12);
    });
    let right = mint_compare_capture("w6-right", true, true, |session| {
        set_used_bytes(session, 250);
        add_mapping_state(session, 20);
    });
    let out = run_compare(&compare_args(&left, &right, &["--format", "json"]));
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"pool-used-bytes\"") && stdout.contains("\"delta\": 150"),
        "exact census delta: {stdout}"
    );
    assert!(
        stdout.contains("\"mmio-entries\"") && stdout.contains("\"delta\": 8"),
        "exact point-sample state delta: {stdout}"
    );
    assert!(
        stdout.contains("io-batch-7") && stdout.contains("caller-asserted"),
        "authored workload rendered with provenance: {stdout}"
    );
}

// W7: unsettled, event-sealed-only, and point-sample absence
// requests stay refused with exit 4 and no numeric delta.
//
// RED: no compare verb exists.
#[test]
fn compare_cli_unsettled_or_legacy_refuses_requested_metrics() {
    let settled = mint_compare_capture("w7-settled", true, true, |session| {
        set_used_bytes(session, 100);
    });
    // Unsettled side: sealed but terminal-unproved.
    let unsettled = mint_compare_capture("w7-unsettled", false, true, |session| {
        set_used_bytes(session, 250);
    });
    let out = run_compare(&compare_args(&settled, &unsettled, &[]));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("unavailable"), "refused rows: {stdout}");
    assert!(
        !stdout.contains("compatible"),
        "no delta-bearing row: {stdout}"
    );
    // Event-sealed-only side: settled but uncommitted.
    let legacy = mint_compare_capture("w7-legacy", true, false, |session| {
        set_used_bytes(session, 250);
    });
    let out = run_compare(&compare_args(&settled, &legacy, &[]));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("unavailable"), "refused rows: {stdout}");
    assert!(
        !stdout.contains("compatible"),
        "no delta-bearing row: {stdout}"
    );
    // Requested metric absent from point-sample inputs: the
    // inputs never fabricate it.
    let mapped = mint_compare_capture("w7-mapped", true, true, |session| {
        set_used_bytes(session, 100);
        add_mapping_state(session, 12);
    });
    let out = run_compare(&compare_args(
        &mapped,
        &mapped,
        &["--metric", "absent-metric"],
    ));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("absent-metric") && stdout.contains("unavailable"),
        "absent metric refused: {stdout}"
    );
    assert!(
        !stdout.contains("compatible"),
        "no delta-bearing row: {stdout}"
    );
}

// W8: one incompatible metric with a typed reason and no delta
// beside one compatible metric with its exact delta, exit 4.
//
// RED: no compare verb exists.
#[test]
fn compare_cli_incompatible_metric_beside_exact_delta() {
    let left = mint_compare_capture("w8-left", true, true, |session| {
        set_used_bytes(session, 100);
        let sample = session
            .exposure
            .samples
            .iter_mut()
            .find(|sample| sample.sample_id == "census-sweep-count")
            .expect("count sample");
        sample.counts.push(("observed-objects".to_string(), 10));
    });
    let right = mint_compare_capture("w8-right", true, true, |session| {
        set_used_bytes(session, 160);
        let sample = session
            .exposure
            .samples
            .iter_mut()
            .find(|sample| sample.sample_id == "census-sweep-count")
            .expect("count sample");
        sample.counts.push(("observed-objects".to_string(), 20));
        sample.units = "bytes".to_string();
    });
    let out = run_compare(&compare_args(&left, &right, &[]));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("pool-used-bytes") && stdout.contains(" 60 "),
        "exact delta beside refusal: {stdout}"
    );
    assert!(
        stdout.contains("observed-objects")
            && stdout.contains("incompatible")
            && stdout.contains("unit-mismatch"),
        "typed refusal without delta: {stdout}"
    );
}

// W9: invalid captures refuse with exit 2 and no rows.
//
// RED: no compare verb exists (the top-level usage, not a
// compare diagnostic, answers).
#[test]
fn compare_cli_invalid_capture_exit2_no_rows() {
    let good = mint_compare_capture("w9-good", true, true, |session| {
        set_used_bytes(session, 100);
    });
    // Tampered event bytes: the seal mismatch is invalid input.
    let tampered = mint_compare_capture("w9-tampered", true, true, |session| {
        set_used_bytes(session, 250);
    });
    let events_path = tampered.join("events.ndjson");
    let events = std::fs::read_to_string(&events_path).expect("read events");
    let broken = events.replacen("3171267894379576", "3171267894379577", 1);
    assert_ne!(broken, events);
    std::fs::write(&events_path, broken).expect("write tampered");
    for bad in [
        tampered,
        repo_root().join("tests/fixtures/reader/does-not-exist"),
    ] {
        let out = run_compare(&compare_args(&good, &bad, &[]));
        assert_eq!(out.status.code(), Some(2));
        assert!(
            out.stdout.is_empty(),
            "no rows on invalid capture: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("memveil compare"),
            "compare diagnostic, not top usage: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Unparseable session.
    let garbage = mint_compare_capture("w9-garbage", true, true, |_| {});
    std::fs::write(garbage.join("session.json"), "{nope").expect("write garbage");
    let out = run_compare(&compare_args(&good, &garbage, &[]));
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("memveil compare"),
        "compare diagnostic: {:?}",
        String::from_utf8_lossy(&out.stderr)
    );
}

// W10: invalid compare requests refuse with exit 2 and no rows.
//
// RED: no compare verb exists (the top-level usage, not a
// compare diagnostic, answers).
#[test]
fn compare_cli_invalid_request_exit2_no_rows() {
    let left = mint_compare_capture("w10-left", true, true, |_| {});
    let right = mint_compare_capture("w10-right", true, true, |_| {});
    let left_arg = left.to_string_lossy().into_owned();
    let right_arg = right.to_string_lossy().into_owned();
    let base = |extra: &[&str]| -> Vec<String> {
        let mut args = vec![left_arg.clone(), right_arg.clone()];
        args.extend(extra.iter().map(|item| item.to_string()));
        args
    };
    let full = [
        "--left-role",
        "baseline",
        "--right-role",
        "candidate",
        "--left-workload",
        "io-batch-7",
        "--right-workload",
        "io-batch-7",
        "--left-epoch",
        "9",
        "--right-epoch",
        "9",
    ];
    let mut cases: Vec<Vec<String>> = Vec::new();
    // Blank workload.
    let mut blank = base(&full);
    blank[5] = "   ".to_string();
    cases.push(blank);
    // Missing epoch.
    let mut missing = base(&full);
    missing.truncate(missing.len() - 2);
    cases.push(missing);
    // Role equal to a capture id.
    let mut role_id = base(&full);
    role_id[3] = "w-w10-left".to_string();
    cases.push(role_id);
    // Repeated metric.
    let mut dup = base(&full);
    dup.extend(["--metric".to_string(), "pool-used-bytes".to_string()]);
    dup.extend(["--metric".to_string(), "pool-used-bytes".to_string()]);
    cases.push(dup);
    // Unknown format.
    let mut format = base(&full);
    format.extend(["--format".to_string(), "yaml".to_string()]);
    cases.push(format);
    // Missing capture: one directory plus full flags.
    let mut single = vec![left_arg.clone()];
    single.extend(full.iter().map(|item| item.to_string()));
    cases.push(single);
    for args in &cases {
        let out = run_compare(args);
        assert_eq!(out.status.code(), Some(2), "args: {args:?}");
        assert!(
            out.stdout.is_empty(),
            "no rows on invalid request: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("memveil compare"),
            "compare diagnostic: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// W16: a metric from the wrong sample interval never deltas:
// no capture pairs across sample ids, so the requested metric
// refuses with no delta.
//
// RED: no compare verb exists.
#[test]
fn extraction_wrong_sample_never_deltas() {
    let left = mint_compare_capture("w16-left", true, true, |session| {
        let sample = session
            .exposure
            .samples
            .iter_mut()
            .find(|sample| sample.sample_id == "census-sweep-bytes")
            .expect("bytes sample");
        sample.counts.push(("stray-metric".to_string(), 7));
    });
    let right = mint_compare_capture("w16-right", true, true, |session| {
        let sample = session
            .exposure
            .samples
            .iter_mut()
            .find(|sample| sample.sample_id == "census-sweep-count")
            .expect("count sample");
        sample.counts.push(("stray-metric".to_string(), 9));
    });
    let out = run_compare(&compare_args(&left, &right, &["--metric", "stray-metric"]));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("stray-metric") && stdout.contains("unavailable"),
        "wrong-sample metric refused: {stdout}"
    );
    assert!(
        !stdout.contains("compatible"),
        "no delta across samples: {stdout}"
    );
}
