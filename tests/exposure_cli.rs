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

fn request(caps: Option<&str>, device: Option<&str>) -> SelectionRequest {
    SelectionRequest {
        capabilities: caps.map(str::to_string),
        device: device.map(str::to_string),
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
    let outcome = resolve_cli_selection(&request(None, None));
    expect_selected(&outcome, &["attempt-trace"], true, None);
}

// case: all-channels
#[test]
fn all_expands_to_the_ordinary_channels_only() {
    let outcome = resolve_cli_selection(&request(Some("all"), None));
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
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), None));
    expect_selected(&outcome, &["attempt-trace"], true, None);
}

// case: lifecycle-alone
#[test]
fn lifecycle_without_attempt_refuses() {
    let outcome = resolve_cli_selection(&request(Some("mapping-lifecycle"), None));
    expect_parse_refusal(&outcome, "attempt-trace-required");
}

// case: copy-alone
#[test]
fn copy_without_attempt_refuses() {
    let outcome = resolve_cli_selection(&request(Some("copy-actual"), None));
    expect_parse_refusal(&outcome, "attempt-trace-required");
}

// case: duplicates-first-wins
#[test]
fn repeated_names_collapse_to_first_order() {
    let outcome = resolve_cli_selection(&request(
        Some("attempt-trace,attempt-trace,mapping-lifecycle"),
        None,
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
    let outcome = resolve_cli_selection(&request(Some("attempt-trace, mapping-lifecycle"), None));
    expect_parse_refusal(&outcome, "unknown-capability");
}

// case: journal-alone
#[test]
fn journal_channel_parses_without_the_hook() {
    let outcome = resolve_cli_selection(&request(Some("conversion-journal"), None));
    expect_channel_refusal(&outcome, &["conversion-journal"], false);
}

// case: observe-alone
#[test]
fn observe_channel_parses_without_the_hook() {
    let outcome = resolve_cli_selection(&request(Some("conversion-observe"), None));
    expect_channel_refusal(&outcome, &["conversion-observe"], false);
}

// case: journal-pair
#[test]
fn journal_pair_parses_without_the_hook() {
    let outcome = resolve_cli_selection(&request(
        Some("conversion-journal,conversion-observe"),
        None,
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
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,conversion-journal"), None));
    expect_channel_refusal(&outcome, &["attempt-trace", "conversion-journal"], true);
}

// case: attempt-required-beats-channel
#[test]
fn missing_attempt_beats_the_channel_refusal() {
    let outcome =
        resolve_cli_selection(&request(Some("mapping-lifecycle,conversion-journal"), None));
    expect_parse_refusal(&outcome, "attempt-trace-required");
}

// case: unknown-capability
#[test]
fn invented_names_refuse_as_unknown() {
    let outcome = resolve_cli_selection(&request(Some("census-2"), None));
    expect_parse_refusal(&outcome, "unknown-capability");
}

// case: dma-selected
#[test]
fn shipped_dma_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("dma-paths"), None));
    expect_selected(&outcome, &["dma-paths"], false, None);
}

// case: shared-buffers-selected
#[test]
fn shipped_shared_buffers_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("shared-buffers"), None));
    expect_selected(&outcome, &["shared-buffers"], false, None);
}

// case: mixed-ordinary-host
#[test]
fn mixed_ordinary_host_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,host-interfaces"), None));
    expect_selected(&outcome, &["attempt-trace", "host-interfaces"], true, None);
}

// case: census-selected
#[test]
fn shipped_census_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("census"), None));
    expect_selected(&outcome, &["census"], false, None);
}

// case: mixed-ordinary-census
#[test]
fn mixed_ordinary_census_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,census"), None));
    expect_selected(&outcome, &["attempt-trace", "census"], true, None);
}

// case: mixed-ordinary-dma
#[test]
fn mixed_ordinary_dma_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,dma-paths"), None));
    expect_selected(&outcome, &["attempt-trace", "dma-paths"], true, None);
}

// case: mixed-ordinary-shared-buffers
#[test]
fn mixed_ordinary_shared_buffers_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,shared-buffers"), None));
    expect_selected(&outcome, &["attempt-trace", "shared-buffers"], true, None);
}

// case: mapping-selected
#[test]
fn shipped_mapping_selects_cleanly() {
    let outcome = resolve_cli_selection(&request(Some("mapping-inventory"), None));
    expect_selected(&outcome, &["mapping-inventory"], false, None);
}

// case: mixed-ordinary-mapping
#[test]
fn mixed_ordinary_mapping_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,mapping-inventory"), None));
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
    let outcome = resolve_cli_selection(&request(Some("exposure-context"), None));
    expect_selected(&outcome, &["exposure-context"], false, None);
}

// case: mixed-ordinary-context
#[test]
fn mixed_ordinary_context_selects_with_hook() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,exposure-context"), None));
    expect_selected(&outcome, &["attempt-trace", "exposure-context"], true, None);
}

// case: host-selected
#[test]
fn shipped_host_selects_cleanly() {
    // host-interfaces shipped its adapter: every planned
    // id selects cleanly now, and the unwired loop it once
    // pinned retires with no unwired id left.
    let outcome = resolve_cli_selection(&request(Some("host-interfaces"), None));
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
        let outcome = resolve_cli_selection(&request(Some(id), None));
        expect_selected(&outcome, &[id], false, None);
    }
}

// case: bad-list-empty-item
#[test]
fn trailing_comma_refuses() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace,"), None));
    expect_parse_refusal(&outcome, "bad-capability-list");
}

// case: explicit-empty-list
#[test]
fn explicit_empty_list_refuses() {
    let outcome = resolve_cli_selection(&request(Some(""), None));
    expect_parse_refusal(&outcome, "empty-capability-list");
}

// case: unknown-beats-device
#[test]
fn unknown_name_beats_a_bad_device() {
    let outcome = resolve_cli_selection(&request(Some("bogus"), Some("")));
    expect_parse_refusal(&outcome, "unknown-capability");
}

// case: device-accepted
#[test]
fn device_filter_selects_with_ordinary_channels() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some("0000:00:1f.2")));
    expect_selected(&outcome, &["attempt-trace"], true, Some("0000:00:1f.2"));
}

// case: device-256-chars
#[test]
fn longest_device_name_selects() {
    let name = "d".repeat(256);
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some(&name)));
    expect_selected(&outcome, &["attempt-trace"], true, Some(&name));
}

// case: device-empty
#[test]
fn empty_device_refuses() {
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some("")));
    expect_parse_refusal(&outcome, "invalid-device");
}

// case: device-too-long
#[test]
fn overlong_device_refuses() {
    let name = "d".repeat(257);
    let outcome = resolve_cli_selection(&request(Some("attempt-trace"), Some(&name)));
    expect_parse_refusal(&outcome, "invalid-device");
}

// case: device-hides-global
#[test]
fn device_filter_refuses_journal_channels() {
    let outcome = resolve_cli_selection(&request(Some("conversion-journal"), Some("eth0")));
    expect_parse_refusal(&outcome, "device-hides-global-evidence");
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

// case: compare-pair-refused
#[test]
fn refused_pair_reports_partial_through_its_rows() {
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

use memveil::model::common::MaybeU64;
use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::exposure::{BaselineSample, CoverageSource, example_quality};
use memveil::model::integrity::INTEGRITY_KINDS;
use memveil::model::session::{Session, parse_session};
use memveil::model::validate::COMMITMENT_MISSING;
use memveil::platform::hash::sha256_hex;
use std::path::{Path, PathBuf};
use std::process::Command;

const LIVE_A_SESSION: &str = include_str!("fixtures/reader/exposure-030-live-a/session.json");
const LIVE_A_EVENTS: &str = include_str!("fixtures/reader/exposure-030-live-a/events.ndjson");

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The lines this session can carry. Ordinary lines of an exposure
/// session have a version that a journal beside it does not admit,
/// so a session with both keeps the fact lines only.
fn writer_lines(session: &mut Session, base: &str) -> String {
    if !(session.has_journal && session.has_exposure) {
        return base.to_string();
    }
    let facts = base
        .lines()
        .filter(|line| line.contains("\"kind\":\"exposure_fact\""));
    let mut lines = String::new();
    let mut count = 0;
    for line in facts {
        let (head, tail) = line.split_once("\"seq\":\"").expect("sequence");
        let (_, tail) = tail.split_once('"').expect("sequence ends");
        lines.push_str(&format!("{head}\"seq\":\"{count}\"{tail}\n"));
        count += 1;
    }
    session.integrity.line_count = count;
    session.integrity.last_seq = count - 1;
    for (index, kind) in session.integrity.kinds.iter_mut().enumerate() {
        *kind = if INTEGRITY_KINDS[index] == "exposure_fact" {
            count
        } else {
            0
        };
    }
    lines
}

/// Mint one capture directory from a recorded live session:
/// distinct session id, caller edits, settled terminal and
/// version-3 seal on request, and a recomputed event digest.
/// Every event line carries the base session id exactly once.
fn mint_capture_from(
    base_session: &str,
    base_events: &str,
    dir_prefix: &str,
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    let mut session = parse_session(base_session.as_bytes()).expect("base parses");
    let base_id = std::mem::replace(&mut session.session_id, format!("w-{tag}"));
    edit(&mut session);
    if settle {
        session.q_terminal.status = "complete_for_scope".to_string();
        session.q_terminal.has_loss_count = true;
        session.q_terminal.loss_count = 0;
    }
    let mut events = writer_lines(&mut session, base_events);
    assert_eq!(
        events.matches(base_id.as_str()).count(),
        events.lines().count()
    );
    events = events.replace(base_id.as_str(), &session.session_id);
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
    let dir =
        std::env::temp_dir().join(format!("memveil-{dir_prefix}-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("session.json"), text).expect("write session");
    std::fs::write(dir.join("events.ndjson"), events).expect("write events");
    dir
}

/// Mint one compare capture directory from the recorded live
/// census session.
fn mint_compare_capture(
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_capture_from(
        LIVE_A_SESSION,
        LIVE_A_EVENTS,
        "compare",
        tag,
        settle,
        seal_v3,
        edit,
    )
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

// Synthetic interval fixtures only: source rows and samples model
// separate observed windows, not a live or confidential-guest claim.
fn add_two_census_intervals(session: &mut Session) {
    session.synthetic = true;
    session.capture_mode = "synthetic".to_string();
    let profile = session
        .exposure
        .sources
        .iter()
        .find(|row| row.source_id == "sharing-census")
        .expect("base source")
        .profile_id
        .clone();
    let origin = session.window_start_ns;
    for (sample_id, offset, value) in [
        ("direct-map-baseline", 100u64, 10u64),
        ("direct-map-close", 300u64, 20u64),
    ] {
        let start = origin + offset;
        let end = start + 100;
        session.exposure.sources.push(CoverageSource {
            source_id: "direct-map-census".to_string(),
            capability: "census".to_string(),
            profile_id: profile.clone(),
            subject_id: "guest-direct-map".to_string(),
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
            sample_id: sample_id.to_string(),
            source_id: "direct-map-census".to_string(),
            start_time: start,
            end_time: end,
            scope: "guest-view".to_string(),
            counts: vec![("direct-4k-slots".to_string(), value)],
            units: "count".to_string(),
            visited: value,
            returned: value,
            bounded: false,
            atomicity: "interval".to_string(),
            quality: example_quality(),
        });
    }
}

#[test]
fn assessment_command_states_the_shared_total() {
    let capture = mint_compare_capture("shared-total", true, true, |session| {
        add_two_census_intervals(session);
        session.env_mode = "sev_snp".to_string();
        session.env_detection = "kernel_reported".to_string();
        for row in &mut session.exposure.sources {
            row.platform_cell = "sev-snp".to_string();
            if row.source_id == "direct-map-census" {
                for channel in &mut row.quality {
                    channel.status = "complete_for_scope".to_string();
                    channel.loss = None;
                }
            }
        }
        let quality = session
            .exposure
            .sources
            .last()
            .expect("row")
            .quality
            .clone();
        let close = session.exposure.samples.last_mut().expect("close");
        close.quality = quality;
        close.visited = 1_310_720;
        close.returned = 1_310_720;
        close.counts = [
            ("direct-1g-leaves", 0),
            ("direct-2m-leaves", 1929),
            ("direct-4k-slots", 21_603),
            ("direct-enc-marked-slots", 943_289),
            ("direct-unmapped-slots", 301_469),
        ]
        .map(|(name, n)| (name.to_string(), n))
        .to_vec();
    });
    let assess = |extra: &[&str]| {
        let out = Command::new(bin())
            .args(["report", "--assessment"])
            .args(extra)
            .arg(&capture)
            .output()
            .expect("run binary");
        let errors = String::from_utf8_lossy(&out.stderr).into_owned();
        assert_eq!(out.status.code(), Some(0), "{errors}");
        String::from_utf8(out.stdout).expect("utf8")
    };
    let text = assess(&[]);
    assert!(
        text.contains("257.7 MiB of 3.85 GiB mapped RAM (6.5%) at the end of the recording"),
        "{text}"
    );
    assert!(text.contains(" direct-map-census=available "), "{text}");
    assert!(
        text.contains("the kernel image's decrypted section"),
        "{text}"
    );
    let json = assess(&["--format", "json"]);
    assert!(
        json.contains("\"shared-bytes\":\"270180352\",\"mapped-bytes\":\"4133892096\""),
        "{json}"
    );
}

#[test]
fn compare_two_census_intervals_bind_individually() {
    let capture =
        mint_compare_capture("two-source-intervals", true, true, add_two_census_intervals);
    let side = memveil::analysis::exposure_compare::extract_side(&capture, "same-workload", 0)
        .expect("synthetic sealed side extracts");
    for id in ["direct-map-baseline", "direct-map-close"] {
        assert!(
            side.samples
                .iter()
                .find(|row| row.sample_id == id)
                .expect("sample")
                .capture
                .is_some(),
            "{id} binds uniquely"
        );
    }
    let out = run_compare(&compare_args(
        &capture,
        &capture,
        &["--format", "json", "--metric", "direct-4k-slots"],
    ));
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("direct-map-baseline") && text.contains("direct-map-close"),
        "{text}"
    );
    assert_eq!(text.matches("\"delta\": 0").count(), 2, "{text}");
}

#[test]
fn compare_can_select_the_exact_scope_printed_for_a_metric() {
    // Two disjoint synthetic snapshots carry the same counter. Only close
    // changes between captures; a printed qualified id can select just it.
    let left = mint_compare_capture("qualified-before", true, true, add_two_census_intervals);
    let right = mint_compare_capture("qualified-after", true, true, |session| {
        add_two_census_intervals(session);
        let sample = session
            .exposure
            .samples
            .iter_mut()
            .find(|row| row.sample_id == "direct-map-close")
            .unwrap();
        sample.counts[0].1 += 3;
    });
    let count = "direct-4k-slots";
    let close = "direct-map-census/direct-map-close/direct-4k-slots";
    let baseline = "direct-map-census/direct-map-baseline/direct-4k-slots";
    for (selector, expected, other) in [
        (close, "compatible compatible 3 count", baseline),
        (baseline, "compatible compatible 0 count", close),
    ] {
        let out = run_compare(&compare_args(&left, &right, &["--metric", selector]));
        assert_eq!(
            out.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            text.contains(selector) && text.contains(expected) && !text.contains(other),
            "{text}"
        );
    }
    let out = run_compare(&compare_args(&left, &right, &["--metric", count]));
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert!(text.contains(close) && text.contains(baseline));
    let missing = "direct-map-census/not-observed/direct-4k-slots";
    let out = run_compare(&compare_args(&left, &right, &["--metric", missing]));
    assert_eq!(out.status.code(), Some(4));
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.contains(missing)
            && text.contains("unavailable metric-missing")
            && !text.contains(close)
    );
    let duplicate = run_compare(&compare_args(
        &left,
        &right,
        &["--metric", count, "--metric", close],
    ));
    assert_eq!(duplicate.status.code(), Some(2));
    assert!(duplicate.stdout.is_empty());
    let invalid = run_compare(&compare_args(
        &left,
        &right,
        &["--metric", "direct-map-census//direct-4k-slots"],
    ));
    assert_eq!(invalid.status.code(), Some(2));
    assert!(invalid.stdout.is_empty());
    for path in [left, right] {
        std::fs::remove_dir_all(path).unwrap();
    }
}

#[test]
fn compare_census_sample_outside_source_window_is_unavailable() {
    let capture = mint_compare_capture("outside-source-interval", true, true, |session| {
        add_two_census_intervals(session);
        let sample = session
            .exposure
            .samples
            .iter_mut()
            .find(|row| row.sample_id == "direct-map-baseline")
            .expect("sample");
        sample.start_time = session.window_start_ns + 50;
        sample.end_time = session.window_start_ns + 75;
    });
    let side = memveil::analysis::exposure_compare::extract_side(&capture, "same-workload", 0)
        .expect("synthetic sealed side extracts");
    assert!(
        side.samples
            .iter()
            .find(|row| row.sample_id == "direct-map-baseline")
            .expect("sample")
            .capture
            .is_none(),
        "source window does not cover sample"
    );
    let out = run_compare(&compare_args(
        &capture,
        &capture,
        &["--metric", "direct-4k-slots"],
    ));
    assert_eq!(out.status.code(), Some(4), "unbound interval must refuse");
    assert!(String::from_utf8_lossy(&out.stdout).contains("source-window-unbound"));
}

#[test]
fn compare_synthetic_census_fixture_uses_two_matching_intervals() {
    // Synthetic session, inspected structurally: each traversal sample
    // has one precise coverage interval, not a joined capture-wide row.
    let session = parse_session(include_bytes!(
        "fixtures/reader/census-directmap-synthetic/session.json"
    ))
    .expect("synthetic session parses");
    assert!(session.synthetic);
    let rows: Vec<_> = session
        .exposure
        .sources
        .iter()
        .filter(|row| row.source_id == "direct-map-census")
        .collect();
    assert_eq!(rows.len(), 2);
    for id in ["direct-map-baseline", "direct-map-close"] {
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|sample| sample.sample_id == id)
            .expect("sample");
        assert_eq!(
            rows.iter()
                .filter(|row| row.window_start_ns == sample.start_time
                    && row.window_end_ns == sample.end_time)
                .count(),
            1
        );
    }
}

#[test]
fn compare_overlapping_census_rows_refuse_ambiguous_sample() {
    let capture = mint_compare_capture("ambiguous-source-interval", true, true, |session| {
        add_two_census_intervals(session);
        let mut overlap = session
            .exposure
            .sources
            .iter()
            .find(|row| row.source_id == "direct-map-census")
            .expect("source")
            .clone();
        overlap.window_start_ns = session.window_start_ns + 150;
        overlap.window_end_ns = session.window_start_ns + 450;
        session.exposure.sources.push(overlap);
    });
    let side = memveil::analysis::exposure_compare::extract_side(&capture, "same-workload", 0)
        .expect("synthetic sealed side extracts");
    let row = |id| {
        side.samples
            .iter()
            .find(|row| row.sample_id == id)
            .expect("sample")
    };
    assert!(row("direct-map-baseline").capture.is_some());
    assert!(
        row("direct-map-close").capture.is_none(),
        "overlapping coverage must not be guessed"
    );
    let out = run_compare(&compare_args(
        &capture,
        &capture,
        &["--metric", "direct-4k-slots"],
    ));
    assert_eq!(out.status.code(), Some(4), "ambiguous interval must refuse");
    assert!(String::from_utf8_lossy(&out.stdout).contains("source-window-unbound"));
}

fn readout_object(
    object: &memveil::platform::policy_reader::Json,
    key: &str,
) -> memveil::platform::policy_reader::Json {
    use memveil::platform::policy_reader::Json;
    let Json::Obj(fields) = object else {
        panic!("expected object for {key}")
    };
    fields
        .iter()
        .find(|(name, _)| name == key)
        .unwrap_or_else(|| panic!("missing {key}"))
        .1
        .clone()
}

fn one_readout_row(output: &std::process::Output) -> memveil::platform::policy_reader::Json {
    use memveil::platform::policy_reader::{Json, parse_json};
    let doc = parse_json(std::str::from_utf8(&output.stdout).expect("UTF-8")).expect("JSON");
    let Json::Arr(rows) = readout_object(&doc, "rows") else {
        panic!("rows")
    };
    let [row] = rows.try_into().expect("one row");
    row
}

#[test]
fn compare_readouts_keep_literal_observations_without_promoting_refused_delta() {
    use memveil::platform::policy_reader::Json;
    let left = mint_compare_capture("readout-left", false, true, |session| {
        add_mapping_state(session, 0);
        let source = session.exposure.sources.last_mut().expect("source");
        source.status = "partial".to_string();
        source.reason = "no-safe-source".to_string();
    });
    let right = mint_compare_capture("readout-right", false, true, |session| {
        add_mapping_state(session, 24);
        session.exposure.samples.last_mut().expect("sample").bounded = true;
    });
    let normal = ["--metric", "mmio-entries", "--format", "json"];
    let old = run_compare(&compare_args(&left, &right, &normal));
    let mut extra = normal.to_vec();
    extra.push("--show-samples");
    let out = run_compare(&compare_args(&left, &right, &extra));
    assert_eq!(out.status.code(), Some(4), "{:?}", out.stderr);
    assert_eq!(out.status.code(), old.status.code());
    let row = one_readout_row(&out);
    let Json::Obj(fields) = &row else {
        panic!("row")
    };
    let base = Json::Obj(
        fields
            .iter()
            .filter(|(k, _)| k != "left_sample" && k != "right_sample")
            .cloned()
            .collect(),
    );
    assert_eq!(base, one_readout_row(&old));
    assert_eq!(readout_object(&row, "delta"), Json::Null);
    assert_eq!(
        readout_object(&row, "reason"),
        Json::Str("terminal-unsettled".into())
    );
    let l = readout_object(&row, "left_sample");
    let r = readout_object(&row, "right_sample");
    assert_eq!(readout_object(&l, "value"), Json::Num("0".into()));
    assert_eq!(readout_object(&r, "value"), Json::Num("24".into()));
    assert_eq!(
        readout_object(&l, "source_status"),
        Json::Str("partial".into())
    );
    assert_eq!(
        readout_object(&l, "window_start_offset_ns"),
        Json::Num("100".into())
    );
    assert_eq!(readout_object(&r, "bounded"), Json::Bool(true));
    assert_eq!(readout_object(&l, "terminal_settled"), Json::Bool(false));
    let text = run_compare(&compare_args(
        &left,
        &right,
        &["--metric", "mmio-entries", "--show-samples"],
    ));
    assert_eq!(text.status.code(), Some(4));
    assert!(
        std::str::from_utf8(&text.stdout)
            .unwrap()
            .contains("left retained sample: 0 count")
    );
    for path in [left, right] {
        std::fs::remove_dir_all(path).expect("remove test capture");
    }
}

#[test]
fn compare_readouts_withhold_unbound_and_missing_values() {
    use memveil::platform::policy_reader::Json;
    let control = mint_compare_capture("readout-control", true, true, |s| add_mapping_state(s, 7));
    for (name, reason) in [
        ("ambiguous-source", "source-window-unbound"),
        ("duplicate-sample", "sample-ambiguous"),
        ("missing", "metric-missing"),
        ("unavailable-source", "source-unavailable"),
    ] {
        let other = mint_compare_capture(&format!("readout-{name}"), false, true, |s| {
            if name == "missing" {
                return;
            }
            add_mapping_state(s, 99);
            if name == "ambiguous-source" {
                let mut row = s.exposure.sources.last().expect("source").clone();
                row.window_end_ns += 1;
                s.exposure.sources.push(row);
            } else if name == "duplicate-sample" {
                let mut sample = s.exposure.samples.last().expect("sample").clone();
                sample.counts[0].1 = 123;
                s.exposure.samples.push(sample);
            } else if name == "unavailable-source" {
                s.exposure.sources.last_mut().expect("source").status = "unavailable".into();
            }
        });
        let out = run_compare(&compare_args(
            &control,
            &other,
            &[
                "--metric",
                "mmio-entries",
                "--show-samples",
                "--format",
                "json",
            ],
        ));
        assert_eq!(out.status.code(), Some(4), "{name}: {:?}", out.stderr);
        let row = one_readout_row(&out);
        assert_eq!(
            readout_object(&readout_object(&row, "left_sample"), "value"),
            Json::Num("7".into())
        );
        let right = readout_object(&row, "right_sample");
        assert_eq!(readout_object(&right, "value"), Json::Null);
        assert_eq!(readout_object(&right, "reason"), Json::Str(reason.into()));
        assert_eq!(readout_object(&row, "delta"), Json::Null);
        std::fs::remove_dir_all(other).expect("remove test capture");
    }
    std::fs::remove_dir_all(control).expect("remove control capture");
}

fn write_duplicate_sample_control(tag: &str, values: &[Option<u64>], sibling: u64) -> PathBuf {
    use memveil::capture::live::{LiveWriter, WriterSource};
    use memveil::capture::writer::CommittedStream;
    use memveil::model::session::{Capability, StopState};

    // Generate fresh, settled synthetic sample metadata. This uses the
    // ordinary writer with no event rows; no existing capture is restamped.
    let mut session = parse_session(include_bytes!("fixtures/reader/exposure-030/session.json"))
        .expect("synthetic session template parses");
    assert!(session.synthetic);
    session.session_id = format!("compare-duplicate-control-{tag}");
    session.devices.clear();
    session.cap_bounce_attempts = Capability {
        status: "unavailable".to_string(),
        reason: "Synthetic sample comparison has no attempt source.".to_string(),
        ..Capability::default()
    };
    session.q_terminal.status = "complete_for_scope".to_string();
    session.q_terminal.has_loss_count = true;
    session.q_terminal.loss_count = 0;
    session.stop = StopState {
        outcome: "complete".to_string(),
        budget_ms: 5000,
        admission_closed: true,
        quiescence_observed: true,
        drain_completed: true,
        counters_valid: true,
        ..StopState::default()
    };
    session.exposure.samples.clear();
    add_mapping_state(&mut session, 0);
    let template = session
        .exposure
        .samples
        .pop()
        .expect("mapping sample template");
    for value in values {
        let mut sample = template.clone();
        sample.counts.clear();
        if let Some(value) = value {
            sample.counts.push(("mmio-entries".to_string(), *value));
        }
        session.exposure.samples.push(sample);
    }
    let mut distinct = template;
    distinct.sample_id = "mapping-sweep-secondary".to_string();
    distinct.counts[0].1 = sibling;
    session.exposure.samples.push(distinct);

    let dir = std::env::temp_dir().join(format!(
        "memveil-compare-duplicate-control-{tag}-{}",
        std::process::id()
    ));
    let mut writer = LiveWriter::new();
    let created = writer.create(dir.to_str().unwrap(), 1 << 20);
    assert!(created.ok, "{}", created.message);
    session.integrity = CommittedStream::new().snapshot();
    session.has_commitment = true;
    session.commitment.version = "3".to_string();
    let canonical = canonical_commitment(&session).expect("encode synthetic binding");
    session.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
    let finalized = writer.finalize(
        encode_session(&session)
            .expect("encode synthetic controls")
            .as_bytes(),
    );
    assert_eq!(finalized.status, "finalized", "{}", finalized.note);
    dir
}

#[test]
fn compare_settled_duplicate_samples_never_choose_one_by_order() {
    use memveil::platform::policy_reader::{Json, parse_json};
    const PRIMARY: &str = "mapping-inventory-scan/mapping-sweep-count/mmio-entries";
    const SIBLING: &str = "mapping-inventory-scan/mapping-sweep-secondary/mmio-entries";
    let left = write_duplicate_sample_control("left", &[Some(7)], 3);
    let mut results = Vec::new();
    let mut directories = vec![left.clone()];
    for (tag, values) in [
        ("forward", [Some(99), Some(123)]),
        ("reverse", [Some(123), Some(99)]),
        ("empty-last", [Some(99), None]),
        ("empty-first", [None, Some(99)]),
    ] {
        let right = write_duplicate_sample_control(tag, &values, 11);
        for show_samples in [false, true] {
            let mut extra = vec!["--metric", PRIMARY, "--metric", SIBLING, "--format", "json"];
            if show_samples {
                extra.push("--show-samples");
            }
            let out = run_compare(&compare_args(&left, &right, &extra));
            let doc = parse_json(std::str::from_utf8(&out.stdout).unwrap())
                .unwrap_or_else(|_| panic!("{tag}: {:?}", out.stderr));
            let Json::Arr(rows) = readout_object(&doc, "rows") else {
                panic!("rows")
            };
            let [primary, sibling] = rows.as_slice() else {
                panic!("two scoped rows: {rows:?}")
            };
            assert_eq!(
                readout_object(sibling, "sample"),
                Json::Str("mapping-sweep-secondary".into())
            );
            assert_eq!(readout_object(sibling, "delta"), Json::Num("8".into()));
            assert_eq!(
                readout_object(primary, "sample"),
                Json::Str("mapping-sweep-count".into())
            );
            if show_samples {
                assert_eq!(
                    readout_object(&readout_object(primary, "right_sample"), "reason"),
                    Json::Str("sample-ambiguous".into())
                );
            }
            results.push((
                tag,
                show_samples,
                out.status.code(),
                readout_object(primary, "reason"),
                readout_object(primary, "delta"),
            ));
        }
        directories.push(right);
    }
    assert!(
        results.iter().all(|(_, _, code, reason, delta)| {
            *code == Some(4)
                && *reason == Json::Str("sample-ambiguous".into())
                && *delta == Json::Null
        }),
        "a repeated exact id must never select a comparison candidate: {results:?}"
    );
    for dir in directories {
        std::fs::remove_dir_all(dir).expect("remove control capture");
    }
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

/// The two sweeps of the page tables, inside the capture window.
fn add_page_table_sweeps(session: &mut Session, small: u64) {
    let from = session.window_start_ns;
    for (at, id) in ["direct-map-baseline", "direct-map-close"]
        .iter()
        .enumerate()
    {
        let start = from + 1000 * (1 + at as u64);
        let mut row = session
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "sharing-census")
            .expect("census row")
            .clone();
        row.source_id = "direct-map-census".to_string();
        row.subject_id = "guest-direct-map".to_string();
        row.phase = "observed".to_string();
        row.address_namespace = "guest_physical".to_string();
        (row.status, row.reason) = ("available".to_string(), "none".to_string());
        (row.window_start_ns, row.window_end_ns) = (start, start + 100);
        for channel in &mut row.quality {
            channel.status = "complete_for_scope".to_string();
            channel.loss = None;
        }
        session.exposure.samples.push(BaselineSample {
            sample_id: id.to_string(),
            source_id: row.source_id.clone(),
            start_time: start,
            end_time: start + 100,
            scope: "guest-view".to_string(),
            counts: [
                ("direct-1g-leaves", 0),
                ("direct-2m-leaves", 0),
                ("direct-4k-slots", small),
                ("direct-enc-marked-slots", 0),
                ("direct-unmapped-slots", 1000 - small),
            ]
            .map(|(name, n)| (name.to_string(), n))
            .to_vec(),
            units: "count".to_string(),
            visited: 1000,
            returned: 1000,
            bounded: false,
            atomicity: "interval".to_string(),
            quality: row.quality.clone(),
        });
        session.exposure.sources.push(row);
    }
}

const CLOSE_SLOTS: &str = "direct-map-census/direct-map-close/direct-4k-slots";

// A finished sweep is a closed sample, also when the session is not settled.
#[test]
fn self_compare_of_live_census_is_zero_not_unavailable() {
    let old = mint_compare_capture("sweep-a", false, true, |s| add_page_table_sweeps(s, 900));
    let new = mint_compare_capture("sweep-b", false, true, |s| add_page_table_sweeps(s, 908));
    for (right, delta) in [(&old, "\"delta\": 0"), (&new, "\"delta\": 8")] {
        let args = ["--metric", CLOSE_SLOTS, "--format", "json"];
        let out = run_compare(&compare_args(&old, right, &args));
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(0), "{text}");
        assert!(text.contains(delta), "{text}");
    }
}

#[test]
fn partial_close_sweep_stays_unavailable() {
    let whole = mint_compare_capture("part-a", false, true, |s| add_page_table_sweeps(s, 900));
    type Edit = fn(&mut Session);
    let edits: [Edit; 4] = [
        |s| {
            let row = s.exposure.sources.last_mut().unwrap();
            (row.status, row.reason) = ("partial".into(), "no-safe-source".into());
        },
        |s| s.exposure.samples.last_mut().unwrap().bounded = true,
        |s| s.exposure.samples.last_mut().unwrap().returned = 999,
        |s| s.exposure.samples.last_mut().unwrap().quality[1].status = "partial".into(),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let part = mint_compare_capture(&format!("part-{i}"), false, true, |s| {
            add_page_table_sweeps(s, 900);
            edit(s);
        });
        let out = run_compare(&compare_args(&whole, &part, &["--metric", CLOSE_SLOTS]));
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(4), "{i}: {text}");
        assert!(text.contains("terminal-unsettled"), "{i}: {text}");
    }
}

// Counts of events, and readings of counters, still need a settled session,
// also beside a finished sweep.
#[test]
fn event_counts_keep_the_strict_rule() {
    let edit = |s: &mut Session| {
        add_page_table_sweeps(s, 900);
        add_mapping_state(s, 12);
    };
    let one = mint_compare_capture("strict-a", false, true, edit);
    for metric in ["mmio-entries", "pool-used-bytes"] {
        let out = run_compare(&compare_args(&one, &one, &["--metric", metric]));
        let text = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(4), "{metric}: {text}");
        assert!(text.contains("terminal-unsettled"), "{metric}: {text}");
    }
}

fn run_since(words: &[&std::ffi::OsStr]) -> (Option<i32>, String, String) {
    let out = Command::new(bin())
        .arg("report")
        .args(words)
        .output()
        .expect("runs");
    let text = |raw: Vec<u8>| String::from_utf8(raw).expect("UTF-8");
    (out.status.code(), text(out.stdout), text(out.stderr))
}

#[test]
fn report_since_says_what_changed() {
    let old = mint_compare_capture("since-a", false, true, |_| ());
    let release = |s: &mut Session| {
        let mut items = s.evidence.iter_mut();
        let item = items.find(|e| e.source == "kernel.release");
        item.expect("release").interpretation = "9.9.9-later".to_string();
    };
    let new = mint_compare_capture("since-b", false, true, release);
    let since = std::ffi::OsStr::new("--since");
    let strict = std::ffi::OsStr::new("--strict");
    let (code, text, err) = run_since(&[since, old.as_os_str(), new.as_os_str()]);
    assert_eq!((code, err.as_str()), (Some(0), ""), "{text}");
    assert!(text.starts_with("earlier: w-since-a, "), "{text}");
    assert!(text.contains("\nlater: w-since-b, "), "{text}");
    assert!(text.contains("\nCHANGED SINCE LAST\n"), "{text}");
    assert!(text.contains(" -> 9.9.9-later\n"), "{text}");
    // Recorded before these facts were: unknown, never the same.
    assert!(text.contains("platform       unknown"), "{text}");
    assert!(text.contains("configuration  unknown"), "{text}");
    let (code, same, _) = run_since(&[new.as_os_str(), strict, since, old.as_os_str()]);
    assert_eq!((code, same), (Some(4), text));
}

/// The parts about sharing are left out on such a machine, never silently.
#[test]
fn report_since_says_why_sharing_is_not_compared() {
    use memveil::model::fingerprint::GuestFacts;
    let on = |tag: &str, hypervisor: &str| {
        mint_compare_capture(tag, false, true, |s: &mut Session| {
            s.env_mode = "none".into();
            s.env_detection = "kernel_reported".into();
            s.exposure.guest_facts = Some(GuestFacts {
                cpu_family: "GenuineIntel-6".into(),
                hypervisor: hypervisor.into(),
                ..GuestFacts::default()
            });
        })
    };
    let since = std::ffi::OsStr::new("--since");
    let strict = std::ffi::OsStr::new("--strict");
    for (hypervisor, why) in [
        ("kvm", "no memory encryption"),
        ("none", "no hypervisor is reported"),
    ] {
        let old = on(&format!("since-old-{hypervisor}"), hypervisor);
        let new = on(&format!("since-new-{hypervisor}"), hypervisor);
        let (code, text, _) = run_since(&[strict, since, old.as_os_str(), new.as_os_str()]);
        assert_eq!(code, Some(4), "{text}");
        let line = format!("\n  sharing        unknown  not compared: {why}\n");
        assert!(text.contains(&line), "{text}");
        assert!(!text.contains("not supported") && !text.contains("shared total"));
    }
}

#[test]
fn report_since_says_how_the_guests_or_the_order_differ() {
    use memveil::model::fingerprint::GuestFacts;
    let size = |s: &mut Session, gib| {
        s.exposure.guest_facts = Some(GuestFacts {
            ram_class_gib: gib,
            ..GuestFacts::default()
        });
    };
    let small = mint_compare_capture("ram-4", false, true, |s| size(s, 4));
    let large = mint_compare_capture("ram-8", false, true, |s| size(s, 8));
    let since = std::ffi::OsStr::new("--since");
    let (code, text, err) = run_since(&[since, small.as_os_str(), large.as_os_str()]);
    assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("4 GiB and 8 GiB"), "{err}");
    let late = mint_compare_capture("late", false, true, |s| s.window_start_ns += 1);
    let first = mint_compare_capture("first", false, true, |_| ());
    let (code, text, err) = run_since(&[since, late.as_os_str(), first.as_os_str()]);
    assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
    assert!(err.contains("swap the two directories"), "{err}");
    let (code, _, err) = run_since(&[since, first.as_os_str(), late.as_os_str()]);
    assert_eq!(code, Some(0), "{err}");
}

#[test]
fn report_since_refuses_what_it_cannot_compare() {
    let old = mint_compare_capture("refuse-a", false, true, |_| ());
    let bare = mint_compare_capture("refuse-b", false, false, |_| ());
    let other = mint_compare_capture("refuse-c", false, true, |s| s.env_mode = "tdx".into());
    let nowhere = old.join("nothing");
    let journal = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/journal/success");
    let (old, bare) = (old.as_os_str(), bare.as_os_str());
    let word = std::ffi::OsStr::new;
    let since = word("--since");
    for (words, want) in [
        (vec![since, old], "missing capture directory"),
        (vec![since], "--since needs a capture directory"),
        (vec![since, old, old, old], "too many arguments"),
        (vec![since, old, since, old, old], "only once"),
        (
            vec![since, old, old, word("--assessment")],
            "only with --strict",
        ),
        (vec![since, nowhere.as_os_str(), old], "earlier capture"),
        (vec![since, old, nowhere.as_os_str()], "later capture"),
        (vec![since, bare, old], COMMITMENT_MISSING),
        (
            vec![since, journal.as_os_str(), old],
            "no verified metadata seal",
        ),
        (
            vec![since, old, other.as_os_str()],
            "different confidential modes",
        ),
    ] {
        let (code, text, err) = run_since(&words);
        assert_eq!((code, text.as_str()), (Some(2), ""), "{err}");
        assert!(err.contains(want), "{want}: {err}");
    }
}

// W7: unsettled and point-sample absence requests stay refused
// with exit 4 and no numeric delta; a side without its commitment
// is no input at all.
#[test]
fn compare_cli_unsettled_or_unsealed_refuses_requested_metrics() {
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
    assert!(
        stdout.contains("terminal-unsettled"),
        "retained but unsettled: {stdout}"
    );
    assert!(
        !stdout.contains("compatible"),
        "no delta-bearing row: {stdout}"
    );
    // A side without its commitment is refused in either order.
    let bare = mint_compare_capture("w7-bare", true, false, |session| {
        set_used_bytes(session, 250);
    });
    for (a, b) in [(&bare, &unsettled), (&settled, &bare)] {
        let out = run_compare(&compare_args(a, b, &["--metric", "pool-used-bytes"]));
        assert_eq!(out.status.code(), Some(2));
        assert!(out.stdout.is_empty());
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(COMMITMENT_MISSING), "{stderr}");
    }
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
        stdout.contains("absent-metric") && stdout.contains("metric-missing"),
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

// W9 line-ending twins: a missing final newline or CRLF endings
// change the sealed event bytes, so the compare door refuses
// either side with exit 2 and no rows, exactly like the report
// reader. The --policy path refuses the same bytes.
//
// RED: the snapshot constructor re-normalizes line
// endings, so compare reports exact deltas over tampered bytes.
#[test]
fn compare_cli_line_ending_tamper_exit2_no_rows() {
    let right = mint_compare_capture("w9e-right", true, true, |session| {
        set_used_bytes(session, 250);
        add_mapping_state(session, 20);
    });
    let policy = write_policy("w9e", &missing_coverage_policy());
    for tag in ["w9e-strip", "w9e-crlf"] {
        let dir = mint_compare_capture(tag, true, true, |session| {
            set_used_bytes(session, 100);
            add_mapping_state(session, 12);
        });
        let events_path = dir.join("events.ndjson");
        let events = std::fs::read(&events_path).expect("read events");
        assert!(events.ends_with(b"\n"));
        let tampered = if tag == "w9e-strip" {
            let mut bytes = events.clone();
            assert_eq!(bytes.pop(), Some(b'\n'));
            bytes
        } else {
            let mut bytes = Vec::with_capacity(events.len());
            for byte in &events {
                if *byte == b'\n' {
                    bytes.push(b'\r');
                }
                bytes.push(*byte);
            }
            bytes
        };
        assert_ne!(
            sha256_hex(tampered.as_slice()),
            sha256_hex(events.as_slice()),
            "tamper changes the sealed bytes ({tag})"
        );
        std::fs::write(&events_path, tampered).expect("write tampered");
        // Report control: the reader already refuses these bytes.
        let reported = run_report(&[dir.to_string_lossy().into_owned()]);
        assert_eq!(reported.status.code(), Some(2), "report refuses ({tag})");
        assert!(
            reported.stdout.is_empty(),
            "no report on tampered bytes ({tag})"
        );
        // Policy-path mirror: --policy refuses the same bytes.
        let with_policy = run_report(&report_policy_args(&dir, &policy, &[]));
        assert_eq!(with_policy.status.code(), Some(2), "policy refuses ({tag})");
        assert!(
            with_policy.stdout.is_empty(),
            "no policy report on tampered bytes ({tag})"
        );
        // Compare door: both side positions refuse with no rows.
        for (left, right) in [(&dir, &right), (&right, &dir)] {
            let out = run_compare(&compare_args(left, right, &["--format", "json"]));
            assert_eq!(out.status.code(), Some(2), "side refused ({tag})");
            assert!(
                out.stdout.is_empty(),
                "no rows on line-ending tamper ({tag}): {:?}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("memveil compare"),
                "compare diagnostic ({tag}): {:?}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

// Compare decodes the whole events file with no excluded region:
// one non-UTF-8 byte anywhere refuses the side with exit 2 and no
// rows. Mirror ruling: extract_side has no
// checkpoint prefix, so the whole file is the sealed content and
// there is nothing to truncate before decoding.
#[test]
fn compare_cli_non_utf8_events_refuse_whole_file() {
    let left = mint_compare_capture("w9u-left", true, true, |session| {
        set_used_bytes(session, 100);
        add_mapping_state(session, 12);
    });
    let right = mint_compare_capture("w9u-right", true, true, |session| {
        set_used_bytes(session, 250);
        add_mapping_state(session, 20);
    });
    let events_path = left.join("events.ndjson");
    let mut events = std::fs::read(&events_path).expect("read events");
    events.push(0xc3);
    std::fs::write(&events_path, &events).expect("write bad byte");
    for (first, second) in [(&left, &right), (&right, &left)] {
        let out = run_compare(&compare_args(first, second, &[]));
        assert_eq!(out.status.code(), Some(2));
        assert!(
            out.stdout.is_empty(),
            "no rows on non-UTF-8 events: {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("memveil compare"),
            "compare diagnostic: {:?}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

// Compare and report operate on the same ordinary session document. Padding
// a valid synthetic example by one byte past the common reader limit must
// not make it valid in just one of the two commands.
#[test]
fn compare_cli_honors_shared_session_byte_limit() {
    let capture = mint_compare_capture("session-budget", true, true, |_| {});
    let path = capture.join("session.json");
    let mut session = std::fs::read(&path).expect("fixture session");
    let limit = memveil::capture::reader::DEFAULT_MAX_SESSION_BYTES;
    session.resize(limit, b' ');
    std::fs::write(&path, &session).expect("at budget");
    let args = compare_args(&capture, &capture, &["--metric", "pool-used-bytes"]);
    let exact = run_compare(&args);
    assert_eq!(
        exact.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&exact.stderr)
    );
    session.push(b' ');
    std::fs::write(&path, &session).expect("one over budget");
    let over = run_compare(&args);
    std::fs::remove_dir_all(&capture).expect("remove only generated fixture");
    assert_eq!(
        over.status.code(),
        Some(2),
        "oversized session must not produce a delta"
    );
    assert!(over.stdout.is_empty());
    assert!(String::from_utf8_lossy(&over.stderr).contains("session.json too large"));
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

// Report --policy CLI exit fixtures (the Step-5 exit table,
// landing with wiring): each case runs the real binary once
// against a minted capture directory plus an authored policy
// file. Captures mint from the recorded mapping session,
// which already carries inventory fact lines under an
// available mapping row.

const MAPPING_A_SESSION: &str = include_str!("fixtures/reader/mapping-030-live-a/session.json");
const MAPPING_A_EVENTS: &str = include_str!("fixtures/reader/mapping-030-live-a/events.ndjson");

/// Authored scope all report fixtures evaluate under.
const POLICY_SCOPE: &str = "offline-report-scope";
/// Profile the recorded mapping row carries.
const POLICY_PROFILE: &str = "linux-x86_64-7.0-reference";

/// Admit boundary-stamped facts: the recorded inventory
/// scanner stamps every fact at its scan end, which is also
/// its coverage row end, but seal binding is half-open, so a
/// fact exactly on the edge binds nothing and the snapshot
/// never verifies. Extending each row end by one nanosecond
/// admits the facts the row covers. Fixture shaping only: the
/// live-recapture writer/seal-boundary ruling owns the
/// boundary itself. When that ruling lands (the writer stamps
/// facts inside the interval), these fixtures drop the +1ns
/// shaping.
fn admit_edge_facts(session: &mut Session) {
    for row in &mut session.exposure.sources {
        row.window_end_ns += 1;
    }
}

/// Mint one policy capture directory from the recorded live
/// mapping session.
fn mint_policy_capture(
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_capture_from(
        MAPPING_A_SESSION,
        MAPPING_A_EVENTS,
        "policy",
        tag,
        settle,
        seal_v3,
        |session| {
            admit_edge_facts(session);
            edit(session);
        },
    )
}

/// Recorded journal-only session feeding the combined and
/// journal-only policy fixtures.
const JOURNAL_SUCCESS_SESSION: &str = include_str!("fixtures/journal/success/session.json");
const JOURNAL_SUCCESS_EVENTS: &str = include_str!("fixtures/journal/success/events.ndjson");

/// Graft the recorded journal block onto a minted session,
/// re-stamping its admission bounds onto the session's own
/// capture window: the recorded journal ran on an earlier
/// clock, and the encoder binds admission inside the window.
/// An unfinalized (checkpoint) session drops the terminal
/// censored count an open prefix cannot carry. Fixture
/// shaping only: no journal event lines ride along, so the
/// empty journal leg still reduces over echoed quality.
fn graft_journal(session: &mut Session) {
    let journal_src =
        parse_session(JOURNAL_SUCCESS_SESSION.as_bytes()).expect("journal base parses");
    session.journal = journal_src.journal.clone();
    session.journal.admission_start_ns = MaybeU64 {
        has: true,
        value: session.window_start_ns,
    };
    session.journal.admission_end_ns = MaybeU64 {
        has: true,
        value: session.window_end_ns,
    };
    session.journal.admission_start_reason.clear();
    session.journal.admission_end_reason.clear();
    session.journal.observation_end_ns = session.window_end_ns;
    if !session.finalized {
        session.journal.counters[4] = MaybeU64::absent();
        session.journal.counter_reasons[4] = "not_observable".to_string();
    }
    session.has_journal = true;
}

/// Mint one combined capture directory: the recorded mapping
/// exposure session plus the recorded journal block, so the
/// report routes through the combined pipeline. No journal
/// event lines ride along: the empty journal leg still reduces
/// over the session's echoed quality.
fn mint_combined_policy_capture(
    tag: &str,
    settle: bool,
    seal_v3: bool,
    edit: impl FnOnce(&mut Session),
) -> PathBuf {
    mint_policy_capture(tag, settle, seal_v3, |session| {
        graft_journal(session);
        edit(session);
    })
}

/// Mint one journal-only capture directory from the recorded
/// journal success session.
fn mint_journal_capture(tag: &str, settle: bool, seal_v3: bool) -> PathBuf {
    mint_capture_from(
        JOURNAL_SUCCESS_SESSION,
        JOURNAL_SUCCESS_EVENTS,
        "journal",
        tag,
        settle,
        seal_v3,
        |_| {},
    )
}

/// Mint one recovered capture directory: a checkpoint-shaped
/// session (unfinalized, checkpoint end, first generation)
/// written as checkpoint.json with no session.json, sealed
/// over the prefix events. With `tail`, one extra line rides
/// past the committed prefix as unverified bytes.
fn mint_checkpoint_capture(tag: &str, tail: bool, edit: impl FnOnce(&mut Session)) -> PathBuf {
    let mut session = parse_session(MAPPING_A_SESSION.as_bytes()).expect("base parses");
    let base_id = std::mem::replace(&mut session.session_id, format!("w-{tag}"));
    admit_edge_facts(&mut session);
    session.finalized = false;
    session.has_end_reason = true;
    session.end_reason = "checkpoint".to_string();
    session.has_checkpoint_generation = true;
    session.checkpoint_generation = 1;
    edit(&mut session);
    let mut events = writer_lines(&mut session, MAPPING_A_EVENTS);
    events = events.replace(base_id.as_str(), &session.session_id);
    session.integrity.events_bytes = events.len() as u64;
    session.integrity.events_sha256 = sha256_hex(events.as_bytes());
    session.commitment.version = "3".to_string();
    let bytes = canonical_commitment(&session).expect("v3 bytes");
    session.commitment.sealed_sha256 = sha256_hex(bytes.as_bytes());
    session.has_commitment = true;
    let text = encode_session(&session).expect("session encodes");
    let dir = std::env::temp_dir().join(format!("memveil-policy-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    std::fs::write(dir.join("checkpoint.json"), text).expect("write checkpoint");
    if tail {
        let first = events.lines().next().expect("prefix line").to_string();
        events.push_str(&first);
        events.push('\n');
    }
    std::fs::write(dir.join("events.ndjson"), events).expect("write events");
    dir
}

/// Write one authored policy file under a scratch directory.
/// The prefix differs from the capture mint's so a policy file
/// never wipes a minted capture directory.
fn write_policy(tag: &str, text: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-polfile-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("tmpdir");
    let path = dir.join("policy.json");
    std::fs::write(&path, text).expect("write policy");
    path
}

fn run_report(args: &[String]) -> std::process::Output {
    Command::new(bin())
        .arg("report")
        .args(args)
        .current_dir(repo_root())
        .output()
        .expect("run binary")
}

fn report_policy_args(
    dir: &std::path::Path,
    policy: &std::path::Path,
    extra: &[&str],
) -> Vec<String> {
    let mut args = vec![
        "--policy".to_string(),
        policy.to_string_lossy().into_owned(),
        dir.to_string_lossy().into_owned(),
    ];
    args.extend(extra.iter().map(|item| item.to_string()));
    args
}

/// Policy forbidding any mapping inventory fact:
/// the recorded facts seed a proved violation.
fn violates_policy() -> String {
    format!(
        r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "seeded-violation",
  "subject_scope": "{POLICY_SCOPE}",
  "applies_to": {{"platform": "ordinary-linux", "source_profiles": {{"mapping-inventory-scan": "{POLICY_PROFILE}"}}}},
  "required_sources": ["mapping-inventory-scan"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "no-unexpected-scan",
      "selector": {{"source_id": "mapping-inventory-scan", "semantics": "inventory"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }}
  ],
  "exceptions": []
}}"#
    )
}

/// The seeded violation with its device inventory admitted:
/// every observed fact rides an exception, so the run reads
/// an explicitly permitted deviation.
fn deviates_policy() -> String {
    format!(
        r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "admitted-scan",
  "subject_scope": "{POLICY_SCOPE}",
  "applies_to": {{"platform": "ordinary-linux", "source_profiles": {{"mapping-inventory-scan": "{POLICY_PROFILE}"}}}},
  "required_sources": ["mapping-inventory-scan"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "no-unexpected-scan",
      "selector": {{"source_id": "mapping-inventory-scan", "semantics": "inventory"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }}
  ],
  "exceptions": [
    {{"exception_id": "admitted-device-scan", "rule_id": "no-unexpected-scan", "field": "peer_class", "values": ["device"], "reason": "admitted device inventory"}}
  ]
}}"#
    )
}

/// Policy over a source the capture never ran:
/// the dependent rule stays inconclusive with the source
/// named, never conforms and never violates.
fn missing_coverage_policy() -> String {
    format!(
        r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "missing-coverage",
  "subject_scope": "{POLICY_SCOPE}",
  "applies_to": {{"platform": "ordinary-linux", "source_profiles": {{"dma-virtio-paths": "{POLICY_PROFILE}"}}}},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "no-unexpected-dma",
      "selector": {{"source_id": "dma-virtio-paths", "semantics": "request"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }}
  ],
  "exceptions": []
}}"#
    )
}

// Strict healthy workload pins exit 0 `conforms`.
//
// BLOCKED on independently witnessed live route evidence
// (the Section-4 record owner holds the healthy input):
// un-ignore at Step 5 beside the recaptured input. A minted
// capture can never satisfy this pin, so it stays ignored
// rather than failing through the wiring commits.
#[test]
#[ignore]
fn report_policy_strict_healthy_conforms_exit0() {
    let dir =
        std::env::var("MEMVEIL_B8_HEALTHY_DIR").expect("BLOCKED: healthy input arrives at Step 5");
    let policy = std::env::var("MEMVEIL_B8_HEALTHY_POLICY")
        .expect("BLOCKED: healthy policy arrives at Step 5");
    let out = run_report(&report_policy_args(
        std::path::Path::new(&dir),
        std::path::Path::new(&policy),
        &["--strict"],
    ));
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("overall=conforms"),
        "healthy run conforms: {stdout}"
    );
}

// A workload recording has exposure rows and a good seal, but a policy
// reads only the exposure session versions.
#[test]
fn report_policy_refuses_a_workload_recording_by_its_version() {
    let policy = Path::new("tests/fixtures/made-up-policies/healthy-sharing.json");
    for name in ["mixed-short", "mixed-baseline"] {
        let dir = Path::new("tests/fixtures/regions/copy-model-050").join(name);
        let out = run_report(&[dir.to_string_lossy().into_owned()]);
        assert_eq!(out.status.code(), Some(0), "{name} reads without a policy");
        let out = run_report(&report_policy_args(&dir, policy, &[]));
        assert_eq!(out.status.code(), Some(2), "{name}");
        assert!(out.stdout.is_empty(), "{name}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "memveil report: cannot evaluate policy: snapshot version: snapshot session \
             version \"0.3.4\" is not the exposure session version\n",
            "{name}"
        );
    }
}

// Strict missing-coverage control pins exit 4
// `inconclusive`, never conforms.
#[test]
fn report_policy_strict_missing_coverage_exit4() {
    let dir = mint_policy_capture("p-missing-strict", true, true, |_| {});
    let policy = write_policy("p-missing-strict", &missing_coverage_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &["--strict"]));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("overall=inconclusive"),
        "missing coverage stays inconclusive: {stdout}"
    );
    assert!(
        !stdout.contains("overall=conforms") && !stdout.contains("overall=violates"),
        "no proved outcome: {stdout}"
    );
}

// Non-strict seeded violation pins exit 0 reporting
// `violates`: the finding shows without the strict flag.
#[test]
fn report_policy_nonstrict_seeded_violation_exit0() {
    let dir = mint_policy_capture("p-violates", true, true, |_| {});
    let policy = write_policy("p-violates", &violates_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &[]));
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("overall=violates") && stdout.contains("no-unexpected-scan"),
        "violation shown: {stdout}"
    );
    let out = run_report(&report_policy_args(&dir, &policy, &["--format", "json"]));
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"schema_version\": \"0.4.0\"")
            && stdout.contains("\"observations\":")
            && stdout.contains("\"policy_results\"")
            && stdout.contains("\"violates\""),
        "JSON exposes the policy field: {stdout}"
    );
}

// Summaries are visible, and raw records stay in the original capture.
#[test]
fn report_json_exposure_note_promises_no_version() {
    let dir = mint_policy_capture("p-note", true, true, |_| {});
    let out = run_report(&[
        "--format".to_string(),
        "json".to_string(),
        dir.to_string_lossy().into_owned(),
    ]);
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(
            "Observations describe retained capture-wide evidence, not absence of activity; see session.json exposure and events.ndjson exposure_fact lines for the original records."
        ),
        "omission stays explicit: {stdout:.600}"
    );
    assert!(
        !stdout.contains("ships with report 0.3.0"),
        "no forward reference: {stdout:.600}"
    );
}

// Strict seeded violation pins exit 5 `violates`: the new
// public exit proves out end to end on the same input the
// non-strict pin shows with exit 0.
#[test]
fn report_policy_strict_seeded_violation_exit5() {
    let dir = mint_policy_capture("p-violates-strict", true, true, |_| {});
    let policy = write_policy("p-violates-strict", &violates_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &["--strict"]));
    assert_eq!(out.status.code(), Some(5));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("overall=violates") && stdout.contains("no-unexpected-scan"),
        "violation shown: {stdout}"
    );
}

// Non-strict missing coverage pins exit 0 reporting
// `inconclusive`.
#[test]
fn report_policy_nonstrict_missing_coverage_exit0() {
    let dir = mint_policy_capture("p-missing", true, true, |_| {});
    let policy = write_policy("p-missing", &missing_coverage_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &[]));
    assert_eq!(out.status.code(), Some(0));
}

// Invalid policy or schema pins exit 2 with no report:
// nothing repaired, nothing guessed.
#[test]
fn report_policy_invalid_policy_or_schema_exit2() {
    let dir = mint_policy_capture("p-invalid", true, true, |_| {});
    let bad_version = violates_policy().replace("\"0.2.0\"", "\"9.9.9\"");
    assert_ne!(bad_version, violates_policy());
    let empty_rules = violates_policy().replace(
        "\"rules\": [\n    {\n      \"rule_id\": \"no-unexpected-scan\",\n      \"selector\": {\"source_id\": \"mapping-inventory-scan\", \"semantics\": \"inventory\"},\n      \"permitted\": \"allowlisted-only\",\n      \"limit\": {\"window\": \"capture\", \"max\": \"0\"},\n      \"obligation\": null\n    }\n  ]",
        "\"rules\": []",
    );
    assert_ne!(empty_rules, violates_policy());
    let cases = [
        ("malformed", "{not json".to_string()),
        ("bad-version", bad_version),
        ("empty-rules", empty_rules),
    ];
    for (name, text) in &cases {
        let policy = write_policy(&format!("p-invalid-{name}"), text);
        let out = run_report(&report_policy_args(&dir, &policy, &[]));
        assert_eq!(out.status.code(), Some(2), "case {name}");
        assert!(
            out.stdout.is_empty(),
            "no report on invalid policy ({name}): {:?}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("memveil report") && !stderr.contains("unknown option"),
            "report diagnostic names the policy refusal ({name}): {stderr:?}"
        );
    }
}

// Strict permitted deviation pins exit 0 `deviates_known`.
//
// BLOCKED on complete-observation input: the frozen outcome
// ladder ranks detail gaps above applied exceptions, so a
// fully admitted rule over a point-scan source still reads
// inconclusive ("re-run with complete observation"). No
// recorded source is detail-complete (all partial or
// point-span), and minting complete spans plus complete
// quality would fabricate the observation the verdict
// reasons about. Un-ignore beside a complete-observation
// input (live family) or a design amendment.
#[test]
#[ignore]
fn report_policy_strict_permitted_deviation_exit0() {
    let dir = mint_policy_capture("p-deviates", true, true, |_| {});
    let policy = write_policy("p-deviates", &deviates_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &["--strict"]));
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("overall=deviates_known")
            && stdout.contains("no-unexpected-scan:admitted-device-scan"),
        "permitted deviation shown: {stdout}"
    );
}

// Recovered unfinalized capture plus a policy finding pins
// exit 4 in both modes: recovery precedes strict violation,
// and the finding still shows. Both the clean prefix and a
// prefix with unverified tail bytes behave the same.
#[test]
fn report_policy_recovered_finding_exit4_both_modes() {
    let policy = write_policy("p-recovered", &violates_policy());
    for tail in [false, true] {
        let tag = if tail {
            "p-recovered-tail"
        } else {
            "p-recovered-clean"
        };
        let dir = mint_checkpoint_capture(tag, tail, |_| {});
        for strict in [&[] as &[&str], &["--strict"]] {
            let mut extra: Vec<&str> = vec!["--allow-partial"];
            extra.extend(strict.iter().copied());
            let out = run_report(&report_policy_args(&dir, &policy, &extra));
            assert_eq!(
                out.status.code(),
                Some(4),
                "tail={tail} strict={}",
                !strict.is_empty()
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("overall=violates"),
                "finding shown past recovery (tail={tail}): {stdout}"
            );
        }
    }
}

// A recording with a journal has lines that the policy verifier does not
// know, so a policy is refused and nothing is claimed.
#[test]
fn report_policy_refuses_a_recording_with_journal_lines() {
    let dir = repo_root().join("tests/fixtures/reader/lifetimes-combined-040-a");
    let events = std::fs::read_to_string(dir.join("events.ndjson")).expect("events");
    assert!(events.contains("\"schema_version\":\"0.2.0\""));
    let policy = write_policy("pc-journal-lines", &violates_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &[]));
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("cannot evaluate policy: snapshot unverified: records cannot bind"),
        "{stderr}"
    );
    // The recording itself is good.
    let plain = run_report(&[dir.to_string_lossy().into_owned()]);
    assert_eq!(plain.status.code(), Some(0));
}

// Combined strict seeded violation pins exit 5 `violates`:
// the policy leg wins the combined exit composition, and the
// JSON envelope proves both documents rendered.
#[test]
fn report_policy_combined_strict_violation_exit5() {
    let dir = mint_combined_policy_capture("pc-violates-strict", true, true, |_| {});
    let policy = write_policy("pc-violates-strict", &violates_policy());
    let out = run_report(&report_policy_args(&dir, &policy, &["--strict"]));
    assert_eq!(out.status.code(), Some(5));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("overall=violates") && stdout.contains("no-unexpected-scan"),
        "violation shown: {stdout}"
    );
    let out = run_report(&report_policy_args(
        &dir,
        &policy,
        &["--strict", "--format", "json"],
    ));
    assert_eq!(out.status.code(), Some(5));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"journal\":") && stdout.contains("\"ordinary\":"),
        "combined envelope carries both documents: {stdout}"
    );
    assert!(
        stdout.contains("\"policy_results\"") && stdout.contains("\"violates\""),
        "ordinary document exposes the policy field: {stdout}"
    );
}

// Combined recovered capture plus a policy finding pins exit
// 4 in both modes: recovery precedes strict violation on the
// combined path too, and the finding still shows.
#[test]
fn report_policy_combined_recovered_exit4_both_modes() {
    let policy = write_policy("pc-recovered", &violates_policy());
    for tail in [false, true] {
        let tag = if tail {
            "pc-recovered-tail"
        } else {
            "pc-recovered-clean"
        };
        let dir = mint_checkpoint_capture(tag, tail, graft_journal);
        for strict in [&[] as &[&str], &["--strict"]] {
            let mut extra: Vec<&str> = vec!["--allow-partial"];
            extra.extend(strict.iter().copied());
            let out = run_report(&report_policy_args(&dir, &policy, &extra));
            assert_eq!(
                out.status.code(),
                Some(4),
                "tail={tail} strict={}",
                !strict.is_empty()
            );
            let stdout = String::from_utf8_lossy(&out.stdout);
            assert!(
                stdout.contains("overall=violates"),
                "finding shown past recovery (tail={tail}): {stdout}"
            );
        }
    }
    let dir = mint_checkpoint_capture("pc-recovered-envelope", false, graft_journal);
    let out = run_report(&report_policy_args(
        &dir,
        &policy,
        &["--allow-partial", "--strict", "--format", "json"],
    ));
    assert_eq!(out.status.code(), Some(4));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("\"journal\":")
            && stdout.contains("\"ordinary\":")
            && stdout.contains("\"policy_results\""),
        "recovered run keeps the combined envelope: {stdout}"
    );
}

/// Sealed prefix length committed by a minted checkpoint session.
fn checkpoint_prefix_len(dir: &std::path::Path) -> usize {
    let text = std::fs::read_to_string(dir.join("checkpoint.json")).expect("read checkpoint");
    let key = "\"events_bytes\"";
    let start = text.find(key).expect("prefix length committed") + key.len();
    let tail = text[start..].chars().skip_while(|ch| !ch.is_ascii_digit());
    let digits: String = tail.take_while(|ch| ch.is_ascii_digit()).collect();
    digits.parse().expect("prefix length parses")
}

// A non-UTF-8 byte past the committed checkpoint prefix never
// suppresses the verified policy finding: the prefix is the
// sealed content and the tail is excluded bytes. Both the
// ordinary and the combined recovery paths keep exit 4 with the
// finding rendered.
//
// RED: policy evaluation decodes the whole events
// file before truncating to the prefix, so one bad tail byte
// exits 2 with no report.
#[test]
fn report_policy_recovered_non_utf8_tail_keeps_finding() {
    let policy = write_policy("p-tailbytes", &violates_policy());
    for (tag, combined) in [("p-tailbytes", false), ("pc-tailbytes", true)] {
        let dir = if combined {
            mint_checkpoint_capture(tag, false, graft_journal)
        } else {
            mint_checkpoint_capture(tag, false, |_| {})
        };
        let strict_policy = |dir: &std::path::Path| {
            run_report(&report_policy_args(
                dir,
                &policy,
                &["--allow-partial", "--strict"],
            ))
        };
        // Checkpoint control: the clean prefix pins exit 4 with
        // the finding.
        let control = strict_policy(&dir);
        assert_eq!(control.status.code(), Some(4), "clean control ({tag})");
        assert!(
            String::from_utf8_lossy(&control.stdout).contains("overall=violates"),
            "clean control shows the finding ({tag}): {:?}",
            String::from_utf8_lossy(&control.stdout)
        );
        // One incomplete UTF-8 byte past the committed prefix.
        let events_path = dir.join("events.ndjson");
        let mut events = std::fs::read(&events_path).expect("read events");
        events.push(0xc3);
        std::fs::write(&events_path, &events).expect("write tail byte");
        assert_eq!(
            events.len(),
            checkpoint_prefix_len(&dir) + 1,
            "the bad byte rides past the prefix ({tag})"
        );
        // Plain recovery still exits 4 over the excluded byte.
        let plain = run_report(&[
            dir.to_string_lossy().into_owned(),
            "--allow-partial".to_string(),
            "--strict".to_string(),
        ]);
        assert_eq!(plain.status.code(), Some(4), "plain recovery ({tag})");
        // Strict --policy keeps exit 4 with the finding rendered,
        // never exit 2 empty.
        let out = strict_policy(&dir);
        assert_eq!(out.status.code(), Some(4), "finding kept ({tag})");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("overall=violates") && stdout.contains("no-unexpected-scan"),
            "finding rendered past the bad tail byte ({tag}): {stdout}"
        );
    }
}

// A policy with one profile for all sources is refused with the
// form to write instead, and no report.
#[test]
fn a_single_profile_policy_is_refused_with_the_new_form() {
    let dir = mint_compare_capture("single-profile", true, true, |session| {
        add_mapping_state(session, 12);
    });
    let old = violates_policy()
        .replace(
            "\"schema_version\": \"0.2.0\"",
            "\"schema_version\": \"0.1.0\"",
        )
        .replace(
            &format!("\"source_profiles\": {{\"mapping-inventory-scan\": \"{POLICY_PROFILE}\"}}"),
            &format!("\"profile\": \"{POLICY_PROFILE}\""),
        );
    assert!(old.contains("\"profile\"") && !old.contains("source_profiles"));
    let version_only = old.replace("\"0.1.0\"", "\"0.2.0\"");
    let extra_key = old.replacen('{', "{\"mystery\": 1, ", 1);
    // Another mistake in a current file gets no advice on profiles.
    let bad_clock = violates_policy().replace("guest_monotonic_active", "wallclock");
    let extra_applies =
        violates_policy().replace("\"applies_to\": {", "\"applies_to\": {\"mystery\": 1, ");
    assert!(bad_clock != violates_policy() && extra_applies != violates_policy());
    // A current form with only another version: the version comes first.
    let newer = violates_policy().replace("\"0.2.0\"", "\"0.2.7\"");
    let policy = write_policy("single-profile-newer", &newer);
    let out = run_report(&report_policy_args(&dir, &policy, &[]));
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("must be \"0.2.0\"") && stderr.contains("fix: write that version, and "),
        "{stderr}"
    );
    for (name, text, advised) in [
        ("old", &old, true),
        ("version-only", &version_only, true),
        ("extra-key", &extra_key, true),
        ("bad-clock", &bad_clock, false),
        ("extra-applies", &extra_applies, false),
    ] {
        let policy = write_policy(&format!("single-profile-{name}"), text);
        for format in ["text", "json", "markdown"] {
            let out = run_report(&report_policy_args(&dir, &policy, &["--format", format]));
            assert_eq!(out.status.code(), Some(2), "{name} {format}");
            assert!(out.stdout.is_empty(), "no report: {name} {format}");
            let stderr = String::from_utf8_lossy(&out.stderr);
            for part in ["source_profiles", "docs/exposure-policy.md"] {
                assert_eq!(stderr.contains(part), advised, "{name} {format}: {stderr}");
            }
            assert!(
                stderr.lines().count() == 1 + usize::from(advised) && stderr.len() < 260,
                "{name} {format}: {stderr}"
            );
        }
    }
}

// Journal-only captures refuse --policy with exit 2 and no
// report: no exposure lineage exists to evaluate against.
// The same capture reports cleanly without --policy, so the
// refusal pins the policy gate, never readability.
#[test]
fn report_policy_journal_only_refused_exit2() {
    let dir = mint_journal_capture("pj-only", true, false);
    let policy = write_policy("pj-only", &violates_policy());
    let plain = run_report(&[dir.to_string_lossy().into_owned()]);
    assert_eq!(
        plain.status.code(),
        Some(0),
        "journal-only capture reads: {:?}",
        String::from_utf8_lossy(&plain.stderr)
    );
    let out = run_report(&report_policy_args(&dir, &policy, &[]));
    assert_eq!(out.status.code(), Some(2));
    assert!(
        out.stdout.is_empty(),
        "no report on journal-only refusal: {:?}",
        String::from_utf8_lossy(&out.stdout)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("memveil report: cannot evaluate policy"),
        "report diagnostic names the policy refusal: {stderr:?}"
    );
}
