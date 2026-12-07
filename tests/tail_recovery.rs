// SPDX-License-Identifier: GPL-3.0-or-later
//! Truncated-tail recovery through the capture reader.
//!
//! The tail classifier's verdicts must survive the real read path: a cut
//! final line with a presence-proven contradiction raises `definitive
//! error in final record` under allow-partial, while a cleanly cut line
//! recovers with `partial` set. Each case stages a copied session plus
//! crafted events bytes (the final line deliberately unterminated).
//!
//! Only legacy sessions appear here: exposure and journal sessions
//! require integrity, which refuses an unterminated tail before the
//! classifier ever runs. Fact tails stay pinned at unit level.

use memveil::capture::reader::{READ_PARSE, ReadError, ReaderLimits, default_limits, read_capture};
use std::path::{Path, PathBuf};

fn stage(tag: &str, session_src: &str, events: &[u8]) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mv-tail-recovery-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("stage dir");
    let session = std::fs::read(session_src).expect("read session fixture");
    std::fs::write(dir.join("session.json"), session).expect("stage session");
    std::fs::write(dir.join("events.ndjson"), events).expect("stage events");
    dir
}

fn legacy_prefix() -> Vec<u8> {
    let line = "{\"schema_version\": \"0.1.1\", \"session_id\": \"adv-bad-seq-int\", \"source\": {\"hook\": \"swiotlb:swiotlb_bounced\", \"backend\": \"synthetic\", \"profile_id\": \"synthetic-attempts-1\", \"measurement\": \"observed\", \"correlation\": \"direct\"}, \"seq\": \"0\", \"ts_ns\": \"1100000000\", \"kind\": \"bounce_attempt\", \"data\": {\"device_id\": \"dev-1\", \"requested_bytes\": \"4096\", \"forced\": true, \"operation_id\": \"op-1\"}}\n";
    line.as_bytes().to_vec()
}

/// Drain one staged capture: `Ok(partial)` when the tail recovers,
/// `Err(error)` when the reader refuses it.
fn drain(dir: &Path) -> Result<bool, ReadError> {
    let mut reader =
        read_capture(dir.to_str().expect("utf8 dir"), true, default_limits()).expect("open");
    let mut count = 0;
    loop {
        match reader.has_more() {
            Ok(true) => {
                reader.next_event()?;
                count += 1;
            }
            Ok(false) => break,
            Err(e) => return Err(e),
        }
    }
    assert_eq!(count, 1, "the complete prefix line reads");
    Ok(reader.partial)
}

fn assert_definitive(err: &ReadError) {
    assert_eq!(err.code, READ_PARSE, "parse-code refusal");
    assert!(
        err.message.contains("definitive error in final record"),
        "unexpected refusal: {}",
        err.message
    );
}

/// Drain with explicit limits (the stream-budget pin below needs a
/// tight byte allowance).
fn drain_limits(dir: &Path, limits: ReaderLimits) -> Result<bool, ReadError> {
    let mut reader = read_capture(dir.to_str().expect("utf8 dir"), true, limits).expect("open");
    let mut count = 0;
    loop {
        match reader.has_more() {
            Ok(true) => {
                reader.next_event()?;
                count += 1;
            }
            Ok(false) => break,
            Err(e) => return Err(e),
        }
    }
    assert_eq!(count, 1, "the complete prefix line reads");
    Ok(reader.partial)
}

#[test]
fn failed_map_beside_an_id_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapping_id\":\"m\",",
    );
    let dir = stage(
        "map-fail",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("failed map beside an id refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cleanly_cut_map_recovers_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,",
    );
    let dir = stage(
        "map-cut",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(drain(&dir).expect("clean cut recovers"), "partial is set");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sync_mismatch_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":false,\"offset\":\"5\",",
    );
    let dir = stage(
        "sync-mis",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("sync mismatch refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cleanly_cut_sync_recovers_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":true,\"offset\":\"5\",",
    );
    let dir = stage(
        "sync-cut",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(drain(&dir).expect("clean cut recovers"), "partial is set");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn overflowing_span_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"offset\":\"18446744073709551615\",\"length\":\"1\",",
    );
    let dir = stage(
        "span-ovf",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("overflowing span refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn failed_map_with_null_identity_recovers_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapping_id\":null,\"mapped_bytes\":null,\"wire_identity\":null,",
    );
    let dir = stage(
        "map-null",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(
        drain(&dir).expect("null identity recovers"),
        "partial is set"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn journal_key_on_legacy_line_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"direction\":",
    );
    let dir = stage(
        "legacy-dir",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("legacy journal key refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn noncanonical_u64_cut_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"bytes\":\"01",
    );
    let dir = stage(
        "u64-cut",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("noncanonical cut refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn open_success_failing_both_outcomes_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",\"mapped_bytes\":null,",
    );
    let dir = stage(
        "map-disj",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("disjoined success refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exhausted_scope_comma_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"device_id\":null,\"profile_id\":\"p\",",
    );
    let dir = stage(
        "scope-comma",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("exhausted comma refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn misshaped_cut_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"schema_version\":\"0.1.2\",\"data\":{\"operation_id\":nul");
    let dir = stage(
        "cut-lead",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("misshaped cut refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn impossible_low_surrogate_is_definitive_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"marker\",\"data\":{\"text\":\"x\\ud83d\\u0",
    );
    let dir = stage(
        "low-sur",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("impossible low surrogate refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pending_low_surrogate_recovers_on_the_read_path() {
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"schema_version\":\"0.1.2\",\"kind\":\"marker\",\"data\":{\"text\":\"x\\ud83d\\udc",
    );
    let dir = stage(
        "low-pend",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(drain(&dir).expect("pending low recovers"), "partial is set");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timestamp_at_window_end_is_definitive_on_the_read_path() {
    // The fixture window ends at 4000000000 (exclusive): a cut line
    // with that timestamp can never admit.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"ts_ns\":\"4000000000\",");
    let dir = stage(
        "ts-end",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("window-end timestamp refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn timestamp_before_window_floor_is_definitive_on_the_read_path() {
    // The fixture window starts at 1000000000: earlier cuts refuse.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"ts_ns\":\"999999999\",");
    let dir = stage(
        "ts-floor",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("pre-window timestamp refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn repeated_sequence_is_definitive_on_the_read_path() {
    // The staged prefix line carries seq 0: a cut repeating it can
    // never pass order admission.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"seq\":\"0\",");
    let dir = stage(
        "seq-repeat",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("repeated sequence refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_map_operation_is_definitive_on_the_read_path() {
    // The prefix map claims op-2: a tail completing to the same
    // operation with a fresh mapping id must refuse, even though
    // the byte fits the exact budget and the pure admission
    // prefix (session, order, window, schema mode) passes. The
    // single-byte admitter must run full identity admission,
    // not optimistically assume it.
    let map_prefix = "{\"schema_version\": \"0.1.1\", \"session_id\": \"adv-bad-seq-int\", \"source\": {\"hook\": \"swiotlb:swiotlb_bounced\", \"backend\": \"synthetic\", \"profile_id\": \"synthetic-attempts-1\", \"measurement\": \"observed\", \"correlation\": \"direct\"}, \"seq\": \"1\", \"ts_ns\": \"1200000000\", \"kind\": \"map_result\", \"data\": {\"operation_id\": \"op-2\", \"success\": true, \"mapping_id\": \"m-1\", \"return_code\": 0, \"mapped_bytes\": \"4096\", \"wire_generation\": null, \"wire_identity\": null}}\n";
    let tail_full = "{\"schema_version\": \"0.1.1\", \"session_id\": \"adv-bad-seq-int\", \"source\": {\"hook\": \"swiotlb:swiotlb_bounced\", \"backend\": \"synthetic\", \"profile_id\": \"synthetic-attempts-1\", \"measurement\": \"observed\", \"correlation\": \"direct\"}, \"seq\": \"2\", \"ts_ns\": \"1300000000\", \"kind\": \"map_result\", \"data\": {\"operation_id\": \"op-2\", \"success\": true, \"mapping_id\": \"m-2\", \"return_code\": 0, \"mapped_bytes\": \"4096\", \"wire_generation\": null, \"wire_identity\": null}}";
    let tail = &tail_full[..tail_full.len() - 1];
    let mut events = legacy_prefix();
    events.extend_from_slice(map_prefix.as_bytes());
    events.extend_from_slice(tail.as_bytes());
    let dir = stage(
        "map-dup-op",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let limits = ReaderLimits {
        max_session_bytes: 1 << 20,
        max_line_bytes: tail.len() + 2,
        max_events_bytes: 1 << 26,
    };
    let mut reader = read_capture(
        dir.to_str().expect("utf8 dir"),
        true,
        limits,
    )
    .expect("open");
    let mut count = 0;
    let outcome = loop {
        match reader.has_more() {
            Ok(true) => {
                reader.next_event().expect("prefix reads");
                count += 1;
            }
            Ok(false) => break None,
            Err(e) => break Some(e),
        }
    };
    assert_eq!(count, 2, "both prefix lines read");
    let err = outcome.expect("duplicate map operation refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn line_past_budget_is_definitive_on_the_read_path() {
    // 65534 spaces plus `{` stage at 65535 bytes: no completion fits
    // its missing bytes plus newline in the 65536-byte budget.
    let mut events = legacy_prefix();
    events.extend_from_slice(format!("{} {{", " ".repeat(65533)).as_bytes());
    let dir = stage(
        "line-budget",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("over-budget line refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admissible_cut_recovers_on_the_read_path() {
    // Inside the window, past the previous sequence, and within
    // budget: admission stays silent and the cut recovers.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"seq\":\"1\",\"ts_ns\":\"3999999999\",");
    let dir = stage(
        "admit-ok",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(
        drain(&dir).expect("admissible cut recovers"),
        "partial is set"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn leading_space_does_not_blind_admission_on_the_read_path() {
    // The admission scan skips leading whitespace like the
    // classifier: the repeated sequence still refuses.
    let mut events = legacy_prefix();
    events.extend_from_slice(b" {\"seq\":\"0\",");
    let dir = stage(
        "ws-seq",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("spaced repeat refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn clean_zero_cut_is_determined_on_the_read_path() {
    // A clean `0` cut can only close zero, so it repeats the staged
    // sequence and refuses.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"seq\":\"0");
    let dir = stage(
        "seq-cut0",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("zero cut refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn max_sequence_admits_no_tail_on_the_read_path() {
    // Past u64::MAX no greater sequence exists: even a bare `{`
    // refuses.
    let first = String::from_utf8(legacy_prefix())
        .expect("prefix utf8")
        .replace("\"seq\": \"0\"", "\"seq\": \"18446744073709551615\"");
    let mut events = first.into_bytes();
    events.extend_from_slice(b"{");
    let dir = stage(
        "seq-max",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("post-max tail refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_excluding_kind_takes_window_floor_on_the_read_path() {
    // Baseline window [100, 1000) with snapshot floor 50: a cut kind
    // excluding snapshots holds ts 50 to the window floor and refuses,
    // while a cut still admitting snapshots takes the lower floor.
    let fixture = std::fs::read_to_string("tests/fixtures/reader/snap-baseline-ok/events.ndjson")
        .expect("read fixture");
    let first = fixture.lines().next().expect("snapshot line");
    let mut events = first.as_bytes().to_vec();
    events.push(b'\n');
    events.extend_from_slice(b"{\"ts_ns\":\"50\",\"kind\":\"m");
    let dir = stage(
        "kind-floor",
        "tests/fixtures/reader/snap-baseline-ok/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("non-snapshot floor refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
    let mut events = first.as_bytes().to_vec();
    events.push(b'\n');
    events.extend_from_slice(b"{\"ts_ns\":\"50\",\"kind\":\"c");
    let dir = stage(
        "kind-floor-ok",
        "tests/fixtures/reader/snap-baseline-ok/session.json",
        &events,
    );
    assert!(
        drain(&dir).expect("snapshot-possible cut recovers"),
        "partial is set"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exact_budget_tail_without_completion_is_definitive_on_the_read_path() {
    // At exactly two bytes under budget only single-byte completions
    // fit: `{` admits none and refuses.
    let mut events = legacy_prefix();
    events.extend_from_slice(format!("{}{{", " ".repeat(65533)).as_bytes());
    let dir = stage(
        "exact-budget",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("exact-budget stub refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exact_budget_tail_with_completion_recovers_on_the_read_path() {
    // The same budget with a near-complete line: `}` completes a
    // parsing, admitted record, so the cut recovers.
    let prefix = String::from_utf8(legacy_prefix()).expect("prefix utf8");
    let mut line = prefix
        .replace("\"seq\": \"0\"", "\"seq\": \"1\"")
        .replace("\"op-1\"", "\"op-9\"");
    line.truncate(line.trim_end().len() - 1);
    let mut events = legacy_prefix();
    events.extend_from_slice(vec![b' '; 65534 - line.len()].as_slice());
    events.extend_from_slice(line.as_bytes());
    let dir = stage(
        "exact-ok",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(
        drain(&dir).expect("exact-budget completion recovers"),
        "partial is set"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exhausted_stream_budget_is_definitive_on_the_read_path() {
    // With the byte allowance one byte short of suffix plus newline,
    // every completion overflows the stream budget and refuses.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"seq\":\"1\",");
    let mut limits = default_limits();
    limits.max_events_bytes = events.len() + 1;
    let dir = stage(
        "stream-budget",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain_limits(&dir, limits).expect_err("stream cap refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn duplicate_operation_is_definitive_on_the_read_path() {
    // The staged bounce already used op-1: a cut repeating it under
    // the same kind can never pass identity admission.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"kind\":\"bounce_attempt\",\"data\":{\"operation_id\":\"op-1\",");
    let dir = stage(
        "dup-op",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("duplicate operation refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn operation_under_fresh_kind_recovers_on_the_read_path() {
    // Operation ids deduplicate per kind: op-1 under map_result is a
    // fresh key and recovers.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"kind\":\"map_result\",\"data\":{\"operation_id\":\"op-1\",");
    let dir = stage(
        "op-kind-ok",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(
        drain(&dir).expect("fresh-kind operation recovers"),
        "partial is set"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn unknown_device_is_definitive_on_the_read_path() {
    // dev-X is outside the session catalog: a bounce naming it can
    // never pass identity admission.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"kind\":\"bounce_attempt\",\"data\":{\"device_id\":\"dev-X\",");
    let dir = stage(
        "unknown-dev",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("unknown device refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn overflowing_bytes_are_definitive_on_the_read_path() {
    // The staged bounce already requested 4096 bytes: u64::MAX more
    // overflows the running total on every completion.
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"kind\":\"bounce_attempt\",\"data\":{\"requested_bytes\":\"18446744073709551615\",",
    );
    let dir = stage(
        "bytes-overflow",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("overflowing bytes refuse");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn huge_bytes_under_unmetered_kind_recover_on_the_read_path() {
    // Only bounces meter bytes: u64::MAX under copy never overflows.
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"kind\":\"copy\",\"data\":{\"bytes\":\"18446744073709551615\",");
    let dir = stage(
        "bytes-kind-ok",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    assert!(
        drain(&dir).expect("unmetered bytes recover"),
        "partial is set"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// A map_result creating `mid` in the adv session (seq/ts advance per
/// call order; the caller stages lines in order).
fn map_create(mid: &str, seq: u64, op: &str) -> Vec<u8> {
    format!(
        "{{\"schema_version\": \"0.1.1\", \"session_id\": \"adv-bad-seq-int\", \"seq\": \"{seq}\", \"ts_ns\": \"1100000000\", \"kind\": \"map_result\", \"source\": {{\"hook\": \"synthetic:map_result\", \"backend\": \"synthetic\", \"profile_id\": \"synthetic-lifecycle-1\", \"measurement\": \"observed\", \"correlation\": \"direct\"}}, \"data\": {{\"operation_id\": \"{op}\", \"success\": true, \"mapping_id\": \"{mid}\", \"return_code\": null, \"mapped_bytes\": \"4096\", \"wire_generation\": null, \"wire_identity\": null}}}}\n"
    )
    .into_bytes()
}

fn unmap_line(mid: &str, seq: u64) -> Vec<u8> {
    format!(
        "{{\"schema_version\": \"0.1.1\", \"session_id\": \"adv-bad-seq-int\", \"seq\": \"{seq}\", \"ts_ns\": \"1200000000\", \"kind\": \"unmap\", \"source\": {{\"hook\": \"synthetic:map_result\", \"backend\": \"synthetic\", \"profile_id\": \"synthetic-lifecycle-1\", \"measurement\": \"observed\", \"correlation\": \"direct\"}}, \"data\": {{\"mapping_id\": \"{mid}\", \"wire_generation\": null, \"wire_identity\": null}}}}\n"
    )
    .into_bytes()
}

#[test]
fn timestamp_cut_outside_window_is_definitive_on_the_read_path() {
    // Window [1e9, 4e9): a cut whose every completion misses it
    // refuses, while a cut admitting inside values recovers.
    for (tag, tail, refuses) in [
        ("ts4000", "{\"ts_ns\":\"4000000000", true),
        ("ts4", "{\"ts_ns\":\"4", true),
        ("ts1", "{\"ts_ns\":\"1", false),
        ("ts39", "{\"ts_ns\":\"39", false),
    ] {
        let mut events = legacy_prefix();
        events.extend_from_slice(tail.as_bytes());
        let dir = stage(
            &format!("tscut-{tag}"),
            "tests/fixtures/reader/adv-bad-seq-int/session.json",
            &events,
        );
        if refuses {
            let err = drain(&dir).expect_err("outside cut refuses");
            assert_definitive(&err);
        } else {
            assert!(drain(&dir).expect("inside cut recovers"), "partial is set");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn duplicate_mapping_cut_is_definitive_on_the_read_path() {
    // m-1 is live: recreating it refuses under every success
    // completion, while a fresh id recovers.
    for (tag, tail, refuses) in [
        (
            "dup",
            "{\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m-1\",",
            true,
        ),
        (
            "fresh",
            "{\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m-9\",",
            false,
        ),
    ] {
        let mut events = map_create("m-1", 1, "op-1");
        events.extend_from_slice(tail.as_bytes());
        let dir = stage(
            &format!("mapcut-{tag}"),
            "tests/fixtures/reader/adv-bad-seq-int/session.json",
            &events,
        );
        if refuses {
            let err = drain(&dir).expect_err("mapping collision refuses");
            assert_definitive(&err);
        } else {
            assert!(
                drain(&dir).expect("fresh mapping recovers"),
                "partial is set"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn unmap_cut_against_mapping_state_is_definitive_on_the_read_path() {
    // Unknown mappings refuse without an excuse; released ones
    // refuse as double releases; live ones recover.
    for (tag, tail, refuses) in [
        (
            "unknown",
            "{\"kind\":\"unmap\",\"data\":{\"mapping_id\":\"m-2\",",
            true,
        ),
        (
            "live",
            "{\"kind\":\"unmap\",\"data\":{\"mapping_id\":\"m-1\",",
            false,
        ),
    ] {
        let mut events = map_create("m-1", 1, "op-1");
        events.extend_from_slice(tail.as_bytes());
        let dir = stage(
            &format!("unmapcut-{tag}"),
            "tests/fixtures/reader/adv-bad-seq-int/session.json",
            &events,
        );
        if refuses {
            let err = drain(&dir).expect_err("bad unmap refuses");
            assert_definitive(&err);
        } else {
            assert!(drain(&dir).expect("live unmap recovers"), "partial is set");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
    // The released case stages two complete lines, so it drains its
    // own count.
    let mut events = map_create("m-1", 1, "op-1");
    events.extend_from_slice(&unmap_line("m-1", 2));
    events.extend_from_slice(b"{\"kind\":\"unmap\",\"data\":{\"mapping_id\":\"m-1\",");
    let dir = stage(
        "unmapcut-released",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let mut reader =
        read_capture(dir.to_str().expect("utf8 dir"), true, default_limits()).expect("open");
    let mut count = 0;
    let err = loop {
        match reader.has_more() {
            Ok(true) => match reader.next_event() {
                Ok(_) => count += 1,
                Err(e) => break e,
            },
            Ok(false) => panic!("released unmap should refuse"),
            Err(e) => break e,
        }
    };
    assert_eq!(count, 2, "both prefix lines read");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn device_cut_outside_catalog_is_definitive_on_the_read_path() {
    // Catalog holds dev-1: a cut admitting no catalog device refuses,
    // while a prefix of one recovers.
    for (tag, tail, refuses) in [
        (
            "outside",
            "{\"kind\":\"bounce_attempt\",\"data\":{\"device_id\":\"dev-2",
            true,
        ),
        (
            "inside",
            "{\"kind\":\"bounce_attempt\",\"data\":{\"device_id\":\"dev-",
            false,
        ),
    ] {
        let mut events = legacy_prefix();
        events.extend_from_slice(tail.as_bytes());
        let dir = stage(
            &format!("devcut-{tag}"),
            "tests/fixtures/reader/adv-bad-seq-int/session.json",
            &events,
        );
        if refuses {
            let err = drain(&dir).expect_err("foreign device cut refuses");
            assert_definitive(&err);
        } else {
            assert!(
                drain(&dir).expect("catalog device cut recovers"),
                "partial is set"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn scope_device_outside_catalog_is_definitive_on_the_read_path() {
    // Snapshot scopes name catalog devices too: dev-X refuses while
    // dev-1 recovers.
    for (tag, tail, refuses) in [
        (
            "outside",
            "{\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"device_id\":\"dev-X\",",
            true,
        ),
        (
            "inside",
            "{\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"device_id\":\"dev-1\",",
            false,
        ),
    ] {
        let mut events = legacy_prefix();
        events.extend_from_slice(tail.as_bytes());
        let dir = stage(
            &format!("scopecut-{tag}"),
            "tests/fixtures/reader/adv-bad-seq-int/session.json",
            &events,
        );
        if refuses {
            let err = drain(&dir).expect_err("foreign scope refuses");
            assert_definitive(&err);
        } else {
            assert!(
                drain(&dir).expect("catalog scope recovers"),
                "partial is set"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn short_budget_tail_is_definitive_on_the_read_path() {
    // A 352-byte tail ending mid-string needs quote plus two closers
    // plus newline (4 bytes): budget 355 refuses it.
    let op = b"{\"kind\":\"bounce_attempt\",\"data\":{\"operation_id\":\"op-2002";
    let mut tail = vec![b' '; 352 - op.len()];
    tail.extend_from_slice(op);
    assert_eq!(tail.len(), 352);
    let mut limits = default_limits();
    limits.max_line_bytes = 355;
    let mut events = Vec::new();
    events.extend_from_slice(&tail);
    let dir = stage(
        "budget-walk",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    // Tail-only staging: no complete prefix line to count.
    let mut reader = read_capture(dir.to_str().expect("utf8 dir"), true, limits).expect("open");
    let err = loop {
        match reader.has_more() {
            Ok(true) => {
                if let Err(e) = reader.next_event() {
                    break e;
                }
            }
            Ok(false) => panic!("short budget should refuse"),
            Err(e) => break e,
        }
    };
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn stream_exact_tail_without_completion_is_definitive_on_the_read_path() {
    // Stream budget exactly two bytes under: only single-byte
    // completions fit, and `{"s` admits none (the key prefix alone
    // keeps every top-level key reachable, so only the budget
    // refuses).
    let mut events = legacy_prefix();
    events.extend_from_slice(b"{\"s");
    let mut limits = default_limits();
    limits.max_events_bytes = events.len() + 2;
    let dir = stage(
        "stream-exact",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain_limits(&dir, limits).expect_err("stream-exact refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sequence_cut_capped_by_previous_is_definitive_on_the_read_path() {
    // Past 9999999999999999999 no `2`-led sequence exceeds it.
    let first = String::from_utf8(legacy_prefix())
        .expect("prefix utf8")
        .replace("\"seq\": \"0\"", "\"seq\": \"9999999999999999999\"");
    let mut events = first.into_bytes();
    events.extend_from_slice(b"{\"seq\":\"2");
    let dir = stage(
        "seqcap",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("capped sequence refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bytes_cut_overflowing_total_is_definitive_on_the_read_path() {
    // 4096 already counted: a u64::MAX cut overflows from its
    // minimum up on every completion.
    let mut events = legacy_prefix();
    events.extend_from_slice(
        b"{\"kind\":\"bounce_attempt\",\"data\":{\"requested_bytes\":\"18446744073709551615",
    );
    let dir = stage(
        "bytesmin",
        "tests/fixtures/reader/adv-bad-seq-int/session.json",
        &events,
    );
    let err = drain(&dir).expect_err("overflowing bytes cut refuses");
    assert_definitive(&err);
    let _ = std::fs::remove_dir_all(&dir);
}
