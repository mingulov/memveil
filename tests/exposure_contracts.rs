// SPDX-License-Identifier: GPL-3.0-or-later
//! Sealed exposure records and source quality: contract tests.
//!
//! The three modules resolve through the wired library, so the
//! tests exercise the same single-compiled code the product runs.

use memveil::analysis::exposure_quality::{RuleOutcome, evaluate_all, rule_outcome_with_facts};
use memveil::capture::exposure_records::{
    EvidenceKey, RequiredSourceEvidence, SNAPSHOT_MAX_LINE_BYTES, SealedEvidenceKey,
    check_evidence_keys, normalize_record, sealed_evidence_keys, snapshot_bundle_data,
    snapshot_facts, snapshot_objects, snapshot_scope_inputs, snapshot_source_evidence,
    snapshot_terminal_status, verify_sealed_snapshot,
};
use memveil::model::exposure::{
    BaselineSample, CLOCK_DOMAINS, ComparisonResult, CoverageSource, ExposureFact, ExposureObject,
    PolicyResult, SEMANTICS, is_exposure_version,
};
use memveil::platform::hash::sha256_hex;

const SEALED: &str = include_str!("exposure/fixtures/contracts/sealed_snapshot.json");
const SEALED_EMPTY_STREAM: &str =
    include_str!("exposure/fixtures/contracts/sealed_empty_stream.json");
const SEALED_GAP_LOST: &str =
    include_str!("exposure/fixtures/contracts/sealed_gap_detail_lost.json");
const SEALED_GAP_UNKNOWN: &str =
    include_str!("exposure/fixtures/contracts/sealed_gap_detail_unknown.json");
const SEALED_GAP_ZERO: &str =
    include_str!("exposure/fixtures/contracts/sealed_gap_detail_zero.json");
const SEALED_DETAIL_DENIED: &str =
    include_str!("exposure/fixtures/contracts/sealed_detail_denied.json");
const SEALED_EMPTY_DETAIL_DENIED: &str =
    include_str!("exposure/fixtures/contracts/sealed_empty_detail_denied.json");
const UNSEALED: &str = include_str!("exposure/fixtures/contracts/unsealed_snapshot.json");
const DUPLICATE: &str = include_str!("exposure/fixtures/contracts/duplicate_evidence.json");
const CROSS_EPOCH: &str = include_str!("exposure/fixtures/contracts/cross_epoch_evidence.json");
const MISSING_TERMINAL: &str = include_str!("exposure/fixtures/contracts/missing_terminal.json");
const FOREIGN_SESSION: &str = include_str!("exposure/fixtures/contracts/foreign_session.json");
const MALFORMED_FACT: &str = include_str!("exposure/fixtures/contracts/malformed_fact.json");
const INVALID_SEMANTICS: &str = include_str!("exposure/fixtures/contracts/invalid_semantics.json");
const INVALID_CLOCK: &str = include_str!("exposure/fixtures/contracts/invalid_clock_domain.json");
const EMPTY_REASON: &str = include_str!("exposure/fixtures/contracts/empty_reason.json");
const DUPLICATE_SEQ: &str = include_str!("exposure/fixtures/contracts/duplicate_seq.json");
const MISSING_CENSUS_KIND: &str =
    include_str!("exposure/fixtures/contracts/missing_census_kind.json");
const NULL_FACT_QUALITY: &str = include_str!("exposure/fixtures/contracts/null_fact_quality.json");
const MARKER_MISSING_TS: &str = include_str!("exposure/fixtures/contracts/marker_missing_ts.json");
const EMPTY_BOUNCE: &str = include_str!("exposure/fixtures/contracts/empty_bounce.json");
const GUESS_MEASUREMENT: &str = include_str!("exposure/fixtures/contracts/guess_measurement.json");
const SEALED_WITH_BOUNCE: &str =
    include_str!("exposure/fixtures/contracts/sealed_with_bounce.json");
const SOURCE_SCOPE: &str = include_str!("exposure/fixtures/contracts/source_scope.json");
const ORDINARY_SEALED: &str = include_str!("exposure/fixtures/contracts/legacy_sealed.json");
const INCOMPLETE_SOURCE: &str = include_str!("exposure/fixtures/contracts/incomplete_source.json");
const BAD_GAP: &str = include_str!("exposure/fixtures/contracts/bad_gap_payload.json");
const EMPTY_HOOK: &str = include_str!("exposure/fixtures/contracts/empty_hook.json");
const DUPLICATE_SOURCES: &str = include_str!("exposure/fixtures/contracts/duplicate_sources.json");
const AVAILABLE_NO_QUALITY: &str =
    include_str!("exposure/fixtures/contracts/available_no_quality.json");
const PARTIAL_BOGUS_QUALITY: &str =
    include_str!("exposure/fixtures/contracts/partial_bogus_quality.json");
const OVERFLOW_RETURN_CODE: &str =
    include_str!("exposure/fixtures/contracts/overflow_return_code.json");
const MULTI_USABLE_SOURCES: &str =
    include_str!("exposure/fixtures/contracts/multi_usable_sources.json");
const MIXED_SOURCES: &str = include_str!("exposure/fixtures/contracts/mixed_sources.json");
const COVERAGE_EXTRA_FIELD: &str =
    include_str!("exposure/fixtures/contracts/coverage_extra_field.json");
const COVERAGE_EXTRA_WINDOW_FIELD: &str =
    include_str!("exposure/fixtures/contracts/coverage_extra_window_field.json");
const UNFINALIZED_STREAM: &str =
    include_str!("exposure/fixtures/contracts/sealed_unfinalized_stream.json");
const ORDINARY_EXPOSURE: &str =
    include_str!("exposure/fixtures/contracts/sealed_legacy_exposure.json");

/// Decode a JSON string literal body (no surrounding quotes).
///
/// This codec round-trips (decode for mutation, re-encode for
/// resealing), unlike the in-crate emit-only escaping helper,
/// which cannot serve integration tests.
fn decode_entry(body: &str) -> String {
    let mut out = String::new();
    let mut chars = body.chars();
    while let Some(char) = chars.next() {
        if char != '\\' {
            out.push(char);
            continue;
        }
        match chars.next().expect("escape follows backslash") {
            '"' => out.push('"'),
            '\\' => out.push('\\'),
            '/' => out.push('/'),
            'b' => out.push('\u{8}'),
            'f' => out.push('\u{c}'),
            'n' => out.push('\n'),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            'u' => {
                let unit = hex4(&mut chars);
                let point = if (0xD800..0xDC00).contains(&unit) {
                    assert_eq!(chars.next(), Some('\\'));
                    assert_eq!(chars.next(), Some('u'));
                    let low = hex4(&mut chars);
                    assert!((0xDC00..0xE000).contains(&low));
                    0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                } else {
                    unit
                };
                out.push(char::from_u32(point).expect("scalar value"));
            }
            other => panic!("bad escape {other}"),
        }
    }
    out
}

fn hex4(chars: &mut std::str::Chars<'_>) -> u32 {
    let mut unit: u32 = 0;
    for _ in 0..4 {
        let digit = chars.next().expect("four hex digits");
        unit = unit * 16 + digit.to_digit(16).expect("four hex digits");
    }
    unit
}

/// Encode a literal line as a JSON string body.
fn encode_entry(line: &str) -> String {
    let mut out = String::with_capacity(line.len() + 2);
    for char in line.chars() {
        match char {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other if (other as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", other as u32));
            }
            other => out.push(other),
        }
    }
    out
}

/// Byte spans of each event_lines entry literal, quotes included.
fn entry_spans(snapshot: &str) -> Vec<(usize, usize)> {
    let array = snapshot.find("\"event_lines\"").expect("lines block");
    let bytes = snapshot.as_bytes();
    let mut pos = snapshot[array..].find('[').expect("array opens") + array + 1;
    let mut spans = Vec::new();
    loop {
        while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\r' | b',') {
            pos += 1;
        }
        if pos >= bytes.len() || bytes[pos] == b']' {
            break;
        }
        assert_eq!(bytes[pos], b'"', "entries are strings");
        let start = pos;
        pos += 1;
        while bytes[pos] != b'"' {
            if bytes[pos] == b'\\' {
                pos += 2;
            } else {
                pos += 1;
            }
        }
        pos += 1;
        spans.push((start, pos));
    }
    spans
}

/// Replace the string value of a `"key": "value"` pair.
fn replace_string_value(text: &mut String, key: &str, value: &str) {
    let needle = format!("\"{key}\": \"");
    let start = text.find(&needle).expect("key present") + needle.len();
    let end = text[start..].find('"').expect("value closes") + start;
    text.replace_range(start..end, value);
}

/// Strip the metadata commitment object from snapshot bytes, if
/// present, dropping one adjacent comma with it.
fn strip_commitment_object(snapshot: &str) -> String {
    let key = "\"commitment\"";
    let Some(at) = snapshot.find(key) else {
        return snapshot.to_string();
    };
    let bytes = snapshot.as_bytes();
    let open = snapshot[at..].find('{').expect("commitment open") + at;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    let mut end = open;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        if in_string {
            if escape {
                escape = false;
            } else if *byte == b'\\' {
                escape = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(depth == 0 && end > open, "balanced commitment object");
    let before = snapshot[..at].trim_end();
    let (cut_start, cut_end) = if before.ends_with(',') {
        (before.len() - 1, end)
    } else {
        let after = snapshot[end..].trim_start();
        assert!(after.starts_with(','), "trailing comma");
        (at, end + (snapshot[end..].len() - after.len()) + 1)
    };
    format!("{}{}", &snapshot[..cut_start], &snapshot[cut_end..])
}

/// Decoded line 0 of the sealed control.
fn control_line0() -> String {
    let spans = entry_spans(SEALED);
    assert_eq!(spans.len(), 3, "control carries three lines");
    let (start, end) = spans[0];
    decode_entry(&SEALED[start + 1..end - 1])
}

/// The sealed control with decoded line 0 replaced, seal recomputed.
///
/// Mirrors the oracle's `resealed_line0`: the digest and byte count
/// follow the new bytes, so only the line's own content can fail.
/// The metadata commitment strips: these cases pin the event-seal
/// path, and a stale commitment would refuse before the line
/// content is judged.
fn resealed_line0(line: &str) -> String {
    let stripped = strip_commitment_object(SEALED);
    let spans = entry_spans(&stripped);
    assert_eq!(spans.len(), 3, "control carries three lines");
    let mut entries: Vec<String> = spans
        .iter()
        .map(|(start, end)| decode_entry(&stripped[start + 1..end - 1]))
        .collect();
    entries[0] = line.to_string();
    let raw: String = entries.concat();
    let mut out = stripped;
    out.replace_range(
        spans[0].0..spans[0].1,
        &format!("\"{}\"", encode_entry(line)),
    );
    replace_string_value(&mut out, "events_bytes", &raw.len().to_string());
    replace_string_value(&mut out, "events_sha256", &sha256_hex(raw.as_bytes()));
    out
}

fn keys_of(facts: &[ExposureFact]) -> Vec<EvidenceKey<'_>> {
    facts
        .iter()
        .map(|fact| EvidenceKey {
            evidence_id: fact.evidence_id.as_str(),
            source_id: fact.source_id.as_str(),
            epoch: fact.epoch,
        })
        .collect()
}

fn borrowed(keys: &[SealedEvidenceKey]) -> Vec<EvidenceKey<'_>> {
    keys.iter()
        .map(|key| EvidenceKey {
            evidence_id: key.evidence_id.as_str(),
            source_id: key.source_id.as_str(),
            epoch: key.epoch,
        })
        .collect()
}

#[test]
fn unsealed_snapshot_cannot_satisfy_rule() {
    let sealed = verify_sealed_snapshot(SEALED).expect("positive control seals");
    assert!(sealed.verified());
    let terminal = snapshot_terminal_status(SEALED).expect("control carries terminal");
    assert_eq!(terminal, "complete_for_scope");
    assert_eq!(seal_verdict(SEALED), RuleOutcome::Satisfied);

    let unsealed = verify_sealed_snapshot(UNSEALED).expect("unsealed parses");
    assert!(!unsealed.verified());
    let outcome = seal_verdict(UNSEALED);
    assert_eq!(outcome, RuleOutcome::Inconclusive);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn duplicate_source_and_cross_epoch_evidence_rejected() {
    let clean = vec![
        ExposureFact::example("ev-1", "sharing-census", 7),
        ExposureFact::example("ev-2", "sharing-census", 7),
    ];
    for fact in &clean {
        fact.validate().unwrap();
    }
    check_evidence_keys(&keys_of(&clean)).unwrap();

    let duplicate = vec![
        ExposureFact::example("ev-1", "sharing-census", 7),
        ExposureFact::example("ev-1", "sharing-census", 7),
    ];
    let err = check_evidence_keys(&keys_of(&duplicate)).unwrap_err();
    assert_eq!(err.what, "evidence_id");

    let mixed = vec![
        ExposureFact::example("ev-1", "sharing-census", 7),
        ExposureFact::example("ev-2", "sharing-census", 8),
    ];
    let err = check_evidence_keys(&keys_of(&mixed)).unwrap_err();
    assert_eq!(err.what, "source_id");

    let control = verify_sealed_snapshot(SEALED).expect("positive control seals");
    assert!(control.verified());
    let owned = sealed_evidence_keys(SEALED).expect("control replays");
    assert!(!owned.is_empty(), "control carries fact identities");
    check_evidence_keys(&borrowed(&owned)).unwrap();

    for (name, snapshot, what) in [
        ("duplicate", DUPLICATE, "evidence_id"),
        ("mixed epochs", CROSS_EPOCH, "source_id"),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} evidence cannot verify");
        let outcome = seal_verdict(snapshot);
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} verdict");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
        let owned = sealed_evidence_keys(snapshot).expect("tainted replays");
        assert!(owned.len() >= 2, "{name} carries two identities");
        let err = check_evidence_keys(&borrowed(&owned)).unwrap_err();
        assert_eq!(err.what, what);
    }
}

#[test]
fn foreign_session_and_malformed_facts_cannot_verify() {
    for (name, snapshot) in [
        ("foreign session", FOREIGN_SESSION),
        ("malformed fact", MALFORMED_FACT),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} evidence cannot verify");
        let terminal = snapshot_terminal_status(snapshot).expect("tainted carries terminal");
        assert_eq!(terminal, "complete_for_scope", "{name} stays settled");
        let outcome = seal_verdict(snapshot);
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} verdict");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
    }
}

#[test]
fn unknown_fact_enums_cannot_verify() {
    for (name, snapshot) in [
        ("unknown semantics", INVALID_SEMANTICS),
        ("unknown clock domain", INVALID_CLOCK),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} evidence cannot verify");
        let terminal = snapshot_terminal_status(snapshot).expect("tainted carries terminal");
        assert_eq!(terminal, "complete_for_scope", "{name} stays settled");
        let outcome = seal_verdict(snapshot);
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} verdict");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
    }

    // Every frozen enum value still validates: the seal gate refuses
    // unknown labels without over-tightening known ones.
    for semantics in SEMANTICS {
        let mut fact = ExposureFact::example("ev-1", "sharing-census", 7);
        fact.semantics = semantics.to_string();
        fact.validate().unwrap();
    }
    for clock in CLOCK_DOMAINS {
        let mut fact = ExposureFact::example("ev-1", "sharing-census", 7);
        fact.clock_domain = clock.to_string();
        fact.validate().unwrap();
    }
}

#[test]
fn required_sources_need_matching_sealed_facts() {
    let owned = sealed_evidence_keys(SEALED).expect("control replays");
    let sources: Vec<&str> = owned.iter().map(|key| key.source_id.as_str()).collect();
    assert!(sources.iter().all(|source| *source == "sharing-census"));
    let terminal = snapshot_terminal_status(SEALED).expect("control carries terminal");
    let outcome = rule_outcome_with_facts(
        true,
        &terminal,
        Some(0),
        true,
        &[("sharing-census", "available", true, true)],
        &sources,
    );
    assert_eq!(outcome, RuleOutcome::Satisfied);

    for (name, facts) in [
        ("undeclared-only", vec!["egress-controls"]),
        ("no facts", vec![]),
    ] {
        let outcome = rule_outcome_with_facts(
            true,
            "complete_for_scope",
            Some(0),
            true,
            &[("sharing-census", "available", true, true)],
            &facts,
        );
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} never satisfies");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
    }
}

/// Replayed fact sources for the composed seal-to-verdict path.
///
/// Snapshots that refuse replay carry no covering facts; the seal
/// gate already failed them, so an empty source list is exact.
fn replayed_sources(snapshot: &str) -> Vec<String> {
    sealed_evidence_keys(snapshot)
        .map(|keys| {
            keys.iter()
                .map(|key| key.source_id.clone())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default()
}

/// The composed verdict over one snapshot for one required source.
///
/// The required source's status and quality usability come from the
/// snapshot's own session, never from a hardcoded triple, so an
/// incomplete persisted source reaches the gate unchanged.
fn seal_verdict(snapshot: &str) -> RuleOutcome {
    let report = verify_sealed_snapshot(snapshot).expect("snapshot parses");
    let scope = snapshot_scope_inputs(snapshot).expect("snapshot carries scope");
    let terminal = scope.terminal_status.clone();
    let owned = replayed_sources(snapshot);
    let sources: Vec<&str> = owned.iter().map(String::as_str).collect();
    // The batch scope read above already carries every source;
    // no second single-shot read is needed (their equality is
    // pinned by the shared-core test).
    let evidence = scope
        .sources
        .iter()
        .find(|(id, _)| id == "sharing-census")
        .map(|(_, evidence)| evidence.clone())
        .unwrap_or_else(RequiredSourceEvidence::absent);
    rule_outcome_with_facts(
        report.verified(),
        &terminal,
        scope.terminal_loss,
        scope.finalized,
        &[(
            "sharing-census",
            evidence.status.as_str(),
            evidence.present,
            evidence.quality_usable,
        )],
        &sources,
    )
}

#[test]
fn persisted_seal_refusals_cannot_verify() {
    for (name, snapshot) in [
        ("empty reason", EMPTY_REASON),
        ("duplicate seq", DUPLICATE_SEQ),
        ("null fact quality", NULL_FACT_QUALITY),
        ("marker without ts_ns", MARKER_MISSING_TS),
        ("empty bounce", EMPTY_BOUNCE),
        ("guessed measurement", GUESS_MEASUREMENT),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} evidence cannot verify");
        let outcome = seal_verdict(snapshot);
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} verdict");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
    }
    let err = verify_sealed_snapshot(MISSING_CENSUS_KIND).unwrap_err();
    assert_eq!(err.what, "kinds");
}

#[test]
fn sealed_bounce_control_verifies_and_satisfies() {
    let report = verify_sealed_snapshot(SEALED_WITH_BOUNCE).expect("bounce control seals");
    assert!(report.verified());
    assert_eq!(seal_verdict(SEALED_WITH_BOUNCE), RuleOutcome::Satisfied);
}

#[test]
fn source_scoped_verdict_needs_matching_facts() {
    // Facts from a source with no coverage rows bind nothing:
    // the seal fails (no second profile smuggled past
    // run-context derivation) and the verdict stays
    // inconclusive, never satisfied.
    let report = verify_sealed_snapshot(SOURCE_SCOPE).expect("scope parses");
    assert!(!report.verified(), "unlisted facts fail the seal");
    let outcome = seal_verdict(SOURCE_SCOPE);
    assert_eq!(
        outcome,
        RuleOutcome::Inconclusive,
        "facts from another source never satisfy"
    );
    assert_ne!(outcome, RuleOutcome::Satisfied, "never satisfies");
}

#[test]
fn ordinary_snapshot_verifies_under_ordinary_rules() {
    let report = verify_sealed_snapshot(ORDINARY_SEALED).expect("ordinary parses");
    assert!(report.verified(), "valid ordinary lines must verify");
}

#[test]
fn persisted_shape_refusals_cannot_verify() {
    for (name, snapshot) in [("bad gap payload", BAD_GAP), ("empty hook", EMPTY_HOOK)] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} cannot verify");
        let outcome = seal_verdict(snapshot);
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} verdict");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
    }
}

#[test]
fn incomplete_source_evidence_is_incomplete() {
    let report = verify_sealed_snapshot(INCOMPLETE_SOURCE).expect("partial parses");
    assert!(report.verified(), "incomplete evidence still seals");
    let outcome = seal_verdict(INCOMPLETE_SOURCE);
    assert_eq!(outcome, RuleOutcome::Incomplete);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn duplicate_coverage_sources_refused_deterministically() {
    let report = verify_sealed_snapshot(DUPLICATE_SOURCES).expect("tainted parses");
    assert!(!report.verified(), "duplicate sources cannot verify");
    let outcome = seal_verdict(DUPLICATE_SOURCES);
    assert_eq!(outcome, RuleOutcome::Inconclusive);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn available_source_without_quality_cannot_satisfy() {
    let report = verify_sealed_snapshot(AVAILABLE_NO_QUALITY).expect("tainted parses");
    assert!(report.verified(), "session shape stays outside the seal");
    let outcome = seal_verdict(AVAILABLE_NO_QUALITY);
    assert_eq!(outcome, RuleOutcome::Inconclusive);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn partial_bogus_quality_is_incomplete() {
    let report = verify_sealed_snapshot(PARTIAL_BOGUS_QUALITY).expect("tainted parses");
    assert!(report.verified(), "bogus quality still seals");
    let outcome = seal_verdict(PARTIAL_BOGUS_QUALITY);
    assert_eq!(outcome, RuleOutcome::Incomplete);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn overflow_return_code_cannot_verify() {
    let report = verify_sealed_snapshot(OVERFLOW_RETURN_CODE).expect("tainted parses");
    assert!(!report.verified(), "return_code past i64 cannot verify");
    let outcome = seal_verdict(OVERFLOW_RETURN_CODE);
    assert_eq!(outcome, RuleOutcome::Inconclusive);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn multi_usable_sources_satisfy() {
    let report = verify_sealed_snapshot(MULTI_USABLE_SOURCES).expect("control parses");
    assert!(report.verified(), "disjoint usable rows verify");
    let outcome = seal_verdict(MULTI_USABLE_SOURCES);
    assert_eq!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn mixed_coverage_sources_are_incomplete() {
    let report = verify_sealed_snapshot(MIXED_SOURCES).expect("tainted parses");
    assert!(report.verified(), "disjoint mixed rows verify");
    let outcome = seal_verdict(MIXED_SOURCES);
    assert_eq!(outcome, RuleOutcome::Incomplete);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn unknown_coverage_fields_cannot_satisfy() {
    let control = verify_sealed_snapshot(SEALED).expect("positive control seals");
    assert!(control.verified());
    assert_eq!(seal_verdict(SEALED), RuleOutcome::Satisfied);
    for (name, snapshot) in [
        ("extra row field", COVERAGE_EXTRA_FIELD),
        ("extra window field", COVERAGE_EXTRA_WINDOW_FIELD),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(report.verified(), "{name} keeps the byte seal");
        let evidence =
            snapshot_source_evidence(snapshot, "sharing-census").expect("snapshot carries sources");
        assert!(evidence.present, "{name} source stays present");
        assert_eq!(evidence.status, "available");
        assert!(
            !evidence.quality_usable,
            "{name} unknown key never supplies usability"
        );
        let outcome = seal_verdict(snapshot);
        assert_eq!(outcome, RuleOutcome::Inconclusive, "{name} verdict");
        assert_ne!(outcome, RuleOutcome::Satisfied, "{name} never satisfies");
    }
}

#[test]
fn missing_terminal_evidence_is_partial() {
    let settled = verify_sealed_snapshot(SEALED).expect("positive control seals");
    assert!(settled.verified());
    let terminal = snapshot_terminal_status(SEALED).expect("control carries terminal");
    assert_eq!(terminal, "complete_for_scope");
    assert_eq!(seal_verdict(SEALED), RuleOutcome::Satisfied);

    let unsettled = verify_sealed_snapshot(MISSING_TERMINAL).expect("partial parses");
    assert!(unsettled.verified(), "partial evidence still seals");
    let terminal = snapshot_terminal_status(MISSING_TERMINAL).expect("partial carries terminal");
    assert_ne!(terminal, "complete_for_scope");
    let outcome = seal_verdict(MISSING_TERMINAL);
    assert_eq!(outcome, RuleOutcome::Partial);
    assert_ne!(outcome, RuleOutcome::Satisfied);
}

#[test]
fn terminal_loss_shape_refuses_bogus_counts() {
    // A malformed terminal loss count refuses at both the
    // single-shot and batch readers: settlement never reads
    // through a loss it cannot parse.
    let needle = "\"terminal\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",";
    assert_eq!(SEALED.matches(needle).count(), 1, "needle anchors terminal");
    let bogus = SEALED.replace(
        needle,
        "\"terminal\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"bogus\",",
    );
    let err = snapshot_terminal_status(&bogus).expect_err("bogus loss refuses");
    assert_eq!(err.what, "terminal");
    assert!(err.message.contains("loss count"), "{}", err.message);
    let err = snapshot_scope_inputs(&bogus).expect_err("batch refuses too");
    assert_eq!(err.what, "terminal");
}

#[test]
fn unfinalized_stream_seals_but_carries_open_capture() {
    // Finalization is not the seal's verdict: the stream seal
    // verifies, and the scope reader reports the complete
    // terminal next to the open capture instead of settling.
    let report = verify_sealed_snapshot(UNFINALIZED_STREAM).expect("unfinalized parses");
    assert!(report.verified(), "open capture still seals");
    assert_eq!(
        snapshot_terminal_status(UNFINALIZED_STREAM).expect("terminal reads"),
        "complete_for_scope"
    );
    let inputs = snapshot_scope_inputs(UNFINALIZED_STREAM).expect("batch reads");
    assert!(!inputs.finalized);
    assert!(is_exposure_version(&inputs.session_version));
    // The snapshot verdict agrees with the evaluator: a
    // complete terminal on an open capture is partial, never
    // satisfied.
    assert_eq!(seal_verdict(UNFINALIZED_STREAM), RuleOutcome::Partial);
}

#[test]
fn ordinary_session_with_exposure_section_is_not_exposure() {
    // The ordinary seal verifies its own (empty) lines, but the
    // session version refuses exposure treatment: an ordinary
    // session carrying a fabricated exposure section is not an
    // exposure capture.
    let report = verify_sealed_snapshot(ORDINARY_EXPOSURE).expect("ordinary parses");
    assert!(report.verified(), "ordinary seal verifies its lines");
    let inputs = snapshot_scope_inputs(ORDINARY_EXPOSURE).expect("batch reads legacy rows");
    assert_eq!(inputs.session_version, "0.1.6");
    assert!(!is_exposure_version(&inputs.session_version));
}

#[test]
fn reseal_round_trip_preserves_the_seal() {
    // The mutation helper itself is sound: re-sealing the
    // untouched control line verifies.
    let report = verify_sealed_snapshot(&resealed_line0(&control_line0())).expect("control parses");
    assert!(report.verified(), "round trip keeps the seal");
}

#[test]
fn noncanonical_line_numbers_fail_the_seal() {
    // Mirrors the oracle test twin over the same
    // re-sealed bytes: the digest matches, so only the strict
    // parse refusal fails the seal on either side.
    let base = control_line0();
    assert_eq!(base.matches("\"native_result\":0,").count(), 1);
    for (label, literal) in [
        ("float", "0.0"),
        ("exponent", "1e+300"),
        ("nan", "NaN"),
        ("infinity", "Infinity"),
        ("leading zero", "01"),
        ("overflow", "9223372036854775808"),
        ("underflow", "-9223372036854775809"),
    ] {
        let line = base.replace(
            "\"native_result\":0,",
            &format!("\"native_result\":{literal},"),
        );
        let report = verify_sealed_snapshot(&resealed_line0(&line)).expect("snapshot parses");
        assert!(!report.verified(), "{label} line must fail the seal");
    }
}

#[test]
fn lone_surrogate_line_fails_the_seal() {
    // Mirrors the oracle twin: the line carries
    // a lone-surrogate escape the seal parser refuses.
    let base = control_line0();
    assert_eq!(base.matches("\"hook\":\"synthetic:exposure\"").count(), 1);
    let line = base.replace("\"hook\":\"synthetic:exposure\"", "\"hook\":\"\\ud800\"");
    let report = verify_sealed_snapshot(&resealed_line0(&line)).expect("snapshot parses");
    assert!(!report.verified(), "lone-surrogate line must fail the seal");
}

#[test]
fn normalize_pins_the_depth_boundary() {
    // Paired with the oracle's strict-parsing boundary pins:
    // 64 nesting levels parse (failing later on shape), 65
    // refuse on depth. Empty and scalar forms both pin, so the
    // exact counting is observable on each side.
    for (opens, closes, label) in [
        ("[".repeat(64), "]".repeat(64), "empty innermost at 64"),
        ("[".repeat(63) + "0", "]".repeat(63), "scalar at 64"),
    ] {
        let text = format!("{{\"a\":{opens}{closes}}}");
        let err = normalize_record(&text).expect_err("shape, not depth");
        assert_eq!(err.message, "unknown record shape", "{label}");
    }
    for (opens, closes, label) in [
        ("[".repeat(65), "]".repeat(65), "empty innermost at 65"),
        ("[".repeat(64) + "0", "]".repeat(64), "scalar at 65"),
    ] {
        let text = format!("{{\"a\":{opens}{closes}}}");
        let err = normalize_record(&text).expect_err("depth refuses");
        assert_eq!(err.message, "too deep", "{label}");
    }
}

#[test]
fn deep_line_fails_the_seal() {
    // Mirrors the oracle twin: the envelope is
    // otherwise well-formed (valid kind and sequence), so depth
    // is the refusal under test. (Content would fail next if
    // the limit were lifted; the exact boundary pins live in
    // normalize_pins_the_depth_boundary instead.)
    let base = control_line0();
    let start = base.find("\"data\":{").expect("data block") + "\"data\":".len();
    let deep = format!(
        "{}{{\"nest\":{}}}}}",
        &base[..start],
        "[".repeat(65) + &"]".repeat(65)
    );
    // Depth is the operative refusal, not a mangled splice:
    // the line parses nowhere past the nesting limit.
    let err = normalize_record(&deep).expect_err("depth refuses");
    assert_eq!(err.message, "too deep");
    let report =
        verify_sealed_snapshot(&resealed_line0(&format!("{deep}\n"))).expect("snapshot parses");
    assert!(!report.verified(), "deep line must fail the seal");
}

#[test]
fn sequence_raise_precedes_later_framing() {
    // Mirrors the oracle twin: the line-0
    // sequence mismatch errors before line-1 framing runs.
    let spans = entry_spans(SEALED);
    let mut entries: Vec<String> = spans
        .iter()
        .map(|(start, end)| decode_entry(&SEALED[start + 1..end - 1]))
        .collect();
    assert_eq!(entries[0].matches("\"seq\":\"0\"").count(), 1);
    entries[0] = entries[0].replace("\"seq\":\"0\"", "\"seq\":\"9\"");
    entries[1] = entries[1]
        .strip_suffix('\n')
        .expect("line carries newline")
        .to_string();
    let mut out = SEALED.to_string();
    for (index, span) in spans.iter().enumerate().rev() {
        out.replace_range(
            span.0..span.1,
            &format!("\"{}\"", encode_entry(&entries[index])),
        );
    }
    let err = verify_sealed_snapshot(&out).expect_err("sequence must raise");
    assert_eq!(err.what, "event_lines");
    assert!(err.message.contains("sequence"), "{}", err.message);
}

#[test]
fn unlisted_source_fact_fails_the_seal() {
    // Mirrors the oracle twin: a fact from a
    // source with no coverage rows binds nothing, so the seal
    // fails instead of admitting a second profile.
    let base = control_line0();
    assert_eq!(base.matches("\"source_id\":\"sharing-census\"").count(), 1);
    assert_eq!(
        base.matches("\"profile_id\":\"synthetic-census-1\"")
            .count(),
        1
    );
    let line = base
        .replace(
            "\"source_id\":\"sharing-census\"",
            "\"source_id\":\"dma-virtio-paths\"",
        )
        .replace(
            "\"profile_id\":\"synthetic-census-1\"",
            "\"profile_id\":\"second-profile\"",
        );
    let report = verify_sealed_snapshot(&resealed_line0(&line)).expect("snapshot parses");
    assert!(
        !report.verified(),
        "unlisted-source fact must fail the seal"
    );
}

#[test]
fn detail_gaps_block_absence_on_both_sides() {
    // Mirrors the oracle twin: sealed detail
    // gaps with positive or unknown loss fail detail while
    // leaving the seal and usability untouched; an explicit
    // zero-loss gap changes nothing.
    for (snapshot, expect_detail, label) in [
        (SEALED_GAP_LOST, false, "lost gap"),
        (SEALED_GAP_UNKNOWN, false, "unknown gap"),
        (SEALED_GAP_ZERO, true, "zero gap"),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("gap snapshot parses");
        assert!(report.verified(), "{label} seals");
        let evidence = snapshot_source_evidence(snapshot, "sharing-census").expect("source reads");
        assert!(evidence.quality_usable, "{label} stays usable");
        assert_eq!(evidence.detail_complete, expect_detail, "{label}");
    }
}

#[test]
fn scope_bits_match_oracle_mirror() {
    // Bit-equality twin of the oracle's scope-mirror test:
    // (settled, per-source (usable, detail)) per fixture,
    // hand-derived from the bytes. Settlement recomputes the
    // attested rule (complete terminal, known-zero loss,
    // finalized capture) over the read inputs.
    for (name, snapshot, settled, usable, detail) in [
        ("sealed", SEALED, true, true, true),
        ("empty", SEALED_EMPTY_STREAM, true, true, true),
        ("denied", SEALED_DETAIL_DENIED, true, true, false),
        (
            "empty-denied",
            SEALED_EMPTY_DETAIL_DENIED,
            true,
            true,
            false,
        ),
        ("unfinalized", UNFINALIZED_STREAM, false, true, true),
        ("gap-lost", SEALED_GAP_LOST, true, true, false),
        ("gap-unknown", SEALED_GAP_UNKNOWN, true, true, false),
        ("gap-zero", SEALED_GAP_ZERO, true, true, true),
        ("missing-terminal", MISSING_TERMINAL, false, true, true),
        ("duplicate", DUPLICATE_SOURCES, true, false, false),
        ("mixed", MIXED_SOURCES, true, false, false),
        ("multi", MULTI_USABLE_SOURCES, true, true, true),
    ] {
        let inputs = snapshot_scope_inputs(snapshot).expect("scope reads");
        assert_eq!(
            inputs.terminal_status == "complete_for_scope"
                && inputs.terminal_loss == Some(0)
                && inputs.finalized,
            settled,
            "{name} settled"
        );
        assert_eq!(inputs.sources.len(), 1, "{name} one source");
        let (id, evidence) = &inputs.sources[0];
        assert_eq!(id, "sharing-census", "{name} source");
        assert_eq!(evidence.quality_usable, usable, "{name} usable");
        assert_eq!(evidence.detail_complete, detail, "{name} detail");
    }
}

#[test]
fn scope_window_rules_match_oracle_mirror() {
    // Mirrors the oracle twin: a reversed
    // capture window is incoherent and a baseline cut past
    // window start fails the window closed (detail false,
    // usability untouched); a cut at start keeps the window.
    const WINDOW: &str = "\"window\": {\n        \"start_ns\": \"1000000000\",\n        \"end_ns\": \"4000000000\"\n      }";
    assert_eq!(SEALED_EMPTY_STREAM.matches(WINDOW).count(), 1);
    let reversed = SEALED_EMPTY_STREAM.replace(
        WINDOW,
        "\"window\": {\n        \"start_ns\": \"4000000000\",\n        \"end_ns\": \"1000000000\"\n      }",
    );
    let inputs = snapshot_scope_inputs(&reversed).expect("scope reads");
    assert_eq!(inputs.sources.len(), 1);
    assert!(inputs.sources[0].1.quality_usable, "reversed stays usable");
    assert!(
        !inputs.sources[0].1.detail_complete,
        "reversed clears detail"
    );
    let late = SEALED_EMPTY_STREAM.replace(
        WINDOW,
        "\"window\": {\n        \"start_ns\": \"1000000000\",\n        \"end_ns\": \"4000000000\",\n        \"baseline_start_ns\": \"1000000001\"\n      }",
    );
    let inputs = snapshot_scope_inputs(&late).expect("scope reads");
    assert!(inputs.sources[0].1.quality_usable, "late cut stays usable");
    assert!(
        !inputs.sources[0].1.detail_complete,
        "late cut clears detail"
    );
    let cut = SEALED_EMPTY_STREAM.replace(
        WINDOW,
        "\"window\": {\n        \"start_ns\": \"1000000000\",\n        \"end_ns\": \"4000000000\",\n        \"baseline_start_ns\": \"1000000000\"\n      }",
    );
    let inputs = snapshot_scope_inputs(&cut).expect("scope reads");
    assert!(inputs.sources[0].1.quality_usable, "cut keeps usable");
    assert!(inputs.sources[0].1.detail_complete, "cut keeps detail");
}

#[test]
fn scope_session_channel_branches_match_oracle_mirror() {
    // Mirrors the oracle twin: a partial,
    // lossy, or missing session detail channel fails detail
    // for every source while usability stays untouched.
    const BLOCK: &str = "      \"detail\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",\n        \"scope\": \"synthetic census snapshot\",\n        \"reason\": \"Synthetic control; this capture is synthetic.\"\n      },\n";
    assert_eq!(SEALED_EMPTY_STREAM.matches(BLOCK).count(), 1);
    for (label, block) in [
        (
            "partial/7",
            "      \"detail\": {\n        \"status\": \"partial\",\n        \"loss_count\": \"7\",\n        \"scope\": \"synthetic census snapshot\",\n        \"reason\": \"Synthetic control; this capture is synthetic.\"\n      },\n",
        ),
        (
            "complete/null",
            "      \"detail\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": null,\n        \"scope\": \"synthetic census snapshot\",\n        \"reason\": \"Synthetic control; this capture is synthetic.\"\n      },\n",
        ),
        (
            "complete/3",
            "      \"detail\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"3\",\n        \"scope\": \"synthetic census snapshot\",\n        \"reason\": \"Synthetic control; this capture is synthetic.\"\n      },\n",
        ),
        ("missing block", ""),
    ] {
        let tainted = SEALED_EMPTY_STREAM.replace(BLOCK, block);
        assert_ne!(tainted, SEALED_EMPTY_STREAM, "{label}");
        let inputs = snapshot_scope_inputs(&tainted).expect("scope reads");
        assert_eq!(inputs.sources.len(), 1, "{label}");
        assert!(inputs.sources[0].1.quality_usable, "{label} usable");
        assert!(!inputs.sources[0].1.detail_complete, "{label} detail");
    }
}

#[test]
fn scope_group_cover_branches_match_oracle_mirror() {
    // Mirrors the oracle twin: jointly
    // covering rows settle detail only within one (subject,
    // phase) group; a split subject or a split phase leaves
    // every group short of the window.
    fn replace_second(haystack: &str, pat: &str, rep: &str) -> String {
        let first = haystack.find(pat).expect("two rows");
        let second = haystack[first + pat.len()..].find(pat).expect("two rows") + first + pat.len();
        format!(
            "{}{}{}",
            &haystack[..second],
            rep,
            &haystack[second + pat.len()..]
        )
    }
    assert_eq!(
        MULTI_USABLE_SOURCES
            .matches("\"subject_id\": \"guest-direct-map\"")
            .count(),
        2
    );
    assert_eq!(
        MULTI_USABLE_SOURCES
            .matches("\"phase\": \"pre_attach\"")
            .count(),
        2
    );
    for (label, pat, rep) in [
        (
            "split subject",
            "\"subject_id\": \"guest-direct-map\"",
            "\"subject_id\": \"guest-kernel-allocator\"",
        ),
        (
            "split phase",
            "\"phase\": \"pre_attach\"",
            "\"phase\": \"observed\"",
        ),
    ] {
        let tainted = replace_second(MULTI_USABLE_SOURCES, pat, rep);
        let inputs = snapshot_scope_inputs(&tainted).expect("scope reads");
        assert_eq!(inputs.sources.len(), 1, "{label}");
        assert!(inputs.sources[0].1.quality_usable, "{label} usable");
        assert!(!inputs.sources[0].1.detail_complete, "{label} detail");
    }
}

#[test]
fn malformed_row_status_refuses_on_both_sides() {
    // Mirrors the oracle twin: a row naming a
    // source without a string status refuses the scope read
    // instead of degrading to a verdict.
    assert_eq!(
        SEALED_EMPTY_STREAM
            .matches("\"status\": \"available\"")
            .count(),
        1
    );
    let tainted = SEALED_EMPTY_STREAM.replace("\"status\": \"available\"", "\"status\": 5");
    let err = snapshot_source_evidence(&tainted, "sharing-census").expect_err("refuses");
    assert_eq!(err.what, "status");
}

#[test]
fn session_block_depth_refuses_on_both_sides() {
    // Mirrors the oracle twin: depth past the
    // limit refuses the whole snapshot parse, whatever the
    // bytes would otherwise prove.
    assert_eq!(SEALED.matches("\"session\": {").count(), 1);
    let deep = SEALED.replacen(
        "\"session\": {",
        &format!(
            "\"session\": {{\"probe\": {},",
            "[".repeat(65) + &"]".repeat(65)
        ),
        1,
    );
    let err = verify_sealed_snapshot(&deep).expect_err("depth refuses");
    assert_eq!(err.what, "record");
    assert_eq!(err.message, "too deep");
}

#[test]
fn session_block_float_refuses() {
    // Mirrors the oracle twin: a float in the
    // session block refuses the whole snapshot parse.
    assert_eq!(SEALED.matches("\"line_count\": \"3\"").count(), 1);
    let floated = SEALED.replace("\"line_count\": \"3\"", "\"line_count\": 3.0");
    let err = verify_sealed_snapshot(&floated).expect_err("float must refuse");
    assert_eq!(err.what, "number");
}

#[test]
fn record_shapes_validate_frozen_fields() {
    CoverageSource::example().validate().unwrap();
    ExposureFact::example("ev-1", "sharing-census", 7)
        .validate()
        .unwrap();
    ExposureObject::example().validate().unwrap();
    BaselineSample::example().validate().unwrap();
    PolicyResult::example().validate().unwrap();
    ComparisonResult::example().validate().unwrap();

    let mut bad = CoverageSource::example();
    bad.status = "made_up".to_string();
    assert!(bad.validate().is_err());

    let mut bad = ExposureFact::example("ev-1", "sharing-census", 7);
    bad.semantics = "guess".to_string();
    assert!(bad.validate().is_err());

    let mut bad = ExposureObject::example();
    bad.object_class = "heap".to_string();
    assert!(bad.validate().is_err());

    let mut bad = BaselineSample::example();
    bad.units = "pages".to_string();
    assert!(bad.validate().is_err());

    let mut bad = PolicyResult::example();
    bad.result = "conforms_maybe".to_string();
    assert!(bad.validate().is_err());

    let mut bad = ComparisonResult::example();
    bad.compatibility = "close_enough".to_string();
    assert!(bad.validate().is_err());
}

#[test]
fn canonical_encoding_round_trips_exactly() {
    let canonical = include_str!("exposure/fixtures/contracts/replay_canonical.json");
    let shuffled = include_str!("exposure/fixtures/contracts/replay_shuffled.json");
    let first = normalize_record(canonical).unwrap();
    assert_eq!(first, canonical.trim_end());
    let second = normalize_record(shuffled).unwrap();
    assert_eq!(second, canonical.trim_end());
    assert_eq!(
        normalize_record(&first).unwrap(),
        first,
        "normalization is idempotent"
    );
}

#[test]
fn snapshot_path_refuses_unknown_and_non_object_integrity() {
    let bogus = SEALED.replacen(
        "\"integrity\": {",
        "\"integrity\": {\n        \"bogus\": \"0\",",
        1,
    );
    assert_ne!(bogus, SEALED);
    let err = verify_sealed_snapshot(&bogus).unwrap_err();
    assert_eq!(err.what, "integrity");
    assert_eq!(err.message, "unknown field");

    let null = SEALED.replacen(
        "\"integrity\": {",
        "\"integrity\": null, \"sidelined\": {",
        1,
    );
    assert_ne!(null, SEALED);
    let err = verify_sealed_snapshot(&null).unwrap_err();
    assert_eq!(err.what, "integrity");
    assert_eq!(err.message, "expected object");

    let unsealed = verify_sealed_snapshot(UNSEALED).expect("unsealed parses");
    assert!(!unsealed.verified());
}

#[test]
fn snapshot_lines_carry_position_and_trailing_newline() {
    let shifted = SEALED.replacen("\\\"seq\\\":\\\"0\\\"", "\\\"seq\\\":\\\"5\\\"", 1);
    assert_ne!(shifted, SEALED);
    let err = verify_sealed_snapshot(&shifted).unwrap_err();
    assert_eq!(err.what, "event_lines");
    assert_eq!(err.message, "sequence mismatch");

    let stripped = SEALED.replacen("\\n\"", "\"", 1);
    assert_ne!(stripped, SEALED);
    let err = verify_sealed_snapshot(&stripped).unwrap_err();
    assert_eq!(err.what, "event_lines");
    assert_eq!(err.message, "missing trailing newline");
}

/// Byte offset just past the opening quote of the first event line.
fn first_entry_open(snapshot: &str) -> usize {
    let anchor = snapshot.find("\"event_lines\"").expect("event_lines key");
    let rest = &snapshot[anchor..];
    let bracket = rest.find('[').expect("event_lines array");
    let quote = rest[bracket..].find('"').expect("first entry") + bracket;
    anchor + quote + 1
}

/// Decoded byte length of the first event line entry.
fn first_entry_len(snapshot: &str) -> usize {
    let raw = snapshot.as_bytes();
    let mut pos = first_entry_open(snapshot);
    let mut len = 0;
    loop {
        let byte = raw[pos];
        if byte == b'\\' {
            assert_ne!(raw[pos + 1], b'u', "no unicode escapes in fixtures");
            pos += 2;
            len += 1;
            continue;
        }
        if byte == b'"' {
            break;
        }
        pos += 1;
        len += 1;
    }
    len
}

/// Insert `pad` spaces at the start of the first event line entry.
fn pad_first_entry(snapshot: &str, pad: usize) -> String {
    let at = first_entry_open(snapshot);
    let mut out = String::with_capacity(snapshot.len() + pad);
    out.push_str(&snapshot[..at]);
    out.push_str(&" ".repeat(pad));
    out.push_str(&snapshot[at..]);
    out
}

#[test]
fn snapshot_path_splits_and_bounds_physical_lines() {
    assert_eq!(
        SNAPSHOT_MAX_LINE_BYTES, 65536,
        "snapshot line bound matches the capture reader"
    );
    let split = SEALED.replacen("\\n\"", "\\n\\n\"", 1);
    assert_ne!(split, SEALED);
    let err = verify_sealed_snapshot(&split).unwrap_err();
    assert_eq!(err.what, "event_lines");
    assert_eq!(err.message, "extra newline");

    let entry_len = first_entry_len(SEALED);
    assert!(entry_len < 65536, "fixture entry fits the bound");
    let capped = pad_first_entry(SEALED, 65536 - entry_len);
    let report = verify_sealed_snapshot(&capped).expect("capped line parses");
    assert!(!report.verified(), "edited bytes must fail the seal");
    let oversize = pad_first_entry(SEALED, 65536 - entry_len + 1);
    let err = verify_sealed_snapshot(&oversize).unwrap_err();
    assert_eq!(err.what, "event_lines");
    assert_eq!(err.message, "line too large");
}

#[test]
fn tampered_bytes_fail_the_seal() {
    let report = verify_sealed_snapshot(SEALED).expect("positive control seals");
    assert!(report.verified());
    let tampered = SEALED.replacen("op-1", "op-2", 1);
    assert_ne!(tampered, SEALED);
    let report = verify_sealed_snapshot(&tampered).expect("tampered parses");
    assert!(!report.verified(), "edited bytes must fail the seal");
}

#[test]
fn other_versions_stay_outside_exposure() {
    assert!(is_exposure_version("0.3.2"));
    assert!(!is_exposure_version("0.3.0"));
    assert!(!is_exposure_version("0.1.6"));
    assert!(!is_exposure_version("0.2.0"));
    assert!(!is_exposure_version(""));
}

#[test]
fn quality_channels_stay_independent() {
    let statuses = [
        "complete_for_scope",
        "complete_for_scope",
        "complete_for_scope",
        "complete_for_scope",
        "complete_for_scope",
    ];
    let losses = [Some(0), Some(0), Some(0), Some(0), Some(0)];
    let base = evaluate_all(&statuses, &losses);
    assert!(base.iter().all(|usable| *usable));
    for channel in 0..5 {
        let mut varied = statuses;
        varied[channel] = "unavailable";
        let mut varied_loss = losses;
        varied_loss[channel] = None;
        let out = evaluate_all(&varied, &varied_loss);
        for (index, usable) in out.iter().enumerate() {
            assert_eq!(
                *usable,
                index != channel,
                "channel {channel} must not move channel {index}"
            );
        }
    }
}

#[test]
fn snapshot_readers_replay_verified_records() {
    let facts = snapshot_facts(SEALED).expect("facts replay");
    assert_eq!(facts.len(), 2);
    assert!(facts.iter().all(|fact| fact.source_id == "sharing-census"));
    for fact in &facts {
        fact.validate().expect("replayed fact validates");
    }
    let objects = snapshot_objects(SEALED).expect("objects replay");
    assert_eq!(objects.len(), 1);
    assert_eq!(objects[0].object_token, "tok-1");
    assert_eq!(objects[0].generation, 1);
}

#[test]
fn snapshot_scope_inputs_match_single_shot_readers() {
    let batch = snapshot_scope_inputs(SEALED).expect("batch reads");
    assert_eq!(batch.session_id, "exposure-sealed-1");
    assert_eq!(
        batch.terminal_status,
        snapshot_terminal_status(SEALED).expect("terminal reads")
    );
    assert_eq!(batch.platforms, vec!["ordinary-linux".to_string()]);
    assert_eq!(
        batch.source_profiles,
        vec![(
            "sharing-census".to_string(),
            Some("synthetic-census-1".to_string())
        )]
    );
    assert_eq!(batch.sources.len(), 1);
    for (id, evidence) in &batch.sources {
        assert_eq!(
            evidence,
            &snapshot_source_evidence(SEALED, id).expect("source reads")
        );
    }
}

#[test]
fn snapshot_bundle_data_matches_single_shot_readers() {
    // The combined read parses once but yields exactly what the
    // three single-shot readers yield on their own parses.
    let bundle = snapshot_bundle_data(SEALED).expect("bundle reads");
    assert_eq!(
        bundle.inputs,
        snapshot_scope_inputs(SEALED).expect("scope reads")
    );
    assert_eq!(bundle.facts, snapshot_facts(SEALED).expect("facts read"));
    assert_eq!(
        bundle.objects,
        snapshot_objects(SEALED).expect("objects read")
    );
}
