// SPDX-License-Identifier: GPL-3.0-or-later
//! Sealed exposure records: contract tests.
//!
//! The modules resolve through the wired library, so the
//! tests exercise the same single-compiled code the product runs.

use memveil::capture::exposure_records::{
    EvidenceKey, SNAPSHOT_MAX_LINE_BYTES, check_evidence_keys, verify_sealed_snapshot,
};
use memveil::model::encode::canonical_commitment;
use memveil::model::exposure::{
    BaselineSample, CLOCK_DOMAINS, CoverageSource, ExposureFact, ExposureObject, SEMANTICS,
    is_exposure_version,
};
use memveil::model::session::parse_session;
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
const SNAPSHOT_MISSING_TS: &str =
    include_str!("exposure/fixtures/contracts/snapshot_missing_ts.json");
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
/// The metadata commitment recomputes too: a stale one would
/// refuse before the line content is judged.
fn resealed_line0(line: &str) -> String {
    let spans = entry_spans(SEALED);
    assert_eq!(spans.len(), 3, "control carries three lines");
    let mut entries: Vec<String> = spans
        .iter()
        .map(|(start, end)| decode_entry(&SEALED[start + 1..end - 1]))
        .collect();
    entries[0] = line.to_string();
    let raw: String = entries.concat();
    let mut out = SEALED.to_string();
    out.replace_range(
        spans[0].0..spans[0].1,
        &format!("\"{}\"", encode_entry(line)),
    );
    replace_string_value(&mut out, "events_bytes", &raw.len().to_string());
    replace_string_value(&mut out, "events_sha256", &sha256_hex(raw.as_bytes()));
    let open = out.find("\"session\":").expect("session") + "\"session\":".len();
    let end = out.find(",\n  \"event_lines\"").expect("session ends");
    let session = parse_session(&out.as_bytes()[open..end]).expect("session parses");
    let sealed = canonical_commitment(&session).expect("canonical");
    replace_string_value(&mut out, "sealed_sha256", &sha256_hex(sealed.as_bytes()));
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

#[test]
fn unsealed_snapshot_cannot_verify() {
    let sealed = verify_sealed_snapshot(SEALED).expect("positive control seals");
    assert!(sealed.verified());
    let unsealed = verify_sealed_snapshot(UNSEALED).expect("unsealed parses");
    assert!(!unsealed.verified());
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

    for (name, snapshot) in [("duplicate", DUPLICATE), ("mixed epochs", CROSS_EPOCH)] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} evidence cannot verify");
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
fn persisted_seal_refusals_cannot_verify() {
    for (name, snapshot) in [
        ("empty reason", EMPTY_REASON),
        ("duplicate seq", DUPLICATE_SEQ),
        ("null fact quality", NULL_FACT_QUALITY),
        ("snapshot without ts_ns", SNAPSHOT_MISSING_TS),
        ("empty bounce", EMPTY_BOUNCE),
        ("guessed measurement", GUESS_MEASUREMENT),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("tainted parses");
        assert!(!report.verified(), "{name} evidence cannot verify");
    }
    let err = verify_sealed_snapshot(MISSING_CENSUS_KIND).unwrap_err();
    assert_eq!(err.what, "kinds");
}

#[test]
fn sealed_controls_verify() {
    for (name, snapshot) in [
        ("bounce", SEALED_WITH_BOUNCE),
        ("empty stream", SEALED_EMPTY_STREAM),
        ("detail denied", SEALED_DETAIL_DENIED),
        ("empty stream, detail denied", SEALED_EMPTY_DETAIL_DENIED),
        ("incomplete source", INCOMPLETE_SOURCE),
        ("disjoint usable rows", MULTI_USABLE_SOURCES),
        ("disjoint mixed rows", MIXED_SOURCES),
        ("open capture", UNFINALIZED_STREAM),
        ("missing terminal", MISSING_TERMINAL),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("control parses");
        assert!(report.verified(), "{name} seals");
    }
}

#[test]
fn facts_from_a_source_without_coverage_fail_the_seal() {
    let report = verify_sealed_snapshot(SOURCE_SCOPE).expect("scope parses");
    assert!(!report.verified(), "unlisted facts fail the seal");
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
    }
}

#[test]
fn duplicate_coverage_sources_refused_deterministically() {
    let report = verify_sealed_snapshot(DUPLICATE_SOURCES).expect("tainted parses");
    assert!(!report.verified(), "duplicate sources cannot verify");
}

#[test]
fn available_source_without_quality_is_refused() {
    let err = verify_sealed_snapshot(AVAILABLE_NO_QUALITY).expect_err("no such session");
    assert_eq!(
        (err.what.as_str(), err.message.as_str()),
        ("exposure.sources", "missing field")
    );
}

#[test]
fn partial_bogus_quality_is_refused() {
    let err = verify_sealed_snapshot(PARTIAL_BOGUS_QUALITY).expect_err("no such session");
    assert_eq!(
        (err.what.as_str(), err.message.as_str()),
        ("exposure.sources", "unknown quality field")
    );
}

#[test]
fn overflow_return_code_cannot_verify() {
    let report = verify_sealed_snapshot(OVERFLOW_RETURN_CODE).expect("tainted parses");
    assert!(!report.verified(), "return_code past i64 cannot verify");
}

#[test]
fn unknown_coverage_fields_are_refused() {
    for (snapshot, why) in [
        (COVERAGE_EXTRA_FIELD, "unknown coverage field"),
        (COVERAGE_EXTRA_WINDOW_FIELD, "unknown window field"),
    ] {
        let err = verify_sealed_snapshot(snapshot).expect_err("no such session");
        assert_eq!(
            (err.what.as_str(), err.message.as_str()),
            ("exposure.sources", why)
        );
    }
}

#[test]
fn ordinary_session_with_exposure_section_is_not_exposure() {
    // An ordinary session carrying a fabricated exposure section is
    // no session at all.
    let err = verify_sealed_snapshot(ORDINARY_EXPOSURE).expect_err("no such session");
    assert_eq!(
        (err.what.as_str(), err.message.as_str()),
        ("exposure", "requires schema 0.3.2")
    );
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
fn deep_line_fails_the_seal() {
    // Mirrors the oracle twin: the envelope is
    // otherwise well-formed (valid kind and sequence), so depth
    // is the refusal under test. (Content would fail next if
    // the limit were lifted; a unit test of the reader pins the
    // exact boundary.)
    let base = control_line0();
    let start = base.find("\"data\":{").expect("data block") + "\"data\":".len();
    let deep = format!(
        "{}{{\"nest\":{}}}}}",
        &base[..start],
        "[".repeat(65) + &"]".repeat(65)
    );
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
fn gap_snapshots_seal() {
    for (snapshot, label) in [
        (SEALED_GAP_LOST, "lost gap"),
        (SEALED_GAP_UNKNOWN, "unknown gap"),
        (SEALED_GAP_ZERO, "zero gap"),
    ] {
        let report = verify_sealed_snapshot(snapshot).expect("gap snapshot parses");
        assert!(report.verified(), "{label} seals");
    }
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
    assert!(!is_exposure_version("0.1.7"));
    assert!(!is_exposure_version("0.2.0"));
    assert!(!is_exposure_version(""));
}
