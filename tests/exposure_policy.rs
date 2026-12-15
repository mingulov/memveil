// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline authored-policy checks: reader bounds plus rule evaluation.
//!
//! The two modules resolve through the wired library.
//!
//! Behavior contract (frozen public text:
//! `docs/exposure-policy.md` plus the exposure catalog
//! vocabularies): duplicate keys, conflicting rules,
//! unknown kinds and empty scopes refuse; an unknown
//! selector is inconclusive, never an allowlist match; a
//! proved violation outranks unrelated loss but keeps the
//! gap visible; cross-capture opaque-id equality is
//! refused.

use memveil::analysis::exposure_policy::{EvalInput, Fact, Object, evaluate, strict_exit};
use memveil::model::encode::canonical_commitment;
use memveil::model::exposure::{ExposureFact, ExposureObject, PolicyResult};
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;
use memveil::platform::policy_reader::{
    Json, parse_decimal_u64, parse_json, parse_policy_text, read_policy_file,
};
use std::fs;
use std::path::{Path, PathBuf};

const SCOPE: &str = "virtio-queue-lifetimes";
const SOURCE: &str = "dma-virtio-paths";
const CLOCK: &str = "guest_monotonic_active";

const CLOSED_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.1.0",
  "policy_id": "closed-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "profile": "synthetic-offline"},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "no-unexpected-queue",
      "selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": [
    {"exception_id": "admitted-device-path", "rule_id": "no-unexpected-queue", "field": "peer_class", "values": ["host-device"], "reason": "admitted device path"}
  ]
}"#;

fn only(results: &[PolicyResult]) -> &PolicyResult {
    assert_eq!(results.len(), 1, "want one rule result");
    &results[0]
}

/// Snapshot bytes with the session objects array replaced by
/// `inner`. The bracket scan skips string literals, so
/// brackets inside labels cannot misalign the splice.
fn splice_objects(snapshot: &str, inner: &str) -> String {
    const OBJECTS: &str = "\"objects\": [";
    assert_eq!(snapshot.matches(OBJECTS).count(), 1);
    let start = snapshot.find(OBJECTS).expect("objects array") + OBJECTS.len();
    let mut depth = 1usize;
    let mut end = start;
    let mut quoted = false;
    let mut escaped = false;
    for (offset, byte) in snapshot[start..].bytes().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    end = start + offset;
                    break;
                }
            }
            _ => {}
        }
    }
    assert_ne!(end, start, "objects array closes");
    format!("{}{}{}", &snapshot[..start], inner, &snapshot[end..])
}

const SEALED_SNAPSHOT: &str = include_str!("exposure/fixtures/contracts/sealed_snapshot.json");
const UNSEALED_SNAPSHOT: &str = include_str!("exposure/fixtures/contracts/unsealed_snapshot.json");
const SEALED_EMPTY_STREAM: &str =
    include_str!("exposure/fixtures/contracts/sealed_empty_stream.json");
const SEALED_MIXED_PROFILES: &str =
    include_str!("exposure/fixtures/contracts/sealed_mixed_profiles.json");
const SEALED_DETAIL_DENIED: &str =
    include_str!("exposure/fixtures/contracts/sealed_detail_denied.json");
const SEALED_EMPTY_DETAIL_DENIED: &str =
    include_str!("exposure/fixtures/contracts/sealed_empty_detail_denied.json");
const SEALED_EMPTY_ZERO_WINDOW: &str =
    include_str!("exposure/fixtures/contracts/sealed_empty_zero_window.json");
const SEALED_UNFINALIZED_STREAM: &str =
    include_str!("exposure/fixtures/contracts/sealed_unfinalized_stream.json");
const SEALED_LEGACY_EXPOSURE: &str =
    include_str!("exposure/fixtures/contracts/sealed_legacy_exposure.json");
const MULTI_USABLE_SOURCES: &str =
    include_str!("exposure/fixtures/contracts/multi_usable_sources.json");

/// Byte span of the session object inside snapshot bytes.
fn session_span(snapshot: &str) -> (usize, usize) {
    let key = "\"session\"";
    let at = snapshot.find(key).expect("session key");
    let open = snapshot[at..].find('{').expect("session open") + at;
    let bytes = snapshot.as_bytes();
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
    assert!(depth == 0 && end > open, "balanced session object");
    (open, end)
}

/// Strip the metadata commitment object from snapshot bytes, if
/// present, dropping one adjacent comma with it.
fn strip_snapshot_commitment(snapshot: &str) -> String {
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

/// Re-mint snapshot bytes with a version-3 commitment through
/// the product encoder: strip any carried commitment, compute
/// version-3 bytes over the parsed session, bump the session
/// line, and inject the digest. Spliced variants that must stay
/// sealed re-mint here; content-refusal pins strip instead.
fn remint_snapshot_v3(snapshot: &str) -> String {
    let stripped = strip_snapshot_commitment(snapshot);
    let (open, end) = session_span(&stripped);
    let session_text = stripped[open..end].to_string();
    let mut session = parse_session(session_text.as_bytes()).expect("mint session parses");
    session.commitment.version = "3".to_string();
    let bytes = canonical_commitment(&session).expect("v3 bytes encode");
    assert!(bytes.starts_with("{\"v\":\"3\","), "v3 prefix shape");
    let digest = sha256_hex(bytes.as_bytes());
    let mut sealed = session_text;
    let mut bumped = false;
    for (old, new) in [("0.3.0", "0.3.2"), ("0.3.1", "0.3.3")] {
        let from = format!("\"schema_version\": \"{old}\"");
        if sealed.contains(&from) {
            assert_eq!(sealed.matches(&from).count(), 1);
            sealed = sealed.replacen(&from, &format!("\"schema_version\": \"{new}\""), 1);
            bumped = true;
        }
    }
    if !bumped {
        assert!(
            sealed.matches("\"schema_version\": \"0.3.2\"").count() == 1
                || sealed.matches("\"schema_version\": \"0.3.3\"").count() == 1,
            "minted line already versioned"
        );
    }
    let anchor = "\"capture\": {";
    assert_eq!(sealed.matches(anchor).count(), 1);
    let sealed = sealed.replacen(
        anchor,
        &format!(
            "\"capture\": {{\"commitment\": {{\"version\": \"3\", \"algorithm\": \"sha256\", \"sealed_sha256\": \"{digest}\"}}, "
        ),
        1,
    );
    format!("{}{}{}", &stripped[..open], sealed, &stripped[end..])
}

fn capability_policy(selector: &str, required: &str) -> String {
    CLOSED_POLICY
        .replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            selector,
        )
        .replace(r#""required_sources": ["dma-virtio-paths"]"#, required)
}

const PAIR_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.1.0",
  "policy_id": "pair-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "profile": "synthetic-offline"},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "b-second",
      "selector": {"source_id": "dma-virtio-paths", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    },
    {
      "rule_id": "a-first",
      "selector": {"source_id": "dma-virtio-paths", "semantics": "request", "peer_class": "host-device"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": [
    {"exception_id": "cover-a", "rule_id": "a-first", "field": "peer_class", "values": ["host-device"], "reason": "covers the narrow rule only"}
  ]
}"#;

const BOUNDARY_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.1.0",
  "policy_id": "boundary-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "profile": "synthetic-offline"},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "queues-released",
      "selector": {"object_class": "queue", "source_id": "dma-virtio-paths"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": {"status": "released"}
    }
  ],
  "exceptions": []
}"#;

#[test]
fn closed_policy_parses() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("valid policy parses");
    assert_eq!(policy.policy_id, "closed-scope");
    assert_eq!(policy.subject_scope, SCOPE);
    assert_eq!(policy.platform, "ordinary-linux");
    assert_eq!(policy.profile, "synthetic-offline");
    assert_eq!(policy.required_sources, vec![SOURCE.to_string()]);
    assert_eq!(policy.clock, CLOCK);
    assert!(policy.role_bindings.is_empty());
    assert_eq!(policy.rules.len(), 1);
    assert_eq!(policy.rules[0].permitted, "allowlisted-only");
    assert_eq!(policy.rules[0].limit_window, "capture");
    assert_eq!(policy.exceptions.len(), 1);
    assert_eq!(policy.exceptions[0].reason, "admitted device path");
    assert!(policy.prerequisites.is_none());
    assert!(policy.expected_findings.is_empty());
}

#[test]
fn empty_evaluation_is_inconclusive() {
    use memveil::analysis::exposure_policy::aggregate;
    assert_eq!(aggregate(&[]), "inconclusive");
}

#[test]
fn strict_exit_table() {
    assert_eq!(strict_exit("conforms"), 0);
    assert_eq!(strict_exit("deviates_known"), 0);
    assert_eq!(strict_exit("violates"), 5);
    assert_eq!(strict_exit("inconclusive"), 4);
    assert_eq!(strict_exit("unavailable"), 4);
    assert_eq!(strict_exit("bogus"), 2);
}

fn refuse_code(text: &str) -> String {
    parse_policy_text(text)
        .expect_err("must refuse")
        .code
        .to_string()
}

fn refuse_message(text: &str) -> String {
    parse_policy_text(text).expect_err("must refuse").message
}

#[test]
fn reader_refuses_malformed_policies() {
    assert_eq!(refuse_code("not json"), "malformed");
    assert_eq!(refuse_code(r#"{"schema": "policy"}"#), "missing-field");
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""schema_version": "0.1.0""#,
            r#""schema_version": "9.9.9""#
        )),
        "bad-version"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""permitted": "allowlisted-only""#,
            r#""permitted": "anything-goes""#
        )),
        "unknown-permitted"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(r#""window": "capture""#, r#""window": "forever""#)),
        "unknown-window"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""clock": "guest_monotonic_active""#,
            r#""clock": "wallclock""#
        )),
        "unknown-clock"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""platform": "ordinary-linux""#,
            r#""platform": "future-cell""#
        )),
        "unknown-platform"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""profile": "synthetic-offline""#,
            r#""profile": "not opaque!!""#
        )),
        "bad-id-shape"
    );
    assert_eq!(
        refuse_code(
            &CLOSED_POLICY.replace(r#""values": ["host-device"]"#, r#""values": ["a\nb"]"#)
        ),
        "control-in-label"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            r#""selector": {"wiggle": "x"}"#
        )),
        "unknown-field"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(r#""field": "peer_class""#, r#""field": "kind""#)),
        "deferred-field"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            r#""selector": {}"#
        )),
        "empty-selector"
    );
    assert_eq!(
        refuse_code(&CLOSED_POLICY.replace(
            r#""subject_scope": "virtio-queue-lifetimes""#,
            r#""subject_scope": """#
        )),
        "empty-scope"
    );
}

#[test]
fn reader_refuses_duplicate_keys_and_ids() {
    let dup_key = CLOSED_POLICY.replace(
        r#""policy_id": "closed-scope","#,
        r#""policy_id": "closed-scope", "policy_id": "dup","#,
    );
    assert_eq!(refuse_code(&dup_key), "duplicate-key");
    let two_same = PAIR_POLICY
        .replace(r#""rule_id": "b-second""#, r#""rule_id": "same-id""#)
        .replace(r#""rule_id": "a-first""#, r#""rule_id": "same-id""#);
    assert_eq!(refuse_code(&two_same), "duplicate-rule");
    let exc_twice = r#"{
  "schema": "policy",
  "schema_version": "0.1.0",
  "policy_id": "p",
  "subject_scope": "s",
  "applies_to": {"platform": "ordinary-linux", "profile": "x"},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {"rule_id": "r1", "selector": {"source_id": "dma-virtio-paths"}, "permitted": "allowlisted-only", "limit": {"window": "capture", "max": "0"}, "obligation": null},
    {"rule_id": "r2", "selector": {"source_id": "dma-virtio-paths"}, "permitted": "allowlisted-only", "limit": {"window": "capture", "max": "0"}, "obligation": null}
  ],
  "exceptions": [
    {"exception_id": "e", "rule_id": "r1", "field": "peer_class", "values": ["host-device"], "reason": "x"},
    {"exception_id": "e", "rule_id": "r2", "field": "peer_class", "values": ["host-device"], "reason": "x"}
  ]
}"#;
    assert_eq!(refuse_code(exc_twice), "duplicate-exception");
    let dup_source = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": ["dma-virtio-paths", "dma-virtio-paths"]"#,
    );
    assert_eq!(refuse_code(&dup_source), "duplicate-source");
}

#[test]
fn reader_refuses_dangling_and_misplaced_exceptions() {
    let dangling = CLOSED_POLICY.replace(
        r#""rule_id": "no-unexpected-queue", "field""#,
        r#""rule_id": "no-such-rule", "field""#,
    );
    assert_eq!(refuse_code(&dangling), "dangling-exception");
    let text = BOUNDARY_POLICY.replace(
        r#""exceptions": []"#,
        r#""exceptions": [{"exception_id": "e1", "rule_id": "queues-released", "field": "peer_class", "values": ["host-device"], "reason": "misplaced"}]"#,
    );
    assert_eq!(refuse_code(&text), "obligation-exception");
    let misplaced = CLOSED_POLICY.replace(
        r#""semantics": "request""#,
        r#""semantics": "request", "object_class": "queue""#,
    );
    assert_eq!(refuse_code(&misplaced), "selector-misplaced");
    let fact_in_obligation = BOUNDARY_POLICY.replace(
        r#""object_class": "queue", "source_id": "dma-virtio-paths""#,
        r#""object_class": "queue", "peer_class": "host-device""#,
    );
    assert_eq!(refuse_code(&fact_in_obligation), "selector-misplaced");
}

#[test]
fn reader_refuses_non_catalog_sources_and_wide_ids() {
    // Required sources echo into missing_sources, and rule and
    // scope ids echo into results: all three must already be
    // model-valid, so accepted policies always evaluate into
    // model-valid output.
    let source = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": ["future-source"]"#,
    );
    assert_eq!(refuse_code(&source), "unknown-source");
    let scope = CLOSED_POLICY.replace(
        r#""subject_scope": "virtio-queue-lifetimes""#,
        r#""subject_scope": ".virtio""#,
    );
    assert_eq!(refuse_code(&scope), "bad-id-shape");
    let rule = CLOSED_POLICY.replace(
        r#""rule_id": "no-unexpected-queue""#,
        r#""rule_id": "no unexpected queue""#,
    );
    assert_eq!(refuse_code(&rule), "bad-id");
    let dot_rule = CLOSED_POLICY.replace(
        r#""rule_id": "no-unexpected-queue""#,
        r#""rule_id": ".rule""#,
    );
    assert_eq!(refuse_code(&dot_rule), "bad-id-shape");
}

#[test]
fn reader_refuses_colons_in_rule_and_exception_ids() {
    // Applied exceptions render as `rule:exception` and the
    // model validates that pair shape, so neither half may
    // carry a colon: reader-accepted policies must stay
    // evaluable into model-valid output.
    let rule = CLOSED_POLICY.replace(
        r#""rule_id": "no-unexpected-queue""#,
        r#""rule_id": "no:unexpected-queue""#,
    );
    assert_eq!(refuse_code(&rule), "colon-in-id");
    let exc = CLOSED_POLICY.replace(
        r#""exception_id": "admitted-device-path""#,
        r#""exception_id": "admitted:device-path""#,
    );
    assert_eq!(refuse_code(&exc), "colon-in-id");
}

#[test]
fn reader_refuses_bad_obligations_and_integers() {
    let no_clock = BOUNDARY_POLICY.replace(
        r#""obligation": {"status": "released"}"#,
        r#""obligation": {"status": "released", "within": "5000"}"#,
    );
    assert_eq!(refuse_code(&no_clock), "within-needs-clock");
    let clock_only = BOUNDARY_POLICY.replace(
        r#""obligation": {"status": "released"}"#,
        r#""obligation": {"status": "released", "clock": "guest_monotonic_active"}"#,
    );
    assert_eq!(refuse_code(&clock_only), "clock-without-duration");
    let bad_status = BOUNDARY_POLICY.replace(r#""status": "released""#, r#""status": "vaporized""#);
    assert_eq!(refuse_code(&bad_status), "unknown-status");
    for bad in ["18446744073709551616", "01", "", "-1", "12x", " 3", "3 "] {
        let text = CLOSED_POLICY.replace(r#""max": "0""#, &format!(r#""max": "{bad}""#));
        assert_eq!(refuse_code(&text), "bad-integer", "max {bad:?}");
    }
    assert_eq!(parse_decimal_u64("0").expect("zero"), 0);
    assert_eq!(
        parse_decimal_u64("18446744073709551615").expect("u64 max"),
        u64::MAX
    );
}

#[test]
fn reader_enforces_document_bounds() {
    let big = "x".repeat(1024 * 1024 + 1);
    assert_eq!(refuse_code(&big), "too-big");
    // The cap is reader-only: a schema-valid document past it
    // (see the oracle's separately constructed oversized
    // policy) still refuses.
    let entry = format!("\"{}\"", "x".repeat(1024));
    let findings = vec![entry.as_str(); 1025].join(",");
    let single = r#"{"rule_id": "r0", "selector": {"source_id": "dma-virtio-paths"}, "permitted": "allowlisted-only", "limit": {"window": "capture", "max": "0"}, "obligation": null}"#;
    let oversized = format!(
        r#"{{"schema": "policy", "schema_version": "0.1.0", "policy_id": "p", "subject_scope": "s", "applies_to": {{"platform": "ordinary-linux", "profile": "x"}}, "required_sources": ["dma-virtio-paths"], "clock": "guest_monotonic_active", "role_bindings": {{}}, "rules": [{single}], "exceptions": [], "expected_findings": [{findings}]}}"#
    );
    assert!(oversized.len() > 1024 * 1024);
    assert_eq!(refuse_code(&oversized), "too-big");
    let id65 = "i".repeat(65);
    let text = CLOSED_POLICY
        .replace("closed-scope", &id65)
        .replace("no-unexpected-queue", "r")
        .replace("admitted-device-path", "e");
    assert_eq!(refuse_code(&text), "bad-id");
    let non_ascii = CLOSED_POLICY.replace("closed-scope", "política-1");
    assert_eq!(refuse_code(&non_ascii), "bad-id");
    let mut rules = String::from("[");
    for n in 0..1025 {
        if n > 0 {
            rules.push(',');
        }
        rules.push_str(&format!(
            r#"{{"rule_id": "r{n}", "selector": {{"source_id": "dma-virtio-paths"}}, "permitted": "allowlisted-only", "limit": {{"window": "capture", "max": "0"}}, "obligation": null}}"#
        ));
    }
    rules.push(']');
    let many = format!(
        r#"{{"schema": "policy", "schema_version": "0.1.0", "policy_id": "p", "subject_scope": "s", "applies_to": {{"platform": "ordinary-linux", "profile": "x"}}, "required_sources": ["dma-virtio-paths"], "clock": "guest_monotonic_active", "role_bindings": {{}}, "rules": {rules}, "exceptions": []}}"#
    );
    assert_eq!(refuse_code(&many), "too-many-rules");
    let mut excs = String::from("[");
    for n in 0..65 {
        if n > 0 {
            excs.push(',');
        }
        excs.push_str(&format!(
            r#"{{"exception_id": "e{n}", "rule_id": "r0", "field": "peer_class", "values": ["host-device"], "reason": "x"}}"#
        ));
    }
    excs.push(']');
    let single = r#"{"rule_id": "r0", "selector": {"source_id": "dma-virtio-paths"}, "permitted": "allowlisted-only", "limit": {"window": "capture", "max": "0"}, "obligation": null}"#;
    let crowded = format!(
        r#"{{"schema": "policy", "schema_version": "0.1.0", "policy_id": "p", "subject_scope": "s", "applies_to": {{"platform": "ordinary-linux", "profile": "x"}}, "required_sources": ["dma-virtio-paths"], "clock": "guest_monotonic_active", "role_bindings": {{}}, "rules": [{single}], "exceptions": {excs}}}"#
    );
    assert_eq!(refuse_code(&crowded), "too-many-exceptions");
    let policy_with = |exceptions: &str| {
        format!(
            r#"{{"schema": "policy", "schema_version": "0.1.0", "policy_id": "p", "subject_scope": "s", "applies_to": {{"platform": "ordinary-linux", "profile": "x"}}, "required_sources": ["dma-virtio-paths"], "clock": "guest_monotonic_active", "role_bindings": {{}}, "rules": [{single}], "exceptions": {exceptions}}}"#
        )
    };
    let empty_values = policy_with(
        r#"[{"exception_id": "e0", "rule_id": "r0", "field": "peer_class", "values": [], "reason": "x"}]"#,
    );
    assert_eq!(refuse_code(&empty_values), "empty-values");
    let mut many_values = String::from("[");
    for n in 0..65 {
        if n > 0 {
            many_values.push(',');
        }
        many_values.push_str(&format!(r#""label-{n}""#));
    }
    many_values.push(']');
    let crowded_values = policy_with(&format!(
        r#"[{{"exception_id": "e0", "rule_id": "r0", "field": "peer_class", "values": {many_values}, "reason": "x"}}]"#
    ));
    assert_eq!(refuse_code(&crowded_values), "too-many-values");
    let deep = "[".repeat(65) + &"]".repeat(65);
    assert_eq!(
        parse_json(&deep).expect_err("deep nests").code.to_string(),
        "too-deep"
    );
}

#[test]
fn oversized_policy_file_refuses_too_big() {
    let path = std::env::temp_dir().join(format!(
        "policy-check-oversized-{}.json",
        std::process::id()
    ));
    fs::write(&path, vec![b'x'; 1024 * 1024 + 1]).expect("write oversized file");
    let code = read_policy_file(&path)
        .expect_err("oversized file refuses")
        .code;
    fs::remove_file(&path).expect("remove oversized file");
    assert_eq!(code, "too-big");
}

#[test]
fn endless_policy_source_refuses_without_reading_it_all() {
    let (done, wait) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let outcome = read_policy_file(Path::new("/dev/zero")).map(|_| "parsed");
        let _ = done.send(outcome.map_err(|err| err.code));
    });
    let outcome = wait
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("bounded read finishes promptly");
    assert_eq!(outcome.unwrap_err(), "too-big");
}

#[test]
fn json_parser_handles_values_and_escapes() {
    let value = parse_json(
        r#"{"s": "a\"b\\c\/d\u0008e\u000cf\n\r\té", "n": -12.5e2, "t": true, "f": false, "z": null, "a": [1, "x"], "u": "\u0041\u00e9"}"#,
    )
    .expect("values parse");
    let Json::Obj(pairs) = value else {
        panic!("want object");
    };
    assert_eq!(pairs.len(), 7);
    let get = |key: &str| {
        pairs
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
            .expect("key present")
    };
    assert_eq!(
        get("s"),
        &Json::Str("a\"b\\c/d\u{8}e\u{c}f\n\r\té".to_string())
    );
    assert_eq!(get("n"), &Json::Num("-12.5e2".to_string()));
    assert_eq!(get("t"), &Json::Bool(true));
    assert_eq!(get("f"), &Json::Bool(false));
    assert_eq!(get("z"), &Json::Null);
    assert_eq!(get("u"), &Json::Str("Aé".to_string()));
    assert!(parse_json(r#"{"a": 1} trailing"#).is_err());
    assert!(parse_json("").is_err());
    assert!(parse_json(r#"{"a": 01}"#).is_err());
    let dup = parse_json(r#"{"k": 1, "k": 2}"#).expect_err("dup key");
    assert_eq!(dup.code.to_string(), "duplicate-key");
    let nested = parse_json(r#"{"o": {"k": 1, "k": 2}}"#).expect_err("nested dup");
    assert_eq!(nested.code.to_string(), "duplicate-key");
    assert!(parse_json("\"\u{0}literal\"").is_err());
}

#[test]
fn large_non_ascii_document_parses_promptly() {
    let document = format!("[\"{}\"]", "é".repeat(200_000));
    assert!(document.len() < 1024 * 1024, "document fits the size cap");
    let start = std::time::Instant::now();
    let value = parse_json(&document).expect("large document parses");
    let elapsed = start.elapsed();
    let Json::Arr(items) = value else {
        panic!("want array");
    };
    assert_eq!(items.len(), 1);
    let Json::Str(text) = &items[0] else {
        panic!("want string");
    };
    assert_eq!(text.chars().count(), 200_000);
    assert!(
        elapsed < std::time::Duration::from_secs(30),
        "parse took {elapsed:?}, want milliseconds"
    );
}

#[test]
fn reader_refuses_residual_bad_shapes() {
    let top_extra = CLOSED_POLICY.replace(r#""exceptions": ["#, r#""mystery": 1, "exceptions": ["#);
    assert_eq!(refuse_code(&top_extra), "unknown-field");
    let rule_extra = CLOSED_POLICY.replace(
        r#""obligation": null"#,
        r#""obligation": null, "mystery": 1"#,
    );
    assert_eq!(refuse_code(&rule_extra), "unknown-field");
    let empty_reason =
        CLOSED_POLICY.replace(r#""reason": "admitted device path""#, r#""reason": """#);
    assert_eq!(refuse_code(&empty_reason), "bad-reason");
    let empty_values = CLOSED_POLICY.replace(r#""values": ["host-device"]"#, r#""values": []"#);
    assert_eq!(refuse_code(&empty_values), "empty-values");
    let mut values = String::from("[");
    for n in 0..65 {
        if n > 0 {
            values.push(',');
        }
        values.push_str(&format!(r#""v{n}""#));
    }
    values.push(']');
    let crowded_values = CLOSED_POLICY.replace(
        r#""values": ["host-device"]"#,
        &format!(r#""values": {values}"#),
    );
    assert_eq!(refuse_code(&crowded_values), "too-many-values");
    let empty_findings = CLOSED_POLICY.replace(
        r#""exceptions": ["#,
        r#""expected_findings": [], "exceptions": ["#,
    );
    assert_eq!(refuse_code(&empty_findings), "bad-findings");
    let mut bindings = String::from("{");
    for n in 0..1025 {
        if n > 0 {
            bindings.push(',');
        }
        bindings.push_str(&format!(r#""k{n}": "v{n}""#));
    }
    bindings.push('}');
    let crowded_bindings = CLOSED_POLICY.replace(
        r#""role_bindings": {}"#,
        &format!(r#""role_bindings": {bindings}"#),
    );
    assert_eq!(refuse_code(&crowded_bindings), "too-many-bindings");
    let mut sources = String::from("[");
    for n in 0..1025 {
        if n > 0 {
            sources.push(',');
        }
        sources.push_str(&format!(r#""s{n}""#));
    }
    sources.push(']');
    let crowded_sources = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        &format!(r#""required_sources": {sources}"#),
    );
    assert_eq!(refuse_code(&crowded_sources), "too-many-sources");
}

#[test]
fn reader_tolerates_documented_doc_fields() {
    let text = CLOSED_POLICY.replace(
        r#""exceptions": ["#,
        r#""prerequisites": {"platform_cell": "ordinary-linux", "workload": "synthetic offline bundle"}, "expected_findings": ["uncovered request violates"], "exceptions": ["#,
    );
    let policy = parse_policy_text(&text).expect("doc fields tolerated");
    assert_eq!(policy.policy_id, "closed-scope");
    let prereq = policy.prerequisites.as_ref().expect("prerequisites kept");
    assert_eq!(prereq.platform_cell, "ordinary-linux");
    assert_eq!(prereq.workload, "synthetic offline bundle");
    assert_eq!(
        policy.expected_findings,
        vec!["uncovered request violates".to_string()]
    );
    let bad_shape = CLOSED_POLICY.replace(
        r#""exceptions": ["#,
        r#""prerequisites": {"platform_cell": 7}, "exceptions": ["#,
    );
    assert_eq!(refuse_code(&bad_shape), "bad-prerequisites");
}

fn fixture_dir() -> PathBuf {
    PathBuf::from("tests/exposure/fixtures/policy")
}

fn sorted_names(dir: &Path, suffix: &str) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .expect("fixture dir readable")
        .map(|entry| entry.expect("dir entry").file_name())
        .map(|name| name.to_str().expect("utf-8 name").to_string())
        .filter(|name| name.ends_with(suffix))
        .collect();
    names.sort();
    names
}

#[test]
fn corpus_policies_match_their_names() {
    let dir = fixture_dir();
    let names = sorted_names(&dir, ".policy.json");
    assert!(!names.is_empty(), "policy corpus must exist");
    for name in names {
        let path = dir.join(&name);
        let verdict = read_policy_file(&path);
        if name.starts_with("ok-") {
            verdict.unwrap_or_else(|_| panic!("{name} must parse"));
        } else if name.starts_with("refuse-") {
            assert!(verdict.is_err(), "{name} must refuse");
        } else {
            panic!("corpus name needs ok-/refuse- prefix: {name}");
        }
    }
}

#[test]
fn aggregate_ranks_unknown_as_inconclusive() {
    use memveil::analysis::exposure_policy::aggregate;
    let mut bogus = PolicyResult::example();
    bogus.result = "bogus".to_string();
    assert_eq!(aggregate(&[bogus]), "inconclusive");
    let mut mixed = vec![PolicyResult::example(), PolicyResult::example()];
    mixed[1].result = "bogus".to_string();
    assert_eq!(aggregate(&mixed), "inconclusive");
}

#[test]
fn sealed_views_project_to_evaluation_records() {
    let sealed_fact = ExposureFact::example("ev-9", "sharing-census", 3);
    let fact = Fact::from_sealed(&sealed_fact, "cap-7");
    assert_eq!(fact.evidence_id, "ev-9");
    assert_eq!(fact.capture_id, "cap-7");
    assert_eq!(fact.source_id, "sharing-census");
    assert_eq!(fact.capability.as_deref(), Some("census"));
    assert_eq!(fact.semantics, "inventory");
    assert_eq!(fact.kind.as_deref(), Some("census-entry"));
    let sealed_object = ExposureObject::example();
    let object = Object::from_sealed(&sealed_object, "cap-7");
    assert_eq!(object.object_token, "tok-1");
    assert_eq!(object.capture_id, "cap-7");
    assert_eq!(object.object_class, "buffer");
    assert_eq!(object.origin_source, "heap-dmabuf-objects");
    assert_eq!(object.elapsed, None);
}

#[test]
fn bundle_from_snapshot_replays_verified_records() {
    // The sealed fixture holds two sharing-census inventory
    // facts and one heap buffer object: the bundle replays
    // them bound to the snapshot's own capture, and the
    // census max-0 rule violates on the replayed evidence.
    let bundle =
        EvalInput::from_snapshot(SEALED_SNAPSHOT, SCOPE.to_string()).expect("sealed bytes bind");
    assert_eq!(bundle.facts().len(), 2);
    assert_eq!(bundle.objects().len(), 1);
    assert!(
        bundle
            .facts()
            .iter()
            .all(|fact| fact.capture_id == "exposure-sealed-1")
    );
    assert_eq!(bundle.objects()[0].capture_id, "exposure-sealed-1");
    assert_eq!(bundle.objects()[0].object_class, "buffer");
    let text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let out = evaluate(&policy, &bundle).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
    // Unverified bytes refuse: records never bind to a seal
    // that did not verify.
    let err = EvalInput::from_snapshot(UNSEALED_SNAPSHOT, SCOPE.to_string())
        .expect_err("unsealed bytes refuse");
    assert!(err.message.contains("unverified"), "{}", err.message);
    // Mixed run contexts refuse rather than letting the caller
    // pick a platform or profile.
    let err = EvalInput::from_snapshot(SEALED_MIXED_PROFILES, SCOPE.to_string())
        .expect_err("mixed profiles refuse");
    assert!(err.message.contains("unanimous"), "{}", err.message);
}

#[test]
fn detail_denied_blocks_absence_but_keeps_presence() {
    // Baseline-complete detail-denied coverage replays its
    // facts (violation reports) but proves no absence.
    let text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let bundle = EvalInput::from_snapshot(SEALED_DETAIL_DENIED, SCOPE.to_string())
        .expect("detail-denied bytes bind");
    assert_eq!(bundle.facts().len(), 2);
    let out = evaluate(&policy, &bundle).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
    let bundle = EvalInput::from_snapshot(SEALED_EMPTY_DETAIL_DENIED, SCOPE.to_string())
        .expect("empty detail-denied bytes bind");
    assert!(bundle.facts().is_empty());
    let out = evaluate(&policy, &bundle).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("complete detail missing for:"),
        "{}",
        result.reason
    );
}

#[test]
fn zero_width_coverage_is_unusable() {
    // A row observing an empty window vouches nothing: the
    // source reads missing even with complete channels.
    let text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let bundle = EvalInput::from_snapshot(SEALED_EMPTY_ZERO_WINDOW, SCOPE.to_string())
        .expect("zero-width bytes bind");
    let out = evaluate(&policy, &bundle).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "unavailable");
    assert_eq!(result.missing_sources, vec!["sharing-census".to_string()]);
}

#[test]
fn empty_sealed_stream_proves_absence() {
    // A sealed, settled, usable capture with zero lines replays
    // zero records: proved absence conforms. The rule narrows
    // the census capability to its covered source (the
    // capability now spans two sources; multi-source scope
    // pins live with the global-scope tests).
    let bundle = EvalInput::from_snapshot(SEALED_EMPTY_STREAM, SCOPE.to_string())
        .expect("empty sealed bytes bind");
    assert!(bundle.facts().is_empty());
    let text = capability_policy(
        r#""selector": {"capability": "census", "source_id": "sharing-census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let out = evaluate(&policy, &bundle).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn unfinalized_capture_proves_no_absence() {
    // A complete terminal on an open capture settles nothing:
    // the bundle binds to the verified seal, but the census
    // max-0 rule stays inconclusive instead of conforming.
    let bundle = EvalInput::from_snapshot(SEALED_UNFINALIZED_STREAM, SCOPE.to_string())
        .expect("unfinalized bytes bind");
    assert!(bundle.facts().is_empty());
    let text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let out = evaluate(&policy, &bundle).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unsealed or unsettled"),
        "{}",
        result.reason
    );
}

#[test]
fn coverage_must_cover_the_capture_window() {
    // Absence over the capture window needs complete-detail rows
    // covering every instant of it: a row outside the window or
    // beside a gap vouches nothing, while split rows that
    // jointly cover settle the claim. The rule narrows the
    // census capability to its covered source.
    let policy_text = capability_policy(
        r#""selector": {"capability": "census", "source_id": "sharing-census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&policy_text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let window = "\"window\": {\n            \"start_ns\": \"1000000000\",\n            \"end_ns\": \"4000000000\"\n          }";
    assert_eq!(SEALED_EMPTY_STREAM.matches(window).count(), 1);
    for (start, end, label) in [
        ("0", "1", "row outside the window"),
        ("1000000000", "2000000000", "narrow row beside a gap"),
    ] {
        let shifted = remint_snapshot_v3(
            &SEALED_EMPTY_STREAM.replace(
                window,
                &format!(
                    "\"window\": {{\n            \"start_ns\": \"{start}\",\n            \"end_ns\": \"{end}\"\n          }}"
                ),
            ),
        );
        let bundle =
            EvalInput::from_snapshot(&shifted, SCOPE.to_string()).expect("shifted bytes bind");
        assert!(bundle.facts().is_empty());
        let out = evaluate(&policy, &bundle).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, "inconclusive", "{label}");
        assert!(
            result.reason.contains("complete detail missing for:"),
            "{label}: {}",
            result.reason
        );
    }
    // Split complete rows that jointly cover the window settle.
    let start = SEALED_EMPTY_STREAM
        .find("\"sources\": [")
        .expect("sources block")
        + "\"sources\": [".len();
    let end = SEALED_EMPTY_STREAM
        .find("],\n      \"objects\"")
        .expect("sources end");
    let row = SEALED_EMPTY_STREAM[start..end].to_string();
    let first = row.replace("\"end_ns\": \"4000000000\"", "\"end_ns\": \"2000000000\"");
    let second = row.replace(
        "\"start_ns\": \"1000000000\"",
        "\"start_ns\": \"2000000000\"",
    );
    let split = remint_snapshot_v3(&format!(
        "{}{first},{second}{}",
        &SEALED_EMPTY_STREAM[..start],
        &SEALED_EMPTY_STREAM[end..]
    ));
    let bundle = EvalInput::from_snapshot(&split, SCOPE.to_string()).expect("split bytes bind");
    let out = evaluate(&policy, &bundle).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn detail_loss_blocks_absence() {
    // A complete detail status with reported or unknown loss
    // proves nothing: absence needs known-zero loss.
    let policy_text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&policy_text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    // Mutate inside the sources section only: object quality
    // blocks share the row shape.
    let start = SEALED_EMPTY_STREAM
        .find("\"sources\": [")
        .expect("sources block");
    let end = SEALED_EMPTY_STREAM
        .find("],\n      \"objects\"")
        .expect("sources end");
    let section = SEALED_EMPTY_STREAM[start..end].to_string();
    let detail = "\"detail\": {\n              \"status\": \"complete_for_scope\",\n              \"loss_count\": \"0\"\n            }";
    assert_eq!(section.matches(detail).count(), 1);
    for (loss, label) in [("\"1\"", "reported loss"), ("null", "unknown loss")] {
        let tainted = remint_snapshot_v3(&format!(
            "{}{}{}",
            &SEALED_EMPTY_STREAM[..start],
            section.replace(
                detail,
                &format!(
                    "\"detail\": {{\n              \"status\": \"complete_for_scope\",\n              \"loss_count\": {loss}\n            }}"
                ),
            ),
            &SEALED_EMPTY_STREAM[end..]
        ));
        let bundle =
            EvalInput::from_snapshot(&tainted, SCOPE.to_string()).expect("tainted bytes bind");
        let out = evaluate(&policy, &bundle).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, "inconclusive", "{label}");
        assert!(
            result.reason.contains("complete detail missing for:"),
            "{label}: {}",
            result.reason
        );
    }
}

#[test]
fn terminal_loss_blocks_absence() {
    // Settlement needs known-zero terminal loss: a complete
    // terminal reporting (or hiding) loss settles nothing.
    let policy_text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&policy_text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let needle = "\"terminal\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",";
    assert_eq!(SEALED_EMPTY_STREAM.matches(needle).count(), 1);
    for (loss, label) in [("\"1\"", "reported loss"), ("null", "unknown loss")] {
        let tainted = remint_snapshot_v3(
            &SEALED_EMPTY_STREAM.replace(
                needle,
                &format!(
                    "\"terminal\": {{\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": {loss},"
                ),
            ),
        );
        let bundle =
            EvalInput::from_snapshot(&tainted, SCOPE.to_string()).expect("tainted bytes bind");
        let out = evaluate(&policy, &bundle).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, "inconclusive", "{label}");
        assert!(
            result.reason.contains("unsealed or unsettled"),
            "{label}: {}",
            result.reason
        );
    }
}

#[test]
fn sealed_gaps_gate_absence_by_loss() {
    // Sealed detail gaps join the detail gate: positive or
    // unknown loss blocks absence while the seal still holds;
    // an explicit zero-loss gap changes nothing. The rule
    // narrows the census capability to its covered source.
    let policy_text = capability_policy(
        r#""selector": {"capability": "census", "source_id": "sharing-census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&policy_text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    for (snapshot, expect, label) in [
        (
            include_str!("exposure/fixtures/contracts/sealed_gap_detail_lost.json"),
            "inconclusive",
            "lost gap",
        ),
        (
            include_str!("exposure/fixtures/contracts/sealed_gap_detail_unknown.json"),
            "inconclusive",
            "unknown gap",
        ),
        (
            include_str!("exposure/fixtures/contracts/sealed_gap_detail_zero.json"),
            "conforms",
            "zero gap",
        ),
    ] {
        let bundle = EvalInput::from_snapshot(snapshot, SCOPE.to_string()).expect("gap bytes bind");
        let out = evaluate(&policy, &bundle).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, expect, "{label}");
        if expect == "inconclusive" {
            assert!(
                result.reason.contains("complete detail missing for:"),
                "{label}: {}",
                result.reason
            );
        }
    }
}

#[test]
fn session_detail_loss_blocks_absence() {
    // Session-level detail loss fails every source: a partial
    // session detail channel with recorded loss blocks absence
    // even when every row is clean.
    let policy_text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&policy_text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let needle = "\"detail\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",\n        \"scope\": \"synthetic census snapshot\",\n        \"reason\": \"Synthetic control; this capture is synthetic.\"\n      }";
    assert_eq!(SEALED_EMPTY_STREAM.matches(needle).count(), 1);
    let tainted = remint_snapshot_v3(
        &SEALED_EMPTY_STREAM.replace(
            needle,
            "\"detail\": {\n        \"status\": \"partial\",\n        \"loss_count\": \"7\",\n        \"scope\": \"synthetic census snapshot\",\n        \"reason\": \"Synthetic control; this capture is synthetic.\"\n      }",
        ),
    );
    let bundle = EvalInput::from_snapshot(&tainted, SCOPE.to_string()).expect("tainted bytes bind");
    let out = evaluate(&policy, &bundle).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("complete detail missing for:"),
        "{}",
        result.reason
    );
}

#[test]
fn split_subjects_do_not_cover_together() {
    // Cover never joins across observation scopes: two
    // complete rows for different subjects over adjacent
    // windows leave each subject uncovered, unlike the
    // same-subject split which settles.
    let policy_text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let mut policy = parse_policy_text(&policy_text).expect("parse");
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    let start = SEALED_EMPTY_STREAM
        .find("\"sources\": [")
        .expect("sources block")
        + "\"sources\": [".len();
    let end = SEALED_EMPTY_STREAM
        .find("],\n      \"objects\"")
        .expect("sources end");
    let row = SEALED_EMPTY_STREAM[start..end].to_string();
    let first = row.replace("\"end_ns\": \"4000000000\"", "\"end_ns\": \"2000000000\"");
    let second = row
        .replace(
            "\"start_ns\": \"1000000000\"",
            "\"start_ns\": \"2000000000\"",
        )
        .replace(
            "\"subject_id\": \"guest-direct-map\"",
            "\"subject_id\": \"guest-kernel-allocator\"",
        );
    let split = remint_snapshot_v3(&format!(
        "{}{first},{second}{}",
        &SEALED_EMPTY_STREAM[..start],
        &SEALED_EMPTY_STREAM[end..]
    ));
    let bundle = EvalInput::from_snapshot(&split, SCOPE.to_string()).expect("split binds");
    let out = evaluate(&policy, &bundle).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("complete detail missing for:"),
        "{}",
        result.reason
    );
}

#[test]
fn legacy_session_with_exposure_refuses_bundle() {
    // A legacy session carrying a fabricated exposure section
    // refuses at the version gate: it is not an exposure
    // capture, so no bundle binds to its rows.
    let err = EvalInput::from_snapshot(SEALED_LEGACY_EXPOSURE, SCOPE.to_string())
        .expect_err("legacy exposure refuses");
    assert!(
        err.message.contains("not the exposure session version"),
        "{}",
        err.message
    );
}

#[test]
fn version_gate_precedes_record_content_on_both_paths() {
    // Refusal order is seal, shapes, version, content: a legacy
    // bundle with malformed objects refuses at the version
    // gate, while the same malformed objects on a current
    // bundle refuse at the objects read. (Session bytes sit
    // outside the seal digest, so tainting them keeps the seal
    // green and reaches the bundle reader.)
    // Identical `[5]` mutation to the oracle leg: the
    // version gate wins over malformed objects either way.
    let tainted_legacy = splice_objects(SEALED_LEGACY_EXPOSURE, "5");
    let err = EvalInput::from_snapshot(&tainted_legacy, SCOPE.to_string())
        .expect_err("legacy refuses first");
    assert!(
        err.message.contains("not the exposure session version"),
        "{}",
        err.message
    );
    assert_eq!(
        SEALED_SNAPSHOT
            .matches("\"object_token\": \"tok-1\"")
            .count(),
        1
    );
    let tainted = strip_snapshot_commitment(
        &SEALED_SNAPSHOT.replace("\"object_token\": \"tok-1\"", "\"object_token\": 5"),
    );
    let err = EvalInput::from_snapshot(&tainted, SCOPE.to_string())
        .expect_err("malformed objects refuse");
    assert!(err.message.contains("snapshot object"), "{}", err.message);
    // Entry content refuses like the oracle guard: a mistyped
    // generation and an out-of-catalog origin both fail the
    // objects read on a current bundle.
    assert_eq!(SEALED_SNAPSHOT.matches("\"generation\": \"1\"").count(), 1);
    let mistyped = strip_snapshot_commitment(
        &SEALED_SNAPSHOT.replace("\"generation\": \"1\"", "\"generation\": 1"),
    );
    let err = EvalInput::from_snapshot(&mistyped, SCOPE.to_string())
        .expect_err("mistyped generation refuses");
    assert!(err.message.contains("snapshot object"), "{}", err.message);
    assert_eq!(
        SEALED_SNAPSHOT
            .matches("\"origin_source\": \"heap-dmabuf-objects\"")
            .count(),
        1
    );
    let bad_origin = strip_snapshot_commitment(&SEALED_SNAPSHOT.replace(
        "\"origin_source\": \"heap-dmabuf-objects\"",
        "\"origin_source\": \"no-such-source\"",
    ));
    let err =
        EvalInput::from_snapshot(&bad_origin, SCOPE.to_string()).expect_err("bad origin refuses");
    assert!(err.message.contains("snapshot object"), "{}", err.message);
    // Compound vocabulary defects report check order: origin
    // before lifecycle (mirrors the oracle twin).
    let compound = strip_snapshot_commitment(
        &SEALED_SNAPSHOT
            .replace(
                "\"origin_source\": \"heap-dmabuf-objects\"",
                "\"origin_source\": \"no-such-source\"",
            )
            .replace(
                "\"lifecycle_status\": \"live\"",
                "\"lifecycle_status\": \"no-such-status\"",
            ),
    );
    let err = EvalInput::from_snapshot(&compound, SCOPE.to_string()).expect_err("compound refuses");
    assert!(err.message.contains("origin_source"), "{}", err.message);
    assert!(!err.message.contains("lifecycle_status"), "{}", err.message);
    // An explicit null boundary refuses like the oracle guard:
    // absence is fine, null is malformed.
    const BOUNDARY: &str = "\"expected_boundary\": {\n            \"boundary_type\": \"revert_boundary\",\n            \"reference\": \"release\"\n          },";
    assert_eq!(SEALED_SNAPSHOT.matches(BOUNDARY).count(), 1);
    let nulled = strip_snapshot_commitment(
        &SEALED_SNAPSHOT.replace(BOUNDARY, "\"expected_boundary\": null,"),
    );
    let err =
        EvalInput::from_snapshot(&nulled, SCOPE.to_string()).expect_err("null boundary refuses");
    assert!(err.message.contains("snapshot object"), "{}", err.message);
    let missing = remint_snapshot_v3(&SEALED_SNAPSHOT.replace(BOUNDARY, ""));
    EvalInput::from_snapshot(&missing, SCOPE.to_string()).expect("absent boundary binds");
    // A non-object entry refuses like the oracle's `[5]`
    // mutation, and an empty entry refuses like its `{}`.
    for (inner, label) in [("5", "numeric entry"), ("{}", "empty entry")] {
        let numeric = strip_snapshot_commitment(&splice_objects(SEALED_SNAPSHOT, inner));
        let err = EvalInput::from_snapshot(&numeric, SCOPE.to_string()).expect_err(label);
        assert!(
            err.message.contains("snapshot object"),
            "{label}: {}",
            err.message
        );
    }
    // Unhashable vocabulary values refuse like the oracle
    // twin: each leaf tainted to `[]` in turn.
    for (leaf, label) in [
        ("\"object_class\": \"buffer\"", "class"),
        ("\"namespace\": \"session_token\"", "namespace"),
        ("\"origin_source\": \"heap-dmabuf-objects\"", "origin"),
        ("\"lifecycle_status\": \"live\"", "lifecycle"),
    ] {
        assert_eq!(SEALED_SNAPSHOT.matches(leaf).count(), 1, "{label}");
        let head = leaf.split_at(leaf.find(':').expect("colon") + 1).0;
        let tainted =
            strip_snapshot_commitment(&SEALED_SNAPSHOT.replacen(leaf, &format!("{head} []"), 1));
        let err = EvalInput::from_snapshot(&tainted, SCOPE.to_string()).expect_err(label);
        assert!(
            err.message.contains("snapshot object"),
            "{label}: {}",
            err.message
        );
    }
    // Guard order matches the oracle twin: a malformed
    // terminal block plus malformed objects reports the
    // terminal first (shapes before content).
    const TERMINAL: &str = "\"terminal\": {\n        \"status\": \"complete_for_scope\",";
    assert_eq!(SEALED_SNAPSHOT.matches(TERMINAL).count(), 1);
    let doubly = strip_snapshot_commitment(&splice_objects(
        &SEALED_SNAPSHOT.replace(TERMINAL, "\"terminal\": {\n        \"status\": [],"),
        "5",
    ));
    let err = EvalInput::from_snapshot(&doubly, SCOPE.to_string()).expect_err("terminal first");
    assert!(err.message.contains("terminal"), "{}", err.message);
    assert!(!err.message.contains("snapshot object"), "{}", err.message);
}

#[test]
fn bundle_admission_refuses_like_oracle() {
    // Mirrors the oracle admission test: unknown source ids,
    // mixed run context, non-opaque ids, and contradictory
    // detail claims refuse bundle construction instead of
    // degrading to a verdict.
    assert_eq!(
        SEALED_EMPTY_STREAM
            .matches("\"status\": \"available\"")
            .count(),
        1
    );
    let tainted = strip_snapshot_commitment(
        &SEALED_EMPTY_STREAM.replace("\"status\": \"available\"", "\"status\": \"unavailable\""),
    );
    let err =
        EvalInput::from_snapshot(&tainted, SCOPE.to_string()).expect_err("contradiction refuses");
    assert!(
        err.message.contains("without usable evidence"),
        "{}",
        err.message
    );
    const ROW: &str = "\"sources\": [\n        {\n          \"source_id\": \"sharing-census\",";
    assert_eq!(SEALED_EMPTY_STREAM.matches(ROW).count(), 1);
    let unknown = strip_snapshot_commitment(&SEALED_EMPTY_STREAM.replace(
        ROW,
        "\"sources\": [\n        {\n          \"source_id\": \"no-such-source\",",
    ));
    let err =
        EvalInput::from_snapshot(&unknown, SCOPE.to_string()).expect_err("unknown source refuses");
    assert!(
        err.message.contains("outside the catalog"),
        "{}",
        err.message
    );
    const PLATFORM: &str = "\"platform_cell\": \"ordinary-linux\"";
    assert_eq!(SEALED_EMPTY_STREAM.matches(PLATFORM).count(), 1);
    let shapeless = strip_snapshot_commitment(
        &SEALED_EMPTY_STREAM.replace(PLATFORM, "\"platform_cell\": \"has space\""),
    );
    let err = EvalInput::from_snapshot(&shapeless, SCOPE.to_string())
        .expect_err("shapeless platform refuses");
    assert!(err.message.contains("is not opaque"), "{}", err.message);
    // Mixed run context across two rows refuses unanimity
    // (committed session bytes strip above, so each taint
    // reaches admission with the event seal green).
    const CELL: &str = "\"platform_cell\": \"ordinary-linux\"";
    assert_eq!(MULTI_USABLE_SOURCES.matches(CELL).count(), 2);
    let first = MULTI_USABLE_SOURCES.find(CELL).expect("two rows");
    let second = MULTI_USABLE_SOURCES[first + CELL.len()..]
        .find(CELL)
        .expect("two rows")
        + first
        + CELL.len();
    let mixed = format!(
        "{}\"platform_cell\": \"sev-snp\"{}",
        &MULTI_USABLE_SOURCES[..second],
        &MULTI_USABLE_SOURCES[second + CELL.len()..]
    );
    let err =
        EvalInput::from_snapshot(&mixed, SCOPE.to_string()).expect_err("mixed platforms refuse");
    assert!(err.message.contains("is not unanimous"), "{}", err.message);
}

#[test]
fn admission_ignores_id_less_rows_like_oracle() {
    // Mirrors the oracle twin: rows without
    // a string source id never reach run context, so an
    // id-less row carrying a second platform changes
    // nothing, while an id-less only row leaves no platform
    // to attest and refuses.
    const SOURCES: &str = "\"sources\": [\n        {";
    assert_eq!(SEALED_EMPTY_STREAM.matches(SOURCES).count(), 1);
    // The id-less row never typed-parses, so this variant
    // cannot re-mint; it strips and binds through the
    // event seal, which skips id-less rows.
    let extra = strip_snapshot_commitment(
        &SEALED_EMPTY_STREAM.replace(
            SOURCES,
            "\"sources\": [\n        {\"platform_cell\": \"sev-snp\", \"profile_id\": \"other-profile\"},\n        {",
        ),
    );
    EvalInput::from_snapshot(&extra, SCOPE.to_string()).expect("id-less row skipped");
    const ROW: &str = "\"sources\": [\n        {\n          \"source_id\": \"sharing-census\",";
    assert_eq!(SEALED_EMPTY_STREAM.matches(ROW).count(), 1);
    let lonely = strip_snapshot_commitment(&SEALED_EMPTY_STREAM.replace(
        ROW,
        "\"sources\": [\n        {\n          \"source_id\": [],",
    ));
    let err =
        EvalInput::from_snapshot(&lonely, SCOPE.to_string()).expect_err("no platform refuses");
    assert!(err.message.contains("is not unanimous"), "{}", err.message);
}

#[test]
fn admission_refuses_unknown_terminal_status_like_oracle() {
    // Mirrors the oracle twin: an unknown
    // terminal status refuses admission instead of binding
    // an unsettled scope.
    const TERMINAL: &str = "\"terminal\": {\n        \"status\": \"complete_for_scope\",";
    assert_eq!(SEALED_EMPTY_STREAM.matches(TERMINAL).count(), 1);
    let tainted = strip_snapshot_commitment(&SEALED_EMPTY_STREAM.replace(
        TERMINAL,
        "\"terminal\": {\n        \"status\": \"bogus-status\",",
    ));
    let err =
        EvalInput::from_snapshot(&tainted, SCOPE.to_string()).expect_err("bogus terminal refuses");
    assert!(err.message.contains("frozen statuses"), "{}", err.message);
}

#[test]
fn reader_reports_backstop_codes() {
    // Structural checks live in the model gate: the file path
    // reports the same codes through the shared backstop.
    let text = CLOSED_POLICY.replace(
        r#""permitted": "allowlisted-only""#,
        r#""permitted": "anything-goes""#,
    );
    assert_eq!(refuse_code(&text), "unknown-permitted");
    let text = CLOSED_POLICY.replace(
        r#""limit": {"window": "capture", "max": "0"}"#,
        r#""limit": {"window": "per-hour", "max": "0"}"#,
    );
    assert_eq!(refuse_code(&text), "unknown-window");
    let text = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": ["unknown-source"]"#,
    );
    assert_eq!(refuse_code(&text), "unknown-source");
    let text = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": ["dma-virtio-paths", "dma-virtio-paths"]"#,
    );
    assert_eq!(refuse_code(&text), "duplicate-source");
    let mut many = String::from("[");
    for n in 0..1025 {
        if n > 0 {
            many.push(',');
        }
        many.push_str(&format!(r#""source-{n}""#));
    }
    many.push(']');
    let text = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        &format!(r#""required_sources": {many}"#),
    );
    assert_eq!(refuse_code(&text), "too-many-sources");
    let text = CLOSED_POLICY.replace(
        r#""subject_scope": "virtio-queue-lifetimes""#,
        &format!(r#""subject_scope": "{}""#, "s".repeat(65)),
    );
    assert_eq!(refuse_code(&text), "bad-id");
    let text = CLOSED_POLICY.replace(
        r#""subject_scope": "virtio-queue-lifetimes""#,
        r#""subject_scope": """#,
    );
    assert_eq!(refuse_code(&text), "empty-scope");
    let text = CLOSED_POLICY.replace(
        r#""subject_scope": "virtio-queue-lifetimes""#,
        r#""subject_scope": "-leading-dash""#,
    );
    assert_eq!(refuse_code(&text), "bad-id-shape");
    let mut bindings = String::from("{");
    for n in 0..1025 {
        if n > 0 {
            bindings.push(',');
        }
        bindings.push_str(&format!(r#""r{n}": "x""#));
    }
    bindings.push('}');
    let text = CLOSED_POLICY.replace(
        r#""role_bindings": {}"#,
        &format!(r#""role_bindings": {bindings}"#),
    );
    assert_eq!(refuse_code(&text), "too-many-bindings");
    // Sources catalog before rules counts: an unknown source
    // plus empty rules reports the source first.
    let text = CLOSED_POLICY
        .replace(
            r#""required_sources": ["dma-virtio-paths"]"#,
            r#""required_sources": ["no-such-source"]"#,
        )
        .replace(
            "  \"rules\": [\n    {\n      \"rule_id\": \"no-unexpected-queue\",\n      \"selector\": {\"capability\": \"dma-paths\", \"source_id\": \"dma-virtio-paths\", \"semantics\": \"request\"},\n      \"permitted\": \"allowlisted-only\",\n      \"limit\": {\"window\": \"capture\", \"max\": \"0\"},\n      \"obligation\": null\n    }\n  ],",
            "  \"rules\": [],",
        );
    assert_ne!(text, CLOSED_POLICY);
    assert_eq!(refuse_code(&text), "unknown-source");
    // Source entry shapes refuse with the reader's code.
    let text = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": [""]"#,
    );
    assert_eq!(refuse_code(&text), "bad-id");
    // Join-key vocabularies refuse with the reader's codes.
    let text = CLOSED_POLICY.replace(
        r#""clock": "guest_monotonic_active""#,
        r#""clock": "bogus-clock""#,
    );
    assert_eq!(refuse_code(&text), "unknown-clock");
    let text = CLOSED_POLICY.replace(
        r#""platform": "ordinary-linux""#,
        r#""platform": "bogus-platform""#,
    );
    assert_eq!(refuse_code(&text), "unknown-platform");
    let text = CLOSED_POLICY.replace(
        r#""profile": "synthetic-offline""#,
        r#""profile": "has space""#,
    );
    assert_eq!(refuse_code(&text), "bad-id-shape");
    // Echoed rule identity refuses with the reader's code.
    let text = CLOSED_POLICY.replace(
        r#""rule_id": "no-unexpected-queue""#,
        r#""rule_id": "has space""#,
    );
    assert_eq!(refuse_code(&text), "bad-id");
}

#[test]
fn gate_stays_linear_at_bounds() {
    // The structural gate hashes its sets: a bound-sized
    // code-built policy (1,024 rules x 64 exceptions) validates
    // in seconds even unoptimized, not a minute.
    let base = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut policy = base.clone();
    policy.rules = Vec::with_capacity(1024);
    for n in 0..1024 {
        let mut rule = base.rules[0].clone();
        rule.rule_id = format!("r{n:04}");
        policy.rules.push(rule);
    }
    policy.exceptions = Vec::with_capacity(1024 * 64);
    for n in 0..1024 {
        for k in 0..64 {
            let mut exc = base.exceptions[0].clone();
            exc.exception_id = format!("e{n:04}-{k:02}");
            exc.rule_id = format!("r{n:04}");
            policy.exceptions.push(exc);
        }
    }
    let start = std::time::Instant::now();
    memveil::model::policy::validate_policy(&policy).expect("at-bound policy validates");
    let elapsed = start.elapsed();
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "bound-sized gate took {elapsed:?}"
    );
}

#[test]
fn evaluation_scales_at_bounds() {
    // The evaluator indexes exceptions by rule once: a
    // bound-sized policy (1,024 rules x 64 exceptions) over a
    // zero-fact capture evaluates in milliseconds even
    // unoptimized (the per-rule filter this replaced took
    // 4 s in debug builds); the 5 s ceiling below carries
    // wide margin for slow runners.
    let text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let base = parse_policy_text(&text).expect("parse");
    let mut policy = base.clone();
    policy.subject_scope = SCOPE.to_string();
    policy.platform = "ordinary-linux".to_string();
    policy.profile = "synthetic-census-1".to_string();
    policy.rules = Vec::with_capacity(1024);
    for n in 0..1024 {
        let mut rule = base.rules[0].clone();
        rule.rule_id = format!("r{n:04}");
        policy.rules.push(rule);
    }
    policy.exceptions = Vec::with_capacity(1024 * 64);
    for n in 0..1024 {
        for k in 0..64 {
            let mut exc = base.exceptions[0].clone();
            exc.exception_id = format!("e{n:04}-{k:02}");
            exc.rule_id = format!("r{n:04}");
            policy.exceptions.push(exc);
        }
    }
    let bundle = EvalInput::from_snapshot(SEALED_EMPTY_STREAM, SCOPE.to_string())
        .expect("empty sealed bytes bind");
    let start = std::time::Instant::now();
    let out = evaluate(&policy, &bundle).expect("at-bound evaluation runs");
    let elapsed = start.elapsed();
    assert_eq!(out.results.len(), 1024);
    assert!(
        elapsed < std::time::Duration::from_secs(5),
        "bound-sized evaluation took {elapsed:?}"
    );
}

#[test]
fn compound_selector_defects_report_first_code_on_both_paths() {
    // Document order is authoritative on both paths: an unknown
    // field first reports unknown-field whether the policy came
    // from a file or from code.
    let text = CLOSED_POLICY.replace(
        r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
        r#""selector": {"zzz": "x", "source_id": "dma-virtio-paths"}"#,
    );
    assert_ne!(text, CLOSED_POLICY);
    assert_eq!(refuse_code(&text), "unknown-field");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector = vec![
        ("zzz".to_string(), "x".to_string()),
        ("source_id".to_string(), "dma-virtio-paths".to_string()),
    ];
    let err = memveil::model::policy::validate_policy(&policy).expect_err("refuses");
    assert_eq!(err.code, "unknown-field");
}

#[test]
fn compound_unknown_fields_report_authored_order_on_both_paths() {
    // Authored order, not sorted order, decides which defect
    // reports first: zzz precedes mmm in the document but
    // follows it alphabetically.
    let text = CLOSED_POLICY.replace(
        r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
        r#""selector": {"zzz": "x", "mmm": "y"}"#,
    );
    assert_ne!(text, CLOSED_POLICY);
    let message = refuse_message(&text);
    assert!(message.contains("\"zzz\""), "{message}");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector = vec![
        ("zzz".to_string(), "x".to_string()),
        ("mmm".to_string(), "y".to_string()),
    ];
    let err = memveil::model::policy::validate_policy(&policy).expect_err("refuses");
    assert_eq!(err.code, "unknown-field");
    assert!(err.message.contains("\"zzz\""), "{}", err.message);
}

#[test]
fn compound_gate_defects_follow_document_order_on_both_paths() {
    // Twin of the in-crate gate test: one gate judges both
    // paths, so the file legs below report the same
    // document-first codes as the code-built legs.
    let text = CLOSED_POLICY
        .replace(
            r#""subject_scope": "virtio-queue-lifetimes""#,
            r#""subject_scope": """#,
        )
        .replace(
            r#""platform": "ordinary-linux""#,
            r#""platform": "bogus-platform""#,
        );
    assert_eq!(refuse_code(&text), "empty-scope");
    let text = CLOSED_POLICY
        .replace(
            r#""subject_scope": "virtio-queue-lifetimes""#,
            r#""subject_scope": """#,
        )
        .replace(
            r#""clock": "guest_monotonic_active""#,
            r#""clock": "bogus-clock""#,
        );
    assert_eq!(refuse_code(&text), "empty-scope");
    let text = CLOSED_POLICY
        .replace(
            r#""required_sources": ["dma-virtio-paths"]"#,
            r#""required_sources": ["no-such-source"]"#,
        )
        .replace(
            r#""clock": "guest_monotonic_active""#,
            r#""clock": "bogus-clock""#,
        );
    assert_eq!(refuse_code(&text), "unknown-source");
    let text = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": ["no-such-source", ""]"#,
    );
    assert_eq!(refuse_code(&text), "unknown-source");
    let text = CLOSED_POLICY
        .replace(
            r#""required_sources": ["dma-virtio-paths"]"#,
            r#""required_sources": ["no-such-source"]"#,
        )
        .replace(
            r#""rule_id": "no-unexpected-queue""#,
            r#""rule_id": "has space""#,
        );
    assert_eq!(refuse_code(&text), "unknown-source");
    // Colons refuse with the paired-identity code on the file
    // path too (previously the reader's own check).
    let text = CLOSED_POLICY.replace(r#""rule_id": "no-unexpected-queue""#, r#""rule_id": "a:b""#);
    assert_eq!(refuse_code(&text), "colon-in-id");
    let text = CLOSED_POLICY.replace(
        r#""exception_id": "admitted-device-path""#,
        r#""exception_id": "x:y""#,
    );
    assert_eq!(refuse_code(&text), "colon-in-id");
    // Matched labels face the gate like code-built policies:
    // empty, long, and control-carrying values refuse with
    // the same codes on the file path.
    let text = CLOSED_POLICY.replace(
        r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
        r#""selector": {"semantics": ""}"#,
    );
    assert_eq!(refuse_code(&text), "bad-id");
    let text = CLOSED_POLICY.replace(
        r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
        &format!(r#""selector": {{"semantics": "{}"}}"#, "s".repeat(65)),
    );
    assert_eq!(refuse_code(&text), "bad-id");
    let text = CLOSED_POLICY.replace(
        r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
        r#""selector": {"semantics": "café"}"#,
    );
    assert_eq!(refuse_code(&text), "bad-id");
    let text = CLOSED_POLICY.replace(
        r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
        "\"selector\": {\"semantics\": \"a\\u0001b\"}",
    );
    assert_eq!(refuse_code(&text), "control-in-label");
    let text = CLOSED_POLICY.replace(r#""values": ["host-device"]"#, r#""values": [""]"#);
    assert_eq!(refuse_code(&text), "bad-id");
    let text = CLOSED_POLICY.replace(
        r#""values": ["host-device"]"#,
        "\"values\": [\"a\\u0001b\"]",
    );
    assert_eq!(refuse_code(&text), "control-in-label");
    let text = CLOSED_POLICY.replace(
        r#""values": ["host-device"]"#,
        &format!(r#""values": ["{}"]"#, "x".repeat(65)),
    );
    assert_eq!(refuse_code(&text), "bad-id");
    let text = CLOSED_POLICY.replace(r#""values": ["host-device"]"#, r#""values": ["café"]"#);
    assert_eq!(refuse_code(&text), "bad-id");
    // Label defects compound in document order on the file
    // path too: scope before labels, join keys before rules.
    let text = CLOSED_POLICY
        .replace(
            r#""subject_scope": "virtio-queue-lifetimes""#,
            r#""subject_scope": """#,
        )
        .replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            r#""selector": {"semantics": ""}"#,
        );
    assert_eq!(refuse_code(&text), "empty-scope");
    let text = CLOSED_POLICY
        .replace(
            r#""platform": "ordinary-linux""#,
            r#""platform": "bogus-platform""#,
        )
        .replace(
            r#""values": ["host-device"]"#,
            "\"values\": [\"a\\u0001b\"]",
        );
    assert_eq!(refuse_code(&text), "unknown-platform");
    let text = CLOSED_POLICY
        .replace(
            r#""subject_scope": "virtio-queue-lifetimes""#,
            r#""subject_scope": """#,
        )
        .replace(
            r#""profile": "synthetic-offline""#,
            r#""profile": "has space""#,
        );
    assert_eq!(refuse_code(&text), "empty-scope");
}

#[test]
fn malformed_rule_sections_refuse_in_document_order() {
    // The reader builds in document order (selector before
    // obligation), so a doubly malformed rule names the
    // selector first. File-only: typed policies cannot
    // express JSON shape defects.
    let text = CLOSED_POLICY
        .replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            r#""selector": 5"#,
        )
        .replace(r#""obligation": null"#, r#""obligation": 5"#);
    assert_ne!(text, CLOSED_POLICY);
    let message = refuse_message(&text);
    assert!(message.contains("selector must be an object"), "{message}");
}

#[test]
fn compound_section_defects_follow_document_order_on_both_paths() {
    // The scope precedes rules in the document, so a bad scope
    // plus empty rules reports the scope first on both paths.
    let text = CLOSED_POLICY
        .replace(
            r#""subject_scope": "virtio-queue-lifetimes""#,
            &format!(r#""subject_scope": "{}""#, "s".repeat(65)),
        )
        .replace(
            "  \"rules\": [\n    {\n      \"rule_id\": \"no-unexpected-queue\",\n      \"selector\": {\"capability\": \"dma-paths\", \"source_id\": \"dma-virtio-paths\", \"semantics\": \"request\"},\n      \"permitted\": \"allowlisted-only\",\n      \"limit\": {\"window\": \"capture\", \"max\": \"0\"},\n      \"obligation\": null\n    }\n  ],",
            "  \"rules\": [],",
        );
    assert_ne!(text, CLOSED_POLICY);
    assert_eq!(refuse_code(&text), "bad-id");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = "s".repeat(65);
    policy.rules.clear();
    let err = memveil::model::policy::validate_policy(&policy).expect_err("refuses");
    assert_eq!(err.code, "bad-id");
}

#[test]
fn reader_refuses_limit_past_u64() {
    let text = CLOSED_POLICY.replace(r#""max": "0""#, r#""max": "18446744073709551616""#);
    assert_eq!(refuse_code(&text), "bad-integer");
}

/// Index of the bracket matching the opener at `open`.
fn match_bracket(text: &str, open: usize, open_ch: u8, close_ch: u8) -> usize {
    let bytes = text.as_bytes();
    assert_eq!(bytes[open], open_ch);
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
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
            b if *b == open_ch => depth += 1,
            b if *b == close_ch => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
    }
    panic!("unbalanced brackets");
}

/// Replace the quoted value of a unique pretty key.
fn set_quoted_once(text: &str, key: &str, value: &str) -> String {
    let needle = format!("\"{key}\": \"");
    assert_eq!(text.matches(&needle).count(), 1, "unique key {key}");
    let at = text.find(&needle).expect("key") + needle.len();
    let end = text[at..].find('"').expect("closing quote") + at;
    format!("{}{value}{}", &text[..at], &text[end..])
}

/// Replace the quoted value of a unique pretty key with null.
fn set_null_once(text: &str, key: &str) -> String {
    let needle = format!("\"{key}\": \"");
    assert_eq!(text.matches(&needle).count(), 1, "unique key {key}");
    let at = text.find(&needle).expect("key");
    let open = at + needle.len();
    let end = text[open..].find('"').expect("closing quote") + open + 1;
    format!("{}\"{key}\": null{}", &text[..at], &text[end..])
}

const JOURNAL_PROFILE: &str = "synthetic-journal-1";
const JOURNAL_PROFILE_FLIP: &str = "synthetic-journal-2";
const LIFETIMES_PROFILE: &str = "synthetic-lifetimes-1";

/// Mixed-profile journal snapshot, runtime-minted.
///
/// RED scaffolding (the committed re-mint lands with the
/// wiring): the sealed census snapshot gains a journal block
/// with an agreeing conversion profile, a second coverage row
/// under a different profile, and an emptied event stream with
/// recomputed integrity, then re-mints a version-3 commitment
/// over the combined line.
fn mixed_journal_snapshot() -> String {
    let journal = format!(
        "{{\n      \"profile_id\": \"{JOURNAL_PROFILE}\",\n      \"evidence_class\": \"synthetic\",\n      \"epoch\": \"1\",\n      \"admission_start_ns\": \"1000000000\",\n      \"admission_end_ns\": \"2000000000\",\n      \"admission_start_reason\": null,\n      \"admission_end_reason\": null,\n      \"observation_end_ns\": \"4000000000\",\n      \"callers\": false,\n      \"operation_capacity\": \"4096\",\n      \"nesting_capacity\": \"8\",\n      \"caller_frame_capacity\": \"16\",\n      \"ring_bytes\": \"8388608\",\n      \"closure\": \"unproved\",\n      \"closure_evidence\": null,\n      \"counter_reasons\": {{\"entries\": null, \"exits\": null, \"matched_results\": null, \"unmatched_exits\": null, \"censored\": null, \"operation_exhaustion\": null, \"nesting_exhaustion\": null, \"token_exhaustion\": null, \"ring_drops\": null, \"invalid_records\": null, \"missed_callbacks\": null}},\n      \"counters\": {{\"entries\": \"0\", \"exits\": \"0\", \"matched_results\": \"0\", \"unmatched_exits\": \"0\", \"censored\": \"0\", \"operation_exhaustion\": \"0\", \"nesting_exhaustion\": \"0\", \"token_exhaustion\": \"0\", \"ring_drops\": \"0\", \"invalid_records\": \"0\", \"missed_callbacks\": \"0\"}},\n      \"region_identity\": null,\n      \"region_state\": null,\n      \"state_reason\": \"request_only_source\"\n    }}"
    );
    let row = format!(
        "{{\n          \"source_id\": \"object-lineage\",\n          \"capability\": \"object-lifetimes\",\n          \"profile_id\": \"{LIFETIMES_PROFILE}\",\n          \"subject_id\": \"guest-kernel-allocator\",\n          \"platform_cell\": \"ordinary-linux\",\n          \"address_namespace\": \"session_token\",\n          \"phase\": \"observed\",\n          \"status\": \"available\",\n          \"reason\": \"none\",\n          \"window\": {{\"start_ns\": \"1500000000\", \"end_ns\": \"2500000000\"}},\n          \"quality\": {{\n            \"detail\": {{\"status\": \"partial\", \"loss_count\": null}},\n            \"aggregate\": {{\"status\": \"complete_for_scope\", \"loss_count\": \"0\"}},\n            \"identity\": {{\"status\": \"complete_for_scope\", \"loss_count\": \"0\"}},\n            \"baseline\": {{\"status\": \"complete_for_scope\", \"loss_count\": \"0\"}},\n            \"terminal\": {{\"status\": \"complete_for_scope\", \"loss_count\": \"0\"}}\n          }}\n        }}"
    );
    // Empty the event stream first: combined snapshots bind
    // without fact lines, and the emptied bytes keep the seal
    // shape minimal.
    let key = "\"event_lines\": [";
    assert_eq!(SEALED_SNAPSHOT.matches(key).count(), 1);
    let at = SEALED_SNAPSHOT.find(key).expect("event lines") + key.len() - 1;
    let close = match_bracket(SEALED_SNAPSHOT, at, b'[', b']');
    let mut snapshot = format!(
        "{}[]{}",
        &SEALED_SNAPSHOT[..at],
        &SEALED_SNAPSHOT[close + 1..]
    );
    // Recompute integrity over the empty stream.
    snapshot = set_quoted_once(&snapshot, "events_bytes", "0");
    snapshot = set_quoted_once(&snapshot, "line_count", "0");
    snapshot = set_null_once(&snapshot, "first_seq");
    snapshot = set_null_once(&snapshot, "last_seq");
    snapshot = set_quoted_once(&snapshot, "events_sha256", &sha256_hex(b""));
    snapshot = set_quoted_once(&snapshot, "marker", "0");
    // The fact census key must leave, not zero: a non-exposure
    // seal census naming it fails closed as stray.
    let fact_key = ",\n          \"exposure_fact\": \"2\"";
    assert_eq!(snapshot.matches(fact_key).count(), 1);
    snapshot = snapshot.replacen(fact_key, "", 1);
    // Journal block plus an agreeing conversion profile.
    let anchor = "    \"synthetic\": true,";
    assert_eq!(snapshot.matches(anchor).count(), 1);
    snapshot = snapshot.replacen(anchor, &format!("    \"journal\": {journal},\n{anchor}"), 1);
    let cap_at = snapshot
        .find("\"conversion_results\"")
        .expect("conversion cap");
    let profile_at = snapshot[cap_at..]
        .find("\"profile_id\": null")
        .expect("cap profile");
    let abs = cap_at + profile_at;
    snapshot = format!(
        "{}\"profile_id\": \"{JOURNAL_PROFILE}\"{}",
        &snapshot[..abs],
        &snapshot[abs + "\"profile_id\": null".len()..]
    );
    // Second coverage row under a different profile.
    let sources_key = "\"sources\": [";
    assert_eq!(snapshot.matches(sources_key).count(), 1);
    let sources_at = snapshot.find(sources_key).expect("sources") + sources_key.len() - 1;
    let sources_close = match_bracket(&snapshot, sources_at, b'[', b']');
    snapshot = format!(
        "{},\n        {row}{}",
        &snapshot[..sources_close],
        &snapshot[sources_close..]
    );
    // Combined line, then the version-3 re-mint.
    assert_eq!(snapshot.matches("\"schema_version\": \"0.3.2\"").count(), 1);
    snapshot = snapshot.replacen(
        "\"schema_version\": \"0.3.2\"",
        "\"schema_version\": \"0.3.1\"",
        1,
    );
    remint_snapshot_v3(&snapshot)
}

/// W11: flipping only the journal-bound profile moves only
/// journal-dependent rule results.
///
/// RED: no versioned per-source policy form exists, so the
/// 0.2.0 document refuses to parse.
#[test]
fn policy_per_source_journal_profile_changes_only_dependents() {
    let snapshot = mixed_journal_snapshot();
    let policy_text = format!(
        r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "w11-mixed",
  "subject_scope": "w11-scope",
  "applies_to": {{"platform": "ordinary-linux", "source_profiles": {{"sharing-census": "synthetic-census-1", "conversion-requests": "{JOURNAL_PROFILE}", "object-lineage": "{LIFETIMES_PROFILE}"}}}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "journal-quiet",
      "selector": {{"source_id": "conversion-requests"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }},
    {{
      "rule_id": "census-quiet",
      "selector": {{"source_id": "sharing-census", "semantics": "request"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }}
  ],
  "exceptions": []
}}"#
    );
    let policy = parse_policy_text(&policy_text).expect("0.2.0 parses");
    let input = EvalInput::from_snapshot(&snapshot, "w11-scope".to_string()).expect("mixed binds");
    let before = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(before.results.len(), 2);
    let journal_before = before
        .results
        .iter()
        .find(|result| result.rule_id == "journal-quiet")
        .expect("journal rule");
    assert_eq!(journal_before.result, "inconclusive");
    assert!(
        journal_before.reason.contains("conversion-requests"),
        "journal gap named: {}",
        journal_before.reason
    );
    assert!(
        !journal_before.reason.contains("binding blocked"),
        "bound before the flip: {}",
        journal_before.reason
    );
    let census_before = before
        .results
        .iter()
        .find(|result| result.rule_id == "census-quiet")
        .expect("census rule");
    assert_eq!(census_before.result, "conforms");
    // Flip only the journal-bound profile (journal block plus
    // its agreeing conversion profile) and re-mint: only the
    // journal-dependent result moves.
    assert_eq!(snapshot.matches(JOURNAL_PROFILE).count(), 2);
    let flipped = snapshot.replace(JOURNAL_PROFILE, JOURNAL_PROFILE_FLIP);
    let flipped = remint_snapshot_v3(&flipped);
    let input = EvalInput::from_snapshot(&flipped, "w11-scope".to_string()).expect("flipped binds");
    let after = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(after.results.len(), 2);
    let journal_after = after
        .results
        .iter()
        .find(|result| result.rule_id == "journal-quiet")
        .expect("journal rule");
    assert_eq!(journal_after.result, "inconclusive");
    assert!(
        journal_after
            .reason
            .contains("binding blocked for 'conversion-requests' (profile mismatch)"),
        "mismatch named: {}",
        journal_after.reason
    );
    let census_after = after
        .results
        .iter()
        .find(|result| result.rule_id == "census-quiet")
        .expect("census rule");
    assert_eq!(
        census_after, census_before,
        "disjoint result byte-identical across the flip"
    );
    // Without the re-mint the flip breaks commitment
    // verification and refuses instead of changing results.
    EvalInput::from_snapshot(
        &snapshot.replace(JOURNAL_PROFILE, JOURNAL_PROFILE_FLIP),
        "w11-scope".to_string(),
    )
    .expect_err("unminted flip refuses");
}

/// W12: a dependent rule without an authored binding reads
/// inconclusive with its source named; the disjoint rule still
/// conforms on the same input.
///
/// RED: no versioned per-source policy form exists.
#[test]
fn policy_per_source_missing_binding_dependent_inconclusive() {
    let snapshot = mixed_journal_snapshot();
    let policy_text = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "w12-mixed",
  "subject_scope": "w12-scope",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "synthetic-census-1"}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "journal-quiet",
      "selector": {"source_id": "conversion-requests"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    },
    {
      "rule_id": "census-quiet",
      "selector": {"source_id": "sharing-census", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;
    let policy = parse_policy_text(policy_text).expect("0.2.0 parses");
    let input = EvalInput::from_snapshot(&snapshot, "w12-scope".to_string()).expect("mixed binds");
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.results.len(), 2);
    let journal = out
        .results
        .iter()
        .find(|result| result.rule_id == "journal-quiet")
        .expect("journal rule");
    assert_eq!(journal.result, "inconclusive");
    assert!(
        journal
            .reason
            .contains("binding blocked for 'conversion-requests' (authored binding missing)"),
        "missing binding named: {}",
        journal.reason
    );
    let census = out
        .results
        .iter()
        .find(|result| result.rule_id == "census-quiet")
        .expect("census rule");
    assert_eq!(census.result, "conforms");
}

/// W14: a legacy policy against a mixed capture refuses the
/// whole input at evaluation entry with the frozen message.
///
/// RED: construction still refuses mixed profiles itself.
#[test]
fn legacy_policy_mixed_capture_whole_input_refusal() {
    let snapshot = mixed_journal_snapshot();
    let policy_text = r#"{
  "schema": "policy",
  "schema_version": "0.1.0",
  "policy_id": "w14-legacy",
  "subject_scope": "w14-scope",
  "applies_to": {"platform": "ordinary-linux", "profile": "synthetic-census-1"},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "census-quiet",
      "selector": {"source_id": "sharing-census", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;
    let policy = parse_policy_text(policy_text).expect("legacy parses");
    let input = EvalInput::from_snapshot(&snapshot, "w14-scope".to_string()).expect("mixed admits");
    let err = evaluate(&policy, &input).expect_err("legacy refuses mixed input");
    assert_eq!(
        err.message,
        "profile mismatch: legacy policy pins 'synthetic-census-1', input carries no unanimous profile"
    );
}

/// W15 (file arm): a versioned policy with a required source
/// lacking a binding refuses structurally with the reader code.
///
/// RED: the 0.2.0 document refuses on its version, not its
/// missing binding. The code-built arm lands with the model.
#[test]
fn policy_v2_form_required_source_without_binding_refuses() {
    let text = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "w15-unbound",
  "subject_scope": "w15-scope",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "synthetic-census-1"}},
  "required_sources": ["sharing-census", "object-lineage"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "census-quiet",
      "selector": {"source_id": "sharing-census", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;
    let err = parse_policy_text(text).expect_err("unbound required source refuses");
    assert_eq!(err.code, "missing-binding");
}

/// Census-plus-traversal snapshot, runtime-minted.
///
/// The sealed census snapshot gains a traversal row under a
/// profile the W13 policy does not author, then re-mints.
/// Fact lines stay untouched: rule capability derives from the
/// fact source, so no line surgery is needed.
fn census_traversal_snapshot() -> String {
    let row = "{\n          \"source_id\": \"direct-map-census\",\n          \"capability\": \"census\",\n          \"profile_id\": \"synthetic-directmap-2\",\n          \"subject_id\": \"guest-direct-map\",\n          \"platform_cell\": \"ordinary-linux\",\n          \"address_namespace\": \"guest_physical\",\n          \"phase\": \"observed\",\n          \"status\": \"available\",\n          \"reason\": \"none\",\n          \"window\": {\"start_ns\": \"1500000000\", \"end_ns\": \"2500000000\"},\n          \"quality\": {\n            \"detail\": {\"status\": \"partial\", \"loss_count\": null},\n            \"aggregate\": {\"status\": \"partial\", \"loss_count\": null},\n            \"identity\": {\"status\": \"partial\", \"loss_count\": null},\n            \"baseline\": {\"status\": \"partial\", \"loss_count\": null},\n            \"terminal\": {\"status\": \"partial\", \"loss_count\": null}\n          }\n        }";
    let sources_key = "\"sources\": [";
    assert_eq!(SEALED_SNAPSHOT.matches(sources_key).count(), 1);
    let sources_at = SEALED_SNAPSHOT.find(sources_key).expect("sources") + sources_key.len() - 1;
    let sources_close = match_bracket(SEALED_SNAPSHOT, sources_at, b'[', b']');
    let snapshot = format!(
        "{},\n        {row}{}",
        &SEALED_SNAPSHOT[..sources_close],
        &SEALED_SNAPSHOT[sources_close..]
    );
    remint_snapshot_v3(&snapshot)
}

/// W13: a mismatched binding never violates; a binding-blocked
/// rule beside a violating disjoint rule still reports violates
/// overall.
///
/// RED: no versioned per-source policy form exists.
#[test]
fn policy_per_source_mismatch_never_violates() {
    let snapshot = census_traversal_snapshot();
    let policy_text = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "w13-mixed",
  "subject_scope": "w13-scope",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "synthetic-census-1", "direct-map-census": "synthetic-directmap-1"}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "census-capped",
      "selector": {"capability": "census"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    },
    {
      "rule_id": "census-inventory",
      "selector": {"source_id": "sharing-census", "semantics": "inventory"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;
    let policy = parse_policy_text(policy_text).expect("0.2.0 parses");
    let input = EvalInput::from_snapshot(&snapshot, "w13-scope".to_string()).expect("mixed binds");
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.results.len(), 2);
    let capped = out
        .results
        .iter()
        .find(|result| result.rule_id == "census-capped")
        .expect("capped rule");
    assert_eq!(capped.result, "inconclusive");
    assert!(
        capped
            .reason
            .contains("binding blocked for 'direct-map-census' (profile mismatch)"),
        "mismatch named: {}",
        capped.reason
    );
    assert!(
        capped.reason.contains("2 unexpected records"),
        "hits disclosed: {}",
        capped.reason
    );
    let inventory = out
        .results
        .iter()
        .find(|result| result.rule_id == "census-inventory")
        .expect("inventory rule");
    assert_eq!(inventory.result, "violates");
    assert_eq!(out.overall, "violates");
}
