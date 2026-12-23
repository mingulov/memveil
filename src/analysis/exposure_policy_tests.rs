// SPDX-License-Identifier: GPL-3.0-or-later
//! Evaluator white-box checks: scope attestation, rule evaluation,
//! and fixture goldens through in-crate constructors.
//!
//! Behavior contract (frozen public text:
//! `docs/exposure-policy.md` plus the exposure catalog
//! vocabularies): duplicate keys, conflicting rules,
//! unknown kinds and empty scopes refuse; an unknown
//! selector is inconclusive, never an allowlist match; a
//! proved violation outranks unrelated loss but keeps the
//! gap visible; cross-capture opaque-id equality is
//! refused.

use super::{EvalInput, Fact, Object, SourceEvidence, VerifiedScope, evaluate, strict_exit};
use crate::analysis::exposure_quality::{RuleOutcome, rule_outcome_with_facts};
use crate::capture::exposure_records::{
    RequiredSourceEvidence, SealReport, verify_sealed_snapshot,
};
use crate::model::encode::canonical_commitment;
use crate::model::exposure::{DETAIL, EXPOSURE_SOURCES, ExposureObject, PolicyResult};
use crate::model::report::{quiescence_only_spillover, terminal_loss_leg};
use crate::model::session::{StopState, parse_session};
use crate::platform::hash::sha256_hex;
use crate::platform::policy_reader::{
    Json, parse_decimal_u64, parse_json, parse_policy_text, read_policy_file,
};
use std::fs;
use std::path::{Path, PathBuf};

const SCOPE: &str = "virtio-queue-lifetimes";
const CAPTURE: &str = "cap-1";
const SOURCE: &str = "dma-virtio-paths";
const CONFIG_SOURCE: &str = "egress-controls";
const CLOCK: &str = "guest_monotonic_active";

const CLOSED_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "closed-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"dma-virtio-paths": "synthetic-offline", "sharing-census": "synthetic-offline"}},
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

/// Bind one source to a profile, replacing an earlier binding.
fn bind(policy: &mut crate::model::policy::Policy, source: &str, profile: &str) {
    policy.source_profiles.retain(|(name, _)| name != source);
    policy
        .source_profiles
        .push((source.to_string(), profile.to_string()));
    policy.source_profiles.sort();
}

/// Bind every catalog source to the fixture profile.
fn bind_all(policy: &mut crate::model::policy::Policy) {
    for source in EXPOSURE_SOURCES {
        bind(policy, source, "synthetic-offline");
    }
}

/// Every catalog source has a row under the fixture profile, but
/// only the named ones have usable evidence.
fn all_rows_scope(usable: &[(&str, bool)]) -> VerifiedScope {
    let rows: Vec<(&str, bool, bool)> = EXPOSURE_SOURCES
        .iter()
        .map(|name| {
            usable
                .iter()
                .find(|(source, _)| source == name)
                .map_or((*name, false, false), |(_, detail)| (*name, true, *detail))
        })
        .collect();
    scope_bundle_detail(true, true, &rows)
}

fn fact(evidence: &str, peer: &str) -> Fact {
    Fact {
        evidence_id: evidence.to_string(),
        capture_id: CAPTURE.to_string(),
        source_id: SOURCE.to_string(),
        capability: Some("dma-paths".to_string()),
        semantics: "request".to_string(),
        peer_class: peer.to_string(),
        clock_domain: CLOCK.to_string(),
        kind: None,
        direction: None,
        caller_class: None,
    }
}

fn seal_report(verified: bool) -> SealReport {
    // Genuine reports only: even tests verify real bytes rather
    // than forging trust bits.
    verify_sealed_snapshot(if verified {
        SEALED_SNAPSHOT
    } else {
        UNSEALED_SNAPSHOT
    })
    .expect("fixture seals")
}

fn evidence(source: &str, usable: bool) -> SourceEvidence {
    evidence_full(source, usable, usable)
}

fn evidence_full(source: &str, usable: bool, detail_complete: bool) -> SourceEvidence {
    if usable {
        SourceEvidence {
            source: source.to_string(),
            evidence: RequiredSourceEvidence {
                present: true,
                status: "available".to_string(),
                quality_usable: true,
                detail_complete,
            },
        }
    } else {
        SourceEvidence {
            source: source.to_string(),
            evidence: RequiredSourceEvidence {
                present: true,
                status: "unavailable".to_string(),
                quality_usable: false,
                detail_complete: false,
            },
        }
    }
}

fn scope_bundle_detail(
    sealed: bool,
    settled: bool,
    usable: &[(&str, bool, bool)],
) -> VerifiedScope {
    let terminal = if settled {
        "complete_for_scope"
    } else {
        "partial"
    };
    VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(sealed),
        terminal,
        Some(0),
        true,
        "ordinary-linux".to_string(),
        usable
            .iter()
            .map(|(s, _, _)| (s.to_string(), Some("synthetic-offline".to_string())))
            .collect(),
        usable
            .iter()
            .map(|(s, usable, detail)| evidence_full(s, *usable, *detail))
            .collect(),
    )
    .expect("fixture scope attests")
}

fn scope_bundle(sealed: bool, settled: bool, usable: &[(&str, bool)]) -> VerifiedScope {
    let terminal = if settled {
        "complete_for_scope"
    } else {
        "partial"
    };
    VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(sealed),
        terminal,
        Some(0),
        true,
        "ordinary-linux".to_string(),
        usable
            .iter()
            .map(|(s, _)| (s.to_string(), Some("synthetic-offline".to_string())))
            .collect(),
        usable
            .iter()
            .map(|(s, usable)| evidence(s, *usable))
            .collect(),
    )
    .expect("fixture scope attests")
}

/// Mixed-profile scope: one pin per source.
fn mixed_profile_scope(pins: &[(&str, Option<&str>)]) -> VerifiedScope {
    VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        pins.iter()
            .map(|(s, pin)| (s.to_string(), pin.map(|pin| pin.to_string())))
            .collect(),
        pins.iter().map(|(s, _)| evidence(s, true)).collect(),
    )
    .expect("mixed scope attests")
}

/// A mixed unit scope binds per source: the matched rule
/// conforms while the mismatched rule reads inconclusive with
/// its cause named.
#[test]
fn mixed_unit_scope_binds_per_source() {
    let scope = mixed_profile_scope(&[
        ("sharing-census", Some("synthetic-census-1")),
        (SOURCE, Some("synthetic-offline")),
    ]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let text = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "mixed-unit",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "synthetic-census-1", "dma-virtio-paths": "wrong-profile"}},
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
    },
    {
      "rule_id": "dma-quiet",
      "selector": {"source_id": "dma-virtio-paths", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;
    let policy = parse_policy_text(text).expect("policy parses");
    let out = evaluate(&policy, &input).expect("evaluate");
    let census = out
        .results
        .iter()
        .find(|result| result.rule_id == "census-quiet")
        .expect("census rule");
    assert_eq!(census.result, "conforms");
    let dma = out
        .results
        .iter()
        .find(|result| result.rule_id == "dma-quiet")
        .expect("dma rule");
    assert_eq!(dma.result, "inconclusive");
    assert!(
        dma.reason
            .contains("binding blocked for 'dma-virtio-paths' (profile mismatch)"),
        "mismatch named: {}",
        dma.reason
    );
}

/// The remaining binding causes: a capture without the
/// depended source blocks for a missing capture binding, and
/// a source ambiguous across rows blocks for ambiguity.
#[test]
fn binding_blocked_missing_and_ambiguous_causes() {
    let text = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "binding-causes",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "synthetic-census-1", "conversion-requests": "synthetic-journal-1"}},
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
    let policy = parse_policy_text(text).expect("policy parses");
    // Usable evidence without a capture binding (a row that
    // states no profile): the journal-dependent rule blocks
    // for a missing capture binding.
    let scope = VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        vec![(
            "sharing-census".to_string(),
            Some("synthetic-census-1".to_string()),
        )],
        vec![
            evidence("sharing-census", true),
            evidence("conversion-requests", true),
        ],
    )
    .expect("binding-less evidence attests");
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let journal = out
        .results
        .iter()
        .find(|result| result.rule_id == "journal-quiet")
        .expect("journal rule");
    assert_eq!(journal.result, "inconclusive");
    assert!(
        journal
            .reason
            .contains("binding blocked for 'conversion-requests' (capture binding missing)"),
        "missing capture binding named: {}",
        journal.reason
    );
    // Census ambiguous across rows: the census rule blocks for
    // ambiguity instead of conforming.
    let scope = mixed_profile_scope(&[
        ("sharing-census", None),
        ("conversion-requests", Some("synthetic-journal-1")),
    ]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let census = out
        .results
        .iter()
        .find(|result| result.rule_id == "census-quiet")
        .expect("census rule");
    assert_eq!(census.result, "inconclusive");
    assert!(
        census
            .reason
            .contains("binding blocked for 'sharing-census' (ambiguous across rows)"),
        "ambiguity named: {}",
        census.reason
    );
}

/// A binding-blocked obligation suppresses an observed status
/// miss to inconclusive, with the cause named and the miss
/// disclosed.
#[test]
fn binding_blocked_obligation_suppresses_status_miss() {
    let mut policy = obligation_policy(SOURCE, "queue", "live", None, 0);
    policy.source_profiles = vec![(SOURCE.to_string(), "wrong-profile".to_string())];
    let scope = mixed_profile_scope(&[(SOURCE, Some("synthetic-offline"))]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![object("tok-miss", "created")],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result
            .reason
            .contains("binding blocked for 'dma-virtio-paths' (profile mismatch)"),
        "mismatch named: {}",
        result.reason
    );
    assert!(
        result.reason.contains("1 missing 'live'"),
        "miss disclosed: {}",
        result.reason
    );
}

fn input_bundle(
    sealed: bool,
    settled: bool,
    usable: &[&str],
    facts: Vec<Fact>,
    objects: Vec<Object>,
) -> EvalInput {
    let usable = usable.iter().map(|s| (*s, true)).collect::<Vec<_>>();
    EvalInput {
        scope: scope_bundle(sealed, settled, &usable),
        facts,
        objects,
    }
}

fn other_cell_scope(platform: &str, profile: &str) -> VerifiedScope {
    VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        platform.to_string(),
        vec![(SOURCE.to_string(), Some(profile.to_string()))],
        vec![evidence(SOURCE, true)],
    )
    .expect("variant scope attests")
}

fn object(token: &str, status: &str) -> Object {
    Object {
        object_token: token.to_string(),
        generation: 1,
        capture_id: CAPTURE.to_string(),
        object_class: "queue".to_string(),
        origin_source: SOURCE.to_string(),
        lifecycle_status: status.to_string(),
        elapsed: None,
        elapsed_clock: None,
        uncertain: false,
    }
}

fn only(results: &[PolicyResult]) -> &PolicyResult {
    assert_eq!(results.len(), 1, "want one rule result");
    &results[0]
}

// ==== B8 Step-1 seal bridging (S9, S13-S17, S19-S21) ====
//
// Commitment mints over the sealed control. Each mint parses the
// fixture session through the typed session parser, computes
// canonical commitment bytes through the product encoder (plus a
// test-local version-3 suffix mirroring the frozen byte table
// until the product encoder grows it), and injects the resulting
// commitment object into the session JSON. Every splice anchors
// on committed bytes and asserts a single match.

/// Byte span of the session object inside snapshot bytes.
fn snapshot_session_span(snapshot: &str) -> (usize, usize) {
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

/// Splice a replacement session object into snapshot bytes.
fn replace_session(snapshot: &str, session_text: &str) -> String {
    let (open, end) = snapshot_session_span(snapshot);
    format!("{}{}{}", &snapshot[..open], session_text, &snapshot[end..])
}

/// Assert an anchor matches exactly once (committed bytes).
fn anchor_once(haystack: &str, needle: &str) {
    assert_eq!(
        haystack.matches(needle).count(),
        1,
        "anchor matches once: {needle}"
    );
}

/// Inject a commitment object as the capture block's first key.
fn inject_commitment(session_text: &str, version: &str, digest: &str) -> String {
    let anchor = "\"capture\": {";
    anchor_once(session_text, anchor);
    assert!(
        !session_text.contains("\"commitment\""),
        "no commitment to overwrite"
    );
    session_text.replacen(
        anchor,
        &format!(
            "\"capture\": {{\"commitment\": {{\"version\": \"{version}\", \"algorithm\": \"sha256\", \"sealed_sha256\": \"{digest}\"}}, "
        ),
        1,
    )
}

/// Strip the commitment object from snapshot bytes, if present.
fn strip_commitment(snapshot: &str) -> String {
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
    // Drop one adjacent comma: the preceding comma when the
    // commitment is not the first key, else the following one.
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

/// Seal session JSON with a commitment through the product
/// encoder. Any carried commitment strips first.
fn mint_sealed(session_text: &str) -> String {
    let stripped = strip_commitment(session_text);
    let session_text = stripped.as_str();
    let mut session = parse_session(session_text.as_bytes()).expect("mint session parses");
    session.commitment.version = "3".to_string();
    let bytes = canonical_commitment(&session).expect("commitment encodes");
    let digest = sha256_hex(bytes.as_bytes());
    inject_commitment(session_text, "3", &digest)
}

/// Seal snapshot bytes: mint over the session, keep the lines.
fn mint_snapshot(snapshot: &str) -> String {
    let (open, end) = snapshot_session_span(snapshot);
    let sealed = mint_sealed(&snapshot[open..end]);
    replace_session(snapshot, &sealed)
}

/// S9: the report's quiescence-only spillover leg and the
/// policy settled rule diverge by construction.
///
/// PIN: a quiescence-only spillover stop reads known-zero
/// through the report leg (the only partial shape the verdict
/// credits) while policy settlement stays false (settlement
/// needs a complete stop). Neither side may borrow the other's
/// verdict.
#[test]
fn spillover_leg_known_zero_without_policy_settlement() {
    let stop = StopState {
        outcome: "partial".to_string(),
        admission_closed: true,
        drain_completed: true,
        counters_valid: true,
        budget_ms: 5000,
        elapsed_ms: 10,
        ..Default::default()
    };
    assert!(quiescence_only_spillover(&stop));
    let (partial, known, lost) = terminal_loss_leg("partial", &stop);
    assert!(partial && known);
    assert_eq!(lost, 0);
    let scope = VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "partial",
        None,
        true,
        "ordinary-linux".to_string(),
        vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
        vec![evidence(SOURCE, true)],
    )
    .expect("spillover scope attests");
    assert!(!scope.settled);
    assert!(!scope.absence_proved());
}

/// Census policy over one profile: a rule narrowed to the
/// covered source with the given semantics and max.
fn census_policy(profile: &str, semantics: &str, max: u64) -> crate::model::policy::Policy {
    let text = format!(
        r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "b8s1-absence",
  "subject_scope": "b8s1-tamper",
  "applies_to": {{"platform": "ordinary-linux", "source_profiles": {{"sharing-census": "{profile}"}}}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "no-unexpected-request",
      "selector": {{"capability": "census", "source_id": "sharing-census", "semantics": "{semantics}"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "{max}"}},
      "obligation": null
    }}
  ],
  "exceptions": []
}}"#
    );
    parse_policy_text(&text).expect("parse")
}

/// Census absence policy over one profile: a max-0 rule with a
/// semantics no fixture fact carries.
fn census_absence_policy(profile: &str) -> crate::model::policy::Policy {
    census_policy(profile, "request", 0)
}

/// Toward-conforms rank: a tampered result upgrades when its rank
/// exceeds the control's.
fn conforms_rank(result: &str) -> u8 {
    match result {
        "violates" => 0,
        "unavailable" => 1,
        "inconclusive" => 2,
        "conforms" => 3,
        other => panic!("unknown result {other}"),
    }
}

/// No rule upgrades toward conforms: refusal counts as no
/// upgrade; a bound tampered result must not outrank the
/// control under its own policy (the rebound twin carries a
/// different profile pin than its control).
fn assert_no_upgrade(
    control: &str,
    tampered: Result<EvalInput, super::ScopeError>,
    control_policy: &crate::model::policy::Policy,
    tampered_policy: &crate::model::policy::Policy,
) {
    let control_input =
        EvalInput::from_snapshot(control, "b8s1-tamper".to_string()).expect("control binds");
    let control_out = evaluate(control_policy, &control_input).expect("control evaluates");
    let control_rank = conforms_rank(&only(&control_out.results).result);
    let Ok(tampered_input) = tampered else {
        return;
    };
    let tampered_out = evaluate(tampered_policy, &tampered_input).expect("tampered evaluates");
    let tampered_rank = conforms_rank(&only(&tampered_out.results).result);
    assert!(
        tampered_rank <= control_rank,
        "tamper upgrades toward conforms: control rank {control_rank}, tampered rank {tampered_rank}"
    );
}

/// Session terminal channel of the sealed control, complete.
fn terminal_complete_anchor() -> &'static str {
    "      \"terminal\": {\n        \"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\","
}

/// Session terminal channel rewritten partial with unknown loss.
fn terminal_partial_text(session_text: &str) -> String {
    anchor_once(session_text, terminal_complete_anchor());
    session_text.replacen(
        terminal_complete_anchor(),
        "      \"terminal\": {\n        \"status\": \"partial\",\n        \"loss_count\": null,",
        1,
    )
}

/// S13: flipping finalization on a sealed snapshot refuses
/// policy binding.
///
/// The control (a fresh mint over the untouched fixture)
/// binds; the tampered twin (finalized only) must refuse.
/// Kills the unbound-finalized mutant.
#[test]
fn policy_tamper_finalized_never_upgrades() {
    let (open, end) = snapshot_session_span(SEALED_SNAPSHOT);
    let session_text = SEALED_SNAPSHOT[open..end].to_string();
    let sealed = mint_sealed(&session_text);
    let control = replace_session(SEALED_SNAPSHOT, &sealed);
    EvalInput::from_snapshot(&control, "b8s1-tamper".to_string()).expect("control binds");
    anchor_once(&control, "\"finalized\": true,");
    let tampered = control.replacen("\"finalized\": true,", "\"finalized\": false,", 1);
    let err = EvalInput::from_snapshot(&tampered, "b8s1-tamper".to_string())
        .expect_err("tampered finalized refuses");
    assert!(
        err.message.contains("commitment"),
        "refusal names the commitment: {}",
        err.message
    );
}

/// S14: completing the terminal leg on a partial control never
/// upgrades toward conforms.
///
/// The control seals a partial terminal; the tampered twin
/// restores complete plus `Some(0)`. Kills the unbound-terminal
/// mutant.
#[test]
fn policy_tamper_terminal_never_upgrades() {
    let (open, end) = snapshot_session_span(SEALED_SNAPSHOT);
    let session_text = SEALED_SNAPSHOT[open..end].to_string();
    let partial = terminal_partial_text(&session_text);
    let sealed = mint_sealed(&partial);
    let control = replace_session(SEALED_SNAPSHOT, &sealed);
    anchor_once(
        &control,
        "\"status\": \"partial\",\n        \"loss_count\": null,",
    );
    let tampered_text = control.replacen(
        "\"status\": \"partial\",\n        \"loss_count\": null,",
        "\"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",",
        1,
    );
    let policy = census_absence_policy("synthetic-census-1");
    assert_no_upgrade(
        &control,
        EvalInput::from_snapshot(&tampered_text, "b8s1-tamper".to_string()),
        &policy,
        &policy,
    );
}

/// S15: rebinding a coverage profile (row plus lines, seal bytes
/// recomputed) never upgrades toward conforms.
///
/// The consistent rebind fools the event seal alone (the
/// stripped twin binds on both sides of the cutover), so only
/// the commitment catches it. Kills source-rebinding mutants.
#[test]
fn policy_tamper_coverage_profile_never_upgrades() {
    let (open, end) = snapshot_session_span(SEALED_SNAPSHOT);
    let session_text = SEALED_SNAPSHOT[open..end].to_string();
    let partial = terminal_partial_text(&session_text);
    let sealed = mint_sealed(&partial);
    let control = replace_session(SEALED_SNAPSHOT, &sealed);
    assert_eq!(control.matches("synthetic-census-1").count(), 4);
    let rebound = control.replace("synthetic-census-1", "synthetic-census-2");
    // Recompute the event seal over the rebound bytes (same
    // length, new content); the commitment still covers the
    // original profile.
    let lines: Vec<&str> = rebound
        .lines()
        .filter(|line| line.contains("\\\"kind\\\""))
        .collect();
    assert_eq!(lines.len(), 3);
    let mut literal = String::new();
    for line in &lines {
        let trimmed = line.trim().trim_start_matches('"').trim_end_matches("\",");
        let trimmed = trimmed.trim_end_matches('"');
        literal.push_str(&unescape_snapshot_line(trimmed));
    }
    let digest = sha256_hex(literal.as_bytes());
    let (open, end) = snapshot_session_span(&control);
    let control_session = control[open..end].to_string();
    let control_parsed = parse_session(control_session.as_bytes()).expect("control session parses");
    anchor_once(&rebound, &control_parsed.integrity.events_sha256);
    let resealed = rebound.replacen(&control_parsed.integrity.events_sha256, &digest, 1);
    anchor_once(
        &resealed,
        "\"status\": \"partial\",\n        \"loss_count\": null,",
    );
    let tampered = resealed.replacen(
        "\"status\": \"partial\",\n        \"loss_count\": null,",
        "\"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",",
        1,
    );
    // Premise: the consistent rebind fools the event seal alone.
    let stripped = strip_commitment(&tampered);
    EvalInput::from_snapshot(&stripped, "b8s1-tamper".to_string())
        .expect("stripped rebind binds through the event seal");
    let control_policy = census_absence_policy("synthetic-census-1");
    let tampered_policy = census_absence_policy("synthetic-census-2");
    assert_no_upgrade(
        &control,
        EvalInput::from_snapshot(&tampered, "b8s1-tamper".to_string()),
        &control_policy,
        &tampered_policy,
    );
}

/// S16: widening a coverage row window, or the session
/// window end, never upgrades toward conforms.
///
/// Each arm widens one window on a partial control and
/// restores complete `Some(0)`; both arms must refuse or
/// read no better than the control. Kills window-rebinding
/// mutants.
#[test]
fn policy_tamper_window_never_upgrades() {
    let (open, end) = snapshot_session_span(SEALED_SNAPSHOT);
    let session_text = SEALED_SNAPSHOT[open..end].to_string();
    let partial = terminal_partial_text(&session_text);
    let sealed = mint_sealed(&partial);
    let control = replace_session(SEALED_SNAPSHOT, &sealed);
    let policy = census_absence_policy("synthetic-census-1");
    // Arm 1: widen the row window end past the session end.
    // The seal checks fact membership only, so the widened
    // row still binds today.
    let row_anchor = "            \"end_ns\": \"4000000000\"";
    anchor_once(&control, row_anchor);
    let row_wide = control.replacen(row_anchor, "            \"end_ns\": \"5000000000\"", 1);
    let row_complete = row_wide.replacen(
        "\"status\": \"partial\",\n        \"loss_count\": null,",
        "\"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",",
        1,
    );
    assert_no_upgrade(
        &control,
        EvalInput::from_snapshot(&row_complete, "b8s1-tamper".to_string()),
        &policy,
        &policy,
    );
    // Arm 2: widen the session window end (the window-open
    // line disambiguates the capture window from the row).
    // The window bounds are committed, so the twin refuses
    // at the commitment before coverage is judged.
    let session_anchor = "      \"window\": {\n        \"start_ns\": \"1000000000\",\n        \"end_ns\": \"4000000000\"";
    anchor_once(&control, session_anchor);
    let session_wide = control.replacen(
        session_anchor,
        "      \"window\": {\n        \"start_ns\": \"1000000000\",\n        \"end_ns\": \"5000000000\"",
        1,
    );
    let session_complete = session_wide.replacen(
        "\"status\": \"partial\",\n        \"loss_count\": null,",
        "\"status\": \"complete_for_scope\",\n        \"loss_count\": \"0\",",
        1,
    );
    assert_no_upgrade(
        &control,
        EvalInput::from_snapshot(&session_complete, "b8s1-tamper".to_string()),
        &policy,
        &policy,
    );
}

/// S17: a commitment-stripped v1 snapshot never settles
/// absence, while presence verdicts stay intact.
///
/// The stripped control verifies as v1; an empty-match rule
/// and a within-limit covered rule read inconclusive, never
/// conforms; an observed unexpected fact still violates.
/// Kills strip-to-conforms mutants.
#[test]
fn legacy_v1_only_absence_inconclusive_violation_intact() {
    let stripped = strip_commitment(SEALED_SNAPSHOT);
    let report = verify_sealed_snapshot(&stripped).expect("stripped verifies as v1");
    assert!(report.verified());
    let input =
        EvalInput::from_snapshot(&stripped, "b8s1-tamper".to_string()).expect("stripped binds");
    assert!(input.scope.settled, "stripped control settles today");
    // Empty-match absence rule: inconclusive, never conforms.
    let absence = census_absence_policy("synthetic-census-1");
    let absence_out = evaluate(&absence, &input).expect("absence evaluates");
    assert_eq!(only(&absence_out.results).result, "inconclusive");
    // Observed unexpected facts still violate.
    let unexpected = census_policy("synthetic-census-1", "inventory", 0);
    let unexpected_out = evaluate(&unexpected, &input).expect("unexpected evaluates");
    assert_eq!(only(&unexpected_out.results).result, "violates");
    // Covered facts within limit: inconclusive, never
    // conforms and never deviating to another label. The
    // fixture carries twin inventory facts, so the limit is
    // two.
    let covered = census_policy("synthetic-census-1", "inventory", 2);
    let covered_out = evaluate(&covered, &input).expect("covered evaluates");
    assert_eq!(only(&covered_out.results).result, "inconclusive");
}

/// S19: a wrong commitment digest, or an unsupported
/// commitment version, refuses policy binding outright.
///
/// Both arms bind today (the policy path ignores the
/// commitment); the reader must refuse with no results.
/// Kills ignore-the-commitment mutants.
#[test]
fn commitment_mismatch_refuses_policy_binding() {
    let (open, end) = snapshot_session_span(SEALED_SNAPSHOT);
    let session_text = SEALED_SNAPSHOT[open..end].to_string();
    let sealed = mint_sealed(&session_text);
    let control = replace_session(SEALED_SNAPSHOT, &sealed);
    EvalInput::from_snapshot(&control, "b8s1-tamper".to_string()).expect("control binds");
    // Arm 1: corrupt the digest, valid JSON, events fixed.
    let key = "\"sealed_sha256\": \"";
    anchor_once(&control, key);
    let at = control.find(key).expect("digest key") + key.len();
    let original = control[at..at + 64].to_string();
    assert!(
        original.chars().all(|c| c.is_ascii_hexdigit()) && original.chars().any(|c| c != '0'),
        "a real digest is corrupted"
    );
    let mut tampered = control.to_string();
    tampered.replace_range(at..at + 64, &"0".repeat(64));
    EvalInput::from_snapshot(&tampered, "b8s1-tamper".to_string())
        .expect_err("wrong digest refuses");
    // Arm 2: bump the version past every supported line.
    let version_anchor = "\"commitment\": {\"version\": \"3\"";
    anchor_once(&control, version_anchor);
    let versioned = control.replacen(version_anchor, "\"commitment\": {\"version\": \"99\"", 1);
    EvalInput::from_snapshot(&versioned, "b8s1-tamper".to_string())
        .expect_err("unsupported version refuses");
}

/// S20: the sealed control reports commitment-verified, its
/// unsealed twin reports neither bit, and an unsealed input
/// never satisfies the rule gate.
///
/// The sealed arm is runtime-minted v3 over the stripped
/// fixture (the committed fixture re-mint carries the same v3
/// bytes); the gate arm pins Satisfied-requires-commitment for
/// future wiring.
#[test]
fn sealed_control_fixture_commitment_verified() {
    let control = mint_snapshot(SEALED_SNAPSHOT);
    let report = verify_sealed_snapshot(&control).expect("minted control verifies");
    assert!(report.verified());
    assert!(report.commitment_verified());
    let unsealed = verify_sealed_snapshot(UNSEALED_SNAPSHOT).expect("unsealed parses");
    assert!(!unsealed.verified());
    assert!(!unsealed.commitment_verified());
    // Gate arm: an unsealed input never satisfies, even with
    // a complete known-zero finalized terminal and full
    // coverage.
    let full = [("sharing-census", "available", true, true)];
    let covering = ["sharing-census"];
    assert_ne!(
        rule_outcome_with_facts(false, "complete_for_scope", Some(0), true, &full, &covering),
        RuleOutcome::Satisfied
    );
}

const COMMITTED_BYTES: &str = r#"{"v":"3","finalized":true,"stop":{"outcome":"complete","admission_closed":true,"quiescence_observed":true},"terminal":{"status":"complete_for_scope","loss_count":"0","scope":"synthetic census snapshot","reason":"Synthetic control; this capture is synthetic.","evidence_refs":[]},"caps":[null,null,null,null,null,null,null,null],"sources":[{"source_id":"sharing-census","capability":"census","profile_id":"synthetic-census-1","subject_id":"guest-direct-map","platform_cell":"ordinary-linux","address_namespace":"guest_physical","phase":"pre_attach","status":"available","reason":"adapter-unimplemented","window_start_ns":"1000000000","window_end_ns":"4000000000","quality":[{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"}]}],"samples":[{"sample_id":"sample-1","source_id":"sharing-census","start_time":"1000000000","end_time":"1000500000","scope":"direct-map","counts":[["shared-pages","12"]],"units":"bytes","visited":"64","returned":"1","bounded":false,"atomicity":"interval","quality":[{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"},{"status":"complete_for_scope","loss":"0"}]}],"objects":[{"object_token":"tok-1","generation":"1","object_class":"buffer","namespace":"session_token","origin_source":"heap-dmabuf-objects","lifecycle_status":"live","state":"shared","state_evidence":["ev-1"],"expected_boundary":{"boundary_type":"revert_boundary","reference":"release"},"uncertainty":{"alias_unknown":false,"reuse_unknown":false,"loss_unknown":false,"events_missed":false}}],"journal":null,"window":["1000000000","4000000000"],"events":"5f45587cd53bc23aa0acc997647c2f844cffd5e1e940f32f44dc63931fb50349","detail":{"status":"complete_for_scope","loss_count":"0","scope":"synthetic census snapshot","reason":"Synthetic control; this capture is synthetic.","evidence_refs":[]},"baseline":null,"session_id":"exposure-sealed-1","schema_version":"0.3.2"}"#;

/// Canonical commitment bytes are frozen: a capture sealed by an
/// earlier build must recompute, so any change here needs a new
/// commitment version.
#[test]
fn commitment_v3_bytes_match_frozen_table() {
    let (open, end) = snapshot_session_span(SEALED_SNAPSHOT);
    let session = parse_session(&SEALED_SNAPSHOT.as_bytes()[open..end]).expect("session parses");
    let product = canonical_commitment(&session).expect("v3 bytes encode");
    assert_eq!(product, COMMITTED_BYTES);
    assert_eq!(
        sha256_hex(product.as_bytes()),
        session.commitment.sealed_sha256
    );
}

/// Obligation policy over one source and class: the awaited
/// status, an optional duration bound, within-limit misses
/// allowed.
fn obligation_policy(
    source: &str,
    class: &str,
    status: &str,
    within: Option<u64>,
    max: u64,
) -> crate::model::policy::Policy {
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec![source.to_string()];
    bind(&mut policy, source, "synthetic-offline");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: status.to_string(),
        within,
        clock: within.map(|_| CLOCK.to_string()),
    });
    policy.rules[0].limit_max = max;
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), class.to_string()),
        ("source_id".to_string(), source.to_string()),
    ];
    policy
}

/// S21: a status-miss obligation conforms only with
/// commitment-verified plus settled; duration arms split on
/// measured elapsed.
///
/// The status-miss object sits past the awaited status with
/// no `within` limit; the legacy unsettled twin reads
/// inconclusive; a measured duration overrun violates; the
/// sealed-path unmeasured elapsed reads inconclusive with a
/// missing-elapsed detail.
#[test]
fn obligation_absence_requires_commitment_verified() {
    // The settled specimen's commitment bit, runtime-minted v3.
    let control = mint_snapshot(SEALED_SNAPSHOT);
    let report = verify_sealed_snapshot(&control).expect("settled specimen verifies");
    assert!(report.verified());
    assert!(report.commitment_verified());
    // Conforms shape (white-box): a past-status object with
    // a within-limit miss on a sealed, settled scope.
    let policy = obligation_policy(SOURCE, "queue", "created", None, 1);
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-miss", "live")],
    );
    let outcome = evaluate(&policy, &input).expect("conforms shape evaluates");
    assert_eq!(only(&outcome.results).result, "conforms");
    // Legacy twin: the same shape unsettled reads
    // inconclusive, frozen because status hits need
    // absence-proved.
    let twin = input_bundle(
        true,
        false,
        &[SOURCE],
        vec![],
        vec![object("tok-miss", "live")],
    );
    let twin_out = evaluate(&policy, &twin).expect("twin evaluates");
    let twin_result = only(&twin_out.results);
    assert_eq!(twin_result.result, "inconclusive");
    assert!(
        twin_result.reason.contains("unsettled"),
        "twin names the unsettled capture: {}",
        twin_result.reason
    );
    // Duration overrun with measured elapsed violates on the
    // duration alone (the status already matches).
    let mut over = object("tok-over", "live");
    over.elapsed = Some(6000);
    over.elapsed_clock = Some(CLOCK.to_string());
    let duration_policy = obligation_policy(SOURCE, "queue", "live", Some(5000), 0);
    let duration_input = input_bundle(true, true, &[SOURCE], vec![], vec![over]);
    let duration_out = evaluate(&duration_policy, &duration_input).expect("overrun evaluates");
    let duration_result = only(&duration_out.results);
    assert_eq!(duration_result.result, "violates");
    assert!(
        duration_result.reason.contains("exceeding limit"),
        "overrun names the exceeded limit: {}",
        duration_result.reason
    );
    // Sealed-path duration: unmeasured elapsed reads
    // inconclusive with a missing-elapsed detail.
    let sealed_object = Object::from_sealed(&ExposureObject::example(), CAPTURE);
    assert_eq!(sealed_object.elapsed, None, "sealed elapsed unmeasured");
    let sealed_policy = obligation_policy("heap-dmabuf-objects", "buffer", "live", Some(5000), 0);
    let sealed_input = input_bundle(
        true,
        true,
        &["heap-dmabuf-objects"],
        vec![],
        vec![sealed_object],
    );
    let sealed_out = evaluate(&sealed_policy, &sealed_input).expect("sealed duration evaluates");
    let sealed_result = only(&sealed_out.results);
    assert_eq!(sealed_result.result, "inconclusive");
    assert!(
        sealed_result.reason.contains("missing elapsed duration"),
        "sealed path names the missing elapsed: {}",
        sealed_result.reason
    );
}

/// Decode one snapshot event line (JSON string escapes) to its
/// literal bytes.
fn unescape_snapshot_line(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&hex, 16).expect("unicode escape");
                out.push(char::from_u32(code).expect("scalar value"));
            }
            Some(other) => panic!("bad escape \\{other}"),
            None => panic!("trailing backslash"),
        }
    }
    out
}

#[test]
fn empty_match_conforms_when_complete() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "conforms");
    assert_eq!(result.scope_id, SCOPE);
    assert_eq!(result.clock_domain, CLOCK);
    assert!(result.reason.contains("next:"));
    assert_eq!(out.overall, "conforms");
    assert_eq!(strict_exit(&out.overall), 0);
}

#[test]
fn covered_operation_deviates_known() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "deviates_known");
    assert_eq!(result.evidence_ids, vec!["ev-1".to_string()]);
    assert_eq!(
        result.exceptions_applied,
        vec!["no-unexpected-queue:admitted-device-path".to_string()]
    );
    assert_eq!(strict_exit(&out.overall), 0);
}

#[test]
fn within_limit_unexpected_operations_report_in_conforms() {
    // A within-limit miss conforms, but the reason states it
    // instead of claiming none unexpected; deviates keeps the
    // unexpected ids in evidence and narrates their count.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].limit_max = 1;
    let input = input_bundle(true, true, &[SOURCE], vec![fact("ev-1", "device")], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "conforms");
    assert!(
        result
            .reason
            .contains("1 of 1 records matched with 1 unexpected (1 of max 1 allowed)"),
        "{}",
        result.reason
    );
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "device"), fact("ev-2", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "deviates_known");
    assert_eq!(
        result.evidence_ids,
        vec!["ev-1".to_string(), "ev-2".to_string()]
    );
    assert!(
        result.reason.contains("1 covered records under exceptions"),
        "{}",
        result.reason
    );
    assert!(
        result
            .reason
            .contains("with 1 unexpected (1 of max 1 allowed)"),
        "{}",
        result.reason
    );
}

#[test]
fn inconclusive_keeps_within_limit_unexpected_visible() {
    // The inconclusive arm carries within-limit unexpected
    // records in evidence and reason, like deviates does: an
    // unsettled capture hides neither the allowlisted match
    // nor the operation outside the allowlist.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].limit_max = 1;
    let input = input_bundle(true, false, &[SOURCE], vec![fact("ev-1", "device")], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert_eq!(result.evidence_ids, vec!["ev-1".to_string()]);
    // The count rides the reason suffix (`; ` prefix), never
    // the truncated details.
    assert!(
        result
            .reason
            .contains("; 1 unexpected records (1 of max 1 allowed)"),
        "{}",
        result.reason
    );
    let input = input_bundle(
        true,
        false,
        &[SOURCE],
        vec![fact("ev-1", "device"), fact("ev-2", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert_eq!(
        result.evidence_ids,
        vec!["ev-1".to_string(), "ev-2".to_string()]
    );
}

#[test]
fn inconclusive_count_suffix_cannot_evict_causes() {
    // The within-limit count rides outside the truncated
    // details: with an unsettled capture, a clock mismatch,
    // and one allowed unexpected record, both causal notes
    // still render beside the count instead of losing to its
    // leading digit under the byte budget.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].limit_max = 1;
    policy.clock = "guest_boottime_elapsed".to_string();
    let input = input_bundle(true, false, &[SOURCE], vec![fact("ev-1", "device")], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("capture unsealed or unsettled"),
        "{}",
        result.reason
    );
    assert!(
        result.reason.contains("lacks the policy clock"),
        "{}",
        result.reason
    );
    assert!(
        result
            .reason
            .contains("; 1 unexpected records (1 of max 1 allowed)"),
        "{}",
        result.reason
    );
}

#[test]
fn inconclusive_obligation_keeps_within_limit_hits() {
    // An uncertain object keeps the hits the rule did
    // resolve: the outcome stays partial, but the proved
    // miss stays in evidence and reason instead of vanishing
    // with the empty-evidence arm.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0].limit_max = 1;
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let mut uncertain = object("tok-2", "live");
    uncertain.uncertain = true;
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "live"), uncertain],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert_eq!(result.evidence_ids, vec!["obj-tok-1-1".to_string()]);
    assert!(
        result.reason.contains("uncertain object state"),
        "{}",
        result.reason
    );
    assert!(
        result
            .reason
            .contains("; 1 missing 'released' (1 of max 1 allowed)"),
        "{}",
        result.reason
    );
}

#[test]
fn deviates_evidence_cap_protects_both_groups() {
    // Capped evidence keeps both groups: 1,024 unexpected
    // records cannot displace the covered one, and 1,024
    // covered records cannot displace the unexpected one.
    // Counts stay exact either way.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].limit_max = 1024;
    let mut facts: Vec<Fact> = (0..1024)
        .map(|n| fact(&format!("a-{n:04}"), "device"))
        .collect();
    facts.push(fact("z-covered", "host-device"));
    let input = input_bundle(true, true, &[SOURCE], facts, vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "deviates_known");
    assert!(
        result.evidence_ids.contains(&"z-covered".to_string()),
        "covered survives: {:?}…",
        &result.evidence_ids[..3]
    );
    assert!(
        result
            .reason
            .contains("with 1024 unexpected (1024 of max 1024 allowed)"),
        "{}",
        result.reason
    );
    let mut facts: Vec<Fact> = (0..1024)
        .map(|n| fact(&format!("a-{n:04}"), "host-device"))
        .collect();
    facts.push(fact("zz-unexpected", "device"));
    let input = input_bundle(true, true, &[SOURCE], facts, vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "deviates_known");
    assert!(
        result.evidence_ids.contains(&"zz-unexpected".to_string()),
        "unexpected survives: {:?}…",
        &result.evidence_ids[..3]
    );
}

#[test]
fn unsealed_or_unsettled_capture_with_covered_fact_is_inconclusive() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(
        true,
        false,
        &[SOURCE],
        vec![fact("ev-1", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert_eq!(result.evidence_ids, vec!["ev-1".to_string()]);
    assert_eq!(
        result.exceptions_applied,
        vec!["no-unexpected-queue:admitted-device-path".to_string()]
    );
    assert!(result.reason.contains("unsealed or unsettled"));
    assert_eq!(out.overall, "inconclusive");
    assert_eq!(strict_exit(&out.overall), 4);
}

#[test]
fn uncovered_operation_violates() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-9", "host-hypervisor")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.evidence_ids, vec!["ev-9".to_string()]);
    assert!(result.exceptions_applied.is_empty());
    assert_eq!(out.overall, "violates");
    assert_eq!(strict_exit(&out.overall), 5);
}

#[test]
fn violation_keeps_unrelated_loss_visible() {
    let text = CLOSED_POLICY.replace(
        r#""required_sources": ["dma-virtio-paths"]"#,
        r#""required_sources": ["dma-virtio-paths", "sharing-census"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-9", "host-hypervisor")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.evidence_ids, vec!["ev-9".to_string()]);
    assert_eq!(result.missing_sources, vec!["sharing-census".to_string()]);
    assert_eq!(strict_exit(&out.overall), 5);
}

/// A missing required source hides no proved violation, but a
/// blocked binding beside it still does: neither ever conforms.
#[test]
fn missing_source_never_conforms_and_keeps_only_bound_violations() {
    for obligation in [false, true] {
        let mut policy = if obligation {
            obligation_policy(SOURCE, "queue", "released", None, 0)
        } else {
            parse_policy_text(CLOSED_POLICY).expect("parse")
        };
        policy.required_sources = vec![SOURCE.to_string(), "sharing-census".to_string()];
        let run = |policy: &crate::model::policy::Policy, hit: bool| {
            let (peer, status) = if hit {
                ("host-hypervisor", "live")
            } else {
                ("host-device", "released")
            };
            let input = input_bundle(
                true,
                true,
                &[SOURCE],
                vec![fact("ev-9", peer)],
                vec![object("tok-1", status)],
            );
            let out = evaluate(policy, &input).expect("evaluate");
            let result = only(&out.results);
            assert_eq!(result.missing_sources, vec!["sharing-census".to_string()]);
            result.result.clone()
        };
        assert_eq!(run(&policy, true), "violates");
        assert_eq!(run(&policy, false), "unavailable");
        bind(&mut policy, SOURCE, "other-profile");
        assert_eq!(run(&policy, true), "unavailable");
        assert_eq!(run(&policy, false), "unavailable");
    }
}

#[test]
fn missing_required_source_is_unavailable() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(true, true, &[], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "unavailable");
    assert_eq!(result.missing_sources, vec![SOURCE.to_string()]);
    assert!(result.evidence_ids.is_empty());
    assert_eq!(strict_exit(&out.overall), 4);
}

#[test]
fn unknown_peer_is_inconclusive() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-2", "future-peer")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(result.reason.contains("future-peer"));
    assert_eq!(strict_exit(&out.overall), 4);
}

#[test]
fn missing_selected_field_is_inconclusive() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut thin = fact("ev-3", "host-device");
    thin.capability = None;
    let input = input_bundle(true, true, &[SOURCE], vec![thin], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

#[test]
fn deferred_selector_field_is_inconclusive() {
    let text = CLOSED_POLICY.replace(
        r#""semantics": "request""#,
        r#""semantics": "request", "kind": "some-kind""#,
    );
    let policy = parse_policy_text(&text).expect("deferred field parses");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(result.reason.contains("kind"));
}

#[test]
fn unsealed_or_unsettled_capture_never_conforms() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(false, true, &[SOURCE], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

#[test]
fn unsealed_or_unsettled_capture_keeps_proved_violation() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(
        false,
        false,
        &[SOURCE],
        vec![fact("ev-9", "host-hypervisor")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
}

#[test]
fn scope_attestation_refuses_incoherence() {
    let good = || {
        VerifiedScope::attest(
            SCOPE.to_string(),
            CAPTURE.to_string(),
            &seal_report(true),
            "complete_for_scope",
            Some(0),
            true,
            "ordinary-linux".to_string(),
            vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
            vec![evidence(SOURCE, true)],
        )
    };
    assert!(good().is_ok());
    // Unknown terminal status refuses: settlement derives from a
    // frozen gate outcome, never a free string.
    assert!(
        VerifiedScope::attest(
            SCOPE.to_string(),
            CAPTURE.to_string(),
            &seal_report(true),
            "wall_clock",
            Some(0),
            true,
            "ordinary-linux".to_string(),
            vec![],
            vec![],
        )
        .is_err()
    );
    // Unknown sources refuse: usability resolves against the
    // catalog, never an invented name.
    assert!(
        VerifiedScope::attest(
            SCOPE.to_string(),
            CAPTURE.to_string(),
            &seal_report(true),
            "complete_for_scope",
            Some(0),
            true,
            "ordinary-linux".to_string(),
            vec![],
            vec![evidence("unknown-source", true)],
        )
        .is_err()
    );
    // One source attested both usable and unusable refuses.
    let dupe = VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
        vec![evidence(SOURCE, true), evidence(SOURCE, false)],
    );
    assert!(dupe.is_err());
    // Trust bits derive from artifacts: an unverified seal and a
    // partial terminal attest with weaker bits instead of
    // refusing, and the evaluator keeps them from proving
    // absence.
    let weak = VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(false),
        "partial",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
        vec![evidence(SOURCE, true)],
    )
    .expect("weaker scopes attest");
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let out = evaluate(
        &policy,
        &EvalInput {
            scope: weak,
            facts: vec![],
            objects: vec![],
        },
    )
    .expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

#[test]
fn not_applicable_terminal_attests_unsettled() {
    // A not-applicable terminal is coherent (no terminal
    // reading exists for this capture) but never settled:
    // absence stays unproved.
    let scope = VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "not_applicable",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
        vec![evidence(SOURCE, true)],
    )
    .expect("not-applicable attests");
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let out = evaluate(
        &policy,
        &EvalInput {
            scope,
            facts: vec![],
            objects: vec![],
        },
    )
    .expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unsealed or unsettled"),
        "{}",
        result.reason
    );
}

#[test]
fn scope_mismatch_refuses() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    input.scope = VerifiedScope::attest(
        "other-scope".to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
        vec![evidence(SOURCE, true)],
    )
    .expect("variant scope attests");
    let err = evaluate(&policy, &input).expect_err("scope must match");
    assert!(err.to_string().contains("other-scope"));
}

#[test]
fn cross_capture_records_are_refused() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut foreign = fact("ev-x", "host-hypervisor");
    foreign.capture_id = "cap-2".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![foreign], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.refused_cross_capture, 1);
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn equal_tokens_across_captures_never_merge() {
    let text = CLOSED_POLICY
        .replace("\"obligation\": null", "\"obligation\": {\"status\": \"released\"}")
        .replace(
            r#"{"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            r#"{"source_id": "dma-virtio-paths"}"#,
        );
    let text = text.replace(
        r#""exceptions": [
    {"exception_id": "admitted-device-path", "rule_id": "no-unexpected-queue", "field": "peer_class", "values": ["host-device"], "reason": "admitted device path"}
  ]"#,
        r#""exceptions": []"#,
    );
    let policy = parse_policy_text(&text).expect("boundary policy parses");
    let mut live_elsewhere = object("tok-1", "live");
    live_elsewhere.capture_id = "cap-2".to_string();
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "released"), live_elsewhere],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.refused_cross_capture, 1);
    assert_eq!(only(&out.results).result, "conforms");
}

const LIMIT_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "limit-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"dma-virtio-paths": "synthetic-offline", "sharing-census": "synthetic-offline"}},
  "required_sources": ["dma-virtio-paths"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "at-most-two-queues",
      "selector": {"source_id": "dma-virtio-paths", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "2"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;

#[test]
fn limit_within_max_conforms() {
    let policy = parse_policy_text(LIMIT_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device"), fact("ev-2", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
    assert_eq!(strict_exit(&out.overall), 0);
}

#[test]
fn limit_breach_violates() {
    let policy = parse_policy_text(LIMIT_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![
            fact("ev-1", "host-device"),
            fact("ev-2", "host-device"),
            fact("ev-3", "host-device"),
        ],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.evidence_ids.len(), 3);
    assert_eq!(strict_exit(&out.overall), 5);
}

#[test]
fn limit_breach_with_unknowns_still_violates() {
    let policy = parse_policy_text(LIMIT_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![
            fact("ev-1", "host-device"),
            fact("ev-2", "host-device"),
            fact("ev-3", "host-device"),
            fact("ev-4", "future-peer"),
        ],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert!(result.reason.contains("unknown"));
}

#[test]
fn limit_with_unknowns_below_max_is_inconclusive() {
    let policy = parse_policy_text(LIMIT_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device"), fact("ev-4", "future-peer")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

const BOUNDARY_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "boundary-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"dma-virtio-paths": "synthetic-offline", "sharing-census": "synthetic-offline"}},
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
fn released_objects_conform() {
    let policy = parse_policy_text(BOUNDARY_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "released")],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn live_objects_violate_boundary() {
    let policy = parse_policy_text(BOUNDARY_POLICY).expect("parse");
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![object("tok-1", "live")]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.evidence_ids, vec!["obj-tok-1-1".to_string()]);
}

#[test]
fn censored_capture_is_not_teardown() {
    let policy = parse_policy_text(BOUNDARY_POLICY).expect("parse");
    let input = input_bundle(
        true,
        false,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "released"), object("tok-2", "live")],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(result.reason.contains("unsealed or unsettled"));
    assert_eq!(out.overall, "inconclusive");
    assert_eq!(strict_exit(&out.overall), 4);
}

#[test]
fn exceeded_duration_proves_in_censored_capture() {
    let text = BOUNDARY_POLICY.replace(
        r#""obligation": {"status": "released"}"#,
        r#""obligation": {"status": "released", "within": "5000", "clock": "guest_monotonic_active"}"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let mut slow = object("tok-1", "released");
    slow.elapsed = Some(6000);
    slow.elapsed_clock = Some("guest_monotonic_active".to_string());
    let input = input_bundle(false, true, &[SOURCE], vec![], vec![slow]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert!(
        result.reason.contains(
            "tok-1 reached released after 6000 in guest_monotonic_active, exceeding limit 5000"
        ),
        "duration reason names token, status, measured duration, clock and limit: {}",
        result.reason
    );
    assert_eq!(strict_exit(&out.overall), 5);
}

#[test]
fn unknown_lifecycle_status_is_inconclusive() {
    let policy = parse_policy_text(BOUNDARY_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "unknown")],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

#[test]
fn duration_rule_needs_its_declared_clock() {
    let text = BOUNDARY_POLICY.replace(
        r#""obligation": {"status": "released"}"#,
        r#""obligation": {"status": "released", "within": "5000", "clock": "guest_monotonic_active"}"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let mut quick = object("tok-1", "released");
    quick.elapsed = Some(100);
    quick.elapsed_clock = Some("guest_monotonic_active".to_string());
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![quick]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
    let mut other_clock = object("tok-2", "released");
    other_clock.elapsed = Some(100);
    other_clock.elapsed_clock = Some("guest_boottime_elapsed".to_string());
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![other_clock]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(result.reason.contains("guest_boottime_elapsed"));
    let mut slow = object("tok-3", "released");
    slow.elapsed = Some(6000);
    slow.elapsed_clock = Some("guest_monotonic_active".to_string());
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![slow]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
}

const CONFIG_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "config-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"egress-controls": "synthetic-offline"}},
  "required_sources": ["egress-controls"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "no-unexpected-config",
      "selector": {"source_id": "egress-controls", "semantics": "state"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;

fn config_fact(evidence: &str) -> Fact {
    Fact {
        evidence_id: evidence.to_string(),
        capture_id: CAPTURE.to_string(),
        source_id: CONFIG_SOURCE.to_string(),
        capability: Some("exposure-context".to_string()),
        semantics: "state".to_string(),
        peer_class: "none-observed".to_string(),
        clock_domain: CLOCK.to_string(),
        kind: None,
        direction: None,
        caller_class: None,
    }
}

#[test]
fn unexpected_config_state_violates() {
    let policy = parse_policy_text(CONFIG_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[CONFIG_SOURCE],
        vec![config_fact("ev-cfg-1")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
}

#[test]
fn evaluation_is_stateless_across_runs() {
    let policy = parse_policy_text(CONFIG_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[CONFIG_SOURCE],
        vec![config_fact("ev-cfg-1")],
        vec![],
    );
    let first = evaluate(&policy, &input).expect("first");
    let second = evaluate(&policy, &input).expect("second");
    assert_eq!(first.results, second.results);
    let grown = input_bundle(
        true,
        true,
        &[CONFIG_SOURCE],
        vec![config_fact("ev-cfg-1"), config_fact("ev-cfg-2")],
        vec![],
    );
    let third = evaluate(&policy, &grown).expect("third");
    assert_eq!(only(&third.results).evidence_ids.len(), 2);
}

const PAIR_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "pair-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"dma-virtio-paths": "synthetic-offline", "sharing-census": "synthetic-offline"}},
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

#[test]
fn rule_order_does_not_change_results() {
    let mut policy = parse_policy_text(PAIR_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device")],
        vec![],
    );
    let before = evaluate(&policy, &input).expect("before");
    policy.rules.reverse();
    let after = evaluate(&policy, &input).expect("after");
    assert_eq!(before.results, after.results);
    let ids: Vec<&str> = before.results.iter().map(|r| r.rule_id.as_str()).collect();
    assert_eq!(ids, vec!["a-first", "b-second"]);
}

#[test]
fn overlapping_rules_intersect() {
    let policy = parse_policy_text(PAIR_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-hypervisor")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.results.len(), 2);
    assert_eq!(out.results[0].rule_id, "a-first");
    assert_eq!(out.results[0].result, "conforms");
    assert_eq!(out.results[1].rule_id, "b-second");
    assert_eq!(out.results[1].result, "violates");
    assert_eq!(out.overall, "violates");
}

#[test]
fn exception_covers_only_its_named_rule() {
    let policy = parse_policy_text(PAIR_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.results[0].result, "deviates_known");
    assert_eq!(out.results[1].result, "violates");
    assert_eq!(out.overall, "violates");
    assert_eq!(strict_exit(&out.overall), 5);
}

#[test]
fn unmatched_activity_is_shown_separately() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut stray = fact("ev-stray", "host-device");
    stray.source_id = "sharing-census".to_string();
    stray.semantics = "inventory".to_string();
    let input = input_bundle(true, true, &[SOURCE, "sharing-census"], vec![stray], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
    assert_eq!(out.unselected_evidence, vec!["ev-stray".to_string()]);
}

#[test]
fn platform_mismatch_refuses_and_profile_mismatch_blocks_its_rules() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    input.scope = other_cell_scope("other-cell", "synthetic-offline");
    let err = evaluate(&policy, &input).expect_err("platform must match");
    assert!(err.message.contains("platform mismatch"), "{}", err.message);
    // Only the rule over the mismatched source is blocked, on a
    // quiet capture and beside an observed request.
    let mut policy = policy;
    policy.required_sources = vec!["sharing-census".to_string()];
    let mut census = policy.rules[0].clone();
    census.rule_id = "census-quiet".to_string();
    census.selector = vec![("source_id".to_string(), "sharing-census".to_string())];
    policy.rules.push(census);
    let scope = mixed_profile_scope(&[
        (SOURCE, Some("other-profile")),
        ("sharing-census", Some("synthetic-offline")),
    ]);
    for facts in [vec![], vec![fact("ev-9", "host-hypervisor")]] {
        let input = EvalInput {
            scope: scope.clone(),
            facts,
            objects: vec![],
        };
        let out = evaluate(&policy, &input).expect("evaluate");
        let outcomes: Vec<(&str, &str)> = out
            .results
            .iter()
            .map(|result| (result.rule_id.as_str(), result.result.as_str()))
            .collect();
        assert_eq!(
            outcomes,
            [
                ("census-quiet", "conforms"),
                ("no-unexpected-queue", "inconclusive")
            ]
        );
        assert!(
            out.results[1]
                .reason
                .contains("binding blocked for 'dma-virtio-paths' (profile mismatch)"),
            "{}",
            out.results[1].reason
        );
        assert_eq!(strict_exit(&out.overall), 4);
    }
}

#[test]
fn clock_mismatch_is_inconclusive_without_a_violation() {
    // Scopes always run on the capture-window frame; a policy
    // reasoning on another clock cannot settle its temporal
    // claims, so absence stays inconclusive.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.clock = "external_trusted_interval".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("lacks the policy clock"),
        "{}",
        result.reason
    );
}

#[test]
fn proved_violation_survives_a_clock_mismatch() {
    // Presence is frame-free: an observed unexpected operation
    // violates even when the policy reasons on another clock.
    // Only absence claims need frame agreement.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.clock = "external_trusted_interval".to_string();
    let mut present = fact("ev-9", "device");
    present.capability = Some("dma-paths".to_string());
    let input = input_bundle(true, true, &[SOURCE], vec![present], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
    // Same for lifecycle obligations: a missed status is a
    // proved presence, not a temporal claim.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.clock = "external_trusted_interval".to_string();
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![object("tok-1", "live")]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
}

#[test]
fn present_but_unusable_source_is_missing() {
    // Availability without usable evidence is absence: the
    // quality gate's verdict, not a name on a list, decides.
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = EvalInput {
        scope: scope_bundle(true, true, &[(SOURCE, false)]),
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "unavailable");
    assert_eq!(result.missing_sources, vec![SOURCE.to_string()]);
}

#[test]
fn control_characters_refuse_before_reasons_render() {
    // Reasons echo policy and record labels verbatim, and the
    // model bounds reasons to control-free text: controls
    // refuse at parse and at the evaluation boundary.
    let policy_text =
        CLOSED_POLICY.replace(r#""semantics": "request""#, "\"semantics\": \"a\\nb\"");
    assert_eq!(refuse_code(&policy_text), "control-in-label");
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut peer = fact("ev-1", "host-device");
    peer.peer_class = "x\ny".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![peer], vec![]);
    assert!(evaluate(&policy, &input).is_err());
    assert!(
        VerifiedScope::attest(
            SCOPE.to_string(),
            CAPTURE.to_string(),
            &seal_report(true),
            "bad\nterminal",
            Some(0),
            true,
            "ordinary-linux".to_string(),
            vec![],
            vec![],
        )
        .is_err()
    );
    let mut obj = object("tok-1", "released");
    obj.origin_source = "dma\tvirtio".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![obj]);
    assert!(evaluate(&policy, &input).is_err());
}

#[test]
fn malformed_record_handles_refuse_at_the_boundary() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut bad_fact = fact("ev-1", "host-device");
    bad_fact.evidence_id = "not opaque!".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![bad_fact], vec![]);
    assert!(evaluate(&policy, &input).is_err());
    let mut bad_token = object("tok-1", "released");
    bad_token.object_token = "not opaque!".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![bad_token]);
    assert!(evaluate(&policy, &input).is_err());
}

#[test]
fn flooded_reasons_stay_within_model_bounds() {
    // 1024 maximum-shape evidence ids: every reason must still
    // pass model validation, with list overflow folded away.
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let facts: Vec<Fact> = (0..1024)
        .map(|n| {
            fact(
                &format!("ev-{:04}-{}", n, "x".repeat(118)),
                "host-hypervisor",
            )
        })
        .collect();
    let input = input_bundle(true, true, &[SOURCE], facts, vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    for result in &out.results {
        result.validate().expect("model-valid output");
        assert!(result.reason.contains("next:"));
    }
    assert!(out.results[0].reason.contains("more)"));
}

#[test]
fn multibyte_labels_stay_within_byte_budget() {
    // The model reason bound counts bytes; labels may carry
    // multibyte text, so the render budget must too.
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let facts: Vec<Fact> = (0..64)
        .map(|n| {
            let mut f = fact(&format!("ev-{n:04}"), "host-device");
            f.peer_class = "é".repeat(200);
            f
        })
        .collect();
    let input = input_bundle(true, true, &[SOURCE], facts, vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    for result in &out.results {
        result.validate().expect("model-valid output");
        assert!(result.reason.len() <= 1024);
    }
}

#[test]
fn evaluator_output_validates_through_model() {
    // The evaluator constructs the model PolicyResult, so its
    // output must pass model validation — including the
    // `rule:exception` applied-exception references.
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device")],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    for result in &out.results {
        result.validate().expect("model-valid output");
    }
    assert_eq!(
        out.results[0].exceptions_applied,
        vec!["no-unexpected-queue:admitted-device-path".to_string()]
    );
}

#[test]
fn worked_examples_parse() {
    let dir = PathBuf::from("examples/policies");
    let names = sorted_names(&dir, ".json");
    assert_eq!(
        names,
        vec![
            "closed-scope.json".to_string(),
            "config-deviation.json".to_string(),
            "dma-queue-demo.json".to_string(),
            "lifecycle-boundary.json".to_string(),
        ]
    );
    for name in names {
        let policy = read_policy_file(&dir.join(&name)).unwrap_or_else(|_| panic!("{name} parses"));
        assert!(
            policy.prerequisites.is_some(),
            "{name} must state prerequisites"
        );
        assert!(
            !policy.expected_findings.is_empty(),
            "{name} must state expected findings"
        );
    }
}

fn obj<'a>(value: &'a Json, what: &str) -> &'a Vec<(String, Json)> {
    match value {
        Json::Obj(pairs) => pairs,
        _ => panic!("{what} must be an object"),
    }
}

fn field<'a>(pairs: &'a [(String, Json)], key: &str, what: &str) -> &'a Json {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v)
        .unwrap_or_else(|| panic!("{what} lacks {key}"))
}

fn text<'a>(value: &'a Json, what: &str) -> &'a str {
    match value {
        Json::Str(s) => s,
        _ => panic!("{what} must be a string"),
    }
}

fn opt_text(value: &Json) -> Option<String> {
    match value {
        Json::Null => None,
        Json::Str(s) => Some(s.clone()),
        _ => panic!("optional text must be string or null"),
    }
}

fn opt_field(pairs: &[(String, Json)], key: &str) -> Option<String> {
    pairs
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, v)| opt_text(v))
}

fn flag(value: &Json, what: &str) -> bool {
    match value {
        Json::Bool(b) => *b,
        _ => panic!("{what} must be a boolean"),
    }
}

fn loss(value: &Json, what: &str) -> Option<u64> {
    match value {
        Json::Null => None,
        Json::Num(raw) => Some(
            raw.parse::<u64>()
                .unwrap_or_else(|_| panic!("{what} must be a u64")),
        ),
        _ => panic!("{what} must be a count or null"),
    }
}

fn items<'a>(value: &'a Json, what: &str) -> &'a [Json] {
    match value {
        Json::Arr(list) => list,
        _ => panic!("{what} must be an array"),
    }
}

fn refuse_code(text: &str) -> String {
    parse_policy_text(text)
        .expect_err("must refuse")
        .code
        .to_string()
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

fn eval_input_from(path: &Path) -> EvalInput {
    let raw = fs::read_to_string(path).expect("input readable");
    let root = parse_json(&raw).expect("input parses");
    let top = obj(&root, "input");
    let what = path.display().to_string();
    let facts = items(field(top, "facts", &what), "facts")
        .iter()
        .map(|entry| {
            let f = obj(entry, "fact");
            Fact {
                evidence_id: text(field(f, "evidence_id", &what), "evidence_id").to_string(),
                capture_id: text(field(f, "capture_id", &what), "capture_id").to_string(),
                source_id: text(field(f, "source_id", &what), "source_id").to_string(),
                capability: opt_field(f, "capability"),
                semantics: text(field(f, "semantics", &what), "semantics").to_string(),
                peer_class: text(field(f, "peer_class", &what), "peer_class").to_string(),
                clock_domain: text(field(f, "clock_domain", &what), "clock_domain").to_string(),
                kind: opt_field(f, "kind"),
                direction: opt_field(f, "direction"),
                caller_class: opt_field(f, "caller_class"),
            }
        })
        .collect();
    let objects = items(field(top, "objects", &what), "objects")
        .iter()
        .map(|entry| {
            let o = obj(entry, "object");
            Object {
                object_token: text(field(o, "object_token", &what), "token").to_string(),
                generation: parse_decimal_u64(text(field(o, "generation", &what), "generation"))
                    .expect("canonical generation"),
                capture_id: text(field(o, "capture_id", &what), "capture_id").to_string(),
                object_class: text(field(o, "object_class", &what), "class").to_string(),
                origin_source: text(field(o, "origin_source", &what), "origin").to_string(),
                lifecycle_status: text(field(o, "lifecycle_status", &what), "status").to_string(),
                elapsed: o
                    .iter()
                    .find(|(k, _)| k == "elapsed")
                    .map(|(_, v)| parse_decimal_u64(text(v, "elapsed")).expect("elapsed")),
                elapsed_clock: opt_field(o, "elapsed_clock"),
                uncertain: flag(field(o, "uncertain", &what), "uncertain"),
            }
        })
        .collect();
    let profile_pin = text(field(top, "profile", &what), "profile").to_string();
    EvalInput {
        scope: VerifiedScope::attest(
            text(field(top, "scope_id", &what), "scope_id").to_string(),
            text(field(top, "capture_id", &what), "capture_id").to_string(),
            &seal_report(flag(field(top, "seal_verified", &what), "seal")),
            text(field(top, "terminal_status", &what), "terminal"),
            loss(field(top, "terminal_loss", &what), "terminal loss"),
            flag(field(top, "finalized", &what), "finalized"),
            text(field(top, "platform_cell", &what), "platform").to_string(),
            items(field(top, "sources", &what), "sources")
                .iter()
                .map(|entry| {
                    let e = obj(entry, "source");
                    (
                        text(field(e, "source", &what), "source").to_string(),
                        Some(profile_pin.clone()),
                    )
                })
                .collect(),
            items(field(top, "sources", &what), "sources")
                .iter()
                .map(|entry| {
                    let e = obj(entry, "source");
                    SourceEvidence {
                        source: text(field(e, "source", &what), "source").to_string(),
                        evidence: RequiredSourceEvidence {
                            present: flag(field(e, "present", &what), "present"),
                            status: text(field(e, "status", &what), "status").to_string(),
                            quality_usable: flag(
                                field(e, "quality_usable", &what),
                                "quality_usable",
                            ),
                            detail_complete: flag(
                                field(e, "detail_complete", &what),
                                "detail_complete",
                            ),
                        },
                    }
                })
                .collect(),
        )
        .unwrap_or_else(|_| panic!("{what} attests a coherent scope")),
        facts,
        objects,
    }
}

fn strings(value: &Json, what: &str) -> Vec<String> {
    items(value, what)
        .iter()
        .map(|s| text(s, what).to_string())
        .collect()
}

fn golden_from(path: &Path) -> (String, String, Vec<PolicyResult>, i32) {
    let raw = fs::read_to_string(path).expect("golden readable");
    let root = parse_json(&raw).expect("golden parses");
    let top = obj(&root, "golden");
    let what = path.display().to_string();
    let results = items(field(top, "results", &what), "results")
        .iter()
        .map(|entry| {
            let r = obj(entry, "result");
            PolicyResult {
                rule_id: text(field(r, "rule_id", &what), "rule_id").to_string(),
                scope_id: text(field(r, "scope_id", &what), "scope_id").to_string(),
                result: text(field(r, "result", &what), "result").to_string(),
                evidence_ids: strings(field(r, "evidence_ids", &what), "evidence"),
                missing_sources: strings(field(r, "missing_sources", &what), "missing"),
                detail_gaps: strings(field(r, "detail_gaps", &what), "gaps"),
                exceptions_applied: strings(field(r, "exceptions_applied", &what), "applied"),
                clock_domain: text(field(r, "clock_domain", &what), "clock").to_string(),
                reason: text(field(r, "reason", &what), "reason").to_string(),
            }
        })
        .collect();
    let exit = match field(top, "strict_exit", &what) {
        Json::Num(raw) => raw.parse::<i32>().expect("exit parses"),
        _ => panic!("strict_exit must be a number"),
    };
    (
        text(field(top, "policy", &what), "policy").to_string(),
        text(field(top, "input", &what), "input").to_string(),
        results,
        exit,
    )
}

#[test]
fn golden_evaluations_match() {
    let dir = fixture_dir();
    let names = sorted_names(&dir, ".expected.json");
    assert!(names.len() >= 5, "goldens must cover all five outcomes");
    for name in names {
        let (policy_name, input_name, want_results, want_exit) = golden_from(&dir.join(&name));
        let policy = read_policy_file(&dir.join(&policy_name))
            .unwrap_or_else(|_| panic!("{name} policy parses"));
        let input = eval_input_from(&dir.join(&input_name));
        let out = evaluate(&policy, &input).unwrap_or_else(|_| panic!("{name} evaluates"));
        assert_eq!(out.results, want_results, "{name} results");
        assert_eq!(strict_exit(&out.overall), want_exit, "{name} exit");
        for result in &out.results {
            result
                .validate()
                .unwrap_or_else(|_| panic!("{name} model-valid output"));
        }
        for result in &out.results {
            assert!(
                result.reason.contains("next:"),
                "{name} {} lacks a next step",
                result.rule_id
            );
        }
    }
}

const SEALED_SNAPSHOT: &str =
    include_str!("../../tests/exposure/fixtures/contracts/sealed_snapshot.json");
const UNSEALED_SNAPSHOT: &str =
    include_str!("../../tests/exposure/fixtures/contracts/unsealed_snapshot.json");

fn capability_policy(selector: &str, required: &str) -> String {
    CLOSED_POLICY
        .replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            selector,
        )
        .replace(r#""required_sources": ["dma-virtio-paths"]"#, required)
        .replace(
            r#""source_profiles": {"#,
            r#""source_profiles": {"vmbus-channels": "synthetic-offline", "#,
        )
}

#[test]
fn empty_required_scope_refuses() {
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources.clear();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("empty scope refuses");
    assert!(err.message.contains("empty"), "{}", err.message);
}

#[test]
fn capability_selector_resolves_to_owning_sources() {
    // The rule names only the capability: with its owning source
    // usable and zero facts, proved absence conforms.
    let text = capability_policy(
        r#""selector": {"capability": "dma-paths", "semantics": "request"}"#,
        r#""required_sources": ["dma-virtio-paths"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
    // The same rule over a scope that cannot observe the
    // capability stays unresolved, never a vacuous pass.
    let other = capability_policy(
        r#""selector": {"capability": "dma-paths", "semantics": "request"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let policy = parse_policy_text(&other).expect("parse");
    let input = EvalInput {
        scope: all_rows_scope(&[("sharing-census", true)]),
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unresolved rule source dimension"),
        "{}",
        result.reason
    );
}

#[test]
fn duplicate_handles_refuse_within_one_capture() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let first = fact("ev-1", "host-device");
    let mut second = fact("ev-1", "host-device");
    let input = input_bundle(true, true, &[SOURCE], vec![first, second.clone()], vec![]);
    let err = evaluate(&policy, &input).expect_err("duplicate evidence refuses");
    assert!(err.message.contains("repeats"), "{}", err.message);
    // Equal handles from different captures stay legitimate: the
    // cross-capture filter keeps only this scope's records.
    second.capture_id = "cap-2".to_string();
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![fact("ev-1", "host-device"), second],
        vec![],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(out.refused_cross_capture, 1);
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "released"), object("tok-1", "released")],
    );
    let err = evaluate(&policy, &input).expect_err("duplicate objects refuse");
    assert!(err.message.contains("repeats"), "{}", err.message);
}

#[test]
fn object_tokens_validate_per_part() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut empty = object("tok-1", "released");
    empty.object_token.clear();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![empty]);
    let err = evaluate(&policy, &input).expect_err("empty token refuses");
    assert!(err.message.contains("token"), "{}", err.message);
    // A model-valid long token passes the guard: a rule that
    // never selects the object evaluates cleanly.
    let mut long = object("tok-1", "released");
    long.object_token = "t".repeat(128);
    long.object_class = "buffer".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![long]);
    let out = evaluate(&policy, &input).expect("long token guards clean");
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn code_built_policy_faces_the_reader_gate() {
    // Structural shapes refuse with the reader's codes, whether
    // built by the reader or by hand.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0]
        .selector
        .push(("capability".to_string(), "dma-paths".to_string()));
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("misplaced refuses");
    assert!(
        err.message.contains("selector-misplaced"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("misplaced refuses");
    assert!(
        err.message.contains("selector-misplaced"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].field = "kind".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("deferred refuses");
    assert!(err.message.contains("deferred-field"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "unknown".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("non-target refuses");
    assert!(err.message.contains("unknown-status"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let dupe = policy.rules[0].clone();
    policy.rules.push(dupe);
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("duplicate refuses");
    assert!(err.message.contains("duplicate-rule"), "{}", err.message);
    // Empty and self-contradicting selectors refuse like the
    // reader's shape checks.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector.clear();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("empty refuses");
    assert!(err.message.contains("empty-selector"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector = vec![
        ("semantics".to_string(), "request".to_string()),
        ("semantics".to_string(), "result".to_string()),
    ];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("repeated field refuses");
    assert!(err.message.contains("duplicate-key"), "{}", err.message);
    // Dangling, misplaced, duplicated, and over-count
    // exceptions refuse with the reader's codes.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].rule_id = "no-such-rule".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("dangling refuses");
    assert!(
        err.message.contains("dangling-exception"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("obligation target refuses");
    assert!(
        err.message.contains("obligation-exception"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let dupe = policy.exceptions[0].clone();
    policy.exceptions.push(dupe);
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("duplicate refuses");
    assert!(
        err.message.contains("duplicate-exception"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    for index in 0..64 {
        let mut extra = policy.exceptions[0].clone();
        extra.exception_id = format!("extra-{index}");
        policy.exceptions.push(extra);
    }
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("over-count refuses");
    assert!(
        err.message.contains("too-many-exceptions"),
        "{}",
        err.message
    );
    // Empty and over-long value lists refuse with the reader's
    // codes: the match-by-exception loop scans at most 64
    // values, so code-built policies cannot smuggle an
    // unbounded scan past the gate.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].values.clear();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("empty values refuse");
    assert!(err.message.contains("empty-values"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].values = (0..65).map(|n| format!("label-{n}")).collect();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("over-long values refuse");
    assert!(err.message.contains("too-many-values"), "{}", err.message);
    // Grants, windows, duration pairing, and required-source
    // shape refuse with the reader's codes: the evaluator
    // never reads permitted or window, so unknown values
    // would fail open silently without the gate.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].permitted = "anything-goes".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("unsupported grant refuses");
    assert!(err.message.contains("unknown-permitted"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].limit_window = "per-hour".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("foreign window refuses");
    assert!(err.message.contains("unknown-window"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: Some(10),
        clock: None,
    });
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("unpaired duration refuses");
    assert!(
        err.message.contains("within-needs-clock"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: Some("guest_monotonic_active".to_string()),
    });
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("lonely clock refuses");
    assert!(
        err.message.contains("clock-without-duration"),
        "{}",
        err.message
    );
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec!["unknown-source".to_string()];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("unknown required refuses");
    assert!(err.message.contains("unknown-source"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec![SOURCE.to_string(), SOURCE.to_string()];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("duplicate required refuses");
    assert!(err.message.contains("duplicate-source"), "{}", err.message);
    // Scopes echo into evaluated output, so the gate owns
    // their shape; role bindings stay count-bounded. Both
    // refuse with the reader's codes on either path.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = "s".repeat(65);
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("long scope refuses");
    assert!(err.message.contains("bad-id"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = String::new();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("empty scope refuses");
    assert!(err.message.contains("empty-scope"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = "-leading-dash".to_string();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("shapeless scope refuses");
    assert!(err.message.contains("bad-id-shape"), "{}", err.message);
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.role_bindings = (0..1025)
        .map(|n| (format!("r{n}"), "x".to_string()))
        .collect();
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("crowded bindings refuse");
    assert!(err.message.contains("too-many-bindings"), "{}", err.message);
    // Obligation clocks face the frozen vocabulary: a code-built
    // clock no reader would admit cannot manufacture a duration
    // violation.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: Some(10),
        clock: Some("bogus-clock".to_string()),
    });
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let err = evaluate(&policy, &input).expect_err("bad clock refuses");
    assert!(err.message.contains("unknown-clock"), "{}", err.message);
}

#[test]
fn code_built_join_keys_face_the_gate_in_document_order() {
    use crate::model::policy::validate_policy;
    // Sources catalog before rules counts and binding counts.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec!["no-such-source".to_string()];
    policy.rules.clear();
    let err = validate_policy(&policy).expect_err("unknown source first");
    assert_eq!(err.code, "unknown-source");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec!["no-such-source".to_string()];
    policy.role_bindings = (0..1025)
        .map(|n| (format!("r{n}"), "x".to_string()))
        .collect();
    let err = validate_policy(&policy).expect_err("unknown source first");
    assert_eq!(err.code, "unknown-source");
    // Source entry shapes refuse with the reader's code.
    for (entry, label) in [("".to_string(), "empty"), ("s".repeat(65), "long")] {
        let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
        policy.required_sources = vec![entry];
        let err = validate_policy(&policy).expect_err(label);
        assert_eq!(err.code, "bad-id", "{label}");
    }
    // Join-key vocabularies refuse with the reader's codes.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.clock = "bogus-clock".to_string();
    let err = validate_policy(&policy).expect_err("bad clock refuses");
    assert_eq!(err.code, "unknown-clock");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.platform = "bogus-platform".to_string();
    let err = validate_policy(&policy).expect_err("bad platform refuses");
    assert_eq!(err.code, "unknown-platform");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.platform = String::new();
    let err = validate_policy(&policy).expect_err("empty platform refuses");
    assert_eq!(err.code, "bad-id");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    bind(&mut policy, SOURCE, "has space");
    let err = validate_policy(&policy).expect_err("shapeless profile refuses");
    assert_eq!(err.code, "bad-id-shape");
    // Echoed rule and exception identities refuse with the
    // reader's codes instead of failing at the backstop.
    for (id, code, label) in [
        ("has space".to_string(), "bad-id", "spaced rule"),
        ("-leading-dash".to_string(), "bad-id-shape", "dashed rule"),
        ("r".repeat(200), "bad-id", "long rule"),
    ] {
        let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
        policy.rules[0].rule_id = id;
        let err = validate_policy(&policy).expect_err(label);
        assert_eq!(err.code, code, "{label}");
    }
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].exception_id = "has space".to_string();
    let err = validate_policy(&policy).expect_err("spaced exception refuses");
    assert_eq!(err.code, "bad-id");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].rule_id = "has space".to_string();
    let err = validate_policy(&policy).expect_err("spaced exception rule refuses");
    assert_eq!(err.code, "bad-id");
    // Matched labels face the gate like files: empty, long,
    // and control-carrying values refuse with the reader's
    // codes on either path.
    for (value, code, label) in [
        ("".to_string(), "bad-id", "empty selector label"),
        ("s".repeat(65), "bad-id", "long selector label"),
        ("café".to_string(), "bad-id", "non-ascii selector label"),
        ("a\x01b".to_string(), "control-in-label", "control selector"),
    ] {
        let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
        policy.rules[0].selector = vec![("semantics".to_string(), value)];
        let err = validate_policy(&policy).expect_err(label);
        assert_eq!(err.code, code, "{label}");
    }
    for (value, code, label) in [
        ("".to_string(), "bad-id", "empty exception label"),
        ("x".repeat(65), "bad-id", "long exception label"),
        ("café".to_string(), "bad-id", "non-ascii exception label"),
        (
            "a\x01b".to_string(),
            "control-in-label",
            "control exception",
        ),
    ] {
        let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
        policy.exceptions[0].values = vec![value];
        let err = validate_policy(&policy).expect_err(label);
        assert_eq!(err.code, code, "{label}");
    }
    // Colons refuse with the paired-identity code, like files.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].rule_id = "a:b".to_string();
    let err = validate_policy(&policy).expect_err("rule colon refuses");
    assert_eq!(err.code, "colon-in-id");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.exceptions[0].exception_id = "x:y".to_string();
    let err = validate_policy(&policy).expect_err("exception colon refuses");
    assert_eq!(err.code, "colon-in-id");
}

#[test]
fn compound_gate_defects_follow_document_order_on_both_paths() {
    use crate::model::policy::validate_policy;
    // One gate judges both paths, so compound defects report
    // the document-first code whether built by hand or read
    // from a file (the file legs live in the integration
    // twin of this test).
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = String::new();
    policy.platform = "bogus-platform".to_string();
    let err = validate_policy(&policy).expect_err("scope first");
    assert_eq!(err.code, "empty-scope");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = String::new();
    policy.clock = "bogus-clock".to_string();
    let err = validate_policy(&policy).expect_err("scope first");
    assert_eq!(err.code, "empty-scope");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec!["no-such-source".to_string()];
    policy.clock = "bogus-clock".to_string();
    let err = validate_policy(&policy).expect_err("sources first");
    assert_eq!(err.code, "unknown-source");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec!["no-such-source".to_string(), String::new()];
    let err = validate_policy(&policy).expect_err("array order");
    assert_eq!(err.code, "unknown-source");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec!["no-such-source".to_string()];
    policy.rules[0].rule_id = "has space".to_string();
    let err = validate_policy(&policy).expect_err("sources first");
    assert_eq!(err.code, "unknown-source");
    // Label defects compound in document order too: an empty
    // scope precedes a bad label, and join keys precede rule
    // contents.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = String::new();
    policy.rules[0].selector = vec![("semantics".to_string(), String::new())];
    let err = validate_policy(&policy).expect_err("scope first");
    assert_eq!(err.code, "empty-scope");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.platform = "bogus-platform".to_string();
    policy.exceptions[0].values = vec!["a\x01b".to_string()];
    let err = validate_policy(&policy).expect_err("platform first");
    assert_eq!(err.code, "unknown-platform");
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.subject_scope = String::new();
    bind(&mut policy, SOURCE, "has space");
    let err = validate_policy(&policy).expect_err("scope first");
    assert_eq!(err.code, "empty-scope");
}

#[test]
fn capability_needs_every_owning_source_but_keeps_violations() {
    // host-interfaces spans four sources; one usable source cannot
    // prove absence over the capability.
    let text = capability_policy(
        r#""selector": {"capability": "host-interfaces", "semantics": "request"}"#,
        r#""required_sources": ["vmbus-channels"]"#,
    );
    let mut policy = parse_policy_text(&text).expect("parse");
    bind_all(&mut policy);
    let input = EvalInput {
        scope: all_rows_scope(&[("vmbus-channels", true)]),
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unresolved rule source dimension"),
        "{}",
        result.reason
    );
    // A matched violation still reports: presence wins over the
    // unresolved remainder. (The peer avoids the policy's
    // host-device exception so the fact stays unexpected.)
    let mut present = fact("ev-9", "device");
    present.source_id = "vmbus-channels".to_string();
    present.capability = Some("host-interfaces".to_string());
    let input = EvalInput {
        scope: all_rows_scope(&[("vmbus-channels", true)]),
        facts: vec![present],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
    // Ordinary capabilities have no owning exposure source and
    // stay unresolved with zero facts.
    let text = capability_policy(
        r#""selector": {"capability": "attempt-trace", "semantics": "request"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &["sharing-census"], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

#[test]
fn explicit_source_narrows_capability_resolution() {
    // capability=host-interfaces plus source_id=vmbus-channels
    // selects the intersection: complete VMBus coverage settles
    // the rule without observing the sibling sources.
    let text = capability_policy(
        r#""selector": {"capability": "host-interfaces", "source_id": "vmbus-channels", "semantics": "request"}"#,
        r#""required_sources": ["vmbus-channels"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &["vmbus-channels"], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn mismatched_narrowing_stays_unresolved() {
    // capability=attempt-trace plus source_id=sharing-census
    // selects an empty intersection (no fact carries both), so
    // the rule stays unresolved instead of conforming
    // vacuously; ownership, not mere usability, settles it.
    let text = capability_policy(
        r#""selector": {"capability": "attempt-trace", "source_id": "sharing-census", "semantics": "inventory"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &["sharing-census"], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unresolved rule source dimension"),
        "{}",
        result.reason
    );
}

#[test]
fn evaluation_scales_with_matching_facts() {
    // The per-record exception loop runs per matched fact, so
    // the timing leg uses facts that actually match: 256
    // rules x 64 exceptions x 128 matched facts runs in
    // milliseconds even unoptimized; the 10 s ceiling below
    // carries wide margin for slow runners.
    let base = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut policy = base.clone();
    policy.rules = Vec::with_capacity(256);
    for n in 0..256 {
        let mut rule = base.rules[0].clone();
        rule.rule_id = format!("r{n:04}");
        policy.rules.push(rule);
    }
    policy.exceptions = Vec::with_capacity(256 * 64);
    for n in 0..256 {
        for k in 0..64 {
            let mut exc = base.exceptions[0].clone();
            exc.exception_id = format!("e{n:04}-{k:02}");
            exc.rule_id = format!("r{n:04}");
            policy.exceptions.push(exc);
        }
    }
    let facts: Vec<Fact> = (0..128)
        .map(|n| {
            let mut present = fact(&format!("ev-{n:04}"), "device");
            present.capability = Some("dma-paths".to_string());
            present
        })
        .collect();
    let input = input_bundle(true, true, &[SOURCE], facts, vec![]);
    let start = std::time::Instant::now();
    let out = evaluate(&policy, &input).expect("at-bound evaluation runs");
    let elapsed = start.elapsed();
    assert_eq!(out.results.len(), 256);
    // Every fact matches every rule past its 64 exceptions, so
    // each rule violates on all 128 hits: the loop under test
    // actually ran.
    for result in &out.results {
        assert_eq!(result.result, "violates");
        assert_eq!(result.evidence_ids.len(), 128);
    }
    assert!(
        elapsed < std::time::Duration::from_secs(10),
        "matched-facts evaluation took {elapsed:?}"
    );
}

#[test]
fn selector_key_order_never_decides_unknown_vs_no_hit() {
    // AND semantics are order-free: a fact missing one selected
    // field reads unknown under both key orders when the rest
    // matches, and a mismatching fact matches under neither,
    // even when the missing field moves across the mismatch.
    for selector in [
        r#""selector": {"capability": "dma-paths", "semantics": "request"}"#,
        r#""selector": {"semantics": "request", "capability": "dma-paths"}"#,
    ] {
        let text = capability_policy(selector, r#""required_sources": ["dma-virtio-paths"]"#);
        let policy = parse_policy_text(&text).expect("parse");
        let mut unstated = fact("ev-9", "device");
        unstated.capability = None;
        let input = EvalInput {
            scope: scope_bundle_detail(true, true, &[(SOURCE, true, true)]),
            facts: vec![unstated],
            objects: vec![],
        };
        let out = evaluate(&policy, &input).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, "inconclusive", "{selector}");
        assert!(
            result.reason.contains("missing capability"),
            "{}",
            result.reason
        );
    }
    for selector in [
        r#""selector": {"capability": "dma-paths", "semantics": "inventory"}"#,
        r#""selector": {"semantics": "inventory", "capability": "dma-paths"}"#,
    ] {
        let text = capability_policy(selector, r#""required_sources": ["dma-virtio-paths"]"#);
        let policy = parse_policy_text(&text).expect("parse");
        let mut unstated = fact("ev-9", "device");
        unstated.capability = None;
        let input = EvalInput {
            scope: scope_bundle_detail(true, true, &[(SOURCE, true, true)]),
            facts: vec![unstated],
            objects: vec![],
        };
        let out = evaluate(&policy, &input).expect("evaluate");
        assert_eq!(only(&out.results).result, "conforms", "{selector}");
    }
}

#[test]
fn inconclusive_gaps_survive_detail_truncation() {
    // Gaps render outside the truncated details list: even
    // when 35 diagnostic notes squeeze under `(+N more)`,
    // the required gap stays named in full.
    use super::inconclusive_reason;
    let details: Vec<String> = (0..35).map(|n| format!("aaa-note-{n:02}")).collect();
    let gaps = vec!["dma-virtio-paths".to_string()];
    let reason = inconclusive_reason("r1", details, &gaps, 0, "");
    assert!(reason.contains("more)"), "{reason}");
    assert!(
        reason.contains("complete detail missing for: [dma-virtio-paths]"),
        "{reason}"
    );
}

#[test]
fn unresolved_selector_keeps_known_required_gaps_visible() {
    // Pre-resolution returns still report the required gaps:
    // they are catalog-validated and selector independent,
    // so an unknown selector value never blanks them.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector = vec![
        ("source_id".to_string(), SOURCE.to_string()),
        ("peer_class".to_string(), "bogus-peer".to_string()),
    ];
    let scope = scope_bundle_detail(true, true, &[(SOURCE, true, false)]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec![SOURCE.to_string()]);
    assert!(
        result.reason.contains("complete detail missing for:"),
        "{}",
        result.reason
    );
    // Same on the unavailable leg: absence and known gaps
    // report together.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.required_sources = vec![SOURCE.to_string(), "sharing-census".to_string()];
    policy.rules[0].selector = vec![
        ("source_id".to_string(), SOURCE.to_string()),
        ("peer_class".to_string(), "bogus-peer".to_string()),
    ];
    let scope = scope_bundle_detail(
        true,
        true,
        &[(SOURCE, true, false), ("sharing-census", false, false)],
    );
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "unavailable");
    assert_eq!(result.missing_sources, vec!["sharing-census".to_string()]);
    assert_eq!(result.detail_gaps, vec![SOURCE.to_string()]);
}

#[test]
fn non_required_lossy_source_blocks_absence() {
    // Detail gaps cover every source the rule reasons over, not
    // just required ones: a usable-but-lossy non-required source
    // selected explicitly (or via capability) blocks absence,
    // while a matched violation still wins.
    let text = capability_policy(
        r#""selector": {"source_id": "dma-virtio-paths", "semantics": "request"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let scope = scope_bundle_detail(
        true,
        true,
        &[
            ("sharing-census", true, true),
            ("dma-virtio-paths", true, false),
        ],
    );
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("dma-virtio-paths"),
        "{}",
        result.reason
    );
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec!["dma-virtio-paths".to_string()]);
    let text = capability_policy(
        r#""selector": {"capability": "dma-paths", "semantics": "request"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let scope = scope_bundle_detail(
        true,
        true,
        &[
            ("sharing-census", true, true),
            ("dma-virtio-paths", true, false),
        ],
    );
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
    let mut present = fact("ev-9", "device");
    present.capability = Some("dma-paths".to_string());
    present.source_id = "dma-virtio-paths".to_string();
    present.semantics = "request".to_string();
    let scope = scope_bundle_detail(
        true,
        true,
        &[
            ("sharing-census", true, true),
            ("dma-virtio-paths", true, false),
        ],
    );
    let input = EvalInput {
        scope,
        facts: vec![present],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    // The proved violation keeps the remaining gap visible in
    // the field and the reason alike.
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec!["dma-virtio-paths".to_string()]);
    assert!(
        result
            .reason
            .contains("complete detail missing for: [dma-virtio-paths]"),
        "{}",
        result.reason
    );
}

#[test]
fn terminal_loss_blocks_settlement() {
    // Settlement needs known-zero terminal loss: reported or
    // unknown loss leaves absence unproved like an open
    // capture does.
    for (loss, label) in [(Some(1), "reported loss"), (None, "unknown loss")] {
        let scope = VerifiedScope::attest(
            SCOPE.to_string(),
            CAPTURE.to_string(),
            &seal_report(true),
            "complete_for_scope",
            loss,
            true,
            "ordinary-linux".to_string(),
            vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
            vec![evidence(SOURCE, true)],
        )
        .expect("lossy terminal attests");
        let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
        let out = evaluate(
            &policy,
            &EvalInput {
                scope,
                facts: vec![],
                objects: vec![],
            },
        )
        .expect("evaluate");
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
fn uncertain_objects_prove_no_verdict() {
    // A status the session itself doubts proves nothing either
    // way: an uncertain live queue stays inconclusive instead
    // of violating, like an unknown status does.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let mut queue = object("tok-1", "live");
    queue.uncertain = true;
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![queue]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("uncertain object state"),
        "{}",
        result.reason
    );
}

#[test]
fn sealed_uncertainty_projects_to_objects() {
    // Any recorded gap (identity, loss, missed events) marks
    // the projected object uncertain; a clean object stays
    // certain.
    let clean = ExposureObject::example();
    assert!(!Object::from_sealed(&clean, CAPTURE).uncertain);
    for gaps in [
        (true, false, false, false),
        (false, true, false, false),
        (false, false, true, false),
        (false, false, false, true),
    ] {
        let mut tainted = ExposureObject::example();
        tainted.uncertainty.alias_unknown = gaps.0;
        tainted.uncertainty.reuse_unknown = gaps.1;
        tainted.uncertainty.loss_unknown = gaps.2;
        tainted.uncertainty.events_missed = gaps.3;
        assert!(
            Object::from_sealed(&tainted, CAPTURE).uncertain,
            "gaps {gaps:?} mark uncertainty"
        );
    }
}

#[test]
fn unreportable_hits_count_toward_the_limit() {
    // A valid 128-byte token builds a 134-byte joined handle
    // the bounded output cannot carry: the hit still counts
    // toward the limit and discloses itself by count instead
    // of failing every result at the backstop.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let long = object(&format!("t{}", "o".repeat(127)), "live");
    assert_eq!(long.object_token.len(), 128);
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![long]);
    let out = evaluate(&policy, &input).expect("evaluate reports, never errors");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert!(result.evidence_ids.is_empty());
    assert!(
        result.reason.contains("1 objects miss"),
        "{}",
        result.reason
    );
    assert!(
        result
            .reason
            .contains("1 unreportable object hits need emission"),
        "{}",
        result.reason
    );
    assert!(
        !result.reason.contains("unknown"),
        "unreportable is proved, not unknown: {}",
        result.reason
    );
}

#[test]
fn reportable_sibling_still_violates_beside_unreportable() {
    // Sibling evidence still reports: one reportable live queue
    // violates while an unreportable live queue discloses
    // itself by count in the same reason instead of killing
    // the run.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![
            object("tok-1", "live"),
            object(&format!("t{}", "o".repeat(127)), "live"),
        ],
    );
    let out = evaluate(&policy, &input).expect("evaluate reports, never errors");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.evidence_ids, vec!["obj-tok-1-1".to_string()]);
    assert!(
        result.reason.contains("2 objects miss"),
        "{}",
        result.reason
    );
    assert!(
        result
            .reason
            .contains("1 unreportable object hits need emission"),
        "{}",
        result.reason
    );
}

#[test]
fn unreportable_hits_breach_nonzero_limits() {
    // Counting, not emission, decides the threshold: two
    // unreportable live queues breach max 1 with an empty
    // evidence list and an explicit count.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0].limit_max = 1;
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![
            object(&format!("t{}", "o".repeat(127)), "live"),
            object(&format!("u{}", "o".repeat(127)), "live"),
        ],
    );
    let out = evaluate(&policy, &input).expect("evaluate reports, never errors");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert!(result.evidence_ids.is_empty());
    assert!(
        result
            .reason
            .contains("2 unreportable object hits need emission"),
        "{}",
        result.reason
    );
}

#[test]
fn within_limit_wide_reference_still_conforms() {
    // Emission width is not evidence: one miss within max 1
    // conforms whether its reference fits the output or not,
    // with the width disclosed by count.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0].limit_max = 1;
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    for token in ["tok-1".to_string(), format!("t{}", "o".repeat(127))] {
        let input = input_bundle(true, true, &[SOURCE], vec![], vec![object(&token, "live")]);
        let out = evaluate(&policy, &input).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, "conforms", "token {token}");
        // The reason states the allowed miss, never that every
        // selected object reached the status.
        assert!(
            result
                .reason
                .contains("1 objects observed with 1 missing 'released' (1 of max 1 allowed)"),
            "token {token}: {}",
            result.reason
        );
    }
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object(&format!("t{}", "o".repeat(127)), "live")],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    assert!(
        only(&out.results)
            .reason
            .contains("1 unreportable object hits need emission"),
        "{}",
        only(&out.results).reason
    );
    // Zero misses keep the reached text.
    let input = input_bundle(
        true,
        true,
        &[SOURCE],
        vec![],
        vec![object("tok-1", "released")],
    );
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "conforms");
    assert!(
        result.reason.contains("1 objects reach 'released'"),
        "{}",
        result.reason
    );
}

#[test]
fn detail_incomplete_origin_blocks_obligation() {
    // Objects from usable-but-lossy origins stay out of
    // verdicts: a live queue from a detail-incomplete source
    // cannot prove its teardown was missed.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![
        ("object_class".to_string(), "queue".to_string()),
        ("source_id".to_string(), SOURCE.to_string()),
    ];
    let scope = scope_bundle_detail(true, true, &[(SOURCE, true, false)]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![object("tok-1", "live")],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("complete detail missing for:"),
        "{}",
        result.reason
    );
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec![SOURCE.to_string()]);
}

#[test]
fn usable_without_complete_detail_blocks_absence() {
    // A usable source with an incomplete detail stream proves
    // presence but never absence: loss is never converted to
    // zero.
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let scope = scope_bundle_detail(true, true, &[(SOURCE, true, false)]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("complete detail missing for:"),
        "{}",
        result.reason
    );
    let mut present = fact("ev-9", "device");
    present.capability = Some("dma-paths".to_string());
    let scope = scope_bundle_detail(true, true, &[(SOURCE, true, false)]);
    let input = EvalInput {
        scope,
        facts: vec![present],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec![SOURCE.to_string()]);
    assert!(
        result
            .reason
            .contains("complete detail missing for: [dma-virtio-paths]"),
        "{}",
        result.reason
    );
}

#[test]
fn contradictory_detail_claims_refuse() {
    // Detail-complete implies usable (detail is a channel), so
    // the combination refuses as incoherent evidence.
    let err = VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))],
        vec![SourceEvidence {
            source: SOURCE.to_string(),
            evidence: RequiredSourceEvidence {
                present: true,
                status: "unavailable".to_string(),
                quality_usable: false,
                detail_complete: true,
            },
        }],
    )
    .expect_err("contradiction refuses");
    assert!(
        err.message.contains("without usable evidence"),
        "{}",
        err.message
    );
}

#[test]
fn fact_rule_without_source_dimension_needs_a_global_scope() {
    // A semantics-only rule claims every source: partial
    // observation stays unresolved, like class-only obligations.
    let text = capability_policy(
        r#""selector": {"semantics": "request"}"#,
        r#""required_sources": ["sharing-census"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &["sharing-census"], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
}

#[test]
fn class_only_violation_survives_unresolved_scope() {
    // Presence wins for obligations too: an observed live queue
    // violates even when the class-only claim cannot resolve.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    bind_all(&mut policy);
    let input = EvalInput {
        scope: all_rows_scope(&[(SOURCE, true)]),
        facts: vec![],
        objects: vec![object("tok-1", "live")],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
    // Sources without a row change nothing: there is no evidence
    // whose profile could be wrong.
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![object("tok-1", "live")]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.evidence_ids, vec!["obj-tok-1-1".to_string()]);
}

/// Rules of every kind that can reason over a source other than
/// the one with evidence: selector, and whether it is an
/// obligation.
const WIDE_RULES: [(&[(&str, &str)], bool); 4] = [
    (&[("semantics", "request")], false),
    (&[("peer_class", "host-hypervisor")], false),
    (&[("clock_domain", CLOCK)], false),
    (&[("object_class", "queue")], true),
];

fn rule_policy(selector: &[(&str, &str)], obligation: bool) -> crate::model::policy::Policy {
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].selector = selector
        .iter()
        .map(|(field, value)| (field.to_string(), value.to_string()))
        .collect();
    if obligation {
        policy.exceptions.clear();
        policy.rules[0].obligation = Some(crate::model::policy::Obligation {
            status: "released".to_string(),
            within: None,
            clock: None,
        });
    }
    policy
}

/// One usable source, and what the recording holds for a second one.
fn scope_beside(other: &str, row: Option<Option<&str>>, usable: bool) -> VerifiedScope {
    let mut profiles = vec![(SOURCE.to_string(), Some("synthetic-offline".to_string()))];
    let mut rows = vec![evidence(SOURCE, true)];
    if let Some(profile) = row {
        profiles.push((other.to_string(), profile.map(str::to_string)));
        rows.push(evidence(other, usable));
    }
    VerifiedScope::attest(
        SCOPE.to_string(),
        CAPTURE.to_string(),
        &seal_report(true),
        "complete_for_scope",
        Some(0),
        true,
        "ordinary-linux".to_string(),
        profiles,
        rows,
    )
    .expect("scope attests")
}

/// The profile of a source without usable evidence never hides a
/// violation, whether the source is required or not.
#[test]
fn source_without_usable_evidence_never_blocks_a_violation() {
    let other = "sharing-census";
    for (selector, obligation) in WIDE_RULES {
        for required in [false, true] {
            for row in [
                None,
                Some(None),
                Some(Some("other-profile")),
                Some(Some("synthetic-offline")),
            ] {
                let mut policy = rule_policy(selector, obligation);
                if required {
                    policy.required_sources.push(other.to_string());
                }
                let input = EvalInput {
                    scope: scope_beside(other, row, false),
                    facts: vec![fact("ev-9", "host-hypervisor")],
                    objects: vec![object("tok-1", "live")],
                };
                let out = evaluate(&policy, &input).expect("evaluate");
                let result = only(&out.results);
                assert_eq!(
                    result.result, "violates",
                    "{selector:?} required={required} row={row:?}: {}",
                    result.reason
                );
            }
        }
    }
}

/// A usable source still blocks every rule that reasons over it
/// when either side has no profile, the rows disagree or the
/// profiles differ.
#[test]
fn usable_source_without_a_matching_profile_blocks() {
    let other = "sharing-census";
    let no_profile = |scope: &mut VerifiedScope| {
        scope.source_profiles.retain(|(source, _)| source != other);
    };
    for (selector, obligation) in WIDE_RULES {
        for (case, cause) in [
            ("authored", "authored binding missing"),
            ("capture", "capture binding missing"),
            ("ambiguous", "ambiguous across rows"),
            ("mismatch", "profile mismatch"),
        ] {
            let mut policy = rule_policy(selector, obligation);
            if case == "authored" {
                policy.source_profiles.retain(|(source, _)| source != other);
            }
            let profile = match case {
                "ambiguous" => None,
                "mismatch" => Some("other-profile"),
                _ => Some("synthetic-offline"),
            };
            let mut scope = scope_beside(other, Some(profile), true);
            if case == "capture" {
                no_profile(&mut scope);
            }
            let input = EvalInput {
                scope,
                facts: vec![fact("ev-9", "host-hypervisor")],
                objects: vec![object("tok-1", "live")],
            };
            let out = evaluate(&policy, &input).expect("evaluate");
            let result = only(&out.results);
            assert_eq!(result.result, "inconclusive", "{selector:?} {case}");
            assert!(
                result
                    .reason
                    .contains(&format!("binding blocked for '{other}' ({cause})")),
                "{selector:?}: {}",
                result.reason
            );
            assert!(result.reason.contains("; 1 "), "{}", result.reason);
        }
    }
}

/// An absent source never lets a rule pass: every kind of rule
/// stays inconclusive, or unavailable when the source is required,
/// with no record, an admitted record or an object that conforms.
#[test]
fn absent_source_never_passes_any_rule_kind() {
    let kinds: [(&[(&str, &str)], bool); 8] = [
        (&[("source_id", "sharing-census")], false),
        (&[("capability", "census")], false),
        (
            &[("capability", "census"), ("source_id", "sharing-census")],
            false,
        ),
        (&[("semantics", "request")], false),
        (&[("peer_class", "host-device")], false),
        (&[("object_class", "queue")], true),
        (&[("source_id", "sharing-census")], true),
        (
            &[("object_class", "queue"), ("source_id", "sharing-census")],
            true,
        ),
    ];
    for (selector, obligation) in kinds {
        // Every other source is complete and bound, so the absent
        // one is the only thing between the rule and a pass.
        for row in [false, true] {
            for authored in ["synthetic-offline", "other-profile"] {
                for required in [false, true] {
                    for records in [false, true] {
                        let mut policy = rule_policy(selector, obligation);
                        bind_all(&mut policy);
                        bind(&mut policy, "sharing-census", authored);
                        if required {
                            policy.required_sources.push("sharing-census".to_string());
                        }
                        let rows: Vec<(&str, bool, bool)> = EXPOSURE_SOURCES
                            .iter()
                            .filter(|source| row || **source != "sharing-census")
                            .map(|source| {
                                let here = *source != "sharing-census";
                                (*source, here, here)
                            })
                            .collect();
                        let input = EvalInput {
                            scope: scope_bundle_detail(true, true, &rows),
                            facts: if records {
                                vec![fact("ev-1", "host-device")]
                            } else {
                                vec![]
                            },
                            objects: if records {
                                vec![object("tok-1", "released")]
                            } else {
                                vec![]
                            },
                        };
                        let out = evaluate(&policy, &input).expect("evaluate");
                        let want = if required {
                            "unavailable"
                        } else {
                            "inconclusive"
                        };
                        assert_eq!(
                            only(&out.results).result,
                            want,
                            "{selector:?} row={row} authored={authored} records={records}"
                        );
                        assert_eq!(strict_exit(&out.overall), 4);
                    }
                }
            }
        }
    }
}

/// A rule over a missing required source and a source with another
/// profile names both.
#[test]
fn unavailable_reason_names_the_blocked_binding() {
    for obligation in [false, true] {
        let mut policy = if obligation {
            obligation_policy(SOURCE, "queue", "released", None, 0)
        } else {
            parse_policy_text(CLOSED_POLICY).expect("parse")
        };
        policy.required_sources = vec![SOURCE.to_string(), "sharing-census".to_string()];
        bind(&mut policy, SOURCE, "other-profile");
        let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
        let out = evaluate(&policy, &input).expect("evaluate");
        let result = only(&out.results);
        assert_eq!(result.result, "unavailable");
        for part in [
            "required sources unavailable: [sharing-census]",
            "binding blocked for 'dma-virtio-paths' (profile mismatch)",
        ] {
            assert!(result.reason.contains(part), "{}", result.reason);
        }
        // The missing source itself is not a blocked binding.
        assert!(
            !result.reason.contains("for 'sharing-census'"),
            "{}",
            result.reason
        );
    }
}

#[test]
fn class_only_violation_keeps_one_lossy_source_visible() {
    // An otherwise-complete scope with one lossy source: the
    // proved class-only violation still reports, with the
    // remaining gap visible in the field and the reason.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    bind_all(&mut policy);
    let scope = all_rows_scope(&[("dma-virtio-paths", true), ("sharing-census", false)]);
    let input = EvalInput {
        scope,
        facts: vec![],
        objects: vec![object("tok-1", "live")],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec!["sharing-census".to_string()]);
    assert!(
        result
            .reason
            .contains("complete detail missing for: [sharing-census]"),
        "{}",
        result.reason
    );
}

#[test]
fn class_only_obligation_needs_a_global_scope() {
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    // One usable source cannot prove a global absence claim.
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
    // A globally observed scope proves it.
    let all = [
        "sharing-census",
        "direct-map-census",
        "object-lineage",
        "dma-virtio-paths",
        "heap-dmabuf-objects",
        "ghcb-exceptions",
        "tdx-conversions",
        "tdx-ve-metadata",
        "vmbus-channels",
        "mapping-inventory-scan",
        "egress-controls",
        "conversion-requests",
    ];
    let usable: Vec<(&str, bool)> = all.iter().map(|name| (*name, true)).collect();
    policy.required_sources = all.iter().map(|name| name.to_string()).collect();
    bind_all(&mut policy);
    let input = EvalInput {
        scope: scope_bundle(true, true, &usable),
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
}

#[test]
fn resolved_global_violation_keeps_one_lossy_source_visible() {
    // A resolved global scope with exactly one detail gap: the
    // proved class-only violation still reports, with the gap
    // visible in its own field.
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(crate::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.exceptions.clear();
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    let all = [
        "sharing-census",
        "direct-map-census",
        "object-lineage",
        "dma-virtio-paths",
        "heap-dmabuf-objects",
        "ghcb-exceptions",
        "tdx-conversions",
        "tdx-ve-metadata",
        "vmbus-channels",
        "mapping-inventory-scan",
        "egress-controls",
        "conversion-requests",
    ];
    policy.required_sources = all.iter().map(|name| name.to_string()).collect();
    bind_all(&mut policy);
    let detail: Vec<(&str, bool, bool)> = all
        .iter()
        .map(|name| (*name, true, *name != "conversion-requests"))
        .collect();
    let input = EvalInput {
        scope: scope_bundle_detail(true, true, &detail),
        facts: vec![],
        objects: vec![object("tok-1", "live")],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "violates");
    assert_eq!(result.missing_sources, Vec::<String>::new());
    assert_eq!(result.detail_gaps, vec!["conversion-requests".to_string()]);
    assert!(
        result
            .reason
            .contains("complete detail missing for: [conversion-requests]"),
        "{}",
        result.reason
    );
}

const CENSUS_CLOSED_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "closed-census",
  "subject_scope": "census-absence-probe",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "prof-1"}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "no-unexpected-census",
      "selector": {"capability": "census", "source_id": "sharing-census", "semantics": "inventory"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;

const RECORDED_SYNTHETIC: &str =
    include_str!("../../tests/fixtures/reader/exposure-030/session.json");
const RECORDED_LIVE: &str =
    include_str!("../../tests/fixtures/reader/exposure-030-live-a/session.json");

/// Attest a scope from a recorded exposure session.
///
/// The derivation mirrors the sealed-snapshot evidence
/// rules exactly: usability follows `decode_coverage_row`
/// (a `complete_for_scope` or `partial` channel),
/// detail-complete follows `spans_cover` (a
/// complete-detail span covering the capture window) plus
/// the session detail gate (`session_detail_clear`:
/// complete detail with measured-zero loss). The session
/// reader validates the coverage row first, so reversed
/// windows never reach the span check.
///
/// Two honest deviations, both documented because they
/// bound what this readback can prove:
///
/// * Recorded captures carry no seal, so the scope binds
///   the genuine unsealed witness with its trust bit
///   false. Seal bridging (a sealed snapshot writer for
///   recorded sessions) is future work; until it lands,
///   absence stays unproved whatever the detail says.
/// * `session.json` carries no sealed gap stream, so the
///   global gate reads only the recorded detail channel
///   (the writer's final word over its event stream,
///   gaps included) instead of re-checking sealed gap
///   lines.
fn scope_from_recorded(text: &str) -> VerifiedScope {
    let session = parse_session(text.as_bytes()).expect("recorded session parses");
    let coverage = session
        .exposure
        .sources
        .iter()
        .find(|source| source.source_id == "sharing-census")
        .expect("recorded census coverage");
    let usable = coverage
        .quality
        .iter()
        .any(|channel| channel.status == "complete_for_scope" || channel.status == "partial");
    let detail = &coverage.quality[DETAIL];
    let span = detail.status == "complete_for_scope" && detail.loss == Some(0);
    let covers = span
        && coverage.window_start_ns <= session.window_start_ns
        && session.window_end_ns <= coverage.window_end_ns;
    let global = session.q_detail.status == "complete_for_scope"
        && session.q_detail.has_loss_count
        && session.q_detail.loss_count == 0;
    let loss = if session.q_terminal.has_loss_count {
        Some(session.q_terminal.loss_count)
    } else {
        None
    };
    VerifiedScope::attest(
        "census-absence-probe".to_string(),
        session.session_id.clone(),
        &seal_report(false),
        &session.q_terminal.status,
        loss,
        session.finalized,
        coverage.platform_cell.clone(),
        vec![(
            "sharing-census".to_string(),
            Some(coverage.profile_id.clone()),
        )],
        vec![SourceEvidence {
            source: "sharing-census".to_string(),
            evidence: RequiredSourceEvidence {
                present: true,
                status: coverage.status.clone(),
                quality_usable: usable,
                detail_complete: covers && global,
            },
        }],
    )
    .expect("recorded scope attests")
}

/// One policy readback through the reviewed evaluator.
///
/// A closed census policy (zero unexpected operations,
/// zero recorded facts) evaluates over two recorded
/// captures: the synthetic exposure fixture (settled,
/// complete-detail span that does not cover its capture
/// window) and a live census capture (unsettled terminal,
/// partial detail). Both read through to `inconclusive`
/// with the census source gapped, never a vacuous pass:
/// the evaluator fail-closes on point-sample evidence.
/// Promoting either input to `conforms` needs seal
/// bridging plus window-covering complete detail plus
/// settlement, all still future work.
#[test]
fn recorded_census_policy_readback() {
    for (text, settled) in [(RECORDED_SYNTHETIC, true), (RECORDED_LIVE, false)] {
        let scope = scope_from_recorded(text);
        assert!(!scope.sealed, "recorded captures carry no seal");
        assert_eq!(scope.settled, settled, "settlement follows the terminal");
        let mut policy = parse_policy_text(CENSUS_CLOSED_POLICY).expect("parse");
        policy.platform = scope.platform_cell.clone();
        policy.source_profiles = scope
            .source_profiles
            .iter()
            .map(|(source, pin)| (source.clone(), pin.clone().expect("recorded pin")))
            .collect();
        let input = EvalInput {
            scope,
            facts: vec![],
            objects: vec![],
        };
        let out = evaluate(&policy, &input).expect("evaluate");
        assert_eq!(out.overall, "inconclusive");
        assert_eq!(out.refused_cross_capture, 0);
        assert!(out.unselected_evidence.is_empty());
        let result = only(&out.results);
        assert_eq!(result.rule_id, "no-unexpected-census");
        assert_eq!(result.result, "inconclusive");
        assert_eq!(result.missing_sources, Vec::<String>::new());
        assert_eq!(result.detail_gaps, vec!["sharing-census".to_string()]);
        assert!(
            result
                .reason
                .contains("complete detail missing for: [sharing-census]"),
            "{}",
            result.reason
        );
    }
}
