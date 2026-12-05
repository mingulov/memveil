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

use memveil::analysis::exposure_policy::{
    EvalInput, Fact, Object, SourceEvidence, VerifiedScope, evaluate, strict_exit,
};
use memveil::capture::exposure_records::{RequiredSourceEvidence, SealReport};
use memveil::model::exposure::{ExposureFact, ExposureObject, PolicyResult};
use memveil::platform::policy_reader::{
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
    SealReport {
        verified,
        bytes: u64::from(verified),
        lines: u64::from(verified),
    }
}

fn evidence(source: &str, usable: bool) -> SourceEvidence {
    if usable {
        SourceEvidence {
            source: source.to_string(),
            evidence: RequiredSourceEvidence {
                present: true,
                status: "available".to_string(),
                quality_usable: true,
            },
        }
    } else {
        SourceEvidence {
            source: source.to_string(),
            evidence: RequiredSourceEvidence {
                present: true,
                status: "unavailable".to_string(),
                quality_usable: false,
            },
        }
    }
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
        "ordinary-linux".to_string(),
        "synthetic-offline".to_string(),
        usable
            .iter()
            .map(|(s, usable)| evidence(s, *usable))
            .collect(),
    )
    .expect("fixture scope attests")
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
        platform.to_string(),
        profile.to_string(),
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
    }
}

fn only(results: &[PolicyResult]) -> &PolicyResult {
    assert_eq!(results.len(), 1, "want one rule result");
    &results[0]
}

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
            "ordinary-linux".to_string(),
            "synthetic-offline".to_string(),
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
            "ordinary-linux".to_string(),
            "synthetic-offline".to_string(),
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
            "ordinary-linux".to_string(),
            "synthetic-offline".to_string(),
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
        "ordinary-linux".to_string(),
        "synthetic-offline".to_string(),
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
        "ordinary-linux".to_string(),
        "synthetic-offline".to_string(),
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
fn empty_evaluation_is_inconclusive() {
    use memveil::analysis::exposure_policy::aggregate;
    assert_eq!(aggregate(&[]), "inconclusive");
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
        "ordinary-linux".to_string(),
        "synthetic-offline".to_string(),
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
  "schema_version": "0.1.0",
  "policy_id": "limit-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "profile": "synthetic-offline"},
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
  "schema_version": "0.1.0",
  "policy_id": "config-scope",
  "subject_scope": "virtio-queue-lifetimes",
  "applies_to": {"platform": "ordinary-linux", "profile": "synthetic-offline"},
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
fn platform_and_profile_mismatch_refuse() {
    let policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    let mut input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    input.scope = other_cell_scope("other-cell", "synthetic-offline");
    let err = evaluate(&policy, &input).expect_err("platform must match");
    assert!(err.message.contains("platform mismatch"), "{}", err.message);
    let mut input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    input.scope = other_cell_scope("ordinary-linux", "other-profile");
    let err = evaluate(&policy, &input).expect_err("profile must match");
    assert!(err.message.contains("profile mismatch"), "{}", err.message);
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
    policy.rules[0].obligation = Some(memveil::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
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
            "ordinary-linux".to_string(),
            "synthetic-offline".to_string(),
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
fn worked_examples_parse() {
    let dir = PathBuf::from("examples/policies");
    let names = sorted_names(&dir, ".json");
    assert_eq!(
        names,
        vec![
            "closed-scope.json".to_string(),
            "config-deviation.json".to_string(),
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

fn items<'a>(value: &'a Json, what: &str) -> &'a [Json] {
    match value {
        Json::Arr(list) => list,
        _ => panic!("{what} must be an array"),
    }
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
            }
        })
        .collect();
    EvalInput {
        scope: VerifiedScope::attest(
            text(field(top, "scope_id", &what), "scope_id").to_string(),
            text(field(top, "capture_id", &what), "capture_id").to_string(),
            &seal_report(flag(field(top, "seal_verified", &what), "seal")),
            text(field(top, "terminal_status", &what), "terminal"),
            text(field(top, "platform_cell", &what), "platform").to_string(),
            text(field(top, "profile", &what), "profile").to_string(),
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

const SEALED_SNAPSHOT: &str = include_str!("exposure/fixtures/contracts/sealed_snapshot.json");
const UNSEALED_SNAPSHOT: &str = include_str!("exposure/fixtures/contracts/unsealed_snapshot.json");
const SEALED_EMPTY_STREAM: &str =
    include_str!("exposure/fixtures/contracts/sealed_empty_stream.json");
const SEALED_MIXED_PROFILES: &str =
    include_str!("exposure/fixtures/contracts/sealed_mixed_profiles.json");

fn capability_policy(selector: &str, required: &str) -> String {
    CLOSED_POLICY
        .replace(
            r#""selector": {"capability": "dma-paths", "source_id": "dma-virtio-paths", "semantics": "request"}"#,
            selector,
        )
        .replace(r#""required_sources": ["dma-virtio-paths"]"#, required)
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
    let input = input_bundle(true, true, &["sharing-census"], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unresolved capability"),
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
    policy.rules[0].obligation = Some(memveil::model::policy::Obligation {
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
    policy.rules[0].obligation = Some(memveil::model::policy::Obligation {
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
}

#[test]
fn capability_needs_every_owning_source_but_keeps_violations() {
    // host-interfaces spans four sources; one usable source cannot
    // prove absence over the capability.
    let text = capability_policy(
        r#""selector": {"capability": "host-interfaces", "semantics": "request"}"#,
        r#""required_sources": ["vmbus-channels"]"#,
    );
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &["vmbus-channels"], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    let result = only(&out.results);
    assert_eq!(result.result, "inconclusive");
    assert!(
        result.reason.contains("unresolved capability"),
        "{}",
        result.reason
    );
    // A matched violation still reports: presence wins over the
    // unresolved remainder. (The peer avoids the policy's
    // host-device exception so the fact stays unexpected.)
    let mut present = fact("ev-9", "device");
    present.source_id = "vmbus-channels".to_string();
    present.capability = Some("host-interfaces".to_string());
    let input = input_bundle(true, true, &["vmbus-channels"], vec![present], vec![]);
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
fn class_only_obligation_needs_a_global_scope() {
    let mut policy = parse_policy_text(CLOSED_POLICY).expect("parse");
    policy.rules[0].obligation = Some(memveil::model::policy::Obligation {
        status: "released".to_string(),
        within: None,
        clock: None,
    });
    policy.rules[0].selector = vec![("object_class".to_string(), "queue".to_string())];
    // One usable source cannot prove a global absence claim.
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "inconclusive");
    // A globally observed scope proves it.
    let all = [
        "sharing-census",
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
    let input = EvalInput {
        scope: scope_bundle(true, true, &usable),
        facts: vec![],
        objects: vec![],
    };
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "conforms");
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
    assert_eq!(bundle.facts.len(), 2);
    assert_eq!(bundle.objects.len(), 1);
    assert!(
        bundle
            .facts
            .iter()
            .all(|fact| fact.capture_id == "exposure-sealed-1")
    );
    assert_eq!(bundle.objects[0].capture_id, "exposure-sealed-1");
    assert_eq!(bundle.objects[0].object_class, "buffer");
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
fn empty_sealed_stream_proves_absence() {
    // A sealed, settled, usable capture with zero lines replays
    // zero records: proved absence conforms.
    let bundle = EvalInput::from_snapshot(SEALED_EMPTY_STREAM, SCOPE.to_string())
        .expect("empty sealed bytes bind");
    assert!(bundle.facts.is_empty());
    let text = capability_policy(
        r#""selector": {"capability": "census", "semantics": "inventory"}"#,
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
fn reader_refuses_limit_past_u64() {
    let text = CLOSED_POLICY.replace(r#""max": "0""#, r#""max": "18446744073709551616""#);
    assert_eq!(refuse_code(&text), "bad-integer");
}
