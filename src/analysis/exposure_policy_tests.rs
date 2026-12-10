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
use crate::capture::exposure_records::{
    RequiredSourceEvidence, SealReport, verify_sealed_snapshot,
};
use crate::model::exposure::{DETAIL, ExposureObject, PolicyResult};
use crate::model::session::parse_session;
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
        "synthetic-offline".to_string(),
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
        Some(0),
        true,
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
        uncertain: false,
    }
}

fn only(results: &[PolicyResult]) -> &PolicyResult {
    assert_eq!(results.len(), 1, "want one rule result");
    &results[0]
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
            Some(0),
            true,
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
            Some(0),
            true,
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
        Some(0),
        true,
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
        Some(0),
        true,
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
        "synthetic-offline".to_string(),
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
    EvalInput {
        scope: VerifiedScope::attest(
            text(field(top, "scope_id", &what), "scope_id").to_string(),
            text(field(top, "capture_id", &what), "capture_id").to_string(),
            &seal_report(flag(field(top, "seal_verified", &what), "seal")),
            text(field(top, "terminal_status", &what), "terminal"),
            loss(field(top, "terminal_loss", &what), "terminal loss"),
            flag(field(top, "finalized", &what), "finalized"),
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
    policy.profile = "has space".to_string();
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
    policy.profile = "has space".to_string();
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
    let policy = parse_policy_text(&text).expect("parse");
    let input = input_bundle(true, true, &["vmbus-channels"], vec![], vec![]);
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
            "synthetic-offline".to_string(),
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
        "synthetic-offline".to_string(),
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
    let input = input_bundle(true, true, &[SOURCE], vec![], vec![object("tok-1", "live")]);
    let out = evaluate(&policy, &input).expect("evaluate");
    assert_eq!(only(&out.results).result, "violates");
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
    let scope = scope_bundle_detail(
        true,
        true,
        &[
            ("dma-virtio-paths", true, true),
            ("sharing-census", true, false),
        ],
    );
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
  "schema_version": "0.1.0",
  "policy_id": "closed-census",
  "subject_scope": "census-absence-probe",
  "applies_to": {"platform": "ordinary-linux", "profile": "prof-1"},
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

/// Attest a scope from a recorded 0.3.0 session.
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
        coverage.profile_id.clone(),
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
        policy.profile = scope.profile.clone();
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
