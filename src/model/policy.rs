// SPDX-License-Identifier: GPL-3.0-or-later
//! Authored-policy input contract (policy file schema 0.1.0).
//!
//! These are the parsed forms of an authored policy document:
//! the policy header, rules with exact selector constraints,
//! bounded exceptions, lifecycle obligations, and documented
//! prerequisites. The policy reader (`platform::policy_reader`)
//! builds them from file bytes and the evaluator
//! (`analysis::exposure_policy`) consumes them; both import from
//! here, so the contract has one owner and no layer reaches
//! upward for it.
//!
//! Selector field sets live here too: the reader admits exactly
//! these fields per rule kind, the evaluator resolves them, and
//! the policy schema mirrors them (pinned by the schema-parity
//! test, so the three can never drift silently).
//!
//! The module declares no parent items and takes no live input;
//! parsing stays with the owning reader, verdicts with the
//! evaluator, and output shapes with `model::exposure`.

/// Policy file schema marker.
pub const POLICY_SCHEMA: &str = "policy";
/// Policy file schema version this lane reads: the exposure
/// policy contract version, not a second copy of it.
pub const POLICY_SCHEMA_VERSION: &str = super::exposure::EXPOSURE_POLICY_VERSION;

/// Selector fields a fact (non-obligation) rule may constrain.
///
/// Frozen-vocabulary fields resolve at evaluation; deferred fields
/// (`kind`, `direction`, `caller_class`) parse but never match until
/// their vocabularies freeze with adapter admission.
pub const FACT_SELECTOR_FIELDS: [&str; 8] = [
    "capability",
    "source_id",
    "semantics",
    "peer_class",
    "clock_domain",
    "kind",
    "direction",
    "caller_class",
];

/// Selector fields an obligation rule may constrain.
///
/// Obligation rules reason about objects, never operations: only the
/// object class and the originating source may scope them.
pub const OBJECT_SELECTOR_FIELDS: [&str; 2] = ["object_class", "source_id"];

/// Record fields one exception may discriminate on.
///
/// Deferred-vocabulary fields stay inadmissible here: an exception
/// must name exactly resolvable labels.
pub const EXCEPTION_FIELDS: [&str; 5] = [
    "capability",
    "source_id",
    "semantics",
    "peer_class",
    "clock_domain",
];

/// Selector fields whose vocabularies freeze later.
///
/// These parse into selectors but evaluate to inconclusive, never to
/// an allowlist match, until adapter admission freezes their labels.
pub const DEFERRED_SELECTOR_FIELDS: [&str; 3] = ["kind", "direction", "caller_class"];

/// Admitted revert boundary or declared duration for one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Obligation {
    /// Lifecycle status the selected objects must reach.
    pub status: String,
    /// Declared duration bound, in the declared clock.
    pub within: Option<u64>,
    /// Clock the duration is measured in.
    pub clock: Option<String>,
}

/// One authored rule: selector AND-constraints plus a limit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// Stable authored rule id.
    pub rule_id: String,
    /// Exact (field, label) constraints, sorted by field.
    pub selector: Vec<(String, String)>,
    /// Permitted activity; only `allowlisted-only` exists.
    pub permitted: String,
    /// Limit window; only `capture` exists.
    pub limit_window: String,
    /// Admitted unexpected (or non-conforming) count.
    pub limit_max: u64,
    /// Present for lifecycle-boundary rules only.
    pub obligation: Option<Obligation>,
}

/// One exact bounded exception naming a single rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exception {
    /// Stable authored exception id.
    pub exception_id: String,
    /// The one rule this exception may cover.
    pub rule_id: String,
    /// The one record field this exception discriminates on.
    pub field: String,
    /// Exact admitted labels for that field.
    pub values: Vec<String>,
    /// Human note on why the exception is admitted.
    pub reason: String,
}

/// Documented platform/workload prerequisites (not evaluated).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prerequisites {
    /// Exact platform cell the policy targets.
    pub platform_cell: String,
    /// Workload the policy was authored against.
    pub workload: String,
}

/// One parsed policy-v0.1.0 document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Policy id.
    pub policy_id: String,
    /// Scope every rule evaluates against.
    pub subject_scope: String,
    /// Target platform cell (validated shape, not evaluated).
    pub platform: String,
    /// Target profile pin (validated shape, not evaluated).
    pub profile: String,
    /// Sources the evaluation requires.
    pub required_sources: Vec<String>,
    /// Clock contract of the evaluation.
    pub clock: String,
    /// Logical-role bindings (validated, deferred to compare).
    pub role_bindings: Vec<(String, String)>,
    /// Authored rules.
    pub rules: Vec<Rule>,
    /// Top-level bounded exceptions.
    pub exceptions: Vec<Exception>,
    /// Optional documented prerequisites.
    pub prerequisites: Option<Prerequisites>,
    /// Optional documented expected findings.
    pub expected_findings: Vec<String>,
}
