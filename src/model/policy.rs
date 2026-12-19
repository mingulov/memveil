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
/// Versioned per-source policy form: bindings live per source
/// instead of one unanimous profile pin.
pub const POLICY_SCHEMA_VERSION_V2: &str = "0.2.0";

/// One capture-wide copy byte cap, independent of exposure count rules.
pub(crate) struct CopyPolicy {
    pub rule_id: String,
    pub profile_id: String,
    pub synthetic: bool,
    pub direction: CopyDirection,
    pub max_bytes: u64,
}

/// CPU copy direction, independent of DMA direction.
pub(crate) enum CopyDirection {
    OriginalToBounce,
    BounceToOriginal,
}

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

/// Lifecycle statuses an obligation may target.
///
/// `unknown` is a legitimate observed object status but never a
/// target: no rule using it could ever conform, so it refuses here
/// rather than evaluating into nonsense.
pub const OBLIGATION_STATUSES: [&str; 4] = ["created", "live", "released", "quarantined"];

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
    /// Exact (field, label) constraints, in authored order.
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

/// One parsed policy document, either authored form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policy {
    /// Policy id.
    pub policy_id: String,
    /// Authored form marker: the legacy single-profile form or
    /// the versioned per-source form. Code-built policies carry
    /// the legacy marker.
    pub form: String,
    /// Scope every rule evaluates against.
    pub subject_scope: String,
    /// Target platform cell (validated shape, not evaluated).
    pub platform: String,
    /// Target profile pin (legacy form only; empty otherwise).
    pub profile: String,
    /// Per-source profile bindings (versioned form only),
    /// sorted by source id; empty otherwise.
    pub source_profiles: Vec<(String, String)>,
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

/// Structural policy refusal, with the reader's codes.
///
/// The reader reports these shapes while parsing files; the
/// evaluator reports them for code-built policies. Selector values
/// stay unchecked here on purpose: unknown labels parse and
/// evaluate inconclusive (never match), so only placement and
/// closed obligations gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyError {
    /// Machine-stable refusal code, mirroring the reader.
    pub code: &'static str,
    /// Human detail.
    pub message: String,
}

impl PolicyError {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

/// Printable-id shape with the reader's code, shared by
/// every gate check that starts from identifier bytes.
fn check_printable_id(value: &str, what: &str) -> Result<(), PolicyError> {
    if !super::exposure::is_id(value) {
        return Err(PolicyError::new(
            "bad-id",
            format!("{what} must be 1..=64 ASCII identifier bytes"),
        ));
    }
    Ok(())
}

/// Opaque shape with the reader's code: anything echoed
/// into results must already validate here.
fn check_opaque_shape(value: &str, what: &str) -> Result<(), PolicyError> {
    if !super::exposure::is_opaque_id(value) {
        return Err(PolicyError::new(
            "bad-id-shape",
            format!("{what} must be an opaque identifier (echoed into evaluated output)"),
        ));
    }
    Ok(())
}

/// Echoed-identity shape with the reader's codes: printable
/// bytes first, then the opaque shape the output backstop
/// requires.
fn check_echoed_id(value: &str, what: &str) -> Result<(), PolicyError> {
    check_printable_id(value, what)?;
    check_opaque_shape(value, what)
}

/// Matched-label shape with the reader's codes: nonempty
/// bounded ASCII first, then the control ban (labels echo
/// into reasons, which the backstop bounds to control-free
/// text).
fn check_label(value: &str, what: &str) -> Result<(), PolicyError> {
    if value.is_empty() || value.len() > super::exposure::POLICY_MAX_ID_LEN || !value.is_ascii() {
        return Err(PolicyError::new(
            "bad-id",
            format!("{what} is not a bounded ASCII label"),
        ));
    }
    if value.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(PolicyError::new(
            "control-in-label",
            format!("{what} carries control characters"),
        ));
    }
    Ok(())
}

/// Paired-identity shape with the reader's codes: printable
/// bytes, then the colon ban (exception references join on
/// `rule:exception`, so a colon inside either half would
/// produce output the contract rejects), then the opaque
/// shape. Mirrors the reader's paired-identifier judgment
/// for code-built policies.
fn check_paired_id(value: &str, what: &str) -> Result<(), PolicyError> {
    check_printable_id(value, what)?;
    if value.contains(':') {
        return Err(PolicyError::new(
            "colon-in-id",
            format!("{what} must not contain ':' (exception references join on ':')"),
        ));
    }
    check_opaque_shape(value, what)
}

/// Check a parsed or code-built policy's structure.
///
/// Scopes stay nonempty opaque identifiers within the id bound;
/// the form marker stays on the two authored forms; platform
/// stays on the frozen cells; the legacy form pins one opaque
/// profile and carries no bindings while the versioned form
/// binds per-source profiles (catalogued unique sources,
/// opaque pins, bounded count, every required source bound)
/// and pins no single profile; required sources are nonempty,
/// bounded, identifier shaped, catalogued, and unique; the
/// clock stays on the frozen domains; role bindings stay
/// within their count bound; rules number within the file
/// bound with shaped unique ids and nonempty selectors
/// without repeated fields; selectors carry only their kind's
/// fields (fact rules take [`FACT_SELECTOR_FIELDS`],
/// obligation rules take [`OBJECT_SELECTOR_FIELDS`]) with
/// bounded control-free labels; grants and windows stay on
/// their single frozen values; exceptions carry shaped ids
/// and shaped rule references, discriminate only on
/// [`EXCEPTION_FIELDS`] with unique ids, per-rule counts in
/// bounds, nonempty value lists within the label bound with
/// bounded control-free labels, and names of existing fact
/// rules; obligations target closed
/// [`OBLIGATION_STATUSES`] with vocabulary-checked clocks and
/// paired durations. Anything listed here refuses with the
/// same code the reader would report, so file and API policies
/// face one language. The reader calls this as a backstop
/// after building, so both paths share the function, not just
/// the codes. Within one layer the first code follows document
/// order on both paths; across layers the file path reports
/// parse errors before structural ones by construction, since
/// nothing structural exists until the bytes parse. Only
/// file-only metadata stays with the reader (policy id,
/// binding keys/targets, notes, findings: never evaluated,
/// so no evaluation-behavior gap exists to close).
pub fn validate_policy(policy: &Policy) -> Result<(), PolicyError> {
    use super::exposure::{EXPOSURE_SOURCES, POLICY_MAX_RULES, POLICY_MAX_SOURCES};
    use std::collections::{HashMap, HashSet};

    // Document order: form, scope, platform/profile, sources,
    // clock, bindings, rules, exceptions. The gate owns every
    // check over data the evaluator reads (join keys, echoed
    // identities, matched labels, structural bounds); only
    // file-only metadata stays reader-only (policy id,
    // binding keys/targets, notes, findings: never
    // evaluated).
    if policy.form != POLICY_SCHEMA_VERSION && policy.form != POLICY_SCHEMA_VERSION_V2 {
        return Err(PolicyError::new(
            "bad-version",
            format!("form {:?} is outside the authored forms", policy.form),
        ));
    }
    let versioned = policy.form == POLICY_SCHEMA_VERSION_V2;
    if policy.subject_scope.is_empty() {
        return Err(PolicyError::new(
            "empty-scope",
            "subject_scope is empty".to_string(),
        ));
    }
    check_echoed_id(&policy.subject_scope, "subject_scope")?;
    check_printable_id(&policy.platform, "platform")?;
    if !super::exposure::PLATFORM_CELLS.contains(&policy.platform.as_str()) {
        return Err(PolicyError::new(
            "unknown-platform",
            format!("platform {:?} is outside the frozen cells", policy.platform),
        ));
    }
    if versioned {
        if !policy.profile.is_empty() {
            return Err(PolicyError::new(
                "misplaced-profile",
                "versioned form binds per-source profiles, not one profile pin".to_string(),
            ));
        }
        if policy.source_profiles.len() > POLICY_MAX_SOURCES {
            return Err(PolicyError::new(
                "too-many-sources",
                format!(
                    "{} source bindings exceed {POLICY_MAX_SOURCES}",
                    policy.source_profiles.len()
                ),
            ));
        }
        let mut seen_bindings: HashSet<&str> = HashSet::with_capacity(policy.source_profiles.len());
        for (source, profile) in &policy.source_profiles {
            check_printable_id(source, "binding source")?;
            if !EXPOSURE_SOURCES.contains(&source.as_str()) {
                return Err(PolicyError::new(
                    "unknown-source",
                    format!("binding source {source:?} is outside the catalog"),
                ));
            }
            if !super::exposure::is_opaque_id(profile) {
                return Err(PolicyError::new(
                    "bad-id-shape",
                    format!(
                        "binding for {source:?} must be an opaque identifier (matched against coverage pins)"
                    ),
                ));
            }
            if !seen_bindings.insert(source.as_str()) {
                return Err(PolicyError::new(
                    "duplicate-source",
                    format!("binding source {source:?} repeats"),
                ));
            }
        }
    } else {
        if !super::exposure::is_opaque_id(&policy.profile) {
            return Err(PolicyError::new(
                "bad-id-shape",
                "profile must be an opaque identifier (matched against coverage pins)".to_string(),
            ));
        }
        if !policy.source_profiles.is_empty() {
            return Err(PolicyError::new(
                "misplaced-bindings",
                "legacy form pins one profile, not per-source bindings".to_string(),
            ));
        }
    }
    if policy.required_sources.is_empty() {
        return Err(PolicyError::new(
            "empty-scope",
            "required_sources is empty".to_string(),
        ));
    }
    if policy.required_sources.len() > POLICY_MAX_SOURCES {
        return Err(PolicyError::new(
            "too-many-sources",
            format!(
                "{} required sources exceed {POLICY_MAX_SOURCES}",
                policy.required_sources.len()
            ),
        ));
    }
    // Required sources complete here, in document order: shape,
    // then catalog membership, then duplicates.
    let mut seen_sources: HashSet<&str> = HashSet::with_capacity(policy.required_sources.len());
    for source in &policy.required_sources {
        check_printable_id(source, "required source")?;
        if !EXPOSURE_SOURCES.contains(&source.as_str()) {
            return Err(PolicyError::new(
                "unknown-source",
                format!("required source {source:?} is outside the catalog"),
            ));
        }
        if !seen_sources.insert(source.as_str()) {
            return Err(PolicyError::new(
                "duplicate-source",
                format!("required source {source:?} repeats"),
            ));
        }
    }
    if versioned {
        for source in &policy.required_sources {
            if !policy
                .source_profiles
                .iter()
                .any(|(bound, _)| bound == source)
            {
                return Err(PolicyError::new(
                    "missing-binding",
                    format!("required source {source:?} has no authored binding"),
                ));
            }
        }
    }
    if !super::exposure::CLOCK_DOMAINS.contains(&policy.clock.as_str()) {
        return Err(PolicyError::new(
            "unknown-clock",
            format!("clock {:?} is outside the frozen domains", policy.clock),
        ));
    }
    if policy.role_bindings.len() > super::exposure::POLICY_MAX_ROLE_BINDINGS {
        return Err(PolicyError::new(
            "too-many-bindings",
            format!(
                "{} role bindings exceed {}",
                policy.role_bindings.len(),
                super::exposure::POLICY_MAX_ROLE_BINDINGS
            ),
        ));
    }
    if policy.rules.is_empty() {
        return Err(PolicyError::new(
            "empty-scope",
            "rules are empty".to_string(),
        ));
    }
    if policy.rules.len() > POLICY_MAX_RULES {
        return Err(PolicyError::new(
            "too-many-rules",
            format!("{} rules exceed {POLICY_MAX_RULES}", policy.rules.len()),
        ));
    }
    let mut seen_rules: HashSet<&str> = HashSet::with_capacity(policy.rules.len());
    for rule in &policy.rules {
        // Echoed identity: shape first (as the reader parses
        // it), then the duplicate check.
        check_paired_id(&rule.rule_id, "rule_id")?;
        if !seen_rules.insert(rule.rule_id.as_str()) {
            return Err(PolicyError::new(
                "duplicate-rule",
                format!("rule id {:?} repeats", rule.rule_id),
            ));
        }
        if rule.selector.is_empty() {
            return Err(PolicyError::new(
                "empty-selector",
                "selector must name at least one constraint".to_string(),
            ));
        }
        let obligation = rule.obligation.is_some();
        let mut seen_fields: Vec<&str> = Vec::with_capacity(rule.selector.len());
        for (field, value) in &rule.selector {
            if seen_fields.contains(&field.as_str()) {
                return Err(PolicyError::new(
                    "duplicate-key",
                    format!("duplicate selector field {field:?}"),
                ));
            }
            seen_fields.push(field.as_str());
            // Order mirrors the reader: unknown fields refuse
            // before placement is judged.
            let known = field == "object_class" || FACT_SELECTOR_FIELDS.contains(&field.as_str());
            if !known {
                return Err(PolicyError::new(
                    "unknown-field",
                    format!("selector carries unknown field {field:?}"),
                ));
            }
            if obligation && !OBJECT_SELECTOR_FIELDS.contains(&field.as_str()) {
                return Err(PolicyError::new(
                    "selector-misplaced",
                    format!("obligation selector cannot use {field:?}"),
                ));
            }
            if !obligation && field == "object_class" {
                return Err(PolicyError::new(
                    "selector-misplaced",
                    "fact selector cannot use \"object_class\"".to_string(),
                ));
            }
            // The label belongs to its field: judged here, in
            // pair order, with the reader's codes.
            check_label(value, &format!("selector value for {field:?}"))?;
        }
        // The evaluator never reads these fields, so an unknown
        // grant or window would fail open silently; the gate
        // refuses them with the reader's codes instead.
        if rule.permitted != "allowlisted-only" {
            return Err(PolicyError::new(
                "unknown-permitted",
                "permitted must be \"allowlisted-only\"".to_string(),
            ));
        }
        if rule.limit_window != "capture" {
            return Err(PolicyError::new(
                "unknown-window",
                "limit window must be \"capture\"".to_string(),
            ));
        }
        if let Some(obligation) = rule.obligation.as_ref() {
            if !OBLIGATION_STATUSES.contains(&obligation.status.as_str()) {
                return Err(PolicyError::new(
                    "unknown-status",
                    format!(
                        "obligation status {:?} is outside the frozen statuses",
                        obligation.status
                    ),
                ));
            }
            if let Some(clock) = obligation.clock.as_deref()
                && !super::exposure::CLOCK_DOMAINS.contains(&clock)
            {
                return Err(PolicyError::new(
                    "unknown-clock",
                    format!("obligation clock {clock:?} is outside the frozen domains"),
                ));
            }
            match (obligation.within.is_some(), obligation.clock.is_some()) {
                (true, false) => {
                    return Err(PolicyError::new(
                        "within-needs-clock",
                        "a duration obligation needs its declared clock".to_string(),
                    ));
                }
                (false, true) => {
                    return Err(PolicyError::new(
                        "clock-without-duration",
                        "an obligation clock needs a declared duration".to_string(),
                    ));
                }
                _ => {}
            }
        }
    }
    let mut seen_exceptions: HashSet<&str> = HashSet::with_capacity(policy.exceptions.len());
    let mut per_rule: HashMap<&str, usize> = HashMap::new();
    // Rule lookup hashes once: the exception loop below must not
    // rescan the rule list per exception.
    let rule_obligations: HashMap<&str, bool> = policy
        .rules
        .iter()
        .map(|rule| (rule.rule_id.as_str(), rule.obligation.is_some()))
        .collect();
    for exception in &policy.exceptions {
        // Echoed identities first, in document order, as the
        // reader parses them.
        check_paired_id(&exception.exception_id, "exception_id")?;
        check_paired_id(&exception.rule_id, "exception rule")?;
        // Order mirrors the reader: the field shape is checked
        // while building, before cross-references are judged.
        if !EXCEPTION_FIELDS.contains(&exception.field.as_str()) {
            if DEFERRED_SELECTOR_FIELDS.contains(&exception.field.as_str()) {
                return Err(PolicyError::new(
                    "deferred-field",
                    format!(
                        "exception field {:?} is deferred vocabulary",
                        exception.field
                    ),
                ));
            }
            return Err(PolicyError::new(
                "unknown-field",
                format!("exception field {:?} is unknown", exception.field),
            ));
        }
        // Order mirrors the reader: values bounds are judged
        // while building, before cross-references. The bound
        // keeps the evaluator's match-by-exception loop linear
        // in records for code-built policies too.
        if exception.values.is_empty() {
            return Err(PolicyError::new(
                "empty-values",
                "exception values must not be empty".to_string(),
            ));
        }
        if exception.values.len() > super::exposure::POLICY_MAX_EXCEPTION_VALUES {
            return Err(PolicyError::new(
                "too-many-values",
                format!(
                    "{} exception values exceed {}",
                    exception.values.len(),
                    super::exposure::POLICY_MAX_EXCEPTION_VALUES
                ),
            ));
        }
        // Labels follow their bounds, in array order, with the
        // reader's codes — mirroring the required-sources
        // block (emptiness, count, then element detail).
        for value in &exception.values {
            check_label(value, "exception value")?;
        }
        match rule_obligations.get(exception.rule_id.as_str()) {
            None => {
                return Err(PolicyError::new(
                    "dangling-exception",
                    format!("exception {:?} names no rule", exception.exception_id),
                ));
            }
            Some(true) => {
                return Err(PolicyError::new(
                    "obligation-exception",
                    format!(
                        "exception {:?} names obligation rule {:?}",
                        exception.exception_id, exception.rule_id
                    ),
                ));
            }
            Some(false) => {}
        }
        if !seen_exceptions.insert(exception.exception_id.as_str()) {
            return Err(PolicyError::new(
                "duplicate-exception",
                format!("exception id {:?} repeats", exception.exception_id),
            ));
        }
        let count = per_rule.entry(exception.rule_id.as_str()).or_insert(0);
        *count += 1;
        if *count > super::exposure::POLICY_MAX_EXCEPTIONS_PER_RULE {
            return Err(PolicyError::new(
                "too-many-exceptions",
                format!(
                    "rule {:?} exceeds {} exceptions",
                    exception.rule_id,
                    super::exposure::POLICY_MAX_EXCEPTIONS_PER_RULE
                ),
            ));
        }
    }
    Ok(())
}
