// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline authored-policy evaluation over persisted exposure records.
//!
//! A policy states, in finite enumerated selectors and exact
//! labels, which operations and object lifetimes an allowlist
//! admits; evaluation compares one verified capture bundle
//! against it and yields one [`PolicyResult`] per rule. There
//! is no learning: the same policy and bundle always yield
//! the same results, and observed activity never widens the
//! allowlist.
//!
//! Contract (frozen public text `docs/exposure-policy.md`
//! with the exposure catalog vocabularies):
//!
//! * Rules intersect: every rule sees every record, and an
//!   exception names exactly one rule, so covering one rule
//!   never silences another.
//! * A proved violation outranks unrelated loss but keeps
//!   the gap visible in `detail_gaps`, separate from the
//!   absent sources in `missing_sources`.
//! * An unknown selector value, a deferred-vocabulary
//!   field, a record that lacks a selected field, or a
//!   record carrying an unresolvable label is
//!   inconclusive, never an allowlist match.
//! * Conforming needs a sealed, settled capture with complete
//!   required sources; a censored capture is not teardown.
//! * Records from another capture never match: opaque ids
//!   compare only through the capture they arrive with.
//!
//! Invariants are enforced in deliberate layers: the policy
//! reader parses file shapes, the evaluation boundary refuses
//! incoherent records, the shared model gate judges structure
//! for file and code-built policies alike, and the output
//! backstop re-validates every emitted result against internal
//! bugs. Parsing, boundary, structure, and output each have
//! one owner; shared predicates live in exactly one place
//! (the printable-id shape sits in the model, used by reader
//! and gate alike).
//!
//! This evaluator proves policy compliance (no unexpected
//! operations), never collection liveness: that is the snapshot
//! verdict's job (`exposure_quality`). Conformance additionally
//! needs complete detail (known-zero loss, window cover per
//! observed subject and phase) from every source the rule
//! reasons over;
//! usable-but-lossy streams prove presence, never absence,
//! while matched violations escape that gate.
//!
//! The frozen label lists below transcribe catalog
//! `exposure_catalog_version 0.1.2`; the Python artifact
//! suite pins them against `profiles/exposure/catalog.json`
//! so drift fails loudly.
//!
//! This file takes `std`, the sibling model contract types
//! (`crate::model::exposure` and `crate::model::policy`,
//! themselves dependency-free), the verdict's usability rule,
//! and the capture layer's seal plus snapshot readers. Catalog
//! shapes still come only from the model, never shadowed here;
//! the capture imports feed the scope constructors with
//! verification artifacts (seal reports, terminal outcomes,
//! coverage evidence), which the constructors derive trust bits
//! from by fixed rules.

use super::exposure_quality::{COMPLETE, source_complete};
use super::profile_copy::CopyReadout;
use crate::capture::exposure_records::{
    RequiredSourceEvidence, SealError, SealReport, snapshot_bundle_data, verify_sealed_snapshot,
};
use crate::model::exposure::{
    ALL_CAPABILITIES, CHANNEL_STATUSES, CLOCK_DOMAINS, EXPOSURE_SOURCES, ExposureFact,
    ExposureObject, LIFECYCLE_STATUSES, OBJECT_CLASSES, PEER_CLASSES, POLICY_REASON_MAX_BYTES,
    POLICY_RESULTS, PolicyResult, SEMANTICS, WINDOW_CLOCK_DOMAIN, capability_sources, is_opaque_id,
    source_capability,
};
use crate::model::policy::{
    CopyDirection, CopyPolicy, DEFERRED_SELECTOR_FIELDS, Exception, POLICY_SCHEMA_VERSION_V2,
    Policy, Rule, validate_policy,
};
use std::collections::{HashMap, HashSet};

/// Evidence ids carried per result; longer lists note the rest.
const MAX_EVIDENCE_IDS: usize = 1024;
/// Detail lines carried per reason; longer lists note the rest.
const MAX_REASON_DETAILS: usize = 32;

/// One persisted operation record: the evaluation view over a sealed
/// [`ExposureFact`](crate::model::exposure::ExposureFact).
///
/// The sealed record carries intervals, epochs, and quality the
/// evaluator never reads; this view keeps exactly the fields one
/// rule match needs, plus the envelope capture id the sealed shape
/// does not carry. [`Fact::from_sealed`] is the one bridge from
/// sealed lines to evaluation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fact {
    /// Session-unique evidence handle.
    pub evidence_id: String,
    /// Capture the record belongs to.
    pub capture_id: String,
    /// Catalog source entry.
    pub source_id: String,
    /// Owning capability, when the producer states it.
    pub capability: Option<String>,
    /// Record semantics class.
    pub semantics: String,
    /// Peer class; frozen labels only.
    pub peer_class: String,
    /// Clock domain of the observation.
    pub clock_domain: String,
    /// Deferred-vocabulary fields stay optional and unusable.
    pub kind: Option<String>,
    /// Deferred-vocabulary fields stay optional and unusable.
    pub direction: Option<String>,
    /// Deferred-vocabulary fields stay optional and unusable.
    pub caller_class: Option<String>,
}

impl Fact {
    /// Project a sealed fact into its evaluation view.
    ///
    /// The capture id comes from the sealed envelope, which the
    /// sealed shape does not carry; the capability derives from the
    /// source through the catalog map. Deferred labels project when
    /// present. The projection is total and infallible: malformed
    /// sealed content can only make rules inconclusive downstream,
    /// never panic here.
    pub fn from_sealed(fact: &ExposureFact, capture_id: &str) -> Self {
        let held = |label: &str| {
            if label.is_empty() {
                None
            } else {
                Some(label.to_string())
            }
        };
        Self {
            evidence_id: fact.evidence_id.clone(),
            capture_id: capture_id.to_string(),
            source_id: fact.source_id.clone(),
            capability: source_capability(&fact.source_id).map(str::to_string),
            semantics: fact.semantics.clone(),
            peer_class: fact.peer_class.clone(),
            clock_domain: fact.clock_domain.clone(),
            kind: held(&fact.kind),
            direction: held(&fact.direction),
            caller_class: held(&fact.caller_class),
        }
    }
}

/// One persisted object record: the evaluation view over a sealed
/// [`ExposureObject`](crate::model::exposure::ExposureObject).
///
/// Sealed objects carry namespace, state, and boundary claims the
/// evaluator never reads; this view keeps the identity, class,
/// origin, status, and measured durations. [`Object::from_sealed`]
/// is the one bridge from sealed lines to evaluation input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// Session-local opaque token; never a physical address.
    pub object_token: String,
    /// Lineage generation.
    pub generation: u64,
    /// Capture the record belongs to.
    pub capture_id: String,
    /// Frozen object class.
    pub object_class: String,
    /// Catalog source that first observed the object.
    pub origin_source: String,
    /// Current lifecycle status.
    pub lifecycle_status: String,
    /// Elapsed boundary duration, when measured.
    pub elapsed: Option<u64>,
    /// Clock the elapsed duration is measured in.
    pub elapsed_clock: Option<String>,
    /// True when the session records identity, loss, or missed
    /// events against this object: its observed status cannot
    /// prove a verdict either way.
    pub uncertain: bool,
}

impl Object {
    /// Project a sealed object into its evaluation view.
    ///
    /// The capture id comes from the sealed envelope. Durations
    /// stay unmeasured here: sealed objects carry state, not
    /// elapsed boundary times, so duration obligations over
    /// projected objects report missing elapsed time
    /// (inconclusive) until the lineage pipeline measures them.
    pub fn from_sealed(object: &ExposureObject, capture_id: &str) -> Self {
        let gaps = &object.uncertainty;
        Self {
            object_token: object.object_token.clone(),
            generation: object.generation,
            capture_id: capture_id.to_string(),
            object_class: object.object_class.clone(),
            origin_source: object.origin_source.clone(),
            lifecycle_status: object.lifecycle_status.clone(),
            elapsed: None,
            elapsed_clock: None,
            uncertain: gaps.alias_unknown
                || gaps.reuse_unknown
                || gaps.loss_unknown
                || gaps.events_missed,
        }
    }
}

/// One source's verification evidence feeding a scope.
///
/// The catalog source plus the snapshot's per-source coverage
/// outcome, reused (not copied) from the seal layer. Usability
/// derives from status, presence, and channel usability through
/// the single [`source_complete`](super::exposure_quality::source_complete)
/// rule, never passed as a bare flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SourceEvidence {
    /// Catalog source entry.
    pub source: String,
    /// Snapshot coverage outcome for that source.
    pub evidence: RequiredSourceEvidence,
}

/// One source's standing in a verified scope: usable means
/// some channel carries evidence; detail-complete means
/// complete-detail rows cover the capture window, which
/// absence claims additionally need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ScopeStanding {
    usable: bool,
    detail_complete: bool,
}

/// Verified capture scope: seal, settlement, applicability,
/// and per-source usability derived from verification artifacts
/// — never bare caller flags. Fields are private so a scope only
/// exists through [`VerifiedScope::attest`], which derives every
/// trust bit by fixed rules: `sealed` from the seal report's
/// commitment-verified bit (a recomputed version-3 metadata
/// commitment, never the v1 event digest alone), `settled` from
/// a complete terminal with known-zero loss on a finalized
/// capture, usability from the per-source evidence.
/// `attest` is crate-private: in-crate tests build scopes from
/// genuine verification artifacts, while production builds
/// bundles through [`EvalInput::from_snapshot`], which binds
/// records to the verified bytes. The remaining parameters
/// (`scope_id`, `capture_id`, `platform_cell`, `profile`) are join
/// keys naming which policy evaluates which run, not trust bits;
/// forging them misroutes an evaluation but can never upgrade its
/// trust. Scopes run on the schema-defined capture-window frame,
/// which needs no field because no other frame can occur.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct VerifiedScope {
    scope_id: String,
    capture_id: String,
    sealed: bool,
    settled: bool,
    platform_cell: String,
    profile: Option<String>,
    source_profiles: Vec<(String, Option<String>)>,
    sources: Vec<(String, ScopeStanding)>,
}

/// Scope attestation refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeError {
    /// Human detail.
    pub message: String,
}

impl VerifiedScope {
    /// Attest a capture scope from verification artifacts.
    ///
    /// The seal report, terminal status, finalization bit, and
    /// per-source evidence come from the capture verifier (seal
    /// gate, settlement gate, quality gate); the constructor
    /// derives the trust bits and refuses incoherent input
    /// (unknown terminal status, unknown source, contradictory
    /// usability for one source). Unsealed or unsettled captures
    /// attest fine with their weaker bits: the evaluator, not the
    /// constructor, decides what weaker scopes can prove.
    /// Settlement needs a complete terminal with known-zero
    /// loss on a finalized capture: a complete reading on an
    /// open capture, or one that reports (or hides) loss,
    /// settles nothing.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn attest(
        scope_id: String,
        capture_id: String,
        seal: &SealReport,
        terminal_status: &str,
        terminal_loss: Option<u64>,
        finalized: bool,
        platform_cell: String,
        profile: Option<String>,
        source_profiles: Vec<(String, Option<String>)>,
        sources: Vec<SourceEvidence>,
    ) -> Result<Self, ScopeError> {
        if !CHANNEL_STATUSES.contains(&terminal_status) {
            return Err(ScopeError {
                message: format!(
                    "terminal status {terminal_status:?} is outside the frozen statuses"
                ),
            });
        }
        // Join keys carry opaque shapes: they route evaluations
        // and echo into mismatch errors, so free-form text refuses
        // here rather than smuggling controls downstream.
        for (field, value) in [
            ("scope_id", scope_id.as_str()),
            ("capture_id", capture_id.as_str()),
            ("platform_cell", platform_cell.as_str()),
        ] {
            if !is_opaque_id(value) {
                return Err(ScopeError {
                    message: format!("scope {field} {value:?} is not opaque"),
                });
            }
        }
        if let Some(pin) = &profile
            && !is_opaque_id(pin)
        {
            return Err(ScopeError {
                message: format!("scope profile {pin:?} is not opaque"),
            });
        }
        let mut bound: Vec<(String, Option<String>)> = Vec::with_capacity(source_profiles.len());
        for (source, pin) in &source_profiles {
            if !EXPOSURE_SOURCES.contains(&source.as_str()) {
                return Err(ScopeError {
                    message: format!("binding {source:?} is outside the catalog"),
                });
            }
            if let Some(pin) = pin
                && !is_opaque_id(pin)
            {
                return Err(ScopeError {
                    message: format!("scope binding {pin:?} is not opaque"),
                });
            }
            match bound.iter().find(|(name, _)| name == source) {
                Some((_, known)) if *known != *pin => {
                    return Err(ScopeError {
                        message: format!("source {source:?} attested contradictory bindings",),
                    });
                }
                Some(_) => {}
                None => bound.push((source.clone(), pin.clone())),
            }
        }
        let mut resolved: Vec<(String, ScopeStanding)> = Vec::with_capacity(sources.len());
        for entry in &sources {
            if !EXPOSURE_SOURCES.contains(&entry.source.as_str()) {
                return Err(ScopeError {
                    message: format!("source {:?} is outside the catalog", entry.source),
                });
            }
            let usable = source_complete(
                &entry.evidence.status,
                entry.evidence.present,
                entry.evidence.quality_usable,
            );
            let detail_complete = entry.evidence.detail_complete;
            // Detail-complete implies usable (detail is a
            // channel): anything else is incoherent evidence.
            if detail_complete && !usable {
                return Err(ScopeError {
                    message: format!(
                        "source {:?} claims complete detail without usable evidence",
                        entry.source
                    ),
                });
            }
            let standing = ScopeStanding {
                usable,
                detail_complete,
            };
            match resolved.iter().find(|(name, _)| name == &entry.source) {
                Some((_, known)) if *known != standing => {
                    return Err(ScopeError {
                        message: format!(
                            "source {:?} attested contradictory standings",
                            entry.source
                        ),
                    });
                }
                Some(_) => {}
                None => resolved.push((entry.source.clone(), standing)),
            }
        }
        Ok(Self {
            scope_id,
            capture_id,
            sealed: seal.commitment_verified(),
            settled: terminal_status == COMPLETE && terminal_loss == Some(0) && finalized,
            platform_cell,
            profile,
            source_profiles: bound,
            sources: resolved,
        })
    }

    /// True when the source is present with usable evidence.
    fn usable(&self, source: &str) -> bool {
        self.sources
            .iter()
            .any(|(name, standing)| name == source && standing.usable)
    }

    /// True when the source's detail stream completed cleanly:
    /// known-zero loss over window-covering rows per observed
    /// (subject, phase) group, with no conflicting row and no
    /// session-level detail loss. The absence-soundness gate.
    fn detail_complete(&self, source: &str) -> bool {
        self.sources
            .iter()
            .any(|(name, standing)| name == source && standing.detail_complete)
    }

    /// Absence is proved only by a sealed, settled capture;
    /// anything weaker leaves non-observation unproved.
    fn absence_proved(&self) -> bool {
        self.sealed && self.settled
    }
}

fn seal_scope_error(err: &SealError) -> ScopeError {
    ScopeError {
        message: format!("snapshot {}: {}", err.what, err.message),
    }
}

/// One offline evaluation bundle: a verified scope plus records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalInput {
    /// Verified capture scope.
    scope: VerifiedScope,
    /// Operation records.
    facts: Vec<Fact>,
    /// Object records.
    objects: Vec<Object>,
}

impl EvalInput {
    /// Operation records in replay order (read-only).
    pub fn facts(&self) -> &[Fact] {
        &self.facts
    }

    /// Object records in session order (read-only).
    pub fn objects(&self) -> &[Object] {
        &self.objects
    }

    /// Build an evaluation bundle straight from snapshot bytes.
    ///
    /// This is the production seam from sealed evidence to
    /// evaluation: it verifies the seal over the bytes, replays
    /// the fact lines and session objects into records bound to
    /// the snapshot's own capture id, and derives the scope
    /// (seal, settlement, usability, platform, per-source
    /// profiles) from the same bytes. Unverified bytes refuse:
    /// records never bind to a seal that did not verify. The
    /// session must carry an exposure-lineage session version:
    /// a legacy session with a fabricated exposure section is
    /// not an exposure capture, so it refuses rather than
    /// evaluating borrowed rows. The platform must be unanimous across
    /// coverage rows; a mixed run has no single platform, so it
    /// refuses rather than letting the caller pick one. Profiles
    /// bind per source instead: mixed profiles attest with no
    /// unanimous pin, and the evaluator (not the constructor)
    /// decides what each policy form can prove on them. The only
    /// caller input is `scope_id`, the policy identity for the
    /// evaluation join. The snapshot parses twice total: once
    /// for the seal, once for the combined scope/facts/objects
    /// read.
    pub fn from_snapshot(snapshot: &str, scope_id: String) -> Result<Self, ScopeError> {
        let seal = verify_sealed_snapshot(snapshot).map_err(|err| seal_scope_error(&err))?;
        if !seal.verified() {
            return Err(ScopeError {
                message: "snapshot unverified: records cannot bind".to_string(),
            });
        }
        // The bundle reader owns the version gate (between
        // shapes and record content); anything returned here
        // already carries an exposure-lineage session version.
        let bundle = snapshot_bundle_data(snapshot).map_err(|err| seal_scope_error(&err))?;
        let inputs = bundle.inputs;
        let platform_cell = sole_string(&inputs.platforms, "platform_cell")?;
        let profile = unanimous_string(&inputs.profiles);
        let evidence = inputs
            .sources
            .into_iter()
            .map(|(source, evidence)| SourceEvidence { source, evidence })
            .collect();
        let scope = VerifiedScope::attest(
            scope_id,
            inputs.session_id.clone(),
            &seal,
            &inputs.terminal_status,
            inputs.terminal_loss,
            inputs.finalized,
            platform_cell,
            profile,
            inputs.source_profiles,
            evidence,
        )?;
        let mut facts = Vec::new();
        for fact in &bundle.facts {
            facts.push(Fact::from_sealed(fact, &inputs.session_id));
        }
        let mut objects = Vec::new();
        for object in &bundle.objects {
            objects.push(Object::from_sealed(object, &inputs.session_id));
        }
        Ok(Self {
            scope,
            facts,
            objects,
        })
    }
}

/// Policy-wide views precomputed once per evaluation and
/// shared by every rule: required-source membership, missing
/// sources, and capture-level detail gaps.
struct RuleContext<'a> {
    missing: &'a [String],
    detail_gaps: &'a [String],
    required: &'a HashSet<&'a str>,
}

/// Detail gaps blocking one rule's absence claim.
///
/// The required gaps plus every resolution source usable
/// without complete detail: absence needs complete evidence
/// from each source the rule reasons over, not just the
/// required ones. Sorted with duplicates collapsed, so
/// emission never depends on resolution order.
fn rule_detail_gaps(input: &EvalInput, detail_gaps: &[String], implied: &[&str]) -> Vec<String> {
    let mut gaps: Vec<String> = detail_gaps.to_vec();
    for source in implied {
        if input.scope.usable(source) && !input.scope.detail_complete(source) {
            gaps.push(source.to_string());
        }
    }
    gaps.sort();
    gaps.dedup();
    gaps
}

fn sole_string(values: &[String], what: &str) -> Result<String, ScopeError> {
    if let [only] = values {
        return Ok(only.clone());
    }
    Err(ScopeError {
        message: format!("snapshot {what} is not unanimous across coverage rows"),
    })
}

/// The unanimous value, or `None` when rows disagree or no row
/// states one: mixed profiles attest without a pin rather
/// than refusing, and the evaluator decides per policy form.
fn unanimous_string(values: &[String]) -> Option<String> {
    if let [only] = values {
        Some(only.clone())
    } else {
        None
    }
}

/// Binding-blocked sources for one rule under a versioned policy.
///
/// A rule depends on its implied sources plus every required
/// source; each depended source needs an authored binding and
/// a matching capture binding. Returns the sorted blocked
/// list with per-source causes, or `None` when every depended
/// source binds. Legacy policies skip this gate: their single
/// pin is checked whole-input at evaluation entry.
fn binding_blocked(
    policy: &Policy,
    input: &EvalInput,
    implied: &[&str],
    required: &HashSet<&str>,
) -> Option<Vec<(String, String)>> {
    if policy.form != POLICY_SCHEMA_VERSION_V2 {
        return None;
    }
    let mut depended: Vec<&str> = implied.to_vec();
    depended.extend(required.iter().copied());
    depended.sort();
    depended.dedup();
    let mut blocked = Vec::new();
    for source in depended {
        let authored = policy
            .source_profiles
            .iter()
            .find(|(bound, _)| bound == source)
            .map(|(_, pin)| pin);
        let Some(pinned) = authored else {
            blocked.push((source.to_string(), "authored binding missing".to_string()));
            continue;
        };
        match input
            .scope
            .source_profiles
            .iter()
            .find(|(bound, _)| bound == source)
        {
            None => blocked.push((source.to_string(), "capture binding missing".to_string())),
            Some((_, None)) => {
                blocked.push((source.to_string(), "ambiguous across rows".to_string()))
            }
            Some((_, Some(carried))) if carried != pinned => {
                blocked.push((source.to_string(), "profile mismatch".to_string()))
            }
            Some(_) => {}
        }
    }
    if blocked.is_empty() {
        None
    } else {
        Some(blocked)
    }
}

/// Full evaluation: per-rule results plus capture-level notes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evaluation {
    /// Per-rule results, sorted by rule id.
    pub results: Vec<PolicyResult>,
    /// Worst-of aggregate outcome.
    pub overall: String,
    /// Capture-scoped facts no rule selected, shown separately.
    pub unselected_evidence: Vec<String>,
    /// Records refused for belonging to another capture.
    pub refused_cross_capture: usize,
}

/// Evaluation refusal (wrong scope bundle, never a guess).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvalError {
    /// Human detail; callers match on construction, never text.
    pub message: String,
}

impl std::fmt::Display for EvalError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for EvalError {}

fn vocab(field: &str) -> Option<&'static [&'static str]> {
    match field {
        "capability" => Some(&ALL_CAPABILITIES[..]),
        "source_id" => Some(&EXPOSURE_SOURCES[..]),
        "semantics" => Some(&SEMANTICS[..]),
        "peer_class" => Some(&PEER_CLASSES[..]),
        "clock_domain" => Some(&CLOCK_DOMAINS[..]),
        "object_class" => Some(&OBJECT_CLASSES[..]),
        _ => None,
    }
}

fn is_deferred(field: &str) -> bool {
    DEFERRED_SELECTOR_FIELDS.contains(&field)
}

fn fact_field<'a>(fact: &'a Fact, field: &str) -> Option<&'a str> {
    match field {
        "capability" => fact.capability.as_deref(),
        "source_id" => Some(fact.source_id.as_str()),
        "semantics" => Some(fact.semantics.as_str()),
        "peer_class" => Some(fact.peer_class.as_str()),
        "clock_domain" => Some(fact.clock_domain.as_str()),
        "kind" => fact.kind.as_deref(),
        "direction" => fact.direction.as_deref(),
        "caller_class" => fact.caller_class.as_deref(),
        _ => None,
    }
}

/// Sort, dedupe, and cap an id list, noting the remainder.
fn cap_list(mut ids: Vec<String>, max: usize) -> (Vec<String>, usize) {
    ids.sort();
    ids.dedup();
    let rest = ids.len().saturating_sub(max);
    ids.truncate(max);
    (ids, rest)
}

/// Merge capped evidence groups without letting one group
/// displace another: each group keeps its capped share,
/// then the union sorts and dedupes like a single list.
/// Reason counts stay exact regardless of truncation.
fn merge_evidence(groups: Vec<Vec<String>>) -> Vec<String> {
    let mut out = Vec::new();
    for group in groups {
        let (capped, _) = cap_list(group, MAX_EVIDENCE_IDS);
        out.extend(capped);
    }
    out.sort();
    out.dedup();
    out
}

/// Rendered evidence-list budget in bytes, suffix included:
/// every reason carries at most four lists plus measured
/// fixed text (see the proof below), so 160 per list keeps
/// every reason under [`POLICY_REASON_MAX_BYTES`]. Bytes,
/// not chars: the model bound counts bytes, and labels may
/// carry multibyte text.
const MAX_RENDER_LIST_BYTES: usize = 160;
/// Longest single rendered item in bytes; longer items cut with a
/// marker at a character boundary.
const MAX_RENDER_ITEM_BYTES: usize = 128;

// Budget proof: four capped lists plus 367 measured fixed
// bytes fit the model reason bound. Fixed counts rule ids at
// their 64-byte gate bound, status labels at 11 (longest
// closed status), `limit_max` at 20 digits (u64 author
// input), and record counts at 10 digits each (past that is
// billions of live structs; the output backstop still
// refuses any reason that exceeds the bound). The
// inconclusive arm renders at most two lists, so its
// within-limit hit suffix (83 bytes worst case at the same
// digit bounds) stays inside the 367 envelope. The assert
// trips when the per-list budget constant changes; a fifth
// list, longer template text, looser id bounds, or wider
// vocabularies need a manual recount here, with the
// backstop enforcing at runtime meanwhile.
const _: () = assert!(4 * MAX_RENDER_LIST_BYTES + 367 <= POLICY_REASON_MAX_BYTES);

/// Render capped ids within a byte budget, folding overflow into
/// `(+N more)`. Count caps alone cannot bound reasons: 1024
/// capped ids still exceed the model reason bound. The total
/// never exceeds the budget, suffix included: shown ids give
/// way so the overflow count keeps full precision.
fn render_list(ids: &[String], rest: usize) -> String {
    fn cut(item: &str) -> String {
        if item.len() <= MAX_RENDER_ITEM_BYTES {
            return item.to_string();
        }
        let mut end = MAX_RENDER_ITEM_BYTES;
        while end > 0 && !item.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}[...]", &item[..end])
    }
    let mut pieces: Vec<String> = Vec::new();
    let mut used = 0usize;
    for id in ids {
        let piece = cut(id);
        let extra = piece.len() + if pieces.is_empty() { 0 } else { 2 };
        // Reserve room for a " (+N more)" suffix.
        if used + extra + 16 > MAX_RENDER_LIST_BYTES {
            break;
        }
        used += extra;
        pieces.push(piece);
    }
    let mut more = rest + (ids.len() - pieces.len());
    if more == 0 {
        return pieces.join(", ");
    }
    loop {
        let joined = pieces.join(", ");
        let rendered = format!("{joined} (+{more} more)");
        if rendered.len() <= MAX_RENDER_LIST_BYTES {
            return rendered;
        }
        if pieces.pop().is_none() {
            return rendered;
        }
        more += 1;
    }
}

/// Evaluate every rule of `policy` against one capture bundle.
///
/// Rules evaluate independently over the same records; the
/// returned results sort by rule id so authoring order never
/// changes the output. Records from another capture are
/// refused, never matched.
pub fn evaluate(policy: &Policy, input: &EvalInput) -> Result<Evaluation, EvalError> {
    // Code-built policies face the same structural gate as files:
    // misplaced selectors, deferred exception fields, non-target
    // obligations, and over-count rules refuse here instead of
    // evaluating into misleading verdicts.
    validate_policy(policy).map_err(|err| EvalError {
        message: format!("policy {}: {}", err.code, err.message),
    })?;
    if policy.subject_scope != input.scope.scope_id {
        return Err(EvalError {
            message: format!(
                "scope mismatch: policy wants '{}', input carries '{}'",
                policy.subject_scope, input.scope.scope_id
            ),
        });
    }
    if policy.platform != input.scope.platform_cell {
        return Err(EvalError {
            message: format!(
                "platform mismatch: policy targets '{}', input ran on '{}'",
                policy.platform, input.scope.platform_cell
            ),
        });
    }
    // Unanimity moved from construction to here: a legacy
    // policy pins one profile, so a capture without one
    // refuses the whole input; versioned policies bind
    // per-source instead and skip this gate.
    if policy.form == POLICY_SCHEMA_VERSION_V2 {
        // Per-rule binding gates below own versioned profile
        // agreement; nothing whole-input refuses here.
    } else if let Some(pin) = &input.scope.profile {
        if policy.profile != *pin {
            return Err(EvalError {
                message: format!(
                    "profile mismatch: policy pins '{}', input carries '{}'",
                    policy.profile, pin
                ),
            });
        }
    } else {
        return Err(EvalError {
            message: format!(
                "profile mismatch: legacy policy pins '{}', input carries no unanimous profile",
                policy.profile
            ),
        });
    }
    // Record-identity boundary: every handle the results echo
    // must already be model-valid, so evaluation output always
    // passes model validation. Malformed records refuse here
    // instead of producing unrenderable results.
    //
    // Handles must also be unique per capture: two records from
    // one capture sharing one evidence id could mask a violation
    // as a covered deviation, so duplicates refuse as corrupt
    // input, never a verdict. Equal handles from different
    // captures are legitimate: the cross-capture filter below
    // keeps only this scope's records. Hash sets keep the
    // boundary linear in the bundle.
    let mut seen_ids: HashSet<(&str, &str)> = HashSet::with_capacity(input.facts.len());
    for fact in &input.facts {
        if !is_opaque_id(&fact.evidence_id) {
            return Err(EvalError {
                message: format!("evidence id {:?} is not opaque", fact.evidence_id),
            });
        }
        let handle = (fact.capture_id.as_str(), fact.evidence_id.as_str());
        if !seen_ids.insert(handle) {
            return Err(EvalError {
                message: format!("evidence id {:?} repeats", fact.evidence_id),
            });
        }
        for (field, value) in [
            ("source_id", fact.source_id.as_str()),
            ("semantics", fact.semantics.as_str()),
            ("peer_class", fact.peer_class.as_str()),
            ("clock_domain", fact.clock_domain.as_str()),
        ] {
            if value.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(EvalError {
                    message: format!("fact {field} carries control characters"),
                });
            }
        }
        for (field, value) in [
            ("capability", fact.capability.as_deref()),
            ("kind", fact.kind.as_deref()),
            ("direction", fact.direction.as_deref()),
            ("caller_class", fact.caller_class.as_deref()),
        ] {
            if let Some(text) = value
                && text.bytes().any(|byte| byte.is_ascii_control())
            {
                return Err(EvalError {
                    message: format!("fact {field} carries control characters"),
                });
            }
        }
    }
    let mut seen_refs: HashSet<(&str, String)> = HashSet::with_capacity(input.objects.len());
    for object in &input.objects {
        // The token and the joined echo are checked separately:
        // an empty token refuses here, a model-valid long token
        // passes, and a joined echo past the output bound
        // degrades per object to a counted note below.
        if object.object_token.is_empty() || !is_opaque_id(&object.object_token) {
            return Err(EvalError {
                message: "object token is not opaque".to_string(),
            });
        }
        let reference = (object.capture_id.as_str(), object_ref(object));
        if !seen_refs.insert(reference) {
            return Err(EvalError {
                message: "object reference repeats".to_string(),
            });
        }
        for (field, value) in [
            ("origin_source", object.origin_source.as_str()),
            ("object_class", object.object_class.as_str()),
            ("lifecycle_status", object.lifecycle_status.as_str()),
        ] {
            if value.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(EvalError {
                    message: format!("object {field} carries control characters"),
                });
            }
        }
        if let Some(clock) = object.elapsed_clock.as_deref()
            && clock.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(EvalError {
                message: "object elapsed_clock carries control characters".to_string(),
            });
        }
    }
    // No scope-clock check here: the clock is a private field set
    // only by attestation to the schema-defined window frame, so a
    // re-check could never fail.
    let mut refused = 0usize;
    let facts: Vec<&Fact> = input
        .facts
        .iter()
        .filter(|fact| {
            if fact.capture_id == input.scope.capture_id {
                true
            } else {
                refused += 1;
                false
            }
        })
        .collect();
    let objects: Vec<&Object> = input
        .objects
        .iter()
        .filter(|object| {
            if object.capture_id == input.scope.capture_id {
                true
            } else {
                refused += 1;
                false
            }
        })
        .collect();
    let mut missing: Vec<String> = policy
        .required_sources
        .iter()
        .filter(|source| !input.scope.usable(source))
        .cloned()
        .collect();
    missing.sort();
    missing.dedup();
    // Detail gaps: required sources usable enough to observe
    // but without a complete detail stream (known-zero loss over
    // window-covering rows). Absence claims cannot settle over
    // them (loss is never converted to zero), while proved
    // violations still report.
    let mut detail_gaps: Vec<String> = policy
        .required_sources
        .iter()
        .filter(|source| input.scope.usable(source) && !input.scope.detail_complete(source))
        .cloned()
        .collect();
    detail_gaps.sort();
    detail_gaps.dedup();
    // Required-source membership settles once: per-rule resolution
    // probes the set instead of scanning the list, and exceptions
    // index by rule once, so evaluation stays linear in rules
    // times records up to log factors from id sorting (per-rule
    // covered, unknown, unexpected, duration, gap, exception,
    // evidence, and reason-details lists; pass-level missing,
    // detail, result, and unselected lists) and one binary
    // search per matched id against its covered set.
    let required: HashSet<&str> = policy.required_sources.iter().map(String::as_str).collect();
    let mut by_rule: HashMap<&str, Vec<&Exception>> = HashMap::new();
    for exc in &policy.exceptions {
        by_rule.entry(exc.rule_id.as_str()).or_default().push(exc);
    }
    let ctx = RuleContext {
        missing: &missing,
        detail_gaps: &detail_gaps,
        required: &required,
    };
    let mut results = Vec::with_capacity(policy.rules.len());
    // Matched ids hash as they arrive: membership only feeds
    // the unselected filter below, so no ordering survives.
    let mut matched_all: HashSet<String> = HashSet::new();
    for rule in &policy.rules {
        let (result, matched) = if rule.obligation.is_some() {
            eval_obligation_rule(policy, input, &objects, &ctx, rule)
        } else {
            let exceptions = by_rule
                .get(rule.rule_id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            eval_fact_rule(policy, input, &facts, &ctx, exceptions, rule)
        };
        matched_all.extend(matched);
        results.push(result);
    }
    results.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));
    let mut unselected: Vec<String> = facts
        .iter()
        .map(|fact| fact.evidence_id.clone())
        .filter(|id| !matched_all.contains(id))
        .collect();
    unselected.sort();
    // Output backstop: every result validates before return, so a
    // mutated policy or record can never smuggle an invalid result
    // past the input checks. A failure names the rule and the
    // model rejection. Too-wide references degrade to counted
    // notes upstream instead of failing here; this catches
    // whatever the layers above missed (mutated inputs, reason
    // overflow) loudly rather than emitting invalid output.
    for result in &results {
        result.validate().map_err(|err| EvalError {
            message: format!(
                "result for rule '{}' failed output validation ({err})",
                result.rule_id
            ),
        })?;
    }
    Ok(Evaluation {
        overall: aggregate(&results).to_string(),
        results,
        unselected_evidence: unselected,
        refused_cross_capture: refused,
    })
}

/// One directional cap over retained repeated CPU work. Positive evidence
/// can prove an overage under loss. Conformity also needs complete coverage
/// and an exercised direction, even on a quiet but otherwise valid capture.
pub(crate) fn evaluate_copy(
    policy: &CopyPolicy,
    copy: &CopyReadout,
) -> Result<Evaluation, EvalError> {
    let retained = copy.capture.retained;
    let (direction, bytes) = match policy.direction {
        CopyDirection::OriginalToBounce => (
            "original_to_bounce",
            retained.map(|n| n.original_to_bounce_bytes),
        ),
        CopyDirection::BounceToOriginal => (
            "bounce_to_original",
            retained.map(|n| n.bounce_to_original_bytes),
        ),
    };
    let provenance = if policy.synthetic {
        "synthetic"
    } else {
        "live"
    };
    let max = policy.max_bytes;
    let refusal = copy.capture.refusal.map(|r| r.code()).unwrap_or("complete");
    let (result, detail) = if copy.synthetic != Some(policy.synthetic) {
        (
            "inconclusive",
            format!("unverified or mismatched provenance ({refusal})"),
        )
    } else if copy
        .source
        .as_ref()
        .is_none_or(|s| s.profile != policy.profile_id)
    {
        (
            "inconclusive",
            format!("missing or mismatched source profile ({refusal})"),
        )
    } else if let Some(amount) = bytes.filter(|&n| n > 0 && copy.positive_capture_bound) {
        let exceeds = amount > u128::from(max);
        match copy.capture.refusal {
            Some(_) => (
                if exceeds { "violates" } else { "inconclusive" },
                format!("retained lower bound {amount} bytes ({refusal})"),
            ),
            None => (
                if exceeds { "violates" } else { "conforms" },
                format!("complete total {amount} bytes"),
            ),
        }
    } else {
        (
            "inconclusive",
            format!("no qualified exercise of this direction ({refusal})"),
        )
    };
    let result = PolicyResult {
        rule_id: policy.rule_id.clone(),
        scope_id: "guest-wide".into(),
        result: result.into(),
        evidence_ids: Vec::new(),
        missing_sources: Vec::new(),
        detail_gaps: Vec::new(),
        exceptions_applied: Vec::new(),
        clock_domain: WINDOW_CLOCK_DOMAIN.into(),
        reason: format!(
            "guest-wide capture {direction}, {provenance} profile {}, cap {max} bytes, {detail}",
            policy.profile_id
        ),
    };
    result.validate().map_err(|err| EvalError {
        message: format!("copy policy result failed output validation ({err})"),
    })?;
    Ok(Evaluation {
        overall: result.result.clone(),
        results: vec![result],
        unselected_evidence: Vec::new(),
        refused_cross_capture: 0,
    })
}

/// Worst-of aggregate: violates, then inconclusive (an
/// unavailable required source counts here), then
/// deviates_known, then conforms. An unrecognized outcome ranks
/// with inconclusive: only the exact `conforms` label conforms,
/// so a hand-built or future result can never smuggle a pass.
pub fn aggregate(results: &[PolicyResult]) -> &'static str {
    // No results is no claim: an empty evaluation never conforms.
    if results.is_empty() {
        return "inconclusive";
    }
    let mut level = 0;
    for result in results {
        let rank = match result.result.as_str() {
            "violates" => 3,
            "inconclusive" | "unavailable" => 2,
            "deviates_known" => 1,
            "conforms" => 0,
            _ => 2,
        };
        level = level.max(rank);
    }
    match level {
        3 => "violates",
        2 => "inconclusive",
        1 => "deviates_known",
        _ => "conforms",
    }
}

/// Strict exit for an aggregate outcome: proved violation is
/// 5, incomplete required evidence is 4, otherwise 0. An
/// unknown outcome refuses with 2 rather than guessing.
pub fn strict_exit(overall: &str) -> i32 {
    if !POLICY_RESULTS.contains(&overall) {
        return 2;
    }
    match overall {
        "violates" => 5,
        "inconclusive" | "unavailable" => 4,
        _ => 0,
    }
}

/// Disclosure suffix for proved hits whose references cannot
/// fit the bounded output; empty when every hit reported.
/// Counted, never truncated away, so the fact survives note
/// capping in every arm.
fn unreportable_suffix(unreportable: u64) -> String {
    if unreportable == 0 {
        String::new()
    } else {
        format!("; {unreportable} unreportable object hits need emission")
    }
}

fn unavailable_reason(
    rule_id: &str,
    missing: &[String],
    gaps: &[String],
    unreportable: u64,
) -> String {
    format!(
        "rule '{rule_id}': required sources unavailable: [{}]{}{}; next: re-run with the required collection admitted",
        render_list(missing, 0),
        unreportable_suffix(unreportable),
        gap_suffix(gaps)
    )
}

fn inconclusive_reason(
    rule_id: &str,
    mut details: Vec<String>,
    gaps: &[String],
    unreportable: u64,
    hits: &str,
) -> String {
    details.sort();
    details.dedup();
    let rest = details.len().saturating_sub(MAX_REASON_DETAILS);
    details.truncate(MAX_REASON_DETAILS);
    let rendered = render_list(&details, rest);
    // Gaps render outside the truncated details so diagnostic
    // notes can never squeeze them under `(+N more)`. The
    // within-limit hit count rides along for the same reason:
    // its leading digit would otherwise sort first and evict
    // the causal notes that explain this outcome.
    let tail = format!(
        "{hits}{}{}",
        unreportable_suffix(unreportable),
        gap_suffix(gaps)
    );
    if rendered.is_empty() {
        format!(
            "rule '{rule_id}': cannot resolve{tail}; next: re-run with complete observation or narrow the rule to frozen labels"
        )
    } else {
        format!(
            "rule '{rule_id}': cannot resolve: {rendered}{tail}; next: re-run with complete observation or narrow the rule to frozen labels"
        )
    }
}

fn missing_suffix(missing: &[String]) -> String {
    if missing.is_empty() {
        String::new()
    } else {
        format!(
            "; required sources unavailable: [{}]",
            render_list(missing, 0)
        )
    }
}

/// Suffix naming the rule's detail gaps; empty when the rule
/// reasons over fully detailed sources. Gaps are disjoint
/// from absent sources by construction (absent means
/// unusable, gapped means usable but detail-incomplete), so
/// no filtering against the absent list is needed.
fn gap_suffix(gaps: &[String]) -> String {
    if gaps.is_empty() {
        String::new()
    } else {
        format!("; complete detail missing for: [{}]", render_list(gaps, 0))
    }
}

/// Within-limit unexpected records for an inconclusive fact
/// reason; empty when every record was expected. Rendered
/// outside the truncated details (see [`inconclusive_reason`]).
fn unexpected_suffix(unexpected: usize, limit_max: u64) -> String {
    if unexpected == 0 {
        String::new()
    } else {
        format!("; {unexpected} unexpected records ({unexpected} of max {limit_max} allowed)")
    }
}

/// Within-limit obligation misses for an inconclusive
/// obligation reason; empty when nothing missed. Rendered
/// outside the truncated details like the fact suffix.
fn obligation_hits_suffix(hits: u64, status: &str, limit_max: u64) -> String {
    if hits == 0 {
        String::new()
    } else {
        format!("; {hits} missing '{status}' ({hits} of max {limit_max} allowed)")
    }
}

fn object_ref(object: &Object) -> String {
    // Opaque evidence handle joining a boundary-validated token
    // with its generation. Input validity (any model-valid token
    // guards clean) and output capacity (128 bytes per handle)
    // are separate bounds on purpose; callers check
    // reportability before emitting a reference into results.
    format!("obj-{}-{}", object.object_token, object.generation)
}

/// True when an object reference fits the bounded output.
///
/// Mirrors the result model's evidence-handle check exactly:
/// only unreportable references degrade to notes, so valid
/// selected evidence never fails output validation.
fn ref_reportable(reference: &str) -> bool {
    is_opaque_id(reference)
}

fn eval_fact_rule(
    policy: &Policy,
    input: &EvalInput,
    facts: &[&Fact],
    ctx: &RuleContext<'_>,
    rule_exceptions: &[&Exception],
    rule: &Rule,
) -> (PolicyResult, Vec<String>) {
    let clock_bad = policy.clock != WINDOW_CLOCK_DOMAIN;
    let mut selector_details = Vec::new();
    // Capability resolution stays out of the early return: an
    // unresolved capability must not hide a matched violation
    // (presence wins), only an absence claim.
    let mut capability_unresolved = Vec::new();
    let mut has_capability = false;
    let mut explicit_source: Option<&str> = None;
    for (field, value) in &rule.selector {
        if field == "capability" {
            has_capability = true;
        }
        if field == "source_id" {
            explicit_source = Some(value);
        }
        if is_deferred(field) {
            selector_details.push(format!("deferred selector field '{field}'"));
            continue;
        }
        match vocab(field) {
            Some(list) if list.contains(&value.as_str()) => {}
            _ => selector_details.push(format!("unknown selector value '{value}' for '{field}'")),
        }
        if field == "source_id"
            && EXPOSURE_SOURCES.contains(&value.as_str())
            && !ctx.required.contains(value.as_str())
            && !input.scope.usable(value)
        {
            selector_details.push(format!("unresolved source '{value}'"));
        }
    }
    // An explicit source narrows any capability to itself (the
    // rule selects the intersection); a lone capability needs
    // every owning source observed; a rule with no source
    // dimension at all claims every source and needs a globally
    // observed scope. A capability with no owning source stays
    // unresolved.
    let implied: Vec<&str> = match (explicit_source, has_capability) {
        (Some(only), _) => vec![only],
        (None, true) => {
            let mut owned = Vec::new();
            for (field, value) in &rule.selector {
                if field == "capability" && ALL_CAPABILITIES.contains(&value.as_str()) {
                    owned.extend(capability_sources(value));
                }
            }
            owned
        }
        (None, false) => EXPOSURE_SOURCES.to_vec(),
    };
    let source_resolved = !implied.is_empty()
        && implied
            .iter()
            .all(|source| ctx.required.contains(source) || input.scope.usable(source));
    // Narrowing keeps ownership: an explicit source beside a
    // capability it does not own selects an empty intersection,
    // which stays unresolved rather than conforming vacuously.
    let ownership_ok = match (
        explicit_source,
        rule.selector
            .iter()
            .find(|(field, _)| field == "capability"),
    ) {
        (Some(only), Some((_, capability))) => capability_sources(capability).contains(&only),
        _ => true,
    };
    if (has_capability || explicit_source.is_none()) && (!source_resolved || !ownership_ok) {
        capability_unresolved.push("unresolved rule source dimension".to_string());
    }
    // Pre-resolution return: the selector never resolved, so
    // implied-source gaps are undefined here (implied sources
    // may carry unvalidated selector values) — but the
    // required gaps are catalog-validated and selector
    // independent, so they report like absence does.
    if !selector_details.is_empty() {
        if !ctx.missing.is_empty() {
            let result = PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: "unavailable".to_string(),
                evidence_ids: Vec::new(),
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: ctx.detail_gaps.to_vec(),
                exceptions_applied: Vec::new(),
                clock_domain: policy.clock.clone(),
                reason: unavailable_reason(&rule.rule_id, ctx.missing, ctx.detail_gaps, 0),
            };
            return (result, Vec::new());
        }
        let details = selector_details;
        let result = PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: "inconclusive".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: ctx.detail_gaps.to_vec(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: inconclusive_reason(&rule.rule_id, details, ctx.detail_gaps, 0, ""),
        };
        return (result, Vec::new());
    }
    let mut matched: Vec<&&Fact> = Vec::new();
    let mut unknown: Vec<(String, String)> = Vec::new();
    for fact in facts {
        if !input.scope.usable(&fact.source_id) {
            unknown.push((
                fact.evidence_id.clone(),
                "evidence from unavailable source".to_string(),
            ));
            continue;
        }
        // A record carrying any unresolvable frozen-vocabulary
        // value can neither match nor violate; it poisons only
        // the completeness claim, never the allowlist.
        let held = [
            ("source_id", Some(fact.source_id.as_str())),
            ("capability", fact.capability.as_deref()),
            ("semantics", Some(fact.semantics.as_str())),
            ("peer_class", Some(fact.peer_class.as_str())),
            ("clock_domain", Some(fact.clock_domain.as_str())),
        ];
        let mut strange: Option<(&str, &str)> = None;
        for (field, value) in held {
            if let Some(have) = value
                && let Some(list) = vocab(field)
                && !list.contains(&have)
            {
                strange = Some((field, have));
                break;
            }
        }
        if let Some((field, have)) = strange {
            unknown.push((
                fact.evidence_id.clone(),
                format!("unknown {field} '{have}'"),
            ));
            continue;
        }
        // AND semantics independent of key order: a mismatch on
        // any selected field disqualifies the record, and only a
        // record with no mismatch but missing fields counts as
        // unknown. Every missing field reports (not just the
        // first in authored order) so the note set never depends
        // on key order either; downstream rendering sorts ids
        // and details, so key order never leaks into reasons.
        let mut missing: Vec<&str> = Vec::new();
        let mut hit = true;
        for (field, value) in &rule.selector {
            match fact_field(fact, field) {
                None => {
                    if !missing.contains(&field.as_str()) {
                        missing.push(field);
                    }
                    hit = false;
                }
                Some(have) if have != value.as_str() => {
                    hit = false;
                    missing.clear();
                    break;
                }
                Some(_) => {}
            }
        }
        for field in missing {
            unknown.push((fact.evidence_id.clone(), format!("missing {field}")));
        }
        if hit {
            matched.push(fact);
        }
    }
    // This rule's exceptions arrive pre-indexed: per-record
    // matching scans at most 64 exceptions of 64 values each
    // (both gated), so the loop stays linear in records.
    let mut covered: Vec<&&Fact> = Vec::new();
    let mut applied: Vec<String> = Vec::new();
    for fact in &matched {
        for exc in rule_exceptions {
            match fact_field(fact, &exc.field) {
                Some(have) if exc.values.iter().any(|v| v == have) => {
                    covered.push(fact);
                    applied.push(format!("{}:{}", exc.rule_id, exc.exception_id));
                    break;
                }
                _ => {}
            }
        }
    }
    let covered_ids: Vec<String> = covered
        .iter()
        .map(|fact| fact.evidence_id.clone())
        .collect();
    // Membership checks run against a sorted copy; the emitted
    // list keeps matched order for stable output.
    let mut covered_sorted = covered_ids.clone();
    covered_sorted.sort();
    covered_sorted.dedup();
    let unexpected: Vec<String> = matched
        .iter()
        .map(|fact| fact.evidence_id.clone())
        .filter(|id| covered_sorted.binary_search(id).is_err())
        .collect();
    let gaps = rule_detail_gaps(input, ctx.detail_gaps, &implied);
    // Absent means unusable and gapped means usable but
    // detail-incomplete, so the sets never overlap; the
    // suffix and the split fields rely on it.
    debug_assert!(
        gaps.iter()
            .all(|gap| !ctx.missing.iter().any(|known| known == gap)),
        "gaps and missing overlap: {gaps:?} vs {:?}",
        ctx.missing
    );
    // Versioned gates precede the ladder: missing required
    // sources read unavailable before binding is judged, and
    // a binding-blocked rule suppresses even an observed
    // violation to inconclusive, with hit counts riding the
    // reason as disclosure.
    if policy.form == POLICY_SCHEMA_VERSION_V2 && !ctx.missing.is_empty() {
        let result = PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: "unavailable".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: gaps.clone(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: unavailable_reason(&rule.rule_id, ctx.missing, &gaps, 0),
        };
        return (result, Vec::new());
    }
    if let Some(blocked) = binding_blocked(policy, input, &implied, ctx.required) {
        let details: Vec<String> = blocked
            .iter()
            .map(|(source, cause)| format!("binding blocked for '{source}' ({cause})"))
            .collect();
        let hits_note = unexpected_suffix(unexpected.len(), rule.limit_max);
        let result = PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: "inconclusive".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: gaps.clone(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: inconclusive_reason(&rule.rule_id, details, &gaps, 0, &hits_note),
        };
        return (result, Vec::new());
    }
    let outcome = if unexpected.len() as u64 > rule.limit_max {
        "violates"
    } else if !ctx.missing.is_empty() {
        "unavailable"
    } else if !gaps.is_empty() {
        // Usable but detail-incomplete sources block absence
        // before rule-level gaps: loss is never converted to
        // zero, however the selector resolves.
        "inconclusive"
    } else if !capability_unresolved.is_empty() {
        // An unresolved capability outranks unknown records and
        // unproved absence on the no-violation path: the rule
        // never observed what it claims about.
        "inconclusive"
    } else if !unknown.is_empty() {
        "inconclusive"
    } else if !input.scope.absence_proved() || clock_bad {
        // An unsealed or unsettled capture outranks a covered
        // deviation: absence is unproved, so even a fully
        // admitted operation cannot settle the rule. A capture
        // on another clock cannot settle this policy's
        // temporal claims either.
        "inconclusive"
    } else if !applied.is_empty() {
        "deviates_known"
    } else {
        "conforms"
    };
    let matched_ids: Vec<String> = matched
        .iter()
        .map(|fact| fact.evidence_id.clone())
        .collect();
    let result = match outcome {
        "violates" => {
            let (ids, rest) = cap_list(unexpected, MAX_EVIDENCE_IDS);
            let mut reason = format!(
                "rule '{}': {} unexpected records exceed max {} (evidence [{}]); next: compare the listed evidence against the authored allowlist",
                rule.rule_id,
                ids.len() + rest,
                rule.limit_max,
                render_list(&ids, rest)
            );
            if !unknown.is_empty() {
                let evs: Vec<String> = unknown.iter().map(|(id, _)| id.clone()).collect();
                let (capped, more) = cap_list(evs, MAX_EVIDENCE_IDS);
                reason.push_str(&format!(
                    "; {} records need resolution (unknown: [{}])",
                    capped.len() + more,
                    render_list(&capped, more)
                ));
            }
            reason.push_str(&missing_suffix(ctx.missing));
            reason.push_str(&gap_suffix(&gaps));
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: outcome.to_string(),
                evidence_ids: ids,
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: cap_list(applied, MAX_EVIDENCE_IDS).0,
                clock_domain: policy.clock.clone(),
                reason,
            }
        }
        "unavailable" => PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: outcome.to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: gaps.clone(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: unavailable_reason(&rule.rule_id, ctx.missing, &gaps, 0),
        },
        "inconclusive" => {
            let mut details: Vec<String> = Vec::new();
            details.extend(capability_unresolved.clone());
            if !input.scope.absence_proved() {
                details.push("capture unsealed or unsettled; absence unproved".to_string());
            }
            if clock_bad {
                details.push(format!(
                    "capture clock '{}' lacks the policy clock '{}'",
                    WINDOW_CLOCK_DOMAIN, policy.clock
                ));
            }
            let mut groups: Vec<(String, Vec<String>)> = Vec::new();
            for (id, note) in &unknown {
                match groups.iter_mut().find(|(key, _)| key == note) {
                    Some((_, ids)) => ids.push(id.clone()),
                    None => groups.push((note.clone(), vec![id.clone()])),
                }
            }
            for (note, ids) in groups {
                let (capped, rest) = cap_list(ids, MAX_EVIDENCE_IDS);
                details.push(format!(
                    "{note} (evidence [{}])",
                    render_list(&capped, rest)
                ));
            }
            // An unsealed or unsettled capture keeps the
            // exceptions that applied and the covered evidence:
            // the outcome stays partial, but the allowlist match
            // is still supporting evidence for this result.
            // Within-limit unexpected records join them: each
            // group keeps its capped share either way. Their
            // count rides the reason suffix, never the
            // truncated details, so it cannot evict the notes
            // that explain this outcome.
            let hits_note = unexpected_suffix(unexpected.len(), rule.limit_max);
            let unknown_ids: Vec<String> = unknown.iter().map(|(id, _)| id.clone()).collect();
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: outcome.to_string(),
                evidence_ids: merge_evidence(vec![unknown_ids, covered_ids, unexpected]),
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: cap_list(applied, MAX_EVIDENCE_IDS).0,
                clock_domain: policy.clock.clone(),
                reason: inconclusive_reason(&rule.rule_id, details, &gaps, 0, &hits_note),
            }
        }
        "deviates_known" => {
            // Within-limit unexpected records are known
            // evidence too: they join the covered ids and the
            // reason instead of disappearing.
            let covered_total = covered_ids.len();
            let unexpected_total = unexpected.len();
            let ids = merge_evidence(vec![covered_ids, unexpected]);
            let (names, names_rest) = cap_list(applied, MAX_EVIDENCE_IDS);
            let mut reason = format!(
                "rule '{}': {} covered records under exceptions [{}]",
                rule.rule_id,
                covered_total,
                render_list(&names, names_rest)
            );
            if unexpected_total > 0 {
                reason.push_str(&format!(
                    " with {unexpected_total} unexpected ({unexpected_total} of max {} allowed)",
                    rule.limit_max
                ));
            }
            reason.push_str("; next: confirm the exceptions still reflect the authored allowlist");
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: outcome.to_string(),
                evidence_ids: ids,
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: names.clone(),
                clock_domain: policy.clock.clone(),
                reason,
            }
        }
        _ => {
            // Within-limit unexpected records conform, but
            // the reason states them instead of claiming none.
            let reason = if unexpected.is_empty() {
                format!(
                    "rule '{}': {} of {} records matched, none unexpected; next: re-evaluate on the next capture",
                    rule.rule_id,
                    matched_ids.len(),
                    facts.len()
                )
            } else {
                format!(
                    "rule '{}': {} of {} records matched with {} unexpected ({} of max {} allowed); next: re-evaluate on the next capture",
                    rule.rule_id,
                    matched_ids.len(),
                    facts.len(),
                    unexpected.len(),
                    unexpected.len(),
                    rule.limit_max
                )
            };
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: "conforms".to_string(),
                evidence_ids: Vec::new(),
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: Vec::new(),
                clock_domain: policy.clock.clone(),
                reason,
            }
        }
    };
    (result, matched_ids)
}

fn eval_obligation_rule(
    policy: &Policy,
    input: &EvalInput,
    objects: &[&Object],
    ctx: &RuleContext<'_>,
    rule: &Rule,
) -> (PolicyResult, Vec<String>) {
    let obligation = rule.obligation.as_ref().expect("obligation rule");
    let clock_bad = policy.clock != WINDOW_CLOCK_DOMAIN;
    // Placement is gated at the evaluate boundary (validate_policy
    // mirrors the reader), so only object_class and source_id reach
    // this loop.
    let mut selector_details = Vec::new();
    let mut has_source = false;
    for (field, value) in &rule.selector {
        if field == "object_class" && !OBJECT_CLASSES.contains(&value.as_str()) {
            selector_details.push(format!("unknown selector value '{value}' for '{field}'"));
        }
        if field == "source_id" {
            has_source = true;
            if !EXPOSURE_SOURCES.contains(&value.as_str()) {
                selector_details.push(format!("unknown selector value '{value}' for '{field}'"));
            } else if !ctx.required.contains(value.as_str()) && !input.scope.usable(value) {
                selector_details.push(format!("unresolved source '{value}'"));
            }
        }
    }
    // An object class without a source dimension claims every
    // origin at once: without an object-class-to-source map, that
    // global claim resolves only under a globally observed scope,
    // where absence is genuinely proved. Like capability
    // resolution, it stays out of the early return: an unresolved
    // class must not hide a matched violation (presence wins),
    // only an absence claim.
    let class_unresolved = !has_source
        && !EXPOSURE_SOURCES
            .iter()
            .all(|source| ctx.required.contains(source) || input.scope.usable(source));
    // Pre-resolution return: the selector never resolved, so
    // implied-source gaps are undefined here — but the
    // required gaps are catalog-validated and selector
    // independent, so they report like absence does.
    if !selector_details.is_empty() {
        if !ctx.missing.is_empty() {
            let result = PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: "unavailable".to_string(),
                evidence_ids: Vec::new(),
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: ctx.detail_gaps.to_vec(),
                exceptions_applied: Vec::new(),
                clock_domain: policy.clock.clone(),
                reason: unavailable_reason(&rule.rule_id, ctx.missing, ctx.detail_gaps, 0),
            };
            return (result, Vec::new());
        }
        let details = selector_details;
        let result = PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: "inconclusive".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: ctx.detail_gaps.to_vec(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: inconclusive_reason(&rule.rule_id, details, ctx.detail_gaps, 0, ""),
        };
        return (result, Vec::new());
    }
    let class_want = rule
        .selector
        .iter()
        .find(|(field, _)| field == "object_class")
        .map(|(_, value)| value.as_str());
    let source_want = rule
        .selector
        .iter()
        .find(|(field, _)| field == "source_id")
        .map(|(_, value)| value.as_str());
    let mut nonconforming: Vec<String> = Vec::new();
    let mut duration_overruns: Vec<String> = Vec::new();
    let mut details: Vec<String> = Vec::new();
    // Proved hits whose references cannot fit the bounded
    // output: counted toward the limit like emitted hits,
    // disclosed by count in every arm.
    let mut unreportable: u64 = 0;
    let mut selected = 0usize;
    for object in objects {
        if !EXPOSURE_SOURCES.contains(&object.origin_source.as_str()) {
            details.push(format!(
                "unknown origin_source '{}' ({})",
                object.origin_source,
                object_ref(object)
            ));
            continue;
        }
        if !input.scope.usable(&object.origin_source) {
            details.push(format!(
                "object from unavailable source ({})",
                object_ref(object)
            ));
            continue;
        }
        if let Some(want) = class_want
            && object.object_class != want
        {
            if !OBJECT_CLASSES.contains(&object.object_class.as_str()) {
                details.push(format!(
                    "unknown object_class '{}' ({})",
                    object.object_class,
                    object_ref(object)
                ));
            }
            continue;
        }
        if let Some(want) = source_want
            && object.origin_source != want
        {
            continue;
        }
        if !OBJECT_CLASSES.contains(&object.object_class.as_str()) {
            details.push(format!(
                "unknown object_class '{}' ({})",
                object.object_class,
                object_ref(object)
            ));
            continue;
        }
        selected += 1;
        let reference = object_ref(object);
        if !LIFECYCLE_STATUSES.contains(&object.lifecycle_status.as_str())
            || object.lifecycle_status == "unknown"
        {
            details.push(format!(
                "unknown lifecycle_status '{}' ({reference})",
                object.lifecycle_status
            ));
            continue;
        }
        // A status the session itself doubts proves nothing
        // either way: recorded gaps (missed events, loss,
        // identity doubt) and a detail-incomplete origin keep
        // the object out of verdicts, like an unknown status.
        if object.uncertain {
            details.push(format!("uncertain object state ({reference})"));
            continue;
        }
        if !input.scope.detail_complete(&object.origin_source) {
            details.push(format!(
                "object origin '{}' lacks complete detail evidence ({reference})",
                object.origin_source
            ));
            continue;
        }
        // A status not yet reached proves nothing while the
        // capture is censored: teardown is unproved, so the
        // outcome below stays inconclusive. Only a sealed,
        // settled capture can miss an obligation status. An
        // already exceeded duration still proves a violation
        // either way.
        let status_hit =
            input.scope.absence_proved() && object.lifecycle_status != obligation.status;
        let mut overrun_hit = false;
        if let Some(within) = obligation.within {
            let clock = obligation.clock.as_deref().unwrap_or("");
            match (&object.elapsed, &object.elapsed_clock) {
                (Some(elapsed), Some(have)) if have == clock => {
                    if *elapsed > within {
                        duration_overruns.push(format!(
                            "{} reached {} after {} in {}, exceeding limit {}",
                            object.object_token, object.lifecycle_status, elapsed, clock, within
                        ));
                        overrun_hit = true;
                    }
                }
                (Some(_), Some(have)) => {
                    details.push(format!(
                        "clock '{have}' lacks the declared '{clock}' ({reference})"
                    ));
                }
                _ => {
                    details.push(format!("missing elapsed duration ({reference})"));
                }
            }
        }
        // A hit whose reference cannot fit the bounded output
        // still counts toward the limit; the count suffix in
        // every arm discloses it. Emission width never lands in
        // `details`: only resolution-blocking notes drive the
        // inconclusive outcome below, so a within-limit
        // observation with a wide reference still conforms.
        if status_hit || overrun_hit {
            if ref_reportable(&reference) {
                nonconforming.push(reference.clone());
            } else {
                unreportable += 1;
            }
        }
    }
    let implied: Vec<&str> = match source_want {
        Some(only) => vec![only],
        None => EXPOSURE_SOURCES.to_vec(),
    };
    let gaps = rule_detail_gaps(input, ctx.detail_gaps, &implied);
    // Absent means unusable and gapped means usable but
    // detail-incomplete, so the sets never overlap; the
    // suffix and the split fields rely on it.
    debug_assert!(
        gaps.iter()
            .all(|gap| !ctx.missing.iter().any(|known| known == gap)),
        "gaps and missing overlap: {gaps:?} vs {:?}",
        ctx.missing
    );
    let hits = nonconforming.len() as u64 + unreportable;
    // Versioned gates precede the ladder, mirroring the fact
    // path: missing required sources read unavailable before
    // binding is judged, and a binding-blocked rule suppresses
    // even an observed violation to inconclusive.
    if policy.form == POLICY_SCHEMA_VERSION_V2 && !ctx.missing.is_empty() {
        let result = PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: "unavailable".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: gaps.clone(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: unavailable_reason(&rule.rule_id, ctx.missing, &gaps, unreportable),
        };
        return (result, Vec::new());
    }
    if let Some(blocked) = binding_blocked(policy, input, &implied, ctx.required) {
        let details: Vec<String> = blocked
            .iter()
            .map(|(source, cause)| format!("binding blocked for '{source}' ({cause})"))
            .collect();
        let hits_note = obligation_hits_suffix(hits, &obligation.status, rule.limit_max);
        let result = PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: "inconclusive".to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: gaps.clone(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: inconclusive_reason(&rule.rule_id, details, &gaps, unreportable, &hits_note),
        };
        return (result, Vec::new());
    }
    let outcome = if hits > rule.limit_max {
        "violates"
    } else if !ctx.missing.is_empty() {
        "unavailable"
    } else if !gaps.is_empty()
        || class_unresolved
        || !input.scope.absence_proved()
        || clock_bad
        || !details.is_empty()
    {
        "inconclusive"
    } else {
        "conforms"
    };
    let result = match outcome {
        "violates" => {
            let (ids, rest) = cap_list(nonconforming, MAX_EVIDENCE_IDS);
            let mut reason = format!(
                "rule '{}': {} objects miss '{}' (evidence [{}]); next: compare the listed evidence against the authored allowlist",
                rule.rule_id,
                ids.len() + rest + unreportable as usize,
                obligation.status,
                render_list(&ids, rest)
            );
            if !duration_overruns.is_empty() {
                duration_overruns.sort();
                duration_overruns.dedup();
                let over = duration_overruns.len().saturating_sub(MAX_REASON_DETAILS);
                duration_overruns.truncate(MAX_REASON_DETAILS);
                reason.push_str(&format!(
                    "; duration: {}",
                    render_list(&duration_overruns, over)
                ));
            }
            // Unreportable hits disclose by count below, never as
            // "unknown" records: they are proved, just too wide.
            // `details` carries resolution notes only.
            let pending = details.len();
            if pending > 0 {
                reason.push_str(&format!("; {pending} records need resolution (unknown)"));
            }
            reason.push_str(&unreportable_suffix(unreportable));
            reason.push_str(&missing_suffix(ctx.missing));
            reason.push_str(&gap_suffix(&gaps));
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: outcome.to_string(),
                evidence_ids: ids,
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: Vec::new(),
                clock_domain: policy.clock.clone(),
                reason,
            }
        }
        "unavailable" => PolicyResult {
            rule_id: rule.rule_id.clone(),
            scope_id: policy.subject_scope.clone(),
            result: outcome.to_string(),
            evidence_ids: Vec::new(),
            missing_sources: ctx.missing.to_vec(),
            detail_gaps: gaps.clone(),
            exceptions_applied: Vec::new(),
            clock_domain: policy.clock.clone(),
            reason: unavailable_reason(&rule.rule_id, ctx.missing, &gaps, unreportable),
        },
        "inconclusive" => {
            if class_unresolved {
                details.push("unresolved object class without a source dimension".to_string());
            }
            if !input.scope.absence_proved() {
                details.push("capture unsealed or unsettled; teardown unproved".to_string());
            }
            if clock_bad {
                details.push(format!(
                    "capture clock '{}' lacks the policy clock '{}'",
                    WINDOW_CLOCK_DOMAIN, policy.clock
                ));
            }
            // An uncertain object keeps the hits the rule did
            // resolve: the outcome stays partial, but a proved
            // miss is still supporting evidence for this
            // result. The ids cap like every evidence list
            // while the suffix keeps the exact hit count, so
            // truncation never hides a within-limit miss.
            let (ids, _) = cap_list(nonconforming, MAX_EVIDENCE_IDS);
            let hits_note = obligation_hits_suffix(hits, &obligation.status, rule.limit_max);
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: outcome.to_string(),
                evidence_ids: ids,
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: Vec::new(),
                clock_domain: policy.clock.clone(),
                reason: inconclusive_reason(
                    &rule.rule_id,
                    details,
                    &gaps,
                    unreportable,
                    &hits_note,
                ),
            }
        }
        _ => {
            let span = match (obligation.within, &obligation.clock) {
                (Some(within), Some(clock)) => format!(" within {within} {clock}"),
                _ => String::new(),
            };
            // Within-limit misses conform, but the reason must
            // say so: the selected count is not the success
            // count when misses were allowed.
            let reason = if hits == 0 {
                // No hits means no unreportable ones either, so
                // no disclosure suffix applies here.
                format!(
                    "rule '{}': {selected} objects reach '{}'{span}; next: re-evaluate on the next capture",
                    rule.rule_id, obligation.status,
                )
            } else {
                format!(
                    "rule '{}': {selected} objects observed with {hits} missing '{}' ({hits} of max {} allowed){span}{}; next: re-evaluate on the next capture",
                    rule.rule_id,
                    obligation.status,
                    rule.limit_max,
                    unreportable_suffix(unreportable)
                )
            };
            PolicyResult {
                rule_id: rule.rule_id.clone(),
                scope_id: policy.subject_scope.clone(),
                result: "conforms".to_string(),
                evidence_ids: Vec::new(),
                missing_sources: ctx.missing.to_vec(),
                detail_gaps: gaps.clone(),
                exceptions_applied: Vec::new(),
                clock_domain: policy.clock.clone(),
                reason,
            }
        }
    };
    (result, Vec::new())
}

#[cfg(test)]
#[path = "exposure_policy_tests.rs"]
mod exposure_policy_tests;
