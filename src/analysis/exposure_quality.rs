// SPDX-License-Identifier: GPL-3.0-or-later
//! Source quality for sealed exposure records.
//!
//! The five quality channels (detail, aggregate, identity, baseline,
//! terminal) stay independent: one channel's loss never moves another
//! channel's verdict, and an unobserved loss is never a measured zero.
//! A rule is satisfied only by sealed, settled evidence over present,
//! usable required sources; anything weaker fails closed.
//!
//! This verdict proves collection liveness (the capture ran and
//! carried evidence), never policy compliance: a satisfied rule
//! says nothing about unexpected operations. The policy
//! evaluator (`exposure_policy`) separately demands exactly
//! completed detail for absence claims, since usability alone
//! cannot prove that nothing happened.
//!
//! The module declares no parent items and takes no live input;
//! offline replay consumes persisted records only.

use std::fmt;

/// Settled channel status.
pub const COMPLETE: &str = "complete_for_scope";
/// Settled-with-loss channel status.
pub const PARTIAL: &str = "partial";
/// Unusable channel status.
pub const UNAVAILABLE: &str = "unavailable";

/// True when the channel status carries usable evidence.
pub fn channel_usable(status: &str) -> bool {
    status == COMPLETE || status == PARTIAL
}

/// True when the loss count was measured, including a measured zero.
///
/// `None` means unobservable and never collapses to zero.
pub fn loss_known(loss: Option<u64>) -> bool {
    loss.is_some()
}

/// Per-channel usability across the five channels.
///
/// Each output derives from its own channel's status alone: varying
/// one channel's status or loss never moves another channel. Losses
/// ride along so callers can prove loss-independence; usability
/// derives from status, never from a loss value.
pub fn evaluate_all(statuses: &[&str; 5], losses: &[Option<u64>; 5]) -> [bool; 5] {
    let _ = losses;
    [
        channel_usable(statuses[0]),
        channel_usable(statuses[1]),
        channel_usable(statuses[2]),
        channel_usable(statuses[3]),
        channel_usable(statuses[4]),
    ]
}

/// Rule outcome over sealed evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleOutcome {
    /// Sealed, settled evidence over complete required sources.
    Satisfied,
    /// Terminal evidence missing; never satisfied.
    Partial,
    /// Sealed, settled evidence with an incomplete required source;
    /// never satisfied and never conforming.
    Incomplete,
    /// Unsealed, absent, or uncovered; no claim either way.
    Inconclusive,
}

impl fmt::Display for RuleOutcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Satisfied => write!(f, "satisfied"),
            Self::Partial => write!(f, "partial"),
            Self::Incomplete => write!(f, "incomplete"),
            Self::Inconclusive => write!(f, "inconclusive"),
        }
    }
}

/// Required-source evidence state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SourceState {
    /// Present with usable evidence.
    Complete,
    /// Present but partial with no usable quality channel.
    Incomplete,
    /// Missing, unusable-status, unconfirmed-available, or unknown.
    Absent,
}

/// True when one required source carries complete usable evidence.
///
/// This is the single usability rule behind [`SourceState`]: present
/// with an available or partial status and at least one usable
/// quality channel. The scope constructor derives per-source
/// usability through here so the rule is never duplicated.
pub(crate) fn source_complete(status: &str, present: bool, quality_usable: bool) -> bool {
    source_state(status, present, quality_usable) == SourceState::Complete
}

/// Classify one required source's evidence.
///
/// An available source carries usable evidence only when its
/// quality block validates with a usable channel; without one the
/// availability claim stays unconfirmed. A partial source does
/// only when at least one quality channel stays usable; a
/// partial source with no usable channel is incomplete evidence.
/// Anything else (a missing entry, an unavailable, disabled,
/// not-applicable or unknown status) is absent.
fn source_state(status: &str, present: bool, quality_usable: bool) -> SourceState {
    if !present {
        return SourceState::Absent;
    }
    if status == "available" {
        return if quality_usable {
            SourceState::Complete
        } else {
            SourceState::Absent
        };
    }
    if status == "partial" {
        return if quality_usable {
            SourceState::Complete
        } else {
            SourceState::Incomplete
        };
    }
    SourceState::Absent
}

/// Evaluate the metadata gate over a snapshot's settlement state.
///
/// Test-only: no production caller passes a seal bit here, so
/// this gate can authorize no absence claim; absence derives
/// through VerifiedScope::attest from the commitment-verified
/// bit, and any future wiring through this gate or
/// rule_outcome_with_facts passes that commitment outcome,
/// never the v1 bit.
///
/// `required` carries one `(source_id, status, present,
/// quality_usable)` tuple per required source, where
/// `quality_usable` is true when at least one quality channel
/// carries usable evidence. The outcome is
/// [`RuleOutcome::Satisfied`] only for sealed evidence with a
/// settled capture and every required source present with
/// complete evidence; an empty required scope never satisfies.
/// Settlement needs a complete terminal channel with known-zero
/// loss on a finalized capture: a complete reading on an open
/// capture, or one reporting (or hiding) loss, yields
/// [`RuleOutcome::Partial`], like any other unsettled terminal.
/// Sealed, settled evidence with every required source present and
/// at least one incomplete yields [`RuleOutcome::Incomplete`];
/// anything else is [`RuleOutcome::Inconclusive`]. Unknown statuses
/// fail closed. The gate stays private: no caller can satisfy a rule
/// from metadata alone, only [`rule_outcome_with_facts`] reports a
/// verdict, and it additionally requires sealed facts from each
/// required source.
fn metadata_gate(
    sealed: bool,
    terminal_status: &str,
    terminal_loss: Option<u64>,
    finalized: bool,
    required: &[(&str, &str, bool, bool)],
) -> RuleOutcome {
    let settled = terminal_status == COMPLETE && terminal_loss == Some(0) && finalized;
    let states: Vec<SourceState> = required
        .iter()
        .map(|(_, status, present, usable)| source_state(status, *present, *usable))
        .collect();
    let complete = sealed
        && settled
        && !required.is_empty()
        && states.iter().all(|state| *state == SourceState::Complete);
    let incomplete = sealed
        && settled
        && !required.is_empty()
        && !states.contains(&SourceState::Absent)
        && states.contains(&SourceState::Incomplete);
    if complete {
        RuleOutcome::Satisfied
    } else if !settled {
        RuleOutcome::Partial
    } else if incomplete {
        RuleOutcome::Incomplete
    } else {
        RuleOutcome::Inconclusive
    }
}

/// Evaluate one rule over sealed evidence with replayed fact coverage.
///
/// `required` carries one `(source_id, status, present,
/// quality_usable)` tuple per required source; `fact_sources`
/// carries one `source_id` per fact replayed from the sealed lines.
/// This is the only verdict path: the outcome is
/// [`RuleOutcome::Satisfied`] only when the metadata gate passes
/// and every required source contributed at least one fact whose
/// `source_id` equals it. Usable metadata alone never satisfies,
/// and facts from other catalog sources never satisfy a required
/// source. Anything weaker keeps the metadata gate's weaker
/// outcome; a complete terminal on an unfinalized capture, or
/// one with nonzero or unknown loss, stays
/// [`RuleOutcome::Partial`], never satisfied.
pub fn rule_outcome_with_facts(
    sealed: bool,
    terminal_status: &str,
    terminal_loss: Option<u64>,
    finalized: bool,
    required: &[(&str, &str, bool, bool)],
    fact_sources: &[&str],
) -> RuleOutcome {
    let outcome = metadata_gate(sealed, terminal_status, terminal_loss, finalized, required);
    if outcome != RuleOutcome::Satisfied {
        return outcome;
    }
    let covered = required
        .iter()
        .all(|(source, _, _, _)| fact_sources.contains(source));
    if covered {
        RuleOutcome::Satisfied
    } else {
        RuleOutcome::Inconclusive
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usability_comes_from_status_only() {
        assert!(channel_usable("complete_for_scope"));
        assert!(channel_usable("partial"));
        assert!(!channel_usable("unavailable"));
        assert!(!channel_usable("made_up"));
        assert!(!channel_usable(""));
        assert!(loss_known(Some(0)));
        assert!(loss_known(Some(9)));
        assert!(!loss_known(None));
    }

    #[test]
    fn rule_outcomes_fail_closed() {
        let full = [("sharing-census", "available", true, true)];
        let covering = ["sharing-census"];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &full, &covering),
            RuleOutcome::Satisfied
        );
        assert_eq!(
            rule_outcome_with_facts(false, COMPLETE, Some(0), true, &full, &covering),
            RuleOutcome::Inconclusive
        );
        assert_eq!(
            rule_outcome_with_facts(true, PARTIAL, Some(0), true, &full, &covering),
            RuleOutcome::Partial
        );
        assert_eq!(
            rule_outcome_with_facts(true, UNAVAILABLE, Some(0), true, &full, &covering),
            RuleOutcome::Partial
        );
        assert_eq!(
            rule_outcome_with_facts(true, "made_up", Some(0), true, &full, &covering),
            RuleOutcome::Partial
        );
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), false, &full, &covering),
            RuleOutcome::Partial
        );
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(1), true, &full, &covering),
            RuleOutcome::Partial
        );
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, None, true, &full, &covering),
            RuleOutcome::Partial
        );
        let missing = [("sharing-census", "available", false, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &missing, &covering),
            RuleOutcome::Inconclusive
        );
        let bad = [("sharing-census", "unavailable", true, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &bad, &covering),
            RuleOutcome::Inconclusive
        );
        let unknown = [("sharing-census", "made_up", true, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &unknown, &covering),
            RuleOutcome::Inconclusive
        );
        let empty: [(&str, &str, bool, bool); 0] = [];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &empty, &covering),
            RuleOutcome::Inconclusive
        );
    }

    #[test]
    fn rule_outcomes_need_facts_from_each_required_source() {
        let full = [("sharing-census", "available", true, true)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &full, &["sharing-census"]),
            RuleOutcome::Satisfied
        );
        // Facts from another catalog source never satisfy.
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &full, &["egress-controls"]),
            RuleOutcome::Inconclusive
        );
        // No facts never satisfy, even over usable metadata.
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &full, &[]),
            RuleOutcome::Inconclusive
        );
        // Weaker metadata outcomes pass through unchanged.
        assert_eq!(
            rule_outcome_with_facts(false, COMPLETE, Some(0), true, &full, &["sharing-census"]),
            RuleOutcome::Inconclusive
        );
        assert_eq!(
            rule_outcome_with_facts(true, PARTIAL, Some(0), true, &full, &["sharing-census"]),
            RuleOutcome::Partial
        );
    }

    #[test]
    fn available_source_needs_usable_quality() {
        let covering = ["sharing-census"];
        // An available source with validated usable quality still
        // satisfies.
        let usable = [("sharing-census", "available", true, true)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &usable, &covering),
            RuleOutcome::Satisfied
        );
        // An available source without usable quality never
        // satisfies: the availability claim stays unconfirmed.
        let unusable = [("sharing-census", "available", true, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &unusable, &covering),
            RuleOutcome::Inconclusive
        );
        assert_ne!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &unusable, &covering),
            RuleOutcome::Satisfied
        );
    }

    #[test]
    fn outcomes_render() {
        assert_eq!(RuleOutcome::Satisfied.to_string(), "satisfied");
        assert_eq!(RuleOutcome::Partial.to_string(), "partial");
        assert_eq!(RuleOutcome::Incomplete.to_string(), "incomplete");
        assert_eq!(RuleOutcome::Inconclusive.to_string(), "inconclusive");
    }

    #[test]
    fn incomplete_required_evidence_is_incomplete() {
        let covering = ["sharing-census"];
        // A partial source with no usable quality channel can never
        // satisfy, even with covering facts: the verdict is
        // incomplete, never satisfied and never inconclusive.
        let partial = [("sharing-census", "partial", true, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &partial, &covering),
            RuleOutcome::Incomplete
        );
        // A partial source with usable quality still satisfies.
        let usable = [("sharing-census", "partial", true, true)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &usable, &covering),
            RuleOutcome::Satisfied
        );
        // Weaker outcomes keep their precedence below incomplete.
        assert_eq!(
            rule_outcome_with_facts(true, PARTIAL, Some(0), true, &partial, &covering),
            RuleOutcome::Partial
        );
        assert_eq!(
            rule_outcome_with_facts(false, COMPLETE, Some(0), true, &partial, &covering),
            RuleOutcome::Inconclusive
        );
        // Absent sources stay inconclusive, never incomplete.
        let missing = [("sharing-census", "partial", false, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &missing, &covering),
            RuleOutcome::Inconclusive
        );
        let unavailable = [("sharing-census", "unavailable", true, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &unavailable, &covering),
            RuleOutcome::Inconclusive
        );
        let disabled = [("sharing-census", "disabled", true, false)];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &disabled, &covering),
            RuleOutcome::Inconclusive
        );
        // Incomplete is a metadata outcome: it holds even when the
        // facts do not cover, exactly like Partial.
        let bare: [&str; 0] = [];
        assert_eq!(
            rule_outcome_with_facts(true, COMPLETE, Some(0), true, &partial, &bare),
            RuleOutcome::Incomplete
        );
    }
}
