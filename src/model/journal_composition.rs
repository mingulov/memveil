// SPDX-License-Identifier: GPL-3.0-or-later
//! Versioned journal-to-exposure row composition (0.2.0 journal in,
//! 0.3.0 exposure facts out).
//!
//! The 0.2.0 journal family and the 0.3.0 exposure family stay
//! separately versioned: a journal capture never silently becomes
//! exposure evidence. This mapping is the one explicit bridge. It
//! takes decoded [`JournalResult`] rows plus the verified journal
//! session context and yields sealed-shape [`ExposureFact`] rows
//! under source `conversion-requests`, preserving observation
//! bounds (the journal window and per-row interval) and provenance
//! (epoch and operation token; the profile pin lives at snapshot
//! level, where the seal binds it). Anything unmappable refuses
//! the batch: a corrupt or foreign row must never become partial
//! exposure evidence, and no row is silently skipped.
//!
//! The context carries the reader's own [`JournalWindow`], and
//! every row passes [`JournalWindow::validate_result`]: epoch
//! binding, observation membership, admission membership, and
//! readiness refusal are reused, never mirrored. The journal clock
//! is the capture clock (monotonic frame), so the context clock
//! must be the window frame; anything else refuses rather than
//! relabeling timestamps. Emitted evidence ids are unique per
//! batch: typed rows without transport sequences cannot
//! disambiguate two same-CPU unmatched exits, so the pipeline
//! must compose from transport rows.
//!
//! The emitted facts still need a seal (see
//! `capture::exposure_records`) before any policy use; composition
//! proves shape and provenance, not capture integrity.

use super::exposure::{
    ExposureFact, Maybe, Quality, WINDOW_CLOCK_DOMAIN, is_clock_domain, is_exposure_source,
};
use super::journal::{
    JOURNAL_PAGE_SIZE, JOURNAL_SCHEMA_VERSION, JournalResult, JournalWindow, caller_label_class,
};
use std::collections::HashSet;

/// Journal contract this mapping consumes.
pub const COMPOSITION_INPUT_CONTRACT: &str = "0.2.0";
/// Exposure contract this mapping emits.
pub const COMPOSITION_OUTPUT_CONTRACT: &str = "0.3.0";
/// Catalog source carried by composed rows.
pub const COMPOSED_SOURCE_ID: &str = "conversion-requests";

/// Verified journal session context for one composition batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalSessionContext {
    /// Clock domain of the capture window: always the window
    /// frame, since journal timestamps are capture-clock values.
    pub clock_domain: String,
    /// Verified admission state; every row must verify against it.
    pub window: JournalWindow,
    /// Per-record quality derived from seal and settlement.
    pub quality: Quality,
}

/// Composition refusal; callers match on construction, never text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompositionError {
    /// Human detail.
    pub message: String,
}

impl CompositionError {
    fn new(what: &str, detail: String) -> Self {
        Self {
            message: format!("{what}: {detail}"),
        }
    }
}

impl std::fmt::Display for CompositionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

fn caller_label(class: u16) -> Result<&'static str, CompositionError> {
    match class {
        0 => Ok("unavailable"),
        1 => Ok("owned"),
        2 => Ok("swiotlb"),
        3 => Ok("direct_dma"),
        _ => Err(CompositionError::new(
            "caller_class",
            format!("class {class} outside 0..=3"),
        )),
    }
}

fn direction_label(direction: u16) -> Result<&'static str, CompositionError> {
    match direction {
        1 => Ok("decrypt"),
        2 => Ok("encrypt"),
        _ => Err(CompositionError::new(
            "direction",
            format!("direction {direction} outside 1..=2"),
        )),
    }
}

/// Mirror the wire decoder's shape relations: matched rows need
/// a nonzero token with entry at or before exit (entry zero means
/// the entry timestamp went unobserved, not a mismatch);
/// unmatched rows need zero token and zero entry; caller triples
/// follow the decoder's resolved/unresolved rule, refusing
/// contradictory triples. Wire-encoding limits (token/counter
/// ranges, magic, versions) do not apply: decoded rows carry no
/// bytes, and the window path verifies them without those checks.
fn decoder_shape(result: &JournalResult) -> Result<(), CompositionError> {
    if result.matched {
        if result.token == 0 || result.entry_ns > result.exit_ns {
            return Err(CompositionError::new(
                "token",
                "matched results need a nonzero token and entry at or before exit".to_string(),
            ));
        }
    } else if result.token != 0 || result.entry_ns != 0 {
        return Err(CompositionError::new(
            "token",
            "unmatched results need zero token and entry time".to_string(),
        ));
    }
    if result.caller_status > 4 {
        return Err(CompositionError::new(
            "caller",
            format!("caller status {} outside 0..=4", result.caller_status),
        ));
    }
    if result.caller_status == 1 {
        if result.caller_class == 0
            || caller_label_class(result.caller_label) != result.caller_class
        {
            return Err(CompositionError::new(
                "caller",
                "resolved caller needs a nonzero class matching its label".to_string(),
            ));
        }
    } else if result.caller_class != 0 || result.caller_label != 0 {
        return Err(CompositionError::new(
            "caller",
            "unresolved caller requires zero class and label".to_string(),
        ));
    }
    Ok(())
}

fn compose_one(
    ctx: &JournalSessionContext,
    result: &JournalResult,
) -> Result<ExposureFact, CompositionError> {
    decoder_shape(result)?;
    // Epoch, observation, admission, and readiness come straight
    // from the reader: a row the window cannot verify never
    // becomes exposure evidence.
    ctx.window
        .validate_result(result)
        .map_err(|err| CompositionError::new("window", err.to_string()))?;
    let direction = direction_label(result.direction)?.to_string();
    let caller_class = caller_label(result.caller_class)?.to_string();
    // Zero entry means unobserved, even on matched rows; the
    // admission check above already placed any nonzero entry
    // inside the admission window.
    let (start, end) = if result.entry_ns == 0 {
        (result.exit_ns, result.exit_ns)
    } else {
        (result.entry_ns, result.exit_ns)
    };
    if result.pages < 0 {
        return Err(CompositionError::new(
            "length",
            "negative requested pages have no byte length".to_string(),
        ));
    }
    // Transport sequences are per CPU, so both handles bind the
    // observing CPU: two exits on different CPUs routinely share
    // token 0 and sequence 0, and the seal rejects duplicate
    // evidence ids.
    let operation_id = if result.matched {
        format!("op-{}-{}", result.token, result.cpu)
    } else {
        format!("unmatched-{}-{}", result.cpu, result.sequence)
    };
    let fact = ExposureFact {
        evidence_id: format!("jr-{}-{}-{}", result.token, result.cpu, result.sequence),
        source_id: COMPOSED_SOURCE_ID.to_string(),
        epoch: result.epoch,
        operation_id,
        parent_operation_id: Maybe {
            present: false,
            value: None,
            reason: String::new(),
        },
        kind: "conversion".to_string(),
        direction,
        object_token: Maybe {
            present: false,
            value: None,
            reason: String::new(),
        },
        generation: 1,
        offset: 0,
        length_bytes: result.pages as u64 * JOURNAL_PAGE_SIZE,
        native_result: Some(result.native_result as i64),
        native_result_reason: String::new(),
        caller_class,
        peer_class: "none-observed".to_string(),
        clock_domain: ctx.clock_domain.clone(),
        observed_start: start,
        observed_end: end,
        observed_uncertainty: 0,
        semantics: "result".to_string(),
        quality: ctx.quality.clone(),
    };
    fact.validate()
        .map_err(|err| CompositionError::new("fact", format!("composed fact rejected: {err}")))?;
    Ok(fact)
}

/// Compose journal results into exposure facts under a verified context.
///
/// Refuses the batch (never a partial list) when the contracts
/// mismatch, the context is incoherent, any row is unmappable, or
/// two rows would share one evidence id. Every emitted fact
/// passes [`ExposureFact::validate`].
pub fn compose_journal_facts(
    ctx: &JournalSessionContext,
    results: &[JournalResult],
) -> Result<Vec<ExposureFact>, CompositionError> {
    if JOURNAL_SCHEMA_VERSION != COMPOSITION_INPUT_CONTRACT {
        return Err(CompositionError::new(
            "contract",
            format!(
                "journal contract drifted to {JOURNAL_SCHEMA_VERSION}, mapping pins {COMPOSITION_INPUT_CONTRACT}"
            ),
        ));
    }
    if !is_exposure_source(COMPOSED_SOURCE_ID) {
        return Err(CompositionError::new(
            "contract",
            format!("{COMPOSED_SOURCE_ID} left the closed source table"),
        ));
    }
    if !is_clock_domain(&ctx.clock_domain) {
        return Err(CompositionError::new(
            "clock",
            "capture clock is outside the frozen domains".to_string(),
        ));
    }
    // Journal timestamps are capture-clock values: only the window
    // frame may label them, never a relabeled foreign domain.
    if ctx.clock_domain != WINDOW_CLOCK_DOMAIN {
        return Err(CompositionError::new(
            "clock",
            format!(
                "journal timestamps need {}, not {}",
                WINDOW_CLOCK_DOMAIN, ctx.clock_domain
            ),
        ));
    }
    ctx.window
        .validate()
        .map_err(|err| CompositionError::new("window", err.to_string()))?;
    let mut facts = Vec::with_capacity(results.len());
    let mut seen: HashSet<String> = HashSet::with_capacity(results.len());
    for result in results {
        let fact = compose_one(ctx, result)?;
        if !seen.insert(fact.evidence_id.clone()) {
            return Err(CompositionError::new(
                "evidence_id",
                format!(
                    "duplicate evidence id {}: rows without transport sequences cannot disambiguate",
                    fact.evidence_id
                ),
            ));
        }
        facts.push(fact);
    }
    Ok(facts)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::common::MaybeU64;
    use crate::model::exposure::example_quality;

    fn admitted_window() -> JournalWindow {
        JournalWindow {
            epoch: 9,
            capture_start: 1_000_000_000,
            observation_end: 4_000_000_000,
            start: MaybeU64 {
                has: true,
                value: 1_000_000_000,
            },
            cutoff: MaybeU64::absent(),
            start_reason: String::new(),
            end_reason: "admission_open".to_string(),
            finalized: false,
        }
    }

    fn context() -> JournalSessionContext {
        JournalSessionContext {
            clock_domain: WINDOW_CLOCK_DOMAIN.to_string(),
            window: admitted_window(),
            quality: example_quality(),
        }
    }

    fn matched_result() -> JournalResult {
        JournalResult {
            direction: 1,
            cpu: 3,
            sequence: 7,
            exit_ns: 1_100_000_000,
            epoch: 9,
            token: 42,
            entry_ns: 1_000_000_100,
            pages: 2,
            native_result: 0,
            caller_status: 1,
            caller_class: 2,
            caller_label: 4,
            matched: true,
        }
    }

    #[test]
    fn matched_exit_composes_with_bounds_and_provenance() {
        let facts = compose_journal_facts(&context(), &[matched_result()]).expect("compose");
        let fact = &facts[0];
        assert_eq!(fact.evidence_id, "jr-42-3-7");
        assert_eq!(fact.source_id, "conversion-requests");
        assert_eq!(fact.operation_id, "op-42-3");
        assert_eq!(fact.epoch, 9);
        assert_eq!(fact.direction, "decrypt");
        assert_eq!(fact.caller_class, "swiotlb");
        assert_eq!(fact.semantics, "result");
        assert_eq!(fact.peer_class, "none-observed");
        assert_eq!(fact.observed_start, 1_000_000_100);
        assert_eq!(fact.observed_end, 1_100_000_000);
        assert_eq!(fact.length_bytes, 8192);
        assert_eq!(fact.native_result, Some(0));
        assert_eq!(fact.clock_domain, WINDOW_CLOCK_DOMAIN);
        fact.validate().expect("composed fact validates");
    }

    #[test]
    fn unmatched_exit_composes_at_zero_width() {
        let mut exit = matched_result();
        exit.token = 0;
        exit.entry_ns = 0;
        exit.matched = false;
        exit.caller_status = 0;
        exit.caller_class = 0;
        exit.caller_label = 0;
        let facts = compose_journal_facts(&context(), &[exit]).expect("compose");
        assert_eq!(facts[0].operation_id, "unmatched-3-7");
        assert_eq!(facts[0].observed_start, facts[0].observed_end);
    }

    #[test]
    fn zero_entry_matched_refuses_under_proved_admission() {
        // The decoder admits matched rows with unobserved (zero)
        // entry time, but admission cannot place them: the reader
        // refuses entry 0 below admission start, and composition
        // reuses that verdict instead of bounding at the exit.
        let mut exit = matched_result();
        exit.entry_ns = 0;
        let err = compose_journal_facts(&context(), &[exit]).expect_err("refuses");
        assert!(err.message.contains("window"), "{}", err.message);
    }

    #[test]
    fn foreign_epoch_refuses() {
        let mut other = matched_result();
        other.epoch = 10;
        let err = compose_journal_facts(&context(), &[matched_result(), other])
            .expect_err("foreign epoch refuses");
        assert!(err.message.contains("window"), "{}", err.message);
    }

    #[test]
    fn crossed_clocks_and_windows_refuse() {
        let mut bad_clock = context();
        bad_clock.clock_domain = "guest_boottime_elapsed".to_string();
        let err =
            compose_journal_facts(&bad_clock, &[matched_result()]).expect_err("relabel refuses");
        assert!(err.message.contains("clock"), "{}", err.message);
        let mut bad_clock = context();
        bad_clock.clock_domain = "wall_clock".to_string();
        assert!(compose_journal_facts(&bad_clock, &[matched_result()]).is_err());
        let mut bad_window = context();
        bad_window.window.epoch = 0;
        assert!(compose_journal_facts(&bad_window, &[matched_result()]).is_err());
        // Empty batches compose: nothing to refuse.
        assert!(compose_journal_facts(&context(), &[]).is_ok());
    }

    #[test]
    fn readiness_gates_match_the_reader() {
        let mut closed = context();
        closed.window.start = MaybeU64::absent();
        closed.window.start_reason = "not_opened".to_string();
        closed.window.end_reason = "not_opened".to_string();
        let mut exit = matched_result();
        exit.token = 0;
        exit.entry_ns = 0;
        exit.matched = false;
        exit.caller_status = 0;
        exit.caller_class = 0;
        exit.caller_label = 0;
        assert!(
            compose_journal_facts(&closed, &[exit]).is_err(),
            "nothing composes before readiness"
        );
        // Unproved (but not refused) admission verifies unmatched
        // exits while holding matched rows, exactly like the
        // reader.
        let mut unproved = context();
        unproved.window.start = MaybeU64::absent();
        unproved.window.start_reason = "readiness_unproved".to_string();
        unproved.window.end_reason = "close_unproved".to_string();
        assert!(
            compose_journal_facts(&unproved, std::slice::from_ref(&exit)).is_ok(),
            "unmatched exits verify without admission"
        );
        assert!(
            compose_journal_facts(&unproved, &[matched_result()]).is_err(),
            "matched rows need proved admission"
        );
    }

    #[test]
    fn duplicate_evidence_ids_refuse_the_batch() {
        // Two same-CPU unmatched exits without transport
        // sequences (token 0, sequence 0, as `to_result` builds)
        // would seal the same evidence id twice.
        let mut first = matched_result();
        first.token = 0;
        first.entry_ns = 0;
        first.matched = false;
        first.sequence = 0;
        first.caller_status = 0;
        first.caller_class = 0;
        first.caller_label = 0;
        let second = first;
        let err =
            compose_journal_facts(&context(), &[first, second]).expect_err("duplicate ids refuse");
        assert!(err.message.contains("evidence_id"), "{}", err.message);
    }

    #[test]
    fn cross_cpu_rows_keep_distinct_handles() {
        let mut first = matched_result();
        first.cpu = 3;
        let mut second = matched_result();
        second.cpu = 4;
        second.sequence = 7;
        let facts = compose_journal_facts(&context(), &[first, second]).expect("compose");
        assert_ne!(facts[0].evidence_id, facts[1].evidence_id);
        assert_ne!(facts[0].operation_id, facts[1].operation_id);
    }

    #[test]
    fn unmappable_rows_refuse_loudly() {
        let ctx = context();
        let mut bad_token = matched_result();
        bad_token.token = 0;
        assert!(compose_journal_facts(&ctx, &[bad_token]).is_err());
        let mut bad_dir = matched_result();
        bad_dir.direction = 9;
        assert!(compose_journal_facts(&ctx, &[bad_dir]).is_err());
        let mut bad_caller = matched_result();
        bad_caller.caller_status = 2;
        assert!(compose_journal_facts(&ctx, &[bad_caller]).is_err());
        // Resolved callers need the decoder's class/label pairing:
        // status 1 with class 0 refuses, and a label outside its
        // class refuses too.
        let mut zero_class = matched_result();
        zero_class.caller_class = 0;
        assert!(compose_journal_facts(&ctx, &[zero_class]).is_err());
        let mut bad_label = matched_result();
        bad_label.caller_label = 9;
        assert!(compose_journal_facts(&ctx, &[bad_label]).is_err());
        let mut bad_pages = matched_result();
        bad_pages.pages = -1;
        assert!(compose_journal_facts(&ctx, &[bad_pages]).is_err());
        let mut bad_epoch = matched_result();
        bad_epoch.epoch = 0;
        assert!(compose_journal_facts(&ctx, &[bad_epoch]).is_err());
        let mut bad_window = matched_result();
        bad_window.exit_ns = 9_000_000_000;
        assert!(compose_journal_facts(&ctx, &[bad_window]).is_err());
        // Entry after exit breaks decoder order even inside
        // the windows.
        let mut bad_entry = matched_result();
        bad_entry.entry_ns = 2_000_000_000;
        bad_entry.exit_ns = 1_500_000_000;
        assert!(compose_journal_facts(&ctx, &[bad_entry]).is_err());
        // An entry below admission start breaks admission even
        // with an observed exit.
        let mut early = matched_result();
        early.entry_ns = 999_999_999;
        early.exit_ns = 1_000_000_000;
        assert!(compose_journal_facts(&ctx, &[early]).is_err());
    }
}
