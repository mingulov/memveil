// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit start/stop boundaries and terminal evidence.
//!
//! The stop protocol runs readiness, admission close, quiescence,
//! bounded drain to a proved transport boundary, counter sampling,
//! and finalization. Each stage records what it proved; finalization
//! reports `complete` only when admission closed, quiescence was
//! observed, the drain reached its boundary, and the final counter
//! sample succeeded. Anything less yields `partial` with a named reason,
//! never a silent complete. A failed admission close finalizes
//! through `fail_close` with its own reason; the close is never
//! claimed when the detach failed.
//!
//! A quiet ring proves nothing by itself: zero drained records
//! without observed quiescence stays partial.
//!
//! Live, `quiescence_observed` means the collector's
//! quiescence-equivalence proof held (eligibility, a clean
//! boundary drain, stable end cuts, exact detail accounting,
//! nothing latched, fresh terminal revalidation, and explicit
//! post-cut activity zeros), checked at the one call site
//! between the drain record and the counter sample.
//! A new boundary claim invalidates any earlier counter
//! sample, which must follow the last drain. Finalization is
//! terminal: a second finalize raises instead of replacing
//! the evidence. The controller waits for BPF callbacks, not for
//! logical mappings to end.
//!
//! The default stop budget is 5000 ms of monotonic time. The
//! budget bounds waiting; a deadline never establishes
//! quiescence. Elapsed time and the budget travel in the evidence
//! so session metadata can record them.

/// Default stop budget in milliseconds.
pub const STOP_BUDGET_MS: i64 = 5000;

/// One stop-protocol misuse: stage called out of order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopError {
    /// Misuse detail.
    pub message: String,
}

impl StopError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for StopError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "StopError(message={})", self.message)
    }
}

impl std::error::Error for StopError {}

/// Terminal evidence for one stop sequence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopEvidence {
    /// `complete` or `partial`.
    pub outcome: String,
    /// Failure reason; empty when complete.
    pub reason: String,
    /// Stop budget in milliseconds.
    pub stop_budget_ms: i64,
    /// Elapsed stop time in milliseconds.
    pub elapsed_ms: i64,
    /// True when admission closed cleanly.
    pub admission_closed: bool,
    /// True when quiescence was observed.
    pub quiescence_observed: bool,
    /// Records the drain claimed.
    pub drained_records: i64,
    /// True when a drain ran.
    pub has_drained: bool,
    /// True when the ring was busy at the drain.
    pub busy_at_drain: bool,
    /// True when the final counter sample succeeded.
    pub counters_valid: bool,
}

/// Scripted stop protocol with explicit per-stage proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopController {
    ready: bool,
    closed: bool,
    close_ok: bool,
    quiesced: bool,
    drained: i64,
    has_drained: bool,
    busy: bool,
    sampled: bool,
    counters_ok: bool,
    finalized: bool,
}

impl StopController {
    /// A fresh controller; call [`StopController::mark_ready`] next.
    pub fn new() -> Self {
        Self {
            ready: false,
            closed: false,
            close_ok: false,
            quiesced: false,
            drained: 0,
            has_drained: false,
            busy: false,
            sampled: false,
            counters_ok: false,
            finalized: false,
        }
    }

    /// Record startup readiness; measurement may begin.
    pub fn mark_ready(&mut self) {
        self.ready = true;
    }

    /// Close admission; no new writer may begin.
    pub fn close_admission(&mut self) -> Result<(), StopError> {
        if !self.ready {
            return Err(StopError::new("close_admission before mark_ready"));
        }
        if self.closed {
            return Err(StopError::new("close_admission twice"));
        }
        self.closed = true;
        self.close_ok = true;
        Ok(())
    }

    /// Record a failed admission close; finalizes partial.
    pub fn fail_close(&mut self) -> Result<(), StopError> {
        if !self.ready {
            return Err(StopError::new("fail_close before mark_ready"));
        }
        if self.closed {
            return Err(StopError::new("fail_close twice"));
        }
        self.closed = true;
        Ok(())
    }

    /// Record observed quiescence; admission must be closed.
    ///
    /// Live, the collector calls this exactly once per run and
    /// only after its quiescence-equivalence proof holds; a
    /// protocol error there follows the misuse path.
    pub fn observe_quiescence(&mut self) -> Result<(), StopError> {
        if !self.closed {
            return Err(StopError::new("quiescence before close_admission"));
        }
        self.quiesced = true;
        Ok(())
    }

    /// Record one bounded drain: records read, BUSY seen or not.
    ///
    /// A new boundary claim invalidates any earlier
    /// counter sample: the sample must follow the last
    /// drain.
    pub fn drain(&mut self, records: i64, busy: bool) -> Result<(), StopError> {
        if !self.closed {
            return Err(StopError::new("drain before close_admission"));
        }
        self.drained = records;
        self.has_drained = true;
        self.sampled = false;
        self.counters_ok = false;
        self.busy = busy;
        Ok(())
    }

    /// Record the final counter-sample outcome.
    pub fn sample_counters(&mut self, ok: bool) {
        self.sampled = true;
        self.counters_ok = ok;
    }

    /// Build terminal evidence; partial unless all stages proved.
    pub fn finalize_over_budget(&mut self, elapsed_ms: i64) -> Result<StopEvidence, StopError> {
        if !self.closed {
            return Err(StopError::new("finalize before close_admission"));
        }
        if self.finalized {
            return Err(StopError::new("finalize twice"));
        }
        self.finalized = true;
        let mut reason = String::new();
        let mut complete = true;
        if !self.close_ok {
            complete = false;
            reason = "admission close failed".to_string();
        } else if !self.quiesced {
            complete = false;
            reason = "quiescence unproven".to_string();
        } else if !self.has_drained {
            complete = false;
            reason = "drain missing".to_string();
        } else if self.busy {
            complete = false;
            reason = "transport BUSY at drain".to_string();
        } else if !self.sampled || !self.counters_ok {
            complete = false;
            reason = "final counter sample failed".to_string();
        } else if elapsed_ms > STOP_BUDGET_MS {
            complete = false;
            reason = "stop budget exhausted".to_string();
        }
        let outcome = if complete { "complete" } else { "partial" }.to_string();
        Ok(StopEvidence {
            outcome,
            reason,
            stop_budget_ms: STOP_BUDGET_MS,
            elapsed_ms,
            admission_closed: self.close_ok,
            quiescence_observed: self.quiesced,
            drained_records: self.drained,
            has_drained: self.has_drained,
            busy_at_drain: self.busy,
            counters_valid: self.sampled && self.counters_ok,
        })
    }
}

impl Default for StopController {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::{STOP_BUDGET_MS, StopController};

    #[test]
    fn clean_stop_completes() {
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.close_admission().expect("close");
        ctl.observe_quiescence().expect("quiesce");
        ctl.drain(0, false).expect("drain");
        ctl.sample_counters(true);
        let ev = ctl.finalize_over_budget(0).expect("finalize");
        assert_eq!(ev.outcome, "complete");
        assert_eq!(ev.stop_budget_ms, STOP_BUDGET_MS);
        assert!(ev.counters_valid);
    }

    #[test]
    fn failed_final_snapshot_partial() {
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.close_admission().expect("close");
        ctl.observe_quiescence().expect("quiesce");
        ctl.drain(0, false).expect("drain");
        ctl.sample_counters(false);
        let ev = ctl.finalize_over_budget(0).expect("finalize");
        assert_eq!(ev.outcome, "partial");
        assert!(!ev.counters_valid);
    }

    #[test]
    fn busy_record_retried_then_partial() {
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.close_admission().expect("close");
        ctl.observe_quiescence().expect("quiesce");
        ctl.drain(0, true).expect("drain");
        ctl.sample_counters(true);
        let ev = ctl.finalize_over_budget(0).expect("finalize");
        assert_eq!(ev.outcome, "partial");
        assert!(ev.busy_at_drain);
    }

    #[test]
    fn quiet_ring_without_quiescence_never_complete() {
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.close_admission().expect("close");
        // Zero drained records prove nothing: finalizing without
        // observed quiescence is partial.
        ctl.drain(0, false).expect("drain");
        ctl.sample_counters(true);
        let ev = ctl.finalize_over_budget(0).expect("finalize");
        assert_eq!(ev.outcome, "partial");
    }

    #[test]
    fn budget_exhaustion_partial() {
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.close_admission().expect("close");
        let ev = ctl
            .finalize_over_budget(STOP_BUDGET_MS + 1)
            .expect("finalize");
        assert_eq!(ev.outcome, "partial");
        assert_eq!(ev.elapsed_ms, STOP_BUDGET_MS + 1);
        assert_eq!(ev.stop_budget_ms, STOP_BUDGET_MS);
    }

    #[test]
    fn finalize_requires_close() {
        let mut ctl = StopController::new();
        ctl.mark_ready();
        assert!(ctl.finalize_over_budget(0).is_err());
    }

    #[test]
    fn failed_admission_close_partial() {
        // A failed admission close finalizes partial with its
        // own reason, not as unproven quiescence.
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.fail_close().expect("fail close");
        ctl.drain(0, false).expect("drain");
        ctl.sample_counters(true);
        let ev = ctl.finalize_over_budget(10).expect("finalize");
        assert_eq!(ev.outcome, "partial");
        assert_eq!(ev.reason, "admission close failed");
        assert!(!ev.admission_closed);
    }

    #[test]
    fn finalize_seals_evidence() {
        // Finalization is terminal: a second finalize raises
        // instead of erasing an established failure. A budget
        // failure proved once cannot become complete.
        let mut ctl = StopController::new();
        ctl.mark_ready();
        ctl.close_admission().expect("close");
        ctl.observe_quiescence().expect("quiesce");
        ctl.drain(0, false).expect("drain");
        ctl.sample_counters(true);
        let ev = ctl
            .finalize_over_budget(STOP_BUDGET_MS + 1)
            .expect("finalize");
        assert_eq!(ev.outcome, "partial");
        assert_eq!(ev.reason, "stop budget exhausted");
        assert!(ctl.finalize_over_budget(0).is_err());
    }

    #[test]
    fn close_requires_ready() {
        let mut ctl = StopController::new();
        assert!(ctl.close_admission().is_err());
    }
}
