// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in completion evidence on the guest's active monotonic clock.
//!
//! The local controller supplies bounds, not a proof of workload identity,
//! page state or source coverage. The recorder stamps readiness,
//! receipt and the last active cut, before terminal drain or close scans.

use super::common::MaybeU64;
use super::scan::{
    Scanner, expect_colon, object_is_empty, object_next, parse_nullable_u64, parse_u64_field,
};
use super::validate::ValidationError;

/// Maximum requested follow-up, in guest-clock nanoseconds.
pub const MAX_FOLLOW_UP_NS: u64 = 300_000_000_000;
const FIELD: &str = "workload_boundary";

/// How the command ended, as the controller saw it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandEnd {
    Status(u8),
    Signal(u8),
}

/// Completion interval declared by the local controller, with native receipt time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadReceipt {
    /// Earliest possible completion, inclusive.
    pub completion_earliest_ns: u64,
    /// Latest possible completion, inclusive.
    pub completion_latest_ns: u64,
    /// Guest recorder time when the complete one-shot input was received.
    pub received_ns: u64,
    /// `None` when the controller did not say it.
    pub ended: Option<CommandEnd>,
}

/// Committed workload boundary and maximum active follow-up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadBoundary {
    /// Guest recorder time immediately before readiness publication.
    pub readiness_ns: u64,
    /// Last active-loop cut, excluding terminal drain and finalization.
    /// This is a ceiling for any source-specific coverage, not a continuity proof.
    pub active_end_ns: u64,
    /// Requested follow-up after the latest possible completion.
    pub requested_follow_up_ns: u64,
    /// True for malformed, mismatched, or temporally invalid inputs.
    pub rejected: bool,
    /// The one admitted marker, or None when missing or rejected.
    pub receipt: Option<WorkloadReceipt>,
}

impl WorkloadBoundary {
    /// Whether the active horizon reached the requested amount of guest time.
    /// Callers must separately check event/metadata integrity and scoped source quality.
    pub fn follow_up_complete(&self) -> bool {
        !self.rejected
            && self.receipt.is_some_and(|r| {
                self.active_end_ns
                    .checked_sub(r.completion_latest_ns)
                    .is_some_and(|n| n >= self.requested_follow_up_ns)
            })
    }

    /// Check temporal containment; end is exclusive.
    pub fn validate(&self, start: u64, end: u64) -> Result<(), ValidationError> {
        if self.readiness_ns == 0
            || self.readiness_ns < start
            || self.active_end_ns < self.readiness_ns
            || self.active_end_ns >= end
            || self.requested_follow_up_ns == 0
            || self.requested_follow_up_ns > MAX_FOLLOW_UP_NS
        {
            return Err(ValidationError::new(
                FIELD,
                "invalid active window or follow-up",
            ));
        }
        if let Some(receipt) = self.receipt
            && (self.rejected
                || receipt.completion_earliest_ns < self.readiness_ns
                || receipt.completion_latest_ns < receipt.completion_earliest_ns
                || receipt.received_ns < receipt.completion_latest_ns
                || receipt.received_ns > self.active_end_ns)
        {
            return Err(ValidationError::new(FIELD, "invalid receipt interval"));
        }
        Ok(())
    }
}

fn parse_receipt(scan: &mut Scanner<'_>) -> Result<Option<WorkloadReceipt>, ValidationError> {
    scan.skip_ws();
    if scan.peek(FIELD)? == b'n' {
        scan.parse_null(FIELD)?;
        return Ok(None);
    }
    const KEYS: [&str; 5] = [
        "completion_earliest_ns",
        "completion_latest_ns",
        "received_ns",
        "exit_status",
        "signal",
    ];
    scan.begin_object(FIELD)?;
    let mut fields = [const { None }; KEYS.len()];
    if !object_is_empty(scan, FIELD)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(FIELD)?;
            expect_colon(scan, FIELD)?;
            let index = KEYS
                .iter()
                .position(|k| *k == key)
                .ok_or_else(|| scan.unknown_field(FIELD))?;
            if fields[index].is_some() {
                return Err(ValidationError::new(FIELD, "duplicate receipt field"));
            }
            fields[index] = Some(match index {
                0..3 => MaybeU64::of(parse_u64_field(scan, FIELD)?),
                _ => parse_nullable_u64(scan, FIELD)?,
            });
            if !object_next(scan, FIELD)? {
                break;
            }
        }
    }
    scan.end_object(FIELD)?;
    let [
        Some(earliest),
        Some(latest),
        Some(received),
        Some(status),
        Some(signal),
    ] = fields
    else {
        return Err(ValidationError::new(FIELD, "missing receipt field"));
    };
    let byte = |n: MaybeU64| u8::try_from(n.value).ok();
    let ended = match (status.has, signal.has) {
        (false, false) => Some(None),
        (true, false) => byte(status).map(|n| Some(CommandEnd::Status(n))),
        (false, true) => byte(signal)
            .filter(|n| *n > 0)
            .map(|n| Some(CommandEnd::Signal(n))),
        (true, true) => None,
    };
    let ended = ended.ok_or_else(|| ValidationError::new(FIELD, "invalid end of the command"))?;
    Ok(Some(WorkloadReceipt {
        completion_earliest_ns: earliest.value,
        completion_latest_ns: latest.value,
        received_ns: received.value,
        ended,
    }))
}

pub(crate) fn parse_workload_boundary(
    scan: &mut Scanner<'_>,
) -> Result<WorkloadBoundary, ValidationError> {
    const KEYS: [&str; 5] = [
        "readiness_ns",
        "active_end_ns",
        "requested_follow_up_ns",
        "rejected",
        "receipt",
    ];
    scan.begin_object(FIELD)?;
    let mut out = WorkloadBoundary {
        readiness_ns: 0,
        active_end_ns: 0,
        requested_follow_up_ns: 0,
        rejected: false,
        receipt: None,
    };
    let mut seen = [false; KEYS.len()];
    if !object_is_empty(scan, FIELD)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(FIELD)?;
            expect_colon(scan, FIELD)?;
            let index = KEYS
                .iter()
                .position(|k| *k == key)
                .ok_or_else(|| scan.unknown_field(FIELD))?;
            if std::mem::replace(&mut seen[index], true) {
                return Err(ValidationError::new(FIELD, "duplicate field"));
            }
            match index {
                0 => out.readiness_ns = parse_u64_field(scan, FIELD)?,
                1 => out.active_end_ns = parse_u64_field(scan, FIELD)?,
                2 => out.requested_follow_up_ns = parse_u64_field(scan, FIELD)?,
                3 => {
                    scan.skip_ws();
                    out.rejected = scan.parse_bool(FIELD)?;
                }
                4 => out.receipt = parse_receipt(scan)?,
                _ => unreachable!(),
            }
            if !object_next(scan, FIELD)? {
                break;
            }
        }
    }
    scan.end_object(FIELD)?;
    if seen.contains(&false) {
        return Err(ValidationError::new(FIELD, "missing field"));
    }
    Ok(out)
}
