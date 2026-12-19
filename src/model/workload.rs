// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in completion evidence on the guest's active monotonic clock.
//!
//! The local controller supplies bounds, not a proof of workload identity,
//! success, page state or source coverage. The recorder stamps readiness,
//! receipt and the last active cut, before terminal drain or close scans.

use super::scan::{Scanner, expect_colon, object_is_empty, object_next, parse_u64_field};
use super::validate::ValidationError;

/// Marker contract version, independent of the product and event versions.
pub const BOUNDARY_VERSION: &str = "1";
/// Version of the optional executed-copy capability binding.
pub const COPY_BINDING_VERSION: &str = "1";
/// All times use the recorder's guest CLOCK_MONOTONIC domain.
pub const BOUNDARY_CLOCK: &str = "guest_monotonic_active";
/// The producer is the local pipe controller. This is not authentication.
pub const BOUNDARY_SUPPLIER: &str = "local-controller";
/// Maximum requested follow-up, in guest-clock nanoseconds.
pub const MAX_FOLLOW_UP_NS: u64 = 300_000_000_000;
const FIELD: &str = "workload_boundary";

/// Completion interval declared by the local controller, with native receipt time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WorkloadReceipt {
    /// Earliest possible completion, inclusive.
    pub completion_earliest_ns: u64,
    /// Latest possible completion, inclusive.
    pub completion_latest_ns: u64,
    /// Guest recorder time when the complete one-shot input was received.
    pub received_ns: u64,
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
    const KEYS: [&str; 3] = [
        "completion_earliest_ns",
        "completion_latest_ns",
        "received_ns",
    ];
    scan.begin_object(FIELD)?;
    let mut fields = [None; KEYS.len()];
    if !object_is_empty(scan, FIELD)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(FIELD)?;
            expect_colon(scan, FIELD)?;
            let index = KEYS
                .iter()
                .position(|k| *k == key)
                .ok_or_else(|| ValidationError::new(FIELD, "unknown receipt field"))?;
            if fields[index].is_some() {
                return Err(ValidationError::new(FIELD, "duplicate receipt field"));
            }
            fields[index] = Some(parse_u64_field(scan, FIELD)?);
            if !object_next(scan, FIELD)? {
                break;
            }
        }
    }
    scan.end_object(FIELD)?;
    let [
        Some(completion_earliest_ns),
        Some(completion_latest_ns),
        Some(received_ns),
    ] = fields
    else {
        return Err(ValidationError::new(FIELD, "missing receipt field"));
    };
    Ok(Some(WorkloadReceipt {
        completion_earliest_ns,
        completion_latest_ns,
        received_ns,
    }))
}

pub(crate) fn parse_workload_boundary(
    scan: &mut Scanner<'_>,
) -> Result<WorkloadBoundary, ValidationError> {
    const KEYS: [&str; 8] = [
        "version",
        "clock",
        "supplier",
        "readiness_ns",
        "active_end_ns",
        "requested_follow_up_ns",
        "rejected",
        "receipt",
    ];
    const LABELS: [&str; 3] = [BOUNDARY_VERSION, BOUNDARY_CLOCK, BOUNDARY_SUPPLIER];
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
                .ok_or_else(|| ValidationError::new(FIELD, "unknown field"))?;
            if std::mem::replace(&mut seen[index], true) {
                return Err(ValidationError::new(FIELD, "duplicate field"));
            }
            match index {
                0..=2 => {
                    if scan.parse_string(FIELD)? != LABELS[index] {
                        return Err(ValidationError::new(
                            FIELD,
                            "unknown version, clock or supplier",
                        ));
                    }
                }
                3 => out.readiness_ns = parse_u64_field(scan, FIELD)?,
                4 => out.active_end_ns = parse_u64_field(scan, FIELD)?,
                5 => out.requested_follow_up_ns = parse_u64_field(scan, FIELD)?,
                6 => {
                    scan.skip_ws();
                    out.rejected = scan.parse_bool(FIELD)?;
                }
                7 => out.receipt = parse_receipt(scan)?,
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
