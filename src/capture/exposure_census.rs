// SPDX-License-Identifier: GPL-3.0-or-later
//! Guest-view census of a capture's end, and the row type of a compared
//! class.
//!
//! It takes no live input and performs no I/O. Every count is an observed
//! total with a unit, never an interpreted verdict.

use crate::model::exposure::Quality as ModelQuality;
use crate::model::exposure::{
    AGGREGATE, BASELINE, BaselineSample, ChannelQuality, CoverageSource, DETAIL, IDENTITY, TERMINAL,
};

/// Per-row quality across the five channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quality {
    pub detail: String,
    pub aggregate: String,
    pub identity: String,
    pub baseline: String,
    pub terminal: String,
}

impl Quality {
    /// Quality for a compatible row with a null delta: no
    /// channel claims completeness for unknown data.
    pub fn unknown() -> Self {
        Self::level("unknown", "unknown")
    }

    /// Quality for a refused row: the comparison never ran.
    pub fn refused() -> Self {
        Self::level("refused", "refused")
    }

    fn level(other: &str, identity: &str) -> Self {
        Self {
            detail: other.to_string(),
            aggregate: other.to_string(),
            identity: identity.to_string(),
            baseline: other.to_string(),
            terminal: other.to_string(),
        }
    }
}

/// One compared class: compatibility verdict plus, only for
/// compatible classes, an exact delta and stated uncertainty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CensusDelta {
    pub class_id: String,
    pub compatibility: String,
    pub reason: String,
    pub left_evidence: String,
    pub right_evidence: String,
    pub delta: Option<i64>,
    pub delta_reason: Option<String>,
    pub uncertainty: Option<u64>,
    pub uncertainty_reason: Option<String>,
    pub unit: String,
    pub scope: String,
    pub quality: Quality,
}

/// A meaning-carrying string counts as missing when it is
/// empty or every character is ASCII whitespace: space, tab,
/// line feed, carriage return, vertical tab or form feed.
/// This definition is shared verbatim with the Python oracle
/// so both sides always agree.
pub(crate) fn is_blank(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .all(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

/// Catalog source this sweep observes.
pub const SWEEP_SOURCE_ID: &str = "sharing-census";
/// Owning capability of the sweep.
pub const SWEEP_CAPABILITY: &str = "census";
/// Subject class of the sweep.
pub const SWEEP_SUBJECT_ID: &str = "guest-direct-map";
/// Address namespace of sweep observations.
pub const SWEEP_NAMESPACE: &str = "guest_physical";
/// Capture phase of the sweep, per the catalog entry.
pub const SWEEP_PHASE: &str = "pre_attach";
/// Deferred scan scope of sweep samples.
pub const SWEEP_SCOPE: &str = "guest-view";

/// Byte-unit census classes in sweep order.
pub const SWEEP_BYTE_CLASSES: [&str; 4] = [
    "pool-used-bytes",
    "pool-capacity-bytes",
    "pool-hiwater-bytes",
    "bounced-bytes",
];
/// Count-unit census classes in sweep order.
pub const SWEEP_COUNT_CLASSES: [&str; 4] = [
    "bounce-attempts",
    "maps-observed",
    "unmaps-observed",
    "copies-observed",
];

/// One census sweep input: pool halves, event counts, and run identity.
///
/// Pool halves are `None` exactly when unreadable; then
/// `pool_residual` carries the sampler's first-failure
/// residual (`absent`, `denied`, `unparseable`, `untracked`,
/// or `""` when every half read). Event counts are `None` exactly
/// when their channel did not run, except `bounced_bytes`:
/// callers pass `None` there with `attempts` present on
/// byte-sum overflow (`bounced_overflowed`) or when the
/// lifecycle channel never recorded outcomes.
/// `loss_measured` carries the resolved session detail
/// loss, or `None` when unobserved: zero is claimed only
/// when measured as zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepInput {
    /// Pool used bytes; `None` when unreadable.
    pub pool_used_bytes: Option<u64>,
    /// Pool capacity bytes; `None` when unreadable.
    pub pool_capacity_bytes: Option<u64>,
    /// Pool high-water bytes; `None` when unreadable.
    pub pool_hiwater_bytes: Option<u64>,
    /// Sampler first-failure residual.
    pub pool_residual: String,
    /// Observed bounce attempts; `None` when unrecorded.
    pub attempts: Option<u64>,
    /// Bounced bytes summed over successful slot
    /// allocations; `None` when unobserved. Requested
    /// bytes are never a substitute: failed attempts
    /// bounce nothing.
    pub bounced_bytes: Option<u64>,
    /// True when bounced bytes overflowed (`None` means
    /// quarantined); false means the lifecycle channel
    /// did not record (`None` means channel-not-recorded).
    /// Meaningless unless `attempts` is `Some` and
    /// `bounced_bytes` is `None`.
    pub bounced_overflowed: bool,
    /// Observed maps; `None` when unrecorded.
    pub maps: Option<u64>,
    /// Observed unmaps; `None` when unrecorded.
    pub unmaps: Option<u64>,
    /// Observed copies; `None` when unrecorded.
    pub copies: Option<u64>,
    /// Resolved session detail loss. `Some` only when
    /// the session kept a loss count after every
    /// downgrade (unverified liveness, silent hooks,
    /// lower bounds); zero is claimed only when measured
    /// as zero, never when unobserved.
    pub loss_measured: Option<u64>,
    /// True when the session detail closed complete. The
    /// census grades detail complete only under a closed
    /// session detail: lifecycle lower bounds, unverified
    /// liveness, and silent hooks all flow through this
    /// bit, so the sweep can never out-claim the detail
    /// accounting its count classes come from.
    pub session_detail_complete: bool,
    /// Session terminal status; the census terminal
    /// channel copies it verbatim and so never claims
    /// better settlement than the capture proved.
    pub terminal_status: String,
    /// Session terminal loss when counted.
    pub terminal_loss: Option<u64>,
    /// Semantic profile that admitted the source.
    pub profile_id: String,
    /// Exact admitted platform cell.
    pub platform_cell: String,
    /// Observed window start in nanoseconds.
    pub window_start_ns: u64,
    /// Observed window end in nanoseconds.
    pub window_end_ns: u64,
}

/// One census sweep output: coverage plus the bytes and
/// count baseline samples, in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SweepOutput {
    /// Coverage claimed for the sweep window.
    pub coverage: CoverageSource,
    /// Baseline samples: bytes units, then count units.
    pub samples: Vec<BaselineSample>,
}

/// Residual reason for one unknown class: the pool
/// residual mapped to a source reason, `quarantined`
/// for a bounced-bytes overflow (bytes summed past
/// u64 hold no exact value), or `channel-not-recorded`
/// for event classes of channels that did not run.
/// Unknown garbage residuals quarantine: unrecognized
/// failure text is held out, never trusted.
fn class_residual(pool_residual: &str, overflowed: bool, channel_absent: bool) -> &'static str {
    if overflowed {
        return "quarantined";
    }
    if channel_absent {
        return "channel-not-recorded";
    }
    match pool_residual {
        "denied" => "access-denied",
        "absent" | "untracked" => "no-safe-source",
        _ => "quarantined",
    }
}

fn sweep_channel(status: &str, loss: Option<u64>) -> ChannelQuality {
    ChannelQuality {
        status: status.to_string(),
        loss,
    }
}

/// Sweep quality: detail and aggregate claim complete
/// only when every class is known, the session detail
/// closed complete, and the loss legs measured zero;
/// unknown or positive loss degrades to partial. Identity
/// and baseline describe the well-formed sample itself
/// (bound ids, structured observation) with unobservable
/// loss; the terminal copies the session terminal, never
/// better than the capture proved.
fn sweep_quality(
    complete: bool,
    loss: Option<u64>,
    terminal_status: &str,
    terminal_loss: Option<u64>,
) -> ModelQuality {
    let graded = if complete && loss == Some(0) {
        "complete_for_scope"
    } else {
        "partial"
    };
    let mut quality = [
        sweep_channel("", None),
        sweep_channel("", None),
        sweep_channel("", None),
        sweep_channel("", None),
        sweep_channel("", None),
    ];
    quality[DETAIL] = sweep_channel(graded, loss);
    quality[AGGREGATE] = sweep_channel(graded, loss);
    quality[IDENTITY] = sweep_channel("complete_for_scope", None);
    quality[BASELINE] = sweep_channel("complete_for_scope", None);
    quality[TERMINAL] = sweep_channel(terminal_status, terminal_loss);
    quality
}

/// Sweep one census window into coverage plus samples.
///
/// Unknown classes are omitted from counts (never zeroed);
/// `visited`/`returned` and the quality channels record
/// the gap, and the coverage reason names the first
/// residual in class order, or `none` when every class is
/// known. The sweep performs one read per counter under
/// `interval` atomicity and observes no tearing.
pub fn sweep_census(input: &SweepInput) -> SweepOutput {
    let pool = [
        ("pool-used-bytes", input.pool_used_bytes),
        ("pool-capacity-bytes", input.pool_capacity_bytes),
        ("pool-hiwater-bytes", input.pool_hiwater_bytes),
    ];
    let mut byte_counts: Vec<(String, u64)> = Vec::new();
    let mut first_residual: Option<&str> = None;
    for (name, value) in &pool {
        match value {
            Some(value) => byte_counts.push((name.to_string(), *value)),
            None => {
                if first_residual.is_none() {
                    first_residual = Some(class_residual(&input.pool_residual, false, false));
                }
            }
        }
    }
    match (input.attempts, input.bounced_bytes) {
        (Some(_), Some(bytes)) => byte_counts.push(("bounced-bytes".to_string(), bytes)),
        (Some(_), None) => {
            // Attempts were counted but bounced bytes are
            // not summable: either the success-byte sum
            // overflowed, or the lifecycle channel never
            // recorded outcomes.
            if first_residual.is_none() {
                first_residual = Some(class_residual(
                    "",
                    input.bounced_overflowed,
                    !input.bounced_overflowed,
                ));
            }
        }
        (None, _) => {
            if first_residual.is_none() {
                first_residual = Some(class_residual("", false, true));
            }
        }
    }
    let events = [
        ("bounce-attempts", input.attempts),
        ("maps-observed", input.maps),
        ("unmaps-observed", input.unmaps),
        ("copies-observed", input.copies),
    ];
    let mut count_counts: Vec<(String, u64)> = Vec::new();
    for (name, value) in &events {
        match value {
            Some(value) => count_counts.push((name.to_string(), *value)),
            None => {
                if first_residual.is_none() {
                    first_residual = Some(class_residual("", false, true));
                }
            }
        }
    }
    let known = byte_counts.len() + count_counts.len();
    let total = SWEEP_BYTE_CLASSES.len() + SWEEP_COUNT_CLASSES.len();
    let (status, reason) = if known == total {
        ("available", "none")
    } else if known == 0 {
        (
            "unavailable",
            first_residual.unwrap_or("channel-not-recorded"),
        )
    } else {
        match first_residual {
            Some(residual) => ("partial", residual),
            // Unreachable: every omission records a residual.
            None => ("partial", "quarantined"),
        }
    };
    let bytes_complete = byte_counts.len() == SWEEP_BYTE_CLASSES.len();
    let count_complete = count_counts.len() == SWEEP_COUNT_CLASSES.len();
    // Detail completeness additionally needs a closed
    // session detail (see the input bit): class coverage
    // alone never out-claims the detail accounting.
    let closed = input.session_detail_complete;
    let coverage = CoverageSource {
        source_id: SWEEP_SOURCE_ID.to_string(),
        capability: SWEEP_CAPABILITY.to_string(),
        profile_id: input.profile_id.clone(),
        subject_id: SWEEP_SUBJECT_ID.to_string(),
        platform_cell: input.platform_cell.clone(),
        address_namespace: SWEEP_NAMESPACE.to_string(),
        phase: SWEEP_PHASE.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        window_start_ns: input.window_start_ns,
        window_end_ns: input.window_end_ns,
        quality: sweep_quality(
            known == total && closed,
            input.loss_measured,
            &input.terminal_status,
            input.terminal_loss,
        ),
    };
    let bytes_returned = byte_counts.len() as u64;
    let count_returned = count_counts.len() as u64;
    let bytes_sample = BaselineSample {
        sample_id: "census-sweep-bytes".to_string(),
        source_id: SWEEP_SOURCE_ID.to_string(),
        start_time: input.window_start_ns,
        end_time: input.window_end_ns,
        scope: SWEEP_SCOPE.to_string(),
        counts: byte_counts,
        units: "bytes".to_string(),
        visited: SWEEP_BYTE_CLASSES.len() as u64,
        returned: bytes_returned,
        bounded: false,
        atomicity: "interval".to_string(),
        quality: sweep_quality(
            bytes_complete && closed,
            input.loss_measured,
            &input.terminal_status,
            input.terminal_loss,
        ),
    };
    let count_sample = BaselineSample {
        sample_id: "census-sweep-count".to_string(),
        source_id: SWEEP_SOURCE_ID.to_string(),
        start_time: input.window_start_ns,
        end_time: input.window_end_ns,
        scope: SWEEP_SCOPE.to_string(),
        counts: count_counts,
        units: "count".to_string(),
        visited: SWEEP_COUNT_CLASSES.len() as u64,
        returned: count_returned,
        bounded: false,
        atomicity: "interval".to_string(),
        quality: sweep_quality(
            count_complete && closed,
            input.loss_measured,
            &input.terminal_status,
            input.terminal_loss,
        ),
    };
    // Coverage reason `none` holds only when available.
    debug_assert!((status == "available") == (reason == "none"));
    SweepOutput {
        coverage,
        samples: vec![bytes_sample, count_sample],
    }
}
