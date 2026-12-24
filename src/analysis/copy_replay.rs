// SPDX-License-Identifier: GPL-3.0-or-later
//! Retained, guest-wide SWIOTLB copies of the capture window, for
//! `report --assessment`. These are CPU copy directions, not DMA
//! directions, process attribution, or host access.

use crate::capture::lifecycle::{HOOK_BOUNCE as COPY_HOOK, HOOK_BOUNCE_EXIT};
use crate::model::{
    event::Event,
    integrity::WORKLOAD_COMMITMENT_VERSION,
    session::{Channel, Session},
};

/// Evidence that the retained stream and its own session reached checked EOF.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Verification {
    /// Event digest verified at EOF.
    pub events: bool,
    /// Metadata commitment verified at EOF.
    pub metadata: bool,
    /// Checkpoint or otherwise recovered input.
    pub recovered: bool,
}

/// Exact counts and byte totals over retained executed-copy rows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DirectionalCopies {
    /// Copies of the original buffer into a bounce buffer.
    pub original_to_bounce_records: u64,
    /// Copies from a bounce buffer into the original buffer.
    pub bounce_to_original_records: u64,
    /// Executed original-to-bounce copy bytes.
    pub original_to_bounce_bytes: u128,
    /// Executed bounce-to-original copy bytes.
    pub bounce_to_original_bytes: u128,
}

/// One recorded source description. No device or process joins are made.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CopySource {
    /// Observed hook name.
    pub hook: String,
    /// Event producer backend.
    pub backend: String,
    /// Semantic copy profile id.
    pub profile: String,
}

/// Reason the retained rows do not qualify, separate from the rows themselves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyRefusal {
    /// The capture or required metadata did not verify at EOF.
    WindowUnverified,
    /// The selected source does not establish copy coverage in this window.
    SourceUnavailable,
    /// A v4 copy capability descriptor was recorded without its optional binding.
    CapabilityUnbound,
    /// The sources cannot be treated as one measurement series.
    SourceMismatch,
    /// Detail or terminal completeness is not established.
    CoverageIncomplete,
    /// The capture window is empty.
    WindowMismatch,
    /// Arithmetic could not be represented.
    Overflow,
}

/// A window can retain observations without qualifying.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyWindow {
    /// Raw retained counts, absent when there is no useful observed value.
    pub retained: Option<DirectionalCopies>,
    /// Capture-clock endpoints.
    pub bounds_ns: Option<(u64, u64)>,
    /// None only for a qualified window.
    pub refusal: Option<CopyRefusal>,
}

/// The descriptive copy information of one recording.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CopyReadout {
    /// Positive retained capture work has a bound exact source; this does
    /// not require completeness and never establishes absence.
    pub(crate) positive_capture_bound: bool,
    /// Guest-wide records in the recorded capture window.
    pub capture: CopyWindow,
    /// Unique source when one was recorded and no competing source was seen.
    pub source: Option<CopySource>,
}

impl CopyRefusal {
    /// Stable reason code.
    pub fn code(self) -> &'static str {
        match self {
            Self::WindowUnverified => "copy-window-unverified",
            Self::SourceUnavailable => "copy-source-unavailable",
            Self::CapabilityUnbound => "copy-capability-unbound",
            Self::SourceMismatch => "copy-source-mismatch",
            Self::CoverageIncomplete => "copy-coverage-incomplete",
            Self::WindowMismatch => "copy-window-mismatch",
            Self::Overflow => "copy-arithmetic-overflow",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Direction {
    ToBounce,
    FromBounce,
}

fn observed_direction(event: &Event) -> Option<Direction> {
    if event.source_measurement != "observed" {
        return None;
    }
    match event.copy.direction.as_str() {
        "original_to_bounce" => Some(Direction::ToBounce),
        "bounce_to_original" => Some(Direction::FromBounce),
        _ => None,
    }
}

#[derive(Clone, Copy, Default)]
struct Retained {
    copies: DirectionalCopies,
    overflow: bool,
}

impl Retained {
    fn has_rows(self) -> bool {
        self.copies.original_to_bounce_records != 0 || self.copies.bounce_to_original_records != 0
    }

    fn observe(&mut self, direction: Direction, amount: u64) {
        let (records, bytes) = match direction {
            Direction::ToBounce => (
                &mut self.copies.original_to_bounce_records,
                &mut self.copies.original_to_bounce_bytes,
            ),
            Direction::FromBounce => (
                &mut self.copies.bounce_to_original_records,
                &mut self.copies.bounce_to_original_bytes,
            ),
        };
        match (
            records.checked_add(1),
            bytes.checked_add(u128::from(amount)),
        ) {
            (Some(count), Some(total)) => {
                *records = count;
                *bytes = total;
            }
            _ => self.overflow = true,
        }
    }

    fn window(self, bounds_ns: Option<(u64, u64)>, refusal: Option<CopyRefusal>) -> CopyWindow {
        let refusal = if self.overflow {
            Some(CopyRefusal::Overflow)
        } else {
            refusal
        };
        CopyWindow {
            retained: (!self.overflow && (self.has_rows() || refusal.is_none()))
                .then_some(self.copies),
            bounds_ns,
            refusal,
        }
    }
}

/// Constant-memory reducer fed during the existing checked reader loop.
pub struct CopyReplay {
    session_id: String,
    from: u64,
    through: u64,
    captured: Retained,
    source: Option<CopySource>,
    foreign: bool,
    unsupported_copy: bool,
    detail_gap: bool,
}

impl CopyReplay {
    /// Take the window and the identity from the same capture session.
    pub fn new(session: &Session) -> Self {
        Self {
            session_id: session.session_id.clone(),
            from: session.window_start_ns,
            through: session.window_end_ns,
            captured: Retained::default(),
            source: None,
            foreign: false,
            unsupported_copy: false,
            detail_gap: false,
        }
    }

    /// Observe one validated row with no copying of content, identity or payload.
    pub fn observe(&mut self, event: &Event) {
        if event.session_id != self.session_id {
            self.foreign = true;
            return;
        }
        if event.kind == "gap" && matches!(event.gap.channel.as_str(), "detail" | "terminal") {
            self.detail_gap = true;
        }
        if event.kind != "copy" || event.ts_ns < self.from || event.ts_ns >= self.through {
            return;
        }
        let Some(direction) = observed_direction(event) else {
            self.unsupported_copy = true;
            return;
        };
        if let Some(s) = &self.source {
            if s.hook != event.source_hook
                || s.backend != event.source_backend
                || s.profile != event.source_profile_id
            {
                self.unsupported_copy = true;
            }
        } else {
            self.source = Some(CopySource {
                hook: event.source_hook.clone(),
                backend: event.source_backend.clone(),
                profile: event.source_profile_id.clone(),
            });
        }
        self.captured.observe(direction, event.copy.bytes);
    }

    fn same_header(&self, session: &Session) -> bool {
        self.session_id == session.session_id
            && self.from == session.window_start_ns
            && self.through == session.window_end_ns
            && !self.foreign
    }

    /// Complete replay only after the native reader reached checked EOF.
    pub fn finish(self, session: &Session, verified: Verification) -> CopyReadout {
        let bound = self.same_header(session)
            && session.finalized
            && session.has_commitment
            && session.commitment.version == WORKLOAD_COMMITMENT_VERSION
            && verified.events
            && verified.metadata
            && !verified.recovered;
        let qualifying = if bound {
            qualifying_source(session)
        } else {
            None
        };
        let mismatch = self.unsupported_copy
            || self
                .source
                .as_ref()
                .zip(qualifying.as_ref())
                .is_some_and(|(a, b)| a != b);
        let native_source = self.source.or(qualifying.clone());
        let quality = complete_zero(&session.q_detail)
            && complete_zero(&session.q_terminal)
            && session.stop.consistent_completion()
            && !self.detail_gap;
        let base_refusal = if self.foreign {
            Some(CopyRefusal::SourceMismatch)
        } else if self.from >= self.through {
            Some(CopyRefusal::WindowMismatch)
        } else if !self.captured.has_rows() && !session.cap_copy_bytes.has_profile_id {
            Some(CopyRefusal::SourceUnavailable)
        } else if !bound {
            Some(CopyRefusal::WindowUnverified)
        } else if mismatch {
            Some(CopyRefusal::SourceMismatch)
        } else if !quality {
            Some(CopyRefusal::CoverageIncomplete)
        } else if !session.copy_capability_binding {
            Some(CopyRefusal::CapabilityUnbound)
        } else if qualifying.is_none()
            || session.cap_copy_bytes.status != "verified"
            || session.has_filter_device
            || session.filter_matched_key
        {
            Some(CopyRefusal::SourceUnavailable)
        } else {
            None
        };
        let mut readout = CopyReadout {
            positive_capture_bound: self.captured.has_rows()
                && bound
                && qualifying.is_some()
                && !mismatch
                && !session.has_filter_device
                && !session.filter_matched_key,
            capture: self
                .captured
                .window(Some((self.from, self.through)), base_refusal),
            source: if mismatch || self.foreign {
                None
            } else {
                native_source
            },
        };
        if self.foreign {
            readout.capture.retained = None;
        }

        readout
    }
}

fn complete_zero(channel: &Channel) -> bool {
    channel.status == "complete_for_scope" && channel.has_loss_count && channel.loss_count == 0
}

fn qualifying_source(session: &Session) -> Option<CopySource> {
    let capability = &session.cap_copy_bytes;
    // The full copy capability, not just its profile id, must be
    // covered by the same v4 binding before this source can qualify.
    if !session.copy_capability_binding
        || session.workload_boundary.is_none()
        || !capability.has_profile_id
        || capability.profile_id.is_empty()
    {
        return None;
    }
    let backend = match session.capture_mode.as_str() {
        "synthetic"
            if session.synthetic
                && capability.status == "verified"
                && capability.hooks == [COPY_HOOK] =>
        {
            "synthetic"
        }
        // Entry and recovery both emit at observation time. The bound
        // family supports retained observations even when detail is
        // partial. Strict totals require a separate completeness check.
        "live"
            if !session.synthetic
                && matches!(capability.status.as_str(), "partial" | "verified")
                && capability.hooks == [COPY_HOOK, HOOK_BOUNCE_EXIT] =>
        {
            "tracing"
        }
        _ => return None,
    };
    Some(CopySource {
        hook: COPY_HOOK.into(),
        backend: backend.into(),
        profile: capability.profile_id.clone(),
    })
}

#[cfg(test)]
#[path = "copy_replay_tests.rs"]
mod tests;
