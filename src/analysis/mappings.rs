// SPDX-License-Identifier: GPL-3.0-or-later
//! Mapping, copy, and lifetime reducer over lifecycle events.
//!
//! The tracker consumes normalized events and derives allocation,
//! actual-copy, live-byte, and completed-lifetime metrics:
//!
//! - Successful allocations count map successes; failures never
//!   create mappings. Copies observed before a later outer failure
//!   stay counted; a sync request alone copies nothing.
//! - Live bytes sum only tracked open mappings. Any duplicate
//!   result, detail gap, active-table refusal, or unpaired
//!   release invalidates the total instead of lowering it. A
//!   release without an observed map is the expected pre-window
//!   class: the observed release proves its mapping closed, so
//!   the end-state total stands with partial coverage while
//!   only the peak (pre-window occupancy unknown) is withheld.
//!   Refused observations still count in observed event totals;
//!   only the state they would join is withheld.
//! - Completed lifetimes cover releases with provable durations.
//!   Open, uncertain, and refused mappings are censored from the
//!   statistics, never labeled leaks and never completed samples.
//! - Device attribution needs a proven operation or mapping link.
//!   Unattributable bytes stay in global totals with a note, and
//!   the device rows are then withheld: a part is not the whole.
//! - One recording can hold two levels of the same mapping: the
//!   bounce allocation and the DMA API call around it. The rows
//!   cover one level; records of the other are only counted.
//! - Events the correlator left unpaired degrade gracefully: an
//!   unpaired success creates no mapping, an unpaired copy still
//!   adds its bytes to direction totals without attribution,
//!   an unpaired failure still counts, and an unpaired release
//!   invalidates live state.
//!
//! Metrics are a pure function of consumed state, so snapshot and
//! finish share this one implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;

use super::metrics::{QuantileBuckets, floor_mean};
use crate::model::event::Event;
use crate::model::identity::{ACTIVE_MAX, DEVICE_MAX_ID, PENDING_MAX, RESOLVED_MAX, RETIRED_MAX};
use crate::model::metric::Metric;
use crate::model::session::Session;
use crate::model::validate::{checked_add, format_u64, parse_u64};

const MAX_MAPPING_DEVICES: usize = 512;

/// One lifecycle reduction failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingError {
    /// Human-readable failure.
    pub message: String,
}

impl MappingError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for MappingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MappingError {}

/// Which call a mapping or release record describes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingLevel {
    /// An allocation in the bounce pool.
    Bounce,
    /// A DMA API call, around any bounce allocations.
    DmaApi,
}

impl MappingLevel {
    /// Level of one record, from the hook it names.
    pub fn of(ev: &Event) -> Self {
        let hook = ev.source_hook.rsplit(':').next().unwrap_or_default();
        if hook.starts_with("dma_map_") || hook.starts_with("dma_unmap_") {
            Self::DmaApi
        } else {
            Self::Bounce
        }
    }

    /// Bounce when the session says that its lifecycle channel ran.
    pub fn recorded(session: &Session) -> Option<Self> {
        matches!(
            session.cap_mapping_lifecycle.status.as_str(),
            "verified" | "partial"
        )
        .then_some(Self::Bounce)
    }
}

/// Prefix of a row note when only DMA API calls were recorded.
pub(crate) const DMA_API_NOTE: &str = "DMA API mappings, not bounce allocations. ";

/// What the session says about the private-pool marker of its copies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PrivatePools {
    #[default]
    Possible,
    /// No memory encryption, so the marker is wrong: 0.6.0 set it on Linux
    /// 7.3 and newer.
    Impossible,
    /// The session does not say whether memory is encrypted.
    NotKnown,
}

const NO_PRIVATE_POOL: &str = "Withheld: this guest has no memory encryption, so it has no private pool. The recorded marker is wrong.";
const PRIVATE_POOL_NOT_KNOWN: &str = " The recording does not say whether memory is encrypted; without encryption there is no private pool and this row is wrong.";

/// A device row is the whole of its device or it has no value.
const COPIES_NOT_LINKED: &str = "Some copies are not linked to a device in this recording.";
const COPIES_MAY_BE_MISSING: &str = "Some copies of this device may be missing in this recording.";
const MAPS_NOT_LINKED: &str = "Some mappings are not linked to a device in this recording.";

#[derive(Debug, Clone, Default)]
struct LiveMapping {
    device: String,
    has_device: bool,
    map_ts: u64,
    // `None` for a mapping of unknown size.
    mapped_bytes: Option<u64>,
    // Opt-in extent-time uses stricter endpoint evidence than the
    // older mapping metrics. Do not infer this from an opaque ID alone.
    extent_generation: Option<NonZeroU64>,
}

#[derive(Debug, Clone)]
struct ExtentTail {
    qualified: u64,
    qualified_at_threshold: u64,
    total: Option<u128>,
    tail: Option<u128>,
}

impl Default for ExtentTail {
    fn default() -> Self {
        Self {
            qualified: 0,
            qualified_at_threshold: 0,
            total: Some(0),
            tail: Some(0),
        }
    }
}

impl ExtentTail {
    fn record(&mut self, extent: u64, elapsed_ns: u64, at_threshold: bool) {
        let span = u128::from(extent).checked_mul(u128::from(elapsed_ns));
        self.total = self.total.zip(span).and_then(|(a, b)| a.checked_add(b));
        // Qualified pairs are subsets of the checked completion count.
        self.qualified += 1;
        if at_threshold {
            self.tail = self.tail.zip(span).and_then(|(a, b)| a.checked_add(b));
            self.qualified_at_threshold += 1;
        }
    }
}

/// A canonical native mapping token and explicit, direct generation
/// must both agree. A parser-admitted opaque or inferred ID alone is
/// not enough for this stricter, completed-pair quantity.
fn direct_generation(
    ev: &Event,
    mapping: &str,
    generation: u64,
    known: bool,
) -> Option<NonZeroU64> {
    if !known || ev.source_measurement != "observed" || ev.source_correlation != "direct" {
        return None;
    }
    let generation = NonZeroU64::new(generation)?;
    let encoded = parse_u64(mapping.strip_prefix("gen-")?).ok()?;
    (encoded == generation.get()).then_some(generation)
}

#[derive(Debug, Clone, Default)]
struct DeviceCopy {
    allocations: u64,
    mapped: u64,
    mapped_overflow: bool,
    unknown_sizes: usize,
    o2b: u64,
    o2b_overflow: bool,
    b2o: u64,
    b2o_overflow: bool,
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

fn detail_loss_cause() -> String {
    "Detail loss reported by the producer may hide a release".to_string()
}

/// Mutable coverage flags and their first reasons, separate from observations.
#[derive(Debug, Clone, Default)]
pub(super) struct MappingQuality {
    live_invalid: bool,
    live_cause: String,
    degraded: bool,
    degrade_cause: String,
    degraded_copy: bool,
    degrade_copy_cause: String,
    degraded_sync: bool,
    degrade_sync_cause: String,
    detail_lost: bool,
}

/// Bounded lifecycle state with shared snapshot/finish metrics.
#[derive(Debug, Clone)]
pub struct MappingTracker<
    const ACTIVE_N: usize = ACTIVE_MAX,
    const PENDING_N: usize = PENDING_MAX,
    const DEVICE_N: usize = DEVICE_MAX_ID,
    const RESOLVED_N: usize = RESOLVED_MAX,
    const RETIRED_N: usize = RETIRED_MAX,
> {
    op_device: BTreeMap<String, String>,
    resolved: BTreeMap<String, bool>,
    resolved_order: Vec<String>,
    resolved_next: usize,
    live: BTreeMap<String, LiveMapping>,
    retired: BTreeMap<String, bool>,
    retired_order: Vec<String>,
    retired_next: usize,
    devices: BTreeMap<String, DeviceCopy>,
    lifetimes: QuantileBuckets,
    lifecycle_events: usize,
    saw_map: bool,
    saw_copy: bool,
    saw_unmap: bool,
    saw_sync: bool,
    allocations: u64,
    failed: u64,
    mapped_total: u64,
    mapped_overflow: bool,
    unknown_sizes: usize,
    o2b: u64,
    o2b_overflow: bool,
    b2o: u64,
    b2o_overflow: bool,
    priv_bytes: u64,
    priv_overflow: bool,
    opast: u64,
    opast_overflow: bool,
    syncs: u64,
    live_bytes: u64,
    quality: MappingQuality,
    peak_live_bytes: u64,
    peak_order_ok: bool,
    peak_ts_high: u64,
    peak_map_at_high: bool,
    byte_us: u64,
    byte_us_overflow: bool,
    saw_correlation_gap: bool,
    completed: u64,
    lifetime_threshold: Option<NonZeroU64>,
    completed_at_threshold: u64,
    extent_tail: ExtentTail,
    lifetime_total: u64,
    lifetime_overflow: bool,
    min_life: u64,
    max_life: u64,
    has_life: bool,
    uncertain_closes: usize,
    orphan_releases: usize,
    unpaired: usize,
    unpaired_map: usize,
    unpaired_failed: usize,
    unpaired_copy: usize,
    unpaired_sync: usize,
    unattributed_copy_bytes: u64,
    unlinked_copies: usize,
    unlinked_maps: usize,
    level: Option<MappingLevel>,
    private_pools: PrivatePools,
    /// Devices of the attempts, for the rows that have no value.
    attempt_devices: BTreeSet<String>,
    aside: usize,
    aside_unpaired: usize,
    refused_ops: usize,
    refused_active: usize,
    evicted_resolved: usize,
    evicted_retired: usize,
    notes: Vec<String>,
}

impl<
    const ACTIVE_N: usize,
    const PENDING_N: usize,
    const DEVICE_N: usize,
    const RESOLVED_N: usize,
    const RETIRED_N: usize,
> MappingTracker<ACTIVE_N, PENDING_N, DEVICE_N, RESOLVED_N, RETIRED_N>
{
    /// Empty tracker.
    pub fn new() -> Self {
        Self {
            op_device: BTreeMap::new(),
            resolved: BTreeMap::new(),
            resolved_order: Vec::new(),
            resolved_next: 0,
            live: BTreeMap::new(),
            retired: BTreeMap::new(),
            retired_order: Vec::new(),
            retired_next: 0,
            devices: BTreeMap::new(),
            lifetimes: QuantileBuckets::new(),
            lifecycle_events: 0,
            saw_map: false,
            saw_copy: false,
            saw_unmap: false,
            saw_sync: false,
            allocations: 0,
            failed: 0,
            mapped_total: 0,
            mapped_overflow: false,
            unknown_sizes: 0,
            o2b: 0,
            o2b_overflow: false,
            b2o: 0,
            b2o_overflow: false,
            priv_bytes: 0,
            priv_overflow: false,
            opast: 0,
            opast_overflow: false,
            syncs: 0,
            live_bytes: 0,
            quality: MappingQuality::default(),
            peak_live_bytes: 0,
            peak_order_ok: true,
            peak_ts_high: 0,
            peak_map_at_high: false,
            byte_us: 0,
            byte_us_overflow: false,
            saw_correlation_gap: false,
            completed: 0,
            lifetime_threshold: None,
            completed_at_threshold: 0,
            extent_tail: ExtentTail::default(),
            lifetime_total: 0,
            lifetime_overflow: false,
            min_life: 0,
            max_life: 0,
            has_life: false,
            uncertain_closes: 0,
            orphan_releases: 0,
            unpaired: 0,
            unpaired_map: 0,
            unpaired_failed: 0,
            unpaired_copy: 0,
            unpaired_sync: 0,
            unattributed_copy_bytes: 0,
            unlinked_copies: 0,
            unlinked_maps: 0,
            level: None,
            private_pools: PrivatePools::Possible,
            attempt_devices: BTreeSet::new(),
            aside: 0,
            aside_unpaired: 0,
            refused_ops: 0,
            refused_active: 0,
            evicted_resolved: 0,
            evicted_retired: 0,
            notes: Vec::new(),
        }
    }

    /// Track one configured threshold from the beginning of replay.
    pub(super) fn with_lifetime_threshold(threshold: Option<NonZeroU64>) -> Self {
        Self {
            lifetime_threshold: threshold,
            ..Self::new()
        }
    }

    /// Save only coverage flags around a report projection. This includes
    /// observed losses already consumed, not the live/pending maps or counters.
    pub(super) fn coverage_checkpoint(&self) -> MappingQuality {
        self.quality.clone()
    }

    pub(super) fn restore_coverage(&mut self, checkpoint: MappingQuality) {
        self.quality = checkpoint;
    }

    /// True once any lifecycle-kind event was consumed.
    pub fn sees_lifecycle(&self) -> bool {
        self.lifecycle_events > 0
    }

    /// Observed unpaired lifecycle events.
    pub fn unpaired_count(&self) -> usize {
        self.unpaired
    }

    /// Observed unpaired mapping/release events of both levels.
    pub fn unpaired_mapping_count(&self) -> usize {
        self.unpaired_map + self.aside_unpaired
    }

    /// Unpaired events of the level that the rows leave out.
    pub fn aside_unpaired_count(&self) -> usize {
        self.aside_unpaired
    }

    /// Paired copies whose mapping has no known device.
    pub fn copies_without_device(&self) -> usize {
        self.unlinked_copies - self.unpaired_copy
    }

    /// A copy without a device, or a lost one, can belong to any device.
    fn copies_not_all_linked(&self) -> bool {
        self.unlinked_copies > 0 || self.quality.degraded_copy
    }

    /// Why a device row of the copies has no value.
    fn copies_not_linked_note(&self) -> &'static str {
        if self.unlinked_copies > 0 {
            COPIES_NOT_LINKED
        } else {
            COPIES_MAY_BE_MISSING
        }
    }

    /// Name the level of the mapping rows before the first event.
    /// Without it the first mapping record decides.
    pub fn set_level(&mut self, level: Option<MappingLevel>) {
        self.level = level;
    }

    pub fn set_private_pools(&mut self, private_pools: PrivatePools) {
        self.private_pools = private_pools;
    }

    /// Observed unpaired copy events.
    pub fn unpaired_copy_count(&self) -> usize {
        self.unpaired_copy
    }

    /// Observed unpaired sync events.
    pub fn unpaired_sync_count(&self) -> usize {
        self.unpaired_sync
    }

    /// Invalidate live state and degrade aggregates.
    ///
    /// Producer-claimed loss may hide a release, exactly like an
    /// observed detail gap, so open mappings and live bytes are
    /// withheld; cumulative counters keep their values with
    /// partial coverage. This covers producer-claimed loss and
    /// recovered tails the event stream never shows. The loss
    /// is shared across every row family, including copy
    /// and sync coverage.
    pub fn note_detail_loss(&mut self) {
        self.quality.detail_lost = true;
        self.invalidate_live(&detail_loss_cause());
    }

    /// Lost relationships may hide a mapping release.
    pub fn note_correlation_loss(&mut self) {
        self.invalidate_live("Correlation loss may hide a release relationship");
    }

    /// True when observed releases explain the class.
    ///
    /// A producer mapping_release partial claim with no
    /// observed correlation gap, no unpaired mapping, and at
    /// least one paired release of an unknown mapping is
    /// explained by the expected pre-window class: those
    /// releases prove closure without touching observed
    /// live accounting. Unpaired records of the other level
    /// explain it too: they are in no mapping row. So does a
    /// failed allocation: it holds no memory. But it does not
    /// when no release was seen and detail loss may hide one.
    /// Anything else stays fail-closed.
    pub fn releases_explain_mapping_claim(&self, detail_may_be_lost: bool) -> bool {
        if self.saw_correlation_gap {
            return false;
        }
        if self.unpaired_map != self.unpaired_failed {
            return false;
        }
        self.orphan_releases > 0
            || self.aside_unpaired > 0
            || (self.unpaired_failed > 0 && (self.saw_unmap || !detail_may_be_lost))
    }

    /// Lost copy attribution degrades copy rows only.
    ///
    /// Proven occupancy is unaffected: a missing copy link
    /// cannot hide a release.
    pub fn note_copy_attribution_loss(&mut self) {
        self.degrade_copy("Copy attribution loss may hide a copy relationship");
    }

    /// Lost sync attribution degrades the sync row only.
    pub fn note_sync_attribution_loss(&mut self) {
        self.degrade_sync("Sync attribution loss may hide a sync relationship");
    }

    fn invalidate_live(&mut self, cause: &str) {
        if !self.quality.live_invalid {
            self.quality.live_invalid = true;
            self.quality.live_cause = cause.to_string();
        }
        self.degrade(cause);
    }

    fn degrade(&mut self, cause: &str) {
        if !self.quality.degraded {
            self.quality.degraded = true;
            self.quality.degrade_cause = cause.to_string();
        }
    }

    fn degrade_copy(&mut self, cause: &str) {
        if !self.quality.degraded_copy {
            self.quality.degraded_copy = true;
            self.quality.degrade_copy_cause = cause.to_string();
        }
    }

    fn degrade_sync(&mut self, cause: &str) {
        if !self.quality.degraded_sync {
            self.quality.degraded_sync = true;
            self.quality.degrade_sync_cause = cause.to_string();
        }
    }

    fn note_unpaired_mapping(&mut self, success: bool) {
        self.unpaired += 1;
        self.unpaired_map += 1;
        if success {
            // The mapping may still be open: withhold occupancy.
            self.invalidate_live("Unpaired mapping observed");
        } else {
            // A failed allocation holds no memory.
            self.unpaired_failed += 1;
            self.degrade("unpaired lifecycle evidence");
        }
    }

    fn note_unpaired_copy(&mut self) {
        self.unpaired += 1;
        self.unpaired_copy += 1;
        self.degrade_copy("unpaired copy evidence");
    }

    fn note_unpaired_sync(&mut self) {
        self.unpaired += 1;
        self.unpaired_sync += 1;
        self.degrade_sync("unpaired sync evidence");
    }

    fn note_live_level(&mut self) {
        if self.live_bytes > self.peak_live_bytes {
            self.peak_live_bytes = self.live_bytes;
        }
    }

    fn note_peak_order(&mut self, is_map: bool, ts: u64) {
        // Extend the delivery-order proof behind the peak sweep.
        //
        // The delivery-order live accumulator is a valid
        // time-domain occupancy sweep while map/unmap state
        // events arrive in non-decreasing timestamp order with
        // releases before maps at equal timestamps (half-open
        // interval sweep order). That sweep order is a sufficient
        // certificate, not a necessary one: some out-of-order
        // deliveries still have a provable peak, but the tracker
        // conservatively withholds those too. The first violation
        // latches the peak unavailable with a concrete reason;
        // live bytes, open counts, and per-generation durations
        // stay valid.
        if !self.peak_order_ok {
            return;
        }
        if ts < self.peak_ts_high {
            self.break_peak_order();
            return;
        }
        if ts > self.peak_ts_high {
            self.peak_ts_high = ts;
            self.peak_map_at_high = is_map;
            return;
        }
        if !is_map && self.peak_map_at_high {
            self.break_peak_order();
            return;
        }
        if is_map {
            self.peak_map_at_high = true;
        }
    }

    fn break_peak_order(&mut self) {
        self.peak_order_ok = false;
        self.note("Mapping/release delivery order does not prove timestamp order; peak withheld.");
    }

    fn add_byte_us(&mut self, byte_us: u64) {
        match checked_add(self.byte_us, byte_us) {
            Ok(v) => self.byte_us = v,
            Err(_) => self.latch_byte_us_overflow(),
        }
    }

    fn latch_byte_us_overflow(&mut self) {
        if !self.byte_us_overflow {
            self.byte_us_overflow = true;
            self.note("Allocation byte-time exceeds u64 range; value withheld.");
        }
    }

    fn note(&mut self, text: &str) {
        self.notes.push(text.to_string());
    }

    fn device_acc(&mut self, dev: &str) -> bool {
        // Ensure a device row; False when the device budget is out.
        if self.devices.contains_key(dev) {
            return true;
        }
        if self.devices.len() >= DEVICE_N {
            return false;
        }
        self.devices.insert(dev.to_string(), DeviceCopy::default());
        true
    }

    /// Fold one normalized event into lifecycle state.
    pub fn consume(&mut self, ev: &Event) -> Result<(), MappingError> {
        let kind = ev.kind.as_str();
        if kind == "copy" && ev.source_measurement != "observed" {
            return Err(MappingError::new(
                "executed copies require observed measurement",
            ));
        }
        let paired = ev.source_correlation != "unpaired";
        if kind == "bounce_attempt" {
            let device = &ev.bounce.device_id;
            if !device.is_empty() && self.attempt_devices.len() < DEVICE_N {
                self.attempt_devices.insert(device.clone());
            }
            if paired {
                self.remember_op(&ev.bounce.operation_id, &ev.bounce.device_id);
            }
            return Ok(());
        }
        if kind == "map_result" || kind == "unmap" {
            let level = MappingLevel::of(ev);
            if *self.level.get_or_insert(level) != level {
                self.set_aside(ev, paired);
                return Ok(());
            }
        }
        if kind == "map_result" {
            self.lifecycle_events += 1;
            self.saw_map = true;
            self.apply_map(ev, paired)?;
            return Ok(());
        }
        if kind == "copy" {
            self.lifecycle_events += 1;
            self.saw_copy = true;
            self.apply_copy(ev, paired);
            return Ok(());
        }
        if kind == "sync_request" {
            self.lifecycle_events += 1;
            self.saw_sync = true;
            self.syncs = checked_add(self.syncs, 1).map_err(|e| MappingError::new(e.message))?;
            if !paired {
                self.note_unpaired_sync();
            }
            return Ok(());
        }
        if kind == "unmap" {
            self.lifecycle_events += 1;
            self.saw_unmap = true;
            self.apply_unmap(ev, paired)?;
            return Ok(());
        }
        if kind == "gap" && ev.gap.channel == "correlation" {
            self.saw_correlation_gap = true;
            self.note_correlation_loss();
            return Ok(());
        }
        if kind == "gap" && ev.gap.channel == "detail" {
            self.quality.detail_lost = true;
            self.invalidate_live("Detail loss may hide a release");
            return Ok(());
        }
        Ok(())
    }

    /// Count one mapping record of the level that the rows do not cover.
    fn set_aside(&mut self, ev: &Event, paired: bool) {
        self.lifecycle_events += 1;
        self.aside += 1;
        self.aside_unpaired += usize::from(!paired);
        if ev.kind == "map_result"
            && let Some(dev) = self.op_device.remove(&ev.map_result.operation_id)
        {
            // The device is known, its bounce allocations are not.
            self.device_acc(&dev);
        }
    }

    fn remember_op(&mut self, op: &str, dev: &str) {
        if op.is_empty() || dev.is_empty() {
            return;
        }
        if self.op_device.contains_key(op) || self.resolved.contains_key(op) {
            return;
        }
        if self.op_device.len() >= PENDING_N {
            self.refused_ops += 1;
            self.degrade("operation table exhausted");
            return;
        }
        self.op_device.insert(op.to_string(), dev.to_string());
    }

    fn remember_resolved(&mut self, op: &str) {
        // Record one resolved op in the bounded ring.
        //
        // Eviction degrades totals instead of failing: a
        // duplicate past the horizon is undetectable, so every
        // valued row keeps partial coverage with a note.
        if RESOLVED_N == 0 {
            return;
        }
        if self.resolved_order.len() < RESOLVED_N {
            self.resolved_order.push(op.to_string());
        } else {
            let victim = self.resolved_order[self.resolved_next].clone();
            self.resolved.remove(&victim);
            self.resolved_order[self.resolved_next] = op.to_string();
            self.resolved_next += 1;
            if self.resolved_next >= RESOLVED_N {
                self.resolved_next = 0;
            }
            self.evicted_resolved += 1;
            self.degrade("resolved-operation history exceeded");
        }
        self.resolved.insert(op.to_string(), true);
    }

    fn remember_retired(&mut self, mapping: &str) {
        // Record one retired mapping in the bounded ring.
        //
        // Eviction preserves uncertainty: identity reuse past
        // the horizon is undetectable, so totals degrade with a
        // note instead of claiming a duplicate verdict.
        if RETIRED_N == 0 {
            return;
        }
        if self.retired_order.len() < RETIRED_N {
            self.retired_order.push(mapping.to_string());
        } else {
            let victim = self.retired_order[self.retired_next].clone();
            self.retired.remove(&victim);
            self.retired_order[self.retired_next] = mapping.to_string();
            self.retired_next += 1;
            if self.retired_next >= RETIRED_N {
                self.retired_next = 0;
            }
            self.evicted_retired += 1;
            self.degrade("retired-mapping history exceeded");
        }
        self.retired.insert(mapping.to_string(), true);
    }

    fn apply_map(&mut self, ev: &Event, paired: bool) -> Result<(), MappingError> {
        let op = ev.map_result.operation_id.clone();
        if !paired {
            self.note_unpaired_mapping(ev.map_result.success);
            // An explicit failure is an independent fact: it
            // counts even though it opens no lifetime.
            if ev.map_result.success {
                self.unlinked_maps += 1;
            } else {
                self.failed =
                    checked_add(self.failed, 1).map_err(|e| MappingError::new(e.message))?;
            }
            return Ok(());
        }
        if self.resolved.contains_key(&op) {
            self.invalidate_live(&format!("Duplicate result for operation {op}"));
            return Ok(());
        }
        self.remember_resolved(&op);
        let mut dev = String::new();
        let mut has_dev = false;
        if let Some(d) = self.op_device.remove(&op) {
            dev = d;
            has_dev = true;
        }
        if !ev.map_result.success {
            self.failed = checked_add(self.failed, 1).map_err(|e| MappingError::new(e.message))?;
            return Ok(());
        }
        if !ev.map_result.has_mapping_id {
            self.invalidate_live("Success lacks mapping identity");
            return Ok(());
        }
        self.note_peak_order(true, ev.ts_ns);
        let mapping = ev.map_result.mapping_id.clone();
        let known = ev
            .map_result
            .has_mapped_bytes
            .then_some(ev.map_result.mapped_bytes);
        let mapped = known.unwrap_or(0);
        if self.live.contains_key(&mapping) || self.retired.contains_key(&mapping) {
            self.invalidate_live(&format!("Duplicate mapping identity {mapping}"));
            return Ok(());
        }
        self.allocations =
            checked_add(self.allocations, 1).map_err(|e| MappingError::new(e.message))?;
        self.unknown_sizes += usize::from(known.is_none());
        match checked_add(self.mapped_total, mapped) {
            Ok(v) => self.mapped_total = v,
            Err(_) => {
                if !self.mapped_overflow {
                    self.mapped_overflow = true;
                    self.note("Mapped-byte total exceeds u64 range; value withheld.");
                }
            }
        }
        if has_dev
            && self.device_acc(&dev)
            && let Some(acc) = self.devices.get_mut(&dev)
        {
            acc.allocations =
                checked_add(acc.allocations, 1).map_err(|e| MappingError::new(e.message))?;
            acc.unknown_sizes += usize::from(known.is_none());
            match checked_add(acc.mapped, mapped) {
                Ok(v) => acc.mapped = v,
                Err(_) => acc.mapped_overflow = true,
            }
        }
        self.unlinked_maps += usize::from(!has_dev);
        if self.live.len() >= ACTIVE_N {
            self.refused_active += 1;
            self.invalidate_live("Active mapping table exhausted");
            return Ok(());
        }
        let birth = &ev.map_result;
        let extent_generation = if self.lifetime_threshold.is_some() {
            direct_generation(
                ev,
                &mapping,
                birth.wire_generation,
                birth.has_mapped_bytes
                    && birth.has_wire_generation
                    && birth.has_wire_identity
                    && birth.wire_identity == "known",
            )
        } else {
            None
        };
        self.live.insert(
            mapping,
            LiveMapping {
                device: dev,
                has_device: has_dev,
                map_ts: ev.ts_ns,
                mapped_bytes: known,
                extent_generation,
            },
        );
        match checked_add(self.live_bytes, mapped) {
            Ok(v) => self.live_bytes = v,
            Err(_) => {
                self.invalidate_live("Live-byte total overflowed");
                return Ok(());
            }
        }
        self.note_live_level();
        Ok(())
    }

    fn apply_copy(&mut self, ev: &Event, paired: bool) {
        let direction = ev.copy.direction.as_str();
        if direction != "original_to_bounce" && direction != "bounce_to_original" {
            self.degrade("copy with unknown direction");
            return;
        }
        // Executed bytes are an independent event fact: every
        // observed copy aggregates into its direction total
        // before pairing decides attribution.
        let n = ev.copy.bytes;
        if direction == "original_to_bounce" {
            match checked_add(self.o2b, n) {
                Ok(v) => self.o2b = v,
                Err(_) => {
                    if !self.o2b_overflow {
                        self.o2b_overflow = true;
                        self.note("Original-to-bounce total exceeds u64 range; value withheld.");
                    }
                }
            }
        } else {
            match checked_add(self.b2o, n) {
                Ok(v) => self.b2o = v,
                Err(_) => {
                    if !self.b2o_overflow {
                        self.b2o_overflow = true;
                        self.note("Bounce-to-original total exceeds u64 range; value withheld.");
                    }
                }
            }
        }
        // Subset facts ride the direction totals: marked copies still count as executed bytes.
        if ev.copy.pool_private {
            match checked_add(self.priv_bytes, n) {
                Ok(v) => self.priv_bytes = v,
                Err(_) => {
                    if !self.priv_overflow {
                        self.priv_overflow = true;
                        self.note("Private-pool total exceeds u64 range; value withheld.");
                    }
                }
            }
        }
        if ev.copy.offset_past_allocation {
            match checked_add(self.opast, 1) {
                Ok(v) => self.opast = v,
                Err(_) => {
                    if !self.opast_overflow {
                        self.opast_overflow = true;
                        self.note("Past-allocation count exceeds u64 range; value withheld.");
                    }
                }
            }
        }
        if !paired {
            self.unlinked_copies += 1;
            self.note_unpaired_copy();
            return;
        }
        let mut dev = String::new();
        let mut attributed = false;
        if ev.copy.has_mapping_id {
            let mapping = ev.copy.mapping_id.clone();
            if let Some(rec) = self.live.get(&mapping)
                && rec.has_device
            {
                dev = rec.device.clone();
                attributed = true;
            }
        } else {
            let op = ev.copy.operation_id.clone();
            if let Some(d) = self.op_device.get(&op) {
                dev = d.clone();
                attributed = true;
            }
        }
        if !attributed || !self.device_acc(&dev) {
            self.unlinked_copies += 1;
            if let Ok(v) = checked_add(self.unattributed_copy_bytes, n) {
                self.unattributed_copy_bytes = v;
            }
            return;
        }
        if let Some(acc) = self.devices.get_mut(&dev) {
            if direction == "original_to_bounce" {
                match checked_add(acc.o2b, n) {
                    Ok(v) => acc.o2b = v,
                    Err(_) => acc.o2b_overflow = true,
                }
            } else {
                match checked_add(acc.b2o, n) {
                    Ok(v) => acc.b2o = v,
                    Err(_) => acc.b2o_overflow = true,
                }
            }
        }
    }

    fn apply_unmap(&mut self, ev: &Event, paired: bool) -> Result<(), MappingError> {
        if !paired {
            self.unpaired += 1;
            self.unpaired_map += 1;
            self.invalidate_live("Unpaired release observed");
            return Ok(());
        }
        if !ev.unmap.has_mapping_id {
            self.invalidate_live("Release lacks mapping identity");
            return Ok(());
        }
        self.note_peak_order(false, ev.ts_ns);
        let mapping = ev.unmap.mapping_id.clone();
        if !self.live.contains_key(&mapping) {
            // Expected pre-window class: the observed release
            // proves its mapping is closed, so end-state live
            // answers stand; only the peak (pre-window
            // occupancy unknown) is withheld. Coverage still
            // degrades to partial.
            self.orphan_releases += 1;
            self.degrade("Release without open mapping");
            return Ok(());
        }
        let rec = self.live.remove(&mapping).unwrap_or_default();
        self.remember_retired(&mapping);
        let mapped = rec.mapped_bytes.unwrap_or(0);
        if mapped > self.live_bytes {
            self.invalidate_live("Live-byte accounting fault");
        } else {
            self.live_bytes -= mapped;
        }
        if ev.ts_ns < rec.map_ts {
            self.uncertain_closes += 1;
            self.degrade("Release predates its mapping");
            return Ok(());
        }
        let dur = ev.ts_ns - rec.map_ts;
        self.lifetimes
            .add(dur)
            .map_err(|e| MappingError::new(e.message))?;
        // Completed byte-time: exact under any interleaving, since
        // each mapping carries its own provable duration.
        let dur_us = dur / 1000;
        if dur_us > 0 && mapped > 0 {
            let limit = u64::MAX / mapped;
            if dur_us > limit {
                self.latch_byte_us_overflow();
            } else {
                self.add_byte_us(mapped * dur_us);
            }
        }
        match checked_add(self.lifetime_total, dur) {
            Ok(v) => self.lifetime_total = v,
            Err(_) => {
                if !self.lifetime_overflow {
                    self.lifetime_overflow = true;
                    self.note("Lifetime sum exceeds u64 range; mean withheld.");
                }
            }
        }
        self.completed =
            checked_add(self.completed, 1).map_err(|e| MappingError::new(e.message))?;
        if let Some(minimum) = self.lifetime_threshold {
            let at_threshold = dur >= minimum.get();
            if at_threshold {
                self.completed_at_threshold += 1;
            }
            if let Some(generation) = rec.extent_generation {
                let release = &ev.unmap;
                let end_generation = direct_generation(
                    ev,
                    &mapping,
                    release.wire_generation,
                    release.has_wire_generation
                        && release.has_wire_identity
                        && release.wire_identity == "known",
                );
                if end_generation == Some(generation) {
                    self.extent_tail.record(mapped, dur, at_threshold);
                }
            }
        }
        if !self.has_life || dur < self.min_life {
            self.min_life = dur;
        }
        if !self.has_life || dur > self.max_life {
            self.max_life = dur;
        }
        self.has_life = true;
        Ok(())
    }
}

impl<
    const ACTIVE_N: usize,
    const PENDING_N: usize,
    const DEVICE_N: usize,
    const RESOLVED_N: usize,
    const RETIRED_N: usize,
> Default for MappingTracker<ACTIVE_N, PENDING_N, DEVICE_N, RESOLVED_N, RETIRED_N>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<
    const ACTIVE_N: usize,
    const PENDING_N: usize,
    const DEVICE_N: usize,
    const RESOLVED_N: usize,
    const RETIRED_N: usize,
> MappingTracker<ACTIVE_N, PENDING_N, DEVICE_N, RESOLVED_N, RETIRED_N>
{
    /// Human-readable bounds/anomaly notes for the report.
    pub fn limitations(&self) -> Vec<String> {
        let mut out = self.notes.clone();
        if self.orphan_releases > 0 {
            let mut origin = "mapped before observation began";
            if self.quality.detail_lost {
                origin = "map record unobserved";
            }
            out.push(format!(
                "{}; closed mappings excluded correctly, peak withheld.",
                plural(
                    self.orphan_releases,
                    &format!("pre-window release ({origin})"),
                    &format!("pre-window releases ({origin})")
                )
            ));
        }
        if self.uncertain_closes > 0 {
            out.push(format!(
                "{}; excluded from completed lifetimes.",
                plural(
                    self.uncertain_closes,
                    "release with unprovable duration",
                    "releases with unprovable durations"
                )
            ));
        }
        if self.unpaired > 0 {
            out.push(format!(
                "{}; independent facts retained; affected totals degrade.",
                plural(
                    self.unpaired,
                    "unpaired lifecycle event excluded from pairing-dependent state",
                    "unpaired lifecycle events excluded from pairing-dependent state"
                )
            ));
        }
        if self.aside > 0 {
            let (other, rows) = match self.level {
                Some(MappingLevel::DmaApi) => ("bounce-pool", "DMA API calls"),
                _ => ("DMA API", "bounce allocations"),
            };
            out.push(format!(
                "Mapping rows count {rows} only; {} not added.",
                plural(
                    self.aside,
                    &format!("{other} map or unmap record is"),
                    &format!("{other} map and unmap records are")
                )
            ));
        }
        if self.refused_ops > 0 || self.refused_active > 0 {
            out.push(format!(
                "Bounded tables refused {} lifecycle records; affected totals degrade.",
                self.refused_ops + self.refused_active
            ));
        }
        if self.evicted_resolved > 0 {
            out.push(format!(
                "{} resolved operations evicted (history exceeded); duplicates past the horizon are undetectable.",
                self.evicted_resolved
            ));
        }
        if self.evicted_retired > 0 {
            out.push(format!(
                "{} retired mappings evicted (history exceeded); identity reuse past the horizon is undetectable.",
                self.evicted_retired
            ));
        }
        if self.unattributed_copy_bytes > 0 {
            out.push(format!(
                "{} copy bytes lack device attribution and appear in global totals only.",
                format_u64(self.unattributed_copy_bytes)
            ));
        }
        let devices = self.row_devices().len();
        if devices > MAX_MAPPING_DEVICES {
            out.push(format!(
                "{} devices withheld from per-device rows ({}-device detail budget).",
                devices - MAX_MAPPING_DEVICES,
                MAX_MAPPING_DEVICES
            ));
        }
        out
    }

    fn coverage(&self, overlay_detail_loss: bool) -> String {
        if self.quality.degraded || overlay_detail_loss {
            return "partial".to_string();
        }
        "complete_for_scope".to_string()
    }

    fn coverage_copy(&self, overlay_detail_loss: bool) -> String {
        // Copy-family coverage: scoping still shares consumed detail loss across
        // every family; only mapping-only correlation loss stays
        // out of this family's verdict.
        if self.quality.degraded_copy || self.quality.detail_lost || overlay_detail_loss {
            return "partial".to_string();
        }
        "complete_for_scope".to_string()
    }

    fn coverage_sync(&self, overlay_detail_loss: bool) -> String {
        // Sync-family coverage: scoping still shares consumed detail loss across
        // every family; only mapping-only correlation loss stays
        // out of this family's verdict.
        if self.quality.degraded_sync || self.quality.detail_lost || overlay_detail_loss {
            return "partial".to_string();
        }
        "complete_for_scope".to_string()
    }

    fn coverage_device(&self, overlay_detail_loss: bool) -> String {
        // Device-row coverage: mapping or copy loss degrades.
        //
        // Per-device rows carry attribution, so they degrade
        // under either mapping or copy uncertainty; the sync row
        // is the only family sync loss touches.
        if self.quality.degraded || self.quality.degraded_copy || overlay_detail_loss {
            return "partial".to_string();
        }
        "complete_for_scope".to_string()
    }

    fn view_live_invalid(&self, overlay_detail_loss: bool) -> bool {
        // Live state is withheld under consumed or overlaid loss.
        self.quality.live_invalid || overlay_detail_loss
    }

    fn view_live_cause(&self, overlay_detail_loss: bool) -> String {
        // Withhold reason, preferring the latched consumed cause.
        if self.quality.live_invalid {
            return self.quality.live_cause.clone();
        }
        if overlay_detail_loss {
            return detail_loss_cause();
        }
        self.quality.live_cause.clone()
    }

    #[allow(clippy::too_many_arguments)]
    fn row(
        &self,
        name: &str,
        unit: &str,
        has_value: bool,
        value: u64,
        measurement: &str,
        coverage: &str,
        aggregation: &str,
        has_samples: bool,
        samples: u64,
        has_device: bool,
        device: &str,
        scope: &str,
        notes: &str,
    ) -> Metric {
        let mut m = Metric {
            name: name.to_string(),
            has_value,
            value,
            unit: unit.to_string(),
            measurement: measurement.to_string(),
            coverage: coverage.to_string(),
            confidence: "high".to_string(),
            has_sample_count: has_samples,
            sample_count: samples,
            has_device_id: has_device,
            device_id: device.to_string(),
            scope: scope.to_string(),
            notes: notes.to_string(),
            ..Default::default()
        };
        if !aggregation.is_empty() {
            m.has_aggregation = true;
            m.aggregation = aggregation.to_string();
        }
        m
    }

    #[allow(clippy::too_many_arguments)]
    fn valued(
        &self,
        name: &str,
        unit: &str,
        value: u64,
        aggregation: &str,
        has_samples: bool,
        samples: u64,
        scope: &str,
        notes: &str,
        overlay_detail_loss: bool,
    ) -> Metric {
        let coverage = self.coverage(overlay_detail_loss);
        self.row(
            name,
            unit,
            true,
            value,
            "observed",
            &coverage,
            aggregation,
            has_samples,
            samples,
            false,
            "",
            scope,
            notes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn valued_copy(
        &self,
        name: &str,
        unit: &str,
        value: u64,
        aggregation: &str,
        has_samples: bool,
        samples: u64,
        scope: &str,
        notes: &str,
        overlay_detail_loss: bool,
    ) -> Metric {
        let coverage = self.coverage_copy(overlay_detail_loss);
        self.row(
            name,
            unit,
            true,
            value,
            "observed",
            &coverage,
            aggregation,
            has_samples,
            samples,
            false,
            "",
            scope,
            notes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn valued_sync(
        &self,
        name: &str,
        unit: &str,
        value: u64,
        aggregation: &str,
        has_samples: bool,
        samples: u64,
        scope: &str,
        notes: &str,
        overlay_detail_loss: bool,
    ) -> Metric {
        let coverage = self.coverage_sync(overlay_detail_loss);
        self.row(
            name,
            unit,
            true,
            value,
            "observed",
            &coverage,
            aggregation,
            has_samples,
            samples,
            false,
            "",
            scope,
            notes,
        )
    }

    fn missing(&self, name: &str, unit: &str, scope: &str, notes: &str) -> Metric {
        // A null value always carries unavailable coverage: the
        // row's own measurement is missing, whatever the evidence
        // quality behind it. The reason lives in the notes.
        self.row(
            name,
            unit,
            false,
            0,
            "unavailable",
            "unavailable",
            "",
            false,
            0,
            false,
            "",
            scope,
            notes,
        )
    }

    /// One deterministic row set; shared by snapshot/finish.
    ///
    /// Without a horizon the oldest-open age stays unavailable;
    /// pass the horizon explicitly for age-aware rows. The
    /// overlay renders call-local detail uncertainty (a
    /// dropped tail) without latching tracker state, so a
    /// partial snapshot cannot alter later facts.
    pub fn metrics(
        &self,
        window: &str,
        overlay_detail_loss: bool,
    ) -> Result<Vec<Metric>, MappingError> {
        self.metrics_horizon(window, 0, overlay_detail_loss)
    }

    /// Bound only the recorded cohort with paired, identified births.
    /// A time-consistent paired close decides its category. Every other
    /// birth is unresolved, including table refusals and open mappings;
    /// neither the nominal horizon nor absence of a close proves age.
    pub(super) fn append_lifetime_threshold_rows(
        &self,
        rows: &mut Vec<Metric>,
        scope: &str,
        overlay_detail_loss: bool,
    ) -> Result<(), MappingError> {
        let Some(threshold) = self.lifetime_threshold else {
            return Ok(());
        };
        let first = rows.len();
        let unresolved = self
            .allocations
            .checked_sub(self.completed)
            .ok_or_else(|| MappingError::new("completed lifetimes exceed observed births"))?;
        let upper = checked_add(self.completed_at_threshold, unresolved)
            .map_err(|e| MappingError::new(e.message))?;
        let cohort = format!("{scope}; paired identified births observed in-window");
        rows.push(self.row(
            "mapping_lifetime_threshold_ns", "nanoseconds", true, threshold.get(),
            "derived", "complete_for_scope", "gauge", false, 0, false, "", &cohort,
            "Configured inclusive threshold for elapsed time between paired map result and release records, not physical residency.",
        ));
        let coverage = self.coverage(overlay_detail_loss);
        let bounds_coverage = if unresolved == 0 {
            &coverage
        } else {
            "partial"
        };
        for (name, value, aggregation, row_coverage, note) in [
            (
                "mapping_lifetime_observed_births",
                self.allocations,
                "counter",
                coverage.as_str(),
                "Successful paired mapping results with identity. Unpaired, anonymous, or pre-window births are not inferred.",
            ),
            (
                "mapping_lifetime_at_least_lower_count",
                self.completed_at_threshold,
                "counter",
                bounds_coverage,
                "Lower bound among these births: time-consistent paired closes at or beyond the threshold.",
            ),
            (
                "mapping_lifetime_at_least_upper_count",
                upper,
                "gauge",
                bounds_coverage,
                "Upper bound among these births: the lower bound plus every unresolved birth.",
            ),
            (
                "mapping_lifetime_unresolved_count",
                unresolved,
                "gauge",
                coverage.as_str(),
                "Open, uncertain, or untracked closes have no proved duration. The capture horizon is not evidence that they survived to it.",
            ),
        ] {
            if self.allocations == 0 {
                rows.push(self.missing(
                    name,
                    "count",
                    &cohort,
                    "No accepted observed mapping births.",
                ));
                continue;
            }
            rows.push(self.row(
                name,
                "count",
                true,
                value,
                "derived",
                row_coverage,
                aggregation,
                true,
                self.allocations,
                false,
                "",
                &cohort,
                note,
            ));
        }
        self.append_extent_tail(rows, threshold, &cohort, &coverage, unresolved)?;
        self.name_level(&mut rows[first..]);
        Ok(())
    }

    /// The stock schema stores scalar metric values as u64. Keep the
    /// integer qualified-pair count there and place exact wide decimal
    /// byte-nanosecond sums in its opt-in notes, without changing schema.
    fn append_extent_tail(
        &self,
        rows: &mut Vec<Metric>,
        threshold: NonZeroU64,
        cohort: &str,
        coverage: &str,
        unresolved: u64,
    ) -> Result<(), MappingError> {
        let tail = &self.extent_tail;
        let unqualified = self
            .completed
            .checked_sub(tail.qualified)
            .ok_or_else(|| MappingError::new("qualified extent pairs exceed completed mappings"))?;
        let name = "mapping_extent_time_qualified_pairs";
        let scope = format!("{cohort}; completed direct native pairs with a reported extent");
        let population = format!(
            "{} qualified pair(s), {unqualified} unqualified completed pair(s), {unresolved} unresolved observed birth(s).",
            tail.qualified
        );
        let limits = "Sum of retained logical mappings; overlaps count per mapping, not unique bytes or physical residency. Open or unqualified spans are not extrapolated.";
        if tail.qualified == 0 {
            let notes = format!(
                "Completed extent-time unavailable: no qualified completed pairs. {population} {limits}"
            );
            rows.push(self.missing(name, "count", &scope, &notes));
            return Ok(());
        }
        let total = tail.total.map_or_else(
            || "total unavailable (u128 overflow)".into(),
            |x| format!("{x} byte-ns total"),
        );
        let contribution = tail.tail.map_or_else(
            || "subtotal unavailable (u128 overflow)".into(),
            |x| format!("{x} byte-ns"),
        );
        let notes = format!(
            "Completed extent-time: {total}; {contribution} from {} pair(s) at or above {} ns. {population} {limits}",
            tail.qualified_at_threshold,
            threshold.get(),
        );
        let ext_coverage = if unresolved == 0 && unqualified == 0 {
            coverage
        } else {
            "partial"
        };
        rows.push(self.row(
            name,
            "count",
            true,
            tail.qualified,
            "derived",
            ext_coverage,
            "counter",
            true,
            self.allocations,
            false,
            "",
            &scope,
            &notes,
        ));
        Ok(())
    }

    /// Why a byte total is withheld, when a mapping in it has no known size.
    fn unknown_size_note(unknown: usize) -> Option<String> {
        (unknown > 0).then(|| {
            format!(
                "{} of unknown size; bytes withheld, a sum would be too small.",
                plural(unknown, "mapping", "mappings")
            )
        })
    }

    fn oldest_open_ts(&self) -> u64 {
        // Minimum map timestamp over live mappings; 0 when none.
        self.live.values().map(|r| r.map_ts).min().unwrap_or(0)
    }

    /// Row set with oldest-open age against one horizon.
    ///
    /// Each family stays null without its own source kinds: a
    /// zero would claim an empty observation the capture cannot
    /// prove. Unknown is null with a reason, never zero. The
    /// overlay renders call-local detail uncertainty (a
    /// dropped tail) without latching tracker state.
    pub fn metrics_horizon(
        &self,
        window: &str,
        horizon_ns: u64,
        overlay_detail_loss: bool,
    ) -> Result<Vec<Metric>, MappingError> {
        let mut out = Vec::new();
        let scope = format!("{window}; observed mappings");
        if !self.saw_map {
            let no_map = self.no_map_note();
            out.push(self.missing("successful_allocations", "count", &scope, no_map));
            out.push(self.missing("failed_allocations", "count", &scope, no_map));
            out.push(self.missing("mapped_bytes_total", "bytes", &scope, no_map));
        } else {
            out.push(self.valued(
                "successful_allocations",
                "count",
                self.allocations,
                "counter",
                false,
                0,
                &scope,
                "Map successes with mapping identity.",
                overlay_detail_loss,
            ));
            out.push(self.valued(
                "failed_allocations",
                "count",
                self.failed,
                "counter",
                false,
                0,
                &scope,
                "Map failures; no mapping created.",
                overlay_detail_loss,
            ));
            if let Some(why) = Self::unknown_size_note(self.unknown_sizes) {
                out.push(self.missing("mapped_bytes_total", "bytes", &scope, &why));
            } else if self.mapped_overflow {
                out.push(self.missing(
                    "mapped_bytes_total",
                    "bytes",
                    &scope,
                    "Mapped-byte total exceeds u64 range; value withheld.",
                ));
            } else {
                out.push(self.valued(
                    "mapped_bytes_total",
                    "bytes",
                    self.mapped_total,
                    "counter",
                    false,
                    0,
                    &scope,
                    "Sum of mapped bytes over successes.",
                    overlay_detail_loss,
                ));
            }
        }
        if !self.saw_copy {
            let no_copy = "No copy events in this capture.";
            out.push(self.missing("copy_original_to_bounce_bytes", "bytes", &scope, no_copy));
            out.push(self.missing("copy_bounce_to_original_bytes", "bytes", &scope, no_copy));
        } else {
            if self.o2b_overflow {
                out.push(self.missing(
                    "copy_original_to_bounce_bytes",
                    "bytes",
                    &scope,
                    "Total exceeds u64 range; withheld.",
                ));
            } else {
                out.push(self.valued_copy(
                    "copy_original_to_bounce_bytes",
                    "bytes",
                    self.o2b,
                    "counter",
                    false,
                    0,
                    &scope,
                    "Observed original-to-bounce copies only; sync requests add nothing.",
                    overlay_detail_loss,
                ));
            }
            if self.b2o_overflow {
                out.push(self.missing(
                    "copy_bounce_to_original_bytes",
                    "bytes",
                    &scope,
                    "Total exceeds u64 range; withheld.",
                ));
            } else {
                out.push(self.valued_copy(
                    "copy_bounce_to_original_bytes",
                    "bytes",
                    self.b2o,
                    "counter",
                    false,
                    0,
                    &scope,
                    "Observed bounce-to-original copies only; sync requests add nothing.",
                    overlay_detail_loss,
                ));
            }
            // Subset rows appear only when nonzero, inside the direction totals.
            let marked = self.priv_overflow || self.priv_bytes != 0;
            if marked && self.private_pools == PrivatePools::Impossible {
                out.push(self.missing("copy_private_pool_bytes", "bytes", &scope, NO_PRIVATE_POOL));
            } else if self.priv_overflow {
                out.push(self.missing(
                    "copy_private_pool_bytes",
                    "bytes",
                    &scope,
                    "Total exceeds u64 range; withheld.",
                ));
            } else if self.priv_bytes != 0 {
                let mut notes =
                    "Private-pool copies only, a subset of the direction totals; never exposure."
                        .to_string();
                if self.private_pools == PrivatePools::NotKnown {
                    notes.push_str(PRIVATE_POOL_NOT_KNOWN);
                }
                out.push(self.valued_copy(
                    "copy_private_pool_bytes",
                    "bytes",
                    self.priv_bytes,
                    "counter",
                    false,
                    0,
                    &scope,
                    &notes,
                    overlay_detail_loss,
                ));
            }
            if self.opast_overflow {
                out.push(self.missing(
                    "copy_offset_past_allocation_count",
                    "count",
                    &scope,
                    "Total exceeds u64 range; withheld.",
                ));
            } else if self.opast != 0 {
                out.push(self.valued_copy(
                    "copy_offset_past_allocation_count",
                    "count",
                    self.opast,
                    "counter",
                    false,
                    0,
                    &scope,
                    "Copies whose offset ran past the allocation; their bytes stay in the direction totals.",
                    overlay_detail_loss,
                ));
            }
        }
        let has_mapping_state = self.saw_map || self.saw_unmap;
        if self.view_live_invalid(overlay_detail_loss) {
            let mut cause = self.view_live_cause(overlay_detail_loss);
            if !has_mapping_state && cause.is_empty() {
                cause = "No mapping evidence".to_string();
            }
            out.push(self.missing(
                "live_observed_allocation_bytes",
                "bytes",
                &scope,
                &format!("{cause}; live total withheld, not a lower bound."),
            ));
            out.push(self.missing(
                "open_mappings",
                "count",
                &scope,
                &format!("{cause}; open count withheld."),
            ));
            out.push(self.missing(
                "peak_live_observed_allocation_bytes",
                "bytes",
                &scope,
                &format!("{cause}; peak withheld with live state."),
            ));
        } else if !has_mapping_state {
            let no_state = "No map or release events in this capture.";
            out.push(self.missing("live_observed_allocation_bytes", "bytes", &scope, no_state));
            out.push(self.missing("open_mappings", "count", &scope, no_state));
            out.push(self.missing(
                "peak_live_observed_allocation_bytes",
                "bytes",
                &scope,
                no_state,
            ));
        } else {
            let open_unknown = self
                .live
                .values()
                .filter(|rec| rec.mapped_bytes.is_none())
                .count();
            if let Some(why) = Self::unknown_size_note(open_unknown) {
                out.push(self.missing("live_observed_allocation_bytes", "bytes", &scope, &why));
            } else {
                out.push(self.valued(
                    "live_observed_allocation_bytes",
                    "bytes",
                    self.live_bytes,
                    "gauge",
                    false,
                    0,
                    &scope,
                    "Mapped bytes still open at the horizon.",
                    overlay_detail_loss,
                ));
            }
            out.push(self.valued(
                "open_mappings",
                "count",
                self.live.len() as u64,
                "gauge",
                false,
                0,
                &scope,
                "Open mappings are censored from completed lifetimes, not leaks.",
                overlay_detail_loss,
            ));
            if !self.peak_order_ok {
                out.push(self.missing(
                    "peak_live_observed_allocation_bytes",
                    "bytes",
                    &scope,
                    "Mapping/release delivery order does not prove timestamp order; peak withheld.",
                ));
            } else if self.orphan_releases > 0 {
                out.push(self.missing(
                    "peak_live_observed_allocation_bytes",
                    "bytes",
                    &scope,
                    &format!(
                        "{}; pre-window occupancy unknown; peak withheld.",
                        plural(
                            self.orphan_releases,
                            "release without an observed map",
                            "releases without an observed map"
                        )
                    ),
                ));
            } else if let Some(why) = Self::unknown_size_note(self.unknown_sizes) {
                out.push(self.missing(
                    "peak_live_observed_allocation_bytes",
                    "bytes",
                    &scope,
                    &why,
                ));
            } else {
                out.push(self.valued(
                    "peak_live_observed_allocation_bytes",
                    "bytes",
                    self.peak_live_bytes,
                    "gauge",
                    false,
                    0,
                    &scope,
                    "Maximum live mapped bytes reached; peak observed allocation occupancy in this window; release does not prove reprivatization or erasure.",
                    overlay_detail_loss,
                ));
            }
        }
        if has_mapping_state
            && !self.view_live_invalid(overlay_detail_loss)
            && !self.live.is_empty()
            && horizon_ns > 0
            && self.oldest_open_ts() <= horizon_ns
        {
            out.push(self.valued(
                "oldest_open_mapping_age_ns",
                "nanoseconds",
                horizon_ns - self.oldest_open_ts(),
                "gauge",
                false,
                0,
                &scope,
                "Horizon minus oldest open map time; an input to the long-lived policy, never a leak verdict.",
                overlay_detail_loss,
            ));
        } else {
            let mut age_why = "No open mappings at the horizon.".to_string();
            if !has_mapping_state {
                age_why = "No map or release events in this capture.".to_string();
            } else if self.view_live_invalid(overlay_detail_loss) {
                age_why = format!(
                    "{}; age withheld.",
                    self.view_live_cause(overlay_detail_loss)
                );
            } else if !self.live.is_empty() && horizon_ns == 0 {
                age_why = "No horizon supplied for open age.".to_string();
            }
            out.push(self.missing(
                "oldest_open_mapping_age_ns",
                "nanoseconds",
                &scope,
                &age_why,
            ));
        }
        out.push(self.byte_time_row(&scope, horizon_ns, has_mapping_state, overlay_detail_loss));
        if self.saw_sync {
            out.push(self.valued_sync(
                "sync_requests",
                "count",
                self.syncs,
                "counter",
                false,
                0,
                &scope,
                "Sync requests observed; requests are not copies.",
                overlay_detail_loss,
            ));
        } else {
            out.push(self.missing(
                "sync_requests",
                "count",
                &scope,
                "No sync_request events in this capture.",
            ));
        }
        if self.saw_unmap {
            out.push(self.valued(
                "completed_lifetime_count",
                "count",
                self.completed,
                "counter",
                true,
                self.completed,
                &scope,
                "Releases with provable durations; open and uncertain mappings excluded.",
                overlay_detail_loss,
            ));
        } else {
            out.push(self.missing(
                "completed_lifetime_count",
                "count",
                &scope,
                "No release events in this capture; open mappings are censored, not completed.",
            ));
        }
        if self.completed == 0 {
            let mut reason = "No completed lifetimes".to_string();
            if !self.live.is_empty() {
                reason += &format!("; {} mappings still open at the horizon", self.live.len());
            }
            reason += ".";
            out.push(self.missing("lifetime_mean_ns", "nanoseconds", &scope, &reason));
            out.push(self.missing("lifetime_min_ns", "nanoseconds", &scope, &reason));
            out.push(self.missing("lifetime_max_ns", "nanoseconds", &scope, &reason));
            out.push(self.missing("lifetime_p50_ns", "nanoseconds", &scope, &reason));
            out.push(self.missing("lifetime_p95_ns", "nanoseconds", &scope, &reason));
            out.push(self.missing("lifetime_p99_ns", "nanoseconds", &scope, &reason));
        } else {
            out.push(self.mean_row(&scope, overlay_detail_loss)?);
            let coverage = self.coverage(overlay_detail_loss);
            out.push(self.row(
                "lifetime_min_ns",
                "nanoseconds",
                true,
                self.min_life,
                "observed",
                &coverage,
                "gauge",
                true,
                self.completed,
                false,
                "",
                &scope,
                "Exact minimum completed lifetime.",
            ));
            out.push(self.row(
                "lifetime_max_ns",
                "nanoseconds",
                true,
                self.max_life,
                "observed",
                &coverage,
                "gauge",
                true,
                self.completed,
                false,
                "",
                &scope,
                "Exact maximum completed lifetime.",
            ));
            let p50 = self
                .lifetimes
                .estimate(50, 100)
                .map_err(|e| MappingError::new(e.message))?;
            out.push(self.row(
                "lifetime_p50_ns",
                "nanoseconds",
                true,
                p50,
                "estimated",
                &coverage,
                "p50",
                true,
                self.completed,
                false,
                "",
                &scope,
                "Estimated 65-bucket upper edge; exact min/max stay separate.",
            ));
            let p95 = self
                .lifetimes
                .estimate(95, 100)
                .map_err(|e| MappingError::new(e.message))?;
            out.push(self.row(
                "lifetime_p95_ns",
                "nanoseconds",
                true,
                p95,
                "estimated",
                &coverage,
                "p95",
                true,
                self.completed,
                false,
                "",
                &scope,
                "Estimated 65-bucket upper edge; exact min/max stay separate.",
            ));
            let p99 = self
                .lifetimes
                .estimate(99, 100)
                .map_err(|e| MappingError::new(e.message))?;
            out.push(self.row(
                "lifetime_p99_ns",
                "nanoseconds",
                true,
                p99,
                "estimated",
                &coverage,
                "p99",
                true,
                self.completed,
                false,
                "",
                &scope,
                "Estimated 65-bucket upper edge; exact min/max stay separate.",
            ));
        }
        self.device_rows(&mut out, window, overlay_detail_loss);
        self.name_level(&mut out);
        Ok(out)
    }

    fn no_map_note(&self) -> &'static str {
        if self.aside > 0 {
            "No bounce allocation results in this capture."
        } else {
            "No map_result events in this capture."
        }
    }

    /// Say in every mapping row that it counts DMA API calls.
    fn name_level(&self, rows: &mut [Metric]) {
        if self.level != Some(MappingLevel::DmaApi) {
            return;
        }
        for row in rows {
            if row.name != "sync_requests" && !row.name.starts_with("copy_") {
                row.notes.insert_str(0, DMA_API_NOTE);
            }
        }
    }

    fn byte_time_row(
        &self,
        scope: &str,
        horizon_ns: u64,
        has_mapping_state: bool,
        overlay_detail_loss: bool,
    ) -> Metric {
        // Allocation byte-time: completed plus open mappings.
        //
        // Each mapping contributes mapped bytes times its own
        // provable duration, so interleaved streams integrate
        // exactly. Open mappings need a horizon; without one the
        // row is withheld while anything is still open.
        if self.view_live_invalid(overlay_detail_loss) {
            return self.missing(
                "allocation_byte_microseconds",
                "byte_microseconds",
                scope,
                &format!(
                    "{}; byte-time withheld with live state.",
                    self.view_live_cause(overlay_detail_loss)
                ),
            );
        }
        if !has_mapping_state {
            return self.missing(
                "allocation_byte_microseconds",
                "byte_microseconds",
                scope,
                "No map or release events in this capture.",
            );
        }
        if horizon_ns == 0 && !self.live.is_empty() {
            return self.missing(
                "allocation_byte_microseconds",
                "byte_microseconds",
                scope,
                "Open mappings need a horizon for byte-time; completed mappings alone would undercount.",
            );
        }
        if let Some(why) = Self::unknown_size_note(self.unknown_sizes) {
            return self.missing(
                "allocation_byte_microseconds",
                "byte_microseconds",
                scope,
                &why,
            );
        }
        if self.byte_us_overflow {
            return self.missing(
                "allocation_byte_microseconds",
                "byte_microseconds",
                scope,
                "Allocation byte-time exceeds u64 range; value withheld.",
            );
        }
        let mut total = self.byte_us;
        if horizon_ns > 0 {
            for rec in self.live.values() {
                if rec.map_ts >= horizon_ns {
                    continue;
                }
                let open_us = (horizon_ns - rec.map_ts) / 1000;
                let mapped = rec.mapped_bytes.unwrap_or(0);
                if open_us == 0 || mapped == 0 {
                    continue;
                }
                let limit = u64::MAX / mapped;
                if open_us > limit {
                    return self.missing(
                        "allocation_byte_microseconds",
                        "byte_microseconds",
                        scope,
                        "Allocation byte-time exceeds u64 range; value withheld.",
                    );
                }
                match checked_add(total, mapped * open_us) {
                    Ok(v) => total = v,
                    Err(_) => {
                        return self.missing(
                            "allocation_byte_microseconds",
                            "byte_microseconds",
                            scope,
                            "Allocation byte-time exceeds u64 range; value withheld.",
                        );
                    }
                }
            }
        }
        self.valued(
            "allocation_byte_microseconds",
            "byte_microseconds",
            total,
            "counter",
            false,
            0,
            scope,
            "Observed allocation byte-time, not a measured sharing lifetime. Completed mappings use exact durations; open mappings integrate to the horizon.",
            overlay_detail_loss,
        )
    }

    fn mean_row(&self, scope: &str, overlay_detail_loss: bool) -> Result<Metric, MappingError> {
        if self.lifetime_overflow {
            return Ok(self.missing(
                "lifetime_mean_ns",
                "nanoseconds",
                scope,
                "Lifetime sum exceeds u64 range; mean withheld, count/min/max stay valid.",
            ));
        }
        let mean = floor_mean(self.lifetime_total, self.completed)
            .map_err(|e| MappingError::new(e.message))?;
        let coverage = self.coverage(overlay_detail_loss);
        Ok(self.row(
            "lifetime_mean_ns",
            "nanoseconds",
            true,
            mean,
            "observed",
            &coverage,
            "mean",
            true,
            self.completed,
            false,
            "",
            scope,
            "Floor mean over completed lifetimes.",
        ))
    }

    /// Where a row has no value it has none for every device of the recording.
    fn row_devices(&self) -> BTreeMap<&String, (DeviceCopy, bool)> {
        let mut devices = BTreeMap::new();
        if self.unlinked_maps > 0 || (self.saw_copy && self.copies_not_all_linked()) {
            let unseen = |dev| (dev, (DeviceCopy::default(), false));
            devices.extend(self.attempt_devices.iter().map(unseen));
        }
        devices.extend(
            self.devices
                .iter()
                .map(|(dev, acc)| (dev, (acc.clone(), true))),
        );
        devices
    }

    fn device_rows(&self, out: &mut Vec<Metric>, window: &str, overlay_detail_loss: bool) {
        // Per-device detail rows in sorted device order.
        //
        // Families follow the same source gates as the global
        // rows: null without their own source kinds.
        let devices = self.row_devices();
        for (dev, (acc, seen)) in devices.into_iter().take(MAX_MAPPING_DEVICES) {
            let first = out.len();
            let scope = format!("{window}; device {dev}");
            let dev_cov = self.coverage_device(overlay_detail_loss);
            let (m_measurement, m_coverage, m_agg, m_notes) = if self.unlinked_maps > 0 {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    MAPS_NOT_LINKED.to_string(),
                )
            } else if self.saw_map {
                (
                    "observed".to_string(),
                    dev_cov.clone(),
                    "counter".to_string(),
                    "Map successes on this device.".to_string(),
                )
            } else {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    self.no_map_note().to_string(),
                )
            };
            out.push(Metric {
                name: "successful_allocations".to_string(),
                has_value: self.saw_map && self.unlinked_maps == 0,
                value: acc.allocations,
                unit: "count".to_string(),
                confidence: "high".to_string(),
                measurement: m_measurement,
                coverage: m_coverage,
                has_aggregation: !m_agg.is_empty(),
                aggregation: m_agg,
                notes: m_notes,
                has_device_id: true,
                device_id: dev.clone(),
                scope: scope.clone(),
                ..Default::default()
            });
            let (b_measurement, b_coverage, b_agg, b_notes) = if !self.saw_map {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    self.no_map_note().to_string(),
                )
            } else if self.unlinked_maps > 0 {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    MAPS_NOT_LINKED.to_string(),
                )
            } else if let Some(why) = Self::unknown_size_note(acc.unknown_sizes) {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    why,
                )
            } else if acc.mapped_overflow {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "Total exceeds u64 range.".to_string(),
                )
            } else {
                (
                    "observed".to_string(),
                    dev_cov.clone(),
                    "counter".to_string(),
                    "Mapped bytes on this device.".to_string(),
                )
            };
            out.push(Metric {
                name: "mapped_bytes_total".to_string(),
                has_value: self.saw_map
                    && self.unlinked_maps == 0
                    && !acc.mapped_overflow
                    && acc.unknown_sizes == 0,
                value: acc.mapped,
                unit: "bytes".to_string(),
                confidence: "high".to_string(),
                measurement: b_measurement,
                coverage: b_coverage,
                has_aggregation: !b_agg.is_empty(),
                aggregation: b_agg,
                notes: b_notes,
                has_device_id: true,
                device_id: dev.clone(),
                scope: scope.clone(),
                ..Default::default()
            });
            let (o_measurement, o_coverage, o_agg, o_notes) = if !self.saw_copy {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "No copy events in this capture.".to_string(),
                )
            } else if self.copies_not_all_linked() {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    self.copies_not_linked_note().to_string(),
                )
            } else if acc.o2b_overflow {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "Total exceeds u64 range.".to_string(),
                )
            } else {
                (
                    "observed".to_string(),
                    dev_cov.clone(),
                    "counter".to_string(),
                    "Attributed copies on this device.".to_string(),
                )
            };
            out.push(Metric {
                name: "copy_original_to_bounce_bytes".to_string(),
                has_value: self.saw_copy && !self.copies_not_all_linked() && !acc.o2b_overflow,
                value: acc.o2b,
                unit: "bytes".to_string(),
                confidence: "high".to_string(),
                measurement: o_measurement,
                coverage: o_coverage,
                has_aggregation: !o_agg.is_empty(),
                aggregation: o_agg,
                notes: o_notes,
                has_device_id: true,
                device_id: dev.clone(),
                scope: scope.clone(),
                ..Default::default()
            });
            let (r_measurement, r_coverage, r_agg, r_notes) = if !self.saw_copy {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "No copy events in this capture.".to_string(),
                )
            } else if self.copies_not_all_linked() {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    self.copies_not_linked_note().to_string(),
                )
            } else if acc.b2o_overflow {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "Total exceeds u64 range.".to_string(),
                )
            } else {
                (
                    "observed".to_string(),
                    dev_cov.clone(),
                    "counter".to_string(),
                    "Attributed copies on this device.".to_string(),
                )
            };
            out.push(Metric {
                name: "copy_bounce_to_original_bytes".to_string(),
                has_value: self.saw_copy && !self.copies_not_all_linked() && !acc.b2o_overflow,
                value: acc.b2o,
                unit: "bytes".to_string(),
                confidence: "high".to_string(),
                measurement: r_measurement,
                coverage: r_coverage,
                has_aggregation: !r_agg.is_empty(),
                aggregation: r_agg,
                notes: r_notes,
                has_device_id: true,
                device_id: dev.clone(),
                scope: scope.clone(),
                ..Default::default()
            });
            // No record of the device is not a 0 for it.
            if !seen {
                let rows = out.split_off(first);
                out.extend(rows.into_iter().filter(|row| !row.has_value));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::Event;
    use crate::model::metric::Metric;

    fn base(kind: &str, seq: u64, ts: u64) -> Event {
        Event {
            session_id: "s1".to_string(),
            seq,
            ts_ns: ts,
            kind: kind.to_string(),
            source_hook: "h".to_string(),
            source_backend: "test".to_string(),
            source_profile_id: "p1".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            ..Default::default()
        }
    }

    fn attempt(op: &str, device: &str, seq: u64) -> Event {
        let mut ev = base("bounce_attempt", seq, 1000 + seq);
        ev.bounce.device_id = device.to_string();
        ev.bounce.requested_bytes = 4096;
        ev.bounce.forced = false;
        ev.bounce.operation_id = op.to_string();
        ev
    }

    fn map(op: &str, ok: bool, mapping: &str, mapped: u64, ts: u64, seq: u64) -> Event {
        let mut ev = base("map_result", seq, ts);
        ev.map_result.operation_id = op.to_string();
        ev.map_result.success = ok;
        if !mapping.is_empty() {
            ev.map_result.has_mapping_id = true;
            ev.map_result.mapping_id = mapping.to_string();
        }
        if ok {
            ev.map_result.has_mapped_bytes = true;
            ev.map_result.mapped_bytes = mapped;
        } else {
            ev.map_result.has_return_code = true;
            ev.map_result.return_code = -12;
        }
        ev
    }

    fn copy(op: &str, mapping: &str, direction: &str, n: u64, seq: u64) -> Event {
        let mut ev = base("copy", seq, 2000 + seq);
        ev.copy.operation_id = op.to_string();
        if !mapping.is_empty() {
            ev.copy.has_mapping_id = true;
            ev.copy.mapping_id = mapping.to_string();
        }
        ev.copy.direction = direction.to_string();
        ev.copy.bytes = n;
        ev
    }

    fn sync(op: &str, mapping: &str, length: u64, seq: u64) -> Event {
        let mut ev = base("sync_request", seq, 3000 + seq);
        ev.sync.operation_id = op.to_string();
        ev.sync.has_mapping_id = true;
        ev.sync.mapping_id = mapping.to_string();
        ev.sync.has_offset = true;
        ev.sync.offset = 0;
        ev.sync.length = length;
        ev
    }

    fn unmap(mapping: &str, ts: u64, seq: u64) -> Event {
        let mut ev = base("unmap", seq, ts);
        ev.unmap.has_mapping_id = true;
        ev.unmap.mapping_id = mapping.to_string();
        ev
    }

    fn gap(seq: u64) -> Event {
        let mut ev = base("gap", seq, 4000 + seq);
        ev.gap.channel = "detail".to_string();
        ev.gap.has_lost_count = true;
        ev.gap.lost_count = 2;
        ev.gap.reason = "test drop".to_string();
        ev
    }

    fn find<'a>(metrics: &'a [Metric], name: &str, device: &str) -> &'a Metric {
        metrics
            .iter()
            .find(|m| {
                if m.name != name {
                    return false;
                }
                if device.is_empty() {
                    !m.has_device_id
                } else {
                    m.has_device_id && m.device_id == device
                }
            })
            .unwrap_or_else(|| panic!("metric not found: {name}"))
    }

    fn global<'a>(metrics: &'a [Metric], name: &str) -> &'a Metric {
        find(metrics, name, "")
    }

    #[test]
    fn a_mapping_of_unknown_size_withholds_every_byte_total() {
        let mut fold: MappingTracker = MappingTracker::new();
        for (op, device, seq) in [("op-1", "dev-1", 3), ("op-2", "dev-2", 4)] {
            fold.consume(&attempt(op, device, seq)).unwrap();
        }
        let mut unsized_map = map("op-1", true, "gen-1", 0, 1000, 1);
        unsized_map.map_result.has_mapped_bytes = false;
        unsized_map.map_result.mapped_bytes_reason = "scatter-list-too-long".to_string();
        fold.consume(&unsized_map).unwrap();
        fold.consume(&map("op-2", true, "gen-2", 4096, 1000, 2))
            .unwrap();
        let metrics = fold.metrics_horizon("test window", 5000, false).unwrap();
        for name in [
            "mapped_bytes_total",
            "live_observed_allocation_bytes",
            "peak_live_observed_allocation_bytes",
            "allocation_byte_microseconds",
        ] {
            let metric = global(&metrics, name);
            assert!(!metric.has_value, "{name} is withheld");
            assert!(metric.notes.contains("1 mapping of unknown size"), "{name}");
        }
        let of = |device| find(&metrics, "mapped_bytes_total", device);
        assert!(!of("dev-1").has_value);
        assert!(of("dev-1").notes.contains("1 mapping of unknown size"));
        // The other device has only known sizes.
        assert!(of("dev-2").has_value);
        assert_eq!(of("dev-2").value, 4096);
        assert_eq!(global(&metrics, "open_mappings").value, 2);
    }

    #[test]
    fn a_device_row_is_whole_or_withheld() {
        let mut fold: MappingTracker = MappingTracker::new();
        for (op, device, seq) in [("op-1", "dev-1", 1), ("op-2", "dev-2", 2)] {
            fold.consume(&attempt(op, device, seq)).unwrap();
        }
        fold.consume(&map("op-1", true, "gen-1", 4096, 1000, 3))
            .unwrap();
        fold.consume(&map("op-2", true, "gen-2", 4096, 1000, 4))
            .unwrap();
        fold.consume(&copy("op-3", "gen-1", "original_to_bounce", 512, 5))
            .unwrap();
        let rows = |fold: &MappingTracker| fold.metrics("w", false).unwrap();
        let of = |rows: &[Metric], name: &str, device: &str| {
            let m = find(rows, name, device);
            (m.has_value.then_some(m.value), m.notes.clone())
        };
        // Every copy has a device: a zero is a true zero.
        let all = rows(&fold);
        let out = "copy_original_to_bounce_bytes";
        assert_eq!(of(&all, out, "dev-1").0, Some(512));
        assert_eq!(of(&all, out, "dev-2").0, Some(0));
        assert_eq!(of(&all, "successful_allocations", "dev-2").0, Some(1));
        // One copy and one mapping without a device: they can be of any.
        fold.consume(&map("op-9", true, "gen-9", 4096, 1000, 6))
            .unwrap();
        fold.consume(&copy("op-9", "gen-9", "original_to_bounce", 64, 7))
            .unwrap();
        let part = rows(&fold);
        for device in ["dev-1", "dev-2"] {
            assert_eq!(of(&part, out, device), (None, COPIES_NOT_LINKED.into()));
            assert_eq!(
                of(&part, "mapped_bytes_total", device),
                (None, MAPS_NOT_LINKED.into())
            );
        }
        assert_eq!(global(&part, out).value, 576);
        assert_eq!(global(&part, "successful_allocations").value, 3);
    }

    #[test]
    fn one_level_of_mappings_is_counted_whatever_comes_first() {
        let dma = |mut ev: Event, hook: &str| {
            ev.source_hook = hook.to_string();
            ev
        };
        let calls = [
            dma(
                map("op-1", true, "gen-8", 4096, 1000, 1),
                "fexit:dma_map_phys",
            ),
            dma(unmap("gen-8", 1500, 2), "fentry:dma_unmap_phys"),
        ];
        let bounce = map("op-2", true, "gen-1", 512, 1000, 3);
        // The session names the level: the order does not matter.
        for order in [[0, 1, 2], [2, 0, 1], [0, 2, 1]] {
            let events = [&calls[0], &calls[1], &bounce];
            let mut fold: MappingTracker = MappingTracker::new();
            fold.set_level(Some(MappingLevel::Bounce));
            for i in order {
                fold.consume(events[i]).unwrap();
            }
            let rows = fold.metrics("w", false).unwrap();
            assert_eq!(global(&rows, "successful_allocations").value, 1);
            assert_eq!(global(&rows, "mapped_bytes_total").value, 512);
            assert_eq!(global(&rows, "open_mappings").value, 1);
        }
        // DMA calls only, in a recording of bounce allocations: no zero.
        let mut fold: MappingTracker = MappingTracker::new();
        fold.set_level(Some(MappingLevel::Bounce));
        fold.consume(&calls[0]).unwrap();
        let rows = fold.metrics("w", false).unwrap();
        let maps = global(&rows, "successful_allocations");
        assert!(!maps.has_value);
        assert_eq!(maps.notes, "No bounce allocation results in this capture.");
    }

    fn gen_map(generation: u64, extent: u64, ts: u64, seq: u64) -> Event {
        let mut event = map(
            &format!("op-{seq}"),
            true,
            &format!("gen-{generation}"),
            extent,
            ts,
            seq,
        );
        event.map_result.has_wire_generation = true;
        event.map_result.wire_generation = generation;
        event.map_result.has_wire_identity = true;
        event.map_result.wire_identity = "known".into();
        event
    }

    fn gen_unmap(generation: u64, ts: u64, seq: u64) -> Event {
        let mut event = unmap(&format!("gen-{generation}"), ts, seq);
        event.unmap.has_wire_generation = true;
        event.unmap.wire_generation = generation;
        event.unmap.has_wire_identity = true;
        event.unmap.wire_identity = "known".into();
        event
    }

    #[test]
    fn extent_time_sums_distinct_overlapping_pairs_but_not_censored_or_unqualified() {
        let mut mismatched = gen_unmap(4, 110, 9);
        mismatched.unmap.wire_generation = 5;
        let mut inferred = gen_unmap(5, 120, 10);
        inferred.source_measurement = "derived".into();
        let mut missing_extent = gen_map(7, 0, 40, 6);
        missing_extent.map_result.has_mapped_bytes = false;
        let mut alias_map = gen_map(1, 8192, 170, 15);
        alias_map.map_result.mapping_id = "gen-01".into();
        let mut alias_close = gen_unmap(1, 260, 16);
        alias_close.unmap.mapping_id = "gen-01".into();
        let events = [
            gen_map(1, 100, 10, 1),
            gen_map(2, 200, 20, 2),
            gen_map(3, 4096, 30, 3), // always open
            gen_map(4, 8192, 37, 4),
            gen_map(5, 8192, 38, 5),
            missing_extent,
            gen_unmap(2, 60, 7),
            gen_unmap(1, 100, 8),
            mismatched,
            inferred,
            gen_unmap(7, 125, 11),
            gen_map(6, 8192, 150, 12),
            gen_unmap(6, 140, 13), // time-reversed, unresolved
            gen_unmap(8, 160, 14), // orphan, not a birth
            alias_map,
            alias_close, // don't count the same generation through an alias
        ];
        let mut t: MappingTracker = MappingTracker::with_lifetime_threshold(NonZeroU64::new(90));
        for event in events {
            t.consume(&event).unwrap();
        }
        let mut rows = vec![];
        t.append_lifetime_threshold_rows(&mut rows, "test window", true)
            .unwrap();
        let result = global(&rows, "mapping_extent_time_qualified_pairs");
        assert_eq!(result.value, 2);
        assert!(result.notes.contains("17000 byte-ns total"));
        assert!(
            result
                .notes
                .contains("9000 byte-ns from 1 pair(s) at or above 90 ns")
        );
        assert!(result.notes.contains(
            "2 qualified pair(s), 4 unqualified completed pair(s), 2 unresolved observed birth(s)"
        ));
        assert_eq!(result.coverage, "partial");
    }

    #[test]
    fn extent_time_qualified_instant_pair_is_exact_zero() {
        let mut t: MappingTracker = MappingTracker::with_lifetime_threshold(NonZeroU64::new(1));
        t.consume(&gen_map(1, 4096, 25, 1)).unwrap();
        t.consume(&gen_unmap(1, 25, 2)).unwrap();
        let mut rows = vec![];
        t.append_lifetime_threshold_rows(&mut rows, "test window", false)
            .unwrap();
        let result = global(&rows, "mapping_extent_time_qualified_pairs");
        assert!(result.has_value);
        assert_eq!(result.value, 1);
        assert!(result.notes.contains("0 byte-ns total"));
        assert!(result.notes.contains("0 byte-ns from 0 pair(s)"));
    }

    #[test]
    fn extent_time_withholds_overflow_independently_and_keeps_wide_values() {
        let mut s = ExtentTail::default();
        for _ in 0..2 {
            s.record(u64::MAX, u64::MAX - 1, false);
        }
        s.record(u64::MAX, u64::MAX, true);
        let wide = u128::from(u64::MAX) * u128::from(u64::MAX);
        assert_eq!(s.total, None);
        assert_eq!(s.tail, Some(wide));
        assert_eq!((s.qualified, s.qualified_at_threshold), (3, 1));
        s.record(u64::MAX, u64::MAX, true);
        assert_eq!(s.tail, None);
        assert_eq!((s.qualified, s.qualified_at_threshold), (4, 2));
    }

    #[test]
    fn non_observed_copy_rejected() {
        for measurement in ["estimated", "derived"] {
            let mut t: MappingTracker = MappingTracker::new();
            t.consume(&attempt("op1", "dev1", 1)).unwrap();
            let mut ev = copy("op1", "", "original_to_bounce", 99, 2);
            ev.source_measurement = measurement.to_string();
            assert!(t.consume(&ev).is_err());
        }
    }

    #[test]
    fn lifecycle_nested() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&copy("op1", "", "original_to_bounce", 4096, 2))
            .unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1300000000, 3))
            .unwrap();
        t.consume(&sync("op1", "m1", 1024, 4)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 1024, 5))
            .unwrap();
        t.consume(&unmap("m1", 2300000000, 6)).unwrap();
        let rows = t.metrics("window [0,2300000000)", false).unwrap();
        assert!(t.sees_lifecycle());
        assert_eq!(global(&rows, "successful_allocations").value, 1);
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 5120);
        assert_eq!(global(&rows, "live_observed_allocation_bytes").value, 0);
        assert_eq!(global(&rows, "completed_lifetime_count").value, 1);
        let mean = global(&rows, "lifetime_mean_ns");
        assert_eq!(mean.value, 1000000000);
        assert!(mean.has_sample_count);
        assert_eq!(mean.sample_count, 1);
        assert_eq!(global(&rows, "sync_requests").value, 1);
        // 1e9 ns sits in [2^29, 2^30-1]: estimated edge 2^30-1.
        assert_eq!(global(&rows, "lifetime_p50_ns").value, 1073741823);
        assert_eq!(global(&rows, "lifetime_p50_ns").measurement, "estimated");
    }

    #[test]
    fn copy_before_failure() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&copy("op1", "", "original_to_bounce", 4096, 2))
            .unwrap();
        t.consume(&map("op1", false, "", 0, 100, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "successful_allocations").value, 0);
        assert_eq!(global(&rows, "failed_allocations").value, 1);
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 4096);
        assert!(!global(&rows, "completed_lifetime_count").has_value);
    }

    #[test]
    fn request_is_not_copy() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&sync("op1", "m1", 1024, 3)).unwrap();
        t.consume(&unmap("m1", 200, 4)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        // No copy events: the copy metric stays unavailable, and the
        // sync request is counted separately without adding bytes.
        let cp = global(&rows, "copy_original_to_bounce_bytes");
        assert!(!cp.has_value);
        assert_eq!(cp.measurement, "unavailable");
        assert_eq!(global(&rows, "sync_requests").value, 1);
    }

    #[test]
    fn orphan_release_keeps_live_withholds_peak() {
        // A release without an observed map proves its mapping is
        // closed, so the end-state live answers stand with partial
        // coverage; only the peak (pre-window occupancy unknown)
        // is withheld, with the class named in limitations.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&unmap("ghost", 200, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.value, 4096);
        assert_eq!(live.coverage, "partial");
        let opened = global(&rows, "open_mappings");
        assert!(opened.has_value);
        assert_eq!(opened.value, 1);
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(!peak.has_value);
        assert!(
            peak.notes.contains("without an observed map"),
            "{}",
            peak.notes
        );
        assert!(t.limitations().iter().any(|n| n.contains("pre-window")));
    }

    #[test]
    fn unpaired_bounce_release_beside_dma_releases_withholds_live() {
        // Unpaired DMA releases explain the producer claim. An
        // unpaired bounce release does not: its mapping stays open.
        let unpaired = |hook: &str, seq: u64| {
            let mut ev = base("unmap", seq, 200 + seq);
            ev.source_hook = hook.to_string();
            ev.source_correlation = "unpaired".to_string();
            ev
        };
        let mut t: MappingTracker = MappingTracker::new();
        t.set_level(Some(MappingLevel::Bounce));
        t.consume(&map("op1", true, "m1", 4096, 100, 1)).unwrap();
        t.consume(&unpaired("fentry:dma_unmap_phys", 2)).unwrap();
        assert!(t.releases_explain_mapping_claim(false));
        let rows = t.metrics("w", false).unwrap();
        assert_eq!(global(&rows, "live_observed_allocation_bytes").value, 4096);
        t.consume(&unpaired("fentry:__swiotlb_tbl_unmap_single", 3))
            .unwrap();
        t.consume(&unpaired("fentry:dma_unmap_phys", 4)).unwrap();
        assert!(!t.releases_explain_mapping_claim(false));
        let rows = t.metrics("w", false).unwrap();
        for name in [
            "live_observed_allocation_bytes",
            "peak_live_observed_allocation_bytes",
            "open_mappings",
        ] {
            assert!(!global(&rows, name).has_value, "{name}");
        }
    }

    #[test]
    fn an_unpaired_bounce_success_is_no_zero_of_a_device() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        let count = |t: &MappingTracker| {
            let rows = t.metrics("w", false).unwrap();
            let m = find(&rows, "successful_allocations", "d1");
            (m.has_value.then_some(m.value), m.notes.clone())
        };
        assert_eq!(count(&t).0, Some(1));
        let mut loose = map("op2", true, "", 4096, 100, 3);
        loose.source_correlation = "unpaired".to_string();
        t.consume(&loose).unwrap();
        assert_eq!(count(&t), (None, MAPS_NOT_LINKED.to_string()));
        // d2 has an attempt and nothing else: no row of it says 0.
        t.consume(&copy("op1", "m1", "original_to_bounce", 4096, 4))
            .unwrap();
        t.consume(&attempt("op3", "d2", 5)).unwrap();
        let rows = t.metrics("w", false).unwrap();
        let of = |device: &str| -> Vec<bool> {
            let rows = rows.iter().filter(|m| m.device_id == device);
            rows.map(|m| m.has_value).collect()
        };
        assert!(!of("d2").is_empty() && !of("d2").contains(&true));
        assert!(of("d1").contains(&true));
    }

    #[test]
    fn orphan_release_plus_correlation_gap_withholds_live() {
        // Fail-closed twin: an observed correlation gap defeats
        // the pre-window explanation, so live state is withheld
        // even though an orphan release was observed.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&unmap("ghost", 200, 3)).unwrap();
        let mut g = gap(4);
        g.gap.channel = "correlation".to_string();
        t.consume(&g).unwrap();
        assert!(!t.releases_explain_mapping_claim(false));
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
    }

    #[test]
    fn producer_loss_invalidates_live_keeps_aggregates() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        // Producer-reported detail loss may hide a release, exactly like
        // an observed gap: live state is withheld, aggregates keep their
        // values with partial coverage.
        t.note_detail_loss();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(!live.has_value);
        assert_eq!(live.measurement, "unavailable");
        assert!(!global(&rows, "open_mappings").has_value);
        let allocs = global(&rows, "successful_allocations");
        assert_eq!(allocs.value, 1);
        assert_eq!(allocs.coverage, "partial");
        assert_eq!(global(&rows, "mapped_bytes_total").value, 4096);
    }

    #[test]
    fn peak_and_byte_time() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        // m1: 4096 bytes over [100ms, 300ms); m2: 8192 bytes over
        // [200ms, horizon). Live bytes: 4096, then 12288, then 8192.
        t.consume(&map("op1", true, "m1", 4096, 100000000, 3))
            .unwrap();
        t.consume(&map("op2", true, "m2", 8192, 200000000, 4))
            .unwrap();
        t.consume(&unmap("m1", 300000000, 5)).unwrap();
        let rows = t
            .metrics_horizon("window [0,1000000000)", 1000000000, false)
            .unwrap();
        assert_eq!(
            global(&rows, "peak_live_observed_allocation_bytes").value,
            12288
        );
        // 4096*100ms + 12288*100ms + 8192*700ms, in byte-microseconds.
        assert_eq!(
            global(&rows, "allocation_byte_microseconds").value,
            7372800000
        );
    }

    #[test]
    fn peak_and_byte_time_withheld_when_live_invalid() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100000000, 2))
            .unwrap();
        t.note_detail_loss();
        let rows = t
            .metrics_horizon("window [0,1000000000)", 1000000000, false)
            .unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(!peak.has_value);
        assert_eq!(peak.measurement, "unavailable");
        let bt = global(&rows, "allocation_byte_microseconds");
        assert!(!bt.has_value);
        assert_eq!(bt.measurement, "unavailable");
    }

    #[test]
    fn byte_time_withheld_without_horizon_while_open() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100000000, 2))
            .unwrap();
        // No horizon: the open mapping's contribution is unprovable,
        // so completed-only would undercount and the row is withheld.
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows, "allocation_byte_microseconds").has_value);
        let rows2 = t
            .metrics_horizon("window [0,1000000000)", 1000000000, false)
            .unwrap();
        assert_eq!(
            global(&rows2, "allocation_byte_microseconds").value,
            3686400000
        );
    }

    #[test]
    fn overlapping_intervals_delivered_out_of_time_order() {
        // [1.1s,1.3s) and [1.2s,1.4s) overlap over 100ms: the
        // independent interval peak is 8192, but delivery order
        // map1/release1/map2/release2 only ever sees 4096 live.
        // The peak is withheld with an ordering reason instead
        // of claiming 4096 complete.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 3))
            .unwrap();
        t.consume(&unmap("m1", 1300000000, 4)).unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1200000000, 5))
            .unwrap();
        t.consume(&unmap("m2", 1400000000, 6)).unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(!peak.has_value);
        assert_eq!(peak.measurement, "unavailable");
        assert_eq!(peak.coverage, "unavailable");
        assert!(peak.notes.contains("timestamp order"));
        // Per-generation facts stay valid and complete: two 200ms
        // lifetimes, their byte-time, and no live bytes at the
        // horizon. Withholding the peak must not degrade them.
        let completed = global(&rows, "completed_lifetime_count");
        assert_eq!(completed.value, 2);
        assert_eq!(completed.coverage, "complete_for_scope");
        let mean = global(&rows, "lifetime_mean_ns");
        assert_eq!(mean.value, 200000000);
        assert_eq!(mean.coverage, "complete_for_scope");
        assert_eq!(
            global(&rows, "allocation_byte_microseconds").value,
            1638400000
        );
        let live = global(&rows, "live_observed_allocation_bytes");
        assert_eq!(live.value, 0);
        assert_eq!(live.coverage, "complete_for_scope");
        // Repeated violations still disclose exactly once.
        let mut u: MappingTracker = MappingTracker::new();
        u.consume(&attempt("op1", "d1", 1)).unwrap();
        u.consume(&attempt("op2", "d1", 2)).unwrap();
        u.consume(&map("op1", true, "m1", 4096, 200, 3)).unwrap();
        u.consume(&map("op2", true, "m2", 4096, 100, 4)).unwrap();
        u.consume(&unmap("m1", 50, 5)).unwrap();
        u.consume(&unmap("m2", 300, 6)).unwrap();
        let notes = u.limitations();
        assert_eq!(
            notes
                .iter()
                .filter(|n| n.contains("timestamp order"))
                .count(),
            1
        );
    }

    #[test]
    fn ordered_overlap_reports_peak() {
        // Same intervals delivered in timestamp order: the sweep
        // is valid and the 8192 peak stands with full coverage.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 3))
            .unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1200000000, 4))
            .unwrap();
        t.consume(&unmap("m1", 1300000000, 5)).unwrap();
        t.consume(&unmap("m2", 1400000000, 6)).unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(peak.has_value);
        assert_eq!(peak.value, 8192);
        assert_eq!(peak.coverage, "complete_for_scope");
    }

    #[test]
    fn ordered_disjoint_reports_peak() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 3))
            .unwrap();
        t.consume(&unmap("m1", 1200000000, 4)).unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1300000000, 5))
            .unwrap();
        t.consume(&unmap("m2", 1400000000, 6)).unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(peak.has_value);
        assert_eq!(peak.value, 4096);
    }

    #[test]
    fn equal_timestamp_release_first_keeps_peak() {
        // Half-open [1.1,1.2) and [1.2,1.4) never coincide; the
        // release-first tie order is a valid sweep.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 3))
            .unwrap();
        t.consume(&unmap("m1", 1200000000, 4)).unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1200000000, 5))
            .unwrap();
        t.consume(&unmap("m2", 1400000000, 6)).unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(peak.has_value);
        assert_eq!(peak.value, 4096);
    }

    #[test]
    fn equal_timestamp_map_first_withholds_peak() {
        // Map before release at the shared instant would sum both
        // intervals the delivery order cannot separate.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 3))
            .unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1200000000, 4))
            .unwrap();
        t.consume(&unmap("m1", 1200000000, 5)).unwrap();
        t.consume(&unmap("m2", 1400000000, 6)).unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(!peak.has_value);
        assert!(peak.notes.contains("timestamp order"));
    }

    #[test]
    fn reversed_lifetime_withholds_peak() {
        // A release predating its mapping breaks the sweep proof
        // as well as the per-generation duration.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 500, 2)).unwrap();
        t.consume(&unmap("m1", 100, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows, "peak_live_observed_allocation_bytes").has_value);
        assert_eq!(global(&rows, "completed_lifetime_count").value, 0);
    }

    #[test]
    fn ordered_open_intervals_keep_peak() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 3))
            .unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1200000000, 4))
            .unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(peak.has_value);
        assert_eq!(peak.value, 8192);
        assert_eq!(global(&rows, "open_mappings").value, 2);
    }

    #[test]
    fn zero_timestamp_tie_withholds_spike() {
        // A zero-duration map/release tie at timestamp zero needs
        // no initialization sentinel: the delivery-order spike is
        // withheld while the valid zero-duration lifetime stands.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 0, 2)).unwrap();
        t.consume(&unmap("m1", 0, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows, "peak_live_observed_allocation_bytes").has_value);
        assert_eq!(global(&rows, "completed_lifetime_count").value, 1);
    }

    #[test]
    fn non_state_events_ignore_peak_proof() {
        // Copies, syncs, and attempts never join the live sweep,
        // so their timestamps cannot break its proof.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1100000000, 2))
            .unwrap();
        let mut cp = copy("op1", "m1", "original_to_bounce", 4096, 3);
        cp.ts_ns = 0;
        t.consume(&cp).unwrap();
        let mut sy = sync("op1", "m1", 1024, 4);
        sy.ts_ns = 0;
        t.consume(&sy).unwrap();
        t.consume(&unmap("m1", 1300000000, 5)).unwrap();
        let rows = t.metrics("window [0,2000000000)", false).unwrap();
        let peak = global(&rows, "peak_live_observed_allocation_bytes");
        assert!(peak.has_value);
        assert_eq!(peak.value, 4096);
    }

    #[test]
    fn lifetime_p95() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&unmap("m1", 300, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        // One completed lifetime: every percentile lands in its bucket.
        assert_eq!(
            global(&rows, "lifetime_p95_ns").value,
            global(&rows, "lifetime_p50_ns").value
        );
        let mut t2: MappingTracker = MappingTracker::new();
        t2.consume(&attempt("op1", "d1", 1)).unwrap();
        t2.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        let rows2 = t2.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows2, "lifetime_p95_ns").has_value);
    }

    #[test]
    fn detail_gap_invalidates_live() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&gap(3)).unwrap();
        t.consume(&unmap("m1", 200, 4)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        assert_eq!(global(&rows, "lifetime_mean_ns").coverage, "partial");
    }

    #[test]
    fn duplicate_result_refused() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&map("op1", true, "m2", 4096, 110, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "successful_allocations").value, 1);
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
    }

    #[test]
    fn reused_generation_two_samples() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 512, 100, 2)).unwrap();
        t.consume(&unmap("m1", 150, 3)).unwrap();
        t.consume(&attempt("op2", "d1", 4)).unwrap();
        t.consume(&map("op2", true, "m2", 512, 200, 5)).unwrap();
        t.consume(&unmap("m2", 260, 6)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "successful_allocations").value, 2);
        assert_eq!(global(&rows, "completed_lifetime_count").value, 2);
        assert_eq!(global(&rows, "lifetime_mean_ns").value, 55);
        assert_eq!(global(&rows, "lifetime_min_ns").value, 50);
        assert_eq!(global(&rows, "lifetime_max_ns").value, 60);
    }

    #[test]
    fn oldest_open_age() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&attempt("op2", "d1", 3)).unwrap();
        t.consume(&map("op2", true, "m2", 8, 700, 4)).unwrap();
        // Horizon 1000: oldest open maps at 100, age 900.
        let rows = t.metrics_horizon("window [0,1000)", 1000, false).unwrap();
        assert_eq!(global(&rows, "oldest_open_mapping_age_ns").value, 900);
        let mut closed: MappingTracker = MappingTracker::new();
        closed.consume(&attempt("op1", "d1", 1)).unwrap();
        closed
            .consume(&map("op1", true, "m1", 4096, 100, 2))
            .unwrap();
        closed.consume(&unmap("m1", 200, 3)).unwrap();
        let norows = closed
            .metrics_horizon("window [0,1000)", 1000, false)
            .unwrap();
        assert!(!global(&norows, "oldest_open_mapping_age_ns").has_value);
    }

    #[test]
    fn open_at_end_censored() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "open_mappings").value, 1);
        assert_eq!(global(&rows, "live_observed_allocation_bytes").value, 4096);
        // No releases observed: the completed count stays null rather
        // than claiming an empty observation.
        assert!(!global(&rows, "completed_lifetime_count").has_value);
        let mean = global(&rows, "lifetime_mean_ns");
        assert!(!mean.has_value);
        assert!(!mean.notes.is_empty());
    }

    #[test]
    fn mapped_bytes_overflow_withheld() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", u64::MAX, 100, 2))
            .unwrap();
        t.consume(&attempt("op2", "d1", 3)).unwrap();
        t.consume(&map("op2", true, "m2", 1, 110, 4)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "successful_allocations").value, 2);
        assert!(!global(&rows, "mapped_bytes_total").has_value);
    }

    #[test]
    fn reversed_timestamps_uncertain() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 500, 2)).unwrap();
        t.consume(&unmap("m1", 100, 3)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "live_observed_allocation_bytes").value, 0);
        assert_eq!(global(&rows, "completed_lifetime_count").value, 0);
        assert!(!global(&rows, "lifetime_mean_ns").has_value);
    }

    #[test]
    fn unpaired_map_excluded() {
        let mut t: MappingTracker = MappingTracker::new();
        let mut ev = map("op1", true, "m1", 4096, 100, 1);
        ev.source_correlation = "unpaired".to_string();
        t.consume(&ev).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "successful_allocations").value, 0);
        // No copy events at all: null with an unavailable marker, and
        // the unpaired exclusion is told by the degraded allocations.
        let cp = global(&rows, "copy_original_to_bounce_bytes");
        assert!(!cp.has_value);
        assert_eq!(global(&rows, "successful_allocations").coverage, "partial");
        // The unpaired map may still be open: occupancy is withheld.
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
    }

    #[test]
    fn unpaired_unmap_invalidates_live() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        let mut ev = unmap("m1", 200, 3);
        ev.source_correlation = "unpaired".to_string();
        t.consume(&ev).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
    }

    #[test]
    fn unpaired_release_without_map_degrades() {
        // A dropped map with a persisting unmap degrades totals without release.
        let mut t: MappingTracker = MappingTracker::new();
        let mut ev = unmap("m-9", 1300, 1);
        ev.source_correlation = "unpaired".to_string();
        t.consume(&ev).unwrap();
        assert_eq!(t.unpaired_count(), 1);
        assert_eq!(t.unpaired_mapping_count(), 1);
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(!live.has_value);
        assert_eq!(live.measurement, "unavailable");
        assert!(!global(&rows, "open_mappings").has_value);
        // No release invented: zero completed, never a phantom sample.
        let done = global(&rows, "completed_lifetime_count");
        assert!(done.has_value);
        assert_eq!(done.value, 0);
        assert_eq!(done.coverage, "partial");
        // No map kind observed: allocation rows stay null with a reason.
        let allocs = global(&rows, "successful_allocations");
        assert!(!allocs.has_value);
        assert_eq!(allocs.measurement, "unavailable");
    }

    #[test]
    fn unpaired_copy_bytes_retained() {
        // Known identityless copies are independent byte facts:
        // 4096 + 1024 aggregate to 5120 even though neither
        // carries attribution.
        let mut t: MappingTracker = MappingTracker::new();
        let mut first = copy("lc-101", "", "original_to_bounce", 4096, 1);
        first.source_correlation = "unpaired".to_string();
        t.consume(&first).unwrap();
        let mut second = copy("lc-102", "", "original_to_bounce", 1024, 2);
        second.source_correlation = "unpaired".to_string();
        t.consume(&second).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let cp = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(cp.value, 5120);
        assert_eq!(cp.coverage, "partial");
        // No bounce-to-original copies observed: a measured zero
        // over observed events, not an unknown.
        let back = global(&rows, "copy_bounce_to_original_bytes");
        assert!(back.has_value);
        assert_eq!(back.value, 0);
    }

    #[test]
    fn unpaired_bounce_to_original_retained() {
        let mut t: MappingTracker = MappingTracker::new();
        let mut ev = copy("lc-103", "", "bounce_to_original", 2048, 1);
        ev.source_correlation = "unpaired".to_string();
        t.consume(&ev).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let cp = global(&rows, "copy_bounce_to_original_bytes");
        assert_eq!(cp.value, 2048);
        assert_eq!(cp.coverage, "partial");
    }

    #[test]
    fn unpaired_failure_counted() {
        // An explicit failed inner allocation with no mapping
        // identity is one observed failure, not a silent drop;
        // it opens no lifetime.
        let mut t: MappingTracker = MappingTracker::new();
        let mut ev = map("lc-103", false, "", 0, 100, 1);
        ev.source_correlation = "unpaired".to_string();
        t.consume(&ev).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let fails = global(&rows, "failed_allocations");
        assert_eq!(fails.value, 1);
        assert_eq!(fails.coverage, "partial");
        let allocs = global(&rows, "successful_allocations");
        assert!(allocs.has_value);
        assert_eq!(allocs.value, 0);
        let opened = global(&rows, "open_mappings");
        assert!(opened.has_value);
        assert_eq!(opened.value, 0);
        assert!(!global(&rows, "completed_lifetime_count").has_value);
    }

    #[test]
    fn unpaired_copy_before_failure() {
        // Copies survive a later outer failure even when both
        // records are unpaired: bytes and failure count coexist.
        let mut t: MappingTracker = MappingTracker::new();
        let mut cp = copy("lc-104", "", "original_to_bounce", 4096, 1);
        cp.source_correlation = "unpaired".to_string();
        t.consume(&cp).unwrap();
        let mut fail = map("lc-104", false, "", 0, 100, 2);
        fail.source_correlation = "unpaired".to_string();
        t.consume(&fail).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 4096);
        assert_eq!(global(&rows, "failed_allocations").value, 1);
    }

    #[test]
    fn mixed_paired_unpaired_copies() {
        // Paired and unpaired copies sum into the global total.
        // The device has a number while every copy is linked to
        // one; an unpaired copy ends that, even when it names a
        // resolvable mapping.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 100, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 4096, 3))
            .unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let linked = find(&rows, "copy_original_to_bounce_bytes", "d1");
        assert!(linked.has_value);
        assert_eq!(linked.value, 4096);
        let mut loose = copy("lc-9", "", "original_to_bounce", 1024, 4);
        loose.source_correlation = "unpaired".to_string();
        t.consume(&loose).unwrap();
        let mut sneaky = copy("lc-10", "m1", "original_to_bounce", 512, 5);
        sneaky.source_correlation = "unpaired".to_string();
        t.consume(&sneaky).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 5632);
        let subset = find(&rows, "copy_original_to_bounce_bytes", "d1");
        assert!(!subset.has_value);
        assert_eq!(subset.notes, COPIES_NOT_LINKED);
    }

    #[test]
    fn unpaired_copy_overflow_withheld() {
        let mut t: MappingTracker = MappingTracker::new();
        let mut first = copy("lc-1", "", "original_to_bounce", u64::MAX, 1);
        first.source_correlation = "unpaired".to_string();
        t.consume(&first).unwrap();
        let mut second = copy("lc-2", "", "original_to_bounce", 1, 2);
        second.source_correlation = "unpaired".to_string();
        t.consume(&second).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let cp = global(&rows, "copy_original_to_bounce_bytes");
        assert!(!cp.has_value);
        assert!(!cp.notes.is_empty());
    }

    #[test]
    fn active_budget() {
        let mut t = MappingTracker::<1>::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 8, 100, 2)).unwrap();
        t.consume(&attempt("op2", "d1", 3)).unwrap();
        t.consume(&map("op2", true, "m2", 8, 110, 4)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        // Both successes were observed, so both count; only the live
        // state the refused mapping would join is withheld.
        assert_eq!(global(&rows, "successful_allocations").value, 2);
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
    }

    #[test]
    fn mapping_tracker_op_refusal_visible() {
        let mut t = MappingTracker::<16, 2, 4096>::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&attempt("op2", "d1", 2)).unwrap();
        t.consume(&attempt("op3", "d1", 3)).unwrap();
        assert!(!t.limitations().is_empty());
        // The refusal degrades nothing else: rows still render.
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert!(!rows.is_empty());
    }

    #[test]
    fn mapping_tracker_active_refusal_withholds_live() {
        let mut t = MappingTracker::<1, 16, 4096>::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 1001, 2)).unwrap();
        t.consume(&attempt("op2", "d1", 3)).unwrap();
        t.consume(&map("op2", true, "m2", 4096, 1003, 4)).unwrap();
        assert!(!t.limitations().is_empty());
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let mut found = false;
        for m in &rows {
            if m.name == "live_observed_allocation_bytes" {
                found = true;
                assert!(!m.has_value);
            }
        }
        assert!(found);
    }

    #[test]
    fn resolved_history_bounded() {
        let mut t = MappingTracker::<16, 16, 16, 4, 16>::new();
        let mut seq = 1;
        for i in 0..6 {
            let op = format!("op{i}");
            let mapping = format!("m{i}");
            t.consume(&attempt(&op, "d1", seq)).unwrap();
            seq += 1;
            t.consume(&map(&op, true, &mapping, 4096, 1000 + i as u64, seq))
                .unwrap();
            seq += 1;
        }
        // Six ops through a four-deep history: two evicted, totals
        // degrade with a visible note.
        let rows = t.metrics_horizon("window [0,2000)", 2000, false).unwrap();
        assert_eq!(global(&rows, "successful_allocations").value, 6);
        assert_eq!(global(&rows, "successful_allocations").coverage, "partial");
        assert!(
            t.limitations()
                .iter()
                .any(|n| n.contains("history exceeded"))
        );
        // The evicted op is no longer recognized: resubmission is
        // accepted as new, with uncertainty preserved via partial
        // coverage rather than a duplicate verdict.
        t.consume(&map("op0", true, "m9", 4096, 5000, seq)).unwrap();
        let rows2 = t.metrics_horizon("window [0,6000)", 6000, false).unwrap();
        assert_eq!(global(&rows2, "successful_allocations").value, 7);
        assert!(global(&rows2, "live_observed_allocation_bytes").has_value);
    }

    #[test]
    fn retired_history_bounded() {
        let mut t = MappingTracker::<16, 16, 16, 16, 4>::new();
        let mut seq = 1;
        for i in 0..6 {
            let op = format!("op{i}");
            let mapping = format!("m{i}");
            t.consume(&attempt(&op, "d1", seq)).unwrap();
            seq += 1;
            t.consume(&map(&op, true, &mapping, 4096, 1000 + i as u64, seq))
                .unwrap();
            seq += 1;
            t.consume(&unmap(&mapping, 1500 + i as u64, seq)).unwrap();
            seq += 1;
        }
        // Six retirements through a four-deep history: two evicted.
        let rows = t.metrics_horizon("window [0,2000)", 2000, false).unwrap();
        assert_eq!(global(&rows, "completed_lifetime_count").value, 6);
        assert_eq!(
            global(&rows, "completed_lifetime_count").coverage,
            "partial"
        );
        assert!(
            t.limitations()
                .iter()
                .any(|n| n.contains("history exceeded"))
        );
        // The evicted retired id is no longer recognized: reuse is
        // accepted as a fresh mapping, never a duplicate verdict.
        t.consume(&attempt("op9", "d1", seq)).unwrap();
        seq += 1;
        t.consume(&map("op9", true, "m0", 4096, 5000, seq)).unwrap();
        let rows2 = t.metrics_horizon("window [0,6000)", 6000, false).unwrap();
        assert!(global(&rows2, "live_observed_allocation_bytes").has_value);
        assert_eq!(global(&rows2, "live_observed_allocation_bytes").value, 4096);
    }

    #[test]
    fn per_device_rows() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 100, 100, 2)).unwrap();
        t.consume(&attempt("op2", "d2", 3)).unwrap();
        t.consume(&map("op2", true, "m2", 300, 110, 4)).unwrap();
        t.consume(&copy("op2", "m2", "bounce_to_original", 40, 5))
            .unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(find(&rows, "successful_allocations", "d1").value, 1);
        assert_eq!(find(&rows, "mapped_bytes_total", "d2").value, 300);
        assert_eq!(find(&rows, "copy_bounce_to_original_bytes", "d2").value, 40);
        assert_eq!(global(&rows, "copy_bounce_to_original_bytes").value, 40);
    }

    #[test]
    fn split_unpaired_copy_preserves_mapping_coverage() {
        // Copy-attribution-only uncertainty preserves
        // proven occupancy with complete mapping coverage while
        // only copy and device-attribution rows degrade.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        let mut cp = copy("op1", "", "original_to_bounce", 1024, 2);
        cp.source_correlation = "unpaired".to_string();
        t.consume(&cp).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 3)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 512, 4))
            .unwrap();
        assert_eq!(t.unpaired_count(), 1);
        assert_eq!(t.unpaired_copy_count(), 1);
        assert_eq!(t.unpaired_sync_count(), 0);
        assert_eq!(t.unpaired_mapping_count(), 0);
        let rows = t.metrics("window [0,6000)", false).unwrap();
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.value, 4096);
        assert_eq!(live.coverage, "complete_for_scope");
        assert_eq!(
            global(&rows, "successful_allocations").coverage,
            "complete_for_scope"
        );
        let o2b = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(o2b.value, 1536);
        assert_eq!(o2b.coverage, "partial");
        assert_eq!(
            find(&rows, "successful_allocations", "dev1").coverage,
            "partial"
        );
    }

    #[test]
    fn split_unpaired_sync_scoped_to_sync_row() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        let mut sy = sync("op1", "m1", 1024, 3);
        sy.source_correlation = "unpaired".to_string();
        t.consume(&sy).unwrap();
        assert_eq!(t.unpaired_sync_count(), 1);
        assert_eq!(t.unpaired_copy_count(), 0);
        let rows = t.metrics("window [0,6000)", false).unwrap();
        let syncs = global(&rows, "sync_requests");
        assert!(syncs.has_value);
        assert_eq!(syncs.value, 1);
        assert_eq!(syncs.coverage, "partial");
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.coverage, "complete_for_scope");
        assert_eq!(
            global(&rows, "successful_allocations").coverage,
            "complete_for_scope"
        );
    }

    #[test]
    fn split_unpaired_release_withholds_live_only() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 512, 3))
            .unwrap();
        let mut rel = unmap("ghost", 5500, 4);
        rel.source_correlation = "unpaired".to_string();
        t.consume(&rel).unwrap();
        assert_eq!(t.unpaired_mapping_count(), 1);
        let rows = t.metrics("window [0,6000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        let allocs = global(&rows, "successful_allocations");
        assert!(allocs.has_value);
        assert_eq!(allocs.coverage, "partial");
        let o2b = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(o2b.value, 512);
        assert_eq!(o2b.coverage, "complete_for_scope");
    }

    #[test]
    fn split_producer_copy_loss_scoped() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 512, 3))
            .unwrap();
        t.note_copy_attribution_loss();
        let rows = t.metrics("window [0,6000)", false).unwrap();
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.coverage, "complete_for_scope");
        assert_eq!(
            global(&rows, "copy_original_to_bounce_bytes").coverage,
            "partial"
        );
        assert_eq!(
            find(&rows, "mapped_bytes_total", "dev1").coverage,
            "partial"
        );
    }

    #[test]
    fn split_producer_sync_loss_scoped() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&sync("op1", "m1", 1024, 3)).unwrap();
        t.note_sync_attribution_loss();
        let rows = t.metrics("window [0,6000)", false).unwrap();
        assert_eq!(global(&rows, "sync_requests").coverage, "partial");
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.coverage, "complete_for_scope");
    }

    #[test]
    fn split_gap_correlation_hits_mapping_only() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 512, 3))
            .unwrap();
        let mut ev = base("gap", 4, 4004);
        ev.gap.channel = "correlation".to_string();
        ev.gap.has_lost_count = true;
        ev.gap.lost_count = 2;
        ev.gap.reason = "test drop".to_string();
        t.consume(&ev).unwrap();
        let rows = t.metrics("window [0,6000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        let o2b = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(o2b.value, 512);
        assert_eq!(o2b.coverage, "complete_for_scope");
    }

    #[test]
    fn split_producer_detail_loss_degrades_copy_and_sync() {
        // Producer-declared detail loss is shared
        // across every family, so copy bytes and sync requests
        // degrade even though no attribution loss occurred.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 1024, 3))
            .unwrap();
        t.consume(&sync("op1", "m1", 1024, 4)).unwrap();
        t.note_detail_loss();
        let rows = t.metrics("window [0,6000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        let o2b = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(o2b.value, 1024);
        assert_eq!(o2b.coverage, "partial");
        let syncs = global(&rows, "sync_requests");
        assert_eq!(syncs.value, 1);
        assert_eq!(syncs.coverage, "partial");
    }

    #[test]
    fn split_consumed_detail_gap_degrades_copy_and_sync() {
        // A consumed detail gap carries the same
        // shared loss as a producer declaration.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 1024, 3))
            .unwrap();
        t.consume(&sync("op1", "m1", 1024, 4)).unwrap();
        t.consume(&gap(5)).unwrap();
        let rows = t.metrics("window [0,6000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        let o2b = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(o2b.value, 1024);
        assert_eq!(o2b.coverage, "partial");
        let syncs = global(&rows, "sync_requests");
        assert_eq!(syncs.value, 1);
        assert_eq!(syncs.coverage, "partial");
    }

    #[test]
    fn split_unpaired_map_withholds_occupancy() {
        // An observed unpaired mapping invalidates
        // occupancy (mapping/release evidence incomplete) while
        // copy rows keep their scoped coverage.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "dev1", 1)).unwrap();
        t.consume(&map("op1", true, "m1", 4096, 5000, 2)).unwrap();
        t.consume(&copy("op1", "m1", "original_to_bounce", 512, 3))
            .unwrap();
        let mut extra = map("op2", true, "m2", 4096, 5100, 4);
        extra.source_correlation = "unpaired".to_string();
        t.consume(&extra).unwrap();
        assert_eq!(t.unpaired_mapping_count(), 1);
        let rows = t.metrics("window [0,6000)", false).unwrap();
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        assert!(!global(&rows, "open_mappings").has_value);
        let o2b = global(&rows, "copy_original_to_bounce_bytes");
        assert_eq!(o2b.value, 512);
        assert_eq!(o2b.coverage, "complete_for_scope");
    }

    fn feed_prefix(t: &mut MappingTracker) {
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&copy("op1", "", "original_to_bounce", 4096, 2))
            .unwrap();
    }

    #[test]
    fn snapshot_replay_equivalence() {
        // Snapshotting mid-stream must not change the final result:
        // metrics() shares the finish reducers with no destructive
        // finalization.
        let mut snapshotted: MappingTracker = MappingTracker::new();
        feed_prefix(&mut snapshotted);
        let mid = snapshotted.metrics("window [0,1300000000)", false).unwrap();
        assert_eq!(global(&mid, "copy_original_to_bounce_bytes").value, 4096);
        snapshotted
            .consume(&map("op1", true, "m1", 4096, 1300000000, 3))
            .unwrap();
        let mut direct: MappingTracker = MappingTracker::new();
        feed_prefix(&mut direct);
        direct
            .consume(&map("op1", true, "m1", 4096, 1300000000, 3))
            .unwrap();
        let a = snapshotted.metrics("window [0,2300000000)", false).unwrap();
        let b = direct.metrics("window [0,2300000000)", false).unwrap();
        assert_eq!(a.len(), b.len());
        for (x, y) in a.iter().zip(b.iter()) {
            assert_eq!(x.name, y.name);
            assert_eq!(x.has_value, y.has_value);
            if x.has_value {
                assert_eq!(x.value, y.value);
            }
        }
    }

    #[test]
    fn private_pool_bytes_not_exposure() {
        // A private-pool copy stays inside its direction total as a named
        // subset; no metric frames pool placement as exposure.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        let mut priv_ev = copy("op1", "", "original_to_bounce", 4096, 2);
        priv_ev.copy.pool_private = true;
        t.consume(&priv_ev).unwrap();
        t.consume(&copy("op1", "", "original_to_bounce", 1024, 3))
            .unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 5120);
        assert_eq!(global(&rows, "copy_private_pool_bytes").value, 4096);
        for m in &rows {
            assert!(!m.name.contains("exposure"));
        }
        // 0.6.0 marked copies on machines that have no private pool.
        t.set_private_pools(PrivatePools::NotKnown);
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let row = global(&rows, "copy_private_pool_bytes");
        assert_eq!(row.value, 4096);
        assert!(row.notes.ends_with(PRIVATE_POOL_NOT_KNOWN));
        t.set_private_pools(PrivatePools::Impossible);
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let row = global(&rows, "copy_private_pool_bytes");
        assert!(!row.has_value);
        assert_eq!(row.notes, NO_PRIVATE_POOL);
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 5120);
    }

    #[test]
    fn offset_past_count() {
        // Past-allocation copies count separately while their bytes stay in
        // the direction totals; the private subset stays absent at zero.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        let mut first = copy("op1", "", "original_to_bounce", 4096, 2);
        first.copy.offset_past_allocation = true;
        t.consume(&first).unwrap();
        let mut second = copy("op1", "", "bounce_to_original", 1024, 3);
        second.copy.offset_past_allocation = true;
        t.consume(&second).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "copy_offset_past_allocation_count").value, 2);
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 4096);
        assert_eq!(global(&rows, "copy_bounce_to_original_bytes").value, 1024);
        assert!(!rows.iter().any(|m| m.name == "copy_private_pool_bytes"));
    }

    #[test]
    fn paired_copy_without_link_stays_unattributed() {
        // Paired but unattributable: no mapping link and no known
        // operation. Bytes stay in the global total with a note.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&copy("ghost-op", "", "original_to_bounce", 512, 2))
            .unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 512);
        assert!(
            t.limitations()
                .iter()
                .any(|n| n.contains("lack device attribution"))
        );
    }

    #[test]
    fn split_metrics_absent_when_zero() {
        // Plain copies emit exactly the legacy metric set: subset rows appear
        // only when nonzero.
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        t.consume(&copy("op1", "", "original_to_bounce", 4096, 2))
            .unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        assert_eq!(global(&rows, "copy_original_to_bounce_bytes").value, 4096);
        for m in &rows {
            assert!(!m.name.contains("private_pool"));
            assert!(!m.name.contains("offset_past"));
        }
    }

    fn cycle(t: &mut MappingTracker, op: &str, mapping: &str, dur: u64, base_seq: u64) {
        t.consume(&attempt(op, "d1", base_seq)).unwrap();
        t.consume(&map(op, true, mapping, 8, 1000000, base_seq + 1))
            .unwrap();
        t.consume(&unmap(mapping, 1000000 + dur, base_seq + 2))
            .unwrap();
    }

    #[test]
    fn histogram_vector() {
        // Contract vector: [1,2,3,4] -> count 4, floor mean 2,
        // estimated p50 3, estimated p99 7.
        let mut t: MappingTracker = MappingTracker::new();
        cycle(&mut t, "op1", "m1", 1, 1);
        cycle(&mut t, "op2", "m2", 2, 10);
        cycle(&mut t, "op3", "m3", 3, 20);
        cycle(&mut t, "op4", "m4", 4, 30);
        let rows = t.metrics("window [0,2000000)", false).unwrap();
        let count = global(&rows, "completed_lifetime_count");
        assert_eq!(count.value, 4);
        assert!(count.has_sample_count);
        assert_eq!(count.sample_count, 4);
        let mean = global(&rows, "lifetime_mean_ns");
        assert_eq!(mean.value, 2);
        assert_eq!(mean.aggregation, "mean");
        assert_eq!(mean.sample_count, 4);
        // Rank ceil(50*4/100)=2 lands on value 2 in [2,3]: edge 3.
        let p50 = global(&rows, "lifetime_p50_ns");
        assert_eq!(p50.value, 3);
        assert_eq!(p50.measurement, "estimated");
        // Rank ceil(99*4/100)=4 lands on value 4 in [4,7]: edge 7.
        let p99 = global(&rows, "lifetime_p99_ns");
        assert_eq!(p99.value, 7);
        assert_eq!(p99.measurement, "estimated");
        assert_eq!(global(&rows, "lifetime_min_ns").value, 1);
        assert_eq!(global(&rows, "lifetime_max_ns").value, 4);
    }

    #[test]
    fn open_excluded_from_samples() {
        let mut t: MappingTracker = MappingTracker::new();
        cycle(&mut t, "op1", "m1", 10, 1);
        t.consume(&attempt("op2", "d1", 10)).unwrap();
        t.consume(&map("op2", true, "m2", 8, 1000000, 11)).unwrap();
        let rows = t.metrics("window [0,2000000)", false).unwrap();
        assert_eq!(global(&rows, "completed_lifetime_count").value, 1);
        assert_eq!(global(&rows, "lifetime_mean_ns").value, 10);
        assert_eq!(global(&rows, "open_mappings").value, 1);
    }

    #[test]
    fn uncertain_excluded_from_samples() {
        let mut t: MappingTracker = MappingTracker::new();
        cycle(&mut t, "op1", "m1", 10, 1);
        t.consume(&attempt("op2", "d1", 10)).unwrap();
        t.consume(&map("op2", true, "m2", 8, 9000000, 11)).unwrap();
        t.consume(&unmap("m2", 100, 12)).unwrap();
        let rows = t.metrics("window [0,10000000)", false).unwrap();
        assert_eq!(global(&rows, "completed_lifetime_count").value, 1);
        assert_eq!(global(&rows, "lifetime_mean_ns").value, 10);
        assert_eq!(global(&rows, "lifetime_mean_ns").coverage, "partial");
    }

    #[test]
    fn empty_lifetimes_unavailable() {
        let mut t: MappingTracker = MappingTracker::new();
        t.consume(&attempt("op1", "d1", 1)).unwrap();
        let rows = t.metrics("window [0,1000)", false).unwrap();
        let count = global(&rows, "completed_lifetime_count");
        assert!(!count.has_value);
        assert_eq!(count.measurement, "unavailable");
        let mean = global(&rows, "lifetime_mean_ns");
        assert!(!mean.has_value);
        assert_eq!(mean.measurement, "unavailable");
        assert!(!mean.notes.is_empty());
    }

    fn map_metrics(dir: &str) -> Vec<Metric> {
        use crate::capture::reader::{default_limits, read_capture};
        let path = format!("{}/{dir}", env!("CARGO_MANIFEST_DIR"));
        let mut r = read_capture(&path, false, default_limits()).expect("read capture");
        let mut t: MappingTracker = MappingTracker::new();
        while r.has_more().expect("has_more") {
            t.consume(&r.next_event().expect("next")).unwrap();
        }
        t.metrics("window [0,2500000000)", false).unwrap()
    }

    #[test]
    fn open_mapping_censored_not_leaked() {
        let rows = map_metrics("tests/fixtures/lifecycle/open-at-end");
        let live = global(&rows, "live_observed_allocation_bytes");
        assert!(live.has_value);
        assert_eq!(live.value, 4096);
        assert!(!global(&rows, "completed_lifetime_count").has_value);
    }

    #[test]
    fn gap_with_open_mapping_withholds_live() {
        let rows = map_metrics("tests/fixtures/lifecycle/quality-gap-open");
        assert!(!global(&rows, "live_observed_allocation_bytes").has_value);
        assert!(!global(&rows, "completed_lifetime_count").has_value);
    }
}
