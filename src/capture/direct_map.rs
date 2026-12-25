// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct-map traversal census producer.
//!
//! The second census source (`census.direct-map`, on reserved wire ids): a bounded
//! guest-view walk of the direct-map page tables counting slot
//! observations per class, plus the attach-time interval baseline and
//! close-time re-measurement reconciliation. The pool sweep keeps its
//! historical `census.sharing`/`pre_attach` wire; the true late-attach
//! baseline lives here.
//!
//! Layers: [`plan_traversal`] turns a slot range into a chunked sweep
//! plan (pure); [`TraversalBackend`] executes one plan (the native Aya
//! backend loads the relocation-free traversal object transiently per
//! capture point and drives it chunk-per-call over test-run; fixtures
//! script outcomes); [`capture_traversal`] resolves inputs through an
//! [`EvidenceReader`], runs the backend, and assembles the stored
//! record with session evidence; [`reconcile_traversals`] derives
//! exact per-class deltas across the two closed windows (or honest
//! nulls, never netted partials).
//!
//! Counts are direct-map slot observations, never unique-frame claims;
//! enc-marking counts mapped leaves only. Symbol addresses resolve
//! transiently for the probe config and never persist. Unknown sources
//! omit, never zero.

use super::collector::ClockSource;
use super::exposure_census::{CensusDelta, Quality, is_blank};
use super::kcore::{CoreWalk, KcoreProbe};
use super::opened::{LIST_NOT_READ, Look, NO_LIST, Records, pages_of};
use super::page_kinds::{
    KINDS_DIFFER, KINDS_NOT_RECORDED, KINDS_NOT_TWICE, LiveMarks, NO_KINDS, PageKinds, PageSource,
    SharedRuns, page_kinds,
};
use super::shared_places::{
    Against, MORE_THAN_ONE_POOL, NO_POOL_RANGE, POOL_DIFFERS, POOL_RANGE_NOT_FOUND, PlaceSymbols,
    PoolAddresses, PoolPages, SharedPlaces, dma_pool_slots, fixed_places,
};
use crate::bpf::KernelNo;
use crate::model::exposure::{BaselineSample, ChannelQuality, CoverageSource, UNITS};
use crate::model::session::SessionExposure;
use crate::platform::clock::MonoClock;
use crate::platform::reader::{
    E_ABSENT, E_DENIED, EvidenceError, EvidenceReader, IOMEM_STREAM_CAP, LineSink, file_state,
    read_first_cpu, stream_evidence_lines,
};
use crate::platform::reader::{EVIDENCE_ABSENT, EVIDENCE_DENIED, EVIDENCE_OK};
use crate::platform::runtime::object;
use memveil_ebpf_common::DmRun;

/// Catalog source this producer observes (a reserved wire id).
pub const TRAVERSAL_SOURCE_ID: &str = "census.direct-map";
/// Traversal count unit (the admitted census count unit).
pub const TRAVERSAL_UNIT: &str = "count";
/// Traversal classes in canonical order.
pub const TRAVERSAL_CLASSES: [&str; 5] = [
    "direct-4k-slots",
    "direct-2m-leaves",
    "direct-1g-leaves",
    "direct-unmapped-slots",
    "direct-enc-marked-slots",
];
/// Class in place of the last one on Intel TDX, where the mark says shared.
pub const TRAVERSAL_SHARED_CLASS: &str = "direct-shared-marked-slots";
/// Sample class: the kernel's own count of shared pages, on Intel TDX, when
/// it did not change during the sweep.
pub const KERNEL_COUNT_CLASS: &str = "kernel-shared-slots";
/// Slot cap per sweep (16 TiB span).
pub const TRAVERSAL_MAX_SLOTS: u64 = 1 << 32;
/// Time one capture point may spend sweeping, retries included.
pub const TRAVERSAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);
/// The same for an opening sweep while events already wait in their buffers.
pub const TRAVERSAL_COMBINED_BUDGET: std::time::Duration = std::time::Duration::from_secs(2);
/// Repeats of a sweep that failed its coverage check or faulted.
pub const TRAVERSAL_MAX_RETRIES: u32 = 2;
/// Gap records kept per sweep; further gaps fold into one.
pub const TRAVERSAL_MAX_GAPS: usize = 64;
/// Sample handle of the attach baseline.
pub const TRAVERSAL_BASELINE_HANDLE: &str = "direct-map-baseline";
/// Sample handle of the close re-measurement.
pub const TRAVERSAL_CLOSE_HANDLE: &str = "direct-map-close";

/// One observed class total set from a traversal.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ClassCounts {
    /// 4K-mapped slots, and the slots of a leaf that an end of
    /// the span cuts.
    pub slots_4k: u64,
    /// Whole 2M leaves (each covers 512 slots).
    pub leaves_2m: u64,
    /// Whole 1G leaves (each covers 262144 slots).
    pub leaves_1g: u64,
    /// Unmapped slots (holes, MMIO gaps, never-mapped).
    pub unmapped: u64,
    /// Base-page slots with the mark: private on AMD, shared
    /// on Intel ([`TraversalOutcome::mark_shared`]). A
    /// subset of mapped slots, never additive; huge leaves
    /// contribute their whole span, so a split moves this
    /// count by nothing.
    pub marked: u64,
}

/// One unobserved slot range with its specific reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalGap {
    /// First gapped slot, inclusive.
    pub start_slot: u64,
    /// Gap end slot, exclusive.
    pub end_slot: u64,
    /// Specific reason (`chunk-read-failed`, `over-budget`,
    /// `coverage-mismatch`, `memory-changed`, `sharing-changed`,
    /// `too-many-gaps`, `stopped`);
    /// rows coarsen it into the frozen source reasons.
    pub reason: String,
}

/// One traversal outcome: exact counts over visited slots plus
/// explicit gaps. `range_slots` is the planned span within the
/// slot cap; `visited_slots` the classified slots; their
/// difference is exactly the gapped ranges inside the planned
/// span. Any remainder beyond the cap gaps explicitly. `start_ns`/`end_ns`
/// bound the observation window.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TraversalOutcome {
    /// Class totals, exact over visited slots.
    pub counts: ClassCounts,
    /// Slots classified.
    pub visited_slots: u64,
    /// Planned span slots, within the slot cap.
    pub range_slots: u64,
    /// Unobserved ranges, in sweep order.
    pub gaps: Vec<TraversalGap>,
    /// Sweep wall time in milliseconds.
    pub wall_ms: u64,
    /// True when every planned slot classified (no gaps).
    pub complete: bool,
    /// Observation window start in nanoseconds.
    pub start_ns: u64,
    /// Observation window end in nanoseconds.
    pub end_ns: u64,
    /// Known places of the shared pages, from the same sweep.
    pub places: SharedPlaces,
    /// The mark says shared: Intel TDX, and Hyper-V with a mark.
    pub mark_shared: bool,
    /// The kernel's own count of shared pages, when it has one.
    pub kernel_count: Option<u64>,
}

impl TraversalOutcome {
    /// Mapped pages, or `None` when the counts are too large to add.
    pub fn mapped_pages(&self) -> Option<u64> {
        use memveil_ebpf_common::{MV_DM_PUD_SPAN_SLOTS, MV_DM_SLOTS_PER_TABLE};
        let two_m = self.counts.leaves_2m.checked_mul(MV_DM_SLOTS_PER_TABLE)?;
        let one_g = self.counts.leaves_1g.checked_mul(MV_DM_PUD_SPAN_SLOTS)?;
        self.counts.slots_4k.checked_add(two_m)?.checked_add(one_g)
    }

    /// Mapped pages that the host can read, by the mark and the kernel's count.
    pub fn shared_pages(&self) -> Option<u64> {
        if !self.has_mark() && self.kernel_count.is_some() {
            // No mark: only the kernel's own list says it.
            return self.kernel_count;
        }
        let by_mark = self.shared_by_mark()?;
        // Two answers are none.
        let agrees = self.kernel_count.is_none_or(|count| count == by_mark);
        agrees.then_some(by_mark)
    }

    /// The page tables of this guest say which pages are shared.
    fn has_mark(&self) -> bool {
        self.mark_shared || self.counts.marked > 0
    }

    fn shared_by_mark(&self) -> Option<u64> {
        if self.mark_shared {
            return Some(self.counts.marked);
        }
        self.mapped_pages()?.checked_sub(self.counts.marked)
    }

    /// Something says which pages are shared: the mark, where there is one (no
    /// mark at all on AMD is no encryption), or the kernel's own count.
    pub(crate) fn knows_shared(&self) -> bool {
        self.has_mark() || self.kernel_count.is_some()
    }

    /// A refused traversal over an attempt window: no counts and
    /// no visited slots, with one vacuous-span gap carrying the
    /// coarse reason (nothing was attempted, so no range reads
    /// as gapped). Unknown, never zeroes.
    pub fn refused(reason: &str, start_ns: u64, end_ns: u64) -> Self {
        Self {
            counts: ClassCounts::default(),
            visited_slots: 0,
            range_slots: 0,
            gaps: vec![TraversalGap {
                start_slot: 0,
                end_slot: 0,
                reason: reason.to_string(),
            }],
            wall_ms: 0,
            complete: false,
            start_ns,
            end_ns,
            places: SharedPlaces::default(),
            mark_shared: false,
            kernel_count: None,
        }
    }
}

/// Kernel addresses that a walk reads from; 0 where there is none.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct WalkAddresses {
    /// Page-table root: `init_top_pgt` table address, used
    /// directly by the probe.
    pub root: u64,
    /// `page_offset_base` variable: the direct-map base.
    pub base: u64,
    /// The variable with the mark: `sme_me_mask`, or `cc_mask` on Intel TDX.
    pub mask: u64,
    /// The mark says shared: Intel TDX.
    pub mark_shared: bool,
    /// `nr_shared` variable: the kernel's own count, on Intel TDX.
    pub count: u64,
    /// `phys_base` variable, only for a walk of the kernel image's mapping.
    pub image: u64,
    /// The first three come from `/proc/kcore`, and only it can be read.
    pub kcore: bool,
}

/// Shows no address.
impl std::fmt::Debug for WalkAddresses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalkAddresses")
            .field("mark_shared", &self.mark_shared)
            .field("kcore", &self.kcore)
            .finish_non_exhaustive()
    }
}

/// One planned sweep: the exact range, the visited cap flag,
/// the time left, and the resolved table values the probe
/// walks on. [`plan_traversal`] fills the range fields;
/// capture fills the table values after input resolution.
#[derive(Clone, PartialEq, Eq)]
pub struct SweepPlan {
    /// First slot to sweep, inclusive.
    pub start_slot: u64,
    /// Sweep end slot, exclusive.
    pub end_slot: u64,
    /// True when the range exceeds the visited cap: the sweep
    /// covers the first [`TRAVERSAL_MAX_SLOTS`] slots and the
    /// remainder gaps explicitly.
    pub capped: bool,
    /// Time the sweep may take; the rest gaps `over-budget`.
    pub budget: std::time::Duration,
    /// Page-table levels, 4 or 5.
    pub levels: u16,
    /// Where the walk starts.
    pub at: WalkAddresses,
    /// Where the kernel keeps the range of its bounce pool, when known.
    pub pool: Option<PoolAddresses>,
    /// List the shared pages outside that pool.
    pub list: bool,
}

/// Shows no address and no page number.
impl std::fmt::Debug for SweepPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SweepPlan")
            .field("capped", &self.capped)
            .field("budget", &self.budget)
            .field("levels", &self.levels)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// Swept end slot of one plan: the planned end, capped to the
/// visited budget (any remainder gaps `over-budget`).
fn swept_end(plan: &SweepPlan) -> u64 {
    plan.end_slot
        .min(plan.start_slot.saturating_add(TRAVERSAL_MAX_SLOTS))
}

/// Plan one sweep over exactly `[start, end)`, capped at
/// [`TRAVERSAL_MAX_SLOTS`]. Refuses empty ranges and slots
/// without a 64-bit address instead of sweeping them.
pub fn plan_traversal(start: u64, end: u64) -> Result<SweepPlan, String> {
    if end <= start {
        return Err("invalid-range".to_string());
    }
    if end > u64::MAX / 4096 {
        return Err("range-overflow".to_string());
    }
    Ok(SweepPlan {
        start_slot: start,
        end_slot: end,
        capped: end - start > TRAVERSAL_MAX_SLOTS,
        budget: TRAVERSAL_BUDGET,
        levels: memveil_ebpf_common::MV_DM_LEVELS,
        at: WalkAddresses::default(),
        pool: None,
        list: false,
    })
}

/// One step through the kernel's list of bounce pools. No `Debug`: it holds an
/// address and page numbers.
pub enum PoolStep {
    /// The next pool: where the kernel describes it, and its pages.
    Pool(PoolAddresses, DmRun),
    /// There is no other one.
    End,
    /// The list or the pool could not be read.
    Unknown,
}

/// Execute one sweep plan to an outcome. Total: every failure
/// mode (missing object, refused load, faulted chunks) reads as
/// a refused or gapped outcome with reasons, never an error.
pub trait TraversalBackend {
    /// Sweep one plan; once `stopped` is true the rest is a `stopped` gap.
    fn sweep(&mut self, plan: &SweepPlan, stopped: &mut dyn FnMut() -> bool) -> TraversalOutcome;
    /// Drain backend evidence specifics queued by the last
    /// sweep (errno classes, verifier tails, chunk sizes).
    /// Fixtures queue nothing.
    fn drain_evidence(&mut self) -> Vec<String> {
        Vec::new()
    }
    /// The shared pages outside the bounce pool, once, after a sweep that
    /// listed them.
    fn shared_runs(&mut self) -> Option<SharedRuns> {
        None
    }
    /// The pool after this one in the kernel's list, within the plan's range.
    fn next_pool(&mut self, _plan: &SweepPlan, _at: PoolAddresses) -> PoolStep {
        PoolStep::Unknown
    }
    /// The word at this address of the kernel's memory.
    fn word(&mut self, _at: u64) -> Option<u64> {
        None
    }
    /// What the kernel says of the pages from `first` on, in the bits of
    /// `/proc/kpageflags`; false when that cannot be read.
    fn page_marks(&mut self, _first: u64, _out: &mut [u64]) -> bool {
        false
    }
    /// Where the walk starts when the symbol list does not say it, for these
    /// RAM ranges.
    fn core_addresses(&mut self, _ram: &[(u64, u64)]) -> Option<WalkAddresses> {
        None
    }
}

/// Grade one finished walk: classified slots plus gapped slots must
/// cover the swept span exactly, and the probe cursor must have
/// reached the span end. The probe moves by exactly what it counts,
/// so a mismatch means the counters cannot be trusted.
pub fn grade_walk_coverage(
    span_start: u64,
    span_end: u64,
    walked_slots: u64,
    gaps: &[TraversalGap],
    final_cursor: u64,
) -> Result<(), &'static str> {
    let mut covered: u128 = walked_slots as u128;
    for gap in gaps {
        covered += gap.end_slot.saturating_sub(gap.start_slot) as u128;
    }
    if covered != span_end.saturating_sub(span_start) as u128 {
        return Err("coverage-mismatch");
    }
    if final_cursor != span_end {
        return Err("coverage-mismatch");
    }
    Ok(())
}

/// One traversal counter store that can roll a faulted chunk back:
/// restoring the pre-chunk snapshot must succeed before the sweep
/// retains any partial totals.
pub trait CounterRestore {
    /// Restore every counter to its snapshot value; false when any
    /// index refuses (the totals are then polluted and unusable).
    fn restore(&mut self, snapshot: &[u64; memveil_ebpf_common::MV_DM_CNT_LEN]) -> bool;
}

/// Roll a faulted chunk back: restore the pre-chunk snapshot, and
/// refuse when the restore itself fails (the partial totals are
/// then polluted, so the sweep must refuse instead of retaining
/// them). The sweep refusal carries this reason.
pub fn rollback_traversal_counters<S: CounterRestore>(
    store: &mut S,
    snapshot: &[u64; memveil_ebpf_common::MV_DM_CNT_LEN],
) -> Result<(), &'static str> {
    if store.restore(snapshot) {
        Ok(())
    } else {
        Err("counter-restore-refused")
    }
}

/// Coarsen a specific gap/refusal reason into the frozen source
/// reasons (no catalog vocabulary change): denials and absent
/// sources keep their names; everything held out quarantines.
/// Unknown garbage quarantines, never trusted.
fn coarsen(reason: &str) -> &'static str {
    match reason {
        "access-denied" => "access-denied",
        "no-safe-source" => "no-safe-source",
        "channel-not-recorded" => "channel-not-recorded",
        "none" => "none",
        _ => "quarantined",
    }
}

fn traversal_channel(status: &str, loss: Option<u64>) -> ChannelQuality {
    ChannelQuality {
        status: status.to_string(),
        loss,
    }
}

/// Build the coverage row for one traversal outcome. Status
/// answers class coverage (`available` only when every planned
/// slot classified); quality answers the observation: complete
/// over a gapless sweep with unobservable loss, partial over
/// gaps, and the terminal mirrors the traversal's own closed
/// window (traversal windows close independently of the capture
/// window, unlike the pool sweep's).
pub fn build_traversal_coverage(
    outcome: &TraversalOutcome,
    platform_cell: &str,
    evidence_id: &str,
) -> CoverageSource {
    // Coverage rows carry no evidence handle: readers compose
    // `session_id:sample_id`; the handle
    // rides the sample below.
    let _ = evidence_id;
    let complete = outcome.complete && outcome.gaps.is_empty();
    let (status, reason) = if complete {
        ("available", "none")
    } else if outcome.visited_slots == 0 {
        let first = outcome
            .gaps
            .first()
            .map_or("quarantined", |gap| gap.reason.as_str());
        ("unavailable", coarsen(first))
    } else {
        let first = outcome
            .gaps
            .first()
            .map_or("quarantined", |gap| gap.reason.as_str());
        ("partial", coarsen(first))
    };
    let graded = if complete {
        "complete_for_scope"
    } else {
        "partial"
    };
    CoverageSource {
        source_id: TRAVERSAL_SOURCE_ID.to_string(),
        platform_cell: platform_cell.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        window_start_ns: outcome.start_ns,
        window_end_ns: outcome.end_ns,
        quality: [
            traversal_channel(graded, None),
            traversal_channel(graded, None),
            traversal_channel("complete_for_scope", None),
            traversal_channel("complete_for_scope", None),
            traversal_channel(graded, None),
        ],
    }
}

/// Build the sample for one traversal outcome: the five classes
/// exact over the planned span, the known places of shared pages
/// when the sweep is complete and saw the encryption mark (without
/// one, "shared" has no meaning), and the bound bit exactly when a
/// limit gapped the remainder. With a
/// gap inside the span there are no counts and nothing returned:
/// what is missing would tell at which page the sweep failed.
/// The passed handle becomes the session-unique sample id.
pub fn build_traversal_sample(outcome: &TraversalOutcome, sample_id: &str) -> BaselineSample {
    let whole = outcome.visited_slots == outcome.range_slots && outcome.range_slots > 0;
    let mut counts = if !whole && !outcome.complete {
        Vec::new()
    } else {
        vec![
            ("direct-4k-slots".to_string(), outcome.counts.slots_4k),
            ("direct-2m-leaves".to_string(), outcome.counts.leaves_2m),
            ("direct-1g-leaves".to_string(), outcome.counts.leaves_1g),
            ("direct-unmapped-slots".to_string(), outcome.counts.unmapped),
            (
                if outcome.mark_shared {
                    TRAVERSAL_SHARED_CLASS
                } else {
                    TRAVERSAL_CLASSES[4]
                }
                .to_string(),
                outcome.counts.marked,
            ),
        ]
    };
    let returned = if counts.is_empty() {
        0
    } else {
        outcome.visited_slots
    };
    if outcome.complete && outcome.gaps.is_empty() && outcome.knows_shared() {
        counts.extend(outcome.places.classes());
        counts.extend(
            outcome
                .kernel_count
                .map(|pages| (KERNEL_COUNT_CLASS.to_string(), pages)),
        );
    }
    let bounded = outcome.gaps.iter().any(|gap| gap.reason == "over-budget");
    let graded = if outcome.complete && outcome.gaps.is_empty() {
        "complete_for_scope"
    } else {
        "partial"
    };
    BaselineSample {
        sample_id: sample_id.to_string(),
        source_id: TRAVERSAL_SOURCE_ID.to_string(),
        start_ns: outcome.start_ns,
        end_ns: outcome.end_ns,
        counts,
        units: TRAVERSAL_UNIT.to_string(),
        visited: outcome.range_slots,
        returned,
        bounded,
        quality: [
            traversal_channel(graded, None),
            traversal_channel(graded, None),
            traversal_channel("complete_for_scope", None),
            traversal_channel("complete_for_scope", None),
            traversal_channel(graded, None),
        ],
    }
}

/// First gap reason of one outcome, or the generic unknown-value
/// reason when ungapped (an incomplete side always gaps, so the
/// fallback is defensive only).
fn first_gap_reason(outcome: &TraversalOutcome) -> &str {
    outcome
        .gaps
        .first()
        .map_or("value-unknown", |gap| gap.reason.as_str())
}

/// Reconcile an attach baseline with a close re-measurement into
/// exact per-class deltas. Both sides complete yields signed exact
/// deltas (overflow-checked); any incomplete side yields null
/// deltas with the specific gap reason, never netted partials.
/// Uncertainty stays `None` with reason `interval-sweep`: a
/// live-table walk cannot bound concurrent conversions without an
/// op counter, and a zero bound would over-claim (windows differ by
/// construction, so [`compare_snapshots`](super::exposure_census::compare_snapshots)
/// with its pinned window-mismatch refusal is untouched).
pub fn reconcile_traversals(
    baseline: &TraversalOutcome,
    close: &TraversalOutcome,
    left_evidence: &str,
    right_evidence: &str,
) -> Vec<CensusDelta> {
    let mark_class = if baseline.mark_shared && close.mark_shared {
        TRAVERSAL_SHARED_CLASS
    } else {
        TRAVERSAL_CLASSES[4]
    };
    let pairs = [
        (
            "direct-4k-slots",
            baseline.counts.slots_4k,
            close.counts.slots_4k,
        ),
        (
            "direct-2m-leaves",
            baseline.counts.leaves_2m,
            close.counts.leaves_2m,
        ),
        (
            "direct-1g-leaves",
            baseline.counts.leaves_1g,
            close.counts.leaves_1g,
        ),
        (
            "direct-unmapped-slots",
            baseline.counts.unmapped,
            close.counts.unmapped,
        ),
        (mark_class, baseline.counts.marked, close.counts.marked),
    ];
    let gap_reason = first_gap_reason;
    pairs
        .into_iter()
        .map(|(class_id, before, after)| {
            let (delta, delta_reason) = if baseline.complete
                && baseline.gaps.is_empty()
                && close.complete
                && close.gaps.is_empty()
            {
                let wide = (after as i128) - (before as i128);
                match i64::try_from(wide).ok() {
                    Some(exact) => (Some(exact), None),
                    None => (None, Some("delta-overflow".to_string())),
                }
            } else if !baseline.complete || !baseline.gaps.is_empty() {
                (None, Some(gap_reason(baseline).to_string()))
            } else {
                (None, Some(gap_reason(close).to_string()))
            };
            // Unknown quality throughout: delta values are exact
            // but the race bound is unstated (see above).
            let quality = Quality::unknown();
            CensusDelta {
                class_id: class_id.to_string(),
                compatibility: "compatible".to_string(),
                reason: "compatible".to_string(),
                left_evidence: left_evidence.to_string(),
                right_evidence: right_evidence.to_string(),
                delta,
                delta_reason,
                uncertainty: None,
                uncertainty_reason: Some("interval-sweep".to_string()),
                unit: TRAVERSAL_UNIT.to_string(),
                quality,
            }
        })
        .collect()
}

/// Match one traversal sample to its coverage row by window:
/// coverages carry no sample handle, so the closed window
/// bounds join the two (windows are the frozen join keys).
pub(crate) fn coverage_for<'a>(
    exposure: &'a SessionExposure,
    sample: &BaselineSample,
) -> Option<&'a CoverageSource> {
    exposure.sources.iter().find(|coverage| {
        coverage.source_id == TRAVERSAL_SOURCE_ID
            && coverage.window_start_ns == sample.start_ns
            && coverage.window_end_ns == sample.end_ns
    })
}

/// Rebuild one side's traversal outcome from its recorded sample
/// plus coverage: counts from the sample classes, completeness
/// from the coverage status, the specific unknown reason from
/// the coverage reason (a missing row or a missing class reads
/// incomplete with its own reason, never a zero).
fn outcome_from_sample(
    sample: &BaselineSample,
    coverage: Option<&CoverageSource>,
) -> TraversalOutcome {
    let mut counts = ClassCounts::default();
    let mut present = true;
    let class_of = |class: &str| {
        let mut all = sample.counts.iter();
        all.find(|(name, _)| name == class).map(|(_, value)| *value)
    };
    let shared = class_of(TRAVERSAL_SHARED_CLASS);
    for class in TRAVERSAL_CLASSES {
        let value = class_of(class).or(shared.filter(|_| class == TRAVERSAL_CLASSES[4]));
        match (class, value) {
            ("direct-4k-slots", Some(value)) => counts.slots_4k = value,
            ("direct-2m-leaves", Some(value)) => counts.leaves_2m = value,
            ("direct-1g-leaves", Some(value)) => counts.leaves_1g = value,
            ("direct-unmapped-slots", Some(value)) => counts.unmapped = value,
            ("direct-enc-marked-slots", Some(value)) => counts.marked = value,
            _ => present = false,
        }
    }
    let reason = |name: &str| TraversalGap {
        start_slot: 0,
        end_slot: 0,
        reason: name.to_string(),
    };
    let (complete, gaps) = match coverage {
        Some(found) if found.status == "available" && present => (true, Vec::new()),
        Some(found) if found.status == "available" => (false, vec![reason("class-missing")]),
        Some(found) => (false, vec![reason(found.reason.as_str())]),
        None => (false, vec![reason("value-unknown")]),
    };
    TraversalOutcome {
        counts,
        visited_slots: sample.returned,
        range_slots: sample.visited,
        gaps,
        wall_ms: 0,
        complete,
        start_ns: sample.start_ns,
        end_ns: sample.end_ns,
        places: SharedPlaces::default(),
        mark_shared: shared.is_some(),
        kernel_count: class_of(KERNEL_COUNT_CLASS),
    }
}

/// First pair-level incompatibility between two recorded sides,
/// in compare order: units, scope, platform cell, then
/// the swept span (sides that scanned different spans never
/// net, whatever their classes hold).
fn pair_refusal(
    baseline: &BaselineSample,
    close: &BaselineSample,
    baseline_coverage: Option<&CoverageSource>,
    close_coverage: Option<&CoverageSource>,
) -> Option<&'static str> {
    if !UNITS.contains(&baseline.units.as_str()) || !UNITS.contains(&close.units.as_str()) {
        return Some("unit-unknown");
    }
    if baseline.units != close.units {
        return Some("unit-mismatch");
    }
    if let (Some(left), Some(right)) = (baseline_coverage, close_coverage) {
        if is_blank(&left.platform_cell) || is_blank(&right.platform_cell) {
            return Some("device-binding-unknown");
        }
        if left.platform_cell != right.platform_cell {
            return Some("device-binding-mismatch");
        }
    }
    if baseline.visited != close.visited {
        return Some("coverage-mismatch");
    }
    None
}

/// One refused reconcile row: the comparison never ran, so no
/// delta and no uncertainty, mirroring the snapshot compare.
fn refused_reconcile_row(
    class_id: &str,
    reason: &str,
    left_evidence: &str,
    right_evidence: &str,
    unit: &str,
) -> CensusDelta {
    CensusDelta {
        class_id: class_id.to_string(),
        compatibility: "incompatible".to_string(),
        reason: reason.to_string(),
        left_evidence: left_evidence.to_string(),
        right_evidence: right_evidence.to_string(),
        delta: None,
        delta_reason: None,
        uncertainty: None,
        uncertainty_reason: None,
        unit: unit.to_string(),
        quality: Quality::refused(),
    }
}

/// Reconcile the recorded baseline/close pair through the report
/// path: the production entry point the renderers call (the
/// collector only persists the two samples). Both samples bind
/// to one comparable scan scope first (units, scope,
/// cell, swept span); incomparable sides refuse every class
/// with the first failing check, and incomplete sides yield
/// nulls with their coverage reason through the shared kernel.
/// Returns `None` when the pair is absent (older sessions and
/// open checkpoints render exactly as before). Evidence composes
/// as `session_id:sample_id`.
pub fn reconcile_report_samples(
    session_id: &str,
    exposure: &SessionExposure,
) -> Option<Vec<CensusDelta>> {
    let baseline = exposure.samples.iter().find(|sample| {
        sample.source_id == TRAVERSAL_SOURCE_ID && sample.sample_id == TRAVERSAL_BASELINE_HANDLE
    })?;
    let close = exposure.samples.iter().find(|sample| {
        sample.source_id == TRAVERSAL_SOURCE_ID && sample.sample_id == TRAVERSAL_CLOSE_HANDLE
    })?;
    let left_evidence = format!("{session_id}:{}", baseline.sample_id);
    let right_evidence = format!("{session_id}:{}", close.sample_id);
    let baseline_coverage = coverage_for(exposure, baseline);
    let close_coverage = coverage_for(exposure, close);
    if let Some(reason) = pair_refusal(baseline, close, baseline_coverage, close_coverage) {
        let unit = if reason == "unit-unknown" {
            "unknown"
        } else {
            baseline.units.as_str()
        };
        return Some(
            TRAVERSAL_CLASSES
                .into_iter()
                .map(|class| {
                    refused_reconcile_row(class, reason, &left_evidence, &right_evidence, unit)
                })
                .collect(),
        );
    }
    let left = outcome_from_sample(baseline, baseline_coverage);
    let right = outcome_from_sample(close, close_coverage);
    Some(reconcile_traversals(
        &left,
        &right,
        &left_evidence,
        &right_evidence,
    ))
}

/// `/proc/iomem` evidence path.
pub const P_IOMEM: &str = "/proc/iomem";
/// cpuinfo evidence path.
pub const P_CPUINFO: &str = "/proc/cpuinfo";
/// kallsyms evidence path.
pub const P_KALLSYMS: &str = "/proc/kallsyms";

/// kallsyms read cap in bytes.
const KALLSYMS_CAP: usize = 268_435_456;

/// Resolved traversal inputs: the addresses that the walk starts
/// from plus the RAM slot span. Addresses are transient probe config,
/// never persisted.
#[derive(Clone, PartialEq, Eq)]
pub struct TraversalInputs {
    /// Where the walk of the direct map starts.
    pub at: WalkAddresses,
    /// `phys_base` variable address, 0 when it is not known.
    image_base: u64,
    /// First RAM slot, inclusive.
    pub ram_min_slot: u64,
    /// RAM span end slot, exclusive.
    pub ram_max_slot: u64,
    /// Every RAM range as first and end slot; only ever compared.
    pub ram: Vec<(u64, u64)>,
    /// Page-table levels, 4 or 5.
    pub levels: u16,
    /// The cpuinfo flags name a hypervisor.
    pub virtual_machine: bool,
    /// Symbols of the known places of shared memory; may be missing.
    places: PlaceSymbols,
}

/// Shows no address and no page number.
impl std::fmt::Debug for TraversalInputs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TraversalInputs")
            .field("at", &self.at)
            .field("levels", &self.levels)
            .field("virtual_machine", &self.virtual_machine)
            .finish_non_exhaustive()
    }
}

/// One input-resolution refusal: the coarse row reason plus the
/// session-evidence specifics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalRefusal {
    /// Coarse frozen reason.
    pub reason: &'static str,
    /// Specifics for the evidence line.
    pub detail: String,
}

/// RAM ranges gathered line by line from `/proc/iomem`, so that memory does
/// not grow with the device ranges. Lines that do not parse as
/// `hex-hex : label` skip unless they name `System RAM` (an unreadable RAM
/// line breaks the bound, so the whole input quarantines). A RAM line of all
/// zeros is masked by the kernel (no CAP_SYS_ADMIN), not one page: `hidden`.
#[derive(Default)]
struct RamRanges {
    ranges: Vec<(u64, u64)>,
    refused: Option<&'static str>,
}

impl RamRanges {
    fn see(&mut self, line: &str) -> Result<(), &'static str> {
        let Some((bounds, label)) = line.split_once(':') else {
            return Ok(());
        };
        let ram = label.to_ascii_lowercase().contains("system ram");
        let unreadable = if ram { Err("unparseable") } else { Ok(()) };
        let Some((start_text, end_text)) = bounds.split_once('-') else {
            return unreadable;
        };
        let hex = |text: &str| u64::from_str_radix(text.trim(), 16);
        let (Ok(start), Ok(end)) = (hex(start_text), hex(end_text)) else {
            return unreadable;
        };
        if !ram {
            return Ok(());
        }
        if end < start {
            return Err("unparseable");
        }
        if start == 0 && end == 0 {
            return Err("hidden");
        }
        self.ranges
            .push((start / 4096, end.saturating_add(1).div_ceil(4096)));
        Ok(())
    }

    /// Every range; [`span_of`] gives the span. Without any RAM range the
    /// span is unknown.
    fn finish(self) -> Result<Vec<(u64, u64)>, &'static str> {
        if let Some(why) = self.refused {
            return Err(why);
        }
        let (low, high) = span_of(&self.ranges);
        if high > low {
            Ok(self.ranges)
        } else {
            Err("unparseable")
        }
    }
}

impl LineSink for RamRanges {
    fn feed(&mut self, line: Vec<u8>) -> String {
        let seen = match std::str::from_utf8(&line) {
            Ok(line) => self.see(line),
            Err(_) => Err("not UTF-8"),
        };
        self.refused = seen.err();
        self.refused.unwrap_or_default().to_string()
    }
}

/// The ranges of a whole `/proc/iomem` text.
#[cfg(test)]
fn ram_ranges(text: &str) -> Result<Vec<(u64, u64)>, &'static str> {
    let mut ranges = RamRanges::default();
    for line in text.lines() {
        if !ranges.feed(line.as_bytes().to_vec()).is_empty() {
            break;
        }
    }
    ranges.finish()
}

/// First slot and end slot of all ranges together; `(0, 0)` without any.
fn span_of(ranges: &[(u64, u64)]) -> (u64, u64) {
    (
        ranges.iter().map(|range| range.0).min().unwrap_or(0),
        ranges.iter().map(|range| range.1).max().unwrap_or(0),
    )
}

/// Whether a cpuinfo `flags` line has this token.
fn has_cpu_flag(view: &[u8], flag: &[u8]) -> bool {
    view.split(|b| *b == b'\n')
        .filter_map(|line| line.strip_prefix(b"flags"))
        .any(|line| line.split(|b| b" \t:".contains(b)).any(|t| t == flag))
}

/// Page-table levels from the cpuinfo `flags` lines. `pse` (huge-page
/// meaning) must be present. `la57` says 5 levels: the kernel takes the flag
/// away when it runs with 4, whatever the CPU can do. Only lines starting
/// with `flags` followed by blanks count; tokens match whole and lowercase.
fn paging_levels(view: &[u8]) -> Result<u16, &'static str> {
    let mut saw_flags = false;
    let mut pse = false;
    let mut la57 = false;
    let mut i = 0;
    while i < view.len() {
        let mut line_end = i;
        while line_end < view.len() && view[line_end] != b'\n' {
            line_end += 1;
        }
        let line = &view[i..line_end];
        let is_flags = line.len() > 6
            && line.starts_with(b"flags")
            && (line[5] == b' ' || line[5] == b'\t')
            && line.contains(&b':');
        if is_flags {
            saw_flags = true;
            let colon = line.iter().position(|b| *b == b':').unwrap_or(line.len());
            let body = &line[colon..];
            for token in body.split(|b| *b == b' ' || *b == b'\t' || *b == b':') {
                if token == b"pse" {
                    pse = true;
                } else if token == b"la57" {
                    la57 = true;
                }
            }
        }
        i = line_end + 1;
    }
    if !saw_flags {
        return Err("no flags line");
    }
    if !pse {
        return Err("pse absent: huge-page meaning unestablished");
    }
    Ok(if la57 {
        memveil_ebpf_common::MV_DM_LEVELS_5
    } else {
        memveil_ebpf_common::MV_DM_LEVELS
    })
}

/// Symbols of the walk. A guest needs the first two and the variable with its
/// mark; without one of the others a part of the answer is missing.
const TABLE_SYMBOLS: [&str; 6] = [
    "init_top_pgt",
    "page_offset_base",
    "sme_me_mask",
    "cc_mask",
    "phys_base",
    "nr_shared",
];

/// The kernel's list has not all of them, nor does `/proc/kcore` help. The
/// names follow.
pub(crate) const SYMBOLS_MISSING: &str = "page-table symbols missing";

/// Table symbols found so far. The first nonzero address wins; a needed symbol
/// seen only at zero is hidden (`kptr_restrict`).
#[derive(Default)]
struct SymbolScan {
    /// An Intel TDX guest: the mark is in `cc_mask`.
    tdx: bool,
    found: [u64; TABLE_SYMBOLS.len()],
    hidden: bool,
    /// Another variable with the name of the count: nobody knows which.
    counts: u32,
    places: PlaceSymbols,
}

impl SymbolScan {
    fn needed(&self) -> [usize; 3] {
        [0, 1, if self.tdx { 3 } else { 2 }]
    }

    /// Every symbol without which there is no walk.
    fn enough(&self) -> bool {
        self.needed().iter().all(|i| self.found[*i] != 0)
    }

    fn addresses(&self) -> WalkAddresses {
        let [root, base, sme, cc, _, count] = self.found;
        WalkAddresses {
            root,
            base,
            mask: if self.tdx { cc } else { sme },
            mark_shared: self.tdx,
            count: if self.tdx && self.counts == 1 {
                count
            } else {
                0
            },
            ..WalkAddresses::default()
        }
    }
}

impl LineSink for SymbolScan {
    fn feed(&mut self, line: Vec<u8>) -> String {
        let places_done = self.places.see(&line);
        let mut fields = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let (addr, _kind, name) = (fields.next(), fields.next(), fields.next());
        // Modules come after the kernel and may reuse its names.
        let module = fields.next().is_some();
        if !module
            && let (Some(addr), Some(name)) = (addr, name)
            && let Some(i) = TABLE_SYMBOLS
                .iter()
                .position(|want| want.as_bytes() == name)
            && let Some(addr) = std::str::from_utf8(addr)
                .ok()
                .and_then(|text| u64::from_str_radix(text, 16).ok())
        {
            self.counts += u32::from(i == 5);
            if self.found[i] == 0 {
                self.found[i] = addr;
                self.hidden |= addr == 0 && self.needed().contains(&i);
            }
        }
        // Only the end of the kernel's own symbols shows that a name is unique.
        let all = !self.tdx && self.found[4] != 0;
        if self.enough() && places_done && (all || module) {
            "every symbol found".to_string()
        } else {
            String::new()
        }
    }
}

/// Read one traversal input file: absent and denied read as
/// their own coarse reasons (absence never proves denial);
/// anything else unreadable quarantines.
fn read_input<T>(
    reader: &EvidenceReader,
    path: &str,
    read: impl FnOnce() -> Result<T, EvidenceError>,
) -> Result<T, TraversalRefusal> {
    let leaf = path.rsplit('/').next().unwrap_or(path);
    let state = match file_state(reader, path) {
        EVIDENCE_OK => match read() {
            Ok(value) => return Ok(value),
            Err(error) if error.code == E_ABSENT => EVIDENCE_ABSENT,
            Err(error) if error.code == E_DENIED => EVIDENCE_DENIED,
            Err(_) => -1,
        },
        state => state,
    };
    let (reason, what) = match state {
        EVIDENCE_ABSENT => ("no-safe-source", "absent"),
        EVIDENCE_DENIED => ("access-denied", "denied"),
        _ => ("quarantined", "unreadable"),
    };
    Err(TraversalRefusal {
        reason,
        detail: format!("census.direct-map: {leaf} {what}"),
    })
}

/// Read the RAM ranges from iomem.
fn read_ram(reader: &EvidenceReader) -> Result<Vec<(u64, u64)>, TraversalRefusal> {
    let mut ranges = RamRanges::default();
    read_input(reader, P_IOMEM, || {
        stream_evidence_lines(reader, P_IOMEM, IOMEM_STREAM_CAP, &mut ranges)
    })?;
    ranges.finish().map_err(|why| {
        let (reason, detail) = match why {
            "hidden" => ("access-denied", "iomem ranges hidden"),
            "not UTF-8" => ("quarantined", "iomem not UTF-8"),
            _ => ("quarantined", "unparseable iomem RAM span"),
        };
        TraversalRefusal {
            reason,
            detail: format!("census.direct-map: {detail}"),
        }
    })
}

/// Resolve traversal inputs through an evidence reader: the RAM
/// span from iomem, the paging mode from cpuinfo, and the table
/// values from kallsyms. First failure wins with its coarse
/// reason; specifics ride the detail for session evidence.
pub fn resolve_inputs(reader: &EvidenceReader) -> Result<TraversalInputs, TraversalRefusal> {
    resolve_inputs_or(reader, None, &mut |_| None)
}

/// The same as a recording finds it on this machine, which also asks
/// `/proc/kcore`. A saved tree of files has none. `symbols` is the symbol list
/// if it was read before.
pub(crate) fn resolve_inputs_here(
    reader: &EvidenceReader,
    symbols: Option<&str>,
) -> Result<TraversalInputs, TraversalRefusal> {
    resolve_inputs_or(reader, symbols, &mut |ram| {
        reader
            .root
            .is_empty()
            .then(|| CoreWalk::open(ram)?.addresses())?
    })
}

/// Why a recording has no total here although it can read the page tables.
pub(crate) fn no_total_here(
    reader: &EvidenceReader,
    symbols: Option<&str>,
    inputs: &TraversalInputs,
) -> Option<&'static str> {
    // Intel TDX without a paravisor keeps a count of its own in place of a list.
    let counts = inputs.at.mark_shared;
    match Records::find_in(reader, symbols.unwrap_or_default()) {
        Some(Ok(_)) => None,
        Some(Err(_)) if !counts => Some("no-kernel-list"),
        _ => (counts && inputs.at.count == 0).then_some("no-kernel-count"),
    }
}

/// Where the walk starts, for these RAM ranges, without the symbol list.
type CoreAddresses<'a> = dyn FnMut(&[(u64, u64)]) -> Option<WalkAddresses> + 'a;

/// The same; what the symbol list does not say comes from `core`.
fn resolve_inputs_or(
    reader: &EvidenceReader,
    listed: Option<&str>,
    core: &mut CoreAddresses<'_>,
) -> Result<TraversalInputs, TraversalRefusal> {
    let ram = read_ram(reader)?;
    let cpuinfo = read_input(reader, P_CPUINFO, || read_first_cpu(reader))?;
    let virtual_machine = has_cpu_flag(&cpuinfo, b"hypervisor");
    let levels = paging_levels(&cpuinfo).map_err(|why| TraversalRefusal {
        reason: "no-safe-source",
        detail: format!("census.direct-map: {why}"),
    })?;
    let mut symbols = SymbolScan {
        tdx: has_cpu_flag(&cpuinfo, b"tdx_guest"),
        ..SymbolScan::default()
    };
    let read = if let Some(text) = listed {
        let mut lines = text.lines().filter(|line| !line.is_empty());
        lines.find(|line| !symbols.feed(line.as_bytes().to_vec()).is_empty());
        Ok(())
    } else {
        read_input(reader, P_KALLSYMS, || {
            stream_evidence_lines(reader, P_KALLSYMS, KALLSYMS_CAP, &mut symbols)
        })
    };
    if read.is_err() {
        // A list that was not read to its end cannot say what is missing.
        symbols.places = PlaceSymbols::default();
        symbols.counts = 0;
    }
    let mut at = symbols.addresses();
    // Address 0 is never a legitimate symbol address: any
    // unresolved table symbol refuses here (hidden reads as
    // access-denied, missing as no-safe-source).
    if !symbols.enough() {
        // The note in `/proc/kcore` does not hold the mark of Intel TDX.
        let found = if symbols.tdx { None } else { core(&ram) };
        let Some(found) = found else {
            read?;
            let (reason, detail) = if symbols.hidden {
                ("access-denied", "kallsyms addresses hidden".to_string())
            } else {
                let missing = symbols.needed().into_iter();
                let missing = missing.filter(|i| symbols.found[*i] == 0);
                let missing: Vec<&str> = missing.map(|i| TABLE_SYMBOLS[i]).collect();
                let detail = format!("{SYMBOLS_MISSING}: {}", missing.join(", "));
                ("no-safe-source", detail)
            };
            return Err(TraversalRefusal {
                reason,
                detail: format!("census.direct-map: {detail}"),
            });
        };
        at = found;
    }
    let span = span_of(&ram);
    Ok(TraversalInputs {
        at,
        image_base: symbols.found[4],
        ram_min_slot: span.0,
        ram_max_slot: span.1,
        ram,
        levels,
        virtual_machine,
        places: symbols.places,
    })
}

/// One stored traversal observation: the outcome plus its
/// bindings and gap evidence lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalRecord {
    /// The traversal outcome.
    pub outcome: TraversalOutcome,
    /// Exact admitted platform cell.
    pub platform_cell: String,
    /// Session-unique sample handle (baseline or close).
    pub evidence_id: String,
    /// Gap/refusal specifics for session evidence lines.
    pub gap_evidence: Vec<String>,
}

/// One line for all gaps of a point: how many, why, and a rough total.
/// Where a gap is never persists, and an exact size would tell: a gap often
/// starts at the first RAM page and ends at the failing one.
fn gap_line(handle: &str, gaps: &[TraversalGap]) -> Option<String> {
    let mut reasons: Vec<&str> = Vec::new();
    let mut slots: u64 = 0;
    for gap in gaps {
        if !reasons.contains(&gap.reason.as_str()) {
            reasons.push(&gap.reason);
        }
        slots = slots.saturating_add(gap.end_slot.saturating_sub(gap.start_slot));
    }
    if gaps.is_empty() {
        return None;
    }
    let size = if slots == 0 {
        String::new()
    } else {
        let gib = slots.div_ceil(memveil_ebpf_common::MV_DM_PUD_SPAN_SLOTS);
        format!(", up to {} GiB", gib.next_power_of_two())
    };
    Some(format!(
        "{handle}: gaps: {} ({}){size}",
        gaps.len(),
        reasons.join(", ")
    ))
}

/// One faulted-call note: the probe return code. Neither place nor size
/// persists (see [`gap_line`]).
pub fn chunk_fault_note(returned: u32) -> String {
    format!("census.direct-map: chunk faulted (return {returned:#x})")
}

/// Gap evidence lines kept verbatim per traversal point; further
/// lines fold into one summary so gap-heavy sweeps budget within
/// the session-wide evidence cap.
pub const TRAVERSAL_KEPT_GAP_LINES: usize = 8;

/// Fold one point's gap evidence to its kept prefix plus a summary
/// line naming the folded count. Short inputs pass through
/// untouched.
pub fn fold_gap_evidence(lines: &[String]) -> Vec<String> {
    if lines.len() <= TRAVERSAL_KEPT_GAP_LINES {
        return lines.to_vec();
    }
    let mut kept = lines[..TRAVERSAL_KEPT_GAP_LINES].to_vec();
    kept.push(format!(
        "census.direct-map: {} further traversal notes folded",
        lines.len() - TRAVERSAL_KEPT_GAP_LINES
    ));
    kept
}

/// Stored direct-map state: the attach baseline plus the close
/// re-measurement. Checkpoints preserve the baseline (already
/// closed and exact); the close side is honestly absent until
/// the window closes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DirectMapStored {
    /// Attach-time interval baseline, when captured.
    pub baseline: Option<TraversalRecord>,
    /// Close-time re-measurement, when captured.
    pub close: Option<TraversalRecord>,
}

/// True when another sweep may settle what this one could not.
fn worth_repeating(outcome: &TraversalOutcome) -> bool {
    !outcome.complete
        && outcome.gaps.iter().any(|gap| {
            matches!(
                gap.reason.as_str(),
                "chunk-read-failed" | "coverage-mismatch" | "memory-changed" | "sharing-changed"
            )
        })
}

/// A sweep of `plan` that yields no counts, only a reason.
fn unusable(plan: &SweepPlan, reason: &str, wall_ms: u64) -> TraversalOutcome {
    let end = swept_end(plan);
    TraversalOutcome {
        counts: ClassCounts::default(),
        visited_slots: 0,
        range_slots: end - plan.start_slot,
        gaps: vec![TraversalGap {
            start_slot: plan.start_slot,
            end_slot: end,
            reason: reason.to_string(),
        }],
        wall_ms,
        complete: false,
        start_ns: 0,
        end_ns: 0,
        places: SharedPlaces::default(),
        mark_shared: plan.at.mark_shared,
        kernel_count: None,
    }
}

/// Limits of one capture point.
pub struct SweepControl<'a> {
    /// Time for the whole point, retries included.
    pub budget: std::time::Duration,
    /// True once the recording was asked to stop; asked between probe calls.
    pub stopped: &'a mut dyn FnMut() -> bool,
    /// Say what the shared pages outside the pool are. It takes a second sweep,
    /// so only the closing point asks for it.
    pub kinds: bool,
}

/// The same walk over these pages of the kernel image's own mapping.
fn image_plan(plan: &SweepPlan, slots: (u64, u64), image_base: u64) -> Option<SweepPlan> {
    if image_base == 0 {
        return None;
    }
    let mut image = plan_traversal(slots.0, slots.1).ok()?;
    image.levels = plan.levels;
    image.budget = plan.budget;
    image.at = WalkAddresses {
        image: image_base,
        count: 0,
        ..plan.at
    };
    Some(image)
}

/// Most bounce pools counted; the kernel adds one when the others are full.
const MAX_POOLS: usize = 64;

/// One bounce pool of the list, counted by itself.
#[derive(PartialEq, Eq)]
struct ListedPool {
    place: DmRun,
    pages: PoolPages,
}

/// Count each pool of the kernel's list; `None` when one could not be counted.
fn listed_pools<B: TraversalBackend + ?Sized>(
    plan: &SweepPlan,
    left: &dyn Fn() -> std::time::Duration,
    backend: &mut B,
    stopped: &mut dyn FnMut() -> bool,
) -> Option<Vec<ListedPool>> {
    let mut at = plan.pool?.before_first()?;
    let mut pools = Vec::new();
    loop {
        let place = match backend.next_pool(plan, at) {
            PoolStep::Pool(next, place) if pools.len() < MAX_POOLS => {
                at = next;
                place
            }
            PoolStep::End => return Some(pools).filter(|pools| !pools.is_empty()),
            _ => return None,
        };
        let mut one = plan_traversal(place.from, place.to).ok()?;
        one.levels = plan.levels;
        one.budget = left();
        one.at = WalkAddresses {
            count: 0,
            ..plan.at
        };
        // By itself, not as a part of the list.
        one.pool = Some(PoolAddresses { list: 0, ..at });
        let counted = backend.sweep(&one, stopped);
        // The sweep over all memory has said how it read.
        backend.drain_evidence();
        let pages = counted.places.pool.ok().filter(|_| counted.complete)?;
        pools.push(ListedPool { place, pages });
    }
}

/// Where there is more than one bounce pool: one more sweep over all memory
/// between two counts of the pools, which must be equal.
fn split_by_list<B: TraversalBackend + ?Sized>(
    plan: &SweepPlan,
    backend: &mut B,
    stopped: &mut dyn FnMut() -> bool,
) -> Option<(TraversalOutcome, Option<SharedRuns>, Vec<DmRun>)> {
    let started = std::time::Instant::now();
    let left = || plan.budget.saturating_sub(started.elapsed());
    let pools = listed_pools(plan, &left, backend, stopped)?;
    let mut again = plan.clone();
    again.budget = left();
    let mut all = backend.sweep(&again, stopped);
    backend.drain_evidence();
    let runs = backend.shared_runs();
    if !all.complete || listed_pools(plan, &left, backend, stopped)? != pools {
        return None;
    }
    let sum = |pages: fn(&PoolPages) -> u64| pools.iter().map(|pool| pages(&pool.pages)).sum();
    all.places.pool = Ok(PoolPages {
        shared: sum(|pages| pages.shared),
        slots: sum(|pages| pages.slots),
    });
    let places: Vec<DmRun> = pools.iter().map(|pool| pool.place).collect();
    let runs = runs.map(|runs| runs.without(&places));
    Some((all, runs, places))
}

/// The shared pages outside the bounce pools of this sweep, by kind. `pools`
/// are those that a second sweep lists too.
fn kinds_outside_pool<B: TraversalBackend + ?Sized>(
    plan: &SweepPlan,
    outcome: &TraversalOutcome,
    runs: Option<SharedRuns>,
    pools: &[DmRun],
    backend: &mut B,
    stopped: &mut dyn FnMut() -> bool,
) -> PageKinds {
    struct Live<'a, B: ?Sized> {
        plan: &'a SweepPlan,
        pools: &'a [DmRun],
        backend: &'a mut B,
        stopped: &'a mut dyn FnMut() -> bool,
    }
    impl<B: TraversalBackend + ?Sized> PageSource for Live<'_, B> {
        fn marks(&mut self, first: u64, out: &mut [u64]) -> bool {
            self.backend.page_marks(first, out)
        }
        fn again(&mut self) -> Option<SharedRuns> {
            let complete = self.backend.sweep(self.plan, self.stopped).complete;
            // The first sweep has said how it read.
            self.backend.drain_evidence();
            let runs = self.backend.shared_runs().filter(|_| complete)?;
            Some(runs.without(self.pools))
        }
    }
    let pool = outcome.places.pool.map_err(|_| KINDS_NOT_RECORDED)?;
    let runs = runs.ok_or(KINDS_NOT_TWICE)?;
    let shared = outcome.shared_pages().unwrap_or(0);
    let total = shared.checked_sub(pool.shared).ok_or(KINDS_DIFFER)?;
    let mut live = Live {
        plan,
        pools,
        backend,
        stopped,
    };
    page_kinds(total, &runs, &mut live)
}

/// The same for the pages of the kernel's own list.
fn opened_kinds<B: TraversalBackend + ?Sized>(
    total: u64,
    opened: Look,
    backend: &mut B,
    again: &mut dyn FnMut(&mut B) -> Option<Look>,
) -> PageKinds {
    struct Live<'a, B: ?Sized> {
        backend: &'a mut B,
        again: &'a mut dyn FnMut(&mut B) -> Option<Look>,
    }
    impl<B: TraversalBackend + ?Sized> PageSource for Live<'_, B> {
        fn marks(&mut self, first: u64, out: &mut [u64]) -> bool {
            self.backend.page_marks(first, out)
        }
        fn again(&mut self) -> Option<SharedRuns> {
            (self.again)(self.backend).map(Look::outside_pools)
        }
    }
    page_kinds(total, &opened.outside_pools(), &mut Live { backend, again })
}

/// The kernel's list page by page against the `shared` pages that the page
/// tables show. The walk lists a limited number of pieces, so it goes on where
/// the last one ended until it saw all, in half of the time that is left. `None`
/// when it now finds another number. The list of the sweep before does not help:
/// it has no page of the bounce pool.
fn against<B: TraversalBackend + ?Sized>(
    plan: &SweepPlan,
    listed: &Look,
    shared: u64,
    backend: &mut B,
    stopped: &mut dyn FnMut() -> bool,
) -> Option<Against> {
    let started = std::time::Instant::now();
    let budget = plan.budget / 2;
    let (mut from, mut both, mut found) = (plan.start_slot, 0, 0);
    loop {
        let mut rest = plan_traversal(from, plan.end_slot).ok()?;
        rest.levels = plan.levels;
        rest.budget = budget.saturating_sub(started.elapsed());
        rest.at = WalkAddresses {
            count: 0,
            ..plan.at
        };
        rest.list = true;
        let complete = backend.sweep(&rest, stopped).complete;
        // The sweep over all memory has said how it read.
        backend.drain_evidence();
        let SharedRuns { runs, more } = backend.shared_runs().filter(|_| complete)?;
        both += listed.pages_in(&runs);
        found += pages_of(&runs);
        if !more {
            break;
        }
        from = runs.last()?.to;
    }
    Some(Against {
        both,
        only_list: listed.pages().checked_sub(both)?,
        only_tables: found.checked_sub(both).filter(|_| found == shared)?,
    })
}

/// Capture one traversal point: resolve inputs, plan, sweep,
/// and assemble the record. A sweep that faulted, does not add
/// up, or outlived the RAM span it was planned for is repeated
/// up to [`TRAVERSAL_MAX_RETRIES`] times within one budget; only
/// the last sweep is recorded, with why each one before it failed.
/// A stop ends the sweep, which is then never complete.
/// Total: every failure reads as an unavailable row with its
/// coarse reason plus evidence specifics. The outcome window is that of the
/// last sweep over the memory, from before its first read of a table to after
/// its last one; what is prepared before is outside. Where the kernel's own
/// list gives the number, the window ends after that list was read again. Over-budget remainders gap explicitly
/// and gap lists fold past [`TRAVERSAL_MAX_GAPS`] into one
/// `too-many-gaps` range. The first and the end slot of that last sweep come
/// back beside the record, which must not hold them.
pub fn capture_traversal(
    reader: &EvidenceReader,
    backend: &mut impl TraversalBackend,
    platform_cell: &str,
    handle: &str,
    clock: &mut impl ClockSource,
    control: &mut SweepControl,
) -> (TraversalRecord, Option<(u64, u64)>) {
    let start_ns = clock.now();
    let mut evidence = Vec::new();
    let mut refused = |reason: &'static str, detail: String, end_ns: u64| {
        evidence.push(detail);
        let outcome = TraversalOutcome::refused(reason, start_ns, end_ns.max(start_ns));
        (
            TraversalRecord {
                outcome,
                platform_cell: platform_cell.to_string(),
                evidence_id: handle.to_string(),
                gap_evidence: std::mem::take(&mut evidence),
            },
            None,
        )
    };
    let started = std::time::Instant::now();
    let mut inputs = match resolve_inputs_or(reader, None, &mut |ram| backend.core_addresses(ram)) {
        Ok(inputs) => inputs,
        Err(refusal) => return refused(refusal.reason, refusal.detail, clock.now()),
    };
    let fixed = fixed_places(reader, &inputs.places);
    // Bare metal with memory encryption marks its pages too. A guest with plain
    // SEV can have the same cell, and does share.
    let bare_metal = platform_cell == "none" && !inputs.virtual_machine;
    let records = Records::find(reader, P_KALLSYMS, KALLSYMS_CAP);
    let mut no_list = records
        .as_ref()
        .and_then(|found| found.as_ref().err().copied());
    let records = records.and_then(Result::ok);
    let mut repeated: Vec<String> = Vec::new();
    // Of the last sweep over the memory. What is read after it changes no total:
    // the kernel image, whose shared pages stay the same, and the kinds and the
    // comparison with the list, which are dropped when they find another number.
    let mut span;
    let (plan, mut outcome) = loop {
        let mut plan = match plan_traversal(inputs.ram_min_slot, inputs.ram_max_slot) {
            Ok(plan) => plan,
            Err(reason) => {
                return refused(
                    "quarantined",
                    format!("census.direct-map: unplannable RAM span ({reason})"),
                    clock.now(),
                );
            }
        };
        plan.budget = control.budget.saturating_sub(started.elapsed());
        plan.levels = inputs.levels;
        plan.at = inputs.at;
        plan.pool = fixed.pool.ok();
        plan.list = control.kinds;
        if (control.stopped)() {
            let now = clock.now();
            span = (now, now);
            break (plan.clone(), unusable(&plan, "stopped", 0));
        }
        let pool = plan.pool;
        let look = |ram: &[(u64, u64)], backend: &mut _, stopped: &mut dyn FnMut() -> bool| {
            let word = &mut |at| {
                let go = started.elapsed() < control.budget && !stopped();
                go.then(|| TraversalBackend::word(backend, at)).flatten()
            };
            records.as_ref()?.look(ram, pool, word)
        };
        let mut before = look(&inputs.ram, backend, control.stopped);
        if let (Some(_), Some(own)) = (&before, &records) {
            match own.mark(&mut |at| backend.word(at)) {
                // Azure with SEV-SNP or TDX.
                Some(Some(mask)) => {
                    plan.at = WalkAddresses {
                        mask,
                        mark_shared: true,
                        count: 0,
                        ..plan.at
                    };
                }
                Some(None) => {}
                // A mark that nobody compares with is no list to rely on.
                None => before = None,
            }
        }
        let dma_before = dma_pool_slots(reader);
        // The list of before only has to be equal to the one of after, so a call
        // that ended between it and the sweep is seen there.
        let before_sweep = clock.now();
        let mut outcome = backend.sweep(&plan, control.stopped);
        span = match (outcome.start_ns, outcome.end_ns) {
            // It did not say when it read.
            (_, 0) => (before_sweep, clock.now()),
            own => own,
        };
        // Of this sweep alone.
        let mut opened = None;
        if before.is_some() {
            opened = look(&inputs.ram, backend, control.stopped).filter(|_| outcome.complete);
            if opened.is_some() {
                span.1 = clock.now();
            }
            if opened.is_some() && opened != before {
                outcome = unusable(&plan, "sharing-changed", outcome.wall_ms);
            }
        }
        // The DMA pools only grow: equal means the same during the sweep.
        let dma = dma_before.filter(|slots| dma_pool_slots(reader) == Some(*slots));
        outcome.places.dma_pool_slots = dma;
        let notes = backend.drain_evidence();
        // Memory added or removed meanwhile is not in this sweep.
        let now = read_ram(reader).ok();
        if now.as_ref() != Some(&inputs.ram) && outcome.visited_slots > 0 {
            outcome = unusable(&plan, "memory-changed", outcome.wall_ms);
        }
        if repeated.len() < TRAVERSAL_MAX_RETRIES as usize
            && worth_repeating(&outcome)
            && started.elapsed() < control.budget
        {
            repeated.push(first_gap_reason(&outcome).to_string());
            if let Some(ram) = now {
                (inputs.ram_min_slot, inputs.ram_max_slot) = span_of(&ram);
                inputs.ram = ram;
            }
            continue;
        }
        evidence.extend(notes);
        // What is left of the time.
        plan.budget = control.budget.saturating_sub(started.elapsed());
        let mut runs = backend.shared_runs();
        let mut pools = Vec::new();
        opened = opened.filter(|_| outcome.complete);
        let from_list = opened.is_some();
        if records.is_some() && !from_list {
            no_list = Some(LIST_NOT_READ);
        }
        if let Some(opened) = &opened {
            outcome.kernel_count = Some(opened.pages());
            let by_mark = outcome.places.pool.ok().filter(|_| outcome.has_mark());
            let pool = opened.pool().ok_or(POOL_RANGE_NOT_FOUND);
            // Equal totals can hide that the two put pages in other places.
            let agree = by_mark.is_none_or(|by_mark| {
                pool.is_err() || pool.is_ok_and(|pool| pool.shared == by_mark.shared)
            });
            outcome.places.pool = if agree { pool } else { Err(POOL_DIFFERS) };
            outcome.places.bus = opened.bus;
            if control.kinds && outcome.has_mark() {
                let shared = outcome.shared_by_mark();
                let against = shared
                    .and_then(|shared| against(&plan, opened, shared, backend, control.stopped));
                // A list that changed meanwhile is another one.
                let same = |_: &Against| {
                    look(&inputs.ram, backend, control.stopped).as_ref() == Some(opened)
                };
                outcome.places.against = against.filter(same);
                plan.budget = control.budget.saturating_sub(started.elapsed());
            }
        }
        if outcome.complete
            && !bare_metal
            && opened.is_none()
            && outcome.places.pool == Err(MORE_THAN_ONE_POOL)
            && let from = clock.now()
            && let Some((mut all, listed, places)) = split_by_list(&plan, backend, control.stopped)
            && let to = clock.now()
            && read_ram(reader).ok().as_ref() == Some(&inputs.ram)
        {
            all.places.dma_pool_slots = dma.filter(|slots| dma_pool_slots(reader) == Some(*slots));
            (outcome, runs, pools) = (all, listed, places);
            // The counts of the pools are part of it.
            span = (from, to);
            plan.budget = control.budget.saturating_sub(started.elapsed());
        }
        if control.kinds && outcome.complete && outcome.knows_shared() && !bare_metal {
            outcome.places.kinds = match (opened.take(), outcome.places.pool) {
                (Some(_), Err(_)) => Err(KINDS_NOT_RECORDED),
                (Some(opened), Ok(pool)) => {
                    let total = opened.pages() - pool.shared;
                    let again = &mut |backend: &mut _| look(&inputs.ram, backend, control.stopped);
                    opened_kinds(total, opened, backend, again)
                }
                (None, _) => {
                    kinds_outside_pool(&plan, &outcome, runs, &pools, backend, control.stopped)
                }
            };
        }
        // The kernel's list has the pages of its image too.
        if let Some(slots) = fixed.image
            && !from_list
            && outcome.complete
        {
            plan.budget = control.budget.saturating_sub(started.elapsed());
            let image = image_plan(&plan, slots, inputs.image_base);
            let image = image.map(|plan| backend.sweep(&plan, control.stopped));
            outcome.places.image_slots = image
                .filter(|image| image.complete)
                .and_then(|image| image.shared_pages());
            evidence.extend(backend.drain_evidence());
        }
        break (plan, outcome);
    };
    if plan.capped {
        // A capped sweep visits the budgeted prefix only: the
        // reported range is the swept span (every backend
        // normalizes here), and the remainder gaps below.
        outcome.range_slots = outcome
            .range_slots
            .min(swept_end(&plan).saturating_sub(plan.start_slot));
        let gap_start = plan.start_slot.saturating_add(TRAVERSAL_MAX_SLOTS);
        if gap_start < plan.end_slot {
            outcome.gaps.push(TraversalGap {
                start_slot: gap_start,
                end_slot: plan.end_slot,
                reason: "over-budget".to_string(),
            });
            outcome.complete = false;
        }
    }
    if outcome.gaps.len() > TRAVERSAL_MAX_GAPS {
        let first = outcome.gaps[TRAVERSAL_MAX_GAPS - 1].start_slot;
        let last = outcome.gaps.last().map_or(first, |gap| gap.end_slot);
        outcome.gaps.truncate(TRAVERSAL_MAX_GAPS - 1);
        outcome.gaps.push(TraversalGap {
            start_slot: first,
            end_slot: last,
            reason: "too-many-gaps".to_string(),
        });
        outcome.complete = false;
    }
    if !outcome.complete || !outcome.gaps.is_empty() {
        outcome.places = SharedPlaces::default();
    }
    // These lines come first: the rest may be folded.
    let mut lines = Vec::new();
    if let Some(why) = no_list.filter(|_| outcome.complete && outcome.gaps.is_empty()) {
        lines.push(format!("{handle}{NO_LIST}{why}"));
    }
    let marked = outcome.complete && outcome.gaps.is_empty() && outcome.knows_shared();
    if marked && bare_metal {
        outcome.places = SharedPlaces::default();
        lines.push(format!(
            "{handle}: no shared memory by place: no hypervisor is reported"
        ));
    } else if marked {
        lines.extend(match outcome.places.pool {
            Ok(_) => {
                let why = outcome.places.kinds.err();
                let why = why.filter(|why| *why != KINDS_NOT_RECORDED);
                why.map(|why| format!("{handle}{NO_KINDS}{why}"))
            }
            Err(why @ (MORE_THAN_ONE_POOL | POOL_DIFFERS)) => {
                Some(format!("{handle}: no split: {why}"))
            }
            Err(_) => {
                let why = fixed.pool.err().unwrap_or(NO_POOL_RANGE);
                Some(format!("{handle}: bounce pool not found: {why}"))
            }
        });
    }
    if !repeated.is_empty() {
        lines.push(format!(
            "{handle}: sweep retries: {} ({})",
            repeated.len(),
            repeated.join(", ")
        ));
    }
    lines.extend(gap_line(handle, &outcome.gaps));
    if control.budget < TRAVERSAL_BUDGET
        && outcome.gaps.iter().any(|gap| gap.reason == "over-budget")
    {
        lines.push(format!(
            "{handle}: limited to {} seconds, because events were already being recorded",
            control.budget.as_secs()
        ));
    }
    evidence.splice(0..0, lines);
    (outcome.start_ns, outcome.end_ns) = (span.0, span.1.max(span.0));
    (
        TraversalRecord {
            outcome,
            platform_cell: platform_cell.to_string(),
            evidence_id: handle.to_string(),
            gap_evidence: evidence,
        },
        Some((plan.start_slot, plan.end_slot)),
    )
}

/// Expected live geometry: (name, type, key, value, max entries).
const EXPECTED_MAPS: [(&str, u32, u32, u32, u32); 3] = [
    (
        "mv_dm_config",
        crate::bpf::maps::BPF_MAP_TYPE_ARRAY,
        4,
        168,
        1,
    ),
    (
        "mv_dm_counts",
        crate::bpf::maps::BPF_MAP_TYPE_ARRAY,
        4,
        8,
        7,
    ),
    (
        "mv_dm_runs",
        crate::bpf::maps::BPF_MAP_TYPE_ARRAY,
        4,
        16,
        4096,
    ),
];

/// Traversal BPF program name.
const TRAVERSE_PROGRAM: &str = "mv_dm_traverse";

/// Native traversal backend: loads the embedded relocation-free
/// object per sweep, runs [`drive_sweep`] over it, and unloads
/// it when dropped. Every failure reads as a refused
/// or gapped outcome with evidence specifics; a refused sweep is
/// never left half-loaded.
pub struct NativeTraversal {
    /// Queued evidence specifics for [`TraversalBackend::drain_evidence`].
    evidence: Vec<String>,
    /// Fault notes folded past the kept prefix.
    folded_faults: u64,
    /// The probe of the last sweep, loaded until the next one: unloading
    /// changes the direct map, and a caller may compare the counts with it.
    held: Option<aya::Ebpf>,
    /// The second way, once it was opened.
    core: Option<CoreWalk>,
    /// What the last sweep listed, until somebody takes it.
    runs: Option<SharedRuns>,
    /// The kernel's marks of pages.
    marks: LiveMarks,
}

/// Fault notes kept verbatim per sweep; the rest fold into
/// one summary line so a pathological sweep cannot flood
/// session evidence.
const KEPT_FAULT_NOTES: usize = 8;

impl Default for NativeTraversal {
    fn default() -> Self {
        Self::new()
    }
}

impl NativeTraversal {
    /// One backend over the built-in probe.
    pub fn new() -> Self {
        Self {
            evidence: Vec::new(),
            folded_faults: 0,
            held: None,
            core: None,
            runs: None,
            marks: LiveMarks::default(),
        }
    }

    /// Queue one note; chunk-fault notes fold past the kept
    /// prefix (the gap record itself always persists).
    fn note(&mut self, detail: String) {
        const PREFIX: &str = "census.direct-map: chunk ";
        let kept = self
            .evidence
            .iter()
            .filter(|line| line.starts_with(PREFIX))
            .count();
        if kept < KEPT_FAULT_NOTES || !detail.starts_with(PREFIX) {
            self.evidence.push(detail);
        } else {
            self.folded_faults = self.folded_faults.saturating_add(1);
        }
    }

    fn refused(&mut self, detail: String) -> TraversalOutcome {
        self.note(detail);
        TraversalOutcome::refused("quarantined", 0, 0)
    }

    /// The same sweep through `/proc/kcore`.
    fn sweep_core(
        &mut self,
        plan: &SweepPlan,
        stopped: &mut dyn FnMut() -> bool,
    ) -> TraversalOutcome {
        let Some(core) = self.core.take().or_else(|| CoreWalk::open(&[])) else {
            let detail = "census.direct-map: /proc/kcore cannot be read either".to_string();
            return self.refused(detail);
        };
        let mut probe = KcoreProbe::new(&core, stopped);
        let outcome = drive_sweep(plan, &mut probe, &mut |detail| self.note(detail));
        self.runs = plan.list.then(|| probe.runs()).flatten();
        self.core = Some(core);
        match outcome {
            Ok(outcome) => {
                self.note("census.direct-map: read through /proc/kcore".to_string());
                outcome
            }
            Err(detail) => self.refused(detail),
        }
    }

    /// The probe, loaded and checked, or why the kernel does not take it.
    fn load(&mut self) -> Result<aya::Ebpf, String> {
        if let Some(bpf) = self.held.take() {
            return Ok(bpf);
        }
        load_probe()
    }
}

/// What [`drive_sweep`] needs from a loaded probe.
pub trait SweepProbe: CounterRestore {
    /// Read the counters; `None` on any refusal.
    fn totals(&mut self) -> Option<[u64; memveil_ebpf_common::MV_DM_CNT_LEN]>;
    /// Read back the config block; `None` on any refusal.
    fn config(&mut self) -> Option<memveil_ebpf_common::DmConfig>;
    /// Write the config block; false on any refusal.
    fn install(&mut self, cfg: &memveil_ebpf_common::DmConfig) -> bool;
    /// Run one call; the program's return value, or `None` when it did not run.
    fn run(&mut self) -> Option<u32>;
    /// The pieces of shared memory that a sweep with `list` found; `None` on
    /// any refusal.
    fn runs(&mut self) -> Option<SharedRuns>;
    /// Time since the sweep started.
    fn elapsed(&mut self) -> std::time::Duration;
    /// True once the recording was asked to stop.
    fn stopped(&mut self) -> bool;
    /// The time on the clock of the recorded calls.
    fn now(&mut self) -> u64 {
        MonoClock::new().now()
    }
}

/// Step to the pool after `at` in the kernel's list, see `MV_DM_NEXT_POOL`.
pub fn step_pool<P: SweepProbe>(plan: &SweepPlan, at: PoolAddresses, probe: &mut P) -> PoolStep {
    use memveil_ebpf_common::{
        DmConfig, MV_DM_MAGIC, MV_DM_NEXT_POOL, MV_DM_POOL_ONE, MV_DM_POOL_UNSEEN, MV_DM_VERSION,
    };
    let ask = DmConfig {
        magic: MV_DM_MAGIC,
        version: MV_DM_VERSION,
        levels: plan.levels,
        start: plan.start_slot,
        end: swept_end(plan),
        pool_start_addr: at.start,
        pool_end_addr: at.end,
        pool_slabs_addr: at.slabs,
        pool_list_addr: at.list,
        pool_node_addr: at.node,
        flags: MV_DM_NEXT_POOL,
        ..DmConfig::default()
    };
    if !probe.install(&ask) || probe.run() != Some(1) {
        return PoolStep::Unknown;
    }
    let Some(found) = probe.config() else {
        return PoolStep::Unknown;
    };
    match found.pool_state {
        MV_DM_POOL_UNSEEN => PoolStep::End,
        MV_DM_POOL_ONE => PoolStep::Pool(
            PoolAddresses {
                start: found.pool_start_addr,
                end: found.pool_end_addr,
                slabs: found.pool_slabs_addr,
                list: at.list,
                node: found.pool_node_addr,
            },
            DmRun {
                from: found.start,
                to: found.end,
            },
        ),
        _ => PoolStep::Unknown,
    }
}

/// Read one word of the kernel's memory, see `MV_DM_PEEK`.
fn peek<P: SweepProbe>(at: u64, probe: &mut P) -> Option<u64> {
    use memveil_ebpf_common::{DmConfig, MV_DM_LEVELS, MV_DM_MAGIC, MV_DM_PEEK, MV_DM_VERSION};
    let ask = DmConfig {
        magic: MV_DM_MAGIC,
        version: MV_DM_VERSION,
        levels: MV_DM_LEVELS,
        start: at,
        flags: MV_DM_PEEK,
        ..DmConfig::default()
    };
    let read = probe.install(&ask) && probe.run() == Some(1);
    read.then(|| probe.config()).flatten().map(|cfg| cfg.count)
}

/// Drive one sweep call by call, with counter snapshot and restore
/// around faulted calls. The first call runs whatever the budget; none
/// starts after it, after a stop or after [`TRAVERSAL_MAX_GAPS`] gaps. `Err` is a refusal
/// detail: nothing was measured.
pub fn drive_sweep<P: SweepProbe>(
    plan: &SweepPlan,
    probe: &mut P,
    note: &mut dyn FnMut(String),
) -> Result<TraversalOutcome, String> {
    use memveil_ebpf_common::{
        DmConfig, DmLevel, MV_DM_CNT_1G, MV_DM_CNT_2M, MV_DM_CNT_4K, MV_DM_CNT_CALLS,
        MV_DM_CNT_ENC, MV_DM_CNT_LEN, MV_DM_CNT_POOL, MV_DM_CNT_UNMAPPED, MV_DM_COUNT_CHANGED,
        MV_DM_COUNT_SAME, MV_DM_LIST, MV_DM_MAGIC, MV_DM_MARK_SHARED, MV_DM_POOL_MANY,
        MV_DM_POOL_ONE, MV_DM_PUD_SPAN_SLOTS, MV_DM_SLOTS_PER_TABLE, MV_DM_VERSION, dm_step,
    };
    let pool = plan.pool.unwrap_or_default();
    let refuse = |what: &str| format!("census.direct-map: {what}");
    let planned_end = swept_end(plan);
    let initial = DmConfig {
        magic: MV_DM_MAGIC,
        version: MV_DM_VERSION,
        levels: plan.levels,
        root: plan.at.root,
        base_addr: plan.at.base,
        mask_addr: plan.at.mask,
        start: plan.start_slot,
        end: planned_end,
        cursor: plan.start_slot,
        fail_slot: u64::MAX,
        pool_start_addr: pool.start,
        pool_end_addr: pool.end,
        pool_slabs_addr: pool.slabs,
        pool_list_addr: pool.list,
        pool_node_addr: pool.node,
        flags: if plan.at.mark_shared {
            MV_DM_MARK_SHARED
        } else {
            0
        } | if plan.list { MV_DM_LIST } else { 0 },
        image_addr: plan.at.image,
        count_addr: plan.at.count,
        ..DmConfig::default()
    };
    // A probe that is still loaded has the counts of its last sweep.
    if !probe.restore(&[0; MV_DM_CNT_LEN]) {
        return Err(refuse("counter reset refused"));
    }
    if !probe.install(&initial) {
        return Err(refuse("config install refused"));
    }
    let mut gaps: Vec<TraversalGap> = Vec::new();
    let mut cursor = plan.start_slot;
    let mut clean_calls: u64 = 0;
    let mut rest = "over-budget";
    // Only a call of the probe reads a table.
    let start_ns = probe.now();
    while cursor < planned_end {
        if probe.stopped() {
            rest = "stopped";
            break;
        }
        if cursor > plan.start_slot && probe.elapsed() >= plan.budget {
            break;
        }
        if gaps.len() >= TRAVERSAL_MAX_GAPS {
            rest = "too-many-gaps";
            break;
        }
        // A faulted call restores this snapshot, so what it counted
        // never pollutes the totals.
        let snapshot = probe
            .totals()
            .ok_or_else(|| refuse("counter snapshot refused"))?;
        let returned = probe.run().ok_or_else(|| refuse("test-run refused"))?;
        // A config refusal (-2) poisons every call, so retrying is
        // pointless; only -1 gaps a range and continues.
        if returned == 0xFFFF_FFFE {
            return Err(refuse("probe refused config (table values unreadable?)"));
        }
        if returned > 1 && returned != 0xFFFF_FFFF {
            return Err(format!(
                "census.direct-map: unexpected probe return {returned:#x}"
            ));
        }
        let mut installed = probe
            .config()
            .ok_or_else(|| refuse("config re-read refused"))?;
        if returned <= 1 {
            if installed.cursor <= cursor || installed.cursor > planned_end {
                return Err(refuse("probe cursor out of step"));
            }
            clean_calls += 1;
            cursor = installed.cursor;
            continue;
        }
        rollback_traversal_counters(probe, &snapshot)
            .map_err(|_| refuse("counter restore refused"))?;
        // The gap runs to the end of the 2 MiB block in doubt: the
        // direct-map base is 1 GiB aligned, so slots tell where that is.
        if installed.fail_slot < cursor || installed.fail_slot >= planned_end {
            return Err(refuse("probe fault out of step"));
        }
        let gap_end = installed
            .fail_slot
            .saturating_add(dm_step(installed.fail_slot, DmLevel::Pmd))
            .min(planned_end);
        gaps.push(TraversalGap {
            start_slot: cursor,
            end_slot: gap_end,
            reason: "chunk-read-failed".to_string(),
        });
        note(chunk_fault_note(returned));
        cursor = gap_end;
        installed.cursor = cursor;
        installed.status = 0;
        installed.fail_slot = u64::MAX;
        installed.tries = 0;
        if !probe.install(&installed) {
            return Err(refuse("cursor advance refused"));
        }
    }
    let end_ns = probe.now();
    let stop = cursor;
    let totals = probe
        .totals()
        .ok_or_else(|| refuse("counter readback refused"))?;
    if totals[MV_DM_CNT_CALLS] != clean_calls {
        return Err(refuse("call count drift"));
    }
    let end_cfg = probe
        .config()
        .ok_or_else(|| refuse("config re-read refused"))?;
    let final_cursor = end_cfg.cursor;
    let pool = match end_cfg.pool_state {
        MV_DM_POOL_ONE => Ok(PoolPages {
            shared: totals[MV_DM_CNT_POOL],
            slots: end_cfg.pool_slots,
        }),
        MV_DM_POOL_MANY => Err(MORE_THAN_ONE_POOL),
        _ => Err(POOL_RANGE_NOT_FOUND),
    };
    let wall_ms = u64::try_from(probe.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mapped = totals[MV_DM_CNT_4K]
        .saturating_add(totals[MV_DM_CNT_2M])
        .saturating_add(totals[MV_DM_CNT_1G]);
    let walked = mapped.saturating_add(totals[MV_DM_CNT_UNMAPPED]);
    let whole = totals[MV_DM_CNT_2M].is_multiple_of(MV_DM_SLOTS_PER_TABLE)
        && totals[MV_DM_CNT_1G].is_multiple_of(MV_DM_PUD_SPAN_SLOTS);
    let covered = grade_walk_coverage(plan.start_slot, stop, walked, &gaps, final_cursor).is_ok();
    // A span without one mapped page is not a running guest's direct map.
    let seen = mapped > 0 || !gaps.is_empty() || stop < planned_end;
    let marks = totals[MV_DM_CNT_ENC] <= mapped;
    if !covered || !whole || !seen || !marks {
        note(format!(
            "census.direct-map: coverage mismatch (covered={covered} whole={whole} mapped={seen} marks={marks})"
        ));
        return Ok(unusable(plan, "coverage-mismatch", wall_ms));
    }
    if end_cfg.count_state == MV_DM_COUNT_CHANGED {
        return Ok(unusable(plan, "sharing-changed", wall_ms));
    }
    // One bit above every address that a guest can have.
    if plan.at.mark_shared && !(end_cfg.mark.is_power_of_two() && end_cfg.mark >> 45 != 0) {
        return Err(refuse("the mark of shared pages is not one high bit"));
    }
    if stop < planned_end {
        gaps.push(TraversalGap {
            start_slot: stop,
            end_slot: planned_end,
            reason: rest.to_string(),
        });
    }
    Ok(TraversalOutcome {
        counts: ClassCounts {
            slots_4k: totals[MV_DM_CNT_4K],
            leaves_2m: totals[MV_DM_CNT_2M] / MV_DM_SLOTS_PER_TABLE,
            leaves_1g: totals[MV_DM_CNT_1G] / MV_DM_PUD_SPAN_SLOTS,
            unmapped: totals[MV_DM_CNT_UNMAPPED],
            marked: totals[MV_DM_CNT_ENC],
        },
        visited_slots: walked,
        range_slots: planned_end - plan.start_slot,
        complete: gaps.is_empty(),
        gaps,
        wall_ms,
        start_ns,
        end_ns,
        places: SharedPlaces {
            pool,
            ..SharedPlaces::default()
        },
        mark_shared: plan.at.mark_shared,
        kernel_count: (end_cfg.count_state == MV_DM_COUNT_SAME).then_some(end_cfg.count),
    })
}

/// Read the seven traversal counters; `None` on any refusal.
fn read_totals(bpf: &aya::Ebpf) -> Option<[u64; memveil_ebpf_common::MV_DM_CNT_LEN]> {
    use aya::maps::Array;
    use memveil_ebpf_common::MV_DM_CNT_LEN;
    let counters = Array::<_, u64>::try_from(bpf.map("mv_dm_counts")?).ok()?;
    let mut totals = [0u64; MV_DM_CNT_LEN];
    for (i, slot) in totals.iter_mut().enumerate() {
        *slot = counters.get(&(i as u32), 0).ok()?;
    }
    Some(totals)
}

/// The loaded probe behind [`drive_sweep`].
struct AyaProbe<'a> {
    bpf: &'a mut aya::Ebpf,
    stop: &'a mut dyn FnMut() -> bool,
    started: std::time::Instant,
}

impl SweepProbe for AyaProbe<'_> {
    fn totals(&mut self) -> Option<[u64; memveil_ebpf_common::MV_DM_CNT_LEN]> {
        read_totals(self.bpf)
    }
    fn config(&mut self) -> Option<memveil_ebpf_common::DmConfig> {
        read_config(self.bpf)
    }
    fn install(&mut self, cfg: &memveil_ebpf_common::DmConfig) -> bool {
        write_config(self.bpf, cfg)
    }
    fn run(&mut self) -> Option<u32> {
        run_chunk(self.bpf, &[0u8; 64]).ok()
    }
    fn runs(&mut self) -> Option<SharedRuns> {
        use memveil_ebpf_common::{DmRun, MV_DM_RUNS_LEN};
        let listed = read_config(self.bpf)?.listed;
        let kept = listed.min(MV_DM_RUNS_LEN as u32);
        let list = aya::maps::Array::<_, [u64; 2]>::try_from(self.bpf.map("mv_dm_runs")?).ok()?;
        let runs = (0..kept).map(|at| {
            let [from, to] = list.get(&at, 0).ok()?;
            Some(DmRun { from, to })
        });
        Some(SharedRuns {
            runs: runs.collect::<Option<_>>()?,
            more: listed > kept,
        })
    }
    fn elapsed(&mut self) -> std::time::Duration {
        self.started.elapsed()
    }
    fn stopped(&mut self) -> bool {
        (self.stop)()
    }
}

impl CounterRestore for AyaProbe<'_> {
    /// Restore a counter snapshot; false when any index refuses
    /// (a faulted chunk's partial counts must not pollute the
    /// totals, so the sweep refuses instead of retaining them).
    fn restore(&mut self, snapshot: &[u64; memveil_ebpf_common::MV_DM_CNT_LEN]) -> bool {
        use aya::maps::Array;
        let Ok(mut counters) = self
            .bpf
            .map_mut("mv_dm_counts")
            .ok_or(())
            .and_then(|map| Array::<_, u64>::try_from(map).map_err(|_| ()))
        else {
            return false;
        };
        for (i, value) in snapshot.iter().enumerate() {
            if counters.set(i as u32, value, 0).is_err() {
                return false;
            }
        }
        true
    }
}

/// Read back the installed config; `None` on any refusal.
fn read_config(bpf: &aya::Ebpf) -> Option<memveil_ebpf_common::DmConfig> {
    use aya::maps::Array;
    use memveil_ebpf_common::{MV_DM_CONFIG_LEN, decode_dm_config};
    let config = Array::<_, [u8; MV_DM_CONFIG_LEN]>::try_from(bpf.map("mv_dm_config")?).ok()?;
    let raw = config.get(&0, 0).ok()?;
    decode_dm_config(&raw)
}

/// Write the config block; false on any refusal.
fn write_config(bpf: &mut aya::Ebpf, cfg: &memveil_ebpf_common::DmConfig) -> bool {
    use aya::maps::Array;
    use memveil_ebpf_common::{MV_DM_CONFIG_LEN, encode_dm_config};
    let Ok(mut config) = bpf
        .map_mut("mv_dm_config")
        .ok_or(())
        .and_then(|map| Array::<_, [u8; MV_DM_CONFIG_LEN]>::try_from(map).map_err(|_| ()))
    else {
        return false;
    };
    config.set(0, &encode_dm_config(cfg), 0).is_ok()
}

/// Run one chunk through the traversal program; the `u32` return
/// value on success (0 chunk done, 1 sweep complete, anything
/// else faulted/refused).
fn run_chunk(bpf: &mut aya::Ebpf, input: &[u8; 64]) -> Result<u32, ()> {
    use aya::programs::{SocketFilter, TestRun, TestRunOptions};
    let program = bpf.program_mut(TRAVERSE_PROGRAM).ok_or(())?;
    let traverse: &mut SocketFilter = program.try_into().map_err(|_| ())?;
    traverse
        .test_run(TestRunOptions {
            data_in: Some(&input[..]),
            repeat: 1,
            ..Default::default()
        })
        .map(|result| result.return_value)
        .map_err(|_| ())
}

/// One line for a sweep without its program, the end of the verifier log in it.
fn load_refused(what: &str, error: &(dyn std::error::Error + 'static)) -> String {
    let no = KernelNo::load(what, error);
    let lines = no.log.iter().map(|line| format!(" | {line}"));
    format!(
        "census.direct-map: {}{}",
        no.message,
        lines.collect::<String>()
    )
}

/// Load the probe and check its maps and its program.
fn load_probe() -> Result<aya::Ebpf, String> {
    use aya::programs::SocketFilter;
    let mut bpf = aya::EbpfLoader::new()
        .load(object::DIRECT_MAP)
        .map_err(|error| load_refused("the maps and types", &error))?;
    // Geometry gate: the two declared maps at frozen sizes,
    // verified live after load; a mismatch unloads again.
    for (name, want_type, want_key, want_value, want_max) in EXPECTED_MAPS {
        let geometry = (|| {
            let map = bpf.map(name)?;
            let data = match map {
                aya::maps::Map::Array(data) => data,
                _ => return None,
            };
            let info = data.info().ok()?;
            let map_type = info.map_type().ok()?;
            Some((
                map_type as u32,
                info.key_size(),
                info.value_size(),
                info.max_entries(),
            ))
        })();
        if geometry != Some((want_type, want_key, want_value, want_max)) {
            return Err(format!("census.direct-map: map `{name}` geometry mismatch"));
        }
    }
    let program = bpf
        .program_mut(TRAVERSE_PROGRAM)
        .ok_or_else(|| format!("census.direct-map: program `{TRAVERSE_PROGRAM}` missing"))?;
    let loaded = <&mut SocketFilter>::try_from(program).and_then(|traverse| traverse.load());
    loaded.map_err(|error| load_refused("the program", &error))?;
    Ok(bpf)
}

impl TraversalBackend for NativeTraversal {
    fn sweep(&mut self, plan: &SweepPlan, stopped: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        if plan.at.kcore {
            return self.sweep_core(plan, stopped);
        }
        let started = std::time::Instant::now();
        let mut bpf = match self.load() {
            Ok(bpf) => bpf,
            Err(detail) => {
                self.note(detail);
                return self.sweep_core(plan, stopped);
            }
        };
        let mut probe = AyaProbe {
            bpf: &mut bpf,
            stop: &mut *stopped,
            started,
        };
        let outcome = drive_sweep(plan, &mut probe, &mut |detail| self.note(detail));
        self.runs = plan.list.then(|| probe.runs()).flatten();
        self.held = Some(bpf);
        outcome.unwrap_or_else(|detail| {
            self.note(detail);
            self.sweep_core(plan, stopped)
        })
    }

    fn shared_runs(&mut self) -> Option<SharedRuns> {
        self.runs.take()
    }

    fn next_pool(&mut self, plan: &SweepPlan, at: PoolAddresses) -> PoolStep {
        let go = &mut || false;
        // As the last sweep read.
        if let Some(bpf) = self.held.as_mut().filter(|_| self.core.is_none()) {
            let started = std::time::Instant::now();
            let mut probe = AyaProbe {
                bpf,
                stop: go,
                started,
            };
            return step_pool(plan, at, &mut probe);
        }
        match &self.core {
            Some(core) => step_pool(plan, at, &mut KcoreProbe::new(core, go)),
            None => PoolStep::Unknown,
        }
    }

    fn word(&mut self, at: u64) -> Option<u64> {
        if self.core.is_none() && self.held.is_none() {
            // The sweep says why a probe did not load.
            match load_probe() {
                Ok(bpf) => self.held = Some(bpf),
                Err(_) => self.core = CoreWalk::open(&[]),
            }
        }
        match (&self.core, self.held.as_mut()) {
            (Some(core), _) => core.word(at),
            (None, Some(bpf)) => {
                let started = std::time::Instant::now();
                let mut probe = AyaProbe {
                    bpf,
                    stop: &mut || false,
                    started,
                };
                peek(at, &mut probe)
            }
            _ => None,
        }
    }

    fn page_marks(&mut self, first: u64, out: &mut [u64]) -> bool {
        self.marks.read(first, out)
    }

    fn core_addresses(&mut self, ram: &[(u64, u64)]) -> Option<WalkAddresses> {
        let core = CoreWalk::open(ram)?;
        let at = core.addresses()?;
        self.core = Some(core);
        Some(at)
    }

    fn drain_evidence(&mut self) -> Vec<String> {
        if self.folded_faults > 0 {
            self.evidence.push(format!(
                "census.direct-map: {} further chunk faults folded",
                self.folded_faults
            ));
            self.folded_faults = 0;
        }
        std::mem::take(&mut self.evidence)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::exposure::{DETAIL, EXPOSURE_SOURCES};

    struct FixtureBackend {
        outcome: TraversalOutcome,
    }

    impl TraversalBackend for FixtureBackend {
        fn sweep(&mut self, _: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
            self.outcome.clone()
        }
    }

    fn complete_outcome() -> TraversalOutcome {
        TraversalOutcome {
            counts: ClassCounts {
                slots_4k: 18_906,
                leaves_2m: 2_011,
                leaves_1g: 0,
                unmapped: 262_182,
                marked: 0,
            },
            visited_slots: 1_310_720,
            range_slots: 1_310_720,
            gaps: Vec::new(),
            wall_ms: 9,
            complete: true,
            start_ns: 1_000,
            end_ns: 10_000_000,
            ..TraversalOutcome::default()
        }
    }

    #[test]
    fn fixed_object_charge_matches_frozen_formula() {
        // The frozen object-charge formula applied to the fixed two-map
        // geometry: arrays at max entries times key plus value.
        // Any geometry drift breaks this pin, and the catalog
        // declaration must match it exactly (82176 non-per-CPU
        // bytes, no per-CPU values).
        let mut nonpercpu: u64 = 0;
        for (name, map_type, key, value, max) in EXPECTED_MAPS {
            assert_eq!(
                map_type,
                crate::bpf::maps::BPF_MAP_TYPE_ARRAY,
                "{name} charges as an array"
            );
            let (key, value, max) = (u64::from(key), u64::from(value), u64::from(max));
            nonpercpu += max * (key + value);
        }
        assert_eq!(EXPECTED_MAPS.len(), 3);
        assert_eq!(nonpercpu, 82_176);
    }

    #[test]
    fn wire_labels_stay_in_vocab() {
        assert!(EXPOSURE_SOURCES.contains(&TRAVERSAL_SOURCE_ID));
        assert_eq!(TRAVERSAL_CLASSES.len(), 5);
        // The recorded sample must hold the largest sweep.
        assert_eq!(TRAVERSAL_MAX_SLOTS, crate::model::exposure::MAX_VISITED);
    }

    #[test]
    fn refused_sample_validates_with_coarse_reason() {
        let outcome = TraversalOutcome::refused("access-denied", 1_000, 2_000);
        let coverage = build_traversal_coverage(&outcome, "none", "ev-1");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "access-denied");
        coverage.validate().expect("coverage validates");
        let sample = build_traversal_sample(&outcome, "ev-1");
        assert!(sample.counts.is_empty());
        sample.validate().expect("sample validates");
    }

    #[test]
    fn complete_rows_validate_and_grade_complete() {
        let outcome = complete_outcome();
        let coverage = build_traversal_coverage(&outcome, "none", "ev-1");
        assert_eq!(coverage.status, "available");
        assert_eq!(coverage.reason, "none");
        assert_eq!(coverage.quality[DETAIL].status, "complete_for_scope");
        coverage.validate().expect("coverage validates");
        let sample = build_traversal_sample(&outcome, "ev-1");
        assert_eq!(sample.counts.len(), 5);
        assert_eq!(sample.units, "count");
        assert_eq!(sample.visited, 1_310_720);
        assert_eq!(sample.returned, 1_310_720);
        assert!(!sample.bounded);
        sample.validate().expect("sample validates");
    }

    #[test]
    fn ram_span_bounds_system_ram() {
        let text = "00000000-00000fff : reserved\n\
            00001000-0009fbff : System RAM\n\
            0009fc00-0009ffff : reserved\n\
            00100000-bfffffff : System RAM\n\
            c0000000-cfffffff : PCI Bus 0000:00\n\
            100000000-13fffffff : System RAM\n";
        let (low, high) = span_of(&ram_ranges(text).expect("span parses"));
        assert_eq!(low, 0x1000 / 4096);
        assert_eq!(high, (0x13fffffffu64 + 1).div_ceil(4096));
        assert!(ram_ranges("00000000-00000fff : reserved\n").is_err());
        assert!(ram_ranges("bogus : System RAM\n").is_err());
        assert!(ram_ranges("00100000-00000fff : System RAM\n").is_err());
    }

    #[test]
    fn masked_iomem_is_hidden_not_one_page() {
        let all = "00000000-00000000 : Reserved\n\
            00000000-00000000 : System RAM\n\
            00000000-00000000 : System RAM\n";
        assert_eq!(ram_ranges(all), Err("hidden"));
        for some in [
            "00001000-0009fbff : System RAM\n00000000-00000000 : System RAM\n",
            "00000000-00000000 : System RAM\n00001000-0009fbff : System RAM\n",
        ] {
            assert_eq!(ram_ranges(some), Err("hidden"));
        }
        // RAM may start at zero.
        assert_eq!(
            ram_ranges("00000000-0009ffff : System RAM\n"),
            Ok(vec![(0, 160)])
        );
    }

    #[test]
    fn paging_mode_gates() {
        let good = b"processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n";
        assert_eq!(paging_levels(good), Ok(4));
        let la57 = b"processor\t: 0\nflags\t\t: fpu pse la57\n\n";
        assert_eq!(paging_levels(la57), Ok(5));
        let no_pse = b"processor\t: 0\nflags\t\t: fpu hypervisor\n\n";
        assert!(paging_levels(no_pse).is_err());
        let no_flags = b"processor\t: 0\nmodel name\t: pse inside text\n\n";
        assert!(paging_levels(no_flags).is_err());
    }

    #[test]
    fn kallsyms_hidden_and_missing_differ() {
        let scan = |lines: &[&str]| {
            let mut scan = SymbolScan::default();
            for line in lines {
                scan.feed(line.as_bytes().to_vec());
            }
            (scan.found, scan.hidden)
        };
        let root = "ffffffff9a01b000 t init_top_pgt";
        let base = "ffffffff9c234000 d page_offset_base";
        assert_eq!(
            scan(&[root, base, "0000000000000000 d sme_me_mask"]),
            ([0xffffffff9a01b000, 0xffffffff9c234000, 0, 0, 0, 0], true)
        );
        assert_eq!(
            scan(&["zz t init_top_pgt", "ffff d sme_me_mask_not", base]),
            ([0, 0xffffffff9c234000, 0, 0, 0, 0], false)
        );
        // The first address wins, as a module may reuse a name.
        assert_eq!(
            scan(&[root, "ffffffffc0000000 t init_top_pgt [mod]"]).0[0],
            0xffffffff9a01b000
        );
    }

    #[test]
    fn each_guest_type_has_its_mark() {
        const LIST: [&str; 7] = [
            "ffffffff9a01b000 T init_top_pgt",
            "ffffffff9c234000 D page_offset_base",
            "ffffffff9c234010 D sme_me_mask",
            "ffffffff9c234018 D cc_mask",
            "ffffffff9c234020 D phys_base",
            "ffffffff9c234030 b nr_shared",
            "ffffffffc0000000 b nr_shared [mod]",
        ];
        let scan = |tdx: bool, lines: &[&str]| {
            let mut scan = SymbolScan {
                tdx,
                ..SymbolScan::default()
            };
            let done = lines
                .iter()
                .position(|line| !scan.feed(line.as_bytes().to_vec()).is_empty());
            (scan.enough().then(|| scan.addresses()), done)
        };
        let amd = scan(false, &LIST).0.expect("an AMD guest walks");
        assert_eq!(
            (amd.mask, amd.count, amd.mark_shared),
            (0xffffffff9c234010, 0, false)
        );
        let (tdx, done) = scan(true, &LIST);
        let tdx = tdx.expect("a TDX guest walks");
        assert_eq!(
            (tdx.mask, tdx.count, tdx.mark_shared),
            (0xffffffff9c234018, 0xffffffff9c234030, true)
        );
        // Only the first line of a module says that no second one comes.
        assert_eq!(done, Some(6));
        let twice = [&LIST[..6], &["ffffffff9c235000 b nr_shared"]].concat();
        assert_eq!(scan(true, &twice).0.expect("walks").count, 0);
        let without = |name: &str| -> Vec<&str> {
            let other = |line: &&str| line.split(' ').nth(2) != Some(name);
            LIST.into_iter().filter(other).collect()
        };
        assert_eq!(scan(true, &without("nr_shared")).0.expect("walks").count, 0);
        assert_eq!(scan(true, &without("cc_mask")).0, None);
        assert_eq!(scan(false, &without("sme_me_mask")).0, None);
        assert!(scan(false, &without("cc_mask")).0.is_some());
    }

    #[test]
    fn reconcile_overflow_stays_null() {
        let mut baseline = complete_outcome();
        let mut close = complete_outcome();
        baseline.counts.slots_4k = 0;
        close.counts.slots_4k = u64::MAX;
        let deltas = reconcile_traversals(&baseline, &close, "a", "b");
        // u64::MAX fits i64 only below 2^63: null plus reason.
        let row = deltas
            .iter()
            .find(|d| d.class_id == "direct-4k-slots")
            .expect("4k");
        assert_eq!(row.compatibility, "compatible");
        assert_eq!(row.delta, None);
        assert_eq!(row.delta_reason.as_deref(), Some("delta-overflow"));
    }

    #[test]
    fn capture_binds_inputs_plan_and_backend() {
        use crate::platform::reader::open_evidence_reader;
        use crate::platform::test_support::TestDir;
        let tmp = TestDir::create("memveil-direct-map").expect("mkdtemp");
        let root = tmp.as_str();
        std::fs::create_dir_all(format!("{root}/proc")).expect("proc dir");
        std::fs::write(
            format!("{root}/meta.txt"),
            "arch=x86_64\nrelease=7.2.13\neuid=0\n",
        )
        .expect("meta");
        std::fs::write(
            format!("{root}/proc/iomem"),
            "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n",
        )
        .expect("iomem");
        std::fs::write(
            format!("{root}/proc/cpuinfo"),
            "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
        )
        .expect("cpuinfo");
        // Happy path: all three table symbols resolve (a
        // hidden mask refuses access-denied, a missing one
        // no-safe-source).
        std::fs::write(
            format!("{root}/proc/kallsyms"),
            "ffffffff9a01b000 t init_top_pgt\n\
            ffffffff9c234000 d page_offset_base\n\
            ffffffff9d345000 d sme_me_mask\n",
        )
        .expect("kallsyms");
        let reader = open_evidence_reader(root).expect("reader opens");
        let mut backend = FixtureBackend {
            outcome: complete_outcome(),
        };
        let mut clock = crate::capture::collector::script::ScriptClock::new();
        clock.step = 8_000_000;
        clock.add(1_000);
        let (record, _) = capture_traversal(
            &reader,
            &mut backend,
            "none",
            "direct-map-baseline",
            &mut clock,
            &mut SweepControl {
                budget: TRAVERSAL_BUDGET,
                stopped: &mut || false,
                kinds: true,
            },
        );
        assert_eq!(record.evidence_id, "direct-map-baseline");
        assert!(record.outcome.complete);
        // The times of the sweep itself.
        assert_eq!(record.outcome.start_ns, 1_000);
        assert_eq!(record.outcome.end_ns, 10_000_000);
        assert!(record.gap_evidence.is_empty());
    }

    #[test]
    fn capture_denied_kallsyms_refuses_with_evidence() {
        use crate::platform::reader::open_evidence_reader;
        use crate::platform::test_support::TestDir;
        let tmp = TestDir::create("memveil-direct-map").expect("mkdtemp");
        let root = tmp.as_str();
        std::fs::create_dir_all(format!("{root}/proc")).expect("proc dir");
        std::fs::write(
            format!("{root}/meta.txt"),
            "arch=x86_64\nrelease=7.2.13\neuid=0\ndenied=/proc/kallsyms\n",
        )
        .expect("meta denied");
        std::fs::write(
            format!("{root}/proc/iomem"),
            "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n",
        )
        .expect("iomem");
        std::fs::write(
            format!("{root}/proc/cpuinfo"),
            "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
        )
        .expect("cpuinfo");
        std::fs::write(format!("{root}/proc/kallsyms"), "unreadable-content\n").expect("kallsyms");
        let reader = open_evidence_reader(root).expect("reader opens");
        let mut backend = FixtureBackend {
            outcome: complete_outcome(),
        };
        let mut clock = crate::capture::collector::script::ScriptClock::new();
        clock.step = 8_000_000;
        clock.add(1_000);
        let (record, _) = capture_traversal(
            &reader,
            &mut backend,
            "none",
            "direct-map-baseline",
            &mut clock,
            &mut SweepControl {
                budget: TRAVERSAL_BUDGET,
                stopped: &mut || false,
                kinds: true,
            },
        );
        assert!(!record.outcome.complete);
        assert_eq!(record.outcome.visited_slots, 0);
        assert_eq!(record.outcome.start_ns, 1_000);
        assert_eq!(record.outcome.end_ns, 1_000 + 8_000_000);
        let coverage = build_traversal_coverage(&record.outcome, "none", "ev-1");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "access-denied");
        assert_eq!(record.gap_evidence.len(), 1);
        assert!(record.gap_evidence[0].contains("kallsyms denied"));
    }

    #[test]
    fn capped_sweep_sample_validates_within_visited_cap() {
        // A RAM span past the visited cap sweeps the budgeted
        // prefix and gaps the remainder over-budget: the sample
        // reports the swept span (never the full planned span),
        // validates against the scan bound, and carries the
        // bound bit. Fails while range_slots carries the full
        // span (visited over the bound breaks session encode).
        use crate::platform::reader::open_evidence_reader;
        use crate::platform::test_support::TestDir;
        let tmp = TestDir::create("memveil-direct-map-capped").expect("mkdtemp");
        let root = tmp.as_str();
        std::fs::create_dir_all(format!("{root}/proc")).expect("proc dir");
        std::fs::write(
            format!("{root}/meta.txt"),
            "arch=x86_64\nrelease=7.2.13\neuid=0\n",
        )
        .expect("meta");
        std::fs::write(
            format!("{root}/proc/iomem"),
            "00100000-1100000fffff : System RAM\n",
        )
        .expect("iomem");
        std::fs::write(
            format!("{root}/proc/cpuinfo"),
            "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
        )
        .expect("cpuinfo");
        std::fs::write(
            format!("{root}/proc/kallsyms"),
            "ffffffff9a01b000 t init_top_pgt\n\
            ffffffff9c234000 d page_offset_base\n\
            ffffffff9d345000 d sme_me_mask\n",
        )
        .expect("kallsyms");
        let reader = open_evidence_reader(root).expect("reader opens");
        let plan = plan_traversal(256, 0x1_1000_0100).expect("plan");
        assert!(plan.capped);
        // Script the backend-shaped outcome: the swept prefix
        // classified, the range carrying the full planned span.
        let mut backend = FixtureBackend {
            outcome: TraversalOutcome {
                counts: ClassCounts {
                    slots_4k: TRAVERSAL_MAX_SLOTS,
                    leaves_2m: 0,
                    leaves_1g: 0,
                    unmapped: 0,
                    marked: 0,
                },
                visited_slots: TRAVERSAL_MAX_SLOTS,
                range_slots: plan.end_slot - plan.start_slot,
                gaps: Vec::new(),
                wall_ms: 9,
                complete: true,
                start_ns: 0,
                end_ns: 0,
                ..TraversalOutcome::default()
            },
        };
        let mut clock = crate::capture::collector::script::ScriptClock::new();
        clock.step = 8_000_000;
        clock.add(1_000);
        let (record, _) = capture_traversal(
            &reader,
            &mut backend,
            "none",
            "direct-map-baseline",
            &mut clock,
            &mut SweepControl {
                budget: TRAVERSAL_BUDGET,
                stopped: &mut || false,
                kinds: true,
            },
        );
        assert!(!record.outcome.complete);
        let budget_gaps: Vec<_> = record
            .outcome
            .gaps
            .iter()
            .filter(|gap| gap.reason == "over-budget")
            .collect();
        assert_eq!(budget_gaps.len(), 1);
        assert_eq!(
            budget_gaps[0].start_slot,
            plan.start_slot + TRAVERSAL_MAX_SLOTS
        );
        assert_eq!(budget_gaps[0].end_slot, plan.end_slot);
        let sample = build_traversal_sample(&record.outcome, "ev-1");
        sample.validate().expect("capped sample validates");
        assert_eq!(sample.visited, TRAVERSAL_MAX_SLOTS);
        assert_eq!(sample.returned, TRAVERSAL_MAX_SLOTS);
        assert!(sample.bounded);
    }

    /// Files of a guest whose kernel does not list one symbol.
    pub(crate) fn guest_without(symbol: &str) -> crate::platform::test_support::TestDir {
        let tmp = crate::platform::test_support::TestDir::create("memveil-direct-map-guest")
            .expect("mkdtemp");
        let root = tmp.as_str();
        std::fs::create_dir_all(format!("{root}/proc")).expect("proc dir");
        let list = [
            "ffffffff9a01b000 t init_top_pgt\n",
            "ffffffff9c234000 d page_offset_base\n",
            "ffffffff9c234008 d sme_me_mask\n",
        ];
        let list: String = list
            .into_iter()
            .filter(|line| symbol.is_empty() || !line.contains(symbol))
            .collect();
        for (name, text) in [
            ("meta.txt", "arch=x86_64\nrelease=7.2.13\neuid=0\n"),
            (
                "proc/iomem",
                "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n",
            ),
            (
                "proc/cpuinfo",
                "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
            ),
            ("proc/kallsyms", list.as_str()),
        ] {
            std::fs::write(format!("{root}/{name}"), text).expect(name);
        }
        tmp
    }

    #[test]
    fn the_inputs_of_a_walk_print_no_address() {
        use crate::platform::reader::open_evidence_reader;
        let guest = guest_without("");
        let reader = open_evidence_reader(guest.as_str()).expect("reader opens");
        let inputs = resolve_inputs(&reader).expect("resolves");
        let fixed = fixed_places(&reader, &inputs.places);
        let shown = format!("{inputs:?} {fixed:?}");
        assert!(!shown.contains("ram"), "{shown}");
        // Only the number of levels.
        let digits = shown.chars().filter(char::is_ascii_digit);
        assert_eq!(digits.collect::<String>(), "4", "{shown}");
    }

    #[test]
    fn a_missing_symbol_refuses_without_safe_source() {
        // Never a walk with a null address for the probe.
        use crate::platform::reader::open_evidence_reader;
        for symbol in ["init_top_pgt", "page_offset_base", "sme_me_mask"] {
            let guest = guest_without(symbol);
            let reader = open_evidence_reader(guest.as_str()).expect("reader opens");
            let refusal = resolve_inputs(&reader).expect_err(symbol);
            assert_eq!(refusal.reason, "no-safe-source", "{symbol}");
            assert!(refusal.detail.ends_with(&format!(" missing: {symbol}")));
        }
    }

    #[test]
    fn captured_gap_lines_carry_sizes_without_slot_endpoints() {
        // Faulted and capped captures persist gap sizes and reasons
        // only: absolute slot endpoints (guest frame numbers) never
        // reach session evidence. Fails while gap lines print
        // absolute [start,end) endpoints.
        use crate::platform::reader::open_evidence_reader;
        use crate::platform::test_support::TestDir;
        let tmp = TestDir::create("memveil-direct-map-gaplines").expect("mkdtemp");
        let root = tmp.as_str();
        std::fs::create_dir_all(format!("{root}/proc")).expect("proc dir");
        std::fs::write(
            format!("{root}/meta.txt"),
            "arch=x86_64\nrelease=7.2.13\neuid=0\n",
        )
        .expect("meta");
        std::fs::write(
            format!("{root}/proc/iomem"),
            "00100000-1100000fffff : System RAM\n",
        )
        .expect("iomem");
        std::fs::write(
            format!("{root}/proc/cpuinfo"),
            "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
        )
        .expect("cpuinfo");
        std::fs::write(
            format!("{root}/proc/kallsyms"),
            "ffffffff9a01b000 t init_top_pgt\n\
            ffffffff9c234000 d page_offset_base\n\
            ffffffff9d345000 d sme_me_mask\n",
        )
        .expect("kallsyms");
        let reader = open_evidence_reader(root).expect("reader opens");
        // A faulted chunk inside a capped sweep: both the faulted
        // gap and the over-budget remainder emit evidence.
        let mut backend = FixtureBackend {
            outcome: TraversalOutcome {
                counts: ClassCounts {
                    slots_4k: TRAVERSAL_MAX_SLOTS - 4096,
                    leaves_2m: 0,
                    leaves_1g: 0,
                    unmapped: 0,
                    marked: 0,
                },
                visited_slots: TRAVERSAL_MAX_SLOTS - 4096,
                range_slots: TRAVERSAL_MAX_SLOTS,
                gaps: vec![TraversalGap {
                    start_slot: 4096,
                    end_slot: 8192,
                    reason: "chunk-read-failed".to_string(),
                }],
                wall_ms: 9,
                complete: false,
                start_ns: 0,
                end_ns: 0,
                ..TraversalOutcome::default()
            },
        };
        let mut clock = crate::capture::collector::script::ScriptClock::new();
        clock.step = 8_000_000;
        clock.add(1_000);
        let (record, _) = capture_traversal(
            &reader,
            &mut backend,
            "none",
            "direct-map-baseline",
            &mut clock,
            &mut SweepControl {
                budget: TRAVERSAL_BUDGET,
                stopped: &mut || false,
                kinds: true,
            },
        );
        assert_eq!(
            record.gap_evidence,
            [
                "direct-map-baseline: sweep retries: 2 (chunk-read-failed, chunk-read-failed)",
                "direct-map-baseline: gaps: 2 (chunk-read-failed, over-budget), up to 2048 GiB",
            ]
        );
    }
}
