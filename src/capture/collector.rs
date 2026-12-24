// SPDX-License-Identifier: GPL-3.0-or-later
//! Attempt collector: kernel records to finalized capture.
//!
//! Transactional start, precedence-ordered poll loop with
//! admission latches, the normal and error close-out machines,
//! loss accounting identities, closing serialization, and
//! session assembly. The core is generic over four source
//! traits, so the scripted matrix drives the real close-out,
//! writer, and session bytes without a kernel; live adapters
//! wrap the statically linked loader sessions.
//!
//! This module owns the `KernelSource`, `ClockSource`, and
//! `SignalSource` traits plus the platform `impl` blocks. The
//! writer surface (`WriterSource` and its outcome shapes) lives
//! in the live writer module and is reused here, not redefined.
//! Poll batches carry raw payload bytes: the ring yields items
//! directly, so there is no bridge frame header to decode.
//!
//! The scripted test harness is in this module too.

use super::block_facts::BlockReading;
use super::budget::{BudgetLoader, BudgetVerdict, enter_loader};
use super::buffer_ledger::{
    BuffersInput as BuffersLedgerInput, resolve_buffers as resolve_buffers_ledger,
};
use super::correlation::{CorrelationRegistry, empty_relation_under_loss};
use super::direct_map;
use super::dma::{
    DMA_NATIVE_COUNTERS, DmaCapture, DmaCloseHealth, DmaKernel, NativeDma, build_dma_coverage,
    build_unavailable_dma_coverage, encode_dma_control,
};
use super::dma_ledger::{
    BounceAttempt as DmaBounceAttempt, OpInput as DmaOpInput, QueueInput as DmaQueueInput,
    ResolvedOperations as DmaResolvedOperations, ResolvedQueues as DmaResolvedQueues,
    admit_dma_hooks, resolve_dma_operations, resolve_dma_queues,
};
use super::exposure_census::{SWEEP_SOURCE_ID, SweepInput, sweep_census};
use super::exposure_context_scan as context_scan;
use super::host::{
    HostCapture, HostCaptureData, HostCloseHealth, HostCounters, HostKernel, HostLoader,
    HostReadiness, build_host_coverage, build_host_objects, build_unavailable_host_coverage,
    encode_host_control, host_counter_count, host_fallback_status,
};
use super::journal_capture::{JournalCapture, JournalKernel, encode_journal_control};
use super::journal_kernel::JournalKernel as NativeJournalKernel;
use super::lifecycle::{
    CP_KIND_COPY, CP_LEN, CP_REASON_BOUNDS, CP_REASON_LAYOUT, CP_REASON_MASK_READ, CP_REASON_SHIFT,
    CP_REASON_SLOT_READ, DecodedCopy, DecodedLifecycle, HOOK_BOUNCE, HOOK_MAP_OUTER,
    HOOK_MAP_OUTER_ENTER, HOOK_MAP_RESULT, HOOK_RELEASE, HOOK_SYNC_CPU, HOOK_SYNC_DEVICE,
    HOOK_UNMAP, LC_LEN, copy_unknown_reason_name, decode_copy, decode_lifecycle,
    normalize_copy_event, normalize_lifecycle_event,
};
use super::lifetime_resolver::{
    CensusWindow, JournalCorroboration, ResolvedLifetimes, ResolverInput, resolve_lifetimes,
};
use super::lifetimes::{
    LIFETIMES_SOURCE_ID, LifetimesCapture, LifetimesCloseHealth, LifetimesKernel, NativeLifetimes,
    build_lifetimes_coverage, build_unavailable_lifetimes_coverage, encode_lifetimes_control,
};
use super::live::WriterSource;
use super::liveness::{
    LIVENESS_GUARD_NS, LivenessLoss, LivenessTally, LivenessVerdict, evaluate_liveness, sat_add_u64,
};
use super::mapping_scan::{
    CoverageCtx, MappingInputs, MappingStored, SourceRead, build_coverage,
    build_unavailable_coverage, project_facts, read_inputs, scan,
};
use super::normalize::{
    DecodedAttempt, DeviceTable, NormalizedAttempt, PAYLOAD_LEN, decode_payload, is_pci_scope,
    normalize_attempt, selection_matches,
};
use super::page_ledger;
use super::pools::{
    NormalizedPoolSample, POOL_SWIOTLB_ALLOCATOR, POOL_SWIOTLB_POOL_ID, POOL_SWIOTLB_UNIT,
    POOL_UNTRACKED, pool_sample_pressured, sample_default_pool,
};
use super::stop::{STOP_BUDGET_MS, StopController, StopEvidence};
use super::writer::CommittedStream;
use crate::capture::buffers::{
    BUFFERS_NATIVE_COUNTERS, BuffersCapture, BuffersCloseHealth, BuffersKernel, BuffersScope,
    NativeBuffers, build_buffers_coverage, build_unavailable_buffers_coverage,
    encode_buffers_control,
};
use crate::model::encode::{EncodeError, canonical_commitment, encode_event_line, encode_session};
use crate::model::event::{BounceAttempt, CounterSnapshot, Event, Gap, PoolSample};
use crate::model::exposure::{
    AGGREGATE, BASELINE, ChannelQuality, CoverageSource, DETAIL, ExposureFact, TERMINAL,
};
use crate::model::fingerprint::GuestFacts;
use crate::model::report::{LIFECYCLE_LOWER_BOUND_LABEL, verdict_for_session};
use crate::model::session::{
    Capability, Channel, DeviceEntry, EvidenceItem, MAX_BASELINE_SAMPLES, MAX_EVIDENCE_ITEMS,
    Session,
};
use crate::model::sharing::Sharing;
use crate::model::validate::format_u64;
use crate::platform::block_stack::read_block_stack;
use crate::platform::clock::MonoClock;
use crate::platform::dm_table::tables;
use crate::platform::evidence::GuestInfo;
use crate::platform::hash::sha256_hex;
use crate::platform::narrow::{encode_offsets_table, validate_table_extents};
use crate::platform::outcome::OpOut;
use crate::platform::reader::{fs_type_name, is_valid_utf8, open_evidence_reader, read_evidence};
use crate::platform::runtime::embedded_object;
use crate::platform::signal::{LiveSignalSource, SignalOut};

/// The coverage reason of a scan that had not ended at a checkpoint.
const UNENDED_REASON: &str = "channel-not-recorded";
/// The evidence line beside that reason.
const UNENDED_SCAN: &str = "the scan had not ended when this checkpoint was written";
/// Why a copy loss has no count, when another rule is named already.
const COPIES_MISSING_LABEL: &str = "; copies missing, loss unknown (map->copy)";

/// Clean finalized exit.
pub const EXIT_OK: i64 = 0;
/// Error exit.
pub const EXIT_ERROR: i64 = 1;
/// Invalid-input exit.
pub const EXIT_INVALID: i64 = 2;
/// Refusal exit.
pub const EXIT_REFUSAL: i64 = 3;
/// Partial (strict) exit.
pub const EXIT_PARTIAL: i64 = 4;

/// Identity budget shared with the reader's tracked-id cap:
/// the writer stops while the next record still fits, so
/// finalized captures always pass admission.
pub const MAX_OPS: u64 = 4194304;
/// Close-out drain poll bound.
pub const DRAIN_MAX_POLLS: i64 = 100000;
/// Close-out drain time bound in seconds.
pub const DRAIN_MAX_S: i64 = 30;
/// Confirm-phase poll bound.
pub const CONFIRM_POLLS: i64 = 100;
/// Stable-pair attempts per cut.
pub const STABLE_PAIRS: i64 = 10;
/// End-pair advance attempts.
pub const ADVANCE_MAX: i64 = 1000;
/// Poll quantum in milliseconds.
pub const POLL_QUANTUM_MS: i64 = 100;
/// Settle sleep in milliseconds.
pub const SETTLE_MS: i64 = 100;
/// Pool sample cadence in nanoseconds.
pub const POOL_SAMPLE_INTERVAL_NS: u64 = 1000000000;
/// Routine periodic pool sample cap.
pub const POOL_PERIODIC_MAX: i64 = 4096;
/// Post-cap pressurized pool sample cap.
pub const POOL_POSTCAP_MAX: i64 = 64;

/// Counter slot: observed records.
pub const CNT_OBSERVED: usize = 0;
/// Counter slot: observed bytes.
pub const CNT_OBSERVED_BYTES: usize = 1;
/// Counter slot: emitted records.
pub const CNT_EMITTED: usize = 2;
/// Counter slot: emitted bytes.
pub const CNT_EMITTED_BYTES: usize = 3;
/// Counter slot: submit failures.
pub const CNT_SUBMIT_FAIL: usize = 4;
/// Counter slot: wrap/coverage flags.
pub const CNT_FLAGS: usize = 5;
/// Detail reason cap in chars (session schema maxLength).
pub const DETAIL_REASON_MAX_CHARS: usize = 512;

/// Flag: observed count wrapped.
pub const FLAG_OBSERVED_WRAP: u64 = 1;
/// Flag: observed bytes wrapped.
pub const FLAG_OBSERVED_BYTES_WRAP: u64 = 2;
/// Flag: emitted count wrapped.
pub const FLAG_EMITTED_WRAP: u64 = 4;
/// Flag: emitted bytes wrapped.
pub const FLAG_EMITTED_BYTES_WRAP: u64 = 8;
/// Flag: submit-fail count wrapped.
pub const FLAG_SUBMIT_WRAP: u64 = 16;
/// Flag: byte coverage void.
pub const FLAG_BYTE_COVERAGE: u64 = 32;
/// Flag: argument count mismatch.
pub const FLAG_ARGCNT: u64 = 64;

/// BPF map type array.
pub const MAP_TYPE_ARRAY: u32 = 2;
/// BPF map type ringbuf.
pub const MAP_TYPE_RINGBUF: u32 = 27;
/// Detail scope text cap in code points.
pub const DETAIL_SCOPE_MAX: usize = 256;

/// Mapping-release relation scope text.
const CORR_SCOPE_MAPPING: &str = "mapping and release pairing";
/// Copy-attribution relation scope text.
const CORR_SCOPE_COPY: &str = "copy attribution";
/// Sync-attribution relation scope text.
const CORR_SCOPE_SYNC: &str = "sync attribution";
/// Read cap of the module list, about 100 bytes per module.
const MODULES_CAP: usize = 1 << 20;
/// Poll staging capacity in bytes.
const POLL_CAPACITY: u32 = 65536;

/// One map geometry answer (valid only when ok).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeomOut {
    /// True when the geometry read.
    pub ok: bool,
    /// BPF map type.
    pub map_type: u32,
    /// Key size in bytes.
    pub key_size: u32,
    /// Value size in bytes.
    pub value_size: u32,
    /// Entry count (ring bytes for ring buffers).
    pub max_entries: u32,
    /// Failure detail; empty on success.
    pub message: String,
}

/// One poll outcome: timeout, batch, short, or error.
///
/// kind in {"timeout", "batch", "short", "error"}.
/// batch carries raw payload bytes; short carries required.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PollOut {
    /// Outcome kind.
    pub kind: String,
    /// Raw payload bytes on batch.
    pub frame: Vec<u8>,
    /// Required capacity on short.
    pub required: u32,
    /// Failure detail; empty unless error.
    pub message: String,
}

/// One stats read (counters valid only when ok).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatsOut {
    /// True when the stats read.
    pub ok: bool,
    /// Ring items consumed.
    pub received: u64,
    /// Decoded frames handed out.
    pub delivered: u64,
    /// Staged-but-undecoded items.
    pub staged: u64,
    /// Consumed items the decoder rejected.
    pub malformed: u64,
    /// Kernel-side drops observed.
    pub dropped: u64,
    /// Failure detail; empty on success.
    pub message: String,
}

/// One full 6-entry counter read (vals valid when ok).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapOut {
    /// True when the counters read.
    pub ok: bool,
    /// Six counter values in slot order.
    pub vals: Vec<u64>,
    /// Failure detail; empty on success.
    pub message: String,
}

/// Summed program recursion misses (counts valid when ok).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MissOut {
    /// True when the misses read.
    pub ok: bool,
    /// Summed misses of the unconditional emitters (the
    /// lifecycle-only path excludes the outer programs like
    /// the copy-detail sum below).
    pub count: u64,
    /// Failure detail; empty on success.
    pub message: String,
    /// Subset of count skipped by the attempt (channel 0) programs.
    pub attempt: u64,
    /// True when the exact copy detail below is valid.
    pub has_copy_detail: bool,
    /// True when the lifecycle program detail below is valid
    /// (lifecycle channel present and identified; independent
    /// of the copy channel).
    pub has_lc_detail: bool,
    /// Bounce-entry misses.
    pub bounce: u64,
    /// Bounce-exit misses.
    pub exit_misses: u64,
    /// Sync-device misses.
    pub sync_device: u64,
    /// Sync-cpu misses.
    pub sync_cpu: u64,
    /// Map-result misses.
    pub lc_map: u64,
    /// Outer-map entry misses.
    pub lc_outer_enter: u64,
    /// Outer-map misses.
    pub lc_outer: u64,
    /// Unmap misses.
    pub lc_unmap: u64,
    /// Release-hook misses (silent probe; excluded from loss sums).
    pub lc_release: u64,
    /// Deferred copies.
    pub deferred: u64,
    /// Recovered copies.
    pub recovered: u64,
    /// Copy-detail failure with attempt still valid; empty when none.
    pub detail_error: String,
}

/// Loader session surface behind scriptable outcomes.
///
/// Channel 0 is the attempt object; channels 1 and 2 are
/// the lifecycle and copy objects when present. The
/// unindexed map_info/read_full address channel 0; stats
/// sums across present channels on the live path (scripted
/// kernels return their script) while the _at variants
/// read one channel exactly.
pub trait KernelSource {
    /// Open every present channel or none.
    fn open_session(&mut self) -> OpOut;
    /// Load every present channel.
    fn load(&mut self) -> OpOut;
    /// After load: `shared` when copy and sync records name their mapping,
    /// else `unavailable: <reason>`; empty when the source does not say.
    fn copy_attribution(&self) -> String {
        String::new()
    }
    /// Channel-0 geometry of one map.
    fn map_info(&mut self, name: &str) -> GeomOut;
    /// One channel's geometry of one map.
    fn map_info_at(&mut self, channel: i64, name: &str) -> GeomOut;
    /// Write the channel-0 offset table with read-back verify.
    fn install_offsets(&mut self, table: &[u8]) -> OpOut;
    /// Attach every present channel or none.
    fn attach(&mut self) -> OpOut;
    /// Start every attached channel at once; nothing is recorded or
    /// counted before this, and misses count from here.
    fn open_gate(&mut self) -> OpOut;
    /// Write the copy fallback armed slot (copy channel only).
    fn set_copy_armed(&mut self, armed: bool) -> OpOut;
    /// Poll one batch with a staging capacity.
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut;
    /// Summed stats across present channels.
    fn stats(&mut self) -> StatsOut;
    /// One channel's stats.
    fn stats_at(&mut self, channel: i64) -> StatsOut;
    /// Channel-0 full counter read.
    fn read_full(&mut self) -> SnapOut;
    /// One channel's full counter read.
    fn read_full_at(&mut self, channel: i64) -> SnapOut;
    /// Present channel count.
    fn channel_count(&self) -> i64;
    /// Detach every present channel.
    fn detach(&mut self) -> OpOut;
    /// Runs the kernel skipped (trampoline recursion), summed.
    fn recursion_misses(&mut self) -> MissOut;
    /// Release everything; idempotent.
    fn close(&mut self) -> OpOut;
}

/// Monotonic nanoseconds plus settle sleeps.
pub trait ClockSource {
    /// Monotonic now in nanoseconds.
    fn now(&mut self) -> u64;
    /// Sleep `ms` milliseconds.
    fn sleep_ms(&mut self, ms: i64);
}

impl ClockSource for MonoClock {
    fn now(&mut self) -> u64 {
        MonoClock::now(self)
    }

    fn sleep_ms(&mut self, ms: i64) {
        MonoClock::sleep_ms(self, ms)
    }
}

/// Stop-signal source: setup plus none/pending/error checks.
pub trait SignalSource {
    /// Install the source; out.ok false refuses the run.
    fn setup(&mut self) -> OpOut;
    /// Check for a pending stop signal.
    fn check(&mut self) -> SignalOut;
}

impl SignalSource for LiveSignalSource {
    fn setup(&mut self) -> OpOut {
        LiveSignalSource::setup(self)
    }

    fn check(&mut self) -> SignalOut {
        LiveSignalSource::check(self)
    }
}

/// Everything run() needs beyond the sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectorConfig {
    /// Capture duration in seconds.
    pub duration_s: u64,
    /// Events budget in bytes.
    pub max_events_bytes: u64,
    /// Output capture directory.
    pub output: String,
    /// Admitted profile id.
    pub profile_id: String,
    /// Admission grade.
    pub grade: String,
    /// Producer pid.
    pub pid: i64,
    /// Probed dev_name offset.
    pub off_loc: i64,
    /// Probed size offset.
    pub off_size: i64,
    /// Probed force offset.
    pub off_force: i64,
    /// Probed dynamic-data floor.
    pub off_fixed_end: i64,
    /// True when the attempt ring size binds.
    pub has_ring_bytes: bool,
    /// Bound attempt ring size.
    pub ring_bytes: u32,
    /// True when a boot id was reported.
    pub has_boot_id: bool,
    /// Boot identity.
    pub boot_id: String,
    /// Guest evidence.
    pub guest: GuestInfo,
    /// Admission evidence items.
    pub evidence: Vec<EvidenceItem>,
    /// True when pool sampling runs.
    pub has_pool_sample: bool,
    /// Evidence root for pool counters.
    pub pool_root: String,
    /// True when the lifecycle channel runs.
    pub has_lifecycle: bool,
    /// Bound lifecycle ring size.
    pub lifecycle_ring_bytes: u32,
    /// True when the copy channel runs.
    pub has_copy: bool,
    /// Bound copy ring size.
    pub copy_ring_bytes: u32,
    /// True when the conversion journal channel runs.
    pub has_journal: bool,
    /// True when the journal is the only channel (no attempt source).
    pub journal_only: bool,
    /// True when bounded journal caller processing runs.
    pub journal_callers: bool,
    /// Journal source profile identity.
    pub journal_profile: String,
    /// Evidence class the journal profile declares.
    pub journal_evidence_class: String,
    /// True when a device filter selects.
    pub has_device_filter: bool,
    /// Device selector.
    pub device_filter: String,
    /// True when attempt loss counts are a lower bound
    /// (the live check saw skipped programs go uncounted).
    pub attempt_loss_lower_bound: bool,
    /// Reason suffix for that bound, from the live check.
    pub attempt_loss_reason: String,
    /// True when the run must exit 4 unless the record
    /// verdict is complete (--strict).
    pub strict: bool,
    /// Admitted census cell; empty disables the sweep.
    ///
    /// The run path sets this from the guest verdict after
    /// refusing unmapped cells, so a non-empty value is the
    /// sweep's admission token: assembly sweeps if and only
    /// if it is set. Direct construction without it records
    /// no census.
    pub census_cell: String,
    /// Admitted mapping cell; empty disables the scan.
    ///
    /// Same admission-token contract as the census cell:
    /// close scans if and only if it is set.
    pub mapping_cell: String,
    /// Evidence root override for mapping reads.
    ///
    /// Empty reads the live host; tests point it at
    /// fixture roots. Mirrors the pool root.
    pub mapping_root: String,
    /// Admitted context cell; empty disables the resample.
    ///
    /// Same admission-token contract as the census
    /// cell: the open sample, resamples, and close
    /// sample run if and only if it is set.
    pub context_cell: String,
    /// Evidence root override for context reads.
    ///
    /// Empty reads the live host; tests point it at
    /// fixture roots. Mirrors the mapping root.
    pub context_root: String,
    /// Evidence root override for direct-map traversal
    /// reads (iomem, cpuinfo, kallsyms).
    ///
    /// Empty reads the live host; tests point it at
    /// fixture roots. Mirrors the mapping root.
    pub direct_map_root: String,
    /// Evidence root of the guest facts; `None` records none.
    pub guest_facts_root: Option<String>,
    /// True when the attempt channel runs.
    ///
    /// Exposure-only runs set this false: startup skips the
    /// kernel open, load, map checks, and attach, the poll
    /// loop sleeps instead of polling rings, and close
    /// skips detach, drain, and snapshots. Pool sampling,
    /// checkpoints, journal, the census and mapping
    /// scans, and the context resample still run.
    /// Defaults true: every existing construction
    /// attaches.
    pub has_attempt: bool,
    /// True when the lifetimes channel runs.
    pub has_lifetimes: bool,
    /// Admitted lifetimes cell; empty disables the channel.
    ///
    /// Same admission-token contract as the census cell:
    /// prepare, attach, poll, and assembly run if and only
    /// if it is set.
    pub lifetimes_cell: String,
    /// Lifetimes source profile identity.
    pub lifetimes_profile: String,
    /// True when the dma channel runs.
    pub has_dma: bool,
    /// Admitted dma cell; empty disables the channel.
    ///
    /// Same admission-token contract as the lifetimes
    /// cell: prepare, attach, poll, and assembly run if
    /// and only if it is set.
    pub dma_cell: String,
    /// Dma source profile identity.
    pub dma_profile: String,
    /// True when the buffers channel runs.
    pub has_buffers: bool,
    /// Admitted buffers cell; empty disables the channel.
    ///
    /// Same admission-token contract as the dma cell:
    /// prepare, attach, poll, scan, and assembly run if
    /// and only if it is set.
    pub buffers_cell: String,
    /// Buffers source profile identity.
    pub buffers_profile: String,
    /// The one host loader this capture admits.
    ///
    /// By construction a capture names at most one: two
    /// host loaders in one capture are unconstructible.
    pub host_loader: super::host::HostLoader,
    /// Admitted host cell; empty disables the channel.
    ///
    /// Same admission-token contract as the lifetimes
    /// cell: prepare, attach, poll, and assembly run if
    /// and only if it is set.
    pub host_cell: String,
    /// Host source profile identity.
    pub host_profile: String,
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: String::new(),
            profile_id: String::new(),
            grade: String::new(),
            pid: 0,
            off_loc: 8,
            off_size: 32,
            off_force: 40,
            off_fixed_end: 41,
            has_ring_bytes: false,
            ring_bytes: 0,
            has_boot_id: false,
            boot_id: String::new(),
            guest: GuestInfo {
                tech: "unknown".to_string(),
                signals: Vec::new(),
                asserted: false,
                conflict: String::new(),
            },
            evidence: Vec::new(),
            has_pool_sample: false,
            pool_root: String::new(),
            has_lifecycle: false,
            lifecycle_ring_bytes: 0,
            has_copy: false,
            copy_ring_bytes: 0,
            has_journal: false,
            journal_only: false,
            journal_callers: false,
            journal_profile: String::new(),
            journal_evidence_class: String::new(),
            has_device_filter: false,
            device_filter: String::new(),
            attempt_loss_lower_bound: false,
            attempt_loss_reason: String::new(),
            strict: false,
            census_cell: String::new(),
            mapping_cell: String::new(),
            mapping_root: String::new(),
            context_cell: String::new(),
            context_root: String::new(),
            direct_map_root: String::new(),
            guest_facts_root: None,
            has_attempt: true,
            has_lifetimes: false,
            lifetimes_cell: String::new(),
            lifetimes_profile: String::new(),
            has_dma: false,
            dma_cell: String::new(),
            dma_profile: String::new(),
            has_buffers: false,
            buffers_cell: String::new(),
            buffers_profile: String::new(),
            host_loader: super::host::HostLoader::None,
            host_cell: String::new(),
            host_profile: String::new(),
        }
    }
}

/// One collector run: exit code + session routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunResult {
    /// Process exit code.
    pub exit_code: i64,
    /// End reason enum.
    pub end_reason: String,
    /// Outcome enum.
    pub outcome: String,
    /// Human diagnostic.
    pub diagnostic: String,
    /// User fix line.
    pub fix: String,
    /// Machine reason code.
    pub code: String,
    /// True when the refusal is uncertainty.
    pub unknown: bool,
    /// True when the failure is trusted evidence.
    pub trusted: bool,
}

/// Upper bound on the reader's tracked identities.
///
/// The reader counts distinct operation, mapping, excused,
/// and copy/sync reference ids; every counted id first
/// appears in one of these persisted events (copies and
/// syncs reference already-seen operations by construction
/// of the reader's checks), and each map contributes at most
/// its operation plus its mapping. Repeats only lower the
/// true count, so this sum never under-counts. Counters stop
/// growing once the gate latches, so the sum cannot overflow.
pub fn identity_estimate(
    persisted_attempt: u64,
    persisted_map: u64,
    persisted_map_ok: u64,
    persisted_unmap: u64,
    persisted_copy: u64,
    persisted_sync: u64,
) -> u64 {
    persisted_attempt
        + persisted_map
        + persisted_map_ok
        + persisted_unmap
        + persisted_copy
        + persisted_sync
}

/// True once the 4194304 identity budget is reached.
///
/// The argument is the estimate plus headroom for the next
/// record; the budget mirrors the reader's tracked-identity
/// cap, so a capture the writer finalizes is one the reader
/// accepts.
pub fn op_limited(identity_room: u64) -> bool {
    identity_room >= MAX_OPS
}

/// Saturating add: overflow pins at MAX (deadline math).
pub fn checked_add(a: u64, b: u64) -> u64 {
    a.saturating_add(b)
}

/// Truncate bytes to limit without splitting a codepoint.
fn cut_utf8(raw: &[u8], limit: usize) -> Vec<u8> {
    let mut n = raw.len().min(limit);
    while n > 0 && (raw[n - 1] & 0xC0) == 0x80 {
        n -= 1;
    }
    raw[..n].to_vec()
}

/// Bound evidence text; invalid UTF-8 becomes empty.
pub fn truncate_text(text: &str, limit: usize) -> String {
    let cut = cut_utf8(text.as_bytes(), limit);
    String::from_utf8(cut).unwrap_or_default()
}

/// True when two consecutive full reads agree exactly.
pub fn stable_cut(first: &[u64], second: &[u64]) -> bool {
    if first.len() != 6 || second.len() != 6 {
        return false;
    }
    for i in 0..6 {
        if first[i] != second[i] {
            return false;
        }
    }
    true
}

/// No count-channel wrap flags (byte coverage is separate).
pub fn epoch_flags_clear(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    let flags = vals[CNT_FLAGS];
    if flags & FLAG_OBSERVED_WRAP != 0 {
        return false;
    }
    if flags & FLAG_EMITTED_WRAP != 0 {
        return false;
    }
    if flags & FLAG_SUBMIT_WRAP != 0 {
        return false;
    }
    true
}

/// observed == emitted + submit_fail without wraparound.
pub fn count_identity(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    let observed = vals[CNT_OBSERVED];
    let emitted = vals[CNT_EMITTED];
    let failed = vals[CNT_SUBMIT_FAIL];
    if emitted > u64::MAX - failed {
        return false;
    }
    observed == emitted + failed
}

/// observed_bytes covers emitted_bytes (no silent loss).
pub fn byte_identity(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    vals[CNT_OBSERVED_BYTES] >= vals[CNT_EMITTED_BYTES]
}

/// All five availability rows valid (section 1.2 matrix).
pub fn counters_valid(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    let flags = vals[CNT_FLAGS];
    if flags & FLAG_OBSERVED_WRAP != 0 {
        return false;
    }
    if flags & FLAG_OBSERVED_BYTES_WRAP != 0 {
        return false;
    }
    if flags & FLAG_EMITTED_WRAP != 0 {
        return false;
    }
    if flags & FLAG_EMITTED_BYTES_WRAP != 0 {
        return false;
    }
    if flags & FLAG_SUBMIT_WRAP != 0 {
        return false;
    }
    true
}

/// Byte aggregate coverable: flags fully clear + identity.
pub fn byte_coverage_valid(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    if vals[CNT_FLAGS] != 0 {
        return false;
    }
    byte_identity(vals)
}

/// True when submit_fail is readable (no submit wrap).
pub fn submit_valid(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    vals[CNT_FLAGS] & FLAG_SUBMIT_WRAP == 0
}

/// True when all six slots are zero.
pub fn all_zero(vals: &[u64]) -> bool {
    if vals.len() != 6 {
        return false;
    }
    for v in vals {
        if *v != 0 {
            return false;
        }
    }
    true
}

fn pair(name: &str, value: &str) -> String {
    format!("{name}=({value})")
}

/// All that a detail loss consists of, by name. The total and the
/// sentence both come from this list, so they cannot differ.
pub type DetailLosses = [(&'static str, u64); 9];

/// Sum of all losses; `None` when it does not fit.
pub fn detail_loss_total(losses: &DetailLosses) -> Option<u64> {
    losses
        .iter()
        .try_fold(0u64, |total, (_, part)| total.checked_add(*part))
}

/// Strict `detail loss <N> (<9 pairs>)` grammar.
pub fn detail_reason_known(total: u64, losses: &DetailLosses) -> String {
    let pairs: Vec<String> = losses
        .iter()
        .map(|(name, part)| pair(name, &format_u64(*part)))
        .collect();
    let pairs = pairs.join(" ");
    format!("detail loss {} ({pairs})", format_u64(total))
}

/// Strict `detail loss unknown (<cause>; known: ...)` grammar.
#[allow(clippy::too_many_arguments)]
pub fn detail_reason_unknown(
    cause: &str,
    submit_fail: &str,
    malformed: &str,
    dropped: &str,
    recursion_missed: &str,
    size_omitted: u64,
    duration_omitted: u64,
    signal_omitted: u64,
    rejected: u64,
    write_failed: u64,
) -> String {
    let mut pairs = pair("submit_fail", submit_fail);
    pairs += &format!(" {}", pair("malformed", malformed));
    pairs += &format!(" {}", pair("dropped", dropped));
    pairs += &format!(" {}", pair("recursion_missed", recursion_missed));
    pairs += &format!(" {}", pair("size_omitted", &format_u64(size_omitted)));
    pairs += &format!(
        " {}",
        pair("duration_omitted", &format_u64(duration_omitted))
    );
    pairs += &format!(" {}", pair("signal_omitted", &format_u64(signal_omitted)));
    pairs += &format!(" {}", pair("rejected", &format_u64(rejected)));
    pairs += &format!(" {}", pair("write_failed", &format_u64(write_failed)));
    format!("detail loss unknown ({cause}; known: {pairs})")
}

/// Aggregate reason: present or absent with cause.
pub fn aggregate_reason(present: bool, cause: &str) -> String {
    if present {
        return "counter snapshots present (valid cut, identity holds, coverage valid)".to_string();
    }
    format!("counter snapshots absent ({cause})")
}

/// Environment mode enum for guest evidence.
pub fn env_mode_for(guest: &GuestInfo) -> String {
    if guest.tech == "snp" {
        return "sev_snp".to_string();
    }
    if guest.tech == "tdx" {
        return "tdx".to_string();
    }
    if guest.tech == "sev-classic" {
        return "sev".to_string();
    }
    if guest.tech == "ordinary" {
        return "none".to_string();
    }
    "unknown".to_string()
}

/// Detection enum for guest evidence.
pub fn detection_for(guest: &GuestInfo) -> String {
    if !guest.conflict.is_empty() {
        return "conflicting".to_string();
    }
    if guest.tech == "unknown" {
        return "unverified".to_string();
    }
    "kernel_reported".to_string()
}

/// One capture run: state machine over injected sources.
///
/// Sources arrive per call (never stored), so scripted
/// harnesses keep ownership for post-run assertions.
/// Buckets are exact u64 tallies; the latch and result
/// state follow the section 2 rules.
pub struct Collector {
    cfg: CollectorConfig,
    stop_reason: String,
    result_state: String,
    unknown_cause: String,
    persisted: u64,
    persisted_attempt: u64,
    persisted_map: u64,
    persisted_map_ok: u64,
    persisted_bounced_bytes: u64,
    bounced_overflowed: bool,
    persisted_unmap: u64,
    /// The map and unmap lines of DMA calls among them.
    persisted_dma: u64,
    persisted_copy: u64,
    persisted_sync: u64,
    persisted_sum: u64,
    size_omitted: u64,
    duration_omitted: u64,
    signal_omitted: u64,
    rejected: u64,
    unknown_copy_first: String,
    unknown_copy_slot_read: u64,
    unknown_copy_mask_read: u64,
    unknown_copy_bounds: u64,
    unknown_copy_layout: u64,
    unknown_copy_shift: u64,
    filtered: u64,
    filter_matched: bool,
    write_failed: u64,
    max_persisted_ts: u64,
    start_ns: u64,
    max_snap_ts: u64,
    next_seq: u64,
    checkpoint_generation: u64,
    checkpoint_failures: u64,
    checkpoint_next_ns: u64,
    checkpoint_next_seq: u64,
    committed_stream: CommittedStream,
    table: DeviceTable,
    session_id: String,
    t_close: u64,
    end_ns: u64,
    start_vals: Vec<u64>,
    end_vals: Vec<u64>,
    has_end_cut: bool,
    start_vals_lc: Vec<u64>,
    end_vals_lc: Vec<u64>,
    has_end_cut_lc: bool,
    start_vals_cp: Vec<u64>,
    end_vals_cp: Vec<u64>,
    has_end_cut_cp: bool,
    /// True once a start snapshot pair anchors the
    /// baseline (attempt startup only): without it the
    /// session carries no baseline_start_ns instead of
    /// a zero stamp that never measured anything.
    has_start_pair: bool,
    start_pair_ts: u64,
    end_pair_ts: u64,
    stats_start: StatsOut,
    stats_drain: StatsOut,
    stats_final: StatsOut,
    has_final_stats: bool,
    recursion_missed: u64,
    attempt_missed: u64,
    attempt_known: bool,
    attempt_post_snapshot: bool,
    attempt_void_cause: String,
    /// An attempt-arm frame dropped before
    /// persist+tap (bad-UTF8 name, non-fatal
    /// normalize rejection). Copy and lifecycle
    /// drops never set it: only the attempt arm
    /// feeds the dma join, so only its drops void
    /// the settled stream.
    attempt_dropped: bool,
    has_recursion: bool,
    rec_has_detail: bool,
    rec_has_lc_detail: bool,
    rec_bounce: u64,
    rec_exit: u64,
    rec_sync_device: u64,
    rec_sync_cpu: u64,
    rec_lc_map: u64,
    rec_lc_outer_enter: u64,
    rec_lc_outer: u64,
    rec_lc_unmap: u64,
    rec_lc_release: u64,
    misses_unstable_lc: bool,
    misses_unstable_cp: bool,
    rec_deferred: u64,
    rec_recovered: u64,
    stats_start_ch0: StatsOut,
    stats_final_ch0: StatsOut,
    stats_start_lc: StatsOut,
    stats_final_lc: StatsOut,
    stats_start_cp: StatsOut,
    stats_final_cp: StatsOut,
    registry: CorrelationRegistry,
    /// Copy-ring records whose mapping's map record is not drained yet;
    /// released when it is, else persisted unpaired at the hold bound or
    /// when the poll loop ends.
    held: std::collections::VecDeque<HeldCopy>,
    /// The kernel source's copy attribution report, for provenance.
    copy_attribution: String,
    closing_error: bool,
    snapshots_present: bool,
    attach_ns: u64,
    detach_ns: u64,
    ready_ns: u64,
    workload: Option<super::workload::WorkloadTracker>,
    detach_begin_ns: u64,
    attempt_attach_done_ns: u64,
    attempt_detach_begin_ns: u64,
    secondary_causes: Vec<String>,
    signal_error: String,
    output_fs: String,
    pool_final: NormalizedPoolSample,
    pool_final_ts: u64,
    pool_has_final: bool,
    mapping: Option<MappingStored>,
    context: Option<context_scan::ContextStored>,
    /// Block stack read with the open context sample.
    context_block: Option<BlockReading>,
    direct_map: Option<direct_map::DirectMapStored>,
    /// Stop signal read during the opening sweep, for the poll loop.
    early_stop: Option<SignalOut>,
    /// First and end slot that the opening and the closing sweep read.
    swept: [Option<(u64, u64)>; 2],
    /// RAM slots before the sweeps, for a recording without them.
    ram_slots: Option<(u64, u64)>,
    /// Direct map's base. Memory only: never stored, logged or shown.
    lifetimes_base: Option<u64>,
    /// Who shared, by stack key.
    sharers: super::sharer::Sharers,
    guest_facts: Option<GuestFacts>,
    context_records: Vec<context_scan::TickRecord>,
    context_samples: u64,
    context_next_ts: u64,
    context_outer_bounded: bool,
    pool_ok: bool,
    pool_reason: String,
    /// The latest sample had no usable peak.
    pool_untracked: bool,
    pool_next_ts: u64,
    pool_periodic: i64,
    pool_periodic_capped: bool,
    pool_postcap: i64,
    pool_postcap_capped: bool,
    stop_ctl: StopController,
    /// Where the ready line goes; stdout when unset.
    ready_out: Option<Box<dyn std::io::Write>>,
    stop_drained: i64,
    stop_drain_busy: bool,
    /// Attempt detach verified ok during close.
    attempt_detach_ok: bool,
    /// The attempt close block (detach, misses, drain,
    /// end cuts, stats, confirm) completed. Only the
    /// normal close sets it, never the error close.
    attempt_close_reconciled: bool,
    /// Confirm-phase batches observed: post-cut
    /// activity, omitted from the stream.
    confirm_batches: u64,
    stop_misuse: bool,
    stop_evidence: StopEvidence,
    has_stop_evidence: bool,
    live: LivenessTally,
    journal_data: JournalCapture,
    journal_counts: Vec<u64>,
    journal_readable: bool,
    journal_done: bool,
    lifetimes_data: LifetimesCapture,
    lifetimes_counts: Vec<u64>,
    lifetimes_close: LifetimesCloseHealth,
    lifetimes_done: bool,
    lifetimes_resolved: Option<ResolvedLifetimes>,
    lifetimes_emit_failed: bool,
    dma_data: DmaCapture,
    dma_counts: Vec<u64>,
    dma_close: DmaCloseHealth,
    dma_done: bool,
    dma_queues_resolved: Option<DmaResolvedQueues>,
    dma_ops_resolved: Option<DmaResolvedOperations>,
    dma_emit_failed: bool,
    buffers_data: BuffersCapture,
    buffers_counts: Vec<u64>,
    buffers_close: BuffersCloseHealth,
    buffers_done: bool,
    buffers_resolved: Option<super::buffer_ledger::ResolvedBuffers>,
    buffers_emit_failed: bool,
    host_data: HostCaptureData,
    host_counts: Vec<u64>,
    /// Records the host probe emitted, from the final counters.
    host_emitted: Option<u64>,
    host_close: HostCloseHealth,
    host_done: bool,
    host_emit_failed: bool,
    host_readiness: Option<HostReadiness>,
    #[cfg(test)]
    synthetic_fixture: bool,
    assembling_checkpoint: bool,
    lifetimes_open_ns: u64,
    lifetimes_close_ns: u64,
    dma_open_ns: u64,
    dma_close_ns: u64,
    buffers_open_ns: u64,
    buffers_close_ns: u64,
    buffers_last_scan_ns: u64,
    host_open_ns: u64,
    host_close_ns: u64,
}

/// Bounded admission-close drain budget in nanoseconds.
const JOURNAL_STOP_NS: u64 = 5000000000;
/// Lifetimes records read in one round of the poll loop.
const LIFETIMES_ROUND: usize = 4096;

fn stats_out_blank(ok: bool) -> StatsOut {
    StatsOut {
        ok,
        received: 0,
        delivered: 0,
        staged: 0,
        malformed: 0,
        dropped: 0,
        message: String::new(),
    }
}

/// Shared aggregate-budget gate: derive the loader selection
/// from one config, substitute charge overrides, and evaluate
/// the formula with the live possible-CPU count.
///
/// Collector startup and the test-only budget harness enter
/// here alike, below admission: startup always passes empty
/// overrides (no shipped flag or variable reaches them), and
/// the harness passes its parsed substitutions. Declared
/// per-CPU charges always scale by the live count, never by
/// an override.
/// Canonical loader selection from one config: the gate's
/// admitted set, in dispatch order. Pure flag derivation;
/// charge overrides never change membership.
pub fn select_loaders(cfg: &CollectorConfig) -> Vec<BudgetLoader> {
    let mut selected = Vec::new();
    // A named host loader composes host-only: the attempt
    // family never rides a host capture, so Ordinary
    // selects only when no host loader is named.
    if cfg.has_attempt && matches!(cfg.host_loader, super::host::HostLoader::None) {
        selected.push(BudgetLoader::Ordinary);
    }
    if cfg.has_journal {
        selected.push(BudgetLoader::Journal);
    }
    if cfg.has_lifetimes && !cfg.lifetimes_cell.is_empty() {
        selected.push(BudgetLoader::Lifetimes);
    }
    if cfg.has_dma && !cfg.dma_cell.is_empty() {
        selected.push(BudgetLoader::Dma);
    }
    if cfg.has_buffers && !cfg.buffers_cell.is_empty() {
        selected.push(BudgetLoader::Buffers);
    }
    if !cfg.census_cell.is_empty() && !cfg.journal_only {
        selected.push(BudgetLoader::DirectMap);
    }
    if !cfg.host_cell.is_empty() {
        match cfg.host_loader {
            super::host::HostLoader::Ghcb => selected.push(BudgetLoader::HostGhcb),
            super::host::HostLoader::Tdx => selected.push(BudgetLoader::HostTdx),
            super::host::HostLoader::Vmbus => selected.push(BudgetLoader::HostVmbus),
            super::host::HostLoader::None => {}
        }
    }
    selected
}

/// Startup dispatch list: the selection minus the lazy
/// DirectMap entry (first sweep, not startup), and minus
/// Ordinary under journal-only (the early return never
/// opens the ordinary session).
pub fn startup_loaders(cfg: &CollectorConfig) -> Vec<BudgetLoader> {
    select_loaders(cfg)
        .into_iter()
        .filter(|loader| {
            *loader != BudgetLoader::DirectMap
                && (*loader != BudgetLoader::Ordinary || !cfg.journal_only)
        })
        .collect()
}

/// One startup path: the aggregate-budget guard decision,
/// then loader dispatch in `loaders` order through
/// [`enter_loader`].
///
/// The gate evaluates first; over budget refuses with zero
/// body runs, so no caller can move the guard below a
/// loader entry. Production passes declared charges (empty
/// overrides) with its real loader bodies; the test-only
/// harness passes its parsed substitutions with recording
/// stubs. Charge substitutions arrive evaluated — override
/// parsing stays harness-confined. The diagnostic guard
/// line precedes every marker exactly as before.
pub fn startup_guarded(
    cfg: &CollectorConfig,
    overrides: &[(BudgetLoader, u64)],
    diagnostic: bool,
    sink: &mut dyn std::io::Write,
    loaders: &[BudgetLoader],
    mut body: impl FnMut(BudgetLoader) -> Result<(), String>,
) -> Result<(), String> {
    let verdict = budget_gate(cfg, overrides);
    if diagnostic {
        super::budget::emit_guard(sink, &verdict);
    }
    if !verdict.fit {
        return Err(format!(
            "{}: total {} exceeds ceiling {}",
            super::budget::AGGREGATE_OVER_BUDGET,
            verdict.total,
            verdict.ceiling,
        ));
    }
    for loader in loaders {
        enter_loader(*loader, sink, diagnostic, || body(*loader))?;
    }
    Ok(())
}

pub fn budget_gate(cfg: &CollectorConfig, overrides: &[(BudgetLoader, u64)]) -> BudgetVerdict {
    let selected = select_loaders(cfg);
    let cpus = super::budget::possible_cpus();
    let mut verdict = super::budget::evaluate_budget(&selected, cpus);
    if !overrides.is_empty() {
        let mut total = 0u64;
        for loader in &verdict.loaders {
            let nonpercpu = overrides
                .iter()
                .find(|(id, _)| id == loader)
                .map(|(_, charge)| *charge)
                .unwrap_or_else(|| loader.declared_nonpercpu());
            total = total.saturating_add(nonpercpu);
            total = total.saturating_add(loader.declared_percpu().saturating_mul(cpus));
        }
        verdict.total = total;
        verdict.fit = total <= super::budget::BUDGET_CEILING_BYTES;
    }
    verdict
}

impl Collector {
    /// Install the optional receipt pipe before capture starts.
    pub(crate) fn set_workload(&mut self, workload: Option<super::workload::WorkloadTracker>) {
        self.workload = workload;
    }

    /// Send the ready line somewhere other than stdout.
    pub fn set_ready_out(&mut self, out: Box<dyn std::io::Write>) {
        self.ready_out = Some(out);
    }

    /// Say that every selected source listens: the ready line.
    fn announce_ready(&mut self) {
        let line = format!(
            "ready session={} start_ns={}",
            self.session_id,
            format_u64(self.start_ns)
        );
        match &mut self.ready_out {
            Some(out) => {
                let _ = out.write_all(format!("{line}\n").as_bytes());
            }
            None => println!("{line}"),
        }
        self.stop_ctl.mark_ready();
    }

    /// When the duration ends. `listening_ns` is the poll loop's first
    /// clock read, right after the ready line, so a slow start takes
    /// nothing from the duration. The window still starts at attach.
    fn duration_deadline(&self, listening_ns: u64) -> u64 {
        let dur_ns = self.cfg.duration_s.saturating_mul(1_000_000_000);
        checked_add(listening_ns, dur_ns)
    }

    /// Construct a collector over an admitted configuration.
    pub fn new(cfg: CollectorConfig) -> Self {
        let dma_scope = super::dma::DmaScope::for_profile(&cfg.dma_profile);
        Self {
            cfg,
            stop_reason: String::new(),
            result_state: "ok".to_string(),
            unknown_cause: String::new(),
            persisted: 0,
            persisted_attempt: 0,
            persisted_map: 0,
            persisted_map_ok: 0,
            persisted_bounced_bytes: 0,
            bounced_overflowed: false,
            persisted_unmap: 0,
            persisted_dma: 0,
            persisted_copy: 0,
            persisted_sync: 0,
            persisted_sum: 0,
            size_omitted: 0,
            duration_omitted: 0,
            signal_omitted: 0,
            rejected: 0,
            unknown_copy_first: String::new(),
            unknown_copy_slot_read: 0,
            unknown_copy_mask_read: 0,
            unknown_copy_bounds: 0,
            unknown_copy_layout: 0,
            unknown_copy_shift: 0,
            filtered: 0,
            filter_matched: false,
            write_failed: 0,
            max_persisted_ts: 0,
            start_ns: 0,
            max_snap_ts: 0,
            next_seq: 0,
            checkpoint_generation: 0,
            checkpoint_failures: 0,
            checkpoint_next_ns: 0,
            checkpoint_next_seq: 0,
            committed_stream: CommittedStream::new(),
            table: DeviceTable::new(),
            session_id: String::new(),
            t_close: 0,
            end_ns: 0,
            start_vals: Vec::new(),
            end_vals: Vec::new(),
            has_end_cut: false,
            start_vals_lc: Vec::new(),
            end_vals_lc: Vec::new(),
            has_end_cut_lc: false,
            start_vals_cp: Vec::new(),
            end_vals_cp: Vec::new(),
            has_end_cut_cp: false,
            has_start_pair: false,
            start_pair_ts: 0,
            end_pair_ts: 0,
            stats_start: stats_out_blank(false),
            stats_drain: stats_out_blank(false),
            stats_final: stats_out_blank(false),
            has_final_stats: false,
            recursion_missed: 0,
            attempt_missed: 0,
            attempt_known: false,
            attempt_post_snapshot: false,
            attempt_void_cause: String::new(),
            attempt_dropped: false,
            has_recursion: false,
            rec_has_detail: false,
            rec_has_lc_detail: false,
            rec_bounce: 0,
            rec_exit: 0,
            rec_sync_device: 0,
            rec_sync_cpu: 0,
            rec_lc_map: 0,
            rec_lc_outer_enter: 0,
            rec_lc_outer: 0,
            rec_lc_unmap: 0,
            rec_lc_release: 0,
            misses_unstable_lc: false,
            misses_unstable_cp: false,
            rec_deferred: 0,
            rec_recovered: 0,
            stats_start_ch0: stats_out_blank(false),
            stats_final_ch0: stats_out_blank(false),
            stats_start_lc: stats_out_blank(false),
            stats_final_lc: stats_out_blank(false),
            stats_start_cp: stats_out_blank(false),
            stats_final_cp: stats_out_blank(false),
            registry: CorrelationRegistry::new(),
            held: std::collections::VecDeque::new(),
            copy_attribution: String::new(),
            closing_error: false,
            snapshots_present: false,
            attach_ns: 0,
            detach_ns: 0,
            ready_ns: 0,
            workload: None,
            detach_begin_ns: 0,
            attempt_attach_done_ns: 0,
            attempt_detach_begin_ns: 0,
            secondary_causes: Vec::new(),
            signal_error: String::new(),
            output_fs: String::new(),
            pool_final: NormalizedPoolSample::default(),
            pool_final_ts: 0,
            pool_has_final: false,
            mapping: None,
            context: None,
            direct_map: None,
            early_stop: None,
            swept: [None; 2],
            ram_slots: None,
            lifetimes_base: None,
            sharers: super::sharer::Sharers::default(),
            guest_facts: None,
            context_records: Vec::new(),
            context_block: None,
            context_samples: 0,
            context_next_ts: 0,
            context_outer_bounded: false,
            pool_ok: false,
            pool_reason: String::new(),
            pool_untracked: false,
            pool_next_ts: 0,
            pool_periodic: 0,
            pool_periodic_capped: false,
            pool_postcap: 0,
            pool_postcap_capped: false,
            stop_ctl: StopController::new(),
            ready_out: None,
            stop_drained: 0,
            stop_drain_busy: false,
            attempt_detach_ok: false,
            attempt_close_reconciled: false,
            confirm_batches: 0,
            stop_misuse: false,
            stop_evidence: StopEvidence {
                outcome: "partial".to_string(),
                reason: "stop evidence missing".to_string(),
                stop_budget_ms: STOP_BUDGET_MS,
                elapsed_ms: 0,
                admission_closed: false,
                quiescence_observed: false,
                writers_settled: 0,
                in_flight_at_close: 0,
                late_submits_drained: 0,
                drained_records: 0,
                has_drained: false,
                submit_after_drain: false,
                busy_at_drain: false,
                counters_valid: false,
                open_mappings: 0,
            },
            has_stop_evidence: false,
            live: LivenessTally::new(),
            journal_data: JournalCapture {
                session: crate::model::journal_session::JournalSession::default(),
                capture_start: 0,
                invalid_records: 0,
                sequence_gaps: 0,
                sequences: std::collections::HashMap::new(),
                last_result: 0,
                last_wire: None,
            },
            journal_counts: Vec::new(),
            journal_readable: false,
            journal_done: false,
            lifetimes_data: LifetimesCapture::new(),
            lifetimes_counts: Vec::new(),
            lifetimes_close: LifetimesCloseHealth::clean(),
            lifetimes_done: false,
            lifetimes_resolved: None,
            lifetimes_emit_failed: false,
            dma_data: DmaCapture::for_scope(dma_scope),
            dma_counts: Vec::new(),
            dma_close: DmaCloseHealth::clean(),
            dma_done: false,
            dma_queues_resolved: None,
            dma_ops_resolved: None,
            dma_emit_failed: false,
            buffers_data: BuffersCapture::new(),
            buffers_counts: Vec::new(),
            buffers_close: BuffersCloseHealth::clean(),
            buffers_done: false,
            buffers_resolved: None,
            buffers_emit_failed: false,
            host_data: HostCaptureData::new(),
            host_counts: Vec::new(),
            host_emitted: None,
            host_close: HostCloseHealth::default(),
            host_done: false,
            host_emit_failed: false,
            host_readiness: None,
            #[cfg(test)]
            synthetic_fixture: false,
            assembling_checkpoint: false,
            lifetimes_open_ns: 0,
            lifetimes_close_ns: 0,
            dma_open_ns: 0,
            dma_close_ns: 0,
            buffers_open_ns: 0,
            buffers_close_ns: 0,
            buffers_last_scan_ns: 0,
            host_open_ns: 0,
            host_close_ns: 0,
        }
    }

    /// First deviation wins; later ones are retained.
    fn note_unknown(&mut self, cause: String) {
        if self.unknown_cause.is_empty() {
            self.unknown_cause = cause;
            return;
        }
        if cause == self.unknown_cause {
            return;
        }
        if self
            .secondary_causes
            .last()
            .is_some_and(|last| cause == *last)
        {
            return;
        }
        self.secondary_causes.push(cause);
    }

    /// Immutable first trigger; empty latches once.
    fn latch(&mut self, reason: String) {
        if self.stop_reason.is_empty() {
            self.stop_reason = reason;
        }
    }

    /// Error trigger: immutable latch + monotonic error.
    fn fail(&mut self, reason: String) {
        self.latch(reason);
        self.result_state = "error".to_string();
    }

    /// Record the detach outcome as admission close/fail.
    ///
    /// Misuse is impossible by construction (ready runs
    /// close exactly once); the fallback keeps evidence
    /// total and loud if it ever happens.
    fn stop_close(&mut self, detached_ok: bool) {
        let res = if detached_ok {
            self.stop_ctl.close_admission()
        } else {
            self.stop_ctl.fail_close()
        };
        if res.is_err() {
            self.stop_misuse = true;
            self.result_state = "error".to_string();
            self.note_unknown("stop protocol misuse".to_string());
        }
    }

    fn stop_record_drain(&mut self, records: i64, busy: bool) {
        if self.stop_ctl.drain(records, busy).is_err() {
            self.stop_misuse = true;
            self.result_state = "error".to_string();
            self.note_unknown("stop protocol misuse".to_string());
        }
    }

    /// Quiescence equivalence over Q0-Q7: the one live proof
    /// that may observe quiescence.
    ///
    /// Detach closes admission but never waits for callbacks
    /// already in flight, so the collector proves their fate
    /// itself: eligibility (Q0), admission close (Q1), a clean
    /// boundary drain (Q2), a stable end cut (Q3), exact
    /// detail accounting (Q4), nothing latched (Q5), fresh
    /// terminal revalidation (Q6), and explicit post-cut
    /// activity zeros (Q7). Every conjunct must hold. Q6 is
    /// the only conjunct that reads the kernel (one counter
    /// read, one stats read, one empty poll, in that order);
    /// the rest read fields already computed at the quiesce
    /// point, so a stored-field failure consumes no reads.
    /// A failed conjunct is not an error: the run simply
    /// finalizes partial, exactly as today. The proof covers
    /// the ordinary attempt stream only; journal, lifetimes,
    /// and DMA rings each keep their own close legs, and the
    /// journal overwrite still forces partial at assembly.
    fn quiescence_equivalent<K: KernelSource>(&mut self, kernel: &mut K, drain_busy: bool) -> bool {
        // Q0 eligibility: the attempt transport was attached,
        // detach succeeded, and no fexit-family channel is
        // armed. A call inside a hooked body at detach runs
        // its fexit on return, arbitrarily late, so fexit
        // families are excluded however quiet; the hookless
        // else-branch never qualifies either.
        if !self.cfg.has_attempt || !self.attempt_detach_ok {
            return false;
        }
        if self.cfg.has_lifecycle || self.cfg.has_copy || self.cfg.has_lifetimes {
            return false;
        }
        // Q1 admission really closed: the stop_close(true)
        // path with detach ok, which Q0 already established.
        // Q2 the boundary drain ran and was not busy, with no
        // staged residue (the recorded fold already covers
        // drain stats readability and staged).
        if drain_busy {
            return false;
        }
        // Q3 every armed ordinary channel has a stable end
        // cut with wrap flags clear and observed equal to
        // emitted plus submit_fail. Under Q0 only the
        // channel-0 cut executes live.
        if !self.stop_counters_valid() {
            return false;
        }
        // Q4 exact detail accounting exists, whatever its
        // total.
        if !self.loss_known() {
            return false;
        }
        // Q5 no unknown cause is latched at the quiesce
        // point. Q4 already implies it; the pin keeps the
        // two facts from drifting.
        if !self.unknown_cause.is_empty() {
            return false;
        }
        // Q7 post-cut activity zeros, explicit: no confirm
        // batches (a), the confirm final matches the drain
        // snapshot on received and malformed (b), no
        // post-snapshot attempt aggregate (c), stable miss
        // re-reads (d), and no stored staged residue (e).
        if self.confirm_batches != 0 {
            return false;
        }
        if !self.has_final_stats
            || self.stats_final.received != self.stats_drain.received
            || self.stats_final.malformed != self.stats_drain.malformed
        {
            return false;
        }
        if self.attempt_post_snapshot {
            return false;
        }
        if self.misses_unstable_lc || self.misses_unstable_cp {
            return false;
        }
        if self.stats_drain.staged != 0 {
            return false;
        }
        // Q6 fresh terminal revalidation, in this order: the
        // counters re-read equal to the stored end cut (a),
        // the stats re-read equal to the confirm final on
        // received, delivered, malformed, and dropped (b),
        // the fresh staged count zero (c), and one empty
        // poll with no batch (d). Any inequality, unreadable
        // read, nonzero staged, or batch fails the proof.
        let fresh = kernel.read_full_at(0);
        if !fresh.ok || fresh.vals != self.end_vals {
            return false;
        }
        let stats = kernel.stats();
        if !stats.ok
            || stats.received != self.stats_final.received
            || stats.delivered != self.stats_final.delivered
            || stats.malformed != self.stats_final.malformed
            || stats.dropped != self.stats_final.dropped
        {
            return false;
        }
        if stats.staged != 0 {
            return false;
        }
        if self.poll_one(kernel, 0).kind != "timeout" {
            return false;
        }
        true
    }

    /// End cuts present and usable, mirroring evaluate.
    fn stop_counters_valid(&self) -> bool {
        if !self.has_end_cut {
            return false;
        }
        if !epoch_flags_clear(&self.end_vals) {
            return false;
        }
        if !count_identity(&self.end_vals) {
            return false;
        }
        if self.cfg.has_lifecycle {
            if !self.has_end_cut_lc {
                return false;
            }
            if !epoch_flags_clear(&self.end_vals_lc) {
                return false;
            }
            if !count_identity(&self.end_vals_lc) {
                return false;
            }
        }
        if self.cfg.has_copy {
            if !self.has_end_cut_cp {
                return false;
            }
            if !epoch_flags_clear(&self.end_vals_cp) {
                return false;
            }
            if !count_identity(&self.end_vals_cp) {
                return false;
            }
        }
        true
    }

    /// True only on present complete stop evidence.
    fn stop_complete(&self) -> bool {
        self.has_stop_evidence && self.stop_evidence.outcome == "complete"
    }

    /// Exit 0 for a finalized capture; strict needs completeness.
    ///
    /// A finalized session is valid no matter what it records, so
    /// the normal exit is 0 and completeness rides in the session
    /// verdict. Under --strict only a complete record verdict keeps
    /// 0; anything else exits 4.
    /// Total persisted detail records across all five detail
    /// kinds, mirroring the replay denominator so the record
    /// verdict and the report verdict agree.
    fn persisted_detail_total(&self) -> u64 {
        self.persisted_attempt
            .saturating_add(self.persisted_map)
            .saturating_add(self.persisted_unmap)
            .saturating_add(self.persisted_copy)
            .saturating_add(self.persisted_sync)
    }

    fn final_exit_code(&self, session: &Session) -> i64 {
        if !self.cfg.strict {
            return EXIT_OK;
        }
        let verdict = verdict_for_session(session, self.persisted_detail_total());
        if verdict.name == "complete" {
            return EXIT_OK;
        }
        EXIT_PARTIAL
    }

    fn stop_open_mappings(&self) -> i64 {
        let mut open = 0u64;
        if self.persisted_map_ok > self.persisted_unmap {
            open = self.persisted_map_ok - self.persisted_unmap;
        }
        if open > i64::MAX as u64 {
            return i64::MAX;
        }
        open as i64
    }

    /// Finalize stop evidence over the close-out window.
    ///
    /// Elapsed runs detach to the finalize stamp (one
    /// clock read per run), which precedes the normal
    /// path's final pool sample and session publication.
    /// Milliseconds round up so a budget overrun can
    /// never truncate into the budget. A regressing
    /// stamp notes a clock failure; elapsed then stays
    /// zero beside that cause. Quiescence is never
    /// observed here: the normal path observes it only
    /// through the quiescence-equivalence proof, and a
    /// quiet ring alone still proves nothing.
    fn stop_finalize(&mut self, t1_ns: u64) {
        let mut elapsed = 0u64;
        if t1_ns >= self.detach_ns {
            let delta = t1_ns - self.detach_ns;
            elapsed = delta / 1000000;
            if !delta.is_multiple_of(1000000) {
                elapsed += 1;
            }
        } else {
            self.note_unknown("stop clock regressed".to_string());
        }
        if elapsed > i64::MAX as u64 {
            elapsed = i64::MAX as u64;
        }
        let ms = elapsed as i64;
        if self.stop_misuse {
            self.stop_evidence = StopEvidence {
                outcome: "partial".to_string(),
                reason: "stop protocol misuse".to_string(),
                stop_budget_ms: STOP_BUDGET_MS,
                elapsed_ms: ms,
                admission_closed: false,
                quiescence_observed: false,
                writers_settled: 0,
                in_flight_at_close: 0,
                late_submits_drained: 0,
                drained_records: 0,
                has_drained: false,
                submit_after_drain: false,
                busy_at_drain: false,
                counters_valid: false,
                open_mappings: 0,
            };
        } else {
            let open = self.stop_open_mappings();
            match self.stop_ctl.finalize_over_budget(ms, open) {
                Ok(ev) => {
                    self.stop_evidence = ev;
                }
                Err(_) => {
                    self.stop_misuse = true;
                    self.result_state = "error".to_string();
                    self.note_unknown("stop protocol misuse".to_string());
                    self.stop_evidence = StopEvidence {
                        outcome: "partial".to_string(),
                        reason: "stop protocol misuse".to_string(),
                        stop_budget_ms: STOP_BUDGET_MS,
                        elapsed_ms: ms,
                        admission_closed: false,
                        quiescence_observed: false,
                        writers_settled: 0,
                        in_flight_at_close: 0,
                        late_submits_drained: 0,
                        drained_records: 0,
                        has_drained: false,
                        submit_after_drain: false,
                        busy_at_drain: false,
                        counters_valid: false,
                        open_mappings: 0,
                    };
                }
            }
        }
        self.has_stop_evidence = true;
    }

    /// Count one crossed/drained record to the latch.
    fn omit_for_latch(&mut self) {
        if self.stop_reason == "duration" {
            self.duration_omitted += 1;
        } else if self.stop_reason == "size_limit" {
            self.size_omitted += 1;
        } else if self.stop_reason == "signal" {
            self.signal_omitted += 1;
        }
    }

    /// Run the stable protocol on one channel; store the cut.
    ///
    /// Reads full 6-entry vectors until two consecutive
    /// agree (bounded pairs) or any read fails over. The
    /// second read's timestamp stamps the pair (channel 0
    /// only; extra channels archive no snapshots); every
    /// reading's timestamp feeds max_snap_ts.
    fn stable_pair_at<K: KernelSource, C: ClockSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        channel: i64,
    ) -> bool {
        for _ in 0..STABLE_PAIRS {
            let first = kernel.read_full_at(channel);
            if !first.ok {
                continue;
            }
            let ts_first = clock.now();
            if ts_first > self.max_snap_ts {
                self.max_snap_ts = ts_first;
            }
            let second = kernel.read_full_at(channel);
            if !second.ok {
                continue;
            }
            let ts_second = clock.now();
            if ts_second > self.max_snap_ts {
                self.max_snap_ts = ts_second;
            }
            if stable_cut(&first.vals, &second.vals) {
                self.store_cut(channel, second.vals, ts_second);
                return true;
            }
        }
        false
    }

    /// Store one channel's stable cut.
    fn store_cut(&mut self, channel: i64, vals: Vec<u64>, ts: u64) {
        if channel == 1 {
            self.end_vals_lc = vals;
            self.has_end_cut_lc = true;
        } else if channel == 2 {
            self.end_vals_cp = vals;
            self.has_end_cut_cp = true;
        } else {
            self.end_vals = vals;
            self.end_pair_ts = ts;
            self.has_end_cut = true;
        }
    }
}

impl Collector {
    /// Full run: start, collect, close, finalize.
    pub fn run<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> RunResult {
        let mut journal = NativeJournalKernel::new();
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        let mut buffers = NativeBuffers::new();
        self.run_with_journal(
            kernel,
            &mut journal,
            &mut lifetimes,
            &mut dma,
            &mut buffers,
            clock,
            signal,
            writer,
        )
    }

    /// Full run with explicit journal and lifetimes sources.
    #[allow(clippy::too_many_arguments)]
    pub fn run_with_journal<
        K: KernelSource,
        J: JournalKernel,
        C: ClockSource,
        G: SignalSource,
        W: WriterSource,
    >(
        &mut self,
        kernel: &mut K,
        journal: &mut J,
        lifetimes: &mut dyn LifetimesKernel,
        dma: &mut dyn DmaKernel,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> RunResult {
        let refusal = self.startup_with_journal(
            kernel, journal, lifetimes, dma, buffers, clock, signal, writer,
        );
        if !refusal.is_empty() {
            if self.cfg.journal_only {
                // Journal-only rollback mirrors the ordinary
                // refusal path: a clean rollback refuses with
                // the bare reason, while a writer residual or
                // a failed close reports
                // refusal-rollback-failed with the detail.
                let closed = if self.cfg.has_journal {
                    journal.close()
                } else {
                    OpOut {
                        ok: true,
                        message: String::new(),
                    }
                };
                let residual = writer.abandon();
                if !residual.is_empty() || !closed.ok {
                    let mut diag = refusal;
                    if !residual.is_empty() {
                        diag += &format!("; writer residual: {residual}");
                    }
                    if !closed.ok {
                        diag += &format!("; close: {}", closed.message);
                    }
                    return RunResult {
                        exit_code: EXIT_ERROR,
                        end_reason: "unknown".to_string(),
                        outcome: "refusal-rollback-failed".to_string(),
                        diagnostic: diag,
                        fix: String::new(),
                        code: String::new(),
                        unknown: false,
                        trusted: false,
                    };
                }
                return RunResult {
                    exit_code: EXIT_REFUSAL,
                    end_reason: "unknown".to_string(),
                    outcome: "refused".to_string(),
                    diagnostic: refusal,
                    fix: String::new(),
                    code: String::new(),
                    unknown: false,
                    trusted: false,
                };
            }
            if self.cfg.has_journal {
                let _ = journal.close();
            }
            if self.cfg.has_lifetimes {
                let _ = lifetimes.close();
            }
            if self.cfg.has_dma {
                let _ = dma.close();
            }
            if self.cfg.has_buffers {
                let _ = buffers.close();
            }
            return self.refuse(kernel, writer, refusal);
        }
        let stop = self.poll_loop_with_journal(
            kernel, journal, lifetimes, dma, buffers, clock, signal, writer,
        );
        if stop != "unfinalizable" {
            self.flush_held(writer);
        }
        if self.cfg.has_journal {
            self.close_journal(journal, clock, writer);
        }
        let has_lifetimes = self.cfg.has_lifetimes && !self.cfg.lifetimes_cell.is_empty();
        // The closing sweep belongs inside the lifetimes window, and no other
        // channel may wait for it: it comes last, then this one closes.
        let lifetimes_last = has_lifetimes
            && self.sweeps_direct_map()
            && stop != "unfinalizable"
            && stop != "error-path";
        if has_lifetimes && !lifetimes_last {
            self.close_lifetimes(lifetimes, clock, writer);
        }
        if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
            self.close_dma(dma, clock, writer);
        }
        if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() {
            self.close_buffers(buffers, clock, writer);
        }
        if stop == "unfinalizable"
            || (self.cfg.journal_only && self.result_state == "unfinalizable")
        {
            return self.drop_unfinalizable(writer);
        }
        // Dma resolves after the attempt channel
        // drains and reconciles, never at device
        // close: attempt coverage means a settled
        // stream, which only the close below proves.
        // The error and journal-only paths resolve
        // with that coverage unproved (unknown paths,
        // outer results preserved).
        if self.cfg.journal_only {
            if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
                self.resolve_emit_dma(writer);
            }
            if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() {
                self.resolve_emit_buffers(writer);
            }
            return self.finish(clock, writer);
        }
        if stop == "error-path" {
            if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
                self.resolve_emit_dma(writer);
            }
            if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() {
                self.resolve_emit_buffers(writer);
            }
            return self.error_close(kernel, clock, signal, writer);
        }
        self.normal_close(kernel, clock, signal, writer);
        if lifetimes_last {
            self.close_lifetimes(lifetimes, clock, writer);
        }
        // Not between the closing sweep and this close: it can take long.
        self.read_guest_facts();
        if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
            self.resolve_emit_dma(writer);
        }
        if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() {
            self.resolve_emit_buffers(writer);
        }
        if self.result_state == "unfinalizable" {
            return self.drop_unfinalizable(writer);
        }
        self.finish(clock, writer)
    }

    /// Poll one journal record into the capture; "" continues.
    fn journal_poll<J: JournalKernel, C: ClockSource, W: WriterSource>(
        &mut self,
        journal: &mut J,
        clock: &mut C,
        writer: &mut W,
        wait_ms: i64,
    ) -> String {
        let polled = journal.poll(wait_ms);
        if !polled.ok {
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        if polled.data.is_empty() {
            return String::new();
        }
        let now = clock.now();
        if now == u64::MAX {
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        match self
            .journal_data
            .consume(&polled.data, &self.session_id, now + 1)
        {
            Ok(event) => self.store_journal(event, writer),
            Err(_) => {
                self.fail("error".to_string());
                "error-path".to_string()
            }
        }
    }

    /// Append one journal event; "" when stored. One that is not
    /// stored counts as an invalid record: evidence is missing.
    fn store_journal<W: WriterSource>(&mut self, mut event: Event, writer: &mut W) -> String {
        event.seq = self.next_seq;
        let line = match encode_event_line(&event) {
            Ok(line) => line,
            Err(_) => {
                self.journal_data.not_stored();
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let wrote = writer.append(&line);
        if !wrote.ok {
            self.journal_data.not_stored();
            if wrote.kind == "refused" {
                self.latch("size_limit".to_string());
                return "closed".to_string();
            }
            if wrote.kind == "fatal" || wrote.kind == "misuse" {
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        self.next_seq += 1;
        self.account_line(&line, "transition_result");
        if event.ts_ns > self.max_persisted_ts {
            self.max_persisted_ts = event.ts_ns;
        }
        self.tap_journal_corroboration();
        String::new()
    }

    /// Retain the latest accepted journal wire result for
    /// lifetimes corroboration (bounded, overflow marks
    /// transport loss). Runs after every persisted journal
    /// line, in the poll loop and both close drains alike.
    fn tap_journal_corroboration(&mut self) {
        if !self.cfg.has_lifetimes || self.cfg.lifetimes_cell.is_empty() {
            return;
        }
        if let Some(wire) = self.journal_data.last_wire {
            self.lifetimes_data.push_journal(JournalCorroboration {
                epoch: wire.epoch,
                direction: wire.direction,
                pages: wire.pages,
                entry_ns: wire.entry_ns,
                exit_ns: wire.exit_ns,
                native_result: wire.native_result,
                evidence_id: format!("jr-{}-{}-{}", wire.token, wire.cpu, wire.sequence),
            });
        }
    }

    /// Bounded admission close: close admission, drain, detach, snapshot.
    fn close_journal<J: JournalKernel, C: ClockSource, W: WriterSource>(
        &mut self,
        journal: &mut J,
        clock: &mut C,
        writer: &mut W,
    ) {
        let close_ns = clock.now();
        let start = self.journal_data.session.admission_start_ns.value;
        let epoch = self.journal_data.session.epoch;
        let control = encode_journal_control(
            epoch,
            start,
            close_ns,
            false,
            true,
            self.cfg.journal_callers,
        );
        let closed = journal.control(&control);
        // Bound admitted callbacks by the completed write/readback, not by
        // the earlier request instant: callbacks can race the map update.
        let close_ns = clock.now();
        if self.journal_data.closed(close_ns, closed.ok).is_err() {
            self.fail("error".to_string());
        }
        let deadline = sat_add_u64(close_ns, JOURNAL_STOP_NS).0;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let result = self.journal_poll(journal, clock, writer, 10);
            if !result.is_empty() {
                break;
            }
            let counters = journal.counters();
            if counters.ok && counters.values.len() == 15 && counters.values[12] == 0 {
                break;
            }
        }
        let disabled = journal.control(&encode_journal_control(
            epoch,
            start,
            close_ns,
            false,
            false,
            self.cfg.journal_callers,
        ));
        let detached = journal.detach();
        // Detached/quiet is only a bounded observation cut, never closure proof.
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let polled = journal.poll(0);
            if !polled.ok || polled.data.is_empty() {
                break;
            }
            let event = match self
                .journal_data
                .consume(&polled.data, &self.session_id, clock.now())
            {
                Ok(event) => event,
                Err(_) => {
                    self.fail("error".to_string());
                    break;
                }
            };
            if !self.store_journal(event, writer).is_empty() {
                break;
            }
        }
        let final_counters = journal.counters();
        self.journal_counts = final_counters.values.clone();
        self.journal_readable = final_counters.ok && disabled.ok && detached.ok;
        self.journal_done = true;
        if !journal.close().ok {
            self.fail("error".to_string());
        }
    }

    /// Bounded admission close: close admission, drain, detach, snapshot,
    /// then resolve and persist fact lines.
    fn close_lifetimes<C: ClockSource, W: WriterSource>(
        &mut self,
        lifetimes: &mut dyn LifetimesKernel,
        clock: &mut C,
        writer: &mut W,
    ) {
        let close_ns = clock.now();
        let epoch = self.start_ns.max(1);
        let closed = lifetimes.control(&encode_lifetimes_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            true,
        ));
        // Stamp the lifetime observation close from the
        // control transition: the boundary holds even when
        // the write itself failed (health carries that).
        self.lifetimes_close_ns = close_ns;
        let close_ns = clock.now();
        // Close health grades the persisted coverage: control
        // covers both control writes, drain covers record and
        // counter collection, detach covers the detach and
        // close. Mid-run drain failures stick (the poll path
        // clears the leg directly), so a close after a failed
        // drain never claims clean.
        let mut close = LifetimesCloseHealth::clean();
        if !closed.ok {
            close.control_ok = false;
            self.fail("error".to_string());
        }
        let deadline = sat_add_u64(close_ns, JOURNAL_STOP_NS).0;
        // Settle proves the cutoff: ACTIVE at zero means no
        // operation is still outstanding. A deadline break
        // or iteration exhaustion without settle leaves the
        // cutoff unproved, so the drain leg fails (the
        // error-path break is already graded sticky).
        let mut drain_settled = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            // Look before waiting: usually nothing runs.
            let counters = lifetimes.counters();
            if counters.ok
                && counters.values.len() == super::lifetimes::LIFETIMES_NATIVE_COUNTERS
                && counters.values[super::lifetimes::LT_CNT_ACTIVE] == 0
            {
                drain_settled = true;
                break;
            }
            let result = self.lifetimes_poll(lifetimes, clock, 10);
            if !result.is_empty() {
                break;
            }
        }
        if !drain_settled {
            close.drain_ok = false;
        }
        let disabled = lifetimes.control(&encode_lifetimes_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            false,
        ));
        if !disabled.ok {
            close.control_ok = false;
        }
        let detached = lifetimes.detach();
        if !detached.ok {
            close.detach_ok = false;
        }
        // Detached/quiet is only a bounded observation cut, never closure proof.
        // An empty poll proves the queue drained; a
        // deadline break or iteration exhaustion without
        // that proof leaves the cutoff unsettled, so the
        // drain leg fails. The drain also validates before
        // claiming completeness: the empty queue must pair
        // with zero outstanding operations and submitted
        // records reconciled with the drain — an early zero
        // followed by a nonzero final count, or submitted
        // records the drain never saw, keeps the cutoff
        // unsettled. Disagreeing mid-drain reads retry
        // inside the same bound; only the validated sample
        // claims completeness.
        let mut queue_drained = false;
        for _ in 0..super::lifetimes::LIFETIMES_MAX_RETAINED + 10_000 {
            if clock.now() >= deadline {
                break;
            }
            let polled = lifetimes.poll(0);
            if !polled.ok {
                close.drain_ok = false;
                break;
            }
            if polled.data.is_empty() {
                let counters = lifetimes.counters();
                if !counters.ok
                    || counters.values.len() != super::lifetimes::LIFETIMES_NATIVE_COUNTERS
                {
                    close.drain_ok = false;
                    break;
                }
                if counters.values[super::lifetimes::LT_CNT_ACTIVE] == 0
                    && counters.values[super::lifetimes::LT_CNT_EMITTED] == self.lifetimes_drained()
                {
                    queue_drained = true;
                    break;
                }
                continue;
            }
            if self.lifetimes_data.consume(&polled.data) == super::lifetimes::Consumed::Invalid {
                close.drain_ok = false;
                self.fail("error".to_string());
                break;
            }
        }
        if !queue_drained {
            close.drain_ok = false;
        }
        // The final snapshot used for accounting validates
        // like the drain sample: a nonzero ACTIVE or a
        // changed EMITTED on this last read alone (a
        // straggler landing after the validated sample)
        // fails the drain leg instead of yielding complete
        // terminal coverage.
        let final_counters = lifetimes.counters();
        if !final_counters.ok
            || final_counters.values.len() != super::lifetimes::LIFETIMES_NATIVE_COUNTERS
            || final_counters.values[super::lifetimes::LT_CNT_ACTIVE] != 0
            || final_counters.values[super::lifetimes::LT_CNT_EMITTED] != self.lifetimes_drained()
        {
            close.drain_ok = false;
        }
        self.lifetimes_counts = final_counters.values.clone();
        self.lifetimes_base = lifetimes.direct_map_base();
        self.sharers =
            super::sharer::Sharers::read(lifetimes, &self.lifetimes_data.observations, || {
                let reader = open_evidence_reader(&self.cfg.direct_map_root).ok()?;
                read_evidence(&reader, "/proc/modules", MODULES_CAP).ok()
            });
        self.lifetimes_data.fold_counters(&final_counters);
        close.drain_ok = close.drain_ok && self.lifetimes_close.drain_ok;
        self.lifetimes_close = close;
        self.lifetimes_done = true;
        if !lifetimes.close().ok {
            self.lifetimes_close.detach_ok = false;
            self.fail("error".to_string());
        }
        // A failed close leg degrades uncertainty exactly
        // like transport loss: the window and cutoff are
        // unproved, so loss is unknown on every object.
        if !self.lifetimes_close.ok() {
            self.lifetimes_data.lose();
        }
        self.resolve_lifetimes();
        self.emit_lifetimes_facts(writer);
    }

    /// Resolve retained observations against tapped journal
    /// corroboration over the lifetime observation window.
    /// Close runs before the final window end exists, but
    /// the close stamp does exist, and the reader still
    /// enforces the session window on replay. Census inputs
    /// stay empty here (close runs before census
    /// completes); assembly reconciles once samples exist.
    fn resolve_lifetimes(&mut self) {
        let input = ResolverInput {
            observations: self.lifetimes_data.observations.clone(),
            journal: self.lifetimes_data.journal.clone(),
            window_start_ns: self.lifetimes_window_start(),
            window_end_ns: self.lifetimes_window_end(u64::MAX),
            transport_loss: self.lifetimes_data.transport_loss,
            census_windows: Vec::new(),
        };
        self.lifetimes_resolved = Some(resolve_lifetimes(&input));
    }

    /// Tell the probe where the direct map's base is kept. Without it, pages
    /// of other mappings cannot be told apart, and the ledger says so.
    fn name_direct_map(&mut self, lifetimes: &mut dyn LifetimesKernel) {
        let inputs = open_evidence_reader(&self.cfg.direct_map_root)
            .ok()
            .and_then(|reader| direct_map::resolve_inputs(&reader).ok());
        if let Some(inputs) = inputs {
            self.ram_slots = Some((inputs.ram_min_slot, inputs.ram_max_slot));
            lifetimes.set_base_symbol(inputs.base);
        }
    }

    /// What was shared and came back, over the lifetime observation window.
    fn sharing(&self) -> Sharing {
        let count = |id: usize| self.lifetimes_counts.get(id).copied().unwrap_or(0);
        let table_full = count(super::lifetimes::LT_CNT_RANGE_EXHAUSTION) != 0
            || count(super::lifetimes::LT_CNT_OP_EXHAUSTION) != 0;
        let gap = if table_full {
            Some("table-full")
        } else if self.lifetimes_data.records_lost || !self.lifetimes_done {
            Some("records-lost")
        } else {
            let unpaired = self.lifetimes_data.transport_loss;
            unpaired.then_some("call-start-unknown")
        };
        let sweeps = page_ledger::Sweeps::from_stored(self.direct_map.as_ref(), self.swept);
        // The slots the sweeps read; the first reading only without them.
        let slots = sweeps.map_or(self.ram_slots, |s| Some(s.slots));
        let direct = self
            .lifetimes_base
            .zip(slots)
            .and_then(|(base, slots)| page_ledger::DirectMap::new(base, slots));
        let mut ledger = page_ledger::PageLedger::new()
            .with_direct_map(direct)
            .with_sweeps(sweeps)
            .with_sharers(self.sharers.clone());
        for obs in &self.lifetimes_data.observations {
            ledger.apply(obs);
        }
        ledger.finish(
            (
                self.lifetimes_window_start(),
                self.lifetimes_window_end(u64::MAX),
            ),
            gap,
        )
    }

    /// Persist resolved fact lines in one closing group. Any
    /// failure rolls the group back and quarantines the row:
    /// unwritten facts stay visible as quarantined, never as
    /// silent drops, and no dangling evidence cites them.
    fn emit_lifetimes_facts<W: WriterSource>(&mut self, writer: &mut W) {
        let Some(mut resolved) = self.lifetimes_resolved.take() else {
            return;
        };
        if !resolved.facts.is_empty() {
            self.emit_lifetime_group(writer, &mut resolved.facts);
        }
        // A recoverable group failure quarantines the ledger. A fatal
        // writer error never publishes; keeping the ledger mirrors the
        // old behavior without cloning all facts at entry.
        if !self.lifetimes_emit_failed {
            self.lifetimes_resolved = Some(resolved);
        }
    }

    fn emit_lifetime_group<W: WriterSource>(&mut self, writer: &mut W, facts: &mut [ExposureFact]) {
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return;
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let mut failed = false;
        let mut event = self.fact_envelope("lifetimes:transitions", "fentry_fexit");
        // Bind closing facts to their own coverage document, which may
        // differ from the ordinary capture profile stamped by fact_envelope.
        event
            .source_profile_id
            .clone_from(&self.cfg.lifetimes_profile);
        // The envelope is constant apart from seq and timestamp. Maximal
        // decimals and the dummy fact give a conservative bound on just
        // its envelope bytes. If even that line doesn't fit, check each
        // real record exactly; this proof can never refuse a legal line.
        event.seq = u64::MAX;
        event.ts_ns = u64::MAX;
        let base = encode_event_line(&event).map_or(usize::MAX, |line| line.len());
        // Reserve in the same order as the original preflight. There is
        // no disk write until every row is known encodable. All fact text
        // is typed UTF-8; the only data-dependent error is the length cap.
        for fact in facts.iter_mut() {
            let seq = self.next_seq;
            self.next_seq += 1;
            if !crate::model::encode::fact_definitely_fits(base, fact)
                && Self::lifetime_line(&mut event, fact, seq).is_err()
            {
                failed = true;
                break;
            }
        }
        let group_end = facts.last().map(|fact| fact.observed_end).unwrap_or(0);
        if !failed {
            for (i, fact) in facts.iter_mut().enumerate() {
                let fresh = match Self::lifetime_line(&mut event, fact, seq_mark + i as u64) {
                    Ok(line) => line,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                };
                let line = &fresh;
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return;
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, "exposure_fact");
                if group_end > self.max_persisted_ts {
                    self.max_persisted_ts = group_end;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return;
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.closing_error = true;
            self.result_state = "error".to_string();
            self.lifetimes_data.lose();
            self.lifetimes_resolved = None;
            self.lifetimes_emit_failed = true;
            return;
        }
        let ended = writer.group_end();
        if !ended.ok {
            self.result_state = "unfinalizable".to_string();
        }
    }

    /// Open journal admission at readiness.
    fn open_journal<J: JournalKernel, C: ClockSource>(
        &mut self,
        journal: &mut J,
        clock: &mut C,
    ) -> String {
        let start = clock.now();
        let control = encode_journal_control(
            self.journal_data.session.epoch,
            start,
            0,
            true,
            true,
            self.cfg.journal_callers,
        );
        if !journal.control(&control).ok {
            return "journal readiness control failed".to_string();
        }
        if self.journal_data.opened(start).is_err() {
            return "journal readiness clock invalid".to_string();
        }
        String::new()
    }

    /// Records drained so far: retained observations plus
    /// invalid/marker plus retention-overflow consumptions.
    /// Submitted records (EMITTED) reconcile against this
    /// count before completeness is claimed.
    fn lifetimes_drained(&self) -> u64 {
        self.lifetimes_data.invalid_records.saturating_add(
            self.lifetimes_data
                .unretained
                .saturating_add(self.lifetimes_data.observations.len() as u64),
        )
    }

    /// Poll one lifetimes record into retention; "" continues.
    ///
    /// Records retain in memory for close-time resolution;
    /// undecodable bytes fail the run (journal parity) while
    /// unattributable markers and retention overflow count
    /// with transport loss.
    fn lifetimes_poll<C: ClockSource>(
        &mut self,
        lifetimes: &mut dyn LifetimesKernel,
        clock: &mut C,
        wait_ms: i64,
    ) -> String {
        let polled = lifetimes.poll(wait_ms);
        if !polled.ok {
            // A failed poll may have lost records: transport
            // loss plus a sticky failed drain leg, so the
            // persisted row degrades however the run ends.
            self.lifetimes_data.lose();
            self.lifetimes_close.drain_ok = false;
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        if polled.data.is_empty() {
            return String::new();
        }
        let now = clock.now();
        if now == u64::MAX {
            self.lifetimes_close.drain_ok = false;
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        // Undecodable bytes fail closed (journal parity);
        // markers and retention overflow stay counted loss.
        // Consume already marks transport loss; the drain
        // leg sticks failed beside it.
        if self.lifetimes_data.consume(&polled.data) == super::lifetimes::Consumed::Invalid {
            self.lifetimes_close.drain_ok = false;
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        String::new()
    }

    /// Read what waits, up to a limit that leaves the other channels their
    /// turn: a round without attempts sleeps, so one record each is too few.
    fn read_waiting_lifetimes<C: ClockSource>(
        &mut self,
        lifetimes: &mut dyn LifetimesKernel,
        clock: &mut C,
    ) -> String {
        for _ in 0..LIFETIMES_ROUND {
            let before = self.lifetimes_drained();
            let stop = self.lifetimes_poll(lifetimes, clock, 0);
            if !stop.is_empty() || self.lifetimes_drained() == before {
                return stop;
            }
        }
        String::new()
    }

    /// Open lifetimes admission at readiness.
    fn open_lifetimes<C: ClockSource>(
        &mut self,
        lifetimes: &mut dyn LifetimesKernel,
        clock: &mut C,
    ) -> String {
        let start = clock.now();
        if start == u64::MAX {
            return "lifetimes readiness clock invalid".to_string();
        }
        let control = encode_lifetimes_control(self.start_ns.max(1), start, 0, true, true);
        if !lifetimes.control(&control).ok {
            return "lifetimes readiness control failed".to_string();
        }
        // Stamp the opening after the control write
        // succeeds (confirmed by its readback), never
        // before it: a lifecycle beginning and ending
        // between a pre-write stamp and the write would sit
        // inside a window later reported complete without
        // ever being observable. The installed block keeps
        // the pre-write start, so probe eligibility is
        // unchanged and gap-window observations drop
        // counted as edge effects. Coverage and resolution
        // share this one confirmed boundary.
        let confirmed = clock.now();
        if confirmed == u64::MAX {
            return "lifetimes readiness clock invalid".to_string();
        }
        self.lifetimes_open_ns = confirmed;
        String::new()
    }

    /// Lifetime observation start: the stamped
    /// admission-open, or the session attach while unstamped
    /// (pre-open checkpoints).
    fn lifetimes_window_start(&self) -> u64 {
        if self.lifetimes_open_ns != 0 {
            self.lifetimes_open_ns
        } else {
            self.attach_ns
        }
    }

    /// Lifetime observation end: the stamped close, or the
    /// caller fallback while unstamped (mid-run
    /// checkpoints assemble before close exists).
    fn lifetimes_window_end(&self, fallback: u64) -> u64 {
        if self.lifetimes_close_ns != 0 {
            self.lifetimes_close_ns
        } else {
            fallback
        }
    }

    /// True when this capture runs the host-only path: a
    /// set host cell with a named loader. Host never
    /// mixes, so the cell alone discriminates.
    fn host_only(&self) -> bool {
        !self.cfg.host_cell.is_empty() && self.cfg.host_loader != HostLoader::None
    }

    /// Full host-only run with an explicit host source.
    pub fn run_with_host<H: HostKernel, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        host: &mut H,
        readiness: HostReadiness,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> RunResult {
        self.host_readiness = Some(readiness);
        let refusal = self.startup_host_only(host, clock, signal, writer);
        if !refusal.is_empty() {
            let closed = host.close();
            let residual = writer.abandon();
            if !residual.is_empty() || !closed.ok {
                let mut diag = refusal;
                if !residual.is_empty() {
                    diag += &format!("; writer residual: {residual}");
                }
                if !closed.ok {
                    diag += &format!("; close: {}", closed.message);
                }
                return RunResult {
                    exit_code: EXIT_ERROR,
                    end_reason: "unknown".to_string(),
                    outcome: "refusal-rollback-failed".to_string(),
                    diagnostic: diag,
                    fix: String::new(),
                    code: String::new(),
                    unknown: false,
                    trusted: false,
                };
            }
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: "unknown".to_string(),
                outcome: "refused".to_string(),
                diagnostic: refusal,
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
        let stop = self.poll_loop_host_only(host, clock, signal, writer);
        self.close_host(host, clock, writer);
        if stop == "unfinalizable" || self.result_state == "unfinalizable" {
            return self.drop_unfinalizable(writer);
        }
        if stop == "error-path" {
            self.result_state = "error".to_string();
        }
        self.finish(clock, writer)
    }

    /// Transactional host-only start: signal setup, the
    /// aggregate-budget guard, host prepare, output
    /// creation, attach, the readiness checkpoint, and
    /// admission open. "" starts; anything else refuses.
    fn startup_host_only<H: HostKernel, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        host: &mut H,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let sig_ready = signal.setup();
        if !sig_ready.ok {
            return format!("signal setup: {}", sig_ready.message);
        }
        self.start_ns = clock.now();
        self.max_persisted_ts = self.start_ns;
        self.session_id = format!("cap-{}-{}", format_u64(self.start_ns), self.cfg.pid);
        let diagnostic = super::budget::diagnostic_mode();
        let gate_cfg = self.cfg.clone();
        let started = startup_guarded(
            &gate_cfg,
            &[],
            diagnostic,
            &mut std::io::stderr(),
            &startup_loaders(&gate_cfg),
            |loader| match loader {
                BudgetLoader::HostGhcb | BudgetLoader::HostTdx | BudgetLoader::HostVmbus => {
                    self.startup_host_prepare(host)
                }
                _ => Ok(()),
            },
        );
        if let Err(reason) = started {
            return reason;
        }
        let made = writer.create(&self.cfg.output, self.cfg.max_events_bytes);
        if !made.ok {
            return "host output create failed".to_string();
        }
        self.output_fs = fs_type_name(&self.cfg.output);
        // The window floor reads before attach, exactly as
        // the ordinary path: nothing can fire before the
        // links exist.
        self.attach_ns = clock.now();
        if !host.attach().ok {
            return "host attach failed".to_string();
        }
        self.ready_ns = clock.now();
        let checkpoint_note = self.checkpoint(writer, self.ready_ns);
        if !checkpoint_note.is_empty() {
            return checkpoint_note;
        }
        let note = self.open_host(host, clock);
        if !note.is_empty() {
            return note;
        }
        self.announce_ready();
        String::new()
    }

    /// Prepare the host object behind the budget guard.
    fn startup_host_prepare<H: HostKernel>(&mut self, host: &mut H) -> Result<(), String> {
        self.host_data = HostCaptureData::new();
        let epoch = self.start_ns.max(1);
        let prepared = host.prepare(&encode_host_control(epoch, 0, 0, false, false));
        if !prepared.ok {
            return Err(prepared.message);
        }
        Ok(())
    }

    /// Open host admission at readiness: the control
    /// write plus its readback stamps the confirmed
    /// observation open, never a pre-write stamp. The
    /// capture epoch fixes here, once, onto both the
    /// control block and the stored readiness, so the
    /// wire epoch and the normalization epoch agree.
    fn open_host<H: HostKernel, C: ClockSource>(&mut self, host: &mut H, clock: &mut C) -> String {
        let start = clock.now();
        if start == u64::MAX {
            return "host readiness clock invalid".to_string();
        }
        let epoch = self.start_ns.max(1);
        let control = encode_host_control(epoch, start, 0, true, true);
        if !host.control(&control).ok {
            return "host readiness control failed".to_string();
        }
        if let Some(readiness) = self.host_readiness.as_mut() {
            readiness.epoch = epoch;
        }
        let confirmed = clock.now();
        if confirmed == u64::MAX {
            return "host readiness clock invalid".to_string();
        }
        self.host_open_ns = confirmed;
        String::new()
    }

    /// Host observation start: the stamped admission-open,
    /// or the session attach while unstamped.
    fn host_window_start(&self) -> u64 {
        if self.host_open_ns != 0 {
            self.host_open_ns
        } else {
            self.attach_ns
        }
    }

    /// Host observation end: the confirmed detach
    /// readback, or the caller fallback while no
    /// detach confirmed.
    fn host_window_end(&self, fallback: u64) -> u64 {
        if self.host_close_ns != 0 {
            self.host_close_ns
        } else {
            fallback
        }
    }

    /// Host-only poll loop: signals, the duration budget,
    /// checkpoints, and the one host ring. Mirrors the
    /// journal-only loop one channel over.
    fn poll_loop_host_only<H: HostKernel, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        host: &mut H,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut deadline = None;
        loop {
            let sig = signal.check();
            if sig.state == "pending" {
                self.latch("signal".to_string());
                return "closed".to_string();
            }
            if sig.state == "error" {
                self.latch("signal".to_string());
                self.result_state = "error".to_string();
                self.signal_error = sig.message;
                return "closed".to_string();
            }
            let now = clock.now();
            if now >= *deadline.get_or_insert_with(|| self.duration_deadline(now)) {
                self.latch("duration".to_string());
                return "closed".to_string();
            }
            if now >= self.checkpoint_next_ns || self.next_seq >= self.checkpoint_next_seq {
                let _ = self.checkpoint(writer, now);
            }
            let tick = self.host_poll(host, clock, 10, u64::MAX);
            if !tick.is_empty() {
                return tick;
            }
        }
    }

    /// Poll one host record into retention; "" continues.
    /// A record returned at or past the stop bound drops
    /// unconsumed ("expired"): frozen pin 9 consumes zero
    /// further records after stop-deadline expiry. The
    /// mid-run loop passes no bound (`u64::MAX`).
    fn host_poll<H: HostKernel, C: ClockSource>(
        &mut self,
        host: &mut H,
        clock: &mut C,
        wait_ms: i64,
        stop_ns: u64,
    ) -> String {
        let polled = host.poll(wait_ms);
        if !polled.ok {
            self.host_data.transport_loss = true;
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        if polled.data.is_empty() {
            return String::new();
        }
        let now = clock.now();
        if now == u64::MAX {
            self.host_data.transport_loss = true;
            self.fail("error".to_string());
            return "error-path".to_string();
        }
        if now >= stop_ns {
            return "expired".to_string();
        }
        let Some(readiness) = self.host_readiness.clone() else {
            self.host_data.transport_loss = true;
            self.fail("error".to_string());
            return "error-path".to_string();
        };
        self.host_data.consume(&polled.data, &readiness);
        String::new()
    }

    /// Bounded host close: close admission, drain, detach,
    /// snapshot. Facts persist in the closing group right
    /// here, like the lifetimes close one channel over.
    fn close_host<H: HostKernel, C: ClockSource, W: WriterSource>(
        &mut self,
        host: &mut H,
        clock: &mut C,
        writer: &mut W,
    ) {
        let loader = self.cfg.host_loader;
        let active_index = match loader {
            HostLoader::Vmbus => super::host::HT_VB_ACTIVE,
            _ => super::host::HT_CNT_ACTIVE,
        };
        let emitted_index = match loader {
            HostLoader::Vmbus => super::host::HT_VB_EMITTED,
            _ => super::host::HT_CNT_EMITTED,
        };
        let expected_count = host_counter_count(loader);
        let close_ns = clock.now();
        let epoch = self.start_ns.max(1);
        let closed = host.control(&encode_host_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            true,
        ));
        let close_ns = clock.now();
        let mut close = HostCloseHealth {
            detach_ok: true,
            counters_stable: true,
            active_zero: true,
            accounted: true,
        };
        if !closed.ok {
            close.counters_stable = false;
            self.fail("error".to_string());
        }
        let deadline = sat_add_u64(close_ns, JOURNAL_STOP_NS).0;
        // Settle proves the cutoff: active lineages (or
        // operations) at zero means nothing is still
        // outstanding.
        let mut drain_settled = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let result = self.host_poll(host, clock, 10, deadline);
            if !result.is_empty() {
                break;
            }
            let counters = host.counters();
            if counters.ok
                && counters.values.len() == expected_count
                && counters.values[active_index] == 0
            {
                drain_settled = true;
                break;
            }
        }
        if !drain_settled {
            close.active_zero = false;
        }
        let disabled = host.control(&encode_host_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            false,
        ));
        if !disabled.ok {
            close.counters_stable = false;
        }
        let detached = host.detach();
        if !detached.ok {
            close.detach_ok = false;
        } else {
            // The confirmed close boundary: the detach
            // readback, never a pre-write stamp (frozen
            // §8 window honesty). Without a confirmed
            // detach the stamp stays unset and the window
            // falls back; the failed close leg degrades
            // the row through the close proof.
            self.host_close_ns = clock.now();
        }
        // The drain validates before claiming completeness:
        // the empty queue must pair with zero outstanding
        // operations and submitted records reconciled with
        // the drain.
        let mut queue_drained = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let polled = host.poll(0);
            if !polled.ok {
                close.accounted = false;
                break;
            }
            if polled.data.is_empty() {
                let counters = host.counters();
                if !counters.ok || counters.values.len() != expected_count {
                    close.accounted = false;
                    break;
                }
                if counters.values[active_index] == 0
                    && counters.values[emitted_index] == self.host_data.drained()
                {
                    queue_drained = true;
                    break;
                }
                continue;
            }
            // Frozen pin 9, post-detach drain mirror: a
            // straggler returned at or past the stop bound
            // drops unconsumed, leaving the cutoff
            // unproved.
            if clock.now() >= deadline {
                break;
            }
            let Some(readiness) = self.host_readiness.clone() else {
                close.accounted = false;
                self.fail("error".to_string());
                break;
            };
            self.host_data.consume(&polled.data, &readiness);
        }
        if !queue_drained {
            close.accounted = false;
        }
        // The close proof reads two consecutive final
        // snapshots: identical vectors prove stability, a
        // nonzero active leg or unaccounted emitted count
        // fails its own leg instead of yielding a zero.
        let first = host.counters();
        let second = host.counters();
        if !first.ok
            || !second.ok
            || first.values.len() != expected_count
            || second.values != first.values
        {
            close.counters_stable = false;
        }
        if !first.ok
            || first.values.len() != expected_count
            || first.values[active_index] != 0
            || first.values[emitted_index] != self.host_data.drained()
        {
            close.accounted = false;
            if first.ok && first.values.len() == expected_count && first.values[active_index] != 0 {
                close.active_zero = false;
            }
        }
        // The detail channel's read leg: the exact
        // counted sum renders only when both final
        // snapshots read with the expected shape.
        self.host_data.final_counters_read = first.ok
            && second.ok
            && first.values.len() == expected_count
            && second.values.len() == expected_count;
        self.host_counts = first.values.clone();
        if self.host_data.final_counters_read {
            self.host_emitted = Some(first.values[emitted_index]);
        }
        self.host_data.fold_counters(
            &HostCounters {
                ok: first.ok,
                values: first.values.clone(),
            },
            loader,
        );
        self.host_close = close;
        self.host_done = true;
        if !host.close().ok {
            self.host_close.detach_ok = false;
            self.fail("error".to_string());
        }
        // A failed close leg degrades exactly like
        // transport loss: the window and cutoff are
        // unproved, so loss is unknown on every fact.
        if !self.host_close.ok() {
            self.host_data.transport_loss = true;
        }
        self.emit_host_facts(writer);
    }

    /// Persist retained host fact lines in one closing group.
    /// Any failure rolls the group back and quarantines the
    /// rows: unwritten facts stay visible as quarantined,
    /// never as silent drops, and no dangling evidence
    /// cites them.
    fn emit_host_facts<W: WriterSource>(&mut self, writer: &mut W) {
        if !self.host_done {
            return;
        }
        let facts = self.host_data.facts.clone();
        if facts.is_empty() {
            return;
        }
        let backend = match self.cfg.host_loader {
            HostLoader::Vmbus => "tracepoint",
            _ => "fentry_fexit",
        };
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return;
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut failed = false;
        for fact in &facts {
            match self.fact_event(fact, fact.observed_end, "host:interfaces", backend) {
                Ok(line) => lines.push(line),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        let group_end = facts.last().map(|fact| fact.observed_end).unwrap_or(0);
        if !failed {
            for line in &lines {
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return;
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, "exposure_fact");
                if group_end > self.max_persisted_ts {
                    self.max_persisted_ts = group_end;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return;
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.host_data.transport_loss = true;
            self.host_emit_failed = true;
        }
    }

    /// Bounded admission close: close admission, drain, detach, snapshot.
    /// Resolution and emission run later (after the
    /// attempt channel drains and reconciles), never
    /// here: coverage means a settled attempt stream.
    /// Mirrors the lifetimes close one channel over.
    fn close_dma<C: ClockSource, W: WriterSource>(
        &mut self,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        _writer: &mut W,
    ) {
        let close_ns = clock.now();
        let epoch = self.start_ns.max(1);
        let closed = dma.control(&encode_dma_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            true,
        ));
        // Stamp the dma observation close from the control
        // transition: the boundary holds even when the
        // write itself failed (health carries that).
        self.dma_close_ns = close_ns;
        let close_ns = clock.now();
        // Close health grades the persisted coverage: control
        // covers both control writes, drain covers record and
        // counter collection, detach covers the detach and
        // close.
        let mut close = DmaCloseHealth::clean();
        if !closed.ok {
            close.control_ok = false;
            self.fail("error".to_string());
        }
        let deadline = sat_add_u64(close_ns, JOURNAL_STOP_NS).0;
        // Settle proves the cutoff: ACTIVE at zero means no
        // operation is still outstanding. A deadline break
        // or iteration exhaustion without settle leaves the
        // cutoff unproved, so the drain leg fails. The
        // settle claim re-checks the deadline after the
        // counters: a poll batch that consumed the bound
        // proves nothing, and terminal completeness is
        // refused on exhaustion.
        let mut drain_settled = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let result = self.dma_poll_deadline(dma, clock, 10, deadline);
            if !result.is_empty() {
                break;
            }
            // A poll batch that consumed the bound proves
            // nothing further: the settle sample below is an
            // observation read, so expiry suppresses it
            // instead of reading past the cutoff.
            if clock.now() >= deadline {
                break;
            }
            let counters = dma.counters();
            if counters.ok
                && counters.values.len() == DMA_NATIVE_COUNTERS
                && counters.values[super::dma::DM_CNT_ACTIVE] == 0
                && clock.now() < deadline
            {
                drain_settled = true;
                break;
            }
        }
        if !drain_settled {
            close.drain_ok = false;
        }
        let disabled = dma.control(&encode_dma_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            false,
        ));
        if !disabled.ok {
            close.control_ok = false;
        }
        let detached = dma.detach();
        if !detached.ok {
            close.detach_ok = false;
        }
        // Detached/quiet is only a bounded observation cut, never closure proof.
        // An empty poll proves the queue drained; the empty
        // queue must pair with zero outstanding operations
        // and submitted records reconciled with the drain.
        let mut queue_drained = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let polled = dma.poll(0);
            if !polled.ok {
                close.drain_ok = false;
                break;
            }
            // Post-poll expiry: a late record is discarded
            // with the drain unproved — consuming it would
            // credit post-expiry evidence.
            if !polled.data.is_empty() && clock.now() >= deadline {
                break;
            }
            if polled.data.is_empty() {
                // The drain sample below is an observation
                // read: expiry suppresses it instead of
                // reading past the cutoff.
                if clock.now() >= deadline {
                    break;
                }
                let counters = dma.counters();
                if !counters.ok || counters.values.len() != DMA_NATIVE_COUNTERS {
                    close.drain_ok = false;
                    break;
                }
                // The drain claim re-checks the deadline
                // after the counters (the poll above may
                // have consumed it): exhaustion refuses
                // terminal completeness at the next
                // top-check instead of claiming it here.
                if counters.values[super::dma::DM_CNT_ACTIVE] == 0
                    && counters.values[super::dma::DM_CNT_EMITTED] == self.dma_data.drained
                    && clock.now() < deadline
                {
                    queue_drained = true;
                    break;
                }
                continue;
            }
            match self.dma_data.consume(&polled.data, epoch) {
                // Past the bound is loss, already counted: keep draining.
                super::dma::Consumed::Observation | super::dma::Consumed::Capped => {}
                super::dma::Consumed::Invalid => {
                    close.drain_ok = false;
                    self.fail("error".to_string());
                    break;
                }
            }
        }
        if !queue_drained {
            close.drain_ok = false;
        }
        // The final snapshot used for accounting validates
        // like the drain sample, inside the deadline on both
        // edges of the read: a pre-read gate suppresses an
        // expired read outright instead of observing past
        // the cutoff, and a post-read gate discards a sample
        // that started in-bound but returned at or past the
        // cutoff before its counts are used. A nonzero
        // ACTIVE or a changed EMITTED on this last read
        // alone fails the drain leg instead of yielding
        // complete terminal coverage.
        let final_now = clock.now();
        if final_now >= deadline {
            close.drain_ok = false;
            self.dma_data.transport_loss = true;
        } else {
            let final_counters = dma.counters();
            if clock.now() >= deadline {
                close.drain_ok = false;
                self.dma_data.transport_loss = true;
            } else {
                if !final_counters.ok
                    || final_counters.values.len() != DMA_NATIVE_COUNTERS
                    || final_counters.values[super::dma::DM_CNT_ACTIVE] != 0
                    || final_counters.values[super::dma::DM_CNT_EMITTED] != self.dma_data.drained
                {
                    close.drain_ok = false;
                }
                self.dma_counts = final_counters.values.clone();
                self.dma_data.fold_counters(&super::dma::DmaCounters {
                    ok: final_counters.ok,
                    values: final_counters.values.clone(),
                });
            }
        }
        close.drain_ok = close.drain_ok && self.dma_close.drain_ok;
        self.dma_close = close;
        self.dma_done = true;
        if !dma.close().ok {
            self.dma_close.detach_ok = false;
            self.fail("error".to_string());
        }
        // A failed close leg degrades uncertainty exactly
        // like transport loss: the window and cutoff are
        // unproved, so loss is unknown on every object.
        if !self.dma_close.ok() {
            self.dma_data.transport_loss = true;
        }
    }

    /// Bounded admission close: close admission, drain, detach, snapshot.
    /// The close scan runs after detach (hooks quiet, maps
    /// stable, object still loaded) so the end-state snapshot
    /// pairs with the drained events. Resolution and emission
    /// run later, never here. Mirrors the dma close one
    /// channel over.
    fn close_buffers<C: ClockSource, W: WriterSource>(
        &mut self,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
        _writer: &mut W,
    ) {
        let close_ns = clock.now();
        let epoch = self.start_ns.max(1);
        let closed = buffers.control(&encode_buffers_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            true,
        ));
        // Stamp the buffers observation close from the control
        // transition: the boundary holds even when the
        // write itself failed (health carries that).
        self.buffers_close_ns = close_ns;
        let close_ns = clock.now();
        // Close health grades the persisted coverage: control
        // covers both control writes, drain covers record and
        // counter collection, detach covers the detach and
        // close.
        let mut close = BuffersCloseHealth::clean();
        if !closed.ok {
            close.control_ok = false;
            self.fail("error".to_string());
        }
        let deadline = sat_add_u64(close_ns, JOURNAL_STOP_NS).0;
        // Settle proves the cutoff: ACTIVE at zero means no
        // operation is still outstanding. A deadline break
        // or iteration exhaustion without settle leaves the
        // cutoff unproved, so the drain leg fails.
        let mut drain_settled = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let result = self.buffers_poll_deadline(buffers, clock, 10, deadline);
            if !result.is_empty() {
                break;
            }
            // A poll batch that consumed the bound proves
            // nothing further: the settle sample below is an
            // observation read, so expiry suppresses it
            // instead of reading past the cutoff.
            if clock.now() >= deadline {
                break;
            }
            let counters = buffers.counters();
            if counters.ok
                && counters.values.len() == BUFFERS_NATIVE_COUNTERS
                && counters.values[super::buffers::BF_CNT_ACTIVE] == 0
                && clock.now() < deadline
            {
                drain_settled = true;
                break;
            }
        }
        if !drain_settled {
            close.drain_ok = false;
        }
        let disabled = buffers.control(&encode_buffers_control(
            epoch,
            self.attach_ns,
            close_ns,
            false,
            false,
        ));
        if !disabled.ok {
            close.control_ok = false;
        }
        let detached = buffers.detach();
        if !detached.ok {
            close.detach_ok = false;
        }
        // Close scan after detach: hooks quiet, maps stable —
        // but only while the drain proved in-bound and the
        // deadline still holds. A scan started after expiry
        // observes past the settled cutoff, so post-expiry
        // observation work is suppressed outright (the drain
        // leg already failed); the bounded scan truncates if
        // the walk itself crosses the deadline. Cleanup below
        // stays unconditional either way.
        if self.buffers_scope().scans() && drain_settled && clock.now() < deadline {
            let scan = buffers.scan_bounded(deadline);
            self.buffers_data.push_scan(scan);
        }
        // Detached/quiet is only a bounded observation cut, never closure proof.
        let mut queue_drained = false;
        for _ in 0..10000 {
            if clock.now() >= deadline {
                break;
            }
            let polled = buffers.poll(0);
            if !polled.ok {
                close.drain_ok = false;
                break;
            }
            // Post-poll expiry: a late record is discarded
            // with the drain unproved — consuming it would
            // credit post-expiry evidence.
            if !polled.data.is_empty() && clock.now() >= deadline {
                break;
            }
            if polled.data.is_empty() {
                // The drain sample below is an observation
                // read: expiry suppresses it instead of
                // reading past the cutoff.
                if clock.now() >= deadline {
                    break;
                }
                let counters = buffers.counters();
                if !counters.ok || counters.values.len() != BUFFERS_NATIVE_COUNTERS {
                    close.drain_ok = false;
                    break;
                }
                if counters.values[super::buffers::BF_CNT_ACTIVE] == 0
                    && counters.values[super::buffers::BF_CNT_EMITTED] == self.buffers_data.drained
                    && clock.now() < deadline
                {
                    queue_drained = true;
                    break;
                }
                continue;
            }
            match self.buffers_data.consume(&polled.data, epoch) {
                super::buffers::Consumed::Observation => {}
                _ => {
                    close.drain_ok = false;
                    self.fail("error".to_string());
                    break;
                }
            }
        }
        if !queue_drained {
            close.drain_ok = false;
        }
        // The final snapshot used for accounting validates
        // like the drain sample, inside the deadline on both
        // edges of the read: a pre-read gate suppresses an
        // expired read outright instead of observing past
        // the cutoff, and a post-read gate discards a sample
        // that started in-bound but returned at or past the
        // cutoff before its counts are used. A nonzero
        // ACTIVE or a changed EMITTED on this last read
        // alone fails the drain leg instead of yielding
        // complete terminal coverage.
        let final_now = clock.now();
        if final_now >= deadline {
            close.drain_ok = false;
            self.buffers_data.transport_loss = true;
        } else {
            let final_counters = buffers.counters();
            if clock.now() >= deadline {
                close.drain_ok = false;
                self.buffers_data.transport_loss = true;
            } else {
                if !final_counters.ok
                    || final_counters.values.len() != BUFFERS_NATIVE_COUNTERS
                    || final_counters.values[super::buffers::BF_CNT_ACTIVE] != 0
                    || final_counters.values[super::buffers::BF_CNT_EMITTED]
                        != self.buffers_data.drained
                {
                    close.drain_ok = false;
                }
                self.buffers_counts = final_counters.values.clone();
                self.buffers_data
                    .fold_counters(&super::buffers::BuffersCounters {
                        ok: final_counters.ok,
                        values: final_counters.values.clone(),
                    });
            }
        }
        close.drain_ok = close.drain_ok && self.buffers_close.drain_ok;
        self.buffers_close = close;
        self.buffers_done = true;
        if !buffers.close().ok {
            self.buffers_close.detach_ok = false;
            self.fail("error".to_string());
        }
        // A failed close leg degrades uncertainty exactly
        // like transport loss: the window and cutoff are
        // unproved, so loss is unknown on every object.
        if !self.buffers_close.ok() {
            self.buffers_data.transport_loss = true;
        }
    }

    /// Resolve the retained dma capture against the
    /// settled attempt stream and persist fact lines
    /// plus outer events. Runs after the attempt
    /// channel drains and reconciles (or, on the error
    /// and journal-only paths, with that coverage
    /// unproved). Idempotent through `resolve_dma`.
    fn resolve_emit_dma<W: WriterSource>(&mut self, writer: &mut W) {
        self.resolve_dma();
        self.emit_dma_facts(writer);
        self.emit_dma_outer_events(writer);
    }

    /// Resolve the retained buffers capture and persist fact
    /// lines. Runs after the attempt channel drains and
    /// reconciles (or, on the error and journal-only paths,
    /// with that coverage unproved). Idempotent through
    /// `resolve_buffers_capture`.
    fn resolve_emit_buffers<W: WriterSource>(&mut self, writer: &mut W) {
        self.resolve_buffers_capture();
        self.emit_buffers_facts(writer);
    }

    fn resolve_buffers_capture(&mut self) {
        if self.buffers_resolved.is_some() {
            return;
        }
        self.buffers_resolved = Some(self.resolve_scoped_buffers());
    }

    fn buffers_scope(&self) -> BuffersScope {
        BuffersScope::for_profile(&self.cfg.buffers_profile)
    }

    fn resolve_scoped_buffers(&self) -> super::buffer_ledger::ResolvedBuffers {
        let input = self.buffers_resolve_inputs();
        let mut resolved = resolve_buffers_ledger(&input);
        if !self.buffers_scope().scans() {
            for fact in &mut resolved.facts {
                fact.quality[BASELINE] = ChannelQuality {
                    status: "unavailable".to_string(),
                    loss: None,
                };
            }
        }
        resolved
    }

    fn buffers_resolve_inputs(&self) -> BuffersLedgerInput {
        let start = self.buffers_window_start();
        let end = self.buffers_window_end(u64::MAX);
        let close_ok = self.buffers_done && self.buffers_close.ok();
        let scans = self
            .buffers_data
            .scans
            .iter()
            .map(|scan| super::buffer_ledger::ScanInput {
                rows: scan
                    .rows
                    .iter()
                    .map(|row| super::buffer_ledger::ScanRowInput {
                        ino: row.ino,
                        size: row.size,
                        tag: row.tag,
                        generation: row.generation,
                        token: row.token,
                    })
                    .collect(),
                complete: scan.complete,
                dropped_lines: scan.dropped_lines,
                started_ns: scan.started_ns,
                completed_ns: scan.completed_ns,
            })
            .collect();
        // A failed snapshot read degrades unknown-by-default
        // (partial grading) instead of falsely agreeing: any
        // retained scan gap plus transport loss marks it.
        let scan_failed = self.buffers_scope().scans()
            && self.buffers_data.transport_loss
            && self.buffers_data.scans.is_empty();
        let edge_exhaustion = self
            .buffers_counts
            .get(super::buffers::BF_CNT_EDGE_EXHAUSTION)
            .is_some_and(|count| *count != 0);
        BuffersLedgerInput {
            buffers: self.buffers_data.buffers.clone(),
            edges: self.buffers_data.edges.clone(),
            scans,
            scan_failed,
            edge_exhaustion,
            window_start_ns: start,
            window_end_ns: end,
            transport_loss: self.buffers_data.transport_loss,
            close_ok,
        }
    }

    /// Emit resolved buffers facts into one closing group.
    /// Mirrors the dma fact emit one channel over: encode
    /// all, append all, or abort atomically with the seq,
    /// stream, and ts marks rolled back.
    fn emit_buffers_facts<W: WriterSource>(&mut self, writer: &mut W) {
        let facts = match self.buffers_resolved.as_ref() {
            Some(resolved) => resolved.facts.clone(),
            None => return,
        };
        if facts.is_empty() {
            return;
        }
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return;
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut failed = false;
        // Fact lines order by observation exit inside the
        // window; the persisted-ts maximum tracks the
        // group's latest end.
        let mut facts = facts;
        facts.sort_by_key(|fact| fact.observed_end);
        let group_end = facts.last().map(|fact| fact.observed_end).unwrap_or(0);
        for fact in &facts {
            let ts = fact.observed_end.max(1);
            match self.fact_event(
                fact,
                ts,
                super::buffer_ledger::BF_TRANSITIONS_HOOK,
                super::buffer_ledger::BF_TRACE_BACKEND,
            ) {
                Ok(line) => lines.push(line),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            for line in &lines {
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return;
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, "exposure_fact");
                if group_end > self.max_persisted_ts {
                    self.max_persisted_ts = group_end;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return;
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.closing_error = true;
            self.result_state = "error".to_string();
            self.buffers_data.transport_loss = true;
            self.buffers_resolved = None;
            self.buffers_emit_failed = true;
            return;
        }
        let ended = writer.group_end();
        if !ended.ok {
            self.result_state = "unfinalizable".to_string();
        }
    }

    /// Resolve the retained dma capture over the
    /// observation window: queue lines plus outer
    /// operations with the tapped attempts joined. A
    /// truncated join leaves the candidate relation
    /// unproven, so it marks transport loss beside the
    /// unknown paths.
    fn resolve_dma(&mut self) {
        if self.dma_queues_resolved.is_some() {
            return;
        }
        self.dma_data.order_ops();
        let (queues, ops) = self.dma_resolve_inputs();
        self.dma_queues_resolved = Some(resolve_dma_queues(&queues));
        let resolved = resolve_dma_operations(&ops);
        if resolved.join_truncated {
            self.dma_data.transport_loss = true;
        }
        self.dma_ops_resolved = Some(resolved);
    }

    /// True when the tapped attempt stream settled
    /// over the dma window: the source was selected,
    /// the normal close drained and reconciled the
    /// attempt channel (detach verified, no
    /// attempt-arm userspace drop, drain clean with
    /// nothing omitted, end cut present with valid
    /// counters and count identity plus a readable
    /// zero-failure submit count, staged empty,
    /// final stats stable), no confirm-phase batch
    /// arrived post-cut, the miss re-read never
    /// moved past the first read, and every
    /// channel-pure attempt loss leg reads zero. The
    /// dma window nests inside the attempt
    /// observation span (open past startup, close
    /// before detach, all ops complete at close), so
    /// a settled stream covers every in-window
    /// operation interval without timestamp
    /// comparisons across clock domains.
    ///
    /// Leg coupling (receipt carries the matrix):
    /// no source never reconciles; the error close
    /// never sets reconciled nor reads drain stats;
    /// a failed end snapshot leaves the stale
    /// all-zero start vector in the cut store
    /// (stored at start, never cleared — only the
    /// flag clears), which passes the content leg,
    /// so the end-cut flag sole-guards; drain and
    /// confirm batches pass the omit hook; a
    /// confirm failure also voids the aggregate
    /// (pair-guard with the re-read leg); rejected
    /// stays unread (shared): only the attempt-arm flag voids.
    fn dma_attempt_stream_settled(&self) -> bool {
        if !self.cfg.has_attempt {
            return false;
        }
        if !self.attempt_close_reconciled {
            return false;
        }
        if !self.attempt_detach_ok {
            return false;
        }
        if self.attempt_dropped {
            return false;
        }
        if self.stop_drain_busy {
            return false;
        }
        if self.stop_drained != 0 {
            return false;
        }
        if self.confirm_batches != 0 {
            return false;
        }
        if !self.has_end_cut {
            return false;
        }
        if self.end_vals.len() != 6
            || !submit_valid(&self.end_vals)
            || self.end_vals[CNT_SUBMIT_FAIL] != 0
            || !counters_valid(&self.end_vals)
            || !count_identity(&self.end_vals)
        {
            return false;
        }
        if !self.stats_drain.ok || self.stats_drain.staged != 0 {
            return false;
        }
        if !self.has_final_stats {
            return false;
        }
        if self.stats_final.received != self.stats_drain.received
            || self.stats_final.malformed != self.stats_drain.malformed
        {
            return false;
        }
        if self.stats_final.malformed != self.stats_start.malformed
            || self.stats_final.dropped != self.stats_start.dropped
        {
            return false;
        }
        if !self.attempt_known || self.attempt_missed != 0 {
            return false;
        }
        if self.attempt_post_snapshot {
            return false;
        }
        if self.size_omitted != 0 || self.duration_omitted != 0 || self.signal_omitted != 0 {
            return false;
        }
        true
    }

    /// One resolver input pair over the current
    /// observation window. Assembly resolves the
    /// checkpoint prefix through this without storing,
    /// so the close-time resolution still runs fresh.
    fn dma_resolve_inputs(&self) -> (DmaQueueInput, DmaOpInput) {
        let start = self.dma_window_start();
        let end = self.dma_window_end(u64::MAX);
        // Attempt coverage means a settled stream, not
        // a selected source: a standalone dma capture
        // cannot rule out unobserved bounces, and
        // neither can an undrained or lossy stream.
        // Terminal quality needs the settled close
        // itself, not just the transport flags.
        let settled = self.dma_attempt_stream_settled();
        let close_ok = self.dma_done && self.dma_close.ok();
        (
            DmaQueueInput {
                observations: self.dma_data.queues.clone(),
                window_start_ns: start,
                window_end_ns: end,
                transport_loss: self.dma_data.transport_loss,
                close_ok,
            },
            DmaOpInput {
                completions: self.dma_data.ops.clone(),
                attempts: self.dma_data.attempts.clone(),
                attempt_coverage: settled,
                window_start_ns: start,
                window_end_ns: end,
                transport_loss: self.dma_data.transport_loss,
                close_ok,
            },
        )
    }

    /// Emit resolved dma facts into one closing group.
    /// Mirrors the lifetimes fact emit one channel over:
    /// encode all, append all, or abort atomically with
    /// the seq, stream, and ts marks rolled back.
    fn emit_dma_facts<W: WriterSource>(&mut self, writer: &mut W) {
        let mut facts: Vec<crate::model::exposure::ExposureFact> = Vec::new();
        if let Some(ops) = self.dma_ops_resolved.as_ref() {
            facts.extend(ops.facts.iter().cloned());
        }
        if let Some(queues) = self.dma_queues_resolved.as_ref() {
            facts.extend(queues.facts.iter().cloned());
        }
        if facts.is_empty() {
            return;
        }
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return;
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let mut failed = false;
        // Fact lines order by observation exit inside the
        // window; the persisted-ts maximum tracks the
        // group's latest end.
        facts.sort_by_key(|fact| fact.observed_end);
        let group_end = facts.last().map(|fact| fact.observed_end).unwrap_or(0);
        for fact in &facts {
            let ts = fact.observed_end.max(1);
            match self.fact_event(fact, ts, "dma:paths", "fentry_fexit") {
                Ok(line) => lines.push(line),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            for line in &lines {
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return;
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, "exposure_fact");
                if group_end > self.max_persisted_ts {
                    self.max_persisted_ts = group_end;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return;
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.closing_error = true;
            self.result_state = "error".to_string();
            self.dma_data.transport_loss = true;
            self.dma_ops_resolved = None;
            self.dma_queues_resolved = None;
            self.dma_emit_failed = true;
            return;
        }
        let ended = writer.group_end();
        if !ended.ok {
            self.result_state = "unfinalizable".to_string();
        }
    }

    /// Wire generation for one dma mapping token: the
    /// probe token partitioned above the lifecycle
    /// generation space, so the shared gphys wire-id
    /// space never collides across channels.
    fn dma_wire_generation(token: u64) -> u64 {
        token | (1u64 << 63)
    }

    /// Emit outer map/unmap completions as
    /// registry-normalized lifecycle events in one closing
    /// group, under the frozen attempt-gated precedence: a
    /// linked outer map takes the pending path (its
    /// operation id is the attempt's op id, so the
    /// registry pairs it through the existing pending
    /// store with the carried mapping), while an unlinked
    /// outer map pairs wire-style with a minted mapping
    /// and is never dropped for lacking an attempt.
    /// Linked failures resolve the pending op with no
    /// mapping minted; unlinked failures travel the wire
    /// failure arm; dangling releases carry the miss
    /// identity with the frozen cause. Any failure rolls
    /// the group back; admitted completions pair and none
    /// drop silently.
    ///
    /// Full-channel mixes (lifecycle co-recorded) keep
    /// both completions on separate paths: the inner
    /// takes the wire path live, never touching
    /// pending, while the linked outer resolves the
    /// live-opened pending op at close — no `duplicate
    /// result`, no inner-wins (F3 erratum); facts
    /// persist with full evidence either way.
    fn emit_dma_outer_events<W: WriterSource>(&mut self, writer: &mut W) {
        let ops = match self.dma_ops_resolved.clone() {
            Some(ops) => ops,
            None => return,
        };
        // Hook admission is the only registry change dma
        // needs; admit once before normalizing (idempotent
        // backstop: startup already admitted when dma was
        // selected).
        if admit_dma_hooks(&mut self.registry).is_err() {
            self.dma_emit_failed = true;
            return;
        }
        // The tapped attempts already opened their pending
        // ops in the live registry at tap time, in tap
        // order, before any later live event normalized:
        // the linked completions below pair against that
        // live pending store. Nothing re-opens here (a
        // second open would read `duplicate operation`).
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return;
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let mut lines: Vec<(Vec<u8>, String, u64)> = Vec::new();
        let mut failed = false;
        for operation in &ops.operations {
            let completion = match self
                .dma_data
                .ops
                .binary_search_by_key(&operation.ordinal, |completion| completion.ordinal)
            {
                Ok(at) => self.dma_data.ops[at].clone(),
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            let sg = operation.nents > 0;
            let event = match operation.kind {
                super::dma_ledger::DM_OP_MAP => {
                    let mut ev = Event::default();
                    self.fill_source_hook(&mut ev);
                    ev.kind = "map_result".to_string();
                    ev.source_hook = if sg {
                        "fexit:dma_map_sg_attrs"
                    } else if completion.direct {
                        "fexit:dma_map_phys"
                    } else {
                        "fexit:dma_map_page_attrs"
                    }
                    .to_string();
                    // The strict event reader rejects an
                    // empty backend: tracing names the
                    // fentry/fexit mechanism, like the
                    // lifecycle channel's identical hooks.
                    ev.source_backend = "tracing".to_string();
                    ev.ts_ns = completion.exit_ns.max(1);
                    ev.map_result.operation_id = operation.operation_id.clone();
                    ev.map_result.success = completion.result == 0;
                    if completion.result == 0 {
                        if let Some(token) = operation.mapping_token {
                            let generation = Self::dma_wire_generation(token);
                            ev.map_result.has_mapping_id = true;
                            ev.map_result.mapping_id = format!("gen-{generation}");
                            match completion.size_bytes {
                                Ok(size) => {
                                    ev.map_result.has_mapped_bytes = true;
                                    ev.map_result.mapped_bytes = size;
                                }
                                Err(reason) => {
                                    ev.map_result.mapped_bytes_reason = reason.to_string();
                                }
                            }
                            if operation.attempt.is_none() {
                                // Unlinked success: the wire
                                // path mints the mapping.
                                ev.map_result.has_wire_generation = true;
                                ev.map_result.wire_generation = generation;
                                ev.map_result.has_wire_identity = true;
                                ev.map_result.wire_identity = "known".to_string();
                            }
                            // Linked success: the pending
                            // path pairs the attempt's op
                            // id with the carried mapping;
                            // no wire fields.
                        }
                    } else if operation.attempt.is_none() {
                        // Unlinked failure: the wire
                        // failure arm (generation 0, no
                        // identity); never a mapping.
                        ev.map_result.has_return_code = true;
                        ev.map_result.return_code = completion.result as i64;
                        ev.map_result.has_wire_generation = true;
                        ev.map_result.wire_generation = 0;
                    } else {
                        // Linked failure: the pending
                        // failure arm resolves the op
                        // with no mapping minted.
                        ev.map_result.has_return_code = true;
                        ev.map_result.return_code = completion.result as i64;
                    }
                    ev
                }
                super::dma_ledger::DM_OP_UNMAP => {
                    let mut ev = Event::default();
                    self.fill_source_hook(&mut ev);
                    ev.kind = "unmap".to_string();
                    ev.source_hook = if sg {
                        "fentry:dma_unmap_sg_attrs"
                    } else if completion.direct {
                        "fentry:dma_unmap_phys"
                    } else {
                        "fentry:dma_unmap_page_attrs"
                    }
                    .to_string();
                    ev.source_backend = "tracing".to_string();
                    ev.ts_ns = completion.exit_ns.max(1);
                    match operation.mapping_token {
                        Some(token) => {
                            let generation = Self::dma_wire_generation(token);
                            ev.unmap.has_mapping_id = true;
                            ev.unmap.mapping_id = format!("gen-{generation}");
                            ev.unmap.has_wire_generation = true;
                            ev.unmap.wire_generation = generation;
                            ev.unmap.has_wire_identity = true;
                            ev.unmap.wire_identity = "known".to_string();
                        }
                        None => {
                            // Dangling release: the miss
                            // identity carries no mapping
                            // and resolves unknown with
                            // the frozen cause.
                            ev.unmap.has_wire_generation = true;
                            ev.unmap.wire_generation = 0;
                            ev.unmap.has_wire_identity = true;
                            ev.unmap.wire_identity = "miss".to_string();
                        }
                    }
                    ev
                }
                // Coherent alloc/free persist as facts only:
                // no lifecycle event kind names them, so no
                // registry path applies.
                _ => continue,
            };
            let normalized = match self.registry.normalize(event, "capture") {
                Ok(normalized) => normalized,
                Err(_) => {
                    failed = true;
                    break;
                }
            };
            let kind = normalized.kind.clone();
            let ts = normalized.ts_ns;
            match encode_event_line(&normalized) {
                Ok(line) => lines.push((line, kind, ts)),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            for (line, kind, ts) in &lines {
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return;
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, kind);
                // Dma completions mint real operation and
                // mapping identities, so the reader-budget
                // estimate counts them with the ordinary
                // channel's.
                if kind == "map_result" {
                    self.persisted_map += 1;
                    self.persisted_dma += 1;
                } else if kind == "unmap" {
                    self.persisted_unmap += 1;
                    self.persisted_dma += 1;
                }
                if *ts > self.max_persisted_ts {
                    self.max_persisted_ts = *ts;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return;
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.closing_error = true;
            self.result_state = "error".to_string();
            self.dma_data.transport_loss = true;
            self.dma_ops_resolved = None;
            self.dma_emit_failed = true;
            return;
        }
        let ended = writer.group_end();
        if !ended.ok {
            self.result_state = "unfinalizable".to_string();
        }
        self.dma_ops_resolved = None;
    }

    /// Poll one dma record into the capture; "closed" ends the drain.
    fn dma_poll<C: ClockSource>(
        &mut self,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        wait_ms: i64,
    ) -> String {
        self.dma_poll_deadline(dma, clock, wait_ms, u64::MAX)
    }

    /// Poll one dma record against the close
    /// deadline: the call takes the deadline and each
    /// blocking poll caps to the remaining bound,
    /// rechecked per poll. "closed" ends the drain.
    fn dma_poll_deadline<C: ClockSource>(
        &mut self,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        wait_ms: i64,
        deadline: u64,
    ) -> String {
        // The finite-deadline drain stops at expiry
        // with zero further polls: each blocking poll
        // caps to the remaining bound at its own poll
        // time, and once the clock reaches the deadline
        // the call returns with the records drained so
        // far (the caller grades the cutoff). The
        // unbounded wrapper above never expires.
        // Scripted clocks burn a tick per poll here.
        for _ in 0..super::dma::DMA_DRAIN_PER_TICK {
            let now = clock.now();
            if now == u64::MAX {
                self.dma_data.transport_loss = true;
                return "closed".to_string();
            }
            if deadline != u64::MAX && now >= deadline {
                return String::new();
            }
            let wait = if deadline == u64::MAX {
                wait_ms
            } else {
                let remaining_ms =
                    (deadline.saturating_sub(now) / 1_000_000).min(i64::MAX as u64) as i64;
                wait_ms.min(remaining_ms.max(0))
            };
            let polled = dma.poll(wait);
            if !polled.ok {
                self.dma_data.transport_loss = true;
                return "closed".to_string();
            }
            if polled.data.is_empty() {
                return String::new();
            }
            // Post-poll expiry: a record that arrived at or
            // past the deadline is discarded, never consumed
            // — the observation landed outside the settled
            // cutoff, so retaining it would credit
            // post-expiry evidence. The caller grades the
            // cutoff from the empty return.
            if deadline != u64::MAX && clock.now() >= deadline {
                return String::new();
            }
            match self.dma_data.consume(&polled.data, self.start_ns.max(1)) {
                super::dma::Consumed::Observation => {}
                super::dma::Consumed::Capped | super::dma::Consumed::Invalid => {}
            }
        }
        String::new()
    }

    /// Poll one buffers record into the capture; "closed" ends the drain.
    fn buffers_poll<C: ClockSource>(
        &mut self,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
        wait_ms: i64,
    ) -> String {
        self.buffers_poll_deadline(buffers, clock, wait_ms, u64::MAX)
    }

    /// Poll one buffers record against the close
    /// deadline: the call takes the deadline and each
    /// blocking poll caps to the remaining bound,
    /// rechecked per poll. "closed" ends the drain.
    fn buffers_poll_deadline<C: ClockSource>(
        &mut self,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
        wait_ms: i64,
        deadline: u64,
    ) -> String {
        // The finite-deadline drain stops at expiry
        // with zero further polls (the dma precedent
        // one channel over).
        for _ in 0..super::buffers::BUFFERS_DRAIN_PER_TICK {
            let now = clock.now();
            if now == u64::MAX {
                self.buffers_data.transport_loss = true;
                return "closed".to_string();
            }
            if deadline != u64::MAX && now >= deadline {
                return String::new();
            }
            let wait = if deadline == u64::MAX {
                wait_ms
            } else {
                let remaining_ms =
                    (deadline.saturating_sub(now) / 1_000_000).min(i64::MAX as u64) as i64;
                wait_ms.min(remaining_ms.max(0))
            };
            let polled = buffers.poll(wait);
            if !polled.ok {
                self.buffers_data.transport_loss = true;
                return "closed".to_string();
            }
            if polled.data.is_empty() {
                return String::new();
            }
            // Post-poll expiry: a record that arrived at or
            // past the deadline is discarded, never consumed
            // — the observation landed outside the settled
            // cutoff, so retaining it would credit
            // post-expiry evidence. The caller grades the
            // cutoff from the empty return.
            if deadline != u64::MAX && clock.now() >= deadline {
                return String::new();
            }
            match self
                .buffers_data
                .consume(&polled.data, self.start_ns.max(1))
            {
                super::buffers::Consumed::Observation => {}
                super::buffers::Consumed::Capped | super::buffers::Consumed::Invalid => {}
            }
        }
        String::new()
    }

    /// Run one bounded snapshot scan when the cadence
    /// elapsed (10 s): short-lived buffers never survive
    /// to the close scan, so periodic scans catch held
    /// buffers mid-window. Scan rows inherit the capture
    /// window at resolve time.
    fn maybe_scan_buffers(&mut self, buffers: &mut dyn BuffersKernel, now: u64) {
        const SCAN_CADENCE_NS: u64 = 10_000_000_000;
        if !self.buffers_scope().scans()
            || now.saturating_sub(self.buffers_last_scan_ns) < SCAN_CADENCE_NS
        {
            return;
        }
        self.buffers_last_scan_ns = now;
        let scan = buffers.scan();
        self.buffers_data.push_scan(scan);
    }

    /// Open dma admission over the capture window.
    fn open_dma<C: ClockSource>(&mut self, dma: &mut dyn DmaKernel, clock: &mut C) -> String {
        let start = clock.now();
        if start == u64::MAX {
            return "clock unavailable".to_string();
        }
        if !dma
            .control(&encode_dma_control(
                self.start_ns.max(1),
                start,
                0,
                true,
                true,
            ))
            .ok
        {
            return "dma control write failed".to_string();
        }
        // Stamp the opening after the control write
        // succeeds (confirmed by its readback), never
        // before it: an operation beginning and ending
        // between a pre-write stamp and the write would sit
        // inside a window later reported complete without
        // ever being observable. The installed block keeps
        // the pre-write start, so probe eligibility is
        // unchanged and gap-window observations drop
        // counted as edge effects. Coverage and resolution
        // share this one confirmed boundary (the lifetimes
        // precedent one channel over).
        let confirmed = clock.now();
        if confirmed == u64::MAX {
            return "clock unavailable".to_string();
        }
        self.dma_open_ns = confirmed;
        String::new()
    }

    /// Dma observation window start.
    fn dma_window_start(&self) -> u64 {
        self.dma_open_ns
    }

    /// Dma observation window end.
    fn dma_window_end(&self, fallback: u64) -> u64 {
        if self.dma_close_ns != 0 {
            self.dma_close_ns
        } else {
            fallback
        }
    }

    /// Open buffers admission over the capture window.
    fn open_buffers<C: ClockSource>(
        &mut self,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
    ) -> String {
        let start = clock.now();
        if start == u64::MAX {
            return "clock unavailable".to_string();
        }
        if !buffers
            .control(&encode_buffers_control(
                self.start_ns.max(1),
                start,
                0,
                true,
                true,
            ))
            .ok
        {
            return "buffers control write failed".to_string();
        }
        // Stamp the opening after the control write
        // succeeds (the dma precedent one channel over).
        let confirmed = clock.now();
        if confirmed == u64::MAX {
            return "clock unavailable".to_string();
        }
        self.buffers_open_ns = confirmed;
        // Anchor the mid-window cadence to the opening: the
        // first periodic scan lands 10 s after admission-open,
        // never on an absolute tick a workload cannot time.
        self.buffers_last_scan_ns = confirmed;
        // Baseline scan at attach: pre-existing buffers
        // enter the ledger before any workload event.
        if self.buffers_scope().scans() {
            let scan = buffers.scan();
            self.buffers_data.push_scan(scan);
        }
        String::new()
    }

    /// Buffers observation window start.
    fn buffers_window_start(&self) -> u64 {
        self.buffers_open_ns
    }

    /// Buffers observation window end.
    fn buffers_window_end(&self, fallback: u64) -> u64 {
        if self.buffers_close_ns != 0 {
            self.buffers_close_ns
        } else {
            fallback
        }
    }

    /// Clean rollback after a pre-readiness failure.
    fn refuse<K: KernelSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        writer: &mut W,
        reason: String,
    ) -> RunResult {
        let residual = writer.abandon();
        let closed = kernel.close();
        if !residual.is_empty() || !closed.ok {
            let mut diag = reason;
            if !residual.is_empty() {
                diag += &format!("; writer residual: {residual}");
            }
            if !closed.ok {
                diag += &format!("; close: {}", closed.message);
            }
            return RunResult {
                exit_code: EXIT_ERROR,
                end_reason: "unknown".to_string(),
                outcome: "refusal-rollback-failed".to_string(),
                diagnostic: diag,
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
        // The aggregate-budget refusal carries its frozen
        // code; every other startup refusal stays codeless.
        let code = if reason.starts_with(super::budget::AGGREGATE_OVER_BUDGET) {
            super::budget::AGGREGATE_OVER_BUDGET.to_string()
        } else {
            String::new()
        };
        RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic: reason,
            fix: String::new(),
            code,
            unknown: false,
            trusted: false,
        }
    }

    fn extra_channels(&self) -> bool {
        self.cfg.has_lifecycle || self.cfg.has_copy || self.cfg.has_dma
    }

    /// Verify one extra channel's mv_counts + ring; "" ok.
    fn check_channel_maps<K: KernelSource>(
        &mut self,
        kernel: &mut K,
        channel: i64,
        tag: &str,
        ring_map: &str,
        ring_bytes: u32,
    ) -> String {
        let counts = kernel.map_info_at(channel, "mv_counts");
        if !counts.ok {
            return format!("map {tag} mv_counts: {}", counts.message);
        }
        if counts.map_type != MAP_TYPE_ARRAY
            || counts.key_size != 4
            || counts.value_size != 8
            || counts.max_entries != 6
        {
            return format!("map {tag} mv_counts geometry");
        }
        let ring = kernel.map_info_at(channel, ring_map);
        if !ring.ok {
            return format!("map {tag} {ring_map}: {}", ring.message);
        }
        if ring.map_type != MAP_TYPE_RINGBUF {
            return format!("map {tag} {ring_map} geometry");
        }
        if ring.max_entries != ring_bytes {
            return format!("map {tag} {ring_map} ring size");
        }
        String::new()
    }

    /// Admit enabled hooks to the registry; "" ok else reason.
    ///
    /// Admission (which hooks) follows record's
    /// capability selection; the namespace is a frozen
    /// semantic property (swiotlb hooks observe physical
    /// tlb-pool addresses, not IOVAs). Events from
    /// unadmitted hooks stay unpaired; a registry
    /// rejection here refuses before any probe attaches.
    fn admit_channel_hooks(&mut self) -> String {
        let mut res: Result<(), _> = Ok(());
        if self.cfg.has_lifecycle {
            res = self
                .registry
                .admit_hook(HOOK_MAP_RESULT, "tlb-phys")
                .and_then(|()| self.registry.admit_hook(HOOK_UNMAP, "tlb-phys"));
        }
        if res.is_ok() && self.cfg.has_copy {
            res = self
                .registry
                .admit_hook(HOOK_SYNC_DEVICE, "tlb-phys")
                .and_then(|()| self.registry.admit_hook(HOOK_SYNC_CPU, "tlb-phys"))
                .and_then(|()| self.registry.admit_hook(HOOK_BOUNCE, "tlb-phys"));
        }
        if res.is_ok() && self.cfg.has_dma {
            // The live attempt tap opens pending ops
            // through an admitted dma hook, so dma hooks
            // admit at startup beside the channel hooks.
            res = admit_dma_hooks(&mut self.registry);
        }
        if res.is_err() {
            return "hook admission failed".to_string();
        }
        String::new()
    }

    /// Transactional start; "" means ready, else the reason.
    pub fn startup<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut journal = NativeJournalKernel::new();
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        let mut buffers = NativeBuffers::new();
        self.startup_with_journal(
            kernel,
            &mut journal,
            &mut lifetimes,
            &mut dma,
            &mut buffers,
            clock,
            signal,
            writer,
        )
    }

    /// Ordinary startup phase: open, load, map geometries,
    /// offsets, channel maps, start snapshots, start stats.
    /// Runs as the Ordinary body of the shared startup path,
    /// so the budget guard always precedes it.
    fn startup_ordinary_phase<K: KernelSource, C: ClockSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
    ) -> Result<(), String> {
        let opened = kernel.open_session();
        if !opened.ok {
            return Err(format!("open: {}", opened.message));
        }
        let loaded = kernel.load();
        if !loaded.ok {
            return Err(format!("load: {}", loaded.message));
        }
        self.copy_attribution = kernel.copy_attribution();
        let counts = kernel.map_info("mv_counts");
        if !counts.ok {
            return Err(format!("map mv_counts: {}", counts.message));
        }
        if counts.map_type != MAP_TYPE_ARRAY
            || counts.key_size != 4
            || counts.value_size != 8
            || counts.max_entries != 6
        {
            return Err("map mv_counts geometry".to_string());
        }
        let ring = kernel.map_info("mv_attempts");
        if !ring.ok {
            return Err(format!("map mv_attempts: {}", ring.message));
        }
        if ring.map_type != MAP_TYPE_RINGBUF {
            return Err("map mv_attempts geometry".to_string());
        }
        if self.cfg.has_ring_bytes && ring.max_entries != self.cfg.ring_bytes {
            return Err("map mv_attempts ring size".to_string());
        }
        // The load-time offset table installs between load
        // and attach: the program reads every attempt field
        // through it, so a bad install refuses here, before
        // any firing can misread.
        let offgeom = kernel.map_info("mv_offsets");
        if !offgeom.ok {
            return Err(format!("map mv_offsets: {}", offgeom.message));
        }
        let offsets_len = crate::platform::narrow::MV_OFFSETS_TABLE_LEN as u32;
        if offgeom.map_type != MAP_TYPE_ARRAY
            || offgeom.key_size != 4
            || offgeom.value_size != offsets_len
            || offgeom.max_entries != 1
        {
            return Err("map mv_offsets geometry".to_string());
        }
        let bad = validate_table_extents(
            self.cfg.off_loc,
            self.cfg.off_size,
            self.cfg.off_force,
            self.cfg.off_fixed_end,
        );
        if !bad.is_empty() {
            return Err(format!("install offsets: {bad}"));
        }
        let table = encode_offsets_table(
            self.cfg.off_loc,
            self.cfg.off_size,
            self.cfg.off_force,
            self.cfg.off_fixed_end,
        );
        let installed = kernel.install_offsets(&table);
        if !installed.ok {
            return Err(format!("install offsets: {}", installed.message));
        }
        if self.cfg.has_lifecycle {
            let lc_maps = self.check_channel_maps(
                kernel,
                1,
                "lc",
                "mv_lifecycle",
                self.cfg.lifecycle_ring_bytes,
            );
            if !lc_maps.is_empty() {
                return Err(lc_maps);
            }
        }
        if self.cfg.has_copy {
            let cp_maps =
                self.check_channel_maps(kernel, 2, "cp", "mv_copies", self.cfg.copy_ring_bytes);
            if !cp_maps.is_empty() {
                return Err(cp_maps);
            }
            let fb = kernel.map_info_at(2, "mv_copy_fb");
            if !fb.ok {
                return Err(format!("map cp mv_copy_fb: {}", fb.message));
            }
            if fb.map_type != MAP_TYPE_ARRAY
                || fb.key_size != 4
                || fb.value_size != 8
                || fb.max_entries != 4
            {
                return Err("map cp mv_copy_fb geometry".to_string());
            }
            let claims = kernel.map_info_at(2, "mv_claims");
            if !claims.ok {
                return Err(format!("map cp mv_claims: {}", claims.message));
            }
            if claims.map_type != MAP_TYPE_ARRAY
                || claims.key_size != 4
                || claims.value_size != 16
                || claims.max_entries != 4096
            {
                return Err("map cp mv_claims geometry".to_string());
            }
        }
        if !self.stable_pair_at(kernel, clock, 0) {
            return Err("start snapshot unresolved".to_string());
        }
        self.start_vals = self.end_vals.clone();
        self.start_pair_ts = self.end_pair_ts;
        self.has_start_pair = true;
        self.has_end_cut = false;
        if !all_zero(&self.start_vals) {
            return Err("start snapshot nonzero".to_string());
        }
        if self.cfg.has_lifecycle {
            if !self.stable_pair_at(kernel, clock, 1) {
                return Err("start lc snapshot unresolved".to_string());
            }
            self.start_vals_lc = self.end_vals_lc.clone();
            self.has_end_cut_lc = false;
            if !all_zero(&self.start_vals_lc) {
                return Err("start lc snapshot nonzero".to_string());
            }
        }
        if self.cfg.has_copy {
            if !self.stable_pair_at(kernel, clock, 2) {
                return Err("start cp snapshot unresolved".to_string());
            }
            self.start_vals_cp = self.end_vals_cp.clone();
            self.has_end_cut_cp = false;
            if !all_zero(&self.start_vals_cp) {
                return Err("start cp snapshot nonzero".to_string());
            }
        }
        let baseline = kernel.stats();
        if !baseline.ok {
            return Err(format!("start stats: {}", baseline.message));
        }
        self.stats_start = baseline;
        if self.extra_channels() {
            let ch0 = kernel.stats_at(0);
            if !ch0.ok {
                return Err(format!("start ch0 stats: {}", ch0.message));
            }
            self.stats_start_ch0 = ch0;
            if self.cfg.has_lifecycle {
                let blc = kernel.stats_at(1);
                if !blc.ok {
                    return Err(format!("start lc stats: {}", blc.message));
                }
                self.stats_start_lc = blc;
            }
            if self.cfg.has_copy {
                let bcp = kernel.stats_at(2);
                if !bcp.ok {
                    return Err(format!("start cp stats: {}", bcp.message));
                }
                self.stats_start_cp = bcp;
            }
        }
        Ok(())
    }

    /// Journal startup phase: capture state, then prepare.
    /// Runs as the Journal body of the shared startup path.
    fn startup_journal_prepare<J: JournalKernel>(&mut self, journal: &mut J) -> Result<(), String> {
        self.journal_data = JournalCapture::new(
            self.start_ns.max(1),
            self.start_ns,
            self.cfg.journal_profile.clone(),
            self.cfg.journal_evidence_class.as_str(),
            self.cfg.journal_callers,
        );
        let epoch = self.journal_data.session.epoch;
        let callers = self.cfg.journal_callers;
        let prepared = journal.prepare(&encode_journal_control(epoch, 0, 0, false, false, callers));
        if !prepared.ok {
            return Err(prepared.message);
        }
        Ok(())
    }

    /// Lifetimes startup phase: capture state, then prepare.
    /// Runs as the Lifetimes body of the shared startup path.
    fn startup_lifetimes_prepare(
        &mut self,
        lifetimes: &mut dyn LifetimesKernel,
    ) -> Result<(), String> {
        self.lifetimes_data = LifetimesCapture::new();
        let epoch = self.start_ns.max(1);
        let prepared = lifetimes.prepare(&encode_lifetimes_control(epoch, 0, 0, false, false));
        if !prepared.ok {
            return Err(prepared.message);
        }
        Ok(())
    }

    fn startup_dma_prepare(&mut self, dma: &mut dyn DmaKernel) -> Result<(), String> {
        self.dma_data =
            DmaCapture::for_scope(super::dma::DmaScope::for_profile(&self.cfg.dma_profile));
        let epoch = self.start_ns.max(1);
        let prepared = dma.prepare(&encode_dma_control(epoch, 0, 0, false, false));
        if !prepared.ok {
            return Err(prepared.message);
        }
        Ok(())
    }

    fn startup_buffers_prepare(&mut self, buffers: &mut dyn BuffersKernel) -> Result<(), String> {
        self.buffers_data = BuffersCapture::new();
        let epoch = self.start_ns.max(1);
        let prepared = buffers.prepare(&encode_buffers_control(epoch, 0, 0, false, false));
        if !prepared.ok {
            return Err(prepared.message);
        }
        Ok(())
    }

    /// Transactional start with an explicit journal source.
    #[allow(clippy::too_many_arguments)]
    pub fn startup_with_journal<
        K: KernelSource,
        J: JournalKernel,
        C: ClockSource,
        G: SignalSource,
        W: WriterSource,
    >(
        &mut self,
        kernel: &mut K,
        journal: &mut J,
        lifetimes: &mut dyn LifetimesKernel,
        dma: &mut dyn DmaKernel,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let sig_ready = signal.setup();
        if !sig_ready.ok {
            return format!("signal setup: {}", sig_ready.message);
        }
        self.start_ns = clock.now();
        self.max_persisted_ts = self.start_ns;
        self.session_id = format!("cap-{}-{}", format_u64(self.start_ns), self.cfg.pid);
        // One startup path: the aggregate-budget guard
        // decides first, then every loader entry dispatches
        // in order; over budget refuses with zero entries.
        // The config clone frees the bodies to borrow the
        // collector mutably through dispatch. Exposure-only
        // runs dispatch nothing: no hooks were requested, so
        // nothing opens, loads, or attaches.
        let diagnostic = super::budget::diagnostic_mode();
        let gate_cfg = self.cfg.clone();
        let started = startup_guarded(
            &gate_cfg,
            &[],
            diagnostic,
            &mut std::io::stderr(),
            &startup_loaders(&gate_cfg),
            |loader| match loader {
                BudgetLoader::Ordinary => self.startup_ordinary_phase(kernel, clock),
                BudgetLoader::Journal => self.startup_journal_prepare(journal),
                BudgetLoader::Lifetimes => self.startup_lifetimes_prepare(lifetimes),
                BudgetLoader::Dma => self.startup_dma_prepare(dma),
                BudgetLoader::Buffers => self.startup_buffers_prepare(buffers),
                // Never dispatched: the lazy DirectMap entry
                // runs at the first sweep, not at startup.
                BudgetLoader::DirectMap => Ok(()),
                // Host loaders never reach this ordinary/mixed
                // startup dispatch: host-only runs prepare
                // through startup_host_only instead, and
                // host mixes refuse before dispatch. The arm
                // stays a no-op.
                BudgetLoader::HostGhcb | BudgetLoader::HostTdx | BudgetLoader::HostVmbus => Ok(()),
            },
        );
        if let Err(reason) = started {
            return reason;
        }
        if self.cfg.has_journal && self.cfg.journal_only {
            let made = writer.create(&self.cfg.output, self.cfg.max_events_bytes);
            if !made.ok {
                return "journal output create failed".to_string();
            }
            // Nothing is observed before the journal opens, so the window
            // starts once the probes are attached.
            let attached = journal.attach();
            if !attached.ok {
                return attached.message;
            }
            self.attach_ns = clock.now();
            self.journal_data.capture_start = self.attach_ns;
            self.ready_ns = clock.now();
            let checkpoint_note = self.checkpoint(writer, self.ready_ns);
            if !checkpoint_note.is_empty() {
                return checkpoint_note;
            }
            let note = self.open_journal(journal, clock);
            if !note.is_empty() {
                return note;
            }
            self.announce_ready();
            return String::new();
        }
        // Loader entries dispatched up front through the
        // shared startup path, in ordinary, journal,
        // lifetimes order.
        let made = writer.create(&self.cfg.output, self.cfg.max_events_bytes);
        if !made.ok {
            return format!("output {}: {}", made.kind, made.message);
        }
        self.output_fs = fs_type_name(&self.cfg.output);
        if self.extra_channels() {
            let admitted = self.admit_channel_hooks();
            if !admitted.is_empty() {
                return admitted;
            }
        }
        if self.cfg.has_attempt {
            let attached = kernel.attach();
            if !attached.ok {
                return format!("attach: {}", attached.message);
            }
        }
        // The window floor: every link exists, and no probe
        // records before the gate opens below, so no event is
        // older than the floor (the reader would refuse it) and
        // all channels cover the window from its start.
        self.attach_ns = clock.now();
        if self.cfg.has_attempt {
            let opened = kernel.open_gate();
            if !opened.ok {
                return format!("open gate: {}", opened.message);
            }
            // The attempt gate opens last, so this bounds the
            // attempt hook's live interval from below on the
            // same clock as the window.
            self.attempt_attach_done_ns = clock.now();
        } else {
            // No hooks were requested: the window floor doubles
            // as the attach instant.
            self.attempt_attach_done_ns = self.attach_ns;
        }
        if self.cfg.has_copy {
            // Arm only after the gate: a call missed before it must not count as recovered.
            let armed = kernel.set_copy_armed(true);
            if !armed.ok {
                return format!("arm copy: {}", armed.message);
            }
        }
        if self.cfg.has_journal {
            self.journal_data.capture_start = self.attach_ns;
            let attached = journal.attach();
            if !attached.ok {
                return attached.message;
            }
        }
        if self.cfg.has_lifetimes && !self.cfg.lifetimes_cell.is_empty() {
            self.name_direct_map(lifetimes);
            if !lifetimes.attach().ok {
                return "lifetimes attach failed".to_string();
            }
        }
        if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() && !dma.attach().ok {
            return "dma attach failed".to_string();
        }
        self.dma_data.unrecorded = dma.unrecorded();
        if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() && !buffers.attach().ok {
            return "buffers attach failed".to_string();
        }
        // Admission opens before the opening sweep and closes after the
        // closing one: a call neither sees would look like a difference.
        let lifetimes_on = self.cfg.has_lifetimes && !self.cfg.lifetimes_cell.is_empty();
        if lifetimes_on && self.sweeps_direct_map() {
            let note = self.open_lifetimes(lifetimes, clock);
            if !note.is_empty() {
                return note;
            }
        }
        // The attach baseline anchors the late-attach census
        // before readiness is declared: no workload precedes
        // it, and the readiness checkpoint already carries it.
        self.run_direct_map_baseline(clock, signal);
        // Ready means firing is live; R starts a guard later, past in-flight maps.
        // Readiness declares once the baseline window closed, so the
        // readiness checkpoint horizon covers the baseline it carries.
        self.ready_ns = clock.now();
        let t_r = sat_add_u64(self.ready_ns, LIVENESS_GUARD_NS).0;
        self.live.retarget(self.attach_ns, t_r);
        let checkpoint_note = self.checkpoint(writer, self.ready_ns);
        if !checkpoint_note.is_empty() {
            return format!("output readiness checkpoint: {checkpoint_note}");
        }
        if self.cfg.has_journal {
            let note = self.open_journal(journal, clock);
            if !note.is_empty() {
                return note;
            }
        }
        if lifetimes_on && !self.sweeps_direct_map() {
            let note = self.open_lifetimes(lifetimes, clock);
            if !note.is_empty() {
                return note;
            }
        }
        if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
            let note = self.open_dma(dma, clock);
            if !note.is_empty() {
                return note;
            }
        }
        if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() {
            let note = self.open_buffers(buffers, clock);
            if !note.is_empty() {
                return note;
            }
        }
        if self.cfg.has_pool_sample {
            // Baseline pool sample, persisted first: the file
            // stays chronological (baseline, periodic, final)
            // so order-based reducers cannot misread a held
            // baseline as a late sample. Pool samples are not
            // bridge-delivered, so only the persisted-ts
            // maximum moves.
            let base = self.sample_pool_now(clock);
            let line = match self.pool_sample_event(&base.0, base.1) {
                Ok(line) => line,
                Err(_) => {
                    self.next_seq -= 1;
                    return "output pool baseline unencodable".to_string();
                }
            };
            let wrote = writer.append(&line);
            if !wrote.ok {
                self.next_seq -= 1;
                return format!("output pool baseline {}: {}", wrote.kind, wrote.message);
            }
            self.account_line(&line, "pool_sample");
            if base.0.has_used_bytes || base.0.has_capacity_bytes {
                self.pool_ok = true;
            }
            if base.1 > self.max_persisted_ts {
                self.max_persisted_ts = base.1;
            }
            self.note_pool_reason(&base.0);
        }
        self.pool_next_ts = checked_add(self.attach_ns, POOL_SAMPLE_INTERVAL_NS);
        // The open context sample anchors the resample
        // ticks at readiness (tick zero); resamples and
        // the close sample follow in the loop and close
        // paths.
        self.sample_context_open(clock);
        if let Some(workload) = &mut self.workload {
            let ready = clock.now();
            if ready == 0 || ready < self.attach_ns || ready == u64::MAX {
                return "workload readiness clock invalid".to_string();
            }
            workload.mark_ready(ready);
        }
        self.announce_ready();
        String::new()
    }
}

impl Collector {
    /// Snapshot committed metadata without claiming terminal settlement.
    fn checkpoint<W: WriterSource>(&mut self, writer: &mut W, now: u64) -> String {
        self.checkpoint_next_ns = sat_add_u64(now, 10000000000).0;
        self.checkpoint_next_seq = sat_add_u64(self.next_seq, 1000).0;
        if self.checkpoint_generation == u64::MAX {
            self.checkpoint_failures = sat_add_u64(self.checkpoint_failures, 1).0;
            return "checkpoint generation exhausted".to_string();
        }
        self.checkpoint_generation += 1;
        let mut note = String::new();
        let snap: Result<Session, EncodeError> = (|| {
            let horizon = now.max(self.max_persisted_ts);
            if horizon == u64::MAX {
                return Err(EncodeError::new("checkpoint", "window end overflow"));
            }
            // The checkpoint assembly runs over the partial
            // window so the census sweep is preserved (mapping
            // and context get an unavailable row until their
            // scans end); end_ns restores before return so the live run
            // keeps its running window.
            let held_end = self.end_ns;
            self.end_ns = horizon + 1;
            // Checkpoint assembly publishes coverage but no
            // lifetimes objects (facts commit only at close);
            // the flag restores beside end_ns so the closing
            // assembly still publishes resolved objects.
            self.assembling_checkpoint = true;
            let assembled = self.assemble();
            self.assembling_checkpoint = false;
            self.end_ns = held_end;
            let mut snapshot = assembled?;
            snapshot.finalized = false;
            snapshot.end_reason = "checkpoint".to_string();
            snapshot.has_end_reason = true;
            snapshot.has_checkpoint_generation = true;
            snapshot.checkpoint_generation = self.checkpoint_generation;
            snapshot.window_end_ns = horizon + 1;
            if self.cfg.has_journal {
                match self.journal_data.snapshot(
                    snapshot.window_end_ns,
                    false,
                    &self.journal_counts,
                    self.journal_readable,
                ) {
                    Ok(journal) => {
                        snapshot.journal = journal;
                        snapshot.has_journal = true;
                    }
                    Err(_) => {
                        return Err(EncodeError::new("journal", "checkpoint snapshot invalid"));
                    }
                }
            }
            snapshot.integrity = self.committed_stream.snapshot();
            if snapshot.integrity.events_bytes != writer.committed_len()
                || snapshot.integrity.line_count != self.next_seq
            {
                return Err(EncodeError::new("checkpoint", "committed prefix mismatch"));
            }
            snapshot.stop.outcome = "partial".to_string();
            snapshot.stop.reason = "checkpoint: measurement window remains open".to_string();
            snapshot.stop.admission_closed = false;
            snapshot.stop.quiescence_observed = false;
            snapshot.stop.drain_completed = false;
            snapshot.stop.counters_valid = false;
            snapshot.q_terminal.status = "partial".to_string();
            // An open window never carries a terminal loss
            // count: production checkpoints assemble before
            // any stop completes, so this clear is
            // unreachable defense in depth, pinned white-box.
            snapshot.q_terminal.has_loss_count = false;
            snapshot.q_terminal.reason = snapshot.stop.reason.clone();
            snapshot.q_detail.status = "partial".to_string();
            snapshot.q_detail.has_loss_count = false;
            snapshot.q_detail.reason = snapshot.stop.reason.clone();
            if self.extra_channels() {
                // An open window loses records it cannot count yet.
                self.fill_correlation(&mut snapshot);
            }
            // The preserved sweep row re-grades to the
            // checkpoint's own partial quality: an open window
            // never claims complete detail or a loss count,
            // and the terminal copies the checkpoint terminal.
            // Status still answers class coverage (loss is
            // tracked on a separate axis), so it stays as swept.
            let terminal_loss = if snapshot.q_terminal.has_loss_count {
                Some(snapshot.q_terminal.loss_count)
            } else {
                None
            };
            let terminal_status = snapshot.q_terminal.status.clone();
            let partial = || ChannelQuality {
                status: "partial".to_string(),
                loss: None,
            };
            let terminal = || ChannelQuality {
                status: terminal_status.clone(),
                loss: terminal_loss,
            };
            for source in snapshot.exposure.sources.iter_mut() {
                // The sweep row and the lifetimes row grade the
                // open window: detail and aggregate partial,
                // terminal copied from the checkpoint terminal.
                if source.source_id != SWEEP_SOURCE_ID && source.source_id != LIFETIMES_SOURCE_ID {
                    continue;
                }
                source.quality[DETAIL] = partial();
                source.quality[AGGREGATE] = partial();
                source.quality[TERMINAL] = terminal();
            }
            for sample in snapshot.exposure.samples.iter_mut() {
                if sample.source_id != SWEEP_SOURCE_ID {
                    continue;
                }
                sample.quality[DETAIL] = partial();
                sample.quality[AGGREGATE] = partial();
                sample.quality[TERMINAL] = terminal();
            }
            snapshot.has_verdict = false;
            // The commitment seals last: it binds the final
            // checkpoint stop, quality, and coverage above.
            // Journal-content-only sessions keep v1-only bytes.
            let journal_content_only = snapshot.has_journal && !snapshot.has_exposure;
            if !journal_content_only {
                let canonical = match canonical_commitment(&snapshot) {
                    Ok(canonical) => canonical,
                    Err(_) => {
                        return Err(EncodeError::new("checkpoint", "commitment unencodable"));
                    }
                };
                snapshot.has_commitment = true;
                snapshot.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
            }
            let text = encode_session(&snapshot)?;
            let result = writer.checkpoint(text.as_bytes());
            if result.ok {
                return Ok(snapshot);
            }
            note = result.message;
            Err(EncodeError::new("checkpoint", "unreachable"))
        })();
        if snap.is_ok() {
            return String::new();
        }
        if note.is_empty()
            && let Err(e) = snap
        {
            note = e.to_string();
        }
        self.checkpoint_failures = sat_add_u64(self.checkpoint_failures, 1).0;
        note
    }

    /// One resolved poll: shorts retried once at size.
    ///
    /// Returns timeout, batch, or error. A second short,
    /// a zero required size, or a timeout after a short
    /// (retained record lost) is a transport violation.
    fn poll_one<K: KernelSource>(&mut self, kernel: &mut K, timeout_ms: i64) -> PollOut {
        let out = kernel.poll(timeout_ms, POLL_CAPACITY);
        if out.kind != "short" {
            return out;
        }
        if out.required == 0 {
            return PollOut {
                kind: "error".to_string(),
                frame: Vec::new(),
                required: 0,
                message: "short without size".to_string(),
            };
        }
        let retry = kernel.poll(0, out.required);
        if retry.kind == "batch" {
            return retry;
        }
        if retry.kind == "timeout" {
            return PollOut {
                kind: "error".to_string(),
                frame: Vec::new(),
                required: 0,
                message: "retained record lost".to_string(),
            };
        }
        if retry.kind == "short" {
            return PollOut {
                kind: "error".to_string(),
                frame: Vec::new(),
                required: 0,
                message: "repeated short".to_string(),
            };
        }
        retry
    }

    /// Collect until a latch; error-path/unfinalizable/closed.
    pub fn poll_loop<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut journal = NativeJournalKernel::new();
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        let mut buffers = NativeBuffers::new();
        self.poll_loop_with_journal(
            kernel,
            &mut journal,
            &mut lifetimes,
            &mut dma,
            &mut buffers,
            clock,
            signal,
            writer,
        )
    }

    /// Collect with an explicit journal source.
    #[allow(clippy::too_many_arguments)]
    pub fn poll_loop_with_journal<
        K: KernelSource,
        J: JournalKernel,
        C: ClockSource,
        G: SignalSource,
        W: WriterSource,
    >(
        &mut self,
        kernel: &mut K,
        journal: &mut J,
        lifetimes: &mut dyn LifetimesKernel,
        dma: &mut dyn DmaKernel,
        buffers: &mut dyn BuffersKernel,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut first_ns = None;
        // After an admitted frame its gate has just checked signals.
        let mut gated = false;
        loop {
            if !gated {
                let sig = self.early_stop.take().unwrap_or_else(|| signal.check());
                if sig.state == "pending" {
                    self.latch("signal".to_string());
                    return "closed".to_string();
                }
                if sig.state == "error" {
                    self.latch("signal".to_string());
                    self.result_state = "error".to_string();
                    self.signal_error = sig.message;
                    return "closed".to_string();
                }
            }
            gated = false;
            let now = clock.now();
            let hard_deadline = self.duration_deadline(*first_ns.get_or_insert(now));
            let mut deadline = hard_deadline;
            if let Some(workload) = &mut self.workload {
                workload.tick(&self.session_id, now, hard_deadline, clock);
                deadline = workload.deadline(hard_deadline);
            }
            if now >= deadline {
                self.latch("duration".to_string());
                return "closed".to_string();
            }
            if now >= self.checkpoint_next_ns || self.next_seq >= self.checkpoint_next_seq {
                let _ = self.checkpoint(writer, now);
            }
            if self.cfg.has_journal {
                let journal_tick = self.journal_poll(
                    journal,
                    clock,
                    writer,
                    if self.cfg.journal_only { 10 } else { 0 },
                );
                if !journal_tick.is_empty() {
                    return journal_tick;
                }
                if self.cfg.journal_only {
                    continue;
                }
            }
            if self.cfg.has_lifetimes && !self.cfg.lifetimes_cell.is_empty() {
                let lifetimes_tick = self.read_waiting_lifetimes(lifetimes, clock);
                if !lifetimes_tick.is_empty() {
                    return lifetimes_tick;
                }
            }
            if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
                let dma_tick = self.dma_poll(dma, clock, 0);
                if !dma_tick.is_empty() {
                    return dma_tick;
                }
            }
            if self.cfg.has_buffers && !self.cfg.buffers_cell.is_empty() {
                let buffers_tick = self.buffers_poll(buffers, clock, 0);
                if !buffers_tick.is_empty() {
                    return buffers_tick;
                }
                self.maybe_scan_buffers(buffers, now);
            }
            let ptick = self.maybe_sample_pool(clock, writer, now);
            if !ptick.is_empty() {
                return ptick;
            }
            // The context resample rides the same loop:
            // records hold in memory for the close path,
            // so resampling never fails the run.
            self.maybe_sample_context(now);
            let remaining_ms = (deadline - now) / 1000000;
            let mut wait = POLL_QUANTUM_MS;
            if remaining_ms < wait as u64 {
                wait = remaining_ms as i64;
            }
            if !self.cfg.has_attempt {
                // No rings were attached: sleep the quantum
                // instead of polling, then recheck signals,
                // deadline, and pool cadence above.
                clock.sleep_ms(wait);
                continue;
            }
            let out = self.poll_one(kernel, wait);
            if out.kind == "timeout" {
                continue;
            }
            if out.kind == "error" {
                self.fail("error".to_string());
                return "error-path".to_string();
            }
            let verdict = self.admit(&out.frame, clock, signal, writer, deadline);
            if !verdict.is_empty() {
                return verdict;
            }
            gated = true;
        }
    }

    /// Dispose one delivered batch; "" continues the loop.
    fn admit<C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        payload: &[u8],
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
        deadline: u64,
    ) -> String {
        if payload.len() == PAYLOAD_LEN {
            return self.admit_attempt(payload, clock, signal, writer, deadline);
        }
        if payload.len() == LC_LEN {
            return self.admit_lifecycle(payload, clock, signal, writer, deadline);
        }
        if payload.len() == CP_LEN {
            return self.admit_copy(payload, clock, signal, writer, deadline);
        }
        self.rejected += 1;
        self.fail("error".to_string());
        "error-path".to_string()
    }

    /// Pre-normalize latch gate; "" admits, else closed.
    fn gate<C: ClockSource, G: SignalSource>(
        &mut self,
        clock: &mut C,
        signal: &mut G,
        deadline: u64,
    ) -> String {
        let sig = signal.check();
        if sig.state == "pending" {
            self.latch("signal".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        if sig.state == "error" {
            self.latch("signal".to_string());
            self.result_state = "error".to_string();
            self.signal_error = sig.message;
            self.omit_for_latch();
            return "closed".to_string();
        }
        let now = clock.now();
        if now >= deadline {
            self.latch("duration".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        // Identity budget, aligned with the reader's tracked-id
        // cap: stop while the costliest next record (a map plus
        // its mapping) still fits, so the finalized capture is
        // one the reader accepts. Counter events add no ids.
        let room = identity_estimate(
            self.persisted_attempt,
            self.persisted_map,
            self.persisted_map_ok,
            self.persisted_unmap,
            self.persisted_copy,
            self.persisted_sync,
        );
        if op_limited(room + 2) {
            self.latch("size_limit".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        String::new()
    }

    fn account_line(&mut self, line: &[u8], kind: &str) {
        if self.committed_stream.commit(line, kind).is_err() {
            // Internal accounting failure cannot authorize a final session.
            self.result_state = "unfinalizable".to_string();
        }
    }

    /// Map and unmap lines of the bounce buffer hooks, without those of DMA calls.
    fn persisted_bounce_maps(&self) -> u64 {
        (self.persisted_map + self.persisted_unmap).saturating_sub(self.persisted_dma)
    }

    /// Append one encoded event; "" persisted, else closed/error.
    fn persist_line<W: WriterSource>(
        &mut self,
        writer: &mut W,
        line: Vec<u8>,
        byte_count: u64,
        ts_ns: u64,
        kind: &str,
    ) -> String {
        let wrote = writer.append(&line);
        if wrote.ok {
            self.account_line(&line, kind);
            self.persisted += 1;
            self.persisted_sum += byte_count;
            if ts_ns > self.max_persisted_ts {
                self.max_persisted_ts = ts_ns;
            }
            if kind == "bounce_attempt" {
                self.persisted_attempt += 1;
            } else if kind == "map_result" {
                self.persisted_map += 1;
            } else if kind == "unmap" {
                self.persisted_unmap += 1;
            } else if kind == "copy" {
                self.persisted_copy += 1;
            } else if kind == "sync_request" {
                self.persisted_sync += 1;
            }
            return String::new();
        }
        if wrote.kind == "refused" {
            self.next_seq -= 1;
            self.latch("size_limit".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        self.next_seq -= 1;
        self.write_failed += 1;
        if wrote.kind == "fatal" || wrote.kind == "misuse" {
            self.result_state = "unfinalizable".to_string();
            return "unfinalizable".to_string();
        }
        self.fail("error".to_string());
        "error-path".to_string()
    }

    fn admit_attempt<C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        payload: &[u8],
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
        deadline: u64,
    ) -> String {
        let attempt: DecodedAttempt = match decode_payload(payload) {
            Ok(a) => a,
            Err(_) => {
                self.rejected += 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let gate = self.gate(clock, signal, deadline);
        if !gate.is_empty() {
            return gate;
        }
        // Malformed names stay malformed under a filter;
        // selection runs on valid names before interning so
        // dropped devices consume no catalog ids.
        if !is_valid_utf8(&attempt.name) {
            self.rejected += 1;
            self.attempt_dropped = true;
            return String::new();
        }
        if self.cfg.has_device_filter && !selection_matches(&attempt.name, &self.cfg.device_filter)
        {
            self.filtered += 1;
            return String::new();
        }
        if self.cfg.has_device_filter {
            self.filter_matched = true;
        }
        let normalized: NormalizedAttempt = match normalize_attempt(&attempt, &mut self.table) {
            Ok(n) => n,
            Err(e) => {
                if !e.fatal {
                    self.rejected += 1;
                    self.attempt_dropped = true; // unreachable-defensive: non-fatal UTF8-only, pre-empted at :4079
                    return String::new();
                }
                self.rejected += 1;
                if e.reason == "INTERNAL" {
                    self.result_state = "unfinalizable".to_string();
                    return "unfinalizable".to_string();
                }
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        self.live.note_attempt(attempt.ktime);
        if normalized.requested_bytes > u64::MAX - self.persisted_sum {
            self.latch("size_limit".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        let line = match self.encode_attempt(&normalized) {
            Ok(line) => line,
            Err(_) => {
                self.next_seq -= 1;
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
        };
        let requested = normalized.requested_bytes;
        let ts = normalized.ts_ns;
        let res = self.persist_line(writer, line, requested, ts, "bounce_attempt");
        if res.is_empty() {
            self.tap_dma_attempt(&normalized);
        }
        res
    }

    /// Retain the latest persisted bounce attempt for the
    /// dma pre-pass join (bounded, overflow marks
    /// transport loss) and open its pending op in the
    /// LIVE registry. Runs after every persisted attempt
    /// line, so the pending store reflects live evidence
    /// arrival order: any later live event naming the op
    /// pairs immediately, and the close path resolves
    /// against already-open pending ops instead of
    /// reconstructing them after copy processing. The tap
    /// transcribes the instantaneous attempt as the
    /// tick-wide window [ts, ts+1): the same-tick entry
    /// edge links, while point completions (unmaps)
    /// still never overlap. Registry-only: the persisted
    /// attempt line already went out, so nothing here
    /// double-persists. The hook mirrors the pin shape
    /// (any admitted dma hook opens; the attempt arm
    /// ignores namespace).
    fn tap_dma_attempt(&mut self, normalized: &NormalizedAttempt) {
        if !self.cfg.has_dma || self.cfg.dma_cell.is_empty() {
            return;
        }
        self.dma_data.push_attempt(
            DmaBounceAttempt {
                operation_id: normalized.operation_id.clone(),
                requested_bytes: normalized.requested_bytes,
                entry_ns: normalized.ts_ns,
                exit_ns: normalized.ts_ns.saturating_add(1),
            },
            &normalized.device_id,
        );
        let ev = Event {
            session_id: self.session_id.clone(),
            seq: self.next_seq,
            ts_ns: normalized.ts_ns.max(1),
            kind: "bounce_attempt".to_string(),
            source_hook: "fentry:dma_map_page_attrs".to_string(),
            source_backend: "tracepoint".to_string(),
            source_profile_id: self.cfg.profile_id.clone(),
            source_measurement: "observed".to_string(),
            bounce: crate::model::event::BounceAttempt {
                device_id: normalized.device_id.clone(),
                requested_bytes: normalized.requested_bytes,
                forced: normalized.forced,
                operation_id: normalized.operation_id.clone(),
            },
            ..Default::default()
        };
        if self.registry.normalize(ev, "capture").is_err() {
            // Malformed tap ids (empty op or device) leave
            // the pending op unproven: the loss marks, the
            // run continues — the persisted line stands.
            self.dma_data.transport_loss = true;
        }
    }

    fn admit_lifecycle<C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        payload: &[u8],
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
        deadline: u64,
    ) -> String {
        let decoded: DecodedLifecycle = match decode_lifecycle(payload) {
            Ok(d) => d,
            Err(_) => {
                self.rejected += 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let gate = self.gate(clock, signal, deadline);
        if !gate.is_empty() {
            return gate;
        }
        let mut ev = normalize_lifecycle_event(&decoded);
        if ev.kind == "map_result" {
            self.live.note_map(decoded.ktime, decoded.ok);
        } else if ev.kind == "unmap" {
            self.live
                .note_unmap(decoded.ktime, decoded.dir, decoded.skip_sync);
        }
        if decoded.size > u64::MAX - self.persisted_sum {
            self.latch("size_limit".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        self.fill_source_hook(&mut ev);
        ev = match self.registry.normalize(ev, "capture") {
            Ok(ev) => ev,
            Err(_) => {
                self.next_seq -= 1;
                self.rejected += 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let line = match encode_event_line(&ev) {
            Ok(line) => line,
            Err(_) => {
                self.next_seq -= 1;
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
        };
        let ok_map = ev.kind == "map_result" && ev.map_result.success;
        let kind = ev.kind.clone();
        let born =
            (ok_map && ev.map_result.has_mapping_id).then(|| ev.map_result.mapping_id.clone());
        let res = self.persist_line(writer, line, decoded.size, decoded.ktime, &kind);
        if res.is_empty() && ok_map {
            self.persisted_map_ok += 1;
            // Successful slot allocations are bounced bytes;
            // the sum latches on overflow so the sweep
            // quarantines instead of wrapping.
            if !self.bounced_overflowed {
                match self.persisted_bounced_bytes.checked_add(decoded.size) {
                    Some(total) => self.persisted_bounced_bytes = total,
                    None => self.bounced_overflowed = true,
                }
            }
        }
        if res.is_empty()
            && let Some(mapping) = born
        {
            // Copies and syncs that arrived before this map record.
            return self.release_held(writer, &mapping);
        }
        res
    }

    /// Unknown copies charge their wire reason; the first names the detail.
    fn note_unknown_copy(&mut self, decoded: &DecodedCopy) {
        if decoded.kind != CP_KIND_COPY || decoded.known {
            return;
        }
        if decoded.reason == CP_REASON_SLOT_READ {
            self.unknown_copy_slot_read += 1;
        } else if decoded.reason == CP_REASON_MASK_READ {
            self.unknown_copy_mask_read += 1;
        } else if decoded.reason == CP_REASON_BOUNDS {
            self.unknown_copy_bounds += 1;
        } else if decoded.reason == CP_REASON_LAYOUT {
            self.unknown_copy_layout += 1;
        } else if decoded.reason == CP_REASON_SHIFT {
            self.unknown_copy_shift += 1;
        } else {
            return;
        }
        if self.unknown_copy_first.is_empty() {
            self.unknown_copy_first = copy_unknown_reason_name(decoded.reason);
        }
    }

    fn admit_copy<C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        payload: &[u8],
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
        deadline: u64,
    ) -> String {
        let decoded: DecodedCopy = match decode_copy(payload) {
            Ok(d) => d,
            Err(_) => {
                self.rejected += 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let gate = self.gate(clock, signal, deadline);
        if !gate.is_empty() {
            return gate;
        }
        let mut ev: Event = match normalize_copy_event(&decoded) {
            Ok(ev) => ev,
            Err(e) => {
                if !e.fatal {
                    self.rejected += 1;
                    self.note_unknown_copy(&decoded);
                    return String::new();
                }
                self.rejected += 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        if ev.kind == "sync_request" {
            self.live
                .note_sync(decoded.ktime, decoded.to_device, decoded.dir);
        } else if ev.kind == "copy" {
            self.live.note_copy(decoded.ktime, decoded.dir);
        }
        let mut byte_count = decoded.requested;
        if ev.kind == "copy" {
            byte_count = decoded.effective;
        }
        self.fill_source_hook_static(&mut ev);
        let held = HeldCopy {
            ev,
            byte_count,
            ktime: decoded.ktime,
        };
        if !self.registry.awaits_mapping(&held.ev) {
            return self.persist_copy(writer, held);
        }
        if self.held.len() >= HELD_MAX
            && let Some(oldest) = self.held.pop_front()
        {
            let res = self.persist_copy(writer, oldest);
            if !res.is_empty() {
                return res;
            }
        }
        self.held.push_back(held);
        String::new()
    }

    /// What the copy wire says about mappings, for the capability reasons.
    fn copy_identity_note(&self) -> String {
        if self.copy_attribution == "shared" {
            "records carry the mapping generation when the probe finds it".to_string()
        } else if self.copy_attribution.is_empty() {
            "mapping identity not reported".to_string()
        } else {
            format!("no mapping identity ({})", self.copy_attribution)
        }
    }

    /// Persist one copy-ring record: seq, pairing, line.
    fn persist_copy<W: WriterSource>(&mut self, writer: &mut W, held: HeldCopy) -> String {
        let HeldCopy {
            mut ev,
            byte_count,
            ktime,
        } = held;
        if byte_count > u64::MAX - self.persisted_sum {
            self.latch("size_limit".to_string());
            self.omit_for_latch();
            return "closed".to_string();
        }
        ev.seq = self.next_seq;
        self.next_seq += 1;
        ev = match self.registry.normalize(ev, "capture") {
            Ok(ev) => ev,
            Err(_) => {
                self.next_seq -= 1;
                self.rejected += 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let line = match encode_event_line(&ev) {
            Ok(line) => line,
            Err(_) => {
                self.next_seq -= 1;
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
        };
        let kind = ev.kind.clone();
        self.persist_line(writer, line, byte_count, ktime, &kind)
    }

    /// Persist the held records naming `mapping`, in arrival order.
    fn release_held<W: WriterSource>(&mut self, writer: &mut W, mapping: &str) -> String {
        if self.held.is_empty() {
            return String::new();
        }
        let names = |h: &HeldCopy| match h.ev.kind.as_str() {
            "copy" => h.ev.copy.mapping_id == mapping,
            _ => h.ev.sync.mapping_id == mapping,
        };
        let (ready, rest): (Vec<HeldCopy>, Vec<HeldCopy>) = self.held.drain(..).partition(names);
        self.held = rest.into();
        let mut ready = ready.into_iter();
        while let Some(h) = ready.next() {
            let res = self.persist_copy(writer, h);
            if !res.is_empty() {
                // Keep the rest for the final flush, which counts them.
                self.held.extend(ready);
                return res;
            }
        }
        String::new()
    }

    /// Persist every held record: their mappings never arrived, so each
    /// lands unpaired with its class cause.
    fn flush_held<W: WriterSource>(&mut self, writer: &mut W) {
        while let Some(h) = self.held.pop_front() {
            let res = self.persist_copy(writer, h);
            if res == "unfinalizable" || res == "error-path" {
                // Records still held are lost: count them as rejected.
                self.rejected += self.held.len() as u64;
                self.held.clear();
                return;
            }
        }
    }
}

/// Stop signals from before the closing sweep and from its first second belong
/// to the stop that led to it: `timeout`, for one, sends its signal twice.
const CLOSING_SWEEP_GRACE: std::time::Duration = std::time::Duration::from_secs(1);

/// Watches for a stop signal during one direct-map sweep.
struct SweepStop<'a, G: SignalSource> {
    signal: &'a mut G,
    /// How long signals are read and dropped, from the first question on.
    grace: std::time::Duration,
    /// End of the grace; set by the first question.
    from: Option<std::time::Instant>,
    /// True once what waited at the end of the grace is dropped.
    settled: bool,
    /// The signal that ended the sweep.
    seen: Option<SignalOut>,
}

impl<'a, G: SignalSource> SweepStop<'a, G> {
    fn new(signal: &'a mut G, grace: std::time::Duration) -> Self {
        Self {
            signal,
            grace,
            from: None,
            settled: grace.is_zero(),
            seen: None,
        }
    }

    /// True from the first counted signal on. A broken signal source counts.
    /// A signal shows when it is read, not when it came. Reading the inputs
    /// and loading the probe ask no question and can outlast the grace, so
    /// with a grace the first question and the first one after it drop what
    /// waits.
    fn asked(&mut self) -> bool {
        if self.seen.is_some() {
            return true;
        }
        let over = self
            .from
            .is_none_or(|from| std::time::Instant::now() >= from);
        let mut out = self.signal.check();
        if !self.settled && over {
            while out.state == "pending" {
                out = self.signal.check();
            }
            if self.from.is_none() {
                self.from = Some(std::time::Instant::now() + self.grace);
                return false;
            }
            self.settled = true;
        }
        if out.state != "none" && over {
            self.seen = Some(out);
        }
        self.seen.is_some()
    }
}

/// One copy-ring record waiting for its mapping's map record.
struct HeldCopy {
    ev: Event,
    byte_count: u64,
    ktime: u64,
}

/// Held copy-ring records at most: past it the oldest lands unpaired.
const HELD_MAX: usize = 4096;

impl Collector {
    fn mark_detach_begin<C: ClockSource>(&mut self, clock: &mut C) {
        // The stop edge stamps once here, before the first detach call.
        // Attempt detaches first, so the same read bounds the
        // attempt hook's live interval from above.
        self.detach_begin_ns = clock.now();
        self.attempt_detach_begin_ns = self.detach_begin_ns;
    }

    /// DETACHING -> SETTLE -> DRAINING -> STATS -> CONFIRM.
    pub fn normal_close<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        _writer: &mut W,
    ) {
        self.mark_detach_begin(clock);
        if self.cfg.has_copy {
            // Disarm before detach, so no late exit recovers after the end cut.
            let disarmed = kernel.set_copy_armed(false);
            if !disarmed.ok {
                self.note_unknown(format!("copy disarm failed: {}", disarmed.message));
            }
        }
        // Exposure-only runs attached nothing: detach, drain,
        // snapshots, and stats are skipped, and the drain is
        // vacuously clean. Pool sampling and stop finalizing
        // below still run.
        let drain_busy = if self.cfg.has_attempt {
            let detached = kernel.detach();
            self.detach_ns = clock.now();
            self.stop_close(detached.ok);
            self.attempt_detach_ok = detached.ok;
            if !detached.ok {
                self.note_unknown("detach failed; shutdown evidence unresolved".to_string());
            }
            self.read_misses(kernel);
            clock.sleep_ms(SETTLE_MS);
            self.drain(kernel, clock);
            if !self.stable_pair_at(kernel, clock, 0) {
                self.note_unknown("snapshot unresolved".to_string());
                self.has_end_cut = false;
            } else {
                if self.cfg.has_lifecycle && !self.stable_pair_at(kernel, clock, 1) {
                    self.note_unknown("lc snapshot unresolved".to_string());
                    self.has_end_cut_lc = false;
                }
                if self.cfg.has_copy && !self.stable_pair_at(kernel, clock, 2) {
                    self.note_unknown("cp snapshot unresolved".to_string());
                    self.has_end_cut_cp = false;
                }
                let mut guard = 0;
                let mut last_ts = self.end_pair_ts;
                while last_ts <= self.max_persisted_ts && guard < ADVANCE_MAX {
                    last_ts = clock.now();
                    guard += 1;
                }
            }
            let drain_stats = kernel.stats();
            if drain_stats.ok {
                self.stats_drain = drain_stats;
            } else {
                self.note_unknown("error shutdown".to_string());
            }
            self.confirm(kernel);
            self.attempt_close_reconciled = true;
            self.stop_drain_busy || !self.stats_drain.ok || self.stats_drain.staged != 0
        } else {
            self.detach_ns = clock.now();
            self.stop_close(true);
            false
        };
        self.stop_record_drain(self.stop_drained, drain_busy);
        // Quiescence equivalence: the one live call site for
        // observe_quiescence. On success the proof held; a
        // protocol error from the call follows the misuse
        // path, never a silent complete. error_close carries
        // no call site: it never drains, so it can never
        // qualify.
        if self.quiescence_equivalent(kernel, drain_busy)
            && self.stop_ctl.observe_quiescence().is_err()
        {
            self.stop_misuse = true;
            self.result_state = "error".to_string();
            self.note_unknown("stop protocol misuse".to_string());
        }
        // The sample must follow the last drain: a new
        // boundary claim invalidates any earlier sample.
        let valid = self.stop_counters_valid();
        self.stop_ctl.sample_counters(valid);
        let t1 = clock.now();
        self.stop_finalize(t1);
        if self.cfg.has_pool_sample {
            // Final pool sample, held for the closing path with
            // its true timestamp (always before t_close, so the
            // window end covers it).
            let fin = self.sample_pool_now(clock);
            self.pool_final = fin.0;
            self.pool_final_ts = fin.1;
            self.pool_has_final = true;
        }
        // Final mapping scan, held with its read span for
        // fact emission and assembly (same before-t_close
        // guarantee as the pool sample).
        self.run_mapping_scan(clock);
        // Close context sample, closing the resample
        // span under the same guarantee.
        self.run_context_close(clock);
        // Close direct-map re-measurement, closing the
        // baseline-to-close reconcile window.
        self.run_direct_map_close(clock, signal);
    }

    /// Bounded consume-and-count; every record omitted.
    ///
    /// Consumed batches feed the stop drain count; any
    /// unsettled exit (budget, error, unreadable stats)
    /// marks the drain busy. Confirm-phase batches stay
    /// out: they arrive after the end cut and note their
    /// own deviation.
    fn drain<K: KernelSource, C: ClockSource>(&mut self, kernel: &mut K, clock: &mut C) {
        let start = clock.now();
        let budget_s = checked_add(start, DRAIN_MAX_S as u64 * 1000000000);
        let mut prev_received = u64::MAX;
        let mut prev_malformed = u64::MAX;
        let mut have_prev = false;
        for _ in 0..DRAIN_MAX_POLLS {
            let now = clock.now();
            if now >= budget_s {
                self.note_unknown("drain budget exhausted".to_string());
                self.stop_drain_busy = true;
                return;
            }
            let out = self.poll_one(kernel, 0);
            if out.kind == "batch" {
                self.stop_drained += 1;
                self.omit_for_latch();
                continue;
            }
            if out.kind != "timeout" {
                self.note_unknown("error shutdown".to_string());
                self.result_state = "error".to_string();
                self.stop_drain_busy = true;
                return;
            }
            let stats = kernel.stats();
            if !stats.ok {
                self.note_unknown("error shutdown".to_string());
                self.stop_drain_busy = true;
                return;
            }
            if have_prev
                && stats.staged == 0
                && stats.received == prev_received
                && stats.malformed == prev_malformed
            {
                return;
            }
            prev_received = stats.received;
            prev_malformed = stats.malformed;
            have_prev = true;
        }
        self.note_unknown("drain budget exhausted".to_string());
        self.stop_drain_busy = true;
    }

    /// Read skipped program runs once the probes are detached.
    ///
    /// Unmap misses never join the published sums. An assigned
    /// outer synth arrives wire-identical to a hooked cleanup
    /// (pending generation, no GEN_MISS), so no delivered
    /// record shape can credit recoveries: any netting
    /// understates repairs and overstates the bound. The raw
    /// unmap counter stays in provenance and liveness, which
    /// read it unadjusted.
    fn read_misses<K: KernelSource>(&mut self, kernel: &mut K) {
        let m = kernel.recursion_misses();
        if !m.ok {
            self.note_unknown(format!("recursion misses unreadable: {}", m.message));
            return;
        }
        if !m.detail_error.is_empty() {
            self.attempt_missed = m.attempt;
            self.attempt_known = true;
            let label = if self.cfg.has_copy {
                "copy detail unreadable: "
            } else {
                "lifecycle detail unreadable: "
            };
            self.note_unknown(format!("{label}{}", m.detail_error));
            return;
        }
        self.attempt_missed = m.attempt;
        self.attempt_known = true;
        if !m.has_copy_detail {
            // m.count already sums attempt plus map and unmap
            // misses kernel-side; net the whole unmap term
            // (saturating: a hostile count below it still
            // yields a valid bound, never a wrap).
            self.recursion_missed = if m.has_lc_detail {
                m.count.saturating_sub(m.lc_unmap)
            } else {
                m.count
            };
            self.has_recursion = true;
            self.rec_deferred = m.deferred;
            self.rec_recovered = m.recovered;
            if m.has_lc_detail {
                self.rec_has_lc_detail = true;
                self.rec_lc_map = m.lc_map;
                self.rec_lc_outer_enter = m.lc_outer_enter;
                self.rec_lc_outer = m.lc_outer;
                self.rec_lc_unmap = m.lc_unmap;
                self.rec_lc_release = m.lc_release;
            }
            return;
        }
        self.rec_has_detail = true;
        self.rec_bounce = m.bounce;
        self.rec_exit = m.exit_misses;
        self.rec_sync_device = m.sync_device;
        self.rec_sync_cpu = m.sync_cpu;
        if m.has_lc_detail {
            self.rec_has_lc_detail = true;
            self.rec_lc_map = m.lc_map;
            self.rec_lc_outer_enter = m.lc_outer_enter;
            self.rec_lc_outer = m.lc_outer;
            self.rec_lc_unmap = m.lc_unmap;
            self.rec_lc_release = m.lc_release;
        }
        self.rec_deferred = m.deferred;
        self.rec_recovered = m.recovered;
        let top = u64::MAX;
        if m.bounce > top - m.deferred {
            self.note_unknown("copy recursion counters overflow".to_string());
            return;
        }
        let have = m.bounce + m.deferred;
        if have < m.recovered {
            self.note_unknown(format!(
                "copy recursion counters contradict: E={} D={} R={}",
                format_u64(m.bounce),
                format_u64(m.deferred),
                format_u64(m.recovered)
            ));
            return;
        }
        let loss_cp = have - m.recovered;
        // Only programs that emit unconditionally join the record-loss
        // sum. mv_map_enter emits nothing and mv_map_outer emits only
        // fail-path synths, so their guard hits (outer-call nesting)
        // do not correspond 1:1 to lost records; counting them
        // overstates loss and trips honest over-report checks
        // (proven: 4/68/28 phantom misses on 6.12-rt/7.1/7.3-rc3).
        // The excluded counters bound a conditional residual, not
        // zero: an exit miss can lose an emitted fail-path synth,
        // and an enter/inner miss can prevent arming/filling so a
        // failed outer on a bypassing kernel emits nothing. Each
        // excluded miss hides at most one synth, and only when the
        // missed call's outer actually fails on a bypassing kernel;
        // the raw per-program counters persist in provenance
        // (lifecycle.mv_map_enter_misses,
        // lifecycle.mv_map_outer_misses) and bound it. A missed
        // inner is charged once for its map and can hide one
        // further synth. Unlike the bounce_exit exclusion
        // (exit-only misses cannot hide a copy), this residual
        // is real, so lifecycle detail always ships the
        // lower-bound label and never claims complete; the
        // counted total stays exact for the unconditional
        // emitters. The hooked unmap joins the excluded set:
        // its misses are unconditionally emitted records, but
        // a later assigned outer synth can repair the same
        // logical cleanup while arriving wire-identical to a
        // hooked record, so no delivered shape can credit the
        // repair and any netting overstates the bound. The raw
        // counter stays in provenance and liveness.
        let mut others = m.attempt;
        let parts = [m.lc_map, m.sync_device, m.sync_cpu];
        for part in parts {
            if others > top - part {
                self.note_unknown("copy recursion counters overflow".to_string());
                return;
            }
            others += part;
        }
        if others > top - loss_cp {
            self.note_unknown("copy recursion counters overflow".to_string());
            return;
        }
        self.recursion_missed = others + loss_cp;
        self.has_recursion = true;
    }

    /// Void exact attempt loss; the cause names move or gap.
    fn void_attempt_aggregate(&mut self, cause: String) {
        self.attempt_post_snapshot = true;
        self.attempt_void_cause = cause;
    }

    /// Re-read miss counters; any move past the first read is unknown.
    fn verify_misses_stable<K: KernelSource>(&mut self, kernel: &mut K) {
        if !self.attempt_known {
            return;
        }
        let m = kernel.recursion_misses();
        if !m.ok {
            self.void_attempt_aggregate("recursion misses unreadable after settle".to_string());
            self.note_unknown(format!(
                "recursion misses unreadable after settle: {}",
                m.message
            ));
            self.misses_unstable_lc = true;
            self.misses_unstable_cp = true;
            return;
        }
        if !m.detail_error.is_empty() {
            if m.attempt != self.attempt_missed {
                self.void_attempt_aggregate("post-snapshot activity".to_string());
            }
            self.note_unknown(format!(
                "recursion misses unreadable after settle: {}",
                m.detail_error
            ));
            // ch1 is lifecycle detail, ch2 copy detail; anything
            // else voids both channels.
            if m.detail_error.starts_with("ch2 ") {
                self.misses_unstable_cp = true;
            } else if m.detail_error.starts_with("ch1 ") {
                self.misses_unstable_lc = true;
            } else {
                self.misses_unstable_lc = true;
                self.misses_unstable_cp = true;
            }
            return;
        }
        let attempt_moved = m.attempt != self.attempt_missed;
        if attempt_moved {
            self.void_attempt_aggregate("post-snapshot activity".to_string());
        }
        if self.rec_has_detail != m.has_copy_detail {
            self.note_unknown("post-snapshot activity".to_string());
            self.misses_unstable_lc = true;
            self.misses_unstable_cp = true;
            return;
        }
        if self.rec_has_lc_detail != m.has_lc_detail {
            self.note_unknown("post-snapshot activity".to_string());
            self.misses_unstable_lc = true;
            self.misses_unstable_cp = true;
            return;
        }
        if self.rec_has_detail {
            let cp_moved = m.bounce != self.rec_bounce
                || m.exit_misses != self.rec_exit
                || m.sync_device != self.rec_sync_device
                || m.sync_cpu != self.rec_sync_cpu
                || m.deferred != self.rec_deferred
                || m.recovered != self.rec_recovered;
            let lc_moved = m.lc_map != self.rec_lc_map
                || m.lc_outer_enter != self.rec_lc_outer_enter
                || m.lc_outer != self.rec_lc_outer
                || m.lc_unmap != self.rec_lc_unmap
                || m.lc_release != self.rec_lc_release;
            if attempt_moved || cp_moved || lc_moved {
                self.note_unknown("post-snapshot activity".to_string());
            }
            // An attempt-only move voids the attempt
            // aggregate (above) but leaves channel loss
            // provable; moved channel counters void only
            // their own channel's liveness terms.
            if cp_moved {
                self.misses_unstable_cp = true;
            }
            if lc_moved {
                self.misses_unstable_lc = true;
            }
            return;
        }
        if self.rec_has_lc_detail {
            // Field-by-field only: m.count is the raw
            // kernel sum while recursion_missed already
            // nets the whole unmap term, so comparing them
            // would false-fire whenever unmap misses are
            // nonzero.
            let lc_moved = m.lc_map != self.rec_lc_map
                || m.lc_outer_enter != self.rec_lc_outer_enter
                || m.lc_outer != self.rec_lc_outer
                || m.lc_unmap != self.rec_lc_unmap
                || m.lc_release != self.rec_lc_release;
            if attempt_moved || lc_moved {
                self.note_unknown("post-snapshot activity".to_string());
            }
            if lc_moved {
                self.misses_unstable_lc = true;
            }
            return;
        }
        if attempt_moved || m.count != self.recursion_missed {
            self.note_unknown("post-snapshot activity".to_string());
        }
        if m.count.saturating_sub(m.attempt)
            != self.recursion_missed.saturating_sub(self.attempt_missed)
        {
            // No per-channel detail: the channel slice of the
            // aggregate moved, voiding both channels' liveness
            // terms. Attempt-only moves leave channel loss
            // provable, as in the detail branches above.
            self.misses_unstable_lc = true;
            self.misses_unstable_cp = true;
        }
    }

    /// Bounded confirmation drain after the end snapshot.
    fn confirm<K: KernelSource>(&mut self, kernel: &mut K) {
        for _ in 0..CONFIRM_POLLS {
            let out = self.poll_one(kernel, 0);
            if out.kind == "batch" {
                self.omit_for_latch();
                self.confirm_batches += 1;
                self.note_unknown("post-snapshot activity".to_string());
            } else if out.kind != "timeout" {
                self.note_unknown("error shutdown".to_string());
                self.result_state = "error".to_string();
                self.void_attempt_aggregate("re-read skipped".to_string());
                // Settlement unproven: the first miss reads
                // still feed liveness/provenance, so void
                // both channels' terms explicitly.
                self.misses_unstable_lc = true;
                self.misses_unstable_cp = true;
                return;
            }
        }
        let final_stats = kernel.stats();
        if !final_stats.ok {
            self.note_unknown("error shutdown".to_string());
            self.void_attempt_aggregate("re-read skipped".to_string());
            // Settlement unproven: the first miss reads
            // still feed liveness/provenance, so void
            // both channels' terms explicitly.
            self.misses_unstable_lc = true;
            self.misses_unstable_cp = true;
            return;
        }
        self.stats_final = final_stats;
        self.has_final_stats = true;
        if self.extra_channels() {
            self.read_channel_finals(kernel);
        }
        if self.stats_drain.ok
            && (self.stats_final.received != self.stats_drain.received
                || self.stats_final.malformed != self.stats_drain.malformed)
        {
            self.note_unknown("post-snapshot activity".to_string());
        }
        self.verify_misses_stable(kernel);
    }

    /// Read per-channel final transport stats; failures close.
    fn read_channel_finals<K: KernelSource>(&mut self, kernel: &mut K) {
        let ch0 = kernel.stats_at(0);
        if !ch0.ok {
            self.note_unknown("error shutdown".to_string());
            return;
        }
        self.stats_final_ch0 = ch0;
        if self.cfg.has_lifecycle {
            let lc = kernel.stats_at(1);
            if !lc.ok {
                self.note_unknown("error shutdown".to_string());
                return;
            }
            self.stats_final_lc = lc;
        }
        if self.cfg.has_copy {
            let cp = kernel.stats_at(2);
            if !cp.ok {
                self.note_unknown("error shutdown".to_string());
                return;
            }
            self.stats_final_cp = cp;
        }
    }

    /// ERROR_DETACH -> ERROR_STATS -> FINALIZING; no drain.
    pub fn error_close<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> RunResult {
        self.mark_detach_begin(clock);
        if self.cfg.has_copy {
            // Disarm before detach, so no late exit recovers after the end cut.
            let disarmed = kernel.set_copy_armed(false);
            if !disarmed.ok {
                self.note_unknown(format!("copy disarm failed: {}", disarmed.message));
            }
        }
        // Exposure-only runs attached nothing: detach,
        // misses, stats, and snapshots are skipped.
        if self.cfg.has_attempt {
            let detached = kernel.detach();
            self.detach_ns = clock.now();
            self.stop_close(detached.ok);
            self.attempt_detach_ok = detached.ok;
            if !detached.ok {
                self.note_unknown("detach failed; shutdown evidence unresolved".to_string());
            }
            self.read_misses(kernel);
            let final_stats = kernel.stats();
            if final_stats.ok {
                self.stats_final = final_stats;
                self.has_final_stats = true;
            }
            if self.extra_channels() {
                self.read_channel_finals(kernel);
            }
            if !self.stable_pair_at(kernel, clock, 0) {
                self.note_unknown("snapshot unresolved".to_string());
                self.has_end_cut = false;
            } else {
                if self.cfg.has_lifecycle && !self.stable_pair_at(kernel, clock, 1) {
                    self.note_unknown("lc snapshot unresolved".to_string());
                    self.has_end_cut_lc = false;
                }
                if self.cfg.has_copy && !self.stable_pair_at(kernel, clock, 2) {
                    self.note_unknown("cp snapshot unresolved".to_string());
                    self.has_end_cut_cp = false;
                }
            }
            self.verify_misses_stable(kernel);
        } else {
            // No rings were attached: close admission
            // cleanly so the stop protocol still finalizes.
            self.detach_ns = clock.now();
            self.stop_close(true);
        }
        if self.cfg.has_pool_sample {
            let fin = self.sample_pool_now(clock);
            self.pool_final = fin.0;
            self.pool_final_ts = fin.1;
            self.pool_has_final = true;
        }
        // Same final scan as the success path: facts and
        // coverage describe the closing span even when the
        // session outcome is already erroring.
        self.run_mapping_scan(clock);
        // Same close resample as the success path.
        self.run_context_close(clock);
        // Same close re-measurement as the success path.
        self.run_direct_map_close(clock, signal);
        self.read_guest_facts();
        let valid = self.stop_counters_valid();
        self.stop_ctl.sample_counters(valid);
        let t1 = clock.now();
        self.stop_finalize(t1);
        if self.unknown_cause.is_empty() {
            self.note_unknown("error shutdown".to_string());
        }
        self.finish(clock, writer)
    }
}

impl Collector {
    /// True when this run's event lines carry the exposure stamp.
    ///
    /// The exposure seal requires the exposure stamp on every
    /// line of an exposure session, and the reader refuses an
    /// exposure stamp outside one, so the stamp must predict the
    /// assembled session exactly: no journal leg, plus any
    /// exposure selection armed. Every armed selection assembles
    /// its row in checkpoints and on both close paths (a failed or
    /// unended one as an unavailable row, never a skip), so armed implies an
    /// exposure session; the host selection additionally needs
    /// its readiness, which the run stores before startup. The
    /// degenerate end-before-attach shape assembles no row but
    /// is unverifiable under either stamp (no timestamp can sit
    /// inside a reversed window), so it changes no outcome.
    fn exposure_lines(&self) -> bool {
        if self.cfg.has_journal {
            return false;
        }
        !self.cfg.census_cell.is_empty()
            || !self.cfg.mapping_cell.is_empty()
            || !self.cfg.context_cell.is_empty()
            || (!self.cfg.host_cell.is_empty() && self.host_readiness.is_some())
            || (!self.cfg.lifetimes_cell.is_empty() && self.cfg.has_lifetimes)
            || (!self.cfg.dma_cell.is_empty() && self.cfg.has_dma)
            || (!self.cfg.buffers_cell.is_empty() && self.cfg.has_buffers)
    }

    /// Stamp the explicit source block on one event.
    fn fill_source(&mut self, ev: &mut Event) {
        ev.journal_version = self.cfg.has_journal;
        ev.exposure_version = self.exposure_lines();
        ev.session_id = self.session_id.clone();
        ev.seq = self.next_seq;
        self.next_seq += 1;
        ev.source_hook = "swiotlb:swiotlb_bounced".to_string();
        ev.source_backend = "tracepoint".to_string();
        ev.source_profile_id = self.cfg.profile_id.clone();
        ev.source_measurement = "observed".to_string();
        ev.source_correlation = "direct".to_string();
    }

    /// Stamp capture fields; keep probe hook/backend/correlation.
    ///
    /// Lifecycle/copy normalizers set the per-probe hook
    /// and backend; the registry sets correlation after
    /// this stamp, so evidence refs carry real seqs.
    fn fill_source_hook(&mut self, ev: &mut Event) {
        self.fill_source_hook_static(ev);
        ev.seq = self.next_seq;
        self.next_seq += 1;
    }

    /// Everything but the seq, which a held record takes when persisted.
    fn fill_source_hook_static(&self, ev: &mut Event) {
        ev.journal_version = self.cfg.has_journal;
        ev.exposure_version = self.exposure_lines();
        ev.session_id = self.session_id.clone();
        ev.source_profile_id = self.cfg.profile_id.clone();
        ev.source_measurement = "observed".to_string();
    }

    fn encode_attempt(&mut self, normalized: &NormalizedAttempt) -> Result<Vec<u8>, EncodeError> {
        let mut ev = Event::default();
        self.fill_source(&mut ev);
        ev.ts_ns = normalized.ts_ns;
        ev.kind = "bounce_attempt".to_string();
        ev.bounce = BounceAttempt {
            device_id: normalized.device_id.clone(),
            requested_bytes: normalized.requested_bytes,
            forced: normalized.forced,
            operation_id: normalized.operation_id.clone(),
        };
        encode_event_line(&ev)
    }

    /// Sample the default pool now; failures stay in the sample.
    ///
    /// The evidence reader opens the configured root (live host
    /// when empty, one fixture in tests). An unreadable reader
    /// yields an unavailable sample, never a failed run.
    fn sample_pool_now<C: ClockSource>(&self, clock: &mut C) -> (NormalizedPoolSample, u64) {
        let ts = clock.now();
        let sample = match open_evidence_reader(&self.cfg.pool_root) {
            Ok(reader) => sample_default_pool(&reader, POOL_SWIOTLB_POOL_ID, POOL_SWIOTLB_UNIT),
            Err(_) => NormalizedPoolSample {
                pool_id: POOL_SWIOTLB_POOL_ID.to_string(),
                allocator: POOL_SWIOTLB_ALLOCATOR.to_string(),
                reason: "denied".to_string(),
                notes: "evidence reader unavailable".to_string(),
                ..Default::default()
            },
        };
        (sample, ts)
    }

    fn fact_event(
        &mut self,
        fact: &ExposureFact,
        ts_ns: u64,
        hook: &str,
        backend: &str,
    ) -> Result<Vec<u8>, EncodeError> {
        let seq = self.next_seq;
        self.next_seq += 1;
        // Facts always stamp the exposure version, even on
        // combined runs where the predicate above is false:
        // legacy sessions never emit facts, so no consistent
        // run can strand an exposure fact outside exposure.
        let mut ev = self.fact_envelope(hook, backend);
        ev.seq = seq;
        ev.ts_ns = ts_ns;
        ev.fact = fact.clone();
        encode_event_line(&ev)
    }

    fn fact_envelope(&self, hook: &str, backend: &str) -> Event {
        Event {
            session_id: self.session_id.clone(),
            journal_version: self.cfg.has_journal,
            exposure_version: true,
            source_hook: hook.to_string(),
            source_backend: backend.to_string(),
            source_profile_id: self.cfg.profile_id.clone(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            kind: "exposure_fact".to_string(),
            has_fact: true,
            ..Default::default()
        }
    }

    fn lifetime_line(
        ev: &mut Event,
        fact: &mut ExposureFact,
        seq: u64,
    ) -> Result<Vec<u8>, EncodeError> {
        ev.seq = seq;
        ev.ts_ns = fact.observed_end;
        std::mem::swap(&mut ev.fact, fact);
        let line = encode_event_line(ev);
        std::mem::swap(&mut ev.fact, fact);
        line
    }

    fn pool_sample_event(
        &mut self,
        sample: &NormalizedPoolSample,
        ts_ns: u64,
    ) -> Result<Vec<u8>, EncodeError> {
        let seq = self.next_seq;
        self.next_seq += 1;
        let mut ev = Event {
            session_id: self.session_id.clone(),
            seq,
            journal_version: self.cfg.has_journal,
            exposure_version: self.exposure_lines(),
            source_hook: "swiotlb:debugfs".to_string(),
            source_backend: "debugfs".to_string(),
            source_profile_id: self.cfg.profile_id.clone(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            ts_ns,
            kind: "pool_sample".to_string(),
            ..Default::default()
        };
        ev.pool = PoolSample {
            pool_id: sample.pool_id.clone(),
            has_used: sample.has_used_bytes,
            used_bytes: sample.used_bytes,
            has_capacity: sample.has_capacity_bytes,
            capacity_bytes: sample.capacity_bytes,
            unit: sample.unit.clone(),
            allocator: sample.allocator.clone(),
            has_unit_bytes: sample.has_unit_bytes,
            unit_bytes: sample.unit_bytes,
            has_hiwater: sample.has_hiwater_bytes,
            hiwater_bytes: sample.hiwater_bytes,
            reason: sample.reason.clone(),
        };
        encode_event_line(&ev)
    }

    fn snapshot_event(
        &mut self,
        counter_id: &str,
        value: u64,
        unit: &str,
        ts_ns: u64,
    ) -> Result<Vec<u8>, EncodeError> {
        let mut ev = Event::default();
        self.fill_source(&mut ev);
        ev.ts_ns = ts_ns;
        ev.kind = "counter_snapshot".to_string();
        ev.snapshot = CounterSnapshot {
            counter_id: counter_id.to_string(),
            epoch: 0,
            has_scope_device: false,
            scope_device_id: String::new(),
            scope_profile_id: self.cfg.profile_id.clone(),
            value,
            unit: unit.to_string(),
        };
        encode_event_line(&ev)
    }

    fn gap_event(&mut self) -> Result<Vec<u8>, EncodeError> {
        let mut ev = Event::default();
        self.fill_source(&mut ev);
        ev.ts_ns = self.t_close;
        ev.kind = "gap".to_string();
        ev.gap = Gap {
            channel: "detail".to_string(),
            has_lost_count: false,
            lost_count: 0,
            reason: format!("detail closure unproven: {}", self.unknown_cause),
            window_start_ns: self.attach_ns,
            window_end_ns: self.end_ns,
        };
        encode_event_line(&ev)
    }

    /// Relation quality over the pairing registry and `out.q_detail`.
    fn fill_correlation(&self, out: &mut Session) {
        let mut health = self.registry.health_full();
        let detail = &out.q_detail;
        if self.cfg.has_lifecycle {
            let kinds = [
                ("map", self.persisted_map > 0),
                ("unmap", self.persisted_unmap > 0),
            ];
            empty_relation_under_loss(&mut health.mapping_release, &kinds, detail);
        }
        if self.cfg.has_copy {
            let kinds = [("copy", self.persisted_copy > 0)];
            empty_relation_under_loss(&mut health.copy_attribution, &kinds, detail);
            let kinds = [("sync", self.persisted_sync > 0)];
            empty_relation_under_loss(&mut health.sync_attribution, &kinds, detail);
        }
        out.q_correlation = self.registry.aggregate_of(&health);
        out.q_corr_mapping = health.mapping_release;
        out.q_corr_copy = health.copy_attribution;
        out.q_corr_sync = health.sync_attribution;
    }

    /// The three section 4.1 emission gates.
    fn snapshots_eligible(&self) -> bool {
        if !self.has_end_cut {
            return false;
        }
        if !all_zero(&self.start_vals) {
            return false;
        }
        if !counters_valid(&self.end_vals) {
            return false;
        }
        if !count_identity(&self.end_vals) {
            return false;
        }
        byte_coverage_valid(&self.end_vals)
    }

    /// First failing gate, for the aggregate reason.
    /// Lower-bound reason: the live check's, else the bare phrase.
    fn loss_bound_reason(&self) -> String {
        if self.cfg.attempt_loss_reason.is_empty() {
            crate::capture::loss_check::LOWER_BOUND_PHRASE.to_string()
        } else {
            self.cfg.attempt_loss_reason.clone()
        }
    }

    fn snapshot_gate_cause(&self) -> String {
        if !self.has_end_cut {
            return "no stable cut".to_string();
        }
        if !counters_valid(&self.end_vals) {
            return "invalid epoch".to_string();
        }
        if !count_identity(&self.end_vals) {
            return "count identity unproven".to_string();
        }
        "byte coverage invalid".to_string()
    }

    /// Both attached-interval stamps present and ordered.
    fn attempt_interval_known(&self) -> bool {
        if self.attempt_attach_done_ns == 0 {
            return false;
        }
        if self.attempt_detach_begin_ns == 0 {
            return false;
        }
        self.attempt_attach_done_ns < self.attempt_detach_begin_ns
    }

    /// Counter scope, claimed over the attached interval.
    ///
    /// The "attached" interval needs a real attachment:
    /// hookless runs stamp the window floor as the
    /// attach instant by convention, but nothing
    /// attached, so they keep the bare base.
    fn aggregate_scope(&self) -> String {
        let mut base = "counter snapshots".to_string();
        if self.extra_channels() {
            base = "counter snapshots (attempt channel)".to_string();
        }
        if !self.cfg.has_attempt || !self.attempt_interval_known() {
            return base;
        }
        format!(
            "{base} attached [{},{})",
            format_u64(self.attempt_attach_done_ns),
            format_u64(self.attempt_detach_begin_ns),
        )
    }
}

impl Collector {
    /// Persist one periodic pool sample when due; "" otherwise.
    ///
    /// Fires at most once per loop iteration on the 1s
    /// cadence; the resync skips missed ticks without
    /// backfill bursts. Unavailable reads persist as
    /// unavailable samples, never as failed runs. Past
    /// 4096 routine samples the cadence keeps reading
    /// but persists pressurized samples only (up to 64),
    /// with a session note naming the thinning.
    fn maybe_sample_pool<C: ClockSource, W: WriterSource>(
        &mut self,
        clock: &mut C,
        writer: &mut W,
        now: u64,
    ) -> String {
        if !self.cfg.has_pool_sample {
            return String::new();
        }
        if now < self.pool_next_ts {
            return String::new();
        }
        self.pool_next_ts = checked_add(now, POOL_SAMPLE_INTERVAL_NS);
        if self.pool_periodic >= POOL_PERIODIC_MAX {
            self.pool_periodic_capped = true;
            return self.maybe_sample_pool_postcap(clock, writer);
        }
        let fired = self.sample_pool_now(clock);
        let line = match self.pool_sample_event(&fired.0, fired.1) {
            Ok(line) => line,
            Err(_) => {
                self.next_seq -= 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let verdict = self.persist_pool_mid(writer, line, fired.1);
        if !verdict.is_empty() {
            return verdict;
        }
        if fired.0.has_used_bytes || fired.0.has_capacity_bytes {
            self.pool_ok = true;
        }
        self.note_pool_reason(&fired.0);
        self.pool_periodic += 1;
        String::new()
    }

    /// Keep the first read failure. A peak without use is none, and is over
    /// once a sample has a good one.
    fn note_pool_reason(&mut self, sample: &NormalizedPoolSample) {
        self.pool_untracked = sample.reason == POOL_UNTRACKED;
        if self.pool_reason.is_empty() && !self.pool_untracked {
            self.pool_reason.clone_from(&sample.reason);
        }
    }

    /// Persist one pressurized sample past the routine cap.
    ///
    /// Past 4096 routine samples the cadence keeps reading
    /// but persists only pressurized samples (the same 90%
    /// predicate the analysis streak uses), up to 64, so a
    /// pressure finding can still form on long captures
    /// while the capture stays bounded. Quiet ticks persist
    /// nothing; the session note names the thinning.
    fn maybe_sample_pool_postcap<C: ClockSource, W: WriterSource>(
        &mut self,
        clock: &mut C,
        writer: &mut W,
    ) -> String {
        let fired = self.sample_pool_now(clock);
        if !pool_sample_pressured(&fired.0) {
            return String::new();
        }
        if self.pool_postcap >= POOL_POSTCAP_MAX {
            self.pool_postcap_capped = true;
            return String::new();
        }
        let line = match self.pool_sample_event(&fired.0, fired.1) {
            Ok(line) => line,
            Err(_) => {
                self.next_seq -= 1;
                self.fail("error".to_string());
                return "error-path".to_string();
            }
        };
        let verdict = self.persist_pool_mid(writer, line, fired.1);
        if !verdict.is_empty() {
            return verdict;
        }
        if fired.0.has_used_bytes || fired.0.has_capacity_bytes {
            self.pool_ok = true;
        }
        self.note_pool_reason(&fired.0);
        self.pool_postcap += 1;
        String::new()
    }

    /// Append one periodic pool sample; "" persisted, else verdict.
    ///
    /// Pool samples are not bridge-delivered, so they stay
    /// out of the delivery identity: no persisted, omitted,
    /// or write-failed counting, only the persisted-ts
    /// maximum moves, honestly covering them. The attempt
    /// gate still bounds their bytes, and the failure
    /// mapping mirrors the attempt path.
    fn persist_pool_mid<W: WriterSource>(
        &mut self,
        writer: &mut W,
        line: Vec<u8>,
        ts_ns: u64,
    ) -> String {
        let wrote = writer.append(&line);
        if wrote.ok {
            self.account_line(&line, "pool_sample");
            if ts_ns > self.max_persisted_ts {
                self.max_persisted_ts = ts_ns;
            }
            return String::new();
        }
        if wrote.kind == "refused" {
            self.next_seq -= 1;
            self.latch("size_limit".to_string());
            return "closed".to_string();
        }
        self.next_seq -= 1;
        if wrote.kind == "fatal" || wrote.kind == "misuse" {
            self.result_state = "unfinalizable".to_string();
            return "unfinalizable".to_string();
        }
        self.fail("error".to_string());
        "error-path".to_string()
    }

    /// Append one pool sample as a closing record.
    ///
    /// Pool samples are not bridge-delivered, so they never
    /// touch poll/attempt counters; only the persisted-ts
    /// maximum moves, honestly covering them. A failed sample
    /// degrades the run to error state like a failed gap,
    /// since the closing record set is incomplete.
    fn persist_pool_sample<W: WriterSource>(
        &mut self,
        writer: &mut W,
        sample: &NormalizedPoolSample,
        ts_ns: u64,
    ) {
        let line = match self.pool_sample_event(sample, ts_ns) {
            Ok(line) => line,
            Err(_) => {
                self.next_seq -= 1;
                self.closing_error = true;
                self.result_state = "error".to_string();
                return;
            }
        };
        let wrote = writer.append_closing(&line);
        if wrote.ok {
            self.account_line(&line, "pool_sample");
            if sample.has_used_bytes || sample.has_capacity_bytes {
                self.pool_ok = true;
            }
            if ts_ns > self.max_persisted_ts {
                self.max_persisted_ts = ts_ns;
            }
            self.note_pool_reason(sample);
            return;
        }
        self.next_seq -= 1;
        self.closing_error = true;
        self.result_state = "error".to_string();
        if wrote.kind == "fatal" || wrote.kind == "misuse" {
            self.result_state = "unfinalizable".to_string();
        }
    }

    /// Run the mapping scan at close: read the three sources,
    /// scan, and project facts. Checkpoints never reach here
    /// (assemble without close), so stored results always
    /// describe the final read span, strictly before the
    /// window end the finish path stamps next. Journal-only
    /// captures skip the scan: facts never persist there,
    /// so assembly claims nothing.
    /// Capture one direct-map traversal point and store it.
    ///
    /// Gated on the census admission token like the sweep (the
    /// traversal rides census capture); refused outcomes store
    /// as unavailable rows, never as skips.
    fn run_direct_map_point<C: ClockSource, G: SignalSource>(
        &mut self,
        clock: &mut C,
        stop: &mut SweepStop<G>,
        baseline: bool,
    ) {
        if !self.sweeps_direct_map() {
            return;
        }
        let handle = if baseline {
            direct_map::TRAVERSAL_BASELINE_HANDLE
        } else {
            direct_map::TRAVERSAL_CLOSE_HANDLE
        };
        let start_ns = clock.now();
        let reader = match open_evidence_reader(&self.cfg.direct_map_root) {
            Ok(reader) => reader,
            Err(_) => {
                let outcome = direct_map::TraversalOutcome::refused(
                    "quarantined",
                    start_ns,
                    clock.now().max(start_ns),
                );
                let record = direct_map::TraversalRecord {
                    outcome,
                    profile_id: self.cfg.profile_id.clone(),
                    platform_cell: self.cfg.census_cell.clone(),
                    evidence_id: handle.to_string(),
                    gap_evidence: vec!["direct-map-census: evidence root unopenable".to_string()],
                };
                self.store_direct_map(record, baseline);
                return;
            }
        };
        let mut backend = page_ledger::SpanNoted::new(direct_map::NativeTraversal::new(
            embedded_object("direct-map"),
        ));
        let (record, _) = direct_map::capture_traversal(
            &reader,
            &mut backend,
            &self.cfg.profile_id,
            &self.cfg.census_cell,
            handle,
            clock,
            &mut direct_map::SweepControl {
                budget: if baseline {
                    self.opening_sweep_budget()
                } else {
                    direct_map::TRAVERSAL_BUDGET
                },
                stopped: &mut || stop.asked(),
            },
        );
        self.swept[usize::from(!baseline)] = backend.span;
        self.store_direct_map(record, baseline);
    }

    /// Whether this capture reads the direct map at both ends.
    fn sweeps_direct_map(&self) -> bool {
        !self.cfg.census_cell.is_empty() && !self.cfg.journal_only
    }

    /// Store one traversal point beside its sibling.
    fn store_direct_map(&mut self, record: direct_map::TraversalRecord, baseline: bool) {
        let mut stored = self.direct_map.take().unwrap_or_default();
        if baseline {
            stored.baseline = Some(record);
        } else {
            stored.close = Some(record);
        }
        self.direct_map = Some(stored);
    }

    /// Attach-time interval baseline, ahead of the readiness
    /// checkpoint and the ready line, so no workload precedes it
    /// and the earliest recovery already carries it.
    fn run_direct_map_baseline<C: ClockSource, G: SignalSource>(
        &mut self,
        clock: &mut C,
        signal: &mut G,
    ) {
        let mut stop = SweepStop::new(signal, std::time::Duration::ZERO);
        self.run_direct_map_point(clock, &mut stop, true);
        self.early_stop = stop.seen;
    }

    /// Time for the opening sweep. With hooks attached their events wait in
    /// buffers that nobody reads until it ends.
    fn opening_sweep_budget(&self) -> std::time::Duration {
        let cfg = &self.cfg;
        if cfg.has_attempt || cfg.has_journal || cfg.has_lifetimes || cfg.has_dma || cfg.has_buffers
        {
            direct_map::TRAVERSAL_COMBINED_BUDGET
        } else {
            direct_map::TRAVERSAL_BUDGET
        }
    }

    /// Close-time re-measurement, beside the mapping scan and
    /// context close sample, on success and error paths alike.
    fn run_direct_map_close<C: ClockSource, G: SignalSource>(
        &mut self,
        clock: &mut C,
        signal: &mut G,
    ) {
        let mut stop = SweepStop::new(signal, CLOSING_SWEEP_GRACE);
        self.run_direct_map_point(clock, &mut stop, false);
    }

    /// What the guest is, read when the last sweep is done.
    fn read_guest_facts(&mut self) {
        let root = self.cfg.guest_facts_root.as_deref();
        let reader = root.and_then(|root| open_evidence_reader(root).ok());
        self.guest_facts = reader.map(|reader| super::guest_facts::read(&reader));
    }

    fn run_mapping_scan<C: ClockSource>(&mut self, clock: &mut C) {
        if self.cfg.mapping_cell.is_empty() || self.cfg.journal_only {
            return;
        }
        let start = clock.now();
        let inputs = match open_evidence_reader(&self.cfg.mapping_root) {
            Ok(reader) => read_inputs(&reader),
            Err(_) => MappingInputs {
                iomem: SourceRead::Failed,
                pci_devices: SourceRead::Failed,
                dax_devices: SourceRead::Failed,
            },
        };
        let mut end = clock.now();
        if end < start {
            end = start;
        }
        let (scan, facts, residual) = match scan(&inputs, &self.session_id) {
            Ok(shot) => {
                let residual = shot.residual.to_string();
                match project_facts(&shot, start, end) {
                    Ok(facts) => (Some(shot), facts, residual),
                    Err(_) => (None, Vec::new(), "quarantined".to_string()),
                }
            }
            Err(_) => (None, Vec::new(), "quarantined".to_string()),
        };
        self.mapping = Some(MappingStored {
            scan,
            start_ns: start,
            end_ns: end,
            facts,
            emitted: false,
            residual,
        });
    }

    /// Classify one context tick over the configured root.
    ///
    /// An unopenable root skips every control for the
    /// tick (the mapping scan degrades its inputs the
    /// same way); the tick still occupies the series so
    /// neighbors span it as an explicit gap.
    fn context_tick_record(&self, tick: u64, now: u64) -> context_scan::TickRecord {
        let (outcome, swap_pages) = match open_evidence_reader(&self.cfg.context_root) {
            Ok(reader) => {
                let swap_pages = if self.cfg.context_cell == "ordinary-linux" {
                    context_scan::read_swap_pages(&reader)
                } else {
                    None
                };
                (
                    context_scan::classify_tick(&context_scan::read_inputs(&reader), tick),
                    swap_pages,
                )
            }
            Err(_) => (
                context_scan::TickOutcome {
                    samples: Vec::new(),
                    skipped: 4,
                    skipped_controls: vec!["swap", "dump", "hibernation", "module"],
                    missing_controls: Vec::new(),
                    dropped: 0,
                    bounded: false,
                },
                None,
            ),
        };
        context_scan::TickRecord {
            tick,
            ts_ns: now,
            swap_pages,
            samples: outcome.samples,
            skipped: outcome.skipped,
            skipped_controls: outcome.skipped_controls,
            missing_controls: outcome.missing_controls,
            dropped: outcome.dropped,
            bounded: outcome.bounded,
        }
    }

    /// Take the open context sample at tick zero.
    ///
    /// Runs once at readiness when the context cell is
    /// admitted (journal-only captures skip: facts never
    /// persist there, so assembly claims nothing). The
    /// open stamp anchors every later tick: ticks count
    /// whole elapsed seconds since this read.
    fn sample_context_open<C: ClockSource>(&mut self, clock: &mut C) {
        if self.cfg.context_cell.is_empty() || self.cfg.journal_only {
            return;
        }
        let now = clock.now();
        let record = self.context_tick_record(0, now);
        self.context_block = open_evidence_reader(&self.cfg.context_root)
            .ok()
            .map(|reader| BlockReading {
                ts_ns: now,
                stack: read_block_stack(&reader, &*tables(&reader)),
            });
        self.context_samples += record.samples.len() as u64;
        self.context_records.push(record);
        self.context_next_ts = checked_add(now, context_scan::RESAMPLE_INTERVAL_NS);
    }

    /// Persist one context resample when due.
    ///
    /// Fires at most once per loop iteration on the
    /// one-second cadence; the resync skips missed ticks
    /// without backfill bursts, and the reader spans
    /// them as explicit interval gaps. Resampling stops
    /// once the held samples plus a worst-case resample
    /// and close tick would exceed the reader bound, so
    /// the close sample below always fits; retained
    /// ticks stop one slot below the same bound, so a
    /// run of skipped ticks cannot grow the vector
    /// past it; and resampling stops once the persisted
    /// gap boundaries plus the close tick's reserve
    /// would exceed the replay bound, so the finalized
    /// capture always replays. Any stop marks bounded
    /// and the terminal gap stays explicit. Records hold
    /// in memory and persist at close, never mid-capture.
    fn maybe_sample_context(&mut self, now: u64) {
        if self.cfg.context_cell.is_empty() || self.cfg.journal_only {
            return;
        }
        let Some(open) = self.context_records.first().map(|record| record.ts_ns) else {
            return;
        };
        if now < self.context_next_ts {
            return;
        }
        self.context_next_ts = checked_add(now, context_scan::RESAMPLE_INTERVAL_NS);
        if self.context_outer_bounded {
            return;
        }
        if self.context_samples + 2 * context_scan::MAX_TICK_SAMPLES as u64
            > context_scan::MAX_CONTEXT_SAMPLES as u64
        {
            self.context_outer_bounded = true;
            return;
        }
        // Skipped ticks add zero samples and still append
        // a record, so the sample cap never trips on a
        // failing control: retained ticks bound at one
        // slot below the reader bound, preserving the
        // close slot the same way.
        if self.context_records.len() + 1 >= context_scan::MAX_CONTEXT_SAMPLES {
            self.context_outer_bounded = true;
            return;
        }
        let tick = now.saturating_sub(open) / 1_000_000_000;
        let record = self.context_tick_record(tick, now);
        self.context_samples += record.samples.len() as u64;
        self.context_records.push(record);
        // Gap-boundary reserve: one record adds at most one
        // span per live control, and the close tick below
        // adds as many again. Stop bounded (dropping this
        // resample) before the persisted from/to boundaries
        // could exceed the replay bound, so the finalized
        // capture always replays.
        if context_scan::derive_gaps(&self.context_records).len()
            + context_scan::MAX_NEW_GAPS_PER_TICK
            > context_scan::MAX_CONTEXT_GAPS
        {
            if let Some(dropped) = self.context_records.pop() {
                self.context_samples = self
                    .context_samples
                    .saturating_sub(dropped.samples.len() as u64);
            }
            self.context_outer_bounded = true;
        }
    }

    /// Run the close context sample and store the resample.
    ///
    /// The close tick always fires (the resample cap
    /// reserves its worst case); a defensive over-cap
    /// check stops instead of building a snapshot the
    /// reader must refuse. Checkpoints never reach here
    /// (assemble without close), so stored results
    /// always describe the resample span, strictly
    /// before the window end the finish path stamps
    /// next. An empty tick series stores no scan:
    /// unwritten facts quarantine instead of claiming
    /// or skipping.
    fn run_context_close<C: ClockSource>(&mut self, clock: &mut C) {
        if self.cfg.context_cell.is_empty() || self.cfg.journal_only {
            return;
        }
        let now = clock.now();
        let computed = match self.context_records.first() {
            Some(first) => now.saturating_sub(first.ts_ns) / 1_000_000_000,
            None => 0,
        };
        // The close tick advances past its predecessor
        // when both land in one second, so sample
        // handles stay unique; the observed interval
        // keeps the exact read time either way.
        let tick = match self.context_records.last() {
            Some(prev) if computed <= prev.tick => prev.tick.saturating_add(1),
            _ => computed,
        };
        if self.context_samples + context_scan::MAX_TICK_SAMPLES as u64
            > context_scan::MAX_CONTEXT_SAMPLES as u64
        {
            self.context_outer_bounded = true;
        } else {
            let record = self.context_tick_record(tick, now);
            self.context_samples += record.samples.len() as u64;
            self.context_records.push(record);
            // Defensive gap check beside the sample check
            // above: the resample reserve keeps room for
            // this close, but a past-reserve record still
            // drops instead of finalizing unreadable bytes.
            if context_scan::derive_gaps(&self.context_records).len()
                > context_scan::MAX_CONTEXT_GAPS
            {
                if let Some(dropped) = self.context_records.pop() {
                    self.context_samples = self
                        .context_samples
                        .saturating_sub(dropped.samples.len() as u64);
                }
                self.context_outer_bounded = true;
            }
        }
        let (scan, facts, residual) = if self.context_records.is_empty() {
            (None, Vec::new(), "quarantined".to_string())
        } else {
            match context_scan::scan_ticks(
                &self.context_records,
                &self.session_id,
                self.context_outer_bounded,
            ) {
                Ok(shot) => {
                    let residual = shot.residual.to_string();
                    match context_scan::project_facts(&shot) {
                        Ok(facts) => (Some(shot), facts, residual),
                        Err(_) => (None, Vec::new(), "quarantined".to_string()),
                    }
                }
                Err(_) => (None, Vec::new(), "quarantined".to_string()),
            }
        };
        let start_ns = self
            .context_records
            .first()
            .map(|record| record.ts_ns)
            .unwrap_or(0);
        let mut end_ns = self
            .context_records
            .last()
            .map(|record| record.ts_ns)
            .unwrap_or(0);
        if end_ns < start_ns {
            end_ns = start_ns;
        }
        self.context = Some(context_scan::ContextStored {
            scan,
            start_ns,
            end_ns,
            facts,
            emitted: false,
            residual,
        });
    }

    /// Control samples, then the block stack read at open.
    fn context_facts(&self) -> Vec<ExposureFact> {
        let Some(stored) = self.context.as_ref() else {
            return Vec::new();
        };
        let mut facts = stored.facts.clone();
        if stored.scan.is_some() {
            facts.extend(self.context_block.iter().flat_map(BlockReading::facts));
        }
        facts
    }

    /// Persist stored context facts as one atomic group.
    ///
    /// All-or-none like the mapping group: a failed
    /// group rolls back and marks the capture errored
    /// (the close continues, and assembly downgrades
    /// the coverage to unavailable instead of claiming
    /// unwritten facts). Only an unopenable or
    /// unabortable group is unfinalizable.
    fn context_records<W: WriterSource>(&mut self, writer: &mut W) -> String {
        if self.context.is_none() {
            return String::new();
        }
        let facts = self.context_facts();
        if facts.is_empty() {
            if let Some(stored) = self.context.as_mut() {
                stored.emitted = true;
            }
            return String::new();
        }
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return "unfinalizable".to_string();
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let ts = self
            .context
            .as_ref()
            .map(|stored| stored.end_ns)
            .unwrap_or(0);
        let mut failed = false;
        let mut lines: Vec<Vec<u8>> = Vec::new();
        for fact in &facts {
            // Every fact line stamps the close tick: the
            // per-tick read stamps live in the fact
            // interval, while the event line orders the
            // atomic group at close.
            match self.fact_event(fact, ts, "context:snapshot", "snapshot") {
                Ok(line) => lines.push(line),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            for line in &lines {
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    // A broken writer voids the capture
                    // (snapshots precedent); plain I/O
                    // failures degrade below.
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return "unfinalizable".to_string();
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, "exposure_fact");
                if ts > self.max_persisted_ts {
                    self.max_persisted_ts = ts;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.closing_error = true;
            self.result_state = "error".to_string();
            // Unwritten facts quarantine the row: the
            // resample may have been clean, but nothing
            // it found persisted.
            if let Some(stored) = self.context.as_mut() {
                stored.residual = "quarantined".to_string();
            }
            return String::new();
        }
        let ended = writer.group_end();
        if !ended.ok {
            self.result_state = "unfinalizable".to_string();
            return "unfinalizable".to_string();
        }
        if let Some(stored) = self.context.as_mut() {
            stored.emitted = true;
        }
        String::new()
    }

    /// Persist stored mapping facts as one atomic group.
    ///
    /// All-or-none like the closing snapshots: a failed
    /// group rolls back and marks the capture errored
    /// (the close continues, and assembly downgrades
    /// the coverage to unavailable instead of claiming
    /// unwritten facts). Only an unopenable or
    /// unabortable group is unfinalizable.
    fn mapping_records<W: WriterSource>(&mut self, writer: &mut W) -> String {
        let Some(stored) = self.mapping.as_ref() else {
            return String::new();
        };
        if stored.facts.is_empty() {
            if let Some(stored) = self.mapping.as_mut() {
                stored.emitted = true;
            }
            return String::new();
        }
        let begun = writer.group_begin();
        if !begun.ok {
            self.result_state = "unfinalizable".to_string();
            return "unfinalizable".to_string();
        }
        let mark = begun.mark;
        let seq_mark = self.next_seq;
        let stream_mark = self.committed_stream.clone();
        let max_mark = self.max_persisted_ts;
        let ts = self
            .mapping
            .as_ref()
            .map(|stored| stored.end_ns)
            .unwrap_or(0);
        let mut failed = false;
        let mut lines: Vec<Vec<u8>> = Vec::new();
        let facts = self
            .mapping
            .as_ref()
            .map(|stored| stored.facts.clone())
            .unwrap_or_default();
        for fact in &facts {
            match self.fact_event(fact, ts, "mapping:snapshot", "snapshot") {
                Ok(line) => lines.push(line),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        if !failed {
            for line in &lines {
                let wrote = writer.append_closing(line);
                if !wrote.ok {
                    // A broken writer voids the capture
                    // (snapshots precedent); plain I/O
                    // failures degrade below.
                    if wrote.kind == "fatal" || wrote.kind == "misuse" {
                        self.result_state = "unfinalizable".to_string();
                        return "unfinalizable".to_string();
                    }
                    failed = true;
                    break;
                }
                self.account_line(line, "exposure_fact");
                if ts > self.max_persisted_ts {
                    self.max_persisted_ts = ts;
                }
            }
        }
        if failed {
            let back = writer.group_abort(mark);
            if !back.ok {
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
            self.next_seq = seq_mark;
            self.committed_stream = stream_mark;
            self.max_persisted_ts = max_mark;
            self.closing_error = true;
            self.result_state = "error".to_string();
            // Unwritten facts quarantine the row: the
            // scan may have been clean, but nothing it
            // found persisted.
            if let Some(stored) = self.mapping.as_mut() {
                stored.residual = "quarantined".to_string();
            }
            return String::new();
        }
        let ended = writer.group_end();
        if !ended.ok {
            self.result_state = "unfinalizable".to_string();
            return "unfinalizable".to_string();
        }
        if let Some(stored) = self.mapping.as_mut() {
            stored.emitted = true;
        }
        String::new()
    }

    /// Append snapshots (rollback group) + pool + gap; "" or fatal.
    fn closing_records<W: WriterSource>(&mut self, writer: &mut W) -> String {
        if self.snapshots_eligible() {
            let begun = writer.group_begin();
            if !begun.ok {
                self.result_state = "unfinalizable".to_string();
                return "unfinalizable".to_string();
            }
            let mark = begun.mark;
            let seq_mark = self.next_seq;
            let stream_mark = self.committed_stream.clone();
            let mut failed = false;
            let lines: Result<Vec<Vec<u8>>, EncodeError> = (|| {
                Ok(vec![
                    self.snapshot_event(
                        "swiotlb.bounce_attempts",
                        self.start_vals[CNT_OBSERVED],
                        "count",
                        self.start_pair_ts,
                    )?,
                    self.snapshot_event(
                        "swiotlb.requested_bytes",
                        self.start_vals[CNT_OBSERVED_BYTES],
                        "bytes",
                        self.start_pair_ts,
                    )?,
                    self.snapshot_event(
                        "swiotlb.bounce_attempts",
                        self.end_vals[CNT_OBSERVED],
                        "count",
                        self.end_pair_ts,
                    )?,
                    self.snapshot_event(
                        "swiotlb.requested_bytes",
                        self.end_vals[CNT_OBSERVED_BYTES],
                        "bytes",
                        self.end_pair_ts,
                    )?,
                ])
            })();
            match lines {
                Ok(lines) => {
                    for line in &lines {
                        let wrote = writer.append_closing(line);
                        if !wrote.ok {
                            if wrote.kind == "fatal" || wrote.kind == "misuse" {
                                self.result_state = "unfinalizable".to_string();
                                return "unfinalizable".to_string();
                            }
                            failed = true;
                            break;
                        }
                        self.account_line(line, "counter_snapshot");
                    }
                }
                Err(_) => {
                    failed = true;
                }
            }
            if failed {
                let back = writer.group_abort(mark);
                if !back.ok {
                    self.result_state = "unfinalizable".to_string();
                    return "unfinalizable".to_string();
                }
                self.next_seq = seq_mark;
                self.committed_stream = stream_mark;
                self.snapshots_present = false;
                self.closing_error = true;
                self.result_state = "error".to_string();
            } else {
                self.snapshots_present = true;
                // Close the group so the mapping group
                // that follows never nests.
                let ended = writer.group_end();
                if !ended.ok {
                    self.result_state = "unfinalizable".to_string();
                    return "unfinalizable".to_string();
                }
            }
        }
        if self.pool_has_final {
            let fin = self.pool_final.clone();
            let fin_ts = self.pool_final_ts;
            self.persist_pool_sample(writer, &fin, fin_ts);
            if self.result_state == "unfinalizable" {
                return "unfinalizable".to_string();
            }
        }
        // Mapping facts sit between the pool sample and
        // the gap: their timestamps (scan end) follow the
        // snapshots and pool reads and precede t_close,
        // keeping persisted timestamp order
        // nondecreasing. Only an unfinalizable group
        // aborts the close; plain failures degrade to an
        // error outcome with a quarantined row.
        let mapping_status = self.mapping_records(writer);
        if !mapping_status.is_empty() {
            return mapping_status;
        }
        // Context facts follow the mapping group under
        // the same ordering guarantee (close-tick end).
        let context_status = self.context_records(writer);
        if !context_status.is_empty() {
            return context_status;
        }
        if !self.unknown_cause.is_empty() {
            match self.gap_event() {
                Ok(gap) => {
                    let wrote = writer.append_closing(&gap);
                    if wrote.ok {
                        self.account_line(&gap, "gap");
                    }
                    if !wrote.ok {
                        self.next_seq -= 1;
                        self.closing_error = true;
                        self.result_state = "error".to_string();
                        if wrote.kind == "fatal" || wrote.kind == "misuse" {
                            self.result_state = "unfinalizable".to_string();
                            return "unfinalizable".to_string();
                        }
                    }
                }
                Err(_) => {
                    self.next_seq -= 1;
                    self.closing_error = true;
                    self.result_state = "error".to_string();
                }
            }
        }
        String::new()
    }

    /// Check identities; "" continues, else unfinalizable.
    fn evaluate(&mut self) -> String {
        if self.has_final_stats {
            let start = self.stats_start.clone();
            let final_stats = self.stats_final.clone();
            if start.staged != 0 {
                return "unfinalizable".to_string();
            }
            if final_stats.received < start.received
                || final_stats.delivered < start.delivered
                || final_stats.malformed < start.malformed
                || final_stats.dropped < start.dropped
            {
                return "unfinalizable".to_string();
            }
            let received_d = final_stats.received - start.received;
            let delivered_d = final_stats.delivered - start.delivered;
            let malformed_d = final_stats.malformed - start.malformed;
            let dropped_d = final_stats.dropped - start.dropped;
            // Selection drops are bridge-delivered payloads
            // with a known disposition, so they belong in
            // the delivery identity (never in loss totals).
            let app_total = self.persisted
                + self.size_omitted
                + self.duration_omitted
                + self.signal_omitted
                + self.rejected
                + self.write_failed
                + self.filtered;
            if delivered_d != app_total {
                return "unfinalizable".to_string();
            }
            // Checked sums fail the run closed on overflow instead of trapping:
            // unreachable in practice, loud if it ever happens.
            let mut bridge_total = match delivered_d.checked_add(final_stats.staged) {
                Some(v) => v,
                None => return "unfinalizable".to_string(),
            };
            bridge_total = match bridge_total.checked_add(malformed_d) {
                Some(v) => v,
                None => return "unfinalizable".to_string(),
            };
            bridge_total = match bridge_total.checked_add(dropped_d) {
                Some(v) => v,
                None => return "unfinalizable".to_string(),
            };
            if received_d != bridge_total {
                return "unfinalizable".to_string();
            }
            if self.unknown_cause.is_empty() && final_stats.staged != 0 {
                self.note_unknown("error shutdown".to_string());
            }
        }
        if self.has_end_cut {
            let vals = self.end_vals.clone();
            if !epoch_flags_clear(&vals) {
                self.note_unknown("invalid epoch".to_string());
            } else if !count_identity(&vals) {
                self.note_unknown("kernel identity unproven".to_string());
            } else if self.has_final_stats {
                let emitted = vals[CNT_EMITTED];
                if self.extra_channels() && !self.stats_final_ch0.ok {
                    self.note_unknown("error shutdown".to_string());
                    return String::new();
                }
                let received_d: u64 = if self.extra_channels() {
                    self.stats_final_ch0.received - self.stats_start_ch0.received
                } else {
                    self.stats_final.received - self.stats_start.received
                };
                if received_d != emitted {
                    self.note_unknown("ring count unproven".to_string());
                }
            }
        }
        if self.cfg.has_lifecycle {
            let lc_vals = self.end_vals_lc.clone();
            let lc_start = self.stats_start_lc.clone();
            let lc_final = self.stats_final_lc.clone();
            if !self
                .evaluate_channel(
                    &lc_vals,
                    self.has_end_cut_lc,
                    &lc_start,
                    &lc_final,
                    "lifecycle",
                )
                .is_empty()
            {
                return "unfinalizable".to_string();
            }
        }
        if self.cfg.has_copy {
            let cp_vals = self.end_vals_cp.clone();
            let cp_start = self.stats_start_cp.clone();
            let cp_final = self.stats_final_cp.clone();
            if !self
                .evaluate_channel(&cp_vals, self.has_end_cut_cp, &cp_start, &cp_final, "copy")
                .is_empty()
            {
                return "unfinalizable".to_string();
            }
        }
        String::new()
    }

    /// Close verification for one extra channel's cut.
    fn evaluate_channel(
        &mut self,
        vals_in: &[u64],
        has_cut: bool,
        start: &StatsOut,
        final_stats: &StatsOut,
        tag: &str,
    ) -> String {
        if !has_cut {
            return String::new();
        }
        let vals = vals_in.to_vec();
        if vals.len() == 6 && vals[CNT_FLAGS] & FLAG_ARGCNT != 0 {
            self.note_unknown(format!("{tag} argument count mismatch"));
            return String::new();
        }
        if !epoch_flags_clear(&vals) {
            self.note_unknown(format!("{tag} invalid epoch"));
            return String::new();
        }
        if !count_identity(&vals) {
            self.note_unknown(format!("{tag} kernel identity unproven"));
            return String::new();
        }
        if !final_stats.ok {
            return String::new();
        }
        if final_stats.received < start.received
            || final_stats.delivered < start.delivered
            || final_stats.malformed < start.malformed
            || final_stats.dropped < start.dropped
        {
            return "unfinalizable".to_string();
        }
        let received_d = final_stats.received - start.received;
        if received_d != vals[CNT_EMITTED] {
            self.note_unknown(format!("{tag} ring count unproven"));
        }
        String::new()
    }

    /// Merge the retained signal error with a close note.
    fn diagnostic(&self, note: &str) -> String {
        if self.signal_error.is_empty() {
            return note.to_string();
        }
        if note.is_empty() {
            return format!("signal: {}", self.signal_error);
        }
        format!("signal: {}; {note}", self.signal_error)
    }

    /// Keep the events file for forensics; no session.
    fn drop_unfinalizable<W: WriterSource>(&mut self, writer: &mut W) -> RunResult {
        writer.discard();
        RunResult {
            exit_code: EXIT_ERROR,
            end_reason: "error".to_string(),
            outcome: "unfinalizable".to_string(),
            diagnostic: self.diagnostic("local accounting unusable; events kept, no session"),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        }
    }

    /// FINALIZING: stamps, closing, assembly, publication.
    fn finish<C: ClockSource, W: WriterSource>(
        &mut self,
        clock: &mut C,
        writer: &mut W,
    ) -> RunResult {
        self.t_close = clock.now();
        let probe = [
            self.t_close,
            self.max_snap_ts,
            self.max_persisted_ts,
            self.start_ns,
        ];
        let mut top = 0u64;
        for v in probe {
            if v > top {
                top = v;
            }
        }
        if top == u64::MAX {
            return self.drop_unfinalizable(writer);
        }
        self.end_ns = top + 1;
        if !self.cfg.journal_only && !self.host_only() && !self.evaluate().is_empty() {
            return self.drop_unfinalizable(writer);
        }
        if !self.cfg.journal_only && !self.host_only() && !self.closing_records(writer).is_empty() {
            return self.drop_unfinalizable(writer);
        }
        if !self.contained() {
            return self.drop_unfinalizable(writer);
        }
        let integrity = self.committed_stream.snapshot();
        if integrity.events_bytes != writer.committed_len() || integrity.line_count != self.next_seq
        {
            return self.drop_unfinalizable(writer);
        }
        let assembled: Session = match self.assemble() {
            Ok(mut assembled) => {
                assembled.integrity = integrity;
                if let Some(workload) = &self.workload {
                    assembled.workload_boundary = Some(workload.boundary());
                    // Bind the descriptor only when this recorder selected
                    // the executed-copy source. This does not upgrade the
                    // status, attach, loss or terminal evidence.
                    assembled.copy_capability_binding = self.cfg.has_copy;
                    if assembled.copy_capability_binding {
                        // The wire represents both hook paths with the entry
                        // label. Seal the complete family for marked sessions.
                        assembled
                            .cap_copy_bytes
                            .hooks
                            .push(crate::capture::lifecycle::HOOK_BOUNCE_EXIT.to_string());
                    }
                    assembled.commitment.version =
                        crate::model::integrity::WORKLOAD_COMMITMENT_VERSION.to_string();
                }
                // The versioned commitment seals after
                // integrity attaches (it chains the event
                // digest). Journal-content-only sessions
                // (0.2.0, journal-only or mixed without
                // exposure) normally keep v1-only bytes.
                // Opting in to a workload boundary always
                // requires the version-4 commitment.
                let journal_content_only = assembled.has_journal && !assembled.has_exposure;
                if !journal_content_only || assembled.workload_boundary.is_some() {
                    let canonical = match canonical_commitment(&assembled) {
                        Ok(canonical) => canonical,
                        Err(_) => return self.drop_unfinalizable(writer),
                    };
                    assembled.has_commitment = true;
                    assembled.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
                }
                assembled
            }
            Err(_) => return self.drop_unfinalizable(writer),
        };
        let session_text = match encode_session(&assembled) {
            Ok(text) => text,
            Err(_) => return self.drop_unfinalizable(writer),
        };
        let done = writer.finalize(session_text.as_bytes());
        let mut reason = self.stop_reason.clone();
        if self.result_state == "error" {
            reason = "error".to_string();
        }
        if done.status == "finalized" {
            if self.result_state == "error" {
                return RunResult {
                    exit_code: EXIT_ERROR,
                    end_reason: reason,
                    outcome: "error".to_string(),
                    diagnostic: self.diagnostic(&done.note),
                    fix: String::new(),
                    code: String::new(),
                    unknown: false,
                    trusted: false,
                };
            }
            let code = self.final_exit_code(&assembled);
            return RunResult {
                exit_code: code,
                end_reason: reason,
                outcome: "finalized".to_string(),
                diagnostic: self.diagnostic(""),
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
        if done.status == "present_unsynced" {
            return RunResult {
                exit_code: EXIT_ERROR,
                end_reason: reason,
                outcome: "present_unsynced".to_string(),
                diagnostic: self.diagnostic(&done.note),
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
        if done.status == "misuse" {
            return RunResult {
                exit_code: EXIT_ERROR,
                end_reason: reason,
                outcome: "unfinalizable".to_string(),
                diagnostic: self.diagnostic("finalize after close"),
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
        RunResult {
            exit_code: EXIT_ERROR,
            end_reason: reason,
            outcome: "unfinalized".to_string(),
            diagnostic: self.diagnostic(&done.note),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        }
    }

    /// Every enabled channel's submit_fail is readable.
    fn submit_valid_all(&self) -> bool {
        if !self.has_end_cut || !submit_valid(&self.end_vals) {
            return false;
        }
        if self.cfg.has_lifecycle && (!self.has_end_cut_lc || !submit_valid(&self.end_vals_lc)) {
            return false;
        }
        if self.cfg.has_copy && (!self.has_end_cut_cp || !submit_valid(&self.end_vals_cp)) {
            return false;
        }
        true
    }

    /// Summed submit_fail over enabled channels' end cuts, or
    /// `None` on overflow. Mojo traps on this sum; a wrapped
    /// release total would be silently wrong, so callers void to
    /// unknown instead.
    fn submit_fail_total(&self) -> Option<u64> {
        let mut total = 0u64;
        if self.has_end_cut {
            total = total.checked_add(self.end_vals[CNT_SUBMIT_FAIL])?;
        }
        if self.cfg.has_lifecycle && self.has_end_cut_lc {
            total = total.checked_add(self.end_vals_lc[CNT_SUBMIT_FAIL])?;
        }
        if self.cfg.has_copy && self.has_end_cut_cp {
            total = total.checked_add(self.end_vals_cp[CNT_SUBMIT_FAIL])?;
        }
        Some(total)
    }

    /// The parts of the detail loss: `None` when the first of them
    /// overflows (the caller voids the closure to unknown rather than
    /// reporting a wrapped count).
    fn detail_losses(&self) -> Option<DetailLosses> {
        Some([
            ("submit_fail", self.submit_fail_total()?),
            (
                "malformed",
                self.stats_final.malformed - self.stats_start.malformed,
            ),
            (
                "dropped",
                self.stats_final.dropped - self.stats_start.dropped,
            ),
            ("recursion_missed", self.recursion_missed),
            ("size_omitted", self.size_omitted),
            ("duration_omitted", self.duration_omitted),
            ("signal_omitted", self.signal_omitted),
            ("rejected", self.rejected),
            ("write_failed", self.write_failed),
        ])
    }

    /// Per-kind program misses; unknown unless exactly provable.
    ///
    /// Returns ((first-kind, second-kind), known): copy splits
    /// bounce/entry misses from sync misses, lifecycle splits
    /// map misses from unmap misses. Equations tolerate only
    /// the kinds on their effects side: a missed sync must
    /// never excuse a missing copy, nor a missed unmap a
    /// missing map. Misses stay raw (uncredited): liveness
    /// tallies exclude skip-sync synths, so a recovered skip
    /// still leaves a real tally gap the tolerance must cover.
    fn liveness_misses(&self, is_copy: bool) -> ((u64, u64), bool) {
        // Settle-unstable counters void their channel's
        // terms: first reads that moved (or never settled)
        // must never judge liveness as verified or silent.
        if is_copy && self.misses_unstable_cp {
            return ((0, 0), false);
        }
        if !is_copy && self.misses_unstable_lc {
            return ((0, 0), false);
        }
        let top = u64::MAX;
        if self.rec_has_detail {
            if is_copy {
                // Entry misses and deferrals lose a record unless the exit recovered it.
                if self.rec_bounce > top - self.rec_deferred {
                    return ((0, 0), false);
                }
                let have = self.rec_bounce + self.rec_deferred;
                if self.rec_recovered > have {
                    return ((0, 0), false);
                }
                let bounce = have - self.rec_recovered;
                if self.rec_sync_device > top - self.rec_sync_cpu {
                    return ((0, 0), false);
                }
                let sync = self.rec_sync_device + self.rec_sync_cpu;
                return ((bounce, sync), true);
            }
            // Outer entry/exit misses are excluded like the
            // record-loss sum: neither program emits
            // unconditionally, so counting their guard hits
            // would overstate known loss and mask silence.
            return ((self.rec_lc_map, self.rec_lc_unmap), true);
        }
        if !self.has_recursion || !self.attempt_known {
            return ((0, 0), false);
        }
        if self.attempt_missed > self.recursion_missed {
            return ((0, 0), false);
        }
        if !self.cfg.has_copy {
            // Lifecycle-only runs split from the populated
            // detail counters when measured; the aggregate
            // cannot attribute kinds, so an unmeasured
            // nonzero aggregate voids instead of pooling.
            if is_copy {
                return ((0, 0), false);
            }
            if self.rec_has_lc_detail {
                return ((self.rec_lc_map, self.rec_lc_unmap), true);
            }
            if self.recursion_missed == self.attempt_missed {
                return ((0, 0), true);
            }
            return ((0, 0), false);
        }
        // An aggregate sum of zero proves every channel missed nothing.
        if self.recursion_missed == 0 {
            return ((0, 0), true);
        }
        ((0, 0), false)
    }

    /// Observed-minus-read plus channel misses, with validity.
    ///
    /// The xcounter pair must be complete and trustworthy
    /// (identity holds, no wrap or argument-count flags);
    /// more read than observed contradicts the counters and
    /// voids the loss. Drain-stranded and rejected records
    /// stay inside the observed term by construction: they
    /// were observed but never tallied. Skipped program runs
    /// never observe, so per-channel misses join the loss;
    /// the copy channel nets entry misses plus deferrals
    /// minus exit recoveries, which neither path observed.
    /// One channel's transport/stranded base (observed minus
    /// seen) with its checks. Shared by the loss term and
    /// the persisted masking bound (single source).
    fn liveness_channel_base(start: &[u64], end: &[u64], has_cut: bool, seen: u64) -> (u64, bool) {
        if !has_cut {
            return (0, false);
        }
        if start.len() != 6 || end.len() != 6 {
            return (0, false);
        }
        if !count_identity(start) || !epoch_flags_clear(start) {
            return (0, false);
        }
        if !count_identity(end) || !epoch_flags_clear(end) {
            return (0, false);
        }
        if end[CNT_FLAGS] & FLAG_ARGCNT != 0 {
            return (0, false);
        }
        if start[CNT_FLAGS] & FLAG_ARGCNT != 0 {
            return (0, false);
        }
        if end[CNT_EMITTED] < start[CNT_EMITTED] {
            return (0, false);
        }
        if end[CNT_OBSERVED] < start[CNT_OBSERVED] {
            return (0, false);
        }
        let delta = end[CNT_OBSERVED] - start[CNT_OBSERVED];
        if seen > delta {
            return (0, false);
        }
        (delta - seen, true)
    }

    fn liveness_channel_loss(
        &self,
        start: &[u64],
        end: &[u64],
        has_cut: bool,
        seen: u64,
        is_copy: bool,
    ) -> ((u64, u64), bool) {
        let (base, ok) = Self::liveness_channel_base(start, end, has_cut, seen);
        if !ok {
            return ((0, 0), false);
        }
        let misses = self.liveness_misses(is_copy);
        if !misses.1 {
            return ((0, 0), false);
        }
        // Channel transport pools into each kind: a lost
        // submit could be any record kind, so each kind's
        // tolerance carries the full base (sound per
        // equation, looser than a kind-attributed split).
        let top = u64::MAX;
        if base > top - misses.0.0 || base > top - misses.0.1 {
            return ((0, 0), false);
        }
        ((base + misses.0.0, base + misses.0.1), true)
    }

    /// Judge hook liveness from the tally and end cuts.
    fn liveness_verdict(&self) -> LivenessVerdict {
        let mut loss_lc = ((0u64, 0u64), true);
        let mut loss_cp = ((0u64, 0u64), true);
        if self.cfg.has_lifecycle {
            loss_lc = self.liveness_channel_loss(
                &self.start_vals_lc,
                &self.end_vals_lc,
                self.has_end_cut_lc,
                self.live.seen_lc,
                false,
            );
        }
        if self.cfg.has_copy {
            loss_cp = self.liveness_channel_loss(
                &self.start_vals_cp,
                &self.end_vals_cp,
                self.has_end_cut_cp,
                self.live.seen_cp,
                true,
            );
        }
        // Void terms: attempt transport for E1, unmap misses
        // for E3f. Both are precise and rare, so voiding is
        // exact and never collapses; everything else
        // cause-side is tolerated (bounded, documented).
        let (attempt_transport, known_attempt_transport) = self.liveness_attempt_transport();
        let loss = LivenessLoss {
            lc_map: loss_lc.0.0,
            lc_unmap_tol: loss_lc.0.1,
            cp_bounce: loss_cp.0.0,
            cp_sync: loss_cp.0.1,
            known_lc: loss_lc.1,
            known_cp: loss_cp.1,
            lc_unmap: if self.rec_has_lc_detail {
                self.rec_lc_unmap
            } else {
                0
            },
            attempt_transport,
            known_lc_detail: self.rec_has_lc_detail,
            known_attempt_transport,
        };
        evaluate_liveness(
            &self.live,
            self.detach_begin_ns,
            true,
            self.cfg.has_lifecycle,
            self.cfg.has_copy,
            &loss,
        )
    }

    /// Attempt transport loss for E1's void: channel-0
    /// submit/malformed/dropped, no misses (misses are
    /// routine nesting noise and stay tolerated). Channel-0
    /// stats only, so other channels' transport never leaks
    /// in; on single-channel runs the pooled counters are
    /// channel-0 exactly (per-channel reads exist only
    /// with extra channels). Unknown unless the attempt
    /// cut and stats both read.
    fn liveness_attempt_transport(&self) -> (u64, bool) {
        if !self.has_end_cut || !submit_valid(&self.end_vals) {
            return (0, false);
        }
        let (start, end) = if self.extra_channels() {
            (&self.stats_start_ch0, &self.stats_final_ch0)
        } else {
            (&self.stats_start, &self.stats_final)
        };
        if !start.ok || !end.ok {
            return (0, false);
        }
        let top = u64::MAX;
        let mut total = self.end_vals[CNT_SUBMIT_FAIL];
        for part in [end.malformed - start.malformed, end.dropped - start.dropped] {
            if total > top - part {
                return (0, false);
            }
            total += part;
        }
        (total, true)
    }

    /// One channel's transport triple, decimal-or-unavailable.
    fn channel_triple(
        &self,
        has_cut: bool,
        end_vals: &[u64],
        stats_start: &StatsOut,
        stats_final: &StatsOut,
    ) -> String {
        let mut submit = "unavailable".to_string();
        let mut malformed = "unavailable".to_string();
        let mut dropped = "unavailable".to_string();
        if has_cut && submit_valid(end_vals) {
            submit = format_u64(end_vals[CNT_SUBMIT_FAIL]);
        }
        if stats_start.ok && stats_final.ok {
            malformed = format_u64(stats_final.malformed - stats_start.malformed);
            dropped = format_u64(stats_final.dropped - stats_start.dropped);
        }
        format!("submit_fail={submit} malformed={malformed} dropped={dropped}")
    }

    /// Per-channel transport breakdown for multi-channel runs.
    ///
    /// The pooled pairs stay first; this suffix names which
    /// ring lost what. Attempt-only captures keep byte-identical
    /// reasons. A channel whose evidence is invalid reports
    /// unavailable per component, mirroring loss_pairs.
    fn channel_loss_suffix(&self) -> String {
        if !self.extra_channels() {
            return String::new();
        }
        let mut out = "; channels attempt:(".to_string();
        out += &self.channel_triple(
            self.has_end_cut,
            &self.end_vals,
            &self.stats_start_ch0,
            &self.stats_final_ch0,
        );
        out += ")";
        if self.cfg.has_lifecycle {
            out += " lifecycle:(";
            out += &self.channel_triple(
                self.has_end_cut_lc,
                &self.end_vals_lc,
                &self.stats_start_lc,
                &self.stats_final_lc,
            );
            out += ")";
        }
        if self.cfg.has_copy {
            out += " copy:(";
            out += &self.channel_triple(
                self.has_end_cut_cp,
                &self.end_vals_cp,
                &self.stats_start_cp,
                &self.stats_final_cp,
            );
            out += ")";
        }
        out
    }

    /// Kernel/bridge components as decimal-or-unavailable.
    fn loss_pairs(&self) -> Vec<String> {
        let mut submit = "unavailable".to_string();
        let mut malformed = "unavailable".to_string();
        let mut dropped = "unavailable".to_string();
        let mut missed = "unavailable".to_string();
        if self.has_recursion {
            missed = format_u64(self.recursion_missed);
        }
        if self.submit_valid_all()
            && let Some(failed) = self.submit_fail_total()
        {
            submit = format_u64(failed);
        }
        if self.has_final_stats {
            malformed = format_u64(self.stats_final.malformed - self.stats_start.malformed);
            dropped = format_u64(self.stats_final.dropped - self.stats_start.dropped);
        }
        vec![submit, malformed, dropped, missed]
    }

    /// Convert a last measured nanosecond to the exclusive end of a
    /// close-scan coverage row. Never widen the containing session or
    /// fabricate coverage for an instant already outside it.
    fn close_fact_coverage_end(last: u64, session_end: u64) -> u64 {
        if last < session_end { last + 1 } else { last }
    }

    /// Build the session header for the closed capture.
    //
    // Sequential field writes mirror the behavior source
    // line-for-line for auditability; a single literal
    // would bury the conditional channel logic.
    #[allow(clippy::field_reassign_with_default)]
    fn assemble(&mut self) -> Result<Session, EncodeError> {
        let mut out = Session::default();
        out.session_id = self.session_id.clone();
        out.has_boot_id = self.cfg.has_boot_id;
        out.boot_id = self.cfg.boot_id.clone();
        out.synthetic = false;
        out.product_name = "memveil".to_string();
        out.product_version = crate::ENGINE_VERSION.to_string();
        out.has_build = false;
        out.env_mode = env_mode_for(&self.cfg.guest);
        out.env_detection = detection_for(&self.cfg.guest);
        out.has_asserted_mode = false;
        out.asserted_mode_present = false;
        out.env_attestation = "not_performed".to_string();
        out.capture_mode = "live".to_string();
        // Test-only ordinary fixtures never load or observe a real adapter.
        #[cfg(test)]
        if self.synthetic_fixture {
            out.synthetic = true;
            out.capture_mode = "synthetic".to_string();
        }
        // An asserted host readiness labels the session
        // synthetic: fixture-root runs only, since live
        // readers never assert.
        if self
            .host_readiness
            .as_ref()
            .is_some_and(|ready| ready.asserted)
        {
            out.synthetic = true;
            out.capture_mode = "synthetic".to_string();
        }
        out.window_start_ns = self.attach_ns;
        out.window_end_ns = self.end_ns;
        out.has_baseline_start_ns = self.has_start_pair;
        out.baseline_start_ns = self.start_pair_ts;
        out.has_filter_device = self.cfg.has_device_filter;
        out.filter_matched = self.filter_matched;
        if self.cfg.has_device_filter
            && self.filter_matched
            && is_pci_scope(&self.cfg.device_filter)
        {
            out.filter_device = self.cfg.device_filter.clone();
        }
        // Mirror the encoder's nameless-emission condition so
        // assembled sessions carry the key bit the 0.1.5 gate
        // expects.
        out.filter_matched_key =
            out.has_filter_device && !(out.filter_matched && !out.filter_device.is_empty());
        out.finalized = true;
        out.has_end_reason = true;
        out.end_reason = self.stop_reason.clone();
        if self.result_state == "error" {
            out.end_reason = "error".to_string();
        }
        let catalog = match self.table.entries() {
            Ok(catalog) => catalog,
            Err(_) => {
                return Err(EncodeError::new("device_catalog", "catalog unusable"));
            }
        };
        for entry in &catalog {
            out.devices.push(DeviceEntry {
                device_id: entry.device_id.clone(),
                name: entry.name.clone(),
                has_driver: false,
                driver: String::new(),
                driver_present: true,
                identity_status: "unresolved".to_string(),
            });
        }
        out.baseline_complete = false;
        out.baseline_region_count = 0;
        // Error paths never judge liveness: the windows never closed cleanly.
        let mut verdict = LivenessVerdict {
            state: "not_exercised".to_string(),
            equation: String::new(),
            detail: String::new(),
            lc: "not_exercised".to_string(),
            cp: "not_exercised".to_string(),
            copies_missing: false,
        };
        if self.result_state != "error" {
            verdict = self.liveness_verdict();
        }
        // The catalogue is not evidence that an unselected source ran.
        let attempt_selected = self.cfg.has_attempt && !self.cfg.journal_only && !self.host_only();
        if attempt_selected {
            let mut cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} attempts persisted; admitted under {}; device detail grouped by observed name scope",
                    self.result_state,
                    format_u64(self.persisted_attempt),
                    self.cfg.profile_id,
                ),
                has_profile_id: true,
                profile_id: self.cfg.profile_id.clone(),
                ..Default::default()
            };
            cap.hooks.push("swiotlb:swiotlb_bounced".to_string());
            if !self.cfg.grade.is_empty() {
                cap.has_grade = true;
                cap.grade = self.cfg.grade.clone();
            }
            out.cap_bounce_attempts = cap;
        } else {
            Self::unavailable_cap(&mut out.cap_bounce_attempts, "Attempt source not selected.");
        }
        if self.cfg.has_lifecycle {
            let mut lc_cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} map_result/unmap events persisted; admitted under {}; v2 wire reports opaque mapping generations when observed",
                    self.result_state,
                    format_u64(self.persisted_bounce_maps()),
                    self.cfg.profile_id,
                ),
                has_profile_id: true,
                profile_id: self.cfg.profile_id.clone(),
                ..Default::default()
            };
            lc_cap.hooks.push(HOOK_MAP_RESULT.to_string());
            lc_cap.hooks.push(HOOK_MAP_OUTER_ENTER.to_string());
            lc_cap.hooks.push(HOOK_MAP_OUTER.to_string());
            lc_cap.hooks.push(HOOK_UNMAP.to_string());
            lc_cap.hooks.push(HOOK_RELEASE.to_string());
            if !self.cfg.grade.is_empty() {
                lc_cap.has_grade = true;
                lc_cap.grade = self.cfg.grade.clone();
            }
            out.cap_mapping_lifecycle = lc_cap;
        } else {
            Self::unavailable_cap(
                &mut out.cap_mapping_lifecycle,
                "No map_result source in this capture.",
            );
        }
        if self.cfg.has_copy {
            let mut cp_cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} copy events persisted; admitted under {}; {}",
                    self.result_state,
                    format_u64(self.persisted_copy),
                    self.cfg.profile_id,
                    self.copy_identity_note(),
                ),
                has_profile_id: true,
                profile_id: self.cfg.profile_id.clone(),
                ..Default::default()
            };
            cp_cap.hooks.push(HOOK_BOUNCE.to_string());
            if !self.cfg.grade.is_empty() {
                cp_cap.has_grade = true;
                cp_cap.grade = self.cfg.grade.clone();
            }
            out.cap_copy_bytes = cp_cap;
            let mut sy_cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} sync_request events persisted; admitted under {}; {}",
                    self.result_state,
                    format_u64(self.persisted_sync),
                    self.cfg.profile_id,
                    self.copy_identity_note(),
                ),
                has_profile_id: true,
                profile_id: self.cfg.profile_id.clone(),
                ..Default::default()
            };
            sy_cap.hooks.push(HOOK_SYNC_DEVICE.to_string());
            sy_cap.hooks.push(HOOK_SYNC_CPU.to_string());
            if !self.cfg.grade.is_empty() {
                sy_cap.has_grade = true;
                sy_cap.grade = self.cfg.grade.clone();
            }
            out.cap_sync_requests = sy_cap;
        } else {
            Self::unavailable_cap(&mut out.cap_copy_bytes, "No copy source in this capture.");
            Self::unavailable_cap(
                &mut out.cap_sync_requests,
                "No sync source in this capture.",
            );
        }
        // Each suffix names only what its own channel proved or lost.
        if self.cfg.has_lifecycle {
            if verdict.lc == "verified" {
                out.cap_mapping_lifecycle.reason += "; liveness verified";
            } else if verdict.lc == "hooks_silent" {
                out.cap_mapping_lifecycle.reason += "; liveness hooks silent";
            }
        }
        if self.cfg.has_copy {
            if verdict.cp == "verified" {
                out.cap_copy_bytes.reason += "; liveness verified";
                out.cap_sync_requests.reason += "; liveness verified";
            } else if verdict.cp == "hooks_silent" {
                out.cap_copy_bytes.reason += "; liveness hooks silent";
                out.cap_sync_requests.reason += "; liveness hooks silent";
            }
        }
        Self::unavailable_cap(
            &mut out.cap_conversion_results,
            "No conversion source in this capture.",
        );
        Self::unavailable_cap(
            &mut out.cap_region_state,
            "No region source in this capture.",
        );
        if self.pool_ok {
            let mut pcap = Capability {
                status: "partial".to_string(),
                ..Default::default()
            };
            let mut cadence = format!(
                "default-pool debugfs samples at capture start and close plus {} periodic samples ({}s cadence)",
                format_u64(self.pool_periodic as u64),
                format_u64(POOL_SAMPLE_INTERVAL_NS / 1000000000),
            );
            if self.pool_periodic_capped {
                cadence += &format!(
                    "; routine sampling stopped at {} (count cap)",
                    format_u64(POOL_PERIODIC_MAX as u64),
                );
                if self.pool_postcap > 0 {
                    cadence += &format!(
                        "; {} pressurized samples persisted past the cap",
                        format_u64(self.pool_postcap as u64),
                    );
                } else {
                    cadence += "; quiet ticks past the cap persist nothing";
                }
                if self.pool_postcap_capped {
                    cadence += "; post-cap budget exhausted";
                }
            }
            if !self.pool_reason.is_empty() {
                cadence += &format!("; first read failure: {}", self.pool_reason);
            }
            if self.pool_untracked {
                cadence += "; peak not measured: the kernel gives no usable one";
            }
            pcap.reason = cadence;
            pcap.hooks.push("swiotlb:debugfs".to_string());
            pcap.has_profile_id = true;
            pcap.profile_id = self.cfg.profile_id.clone();
            out.cap_pool_stats = pcap;
        } else if self.cfg.has_pool_sample {
            let mut why = self.pool_reason.clone();
            if why.is_empty() {
                why = "unreadable".to_string();
            }
            Self::unavailable_cap(
                &mut out.cap_pool_stats,
                &format!("pool counters unreadable: {why}"),
            );
        } else {
            Self::unavailable_cap(&mut out.cap_pool_stats, "No pool source in this capture.");
        }
        Self::unavailable_cap(
            &mut out.cap_task_context,
            "No task context source in this capture.",
        );
        let pairs = self.loss_pairs();
        let mut scope = format!("{} bounce_attempt", format_u64(self.persisted_attempt));
        if self.cfg.has_lifecycle {
            scope += &format!(
                " + {} map_result/unmap",
                format_u64(self.persisted_bounce_maps()),
            );
        }
        if self.cfg.has_copy {
            scope += &format!(
                " + {} copy/sync_request",
                format_u64(self.persisted_copy + self.persisted_sync),
            );
        }
        scope += " events";
        if self.cfg.has_device_filter {
            // Deliberate narrowing is recorded scope, never
            // loss: the dropped count stays out of the loss
            // total below. The literal is named only for a
            // matched PCI-scope selector (the only admittable
            // verbatim scope); an unmatched selector, or a
            // matched non-PCI one, names no literal.
            let named = self.filter_matched && is_pci_scope(&self.cfg.device_filter);
            let phrase = if named {
                format!(
                    "; device selection {} dropped {} non-matching attempts",
                    self.cfg.device_filter,
                    format_u64(self.filtered),
                )
            } else if self.filter_matched {
                format!(
                    "; device selection matched 1 device, dropped {} non-matching attempts",
                    format_u64(self.filtered),
                )
            } else {
                format!(
                    "; device selection matched no devices, dropped {} non-matching attempts",
                    format_u64(self.filtered),
                )
            };
            // The selector alone may span the whole scope
            // bound, so it is named only when the phrase
            // fits: a named selector always stays in
            // capture.filters.device, and the elided form
            // still records the dropped count.
            let candidate = scope.clone() + &phrase;
            if candidate.chars().count() <= DETAIL_SCOPE_MAX {
                scope = candidate;
            } else {
                scope += &format!(
                    "; device selection dropped {} non-matching attempts",
                    format_u64(self.filtered),
                );
            }
        }
        // The checked detail total voids a provable closure to
        // unknown on overflow (Mojo traps on these same sums, so a
        // wrapped total would be silently wrong): resolve it before
        // branching so the overflow cause lands in the unknown
        // reason below.
        let mut overflowed = false;
        let known_loss = if self.loss_known() {
            let known = self
                .detail_losses()
                .and_then(|losses| Some((detail_loss_total(&losses)?, losses)));
            overflowed = known.is_none();
            known
        } else {
            None
        };
        if overflowed {
            self.note_unknown("loss counters overflow".to_string());
        }
        if let Some((total, losses)) = known_loss {
            if total == 0 {
                out.q_detail.status = "complete_for_scope".to_string();
            } else {
                out.q_detail.status = "partial".to_string();
            }
            out.q_detail.has_loss_count = true;
            out.q_detail.loss_count = total;
            out.q_detail.reason = detail_reason_known(total, &losses);
        } else {
            out.q_detail.status = "partial".to_string();
            out.q_detail.has_loss_count = false;
            out.q_detail.reason = detail_reason_unknown(
                &self.unknown_cause,
                &pairs[0],
                &pairs[1],
                &pairs[2],
                &pairs[3],
                self.size_omitted,
                self.duration_omitted,
                self.signal_omitted,
                self.rejected,
                self.write_failed,
            );
        }
        out.q_detail.reason += &self.channel_loss_suffix();
        if !self.unknown_copy_first.is_empty() {
            out.q_detail.reason += &format!("; first unknown copy: {}", self.unknown_copy_first);
        }
        if verdict.state == "hooks_silent" {
            out.q_detail.status = "partial".to_string();
            out.q_detail.has_loss_count = false;
            out.q_detail.reason +=
                &format!("; hooks silent: {} ({})", verdict.equation, verdict.detail);
        } else if verdict.state == "unverified" {
            out.q_detail.status = "partial".to_string();
            if verdict.equation == "copy liveness needs lifecycle" {
                // Bounce hooks fire inside map/sync/unmap paths, so lone copies stay unattributable.
                out.q_detail.has_loss_count = false;
                out.q_detail.reason += "; copy liveness unverified: lifecycle not captured";
            } else {
                out.q_detail.reason += &format!(
                    "; {} liveness unverified ({})",
                    verdict.equation, verdict.detail
                );
            }
        }
        if verdict.copies_missing {
            // No counter explains them, so no loss count holds.
            out.q_detail.has_loss_count = false;
        }
        if self.cfg.attempt_loss_lower_bound {
            // The kernel skips tracepoint programs uncounted (or the
            // live check could not tell), so detail never claims complete.
            out.q_detail.status = "partial".to_string();
            out.q_detail.reason += &format!("; {}", self.loss_bound_reason());
        }
        if known_loss.is_some() && out.q_detail.has_loss_count && self.cfg.has_lifecycle {
            // A measured lifecycle total is always a lower
            // bound: triggers bound the counted concealment
            // classes (one hidden synth each), while
            // idle-context, unassigned-cleanup and contention
            // fallbacks suppress cleanups without any counter,
            // so the true loss meets or exceeds the count and
            // detail never claims complete here. The text is pinned
            // by the matrix grammar
            // (kernel_matrix.CONCEAL_LABEL); change both
            // together.
            out.q_detail.status = "partial".to_string();
            out.q_detail.reason += "; ";
            out.q_detail.reason += LIFECYCLE_LOWER_BOUND_LABEL;
        }
        if verdict.copies_missing && verdict.equation != "map->copy" {
            // Another rule is named above; say why no loss count holds.
            // Grammar: kernel_matrix._DETAIL_SUFFIX_RE.
            let with = out.q_detail.reason.clone() + COPIES_MISSING_LABEL;
            if with.chars().count() <= DETAIL_REASON_MAX_CHARS {
                out.q_detail.reason = with;
            }
        }
        if out.q_detail.reason.chars().count() > DETAIL_REASON_MAX_CHARS {
            // Absurd loss magnitudes can overflow the schema
            // cap; void to a short unknown instead of emitting
            // invalid bytes. The fallback carries the real
            // counters with a fixed cause and no suffixes, so
            // it always fits.
            self.note_unknown("Detail loss exceeds 512-char reason cap".to_string());
            out.q_detail.status = "partial".to_string();
            out.q_detail.has_loss_count = false;
            out.q_detail.loss_count = 0;
            out.q_detail.reason = detail_reason_unknown(
                "reason too long",
                &pairs[0],
                &pairs[1],
                &pairs[2],
                &pairs[3],
                self.size_omitted,
                self.duration_omitted,
                self.signal_omitted,
                self.rejected,
                self.write_failed,
            );
        }
        out.q_detail.scope = scope;
        if self.snapshots_present && !self.attempt_interval_known() {
            // Both attached-interval stamps must be present and ordered.
            out.q_aggregate.status = "partial".to_string();
            out.q_aggregate.has_loss_count = false;
            out.q_aggregate.reason = aggregate_reason(true, "");
            if self.attempt_attach_done_ns == 0 || self.attempt_detach_begin_ns == 0 {
                out.q_aggregate.reason += "; attempt attached interval unknown (stamp missing)";
            } else {
                out.q_aggregate.reason +=
                    "; attempt attached interval unknown (stamps not increasing)";
            }
        } else if self.snapshots_present && !self.attempt_known {
            // Skipped attempt runs never advance the counters.
            out.q_aggregate.status = "partial".to_string();
            out.q_aggregate.has_loss_count = false;
            out.q_aggregate.reason = aggregate_reason(true, "");
            out.q_aggregate.reason +=
                "; attempt program skips unknown (recursion misses unreadable)";
        } else if self.snapshots_present && self.attempt_post_snapshot {
            // A moved or unchecked attempt count voids exact loss.
            out.q_aggregate.status = "partial".to_string();
            out.q_aggregate.has_loss_count = false;
            out.q_aggregate.reason = aggregate_reason(true, "");
            out.q_aggregate.reason += &format!(
                "; attempt program skips unknown ({})",
                self.attempt_void_cause
            );
        } else if self.snapshots_present && self.attempt_missed > 0 {
            out.q_aggregate.status = "partial".to_string();
            out.q_aggregate.has_loss_count = true;
            out.q_aggregate.loss_count = self.attempt_missed;
            out.q_aggregate.reason = aggregate_reason(true, "");
            out.q_aggregate.reason += &format!(
                "; attempt program runs skipped {} (recursion)",
                format_u64(self.attempt_missed)
            );
        } else if self.snapshots_present {
            out.q_aggregate.status = "complete_for_scope".to_string();
            out.q_aggregate.has_loss_count = true;
            out.q_aggregate.loss_count = 0;
            out.q_aggregate.reason = aggregate_reason(true, "");
        } else {
            out.q_aggregate.status = "unavailable".to_string();
            out.q_aggregate.has_loss_count = false;
            out.q_aggregate.reason = aggregate_reason(false, &self.snapshot_gate_cause());
        }
        if self.cfg.attempt_loss_lower_bound && out.q_aggregate.has_loss_count {
            // Same bound for the aggregate.
            out.q_aggregate.status = "partial".to_string();
            out.q_aggregate.reason += &format!("; {}", self.loss_bound_reason());
        }
        // Lifecycle/copy counter cuts are verified at
        // close and feed q_detail loss, but only the
        // attempt channel archives counter snapshots.
        out.q_aggregate.scope = self.aggregate_scope();
        if self.extra_channels() {
            self.fill_correlation(&mut out);
        } else {
            out.q_correlation.status = "not_applicable".to_string();
            out.q_correlation.has_loss_count = false;
            out.q_correlation.scope = "attempt counting".to_string();
            out.q_correlation.reason =
                "Attempt counting needs no cross-event correlation.".to_string();
            out.q_corr_mapping = Channel {
                status: "not_applicable".to_string(),
                scope: CORR_SCOPE_MAPPING.to_string(),
                reason: "Attempt counting needs no cross-event correlation.".to_string(),
                ..Default::default()
            };
            out.q_corr_copy = Channel {
                status: "not_applicable".to_string(),
                scope: CORR_SCOPE_COPY.to_string(),
                reason: "Attempt counting needs no cross-event correlation.".to_string(),
                ..Default::default()
            };
            out.q_corr_sync = Channel {
                status: "not_applicable".to_string(),
                scope: CORR_SCOPE_SYNC.to_string(),
                reason: "Attempt counting needs no cross-event correlation.".to_string(),
                ..Default::default()
            };
        }
        out.q_baseline.status = "not_applicable".to_string();
        out.q_baseline.has_loss_count = false;
        out.q_baseline.scope = "attempt metrics".to_string();
        out.q_baseline.reason = "Attempt metrics need no baseline.".to_string();
        let stop = self.stop_evidence.clone();
        out.stop.checkpoint_failures = self.checkpoint_failures;
        out.stop.outcome = stop.outcome.clone();
        out.stop.reason = stop.reason.clone();
        out.stop.budget_ms = stop.stop_budget_ms as u64;
        out.stop.elapsed_ms = stop.elapsed_ms as u64;
        out.stop.admission_closed = stop.admission_closed;
        out.stop.quiescence_observed = stop.quiescence_observed;
        out.stop.writers_settled = stop.writers_settled as u64;
        out.stop.in_flight_at_close = stop.in_flight_at_close as u64;
        out.stop.late_submits_drained = stop.late_submits_drained as u64;
        out.stop.drained_records = stop.drained_records as u64;
        out.stop.drain_completed = stop.has_drained;
        out.stop.submit_after_drain = stop.submit_after_drain;
        out.stop.has_drain_completed = true;
        out.stop.has_submit_after_drain = true;
        out.stop.busy_at_drain = stop.busy_at_drain;
        out.stop.counters_valid = stop.counters_valid;
        out.stop.open_mappings = stop.open_mappings as u64;
        if self.stop_complete() {
            out.q_terminal.status = "complete_for_scope".to_string();
            out.q_terminal.has_loss_count = true;
            out.q_terminal.loss_count = 0;
            out.q_terminal.scope = "capture finalization".to_string();
            out.q_terminal.reason = "stop complete: quiescence equivalence proved".to_string();
        } else {
            out.q_terminal.status = "partial".to_string();
            out.q_terminal.has_loss_count = false;
            out.q_terminal.scope = "capture finalization".to_string();
            out.q_terminal.reason = format!("stop {}: {}", stop.outcome, stop.reason);
        }
        let record_verdict = verdict_for_session(&out, self.persisted_detail_total());
        out.has_verdict = true;
        out.verdict_name = record_verdict.name;
        out.verdict_loss_bps = record_verdict.loss_ratio_bps;
        out.verdict_delivered = self.persisted_detail_total();
        for item in &self.cfg.evidence {
            let mut source = truncate_text(&item.source, 128);
            if source.is_empty() {
                source = "undecodable".to_string();
            }
            out.evidence.push(EvidenceItem {
                item_type: "provenance".to_string(),
                source,
                interpretation: truncate_text(&item.interpretation, 512),
            });
        }
        // Attach/detach stamps need an attached channel:
        // hookless runs start and stop a window but
        // attach nothing, so they publish no attach
        // provenance. (The window block still carries
        // the true start/end bounds under honest names.)
        if self.cfg.has_attempt {
            Self::provenance(&mut out, "attach_ns", &format_u64(self.attach_ns));
            Self::provenance(&mut out, "detach_ns", &format_u64(self.detach_ns));
        }
        if self.unknown_cause.is_empty() {
            Self::provenance(&mut out, "drain_closure", "proven");
        } else {
            Self::provenance(
                &mut out,
                "drain_closure",
                &format!("unknown: {}", self.unknown_cause),
            );
        }
        // Ordinals exist only at a taken end cut:
        // runs without one (hookless, or a failed cut)
        // carry no measurement_scope instead of
        // claiming an observation that never happened.
        if self.has_end_cut {
            Self::provenance(
                &mut out,
                "measurement_scope",
                "ordinals below observed at the end cut",
            );
        }
        if self.output_fs.is_empty() {
            Self::provenance(&mut out, "output.fs", "unavailable: filesystem unmeasured");
        } else {
            let fstype = self.output_fs.clone();
            Self::provenance(&mut out, "output.fs", &fstype);
        }
        if !self.signal_error.is_empty() {
            let sig_err = self.signal_error.clone();
            Self::provenance(&mut out, "signal.error", &sig_err);
        }
        if !self.secondary_causes.is_empty() {
            let mut joined = self.secondary_causes[0].clone();
            for cause in self.secondary_causes.iter().skip(1) {
                joined += "; ";
                joined += cause;
            }
            Self::provenance(&mut out, "shutdown.secondary_causes", &joined);
        }
        // Miss counters persist only when they settled:
        // first reads that moved (or never settled) would
        // persist a stale exact number; absence means
        // unknown, never zero.
        if self.rec_has_detail && !self.misses_unstable_cp {
            Self::provenance(
                &mut out,
                "copy.mv_bounce_misses",
                &format_u64(self.rec_bounce),
            );
            Self::provenance(
                &mut out,
                "copy.mv_bounce_exit_misses",
                &format_u64(self.rec_exit),
            );
            Self::provenance(
                &mut out,
                "copy.mv_sync_device_misses",
                &format_u64(self.rec_sync_device),
            );
            Self::provenance(
                &mut out,
                "copy.mv_sync_cpu_misses",
                &format_u64(self.rec_sync_cpu),
            );
        }
        // Lifecycle detail persists independently of the copy
        // channel (lifecycle-only runs carry it too); the block
        // keeps its historical position after the copy misses.
        if self.rec_has_lc_detail && !self.misses_unstable_lc {
            Self::provenance(
                &mut out,
                "lifecycle.mv_map_result_misses",
                &format_u64(self.rec_lc_map),
            );
            Self::provenance(
                &mut out,
                "lifecycle.mv_map_enter_misses",
                &format_u64(self.rec_lc_outer_enter),
            );
            Self::provenance(
                &mut out,
                "lifecycle.mv_map_outer_misses",
                &format_u64(self.rec_lc_outer),
            );
            Self::provenance(
                &mut out,
                "lifecycle.mv_unmap_misses",
                &format_u64(self.rec_lc_unmap),
            );
            Self::provenance(
                &mut out,
                "lifecycle.mv_release_misses",
                &format_u64(self.rec_lc_release),
            );
        }
        if self.rec_has_detail && !self.misses_unstable_cp {
            Self::provenance(&mut out, "copy.deferred", &format_u64(self.rec_deferred));
            Self::provenance(&mut out, "copy.recovered", &format_u64(self.rec_recovered));
        }
        // Tolerated masking bounds (auditability for the
        // cause-side tolerance in the liveness equations).
        // Each emits only when measured; absence means
        // unknown, never zero.
        let (attempt_transport, transport_known) = self.liveness_attempt_transport();
        if transport_known
            && self.attempt_known
            && let Some(bound) = attempt_transport.checked_add(self.attempt_missed)
        {
            Self::provenance(&mut out, "liveness.attempt_masking", &format_u64(bound));
        }
        let (lc_base, lc_base_known) = Self::liveness_channel_base(
            &self.start_vals_lc,
            &self.end_vals_lc,
            self.has_end_cut_lc,
            self.live.seen_lc,
        );
        if lc_base_known {
            Self::provenance(&mut out, "liveness.lc_base_masking", &format_u64(lc_base));
        }
        let (cp_base, cp_base_known) = Self::liveness_channel_base(
            &self.start_vals_cp,
            &self.end_vals_cp,
            self.has_end_cut_cp,
            self.live.seen_cp,
        );
        if cp_base_known {
            Self::provenance(&mut out, "liveness.cp_base_masking", &format_u64(cp_base));
        }
        if self.cfg.has_copy && !self.copy_attribution.is_empty() {
            Self::provenance(&mut out, "copy_attribution", &self.copy_attribution);
        }
        if self.unknown_copy_slot_read != 0 {
            Self::provenance(
                &mut out,
                "copy.unknown_slot_read",
                &format_u64(self.unknown_copy_slot_read),
            );
        }
        if self.unknown_copy_mask_read != 0 {
            Self::provenance(
                &mut out,
                "copy.unknown_mask_read",
                &format_u64(self.unknown_copy_mask_read),
            );
        }
        if self.unknown_copy_bounds != 0 {
            Self::provenance(
                &mut out,
                "copy.unknown_bounds",
                &format_u64(self.unknown_copy_bounds),
            );
        }
        if self.unknown_copy_layout != 0 {
            Self::provenance(
                &mut out,
                "copy.unknown_layout",
                &format_u64(self.unknown_copy_layout),
            );
        }
        if self.unknown_copy_shift != 0 {
            Self::provenance(
                &mut out,
                "copy.unknown_shift",
                &format_u64(self.unknown_copy_shift),
            );
        }
        if self.cfg.has_journal {
            out.has_journal = true;
            out.finalized = self.journal_done;
            let cut = self
                .end_ns
                .max(self.attach_ns.max(self.max_persisted_ts).saturating_add(1));
            out.window_end_ns = cut;
            out.journal = match self.journal_data.snapshot(
                cut,
                self.journal_done,
                &self.journal_counts,
                self.journal_readable,
            ) {
                Ok(journal) => journal,
                Err(_) => return Err(EncodeError::new("journal", "snapshot invalid")),
            };
            out.cap_conversion_results.status = "partial".to_string();
            out.cap_conversion_results.reason =
                "Native wrapper requests/results; callback completeness unproved.".to_string();
            out.cap_conversion_results.profile_id = self.cfg.journal_profile.clone();
            out.cap_conversion_results.has_profile_id = true;
            out.cap_conversion_results.hooks = vec![
                "set_memory_decrypted".to_string(),
                "set_memory_encrypted".to_string(),
            ];
            out.q_terminal.status = "partial".to_string();
            out.q_terminal.reason =
                "Journal closure unproved; quiet transport is not synchronization.".to_string();
            out.q_terminal.has_loss_count = false;
            out.stop.outcome = "partial".to_string();
            out.stop.reason = out.q_terminal.reason.clone();
            out.stop.admission_closed = out.journal.admission_end_ns.has;
            out.stop.quiescence_observed = false;
            out.has_verdict = false;
            if self.cfg.journal_only {
                out.q_detail.status = "partial".to_string();
                out.q_detail.reason =
                    "Journal observed results; missed callbacks not observable.".to_string();
                out.q_detail.scope = "conversion journal".to_string();
                out.q_detail.has_loss_count = false;
                out.q_aggregate.status = "partial".to_string();
                out.q_aggregate.scope = "journal counters".to_string();
                out.q_aggregate.reason =
                    "Non-atomic snapshots; counter and detail alternatives are separate."
                        .to_string();
                out.q_aggregate.has_loss_count = false;
                out.q_correlation.status = "unavailable".to_string();
                out.q_correlation.scope = "journal operation membership".to_string();
                out.q_correlation.reason =
                    "Matching tokens do not prove callback completeness.".to_string();
                out.q_correlation.has_loss_count = false;
                out.q_baseline.status = "unavailable".to_string();
                out.q_baseline.scope = "journal baseline".to_string();
                out.q_baseline.reason =
                    "Boot/pre-attach, MMIO, kexec/accept and unobserved paths excluded."
                        .to_string();
                out.q_baseline.has_loss_count = false;
            }
        }
        if !attempt_selected && !self.cfg.journal_only {
            out.q_detail.scope = "exposure only".to_string();
        }
        // The census sweep runs at close over the final pool
        // sample and persisted counters. Checkpoints assemble
        // with no window end yet; they skip the sweep and
        // emit the pre-exposure version instead. Channels
        // that did not run yield unknown classes, never
        // zeros; the sweep output always validates.
        if !self.cfg.census_cell.is_empty() && self.end_ns >= self.attach_ns {
            let pool = &self.pool_final;
            let attempt_ran = self.cfg.has_attempt;
            let lifecycle_ran = self.cfg.has_lifecycle;
            // Bounced bytes need observed outcomes: without
            // the lifecycle channel the sum is unobserved
            // (never requested bytes: failed attempts bounce
            // nothing). Overflow latches to unobserved with
            // the overflow flag so the sweep quarantines.
            let bounced_bytes = if lifecycle_ran && !self.bounced_overflowed {
                Some(self.persisted_bounced_bytes)
            } else {
                None
            };
            // Loss and closure reach the sweep from the
            // resolved session detail, never recomputed:
            // later downgrades (unverified liveness, silent
            // hooks, lifecycle lower bounds) clear the
            // count or the complete grade, and the sweep
            // must follow both instead of republishing a
            // zero the session itself withdrew.
            let loss_measured = if out.q_detail.has_loss_count {
                Some(out.q_detail.loss_count)
            } else {
                None
            };
            let session_detail_complete = out.q_detail.status == "complete_for_scope";
            let terminal_loss = if out.q_terminal.has_loss_count {
                Some(out.q_terminal.loss_count)
            } else {
                None
            };
            let input = SweepInput {
                pool_used_bytes: pool.has_used_bytes.then_some(pool.used_bytes),
                pool_capacity_bytes: pool.has_capacity_bytes.then_some(pool.capacity_bytes),
                pool_hiwater_bytes: pool.has_hiwater_bytes.then_some(pool.hiwater_bytes),
                pool_residual: pool.reason.clone(),
                attempts: attempt_ran.then_some(self.persisted_attempt),
                bounced_bytes,
                bounced_overflowed: lifecycle_ran && self.bounced_overflowed,
                maps: lifecycle_ran.then_some(self.persisted_map),
                unmaps: lifecycle_ran.then_some(self.persisted_unmap),
                copies: self.cfg.has_copy.then_some(self.persisted_copy),
                loss_measured,
                session_detail_complete,
                terminal_status: out.q_terminal.status.clone(),
                terminal_loss,
                profile_id: self.cfg.profile_id.clone(),
                platform_cell: self.cfg.census_cell.clone(),
                window_start_ns: self.attach_ns,
                window_end_ns: self.end_ns,
            };
            let swept = sweep_census(&input);
            out.has_exposure = true;
            out.exposure.sources.push(swept.coverage);
            out.exposure.samples.extend(swept.samples);
        }
        // The direct-map baseline emits whenever stored: its
        // window closed at attach, so checkpoints preserve it
        // exactly with no re-grade. The close side emits once
        // its window closed too; at checkpoint time it is
        // honestly absent. Gap specifics ride provenance
        // evidence beside the coarse row reasons.
        if let Some(stored) = self.direct_map.as_ref() {
            if let Some(baseline) = stored.baseline.as_ref() {
                let coverage = direct_map::build_traversal_coverage(
                    &baseline.outcome,
                    &baseline.profile_id,
                    &baseline.platform_cell,
                    &baseline.evidence_id,
                );
                let sample =
                    direct_map::build_traversal_sample(&baseline.outcome, &baseline.evidence_id);
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                out.exposure.samples.push(sample);
                for line in &direct_map::fold_gap_evidence(&baseline.gap_evidence) {
                    Self::provenance(&mut out, "direct-map-census", line);
                }
            }
            if self.end_ns >= self.attach_ns
                && let Some(close) = stored.close.as_ref()
            {
                let coverage = direct_map::build_traversal_coverage(
                    &close.outcome,
                    &close.profile_id,
                    &close.platform_cell,
                    &close.evidence_id,
                );
                let sample = direct_map::build_traversal_sample(&close.outcome, &close.evidence_id);
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                out.exposure.samples.push(sample);
                for line in &direct_map::fold_gap_evidence(&close.gap_evidence) {
                    Self::provenance(&mut out, "direct-map-census", line);
                }
            }
        }
        // The mapping scan runs at close and stores facts
        // plus its read span; a checkpoint has no stored scan
        // yet and says so in an unavailable row. A
        // stored scan whose facts never persisted (the
        // closing group failed) downgrades to an
        // unavailable row, never a silent skip: unwritten
        // facts stay visible as quarantined.
        if !self.cfg.mapping_cell.is_empty()
            && self.end_ns >= self.attach_ns
            && let Some(stored) = self.mapping.as_ref()
        {
            let terminal_loss = if out.q_terminal.has_loss_count {
                Some(out.q_terminal.loss_count)
            } else {
                None
            };
            let ctx = CoverageCtx {
                profile_id: self.cfg.profile_id.clone(),
                cell: self.cfg.mapping_cell.clone(),
                start_ns: stored.start_ns,
                end_ns: stored.end_ns,
                terminal_status: out.q_terminal.status.clone(),
                terminal_loss,
            };
            let (coverage, sample) = match (stored.emitted, stored.scan.as_ref()) {
                (true, Some(shot)) => build_coverage(shot, &ctx),
                _ => build_unavailable_coverage(&stored.residual, &ctx),
            };
            let mut coverage = coverage;
            if stored.emitted {
                // Fact envelopes are stamped at the last measured instant,
                // whereas source windows exclude their upper endpoint. Include
                // that instant only; the sample retains its literal read times.
                coverage.window_end_ns =
                    Self::close_fact_coverage_end(stored.end_ns, out.window_end_ns);
            }
            out.has_exposure = true;
            out.exposure.sources.push(coverage);
            out.exposure.samples.push(sample);
        } else if let Some(ctx) = self.unended_ctx(&self.cfg.mapping_cell) {
            Self::push_unended(&mut out, build_unavailable_coverage(UNENDED_REASON, &ctx).0);
        }
        // The context resample runs open, periodic, and
        // close samples and stores facts plus its read
        // span; a checkpoint has no stored resample yet
        // and says so like the mapping scan. A
        // stored resample whose facts never persisted
        // (the closing group failed) downgrades to an
        // unavailable row, never a silent skip: unwritten
        // facts stay visible as quarantined.
        if !self.cfg.context_cell.is_empty()
            && self.end_ns >= self.attach_ns
            && let Some(stored) = self.context.as_ref()
        {
            let terminal_loss = if out.q_terminal.has_loss_count {
                Some(out.q_terminal.loss_count)
            } else {
                None
            };
            let ctx = CoverageCtx {
                profile_id: self.cfg.profile_id.clone(),
                cell: self.cfg.context_cell.clone(),
                start_ns: stored.start_ns,
                end_ns: stored.end_ns,
                terminal_status: out.q_terminal.status.clone(),
                terminal_loss,
            };
            let (coverage, sample) = match (stored.emitted, stored.scan.as_ref()) {
                (true, Some(shot)) => context_scan::build_coverage(shot, &ctx),
                _ => context_scan::build_unavailable_coverage(&stored.residual, &ctx),
            };
            let mut coverage = coverage;
            if stored.emitted && !self.context_facts().is_empty() {
                // Fact envelopes are stamped at the last measured instant,
                // whereas source windows exclude their upper endpoint. Include
                // that instant only; the sample retains its literal read times.
                coverage.window_end_ns =
                    Self::close_fact_coverage_end(stored.end_ns, out.window_end_ns);
            }
            out.has_exposure = true;
            out.exposure.sources.push(coverage);
            out.exposure.samples.push(sample);
            if stored.emitted
                && stored.scan.is_some()
                && let Some(reading) = &self.context_block
            {
                out.exposure.samples.push(reading.sample());
            }
        } else if let Some(ctx) = self.unended_ctx(&self.cfg.context_cell) {
            let row = context_scan::build_unavailable_coverage(UNENDED_REASON, &ctx).0;
            Self::push_unended(&mut out, row);
        }
        // Lifetimes resolve at close and persist facts in
        // the closing group; checkpoints assemble the prefix
        // resolution with no fact lines yet. An emit failure
        // quarantines the row with no objects, so no
        // dangling evidence cites unpersisted lines.
        if !self.cfg.lifetimes_cell.is_empty()
            && self.end_ns >= self.attach_ns
            && (self.cfg.has_lifetimes || self.lifetimes_done)
        {
            if self.lifetimes_emit_failed {
                let coverage = build_unavailable_lifetimes_coverage(
                    &self.cfg.lifetimes_profile,
                    &self.cfg.lifetimes_cell,
                    self.attach_ns,
                    self.end_ns,
                );
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
            } else {
                // Census reconciliation (interval fallback):
                // census samples assemble before this block, so
                // their windows read here. Without census the
                // close-time resolution stands unchanged; with
                // census the resolution re-runs deterministically
                // (same observations, journal, window, and loss:
                // only containment references differ). The page
                // ledger's comparison with the sweeps persists as
                // one bounded evidence item.
                let census_windows: Vec<CensusWindow> = out
                    .exposure
                    .samples
                    .iter()
                    .filter(|sample| {
                        sample.source_id == SWEEP_SOURCE_ID
                            || sample.source_id == direct_map::TRAVERSAL_SOURCE_ID
                    })
                    .map(|sample| CensusWindow {
                        start_ns: sample.start_time,
                        end_ns: sample.end_time,
                        evidence_id: sample.sample_id.clone(),
                    })
                    .collect();
                let census_present = !census_windows.is_empty();
                // Re-resolution reuses the lifetime observation
                // window, never the session window.
                let cached = self.lifetimes_resolved.as_ref().filter(|_| !census_present);
                let dropped = if let Some(resolved) = cached {
                    if !self.assembling_checkpoint {
                        out.exposure.objects.extend_from_slice(&resolved.objects);
                    }
                    resolved.dropped_out_of_window
                } else if self.assembling_checkpoint {
                    super::lifetime_resolver::dropped_out_of_window(
                        &self.lifetimes_data.observations,
                        self.lifetimes_window_start(),
                        self.lifetimes_window_end(u64::MAX),
                    )
                } else {
                    let input = ResolverInput {
                        observations: self.lifetimes_data.observations.clone(),
                        journal: self.lifetimes_data.journal.clone(),
                        window_start_ns: self.lifetimes_window_start(),
                        window_end_ns: self.lifetimes_window_end(u64::MAX),
                        transport_loss: self.lifetimes_data.transport_loss,
                        census_windows,
                    };
                    let resolved = resolve_lifetimes(&input);
                    out.exposure.objects.extend(resolved.objects);
                    resolved.dropped_out_of_window
                };
                // An open recording has nothing to compare yet.
                let verdict = if self.assembling_checkpoint {
                    "unknown".to_string()
                } else {
                    let sharing = self.sharing();
                    let word = sharing.crosscheck.clone();
                    out.exposure.sharing = Some(sharing);
                    word
                };
                // The row spans lifetime observation, not the
                // session: stamped control transitions while
                // they exist, session frame only before.
                let coverage = build_lifetimes_coverage(
                    &self.cfg.lifetimes_profile,
                    &self.cfg.lifetimes_cell,
                    self.lifetimes_window_start(),
                    self.lifetimes_window_end(self.end_ns),
                    &self.lifetimes_data,
                    &self.lifetimes_close,
                );
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                if census_present {
                    out.evidence.push(EvidenceItem {
                        item_type: "lifetimes-census-crosscheck".to_string(),
                        source: "object-lineage".to_string(),
                        interpretation: truncate_text(&verdict, 512),
                    });
                }
                let loss = self.lifetimes_data.invalid_records + self.lifetimes_data.unretained;
                if loss > 0 {
                    Self::provenance(&mut out, "object-lineage", &format!("invalid={loss}"));
                }
                // The resolver's window-drop count persists as one
                // bounded provenance item, never silently: drops
                // are edge effects, not loss, so they ride their
                // own item beside the invalid count.
                if dropped > 0 {
                    Self::provenance(
                        &mut out,
                        "object-lineage",
                        &format!("dropped_out_of_window={dropped}"),
                    );
                }
                // The generation-overlap fallback names its
                // cause beside the loss it folds into: the
                // sticky bit is presence-only, so the item is
                // one fixed token, never a count.
                if self.lifetimes_data.overlap_fallback {
                    Self::provenance(&mut out, "object-lineage", "generation_overlap_fallback");
                }
            }
        }
        // Host rows assemble exactly four, one per catalog
        // host source in catalog order: admitted sources
        // through the admitted builder; inapplicable
        // sources as not_applicable; undecided Hyper-V
        // pairs as unavailable with lease-pending. Facts
        // persist in the closing group, so checkpoints
        // carry rows but zero objects; an emit failure
        // quarantines the admitted rows with no objects.
        if !self.cfg.host_cell.is_empty() && self.end_ns >= self.attach_ns {
            // Readiness is always set on the host path (the
            // run stores it before startup); without it no
            // host row assembles.
            if let Some(readiness) = self.host_readiness.clone() {
                let capture = HostCapture {
                    transport_loss: self.host_data.transport_loss,
                    detail_loss: Some(self.host_data.detail_drops),
                    identity_clean: self.host_data.identity_failures == 0,
                    counters_read: self.host_data.final_counters_read,
                };
                for source in [
                    "ghcb-exceptions",
                    "tdx-conversions",
                    "tdx-ve-metadata",
                    "vmbus-channels",
                ] {
                    let admitted = readiness.sources.iter().any(|id| id == source);
                    let coverage = if admitted && !self.host_emit_failed {
                        build_host_coverage(
                            source,
                            &readiness,
                            self.host_window_start(),
                            self.host_window_end(self.end_ns),
                            &capture,
                            &self.host_close,
                        )
                    } else if admitted {
                        build_unavailable_host_coverage(
                            source,
                            &readiness.profile_id,
                            &readiness.cell,
                            "unavailable",
                            "quarantined",
                            self.host_window_start(),
                            self.host_window_end(self.end_ns),
                        )
                    } else {
                        let (status, reason) = host_fallback_status(source, &readiness.cell);
                        build_unavailable_host_coverage(
                            source,
                            &readiness.profile_id,
                            &readiness.cell,
                            status,
                            reason,
                            self.host_window_start(),
                            self.host_window_end(self.end_ns),
                        )
                    };
                    out.has_exposure = true;
                    out.exposure.sources.push(coverage);
                }
                if !self.assembling_checkpoint && !self.host_emit_failed {
                    out.exposure.objects.extend(build_host_objects(
                        &self.host_data.facts,
                        self.host_data.transport_loss,
                    ));
                }
                if let Some(emitted) = self.host_emitted {
                    // The probe's own count: kept facts plus detail drops.
                    Self::provenance(&mut out, "host-interfaces", &format!("emitted={emitted}"));
                }
                if self.host_data.detail_drops > 0 {
                    Self::provenance(
                        &mut out,
                        "host-interfaces",
                        &format!("detail_drops={}", self.host_data.detail_drops),
                    );
                }
                if self.host_data.stride > 1 {
                    // Kept detail is one in `stride`, spread over the window.
                    Self::provenance(
                        &mut out,
                        "host-interfaces",
                        &format!("detail_sample_stride={}", self.host_data.stride),
                    );
                }
                if self.host_data.identity_failures > 0 {
                    Self::provenance(
                        &mut out,
                        "host-interfaces",
                        &format!("identity_failures={}", self.host_data.identity_failures),
                    );
                }
            }
        }
        // Dma resolves at close and persists facts plus
        // outer events in the closing groups; checkpoints
        // assemble the prefix resolution with no lines yet.
        // An emit failure quarantines the row with no
        // objects, so no dangling evidence cites unpersisted
        // lines. The two ledgers reconcile independently:
        // no queue/op join runs here.
        if !self.cfg.dma_cell.is_empty()
            && self.end_ns >= self.attach_ns
            && (self.cfg.has_dma || self.dma_done)
        {
            if self.cfg.dma_profile == super::dma::DMA_PAGE_PROFILE {
                Self::provenance(
                    &mut out,
                    "dma-virtio-paths.observation_scope",
                    "page map/unmap and coherent alloc/free only; scatter-gather and virtio queue coverage not selected",
                );
            }
            if !self.dma_data.unrecorded.is_empty() {
                Self::provenance(
                    &mut out,
                    "dma-virtio-paths.not_recorded",
                    &self.dma_data.unrecorded.join(", "),
                );
            }
            if self.dma_counts.len() == DMA_NATIVE_COUNTERS {
                // Exact even when detail overflowed the ring or the bound.
                use super::dma as d;
                let count = |index: usize| self.dma_counts[index];
                Self::provenance(
                    &mut out,
                    "dma-virtio-paths.totals",
                    &format!(
                        "results={} direct_phys_results={} emitted={} ring_drops={} not_retained={}",
                        count(d::DM_CNT_EXITS),
                        count(d::DM_CNT_PHYS_EXITS),
                        count(d::DM_CNT_EMITTED),
                        count(d::DM_CNT_RING_DROPS),
                        self.dma_data.not_retained,
                    ),
                );
            }
            if self.dma_emit_failed {
                let coverage = build_unavailable_dma_coverage(
                    &self.cfg.dma_profile,
                    &self.cfg.dma_cell,
                    self.attach_ns,
                    self.end_ns,
                );
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
            } else {
                let (queue_input, op_input) = self.dma_resolve_inputs();
                let queues = match self.dma_queues_resolved.clone() {
                    Some(resolved) => resolved,
                    None => resolve_dma_queues(&queue_input),
                };
                let ops = match self.dma_ops_resolved.clone() {
                    Some(resolved) => resolved,
                    None => resolve_dma_operations(&op_input),
                };
                // The row spans dma observation, not the
                // session: stamped control transitions while
                // they exist, session frame only before.
                let coverage = build_dma_coverage(
                    &self.cfg.dma_profile,
                    &self.cfg.dma_cell,
                    self.dma_window_start(),
                    self.dma_window_end(self.end_ns),
                    &self.dma_data,
                    &self.dma_close,
                );
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                // Checkpoint objects build only from committed
                // evidence: dma facts persist in the closing
                // groups, so a checkpoint snapshot carries the
                // coverage row but zero objects.
                if !self.assembling_checkpoint {
                    out.exposure.objects.extend(queues.objects.clone());
                }
                if self.dma_data.invalid_records > 0 {
                    Self::provenance(
                        &mut out,
                        "dma-virtio-paths",
                        &format!("invalid={}", self.dma_data.invalid_records),
                    );
                }
                // Both ledgers' window-drop counts persist as
                // one bounded provenance item each, never
                // silently: drops are edge effects, not loss,
                // so they ride their own items beside the
                // invalid count.
                let dropped = queues.dropped_out_of_window + ops.dropped_out_of_window;
                if dropped > 0 {
                    Self::provenance(
                        &mut out,
                        "dma-virtio-paths",
                        &format!("dropped_out_of_window={dropped}"),
                    );
                }
                // A truncated join names its cause beside
                // the loss it folds into: the candidate
                // relation is unproven, so every unlinked
                // completion resolved unknown.
                if ops.join_truncated {
                    Self::provenance(&mut out, "dma-virtio-paths", "join_truncated");
                }
                // Probe-quarantined exits (mismatched exits
                // refused at the bound) persist as one bounded
                // item from the final counter snapshot: they
                // are refused observations, never silent.
                if self.dma_counts.len() == DMA_NATIVE_COUNTERS {
                    let quarantined = self.dma_counts[super::dma::DM_CNT_QUARANTINED];
                    if quarantined > 0 {
                        Self::provenance(
                            &mut out,
                            "dma-virtio-paths",
                            &format!("quarantined_on_bound={quarantined}"),
                        );
                    }
                }
            }
        }
        // Buffers resolve at close and persist facts in the
        // closing group; checkpoints assemble the prefix
        // resolution with no fact lines yet. An emit failure
        // quarantines the row with no objects, so no
        // dangling evidence cites unpersisted lines.
        if !self.cfg.buffers_cell.is_empty()
            && self.end_ns >= self.attach_ns
            && (self.cfg.has_buffers || self.buffers_done)
        {
            if self.buffers_emit_failed {
                let coverage = build_unavailable_buffers_coverage(
                    &self.cfg.buffers_profile,
                    &self.cfg.buffers_cell,
                    self.attach_ns,
                    self.end_ns,
                );
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
            } else {
                let resolved = self
                    .buffers_resolved
                    .clone()
                    .unwrap_or_else(|| self.resolve_scoped_buffers());
                // The row spans buffers observation, not the
                // session: stamped control transitions while
                // they exist, session frame only before.
                let mut coverage = build_buffers_coverage(
                    &self.cfg.buffers_profile,
                    &self.cfg.buffers_cell,
                    self.buffers_window_start(),
                    self.buffers_window_end(self.end_ns),
                    &self.buffers_data,
                    &self.buffers_close,
                );
                if !self.buffers_scope().scans() {
                    coverage.quality[BASELINE] = ChannelQuality {
                        status: "unavailable".to_string(),
                        loss: None,
                    };
                    Self::provenance(
                        &mut out,
                        "heap-dmabuf-objects.observation_scope",
                        "events-only; baseline enumeration not requested",
                    );
                }
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                // Checkpoint objects build only from committed
                // evidence: buffers facts persist in the closing
                // groups, so a checkpoint snapshot carries the
                // coverage row but zero objects.
                if !self.assembling_checkpoint {
                    out.exposure.objects.extend(resolved.objects.clone());
                    if let Some(join) = resolved.allocation_join_counts.evidence() {
                        Self::provenance(
                            &mut out,
                            super::buffer_ledger::ALLOCATION_JOIN_EVIDENCE,
                            &join,
                        );
                    }
                }
                if self.buffers_data.invalid_records > 0 {
                    Self::provenance(
                        &mut out,
                        "heap-dmabuf-objects",
                        &format!("invalid={}", self.buffers_data.invalid_records),
                    );
                }
                if resolved.dropped_out_of_window > 0 {
                    Self::provenance(
                        &mut out,
                        "heap-dmabuf-objects",
                        &format!("dropped_out_of_window={}", resolved.dropped_out_of_window),
                    );
                }
                if resolved.identity_failures > 0 {
                    Self::provenance(
                        &mut out,
                        "heap-dmabuf-objects",
                        &format!("identity_failure={}", resolved.identity_failures),
                    );
                }
                // The generation-overlap fallback names its
                // cause beside the loss it folds into: the
                // sticky bit is presence-only, so the item is
                // one fixed token, never a count.
                if self.buffers_data.overlap_fallback {
                    Self::provenance(
                        &mut out,
                        "heap-dmabuf-objects",
                        "generation_overlap_fallback",
                    );
                }
                if self.buffers_counts.len() == BUFFERS_NATIVE_COUNTERS {
                    let quarantined = self.buffers_counts[super::buffers::BF_CNT_QUARANTINED];
                    if quarantined > 0 {
                        Self::provenance(
                            &mut out,
                            "heap-dmabuf-objects",
                            &format!("quarantined_on_bound={quarantined}"),
                        );
                    }
                }
            }
        }
        // A hook-type split adds no stream records. This typed sample
        // is commitment-bound; generic environment evidence is not.
        if !self.assembling_checkpoint
            && self.dma_done
            && !self.dma_emit_failed
            && self.cfg.dma_profile != super::dma::DMA_PAGE_PROFILE
            && out.exposure.samples.len() < MAX_BASELINE_SAMPLES
            && let Some(queues) = &self.dma_queues_resolved
            && let Some(source) = out
                .exposure
                .sources
                .iter()
                .find(|row| row.source_id == super::dma::DMA_SOURCE_ID)
        {
            let producer_unlinked = if self.dma_close.ok() && !self.dma_data.transport_loss {
                self.dma_counts
                    .get(super::dma::DM_CNT_UNLINKED_USE)
                    .copied()
            } else {
                None
            };
            if let Some(sample) =
                super::dma_ledger::VirtioHookMix::from_queues(queues, producer_unlinked)
                    // A zero requires the confirmed close timestamp, never
                    // the session-end fallback used by an unsettled window.
                    .filter(|mix| mix.retained() != Some(0) || self.dma_close_ns != 0)
                    .and_then(|mix| mix.sample(source, self.dma_data.queues.len() as u64))
            {
                out.exposure.samples.push(sample);
            }
        }
        if out.has_exposure && !self.assembling_checkpoint {
            out.exposure.guest_facts = self.guest_facts.clone();
        }
        // Session-wide evidence cap, enforced after every append
        // (traversal diagnostics included): the reader refuses
        // oversize arrays, so assembled sessions never exceed it. The
        // last item says how many were dropped.
        if out.evidence.len() > MAX_EVIDENCE_ITEMS {
            let dropped = out.evidence.len() - (MAX_EVIDENCE_ITEMS - 1);
            out.evidence.truncate(MAX_EVIDENCE_ITEMS - 1);
            Self::provenance(
                &mut out,
                "evidence.dropped",
                &format!("{dropped} items dropped; limit {MAX_EVIDENCE_ITEMS}"),
            );
        }
        Ok(out)
    }

    /// The window of a selected source without a stored scan.
    ///
    /// Both close paths store a scan, so this is a checkpoint. That is not
    /// checked: a missing scan must leave a row, never a gap.
    /// Journal-only runs never scan and claim nothing.
    fn unended_ctx(&self, cell: &str) -> Option<CoverageCtx> {
        (!cell.is_empty() && !self.cfg.journal_only && self.end_ns >= self.attach_ns).then(|| {
            CoverageCtx {
                profile_id: self.cfg.profile_id.clone(),
                cell: cell.to_string(),
                start_ns: self.attach_ns,
                end_ns: self.end_ns,
                terminal_status: "unavailable".to_string(),
                terminal_loss: None,
            }
        })
    }

    /// Add the row of a scan that had not ended: no sample, no quality.
    fn push_unended(out: &mut Session, mut row: CoverageSource) {
        for channel in &mut row.quality {
            channel.status = "unavailable".to_string();
            channel.loss = None;
        }
        Self::provenance(out, &row.source_id, UNENDED_SCAN);
        out.has_exposure = true;
        out.exposure.sources.push(row);
    }

    fn unavailable_cap(cap: &mut Capability, reason: &str) {
        cap.status = "unavailable".to_string();
        cap.reason = reason.to_string();
        cap.has_profile_id = false;
    }

    fn provenance(out: &mut Session, key: &str, value: &str) {
        let mut source = key.to_string();
        if source.is_empty() {
            source = "undecodable".to_string();
        }
        out.evidence.push(EvidenceItem {
            item_type: "provenance".to_string(),
            source,
            interpretation: truncate_text(value, 512),
        });
    }

    /// Proven closure with every component exact.
    fn loss_known(&self) -> bool {
        if !self.unknown_cause.is_empty() {
            return false;
        }
        if !self.has_end_cut || !self.has_final_stats {
            return false;
        }
        if !self.has_recursion {
            return false;
        }
        if !self.submit_valid_all() {
            return false;
        }
        true
    }

    /// Every persisted closing stamp lies in [start, end).
    fn contained(&self) -> bool {
        if self.snapshots_present {
            if self.start_pair_ts < self.start_ns {
                return false;
            }
            if self.start_pair_ts >= self.end_ns {
                return false;
            }
            if self.end_pair_ts < self.start_ns {
                return false;
            }
            if self.end_pair_ts >= self.end_ns {
                return false;
            }
        }
        if !self.unknown_cause.is_empty() {
            if self.t_close < self.start_ns {
                return false;
            }
            if self.t_close >= self.end_ns {
                return false;
            }
        }
        true
    }
}

/// Scripted collector sources for the close-out matrix.
///
/// Test-only: deterministic poll/stats/snapshot/clock/signal
/// scripts plus a real-writer adapter with scripted faults
/// and in-memory null writers. Tests own the sources across
/// run() for post-run assertions. Shared by the collector,
/// stop, pool, and kernel test suites in this module family.
#[cfg(test)]
pub(crate) mod script {
    use super::{ClockSource, GeomOut, KernelSource, MissOut, PollOut, SignalSource, SnapOut};
    use super::{StatsOut, WriterSource};
    use crate::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut};
    use crate::capture::writer::EventWriter;
    use crate::platform::outcome::OpOut;
    use crate::platform::signal::SignalOut;

    /// One poll script entry with run-length repeats.
    #[derive(Debug, Clone)]
    pub(crate) struct ScriptPollItem {
        /// Scripted outcome.
        pub(crate) out: PollOut,
        /// Repeat count.
        pub(crate) repeat: i64,
    }

    /// Scripted kernel: geometries, outcomes, scripts, counters.
    pub(crate) struct ScriptKernel {
        /// open_session outcome.
        pub(crate) open_out: OpOut,
        /// load outcome.
        pub(crate) load_out: OpOut,
        /// mv_counts geometry.
        pub(crate) counts_geom: GeomOut,
        /// Channel-0 ring geometry.
        pub(crate) ring_geom: GeomOut,
        /// Channel-1 ring geometry.
        pub(crate) ring_geom1: GeomOut,
        /// Channel-2 ring geometry.
        pub(crate) ring_geom2: GeomOut,
        /// mv_offsets geometry.
        pub(crate) offsets_geom: GeomOut,
        /// mv_copy_fb geometry.
        pub(crate) fb_geom: GeomOut,
        /// mv_claims geometry.
        pub(crate) claims_geom: GeomOut,
        /// install_offsets outcome.
        pub(crate) install_out: OpOut,
        /// Last installed table.
        pub(crate) installed: Vec<u8>,
        /// install_offsets call count.
        pub(crate) install_calls: i64,
        /// attach outcome.
        pub(crate) attach_out: OpOut,
        /// attach call count.
        pub(crate) attach_calls: i64,
        /// Run inside attach.
        pub(crate) on_attach: Option<Box<dyn FnMut()>>,
        /// Run while the gate opens, to spend scripted time in the window.
        pub(crate) on_gate: Option<Box<dyn FnMut()>>,
        /// gate outcome.
        pub(crate) gate_out: OpOut,
        /// arm outcome.
        pub(crate) arm_out: OpOut,
        /// disarm outcome.
        pub(crate) disarm_out: OpOut,
        /// Call log (attach/gate/arm/disarm/detach).
        pub(crate) calls: Vec<String>,
        /// detach outcome.
        pub(crate) detach_out: OpOut,
        /// close outcome.
        pub(crate) close_out: OpOut,
        /// First misses read.
        pub(crate) misses_out: MissOut,
        /// A source that delivers with time: reads of the shared clock, and at
        /// which one the ring was last read. Four reads bring one record.
        pub(crate) arrivals: Option<(std::rc::Rc<std::cell::Cell<u64>>, u64)>,
        /// Later misses reads when armed.
        pub(crate) misses_out2: MissOut,
        /// True to serve misses_out2 past the first read.
        pub(crate) use_misses2: bool,
        /// misses read count.
        pub(crate) misses_reads: i64,
        /// Present channel count.
        pub(crate) channels: i64,
        polls: Vec<ScriptPollItem>,
        poll_idx: usize,
        poll_left: i64,
        stats_q: Vec<StatsOut>,
        stats_idx: usize,
        stats_q1: Vec<StatsOut>,
        stats_idx1: usize,
        stats_q2: Vec<StatsOut>,
        stats_idx2: usize,
        snaps: Vec<SnapOut>,
        snap_idx: usize,
        snaps1: Vec<SnapOut>,
        snap_idx1: usize,
        snaps2: Vec<SnapOut>,
        snap_idx2: usize,
        /// Observed poll timeouts in order.
        pub(crate) poll_timeouts: Vec<i64>,
        /// Observed poll capacities in order.
        pub(crate) poll_caps: Vec<u32>,
        /// poll call count.
        pub(crate) polls_done: i64,
        /// stats call count.
        pub(crate) stats_done: i64,
        /// snap call count.
        pub(crate) snaps_done: i64,
        /// close call count.
        pub(crate) closes_done: i64,
        /// True to patch wire seqs on batches.
        pub(crate) seq_patch: bool,
        /// Next patched wire seq.
        pub(crate) seq_next: u64,
    }

    fn ok_geom(map_type: u32, key_size: u32, value_size: u32, max_entries: u32) -> GeomOut {
        GeomOut {
            ok: true,
            map_type,
            key_size,
            value_size,
            max_entries,
            message: String::new(),
        }
    }

    impl ScriptKernel {
        /// An all-ok scripted kernel.
        pub(crate) fn new() -> Self {
            let ok = OpOut {
                ok: true,
                message: String::new(),
            };
            Self {
                open_out: ok.clone(),
                load_out: ok.clone(),
                counts_geom: ok_geom(2, 4, 8, 6),
                ring_geom: ok_geom(27, 0, 0, 8388608),
                ring_geom1: ok_geom(27, 0, 0, 8388608),
                ring_geom2: ok_geom(27, 0, 0, 8388608),
                offsets_geom: ok_geom(2, 4, 24, 1),
                fb_geom: ok_geom(2, 4, 8, 4),
                claims_geom: ok_geom(2, 4, 16, 4096),
                install_out: ok.clone(),
                installed: Vec::new(),
                install_calls: 0,
                attach_out: ok.clone(),
                attach_calls: 0,
                on_attach: None,
                on_gate: None,
                gate_out: ok.clone(),
                arm_out: ok.clone(),
                disarm_out: ok.clone(),
                calls: Vec::new(),
                detach_out: ok.clone(),
                close_out: ok,
                arrivals: None,
                misses_out: MissOut {
                    ok: true,
                    ..Default::default()
                },
                misses_out2: MissOut {
                    ok: true,
                    ..Default::default()
                },
                use_misses2: false,
                misses_reads: 0,
                channels: 1,
                polls: Vec::new(),
                poll_idx: 0,
                poll_left: 0,
                stats_q: Vec::new(),
                stats_idx: 0,
                stats_q1: Vec::new(),
                stats_idx1: 0,
                stats_q2: Vec::new(),
                stats_idx2: 0,
                snaps: Vec::new(),
                snap_idx: 0,
                snaps1: Vec::new(),
                snap_idx1: 0,
                snaps2: Vec::new(),
                snap_idx2: 0,
                poll_timeouts: Vec::new(),
                poll_caps: Vec::new(),
                polls_done: 0,
                stats_done: 0,
                snaps_done: 0,
                closes_done: 0,
                seq_patch: false,
                seq_next: 0,
            }
        }

        /// Append one poll script entry.
        pub(crate) fn add_poll(&mut self, item: PollOut, repeat: i64) {
            self.polls.push(ScriptPollItem { out: item, repeat });
        }

        /// Append one pooled stats entry.
        pub(crate) fn add_stats(&mut self, item: StatsOut) {
            self.stats_q.push(item);
        }

        /// Append one per-channel stats entry.
        pub(crate) fn add_stats_at(&mut self, channel: i64, item: StatsOut) {
            if channel == 1 {
                self.stats_q1.push(item);
            } else if channel == 2 {
                self.stats_q2.push(item);
            } else {
                self.stats_q.push(item);
            }
        }

        /// Append one pooled snapshot entry.
        pub(crate) fn add_snap(&mut self, item: SnapOut) {
            self.snaps.push(item);
        }

        /// Append one per-channel snapshot entry.
        pub(crate) fn add_snap_at(&mut self, channel: i64, item: SnapOut) {
            if channel == 1 {
                self.snaps1.push(item);
            } else if channel == 2 {
                self.snaps2.push(item);
            } else {
                self.snaps.push(item);
            }
        }
    }

    impl Default for ScriptKernel {
        fn default() -> Self {
            Self::new()
        }
    }

    fn bad_channel_geom() -> GeomOut {
        GeomOut {
            ok: false,
            map_type: 0,
            key_size: 0,
            value_size: 0,
            max_entries: 0,
            message: "bad channel".to_string(),
        }
    }

    fn bad_channel_stats() -> StatsOut {
        StatsOut {
            ok: false,
            received: 0,
            delivered: 0,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: "bad channel".to_string(),
        }
    }

    fn bad_channel_snap() -> SnapOut {
        SnapOut {
            ok: false,
            vals: Vec::new(),
            message: "bad channel".to_string(),
        }
    }

    impl KernelSource for ScriptKernel {
        fn open_session(&mut self) -> OpOut {
            self.open_out.clone()
        }

        fn load(&mut self) -> OpOut {
            self.load_out.clone()
        }

        fn map_info(&mut self, name: &str) -> GeomOut {
            if name == "mv_counts" {
                return self.counts_geom.clone();
            }
            if name == "mv_offsets" {
                return self.offsets_geom.clone();
            }
            self.ring_geom.clone()
        }

        fn map_info_at(&mut self, channel: i64, name: &str) -> GeomOut {
            if channel < 0 || channel >= self.channels {
                return bad_channel_geom();
            }
            if name == "mv_counts" {
                return self.counts_geom.clone();
            }
            if name == "mv_copy_fb" {
                return self.fb_geom.clone();
            }
            if name == "mv_claims" {
                return self.claims_geom.clone();
            }
            if channel == 1 {
                return self.ring_geom1.clone();
            }
            if channel == 2 {
                return self.ring_geom2.clone();
            }
            self.ring_geom.clone()
        }

        fn channel_count(&self) -> i64 {
            self.channels
        }

        fn install_offsets(&mut self, table: &[u8]) -> OpOut {
            self.install_calls += 1;
            self.installed = table.to_vec();
            self.install_out.clone()
        }

        fn attach(&mut self) -> OpOut {
            self.attach_calls += 1;
            self.calls.push("attach".to_string());
            if let Some(hook) = &mut self.on_attach {
                hook();
            }
            self.attach_out.clone()
        }

        fn open_gate(&mut self) -> OpOut {
            self.calls.push("gate".to_string());
            if let Some(hook) = &mut self.on_gate {
                hook();
            }
            self.gate_out.clone()
        }

        fn set_copy_armed(&mut self, armed: bool) -> OpOut {
            if armed {
                self.calls.push("arm".to_string());
                return self.arm_out.clone();
            }
            self.calls.push("disarm".to_string());
            self.disarm_out.clone()
        }

        fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
            if let Some((reads, seen)) = &mut self.arrivals {
                *seen = reads.get();
            }
            self.poll_timeouts.push(timeout_ms);
            self.poll_caps.push(capacity);
            self.polls_done += 1;
            loop {
                if self.poll_idx >= self.polls.len() {
                    return PollOut {
                        kind: "error".to_string(),
                        frame: Vec::new(),
                        required: 0,
                        message: "script exhausted: poll".to_string(),
                    };
                }
                let item = self.polls[self.poll_idx].clone();
                if self.poll_left <= 0 {
                    self.poll_left = item.repeat;
                }
                if self.poll_left <= 0 {
                    self.poll_idx += 1;
                    continue;
                }
                self.poll_left -= 1;
                let mut out = item.out;
                if self.seq_patch && out.kind == "batch" && out.frame.len() >= 16 {
                    // Raw payload: the wire seq sits at offset 8.
                    let mut v = self.seq_next;
                    for i in 0..8 {
                        out.frame[8 + i] = (v & 0xFF) as u8;
                        v >>= 8;
                    }
                    self.seq_next += 1;
                }
                if self.poll_left <= 0 {
                    self.poll_idx += 1;
                }
                return out;
            }
        }

        fn stats(&mut self) -> StatsOut {
            self.stats_done += 1;
            if self.stats_idx >= self.stats_q.len() {
                return StatsOut {
                    ok: false,
                    received: 0,
                    delivered: 0,
                    staged: 0,
                    malformed: 0,
                    dropped: 0,
                    message: "script exhausted: stats".to_string(),
                };
            }
            let out = self.stats_q[self.stats_idx].clone();
            self.stats_idx += 1;
            out
        }

        fn stats_at(&mut self, channel: i64) -> StatsOut {
            if channel < 0 || channel >= self.channels {
                return bad_channel_stats();
            }
            if channel == 0 {
                return self.stats();
            }
            self.stats_done += 1;
            if channel == 1 {
                if self.stats_idx1 >= self.stats_q1.len() {
                    let mut out = bad_channel_stats();
                    out.message = "script exhausted: stats1".to_string();
                    return out;
                }
                let out = self.stats_q1[self.stats_idx1].clone();
                self.stats_idx1 += 1;
                return out;
            }
            if channel == 2 {
                if self.stats_idx2 >= self.stats_q2.len() {
                    let mut out = bad_channel_stats();
                    out.message = "script exhausted: stats2".to_string();
                    return out;
                }
                let out = self.stats_q2[self.stats_idx2].clone();
                self.stats_idx2 += 1;
                return out;
            }
            self.stats()
        }

        fn read_full(&mut self) -> SnapOut {
            self.snaps_done += 1;
            if self.snap_idx >= self.snaps.len() {
                return SnapOut {
                    ok: false,
                    vals: Vec::new(),
                    message: "script exhausted: snap".to_string(),
                };
            }
            let out = self.snaps[self.snap_idx].clone();
            self.snap_idx += 1;
            out
        }

        fn read_full_at(&mut self, channel: i64) -> SnapOut {
            if channel < 0 || channel >= self.channels {
                return bad_channel_snap();
            }
            if channel == 0 {
                return self.read_full();
            }
            self.snaps_done += 1;
            if channel == 1 {
                if self.snap_idx1 >= self.snaps1.len() {
                    return SnapOut {
                        ok: false,
                        vals: Vec::new(),
                        message: "script exhausted: snap1".to_string(),
                    };
                }
                let out = self.snaps1[self.snap_idx1].clone();
                self.snap_idx1 += 1;
                return out;
            }
            if channel == 2 {
                if self.snap_idx2 >= self.snaps2.len() {
                    return SnapOut {
                        ok: false,
                        vals: Vec::new(),
                        message: "script exhausted: snap2".to_string(),
                    };
                }
                let out = self.snaps2[self.snap_idx2].clone();
                self.snap_idx2 += 1;
                return out;
            }
            self.read_full()
        }

        fn detach(&mut self) -> OpOut {
            self.calls.push("detach".to_string());
            if let Some((reads, seen)) = self.arrivals.take() {
                let waiting = (reads.get() - seen) / 4;
                self.polls.insert(
                    self.poll_idx,
                    ScriptPollItem {
                        out: stop_batch(),
                        repeat: waiting as i64,
                    },
                );
                self.poll_left = 0;
            }
            self.detach_out.clone()
        }

        fn recursion_misses(&mut self) -> MissOut {
            self.misses_reads += 1;
            if self.use_misses2 && self.misses_reads > 1 {
                return self.misses_out2.clone();
            }
            self.misses_out.clone()
        }

        fn close(&mut self) -> OpOut {
            self.closes_done += 1;
            self.close_out.clone()
        }
    }

    /// Scripted clock: explicit values, then a stepped tail.
    pub(crate) struct ScriptClock {
        vals: Vec<u64>,
        idx: usize,
        /// Tail step; 0 freezes the tail.
        pub(crate) step: u64,
        offset: u64,
        /// Observed sleeps in order.
        pub(crate) sleeps: Vec<i64>,
        /// now() call count.
        pub(crate) reads: i64,
        pub(crate) shared_reads: std::rc::Rc<std::cell::Cell<u64>>,
    }

    impl ScriptClock {
        /// A clock with a 1ms stepped tail.
        pub(crate) fn new() -> Self {
            Self {
                vals: Vec::new(),
                idx: 0,
                step: 1000000,
                offset: 0,
                sleeps: Vec::new(),
                reads: 0,
                shared_reads: Default::default(),
            }
        }

        /// Append one explicit value.
        pub(crate) fn add(&mut self, v: u64) {
            self.vals.push(v);
        }
    }

    impl Default for ScriptClock {
        fn default() -> Self {
            Self::new()
        }
    }

    impl ClockSource for ScriptClock {
        fn now(&mut self) -> u64 {
            self.reads += 1;
            self.shared_reads.set(self.shared_reads.get() + 1);
            let top = u64::MAX;
            let mut base = 0u64;
            if self.idx < self.vals.len() {
                base = self.vals[self.idx];
            } else if !self.vals.is_empty() {
                let last = self.vals[self.vals.len() - 1];
                let k = (self.idx - self.vals.len() + 1) as u64;
                base = top;
                if self.step == 0 || k <= top / self.step {
                    let add = self.step.wrapping_mul(k);
                    if add <= top - last {
                        base = last + add;
                    }
                }
            }
            self.idx += 1;
            if base > top - self.offset {
                return top;
            }
            base + self.offset
        }

        fn sleep_ms(&mut self, ms: i64) {
            self.sleeps.push(ms);
            let add = (ms as u64).wrapping_mul(1000000);
            if add > u64::MAX - self.offset {
                self.offset = u64::MAX;
            } else {
                self.offset += add;
            }
        }
    }

    /// Scripted signals: setup outcome plus check states.
    pub(crate) struct ScriptSignal {
        /// setup outcome.
        pub(crate) setup_out: OpOut,
        states: Vec<SignalOut>,
        /// Consumed state count.
        pub(crate) idx: usize,
        /// check call count.
        pub(crate) checks: i64,
        /// setup call count.
        pub(crate) setups: i64,
    }

    impl ScriptSignal {
        /// A quiet scripted source.
        pub(crate) fn new() -> Self {
            Self {
                setup_out: OpOut {
                    ok: true,
                    message: String::new(),
                },
                states: Vec::new(),
                idx: 0,
                checks: 0,
                setups: 0,
            }
        }

        /// Append one state.
        pub(crate) fn add(&mut self, state: &str) {
            self.states.push(SignalOut {
                state: state.to_string(),
                message: String::new(),
            });
        }

        /// Append one error state.
        pub(crate) fn add_error(&mut self, message: &str) {
            self.states.push(SignalOut {
                state: "error".to_string(),
                message: message.to_string(),
            });
        }
    }

    impl Default for ScriptSignal {
        fn default() -> Self {
            Self::new()
        }
    }

    impl SignalSource for ScriptSignal {
        fn setup(&mut self) -> OpOut {
            self.setups += 1;
            self.setup_out.clone()
        }

        fn check(&mut self) -> SignalOut {
            self.checks += 1;
            if self.idx >= self.states.len() {
                return SignalOut {
                    state: "none".to_string(),
                    message: String::new(),
                };
            }
            let out = self.states[self.idx].clone();
            self.idx += 1;
            out
        }
    }

    /// Fail the Nth append (1-based) with kind.
    #[derive(Debug, Clone)]
    pub(crate) struct AppendFault {
        /// 1-based append index.
        pub(crate) at: i64,
        /// Failure kind.
        pub(crate) kind: String,
    }

    /// Real EventWriter with scripted fault injection.
    pub(crate) struct ScriptWriter {
        slot: Option<EventWriter>,
        /// Append faults in append order.
        pub(crate) append_faults: Vec<AppendFault>,
        /// True to fail the next group abort.
        pub(crate) abort_fault: bool,
        /// Forced finalize status; empty for the real one.
        pub(crate) finalize_status: String,
        /// checkpoint call count.
        pub(crate) checkpoint_calls: i64,
        /// 1-based checkpoint call to fail; 0 never fails.
        pub(crate) checkpoint_fail_at: i64,
        /// First checkpoint bytes.
        pub(crate) first_checkpoint: Vec<u8>,
        /// Last checkpoint bytes.
        pub(crate) last_checkpoint: Vec<u8>,
        /// append call count.
        pub(crate) appends: i64,
        /// create call count.
        pub(crate) creates: i64,
        /// discard call count.
        pub(crate) discards: i64,
    }

    impl ScriptWriter {
        /// A fresh scripted writer.
        pub(crate) fn new() -> Self {
            Self {
                slot: None,
                append_faults: Vec::new(),
                abort_fault: false,
                finalize_status: String::new(),
                checkpoint_calls: 0,
                checkpoint_fail_at: 0,
                first_checkpoint: Vec::new(),
                last_checkpoint: Vec::new(),
                appends: 0,
                creates: 0,
                discards: 0,
            }
        }
    }

    impl Default for ScriptWriter {
        fn default() -> Self {
            Self::new()
        }
    }

    impl WriterSource for ScriptWriter {
        fn create(&mut self, path: &str, budget: u64) -> CreateOut {
            self.creates += 1;
            match EventWriter::new(path, budget) {
                Ok(mut w) => {
                    if let Err(e) = w.prepare() {
                        self.slot = Some(w);
                        return CreateOut {
                            ok: false,
                            kind: e.kind,
                            message: e.message,
                        };
                    }
                    self.slot = Some(w);
                }
                Err(e) => {
                    return CreateOut {
                        ok: false,
                        kind: e.kind,
                        message: e.message,
                    };
                }
            }
            CreateOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }

        fn append(&mut self, line: &[u8]) -> AppendOut {
            self.appends += 1;
            for fault in &self.append_faults {
                if fault.at == self.appends {
                    return AppendOut {
                        ok: false,
                        kind: fault.kind.clone(),
                        message: "scripted fault".to_string(),
                    };
                }
            }
            match self.slot.as_mut() {
                Some(w) => match w.append(line) {
                    Ok(()) => AppendOut {
                        ok: true,
                        kind: String::new(),
                        message: String::new(),
                    },
                    Err(e) => AppendOut {
                        ok: false,
                        kind: e.kind,
                        message: e.message,
                    },
                },
                None => AppendOut {
                    ok: false,
                    kind: "misuse".to_string(),
                    message: "append before create".to_string(),
                },
            }
        }

        fn append_closing(&mut self, line: &[u8]) -> AppendOut {
            self.appends += 1;
            for fault in &self.append_faults {
                if fault.at == self.appends {
                    return AppendOut {
                        ok: false,
                        kind: fault.kind.clone(),
                        message: "scripted fault".to_string(),
                    };
                }
            }
            match self.slot.as_mut() {
                Some(w) => match w.append_closing(line) {
                    Ok(()) => AppendOut {
                        ok: true,
                        kind: String::new(),
                        message: String::new(),
                    },
                    Err(e) => AppendOut {
                        ok: false,
                        kind: e.kind,
                        message: e.message,
                    },
                },
                None => AppendOut {
                    ok: false,
                    kind: "misuse".to_string(),
                    message: "append before create".to_string(),
                },
            }
        }

        fn group_begin(&mut self) -> GroupOut {
            match self.slot.as_mut() {
                Some(w) => match w.group_begin() {
                    Ok(mark) => GroupOut {
                        ok: true,
                        mark,
                        kind: String::new(),
                    },
                    Err(e) => GroupOut {
                        ok: false,
                        mark: 0,
                        kind: e.kind,
                    },
                },
                None => GroupOut {
                    ok: false,
                    mark: 0,
                    kind: "misuse".to_string(),
                },
            }
        }

        fn group_end(&mut self) -> AppendOut {
            match self.slot.as_mut() {
                Some(w) => match w.group_end() {
                    Ok(()) => AppendOut {
                        ok: true,
                        kind: String::new(),
                        message: String::new(),
                    },
                    Err(e) => AppendOut {
                        ok: false,
                        kind: e.kind,
                        message: e.message,
                    },
                },
                None => AppendOut {
                    ok: false,
                    kind: "misuse".to_string(),
                    message: "end before create".to_string(),
                },
            }
        }

        fn group_abort(&mut self, mark: u64) -> AppendOut {
            if self.abort_fault {
                return AppendOut {
                    ok: false,
                    kind: "fatal".to_string(),
                    message: "scripted".to_string(),
                };
            }
            match self.slot.as_mut() {
                Some(w) => match w.group_abort(mark) {
                    Ok(()) => AppendOut {
                        ok: true,
                        kind: String::new(),
                        message: String::new(),
                    },
                    Err(e) => AppendOut {
                        ok: false,
                        kind: e.kind,
                        message: e.message,
                    },
                },
                None => AppendOut {
                    ok: false,
                    kind: "misuse".to_string(),
                    message: "abort before create".to_string(),
                },
            }
        }

        fn checkpoint(&mut self, session: &[u8]) -> AppendOut {
            self.checkpoint_calls += 1;
            if self.checkpoint_calls == 1 {
                self.first_checkpoint = session.to_vec();
            }
            if self.checkpoint_calls == self.checkpoint_fail_at {
                return AppendOut {
                    ok: false,
                    kind: "io".to_string(),
                    message: "scripted checkpoint failure".to_string(),
                };
            }
            self.last_checkpoint = session.to_vec();
            match self.slot.as_mut() {
                Some(w) => match w.checkpoint(session) {
                    Ok(()) => AppendOut {
                        ok: true,
                        kind: String::new(),
                        message: String::new(),
                    },
                    Err(e) => AppendOut {
                        ok: false,
                        kind: e.kind,
                        message: e.message,
                    },
                },
                None => AppendOut {
                    ok: false,
                    kind: "misuse".to_string(),
                    message: "checkpoint before create".to_string(),
                },
            }
        }

        fn finalize(&mut self, session: &[u8]) -> FinalOut {
            match self.slot.as_mut() {
                Some(w) => match w.finalize(session) {
                    Ok(outcome) => {
                        if !self.finalize_status.is_empty() {
                            return FinalOut {
                                status: self.finalize_status.clone(),
                                note: outcome.message,
                            };
                        }
                        FinalOut {
                            status: outcome.status,
                            note: outcome.message,
                        }
                    }
                    Err(e) => FinalOut {
                        status: "misuse".to_string(),
                        note: e.message,
                    },
                },
                None => FinalOut {
                    status: "misuse".to_string(),
                    note: "finalize before create".to_string(),
                },
            }
        }

        fn abandon(&mut self) -> String {
            match self.slot.as_mut() {
                Some(w) => w.abandon(),
                None => String::new(),
            }
        }

        fn discard(&mut self) {
            self.discards += 1;
            if let Some(w) = self.slot.as_mut() {
                w.discard();
            }
        }

        fn committed_len(&self) -> u64 {
            match self.slot.as_ref() {
                Some(w) => w.committed_len(),
                None => 0,
            }
        }

        fn finalized_identity(&self) -> Vec<u64> {
            match self.slot.as_ref() {
                Some(w) => w.finalized_identity(),
                None => Vec::new(),
            }
        }
    }

    /// Cheap shape gate: schema head + newline tail.
    fn drop_line_ok(line: &[u8]) -> bool {
        let head = b"{\"schema_version\":\"0.1.2\"";
        if line.len() < head.len() + 1 {
            return false;
        }
        if &line[..head.len()] != head {
            return false;
        }
        line[line.len() - 1] == 0x0A
    }

    /// Null writer: counts + shape-checks lines, spills session.
    ///
    /// Event bytes are dropped (the op-count crossing would
    /// otherwise need 1.4 GiB of events); every line still
    /// passes a schema-head/newline-tail gate, and finalize
    /// writes a real session.json into the created dir. No
    /// fsync: the spill is read back on the same machine.
    pub(crate) struct DropWriter {
        dir_path: String,
        /// True once created.
        pub(crate) created: bool,
        /// append call count.
        pub(crate) appends: i64,
        bytes: u64,
        mark_appends: i64,
        mark_bytes: u64,
        /// True once finalized.
        pub(crate) finalized: bool,
    }

    impl DropWriter {
        /// A fresh null writer.
        pub(crate) fn new() -> Self {
            Self {
                dir_path: String::new(),
                created: false,
                appends: 0,
                bytes: 0,
                mark_appends: 0,
                mark_bytes: 0,
                finalized: false,
            }
        }
    }

    impl Default for DropWriter {
        fn default() -> Self {
            Self::new()
        }
    }

    impl WriterSource for DropWriter {
        fn create(&mut self, path: &str, _budget: u64) -> CreateOut {
            use std::os::unix::fs::PermissionsExt;
            match std::fs::create_dir(path) {
                Ok(()) => {
                    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return CreateOut {
                        ok: false,
                        kind: "exists".to_string(),
                        message: "output exists".to_string(),
                    };
                }
                Err(_) => {
                    return CreateOut {
                        ok: false,
                        kind: "io".to_string(),
                        message: "mkdir failed".to_string(),
                    };
                }
            }
            self.dir_path = path.to_string();
            self.created = true;
            CreateOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }

        fn append(&mut self, line: &[u8]) -> AppendOut {
            if !drop_line_ok(line) {
                return AppendOut {
                    ok: false,
                    kind: "fatal".to_string(),
                    message: "misshapen line".to_string(),
                };
            }
            self.appends += 1;
            self.bytes += line.len() as u64;
            AppendOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }

        fn append_closing(&mut self, line: &[u8]) -> AppendOut {
            self.append(line)
        }

        fn group_begin(&mut self) -> GroupOut {
            self.mark_appends = self.appends;
            self.mark_bytes = self.bytes;
            GroupOut {
                ok: true,
                mark: self.bytes,
                kind: String::new(),
            }
        }

        fn group_end(&mut self) -> AppendOut {
            // Counting fake: groups never nest here.
            AppendOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }

        fn group_abort(&mut self, mark: u64) -> AppendOut {
            if mark != self.mark_bytes {
                return AppendOut {
                    ok: false,
                    kind: "misuse".to_string(),
                    message: "bad mark".to_string(),
                };
            }
            self.appends = self.mark_appends;
            self.bytes = self.mark_bytes;
            AppendOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }

        fn checkpoint(&mut self, _session: &[u8]) -> AppendOut {
            AppendOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }

        fn finalize(&mut self, session: &[u8]) -> FinalOut {
            use std::os::unix::fs::OpenOptionsExt;
            let path = format!("{}/session.json", self.dir_path);
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(0o600);
            let mut file = match opts.open(&path) {
                Ok(file) => file,
                Err(_) => {
                    return FinalOut {
                        status: "unfinalized".to_string(),
                        note: "session create failed".to_string(),
                    };
                }
            };
            use std::io::Write;
            if file.write_all(session).is_err() {
                return FinalOut {
                    status: "unfinalized".to_string(),
                    note: "session write failed".to_string(),
                };
            }
            self.finalized = true;
            FinalOut {
                status: "finalized".to_string(),
                note: String::new(),
            }
        }

        fn abandon(&mut self) -> String {
            if std::fs::remove_dir(&self.dir_path).is_err() {
                return "rmdir failed".to_string();
            }
            self.created = false;
            String::new()
        }

        fn discard(&mut self) {}

        fn committed_len(&self) -> u64 {
            self.bytes
        }

        fn finalized_identity(&self) -> Vec<u64> {
            Vec::new()
        }
    }

    /// One ok stats script entry.
    pub(crate) fn stats_ok(
        received: u64,
        delivered: u64,
        staged: u64,
        malformed: u64,
        dropped: u64,
    ) -> StatsOut {
        StatsOut {
            ok: true,
            received,
            delivered,
            staged,
            malformed,
            dropped,
            message: String::new(),
        }
    }

    /// One ok snapshot script entry.
    pub(crate) fn snap_ok(
        observed: u64,
        observed_bytes: u64,
        emitted: u64,
        emitted_bytes: u64,
        submit_fail: u64,
        flags: u64,
    ) -> SnapOut {
        SnapOut {
            ok: true,
            vals: vec![
                observed,
                observed_bytes,
                emitted,
                emitted_bytes,
                submit_fail,
                flags,
            ],
            message: String::new(),
        }
    }

    /// One failed snapshot script entry.
    pub(crate) fn snap_err() -> SnapOut {
        SnapOut {
            ok: false,
            vals: Vec::new(),
            message: "scripted read error".to_string(),
        }
    }

    /// One timeout poll.
    pub(crate) fn timeout_poll() -> PollOut {
        PollOut {
            kind: "timeout".to_string(),
            frame: Vec::new(),
            required: 0,
            message: String::new(),
        }
    }

    /// One batch poll over raw payload bytes.
    pub(crate) fn batch_poll(payload: Vec<u8>) -> PollOut {
        PollOut {
            kind: "batch".to_string(),
            frame: payload,
            required: 0,
            message: String::new(),
        }
    }

    fn le16(v: u64) -> [u8; 2] {
        [v as u8, (v >> 8) as u8]
    }

    fn le32(v: u64) -> [u8; 4] {
        [v as u8, (v >> 8) as u8, (v >> 16) as u8, (v >> 24) as u8]
    }

    fn le64(v: u64) -> [u8; 8] {
        v.to_le_bytes()
    }

    /// One 98-byte attempt payload.
    pub(crate) fn attempt_payload(seq: u64, ktime: u64, size: u64, name: &str) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&le32(0x3741564D));
        out.extend_from_slice(&le16(1));
        out.extend_from_slice(&le16(0));
        out.extend_from_slice(&le64(seq));
        out.extend_from_slice(&le64(ktime));
        out.extend_from_slice(&le64(size));
        let raw = name.as_bytes();
        let nlen = raw.len().min(63);
        out.extend_from_slice(&le16(nlen as u64));
        out.extend_from_slice(&raw[..nlen]);
        out.resize(out.len() + (64 - nlen), 0);
        out
    }

    /// One 44-byte lifecycle payload.
    pub(crate) fn lc_raw(
        kind: u64,
        flags: u64,
        dir: u64,
        seq: u64,
        ktime: u64,
        size: u64,
        generation: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&le32(0x434C564D));
        out.extend_from_slice(&le16(2));
        out.extend_from_slice(&le16(kind));
        out.extend_from_slice(&le16(flags));
        out.extend_from_slice(&le16(dir));
        out.extend_from_slice(&le64(seq));
        out.extend_from_slice(&le64(ktime));
        out.extend_from_slice(&le64(size));
        out.extend_from_slice(&le64(generation));
        out
    }

    /// One 56-byte copy payload without mapping identity.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cp_raw(
        kind: u64,
        flags: u64,
        dir: u64,
        seq: u64,
        ktime: u64,
        requested: u64,
        effective: u64,
        reason: u64,
    ) -> Vec<u8> {
        cp_raw_ident(
            kind, flags, dir, seq, ktime, requested, effective, reason, 0, 0,
        )
    }

    /// One 56-byte copy payload with a mapping identity class and generation.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn cp_raw_ident(
        kind: u64,
        flags: u64,
        dir: u64,
        seq: u64,
        ktime: u64,
        requested: u64,
        effective: u64,
        reason: u64,
        ident: u64,
        generation: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&le32(0x5043564D));
        out.extend_from_slice(&le16(2));
        out.extend_from_slice(&le16(kind));
        out.extend_from_slice(&le16(flags));
        out.extend_from_slice(&le16(dir));
        out.extend_from_slice(&le64(seq));
        out.extend_from_slice(&le64(ktime));
        out.extend_from_slice(&le64(requested));
        out.extend_from_slice(&le64(effective));
        out.extend_from_slice(&le16(reason));
        out.extend_from_slice(&le16(ident));
        out.extend_from_slice(&le64(generation));
        out
    }

    /// One attempt batch on device sda.
    pub(crate) fn record_batch(seq: u64, ktime: u64, size: u64) -> PollOut {
        batch_poll(attempt_payload(seq, ktime, size, "sda"))
    }

    /// One hard poll error.
    pub(crate) fn err_poll() -> PollOut {
        PollOut {
            kind: "error".to_string(),
            frame: Vec::new(),
            required: 0,
            message: "scripted hard poll error".to_string(),
        }
    }

    /// One structurally short batch.
    pub(crate) fn short_frame_batch() -> PollOut {
        batch_poll(vec![1, 2, 3])
    }

    /// Structurally valid payload, non-UTF8 name (non-fatal).
    pub(crate) fn bad_utf8_batch(seq: u64, ktime: u64, size: u64) -> PollOut {
        let mut raw = attempt_payload(seq, ktime, size, "sda");
        raw[34] = 0xFF;
        raw[35] = 0xFE;
        batch_poll(raw)
    }

    /// Zero baseline + steady post-start flow (drain/end/final).
    pub(crate) fn steady_flow(kernel: &mut ScriptKernel, r: u64, d: u64) {
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(r, d, 0, 0, 0));
        }
    }

    /// Steady flow with malformed/dropped components.
    pub(crate) fn steady_flow_md(kernel: &mut ScriptKernel, r: u64, d: u64, m: u64, dr: u64) {
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(r, d, 0, m, dr));
        }
    }

    /// Baseline + error-path final (no drain/confirm stats).
    pub(crate) fn err_flow(kernel: &mut ScriptKernel, r: u64, d: u64) {
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        kernel.add_stats(stats_ok(r, d, 0, 0, 0));
    }

    /// Zero start pair + stable end cut.
    pub(crate) fn cuts(
        kernel: &mut ScriptKernel,
        o: u64,
        ob: u64,
        e: u64,
        eb: u64,
        s: u64,
        f: u64,
    ) {
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zsnap.clone());
        kernel.add_snap(zsnap);
        let cut = snap_ok(o, ob, e, eb, s, f);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
    }

    /// Zero stats + zero snaps.
    pub(crate) fn zeros(kernel: &mut ScriptKernel, nstats: i64, nsnaps: i64) {
        let zstats = stats_ok(0, 0, 0, 0, 0);
        for _ in 0..nstats {
            kernel.add_stats(zstats.clone());
        }
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        for _ in 0..nsnaps {
            kernel.add_snap(zsnap.clone());
        }
    }

    /// Standard clock: start/stable/attach/ready, `pre`
    /// sub-deadline nows, the latch jump, tail. The duplicated
    /// base+4 feeds the attach-completion and readiness stamps
    /// so the `pre` schedule stays aligned.
    pub(crate) fn std_clock(pre: i64) -> ScriptClock {
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 4);
        clock.add(base + 4);
        for i in 0..pre {
            clock.add(base + (4 + i) as u64);
        }
        let latch = base + 61000000001;
        clock.add(latch);
        for i in 0..7 {
            clock.add(latch + (1 + i) as u64);
        }
        clock
    }

    /// The close-out drain discards payloads without
    /// decoding, so any frame bytes drain-count.
    pub(crate) fn stop_batch() -> PollOut {
        batch_poll(vec![0u8; 64])
    }

    /// Standard probe config over one output dir.
    pub(crate) fn base_config(dir: &str, budget: u64) -> super::CollectorConfig {
        use crate::model::session::EvidenceItem;
        let mut cfg = super::CollectorConfig {
            duration_s: 60,
            max_events_bytes: budget,
            output: dir.to_string(),
            profile_id: "probe".to_string(),
            pid: 4242,
            has_boot_id: true,
            boot_id: "probe-boot".to_string(),
            ..Default::default()
        };
        cfg.evidence.push(EvidenceItem {
            item_type: "provenance".to_string(),
            source: "probe".to_string(),
            interpretation: "scripted run".to_string(),
        });
        cfg
    }

    /// One scripted run: result plus both output files as text.
    pub(crate) struct CaseOut {
        /// Process exit code.
        pub(crate) exit_code: i64,
        /// End reason enum.
        pub(crate) end_reason: String,
        /// Outcome enum.
        pub(crate) outcome: String,
        /// Human diagnostic.
        pub(crate) diagnostic: String,
        /// events.ndjson text.
        pub(crate) events: String,
        /// session.json text.
        pub(crate) session: String,
        /// signal check count.
        pub(crate) signal_checks: i64,
        /// Loop (nonzero-timeout) poll count.
        pub(crate) loop_polls: i64,
        /// Kernel call log.
        pub(crate) calls: Vec<String>,
    }

    /// Options for [`run_case`].
    pub(crate) struct RunOpts {
        /// Admission grade.
        pub(crate) grade: String,
        /// First misses read.
        pub(crate) misses: MissOut,
        /// Later misses reads when armed.
        pub(crate) misses2: MissOut,
        /// True to serve misses2 past the first read.
        pub(crate) use_misses2: bool,
        /// arm outcome.
        pub(crate) arm_out: OpOut,
        /// disarm outcome.
        pub(crate) disarm_out: OpOut,
        /// Present channel count (1/2/3).
        pub(crate) channels: i64,
        /// Trailing timeout count.
        pub(crate) timeouts: i64,
        /// True to append one confirm error poll.
        pub(crate) confirm_poll_err: bool,
        /// True to break the confirm final stats.
        pub(crate) fail_confirm_stats: bool,
        /// True for a live-checked lower bound.
        pub(crate) lower_bound: bool,
        /// Lifecycle malformed/dropped deltas.
        pub(crate) ch1mal: u64,
        /// Lifecycle dropped delta.
        pub(crate) ch1drop: u64,
        /// Copy malformed delta.
        pub(crate) ch2mal: u64,
        /// Copy dropped delta.
        pub(crate) ch2drop: u64,
        /// Strict exit mode.
        pub(crate) strict: bool,
        pub(crate) read_files: bool,
    }

    impl Default for RunOpts {
        fn default() -> Self {
            let ok = OpOut {
                ok: true,
                message: String::new(),
            };
            Self {
                grade: String::new(),
                misses: MissOut {
                    ok: true,
                    ..Default::default()
                },
                misses2: MissOut {
                    ok: true,
                    ..Default::default()
                },
                use_misses2: false,
                arm_out: ok.clone(),
                disarm_out: ok,
                channels: 3,
                timeouts: 103,
                confirm_poll_err: false,
                fail_confirm_stats: false,
                lower_bound: false,
                ch1mal: 0,
                ch1drop: 0,
                ch2mal: 0,
                ch2drop: 0,
                strict: false,
                read_files: true,
            }
        }
    }

    /// Read one output file as text.
    pub(crate) fn read_text(path: &str) -> String {
        let raw = std::fs::read(path).expect("read output file");
        String::from_utf8(raw).expect("output is UTF-8")
    }

    /// Non-overlapping substring occurrences.
    pub(crate) fn count_occurrences(hay: &str, needle: &str) -> usize {
        if needle.is_empty() {
            return 0;
        }
        let mut n = 0;
        let mut rest = hay;
        while let Some(at) = rest.find(needle) {
            n += 1;
            rest = &rest[at + needle.len()..];
        }
        n
    }

    /// Verify session integrity metadata against event bytes.
    pub(crate) fn check_integrity(events: &str, session: &str) {
        use crate::model::event::parse_event;
        use crate::model::integrity::{INTEGRITY_KIND_COUNT, integrity_kind_index};
        use crate::model::session::parse_session;
        use crate::platform::hash::sha256_hex;
        if session.is_empty() {
            return;
        }
        let s = parse_session(session.as_bytes()).expect("parse session");
        assert_eq!(s.integrity.events_bytes, events.len() as u64);
        assert_eq!(s.integrity.events_sha256, sha256_hex(events.as_bytes()));
        let lines: Vec<&str> = events.lines().collect();
        assert_eq!(s.integrity.line_count, lines.len() as u64);
        let mut counts = [0u64; INTEGRITY_KIND_COUNT];
        for (i, line) in lines.iter().enumerate() {
            let event = parse_event(line.as_bytes()).expect("parse event");
            assert_eq!(event.seq, i as u64);
            let idx = integrity_kind_index(&event.kind).expect("known kind");
            counts[idx] += 1;
        }
        for i in 0..INTEGRITY_KIND_COUNT {
            assert_eq!(s.integrity.kinds[i], counts[i]);
        }
    }

    /// Run one scripted multi-channel capture; return its outputs.
    ///
    /// Channels selects attempt-only (1), lifecycle (2),
    /// or copy (3); enabled channels use 8 MiB rings;
    /// end0/end1/end2 are the 6-word end cuts and rx1/rx2
    /// the lifecycle/copy received/delivered counts
    /// (attempt traffic is the remainder). Signals stop
    /// the run after the last batch.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_case(
        tmp: &str,
        payloads: Vec<Vec<u8>>,
        end0: Vec<u64>,
        end1: Vec<u64>,
        rx1: u64,
        end2: Vec<u64>,
        rx2: u64,
        opts: &RunOpts,
    ) -> CaseOut {
        let cfg = super::CollectorConfig {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: format!("{tmp}/cap"),
            profile_id: "test-profile-1".to_string(),
            grade: opts.grade.clone(),
            pid: 7,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            has_lifecycle: opts.channels >= 2,
            lifecycle_ring_bytes: 8388608,
            has_copy: opts.channels >= 3,
            copy_ring_bytes: 8388608,
            attempt_loss_lower_bound: opts.lower_bound,
            strict: opts.strict,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.channels = opts.channels;
        kernel.misses_out = opts.misses.clone();
        kernel.misses_out2 = opts.misses2.clone();
        kernel.use_misses2 = opts.use_misses2;
        kernel.arm_out = opts.arm_out.clone();
        kernel.disarm_out = opts.disarm_out.clone();
        let zero_snap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zero_snap.clone());
        kernel.add_snap(zero_snap.clone());
        if opts.channels >= 2 {
            kernel.add_snap_at(1, zero_snap.clone());
            kernel.add_snap_at(1, zero_snap.clone());
        }
        if opts.channels >= 3 {
            kernel.add_snap_at(2, zero_snap.clone());
            kernel.add_snap_at(2, zero_snap);
        }
        let end0snap = SnapOut {
            ok: true,
            vals: end0,
            message: String::new(),
        };
        kernel.add_snap(end0snap.clone());
        kernel.add_snap(end0snap);
        if opts.channels >= 2 {
            let end1snap = SnapOut {
                ok: true,
                vals: end1,
                message: String::new(),
            };
            kernel.add_snap_at(1, end1snap.clone());
            kernel.add_snap_at(1, end1snap);
        }
        if opts.channels >= 3 {
            let end2snap = SnapOut {
                ok: true,
                vals: end2,
                message: String::new(),
            };
            kernel.add_snap_at(2, end2snap.clone());
            kernel.add_snap_at(2, end2snap);
        }
        let n = payloads.len() as u64;
        // Shared stats queue in read order: sum baseline, ch0
        // baseline, drain pair, drain cut, final sum, ch0 final.
        // Attempt-only skips both ch0 entries (no _at reads).
        // The pooled final carries the per-channel loss sums, so
        // pooled pairs and the channel breakdown agree. Received
        // covers delivered plus malformed plus dropped on every
        // ring (the close-out bridge identity).
        let total = stats_ok(
            n + opts.ch1mal + opts.ch2mal + opts.ch1drop + opts.ch2drop,
            n,
            0,
            opts.ch1mal + opts.ch2mal,
            opts.ch1drop + opts.ch2drop,
        );
        let ch0n = stats_ok(n - rx1 - rx2, n - rx1 - rx2, 0, 0, 0);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        if opts.channels >= 2 {
            kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        }
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        if opts.fail_confirm_stats {
            kernel.add_stats(StatsOut {
                ok: false,
                received: 0,
                delivered: 0,
                staged: 0,
                malformed: 0,
                dropped: 0,
                message: "confirm stats lost".to_string(),
            });
        } else {
            kernel.add_stats(total.clone());
        }
        if opts.channels >= 2 {
            kernel.add_stats(ch0n);
            kernel.add_stats_at(1, stats_ok(0, 0, 0, 0, 0));
            kernel.add_stats_at(
                1,
                stats_ok(
                    rx1 + opts.ch1mal + opts.ch1drop,
                    rx1,
                    0,
                    opts.ch1mal,
                    opts.ch1drop,
                ),
            );
        }
        if opts.channels >= 3 {
            kernel.add_stats_at(2, stats_ok(0, 0, 0, 0, 0));
            kernel.add_stats_at(
                2,
                stats_ok(
                    rx2 + opts.ch2mal + opts.ch2drop,
                    rx2,
                    0,
                    opts.ch2mal,
                    opts.ch2drop,
                ),
            );
        }
        for payload in &payloads {
            kernel.add_poll(batch_poll(payload.clone()), 1);
        }
        kernel.add_poll(timeout_poll(), opts.timeouts);
        if opts.confirm_poll_err {
            kernel.add_poll(
                PollOut {
                    kind: "error".to_string(),
                    frame: Vec::new(),
                    required: 0,
                    message: "confirm poll failed".to_string(),
                },
                1,
            );
        }
        // One head check plus one gate per frame; the next head check latches.
        let mut signal = ScriptSignal::new();
        for _ in 0..payloads.len() + 1 {
            signal.add("none");
        }
        signal.add("pending");
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut writer = ScriptWriter::new();
        let mut collector = super::Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        let out_dir = format!("{tmp}/cap");
        let mut events = String::new();
        let mut session = String::new();
        if opts.read_files {
            events = read_text(&format!("{out_dir}/events.ndjson"));
            session = read_text(&format!("{out_dir}/session.json"));
        }
        // Close-out drains poll with timeout 0; the loop never does.
        let mut loop_polls = 0;
        for t in &kernel.poll_timeouts {
            if *t != 0 {
                loop_polls += 1;
            }
        }
        check_integrity(&events, &session);
        CaseOut {
            exit_code: result.exit_code,
            end_reason: result.end_reason,
            outcome: result.outcome,
            diagnostic: result.diagnostic,
            events,
            session,
            signal_checks: signal.checks,
            loop_polls,
            calls: kernel.calls.clone(),
        }
    }

    /// Options for [`run_live_case`].
    pub(crate) struct LiveOpts {
        pub(crate) marked: bool,
        /// True when the lifecycle channel runs.
        pub(crate) has_lifecycle: bool,
        /// True when the copy channel runs.
        pub(crate) has_copy: bool,
        /// Capture duration in seconds.
        pub(crate) duration_s: u64,
        /// Events budget in bytes.
        pub(crate) max_events_bytes: u64,
        /// Trailing timeout count.
        pub(crate) timeouts: i64,
        /// First misses read.
        pub(crate) misses: MissOut,
        /// Later misses reads when armed.
        pub(crate) misses2: MissOut,
        /// True to serve misses2 past the first read.
        pub(crate) use_misses2: bool,
    }

    impl Default for LiveOpts {
        fn default() -> Self {
            Self {
                marked: false,
                has_lifecycle: true,
                has_copy: true,
                duration_s: 60,
                max_events_bytes: 1073741824,
                timeouts: 103,
                misses: MissOut {
                    ok: true,
                    has_copy_detail: true,
                    has_lc_detail: true,
                    ..Default::default()
                },
                misses2: MissOut {
                    ok: true,
                    has_copy_detail: true,
                    has_lc_detail: true,
                    ..Default::default()
                },
                use_misses2: false,
            }
        }
    }

    /// Explicit startup reads through the ready stamp.
    pub(crate) fn live_clock_values(base: u64, has_lifecycle: bool, has_copy: bool) -> Vec<u64> {
        let mut nch = 1;
        if has_lifecycle {
            nch += 1;
        }
        if has_copy {
            nch += 1;
        }
        let mut out = Vec::new();
        for i in 0..1 + 2 * nch + 1 {
            out.push(base + i as u64);
        }
        out
    }

    /// Attach read of an explicit startup script (no pool).
    pub(crate) fn live_attach(clock_values: &[u64], has_lifecycle: bool, has_copy: bool) -> u64 {
        let mut nch = 1;
        if has_lifecycle {
            nch += 1;
        }
        if has_copy {
            nch += 1;
        }
        clock_values[1 + 2 * nch]
    }

    /// `run_case` with an explicit clock script and channel flags.
    ///
    /// Record ktimes are absolute; tests place them with
    /// `live_attach` plus an offset. The scripted tail steps
    /// 100ms per read.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn run_live_case(
        tmp: &str,
        payloads: Vec<Vec<u8>>,
        clock_values: Vec<u64>,
        end0: Vec<u64>,
        end1: Vec<u64>,
        rx1: u64,
        end2: Vec<u64>,
        rx2: u64,
        opts: &LiveOpts,
    ) -> CaseOut {
        let out_dir = format!("{tmp}/cap");
        let cfg = super::CollectorConfig {
            duration_s: opts.duration_s,
            max_events_bytes: opts.max_events_bytes,
            output: out_dir.clone(),
            profile_id: "test-profile-1".to_string(),
            pid: 7,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            has_lifecycle: opts.has_lifecycle,
            lifecycle_ring_bytes: 8388608,
            has_copy: opts.has_copy,
            copy_ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        if opts.has_copy {
            kernel.channels = 3;
        } else if opts.has_lifecycle {
            kernel.channels = 2;
        }
        kernel.misses_out = opts.misses.clone();
        kernel.misses_out2 = opts.misses2.clone();
        kernel.use_misses2 = opts.use_misses2;
        let zero_snap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zero_snap.clone());
        kernel.add_snap(zero_snap.clone());
        if opts.has_lifecycle {
            kernel.add_snap_at(1, zero_snap.clone());
            kernel.add_snap_at(1, zero_snap.clone());
        }
        if opts.has_copy {
            kernel.add_snap_at(2, zero_snap.clone());
            kernel.add_snap_at(2, zero_snap);
        }
        let end0snap = SnapOut {
            ok: true,
            vals: end0,
            message: String::new(),
        };
        kernel.add_snap(end0snap.clone());
        kernel.add_snap(end0snap);
        if opts.has_lifecycle {
            let end1snap = SnapOut {
                ok: true,
                vals: end1,
                message: String::new(),
            };
            kernel.add_snap_at(1, end1snap.clone());
            kernel.add_snap_at(1, end1snap);
        }
        if opts.has_copy {
            let end2snap = SnapOut {
                ok: true,
                vals: end2,
                message: String::new(),
            };
            kernel.add_snap_at(2, end2snap.clone());
            kernel.add_snap_at(2, end2snap);
        }
        let n = payloads.len() as u64;
        let total = stats_ok(n, n, 0, 0, 0);
        let ch0n = stats_ok(n - rx1 - rx2, n - rx1 - rx2, 0, 0, 0);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        let mut nch = 1;
        if opts.has_lifecycle {
            nch += 1;
        }
        if opts.has_copy {
            nch += 1;
        }
        if nch >= 2 {
            kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        }
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        if nch >= 2 {
            kernel.add_stats(ch0n);
        }
        if opts.has_lifecycle {
            kernel.add_stats_at(1, stats_ok(0, 0, 0, 0, 0));
            kernel.add_stats_at(1, stats_ok(rx1, rx1, 0, 0, 0));
        }
        if opts.has_copy {
            kernel.add_stats_at(2, stats_ok(0, 0, 0, 0, 0));
            kernel.add_stats_at(2, stats_ok(rx2, rx2, 0, 0, 0));
        }
        for payload in &payloads {
            kernel.add_poll(batch_poll(payload.clone()), 1);
        }
        kernel.add_poll(timeout_poll(), opts.timeouts);
        let mut signal = ScriptSignal::new();
        for _ in 0..payloads.len() + 1 {
            signal.add("none");
        }
        signal.add("pending");
        let mut clock = ScriptClock::new();
        clock.step = 100000000;
        for v in clock_values {
            clock.add(v);
        }
        let mut writer = ScriptWriter::new();
        let mut collector = super::Collector::new(cfg);
        if opts.marked {
            use std::os::fd::AsRawFd;
            let (read, _write) = std::io::pipe().unwrap();
            let path = format!("/proc/self/fd/{}", read.as_raw_fd());
            collector.set_workload(Some(
                crate::capture::workload::WorkloadTracker::open(&path, 10).unwrap(),
            ));
        }
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        let events = read_text(&format!("{out_dir}/events.ndjson"));
        let session = read_text(&format!("{out_dir}/session.json"));
        let mut loop_polls = 0;
        for t in &kernel.poll_timeouts {
            if *t != 0 {
                loop_polls += 1;
            }
        }
        check_integrity(&events, &session);
        CaseOut {
            exit_code: result.exit_code,
            end_reason: result.end_reason,
            outcome: result.outcome,
            diagnostic: result.diagnostic,
            events,
            session,
            signal_checks: signal.checks,
            loop_polls,
            calls: kernel.calls.clone(),
        }
    }

    /// Zero 6-word cut.
    pub(crate) fn zero_cut() -> Vec<u64> {
        vec![0, 0, 0, 0, 0, 0]
    }

    /// 6-word cut with zero submit_fail and flags.
    pub(crate) fn cut(o: u64, ob: u64, e: u64, eb: u64) -> Vec<u64> {
        vec![o, ob, e, eb, 0, 0]
    }

    pub(crate) fn cut5(o: u64, ob: u64, e: u64, eb: u64, s: u64) -> Vec<u64> {
        vec![o, ob, e, eb, s, 0]
    }

    /// Mask the host filesystem in session provenance.
    pub(crate) fn mask_output_fs(session: &str) -> String {
        let key = "\"source\":\"output.fs\",\"interpretation\":\"";
        let b = session.as_bytes();
        let kb = key.as_bytes();
        let mut i = 0;
        while i + kb.len() <= b.len() {
            if &b[i..i + kb.len()] == kb {
                let mut end = i + kb.len();
                while end < b.len() && b[end] != 0x22 {
                    end += 1;
                }
                return session[..i + kb.len()].to_string() + "FS" + &session[end..];
            }
            i += 1;
        }
        panic!("session has no output.fs provenance");
    }
}

#[cfg(test)]
#[path = "ordinary_examples.rs"]
mod ordinary_examples;

#[cfg(test)]
mod tests {
    use super::script::{
        AppendFault, DropWriter, RunOpts, ScriptClock, ScriptKernel, ScriptSignal, ScriptWriter,
        attempt_payload, bad_utf8_batch, base_config, batch_poll, check_integrity,
        count_occurrences, cp_raw, cp_raw_ident, cut, cut5, cuts, err_flow, err_poll, lc_raw,
        mask_output_fs, read_text, record_batch, run_case, short_frame_batch, snap_err, snap_ok,
        stats_ok, std_clock, steady_flow, steady_flow_md, stop_batch, timeout_poll, zero_cut,
        zeros,
    };
    use super::{
        CNT_EMITTED, CNT_FLAGS, Collector, CollectorConfig, DetailLosses, EXIT_ERROR, EXIT_OK,
        EXIT_PARTIAL, EXIT_REFUSAL, FLAG_ARGCNT, FLAG_OBSERVED_WRAP, FLAG_SUBMIT_WRAP, MissOut,
        NativeBuffers, NativeDma, NativeLifetimes, PollOut, RunResult, SnapOut, StatsOut,
        aggregate_reason, all_zero, byte_coverage_valid, byte_identity, checked_add,
        count_identity, counters_valid, detail_loss_total, detail_reason_known,
        detail_reason_unknown, detection_for, env_mode_for, identity_estimate, op_limited,
        stable_cut, submit_valid,
    };
    use crate::analysis::exposure_policy::{EvalInput, evaluate};
    use crate::capture::exposure_records::{
        snapshot_json, snapshot_scope_inputs, verify_sealed_snapshot,
    };
    use crate::capture::journal_capture::{JournalCounters, JournalKernel, JournalPoll};
    use crate::capture::live::WriterSource;
    use crate::model::exposure::{DETAIL, TERMINAL};
    use crate::model::session::{Session, parse_session};
    use crate::platform::outcome::OpOut;
    use crate::platform::policy_reader::parse_policy_text;
    use crate::platform::test_support::TestDir;

    fn stop_session(cap: &str) -> Session {
        let raw = std::fs::read(format!("{cap}/session.json")).expect("read session");
        parse_session(&raw).expect("parse session")
    }

    #[test]
    fn op_guard_boundary() {
        assert!(!op_limited(0));
        assert!(!op_limited(4194303));
        assert!(op_limited(4194304));
        assert!(op_limited(4194305));
        assert!(op_limited(u64::MAX));
    }

    #[test]
    fn dma_tap_opens_pending_live_for_later_copies() {
        // The attempt tap opens the pending op in the
        // LIVE registry at persist time — before any
        // later live copy normalizes — never
        // reconstructed at close after copy processing.
        // A live copy naming the tapped op therefore
        // pairs through the pending store immediately.
        use crate::capture::dma_ledger::admit_dma_hooks;
        use crate::capture::lifecycle::HOOK_BOUNCE;
        use crate::capture::normalize::NormalizedAttempt;
        use crate::model::event::Event;
        let cfg = CollectorConfig {
            has_dma: true,
            dma_cell: "ordinary-linux".to_string(),
            ..Default::default()
        };
        let mut collector = Collector::new(cfg);
        admit_dma_hooks(&mut collector.registry).expect("dma hooks admit");
        collector
            .registry
            .admit_hook(HOOK_BOUNCE, "tlb-phys")
            .expect("copy hook admits");
        collector.tap_dma_attempt(&NormalizedAttempt {
            device_id: "d000001".to_string(),
            requested_bytes: 4096,
            forced: true,
            operation_id: "op9".to_string(),
            ts_ns: 100,
        });
        let mut ev = Event {
            kind: "copy".to_string(),
            source_hook: HOOK_BOUNCE.to_string(),
            ..Default::default()
        };
        ev.copy.operation_id = "op9".to_string();
        let out = collector
            .registry
            .normalize(ev, "capture")
            .expect("copy normalizes");
        assert_eq!(
            out.source_correlation, "direct",
            "a live copy under the tapped op pairs live"
        );
    }

    #[test]
    fn startup_guarded_refuses_before_any_body() {
        // The one startup path decides the guard
        // first — over budget refuses with zero body runs,
        // so no caller can move the guard below a loader.
        use crate::capture::budget::BudgetLoader;
        use crate::capture::collector::{startup_guarded, startup_loaders};
        let cfg = CollectorConfig {
            has_attempt: true,
            has_journal: true,
            ..CollectorConfig::default()
        };
        let loaders = startup_loaders(&cfg);
        assert_eq!(loaders, vec![BudgetLoader::Ordinary, BudgetLoader::Journal]);
        let overrides = vec![(BudgetLoader::Ordinary, u64::MAX)];
        let mut ran: Vec<BudgetLoader> = Vec::new();
        let mut sink: Vec<u8> = Vec::new();
        let outcome = startup_guarded(&cfg, &overrides, true, &mut sink, &loaders, |loader| {
            ran.push(loader);
            Ok(())
        });
        let reason = outcome.expect_err("over budget refuses");
        assert!(
            reason.starts_with("aggregate-over-budget: total "),
            "{reason}"
        );
        assert!(ran.is_empty(), "zero body runs: {ran:?}");
        let text = String::from_utf8(sink).expect("utf-8 sink");
        assert!(text.contains("budget verdict=over-budget"), "{text}");
        assert!(!text.contains("loader-enter"), "{text}");
    }

    #[test]
    fn startup_guarded_dispatches_fit_loaders_in_order() {
        // Fit dispatches every listed loader in
        // order through the marker wrapper, guard line
        // first; a body failure stops dispatch with its own
        // message and later bodies never run.
        use crate::capture::budget::BudgetLoader;
        use crate::capture::collector::{startup_guarded, startup_loaders};
        let cfg = CollectorConfig {
            has_attempt: true,
            has_journal: true,
            ..CollectorConfig::default()
        };
        let loaders = startup_loaders(&cfg);
        let mut ran: Vec<BudgetLoader> = Vec::new();
        let mut sink: Vec<u8> = Vec::new();
        let outcome = startup_guarded(&cfg, &[], true, &mut sink, &loaders, |loader| {
            ran.push(loader);
            Ok(())
        });
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(ran, loaders);
        let text = String::from_utf8(sink).expect("utf-8 sink");
        let guard = text.find("budget verdict=fit").expect("guard line");
        assert!(!text[..guard].contains("loader-enter"), "{text}");
        let first = text
            .find("loader-enter id=ordinary")
            .expect("ordinary marker");
        let second = text
            .find("loader-enter id=journal")
            .expect("journal marker");
        assert!(guard < first && first < second, "{text}");
        // Body failure stops dispatch.
        let mut ran: Vec<BudgetLoader> = Vec::new();
        let mut sink: Vec<u8> = Vec::new();
        let outcome = startup_guarded(&cfg, &[], true, &mut sink, &loaders, |loader| {
            ran.push(loader);
            if loader == BudgetLoader::Ordinary {
                return Err("load: boom".to_string());
            }
            Ok(())
        });
        assert_eq!(outcome, Err("load: boom".to_string()));
        assert_eq!(ran, vec![BudgetLoader::Ordinary]);
    }

    #[test]
    fn startup_loaders_derive_from_config() {
        // The production dispatch list is the
        // gate selection minus the lazy DirectMap entry,
        // and minus Ordinary under journal-only (the early
        // return never opens the ordinary session).
        use crate::capture::budget::BudgetLoader;
        use crate::capture::collector::startup_loaders;
        // The default selects Ordinary (attempts on); the
        // exposure-only empty set needs attempts off.
        let empty = CollectorConfig {
            has_attempt: false,
            ..CollectorConfig::default()
        };
        assert!(startup_loaders(&empty).is_empty());
        let ordinary = CollectorConfig::default();
        assert_eq!(startup_loaders(&ordinary), vec![BudgetLoader::Ordinary]);
        let journal_only = CollectorConfig {
            has_attempt: false,
            has_journal: true,
            journal_only: true,
            ..CollectorConfig::default()
        };
        assert_eq!(startup_loaders(&journal_only), vec![BudgetLoader::Journal]);
        let mixed = CollectorConfig {
            has_attempt: true,
            has_journal: true,
            has_lifetimes: true,
            lifetimes_cell: "cell".to_string(),
            census_cell: "cell".to_string(),
            ..CollectorConfig::default()
        };
        assert_eq!(
            startup_loaders(&mixed),
            vec![
                BudgetLoader::Ordinary,
                BudgetLoader::Journal,
                BudgetLoader::Lifetimes
            ]
        );
        // Lifetimes without a cell selects nothing; a
        // hypothetical journal-only plus attempt config
        // still dispatches journal alone.
        let unbound = CollectorConfig {
            has_attempt: false,
            has_lifetimes: true,
            ..CollectorConfig::default()
        };
        assert!(startup_loaders(&unbound).is_empty());
        let skewed = CollectorConfig {
            has_attempt: true,
            has_journal: true,
            journal_only: true,
            ..CollectorConfig::default()
        };
        assert_eq!(startup_loaders(&skewed), vec![BudgetLoader::Journal]);
    }

    #[test]
    fn identity_estimate_sums_kinds() {
        // Every persisted map contributes its operation plus,
        // when successful, its mapping; repeats never add.
        assert_eq!(identity_estimate(10, 5, 3, 2, 1, 1), 22);
        assert_eq!(identity_estimate(0, 0, 0, 0, 0, 0), 0);
        // A capture of pure maps costs two identities per map:
        // the old event-count budget would have admitted twice
        // the reader's cap.
        assert_eq!(identity_estimate(0, 2097152, 2097152, 0, 0, 0), 4194304);
    }

    #[test]
    fn detail_known_grammar() {
        // Each part is a power of two: one that is left out, or counted
        // twice, shows in the total.
        let mut losses: DetailLosses = [
            ("submit_fail", 1),
            ("malformed", 2),
            ("dropped", 4),
            ("recursion_missed", 8),
            ("size_omitted", 16),
            ("duration_omitted", 32),
            ("signal_omitted", 64),
            ("rejected", 128),
            ("write_failed", 256),
        ];
        assert_eq!(detail_loss_total(&losses), Some(511));
        assert_eq!(
            detail_reason_known(511, &losses),
            "detail loss 511 (submit_fail=(1) malformed=(2) dropped=(4) recursion_missed=(8) size_omitted=(16) duration_omitted=(32) signal_omitted=(64) rejected=(128) write_failed=(256))"
        );
        losses[8].1 = u64::MAX;
        assert_eq!(detail_loss_total(&losses), None);
    }

    #[test]
    fn detail_unknown_grammar() {
        let got = detail_reason_unknown(
            "drain budget exhausted",
            "unavailable",
            "3",
            "0",
            "unavailable",
            0,
            9,
            0,
            0,
            0,
        );
        assert_eq!(
            got,
            "detail loss unknown (drain budget exhausted; known: submit_fail=(unavailable) malformed=(3) dropped=(0) recursion_missed=(unavailable) size_omitted=(0) duration_omitted=(9) signal_omitted=(0) rejected=(0) write_failed=(0))"
        );
    }

    #[test]
    fn aggregate_grammar() {
        assert_eq!(
            aggregate_reason(true, ""),
            "counter snapshots present (valid cut, identity holds, coverage valid)"
        );
        assert_eq!(
            aggregate_reason(false, "no stable cut"),
            "counter snapshots absent (no stable cut)"
        );
    }

    #[test]
    fn cut_and_identities() {
        let zeros = vec![0u64; 6];
        let ones = vec![1u64; 6];
        assert!(stable_cut(&zeros, &zeros));
        assert!(!stable_cut(&zeros, &ones));
        assert!(!stable_cut(&zeros, &[0]));
        assert!(all_zero(&zeros));
        assert!(!all_zero(&ones));
        // O=2 E=1 S=1: identity holds.
        let good = vec![2, 10, 1, 6, 1, 0];
        assert!(count_identity(&good));
        assert!(counters_valid(&good));
        assert!(byte_coverage_valid(&good));
        assert!(submit_valid(&good));
        assert!(byte_identity(&good));
        // Paused-before-byte-update: O=2 E=1 S=0 breaks it.
        let paused = vec![2, 10, 1, 6, 0, 0];
        assert!(!count_identity(&paused));
        assert!(counters_valid(&paused));
        assert!(byte_coverage_valid(&paused));
        // Submit wrap poisons the count epoch only.
        let wrapped = vec![7, 70, 5, 50, 2, 16];
        assert!(count_identity(&wrapped));
        assert!(!counters_valid(&wrapped));
        assert!(!byte_coverage_valid(&wrapped));
        assert!(!submit_valid(&wrapped));
        // Byte coverage bit poisons bytes, not counts.
        let covered = vec![2, 0, 0, 0, 2, 32];
        assert!(count_identity(&covered));
        assert!(counters_valid(&covered));
        assert!(!byte_coverage_valid(&covered));
        assert!(submit_valid(&covered));
        // Observed bytes below emitted bytes is incoherent.
        let incoherent = vec![3, 4, 3, 9, 0, 0];
        assert!(!byte_identity(&incoherent));
        assert!(!byte_coverage_valid(&incoherent));
    }

    #[test]
    fn table_bad_cut_has_no_byte_coverage() {
        // One table-bad firing (unknown size): counts stay
        // coherent, but no requested-byte snapshot is
        // covered.
        let cut = vec![1, 0, 0, 0, 1, 32];
        assert!(count_identity(&cut));
        assert!(counters_valid(&cut));
        assert!(!byte_coverage_valid(&cut));
        assert!(submit_valid(&cut));
    }

    #[test]
    fn checked_add_saturates() {
        let top = u64::MAX;
        assert_eq!(checked_add(2, 3), 5);
        assert_eq!(checked_add(top, 1), top);
        assert_eq!(checked_add(top, top), top);
        assert_eq!(checked_add(0, 0), 0);
    }

    #[test]
    fn env_mapping() {
        use crate::platform::evidence::GuestInfo;
        let snp = GuestInfo {
            tech: "snp".to_string(),
            signals: vec!["sev_snp:cc_blob".to_string()],
            asserted: false,
            conflict: String::new(),
        };
        assert_eq!(env_mode_for(&snp), "sev_snp");
        assert_eq!(detection_for(&snp), "kernel_reported");
        let ordinary = GuestInfo {
            tech: "ordinary".to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: String::new(),
        };
        assert_eq!(env_mode_for(&ordinary), "none");
        assert_eq!(detection_for(&ordinary), "kernel_reported");
        let unknown = GuestInfo {
            tech: "unknown".to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: String::new(),
        };
        assert_eq!(env_mode_for(&unknown), "unknown");
        assert_eq!(detection_for(&unknown), "unverified");
        let conflicted = GuestInfo {
            tech: "tdx".to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: "dmi vs msr".to_string(),
        };
        assert_eq!(env_mode_for(&conflicted), "tdx");
        assert_eq!(detection_for(&conflicted), "conflicting");
    }

    fn argcnt_vals(flags: u64) -> Vec<u64> {
        vec![10, 100, 9, 90, 1, flags]
    }

    fn argcnt_start() -> StatsOut {
        stats_ok(0, 0, 0, 0, 0)
    }

    fn argcnt_final() -> StatsOut {
        stats_ok(9, 9, 0, 0, 0)
    }

    #[test]
    fn evaluate_channel_argcnt_noted() {
        let mut collector = Collector::new(CollectorConfig::default());
        let vals = argcnt_vals(FLAG_ARGCNT);
        assert_eq!(vals[CNT_FLAGS], FLAG_ARGCNT);
        let out = collector.evaluate_channel(&vals, true, &argcnt_start(), &argcnt_final(), "lc");
        assert_eq!(out, "");
        assert_eq!(collector.unknown_cause, "lc argument count mismatch");
    }

    #[test]
    fn evaluate_channel_argcnt_precedes_identity() {
        let mut collector = Collector::new(CollectorConfig::default());
        let mut vals = argcnt_vals(FLAG_ARGCNT);
        vals[CNT_EMITTED] = 5;
        let out = collector.evaluate_channel(&vals, true, &argcnt_start(), &argcnt_final(), "lc");
        assert_eq!(out, "");
        assert_eq!(collector.unknown_cause, "lc argument count mismatch");
        let mut plain = Collector::new(CollectorConfig::default());
        let mut vals2 = argcnt_vals(0);
        vals2[CNT_EMITTED] = 5;
        let out2 = plain.evaluate_channel(&vals2, true, &argcnt_start(), &argcnt_final(), "lc");
        assert_eq!(out2, "");
        assert_eq!(plain.unknown_cause, "lc kernel identity unproven");
    }

    fn zero_snaps(kernel: &mut ScriptKernel, channel: i64) {
        let z = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap_at(channel, z.clone());
        kernel.add_snap_at(channel, z);
    }

    fn zero_stats(kernel: &mut ScriptKernel) {
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
    }

    /// A clock that moves 10 ms per read, shared with what spends time.
    struct SharedClock(std::rc::Rc<std::cell::Cell<u64>>);

    impl super::ClockSource for SharedClock {
        fn now(&mut self) -> u64 {
            self.0.set(self.0.get() + 10_000_000);
            self.0.get()
        }
        fn sleep_ms(&mut self, _ms: i64) {}
    }

    /// Answers the ready line with a completion receipt stamped there.
    struct ReceiptSink {
        time: std::rc::Rc<std::cell::Cell<u64>>,
        pipe: Option<std::io::PipeWriter>,
    }

    impl std::io::Write for ReceiptSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let line = String::from_utf8_lossy(buf);
            let session = line
                .split_once("session=")
                .and_then(|(_, rest)| rest.split_whitespace().next().map(str::to_string));
            if let (Some(session), Some(mut pipe)) = (session, self.pipe.take()) {
                let now = self.time.get();
                pipe.write_all(format!("complete {session} {now} {now}\n").as_bytes())?;
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_slow_attach_leaves_a_workload_its_follow_up() {
        use std::os::fd::AsRawFd;
        const FOLLOW_UP_NS: u64 = 2_000_000_000;
        let tmp = TestDir::create("memveil-slow-workload").expect("mkdtemp");
        let out = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&out, 1 << 20);
        cfg.duration_s = 10;
        let time = std::rc::Rc::new(std::cell::Cell::new(1_000_000_000));
        let (read, write) = std::io::pipe().expect("pipe");
        let path = format!("/proc/self/fd/{}", read.as_raw_fd());
        let mut collector = Collector::new(cfg);
        collector.set_workload(Some(
            crate::capture::workload::WorkloadTracker::open(&path, FOLLOW_UP_NS).expect("tracker"),
        ));
        collector.set_ready_out(Box::new(ReceiptSink {
            time: time.clone(),
            pipe: Some(write),
        }));
        let mut kernel = ScriptKernel::new();
        let spent = time.clone();
        kernel.on_gate = Some(Box::new(move || spent.set(spent.get() + 9_800_000_000)));
        zeros(&mut kernel, 5, 4);
        kernel.add_poll(timeout_poll(), 2000);
        let result = collector.run(
            &mut kernel,
            &mut SharedClock(time),
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        let session = crate::model::session::parse_session(
            read_text(&format!("{out}/session.json")).as_bytes(),
        )
        .expect("session parses");
        let boundary = session.workload_boundary.expect("workload boundary");
        let receipt = boundary.receipt.expect("receipt admitted");
        // The receipt left after a start that used all but 0.2 s of the duration.
        assert!(receipt.completion_latest_ns - session.window_start_ns >= 9_800_000_000);
        assert!(boundary.follow_up_complete(), "{boundary:?}");
        assert!(session.window_end_ns - receipt.completion_latest_ns >= FOLLOW_UP_NS);
    }

    #[test]
    fn ready_after_arm() {
        // Readiness lands after the copy arm: attach_ns < ready_ns over strictly increasing scripted clock reads.
        let tmp = TestDir::create("memveil-collector-ts").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            max_events_bytes: 134217728,
            profile_id: "ts-probe".to_string(),
            pid: 4242,
            has_copy: true,
            copy_ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.channels = 3;
        zero_snaps(&mut kernel, 0);
        zero_snaps(&mut kernel, 2);
        zero_stats(&mut kernel);
        let s = stats_ok(0, 0, 0, 0, 0);
        kernel.add_stats_at(0, s.clone());
        kernel.add_stats_at(2, s);
        let mut clock = ScriptClock::new();
        clock.step = 1000;
        clock.add(1000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let refusal = collector.startup(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(refusal, "");
        assert!(collector.attach_ns < collector.ready_ns);
        assert_eq!(collector.attach_ns, 6000);
        assert_eq!(collector.attempt_attach_done_ns, 7000);
        assert_eq!(collector.ready_ns, 8000);
    }

    /// A config and a scripted kernel for one start of all three channels.
    fn start_case(tmp: &TestDir) -> (CollectorConfig, ScriptKernel) {
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            max_events_bytes: 134217728,
            profile_id: "ts-probe".to_string(),
            pid: 4242,
            has_lifecycle: true,
            lifecycle_ring_bytes: 8388608,
            has_copy: true,
            copy_ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.channels = 3;
        for channel in 0..3 {
            zero_snaps(&mut kernel, channel);
            kernel.add_stats_at(channel, stats_ok(0, 0, 0, 0, 0));
        }
        zero_stats(&mut kernel);
        (cfg, kernel)
    }

    #[test]
    fn links_then_floor_then_gate_then_ready() {
        let tmp = TestDir::create("memveil-collector-ts").expect("mkdtemp");
        let (cfg, mut kernel) = start_case(&tmp);
        let mut clock = ScriptClock::new();
        clock.step = 1000;
        clock.add(1000);
        // Clock reads done when every link exists, and when the gate opens.
        let linked = std::rc::Rc::new(std::cell::Cell::new(0));
        let gate = std::rc::Rc::new(std::cell::Cell::new(0));
        let (reads, seen) = (clock.shared_reads.clone(), linked.clone());
        kernel.on_attach = Some(Box::new(move || seen.set(reads.get())));
        let (reads, seen) = (clock.shared_reads.clone(), gate.clone());
        kernel.on_gate = Some(Box::new(move || seen.set(reads.get())));
        let mut collector = Collector::new(cfg);
        let refusal = collector.startup(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        assert_eq!(refusal, "");
        assert_eq!(kernel.calls, ["attach", "gate", "arm"]);
        // One read lies between: the window floor.
        assert_eq!(gate.get(), linked.get() + 1);
        assert_eq!(collector.attach_ns, gate.get() * 1000);
        assert!(collector.attach_ns < collector.attempt_attach_done_ns);
        assert!(collector.attempt_attach_done_ns < collector.ready_ns);
    }

    #[test]
    fn failed_attach_or_gate_ends_the_start() {
        let failed = |message: &str| OpOut {
            ok: false,
            message: message.to_string(),
        };
        for (attach, calls, want) in [
            (true, vec!["attach"], "attach: no link"),
            (false, vec!["attach", "gate"], "open gate: no write"),
        ] {
            let tmp = TestDir::create("memveil-collector-ts").expect("mkdtemp");
            let (cfg, mut kernel) = start_case(&tmp);
            if attach {
                kernel.attach_out = failed("no link");
            } else {
                kernel.gate_out = failed("no write");
            }
            let mut collector = Collector::new(cfg);
            let refusal = collector.startup(
                &mut kernel,
                &mut ScriptClock::new(),
                &mut ScriptSignal::new(),
                &mut ScriptWriter::new(),
            );
            assert_eq!(refusal, want);
            assert_eq!(kernel.calls, calls);
            assert_eq!(collector.ready_ns, 0);
        }
    }

    #[test]
    fn detach_begin_before_detach() {
        // The close-out window opens before it ends: detach_begin_ns is the shutdown's first clock read and detach_ns a later one.
        let tmp = TestDir::create("memveil-collector-ts").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            max_events_bytes: 134217728,
            profile_id: "ts-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        zero_snaps(&mut kernel, 0);
        zero_stats(&mut kernel);
        let mut clock = ScriptClock::new();
        clock.step = 1000;
        clock.add(1000);
        let mut writer = ScriptWriter::new();
        let made = writer.create(&format!("{}/cap", tmp.as_str()), 134217728);
        assert!(made.ok);
        let mut collector = Collector::new(cfg);
        collector.stop_ctl.mark_ready();
        let result = collector.error_close(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut writer,
        );
        assert!(collector.detach_begin_ns <= collector.detach_ns);
        assert_eq!(collector.detach_begin_ns, 1000);
        assert_eq!(collector.detach_ns, 2000);
        // An error shutdown that still finalizes a valid session
        // exits 0; the unknown cause rides in the session verdict.
        assert_eq!(result.exit_code, 0);
    }

    #[test]
    fn attached_interval_reason_distinguishes_missing_and_unordered() {
        let mut collector = Collector::new(CollectorConfig::default());
        collector.snapshots_present = true;
        let missing = collector.assemble().expect("assemble");
        assert!(missing.q_aggregate.reason.contains("stamp missing"));
        for end in [10u64, 9u64] {
            collector.attempt_attach_done_ns = 10;
            collector.attempt_detach_begin_ns = end;
            let unordered = collector.assemble().expect("assemble");
            assert!(
                unordered
                    .q_aggregate
                    .reason
                    .contains("stamps not increasing")
            );
            assert!(!unordered.q_aggregate.reason.contains("stamp missing"));
            assert_eq!(unordered.q_aggregate.status, missing.q_aggregate.status);
            assert_eq!(unordered.q_aggregate.scope, missing.q_aggregate.scope);
            assert_eq!(
                unordered.q_aggregate.has_loss_count,
                missing.q_aggregate.has_loss_count
            );
            assert_eq!(unordered.q_detail.status, missing.q_detail.status);
            assert_eq!(
                unordered.integrity.events_bytes,
                missing.integrity.events_bytes
            );
            assert_eq!(unordered.integrity.line_count, missing.integrity.line_count);
        }
    }

    #[test]
    fn stop_complete_gate() {
        // The complete gate opens only on present complete
        // evidence: missing evidence or a partial outcome keep
        // exit 4 and the partial terminal channel.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            ..Default::default()
        };
        let mut collector = Collector::new(cfg);
        collector.stop_evidence.outcome = "complete".to_string();
        assert!(!collector.stop_complete());
        collector.has_stop_evidence = true;
        collector.stop_evidence.outcome = "partial".to_string();
        assert!(!collector.stop_complete());
        collector.stop_evidence.outcome = "complete".to_string();
        assert!(collector.stop_complete());
    }

    #[test]
    fn final_exit_normal_zero_strict_verdict() {
        // A finalized session exits 0 no matter what it
        // records; strict exits 4 unless the record verdict computed
        // from the assembled session is complete.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            ..Default::default()
        };
        let collector = Collector::new(cfg);
        let mut s = Session::default();
        s.q_detail.status = "partial".to_string();
        assert_eq!(collector.final_exit_code(&s), EXIT_OK);
        s.q_detail.status = "unavailable".to_string();
        assert_eq!(collector.final_exit_code(&s), EXIT_OK);
        s.q_detail.status = "complete_for_scope".to_string();
        assert_eq!(collector.final_exit_code(&s), EXIT_OK);
        let scfg = CollectorConfig {
            output: format!("{}/cap-strict", tmp.as_str()),
            strict: true,
            ..Default::default()
        };
        let strict_collector = Collector::new(scfg);
        let mut clean = Session::default();
        clean.q_detail.status = "complete_for_scope".to_string();
        clean.q_detail.has_loss_count = true;
        clean.q_detail.loss_count = 0;
        clean.q_terminal.status = "complete_for_scope".to_string();
        clean.stop.outcome = "complete".to_string();
        assert_eq!(strict_collector.final_exit_code(&clean), EXIT_OK);
        clean.q_detail.status = "partial".to_string();
        assert_eq!(strict_collector.final_exit_code(&clean), EXIT_PARTIAL);
    }

    #[test]
    fn stop_counters_require_usable_cuts() {
        // counters_valid mirrors the run's own epoch verdict:
        // a stable cut with wrap flags (evaluate's invalid
        // epoch) or a broken count identity is not valid.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            ..Default::default()
        };
        let mut collector = Collector::new(cfg);
        assert!(!collector.stop_counters_valid());
        collector.end_vals = vec![0u64; 6];
        collector.has_end_cut = true;
        assert!(collector.stop_counters_valid());
        collector.end_vals[CNT_FLAGS] = super::FLAG_OBSERVED_WRAP;
        assert!(!collector.stop_counters_valid());
    }

    #[test]
    fn stop_finalize_elapsed_honest() {
        // Elapsed milliseconds round up: 5000.9 ms of
        // close-out exceeds the 5000 ms budget instead of
        // truncating into it. A regressing finalize stamp
        // notes a clock failure instead of silently
        // serializing zero.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            ..Default::default()
        };
        let mut collector = Collector::new(cfg);
        collector.stop_ctl.mark_ready();
        collector.stop_ctl.close_admission().expect("close");
        collector.stop_ctl.observe_quiescence().expect("quiesce");
        collector.stop_ctl.drain(0, false).expect("drain");
        collector.stop_ctl.sample_counters(true);
        collector.detach_ns = 1000000000;
        collector.stop_finalize(6000900000);
        assert_eq!(collector.stop_evidence.elapsed_ms, 5001);
        assert_eq!(collector.stop_evidence.reason, "stop budget exhausted");
        let cfg2 = CollectorConfig {
            output: format!("{}/cap2", tmp.as_str()),
            ..Default::default()
        };
        let mut reg = Collector::new(cfg2);
        reg.stop_ctl.mark_ready();
        reg.stop_ctl.close_admission().expect("close");
        reg.stop_ctl.observe_quiescence().expect("quiesce");
        reg.stop_ctl.drain(0, false).expect("drain");
        reg.stop_ctl.sample_counters(true);
        reg.detach_ns = 1000000000;
        reg.stop_finalize(7);
        assert_eq!(reg.stop_evidence.elapsed_ms, 0);
        assert_eq!(reg.unknown_cause, "stop clock regressed");
    }

    fn stop_run_evidence(strict: bool) -> (i64, TestDir) {
        // The scripted quiescence-unproven run: admission closed,
        // quiescence unproven (no kernel protocol observes it),
        // three drained batches, valid end counters.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 0,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "stop-evidence-probe".to_string(),
            pid: 4242,
            strict,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(stop_batch(), 3);
        kernel.add_poll(timeout_poll(), 300);
        // Stats order: startup, two drain reads, drain
        // snapshot, confirm final. The final carries the
        // three drained batches (received = delivered, none
        // staged) so loss closure holds.
        zeros(&mut kernel, 4, 4);
        kernel.add_stats(stats_ok(3, 3, 0, 0, 0));
        zeros(&mut kernel, 3, 0);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.end_reason, "duration");
        (result.exit_code, tmp)
    }

    #[test]
    fn closeout_records_stop_evidence() {
        // A scripted full run records exact terminal stop
        // evidence: admission closed, quiescence unproven (the
        // confirm final moves past the drain snapshot, latching
        // post-snapshot activity, so the equivalence proof
        // fails), three drained batches, valid end counters. A
        // finalized capture exits 0; completeness rides in the
        // session verdict.
        let (exit_code, tmp) = stop_run_evidence(false);
        assert_eq!(exit_code, 0);
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.outcome, "partial");
        assert_eq!(s.stop.reason, "quiescence unproven");
        assert_eq!(s.stop.budget_ms, 5000);
        assert!(s.stop.elapsed_ms <= 5000);
        assert!(s.stop.admission_closed);
        assert!(!s.stop.quiescence_observed);
        assert_eq!(s.stop.writers_settled, 0);
        assert_eq!(s.stop.in_flight_at_close, 0);
        assert_eq!(s.stop.late_submits_drained, 0);
        assert_eq!(s.stop.drained_records, 3);
        assert!(!s.stop.busy_at_drain);
        assert!(s.stop.counters_valid);
        assert_eq!(s.stop.open_mappings, 0);
    }

    #[test]
    fn closeout_strict_partial() {
        // The same quiescence-unproven run under --strict exits 4:
        // the record verdict is not complete.
        let (exit_code, _tmp) = stop_run_evidence(true);
        assert_eq!(exit_code, 4);
    }

    #[test]
    fn closeout_detach_failure_partial() {
        // A failed detach finalizes partial with the admission
        // reason; the close is not claimed.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 0,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "stop-detach-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.detach_out = OpOut {
            ok: false,
            message: "boom".to_string(),
        };
        kernel.add_poll(timeout_poll(), 300);
        zeros(&mut kernel, 8, 4);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        // Finalized exits 0.
        assert_eq!(result.exit_code, 0);
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.outcome, "partial");
        assert_eq!(s.stop.reason, "admission close failed");
        assert!(!s.stop.admission_closed);
    }

    #[test]
    fn signal_storm_first_latch_stands() {
        // A storm of pending signals latches once on the
        // first: the immutable stop reason stands, the
        // close-out completes, and terminal evidence stays
        // honest. Ten pendings arrive; exactly one is
        // observed (three quiet checks, then the latch).
        // The close-out reads no signal state, so the
        // storm's tail can neither disturb nor extend it.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "stop-storm-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 300);
        zeros(&mut kernel, 8, 4);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut signal = ScriptSignal::new();
        for _ in 0..3 {
            signal.add("none");
        }
        for _ in 0..10 {
            signal.add("pending");
        }
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        // Finalized exits 0.
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.end_reason, "signal");
        assert_eq!(signal.checks, 4);
        assert_eq!(signal.idx, 4);
        assert_eq!(kernel.closes_done, 0);
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.end_reason, "signal");
        assert_eq!(s.stop.outcome, "partial");
        assert_eq!(s.stop.reason, "quiescence unproven");
        assert_eq!(s.stop.budget_ms, 5000);
        assert!(s.stop.elapsed_ms <= 5000);
        assert!(s.stop.admission_closed);
        assert!(!s.stop.quiescence_observed);
        assert!(!s.stop.busy_at_drain);
        assert!(s.stop.counters_valid);
    }

    #[test]
    fn refusal_closes_session_once() {
        // A pre-readiness refusal releases the owned
        // session exactly once: the rollback accounts for
        // the resource instead of leaking it or closing
        // twice.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "stop-refuse-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.attach_out = OpOut {
            ok: false,
            message: "scripted attach failure".to_string(),
        };
        zeros(&mut kernel, 2, 2);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.end_reason, "unknown");
        assert_eq!(result.outcome, "refused");
        assert_eq!(kernel.closes_done, 1);
    }

    #[test]
    fn closing_snapshot_fault_keeps_readable_session() {
        // Blocked output during close-out: the first
        // closing snapshot append fails, the rollback
        // group aborts, and the run degrades to error
        // state. The session still finalizes readably
        // (end reason error, stop evidence present) with
        // zero committed closing bytes; the failure is
        // loud, never a silent complete.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 0,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "stop-closing-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 300);
        zeros(&mut kernel, 8, 4);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        writer.append_faults.push(AppendFault {
            at: 1,
            kind: "io".to_string(),
        });
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.end_reason, "error");
        assert_eq!(result.outcome, "error");
        assert_eq!(writer.appends, 1);
        assert_eq!(writer.committed_len(), 0);
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.end_reason, "error");
        assert!(s.cap_bounce_attempts.reason.contains("capture error"));
        assert_eq!(s.stop.outcome, "partial");
        assert_eq!(s.stop.reason, "quiescence unproven");
        assert!(s.stop.admission_closed);
        assert!(!s.stop.busy_at_drain);
    }

    fn pool_fixture(name: &str) -> String {
        crate::platform::test_support::repo_root()
            .join("tests/fixtures/pools")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    fn mapping_fixture(name: &str) -> String {
        crate::platform::test_support::repo_root()
            .join("tests/fixtures/mapping")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    fn context_fixture(name: &str) -> String {
        crate::platform::test_support::repo_root()
            .join("tests/fixtures/context")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    fn line_kind(line: &str) -> String {
        let tag = "\"kind\":\"";
        if let Some(at) = line.find(tag) {
            let rest = &line[at + tag.len()..];
            if let Some(end) = rest.find('"') {
                return rest[..end].to_string();
            }
        }
        String::new()
    }

    fn kinds(events: &str) -> Vec<String> {
        events
            .lines()
            .filter_map(|line| {
                let k = line_kind(line);
                if k.is_empty() { None } else { Some(k) }
            })
            .collect()
    }

    /// Startup reads, interleaved dwell/ts pairs, latch, tail.
    ///
    /// Every dwell iteration fires, so each dwell timestamp
    /// appears twice: once for the loop's deadline read and
    /// once for the sample's own timestamp read. The fifth
    /// startup value feeds the attach-completion stamp and
    /// the sixth the readiness stamp; without them the
    /// dwell pairs would shift by one.
    fn clock_vals(dwells: &[u64]) -> Vec<u64> {
        let base = 1000000000u64;
        let mut out = vec![
            base,
            base + 1,
            base + 2,
            base + 3,
            base + 4,
            base + 4,
            base + 4,
            base + 4,
        ];
        for dwell in dwells {
            out.push(*dwell);
            out.push(*dwell);
        }
        let latch = base + 61000000001;
        out.push(latch);
        for i in 0..7 {
            out.push(latch + 1 + i);
        }
        out
    }

    struct TimerCase {
        exit_code: i64,
        end_reason: String,
        events: String,
        session: String,
    }

    #[test]
    fn exposure_only_run_touches_no_kernel() {
        // Census-only collection attaches nothing: every
        // kernel operation fails, yet the run exits clean
        // with a 0.3.0 session carrying swept coverage.
        // Zero kernel calls prove the run path never
        // reaches for sessions, maps, rings, or stats.
        let tmp = TestDir::create("memveil-exposure-only").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 1,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "test-profile-1".to_string(),
            pid: 4242,
            has_pool_sample: true,
            pool_root: tmp.as_str().to_string(),
            has_attempt: false,
            census_cell: "ordinary-linux".to_string(),
            // The traversal reads fixture roots only: the bare
            // tmp dir has no meta.txt, so both points refuse
            // deterministically with no live-host reads.
            direct_map_root: tmp.as_str().to_string(),
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        let fail = OpOut {
            ok: false,
            message: "must not be called".to_string(),
        };
        kernel.open_out = fail.clone();
        kernel.load_out = fail.clone();
        kernel.attach_out = fail.clone();
        kernel.detach_out = fail;
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        assert_eq!(kernel.attach_calls, 0);
        assert_eq!(kernel.polls_done, 0);
        assert_eq!(kernel.stats_done, 0);
        assert_eq!(kernel.snaps_done, 0);
        assert_eq!(kernel.closes_done, 0);
        assert_eq!(kernel.misses_reads, 0);
        assert!(kernel.calls.is_empty());
        let session = read_text(&format!("{}/cap/session.json", tmp.as_str()));
        assert!(
            session.contains("\"schema_version\":\"0.3.2\""),
            "{session}"
        );
        let parsed = parse_session(session.as_bytes()).expect("parses");
        assert!(parsed.has_exposure);
        assert_eq!(parsed.exposure.sources.len(), 3);
        assert_eq!(parsed.exposure.sources[0].source_id, "sharing-census");
        assert_eq!(parsed.exposure.sources[1].source_id, "direct-map-census");
        assert_eq!(parsed.exposure.sources[2].source_id, "direct-map-census");
        assert_eq!(parsed.exposure.sources[1].status, "unavailable");
        assert_eq!(parsed.exposure.sources[2].status, "unavailable");
        assert_eq!(parsed.exposure.samples.len(), 4);
    }

    #[test]
    fn mapping_only_run_persists_facts_and_row() {
        // Mapping-only collection attaches nothing and
        // scans the fixture root at close: three facts
        // persist as event lines and one available
        // coverage row plus one count sample assemble.
        let tmp = TestDir::create("memveil-mapping-only").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 1,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "test-profile-1".to_string(),
            pid: 4242,
            has_pool_sample: true,
            pool_root: tmp.as_str().to_string(),
            has_attempt: false,
            mapping_cell: "ordinary-linux".to_string(),
            mapping_root: mapping_fixture("full"),
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        let fail = OpOut {
            ok: false,
            message: "must not be called".to_string(),
        };
        kernel.open_out = fail.clone();
        kernel.load_out = fail.clone();
        kernel.attach_out = fail.clone();
        kernel.detach_out = fail;
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        assert!(kernel.calls.is_empty());
        let session = read_text(&format!("{}/cap/session.json", tmp.as_str()));
        assert!(
            session.contains("\"schema_version\":\"0.3.2\""),
            "{session}"
        );
        let parsed = parse_session(session.as_bytes()).expect("parses");
        assert!(parsed.has_exposure);
        assert_eq!(parsed.exposure.sources.len(), 1);
        // Hookless sessions take no snapshot pairs: no
        // baseline stamp (never a zero that measured
        // nothing) and no "attached" claim in the
        // aggregate scope.
        assert!(!parsed.has_baseline_start_ns);
        assert!(!session.contains("baseline_start_ns"));
        assert_eq!(parsed.q_aggregate.scope, "counter snapshots");
        assert_eq!(parsed.q_aggregate.status, "unavailable");
        // No end cut, no ordinals: the session claims no
        // measurement scope.
        assert!(
            !parsed
                .evidence
                .iter()
                .any(|item| item.source == "measurement_scope"),
            "hookless sessions carry no end-cut scope"
        );
        // Nothing attached: no attach/detach stamps
        // either (the window block keeps the bounds).
        assert!(
            !parsed
                .evidence
                .iter()
                .any(|item| item.source == "attach_ns" || item.source == "detach_ns"),
            "hookless sessions carry no attach stamps"
        );
        let coverage = &parsed.exposure.sources[0];
        assert_eq!(coverage.source_id, "mapping-inventory-scan");
        assert_eq!(coverage.status, "available");
        assert_eq!(coverage.reason, "none");
        assert_eq!(coverage.platform_cell, "ordinary-linux");
        assert_eq!(parsed.exposure.samples.len(), 1);
        let sample = &parsed.exposure.samples[0];
        assert_eq!(sample.sample_id, "mapping-sweep-count");
        assert_eq!(sample.counts.len(), 10);
        for (name, value) in [
            ("dax-extents-measured", 1),
            ("dax-extents-redacted", 0),
            ("dax-extents-unqualified", 0),
            ("mmio-extents-measured", 1),
            ("mmio-extents-redacted", 1),
            ("mmio-extents-unqualified", 0),
        ] {
            assert!(
                sample.counts.contains(&(name.into(), value)),
                "{name} not preserved in the recorded sample"
            );
        }
        let events = read_text(&format!("{}/cap/events.ndjson", tmp.as_str()));
        assert_eq!(count_occurrences(&events, "\"exposure_fact\""), 3);
    }

    #[test]
    fn mapping_dax_device_count_record_and_replay_preserves_unknown() {
        use crate::capture::reader::{default_limits, read_capture};

        for known in [true, false] {
            let tmp = TestDir::create("memveil-dax-count-replay").expect("mkdtemp");
            // An empty fixture root has neither PCI nor DAX sysfs.
            // A valid header lets the evidence reader distinguish
            // absent sources from an unopenable fixture.
            let blind = tmp.path().join("blind");
            std::fs::create_dir(&blind).expect("fixture dir");
            std::fs::write(
                blind.join("meta.txt"),
                "arch=x86_64\nrelease=7.0.0-test\neuid=0\n",
            )
            .expect("fixture header");
            let root = if known {
                mapping_fixture("no-dax")
            } else {
                blind.to_str().expect("utf8").to_string()
            };
            let output = format!("{}/cap", tmp.as_str());
            let cfg = CollectorConfig {
                duration_s: 1,
                max_events_bytes: 134217728,
                output: output.clone(),
                profile_id: "test-profile-1".to_string(),
                pid: 4242,
                has_pool_sample: true,
                pool_root: tmp.as_str().to_string(),
                has_attempt: false,
                mapping_cell: "ordinary-linux".to_string(),
                mapping_root: root,
                ..Default::default()
            };
            let mut kernel = ScriptKernel::new();
            let mut clock = ScriptClock::new();
            clock.add(0);
            let mut signal = ScriptSignal::new();
            signal.add("pending");
            let mut writer = ScriptWriter::new();
            let result = Collector::new(cfg).run(&mut kernel, &mut clock, &mut signal, &mut writer);
            assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
            assert!(kernel.calls.is_empty());

            let replay = read_capture(&output, false, default_limits()).expect("replay capture");
            let sample = replay
                .session
                .exposure
                .samples
                .iter()
                .find(|sample| sample.sample_id == "mapping-sweep-count")
                .expect("mapping sample");
            let dax_count = sample
                .counts
                .iter()
                .find(|(name, _)| name == "dax-devices")
                .map(|(_, count)| *count);
            assert_eq!(dax_count, if known { Some(0) } else { None });
        }
    }

    #[test]
    fn mapping_only_dax_listing_replays_as_independent_retained_count() {
        use crate::analysis::exposure_compare::extract_side_with_readouts;
        use crate::capture::reader::{default_limits, read_capture};
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

        for (case, expected) in [
            ("empty", Some(0)),
            ("one", Some(1)),
            ("missing", None),
            ("failed", None),
        ] {
            let tmp = TestDir::create("memveil-dax-only-replay").expect("mkdtemp");
            let root = tmp.path().join("fixture");
            std::fs::create_dir(&root).expect("fixture dir");
            std::fs::write(
                root.join("meta.txt"),
                "arch=x86_64\nrelease=7.0.0-test\neuid=0\n",
            )
            .expect("fixture header");
            if case != "missing" {
                let dax = root.join("sys/bus/dax/devices");
                std::fs::create_dir_all(&dax).expect("fixture DAX directory");
                if case != "empty" {
                    std::fs::create_dir(dax.join("synthetic-entry")).expect("one inert entry");
                }
                if case == "failed" {
                    // A valid prefix must not become an exact count when
                    // the bounded reader refuses one undecodable name.
                    let name = OsStr::from_bytes(b"synthetic-\xff");
                    std::fs::create_dir(dax.join(name)).expect("unreadable synthetic name");
                }
            }
            let output = tmp.path().join("capture");
            let cfg = CollectorConfig {
                duration_s: 1,
                max_events_bytes: 8 << 20,
                output: output.to_str().expect("utf-8 path").into(),
                profile_id: "synthetic-dax-only".into(),
                has_attempt: false,
                mapping_cell: "ordinary-linux".into(),
                mapping_root: root.to_str().expect("utf-8 root").into(),
                ..Default::default()
            };
            let mut kernel = ScriptKernel::new();
            let mut clock = ScriptClock::new();
            clock.add(100);
            let mut signal = ScriptSignal::new();
            signal.add("pending");
            let mut collector = Collector::new(cfg);
            collector.synthetic_fixture = true;
            let result = collector.run(
                &mut kernel,
                &mut clock,
                &mut signal,
                &mut ScriptWriter::new(),
            );
            assert_eq!(result.exit_code, 0, "{case}: {}", result.diagnostic);
            assert!(kernel.calls.is_empty(), "{case}: no tracing");

            let mut capture = read_capture(
                output.to_str().expect("utf-8 path"),
                false,
                default_limits(),
            )
            .expect("read fresh inert recording");
            while capture.has_more().expect("step sealed stream") {
                let event = capture.next_event().expect("parse sealed record");
                assert!(
                    !event.has_fact,
                    "{case}: a listing must not invent mapping extents"
                );
            }
            assert!(capture.integrity_verified && capture.commitment_verified);
            assert!(capture.session.synthetic);
            let [source] = capture.session.exposure.sources.as_slice() else {
                panic!("one source")
            };
            let [sample] = capture.session.exposure.samples.as_slice() else {
                panic!("one sample")
            };
            assert_eq!(
                source.status,
                if expected.is_some() {
                    "partial"
                } else {
                    "unavailable"
                },
                "{case}"
            );
            assert_eq!(
                source.reason, "no-safe-source",
                "{case}: missing required classes still recorded"
            );
            assert_eq!(
                sample.counts,
                expected
                    .map(|n| vec![("dax-devices".into(), n)])
                    .unwrap_or_default(),
                "{case}"
            );
            assert_eq!(sample.returned, 0, "{case}: listing is not a mapping fact");

            let side = extract_side_with_readouts(&output, "synthetic-dax-only", 0, true)
                .expect("independent committed readout");
            assert!(!side.usable, "{case}");
            let readout =
                side.retained_readout("mapping-inventory-scan/mapping-sweep-count/dax-devices");
            if let Some(count) = expected {
                let (value, evidence) = readout.expect("measured retained count");
                assert_eq!(value, count, "{case}");
                assert!(evidence.synthetic && !evidence.terminal_settled);
                assert_eq!(evidence.source_status, "partial");
                assert_eq!(evidence.scope, "guest-view");
            } else {
                assert_eq!(readout, Err("source-unavailable"), "{case}");
            }
        }
    }

    #[test]
    fn guest_facts_are_read_once_from_the_named_root_and_sealed() {
        use crate::capture::reader::{default_limits, read_capture};
        let tmp = TestDir::create("memveil-guest-facts-run").expect("mkdtemp");
        let root = tmp.path().join("fixture");
        std::fs::create_dir_all(root.join("proc")).expect("fixture dir");
        let header = "arch=x86_64\nrelease=7.0.0-test\neuid=0\n";
        std::fs::write(root.join("meta.txt"), header).expect("header");
        let module = "ena 1 0 - Live 0xffffffffc0a00000\n";
        std::fs::write(root.join("proc/modules"), module).expect("modules");
        for named in [true, false] {
            let output = tmp.path().join(format!("capture-{named}"));
            let root = root.to_str().expect("utf-8 root").to_string();
            let cfg = CollectorConfig {
                duration_s: 1,
                max_events_bytes: 8 << 20,
                output: output.to_str().expect("utf-8 path").into(),
                profile_id: "synthetic-facts".into(),
                has_attempt: false,
                mapping_cell: "ordinary-linux".into(),
                mapping_root: root.clone(),
                guest_facts_root: named.then_some(root),
                ..Default::default()
            };
            let mut clock = ScriptClock::new();
            clock.add(100);
            let mut signal = ScriptSignal::new();
            signal.add("pending");
            let mut collector = Collector::new(cfg);
            collector.synthetic_fixture = true;
            let result = collector.run(
                &mut ScriptKernel::new(),
                &mut clock,
                &mut signal,
                &mut ScriptWriter::new(),
            );
            assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
            let dir = output.to_str().expect("utf-8 path");
            let mut capture = read_capture(dir, false, default_limits()).expect("read");
            while capture.has_more().expect("stream") {
                capture.next_event().expect("record");
            }
            assert!(capture.commitment_verified);
            let facts = capture.session.exposure.guest_facts.clone();
            let modules = facts.map(|facts| facts.modules);
            assert_eq!(modules, named.then(|| vec!["ena".to_string()]));
            let text = std::fs::read_to_string(output.join("session.json")).expect("text");
            assert!(!text.contains("ffffffffc0a"), "no address is stored");
        }
    }

    #[test]
    fn mapping_denied_iomem_partial_row_and_no_facts() {
        // Denied iomem with a clean PCI listing scans
        // partial: the row names access-denied, unknown
        // entry classes stay out of the sample, and no
        // facts persist (PCI contributes counts only).
        let tmp = TestDir::create("memveil-mapping-denied").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 1,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "test-profile-1".to_string(),
            pid: 4242,
            has_pool_sample: true,
            pool_root: tmp.as_str().to_string(),
            has_attempt: false,
            mapping_cell: "ordinary-linux".to_string(),
            mapping_root: mapping_fixture("denied-iomem"),
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        let fail = OpOut {
            ok: false,
            message: "must not be called".to_string(),
        };
        kernel.open_out = fail.clone();
        kernel.load_out = fail.clone();
        kernel.attach_out = fail.clone();
        kernel.detach_out = fail;
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        let session = read_text(&format!("{}/cap/session.json", tmp.as_str()));
        let parsed = parse_session(session.as_bytes()).expect("parses");
        assert!(parsed.has_exposure);
        assert_eq!(parsed.exposure.sources.len(), 1);
        let coverage = &parsed.exposure.sources[0];
        assert_eq!(coverage.source_id, "mapping-inventory-scan");
        assert_eq!(coverage.status, "partial");
        assert_eq!(coverage.reason, "access-denied");
        let sample = &parsed.exposure.samples[0];
        let names: Vec<&str> = sample
            .counts
            .iter()
            .map(|(name, _)| name.as_str())
            .collect();
        assert_eq!(names, vec!["dax-devices", "pci-devices"]);
        let report = crate::model::report::Report {
            synthetic: true,
            has_exposure: true,
            exposure: parsed.exposure.clone(),
            ..Default::default()
        };
        let text = crate::render::render_text(&report, "");
        let json = crate::render::render_json(&report, "");
        for view in [&text, &json] {
            assert!(view.contains("access-denied"));
            assert!(
                !view.contains("-extents-"),
                "unknown extents must not render as zero"
            );
        }
        let events = read_text(&format!("{}/cap/events.ndjson", tmp.as_str()));
        assert_eq!(count_occurrences(&events, "\"exposure_fact\""), 0);
    }

    #[test]
    fn a_mapping_sweep_without_a_label_is_inside_its_window() {
        use crate::capture::mapping_scan::{
            IomemList, MappingInputs, MappingStored, SourceRead, scan,
        };
        let inputs = MappingInputs {
            iomem: SourceRead::Present(IomemList::of("00001000-00002000 : System RAM\n")),
            pci_devices: SourceRead::Present(Vec::new()),
            dax_devices: SourceRead::Absent,
        };
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.mapping = Some(MappingStored {
            scan: Some(scan(&inputs, "cap-1").expect("scans")),
            start_ns: 110,
            end_ns: 150,
            facts: Vec::new(),
            emitted: true,
            residual: "none".to_string(),
        });
        let exposure = collector.assemble().expect("assemble").exposure;
        assert_eq!(exposure.sources[0].status, "available");
        assert!(exposure.samples[0].end_time < exposure.sources[0].window_end_ns);
    }

    #[test]
    fn assemble_mapping_failed_scan_stays_visible() {
        // A stored scan failure assembles an unavailable
        // row (never a silent skip): the residual names
        // the failure and the sample omits all classes.
        use crate::capture::mapping_scan::MappingStored;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.mapping = Some(MappingStored {
            scan: None,
            start_ns: 100,
            end_ns: 200,
            facts: Vec::new(),
            emitted: true,
            residual: "quarantined".to_string(),
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.source_id, "mapping-inventory-scan");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
        assert_eq!(coverage.quality[DETAIL].loss, None);
        assert_eq!(coverage.quality[TERMINAL].status, session.q_terminal.status);
        assert!(session.exposure.samples[0].counts.is_empty());
    }

    #[test]
    fn assemble_mapping_unemitted_downgrades() {
        // Stored facts that never persisted (the closing
        // group failed after the scan) downgrade to an
        // unavailable row, never a silent skip: coverage
        // claims persisted evidence only, and unwritten
        // facts stay visible as quarantined.
        use crate::capture::mapping_scan::{MappingStored, project_facts, read_inputs, scan};
        use crate::platform::reader::open_evidence_reader;
        let reader = open_evidence_reader(&mapping_fixture("full")).expect("open");
        let inputs = read_inputs(&reader);
        let shot = scan(&inputs, "cap-1").expect("scans");
        let facts = project_facts(&shot, 100, 200).expect("projects");
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.mapping = Some(MappingStored {
            scan: Some(shot),
            start_ns: 100,
            end_ns: 200,
            facts,
            emitted: false,
            residual: "quarantined".to_string(),
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.source_id, "mapping-inventory-scan");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
        assert!(session.exposure.samples[0].counts.is_empty());
    }

    #[test]
    fn mapping_records_failure_degrades_like_snapshots() {
        // A fact-append failure rolls the group back and
        // marks the capture errored without voiding it
        // (snapshots precedent): assembly downgrades the
        // row to unavailable/quarantined instead of
        // claiming unwritten facts.
        use crate::capture::live::WriterSource;
        use crate::capture::mapping_scan::{MappingStored, project_facts, read_inputs, scan};
        use crate::platform::reader::open_evidence_reader;
        let tmp = TestDir::create("memveil-mapping-fail").expect("mkdtemp");
        let reader = open_evidence_reader(&mapping_fixture("full")).expect("open");
        let inputs = read_inputs(&reader);
        let shot = scan(&inputs, "cap-1").expect("scans");
        let facts = project_facts(&shot, 100, 200).expect("projects");
        assert!(!facts.is_empty());
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.mapping = Some(MappingStored {
            scan: Some(shot),
            start_ns: 100,
            end_ns: 200,
            facts,
            emitted: false,
            residual: "none".to_string(),
        });
        let mut writer = ScriptWriter::new();
        let created = writer.create(&format!("{}/cap", tmp.as_str()), 1 << 20);
        assert!(created.ok, "{}", created.message);
        // The second append fails: the first fact raised
        // the persisted max, and the rollback must
        // restore every accounting mark.
        writer.append_faults.push(AppendFault {
            at: 2,
            kind: "io".to_string(),
        });
        collector.max_persisted_ts = 50;
        let status = collector.mapping_records(&mut writer);
        assert!(status.is_empty(), "{status}");
        assert_eq!(collector.result_state, "error");
        assert!(collector.closing_error);
        assert_eq!(collector.next_seq, 0);
        assert_eq!(collector.max_persisted_ts, 50);
        let stored = collector.mapping.as_ref().expect("stored");
        assert!(!stored.emitted);
        assert_eq!(stored.residual, "quarantined");
        collector.attach_ns = 100;
        collector.end_ns = 200;
        let session = collector.assemble().expect("assemble");
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
    }

    #[test]
    fn mapping_scan_refusal_quarantines_row() {
        // A refused snapshot (hostile capture id through
        // the direct scan path) stores no scan: emission
        // is vacuous and assembly downgrades to an
        // unavailable/quarantined row instead of
        // claiming or skipping.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        cfg.mapping_root = mapping_fixture("full");
        let mut collector = Collector::new(cfg);
        collector.session_id = "CAPS OR SPACES".to_string();
        let mut clock = ScriptClock::new();
        clock.add(100);
        clock.add(200);
        collector.run_mapping_scan(&mut clock);
        let stored = collector.mapping.as_ref().expect("stored");
        assert!(stored.scan.is_none());
        assert!(stored.facts.is_empty());
        assert!(!stored.emitted);
        assert_eq!(stored.residual, "quarantined");
        let mut writer = ScriptWriter::new();
        let status = collector.mapping_records(&mut writer);
        assert!(status.is_empty(), "{status}");
        assert!(collector.mapping.as_ref().expect("stored").emitted);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        let session = collector.assemble().expect("assemble");
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
    }

    #[test]
    fn closing_mixed_groups_never_nest() {
        // Attempt+mapping closes persist snapshots and
        // facts as sequential groups: the snapshots
        // group ends on success, so the mapping group
        // that follows never nests (the production
        // writer rejects nesting as misuse, which used
        // to void the whole capture here).
        use crate::capture::live::WriterSource;
        use crate::capture::mapping_scan::{MappingStored, project_facts, read_inputs, scan};
        use crate::platform::reader::open_evidence_reader;
        let tmp = TestDir::create("memveil-mixed-groups").expect("mkdtemp");
        let reader = open_evidence_reader(&mapping_fixture("full")).expect("open");
        let inputs = read_inputs(&reader);
        let shot = scan(&inputs, "cap-1").expect("scans");
        let facts = project_facts(&shot, 100, 200).expect("projects");
        assert_eq!(facts.len(), 3);
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.session_id = "cap-1".to_string();
        collector.has_end_cut = true;
        collector.start_vals = vec![0, 0, 0, 0, 0, 0];
        collector.end_vals = vec![5, 500, 5, 500, 0, 0];
        collector.start_pair_ts = 90;
        collector.end_pair_ts = 95;
        collector.mapping = Some(MappingStored {
            scan: Some(shot),
            start_ns: 96,
            end_ns: 99,
            facts,
            emitted: false,
            residual: "none".to_string(),
        });
        let mut writer = ScriptWriter::new();
        let created = writer.create(&format!("{}/cap", tmp.as_str()), 1 << 20);
        assert!(created.ok, "{}", created.message);
        let status = collector.closing_records(&mut writer);
        assert!(status.is_empty(), "{status}");
        assert!(collector.snapshots_present);
        assert!(collector.mapping.as_ref().expect("stored").emitted);
        // Four snapshots plus three facts, all committed.
        assert_eq!(writer.appends, 7);
        assert!(writer.committed_len() > 0);
        // The groups closed: a further begin succeeds.
        assert!(writer.group_begin().ok);
    }

    #[test]
    fn closing_lifetime_cache_and_stream_obey_identical_atomic_output_contracts() {
        use crate::capture::lifetime_resolver::{LT_CREATED, LT_DIR_SHARE, LifetimeObservation};
        use crate::capture::live::WriterSource;
        let tmp = TestDir::create("mv-lifetime-bounded-output").unwrap();
        for (case, n, fault, oversize) in [
            ("small", 2, None, false),
            ("large", 128, None, false),
            ("long-accepted", 2, None, false),
            ("large-rollback", 128, Some("append_failed"), false),
            ("late-encoding-refusal", 128, Some("fatal"), true),
            ("large-fatal", 128, Some("fatal"), false),
        ] {
            let path = format!("{}/{}", tmp.as_str(), case);
            let mut writer = ScriptWriter::new();
            assert!(writer.create(&path, 4 << 20).ok);
            let mut cfg = base_config(&path, 4 << 20);
            cfg.lifetimes_profile = "probe-lifetimes".into();
            let mut c = Collector::new(cfg);
            c.session_id = "cap-bounded".into();
            c.attach_ns = 100;
            for k in 0..n {
                c.lifetimes_data.observations.push(LifetimeObservation {
                    epoch: 1,
                    direction: LT_DIR_SHARE,
                    pages: 1,
                    entry_ns: 100 + k,
                    exit_ns: 101 + k,
                    native_result: 0,
                    token: 1 + k,
                    generation: 1,
                    transition: LT_CREATED,
                    seq: k,
                    ordinal: k,
                    start_page: 0x47000 + 8 * k,
                    stack: 0,
                });
            }
            c.resolve_lifetimes();
            if case == "long-accepted" {
                c.lifetimes_resolved.as_mut().unwrap().facts[1].operation_id = "x".repeat(12_000);
            }
            let facts = c.lifetimes_resolved.as_ref().unwrap().facts.clone();
            assert_eq!(facts.len(), n as usize);
            let mut expected = Vec::new();
            for (seq, f) in facts.iter().enumerate() {
                let mut event = c.fact_envelope("lifetimes:transitions", "fentry_fexit");
                event.source_profile_id = "probe-lifetimes".into();
                event.seq = seq as u64;
                event.ts_ns = f.observed_end;
                event.fact = f.clone();
                expected.extend(crate::model::encode::encode_event_line(&event).unwrap());
            }
            assert_eq!(expected.len() > 64 * 1024, n == 128);
            assert_eq!(c.next_seq, 0);
            if oversize {
                c.lifetimes_resolved
                    .as_mut()
                    .unwrap()
                    .facts
                    .last_mut()
                    .unwrap()
                    .operation_id = "x".repeat(70_000);
            }
            if let Some(kind) = fault {
                writer.append_faults.push(AppendFault {
                    at: 2,
                    kind: kind.into(),
                });
            }
            c.emit_lifetimes_facts(&mut writer);
            if oversize || fault == Some("append_failed") {
                assert!(c.lifetimes_emit_failed);
                assert!(c.lifetimes_resolved.is_none());
                assert_eq!(c.next_seq, 0);
                assert_eq!(c.max_persisted_ts, 0);
                assert_eq!(c.committed_stream.snapshot().events_bytes, 0);
                assert_eq!(writer.committed_len(), 0);
                assert_eq!(writer.appends, if oversize { 0 } else { 2 });
            } else if fault == Some("fatal") {
                assert_eq!(c.result_state, "unfinalizable");
                assert_eq!(c.next_seq, n);
                assert!(c.lifetimes_resolved.is_some());
            } else {
                assert_eq!(c.lifetimes_resolved.as_ref().unwrap().facts, facts);
                assert_eq!(
                    std::fs::read(format!("{path}/events.ndjson")).unwrap(),
                    expected
                );
                assert_eq!(
                    c.committed_stream.snapshot().events_sha256,
                    crate::platform::hash::sha256_hex(&expected)
                );
                assert_eq!(c.next_seq, n);
                assert_eq!(c.committed_stream.snapshot().line_count, n);
                assert_eq!(writer.committed_len(), expected.len() as u64);
            }
        }
    }

    #[test]
    fn open_lifetime_projection_preserves_coverage_and_never_emits_pending_objects() {
        use crate::capture::lifetime_resolver::{LT_CREATED, LT_DIR_SHARE, LifetimeObservation};
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".into();
        cfg.lifetimes_profile = "matrix-lifetimes".into();
        let mut c = Collector::new(cfg);
        c.attach_ns = 100;
        c.end_ns = 220;
        for (i, start) in [99, 110].into_iter().enumerate() {
            c.lifetimes_data.observations.push(LifetimeObservation {
                epoch: 1,
                direction: LT_DIR_SHARE,
                pages: 1,
                entry_ns: start,
                exit_ns: start + 10,
                native_result: 0,
                token: 1 + i as u64,
                generation: 1,
                transition: LT_CREATED,
                seq: i as u64,
                ordinal: i as u64,
                start_page: 0x47000 + 8 * i as u64,
                stack: 0,
            });
        }
        c.assembling_checkpoint = true;
        let uncached = c.assemble().expect("checkpoint");
        assert!(uncached.exposure.objects.is_empty());
        assert_eq!(uncached.exposure.sources.len(), 1);
        assert!(
            uncached
                .evidence
                .iter()
                .any(|e| e.interpretation == "dropped_out_of_window=1")
        );
        c.resolve_lifetimes();
        let cached = c.assemble().expect("cached checkpoint");
        assert_eq!(uncached.exposure, cached.exposure);
        assert_eq!(uncached.evidence, cached.evidence);
        c.assembling_checkpoint = false;
        let closed = c.assemble().expect("close");
        assert_eq!(closed.exposure.objects.len(), 1);
        assert_eq!(c.lifetimes_resolved.as_ref().unwrap().facts.len(), 1);
    }

    /// A collector whose lifetimes window is 1000..9000, with exact sweeps at
    /// both ends that gained `gained` shared pages.
    fn swept_lifetimes(gained: u64, calls: &[(bool, u64, i32, u64)]) -> Collector {
        use crate::capture::direct_map;
        use crate::capture::direct_map::{ClassCounts, TraversalOutcome, TraversalRecord};
        use crate::capture::lifetime_resolver::{
            LT_CREATED, LT_DIR_RESTORE, LT_DIR_SHARE, LifetimeObservation,
        };
        const BASE: u64 = 0xffff_8880_0000_0000;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".into();
        cfg.lifetimes_profile = "matrix-lifetimes".into();
        cfg.census_cell = "sev-snp".into();
        let mut c = Collector::new(cfg);
        c.attach_ns = 900;
        c.lifetimes_open_ns = 1000;
        c.lifetimes_close_ns = 9000;
        c.end_ns = 10_000;
        c.lifetimes_done = true;
        c.lifetimes_counts = vec![0; crate::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS];
        c.lifetimes_base = Some(BASE);
        c.swept = [Some((0, 1000)); 2];
        let sweep = |enc_marked, at: u64, handle: &str| TraversalRecord {
            outcome: TraversalOutcome {
                counts: ClassCounts {
                    slots_4k: 1000,
                    leaves_2m: 0,
                    leaves_1g: 0,
                    unmapped: 0,
                    enc_marked,
                },
                visited_slots: 1000,
                range_slots: 1000,
                gaps: Vec::new(),
                wall_ms: 1,
                complete: true,
                start_ns: at,
                end_ns: at + 100,
                places: Default::default(),
            },
            profile_id: "probe".to_string(),
            platform_cell: "sev-snp".to_string(),
            evidence_id: handle.to_string(),
            gap_evidence: Vec::new(),
        };
        c.direct_map = Some(direct_map::DirectMapStored {
            baseline: Some(sweep(900, 1100, direct_map::TRAVERSAL_BASELINE_HANDLE)),
            close: Some(sweep(
                900 - gained,
                8000,
                direct_map::TRAVERSAL_CLOSE_HANDLE,
            )),
        });
        for (i, (share, slot, pages, at)) in calls.iter().enumerate() {
            let i = i as u64;
            c.lifetimes_data.observations.push(LifetimeObservation {
                epoch: 1,
                direction: if *share { LT_DIR_SHARE } else { LT_DIR_RESTORE },
                pages: *pages,
                entry_ns: *at,
                exit_ns: at + 5,
                native_result: 0,
                token: 1 + i,
                generation: 1,
                transition: LT_CREATED,
                seq: i,
                ordinal: i,
                start_page: (BASE >> 12) + slot,
                stack: 0,
            });
        }
        c
    }

    fn crosscheck_words(session: &Session) -> Vec<&str> {
        session
            .evidence
            .iter()
            .filter(|e| e.item_type == "lifetimes-census-crosscheck")
            .map(|e| e.interpretation.as_str())
            .collect()
    }

    #[test]
    fn page_table_check_counts_pages_not_calls() {
        // One share of four pages, then two returns of two: nothing is left.
        let calls = [
            (true, 8, 4, 2000),
            (false, 8, 2, 3000),
            (false, 10, 2, 3100),
        ];
        for (gained, word) in [(0, "agrees"), (1, "differs")] {
            let mut c = swept_lifetimes(gained, &calls);
            let session = c.assemble().expect("close");
            assert_eq!(crosscheck_words(&session), [word]);
            let sharing = session.exposure.sharing.expect("stored");
            assert!(sharing.complete, "{}", sharing.reason);
            assert_eq!((sharing.shared_pages, sharing.returned_pages), (4, 4));
            assert_eq!(sharing.crosscheck, word);
        }
        // Any lost record, and an open recording, are unknown.
        let mut c = swept_lifetimes(0, &calls);
        c.lifetimes_data.lose();
        assert_eq!(crosscheck_words(&c.assemble().expect("close")), ["unknown"]);
        let mut c = swept_lifetimes(0, &calls);
        c.assembling_checkpoint = true;
        let open = c.assemble().expect("open");
        assert_eq!(crosscheck_words(&open), ["unknown"]);
        assert_eq!(open.exposure.sharing, None);
    }

    #[test]
    fn driver_reload_reads_back_from_the_session() {
        // Order of a real SEV-SNP recording, with synthetic pages: a module
        // shares 4, returns 2 and 2, shares 1 and 3, returns 1; a driver is
        // unloaded (pages shared before the recording) and loaded again.
        let mut calls = vec![
            (true, 0x100, 4, 2000),
            (false, 0x100, 2, 2100),
            (false, 0x102, 2, 2200),
            (true, 0x200, 1, 2300),
            (true, 0x300, 3, 2400),
            (false, 0x301, 1, 2500),
        ];
        for (i, slot) in [0x40, 0x50, 0x60].into_iter().enumerate() {
            calls.push((false, slot, 1, 3000 + 10 * i as u64));
            calls.push((true, slot + 1, 1, 4000 + 10 * i as u64));
        }
        let mut c = swept_lifetimes(3, &calls);
        c.session_id = "cap-900-4242".to_string();
        c.stop_reason = "duration".to_string();
        let mut session = c.assemble().expect("close");
        session.integrity = c.committed_stream.snapshot();
        session.has_commitment = true;
        let text = crate::model::encode::encode_session(&session).expect("encodes");
        let back = parse_session(text.as_bytes()).expect("parses");
        let sharing = back.exposure.sharing.expect("stored");
        assert!(sharing.complete, "{}", sharing.reason);
        let left = |r: &crate::model::sharing::SharedRange| r.pages - r.returned_pages;
        let module: u64 = sharing.ranges[..3].iter().map(left).sum();
        let driver: u64 = sharing.ranges[3..].iter().map(left).sum();
        assert_eq!((module, driver, sharing.ranges.len()), (3, 3, 6));
        assert_eq!(sharing.returned_unseen_pages, 3);
        assert_eq!(sharing.crosscheck, "agrees");
        assert_eq!(sharing.crosscheck_pages, Some(0));
    }

    #[test]
    fn both_sweeps_lie_inside_the_lifetimes_window() {
        use crate::capture::lifetimes::{FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS};
        let twin = QRun::base("lifetimes-order");
        let tmp = TestDir::create("memveil-lifetimes-order").expect("mkdtemp");
        let mut cfg = twin.config(&tmp);
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".to_string();
        cfg.lifetimes_profile = "matrix-lifetimes".to_string();
        cfg.census_cell = "sev-snp".to_string();
        cfg.direct_map_root = format!("{}/no-such-root", tmp.as_str());
        let mut collector = Collector::new(cfg);
        let result = collector.run_with_journal(
            &mut twin.kernel(),
            &mut SilentJournal,
            &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
            &mut NativeDma::new(),
            &mut NativeBuffers::new(),
            &mut twin.clock(),
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        let stored = collector.direct_map.as_ref().expect("both sweeps ran");
        let first = &stored.baseline.as_ref().expect("opening").outcome;
        let last = &stored.close.as_ref().expect("closing").outcome;
        assert!(collector.lifetimes_open_ns != 0, "{}", result.diagnostic);
        assert!(collector.lifetimes_open_ns <= first.start_ns);
        assert!(collector.detach_ns <= last.start_ns);
        assert!(last.end_ns <= collector.lifetimes_close_ns);
    }

    #[test]
    fn events_keep_coming_during_the_closing_sweep_and_none_is_omitted() {
        use crate::capture::lifetimes::{FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS};
        let mut twin = QRun::base("sweep-busy");
        twin.polls = vec![(timeout_poll(), 300)];
        twin.clock_step = 50_000_000;
        let tmp = TestDir::create("memveil-sweep-busy").expect("mkdtemp");
        let mut cfg = twin.config(&tmp);
        cfg.duration_s = 1;
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".to_string();
        cfg.lifetimes_profile = "matrix-lifetimes".to_string();
        cfg.census_cell = "sev-snp".to_string();
        cfg.direct_map_root = format!("{}/no-such-root", tmp.as_str());
        let mut clock = twin.clock();
        let mut kernel = twin.kernel();
        kernel.arrivals = Some((clock.shared_reads.clone(), 0));
        let mut collector = Collector::new(cfg);
        collector.run_with_journal(
            &mut kernel,
            &mut SilentJournal,
            &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
            &mut NativeDma::new(),
            &mut NativeBuffers::new(),
            &mut clock,
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        assert!(kernel.arrivals.is_none(), "detached");
        assert_eq!(collector.stop_drained, 0);
        assert_eq!(collector.duration_omitted, 0);
        assert!(collector.direct_map.expect("swept").close.is_some());
    }

    #[test]
    fn many_calls_are_read_while_recording_and_at_the_end() {
        use crate::capture::lifetimes::{
            FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS, LT_CNT_EMITTED, LifetimesKernel,
        };
        use memveil_ebpf_common::{Lifetime, MV_LT_DIR_SHARE, MV_LT_LIVE};
        let records = |count: u64| -> Vec<Lifetime> {
            (0..count)
                .map(|i| Lifetime {
                    transition: MV_LT_LIVE,
                    dir: MV_LT_DIR_SHARE,
                    seq: i,
                    entry_ns: 10 + i,
                    exit_ns: 11 + i,
                    token: 1 + i,
                    generation: 1,
                    epoch: 1,
                    pages: 1,
                    result: 0,
                    start_page: 0x1000 + 2 * i,
                    stack: 0,
                })
                .collect()
        };
        let fixture = |count: u64| {
            let mut counters = vec![0; LIFETIMES_NATIVE_COUNTERS];
            counters[LT_CNT_EMITTED] = count;
            let mut out = FixtureLifetimes::new(records(count), counters);
            assert!(out.prepare(&[]).ok);
            out
        };
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.has_attempt = false;
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".into();
        cfg.duration_s = 1;
        // While recording: two rounds are enough for a hundred records.
        let mut c = Collector::new(cfg.clone());
        c.attach_ns = 1;
        c.checkpoint_next_ns = u64::MAX;
        c.checkpoint_next_seq = u64::MAX;
        let mut clock = ScriptClock::new();
        clock.add(1000);
        clock.step = 1000;
        let mut signal = ScriptSignal::new();
        signal.add("none");
        signal.add("none");
        signal.add("pending");
        c.poll_loop_with_journal(
            &mut ScriptKernel::new(),
            &mut SilentJournal,
            &mut fixture(100),
            &mut NativeDma::new(),
            &mut NativeBuffers::new(),
            &mut clock,
            &mut signal,
            &mut ScriptWriter::new(),
        );
        assert_eq!(c.lifetimes_data.observations.len(), 100);
        // At the end: more than ten thousand wait.
        let mut c = Collector::new(cfg);
        c.attach_ns = 1;
        c.close_lifetimes(&mut fixture(12_000), &mut clock, &mut ScriptWriter::new());
        assert_eq!(c.lifetimes_data.observations.len(), 12_000);
        assert!(c.lifetimes_close.ok() && !c.lifetimes_data.transport_loss);
    }

    #[test]
    fn a_quiet_close_does_not_wait() {
        use crate::capture::lifetimes::{
            FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS, LifetimesCounters, LifetimesKernel,
            LifetimesPoll,
        };
        struct Waited(FixtureLifetimes, bool);
        impl LifetimesKernel for Waited {
            fn prepare(&mut self, block: &[u8]) -> OpOut {
                self.0.prepare(block)
            }
            fn attach(&mut self) -> OpOut {
                self.0.attach()
            }
            fn control(&mut self, block: &[u8]) -> OpOut {
                self.0.control(block)
            }
            fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
                self.1 |= timeout_ms > 0;
                self.0.poll(timeout_ms)
            }
            fn counters(&mut self) -> LifetimesCounters {
                self.0.counters()
            }
            fn detach(&mut self) -> OpOut {
                self.0.detach()
            }
            fn close(&mut self) -> OpOut {
                self.0.close()
            }
        }
        let mut c = swept_lifetimes(0, &[]);
        let quiet = FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]);
        let mut kernel = Waited(quiet, false);
        let mut clock = ScriptClock::new();
        clock.add(1000);
        clock.step = 1000;
        assert!(kernel.prepare(&[0; 48]).ok && kernel.attach().ok);
        c.close_lifetimes(&mut kernel, &mut clock, &mut ScriptWriter::new());
        assert!(c.lifetimes_close.ok());
        assert!(
            !kernel.1,
            "calls that start while it waits are no part of this"
        );
    }

    #[test]
    fn an_exit_without_an_entry_is_not_called_lost() {
        let mut c = swept_lifetimes(0, &[]);
        c.lifetimes_data.transport_loss = true;
        assert_eq!(c.sharing().reason, "call-start-unknown");
        assert_eq!(c.sharing().crosscheck_reason, "call-start-unknown");
        c.lifetimes_data.lose();
        assert_eq!(c.sharing().reason, "records-lost");
        c.lifetimes_counts[crate::capture::lifetimes::LT_CNT_RANGE_EXHAUSTION] = 1;
        assert_eq!(c.sharing().reason, "table-full");
    }

    #[test]
    fn a_stopped_or_late_opening_sweep_is_never_compared() {
        use crate::capture::direct_map::TraversalOutcome;
        for reason in ["stopped", "over-budget"] {
            let mut c = swept_lifetimes(0, &[(true, 8, 4, 2000)]);
            let opening = &mut c.direct_map.as_mut().unwrap().baseline;
            opening.as_mut().unwrap().outcome = TraversalOutcome::refused(reason, 1100, 1200);
            let sharing = c.sharing();
            assert_eq!(sharing.crosscheck, "unknown");
            assert_eq!(sharing.crosscheck_reason, "sweep-incomplete");
            // The calls stand alone: only the first reading names the slots.
            assert_eq!(sharing.shared_pages, 4);
        }
    }

    #[test]
    fn a_ring_that_overflowed_during_a_sweep_is_lost_records() {
        use crate::capture::lifetimes::{
            LIFETIMES_NATIVE_COUNTERS, LT_CNT_RING_DROPS, LifetimesCounters,
        };
        let mut c = swept_lifetimes(0, &[]);
        let mut values = vec![0; LIFETIMES_NATIVE_COUNTERS];
        values[LT_CNT_RING_DROPS] = 1;
        c.lifetimes_data
            .fold_counters(&LifetimesCounters { ok: true, values });
        let sharing = c.sharing();
        assert!(!sharing.complete);
        assert_eq!(sharing.reason, "records-lost");
        assert_eq!(sharing.crosscheck, "unknown");
    }

    #[test]
    fn assemble_mapping_checkpoint_says_unended() {
        // A checkpoint has no stored scan yet: an unavailable
        // row says so, and no number stands beside it.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.assembling_checkpoint = true;
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        assert_unended(&session, &session.exposure.sources[0]);
    }

    #[test]
    fn assemble_context_failed_resample_stays_visible() {
        // A stored resample failure assembles an
        // unavailable row (never a silent skip): the
        // residual names the failure and the sample
        // omits all classes.
        use crate::capture::exposure_context_scan::ContextStored;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.context = Some(ContextStored {
            scan: None,
            start_ns: 100,
            end_ns: 200,
            facts: Vec::new(),
            emitted: true,
            residual: "quarantined".to_string(),
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.source_id, "egress-controls");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
        assert_eq!(coverage.quality[DETAIL].loss, None);
        assert_eq!(coverage.quality[TERMINAL].status, session.q_terminal.status);
        assert!(session.exposure.samples[0].counts.is_empty());
    }

    #[test]
    fn assemble_context_unemitted_downgrades() {
        // Stored facts that never persisted (the closing
        // group failed after the resample) downgrade to
        // an unavailable row, never a silent skip:
        // coverage claims persisted evidence only, and
        // unwritten facts stay visible as quarantined.
        use crate::capture::exposure_context_scan::{
            ContextStored, classify_tick, project_facts, read_inputs, scan_ticks,
        };
        use crate::platform::reader::open_evidence_reader;
        let reader = open_evidence_reader(&context_fixture("full")).expect("open");
        let outcome = classify_tick(&read_inputs(&reader), 0);
        let record = crate::capture::exposure_context_scan::TickRecord {
            tick: 0,
            ts_ns: 100,
            swap_pages: None,
            samples: outcome.samples,
            skipped: outcome.skipped,
            skipped_controls: outcome.skipped_controls,
            missing_controls: outcome.missing_controls,
            dropped: outcome.dropped,
            bounded: outcome.bounded,
        };
        let shot = scan_ticks(&[record], "cap-1", false).expect("scans");
        let facts = project_facts(&shot).expect("projects");
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.context = Some(ContextStored {
            scan: Some(shot),
            start_ns: 100,
            end_ns: 200,
            facts,
            emitted: false,
            residual: "quarantined".to_string(),
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.source_id, "egress-controls");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
        assert!(session.exposure.samples[0].counts.is_empty());
    }

    #[test]
    fn assemble_context_checkpoint_says_unended() {
        // A checkpoint has no stored scan yet: an unavailable
        // row says so, and no number stands beside it.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.assembling_checkpoint = true;
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        assert_unended(&session, &session.exposure.sources[0]);
    }

    #[test]
    fn context_schedule_samples_open_resample_close() {
        // The admitted cell samples at open, resamples
        // on the one-second cadence, and closes the
        // span: ticks count whole elapsed seconds and
        // the stored facts carry per-tick intervals.
        use crate::capture::collector::script::ScriptClock;
        use crate::capture::exposure_context_scan::RESAMPLE_INTERVAL_NS;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(1_000_000_000);
        collector.sample_context_open(&mut clock);
        assert_eq!(collector.context_records.len(), 1);
        assert_eq!(collector.context_records[0].tick, 0);
        assert_eq!(collector.context_records[0].samples.len(), 5);
        assert_eq!(
            collector.context_next_ts,
            1_000_000_000 + RESAMPLE_INTERVAL_NS
        );
        // Before the cadence: no resample.
        collector.maybe_sample_context(1_500_000_000);
        assert_eq!(collector.context_records.len(), 1);
        // On the cadence: tick 2 (tick 1 never fired, so
        // the reader will span it as an explicit gap).
        collector.maybe_sample_context(3_000_000_000);
        assert_eq!(collector.context_records.len(), 2);
        assert_eq!(collector.context_records[1].tick, 2);
        let mut clock = ScriptClock::new();
        clock.add(4_000_000_000);
        collector.session_id = "cap-1".to_string();
        collector.run_context_close(&mut clock);
        let stored = collector.context.as_ref().expect("stored");
        assert_eq!(stored.start_ns, 1_000_000_000);
        assert_eq!(stored.end_ns, 4_000_000_000);
        let shot = stored.scan.as_ref().expect("scan");
        assert_eq!(shot.residual, "no-safe-source");
        assert_eq!(shot.context.gaps.len(), 1);
        assert_eq!(
            (shot.context.gaps[0].from_tick, shot.context.gaps[0].to_tick),
            (0, 2)
        );
        assert_eq!(stored.facts.len(), 15);
        assert_eq!(stored.facts[0].observed_start, 1_000_000_000);
        assert_eq!(stored.facts[10].observed_start, 4_000_000_000);
    }

    #[test]
    fn context_alone_stores_the_block_stack_facts_and_count() {
        use crate::capture::block_facts::BlockReading;
        use crate::capture::collector::script::{ScriptClock, ScriptWriter};
        use crate::platform::block_stack::{BlockStack, Consumer, Protection};
        let tmp = TestDir::create("memveil-context-block").expect("mkdtemp");
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        collector.session_id = "cap-1".to_string();
        collector.attach_ns = 1;
        collector.end_ns = 4_000_000_000;
        let mut clock = ScriptClock::new();
        clock.add(1_000_000_000);
        collector.sample_context_open(&mut clock);
        collector.context_block = Some(BlockReading {
            ts_ns: 1_000_000_000,
            stack: BlockStack {
                consumers: vec![Consumer {
                    role: "root",
                    fstype: "ext4".to_string(),
                    device: "sda1".to_string(),
                    protection: Protection::Plain,
                }],
                ..BlockStack::default()
            },
        });
        clock.add(4_000_000_000);
        collector.run_context_close(&mut clock);
        let mut writer = ScriptWriter::new();
        let created = writer.create(&format!("{}/cap", tmp.as_str()), 1 << 20);
        assert!(created.ok, "{}", created.message);
        assert_eq!(collector.context_records(&mut writer), "");
        let kinds = collector.context_facts();
        assert_eq!(
            kinds.last().expect("facts").kind,
            "block-root-plain-ext4-sda1"
        );
        let session = collector.assemble().expect("assemble");
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|s| s.sample_id == "block-stack-count")
            .expect("block sample");
        assert!(sample.counts.contains(&("block-plain".to_string(), 1)));
    }

    #[test]
    fn context_close_advances_past_same_second_tick() {
        // The close sample may land in its predecessor's
        // second: the close tick advances past it so
        // sample handles stay unique, while the observed
        // interval keeps the exact read time.
        use crate::capture::collector::script::ScriptClock;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(1_000_000_000);
        collector.sample_context_open(&mut clock);
        let mut clock = ScriptClock::new();
        clock.add(1_500_000_000);
        collector.session_id = "cap-1".to_string();
        collector.run_context_close(&mut clock);
        let stored = collector.context.as_ref().expect("stored");
        let shot = stored.scan.as_ref().expect("scan");
        assert_eq!(shot.residual, "no-safe-source");
        assert_eq!(shot.tick_ts, vec![(0, 1_000_000_000), (1, 1_500_000_000)]);
        assert_eq!(stored.facts.len(), 10);
        assert_eq!(stored.facts[5].operation_id, "egress-sample-1");
        assert_eq!(stored.facts[5].observed_start, 1_500_000_000);
    }

    #[test]
    fn context_journal_only_skips() {
        // Journal-only captures record no context rows:
        // open, resample, and close all skip.
        use crate::capture::collector::script::ScriptClock;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        cfg.journal_only = true;
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(1000);
        collector.sample_context_open(&mut clock);
        collector.maybe_sample_context(2_000_001_000);
        collector.run_context_close(&mut clock);
        assert!(collector.context_records.is_empty());
        assert!(collector.context.is_none());
    }

    #[test]
    fn context_resample_cap_stops_bounded() {
        // Resampling stops once the held samples plus a
        // worst-case resample and close tick would
        // exceed the reader bound: the stop marks
        // bounded and the close sample still fits.
        use crate::capture::exposure_context_scan::{MAX_CONTEXT_SAMPLES, MAX_TICK_SAMPLES};
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        collector
            .context_records
            .push(crate::capture::exposure_context_scan::TickRecord {
                tick: 0,
                ts_ns: 1000,
                swap_pages: None,
                samples: Vec::new(),
                skipped: 0,
                skipped_controls: Vec::new(),
                missing_controls: Vec::new(),
                dropped: 0,
                bounded: false,
            });
        collector.context_next_ts = 1000;
        collector.context_samples = (MAX_CONTEXT_SAMPLES - 2 * MAX_TICK_SAMPLES + 1) as u64;
        collector.maybe_sample_context(2_000_001_000);
        assert!(collector.context_outer_bounded);
        assert_eq!(collector.context_records.len(), 1);
        assert_eq!(
            collector.context_samples as usize,
            MAX_CONTEXT_SAMPLES - 2 * MAX_TICK_SAMPLES + 1
        );
    }

    #[test]
    fn context_skipped_ticks_stay_bounded() {
        // A fully skipped tick adds zero samples and
        // still appends a record, so the sample cap never
        // trips: repeated failures must bound retained
        // ticks as well, preserving the close slot,
        // instead of growing the vector for the full
        // requested duration.
        use crate::capture::collector::script::ScriptClock;
        use crate::capture::exposure_context_scan::MAX_CONTEXT_SAMPLES;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = "/nonexistent-context-root".to_string();
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(1000);
        collector.sample_context_open(&mut clock);
        assert_eq!(collector.context_records.len(), 1);
        assert!(collector.context_records[0].samples.is_empty());
        let mut now = 1000u64;
        for _ in 0..(MAX_CONTEXT_SAMPLES + 10) {
            now += 1_000_000_000;
            collector.maybe_sample_context(now);
        }
        assert!(
            collector.context_outer_bounded,
            "repeated skipped ticks must trip the bound"
        );
        assert!(
            collector.context_records.len() < MAX_CONTEXT_SAMPLES,
            "records {} exceed the bound",
            collector.context_records.len()
        );
    }

    #[test]
    fn context_gap_boundaries_stop_bounded_within_replay() {
        // Alternating covered and missed resamples grow one
        // gap per live control every two ticks, far below
        // the sample and tick caps. Sampling must stop
        // bounded with room for the close tick's own gaps,
        // so the two persisted counters per gap still fit
        // alongside the fixed and optional context counters.
        use crate::capture::collector::script::ScriptClock;
        use crate::capture::exposure_context_scan::{
            MAX_CONTEXT_GAPS, MAX_CONTEXT_SAMPLES, MAX_NEW_GAPS_PER_TICK, MAX_TICK_SAMPLES,
            derive_gaps,
        };
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(1000);
        collector.sample_context_open(&mut clock);
        assert_eq!(collector.context_records.len(), 1);
        let open = 1000u64;
        for tick in 1..1400u64 {
            if tick % 2 == 1 {
                collector.cfg.context_root = "/nonexistent-context-root".to_string();
            } else {
                collector.cfg.context_root = context_fixture("full");
            }
            collector.maybe_sample_context(open + tick * 1_000_000_000);
            if collector.context_outer_bounded {
                break;
            }
        }
        assert!(
            collector.context_outer_bounded,
            "alternating resamples must trip the gap bound"
        );
        assert!(
            collector.context_samples + 2 * MAX_TICK_SAMPLES as u64 <= MAX_CONTEXT_SAMPLES as u64,
            "the sample cap did not stop this scenario"
        );
        assert!(
            collector.context_records.len() + 1 < MAX_CONTEXT_SAMPLES,
            "the tick cap did not stop this scenario"
        );
        let gaps = derive_gaps(&collector.context_records);
        let reserve = MAX_NEW_GAPS_PER_TICK;
        assert!(
            gaps.len() + reserve <= MAX_CONTEXT_GAPS,
            "the close tick keeps its gap reserve: {} spans",
            gaps.len()
        );
        assert!(
            gaps.len() + 2 * reserve > MAX_CONTEXT_GAPS,
            "the next full gap tick would eat into the close reserve: {} spans",
            gaps.len()
        );
    }

    #[test]
    fn context_close_refusal_quarantines_row() {
        // A refused snapshot (hostile session id through
        // the direct close path) stores no scan:
        // emission is vacuous and assembly downgrades to
        // an unavailable/quarantined row instead of
        // claiming or skipping.
        use crate::capture::collector::script::ScriptClock;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        collector.session_id = "CAPS OR SPACES".to_string();
        let mut clock = ScriptClock::new();
        clock.add(100);
        clock.add(200);
        collector.run_context_close(&mut clock);
        let stored = collector.context.as_ref().expect("stored");
        assert!(stored.scan.is_none());
        assert!(stored.facts.is_empty());
        assert!(!stored.emitted);
        assert_eq!(stored.residual, "quarantined");
        collector.attach_ns = 100;
        collector.end_ns = 200;
        let session = collector.assemble().expect("assemble");
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
    }

    #[test]
    fn context_records_failure_degrades_like_snapshots() {
        // A fact-append failure rolls the group back and
        // marks the capture errored without voiding it
        // (snapshots precedent): assembly downgrades the
        // row to unavailable/quarantined instead of
        // claiming unwritten facts.
        use crate::capture::exposure_context_scan::{
            ContextStored, classify_tick, project_facts, read_inputs, scan_ticks,
        };
        use crate::platform::reader::open_evidence_reader;
        let tmp = TestDir::create("memveil-context-fail").expect("mkdtemp");
        let reader = open_evidence_reader(&context_fixture("full")).expect("open");
        let outcome = classify_tick(&read_inputs(&reader), 0);
        let record = crate::capture::exposure_context_scan::TickRecord {
            tick: 0,
            ts_ns: 100,
            swap_pages: None,
            samples: outcome.samples,
            skipped: outcome.skipped,
            skipped_controls: outcome.skipped_controls,
            missing_controls: outcome.missing_controls,
            dropped: outcome.dropped,
            bounded: outcome.bounded,
        };
        let shot = scan_ticks(&[record], "cap-1", false).expect("scans");
        let facts = project_facts(&shot).expect("projects");
        assert!(!facts.is_empty());
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.context = Some(ContextStored {
            scan: Some(shot),
            start_ns: 100,
            end_ns: 200,
            facts,
            emitted: false,
            residual: "no-safe-source".to_string(),
        });
        let mut writer = ScriptWriter::new();
        let created = writer.create(&format!("{}/cap", tmp.as_str()), 1 << 20);
        assert!(created.ok, "{}", created.message);
        // The second append fails: the first fact raised
        // the persisted max, and the rollback must
        // restore every accounting mark.
        writer.append_faults.push(AppendFault {
            at: 2,
            kind: "io".to_string(),
        });
        collector.max_persisted_ts = 50;
        let status = collector.context_records(&mut writer);
        assert!(status.is_empty(), "{status}");
        assert_eq!(collector.result_state, "error");
        assert!(collector.closing_error);
        assert_eq!(collector.next_seq, 0);
        assert_eq!(collector.max_persisted_ts, 50);
        let stored = collector.context.as_ref().expect("stored");
        assert!(!stored.emitted);
        assert_eq!(stored.residual, "quarantined");
        collector.attach_ns = 100;
        collector.end_ns = 200;
        let session = collector.assemble().expect("assemble");
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
    }

    #[test]
    fn assemble_attempt_capability_does_not_report_unselected_hooks() {
        let mut cfg = CollectorConfig {
            profile_id: "attempt-fixture-profile".to_string(),
            grade: "admitted".to_string(),
            ..Default::default()
        };
        let ordinary = Collector::new(cfg.clone())
            .assemble()
            .expect("ordinary session");
        assert_eq!(ordinary.cap_bounce_attempts.status, "partial");
        assert_eq!(
            ordinary.cap_bounce_attempts.hooks,
            ["swiotlb:swiotlb_bounced"]
        );
        assert!(ordinary.cap_bounce_attempts.has_profile_id);
        assert_eq!(
            ordinary.cap_bounce_attempts.profile_id,
            "attempt-fixture-profile"
        );
        assert!(ordinary.cap_bounce_attempts.has_grade);
        cfg.has_attempt = false;
        let exposure = Collector::new(cfg)
            .assemble()
            .expect("exposure-only session");
        assert_eq!(exposure.cap_bounce_attempts.status, "unavailable");
        assert!(exposure.cap_bounce_attempts.hooks.is_empty());
        assert!(!exposure.cap_bounce_attempts.has_profile_id);
        assert!(!exposure.cap_bounce_attempts.has_grade);
    }

    #[test]
    fn assemble_sweep_counts_ran_channels_only() {
        // Attempt ran (5 events) without lifecycle: attempts
        // are present while bounced bytes stay unobserved
        // (requested bytes are never a substitute) and
        // lifecycle/copy classes stay unknown. The pool
        // halves come from the final sample; loss is
        // unobserved without final stats.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.persisted_attempt = 5;
        collector.pool_final = crate::capture::pools::NormalizedPoolSample {
            pool_id: "default".to_string(),
            has_used_bytes: true,
            used_bytes: 1024,
            has_capacity_bytes: true,
            capacity_bytes: 4096,
            unit: "bytes".to_string(),
            allocator: "swiotlb".to_string(),
            has_unit_bytes: true,
            unit_bytes: 2048,
            has_hiwater_bytes: false,
            hiwater_bytes: 0,
            reason: String::new(),
            notes: String::new(),
        };
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.status, "partial");
        assert_eq!(coverage.platform_cell, "ordinary-linux");
        // Loss legs never resolved (no end cut, no final
        // stats): the sweep claims no zero.
        assert_eq!(coverage.quality[DETAIL].loss, None);
        // The census terminal copies the session terminal,
        // never better than the capture proved.
        assert_eq!(coverage.quality[TERMINAL].status, session.q_terminal.status);
        let bytes = &session.exposure.samples[0];
        assert_eq!(bytes.units, "bytes");
        assert_eq!(bytes.returned, 2);
        assert!(!bytes.counts.iter().any(|(name, _)| name == "bounced-bytes"));
        assert!(
            !bytes
                .counts
                .iter()
                .any(|(name, _)| name == "pool-hiwater-bytes")
        );
        let counts = &session.exposure.samples[1];
        assert_eq!(counts.units, "count");
        assert!(
            counts
                .counts
                .iter()
                .any(|(name, value)| name == "bounce-attempts" && *value == 5)
        );
        assert!(
            !counts
                .counts
                .iter()
                .any(|(name, _)| name == "copies-observed")
        );
    }

    #[test]
    fn assemble_sweep_bounced_bytes_need_slot_successes() {
        // Lifecycle ran with two successful slot
        // allocations: bounced bytes sum their sizes, not
        // requested bytes. Overflow latches the sum to
        // unobserved with the overflow flag.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.has_attempt = true;
        cfg.has_lifecycle = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.persisted_attempt = 5;
        collector.persisted_map = 3;
        collector.persisted_map_ok = 2;
        collector.persisted_bounced_bytes = 7000;
        let session = collector.assemble().expect("assemble");
        let bytes = &session.exposure.samples[0];
        assert!(
            bytes
                .counts
                .iter()
                .any(|(name, value)| name == "bounced-bytes" && *value == 7000)
        );

        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.has_attempt = true;
        cfg.has_lifecycle = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.persisted_attempt = 5;
        collector.persisted_map = 3;
        collector.persisted_map_ok = 2;
        collector.bounced_overflowed = true;
        let session = collector.assemble().expect("assemble");
        let bytes = &session.exposure.samples[0];
        assert!(!bytes.counts.iter().any(|(name, _)| name == "bounced-bytes"));
    }

    fn run_timer_case(
        tmp: &TestDir,
        pool_root: &str,
        has_pool: bool,
        vals: Vec<u64>,
        step: u64,
        duration_s: u64,
        timeouts: i64,
    ) -> TimerCase {
        let cfg = CollectorConfig {
            duration_s,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "pool-timer-probe".to_string(),
            pid: 4242,
            has_pool_sample: has_pool,
            pool_root: pool_root.to_string(),
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), timeouts);
        zeros(&mut kernel, 5, 4);
        let mut clock = ScriptClock::new();
        clock.step = step;
        for v in vals {
            clock.add(v);
        }
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        TimerCase {
            exit_code: result.exit_code,
            end_reason: result.end_reason,
            events: read_text(&format!("{}/cap/events.ndjson", tmp.as_str())),
            session: read_text(&format!("{}/cap/session.json", tmp.as_str())),
        }
    }

    #[test]
    fn periodic_cadence() {
        // The baseline persists at startup, then three dwell
        // iterations past the 1s cadence persist three
        // mid-stream samples ahead of the closing set: the file
        // stays chronological (baseline, periodic, final).
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let base = 1000000000u64;
        let dwells = vec![base + 1500000000, base + 2500000000, base + 3500000000];
        let c = run_timer_case(
            &tmp,
            &pool_fixture("debugfs-ok"),
            true,
            clock_vals(&dwells),
            1000000,
            60,
            120,
        );
        assert_eq!(c.exit_code, 0);
        assert_eq!(c.end_reason, "duration");
        let want = vec![
            "pool_sample",
            "pool_sample",
            "pool_sample",
            "pool_sample",
            "counter_snapshot",
            "counter_snapshot",
            "counter_snapshot",
            "counter_snapshot",
            "pool_sample",
        ];
        let got = kinds(&c.events);
        assert_eq!(got, want);
        // Fixture halves land on every sample, baseline first.
        assert_eq!(count_occurrences(&c.events, "\"used_bytes\":\"24576\""), 5);
        assert_eq!(
            count_occurrences(&c.events, "\"capacity_bytes\":\"67108864\""),
            5
        );
        assert_eq!(
            count_occurrences(&c.events, "\"pool_id\":\"swiotlb-default\""),
            5
        );
        // Periodic samples carry their scripted fire times.
        assert_eq!(count_occurrences(&c.events, "\"ts_ns\":\"2500000000\""), 1);
        assert_eq!(count_occurrences(&c.events, "\"ts_ns\":\"3500000000\""), 1);
        assert_eq!(count_occurrences(&c.events, "\"ts_ns\":\"4500000000\""), 1);
        assert!(c.session.contains("3 periodic samples"));
    }

    #[test]
    fn no_dwell_no_periodic() {
        // Without dwell the cadence never fires: the startup
        // baseline plus the closing final stand alone and the
        // session says zero.
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let c = run_timer_case(
            &tmp,
            &pool_fixture("debugfs-ok"),
            true,
            clock_vals(&[]),
            1000000,
            60,
            120,
        );
        assert_eq!(c.exit_code, 0);
        assert_eq!(c.end_reason, "duration");
        let want = vec![
            "pool_sample",
            "counter_snapshot",
            "counter_snapshot",
            "counter_snapshot",
            "counter_snapshot",
            "pool_sample",
        ];
        assert_eq!(kinds(&c.events), want);
        assert!(c.session.contains("0 periodic samples"));
    }

    #[test]
    fn denied_periodic_unavailable() {
        // A denied used counter persists a null used half beside
        // live capacity mid-stream too; the run still succeeds,
        // stays partial, and names the first read failure.
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let base = 1000000000u64;
        let dwells = vec![base + 1500000000, base + 2500000000];
        let c = run_timer_case(
            &tmp,
            &pool_fixture("debugfs-denied"),
            true,
            clock_vals(&dwells),
            1000000,
            60,
            120,
        );
        assert_eq!(c.exit_code, 0);
        assert_eq!(c.end_reason, "duration");
        assert_eq!(count_occurrences(&c.events, "\"kind\":\"pool_sample\""), 4);
        assert_eq!(count_occurrences(&c.events, "\"used_bytes\":null"), 4);
        assert_eq!(
            count_occurrences(&c.events, "\"capacity_bytes\":\"67108864\""),
            4
        );
        assert!(c.session.contains("2 periodic samples"));
        assert!(c.session.contains("first read failure: denied"));
    }

    #[test]
    fn no_pool_config_no_timer() {
        // Dwell without pool configuration samples nothing.
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let base = 1000000000u64;
        let dwells = vec![base + 1500000000, base + 2500000000, base + 3500000000];
        let c = run_timer_case(
            &tmp,
            &pool_fixture("debugfs-ok"),
            false,
            clock_vals(&dwells),
            1000000,
            60,
            120,
        );
        assert_eq!(c.exit_code, 0);
        assert_eq!(c.end_reason, "duration");
        let want = vec![
            "counter_snapshot",
            "counter_snapshot",
            "counter_snapshot",
            "counter_snapshot",
        ];
        assert_eq!(kinds(&c.events), want);
        assert!(c.session.contains("No pool source in this capture"));
    }

    fn capped_collector(pool_root: &str) -> Collector {
        let cfg = CollectorConfig {
            has_pool_sample: true,
            pool_root: pool_root.to_string(),
            ..Default::default()
        };
        let mut coll = Collector::new(cfg);
        coll.pool_periodic = 4096;
        coll.pool_periodic_capped = true;
        coll.pool_next_ts = 1000000000;
        coll
    }

    fn drive_tick(coll: &mut Collector, writer: &mut ScriptWriter, now: u64) -> String {
        let mut clock = ScriptClock::new();
        clock.add(now);
        coll.maybe_sample_pool(&mut clock, writer, now)
    }

    fn pool_writer(tmp: &TestDir) -> ScriptWriter {
        let mut writer = ScriptWriter::new();
        let created = writer.create(&format!("{}/events.ndjson", tmp.as_str()), 134217728);
        assert!(created.ok);
        writer
    }

    #[test]
    fn postcap_quiet_persists_nothing() {
        // Past the routine cap, quiet ticks keep reading on
        // the cadence but persist nothing: no post-cap count,
        // no appends, timer still advancing.
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let mut coll = capped_collector(&pool_fixture("debugfs-ok"));
        let mut writer = pool_writer(&tmp);
        for i in 0..3 {
            let verdict = drive_tick(&mut coll, &mut writer, 1000000000 + i * 1000000000);
            assert_eq!(verdict, "");
        }
        assert_eq!(coll.pool_postcap, 0);
        assert_eq!(writer.appends, 0);
        assert_eq!(coll.pool_next_ts, 4000000000);
    }

    #[test]
    fn postcap_pressure_persists() {
        // Past the routine cap, pressurized ticks persist so
        // a pressure streak can still form on long captures.
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let mut coll = capped_collector(&pool_fixture("debugfs-pressure"));
        let mut writer = pool_writer(&tmp);
        for i in 0..3 {
            let verdict = drive_tick(&mut coll, &mut writer, 1000000000 + i * 1000000000);
            assert_eq!(verdict, "");
        }
        assert_eq!(coll.pool_postcap, 3);
        assert_eq!(writer.appends, 3);
        assert!(!coll.pool_postcap_capped);
    }

    #[test]
    fn postcap_budget_exhausts() {
        // The post-cap budget is hard: a pressurized tick past
        // 64 latches exhaustion and persists nothing.
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let mut coll = capped_collector(&pool_fixture("debugfs-pressure"));
        coll.pool_postcap = 64;
        let mut writer = pool_writer(&tmp);
        let verdict = drive_tick(&mut coll, &mut writer, 1000000000);
        assert_eq!(verdict, "");
        assert_eq!(coll.pool_postcap, 64);
        assert_eq!(writer.appends, 0);
        assert!(coll.pool_postcap_capped);
    }

    #[test]
    fn postcap_session_note() {
        // The session reason names the thinning: routine stop,
        // post-cap count, exhaustion.
        let mut coll = capped_collector(&pool_fixture("debugfs-ok"));
        coll.pool_postcap = 2;
        coll.pool_ok = true;
        let session = coll.assemble().expect("assemble");
        let reason = session.cap_pool_stats.reason.clone();
        assert!(
            reason.contains("routine sampling stopped at 4096"),
            "{reason}"
        );
        assert!(
            reason.contains("2 pressurized samples persisted past the cap"),
            "{reason}"
        );
        coll.pool_postcap_capped = true;
        let session2 = coll.assemble().expect("assemble");
        assert!(
            session2
                .cap_pool_stats
                .reason
                .contains("post-cap budget exhausted"),
            "{}",
            session2.cap_pool_stats.reason
        );
    }

    #[test]
    fn an_untracked_peak_is_not_a_read_failure() {
        let mut coll = capped_collector(&pool_fixture("debugfs-ok"));
        coll.pool_ok = true;
        let sample = |reason: &str| crate::capture::pools::NormalizedPoolSample {
            reason: reason.into(),
            ..Default::default()
        };
        coll.note_pool_reason(&sample("untracked"));
        let reason = coll.assemble().expect("assemble").cap_pool_stats.reason;
        assert!(reason.contains("peak not measured"), "{reason}");
        assert!(!reason.contains("read failure"), "{reason}");
        // A real failure after it is still named.
        coll.note_pool_reason(&sample("denied"));
        let reason = coll.assemble().expect("assemble").cap_pool_stats.reason;
        assert!(reason.contains("first read failure: denied"), "{reason}");
        assert!(!reason.contains("peak not measured"), "{reason}");
    }

    #[test]
    fn checkpoint_after_one_thousand_committed_events() {
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/checkpoint-count", tmp.as_str()),
            profile_id: "checkpoint-count-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        for i in 0..1000 {
            kernel.add_poll(record_batch((i + 1) as u64, base + 4, 64), 1);
        }
        kernel.add_poll(err_poll(), 1);
        zeros(&mut kernel, 5, 4);
        let mut clock = ScriptClock::new();
        for offset in [0, 1, 2, 3, 4, 4] {
            clock.add(base + offset);
        }
        clock.step = 1;
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        assert_eq!(
            collector.startup(&mut kernel, &mut clock, &mut signal, &mut writer),
            ""
        );
        assert_eq!(
            collector.poll_loop(&mut kernel, &mut clock, &mut signal, &mut writer),
            "error-path"
        );
        assert_eq!(writer.checkpoint_calls, 2);
        let first = parse_session(&writer.first_checkpoint).expect("first");
        let last = parse_session(&writer.last_checkpoint).expect("last");
        assert_eq!(first.integrity.line_count, 0);
        assert_eq!(last.integrity.line_count, 1000);
        assert_eq!(last.checkpoint_generation, 2);
        assert!(last.window_end_ns - first.window_end_ns < 10000000000);
        assert_eq!(
            read_text(&format!("{}/checkpoint-count/events.ndjson", tmp.as_str()))
                .matches('\n')
                .count(),
            1000
        );
        assert_eq!(last.integrity.events_bytes, writer.committed_len());
        assert_eq!(writer.abandon(), "");
    }

    #[test]
    fn checkpoint_cadence_and_failure_counter() {
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 35,
            output: format!("{}/checkpoint-cadence", tmp.as_str()),
            profile_id: "checkpoint-timer-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        // 34 collecting polls, two draining polls, and 100 confirmation polls.
        kernel.add_poll(timeout_poll(), 137);
        zeros(&mut kernel, 5, 4);
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        for offset in [0, 1, 2, 3, 4, 4, 4] {
            clock.add(base + offset);
        }
        for tick in 1..36 {
            clock.add(base + 4 + tick * 1000000000);
        }
        clock.step = 1;
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        writer.checkpoint_fail_at = 2;
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.outcome, "finalized");
        assert_eq!(writer.checkpoint_calls, 4);
        let first = parse_session(&writer.first_checkpoint).expect("first");
        let last = parse_session(&writer.last_checkpoint).expect("last");
        assert_eq!(first.integrity.line_count, 0);
        assert_eq!(first.checkpoint_generation, 1);
        assert_eq!(last.checkpoint_generation, 4);
        assert_eq!(last.window_end_ns - first.window_end_ns, 30000000000);
        assert_eq!(last.stop.checkpoint_failures, 1);
        let final_text = read_text(&format!("{}/checkpoint-cadence/session.json", tmp.as_str()));
        let final_parsed = parse_session(final_text.as_bytes()).expect("final");
        assert_eq!(final_parsed.stop.checkpoint_failures, 1);
    }

    #[test]
    fn checkpoint_generation_exhaustion_refuses() {
        // A checkpoint at generation u64::MAX refuses without
        // touching the writer and counts one failure.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.checkpoint_generation = u64::MAX;
        let mut writer = ScriptWriter::new();
        let note = collector.checkpoint(&mut writer, 1000000000);
        assert_eq!(note, "checkpoint generation exhausted");
        assert_eq!(collector.checkpoint_failures, 1);
        assert_eq!(collector.checkpoint_generation, u64::MAX);
        assert_eq!(writer.checkpoint_calls, 0);
    }

    #[test]
    fn checkpoint_preserves_census_sweep_row() {
        // Checkpoint recovery of an unfinalized census run
        // preserves the coverage row over the partial window
        // (partial grade, no loss count), instead of losing
        // it. Regresses if the sweep skips checkpoints.
        let tmp = TestDir::create("memveil-checkpoint-census").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/checkpoint-census", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.has_attempt = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector.persisted_attempt = 5;
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        let snap = parse_session(&writer.last_checkpoint).expect("checkpoint parses");
        assert!(!snap.finalized);
        assert!(snap.has_exposure);
        assert_eq!(snap.exposure.sources.len(), 1);
        let source = &snap.exposure.sources[0];
        assert_eq!(source.source_id, "sharing-census");
        assert_eq!(source.phase, "pre_attach");
        assert_eq!(source.window_start_ns, 100);
        // Partial window: classes covered, quality partial,
        // terminal copied from the checkpoint terminal.
        assert_eq!(source.quality[DETAIL].status, "partial");
        assert_eq!(source.quality[DETAIL].loss, None);
        assert_eq!(source.quality[TERMINAL].status, "partial");
        assert_eq!(snap.exposure.samples.len(), 2);
        let counts = &snap.exposure.samples[1];
        assert!(
            counts
                .counts
                .iter()
                .any(|(name, value)| name == "bounce-attempts" && *value == 5)
        );
    }

    #[test]
    fn a_checkpoint_of_every_kind_recovers() {
        // A line before the checkpoint has the version of the session
        // that the checkpoint names, and every kind but the journal-only
        // one is sealed, or the reader refuses the recording.
        use crate::capture::host::{HostReadiness, HostRuntimeEvidence};
        use crate::capture::journal_capture::JournalCapture;
        use crate::capture::reader::{default_limits, read_capture};
        use std::os::fd::AsRawFd;
        let cell = || "ordinary-linux".to_string();
        let mapping_context: &[&str] = &["mapping-inventory-scan", "egress-controls"];
        let cases: [(&str, &str, &[&str]); 17] = [
            ("census", "0.3.2", &["sharing-census"]),
            ("mapping", "0.3.2", &["mapping-inventory-scan"]),
            ("context", "0.3.2", &["egress-controls"]),
            ("mapping context", "0.3.2", mapping_context),
            ("attempt mapping context", "0.3.2", mapping_context),
            ("journal mapping context", "0.3.3", mapping_context),
            ("lifetimes", "0.3.2", &["object-lineage"]),
            ("journal lifetimes", "0.3.3", &["object-lineage"]),
            ("dma", "0.3.2", &["dma-virtio-paths"]),
            ("buffers", "0.3.2", &["heap-dmabuf-objects"]),
            ("attempt", "0.1.7", &[]),
            ("attempt filter", "0.1.7", &[]),
            // The workload boundary is written only at the end.
            ("attempt workload", "0.1.7", &[]),
            ("lifetimes workload", "0.3.2", &["object-lineage"]),
            ("journal", "0.2.0", &[]),
            ("attempt journal", "0.2.0", &[]),
            (
                "host",
                "0.3.2",
                &[
                    "ghcb-exceptions",
                    "tdx-conversions",
                    "tdx-ve-metadata",
                    "vmbus-channels",
                ],
            ),
        ];
        // The readiness checkpoint has no line yet, a later one has. The
        // third form also has a fact of the first source.
        for ((selected, version, sources), lines) in cases.into_iter().flat_map(|case| {
            let most = if case.2.is_empty() { 1 } else { 2 };
            (0..=most).map(move |lines| (case, lines as u64))
        }) {
            let what = format!("{selected}, {lines} lines");
            let tmp = TestDir::create("memveil-killed").expect("mkdtemp");
            let path = format!("{}/cap", tmp.as_str());
            let mut cfg = base_config(&path, 1 << 20);
            let has = |word: &str| selected.split(' ').any(|part| part == word);
            cfg.has_attempt = has("attempt");
            cfg.has_journal = has("journal");
            cfg.journal_only = selected == "journal";
            if has("filter") {
                cfg.has_device_filter = true;
                cfg.device_filter = "virtio0".to_string();
            }
            for (word, slot) in [
                ("census", &mut cfg.census_cell),
                ("mapping", &mut cfg.mapping_cell),
                ("context", &mut cfg.context_cell),
                ("lifetimes", &mut cfg.lifetimes_cell),
                ("dma", &mut cfg.dma_cell),
                ("buffers", &mut cfg.buffers_cell),
                ("host", &mut cfg.host_cell),
            ] {
                if has(word) {
                    *slot = cell();
                }
            }
            cfg.has_lifetimes = has("lifetimes");
            cfg.has_dma = has("dma");
            cfg.has_buffers = has("buffers");
            for profile in [
                &mut cfg.journal_profile,
                &mut cfg.lifetimes_profile,
                &mut cfg.dma_profile,
                &mut cfg.buffers_profile,
            ] {
                *profile = "probe".to_string();
            }
            let mut collector = Collector::new(cfg);
            collector.attach_ns = 100;
            collector.session_id = "cap-100-4242".to_string();
            if has("journal") {
                collector.journal_data =
                    JournalCapture::new(1, 100, "probe".to_string(), "synthetic", false);
                collector.journal_data.opened(150).expect("opens");
            }
            if has("host") {
                collector.host_readiness = Some(HostReadiness {
                    profile_id: "test".to_string(),
                    evidence_class: "test".to_string(),
                    evidence: HostRuntimeEvidence {
                        page_size: 4096,
                        ..Default::default()
                    },
                    cell: cell(),
                    bin: "host-ghcb".to_string(),
                    sources: Vec::new(),
                    epoch: 9,
                    asserted: false,
                    birth_offset: 0,
                    format_offsets: Vec::new(),
                });
            }
            let (receipts, _sender) = std::io::pipe().expect("pipe");
            if has("workload") {
                let fd = format!("/proc/self/fd/{}", receipts.as_raw_fd());
                let tracker = crate::capture::workload::WorkloadTracker::open(&fd, 10);
                collector.set_workload(Some(tracker.expect("tracker")));
            }
            let mut writer = ScriptWriter::new();
            assert!(writer.create(&path, 1 << 20).ok);
            if lines > 0 {
                let mut clock = ScriptClock::new();
                clock.add(500);
                let (sample, ts) = collector.sample_pool_now(&mut clock);
                let line = collector.pool_sample_event(&sample, ts).expect("line");
                assert_eq!(collector.persist_pool_mid(&mut writer, line, ts), "");
            }
            if lines == 2 {
                let mut fact = crate::model::exposure::ExposureFact::example("ev-1", sources[0], 1);
                (fact.observed_start, fact.observed_end) = (500, 600);
                let line = collector.fact_event(&fact, 600, "context:snapshot", "snapshot");
                let line = line.expect("fact line");
                assert!(writer.append(&line).ok, "{what}");
                collector.account_line(&line, "exposure_fact");
                collector.max_persisted_ts = 600;
            }
            assert_eq!(collector.checkpoint(&mut writer, 1000), "", "{what}");

            // The dead process holds no lock and left half a line.
            let saved = writer.last_checkpoint.clone();
            drop(writer);
            let events = std::path::Path::new(&path).join("events.ndjson");
            let mut raw = std::fs::read(&events).expect("events");
            raw.extend_from_slice(b"{\"schema_version\":");
            std::fs::write(&events, raw).expect("cut");
            let refused = read_capture(&path, false, default_limits()).unwrap_err();
            assert!(
                refused.message.contains("use --allow-partial to recover"),
                "{what}: {}",
                refused.message
            );
            let mut reader = read_capture(&path, true, default_limits())
                .unwrap_or_else(|e| panic!("{what}: {}", e.message));
            let mut read = 0;
            while reader.has_more().expect("more") {
                if let Err(e) = reader.next_event() {
                    panic!("{what}: {}", e.message);
                }
                read += 1;
            }
            assert_eq!(read, lines, "{what}");
            assert!(reader.checkpoint_prefix && reader.integrity_verified);
            assert_eq!(reader.unverified_bytes, 18, "{what}");
            assert_eq!(reader.commitment_verified, version != "0.2.0", "{what}");
            let session = parse_session(&saved).expect("parses");
            let label = crate::model::encode::session_schema_version(&session);
            assert_eq!(label, version, "{what}");
            // Only a finished recording has compared the calls.
            assert_eq!(session.exposure.sharing, None, "{what}");
            let rows = &session.exposure.sources;
            let ids: Vec<&str> = rows.iter().map(|row| row.source_id.as_str()).collect();
            assert_eq!(ids, sources, "{what}");
            for row in rows {
                if !["mapping-inventory-scan", "egress-controls"].contains(&row.source_id.as_str())
                {
                    continue;
                }
                assert_unended(&session, row);
            }
        }
    }

    /// The row of a scan that had not ended claims nothing.
    fn assert_unended(session: &Session, row: &crate::model::exposure::CoverageSource) {
        assert_eq!(row.status, "unavailable");
        assert_eq!(row.reason, "channel-not-recorded");
        for channel in &row.quality {
            assert_eq!(
                (channel.status.as_str(), channel.loss),
                ("unavailable", None)
            );
        }
        assert!(
            session
                .exposure
                .samples
                .iter()
                .all(|s| s.source_id != row.source_id)
        );
        assert!(session.evidence.iter().any(|item| {
            item.source == row.source_id
                && item.interpretation == "the scan had not ended when this checkpoint was written"
        }));
    }

    #[test]
    fn checkpoint_carries_lifetimes_coverage_without_objects() {
        // Checkpoint assembly publishes the
        // lifetimes coverage row (re-graded like the sweep
        // row) but zero objects — lifetime facts commit
        // only in the closing group, so prefix objects
        // would cite uncommitted evidence. The closing
        // assembly still publishes resolved objects.
        use crate::model::exposure::AGGREGATE;
        use memveil_ebpf_common::{Lifetime, MV_LT_DIR_SHARE, MV_LT_LIVE, encode_lifetime};
        let tmp = TestDir::create("memveil-checkpoint-lifetimes").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/checkpoint-lifetimes", tmp.as_str()), 1 << 20);
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".to_string();
        cfg.lifetimes_profile = "matrix-lifetimes".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector
            .lifetimes_data
            .consume(&encode_lifetime(&Lifetime {
                epoch: 1,
                transition: MV_LT_LIVE,
                dir: MV_LT_DIR_SHARE,
                seq: 0,
                entry_ns: 150,
                exit_ns: 200,
                token: 7,
                generation: 1,
                pages: 3,
                result: 0,
                start_page: 0x47000,
                stack: 0,
            }));
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        assert!(!collector.assembling_checkpoint);
        let snap = parse_session(&writer.last_checkpoint).expect("checkpoint parses");
        assert!(!snap.finalized);
        let row = snap
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "object-lineage")
            .expect("lifetimes row");
        assert_eq!(row.quality[DETAIL].status, "partial");
        assert_eq!(row.quality[AGGREGATE].status, "partial");
        assert_eq!(row.quality[TERMINAL].status, "partial");
        assert!(
            snap.exposure.objects.is_empty(),
            "checkpoint carries no objects"
        );
        collector.end_ns = 2000;
        let closed = collector.assemble().expect("closing assembly");
        assert_eq!(closed.exposure.objects.len(), 1);
        assert_eq!(closed.exposure.objects[0].object_token, "lt-7");
    }

    #[test]
    fn checkpoint_sweep_keeps_end_closed() {
        // The checkpoint sweep must not disturb the live run:
        // end_ns restores to its pre-checkpoint value, so the
        // closing assembly still sees the running window.
        let tmp = TestDir::create("memveil-checkpoint-census").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/checkpoint-census-end", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        assert_eq!(collector.end_ns, 0);
    }

    #[test]
    fn assemble_direct_map_baseline_emits_ungated() {
        // The attach baseline emits whenever stored: its window
        // closed at attach, so no capture-window gate applies
        // (checkpoints preserve it exactly, un-regraded).
        use crate::capture::direct_map::{
            ClassCounts, DirectMapStored, TRAVERSAL_BASELINE_HANDLE, TraversalOutcome,
            TraversalRecord,
        };
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.direct_map = Some(DirectMapStored {
            baseline: Some(TraversalRecord {
                outcome: TraversalOutcome {
                    counts: ClassCounts {
                        slots_4k: 10,
                        leaves_2m: 2,
                        leaves_1g: 0,
                        unmapped: 5,
                        enc_marked: 0,
                    },
                    visited_slots: 1039,
                    range_slots: 1039,
                    gaps: Vec::new(),
                    wall_ms: 3,
                    complete: true,
                    start_ns: 100,
                    end_ns: 3_000_100,
                    places: Default::default(),
                },
                profile_id: "probe".to_string(),
                platform_cell: "ordinary-linux".to_string(),
                evidence_id: TRAVERSAL_BASELINE_HANDLE.to_string(),
                gap_evidence: Vec::new(),
            }),
            close: None,
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        let found = session
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "direct-map-census")
            .expect("baseline row");
        assert_eq!(found.phase, "observed");
        assert_eq!(found.status, "available");
        assert_eq!(found.window_start_ns, 100);
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|sample| sample.sample_id == TRAVERSAL_BASELINE_HANDLE)
            .expect("baseline sample");
        assert_eq!(sample.counts.len(), 5);
    }

    #[test]
    fn assemble_direct_map_close_gated_on_window() {
        // The close side emits once its window closed; with the
        // window open it stays honestly absent.
        use crate::capture::direct_map::{
            DirectMapStored, TRAVERSAL_CLOSE_HANDLE, TraversalOutcome, TraversalRecord,
        };
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.direct_map = Some(DirectMapStored {
            baseline: None,
            close: Some(TraversalRecord {
                outcome: TraversalOutcome::refused("quarantined", 100, 200),
                profile_id: "probe".to_string(),
                platform_cell: "ordinary-linux".to_string(),
                evidence_id: TRAVERSAL_CLOSE_HANDLE.to_string(),
                gap_evidence: Vec::new(),
            }),
        });
        let session = collector.assemble().expect("assemble");
        assert!(
            session
                .exposure
                .sources
                .iter()
                .all(|source| source.source_id != "direct-map-census"),
            "open window withholds the close row"
        );
        collector.end_ns = 200;
        let session = collector.assemble().expect("assemble");
        assert!(
            session
                .exposure
                .sources
                .iter()
                .any(|source| source.source_id == "direct-map-census"),
            "closed window emits the close row"
        );
    }

    #[test]
    fn checkpoint_preserves_direct_map_baseline_exact() {
        // The checkpoint preserves the attach baseline without
        // re-grading it: its window already closed at attach,
        // unlike the partial pool sweep beside it.
        use crate::capture::direct_map::{
            ClassCounts, DirectMapStored, TRAVERSAL_BASELINE_HANDLE, TraversalOutcome,
            TraversalRecord,
        };
        let tmp = TestDir::create("memveil-checkpoint-census").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/checkpoint-baseline", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector.direct_map = Some(DirectMapStored {
            baseline: Some(TraversalRecord {
                outcome: TraversalOutcome {
                    counts: ClassCounts {
                        slots_4k: 10,
                        leaves_2m: 2,
                        leaves_1g: 0,
                        unmapped: 5,
                        enc_marked: 0,
                    },
                    visited_slots: 1039,
                    range_slots: 1039,
                    gaps: Vec::new(),
                    wall_ms: 3,
                    complete: true,
                    start_ns: 100,
                    end_ns: 3_000_100,
                    places: Default::default(),
                },
                profile_id: "probe".to_string(),
                platform_cell: "ordinary-linux".to_string(),
                evidence_id: TRAVERSAL_BASELINE_HANDLE.to_string(),
                gap_evidence: Vec::new(),
            }),
            close: None,
        });
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        let snap = parse_session(&writer.last_checkpoint).expect("checkpoint parses");
        let found = snap
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "direct-map-census")
            .expect("baseline preserved");
        assert_eq!(found.status, "available");
        assert_eq!(found.quality[DETAIL].status, "complete_for_scope");
    }

    #[test]
    fn readiness_checkpoint_horizon_covers_baseline() {
        // The readiness checkpoint carries the attach baseline, so
        // its horizon lands after the baseline closes: readiness
        // is declared once the baseline window is exact, and the
        // checkpoint window covers the baseline sample end. Fails
        // while ready_ns stamps before the baseline starts.
        let tmp = TestDir::create("memveil-checkpoint-horizon").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/cap", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.direct_map_root = format!("{}/no-such-root", tmp.as_str());
        let mut kernel = ScriptKernel::new();
        zero_snaps(&mut kernel, 0);
        zero_stats(&mut kernel);
        let mut clock = ScriptClock::new();
        clock.step = 1000;
        clock.add(1000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let refusal = collector.startup(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(refusal, "");
        let baseline = collector
            .direct_map
            .as_ref()
            .expect("baseline stored")
            .baseline
            .as_ref()
            .expect("baseline point");
        assert!(
            collector.ready_ns >= baseline.outcome.end_ns,
            "readiness {} predates baseline end {}",
            collector.ready_ns,
            baseline.outcome.end_ns
        );
        let snap = parse_session(&writer.first_checkpoint).expect("checkpoint parses");
        let sample = snap
            .exposure
            .samples
            .iter()
            .find(|sample| {
                sample.sample_id == crate::capture::direct_map::TRAVERSAL_BASELINE_HANDLE
            })
            .expect("checkpoint carries the baseline");
        assert!(
            snap.window_end_ns > sample.end_time,
            "checkpoint horizon {} predates baseline end {}",
            snap.window_end_ns,
            sample.end_time
        );
    }

    /// Evidence tree with resolvable traversal inputs.
    fn traversal_tree(tmp: &TestDir) -> String {
        let root = format!("{}/tree", tmp.as_str());
        std::fs::create_dir_all(format!("{root}/proc")).expect("tree");
        for (name, text) in [
            ("meta.txt", "arch=x86_64\nrelease=7.2.13\neuid=0\n"),
            ("proc/iomem", "00100000-3fffffff : System RAM\n"),
            ("proc/cpuinfo", "flags\t\t: fpu pse\n"),
            (
                "proc/kallsyms",
                "ffffffff9a01b000 t init_top_pgt\n\
                 ffffffff9c234000 d page_offset_base\n\
                 ffffffff9d345000 d sme_me_mask\n",
            ),
        ] {
            std::fs::write(format!("{root}/{name}"), text).expect(name);
        }
        root
    }

    #[test]
    fn stop_during_the_opening_sweep_ends_sweep_and_recording() {
        // The stop comes while the sweep prepares, so no probe is loaded.
        let tmp = TestDir::create("memveil-sweep-stop").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/cap", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.direct_map_root = traversal_tree(&tmp);
        let mut kernel = ScriptKernel::new();
        zero_snaps(&mut kernel, 0);
        zero_stats(&mut kernel);
        let mut clock = ScriptClock::new();
        clock.step = 1000;
        clock.add(1000);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let refusal = collector.startup(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(refusal, "");
        let baseline = collector
            .direct_map
            .as_ref()
            .and_then(|stored| stored.baseline.clone())
            .expect("baseline stored");
        assert!(!baseline.outcome.complete);
        assert_eq!(baseline.outcome.gaps[0].reason, "stopped");
        let checks = signal.checks;
        let end = collector.poll_loop(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(end, "closed");
        assert_eq!(collector.stop_reason, "signal");
        assert_eq!(signal.checks, checks, "the read signal is not lost");
    }

    /// Records the shared clock at the first write of a ready line.
    struct StampSink(
        std::rc::Rc<std::cell::Cell<u64>>,
        std::rc::Rc<std::cell::Cell<u64>>,
    );

    impl std::io::Write for StampSink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            if self.1.get() == 0 {
                self.1.set(self.0.get());
            }
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn ready_comes_after_an_opening_sweep_that_a_stop_ended() {
        // No finalization here: a closing sweep would reach the loader.
        let tmp = TestDir::create("memveil-sweep-ready").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/cap", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.direct_map_root = traversal_tree(&tmp);
        let mut kernel = ScriptKernel::new();
        zero_snaps(&mut kernel, 0);
        zero_stats(&mut kernel);
        let time = std::rc::Rc::new(std::cell::Cell::new(1_000_000_000));
        let ready = std::rc::Rc::new(std::cell::Cell::new(0));
        let mut clock = SharedClock(time.clone());
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        collector.set_ready_out(Box::new(StampSink(time, ready.clone())));
        let refusal = collector.startup(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(refusal, "");
        let baseline = collector
            .direct_map
            .as_ref()
            .and_then(|stored| stored.baseline.clone())
            .expect("baseline stored");
        assert_eq!(baseline.outcome.gaps[0].reason, "stopped");
        assert!(ready.get() >= baseline.outcome.end_ns, "{}", ready.get());
        let end = collector.poll_loop(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(end, "closed");
        assert_eq!(collector.stop_reason, "signal");
    }

    #[test]
    fn closing_sweep_ignores_the_echo_of_its_own_stop() {
        // Reading the inputs outlasts the grace, and the echo is already there.
        let grace = std::time::Duration::from_millis(100);
        let mut signal = ScriptSignal::new();
        for state in ["pending", "pending", "none"] {
            signal.add(state);
        }
        // An echo that came while the probe loaded for longer than the grace.
        for state in ["pending", "none"] {
            signal.add(state);
        }
        for state in ["pending", "none", "pending"] {
            signal.add(state);
        }
        let mut stop = super::SweepStop::new(&mut signal, grace);
        std::thread::sleep(2 * grace);
        assert!(!stop.asked(), "what waited belongs to the first stop");
        std::thread::sleep(2 * grace);
        assert!(!stop.asked(), "nobody knows when it came: no new stop");
        assert!(stop.asked(), "a later signal ends the sweep");
        assert!(stop.asked(), "one signal is enough");
        assert_eq!(signal.checks, 6);
        // An echo that comes while the sweep already runs.
        let mut stop = super::SweepStop::new(&mut signal, std::time::Duration::from_secs(3600));
        assert!(!stop.asked());
        assert!(!stop.asked());
        assert_eq!(signal.checks, 8);
        // The opening sweep counts a signal that already waits.
        signal.add("pending");
        assert!(super::SweepStop::new(&mut signal, std::time::Duration::ZERO).asked());
        // A broken source ends the wait for "none", and later the sweep.
        for _ in 0..2 {
            signal.add_error("read failed");
        }
        let mut stop = super::SweepStop::new(&mut signal, grace);
        assert!(!stop.asked());
        std::thread::sleep(2 * grace);
        assert!(stop.asked());
    }

    #[test]
    fn opening_sweep_is_short_when_events_wait() {
        use crate::capture::direct_map::{TRAVERSAL_BUDGET, TRAVERSAL_COMBINED_BUDGET};
        let budget = |edit: fn(&mut CollectorConfig)| {
            let mut cfg = CollectorConfig {
                has_attempt: false,
                ..Default::default()
            };
            edit(&mut cfg);
            Collector::new(cfg).opening_sweep_budget()
        };
        assert_eq!(budget(|_| {}), TRAVERSAL_BUDGET);
        let combined: [fn(&mut CollectorConfig); 5] = [
            |cfg| cfg.has_attempt = true,
            |cfg| cfg.has_journal = true,
            |cfg| cfg.has_lifetimes = true,
            |cfg| cfg.has_dma = true,
            |cfg| cfg.has_buffers = true,
        ];
        for edit in combined {
            assert_eq!(budget(edit), TRAVERSAL_COMBINED_BUDGET);
        }
    }

    #[test]
    fn assemble_two_gap_heavy_sweeps_replay_within_evidence_cap() {
        // Two gap-heavy sweeps budget their traversal diagnostics
        // within the session-wide evidence cap: assemble, encode,
        // and replay roundtrip instead of refusing too many
        // items. Fails while traversal diagnostics append past
        // the reader's session-evidence limit.
        use crate::capture::direct_map::{
            ClassCounts, DirectMapStored, TRAVERSAL_BASELINE_HANDLE, TRAVERSAL_CLOSE_HANDLE,
            TRAVERSAL_MAX_GAPS, TraversalGap, TraversalOutcome, TraversalRecord, chunk_fault_note,
        };
        use crate::model::encode::encode_session;
        fn heavy(handle: &str) -> TraversalRecord {
            let gaps: Vec<TraversalGap> = (0..TRAVERSAL_MAX_GAPS as u64)
                .map(|i| TraversalGap {
                    start_slot: i * 4096,
                    end_slot: (i + 1) * 4096,
                    reason: "chunk-read-failed".to_string(),
                })
                .collect();
            let gap_evidence = vec![chunk_fault_note(u32::MAX); gaps.len()];
            TraversalRecord {
                outcome: TraversalOutcome {
                    counts: ClassCounts {
                        slots_4k: 1_048_576,
                        leaves_2m: 0,
                        leaves_1g: 0,
                        unmapped: 0,
                        enc_marked: 0,
                    },
                    visited_slots: 1_048_576,
                    range_slots: 1_310_720,
                    gaps,
                    wall_ms: 40,
                    complete: false,
                    start_ns: 100,
                    end_ns: 40_000_100,
                    places: Default::default(),
                },
                profile_id: "probe".to_string(),
                platform_cell: "ordinary-linux".to_string(),
                evidence_id: handle.to_string(),
                gap_evidence,
            }
        }
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.session_id = "cap-100-4242".to_string();
        collector.stop_reason = "duration".to_string();
        collector.direct_map = Some(DirectMapStored {
            baseline: Some(heavy(TRAVERSAL_BASELINE_HANDLE)),
            close: Some(heavy(TRAVERSAL_CLOSE_HANDLE)),
        });
        let mut session = collector.assemble().expect("assemble");
        session.integrity = collector.committed_stream.snapshot();
        session.has_commitment = true;
        let encoded = encode_session(&session).expect("encode");
        let replay = parse_session(encoded.as_bytes()).expect("gap-heavy session replays");
        assert!(replay.evidence.len() <= 64);
        let rows: Vec<_> = replay
            .exposure
            .sources
            .iter()
            .filter(|source| source.source_id == "direct-map-census")
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.status == "partial"));
    }

    #[test]
    fn evaluate_bridge_overflow_unfinalizable() {
        // A delivered-plus-staged sum past u64::MAX fails the
        // run closed ("unfinalizable") instead of trapping.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.has_final_stats = true;
        collector.stats_start = stats_ok(0, 0, 0, 0, 0);
        collector.stats_final = stats_ok(u64::MAX, u64::MAX, 1, 0, 0);
        collector.persisted = u64::MAX;
        assert_eq!(collector.evaluate(), "unfinalizable");
    }

    #[test]
    fn submit_fail_total_checked() {
        // The cross-channel submit_fail sum refuses to wrap:
        // None on overflow (Mojo traps here), Some otherwise.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.cfg.has_lifecycle = true;
        collector.has_end_cut = true;
        collector.has_end_cut_lc = true;
        collector.end_vals = cut5(u64::MAX, 0, 0, 0, u64::MAX);
        collector.end_vals_lc = cut5(u64::MAX, 0, 0, 0, u64::MAX);
        assert_eq!(collector.submit_fail_total(), None);
        collector.end_vals_lc = zero_cut();
        assert_eq!(collector.submit_fail_total(), Some(u64::MAX));
        collector.end_vals = zero_cut();
        assert_eq!(collector.submit_fail_total(), Some(0));
    }

    #[test]
    fn detail_reason_cap_matches_schema() {
        // The guard voids over-long reasons to unknown
        // instead of emitting schema-invalid bytes; the cap
        // is the schema maxLength, in chars.
        assert_eq!(super::DETAIL_REASON_MAX_CHARS, 512);
        let worst = "x".repeat(512);
        assert!(worst.chars().count() <= super::DETAIL_REASON_MAX_CHARS);
        let over = "x".repeat(513);
        assert!(over.chars().count() > super::DETAIL_REASON_MAX_CHARS);
        // Multibyte chars count once, like the schema.
        assert_eq!("é".repeat(512).chars().count(), 512);
    }

    #[test]
    fn detail_reason_overflow_fallback_always_fits() {
        // The over-long fallback carries real counters with
        // a fixed cause and no suffixes: even u64::MAX
        // everywhere stays under the cap, and the shape
        // parses as unknown.
        let big = super::format_u64(u64::MAX);
        let reason = super::detail_reason_unknown(
            "reason too long",
            &big,
            &big,
            &big,
            &big,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
            u64::MAX,
        );
        assert!(reason.chars().count() <= super::DETAIL_REASON_MAX_CHARS);
        assert!(reason.starts_with("detail loss unknown (reason too long; known: "));
        assert!(reason.ends_with(')'));
    }

    #[test]
    fn liveness_attempt_transport_ignores_other_channels() {
        // E1 voids on channel-0 transport only: pooled
        // malformed/dropped from other channels must not
        // move it, and misses stay out (routine nesting
        // noise, tolerated). On single-channel runs the
        // pooled counters are channel-0 exactly.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.cfg.has_lifecycle = true;
        collector.has_end_cut = true;
        collector.end_vals = cut(1, 0, 1, 0);
        collector.stats_start_ch0 = super::stats_out_blank(true);
        collector.stats_final_ch0 = super::stats_out_blank(true);
        collector.stats_start = super::stats_out_blank(true);
        collector.stats_final = super::stats_out_blank(true);
        collector.stats_final.malformed = 100;
        collector.stats_final.dropped = 100;
        collector.attempt_missed = 50;
        assert_eq!(collector.liveness_attempt_transport(), (0, true));
        collector.stats_final_ch0.malformed = 7;
        collector.stats_final_ch0.dropped = 3;
        assert_eq!(collector.liveness_attempt_transport(), (10, true));
        collector.has_end_cut = false;
        assert_eq!(collector.liveness_attempt_transport(), (0, false));
        let mut solo = Collector::new(CollectorConfig::default());
        solo.has_end_cut = true;
        solo.end_vals = cut(1, 0, 1, 0);
        solo.stats_start = super::stats_out_blank(true);
        solo.stats_final = super::stats_out_blank(true);
        solo.stats_final.malformed = 4;
        solo.stats_final.dropped = 6;
        assert_eq!(solo.liveness_attempt_transport(), (10, true));
    }

    #[test]
    fn liveness_channel_base_checks_cuts() {
        // The base needs valid cuts, identity, flags and
        // seen within delta; anything else is unknown, not
        // zero.
        assert_eq!(
            Collector::liveness_channel_base(&zero_cut(), &cut5(4, 0, 1, 0, 3), true, 1),
            (3, true)
        );
        assert_eq!(
            Collector::liveness_channel_base(&zero_cut(), &cut5(4, 0, 1, 0, 3), false, 1),
            (0, false)
        );
        assert_eq!(
            Collector::liveness_channel_base(&zero_cut(), &cut5(4, 0, 1, 0, 3), true, 5),
            (0, false)
        );
        assert_eq!(
            Collector::liveness_channel_base(&[], &cut5(4, 0, 1, 0, 3), true, 1),
            (0, false)
        );
    }

    #[test]
    fn masking_bounds_persist_when_measured() {
        // Lifecycle transport lands in provenance as the
        // tolerated-masking bound: observed 4 with 1 seen
        // persists base 3. Copy has no channel here, so its
        // bound stays absent (unknown, never zero).
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            ..MissOut::default()
        };
        let opts = RunOpts {
            misses,
            misses2: MissOut::default(),
            use_misses2: false,
            channels: 2,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            vec![lc_raw(1, 1, 1, 121, 1021, 4096, 41)],
            zero_cut(),
            cut5(4, 16384, 1, 4096, 3),
            1,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"source\":\"liveness.lc_base_masking\",\"interpretation\":\"3\"")
        );
        assert!(!c.session.contains("liveness.cp_base_masking"));
    }

    #[test]
    fn evidence_over_the_limit_says_how_much_was_dropped() {
        use crate::capture::direct_map;
        use crate::model::session::MAX_EVIDENCE_ITEMS;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.evidence = crate::capture::run::largest_mix_evidence();
        cfg.has_attempt = true;
        cfg.has_lifecycle = true;
        cfg.has_copy = true;
        let mut c = Collector::new(cfg);
        c.attach_ns = 100;
        c.end_ns = 200;
        c.session_id = "cap-100-4242".to_string();
        c.stop_reason = "duration".to_string();
        c.rec_has_detail = true;
        c.rec_has_lc_detail = true;
        c.attempt_known = true;
        c.has_end_cut = true;
        c.has_end_cut_lc = true;
        c.has_end_cut_cp = true;
        for cut in [
            &mut c.start_vals,
            &mut c.start_vals_lc,
            &mut c.start_vals_cp,
        ] {
            *cut = zero_cut();
        }
        for cut in [&mut c.end_vals, &mut c.end_vals_lc, &mut c.end_vals_cp] {
            *cut = cut5(0, 0, 0, 0, 0);
        }
        c.stats_start_ch0 = super::stats_out_blank(true);
        c.stats_final_ch0 = super::stats_out_blank(true);
        c.copy_attribution = "shared".to_string();
        let full = c.assemble().expect("assemble").evidence;
        for source in [
            "liveness.attempt_masking",
            "liveness.lc_base_masking",
            "liveness.cp_base_masking",
        ] {
            assert!(full.iter().any(|e| e.source == source), "{source}");
        }
        assert_eq!(full.last().expect("items").source, "copy_attribution");
        assert!(full.len() <= MAX_EVIDENCE_ITEMS, "{}", full.len());
        // Failures add more than fits.
        c.signal_error = "x".to_string();
        c.secondary_causes = vec!["x".to_string()];
        c.unknown_copy_slot_read = 1;
        c.unknown_copy_mask_read = 1;
        c.unknown_copy_bounds = 1;
        let cut = c.assemble().expect("assemble").evidence;
        assert_eq!(cut.len(), MAX_EVIDENCE_ITEMS);
        let last = cut.last().expect("items");
        assert_eq!(last.source, "evidence.dropped");
        let dropped = full.len() + 5 - (MAX_EVIDENCE_ITEMS - 1);
        assert_eq!(
            last.interpretation,
            format!("{dropped} items dropped; limit 64")
        );
        // Sweeps with many notes stay within the same limit.
        let sweep = direct_map::TraversalRecord {
            outcome: direct_map::TraversalOutcome::refused("chunk-read-failed", 100, 200),
            profile_id: "probe".to_string(),
            platform_cell: "sev-snp".to_string(),
            evidence_id: direct_map::TRAVERSAL_BASELINE_HANDLE.to_string(),
            gap_evidence: vec!["direct-map-census: x".to_string(); 20],
        };
        c.direct_map = Some(direct_map::DirectMapStored {
            baseline: Some(sweep.clone()),
            close: Some(sweep),
        });
        let swept = c.assemble().expect("assemble").evidence;
        assert_eq!(swept.len(), MAX_EVIDENCE_ITEMS);
        let lines = 2 * (direct_map::TRAVERSAL_KEPT_GAP_LINES + 1);
        assert_eq!(
            swept.last().expect("items").interpretation,
            format!("{} items dropped; limit 64", dropped + lines)
        );
    }

    #[test]
    fn masking_bounds_absent_without_channels() {
        // Attempt-only runs persist the attempt bound and
        // nothing else: absent channels emit no masking
        // evidence at all.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_attempt_run_opts(&tmp, misses_of(0, 0), MissOut::default(), false);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"source\":\"liveness.attempt_masking\",\"interpretation\":\"0\"")
        );
        assert!(!c.session.contains("liveness.lc_base_masking"));
        assert!(!c.session.contains("liveness.cp_base_masking"));
    }

    #[test]
    fn detail_losses_have_every_counter() {
        // Each counter of the collector gets a power of two of its own.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.has_end_cut = true;
        collector.end_vals = cut5(1, 0, 0, 0, 1);
        collector.has_final_stats = true;
        collector.stats_start = stats_ok(0, 0, 0, 0, 0);
        collector.stats_final = stats_ok(0, 0, 0, 0, 0);
        collector.stats_start.malformed = 100;
        collector.stats_start.dropped = 100;
        collector.stats_final.malformed = 102;
        collector.stats_final.dropped = 104;
        collector.recursion_missed = 8;
        collector.size_omitted = 16;
        collector.duration_omitted = 32;
        collector.signal_omitted = 64;
        collector.rejected = 128;
        collector.write_failed = 256;
        let losses = collector.detail_losses().expect("no overflow");
        assert_eq!(losses.map(|(_, n)| n), [1, 2, 4, 8, 16, 32, 64, 128, 256]);
        // A count that overflows the sum voids it instead of wrapping.
        collector.recursion_missed = u64::MAX;
        let losses = collector.detail_losses().expect("no overflow");
        assert_eq!(detail_loss_total(&losses), None);
    }

    #[test]
    fn submit_fail_overflow_voids_detail_loss() {
        // End to end: two saturated submit_fail legs keep every
        // other closure proof intact, so only the overflow voids
        // detail loss to unknown (pre-fix the sum wrapped to a
        // wrong-but-finite count).
        let tmp = TestDir::create("memveil-submit-overflow").expect("mkdtemp");
        let max = u64::MAX;
        let saturated = cut5(max, 0, 0, 0, max);
        let opts = RunOpts {
            channels: 2,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            vec![],
            saturated.clone(),
            saturated,
            0,
            zero_cut(),
            0,
            &opts,
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(c.session.contains("loss counters overflow"));
    }

    #[test]
    fn detail_leg_overflow_voids_detail_loss() {
        // End to end: a saturated recursion leg overflows an
        // otherwise exact detail total the same way.
        let tmp = TestDir::create("memveil-leg-overflow").expect("mkdtemp");
        let opts = RunOpts {
            channels: 1,
            misses: MissOut {
                ok: true,
                count: u64::MAX,
                ..Default::default()
            },
            misses2: MissOut {
                ok: true,
                count: u64::MAX,
                ..Default::default()
            },
            use_misses2: true,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            vec![],
            cut5(1, 0, 0, 0, 1),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(c.session.contains("loss counters overflow"));
    }

    struct ProbeOut {
        exit_code: i64,
        end_reason: String,
        outcome: String,
        diagnostic: String,
        events: String,
        session: String,
        polls_done: i64,
    }

    fn run_probe(
        tmp: &TestDir,
        kernel: &mut ScriptKernel,
        clock: ScriptClock,
        signal: ScriptSignal,
        budget: u64,
    ) -> ProbeOut {
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(base_config(&dir, budget));
        let mut clock = clock;
        let mut signal = signal;
        let result = collector.run(kernel, &mut clock, &mut signal, &mut writer);
        ProbeOut {
            exit_code: result.exit_code,
            end_reason: result.end_reason,
            outcome: result.outcome,
            diagnostic: result.diagnostic,
            events: read_text(&format!("{dir}/events.ndjson")),
            session: read_text(&format!("{dir}/session.json")),
            polls_done: kernel.polls_done,
        }
    }

    fn run_probe_filter(
        tmp: &TestDir,
        kernel: &mut ScriptKernel,
        clock: ScriptClock,
        signal: ScriptSignal,
        budget: u64,
        selector: &str,
    ) -> ProbeOut {
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut cfg = base_config(&dir, budget);
        cfg.has_device_filter = true;
        cfg.device_filter = selector.to_string();
        let mut collector = Collector::new(cfg);
        let mut clock = clock;
        let mut signal = signal;
        let result = collector.run(kernel, &mut clock, &mut signal, &mut writer);
        ProbeOut {
            exit_code: result.exit_code,
            end_reason: result.end_reason,
            outcome: result.outcome,
            diagnostic: result.diagnostic,
            events: read_text(&format!("{dir}/events.ndjson")),
            session: read_text(&format!("{dir}/session.json")),
            polls_done: kernel.polls_done,
        }
    }

    fn run_probe_dur(
        tmp: &TestDir,
        kernel: &mut ScriptKernel,
        clock: ScriptClock,
        signal: ScriptSignal,
        dur_s: u64,
    ) -> ProbeOut {
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut cfg = base_config(&dir, 134217728);
        cfg.duration_s = dur_s;
        let mut collector = Collector::new(cfg);
        let mut clock = clock;
        let mut signal = signal;
        let result = collector.run(kernel, &mut clock, &mut signal, &mut writer);
        ProbeOut {
            exit_code: result.exit_code,
            end_reason: result.end_reason,
            outcome: result.outcome,
            diagnostic: result.diagnostic,
            events: read_text(&format!("{dir}/events.ndjson")),
            session: read_text(&format!("{dir}/session.json")),
            polls_done: kernel.polls_done,
        }
    }

    #[test]
    fn probe_zero() {
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        zeros(&mut kernel, 5, 4);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.end_reason, "duration");
        assert_eq!(p.outcome, "finalized");
        assert_eq!(kinds(&p.events), vec!["counter_snapshot"; 4]);
        assert!(
            p.session
                .contains("\"detail\":{\"status\":\"complete_for_scope\"")
        );
        assert!(
            p.session
                .contains("\"aggregate\":{\"status\":\"complete_for_scope\"")
        );
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_canary() {
        // Hostile device names: only PCI scope persists verbatim.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(
            batch_poll(attempt_payload(0, base + 10, 64, "0000:00:0c.0")),
            1,
        );
        kernel.add_poll(
            batch_poll(attempt_payload(1, base + 11, 64, "ffff888012345000")),
            1,
        );
        kernel.add_poll(
            batch_poll(attempt_payload(
                2,
                base + 12,
                64,
                "../../home/canary-alice/x",
            )),
            1,
        );
        let long_name = "A".repeat(70);
        kernel.add_poll(batch_poll(attempt_payload(3, base + 13, 64, &long_name)), 1);
        kernel.add_poll(batch_poll(attempt_payload(4, base + 14, 64, "eth0")), 1);
        kernel.add_poll(timeout_poll(), 110);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(5, 5, 0, 0, 0));
        }
        cuts(&mut kernel, 5, 320, 5, 320, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(12),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert_eq!(
            count_occurrences(&p.events, "\"kind\":\"bounce_attempt\""),
            5
        );
        // Only PCI scope persists verbatim in the catalog; nothing escapes.
        assert!(p.session.contains("\"name\":\"0000:00:0c.0\""));
        assert!(!p.events.contains("canary-alice"));
        assert!(!p.session.contains("canary-alice"));
        assert!(!p.events.contains("ffff888012345000"));
        assert!(!p.session.contains("ffff888012345000"));
        check_integrity(&p.events, &p.session);
    }

    fn canary_kernel() -> (TestDir, ScriptKernel) {
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(
            batch_poll(attempt_payload(0, base + 10, 64, "0000:00:0c.0")),
            1,
        );
        kernel.add_poll(
            batch_poll(attempt_payload(1, base + 11, 64, "ffff888012345000")),
            1,
        );
        kernel.add_poll(
            batch_poll(attempt_payload(
                2,
                base + 12,
                64,
                "../../home/canary-alice/x",
            )),
            1,
        );
        let long_name = "A".repeat(70);
        kernel.add_poll(batch_poll(attempt_payload(3, base + 13, 64, &long_name)), 1);
        kernel.add_poll(batch_poll(attempt_payload(4, base + 14, 64, "eth0")), 1);
        kernel.add_poll(timeout_poll(), 110);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(5, 5, 0, 0, 0));
        }
        cuts(&mut kernel, 5, 320, 5, 320, 0, 0);
        (tmp, kernel)
    }

    #[test]
    fn probe_unmatched_selector_keeps_no_literal() {
        // Address-shaped selector, nothing matching: the
        // session keeps matched:false and no literal anywhere.
        let (tmp, mut kernel) = canary_kernel();
        let p = run_probe_filter(
            &tmp,
            &mut kernel,
            std_clock(12),
            ScriptSignal::new(),
            134217728,
            "0xffff888012345678",
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("\"matched\":false"));
        assert!(!p.session.contains("ffff888012345678"));
        assert!(!p.events.contains("ffff888012345678"));
        assert!(p.session.contains("matched no devices"));
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_matched_pci_selector_keeps_literal() {
        let (tmp, mut kernel) = canary_kernel();
        let p = run_probe_filter(
            &tmp,
            &mut kernel,
            std_clock(12),
            ScriptSignal::new(),
            134217728,
            "0000:00:0c.0",
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("\"device\":\"0000:00:0c.0\""));
        assert!(
            p.session
                .contains("device selection 0000:00:0c.0 dropped 4")
        );
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_matched_nonpci_selector_withholds_literal() {
        // "eth0" matches one observed device, but only PCI
        // scope names verbatim: matched with no literal.
        let (tmp, mut kernel) = canary_kernel();
        let p = run_probe_filter(
            &tmp,
            &mut kernel,
            std_clock(12),
            ScriptSignal::new(),
            134217728,
            "eth0",
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("\"matched\":true"));
        assert!(!p.session.contains("\"device\":\"eth0\""));
        assert!(p.session.contains("matched 1 device"));
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_attachwin() {
        // Attach-anchored window: a 20s init/attach gap must not
        // burn the 2s duration budget or backdate the window.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        zeros(&mut kernel, 5, 4);
        let mut clock = ScriptClock::new();
        clock.add(1000);
        clock.add(1001);
        clock.add(1002);
        clock.add(20000000000);
        clock.add(20000000000);
        clock.add(20000000000);
        clock.add(20000000001);
        clock.add(20000000002);
        clock.add(22000000001);
        for i in 0..7 {
            clock.add(22000000002 + i);
        }
        let p = run_probe_dur(&tmp, &mut kernel, clock, ScriptSignal::new(), 2);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.end_reason, "duration");
        assert!(p.session.contains("\"start_ns\":\"20000000000\""));
    }

    #[test]
    fn probe_stablen() {
        // End cut stabilizes on the second pair; values used.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        }
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zsnap.clone());
        kernel.add_snap(zsnap);
        kernel.add_snap(snap_ok(1, 64, 0, 0, 0, 0));
        let cut = snap_ok(1, 64, 1, 64, 0, 0);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        // The stable end values archive, not the torn first read.
        assert_eq!(count_occurrences(&p.events, "\"value\":\"1\""), 1);
        assert_eq!(count_occurrences(&p.events, "\"value\":\"64\""), 1);
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_neverstable() {
        // End reads never agree: unresolved, unknown, exit 0.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        zeros(&mut kernel, 5, 2);
        let mut flip = true;
        for _ in 0..20 {
            if flip {
                kernel.add_snap(snap_ok(1, 0, 0, 0, 0, 0));
            } else {
                kernel.add_snap(snap_ok(0, 0, 0, 0, 0, 0));
            }
            flip = !flip;
        }
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("snapshot unresolved"));
        assert!(
            p.session
                .contains("\"aggregate\":{\"status\":\"unavailable\"")
        );
        assert!(p.session.contains("no stable cut"));
        assert_eq!(count_occurrences(&p.events, "\"kind\":\"gap\""), 1);
    }

    #[test]
    fn probe_tornretry() {
        // End first read fails, retry pair agrees; values used.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        }
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zsnap.clone());
        kernel.add_snap(zsnap);
        kernel.add_snap(snap_err());
        let cut = snap_ok(1, 64, 1, 64, 0, 0);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert_eq!(
            count_occurrences(&p.events, "\"kind\":\"counter_snapshot\""),
            4
        );
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_recvgt() {
        // Bridge received exceeds kernel emitted: unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(record_batch(1, base + 11, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(2, 2, 0, 0, 0));
        }
        cuts(&mut kernel, 2, 128, 1, 64, 1, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(4),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("ring count unproven"));
    }

    #[test]
    fn probe_confirmact() {
        // Confirm drain consumes a straggler: unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(timeout_poll(), 4);
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 99);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        for _ in 0..3 {
            kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        }
        kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        cuts(&mut kernel, 1, 0, 1, 0, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("post-snapshot activity"));
        assert_eq!(count_occurrences(&p.events, "\"kind\":\"gap\""), 1);
    }

    #[test]
    fn probe_drainbudget() {
        // Drain clock jumps past budget: exhausted, unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 101);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        zeros(&mut kernel, 0, 4);
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 4);
        clock.add(base + 4);
        clock.add(base + 4);
        let latch = base + 61000000001;
        clock.add(latch);
        clock.add(latch + 1);
        clock.add(latch + 1);
        clock.add(latch + 2);
        clock.add(latch + 31000000002);
        clock.add(latch + 31000000003);
        clock.add(latch + 31000000004);
        clock.add(latch + 31000000005);
        let p = run_probe(&tmp, &mut kernel, clock, ScriptSignal::new(), 134217728);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("drain budget exhausted"));
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert!(s.stop.busy_at_drain);
    }

    #[test]
    fn probe_stopbudget() {
        // Close-out overruns the 5000 ms total: honest partial.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 200);
        let zstats = stats_ok(0, 0, 0, 0, 0);
        for _ in 0..5 {
            kernel.add_stats(zstats.clone());
        }
        zeros(&mut kernel, 0, 4);
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 4);
        clock.add(base + 4);
        clock.add(base + 4);
        let latch = base + 61000000001;
        clock.add(latch);
        clock.add(latch + 1);
        clock.add(latch + 1);
        clock.add(latch + 2);
        clock.add(latch + 6000000003);
        clock.add(latch + 6000000004);
        clock.add(latch + 6000000005);
        clock.add(latch + 6000000006);
        let p = run_probe(&tmp, &mut kernel, clock, ScriptSignal::new(), 134217728);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.outcome, "partial");
        // Quiescence precedes the budget in finalize order; the
        // measured overrun rides beside the budget in elapsed_ms.
        assert_eq!(s.stop.reason, "quiescence unproven");
        assert!(s.stop.elapsed_ms > 5000);
        assert!(!s.stop.busy_at_drain);
    }

    #[test]
    fn probe_stuckdrain() {
        // Producer never stops: 100000-poll bound, busy, unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 100000);
        kernel.add_poll(timeout_poll(), 100);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        let flow = stats_ok(100000, 100000, 0, 0, 0);
        kernel.add_stats(flow.clone());
        kernel.add_stats(flow);
        cuts(&mut kernel, 100000, 0, 100000, 0, 0, 0);
        let mut clock = ScriptClock::new();
        clock.step = 0;
        for i in 0..4 {
            clock.add(base + i);
        }
        clock.add(base + 4);
        clock.add(base + 4);
        for i in 4..8 {
            clock.add(base + i);
        }
        let p = run_probe_dur(&tmp, &mut kernel, clock, ScriptSignal::new(), 0);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("drain budget exhausted"));
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.drained_records, 100000);
        assert!(s.stop.busy_at_drain);
    }

    #[test]
    fn probe_stageddrain() {
        // Five records stuck staged at final: busy, error shutdown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 200);
        let zstats = stats_ok(0, 0, 0, 0, 0);
        for _ in 0..3 {
            kernel.add_stats(zstats.clone());
        }
        let stuck = stats_ok(5, 0, 5, 0, 0);
        kernel.add_stats(stuck.clone());
        kernel.add_stats(stuck);
        cuts(&mut kernel, 0, 0, 0, 0, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert!(s.stop.busy_at_drain);
        assert!(p.session.contains("error shutdown"));
    }

    #[test]
    fn probe_delaysubmit() {
        // Submit-fail increment lands mid-protocol; cut exact.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zsnap.clone());
        kernel.add_snap(zsnap);
        kernel.add_snap(snap_ok(1, 64, 0, 0, 0, 0));
        let cut = snap_ok(1, 64, 0, 0, 1, 0);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("detail loss 1 (submit_fail=(1)"));
    }

    #[test]
    fn probe_latesubmit() {
        // Submit increment lands after the cut: identity breaks.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 2, 128, 1, 64, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("kernel identity unproven"));
    }

    #[test]
    fn probe_lateemit() {
        // Emit increment lands after the cut: identity breaks.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(record_batch(1, base + 11, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 2, 2);
        cuts(&mut kernel, 3, 192, 2, 128, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(4),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("kernel identity unproven"));
    }

    #[test]
    fn probe_wrapobs() {
        // OBSERVED_WRAP seeded: epoch invalid, detail unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 6, 320, 0, 0, 1, 1);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("invalid epoch"));
    }

    #[test]
    fn probe_wrapemit() {
        // EMITTED_WRAP seeded: epoch invalid, detail unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 1, 64, 9, 64, 1, 4);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("invalid epoch"));
    }

    #[test]
    fn probe_wrapsubmit() {
        // SUBMIT_WRAP seeded: submit_fail renders unavailable.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 1, 64, 0, 0, 13, 16);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("invalid epoch"));
        assert!(p.session.contains("submit_fail=(unavailable)"));
    }

    #[test]
    fn probe_wrapobsbytes() {
        // OBSERVED_BYTES_WRAP: bytes invalid, detail stays exact.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 1, 500, 0, 0, 1, 2);
        // OBSERVED_BYTES_WRAP: exact (known) detail with the submit-fail counted.
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("detail loss 1 (submit_fail=(1)"));
        assert!(
            p.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"1\",")
        );
        assert!(
            p.session
                .contains("\"aggregate\":{\"status\":\"unavailable\"")
        );
    }

    #[test]
    fn probe_wrapemitbytes() {
        // EMITTED_BYTES_WRAP: bytes invalid, detail stays exact.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 1, 64, 0, 400, 1, 8);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(
            p.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"1\",")
        );
        assert!(
            p.session
                .contains("\"aggregate\":{\"status\":\"unavailable\"")
        );
    }

    #[test]
    fn probe_bytecov() {
        // BYTE_COVERAGE seeded: aggregate unavailable, no gap.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 1, 41, 0, 0, 1, 32);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("detail loss 1 (submit_fail=(1)"));
        assert!(
            p.session
                .contains("\"aggregate\":{\"status\":\"unavailable\"")
        );
        assert_eq!(count_occurrences(&p.events, "\"kind\":\"gap\""), 0);
    }

    #[test]
    fn probe_recoverable() {
        // Known combo: malformed + dropped + omitted + rejected.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(bad_utf8_batch(1, base + 11, 32), 1);
        kernel.add_poll(timeout_poll(), 1);
        kernel.add_poll(record_batch(99, base + 12, 48), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow_md(&mut kernel, 5, 3, 1, 1);
        cuts(&mut kernel, 5, 144, 5, 144, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(5),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        // The third batch arrives after the duration latch and
        // drains as omitted: 1 malformed + 1 dropped + 1 omitted
        // + 1 rejected.
        assert!(p.session.contains("detail loss 4 (submit_fail=(0)"));
        let session = parse_session(p.session.as_bytes()).expect("parse session");
        assert!(session.q_detail.has_loss_count);
        assert_eq!(session.q_detail.loss_count, 4);
        assert!(p.session.contains("malformed=(1)"));
        assert!(p.session.contains("dropped=(1)"));
        assert!(p.session.contains("duration_omitted=(1)"));
        assert!(p.session.contains("rejected=(1)"));
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_appendfail0() {
        // First attempt append fails: error path, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        err_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 1, 64, 1, 64, 0, 0);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        writer.append_faults.push(AppendFault {
            at: 1,
            kind: "error".to_string(),
        });
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(2);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.end_reason, "error");
        assert_eq!(result.outcome, "error");
    }

    #[test]
    fn probe_appendtorn() {
        // Second append fails: retained prefix + gap, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(record_batch(1, base + 11, 64), 1);
        err_flow(&mut kernel, 2, 2);
        cuts(&mut kernel, 2, 128, 2, 128, 0, 0);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        writer.append_faults.push(AppendFault {
            at: 2,
            kind: "error".to_string(),
        });
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(4);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.end_reason, "error");
        let events = read_text(&format!("{dir}/events.ndjson"));
        assert_eq!(count_occurrences(&events, "\"kind\":\"bounce_attempt\""), 1);
        assert_eq!(count_occurrences(&events, "\"kind\":\"gap\""), 1);
    }

    #[test]
    fn probe_catalogfull() {
        // 4097th distinct device: exhaustion, error path.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        for i in 0..4097 {
            kernel.add_poll(
                batch_poll(attempt_payload(i as u64, base + 10, 64, &format!("dev{i}"))),
                1,
            );
        }
        err_flow(&mut kernel, 4097, 4097);
        cuts(&mut kernel, 4097, 262208, 4097, 262208, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(8194),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
        assert_eq!(p.outcome, "error");
    }

    #[test]
    fn probe_hardpoll() {
        // Hard poll error with staged=1 observed, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(err_poll(), 1);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        kernel.add_stats(stats_ok(2, 1, 1, 0, 0));
        cuts(&mut kernel, 2, 128, 2, 128, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(3),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
        assert_eq!(count_occurrences(&p.events, "\"kind\":\"gap\""), 1);
    }

    #[test]
    fn probe_structfault() {
        // Short frame: structure fault, error path, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(short_frame_batch(), 1);
        err_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 1, 64, 1, 64, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(1),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
    }

    #[test]
    fn probe_structfaultq() {
        // Fault first, good record queued: never polled.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(short_frame_batch(), 1);
        kernel.add_poll(record_batch(1, base + 11, 64), 1);
        err_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 1, 64, 1, 64, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(1),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.polls_done, 1);
    }

    #[test]
    fn probe_durhard() {
        // Duration latch, then drain hard error: exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(timeout_poll(), 2);
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(err_poll(), 1);
        kernel.add_poll(timeout_poll(), 100);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        cuts(&mut kernel, 1, 0, 1, 0, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
        assert_eq!(p.outcome, "error");
    }

    #[test]
    fn probe_sigclose() {
        // Signal latch, then drain hard error: exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(err_poll(), 1);
        kernel.add_poll(timeout_poll(), 100);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
        cuts(&mut kernel, 1, 0, 1, 0, 0, 0);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let p = run_probe(&tmp, &mut kernel, std_clock(0), signal, 134217728);
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
    }

    #[test]
    fn probe_errdetfail() {
        // Collection error + detach failure: detach primary.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.detach_out = OpOut {
            ok: false,
            message: "scripted detach failure".to_string(),
        };
        kernel.add_poll(short_frame_batch(), 1);
        err_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 1, 64, 1, 64, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(1),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert!(
            p.session
                .contains("detach failed; shutdown evidence unresolved")
        );
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.reason, "admission close failed");
    }

    #[test]
    fn probe_combinederr() {
        // Error + detach failure + unresolved snap.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.detach_out = OpOut {
            ok: false,
            message: "scripted detach failure".to_string(),
        };
        kernel.add_poll(short_frame_batch(), 1);
        err_flow(&mut kernel, 1, 1);
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(zsnap.clone());
        kernel.add_snap(zsnap.clone());
        let mut flip = true;
        for _ in 0..20 {
            if flip {
                kernel.add_snap(snap_ok(1, 0, 0, 0, 0, 0));
            } else {
                kernel.add_snap(zsnap.clone());
            }
            flip = !flip;
        }
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(1),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, EXIT_ERROR);
        // First deviation wins; the unresolved snap is retained beside it.
        assert!(
            p.session
                .contains("detach failed; shutdown evidence unresolved")
        );
        assert!(p.session.contains("snapshot unresolved"));
    }

    #[test]
    fn probe_siginhand() {
        // Signal trips with a record in hand: omitted, exit 0.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 1, 64, 1, 64, 0, 0);
        let mut signal = ScriptSignal::new();
        signal.add("none");
        signal.add("pending");
        let p = run_probe(&tmp, &mut kernel, std_clock(2), signal, 134217728);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.end_reason, "signal");
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("signal_omitted=(1)"));
    }

    #[test]
    fn probe_sigreaderr() {
        // Signal read error in hand: error state, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 1, 64, 1, 64, 0, 0);
        let mut signal = ScriptSignal::new();
        signal.add("none");
        signal.add_error("scripted EIO");
        let p = run_probe(&tmp, &mut kernel, std_clock(2), signal, 134217728);
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
        assert!(p.diagnostic.contains("scripted EIO"));
    }

    #[test]
    fn probe_sigreaderr0() {
        // Signal read error before any poll: exit 1, no gap.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 0, 0, 0, 0, 0, 0);
        let mut signal = ScriptSignal::new();
        signal.add_error("scripted EIO");
        let p = run_probe(&tmp, &mut kernel, std_clock(0), signal, 134217728);
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(count_occurrences(&p.events, "\"kind\":\"gap\""), 0);
    }

    #[test]
    fn probe_sigsetupfail() {
        // Signal setup fails: refusal, exit 3, no output.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let mut signal = ScriptSignal::new();
        signal.setup_out = OpOut {
            ok: false,
            message: "scripted mask failure".to_string(),
        };
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(0);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.outcome, "refused");
        assert!(result.diagnostic.contains("signal setup"));
        assert!(!std::path::Path::new(&dir).exists());
    }

    #[test]
    fn probe_sigsetuprollback() {
        // Setup fails and close fails: residual, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.close_out = OpOut {
            ok: false,
            message: "scripted close failure".to_string(),
        };
        let mut signal = ScriptSignal::new();
        signal.setup_out = OpOut {
            ok: false,
            message: "scripted mask failure".to_string(),
        };
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(0);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.outcome, "refusal-rollback-failed");
        assert!(result.diagnostic.contains("scripted close failure"));
    }

    #[test]
    fn probe_attachfail() {
        // Attach fails: refusal, exit 3, dir gone.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.attach_out = OpOut {
            ok: false,
            message: "scripted attach failure".to_string(),
        };
        zeros(&mut kernel, 1, 2);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(0);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.outcome, "refused");
        assert!(!std::path::Path::new(&dir).exists());
    }

    #[test]
    fn probe_rollbackfail() {
        // Attach fails and close fails: residual, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.attach_out = OpOut {
            ok: false,
            message: "scripted attach failure".to_string(),
        };
        kernel.close_out = OpOut {
            ok: false,
            message: "scripted close failure".to_string(),
        };
        zeros(&mut kernel, 1, 2);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(0);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.outcome, "refusal-rollback-failed");
    }

    #[test]
    fn probe_nonzerostart() {
        // Stable but nonzero start: refusal, exit 3.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let cut = snap_ok(1, 0, 0, 0, 0, 0);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(0);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("start snapshot nonzero"));
    }

    #[test]
    fn probe_clockseam() {
        // End-pair timestamp jump: end_ns derives past it.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        let zsnap = snap_ok(0, 0, 0, 0, 0, 0);
        for _ in 0..4 {
            kernel.add_snap(zsnap.clone());
        }
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 4);
        clock.add(base + 4);
        clock.add(base + 4);
        clock.add(base + 5);
        let latch = base + 61000000001;
        clock.add(latch);
        clock.add(latch + 1);
        clock.add(latch + 1);
        clock.add(latch + 2);
        clock.add(latch + 3);
        clock.add(latch + 4);
        clock.add(latch + 5);
        clock.add(latch + 5000000000);
        clock.add(latch + 6);
        let p = run_probe(&tmp, &mut kernel, clock, ScriptSignal::new(), 134217728);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert!(s.window_end_ns > latch + 5000000000);
    }

    #[test]
    fn probe_ooo100() {
        // Out-of-order stamps past the cut: advance succeeds.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        let latch = base + 61000000001;
        let bent = latch + 5 + 1 + 100000000;
        kernel.add_poll(record_batch(0, bent + 50, 64), 1);
        kernel.add_poll(record_batch(1, bent + 10, 64), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 2, 2);
        cuts(&mut kernel, 2, 128, 2, 128, 0, 0);
        let mut clock = ScriptClock::new();
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 4);
        clock.add(base + 4);
        clock.add(base + 4);
        clock.add(base + 5);
        clock.add(base + 6);
        clock.add(base + 7);
        clock.add(latch);
        let tail = latch + 5;
        clock.add(latch + 1);
        clock.add(latch + 1);
        clock.add(latch + 2);
        clock.add(latch + 3);
        clock.add(latch + 4);
        clock.add(tail);
        clock.add(tail + 1);
        clock.add(tail + 2);
        clock.add(tail + 60);
        clock.add(tail + 61);
        let p = run_probe(&tmp, &mut kernel, clock, ScriptSignal::new(), 134217728);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        check_integrity(&p.events, &p.session);
    }

    #[test]
    fn probe_sizerefused() {
        // Budget refusal trips the size latch; capture replays.
        use crate::capture::reader::{default_limits, read_capture};
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.seq_patch = true;
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 190);
        kernel.add_poll(timeout_poll(), 102);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        let flow = stats_ok(190, 190, 0, 0, 0);
        for _ in 0..4 {
            kernel.add_stats(flow.clone());
        }
        cuts(&mut kernel, 190, 12160, 190, 12160, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(380),
            ScriptSignal::new(),
            131072,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.end_reason, "size_limit");
        assert_eq!(p.outcome, "finalized");
        let dir = format!("{}/cap", tmp.as_str());
        let replay = read_capture(&dir, false, default_limits());
        assert!(replay.is_ok());
    }

    #[test]
    fn probe_pausedbytes() {
        // Paused-before-byte-update cut: identity breaks.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 6), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 1, 1);
        cuts(&mut kernel, 2, 10, 1, 6, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("kernel identity unproven"));
    }

    #[test]
    fn probe_u64sum() {
        // MAX then 1 byte: sum guard omits + latches.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, u64::MAX), 1);
        kernel.add_poll(record_batch(1, base + 11, 1), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow(&mut kernel, 2, 2);
        cuts(&mut kernel, 2, u64::MAX, 2, u64::MAX, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(4),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.end_reason, "size_limit");
        assert_eq!(
            count_occurrences(&p.events, "\"kind\":\"bounce_attempt\""),
            1
        );
    }

    #[test]
    fn probe_flowinject() {
        // Counter-flow simulator cut O=2,S=2,E=0+BYTE_COVERAGE.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        steady_flow(&mut kernel, 0, 0);
        cuts(&mut kernel, 2, 0, 0, 0, 2, 32);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert!(p.session.contains("detail loss 2 (submit_fail=(2)"));
        assert!(
            p.session
                .contains("\"aggregate\":{\"status\":\"unavailable\"")
        );
        assert_eq!(count_occurrences(&p.events, "\"kind\":\"gap\""), 0);
    }

    #[test]
    fn probe_unsynced() {
        // Finalize reports present_unsynced: exit 1, files kept.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        zeros(&mut kernel, 5, 4);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        writer.finalize_status = "present_unsynced".to_string();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut clock = std_clock(2);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.outcome, "present_unsynced");
        assert!(std::path::Path::new(&format!("{dir}/events.ndjson")).exists());
    }

    #[test]
    fn probe_pool() {
        // Pool baseline + final around a quiet capture.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 104);
        zeros(&mut kernel, 5, 4);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_pool_sample = true;
        cfg.pool_root = pool_fixture("debugfs-ok");
        let mut collector = Collector::new(cfg);
        let mut clock = std_clock(2);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0);
        let events = read_text(&format!("{dir}/events.ndjson"));
        assert_eq!(count_occurrences(&events, "\"kind\":\"pool_sample\""), 2);
    }

    #[test]
    fn probe_poolcap() {
        // Long capture stops routine sampling at 4096 with a note.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 10000);
        zeros(&mut kernel, 5, 4);
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 3);
        clock.add(base + 3);
        clock.step = 1000000000;
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut cfg = base_config(&dir, 134217728);
        cfg.duration_s = 9000;
        cfg.has_pool_sample = true;
        cfg.pool_root = pool_fixture("debugfs-ok");
        let mut collector = Collector::new(cfg);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0);
        let session = read_text(&format!("{dir}/session.json"));
        assert!(session.contains("routine sampling stopped at 4096"));
        assert!(session.contains("quiet ticks past the cap persist nothing"));
        let events = read_text(&format!("{dir}/events.ndjson"));
        assert_eq!(events.lines().count(), 1 + 4096 + 4 + 1);
    }

    #[test]
    fn probe_poolpressure() {
        // Pressurized ticks persist past the cap to the 64 budget.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 10000);
        zeros(&mut kernel, 5, 4);
        let mut clock = ScriptClock::new();
        let base = 1000000000u64;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        clock.add(base + 3);
        clock.add(base + 3);
        clock.step = 1000000000;
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = ScriptWriter::new();
        let mut cfg = base_config(&dir, 134217728);
        cfg.duration_s = 9000;
        cfg.has_pool_sample = true;
        cfg.pool_root = pool_fixture("debugfs-pressure");
        let mut collector = Collector::new(cfg);
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0);
        let session = read_text(&format!("{dir}/session.json"));
        assert!(session.contains("routine sampling stopped at 4096"));
        assert!(session.contains("64 pressurized samples persisted past the cap"));
        assert!(session.contains("post-cap budget exhausted"));
        let events = read_text(&format!("{dir}/events.ndjson"));
        assert_eq!(events.lines().count(), 1 + 4096 + 64 + 4 + 1);
    }
    fn misses_of(count: u64, attempt: u64) -> MissOut {
        MissOut {
            ok: true,
            count,
            attempt,
            ..Default::default()
        }
    }

    fn misses_err(message: &str) -> MissOut {
        MissOut {
            ok: false,
            message: message.to_string(),
            ..Default::default()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn detail_misses8(
        bounce: u64,
        exit_misses: u64,
        sync_device: u64,
        sync_cpu: u64,
        lc_map: u64,
        lc_unmap: u64,
        deferred: u64,
        recovered: u64,
        attempt: u64,
    ) -> MissOut {
        MissOut {
            ok: true,
            count: 0,
            attempt,
            has_copy_detail: true,
            has_lc_detail: true,
            bounce,
            exit_misses,
            sync_device,
            sync_cpu,
            lc_map,
            lc_unmap,
            deferred,
            recovered,
            ..Default::default()
        }
    }

    fn detail_misses3(bounce: u64, deferred: u64, recovered: u64) -> MissOut {
        detail_misses8(bounce, 0, 0, 0, 0, 0, deferred, recovered, 0)
    }

    fn stable_detail() -> MissOut {
        detail_misses8(100, 3, 0, 0, 0, 0, 10, 110, 0)
    }

    fn detail_failed(attempt: u64, reason: &str) -> MissOut {
        MissOut {
            ok: true,
            attempt,
            detail_error: reason.to_string(),
            ..Default::default()
        }
    }

    fn bad37() -> Vec<u8> {
        vec![0u8; 37]
    }

    fn one_copy_run(tmp: &TestDir, misses: MissOut) -> super::script::CaseOut {
        one_copy_run_opts(tmp, misses, MissOut::default(), false, &RunOpts::default())
    }

    fn one_copy_run_opts(
        tmp: &TestDir,
        misses: MissOut,
        misses2: MissOut,
        use_misses2: bool,
        base: &RunOpts,
    ) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
            misses2,
            use_misses2,
            timeouts: base.timeouts,
            confirm_poll_err: base.confirm_poll_err,
            fail_confirm_stats: base.fail_confirm_stats,
            lower_bound: base.lower_bound,
            strict: base.strict,
            grade: base.grade.clone(),
            ..RunOpts::default()
        };
        run_case(
            tmp.as_str(),
            vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)],
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &opts,
        )
    }

    fn error_copy_run(tmp: &TestDir, misses: MissOut) -> super::script::CaseOut {
        error_copy_run_opts(tmp, misses, MissOut::default(), false)
    }

    fn error_copy_run_opts(
        tmp: &TestDir,
        misses: MissOut,
        misses2: MissOut,
        use_misses2: bool,
    ) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
            misses2,
            use_misses2,
            ..RunOpts::default()
        };
        run_case(
            tmp.as_str(),
            vec![bad37()],
            cut(1, 37, 1, 37),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        )
    }

    fn one_attempt_run_opts(
        tmp: &TestDir,
        misses: MissOut,
        misses2: MissOut,
        use_misses2: bool,
    ) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
            misses2,
            use_misses2,
            channels: 1,
            ..RunOpts::default()
        };
        run_case(
            tmp.as_str(),
            vec![],
            zero_cut(),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        )
    }

    fn one_lc_run(tmp: &TestDir, misses: MissOut) -> super::script::CaseOut {
        one_lc_run_opts(tmp, misses, MissOut::default(), false)
    }

    fn one_lc_run_opts(
        tmp: &TestDir,
        misses: MissOut,
        misses2: MissOut,
        use_misses2: bool,
    ) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
            misses2,
            use_misses2,
            channels: 2,
            ..RunOpts::default()
        };
        run_case(
            tmp.as_str(),
            vec![lc_raw(1, 1, 1, 121, 1021, 4096, 41)],
            zero_cut(),
            cut(1, 4096, 1, 4096),
            1,
            zero_cut(),
            0,
            &opts,
        )
    }

    fn error_lc_run(tmp: &TestDir, misses: MissOut) -> super::script::CaseOut {
        error_lc_run_opts(tmp, misses, MissOut::default(), false)
    }

    fn error_lc_run_opts(
        tmp: &TestDir,
        misses: MissOut,
        misses2: MissOut,
        use_misses2: bool,
    ) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
            misses2,
            use_misses2,
            channels: 2,
            ..RunOpts::default()
        };
        run_case(
            tmp.as_str(),
            vec![bad37()],
            cut(1, 37, 1, 37),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        )
    }

    fn run_copy_liveness(
        tmp: &TestDir,
        after_ms: u64,
        n_cp: i64,
        cut_cp: u64,
        misses: MissOut,
    ) -> super::script::CaseOut {
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let vals = live_clock_values(1000000000, true, true);
        let start = live_attach(&vals, true, true) + after_ms * 1_000_000;
        let mut payloads = Vec::new();
        for i in 0..100 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                9100 + i,
                start + i * 30000000,
                4096,
                9100 + i,
            ));
        }
        for i in 0..n_cp {
            payloads.push(cp_raw(
                2,
                3,
                1,
                9300 + i as u64,
                start + i as u64 * 30000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            misses,
            ..LiveOpts::default()
        };
        run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(100, 409600, 100, 409600),
            100,
            cut(cut_cp, cut_cp * 4096, cut_cp, cut_cp * 4096),
            cut_cp,
            &opts,
        )
    }

    #[test]
    fn nested_copies() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![
            cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0),
            cp_raw(2, 3, 1, 102, 1002, 1024, 1024, 0),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(2, 5120, 2, 5120),
            2,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.end_reason, "signal");
        assert_eq!(c.outcome, "finalized");
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(lines[0].contains("\"kind\":\"copy\""));
        assert!(lines[0].contains("\"operation_id\":\"lc-101\""));
        assert!(lines[1].contains("\"operation_id\":\"lc-102\""));
    }

    #[test]
    fn admitted_caps_carry_grade() {
        // The admission grade lands on every qualified
        // channel (bounce, lifecycle, copy, sync) and on no
        // auxiliary one (pool, conversion, region, task).
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(1, 1, 1, 201, 2001, 4096, 0, 4)];
        let opts = RunOpts {
            grade: "candidate".to_string(),
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &opts,
        );
        let s = parse_session(c.session.as_bytes()).expect("parse");
        assert!(s.cap_bounce_attempts.has_grade);
        assert_eq!(s.cap_bounce_attempts.grade, "candidate");
        assert!(s.cap_mapping_lifecycle.has_grade);
        assert_eq!(s.cap_mapping_lifecycle.grade, "candidate");
        assert!(s.cap_copy_bytes.has_grade);
        assert_eq!(s.cap_copy_bytes.grade, "candidate");
        assert!(s.cap_sync_requests.has_grade);
        assert_eq!(s.cap_sync_requests.grade, "candidate");
        assert!(!s.cap_pool_stats.has_grade);
        assert!(!s.cap_conversion_results.has_grade);
        assert!(!s.cap_region_state.has_grade);
        assert!(!s.cap_task_context.has_grade);
    }

    /// Correlation label of the first event line naming `needle`.
    fn correlation_of<'a>(events: &'a str, needle: &str) -> Vec<&'a str> {
        events
            .lines()
            .filter(|line| line.contains(needle))
            .map(|line| {
                let at = line.find("\"correlation\":\"").expect("correlation") + 15;
                let end = line[at..].find('"').expect("quote");
                &line[at..at + end]
            })
            .collect()
    }

    #[test]
    fn copies_pair_with_their_mapping_in_either_ring_order() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let opts = RunOpts {
            channels: 3,
            ..RunOpts::default()
        };
        // Copy ring first: the in-map copy reaches the collector before its
        // map record, a sync before it too; the unmap's copy after the unmap.
        let payloads = vec![
            cp_raw_ident(2, 3, 1, 1, 2001, 4096, 4096, 0, 2, 41),
            cp_raw_ident(1, 0, 2, 2, 2002, 4096, 0, 4, 1, 41),
            lc_raw(1, 1, 1, 121, 2000, 4096, 41),
            lc_raw(2, 1, 2, 122, 2003, 4096, 41),
            cp_raw_ident(2, 2, 2, 3, 2004, 4096, 4096, 0, 3, 41),
            // Never mapped in this capture: held, then persisted unpaired.
            cp_raw_ident(2, 3, 1, 4, 2005, 1024, 1024, 0, 1, 99),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            2,
            zero_cut(),
            4,
            &opts,
        );
        assert_eq!(
            correlation_of(&c.events, "\"mapping_id\":\"gen-41\""),
            ["direct"; 5],
            "{}",
            c.events
        );
        assert_eq!(
            correlation_of(&c.events, "\"mapping_id\":\"gen-99\""),
            ["unpaired"]
        );
        // The held records persist after the map that released them.
        let kinds: Vec<&str> = c
            .events
            .lines()
            .filter(|l| l.contains("gen-"))
            .map(|l| &l[l.find("\"kind\":\"").unwrap() + 8..])
            .map(|l| &l[..l.find('"').unwrap()])
            .collect();
        assert_eq!(
            kinds,
            [
                "map_result",
                "copy",
                "sync_request",
                "unmap",
                "copy",
                "copy"
            ]
        );
        assert!(c.session.contains("copy references unknown mapping"));
        assert!(!c.session.contains("sync references unknown mapping"));
    }

    #[test]
    fn held_copies_past_the_bound_land_unpaired() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let opts = RunOpts {
            channels: 3,
            ..RunOpts::default()
        };
        let n = super::HELD_MAX as u64 + 1;
        let mut payloads: Vec<Vec<u8>> = (0..n)
            .map(|i| cp_raw_ident(2, 3, 1, i, 3000 + i, 64, 64, 0, 1, 1000 + i))
            .collect();
        // The first record's map arrives after the bound pushed it out.
        payloads.push(lc_raw(1, 1, 1, 500, 2999, 64, 1000));
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            1,
            zero_cut(),
            n,
            &opts,
        );
        assert_eq!(
            correlation_of(&c.events, "\"mapping_id\":\"gen-1000\""),
            ["unpaired", "direct"]
        );
        assert_eq!(
            c.events
                .lines()
                .filter(|l| l.contains("\"kind\":\"copy\""))
                .count() as u64,
            n
        );
    }

    #[test]
    fn clamped_copy_keeps_effective() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(2, 7, 1, 211, 2011, 4096, 1024, 0)];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 5);
        // Requested bytes stay in the aggregate counters only;
        // the event carries the executed 1024.
        assert!(lines[0].contains("\"bytes\":\"1024\""));
        assert!(!lines[0].contains("4096"));
    }

    #[test]
    fn early_zero_persists_proved_zero() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(2, 10, 2, 221, 2021, 512, 0, 0)];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 512, 1, 512),
            1,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 5);
        assert!(lines[0].contains("\"kind\":\"copy\""));
        assert!(lines[0].contains("\"bytes\":\"0\""));
        assert!(lines[0].contains("\"direction\":\"bounce_to_original\""));
    }

    #[test]
    fn reuse_reports_distinct_ids() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![
            lc_raw(1, 1, 1, 121, 1021, 4096, 41),
            lc_raw(1, 1, 1, 122, 1022, 4096, 42),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            cut(2, 8192, 2, 8192),
            2,
            zero_cut(),
            0,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 6);
        assert!(lines[0].contains("\"mapping_id\":\"gen-41\""));
        assert!(lines[1].contains("\"mapping_id\":\"gen-42\""));
        assert!(lines[0].contains("\"correlation\":\"direct\""));
        assert!(lines[1].contains("\"correlation\":\"direct\""));
    }

    #[test]
    fn a_48_byte_copy_record_is_refused() {
        // A payload of a size that no channel sends is one rejected record.
        let mut old = cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0);
        old[4..6].copy_from_slice(&1u16.to_le_bytes());
        old.truncate(48);
        let mut collector = Collector::new(CollectorConfig::default());
        let verdict = collector.admit(
            &old,
            &mut ScriptClock::new(),
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
            u64::MAX,
        );
        assert_eq!(verdict, "error-path");
        assert_eq!(collector.rejected, 1);
        assert_eq!(collector.persisted_copy, 0);
    }

    #[test]
    fn unknown_copy_drops_as_rejected() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(2, 0, 1, 231, 2031, 4096, 0, 1)];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &RunOpts::default(),
        );
        // Known loss: the delivered record is counted, never
        // persisted, and the capture still finalizes.
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.outcome, "finalized");
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(!c.events.contains("\"kind\":\"copy\""));
        assert!(c.session.contains("detail loss 1 (submit_fail=(0)"));
        assert!(c.session.contains("rejected=(1)"));
        assert!(c.session.contains("first unknown copy: SLOT_READ"));
    }

    #[test]
    fn unknown_copies_counted_per_reason() {
        // Each unknown copy charges its wire reason; the detail names the first.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let reasons = [5u64, 6, 5, 1, 2, 3];
        let mut payloads = Vec::new();
        for (i, reason) in reasons.iter().enumerate() {
            payloads.push(cp_raw(
                2,
                0,
                2,
                240 + i as u64,
                2040 + i as u64,
                4096,
                0,
                *reason,
            ));
        }
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(6, 24576, 6, 24576),
            6,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert!(!c.events.contains("\"kind\":\"copy\""));
        assert!(c.session.contains("detail loss 6 (submit_fail=(0)"));
        assert!(c.session.contains("rejected=(6)"));
        assert!(c.session.contains("first unknown copy: LAYOUT"));
        assert!(
            c.session
                .contains("\"source\":\"copy.unknown_layout\",\"interpretation\":\"2\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy.unknown_shift\",\"interpretation\":\"1\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy.unknown_slot_read\",\"interpretation\":\"1\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy.unknown_mask_read\",\"interpretation\":\"1\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy.unknown_bounds\",\"interpretation\":\"1\"")
        );
    }

    #[test]
    fn recursion_misses_are_detail_loss() {
        // Kernel-skipped program runs never reach a ring; they
        // are loss, so a clean ring with misses is not complete.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(5, 0));
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("detail loss 5 (submit_fail=(0)"));
        assert!(c.session.contains("recursion_missed=(5)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"5\",")
        );
        assert!(
            c.session
                .contains("channels attempt:(submit_fail=0 malformed=0 dropped=0)")
        );
    }

    #[test]
    fn detail_loss_names_its_channel() {
        // Per-channel transport loss rides in a channels suffix
        // after the pooled pairs; the pooled totals stay first.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)];
        let opts = RunOpts {
            ch2mal: 1,
            ch2drop: 2,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut5(7, 28672, 4, 16384, 3),
            1,
            &opts,
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("detail loss 6 (submit_fail=(3)"));
        assert!(c.session.contains("malformed=(1)"));
        assert!(c.session.contains("dropped=(2)"));
        assert!(
            c.session
                .contains("copy:(submit_fail=3 malformed=1 dropped=2)")
        );
    }

    #[test]
    fn strict_close_out_exits_partial() {
        // Finalized partial verdicts exit 0 normally; strict
        // restores exit 4 for the same close-out.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mk = || vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)];
        let plain = run_case(
            tmp.as_str(),
            mk(),
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &RunOpts::default(),
        );
        assert_eq!(plain.exit_code, EXIT_OK);
        let tmp2 = TestDir::create("memveil-lc").expect("mkdtemp");
        let opts = RunOpts {
            strict: true,
            ..RunOpts::default()
        };
        let strict = run_case(
            tmp2.as_str(),
            mk(),
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &opts,
        );
        assert_eq!(strict.exit_code, EXIT_PARTIAL);
    }

    #[test]
    fn identity_budget_latches_gate() {
        // The gate stops while the costliest next record (a map
        // plus its mapping, cost 2) still fits under the
        // reader-mirroring identity budget.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "test-profile-1".to_string(),
            pid: 7,
            ..Default::default()
        };
        let mut collector = Collector::new(cfg.clone());
        collector.persisted_attempt = 4194302;
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut signal = ScriptSignal::new();
        signal.add("none");
        assert_eq!(
            collector.gate(&mut clock, &mut signal, 60000000000),
            "closed"
        );
        assert_eq!(collector.stop_reason, "size_limit");
        let mut collector2 = Collector::new(cfg);
        collector2.persisted_map = 2097150;
        collector2.persisted_map_ok = 2097150;
        let mut clock2 = ScriptClock::new();
        clock2.add(0);
        let mut signal2 = ScriptSignal::new();
        signal2.add("none");
        assert_eq!(collector2.gate(&mut clock2, &mut signal2, 60000000000), "");
    }

    #[test]
    fn zero_recursion_misses_stay_complete() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(0, 0));
        assert!(c.session.contains("detail loss 0 (submit_fail=(0)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
    }

    #[test]
    fn unreadable_recursion_misses_make_loss_unknown() {
        // An unreadable count can never be reported as zero.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_err("fdinfo gone"));
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("detail loss unknown (recursion misses unreadable: fdinfo gone")
        );
        assert!(c.session.contains("recursion_missed=(unavailable)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn attempt_misses_make_aggregate_partial() {
        // Skipped attempt runs never advance the aggregate counters.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(5, 3));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("attempt program runs skipped 3 (recursion)")
        );
    }

    #[test]
    fn attempt_loss_lower_bound_labels_aggregate() {
        // Kernels that skip programs in trace_call_bpf
        // without counting them: a claimed aggregate count is
        // a lower bound there and the reason says so.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mk = || vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)];
        let c = run_case(
            tmp.as_str(),
            mk(),
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &RunOpts {
                misses: misses_of(5, 3),
                lower_bound: true,
                ..RunOpts::default()
            },
        );
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains(crate::capture::loss_check::LOWER_BOUND_PHRASE)
        );
        let tmp2 = TestDir::create("memveil-lc").expect("mkdtemp");
        let zero = run_case(
            tmp2.as_str(),
            mk(),
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &RunOpts {
                misses: misses_of(5, 0),
                lower_bound: true,
                ..RunOpts::default()
            },
        );
        assert!(
            zero.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            zero.session
                .contains(crate::capture::loss_check::LOWER_BOUND_PHRASE)
        );
        let tmp3 = TestDir::create("memveil-lc").expect("mkdtemp");
        let plain = one_copy_run(&tmp3, misses_of(5, 3));
        assert!(
            !plain
                .session
                .contains(crate::capture::loss_check::LOWER_BOUND_PHRASE)
        );
    }

    #[test]
    fn copy_only_misses_keep_aggregate_complete() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(5, 0));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
    }

    #[test]
    fn admitted_frame_skips_only_its_own_signal_check() {
        // Head check, frame, gate check, timeout, head check latches.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(0, 0));
        assert_eq!(c.end_reason, "signal");
        assert_eq!(c.signal_checks, 3);
        assert_eq!(c.loop_polls, 2);
    }

    #[test]
    fn foreign_payload_aborts() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = run_case(
            tmp.as_str(),
            vec![bad37()],
            cut(1, 37, 1, 37),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &RunOpts::default(),
        );
        assert!(
            c.session
                .contains("\"integrity\":{\"algorithm\":\"sha256\"")
        );
        assert_eq!(c.exit_code, EXIT_ERROR);
        assert_eq!(c.end_reason, "error");
        assert_eq!(c.outcome, "error");
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 5);
        for line in lines.iter().take(4) {
            assert!(line.contains("\"kind\":\"counter_snapshot\""));
        }
        assert!(lines[4].contains("\"kind\":\"gap\""));
        assert!(lines[4].contains("\"reason\":\"detail closure unproven: error shutdown\""));
    }

    #[test]
    fn lifecycle_geometry_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "test-profile-1".to_string(),
            pid: 7,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            has_lifecycle: true,
            lifecycle_ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.channels = 3;
        kernel.ring_geom1.map_type = 2;
        let mut signal = ScriptSignal::new();
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.outcome, "refused");
        assert!(result.diagnostic.contains("map lc mv_lifecycle geometry"));
        assert!(!std::path::Path::new(&format!("{}/cap/events.ndjson", tmp.as_str())).exists());
    }

    #[test]
    fn stop_open_mappings_exact() {
        // Two successful maps, one unmap, one failed map:
        // the stop wire reports exactly one open mapping
        // (failed maps never count as opened).
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![
            lc_raw(1, 1, 1, 121, 1021, 4096, 41),
            lc_raw(1, 1, 1, 122, 1022, 4096, 42),
            lc_raw(2, 3, 2, 123, 1023, 4096, 41),
            lc_raw(1, 0, 1, 124, 1024, 4096, 0),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            cut(4, 16384, 4, 16384),
            4,
            zero_cut(),
            0,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("\"open_mappings\":\"1\""));
        assert!(c.session.contains("\"outcome\":\"partial\""));
    }

    #[test]
    fn stop_open_mappings_saturate() {
        // A failed map plus an unpaired unmap: unmaps outrun
        // successful maps, so open mappings saturate at zero
        // instead of wrapping.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![
            lc_raw(1, 0, 1, 131, 1031, 4096, 0),
            lc_raw(2, 3, 2, 132, 1032, 4096, 9),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            cut(2, 8192, 2, 8192),
            2,
            zero_cut(),
            0,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("\"open_mappings\":\"0\""));
    }

    #[test]
    fn stop_open_mappings_balance_limit() {
        // The wire count is a persisted-event balance, not an
        // inventory: an unpaired unmap masks a still-open map
        // made after it.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![
            lc_raw(2, 3, 2, 141, 1041, 4096, 9),
            lc_raw(1, 1, 1, 142, 1042, 4096, 41),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            cut(2, 8192, 2, 8192),
            2,
            zero_cut(),
            0,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("\"open_mappings\":\"0\""));
    }

    #[test]
    fn stop_open_mappings_churn() {
        // 500 map/unmap cycles persist as 1000 paired records
        // plus 4 snapshots; the balance closes at zero.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut payloads = Vec::new();
        for i in 0..500 {
            let generation = 100 + i as u64;
            let seq = 1000 + 2 * i as u64;
            let ktime = 5000 + 2 * i as u64;
            payloads.push(lc_raw(1, 1, 1, seq, ktime, 4096, generation));
            payloads.push(lc_raw(2, 3, 2, seq + 1, ktime + 1, 4096, generation));
        }
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            cut(1000, 4096000, 1000, 4096000),
            1000,
            zero_cut(),
            0,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.outcome, "finalized");
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 1004);
        assert!(lines[0].contains("\"mapping_id\":\"gen-100\""));
        assert!(lines[1].contains("\"mapping_id\":\"gen-100\""));
        assert!(c.session.contains("\"open_mappings\":\"0\""));
    }

    #[test]
    fn exact_copy_loss_zero_stays_complete() {
        // E=100, D=10, R=110: every skipped or deferred copy
        // recovered, so busy capture stays complete.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(100, 3, 0, 0, 0, 0, 10, 110, 0));
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("detail loss 0 (submit_fail=(0)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(c.session.contains("copy.mv_bounce_misses"));
        assert!(c.session.contains("copy.deferred"));
        assert!(c.session.contains("copy.recovered"));
    }

    #[test]
    fn exact_copy_loss_positive_is_partial() {
        // Others=2 (unmap 1 excluded), E=10, D=2, R=5: loss is 2+7=9.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(10, 4, 1, 0, 1, 1, 2, 5, 0));
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("detail loss 9 (submit_fail=(0)"));
        assert!(c.session.contains("recursion_missed=(9)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"9\",")
        );
    }

    #[test]
    fn exact_copy_loss_negative_is_unknown() {
        // R exceeds E+D: counters contradict, loss unknown.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(5, 0, 0, 0, 0, 0, 0, 10, 0));
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(c.session.contains("contradict"));
        assert!(c.session.contains("copy.mv_bounce_misses"));
    }

    #[test]
    fn exact_copy_loss_counts_attempt_misses() {
        // Attempt misses charge both detail and the aggregate.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(10, 4, 1, 0, 1, 1, 2, 5, 3));
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("detail loss 12 (submit_fail=(0)"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("attempt program runs skipped 3 (recursion)")
        );
    }

    #[test]
    fn copy_contradiction_keeps_aggregate_complete() {
        // A copy-counter contradiction poisons detail, not a clean aggregate.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(5, 0, 0, 0, 0, 0, 0, 10, 0));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
    }

    #[test]
    fn copy_contradiction_keeps_attempt_loss() {
        // Attempt skips still charge the aggregate under a contradiction.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(5, 0, 0, 0, 0, 0, 0, 10, 2));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"2\",")
        );
        assert!(
            c.session
                .contains("attempt program runs skipped 2 (recursion)")
        );
    }

    #[test]
    fn copy_overflow_keeps_aggregate_complete() {
        // A copy-counter overflow poisons detail, not a clean aggregate.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_misses8(u64::MAX, 0, 0, 0, 0, 0, 1, 0, 0));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(c.session.contains("copy recursion counters overflow"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
    }

    fn run_geom(tmp: &TestDir, fb: super::GeomOut, claims: super::GeomOut) -> super::RunResult {
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "test-profile-1".to_string(),
            pid: 7,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            has_copy: true,
            copy_ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.channels = 3;
        kernel.fb_geom = fb;
        kernel.claims_geom = claims;
        let mut signal = ScriptSignal::new();
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        collector.run(&mut kernel, &mut clock, &mut signal, &mut writer)
    }

    fn good_fb() -> super::GeomOut {
        super::GeomOut {
            ok: true,
            map_type: 2,
            key_size: 4,
            value_size: 8,
            max_entries: 4,
            message: String::new(),
        }
    }

    fn good_claims() -> super::GeomOut {
        super::GeomOut {
            ok: true,
            map_type: 2,
            key_size: 4,
            value_size: 16,
            max_entries: 4096,
            message: String::new(),
        }
    }

    #[test]
    fn copy_fb_geometry_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let fb = super::GeomOut {
            ok: false,
            map_type: 0,
            key_size: 0,
            value_size: 0,
            max_entries: 0,
            message: "scripted fb failure".to_string(),
        };
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_copy_fb:"));
    }

    #[test]
    fn copy_fb_wrong_type_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut fb = good_fb();
        fb.map_type = 1;
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_copy_fb geometry"));
    }

    #[test]
    fn copy_fb_wrong_key_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut fb = good_fb();
        fb.key_size = 8;
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_copy_fb geometry"));
    }

    #[test]
    fn copy_fb_wrong_value_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut fb = good_fb();
        fb.value_size = 4;
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_copy_fb geometry"));
    }

    #[test]
    fn copy_claims_wrong_type_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.map_type = 1;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_claims geometry"));
    }

    #[test]
    fn copy_claims_wrong_key_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.key_size = 8;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_claims geometry"));
    }

    #[test]
    fn copy_claims_wrong_value_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.value_size = 8;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_claims geometry"));
    }

    #[test]
    fn copy_claims_wrong_max_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.max_entries = 1024;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(result.diagnostic.contains("map cp mv_claims geometry"));
    }

    #[test]
    fn copy_arm_failure_refuses_start() {
        // A failed arm write fails the capture closed, never unarmed.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let opts = RunOpts {
            arm_out: OpOut {
                ok: false,
                message: "map write denied".to_string(),
            },
            read_files: false,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            vec![],
            zero_cut(),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, EXIT_REFUSAL);
        assert_eq!(c.outcome, "refused");
        assert!(c.diagnostic.contains("arm copy"));
        assert_eq!(c.calls, ["attach", "gate", "arm"]);
    }

    #[test]
    fn copy_disarm_failure_makes_detail_unknown() {
        // A failed disarm write leaves copy detail unknown, never complete.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)];
        let opts = RunOpts {
            disarm_out: OpOut {
                ok: false,
                message: "map write denied".to_string(),
            },
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &opts,
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(c.session.contains("copy disarm"));
    }

    #[test]
    fn lost_records_leave_an_empty_relation_open() {
        // One copy, no sync: complete only while nothing was lost.
        for (lost, want) in [
            (
                0,
                "\"sync_attribution\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\"",
            ),
            (
                1,
                "\"sync_attribution\":{\"status\":\"partial\",\"loss_count\":null",
            ),
        ] {
            let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
            let c = run_case(
                tmp.as_str(),
                vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)],
                zero_cut(),
                zero_cut(),
                0,
                cut(1, 4096, 1, 4096),
                1,
                &RunOpts {
                    ch1mal: lost,
                    ..RunOpts::default()
                },
            );
            assert!(c.session.contains(want), "{}", c.session);
        }
    }

    #[test]
    fn lost_unmaps_leave_the_mapping_relation_open() {
        // One map with its copy, no unmap: open, or its release was lost.
        for (lost, want) in [
            (
                0,
                "\"mapping_release\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\"",
            ),
            (
                1,
                "\"mapping_release\":{\"status\":\"partial\",\"loss_count\":null",
            ),
        ] {
            let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
            let c = run_case(
                tmp.as_str(),
                vec![
                    cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0),
                    lc_raw(1, 1, 1, 102, 1002, 4096, 102),
                ],
                zero_cut(),
                cut(1, 4096, 1, 4096),
                1,
                cut(1, 4096, 1, 4096),
                1,
                &RunOpts {
                    ch1mal: lost,
                    ..RunOpts::default()
                },
            );
            assert!(c.session.contains(want), "{}", c.session);
            assert_eq!(
                c.session
                    .contains("no unmap records, and detail loss may hide them"),
                lost > 0
            );
        }
    }

    #[test]
    fn copy_arm_disarm_bracket_the_capture() {
        // The arm write lands after attach, the disarm before detach.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(0, 0));
        assert_eq!(c.calls, ["attach", "gate", "arm", "disarm", "detach"]);
    }

    #[test]
    fn copy_disarm_precedes_detach_on_error_close() {
        // The error path disarms before detach like the normal close.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_copy_run(&tmp, misses_of(0, 0));
        assert_eq!(c.outcome, "error");
        assert_eq!(c.calls, ["attach", "gate", "arm", "disarm", "detach"]);
    }
    #[test]
    fn stable_second_miss_read_keeps_exact_loss() {
        // Unchanged counters after settle and drain keep exact loss.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            stable_detail(),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("detail loss 0 (submit_fail=(0)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(!c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn moved_unmap_misses_void_liveness_terms() {
        // Finding-5 repro: first read zero unmap misses,
        // second read one. The lifecycle liveness terms go
        // unknown (never verified on first reads), the
        // copy channel is unaffected, and a stable pair
        // stays known.
        let tmp = TestDir::create("memveil-settle").expect("mkdtemp");
        let dir = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_lifecycle = true;
        let mut collector = super::Collector::new(cfg);
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            count: 0,
            attempt: 0,
            has_lc_detail: true,
            ..Default::default()
        };
        collector.read_misses(&mut kernel);
        assert!(!collector.misses_unstable_lc);
        kernel.misses_out = MissOut {
            ok: true,
            count: 1,
            attempt: 0,
            has_lc_detail: true,
            lc_unmap: 1,
            ..Default::default()
        };
        collector.verify_misses_stable(&mut kernel);
        assert!(collector.misses_unstable_lc);
        assert!(!collector.misses_unstable_cp);
        assert_eq!(collector.liveness_misses(false), ((0, 0), false));
        // Stable pair: same values twice stays known.
        let mut collector = super::Collector::new({
            let mut cfg = base_config(&dir, 134217728);
            cfg.has_lifecycle = true;
            cfg
        });
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            count: 1,
            attempt: 0,
            has_lc_detail: true,
            lc_unmap: 1,
            ..Default::default()
        };
        collector.read_misses(&mut kernel);
        collector.verify_misses_stable(&mut kernel);
        assert!(!collector.misses_unstable_lc);
        assert_eq!(collector.liveness_misses(false), ((0, 1), true));
    }

    #[test]
    fn moved_aggregate_without_detail_voids_both_channels() {
        // No-detail mode: first read zero aggregate, second
        // read one with the attempt read steady. The channel
        // slice moved, so both channels' terms go unknown;
        // an attempt-only move leaves them known.
        let tmp = TestDir::create("memveil-settle").expect("mkdtemp");
        let dir = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_lifecycle = true;
        let mut collector = super::Collector::new(cfg);
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            count: 0,
            attempt: 0,
            ..Default::default()
        };
        collector.read_misses(&mut kernel);
        kernel.misses_out = MissOut {
            ok: true,
            count: 1,
            attempt: 0,
            ..Default::default()
        };
        collector.verify_misses_stable(&mut kernel);
        assert!(collector.misses_unstable_lc);
        assert!(collector.misses_unstable_cp);
        assert_eq!(collector.liveness_misses(false), ((0, 0), false));
        assert_eq!(collector.liveness_misses(true), ((0, 0), false));
        // Attempt-only move: channel slice steady, terms known.
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_lifecycle = true;
        let mut collector = super::Collector::new(cfg);
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            count: 0,
            attempt: 0,
            ..Default::default()
        };
        collector.read_misses(&mut kernel);
        kernel.misses_out = MissOut {
            ok: true,
            count: 1,
            attempt: 1,
            ..Default::default()
        };
        collector.verify_misses_stable(&mut kernel);
        assert!(!collector.misses_unstable_lc);
        assert!(!collector.misses_unstable_cp);
        assert_eq!(collector.liveness_misses(false), ((0, 0), true));
    }

    #[test]
    fn grown_entry_misses_after_detach_make_loss_unknown() {
        // E grows after the first read: detail loss unknown,
        // unsettled counters omitted (never stale-exact).
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(101, 3, 0, 0, 0, 0, 10, 110, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(!c.session.contains("\"source\":\"copy.mv_bounce_misses\""));
    }

    #[test]
    fn grown_deferred_after_detach_make_loss_unknown() {
        // D grows after the first read: detail loss unknown,
        // unsettled counters omitted (never stale-exact).
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(100, 3, 0, 0, 0, 0, 11, 110, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(!c.session.contains("\"source\":\"copy.deferred\""));
    }

    fn lc_frame(kind: u16, flags: u16, generation: u64, seq: u64) -> Vec<u8> {
        // Minimal valid MVLC v2 frame: magic, version, kind,
        // flags, dir, seq, ktime, size, generation.
        let mut out = vec![0u8; 44];
        out[0..4].copy_from_slice(&0x434C_564Du32.to_le_bytes());
        out[4..6].copy_from_slice(&2u16.to_le_bytes());
        out[6..8].copy_from_slice(&kind.to_le_bytes());
        out[8..10].copy_from_slice(&flags.to_le_bytes());
        out[10..12].copy_from_slice(&0u16.to_le_bytes());
        out[12..20].copy_from_slice(&seq.to_le_bytes());
        out[20..28].copy_from_slice(&100u64.to_le_bytes());
        out[28..36].copy_from_slice(&4096u64.to_le_bytes());
        out[36..44].copy_from_slice(&generation.to_le_bytes());
        out
    }

    fn lc_unmap_frame(generation: u64) -> Vec<u8> {
        // Flags OK|SKIP_SYNC|GEN_MISS, as outer synths and
        // unassigned cleanups emit.
        lc_frame(2, 7, generation, 1)
    }

    fn lifecycle_collector(dir: &str) -> super::Collector {
        let mut cfg = base_config(dir, 134217728);
        cfg.has_lifecycle = true;
        super::Collector::new(cfg)
    }

    fn opened_writer(dir: &str) -> ScriptWriter {
        std::fs::create_dir_all(dir).expect("cap dir");
        let mut writer = ScriptWriter::new();
        let created = writer.create(&format!("{dir}/events.ndjson"), 134217728);
        assert!(created.ok, "{:?}", created.message);
        writer
    }

    #[test]
    fn unmap_skip_excluded_from_published_bound() {
        // F2: one skipped unmap charges zero on both sums
        // whether or not a gen-0 unmap was delivered (an
        // assigned outer synth arrives wire-identical to a
        // hooked cleanup, so no delivered shape can credit
        // the repair). The raw counter stays for
        // liveness/provenance.
        let tmp = TestDir::create("memveil-f2").expect("mkdtemp");
        for has_copy_detail in [false, true] {
            for delivered in [false, true] {
                let dir = format!("{}/cap-{has_copy_detail}-{delivered}", tmp.as_str());
                let mut collector = lifecycle_collector(&dir);
                if delivered {
                    let mut clock = ScriptClock::new();
                    let mut signal = ScriptSignal::new();
                    let mut writer = opened_writer(&dir);
                    let verdict = collector.admit_lifecycle(
                        &lc_unmap_frame(0),
                        &mut clock,
                        &mut signal,
                        &mut writer,
                        u64::MAX,
                    );
                    assert_eq!(verdict, "");
                }
                let mut kernel = ScriptKernel::new();
                kernel.misses_out = MissOut {
                    ok: true,
                    count: 1,
                    attempt: 0,
                    has_copy_detail,
                    has_lc_detail: true,
                    lc_unmap: 1,
                    ..Default::default()
                };
                collector.read_misses(&mut kernel);
                let tag = format!("copy_detail={has_copy_detail} delivered={delivered}");
                assert!(collector.has_recursion, "{tag}");
                assert_eq!(collector.recursion_missed, 0, "{tag}");
                assert_eq!(collector.rec_lc_unmap, 1, "{tag}");
            }
        }
    }

    #[test]
    fn grown_recovered_after_detach_make_loss_unknown() {
        // R grows after the first read: detail loss unknown,
        // unsettled counters omitted (never stale-exact).
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(100, 3, 0, 0, 0, 0, 10, 111, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(!c.session.contains("\"source\":\"copy.recovered\""));
    }

    #[test]
    fn unreadable_second_miss_read_makes_loss_unknown() {
        // An unreadable second read cannot prove a quiet stop.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            misses_err("fdinfo gone"),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("recursion misses unreadable after settle")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn error_close_stable_read_keeps_error_cause() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_copy_run_opts(&tmp, stable_detail(), stable_detail(), true);
        assert_eq!(c.outcome, "error");
        assert!(c.session.contains("error shutdown"));
        assert!(!c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn error_close_grown_entry_misses_note_post_snapshot() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(101, 3, 0, 0, 0, 0, 10, 110, 0),
            true,
        );
        assert_eq!(c.outcome, "error");
        assert!(c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn unreadable_second_read_keeps_its_diagnostic() {
        // A failed re-read keeps the kernel diagnostic in its reason.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            misses_err("fdinfo gone"),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("recursion misses unreadable after settle: fdinfo gone")
        );
    }

    #[test]
    fn failed_second_detail_read_keeps_its_diagnostic() {
        // A failed detail re-read keeps its diagnostic in its reason.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_failed(0, "ch2 fallback counters wrapped"),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session.contains(
                "recursion misses unreadable after settle: ch2 fallback counters wrapped"
            )
        );
    }

    #[test]
    fn attempt_only_stable_second_read_keeps_exact_loss() {
        // Unchanged attempt counters keep exact loss without extras.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_attempt_run_opts(&tmp, misses_of(0, 0), misses_of(0, 0), true);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(!c.session.contains("post-snapshot activity"));
        assert!(
            !c.session
                .contains("recursion misses unreadable after settle")
        );
    }

    #[test]
    fn lifecycle_only_stable_second_read_keeps_known_loss() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_lc_run_opts(&tmp, misses_of(0, 0), misses_of(0, 0), true);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(!c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn attempt_only_unreadable_second_read_goes_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_attempt_run_opts(&tmp, misses_of(0, 0), misses_err("fdinfo gone"), true);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("recursion misses unreadable after settle")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn lifecycle_only_failed_second_read_goes_unknown() {
        // A failed ch1 re-read fails closed with a stable attempt.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_lc_run_opts(
            &tmp,
            misses_of(0, 0),
            detail_failed(0, "ch1 lifecycle program count"),
            true,
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("recursion misses unreadable after settle")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(!c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn copy_failed_second_detail_read_goes_unknown() {
        // A failed copy-detail re-read fails closed, first kept.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_failed(0, "ch2 fallback counters wrapped"),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("recursion misses unreadable after settle")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(!c.session.contains("\"source\":\"copy.mv_bounce_misses\""));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(!c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn attempt_growth_after_detach_leaves_aggregate_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(100, 3, 0, 0, 0, 0, 10, 110, 1),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("attempt program skips unknown (post-snapshot activity)")
        );
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn unreadable_second_read_leaves_aggregate_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            misses_err("gone"),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session.contains(
                "attempt program skips unknown (recursion misses unreadable after settle)"
            )
        );
    }

    #[test]
    fn confirm_poll_error_leaves_aggregate_unknown() {
        // A confirm poll failure skips the re-read; no exact loss.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let base = RunOpts {
            timeouts: 3,
            confirm_poll_err: true,
            ..RunOpts::default()
        };
        let c = one_copy_run_opts(&tmp, stable_detail(), stable_detail(), false, &base);
        assert_eq!(c.outcome, "error");
        assert!(c.session.contains("error shutdown"));
        assert!(
            c.session
                .contains("attempt program skips unknown (re-read skipped)")
        );
    }

    #[test]
    fn confirm_stats_error_leaves_aggregate_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let base = RunOpts {
            fail_confirm_stats: true,
            ..RunOpts::default()
        };
        let c = one_copy_run_opts(&tmp, misses_of(0, 0), misses_of(0, 0), false, &base);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("attempt program skips unknown (re-read skipped)")
        );
    }

    #[test]
    fn confirm_poll_error_voids_channel_liveness_terms() {
        // F5: a failed confirm poll skips settlement, so both
        // channels' liveness terms void even though the first
        // miss read was valid.
        let tmp = TestDir::create("memveil-settle").expect("mkdtemp");
        let dir = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_lifecycle = true;
        let mut collector = super::Collector::new(cfg);
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            count: 0,
            attempt: 0,
            ..Default::default()
        };
        collector.read_misses(&mut kernel);
        assert!(!collector.misses_unstable_lc);
        // No scripted polls: the first confirm poll errors.
        collector.confirm(&mut kernel);
        assert!(collector.misses_unstable_lc);
        assert!(collector.misses_unstable_cp);
        assert_eq!(collector.liveness_misses(false), ((0, 0), false));
        assert_eq!(collector.liveness_misses(true), ((0, 0), false));
    }

    #[test]
    fn confirm_stats_error_voids_channel_liveness_terms() {
        // F5: a failed confirm stats read skips settlement, so
        // both channels' liveness terms void even though the
        // first miss read was valid.
        let tmp = TestDir::create("memveil-settle").expect("mkdtemp");
        let dir = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_lifecycle = true;
        let mut collector = super::Collector::new(cfg);
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            count: 0,
            attempt: 0,
            ..Default::default()
        };
        collector.read_misses(&mut kernel);
        assert!(!collector.misses_unstable_lc);
        kernel.add_poll(timeout_poll(), super::CONFIRM_POLLS);
        // No scripted stats: the confirm stats read fails.
        collector.confirm(&mut kernel);
        assert!(collector.misses_unstable_lc);
        assert!(collector.misses_unstable_cp);
        assert_eq!(collector.liveness_misses(false), ((0, 0), false));
        assert_eq!(collector.liveness_misses(true), ((0, 0), false));
    }

    #[test]
    fn grown_exit_misses_after_detach_make_loss_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(100, 4, 0, 0, 0, 0, 10, 110, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn grown_sync_device_misses_after_detach_make_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(100, 3, 1, 0, 0, 0, 10, 110, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn grown_lc_map_misses_after_detach_make_unknown() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            detail_misses8(100, 3, 0, 0, 1, 0, 10, 110, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn detail_shape_flip_after_detach_makes_loss_unknown() {
        // Detail first, aggregate second: shapes disagree.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            stable_detail(),
            misses_of(0, 0),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn count_shape_flip_after_detach_makes_loss_unknown() {
        // Aggregate first, detail second: shapes disagree.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run_opts(
            &tmp,
            misses_of(0, 0),
            stable_detail(),
            true,
            &RunOpts::default(),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn error_close_detail_shape_flip_notes_post_snapshot() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_copy_run_opts(&tmp, stable_detail(), misses_of(0, 0), true);
        assert_eq!(c.outcome, "error");
        assert!(c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn lifecycle_outer_misses_skip_detail_recursion_loss() {
        // Outer entry/exit misses do not join the detail recursion
        // term: neither program emits unconditionally (enter emits
        // nothing; outer emits only fail-path synths), so counting
        // their nesting-driven guard hits as record loss overstates
        // it and trips honest over-report checks. They persist as
        // provenance only. The hooked unmap is excluded too: a
        // later assigned synth can repair the skip while arriving
        // wire-identical to a hooked record, so the 11 unmap
        // misses charge nothing and only the 7 map misses remain.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            lc_map: 7,
            lc_outer_enter: 2,
            lc_outer: 3,
            lc_unmap: 11,
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("recursion_missed=(7)"));
        assert!(c.session.contains("lifecycle.mv_map_enter_misses"));
        assert!(c.session.contains("lifecycle.mv_map_outer_misses"));
    }

    #[test]
    fn concealment_label_fires_on_outer_triggers() {
        // Outer-only triggers still label: a zero measured total
        // with live concealment is a lower bound, so detail
        // reports partial with a numeric zero instead of
        // complete_for_scope.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            lc_outer_enter: 2,
            lc_outer: 3,
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
    }

    #[test]
    fn concealment_label_present_when_triggers_zero() {
        // Lifecycle loss is always a lower bound: even zero
        // triggers and zero loss finalize partial with the
        // label, since counter-free fallbacks can still hide
        // a cleanup.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
    }

    #[test]
    fn concealment_label_fires_on_map_trigger_alone() {
        // A lone map trigger labels: the charged map is exact
        // but the suppressed synth it can hide is not.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            lc_map: 7,
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"7\",")
        );
    }

    #[test]
    fn concealment_label_fires_on_lifecycle_submit() {
        // A lifecycle submit failure triggers the label without
        // any miss: the cleaned correlation can hide the
        // failed outer's cleanup.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            ..MissOut::default()
        };
        let opts = RunOpts {
            misses,
            misses2: MissOut::default(),
            use_misses2: false,
            channels: 2,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            vec![lc_raw(1, 1, 1, 121, 1021, 4096, 41)],
            zero_cut(),
            cut5(4, 16384, 1, 4096, 3),
            1,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
    }

    #[test]
    fn lifecycle_only_persists_lc_provenance() {
        // Lifecycle-only runs persist per-program detail: the
        // adapter's identified counts reach provenance and the
        // concealment label reads them too.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            count: 18,
            has_lc_detail: true,
            lc_map: 7,
            lc_outer_enter: 2,
            lc_outer: 3,
            lc_unmap: 11,
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("lifecycle.mv_map_result_misses"));
        assert!(c.session.contains("lifecycle.mv_map_enter_misses"));
        assert!(c.session.contains("lifecycle.mv_map_outer_misses"));
        assert!(c.session.contains("lifecycle.mv_unmap_misses"));
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"7\",")
        );
    }

    #[test]
    fn lifecycle_only_lc_move_goes_unknown() {
        // A moved lifecycle counter past the first read voids
        // the capture like any post-snapshot activity.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            count: 18,
            has_lc_detail: true,
            lc_map: 7,
            lc_outer_enter: 2,
            lc_outer: 3,
            lc_unmap: 11,
            ..MissOut::default()
        };
        let misses2 = MissOut {
            lc_map: 9,
            ..misses.clone()
        };
        let c = one_lc_run_opts(&tmp, misses, misses2, true);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn lifecycle_only_lc_shape_change_goes_unknown() {
        // Lifecycle detail that vanishes past the first read
        // voids the capture: the evidence shape moved.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            count: 18,
            has_lc_detail: true,
            lc_map: 7,
            lc_outer_enter: 2,
            lc_outer: 3,
            lc_unmap: 11,
            ..MissOut::default()
        };
        let c = one_lc_run_opts(&tmp, misses, misses_of(18, 0), true);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("post-snapshot activity"));
    }

    #[test]
    fn lifecycle_only_detail_failure_names_lifecycle_channel() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_lc_run(&tmp, detail_failed(0, "ch1 lifecycle program count"));
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("lifecycle detail unreadable: ch1 lifecycle program count")
        );
        assert!(!c.session.contains("copy detail unreadable"));
    }

    #[test]
    fn error_close_lifecycle_only_detail_failure_names_channel() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_lc_run(&tmp, detail_failed(0, "ch1 lifecycle program count"));
        assert_eq!(c.outcome, "error");
        assert!(
            c.session
                .contains("lifecycle detail unreadable: ch1 lifecycle program count")
        );
    }

    #[test]
    fn wrapped_fallback_keeps_attempt_count() {
        // Wrapped fallback counters poison detail, not a read attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "ch2 fallback counters wrapped"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("attempt program runs skipped 3 (recursion)")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("copy detail unreadable: ch2 fallback counters wrapped")
        );
    }

    #[test]
    fn frame_lost_fallback_keeps_attempt_count() {
        // A lost frame names itself, never a counter wrap.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "ch2 fallback frame lost"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("copy detail unreadable: ch2 fallback frame lost")
        );
    }

    #[test]
    fn unreadable_fallback_keeps_attempt_count() {
        // An unreadable fallback map poisons detail, not the attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "ch2 fallback: short fallback read"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("copy detail unreadable: ch2 fallback: short fallback read")
        );
    }

    #[test]
    fn unreadable_lifecycle_misses_keep_attempt_count() {
        // Unreadable lifecycle misses poison detail, not the attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "ch1 lifecycle program count"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("copy detail unreadable: ch1 lifecycle program count")
        );
    }

    #[test]
    fn unreadable_copy_misses_keep_attempt_count() {
        // Unreadable copy misses poison detail, not the attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "ch2 copy program count"));
        assert!(
            c.session
                .contains("\"aggregate\":{\"status\":\"partial\",\"loss_count\":\"3\",")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(
            c.session
                .contains("copy detail unreadable: ch2 copy program count")
        );
    }

    #[test]
    fn collector_liveness_dead_copy_silent() {
        // 200 maps over 3s with no copies: the session ends partial naming map->copy as silent.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..200 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                1000 + i,
                attach + i * 15000000,
                4096,
                1000 + i,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(200, 819200, 200, 819200),
            200,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(c.session.contains("hooks silent: map->copy"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
        assert!(c.session.contains("liveness hooks silent"));
    }

    #[test]
    fn collector_liveness_healthy_verified() {
        // Matched copies verify with zero loss.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..200 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                1000 + i,
                attach + i * 15000000,
                4096,
                1000 + i,
            ));
        }
        for i in 0..200 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                2000 + i,
                attach + i * 15000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(200, 819200, 200, 819200),
            200,
            cut(200, 819200, 200, 819200),
            200,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(c.session.contains("; liveness verified"));
    }

    #[test]
    fn marked_native_copy_reaches_verified_reader_as_a_retained_observation() {
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        use crate::analysis::profile_copy::{CopyReplay, Verification};
        use crate::capture::reader::{default_limits, read_capture};
        let tmp = TestDir::create("memveil-marked-copy").unwrap();
        let times = live_clock_values(1000000000, false, true);
        let at = live_attach(&times, false, true) + 10;
        let opts = LiveOpts {
            has_lifecycle: false,
            marked: true,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            vec![cp_raw(2, 3, 1, 3000, at, 4096, 4096, 0)],
            times,
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &opts,
        );
        assert_eq!(c.exit_code, 0, "{}", c.diagnostic);
        let path = format!("{}/cap", tmp.as_str());
        let mut reader = read_capture(&path, false, default_limits()).unwrap();
        let mut replay = CopyReplay::new(&reader.session);
        while reader.has_more().unwrap() {
            replay.observe(&reader.next_event().unwrap());
        }
        let measured = replay.finish(
            &reader.session,
            Verification {
                events: reader.integrity_verified,
                metadata: reader.commitment_verified,
                recovered: reader.partial || reader.checkpoint_prefix,
            },
        );
        assert!(measured.positive_capture_bound, "{measured:?}");
        assert!(measured.capture.refusal.is_some());
        assert_eq!(
            measured.capture.retained.unwrap().original_to_bounce_bytes,
            4096
        );
    }

    #[test]
    fn copy_only_session_partial() {
        // A copy-only session is never complete: lone copies stay unverified.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, false, true);
        let attach = live_attach(&vals, false, true);
        let mut payloads = Vec::new();
        for i in 0..50 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                3000 + i,
                attach + i * 20000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            has_lifecycle: false,
            has_copy: true,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            zero_cut(),
            0,
            cut(50, 204800, 50, 204800),
            50,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("copy liveness unverified: lifecycle not captured")
        );
    }

    #[test]
    fn copy_only_zero_records_unverified() {
        // No records at all still leaves the copy hooks unattributable.
        use super::script::{LiveOpts, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, false, true);
        let opts = LiveOpts {
            has_lifecycle: false,
            has_copy: true,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            vec![],
            vals,
            zero_cut(),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("copy liveness unverified: lifecycle not captured")
        );
    }

    #[test]
    fn copy_only_syncs_without_copies_silent() {
        // Syncs with no copies prove the bounce hook dead, no lifecycle needed.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, false, true);
        let attach = live_attach(&vals, false, true);
        let mut payloads = Vec::new();
        for i in 0..30 {
            payloads.push(cp_raw(1, 1, 1, 3100 + i, attach + i * 20000000, 4096, 0, 4));
        }
        let opts = LiveOpts {
            has_lifecycle: false,
            has_copy: true,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            zero_cut(),
            0,
            cut(30, 122880, 30, 122880),
            30,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(c.session.contains("hooks silent: map->copy"));
    }

    #[test]
    fn collector_liveness_submit_fail_absorbs_gap() {
        // Ring-full drops never emit, so they join the copy loss, never silence.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..100 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                7000 + i,
                attach + i * 30000000,
                4096,
                7000 + i,
            ));
        }
        for i in 0..60 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                7100 + i,
                attach + i * 50000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(100, 409600, 100, 409600),
            100,
            cut5(100, 409600, 60, 245760, 40),
            60,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("; liveness verified"));
    }

    #[test]
    fn collector_liveness_recursion_misses_absorb_gap() {
        // Skipped bounce runs never observe, so they join the copy loss too.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..100 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                7200 + i,
                attach + i * 30000000,
                4096,
                7200 + i,
            ));
        }
        for i in 0..90 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                7300 + i,
                attach + i * 33000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            misses: detail_misses3(10, 0, 0),
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(100, 409600, 100, 409600),
            100,
            cut(90, 368640, 90, 368640),
            90,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("; liveness verified"));
    }

    #[test]
    fn collector_liveness_deferred_absorbs_gap() {
        // Deferred-but-unrecovered entries never observe, so they join the loss.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..100 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                7400 + i,
                attach + i * 30000000,
                4096,
                7400 + i,
            ));
        }
        for i in 0..90 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                7500 + i,
                attach + i * 33000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            misses: detail_misses3(0, 10, 0),
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(100, 409600, 100, 409600),
            100,
            cut(90, 368640, 90, 368640),
            90,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("; liveness verified"));
    }

    #[test]
    fn collector_liveness_fallback_exact() {
        // Recovered entries never inflate the loss; over-recovery voids it.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        // Late enough that the gap stands past the start guard.
        let start = live_attach(&vals, true, true) + 1_050_000_000;
        let mut payloads = Vec::new();
        for i in 0..100 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                7600 + i,
                start + i * 30000000,
                4096,
                7600 + i,
            ));
        }
        for i in 0..90 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                7700 + i,
                start + i * 33000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            misses: detail_misses3(0, 10, 10),
            ..LiveOpts::default()
        };
        let even = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(100, 409600, 100, 409600),
            100,
            cut(90, 368640, 90, 368640),
            90,
            &opts,
        );
        assert_eq!(even.exit_code, 0);
        assert!(even.session.contains("hooks silent: map->copy"));
        let tmp2 = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals2 = live_clock_values(1000000000, true, true);
        let attach2 = live_attach(&vals2, true, true);
        let mut payloads2 = Vec::new();
        for i in 0..100 {
            payloads2.push(lc_raw(
                1,
                1,
                1,
                7800 + i,
                attach2 + i * 30000000,
                4096,
                7800 + i,
            ));
        }
        for i in 0..90 {
            payloads2.push(cp_raw(
                2,
                3,
                1,
                7900 + i,
                attach2 + i * 33000000,
                4096,
                4096,
                0,
            ));
        }
        let opts2 = LiveOpts {
            duration_s: 3600,
            misses: detail_misses3(0, 0, 5),
            ..LiveOpts::default()
        };
        let contradict = run_live_case(
            tmp2.as_str(),
            payloads2,
            vals2,
            zero_cut(),
            cut(100, 409600, 100, 409600),
            100,
            cut(90, 368640, 90, 368640),
            90,
            &opts2,
        );
        assert_eq!(contradict.exit_code, 0);
        assert!(!contradict.session.contains("hooks silent"));
    }

    #[test]
    fn collector_liveness_exit_recovered_misses_verify() {
        // E=10 D=0 R=10 with every copy emitted: the exit recovered
        // the entry-probe misses, so the copy loss is provably zero.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = run_copy_liveness(&tmp, 0, 100, 100, detail_misses3(10, 0, 10));
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(c.session.contains("; liveness verified"));
        assert!(!c.session.contains("liveness unverified"));
        assert!(!c.session.contains("hooks silent"));
    }

    #[test]
    fn collector_liveness_exit_recovered_misses_expose_gap() {
        // E=10 D=0 R=10 with 20 copies missing: the counters explain
        // nothing, so the loss is unknown. Silent hooks need the gap
        // to stand past the start guard.
        for (after_ms, want) in [
            (0, "map->copy liveness unverified (100 vs 80)"),
            (750, "hooks silent: map->copy (100 > 80)"),
        ] {
            let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
            let c = run_copy_liveness(&tmp, after_ms, 80, 80, detail_misses3(10, 0, 10));
            assert_eq!(c.exit_code, 0);
            assert!(c.session.contains(want), "{}", c.session);
            assert!(
                c.session
                    .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
            );
        }
    }

    #[test]
    fn collector_dead_copy_hook_in_a_short_run_is_not_complete() {
        // 10 maps in the first 100 ms of a 2 s run, no copy, no loss.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let payloads = (0..10)
            .map(|i| lc_raw(1, 1, 1, 9500 + i, attach + i * 10000000, 4096, 9500 + i))
            .collect();
        let opts = LiveOpts {
            duration_s: 2,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(10, 40960, 10, 40960),
            10,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        for want in [
            "map->copy liveness unverified (10 vs 0)",
            "\"detail\":{\"status\":\"partial\",\"loss_count\":null,",
            "\"copy_attribution\":{\"status\":\"partial\",\"loss_count\":null",
            "no copy records, and detail loss may hide them",
            "no unmap records, and detail loss may hide them",
        ] {
            assert!(c.session.contains(want), "{want}: {}", c.session);
        }
        assert!(!c.session.contains("hooks silent"));
    }

    #[test]
    fn collector_names_missing_copies_beside_another_rule() {
        // 20 attempts and 10 maps without a copy: two rules fail, and
        // the first one named does not explain the unknown loss.
        use super::script::{
            LiveOpts, attempt_payload, live_attach, live_clock_values, run_live_case,
        };
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads: Vec<Vec<u8>> = (0..20)
            .map(|i| attempt_payload(i, attach + i * 10000000, 4096, "virtio0"))
            .collect();
        payloads.extend((0..10).map(|i| lc_raw(1, 1, 1, i, attach + i * 10000000, 4096, 9500 + i)));
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            cut(20, 81920, 20, 81920),
            cut(10, 40960, 10, 40960),
            10,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        for want in [
            "; hooks silent: attempt->map (20 > 10)",
            "; copies missing, loss unknown (map->copy)",
            "\"detail\":{\"status\":\"partial\",\"loss_count\":null,",
        ] {
            assert!(c.session.contains(want), "{want}: {}", c.session);
        }
    }

    #[test]
    fn bounce_map_counts_leave_out_dma_records() {
        use super::script::ScriptWriter;
        use crate::capture::dma_ledger::{DM_OP_MAP, OpCompletion};
        use crate::capture::live::WriterSource;
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let path = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&path, 1 << 20);
        cfg.has_lifecycle = true;
        cfg.has_dma = true;
        cfg.dma_cell = "ordinary-linux".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 900;
        collector.session_id = "cap-100-4242".to_string();
        collector.persisted_map = 3;
        collector.persisted_unmap = 2;
        collector.dma_data.ops.push(OpCompletion {
            epoch: 1,
            token: 7,
            dev_token: 1,
            kind: DM_OP_MAP,
            size_bytes: Ok(4096),
            dir: 1,
            nents: 0,
            direct: false,
            entry_ns: 200,
            exit_ns: 300,
            result: 0,
            seq: 1,
            ordinal: 1,
        });
        let mut writer = ScriptWriter::new();
        assert!(writer.create(&path, 1 << 20).ok);
        collector.resolve_emit_dma(&mut writer);
        assert_eq!(collector.persisted_map, 4, "the DMA record is written");
        let session = collector.assemble().expect("assemble");
        let said = &session.cap_mapping_lifecycle.reason;
        assert!(said.contains(", 5 map_result/unmap events"), "{said}");
        let scope = &session.q_detail.scope;
        assert!(scope.contains(" + 5 map_result/unmap"), "{scope}");
    }

    #[test]
    fn collector_missing_start_count_leaves_loss_unknown() {
        // Every map has its copy; only the misses cannot be counted.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = misses_err("no miss counts from the start");
        let c = run_copy_liveness(&tmp, 0, 100, 100, misses);
        assert_eq!(c.exit_code, 0);
        assert!(c.session.contains("no miss counts from the start"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":null,")
        );
    }

    #[test]
    fn collector_liveness_partial_exit_recovery_charges_loss() {
        // E=10 D=0 R=6: four copies truly lost, charged as known loss.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = run_copy_liveness(&tmp, 0, 96, 96, detail_misses3(10, 0, 6));
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"4\",")
        );
        assert!(c.session.contains("recursion_missed=(4)"));
        assert!(c.session.contains("; liveness verified"));
        assert!(!c.session.contains("liveness unverified"));
    }

    #[test]
    fn collector_liveness_unreadable_misses_unverified() {
        // Without the miss counters the gap is unprovable: unverified, not silent.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..200 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                8000 + i,
                attach + i * 15000000,
                4096,
                8000 + i,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            misses: misses_err("fdinfo gone"),
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(200, 819200, 200, 819200),
            200,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("liveness unverified"));
    }

    #[test]
    fn collector_liveness_detail_error_unverified() {
        // A partial miss read splits no channel, so the gap stays unverified too.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..200 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                8100 + i,
                attach + i * 15000000,
                4096,
                8100 + i,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            misses: detail_failed(0, "ch2 copy program count"),
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(200, 819200, 200, 819200),
            200,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("liveness unverified"));
    }

    #[test]
    fn collector_liveness_forward_only_suffixes_copy() {
        // Copies outside R verify only the copy channel; lifecycle stays bare.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let ready = attach + 100000000;
        let detach_begin = 21400000007u64;
        let mut payloads = Vec::new();
        for i in 0..50 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                9400 + i,
                attach + 2000000000 + i * 40000000,
                4096,
                9400 + i,
            ));
        }
        for i in 0..25 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                9500 + i,
                ready + 25000000 + i * 35000000,
                4096,
                4096,
                0,
            ));
        }
        for i in 0..25 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                9600 + i,
                detach_begin - 25000000 - i * 35000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(50, 204800, 50, 204800),
            50,
            cut(50, 204800, 50, 204800),
            50,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("\"source\":\"detach_ns\",\"interpretation\":\"21500000007\"")
        );
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("liveness verified"));
    }

    #[test]
    fn collector_liveness_skipped_on_error_path() {
        // A torn run judges nothing: exercised windows stay out of the verdict.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..10 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                9700 + i,
                attach + i * 10000000,
                4096,
                9700 + i,
            ));
        }
        payloads.push(bad37());
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(10, 40960, 10, 40960),
            10,
            zero_cut(),
            0,
            &opts,
        );
        assert_eq!(c.exit_code, EXIT_ERROR);
        assert_eq!(c.end_reason, "error");
        assert_eq!(c.outcome, "error");
        assert!(!c.session.contains("hooks silent"));
        assert!(!c.session.contains("liveness verified"));
        assert!(!c.session.contains("liveness unverified"));
    }

    #[test]
    fn collector_liveness_busy_edges_clean() {
        // Guard-edge copies stay out of R while matched middle traffic verifies.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let ready = attach + 100000000;
        let detach_begin = 18000000007u64;
        let mut payloads = Vec::new();
        for i in 0..20 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                4000 + i,
                attach + 2000000000 + i * 100000000,
                4096,
                4000 + i,
            ));
        }
        for i in 0..20 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                4100 + i,
                attach + 2000000000 + i * 100000000,
                4096,
                4096,
                0,
            ));
        }
        for i in 0..20 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                4200 + i,
                ready + 25000000 + i * 50000000,
                4096,
                4096,
                0,
            ));
        }
        for i in 0..23 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                4300 + i,
                detach_begin - 25000000 - i * 42000000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(20, 81920, 20, 81920),
            20,
            cut(63, 257856, 63, 257856),
            63,
            &opts,
        );
        assert_eq!(c.exit_code, 0);
        assert!(
            c.session
                .contains("\"source\":\"detach_ns\",\"interpretation\":\"18100000007\"")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",")
        );
        assert!(
            c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(!c.session.contains("hooks silent"));
        assert!(c.session.contains("; liveness verified"));
    }

    #[test]
    fn collector_liveness_size_limit_latch() {
        // Budget latch with room to drain; stranded batches stay inside the loss.
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let mut payloads = Vec::new();
        for i in 0..200 {
            payloads.push(lc_raw(
                1,
                1,
                1,
                5000 + i,
                attach + i * 2500000,
                4096,
                5000 + i,
            ));
        }
        for i in 0..200 {
            payloads.push(cp_raw(
                2,
                3,
                1,
                6000 + i,
                attach + 1000000000 + i * 2500000,
                4096,
                4096,
                0,
            ));
        }
        let opts = LiveOpts {
            duration_s: 3600,
            max_events_bytes: 131072,
            ..LiveOpts::default()
        };
        let c = run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(200, 819200, 200, 819200),
            200,
            cut(200, 819200, 200, 819200),
            200,
            &opts,
        );
        assert_eq!(c.end_reason, "size_limit");
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"));
    }

    #[test]
    fn attempt_loss_lower_bound_caps_detail_partial() {
        // On a lower-bound kernel the detail claim is capped at
        // partial with the lower-bound label; the known count
        // stays as the lower bound, and the aggregate matches.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let opts = RunOpts {
            misses: misses_of(0, 0),
            lower_bound: true,
            ..RunOpts::default()
        };
        let c = run_case(
            tmp.as_str(),
            vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)],
            zero_cut(),
            zero_cut(),
            0,
            cut(1, 4096, 1, 4096),
            1,
            &opts,
        );
        let s = parse_session(c.session.as_bytes()).expect("parse");
        assert_eq!(s.q_detail.status, "partial");
        assert!(s.q_detail.has_loss_count);
        assert_eq!(s.q_detail.loss_count, 0);
        assert!(
            s.q_detail
                .reason
                .contains(crate::capture::loss_check::LOWER_BOUND_PHRASE)
        );
        assert_eq!(s.q_aggregate.status, "partial");
        assert!(s.q_aggregate.has_loss_count);
        assert_eq!(s.q_aggregate.loss_count, 0);
        assert!(
            s.q_aggregate
                .reason
                .contains(crate::capture::loss_check::LOWER_BOUND_PHRASE)
        );
    }

    #[test]
    fn aggregate_missing_stamp_yields_partial() {
        // Without both attached-interval stamps the aggregate
        // is partial, never complete_for_scope.
        let cfg = CollectorConfig {
            profile_id: "test-profile-1".to_string(),
            pid: 7,
            ..Default::default()
        };
        let mut collector = Collector::new(cfg);
        collector.snapshots_present = true;
        collector.attempt_known = true;
        let s = collector.assemble().expect("assemble");
        assert_eq!(s.q_aggregate.status, "partial");
        assert!(!s.q_aggregate.has_loss_count);
        assert!(s.q_aggregate.reason.contains("attached interval"));
        // Positive control: ordered stamps restore complete.
        collector.attempt_attach_done_ns = 100;
        collector.attempt_detach_begin_ns = 200;
        let s2 = collector.assemble().expect("assemble");
        assert_eq!(s2.q_aggregate.status, "complete_for_scope");
        assert!(s2.q_aggregate.has_loss_count);
        assert_eq!(s2.q_aggregate.loss_count, 0);
        assert!(s2.q_aggregate.scope.contains("attached [100,200)"));
    }
    #[test]
    fn scripted_old_ktimes_byte_identical() {
        // Pre-attach ktimes never enter a window: this nested-copy scenario
        // replays byte-identical with liveness on. The golden bytes below are
        // the Mojo-recorded sealed outputs for this exact script.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![
            cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0),
            cp_raw(2, 3, 1, 102, 1002, 1024, 1024, 0),
        ];
        let c = run_case(
            tmp.as_str(),
            payloads,
            zero_cut(),
            zero_cut(),
            0,
            cut(2, 5120, 2, 5120),
            2,
            &RunOpts::default(),
        );
        assert_eq!(c.exit_code, EXIT_OK);
        assert_eq!(c.end_reason, "signal");
        assert_eq!(c.events, GOLDEN_EVENTS);
        assert!(c.session.contains(GOLDEN_INTEGRITY));
        assert!(c.session.contains(r#""schema_version":"0.1.7""#));
        // New captures seal a versioned metadata commitment
        // beside the event integrity; legacy bytes predate it.
        assert!(c.session.contains(r#""commitment":{"version":"3""#));
        // This scripted run has no checkpoint failures; prove that new field
        // before removing only its exact encoding for the legacy comparison.
        let legacy = strip_commitment(&without_zero_checkpoint_failures(&c.session));
        let legacy = legacy.replace(GOLDEN_INTEGRITY, "");
        let legacy = legacy.replace(
            r#""schema_version":"0.1.7","#,
            r#""schema_version":"0.1.3","#,
        );
        let golden = GOLDEN_SESSION.replace("memveil-0.1.1", crate::ENGINE_VERSION);
        assert_eq!(mask_output_fs(&legacy), mask_output_fs(&golden));
    }

    fn strip_commitment(session: &str) -> String {
        // The commitment object is flat (no nested braces),
        // so the first close brace past its key ends it.
        let Some(start) = session.find(r#","commitment":{"#) else {
            return session.to_string();
        };
        let rest = &session[start..];
        let Some(end) = rest.find('}') else {
            return session.to_string();
        };
        format!("{}{}", &session[..start], &session[start + end + 1..])
    }

    fn without_zero_checkpoint_failures(session: &str) -> String {
        let parsed = parse_session(session.as_bytes()).expect("parse");
        assert_eq!(parsed.stop.checkpoint_failures, 0);
        let field = r#""stop":{"checkpoint_failures":"0","#;
        assert!(session.contains(field));
        session.replace(field, r#""stop":{"#)
    }

    const GOLDEN_EVENTS: &str = r#"{"schema_version":"0.1.2","session_id":"cap-0-7","seq":"0","ts_ns":"1001","kind":"copy","source":{"hook":"fentry:swiotlb_bounce","backend":"tracing","profile_id":"test-profile-1","measurement":"observed","correlation":"unpaired"},"data":{"operation_id":"lc-101","mapping_id":null,"direction":"original_to_bounce","bytes":"4096"}}
{"schema_version":"0.1.2","session_id":"cap-0-7","seq":"1","ts_ns":"1002","kind":"copy","source":{"hook":"fentry:swiotlb_bounce","backend":"tracing","profile_id":"test-profile-1","measurement":"observed","correlation":"unpaired"},"data":{"operation_id":"lc-102","mapping_id":null,"direction":"original_to_bounce","bytes":"1024"}}
{"schema_version":"0.1.2","session_id":"cap-0-7","seq":"2","ts_ns":"2000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","profile_id":"test-profile-1","measurement":"observed","correlation":"direct"},"data":{"counter_id":"swiotlb.bounce_attempts","epoch":"0","scope":{"profile_id":"test-profile-1"},"value":"0","unit":"count"}}
{"schema_version":"0.1.2","session_id":"cap-0-7","seq":"3","ts_ns":"2000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","profile_id":"test-profile-1","measurement":"observed","correlation":"direct"},"data":{"counter_id":"swiotlb.requested_bytes","epoch":"0","scope":{"profile_id":"test-profile-1"},"value":"0","unit":"bytes"}}
{"schema_version":"0.1.2","session_id":"cap-0-7","seq":"4","ts_ns":"121000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","profile_id":"test-profile-1","measurement":"observed","correlation":"direct"},"data":{"counter_id":"swiotlb.bounce_attempts","epoch":"0","scope":{"profile_id":"test-profile-1"},"value":"0","unit":"count"}}
{"schema_version":"0.1.2","session_id":"cap-0-7","seq":"5","ts_ns":"121000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","profile_id":"test-profile-1","measurement":"observed","correlation":"direct"},"data":{"counter_id":"swiotlb.requested_bytes","epoch":"0","scope":{"profile_id":"test-profile-1"},"value":"0","unit":"bytes"}}
"#;
    const GOLDEN_INTEGRITY: &str = r#","integrity":{"algorithm":"sha256","events_bytes":"2168","line_count":"6","first_seq":"0","last_seq":"5","events_sha256":"b1a23b8bc126b83f074174b5efc00c681c11758138c601db8dac4c6ebfdfefe4","kinds":{"bounce_attempt":"0","map_result":"0","unmap":"0","copy":"2","sync_request":"0","transition_result":"0","pool_sample":"0","gap":"0","marker":"0","counter_snapshot":"4"}}"#;
    const GOLDEN_SESSION: &str = r#"{"schema_version":"0.1.3","session_id":"cap-0-7","synthetic":false,"product":{"name":"memveil","version":"memveil-0.1.1"},"environment":{"mode":"unknown","detection":"unverified","attestation":"not_performed","evidence":[{"type":"provenance","source":"attach_ns","interpretation":"7000000"},{"type":"provenance","source":"detach_ns","interpretation":"16000000"},{"type":"provenance","source":"drain_closure","interpretation":"proven"},{"type":"provenance","source":"measurement_scope","interpretation":"ordinals below observed at the end cut"},{"type":"provenance","source":"output.fs","interpretation":"btrfs"},{"type":"provenance","source":"liveness.attempt_masking","interpretation":"0"},{"type":"provenance","source":"liveness.lc_base_masking","interpretation":"0"},{"type":"provenance","source":"liveness.cp_base_masking","interpretation":"0"}]},"capture":{"mode":"live","window":{"start_ns":"7000000","end_ns":"127000001","baseline_start_ns":"2000000"},"filters":{},"finalized":true,"end_reason":"signal"},"device_catalog":{"devices":[]},"baseline":{"complete":false,"region_observations":[]},"capabilities":{"bounce_attempts":{"status":"partial","reason":"capture ok, 0 attempts persisted; admitted under test-profile-1; device detail grouped by observed name scope","hooks":["swiotlb:swiotlb_bounced"],"profile_id":"test-profile-1"},"mapping_lifecycle":{"status":"partial","reason":"capture ok, 0 map_result/unmap events persisted; admitted under test-profile-1; v2 wire reports opaque mapping generations when observed","hooks":["fexit:swiotlb_tbl_map_single","fentry:swiotlb_map","fexit:swiotlb_map","fentry:__swiotlb_tbl_unmap_single","fentry:swiotlb_release_slots"],"profile_id":"test-profile-1"},"copy_bytes":{"status":"partial","reason":"capture ok, 2 copy events persisted; admitted under test-profile-1; mapping identity not reported","hooks":["fentry:swiotlb_bounce"],"profile_id":"test-profile-1"},"sync_requests":{"status":"partial","reason":"capture ok, 0 sync_request events persisted; admitted under test-profile-1; mapping identity not reported","hooks":["fentry:__swiotlb_sync_single_for_device","fentry:__swiotlb_sync_single_for_cpu"],"profile_id":"test-profile-1"},"conversion_results":{"status":"unavailable","reason":"No conversion source in this capture.","hooks":[]},"region_state":{"status":"unavailable","reason":"No region source in this capture.","hooks":[]},"pool_stats":{"status":"unavailable","reason":"No pool source in this capture.","hooks":[]},"task_context":{"status":"unavailable","reason":"No task context source in this capture.","hooks":[]}},"quality":{"detail":{"status":"partial","loss_count":"0","scope":"0 bounce_attempt + 0 map_result/unmap + 2 copy/sync_request events","reason":"detail loss 0 (submit_fail=(0) malformed=(0) dropped=(0) recursion_missed=(0) size_omitted=(0) duration_omitted=(0) signal_omitted=(0) rejected=(0) write_failed=(0)); channels attempt:(submit_fail=0 malformed=0 dropped=0) lifecycle:(submit_fail=0 malformed=0 dropped=0) copy:(submit_fail=0 malformed=0 dropped=0); lifecycle loss counts are a lower bound","evidence_refs":[]},"aggregate":{"status":"complete_for_scope","loss_count":"0","scope":"counter snapshots (attempt channel) attached [8000000,15000000)","reason":"counter snapshots present (valid cut, identity holds, coverage valid)","evidence_refs":[]},"correlation":{"status":"partial","loss_count":null,"scope":"correlated lifecycle events","reason":"copy_attribution partial (copy without mapping identity)","evidence_refs":["capture:seq=0","capture:seq=1"],"relations":{"mapping_release":{"status":"complete_for_scope","loss_count":"0","scope":"mapping and release pairing","reason":"all mapping and release relationships paired","evidence_refs":[]},"copy_attribution":{"status":"partial","loss_count":null,"scope":"copy attribution","reason":"copy without mapping identity","evidence_refs":["capture:seq=0","capture:seq=1"]},"sync_attribution":{"status":"complete_for_scope","loss_count":"0","scope":"sync attribution","reason":"all sync attribution relationships paired","evidence_refs":[]}}},"baseline":{"status":"not_applicable","loss_count":null,"scope":"attempt metrics","reason":"Attempt metrics need no baseline.","evidence_refs":[]},"terminal":{"status":"partial","loss_count":null,"scope":"capture finalization","reason":"stop partial: quiescence unproven","evidence_refs":[]}},"stop":{"outcome":"partial","reason":"quiescence unproven","budget_ms":"5000","elapsed_ms":"110","admission_closed":true,"quiescence_observed":false,"writers_settled":"0","in_flight_at_close":"0","late_submits_drained":"0","drained_records":"0","drain_completed":true,"submit_after_drain":false,"busy_at_drain":false,"counters_valid":true,"open_mappings":"0"},"verdict":{"name":"partial_unknown_loss","loss_ratio_bps":"0","delivered":"2"}}"#;
    // Slow identity-budget crossing (~3 min in debug builds): run explicitly with
    // -- --ignored. The boundary is proven; the cost is per-line SHA-256 + encode.
    #[test]
    #[ignore]
    fn probe_opcount() {
        // Cross the identity budget: size latch, exact session.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 1, 64), 4194305);
        kernel.add_poll(timeout_poll(), 102);
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        let flow = stats_ok(4194305, 4194305, 0, 0, 0);
        for _ in 0..4 {
            kernel.add_stats(flow.clone());
        }
        cuts(&mut kernel, 4194305, 268435520, 4194305, 268435520, 0, 0);
        let mut clock = ScriptClock::new();
        clock.step = 0;
        clock.add(base);
        clock.add(base + 1);
        clock.add(base + 2);
        clock.add(base + 3);
        let dir = format!("{}/cap", tmp.as_str());
        let mut writer = DropWriter::new();
        let mut collector = Collector::new(base_config(&dir, 134217728));
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0);
        assert_eq!(result.end_reason, "size_limit");
        assert_eq!(result.outcome, "finalized");
        // 4194302 persisted + 4 snapshots; 3 omitted (1 gate + 2 drain).
        assert_eq!(writer.appends, 4194302 + 4);
        let session = read_text(&format!("{dir}/session.json"));
        assert!(session.contains("size_omitted=(3)"));
    }

    /// Close settlement: an in-bound drain settles, runs the
    /// close scan, and grades every leg clean.
    #[test]
    fn buffers_close_clean_in_bound_scans_and_settles() {
        use crate::capture::buffers::{
            BUFFERS_NATIVE_COUNTERS, BuffersKernel, BuffersScan, FixtureBuffers,
        };
        let mut collector = Collector::new(CollectorConfig::default());
        let scan = BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        let mut buffers =
            FixtureBuffers::new(Vec::new(), vec![0u64; BUFFERS_NATIVE_COUNTERS], vec![scan]);
        BuffersKernel::prepare(&mut buffers, &[]);
        let mut clock = ScriptClock::new();
        for _ in 0..9 {
            clock.add(1000);
        }
        let mut writer = ScriptWriter::new();
        collector.close_buffers(&mut buffers, &mut clock, &mut writer);
        assert!(collector.buffers_close.ok());
        assert_eq!(collector.buffers_data.scans.len(), 1);
        assert!(!collector.buffers_data.transport_loss);
    }

    /// Close settlement at expiry: a settle sample landing
    /// exactly on the deadline proves nothing — the drain
    /// fails, the close scan never starts, and cleanup still
    /// runs unconditionally.
    #[test]
    fn buffers_close_settle_at_expiry_suppresses_scan() {
        use crate::capture::buffers::{
            BUFFERS_NATIVE_COUNTERS, BuffersKernel, BuffersScan, FixtureBuffers,
        };
        let mut collector = Collector::new(CollectorConfig::default());
        let scan = BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        let mut buffers =
            FixtureBuffers::new(Vec::new(), vec![0u64; BUFFERS_NATIVE_COUNTERS], vec![scan]);
        BuffersKernel::prepare(&mut buffers, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..4 {
            clock.add(1000);
        }
        clock.add(deadline);
        let mut writer = ScriptWriter::new();
        collector.close_buffers(&mut buffers, &mut clock, &mut writer);
        assert!(!collector.buffers_close.drain_ok);
        assert!(collector.buffers_close.control_ok);
        assert!(collector.buffers_close.detach_ok);
        assert!(collector.buffers_data.scans.is_empty());
        assert!(collector.buffers_data.transport_loss);
    }

    /// Close settlement, late final read: the empty-queue
    /// check passed in-bound but the accounting read crossed
    /// expiry, so the drain fails instead of publishing
    /// terminal completeness. The close scan ran (it was
    /// in-bound); cleanup stays unconditional. The script
    /// lands the deadline on the final gate read: two
    /// control stamps, settle top/poll/pre/sample, the scan
    /// gate, then drain top/pre/sample.
    #[test]
    fn buffers_close_late_final_read_fails_drain() {
        use crate::capture::buffers::{
            BUFFERS_NATIVE_COUNTERS, BuffersKernel, BuffersScan, FixtureBuffers,
        };
        let mut collector = Collector::new(CollectorConfig::default());
        let scan = BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        let mut buffers =
            FixtureBuffers::new(Vec::new(), vec![0u64; BUFFERS_NATIVE_COUNTERS], vec![scan]);
        BuffersKernel::prepare(&mut buffers, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..10 {
            clock.add(1000);
        }
        clock.add(deadline);
        let mut writer = ScriptWriter::new();
        collector.close_buffers(&mut buffers, &mut clock, &mut writer);
        assert!(!collector.buffers_close.drain_ok);
        assert!(collector.buffers_close.control_ok);
        assert!(collector.buffers_close.detach_ok);
        assert_eq!(collector.buffers_data.scans.len(), 1);
        assert!(collector.buffers_data.transport_loss);
    }

    /// Close settlement control: a final read one tick inside
    /// the deadline still settles clean — the expiry edge is
    /// exact, never early. The script mirrors the late-read
    /// pin: eleven in-bound gate reads, then deadline minus
    /// one on the post-read sample, so both edges of the
    /// accounting read land inside the bound.
    #[test]
    fn buffers_close_final_read_just_in_bound_stays_clean() {
        use crate::capture::buffers::{
            BUFFERS_NATIVE_COUNTERS, BuffersKernel, BuffersScan, FixtureBuffers,
        };
        let mut collector = Collector::new(CollectorConfig::default());
        let scan = BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        let mut buffers =
            FixtureBuffers::new(Vec::new(), vec![0u64; BUFFERS_NATIVE_COUNTERS], vec![scan]);
        BuffersKernel::prepare(&mut buffers, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..11 {
            clock.add(1000);
        }
        clock.add(deadline - 1);
        let mut writer = ScriptWriter::new();
        collector.close_buffers(&mut buffers, &mut clock, &mut writer);
        assert!(collector.buffers_close.ok());
        assert_eq!(collector.buffers_data.scans.len(), 1);
        assert!(!collector.buffers_data.transport_loss);
    }

    /// Close settlement, read crossing expiry: the accounting
    /// read starts in-bound but returns at the deadline, so
    /// the drain fails instead of publishing terminal
    /// completeness on a late sample. The close scan ran (it
    /// was in-bound); cleanup stays unconditional. The script
    /// lands an in-bound stamp on the pre-read gate and the
    /// deadline on the post-read sample: eleven in-bound
    /// gate reads, then the deadline itself.
    #[test]
    fn buffers_close_final_read_crossing_expiry_fails_drain() {
        use crate::capture::buffers::{
            BUFFERS_NATIVE_COUNTERS, BuffersKernel, BuffersScan, FixtureBuffers,
        };
        let mut collector = Collector::new(CollectorConfig::default());
        let scan = BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        let mut buffers =
            FixtureBuffers::new(Vec::new(), vec![0u64; BUFFERS_NATIVE_COUNTERS], vec![scan]);
        BuffersKernel::prepare(&mut buffers, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..11 {
            clock.add(1000);
        }
        clock.add(deadline);
        let mut writer = ScriptWriter::new();
        collector.close_buffers(&mut buffers, &mut clock, &mut writer);
        assert!(!collector.buffers_close.drain_ok);
        assert!(collector.buffers_close.control_ok);
        assert!(collector.buffers_close.detach_ok);
        assert_eq!(collector.buffers_data.scans.len(), 1);
        assert!(collector.buffers_data.transport_loss);
    }

    /// Dma mirror: the accounting read on the sibling channel
    /// carries the same deadline — a late read fails the
    /// drain instead of publishing terminal completeness.
    /// The script lands the deadline on the final gate read:
    /// two control stamps, settle top/poll/pre/sample, then
    /// drain top/pre/sample (no scan gate on this channel).
    #[test]
    fn dma_close_late_final_read_fails_drain() {
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, DmaKernel, FixtureDma};
        let mut collector = Collector::new(CollectorConfig::default());
        let mut dma = FixtureDma::new(Vec::new(), vec![0u64; DMA_NATIVE_COUNTERS]);
        DmaKernel::prepare(&mut dma, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..9 {
            clock.add(1000);
        }
        clock.add(deadline);
        let mut writer = ScriptWriter::new();
        collector.close_dma(&mut dma, &mut clock, &mut writer);
        assert!(!collector.dma_close.drain_ok);
        assert!(collector.dma_close.control_ok);
        assert!(collector.dma_close.detach_ok);
        assert!(collector.dma_data.transport_loss);
    }

    /// Dma mirror of the crossing read: the accounting read
    /// starts in-bound but returns at the deadline, so the
    /// drain fails instead of publishing terminal
    /// completeness on a late sample. The script lands an
    /// in-bound stamp on the pre-read gate and the deadline
    /// on the post-read sample: ten in-bound gate reads,
    /// then the deadline itself (no scan gate on this
    /// channel).
    #[test]
    fn dma_close_final_read_crossing_expiry_fails_drain() {
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, DmaKernel, FixtureDma};
        let mut collector = Collector::new(CollectorConfig::default());
        let mut dma = FixtureDma::new(Vec::new(), vec![0u64; DMA_NATIVE_COUNTERS]);
        DmaKernel::prepare(&mut dma, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..10 {
            clock.add(1000);
        }
        clock.add(deadline);
        let mut writer = ScriptWriter::new();
        collector.close_dma(&mut dma, &mut clock, &mut writer);
        assert!(!collector.dma_close.drain_ok);
        assert!(collector.dma_close.control_ok);
        assert!(collector.dma_close.detach_ok);
        assert!(collector.dma_data.transport_loss);
    }

    /// Dma mirror of the in-bound control: a final read one
    /// tick inside the deadline still settles clean — the
    /// expiry edge is exact, never early. The script lands
    /// deadline minus one on the post-read sample, so both
    /// edges of the accounting read land inside the bound.
    #[test]
    fn dma_close_final_read_just_in_bound_stays_clean() {
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, DmaKernel, FixtureDma};
        let mut collector = Collector::new(CollectorConfig::default());
        let mut dma = FixtureDma::new(Vec::new(), vec![0u64; DMA_NATIVE_COUNTERS]);
        DmaKernel::prepare(&mut dma, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..10 {
            clock.add(1000);
        }
        clock.add(deadline - 1);
        let mut writer = ScriptWriter::new();
        collector.close_dma(&mut dma, &mut clock, &mut writer);
        assert!(collector.dma_close.ok());
        assert!(!collector.dma_data.transport_loss);
    }

    /// Counting buffers transport: delegates to the scripted
    /// fixture while counting observation calls (poll,
    /// counters, scan) so the expiry pins can assert zero
    /// further observations after the at-expiry poll.
    struct CountingBuffers {
        inner: crate::capture::buffers::FixtureBuffers,
        polls: u64,
        counters_reads: u64,
        scans: u64,
    }

    impl crate::capture::buffers::BuffersKernel for CountingBuffers {
        fn prepare(&mut self, control: &[u8]) -> OpOut {
            self.inner.prepare(control)
        }

        fn attach(&mut self) -> OpOut {
            self.inner.attach()
        }

        fn control(&mut self, value: &[u8]) -> OpOut {
            self.inner.control(value)
        }

        fn poll(&mut self, timeout_ms: i64) -> crate::capture::buffers::BuffersPoll {
            self.polls += 1;
            self.inner.poll(timeout_ms)
        }

        fn counters(&mut self) -> crate::capture::buffers::BuffersCounters {
            self.counters_reads += 1;
            self.inner.counters()
        }

        fn scan(&mut self) -> crate::capture::buffers::BuffersScan {
            self.scans += 1;
            self.inner.scan()
        }

        fn scan_bounded(&mut self, deadline_ns: u64) -> crate::capture::buffers::BuffersScan {
            self.scans += 1;
            self.inner.scan_bounded(deadline_ns)
        }

        fn detach(&mut self) -> OpOut {
            self.inner.detach()
        }

        fn close(&mut self) -> OpOut {
            self.inner.close()
        }
    }

    /// Counting dma transport: the sibling-channel mirror of
    /// the buffers counter above.
    struct CountingDma {
        inner: crate::capture::dma::FixtureDma,
        polls: u64,
        counters_reads: u64,
    }

    impl crate::capture::dma::DmaKernel for CountingDma {
        fn prepare(&mut self, control: &[u8]) -> OpOut {
            self.inner.prepare(control)
        }

        fn attach(&mut self) -> OpOut {
            self.inner.attach()
        }

        fn control(&mut self, value: &[u8]) -> OpOut {
            self.inner.control(value)
        }

        fn poll(&mut self, timeout_ms: i64) -> crate::capture::dma::DmaPoll {
            self.polls += 1;
            self.inner.poll(timeout_ms)
        }

        fn counters(&mut self) -> crate::capture::dma::DmaCounters {
            self.counters_reads += 1;
            self.inner.counters()
        }

        fn detach(&mut self) -> OpOut {
            self.inner.detach()
        }

        fn close(&mut self) -> OpOut {
            self.inner.close()
        }
    }

    /// Close settlement, ready record at expiry: the poll
    /// returned a record exactly on the deadline, so the
    /// close discards it with zero further observation calls
    /// (no counter reads, no scan, no second poll), fails
    /// the drain, and still runs cleanup unconditionally.
    #[test]
    fn buffers_close_ready_at_expiry_discards_without_further_observation() {
        use crate::capture::buffers::{
            BUFFERS_NATIVE_COUNTERS, BuffersKernel, BuffersScan, FixtureBuffers,
        };
        use memveil_ebpf_common::{Bf, MV_BF_EXPORT, MV_BF_TAG_SYSTEM};
        let mut collector = Collector::new(CollectorConfig::default());
        let scan = BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        // A well-formed export: pre-repair this record was
        // retained and followed by two counter reads past
        // the cutoff.
        let record = Bf {
            kind: MV_BF_EXPORT,
            heap_tag: MV_BF_TAG_SYSTEM,
            flags: 0,
            seq: 1,
            entry_ns: 100,
            exit_ns: 200,
            token: 7,
            ino: 12345,
            generation: 1,
            aux: 0,
            result: 0,
        };
        let inner = FixtureBuffers::new(
            vec![record],
            vec![0u64; BUFFERS_NATIVE_COUNTERS],
            vec![scan],
        );
        let mut buffers = CountingBuffers {
            inner,
            polls: 0,
            counters_reads: 0,
            scans: 0,
        };
        BuffersKernel::prepare(&mut buffers, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        clock.step = 0;
        for _ in 0..4 {
            clock.add(1000);
        }
        for _ in 0..4 {
            clock.add(deadline);
        }
        let mut writer = ScriptWriter::new();
        collector.close_buffers(&mut buffers, &mut clock, &mut writer);
        // Exactly the at-expiry poll, then nothing: the
        // late record is discarded, never consumed.
        assert_eq!(buffers.polls, 1);
        assert_eq!(buffers.counters_reads, 0);
        assert_eq!(buffers.scans, 0);
        assert_eq!(collector.buffers_data.drained, 0);
        assert!(collector.buffers_data.buffers.is_empty());
        assert!(collector.buffers_data.edges.is_empty());
        assert!(!collector.buffers_close.drain_ok);
        assert!(collector.buffers_close.control_ok);
        assert!(collector.buffers_close.detach_ok);
        assert!(collector.buffers_data.scans.is_empty());
        assert!(collector.buffers_data.transport_loss);
    }

    /// Dma mirror: a record arriving exactly on the deadline
    /// is discarded with zero further observation calls on
    /// the sibling channel too — one poll, no counter
    /// reads, drain failed, cleanup unconditional.
    #[test]
    fn dma_close_ready_at_expiry_discards_without_further_observation() {
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, DmaKernel, FixtureDma};
        use memveil_ebpf_common::{Dma, MV_DMA_QUEUE_CREATE};
        let mut collector = Collector::new(CollectorConfig::default());
        let record = Dma {
            kind: MV_DMA_QUEUE_CREATE,
            flags: 0,
            dir: 0,
            seq: 1,
            entry_ns: 100,
            exit_ns: 200,
            token: 5,
            idem: 1,
            vdev_index: 0,
            queue_index: 0,
            num_or_nents: 0,
            result: 0,
        };
        let inner = FixtureDma::new(vec![record], vec![0u64; DMA_NATIVE_COUNTERS]);
        let mut dma = CountingDma {
            inner,
            polls: 0,
            counters_reads: 0,
        };
        DmaKernel::prepare(&mut dma, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        clock.step = 0;
        for _ in 0..4 {
            clock.add(1000);
        }
        for _ in 0..4 {
            clock.add(deadline);
        }
        let mut writer = ScriptWriter::new();
        collector.close_dma(&mut dma, &mut clock, &mut writer);
        assert_eq!(dma.polls, 1);
        assert_eq!(dma.counters_reads, 0);
        assert_eq!(collector.dma_data.drained, 0);
        assert!(!collector.dma_close.drain_ok);
        assert!(collector.dma_close.control_ok);
        assert!(collector.dma_close.detach_ok);
        assert!(collector.dma_data.transport_loss);
    }

    // ==== B8 Step-1 settlement (S1-S9, S22, S26) ====
    //
    // Quiescence-equivalence runs: attempt-only duration-latch
    // captures shaped to reach the quiesce point clean. Queue
    // layout on the clean path, in read order:
    // - polls: 3 drain batches, 2 drain timeouts, 100 confirm
    //   timeouts, 1 equivalence timeout, then slack;
    // - stats: startup, 2 drain reads, drain snapshot, confirm
    //   final, equivalence re-read;
    // - snaps: startup pair, end-cut pair, equivalence re-read.
    // Lifecycle/copy rows additionally queue per-channel stats
    // and snaps (startup, end cut, finals) so the only failing
    // conjunct is eligibility.
    struct QRun {
        tag: String,
        has_attempt: bool,
        has_lifecycle: bool,
        has_copy: bool,
        has_lifetimes: bool,
        census: bool,
        mapping: bool,
        detach_ok: bool,
        stats: Vec<StatsOut>,
        stats1: Vec<StatsOut>,
        stats2: Vec<StatsOut>,
        snaps: Vec<SnapOut>,
        snaps1: Vec<SnapOut>,
        snaps2: Vec<SnapOut>,
        polls: Vec<(PollOut, i64)>,
        misses: MissOut,
        misses2: MissOut,
        use_misses2: bool,
        clock: Vec<u64>,
        clock_step: u64,
    }

    impl QRun {
        fn base(tag: &str) -> Self {
            let zero = snap_ok(0, 0, 0, 0, 0, 0);
            // Three programs ran and submitted cleanly, matching
            // the three drained batches and the stats deltas, so
            // the close-out bridge identity holds exactly.
            let cut = snap_ok(3, 0, 3, 0, 0, 0);
            let drained = stats_ok(3, 3, 0, 0, 0);
            Self {
                tag: tag.to_string(),
                has_attempt: true,
                has_lifecycle: false,
                has_copy: false,
                has_lifetimes: false,
                census: false,
                mapping: false,
                detach_ok: true,
                stats: vec![
                    stats_ok(0, 0, 0, 0, 0),
                    stats_ok(0, 0, 0, 0, 0),
                    stats_ok(0, 0, 0, 0, 0),
                    drained.clone(),
                    drained.clone(),
                    drained,
                ],
                stats1: Vec::new(),
                stats2: Vec::new(),
                snaps: vec![zero.clone(), zero, cut.clone(), cut.clone(), cut],
                snaps1: Vec::new(),
                snaps2: Vec::new(),
                polls: vec![(stop_batch(), 3), (timeout_poll(), 300)],
                misses: MissOut {
                    ok: true,
                    ..Default::default()
                },
                misses2: MissOut {
                    ok: true,
                    ..Default::default()
                },
                use_misses2: false,
                clock: vec![1000000000],
                clock_step: 1000000,
            }
        }

        fn config(&self, tmp: &TestDir) -> CollectorConfig {
            CollectorConfig {
                duration_s: 0,
                max_events_bytes: 134217728,
                output: format!("{}/cap", tmp.as_str()),
                profile_id: format!("b8s1-{}", self.tag),
                pid: 4242,
                has_attempt: self.has_attempt,
                has_ring_bytes: true,
                ring_bytes: 8388608,
                has_lifecycle: self.has_lifecycle,
                lifecycle_ring_bytes: 8388608,
                has_copy: self.has_copy,
                copy_ring_bytes: 8388608,
                has_lifetimes: self.has_lifetimes,
                census_cell: if self.census {
                    "ordinary-linux".to_string()
                } else {
                    String::new()
                },
                mapping_cell: if self.mapping {
                    "ordinary-linux".to_string()
                } else {
                    String::new()
                },
                mapping_root: if self.mapping {
                    mapping_fixture("full")
                } else {
                    String::new()
                },
                ..Default::default()
            }
        }

        fn kernel(&self) -> ScriptKernel {
            let mut kernel = ScriptKernel::new();
            if self.has_lifecycle || self.has_copy {
                kernel.channels = 3;
            }
            kernel.detach_out = OpOut {
                ok: self.detach_ok,
                message: if self.detach_ok {
                    String::new()
                } else {
                    "boom".to_string()
                },
            };
            kernel.misses_out = self.misses.clone();
            kernel.misses_out2 = self.misses2.clone();
            kernel.use_misses2 = self.use_misses2;
            for (item, repeat) in &self.polls {
                kernel.add_poll(item.clone(), *repeat);
            }
            for item in &self.stats {
                kernel.add_stats(item.clone());
            }
            for item in &self.stats1 {
                kernel.add_stats_at(1, item.clone());
            }
            for item in &self.stats2 {
                kernel.add_stats_at(2, item.clone());
            }
            for item in &self.snaps {
                kernel.add_snap(item.clone());
            }
            for item in &self.snaps1 {
                kernel.add_snap_at(1, item.clone());
            }
            for item in &self.snaps2 {
                kernel.add_snap_at(2, item.clone());
            }
            kernel
        }

        fn clock(&self) -> ScriptClock {
            let mut clock = ScriptClock::new();
            clock.step = self.clock_step;
            for v in &self.clock {
                clock.add(*v);
            }
            clock
        }

        fn launch(self) -> (TestDir, RunResult) {
            let tmp = TestDir::create("memveil-b8s1").expect("mkdtemp");
            let cfg = self.config(&tmp);
            let mut kernel = self.kernel();
            let mut clock = self.clock();
            let mut signal = ScriptSignal::new();
            let mut writer = ScriptWriter::new();
            let mut collector = Collector::new(cfg);
            let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
            (tmp, result)
        }

        fn run(self) -> (TestDir, Session, String, String) {
            let tag = self.tag.clone();
            let (tmp, result) = self.launch();
            assert_eq!(result.exit_code, 0, "{}: {}", tag, result.diagnostic);
            assert_eq!(result.end_reason, "duration", "{tag}");
            let cap = format!("{}/cap", tmp.as_str());
            let events = read_text(&format!("{cap}/events.ndjson"));
            let session_text = read_text(&format!("{cap}/session.json"));
            check_integrity(&events, &session_text);
            let session = parse_session(session_text.as_bytes()).expect("session parses");
            (tmp, session, events, session_text)
        }
    }

    /// S1: a clean attempt-only stop settles the terminal leg.
    ///
    /// Kills the never-emit mutant (terminal stays `None` on a
    /// complete stop) and the emit-on-partial mutant (the S3 pin
    /// holds the partial branch at `None` beside it).
    #[test]
    fn complete_stop_emits_terminal_known_zero() {
        let mut run = QRun::base("s1-settle");
        run.census = true;
        let (_tmp, s, _events, _text) = run.run();
        // Quiesce-point preconditions: the drain ran clean, the
        // end counters validated, and exact detail accounting
        // closed with nothing latched.
        assert!(s.stop.admission_closed);
        assert!(s.stop.drain_completed);
        assert!(!s.stop.busy_at_drain);
        assert!(s.stop.counters_valid);
        assert!(
            s.evidence
                .iter()
                .any(|item| item.source == "drain_closure" && item.interpretation == "proven"),
            "clean close latches no unknown cause"
        );
        assert!(s.q_detail.has_loss_count);
        // The settlement claim: a complete stop carries a
        // proven-zero terminal leg with observed quiescence.
        assert_eq!(s.stop.outcome, "complete");
        assert!(s.stop.quiescence_observed);
        assert_eq!(s.q_terminal.status, "complete_for_scope");
        assert!(s.q_terminal.has_loss_count);
        assert_eq!(s.q_terminal.loss_count, 0);
        // The sweep row inherits the settled terminal by copy,
        // never better than the capture proved.
        let sweep = s
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "sharing-census")
            .expect("census row assembles");
        assert_eq!(sweep.quality[TERMINAL].status, "complete_for_scope");
        assert_eq!(sweep.quality[TERMINAL].loss, Some(0));
    }

    /// S26: the census detail grade is unreachable beside the
    /// lifecycle lower bound, so the route predicate cannot pass
    /// on current collector semantics. Executable pin of that
    /// proof: if this row ever grades complete, the route
    /// expectation must be re-derived in the open.
    #[test]
    fn sweep_detail_partial_under_lifecycle_lower_bound() {
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.has_attempt = true;
        cfg.has_lifecycle = true;
        cfg.has_copy = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        // Zero counted loss with exact accounting: stable end
        // cuts, final stats, recursion counters, no latch.
        let zero = vec![0u64; 6];
        collector.end_vals = zero.clone();
        collector.has_end_cut = true;
        collector.end_vals_lc = zero.clone();
        collector.has_end_cut_lc = true;
        collector.end_vals_cp = zero;
        collector.has_end_cut_cp = true;
        collector.stats_final = stats_ok(0, 0, 0, 0, 0);
        collector.has_final_stats = true;
        collector.has_recursion = true;
        let session = collector.assemble().expect("assemble");
        // The lower-bound downgrade forces partial detail with
        // the counted total kept, never a complete claim.
        assert_eq!(session.q_detail.status, "partial");
        assert!(session.q_detail.has_loss_count);
        assert_eq!(session.q_detail.loss_count, 0);
        let sweep = session
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "sharing-census")
            .expect("census row assembles");
        assert_eq!(sweep.quality[DETAIL].status, "partial");
        assert_eq!(session.exposure.samples.len(), 2);
        for sample in &session.exposure.samples {
            assert_eq!(sample.quality[DETAIL].status, "partial");
        }
    }

    /// One unsettled S2 row: partial terminal with no loss count,
    /// a partial stop, and unobserved quiescence.
    fn assert_unsettled(tag: &str, s: &Session) {
        assert_eq!(s.q_terminal.status, "partial", "{tag}");
        assert!(!s.q_terminal.has_loss_count, "{tag}");
        assert_eq!(s.stop.outcome, "partial", "{tag}");
        assert!(!s.stop.quiescence_observed, "{tag}");
    }

    /// S2: every quiescence-equivalence conjunct gates settlement.
    ///
    /// One row per conjunct (Q0-Q7): each faulty script assembles
    /// partial plus `None` plus quiescence false, while the
    /// admitted control row asserts the S1 values. Rows that break
    /// two conjuncts by construction (Q4/Q5, Q7/latch) are marked
    /// coupled. Kills the lost-competitor mutant (row-20: a submit
    /// between confirm and the quiesce point fails the fresh
    /// re-read) and the fexit-straggler mutant (row-02-row-04: armed
    /// fexit families never qualify however quiet).
    #[test]
    fn quiescence_equivalence_requires_every_conjunct() {
        // row-01 hookless: no attempt transport, never eligible.
        let run = QRun::base("s2-hookless");
        let mut h = run;
        h.has_attempt = false;
        let (_tmp, s, _, _) = h.run();
        assert_unsettled("hookless", &s);

        // row-02 lifecycle-armed: excluded by Q0 however quiet.
        let mut lc = QRun::base("s2-lifecycle");
        lc.has_lifecycle = true;
        lc.stats = vec![
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(3, 3, 0, 0, 0),
            stats_ok(3, 3, 0, 0, 0),
            stats_ok(3, 3, 0, 0, 0),
        ];
        lc.stats1 = vec![stats_ok(0, 0, 0, 0, 0), stats_ok(0, 0, 0, 0, 0)];
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let cut = snap_ok(3, 0, 3, 0, 0, 0);
        lc.snaps = vec![zero.clone(), zero, cut.clone(), cut];
        let lz = snap_ok(0, 0, 0, 0, 0, 0);
        lc.snaps1 = vec![lz.clone(), lz.clone(), lz.clone(), lz];
        let (_tmp, s, _, _) = lc.run();
        assert_unsettled("lifecycle-armed", &s);

        // row-03 copy-armed: excluded by Q0 however quiet.
        let mut cp = QRun::base("s2-copy");
        cp.has_copy = true;
        cp.stats = vec![
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(0, 0, 0, 0, 0),
            stats_ok(3, 3, 0, 0, 0),
            stats_ok(3, 3, 0, 0, 0),
            stats_ok(3, 3, 0, 0, 0),
        ];
        cp.stats2 = vec![stats_ok(0, 0, 0, 0, 0), stats_ok(0, 0, 0, 0, 0)];
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let cut = snap_ok(3, 0, 3, 0, 0, 0);
        cp.snaps = vec![zero.clone(), zero, cut.clone(), cut];
        let cz = snap_ok(0, 0, 0, 0, 0, 0);
        cp.snaps2 = vec![cz.clone(), cz.clone(), cz.clone(), cz];
        let (_tmp, s, _, _) = cp.run();
        assert_unsettled("copy-armed", &s);

        // row-04 lifetimes-armed: excluded by Q0 however quiet.
        let mut lt = QRun::base("s2-lifetimes");
        lt.has_lifetimes = true;
        let (_tmp, s, _, _) = lt.run();
        assert_unsettled("lifetimes-armed", &s);

        // row-05 detach failed: admission never closed.
        let mut dt = QRun::base("s2-detach");
        dt.detach_ok = false;
        let (_tmp, s, _, _) = dt.run();
        assert_unsettled("detach-failed", &s);
        assert_eq!(s.stop.reason, "admission close failed");

        // row-06 drain busy: the drain's second stats read fails,
        // marking the boundary busy and unproven.
        let mut db = QRun::base("s2-drain-busy");
        db.stats[2] = StatsOut {
            ok: false,
            received: 0,
            delivered: 0,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: "boom".to_string(),
        };
        let (_tmp, s, _, _) = db.run();
        assert_unsettled("drain-busy", &s);
        assert!(s.stop.busy_at_drain);

        // row-07 staged residue at the drain snapshot: the boundary
        // drain ran but left a staged record behind.
        let mut st = QRun::base("s2-staged");
        st.stats[3] = stats_ok(3, 3, 1, 0, 0);
        let (_tmp, s, _, _) = st.run();
        assert_unsettled("drain-staged", &s);

        // row-08 unstable cut: the end snapshot never stabilizes.
        let mut uc = QRun::base("s2-unstable");
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let alt = snap_ok(4, 0, 4, 0, 0, 0);
        let cut = snap_ok(3, 0, 3, 0, 0, 0);
        let mut snaps = vec![zero.clone(), zero];
        for _ in 0..10 {
            snaps.push(cut.clone());
            snaps.push(alt.clone());
        }
        uc.snaps = snaps;
        let (_tmp, s, _, _) = uc.run();
        assert_unsettled("unstable-cut", &s);

        // row-09 identity-broken cut: observed != emitted +
        // submit_fail with clear flags.
        let mut ib = QRun::base("s2-identity");
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let broken = snap_ok(10, 0, 5, 0, 3, 0);
        ib.snaps = vec![zero.clone(), zero, broken.clone(), broken];
        let (_tmp, s, _, _) = ib.run();
        assert_unsettled("identity-broken", &s);

        // row-10 wrap-flag cut: the identity holds but an epoch
        // wrap flag voids the counters.
        let mut wf = QRun::base("s2-wrap");
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let wrapped = snap_ok(3, 0, 3, 0, 0, FLAG_OBSERVED_WRAP);
        wf.snaps = vec![zero.clone(), zero, wrapped.clone(), wrapped];
        let (_tmp, s, _, _) = wf.run();
        assert_unsettled("wrap-flag", &s);

        // row-11 submit-wrap cut: submit legs unreadable, so exact
        // detail accounting is unknown (coupled Q3+Q4).
        let mut sw = QRun::base("s2-submit-wrap");
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let wrapped = snap_ok(3, 0, 3, 0, 0, FLAG_SUBMIT_WRAP);
        sw.snaps = vec![zero.clone(), zero, wrapped.clone(), wrapped];
        let (_tmp, s, _, _) = sw.run();
        assert_unsettled("submit-wrap", &s);
        assert!(!s.q_detail.has_loss_count);

        // row-12 confirm batch: post-cut activity latches a cause
        // (coupled Q5+Q7a+Q7b: the batch moves the final past
        // the drain snapshot, and the counters stay coherent so
        // the run finalizes partial instead of unfinalizable).
        let mut cb = QRun::base("s2-confirm-batch");
        cb.polls = vec![
            (stop_batch(), 3),
            (timeout_poll(), 2),
            (stop_batch(), 1),
            (timeout_poll(), 300),
        ];
        cb.stats[4] = stats_ok(4, 4, 0, 0, 0);
        cb.stats[5] = stats_ok(4, 4, 0, 0, 0);
        let (_tmp, s, _, _) = cb.run();
        assert_unsettled("confirm-batch", &s);

        // row-13 incoherent final stats: the re-read contradicts
        // the drain snapshot with no batch to explain it, so the
        // close-out bridge refuses to finalize at all. Louder
        // than partial, and never settled: no session exists to
        // carry a loss count.
        let mut mf = QRun::base("s2-moved-final");
        mf.stats[4] = stats_ok(4, 3, 0, 0, 0);
        let (tmp, result) = mf.launch();
        assert_eq!(result.exit_code, 1, "moved-final");
        assert!(
            std::fs::read(format!("{}/cap/session.json", tmp.as_str())).is_err(),
            "moved-final: no session finalizes"
        );

        // row-14 miss re-read moved the attempt term (coupled
        // Q5+Q7c: every attempt move voids the aggregate).
        let mut mm = QRun::base("s2-miss-move");
        mm.use_misses2 = true;
        mm.misses2 = MissOut {
            ok: true,
            count: 1,
            attempt: 1,
            ..Default::default()
        };
        let (_tmp, s, _, _) = mm.run();
        assert_unsettled("miss-attempt-moved", &s);

        // row-15 miss re-read moved a channel term (coupled
        // Q5+Q7d).
        let mut mc = QRun::base("s2-miss-channel");
        mc.misses = MissOut {
            ok: true,
            count: 5,
            ..Default::default()
        };
        mc.misses2 = MissOut {
            ok: true,
            count: 6,
            ..Default::default()
        };
        mc.use_misses2 = true;
        let (_tmp, s, _, _) = mc.run();
        assert_unsettled("miss-channel-moved", &s);

        // row-16 unreadable fresh counters: the equivalence
        // re-read itself fails.
        let mut fc = QRun::base("s2-fresh-counters");
        fc.snaps.truncate(4);
        let (_tmp, s, _, _) = fc.run();
        assert_unsettled("fresh-counters-unreadable", &s);

        // row-17 stale fresh stats: the re-read stats disagree
        // with the confirm final, readable and wrong.
        let mut fs = QRun::base("s2-fresh-stats");
        fs.stats[5] = stats_ok(9, 9, 0, 0, 0);
        let (_tmp, s, _, _) = fs.run();
        assert_unsettled("fresh-stats-stale", &s);
        // row-17b unreadable fresh stats: same gate, no read.
        let mut fu = QRun::base("s2-fresh-stats-unreadable");
        fu.stats.truncate(5);
        let (_tmp, s, _, _) = fu.run();
        assert_unsettled("fresh-stats-unreadable", &s);

        // row-18 fresh staged residue: the re-read finds a staged
        // record the drain snapshot did not see.
        let mut fg = QRun::base("s2-fresh-staged");
        fg.stats[5] = stats_ok(3, 3, 1, 0, 0);
        let (_tmp, s, _, _) = fg.run();
        assert_unsettled("fresh-staged", &s);

        // row-19 equivalence poll batch: a record arrives at the
        // quiesce point itself.
        let mut pb = QRun::base("s2-poll-batch");
        pb.polls = vec![
            (stop_batch(), 3),
            (timeout_poll(), 102),
            (stop_batch(), 1),
            (timeout_poll(), 200),
        ];
        let (_tmp, s, _, _) = pb.run();
        assert_unsettled("poll-batch", &s);

        // row-20 post-confirm submit: a submit lands between
        // confirm and the quiesce point, moving the fresh
        // counters past the stored end cut. The lost-competitor
        // row: stored fields alone would pass.
        let mut ps = QRun::base("s2-post-confirm");
        let moved = snap_ok(5, 0, 5, 0, 0, 0);
        ps.snaps[4] = moved;
        let (_tmp, s, _, _) = ps.run();
        assert_unsettled("post-confirm-submit", &s);

        // row-21 error close: clean end cuts beside an error
        // shutdown read partial plus `None` plus quiescence
        // false. The error path never drains and carries no
        // equivalence call site.
        let tmp = TestDir::create("memveil-b8s1").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 0,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "b8s1-s2-error".to_string(),
            pid: 4242,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            ..Default::default()
        };
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        let cut = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut writer = ScriptWriter::new();
        let made = writer.create(&format!("{}/cap", tmp.as_str()), 134217728);
        assert!(made.ok);
        let mut collector = Collector::new(cfg);
        collector.stop_ctl.mark_ready();
        let result = collector.error_close(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut writer,
        );
        assert_eq!(result.exit_code, 0);
        let s = collector.assemble().expect("assemble");
        assert_unsettled("error-close", &s);

        // row-22 admitted control: the clean script settles.
        let (_tmp, s, _, _) = QRun::base("s2-control").run();
        assert_eq!(s.stop.outcome, "complete", "control settles");
        assert!(s.stop.quiescence_observed, "control settles");
        assert_eq!(s.q_terminal.status, "complete_for_scope", "control settles");
        assert!(s.q_terminal.has_loss_count, "control settles");
        assert_eq!(s.q_terminal.loss_count, 0, "control settles");
    }

    /// Drain-budget expiry with ready records: fourteen 1s
    /// stamps cover startup through the third drain batch, then
    /// the clock jumps past the drain budget on the fourth drain
    /// iteration. Fifty batches wait past confirm's polls, so the
    /// stop expires with records ready and never drained. Shared
    /// by the S3 budget row and S7.
    fn budget_expiry_run(tag: &str) -> (TestDir, Session) {
        let mut run = QRun::base(tag);
        run.clock = vec![1000000000u64; 14];
        run.clock.push(32000000000);
        run.polls = vec![
            (stop_batch(), 3),
            (timeout_poll(), 102),
            (stop_batch(), 50),
            (timeout_poll(), 300),
        ];
        let (tmp, s, _, _) = run.run();
        (tmp, s)
    }

    /// S3: every partial stop keeps terminal loss unknown.
    ///
    /// PIN over the six existing partial causes: close, drain,
    /// BUSY, counters, budget, misuse. Kills the emit-on-partial
    /// mutant beside S1.
    #[test]
    fn partial_stop_never_emits_terminal_loss() {
        // Close: detach failed, admission never closed.
        let mut close = QRun::base("s3-close");
        close.detach_ok = false;
        let (_tmp, s, _, _) = close.run();
        assert_eq!(s.q_terminal.status, "partial", "close");
        assert!(!s.q_terminal.has_loss_count, "close");

        // Drain: the error path never drains.
        let tmp = TestDir::create("memveil-b8s1").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 0,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "b8s1-s3-drain".to_string(),
            pid: 4242,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.misses_out = MissOut {
            ok: true,
            ..Default::default()
        };
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
        let cut = snap_ok(0, 0, 0, 0, 0, 0);
        kernel.add_snap(cut.clone());
        kernel.add_snap(cut);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut writer = ScriptWriter::new();
        let made = writer.create(&format!("{}/cap", tmp.as_str()), 134217728);
        assert!(made.ok);
        let mut collector = Collector::new(cfg);
        collector.stop_ctl.mark_ready();
        let result = collector.error_close(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut writer,
        );
        assert_eq!(result.exit_code, 0);
        let s = collector.assemble().expect("assemble");
        assert_eq!(s.q_terminal.status, "partial", "drain");
        assert!(!s.q_terminal.has_loss_count, "drain");

        // BUSY: the drain boundary never proved.
        let mut busy = QRun::base("s3-busy");
        busy.stats[2] = StatsOut {
            ok: false,
            received: 0,
            delivered: 0,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: "boom".to_string(),
        };
        let (_tmp, s, _, _) = busy.run();
        assert_eq!(s.q_terminal.status, "partial", "busy");
        assert!(!s.q_terminal.has_loss_count, "busy");

        // Counters: the end cut breaks the count identity.
        let mut counters = QRun::base("s3-counters");
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let broken = snap_ok(10, 0, 5, 0, 3, 0);
        counters.snaps = vec![zero.clone(), zero, broken.clone(), broken];
        let (_tmp, s, _, _) = counters.run();
        assert_eq!(s.q_terminal.status, "partial", "counters");
        assert!(!s.q_terminal.has_loss_count, "counters");

        // Budget: the drain budget expired with ready records.
        let (_tmp, s) = budget_expiry_run("s3-budget");
        assert_eq!(s.q_terminal.status, "partial", "budget");
        assert!(!s.q_terminal.has_loss_count, "budget");

        // Misuse: the stop protocol ran out of order.
        let misuse = QRun::base("s3-misuse");
        let tmp = TestDir::create("memveil-b8s1").expect("mkdtemp");
        let cfg = misuse.config(&tmp);
        let mut kernel = misuse.kernel();
        let mut clock = misuse.clock();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        collector.normal_close(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut writer,
        );
        let s = collector.assemble().expect("assemble");
        assert_eq!(s.q_terminal.status, "partial", "misuse");
        assert!(!s.q_terminal.has_loss_count, "misuse");
        assert_eq!(s.stop.reason, "stop protocol misuse");
    }

    /// S7: drain-budget expiry with ready records never settles.
    ///
    /// PIN for the expiry class: the budget expires inside the
    /// drain loop with fifty batches still queued, so the stop
    /// stays partial with unknown terminal loss and a busy
    /// drain marker.
    #[test]
    fn drain_budget_expiry_stop_never_settles() {
        let (_tmp, s) = budget_expiry_run("s7-expiry");
        assert_eq!(s.stop.outcome, "partial");
        assert!(!s.stop.quiescence_observed);
        assert!(s.stop.busy_at_drain);
        assert_eq!(s.stop.drained_records, 3);
        assert_eq!(s.q_terminal.status, "partial");
        assert!(!s.q_terminal.has_loss_count);
        assert!(
            s.evidence.iter().any(|item| item.source == "drain_closure"
                && item.interpretation.contains("drain budget exhausted")),
            "expiry cause recorded"
        );
    }

    /// S4: hookless capture never settles, read back through the
    /// scope-inputs path the policy consumes.
    ///
    /// PIN: exposure-only runs attach no attempt transport, so
    /// the terminal leg stays partial with unknown loss however
    /// complete the sweep reads.
    #[test]
    fn hookless_capture_scope_never_settles() {
        let mut run = QRun::base("s4-hookless");
        run.has_attempt = false;
        run.census = true;
        let (_tmp, _s, events, session_text) = run.run();
        let snapshot = snapshot_json(&session_text, &events);
        let inputs = snapshot_scope_inputs(&snapshot).expect("scope inputs shape");
        assert_eq!(inputs.terminal_status, "partial");
        assert_eq!(inputs.terminal_loss, None);
    }

    /// S6: the checkpoint regrade clears an assembled terminal
    /// loss count.
    ///
    /// Installs completed-stop state (complete stop evidence with
    /// an assembled terminal `Some(0)`, unreachable on the live
    /// checkpoint path) and drives `checkpoint()`: the snapshot
    /// carries terminal partial plus `None` in the session, in
    /// the regraded census and lifetimes rows, and in their
    /// samples. Kills the checkpoint-inherits-settlement mutant.
    #[test]
    fn checkpoint_regrade_clears_terminal_loss() {
        let tmp = TestDir::create("memveil-b8s1").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/s6", tmp.as_str()), 1 << 20);
        cfg.census_cell = "ordinary-linux".to_string();
        cfg.lifetimes_cell = "ordinary-linux".to_string();
        cfg.lifetimes_profile = "test".to_string();
        cfg.has_lifetimes = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.session_id = "cap-100-4242".to_string();
        collector.persisted_attempt = 5;
        collector.has_stop_evidence = true;
        collector.stop_evidence.outcome = "complete".to_string();
        // Precondition: the installed stop assembles a settled
        // terminal leg.
        let assembled = collector.assemble().expect("assemble");
        assert_eq!(assembled.q_terminal.status, "complete_for_scope");
        assert!(assembled.q_terminal.has_loss_count);
        assert_eq!(assembled.q_terminal.loss_count, 0);
        // The checkpoint regrade clears it everywhere.
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        let snap = parse_session(&writer.last_checkpoint).expect("checkpoint parses");
        assert_eq!(snap.q_terminal.status, "partial");
        assert!(!snap.q_terminal.has_loss_count);
        for source in &snap.exposure.sources {
            assert_eq!(
                source.quality[TERMINAL].status, "partial",
                "{}",
                source.source_id
            );
            assert_eq!(source.quality[TERMINAL].loss, None, "{}", source.source_id);
        }
        assert!(snap.exposure.sources.len() >= 2);
        for sample in &snap.exposure.samples {
            assert_eq!(sample.quality[DETAIL].status, "partial");
            assert_eq!(sample.quality[DETAIL].loss, None);
        }
    }

    /// Silent journal transport for the mixed twin: attached but
    /// idle, so the journal leg assembles with no records.
    struct SilentJournal;

    impl JournalKernel for SilentJournal {
        fn prepare(&mut self, _control: &[u8]) -> OpOut {
            OpOut {
                ok: true,
                message: String::new(),
            }
        }
        fn attach(&mut self) -> OpOut {
            OpOut {
                ok: true,
                message: String::new(),
            }
        }
        fn control(&mut self, _value: &[u8]) -> OpOut {
            OpOut {
                ok: true,
                message: String::new(),
            }
        }
        fn poll(&mut self, _timeout_ms: i64) -> JournalPoll {
            JournalPoll {
                ok: true,
                data: Vec::new(),
            }
        }
        fn counters(&mut self) -> JournalCounters {
            JournalCounters {
                ok: true,
                values: vec![0u64; 15],
            }
        }
        fn detach(&mut self) -> OpOut {
            OpOut {
                ok: true,
                message: String::new(),
            }
        }
        fn close(&mut self) -> OpOut {
            OpOut {
                ok: true,
                message: String::new(),
            }
        }
    }

    /// A journal-only run records the platform its admission saw:
    /// the header and the provenance never disagree.
    #[test]
    fn journal_only_snp_session_keeps_the_known_platform() {
        use crate::capture::journal_admission::{JournalReadiness, JournalRuntimeEvidence};
        use crate::capture::run::{RecordOptions, journal_only_config};
        for (tech, conflict, mode, detection) in [
            ("snp", "", "sev_snp", "kernel_reported"),
            ("tdx", "", "tdx", "kernel_reported"),
            ("ordinary", "", "none", "kernel_reported"),
            ("unknown", "nodes disagree", "unknown", "conflicting"),
            ("", "", "unknown", "unverified"),
        ] {
            let tmp = TestDir::create("memveil-journal-platform").expect("mkdtemp");
            let opts = RecordOptions {
                duration_s: 0,
                max_events_bytes: 134217728,
                output: format!("{}/cap", tmp.as_str()),
                ..Default::default()
            };
            let ready = JournalReadiness {
                profile_id: "matrix-journal".to_string(),
                evidence_class: "source_reviewed_provisional".to_string(),
                evidence: JournalRuntimeEvidence {
                    guest_tech: tech.to_string(),
                    guest_conflict: conflict.to_string(),
                    ..Default::default()
                },
            };
            let twin = QRun::base("journal-platform");
            let mut collector =
                Collector::new(journal_only_config(tmp.as_str(), &opts, &ready, None));
            let result = collector.run_with_journal(
                &mut twin.kernel(),
                &mut SilentJournal,
                &mut NativeLifetimes::new(),
                &mut NativeDma::new(),
                &mut NativeBuffers::new(),
                &mut twin.clock(),
                &mut ScriptSignal::new(),
                &mut ScriptWriter::new(),
            );
            assert_eq!(result.exit_code, 0, "{tech}: {}", result.diagnostic);
            let text = read_text(&format!("{}/cap/session.json", tmp.as_str()));
            let session = parse_session(text.as_bytes()).expect("session parses");
            assert_eq!(session.env_mode, mode, "{tech}");
            assert_eq!(session.env_detection, detection, "{tech}");
        }
    }

    /// The host-only run carries the same verdict into the header.
    #[test]
    fn host_only_snp_config_keeps_the_known_platform() {
        use crate::capture::host::{HostReadiness, HostRuntimeEvidence};
        use crate::capture::run::{RecordOptions, host_only_config};
        let ready = HostReadiness {
            profile_id: "host".to_string(),
            evidence_class: "source_reviewed_provisional".to_string(),
            evidence: HostRuntimeEvidence {
                guest_tech: "snp".to_string(),
                ..Default::default()
            },
            cell: "sev-snp".to_string(),
            bin: String::new(),
            sources: Vec::new(),
            epoch: 1,
            asserted: false,
            birth_offset: 0,
            format_offsets: Vec::new(),
        };
        let cfg = host_only_config("/nonexistent", &RecordOptions::default(), &ready);
        assert_eq!(env_mode_for(&cfg.guest), "sev_snp");
        assert_eq!(detection_for(&cfg.guest), "kernel_reported");
    }

    /// S5: a journal leg forces terminal partial after a complete
    /// stop.
    ///
    /// The control (the S2 control script, journal-free) settles;
    /// its mixed twin reruns the same ordinary script with an
    /// idle journal leg and must assemble terminal partial plus
    /// `None`, stop partial, quiescence false. Kills the
    /// journal-borrows-Q mutant and any emission-after-overwrite
    /// reordering.
    #[test]
    fn journal_mixed_forces_terminal_partial_after_complete_stop() {
        // Control precondition: the ordinary leg alone settles.
        let (_tmp, control, _, _) = QRun::base("s5-control").run();
        assert_eq!(control.stop.outcome, "complete", "control settles");
        assert!(control.stop.quiescence_observed, "control settles");
        assert_eq!(
            control.q_terminal.status, "complete_for_scope",
            "control settles"
        );
        assert!(control.q_terminal.has_loss_count, "control settles");
        // Mixed twin: the same script plus an idle journal leg.
        let twin = QRun::base("s5-twin");
        let tmp = TestDir::create("memveil-b8s1").expect("mkdtemp");
        let mut cfg = twin.config(&tmp);
        cfg.has_journal = true;
        cfg.journal_profile = "matrix-journal".to_string();
        cfg.journal_evidence_class = "source_reviewed_provisional".to_string();
        let mut kernel = twin.kernel();
        let mut journal = SilentJournal;
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        let mut buffers = NativeBuffers::new();
        let mut clock = twin.clock();
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run_with_journal(
            &mut kernel,
            &mut journal,
            &mut lifetimes,
            &mut dma,
            &mut buffers,
            &mut clock,
            &mut signal,
            &mut writer,
        );
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        let cap = format!("{}/cap", tmp.as_str());
        let session_text = read_text(&format!("{cap}/session.json"));
        let s = parse_session(session_text.as_bytes()).expect("session parses");
        assert!(s.has_journal, "twin carries a journal leg");
        // Mixed, not journal-only: exact detail accounting
        // survives beside the forced terminal partial.
        assert!(s.q_detail.has_loss_count);
        assert_eq!(s.q_terminal.status, "partial");
        assert!(!s.q_terminal.has_loss_count);
        assert_eq!(s.stop.outcome, "partial");
        assert!(!s.stop.quiescence_observed);
    }

    /// S8: a settled scope with nonzero detail loss never
    /// conforms on absence, while an observed violation in the
    /// twin still violates.
    ///
    /// The settled scope is scripted from a collection-deadline
    /// (duration latch) run with a clean close drain and a
    /// mapping scan: the terminal leg settles while session
    /// detail loss stays `Some(n>0)` (the drained batches omit
    /// at the latch) and the mapping row's sub-window span keeps
    /// its detail incomplete. Kills leg-merging mutants.
    ///
    /// Bind the untouched session and events from the writer. Rewriting
    /// timestamps or recomputing the seal would hide coverage-window errors.
    #[test]
    fn terminal_zero_with_positive_detail_loss_blocks_absence() {
        let mut run = QRun::base("s8-map");
        run.mapping = true;
        let (_tmp, s, events, session_text) = run.run();
        // Session detail loss is exactly counted and nonzero.
        assert!(s.q_detail.has_loss_count);
        let loss = s.q_detail.loss_count;
        assert!(loss > 0, "duration latch omits the drained batches");
        // The terminal leg settles.
        assert_eq!(s.stop.outcome, "complete", "settled scope");
        assert_eq!(s.q_terminal.status, "complete_for_scope", "settled scope");
        assert_eq!(
            s.q_terminal
                .has_loss_count
                .then_some(s.q_terminal.loss_count),
            Some(0),
            "settled scope"
        );
        // The mapping row is present but detail-incomplete.
        let row = s
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "mapping-inventory-scan")
            .expect("mapping row assembles");
        let profile = row.profile_id.clone();
        let span_start = row.window_start_ns;
        let span_end = row.window_end_ns;
        assert!(
            span_start < span_end,
            "ordered row span, strictly inside the session window"
        );
        assert!(span_end < s.window_end_ns, "sub-window span");
        let actual: Vec<_> = events
            .lines()
            .filter(|line| line.contains("\"kind\":\"exposure_fact\""))
            .collect();
        assert_eq!(
            actual.len(),
            3,
            "the close scan emitted its three actual facts"
        );
        let stamp = format!("\"ts_ns\":\"{}\"", span_end - 1);
        assert!(
            actual.iter().all(|line| line.contains(&stamp)),
            "close stamp belongs to its half-open source row"
        );
        let snapshot = snapshot_json(&session_text, &events);
        let input =
            EvalInput::from_snapshot(&snapshot, "s8-scope".to_string()).expect("sealed bytes bind");
        // Absence arm: a rule matching no fact stays
        // inconclusive on the incomplete detail, never conforms.
        let absence_text = format!(
            r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "s8-absence",
  "subject_scope": "s8-scope",
  "applies_to": {{"platform": "ordinary-linux", "source_profiles": {{"mapping-inventory-scan": "{profile}"}}}},
  "required_sources": ["mapping-inventory-scan"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "no-unexpected-request",
      "selector": {{"capability": "mapping-inventory", "semantics": "request"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }}
  ],
  "exceptions": []
}}"#
        );
        let absence = parse_policy_text(&absence_text).expect("parse");
        let out = evaluate(&absence, &input).expect("evaluate");
        assert_eq!(out.results.len(), 1);
        assert_eq!(out.results[0].result, "inconclusive");
        // Violation twin: the observed inventory facts violate
        // the same bound under the matching semantics.
        let twin_text =
            absence_text.replace("\"semantics\": \"request\"", "\"semantics\": \"inventory\"");
        let twin = parse_policy_text(&twin_text).expect("parse");
        let out = evaluate(&twin, &input).expect("evaluate");
        assert_eq!(out.results.len(), 1);
        assert_eq!(out.results[0].result, "violates");
    }

    /// S22: attempt-only end to end over shipping formats.
    ///
    /// The scripted run's session and event files splice into a
    /// snapshot whose scope inputs read settled; the absence gate
    /// then opens only where detail also completes per fixture
    /// rows. Scripted fidelity of "a real complete capture must
    /// reach settled"; guest fidelity is the route recapture.
    #[test]
    fn scripted_complete_capture_reaches_settled() {
        // Arm A (scripted): settled scope inputs over shipping
        // formats. Census rows give the session an exposure
        // block for the shapes path without disturbing the
        // attempt-stream proof.
        let mut script = QRun::base("s22-e2e");
        script.census = true;
        let (_tmp, _s, events, session_text) = script.run();
        let snapshot = snapshot_json(&session_text, &events);
        let inputs = snapshot_scope_inputs(&snapshot).expect("scope inputs shape");
        assert_eq!(
            inputs.terminal_status, "complete_for_scope",
            "settled scope"
        );
        assert_eq!(inputs.terminal_loss, Some(0), "settled scope");
        assert!(inputs.finalized, "settled scope");
        // Arm B (fixture rows): detail completion follows the
        // row fold, complete row versus denied row.
        const SEALED: &str =
            include_str!("../../tests/exposure/fixtures/contracts/sealed_snapshot.json");
        const DENIED: &str =
            include_str!("../../tests/exposure/fixtures/contracts/sealed_detail_denied.json");
        let inputs = snapshot_scope_inputs(SEALED).expect("sealed shapes");
        let (_, census) = inputs
            .sources
            .iter()
            .find(|(id, _)| id == "sharing-census")
            .expect("census row");
        assert!(census.detail_complete, "complete row proves detail");
        assert_eq!(inputs.platforms.len(), 1);
        let platform = inputs.platforms[0].clone();
        let profile = match inputs.source_profiles.as_slice() {
            [(source, Some(pin))] if source == "sharing-census" => pin.clone(),
            other => panic!("one bound census source: {other:?}"),
        };
        let inputs = snapshot_scope_inputs(DENIED).expect("denied shapes");
        let (_, census) = inputs
            .sources
            .iter()
            .find(|(id, _)| id == "sharing-census")
            .expect("census row");
        assert!(!census.detail_complete, "denied row proves nothing");
        // Arm C: the gate opens where detail completes.
        let input =
            EvalInput::from_snapshot(SEALED, "s22-scope".to_string()).expect("sealed binds");
        let text = format!(
            r#"{{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "s22-absence",
  "subject_scope": "s22-scope",
  "applies_to": {{"platform": "{platform}", "source_profiles": {{"sharing-census": "{profile}"}}}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {{}},
  "rules": [
    {{
      "rule_id": "no-unexpected-request",
      "selector": {{"capability": "census", "source_id": "sharing-census", "semantics": "request"}},
      "permitted": "allowlisted-only",
      "limit": {{"window": "capture", "max": "0"}},
      "obligation": null
    }}
  ],
  "exceptions": []
}}"#
        );
        let policy = parse_policy_text(&text).expect("parse");
        let out = evaluate(&policy, &input).expect("evaluate");
        assert_eq!(out.results.len(), 1);
        assert_eq!(out.results[0].result, "conforms");
    }

    /// Exposure line stamps bind scripted bundles to evaluation.
    ///
    /// RED: the writer emits non-fact lines at the legacy
    /// envelope stamp while the exposure contract requires the
    /// exposure stamp on every line, so a scripted exposure
    /// bundle reads unverified and evaluation inputs refuse to
    /// bind it. The writer fix stamps the exposure line version
    /// on every event line of an exposure run; the legacy
    /// control below proves runs without an exposure selection
    /// keep their stamps and their bindings byte-identically.
    #[test]
    fn scripted_exposure_lines_verify_under_exposure_contract() {
        // Exposure arm: an attempt-only census run settles and
        // seals, so its bundle must verify and bind.
        let mut script = QRun::base("seal-lines-census");
        script.census = true;
        let (_tmp, session, events, session_text) = script.run();
        assert!(session.has_exposure, "census run carries exposure");
        for line in events.lines() {
            assert!(
                line.contains("\"schema_version\":\"0.3.0\""),
                "exposure stamp on every line: {line}"
            );
        }
        let snapshot = snapshot_json(&session_text, &events);
        let seal = verify_sealed_snapshot(&snapshot).expect("seal parses");
        assert!(seal.verified(), "exposure bundle verifies");
        let inputs = snapshot_scope_inputs(&snapshot).expect("scope inputs shape");
        assert_eq!(inputs.terminal_status, "complete_for_scope");
        assert_eq!(inputs.terminal_loss, Some(0));
        assert!(inputs.finalized);
        EvalInput::from_snapshot(&snapshot, "seal-lines-scope".to_string())
            .expect("exposure bundle binds");
        // Legacy control: a run with no exposure selection keeps
        // legacy stamps, still verifies under the legacy contract,
        // and still refuses evaluation at the shapes gate.
        let plain = QRun::base("seal-lines-plain");
        let (_tmp, session, events, session_text) = plain.run();
        assert!(!session.has_exposure, "plain run carries no exposure");
        assert!(
            !events
                .lines()
                .any(|line| line.contains("\"schema_version\":\"0.3.0\"")),
            "no exposure stamp leaks into legacy runs"
        );
        let snapshot = snapshot_json(&session_text, &events);
        let seal = verify_sealed_snapshot(&snapshot).expect("seal parses");
        assert!(seal.verified(), "legacy bundle still verifies");
        let err = EvalInput::from_snapshot(&snapshot, "seal-lines-plain".to_string())
            .expect_err("legacy bundle still refuses to bind");
        assert_eq!(
            err.message, "snapshot exposure: expected object",
            "refusal stays at the shapes gate, before evaluation"
        );
    }

    /// Exposure stamp selection predicts the assembled session.
    ///
    /// Each exposure selection arms the stamp on its own; a
    /// journal leg vetoes it however armed; a bare channel flag
    /// without its admission cell, and a host cell without
    /// readiness, arm nothing. Kills predicate mutants: a dropped
    /// selection under-stamps its runs (the seal refuses), while
    /// a dropped veto over-stamps journal and legacy runs into
    /// reader-invalid bytes.
    #[test]
    fn exposure_stamp_selection_matches_armed_runs() {
        use super::CollectorConfig;
        use crate::capture::host::{HostReadiness, HostRuntimeEvidence};
        fn stamped_with(mutate: impl FnOnce(&mut CollectorConfig)) -> bool {
            let mut cfg = base_config("/tmp/x", 1 << 20);
            mutate(&mut cfg);
            Collector::new(cfg).exposure_lines()
        }
        assert!(!stamped_with(|_| {}), "bare run stamps legacy");
        for cell in ["census_cell", "mapping_cell", "context_cell", "host_cell"] {
            let mut cfg = base_config("/tmp/x", 1 << 20);
            match cell {
                "census_cell" => cfg.census_cell = "ordinary-linux".to_string(),
                "mapping_cell" => cfg.mapping_cell = "ordinary-linux".to_string(),
                "context_cell" => cfg.context_cell = "ordinary-linux".to_string(),
                _ => cfg.host_cell = "ordinary-linux".to_string(),
            }
            let mut collector = Collector::new(cfg);
            if cell == "host_cell" {
                assert!(
                    !collector.exposure_lines(),
                    "host cell without readiness arms nothing"
                );
                collector.host_readiness = Some(HostReadiness {
                    profile_id: "test".to_string(),
                    evidence_class: "test".to_string(),
                    evidence: HostRuntimeEvidence {
                        page_size: 4096,
                        ..Default::default()
                    },
                    cell: "ordinary-linux".to_string(),
                    bin: "host-ghcb".to_string(),
                    sources: Vec::new(),
                    epoch: 9,
                    asserted: false,
                    birth_offset: 0,
                    format_offsets: Vec::new(),
                });
            }
            assert!(collector.exposure_lines(), "{cell} arms the stamp");
        }
        assert!(
            !stamped_with(|cfg| cfg.has_lifetimes = true),
            "lifetimes flag alone arms nothing"
        );
        assert!(
            stamped_with(|cfg| {
                cfg.has_lifetimes = true;
                cfg.lifetimes_cell = "ordinary-linux".to_string();
            }),
            "lifetimes selection arms the stamp"
        );
        assert!(
            stamped_with(|cfg| {
                cfg.has_dma = true;
                cfg.dma_cell = "ordinary-linux".to_string();
            }),
            "dma selection arms the stamp"
        );
        assert!(
            stamped_with(|cfg| {
                cfg.has_buffers = true;
                cfg.buffers_cell = "ordinary-linux".to_string();
            }),
            "buffers selection arms the stamp"
        );
        assert!(
            !stamped_with(|cfg| {
                cfg.has_journal = true;
                cfg.census_cell = "ordinary-linux".to_string();
                cfg.has_lifetimes = true;
                cfg.lifetimes_cell = "ordinary-linux".to_string();
            }),
            "journal leg vetoes the stamp however armed"
        );
    }
}
