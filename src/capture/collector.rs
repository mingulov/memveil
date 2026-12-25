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

use super::block_facts::{self, BlockReading, BlockReadings};
use super::budget::{BudgetLoader, BudgetVerdict};
use super::callers::{CallerSource, CallerWatch};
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
use super::folders;
use super::kernel::LifecycleProgs;
use super::lifecycle::{
    CP_KIND_COPY, CP_LEN, CP_REASON_BOUNDS, CP_REASON_LAYOUT, CP_REASON_MASK_READ, CP_REASON_SHIFT,
    CP_REASON_SLOT_READ, DecodedCopy, DecodedLifecycle, HOOK_BOUNCE, HOOK_MAP_OUTER,
    HOOK_MAP_OUTER_ENTER, HOOK_MAP_RESULT, HOOK_RELEASE, HOOK_SYNC_CPU, HOOK_SYNC_DEVICE,
    HOOK_UNMAP, LC_LEN, copy_unknown_reason_name, decode_copy, decode_lifecycle,
    normalize_copy_event, normalize_lifecycle_event,
};
use super::lifetime_resolver::{CensusWindow, ResolvedLifetimes, ResolverInput, resolve_lifetimes};
use super::lifetimes::{
    LIFETIMES_SOURCE_ID, LifetimesCapture, LifetimesCloseHealth, LifetimesKernel, NativeLifetimes,
    NewMemory, build_lifetimes_coverage, build_unavailable_lifetimes_coverage,
    encode_lifetimes_control,
};
use super::live::WriterSource;
use super::liveness::{
    LIVENESS_GUARD_NS, LivenessLoss, LivenessTally, LivenessVerdict, Sampled, evaluate_liveness,
    sat_add_u64,
};
use super::mapping_scan::{
    CoverageCtx, MappingInputs, MappingStored, SourceRead, build_coverage,
    build_unavailable_coverage, project_facts, read_inputs, scan,
};
use super::network;
use super::normalize::{
    DecodedAttempt, DeviceTable, NormalizedAttempt, PAYLOAD_LEN, decode_payload, is_pci_scope,
    normalize_attempt, selection_matches,
};
use super::page_ledger;
use super::pools::{
    NormalizedPoolSample, POOL_SWIOTLB_POOL_ID, POOL_SWIOTLB_UNIT, POOL_UNTRACKED,
    sample_default_pool,
};
use super::stop::{STOP_BUDGET_MS, StopController, StopEvidence};
use super::writeback::{WritebackSource, WritebackWatch};
use super::writer::CommittedStream;
use crate::analysis::gaps::says_no_loss;
use crate::bpf::KernelNo;
use crate::model::common::utc_text;
use crate::model::encode::{EncodeError, canonical_commitment, encode_event_line, encode_session};
use crate::model::event::{BounceAttempt, CounterSnapshot, Event, Gap, PoolSample};
use crate::model::exposure::{
    AGGREGATE, BaselineSample, CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_CENSUS, CAP_COPY_ACTUAL,
    CAP_DMA_PATHS, CAP_EXPOSURE_CONTEXT, CAP_MAPPING_INVENTORY, CAP_MAPPING_LIFECYCLE,
    CAP_OBJECT_LIFETIMES, CAP_WRITEBACK_DELAY, ChannelQuality, CoverageSource, DETAIL,
    ExposureFact, TERMINAL,
};
use crate::model::fingerprint::GuestFacts;
use crate::model::guest::GuestType;
use crate::model::report::{LIFECYCLE_LOWER_BOUND_LABEL, verdict_for_session};
use crate::model::sample::{LeftOut, Sample};
use crate::model::session::{
    CALLS_LEFT_OUT, Capability, Channel, DeviceEntry, END_IN_PROGRESS, EvidenceItem,
    MAX_EVIDENCE_ITEMS, NOT_COUNTED, OBJECTS_LEFT_OUT, RecordedSource, SAVED_AT_END, Session,
    clip_gap, not_counted, parse_session,
};
use crate::model::sharing::Sharing;
use crate::model::validate::format_u64;
use crate::platform::block_stack::{Disks, read_block_stack};
use crate::platform::clock::{MonoClock, utc_seconds};
use crate::platform::dm_ima;
use crate::platform::dm_table::tables;
use crate::platform::evidence::GuestInfo;
use crate::platform::hash::sha256_hex;
use crate::platform::hooks::source_names;
use crate::platform::outcome::OpOut;
use crate::platform::reader::{
    EvidenceReader, fs_type_name, is_valid_utf8, open_evidence_reader, read_evidence,
};
use crate::platform::signal::{LiveSignalSource, SignalOut};
use crate::platform::stdout::write_stdout;
use crate::platform::trace_offsets::{encode_offsets_table, validate_table_extents};
use crate::say::{Refusal, note};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ffi::OsString;
use std::io::Write as _;

/// Most names of devices in one line.
const MOST_SEEN: usize = 8;
/// The coverage reason of a scan that had not ended at a checkpoint.
const UNENDED_REASON: &str = "channel-not-recorded";
/// The evidence line beside that reason.
const UNENDED_SCAN: &str = "the scan had not ended when this checkpoint was written";
/// Why a copy loss has no count, when another rule is named already.
const COPIES_MISSING_LABEL: &str = "; copies missing, loss unknown";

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
/// A limit that the caller set was passed.
pub const EXIT_OVER: i64 = 5;

/// Identity budget shared with the reader's tracked-id cap:
/// the writer stops while the next record still fits, so
/// finalized captures always pass admission.
pub const MAX_OPS: u64 = 4194304;
/// Bound of the reads at the end: one read is one record, and all buffers of
/// 8 MiB together hold fewer.
pub const DRAIN_MAX_POLLS: i64 = 1_000_000;
/// Close-out drain time bound in seconds.
pub const DRAIN_MAX_S: i64 = 30;
/// Confirm-phase poll bound.
pub const CONFIRM_POLLS: i64 = 100;
/// Stable-pair attempts per cut.
pub const STABLE_PAIRS: i64 = 10;
/// Poll quantum in milliseconds.
pub const POLL_QUANTUM_MS: i64 = 100;
/// Between two looks at whether all that was shared is back. A little less than
/// the quantum, so that each round has one.
const BACK_LOOK_NS: u64 = 90_000_000;
/// Settle sleep in milliseconds.
pub const SETTLE_MS: i64 = 100;
/// Time between two pool samples at first, in nanoseconds.
pub const POOL_SAMPLE_INTERVAL_NS: u64 = 1000000000;
/// After each so many samples the time between them doubles.
pub const POOL_SAMPLES_PER_INTERVAL: i64 = 4096;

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
    /// Consumed items the decoder rejected.
    pub malformed: u64,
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
    /// The mapping programs.
    pub lc: LifecycleProgs,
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
    /// Start or end the recording of every attached channel at once. Nothing
    /// is recorded or counted behind a closed gate; misses count from the start.
    fn set_gate(&mut self, open: bool) -> OpOut;
    /// Before the gate opens: record 1 of `n` mappings with their copies.
    fn keep_one_of(&mut self, _n: u64) -> OpOut {
        OpOut {
            ok: false,
            message: "this source records every mapping".to_string(),
        }
    }
    /// After it is closed: what was left out for that. `None`: not known.
    fn left_out(&mut self) -> Option<LeftOut> {
        None
    }
    /// Remember how many runs the kernel has skipped until now.
    fn note_misses(&mut self) {}
    /// Wait until every program that runs now has ended; false when that
    /// cannot be known.
    fn wait_programs(&mut self) -> bool {
        false
    }
    /// Write the copy fallback armed slot (copy channel only).
    fn arm_second(&mut self, armed: bool) -> OpOut;
    /// Poll one batch with a staging capacity.
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut;
    /// Summed stats across present channels.
    fn stats(&mut self) -> StatsOut;
    /// One channel's stats.
    fn stats_at(&mut self, channel: i64) -> StatsOut;
    /// One channel's full counter read.
    fn read_full_at(&mut self, channel: i64) -> SnapOut;
    /// Remove the hooks of every present channel.
    fn detach(&mut self) -> OpOut;
    /// Runs the kernel skipped (trampoline recursion), summed, and what the
    /// second programs made of them.
    fn recursion_misses(&mut self) -> MissOut;
    /// Release everything; idempotent.
    fn close(&mut self) -> OpOut;
}

/// The clock of the closing readings, which stops at the end of the recording.
struct EndClock<'a, C: ClockSource> {
    clock: &'a mut C,
    end: u64,
}

impl<C: ClockSource> ClockSource for EndClock<'_, C> {
    fn now(&mut self) -> u64 {
        self.clock.now().min(self.end)
    }

    fn utc_seconds(&mut self) -> u64 {
        self.clock.utc_seconds()
    }

    fn sleep_ms(&mut self, ms: i64) {
        self.clock.sleep_ms(ms);
    }
}

/// Monotonic nanoseconds plus settle sleeps.
pub trait ClockSource {
    /// Monotonic now in nanoseconds.
    fn now(&mut self) -> u64;
    /// The time of day, in seconds since 1970 (UTC).
    fn utc_seconds(&mut self) -> u64;
    /// Sleep `ms` milliseconds.
    fn sleep_ms(&mut self, ms: i64);
}

impl ClockSource for MonoClock {
    fn utc_seconds(&mut self) -> u64 {
        utc_seconds()
    }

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
    /// The sources that the user named, or that a word like `all` stands for.
    pub requested: Vec<String>,
    /// Events budget in bytes.
    pub max_events_bytes: u64,
    /// Output capture directory.
    pub output: String,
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
    /// True when a device filter selects.
    pub has_device_filter: bool,
    /// Device selector.
    pub device_filter: String,
    /// Keep 1 of so many mappings with their copies; `None` keeps all.
    pub one_of: Option<u64>,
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
    /// Folders whose disks the context reads look at.
    pub folders: Vec<OsString>,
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
    /// skips gates, buffers and snapshots. Pool sampling,
    /// checkpoints, the census and mapping
    /// scans, and the context resample still run.
    /// Defaults true: every existing construction
    /// attaches.
    pub has_attempt: bool,
    /// Count which code asks for bounce buffers.
    pub has_callers: bool,
    /// The user named that source: without it there is no recording.
    pub callers_needed: bool,
    /// True when the lifetimes channel runs.
    pub has_lifetimes: bool,
    /// Admitted lifetimes cell; empty disables the channel.
    ///
    /// Same admission-token contract as the census cell:
    /// prepare, attach, poll, and assembly run if and only
    /// if it is set.
    pub lifetimes_cell: String,
    /// True when the dma channel runs.
    pub has_dma: bool,
    /// Admitted dma cell; empty disables the channel.
    ///
    /// Same admission-token contract as the lifetimes
    /// cell: prepare, attach, poll, and assembly run if
    /// and only if it is set.
    pub dma_cell: String,
    /// Platform cell of the writeback delays; empty disables the source.
    pub writeback_cell: String,
    /// Where the fields of its tracepoint are.
    pub writeback_offsets: [u64; memveil_ebpf_common::MV_WB_OFFSETS],
}

impl Default for CollectorConfig {
    fn default() -> Self {
        Self {
            duration_s: 60,
            requested: Vec::new(),
            max_events_bytes: 1073741824,
            output: String::new(),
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
                tech: GuestType::Unknown,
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
            has_device_filter: false,
            device_filter: String::new(),
            one_of: None,
            attempt_loss_lower_bound: false,
            attempt_loss_reason: String::new(),
            strict: false,
            census_cell: String::new(),
            mapping_cell: String::new(),
            mapping_root: String::new(),
            context_cell: String::new(),
            context_root: String::new(),
            folders: Vec::new(),
            direct_map_root: String::new(),
            guest_facts_root: None,
            has_attempt: true,
            has_callers: false,
            callers_needed: false,
            has_lifetimes: false,
            lifetimes_cell: String::new(),
            has_dma: false,
            dma_cell: String::new(),
            writeback_cell: String::new(),
            writeback_offsets: Default::default(),
        }
    }
}

/// One collector run: exit code + session routing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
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
    pub code: &'static str,
    /// The request that works in place of a refused one; else empty.
    pub works: String,
    /// True when the refusal is uncertainty.
    pub unknown: bool,
    /// What the kernel said besides, line by line.
    pub log: Vec<String>,
    /// The sources that ran and gave nothing.
    pub empty: Vec<Empty>,
    /// The filter, when it matched no device, and which devices there were.
    pub unmatched: Option<(String, String)>,
    /// Why a strict recording is not complete, one line for each reason.
    pub not_complete: Vec<String>,
}

/// A source that ran and gave nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Empty {
    pub source: String,
    pub why: Nothing,
}

/// Why a source gave nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Nothing {
    /// It was not allowed to read what it needs.
    Denied,
    /// Nothing was lost or left out.
    Seen,
    /// Only one device was asked for.
    OfTheDevice,
    /// Records were lost or left out, or nobody knows.
    Stored,
}

impl RunResult {
    /// Nothing is recorded, and why.
    pub(crate) fn refused(exit_code: i64, no: Refusal) -> Self {
        Self {
            exit_code,
            diagnostic: no.reason,
            log: no.log,
            code: no.code,
            fix: no.fix,
            works: no.works,
            unknown: no.unknown,
            ..Self::default()
        }
    }

    /// Why it failed.
    pub(crate) fn why(&self) -> Refusal {
        Refusal {
            reason: self.diagnostic.clone(),
            log: self.log.clone(),
            code: self.code,
            fix: self.fix.clone(),
            works: self.works.clone(),
            unknown: self.unknown,
        }
    }
}

/// Seal a session and read it as `report` will; its text, or what is wrong.
fn seal_readable(session: &mut Session) -> Result<String, String> {
    let canonical = canonical_commitment(session).map_err(|e| e.to_string())?;
    session.commitment = sha256_hex(canonical.as_bytes());
    let text = encode_session(session).map_err(|e| e.to_string())?;
    if text.len() > super::writer::MAX_DOCUMENT_BYTES {
        return Err("too long for session.json".to_string());
    }
    parse_session(text.as_bytes()).map_err(|e| e.to_string())?;
    Ok(text)
}

/// Say which parts of a source this kernel refused: only the attach shows it.
fn write_refused<W: WriterSource>(
    writer: &mut W,
    capability: &str,
    parts: &[super::dma::MissingPart],
) {
    let items = parts
        .iter()
        .map(|(part, why)| super::judge::not_counted_item(capability, part, why));
    let items: Vec<EvidenceItem> = items.collect();
    if !items.is_empty() {
        writer.gaps(&items);
    }
}

const COUNTS_DIFFER: &str = "the counts of the kernel and of the recorder do not fit together";

/// What the lines of the event file hold, counted as they are made.
#[derive(Debug, Clone, Default)]
struct Stored {
    /// Lines of the kernel's records.
    records: u64,
    attempts: u64,
    maps: u64,
    maps_ok: u64,
    bounced_bytes: u64,
    bounced_overflowed: bool,
    unmaps: u64,
    /// The part of the maps and unmaps that are DMA calls.
    dma: u64,
    /// Facts about DMA calls and queues.
    dma_facts: u64,
    copies: u64,
    syncs: u64,
    bytes: u64,
    last_ts: u64,
    next_seq: u64,
    stream: CommittedStream,
    /// Attempts that the join with the DMA calls may name.
    tapped: usize,
    /// Whether a pool sample says how much is used, and how many there are.
    pool_ok: bool,
    pool_periodic: i64,
}

/// One line of a group that is written whole or not at all.
struct GroupLine {
    text: Vec<u8>,
    kind: &'static str,
    ts: u64,
}

/// What became of such a group.
enum Group {
    Written,
    /// Nothing of it is in the file, for this reason.
    Undone(String),
    /// The file cannot be used any more.
    Broken,
}

fn unencoded(e: EncodeError) -> String {
    format!("a record does not fit the format: {}", e.message)
}

/// The collected lines are written when they have this many bytes.
const BLOCK_BYTES: usize = 64 * 1024;
/// And when the first of them has waited this long.
const BLOCK_NS: u64 = 100_000_000;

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

/// The parts of a detail loss, in the order of every list of them. The
/// first [`DETAIL_LOSS_READ`] are read from the kernel and the reader and
/// can be unavailable; the collector counts the others itself.
const DETAIL_LOSS_NAMES: [&str; 8] = [
    "submit_fail",
    "malformed",
    "recursion_missed",
    "size_omitted",
    "duration_omitted",
    "signal_omitted",
    "rejected",
    "write_failed",
];
const DETAIL_LOSS_READ: usize = 3;

/// The number of each part. The total and the sentence both come from
/// this list, so they cannot differ.
pub type DetailLosses = [u64; DETAIL_LOSS_NAMES.len()];

/// Sum of all losses; `None` when it does not fit.
pub fn detail_loss_total(losses: &DetailLosses) -> Option<u64> {
    losses
        .iter()
        .try_fold(0u64, |total, part| total.checked_add(*part))
}

fn detail_pairs(values: impl Iterator<Item = String>) -> String {
    let pairs: Vec<String> = DETAIL_LOSS_NAMES
        .iter()
        .zip(values)
        .map(|(name, value)| pair(name, &value))
        .collect();
    pairs.join(" ")
}

/// Strict `detail loss <N> (<8 pairs>)` grammar.
pub fn detail_reason_known(total: u64, losses: &DetailLosses) -> String {
    let pairs = detail_pairs(losses.iter().map(|part| format_u64(*part)));
    format!("detail loss {} ({pairs})", format_u64(total))
}

/// Strict `detail loss unknown (<cause>; known: ...)` grammar.
pub fn detail_reason_unknown(
    cause: &str,
    read: &[String; DETAIL_LOSS_READ],
    counted: &[u64; DETAIL_LOSS_NAMES.len() - DETAIL_LOSS_READ],
) -> String {
    let nothing = read.iter().all(|part| part == "unavailable") && counted.iter().all(|n| *n == 0);
    let counted = counted.iter().map(|part| format_u64(*part));
    let pairs = detail_pairs(read.iter().cloned().chain(counted));
    match (cause, nothing) {
        ("", true) => "detail loss unknown".to_string(),
        (_, true) => format!("detail loss unknown ({cause})"),
        ("", false) => format!("detail loss unknown (known: {pairs})"),
        _ => format!("detail loss unknown ({cause}; known: {pairs})"),
    }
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
    guest.tech.word().to_string()
}

/// Detection enum for guest evidence.
pub fn detection_for(guest: &GuestInfo) -> String {
    if !guest.conflict.is_empty() {
        return "conflicting".to_string();
    }
    if guest.tech == GuestType::Unknown {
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
    /// The time of day of the start, as the recording says it.
    recorded_at: String,
    result_state: String,
    unknown_cause: String,
    /// The lines so far, those of the collected block too.
    stored: Stored,
    /// The same without the block: what the file has.
    written: Stored,
    /// When the first line of the block was seen.
    block_since: Option<u64>,
    size_omitted: u64,
    duration_omitted: u64,
    signal_omitted: u64,
    rejected: u64,
    unknown_copy_first: String,
    unknown_copy_slot_read: u64,
    /// What `--one-of` left out; `None` until the end, or when unreadable.
    left_out: Option<LeftOut>,
    unknown_copy_mask_read: u64,
    unknown_copy_bounds: u64,
    unknown_copy_layout: u64,
    unknown_copy_shift: u64,
    filtered: u64,
    /// The devices of these attempts.
    others: BTreeSet<String>,
    filter_matched: bool,
    write_failed: u64,
    start_ns: u64,
    max_snap_ts: u64,
    checkpoint_generation: u64,
    checkpoint_failures: u64,
    checkpoint_next_ns: u64,
    table: DeviceTable,
    callers: CallerWatch,
    writeback: WritebackWatch,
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
    rec_lc: LifecycleProgs,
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
    held: HeldCopies,
    /// The kernel source's copy attribution report, for provenance.
    copy_attribution: String,
    closing_error: bool,
    snapshots_present: bool,
    attach_ns: u64,
    /// The end of the recording: the gates of all sources were closed.
    close_ns: u64,
    /// Every program that ran at the end has ended since.
    programs_ended: bool,
    /// Records that were not stored because the end took too long.
    too_late: u64,
    /// Failed checkpoints in a row.
    checkpoints_missed: u32,
    ready_ns: u64,
    workload: Option<super::workload::WorkloadTracker>,
    attempt_attach_done_ns: u64,
    secondary_causes: Vec<String>,
    signal_error: String,
    /// Why the recording ends with an error, in words; empty without one.
    fault: String,
    /// Collected lines could not be written and are not in the file.
    block_lost: bool,
    output_fs: String,
    pool_final: NormalizedPoolSample,
    pool_final_ts: u64,
    /// Requests for a buffer that the kernel refused, when counted.
    refused_maps: Option<u64>,
    pool_has_final: bool,
    mapping: Option<MappingStored>,
    context: Option<context_scan::ContextStored>,
    /// Block stack read with the open context sample.
    context_block: BlockReadings,
    /// At the start and at the end.
    context_folders: [Option<folders::Reading>; 2],
    context_tables: [Option<block_facts::Tables>; 2],
    /// The network devices at the open and at the close sample.
    context_network: [Option<network::Reading>; 2],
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
    pool_reason: String,
    /// The latest sample had no usable peak.
    pool_untracked: bool,
    /// The kernel lets the use be read, but not its peak.
    pool_peak_refused: bool,
    pool_next_ts: u64,
    stop_ctl: StopController,
    /// Where the ready line goes; stdout when unset.
    ready_out: Option<Box<dyn std::io::Write>>,
    stop_drained: i64,
    stop_drain_busy: bool,
    /// The programs of the bounce buffer were switched off at the end.
    attempt_closed: bool,
    /// The attempt close block (end cuts, stats, confirm) completed. Only the
    /// normal close sets it, never the error close.
    attempt_close_reconciled: bool,
    /// Confirm-phase batches observed: post-cut
    /// activity, omitted from the stream.
    confirm_batches: u64,
    stop_misuse: bool,
    stop_evidence: StopEvidence,
    has_stop_evidence: bool,
    live: LivenessTally,
    lifetimes_data: LifetimesCapture,
    /// Parts of the source that do not record, and why.
    lifetimes_missing: Vec<super::dma::MissingPart>,
    lifetimes_counts: Vec<u64>,
    lifetimes_close: LifetimesCloseHealth,
    lifetimes_done: bool,
    lifetimes_resolved: Option<ResolvedLifetimes>,
    lifetimes_emit_failed: bool,
    /// The facts of the observations before this ordinal are in the file.
    lifetimes_stored: u64,
    dma_data: DmaCapture,
    dma_counts: Vec<u64>,
    dma_close: DmaCloseHealth,
    dma_done: bool,
    dma_queues_resolved: Option<DmaResolvedQueues>,
    dma_ops_resolved: Option<DmaResolvedOperations>,
    dma_emit_failed: bool,
    #[cfg(test)]
    synthetic_fixture: bool,
    assembling_checkpoint: bool,
    lifetimes_open_ns: u64,
    lifetimes_close_ns: u64,
    dma_open_ns: u64,
    dma_close_ns: u64,
}

/// Bounded admission-close drain budget in nanoseconds.
const ADMISSION_STOP_NS: u64 = 5000000000;
/// How long the end waits for calls that run.
const OPEN_CALLS_NS: u64 = 200_000_000;
/// How long after the end the rest is stored: then the disk is too slow.
const REST_NS: u64 = 5_000_000_000;
/// Lifetimes records read in one round of the poll loop.
const LIFETIMES_ROUND: usize = 4096;

fn stats_out_blank(ok: bool) -> StatsOut {
    StatsOut {
        ok,
        received: 0,
        delivered: 0,
        malformed: 0,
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
    if cfg.has_attempt {
        selected.push(BudgetLoader::Ordinary);
    }
    if cfg.has_callers {
        selected.push(BudgetLoader::Callers);
    }
    if cfg.has_lifetimes && !cfg.lifetimes_cell.is_empty() {
        selected.push(BudgetLoader::Lifetimes);
    }
    if cfg.has_dma && !cfg.dma_cell.is_empty() {
        selected.push(BudgetLoader::Dma);
    }
    if !cfg.writeback_cell.is_empty() {
        selected.push(BudgetLoader::Writeback);
    }
    if !cfg.census_cell.is_empty() {
        selected.push(BudgetLoader::DirectMap);
    }
    selected
}

/// Startup dispatch list: the selection minus the lazy
/// DirectMap entry (first sweep, not startup).
pub fn startup_loaders(cfg: &CollectorConfig) -> Vec<BudgetLoader> {
    select_loaders(cfg)
        .into_iter()
        .filter(|loader| *loader != BudgetLoader::DirectMap)
        .collect()
}

/// One startup path: the aggregate-budget guard first, then the loader
/// bodies in `loaders` order. Over budget runs no body. The program passes
/// no overrides; only the test harness substitutes charges.
pub fn startup_guarded(
    cfg: &CollectorConfig,
    overrides: &[(BudgetLoader, u64)],
    loaders: &[BudgetLoader],
    mut body: impl FnMut(BudgetLoader) -> Result<(), String>,
) -> Result<(), String> {
    let verdict = budget_gate(cfg, overrides);
    if !verdict.fit {
        return Err(format!(
            "{}: total {} exceeds ceiling {}",
            super::budget::AGGREGATE_OVER_BUDGET,
            verdict.total,
            verdict.ceiling,
        ));
    }
    for loader in loaders {
        body(*loader)?;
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

    /// Take the probe that counts which code asks for bounce buffers.
    pub(crate) fn set_callers(&mut self, probe: Box<dyn CallerSource>) {
        self.callers.set(probe);
        self.callers.counts_misses = !self.cfg.attempt_loss_lower_bound;
    }

    /// Take the probe that counts how long written data waits.
    pub(crate) fn set_writeback(&mut self, probe: Box<dyn WritebackSource>) {
        self.writeback.set(probe);
        self.writeback.counts_misses = !self.cfg.attempt_loss_lower_bound;
    }

    /// What the kernel refused of that probe.
    pub(crate) fn writeback_refused(&self) -> Option<&KernelNo> {
        self.writeback.refused()
    }

    /// What the kernel refused of the probe that counts callers.
    pub(crate) fn callers_refused(&self) -> Option<&KernelNo> {
        self.callers.refused()
    }

    /// An error when the source of the callers fails that the user named.
    fn callers_or_refuse(&self) -> Result<(), String> {
        match self.callers.refused() {
            Some(no) if self.cfg.callers_needed => {
                Err(format!("{CAP_BOUNCE_CALLERS}: {}", no.message))
            }
            _ => Ok(()),
        }
    }

    fn startup_callers(&mut self) -> Result<(), String> {
        let cfg = &self.cfg;
        let offsets = [cfg.off_loc, cfg.off_size, cfg.off_force, cfg.off_fixed_end];
        let bad = validate_table_extents(offsets[0], offsets[1], offsets[2], offsets[3]);
        if !bad.is_empty() {
            return Err(format!("{CAP_BOUNCE_CALLERS}: offsets: {bad}"));
        }
        let table = encode_offsets_table(offsets[0], offsets[1], offsets[2], offsets[3]);
        let table = <[u8; 24]>::try_from(table.as_slice()).map_err(|_| "offsets".to_string())?;
        self.callers.start(table);
        self.callers_or_refuse()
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
            // The recording is worth more than the line.
            None => {
                if write_stdout(&format!("{line}\n")).is_err() {
                    note("record", "cannot write stdout; the recording goes on");
                }
            }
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
        Self {
            cfg,
            stop_reason: String::new(),
            recorded_at: String::new(),
            result_state: "ok".to_string(),
            unknown_cause: String::new(),
            stored: Stored::default(),
            written: Stored::default(),
            block_since: None,
            size_omitted: 0,
            duration_omitted: 0,
            signal_omitted: 0,
            rejected: 0,
            unknown_copy_first: String::new(),
            unknown_copy_slot_read: 0,
            left_out: None,
            unknown_copy_mask_read: 0,
            unknown_copy_bounds: 0,
            unknown_copy_layout: 0,
            unknown_copy_shift: 0,
            filtered: 0,
            others: BTreeSet::new(),
            filter_matched: false,
            write_failed: 0,
            start_ns: 0,
            max_snap_ts: 0,
            checkpoint_generation: 0,
            checkpoint_failures: 0,
            checkpoint_next_ns: 0,
            table: DeviceTable::new(),
            callers: CallerWatch::default(),
            writeback: WritebackWatch::default(),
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
            attempt_dropped: false,
            has_recursion: false,
            rec_has_detail: false,
            rec_has_lc_detail: false,
            rec_bounce: 0,
            rec_exit: 0,
            rec_sync_device: 0,
            rec_sync_cpu: 0,
            rec_lc: LifecycleProgs::default(),
            rec_deferred: 0,
            rec_recovered: 0,
            stats_start_ch0: stats_out_blank(false),
            stats_final_ch0: stats_out_blank(false),
            stats_start_lc: stats_out_blank(false),
            stats_final_lc: stats_out_blank(false),
            stats_start_cp: stats_out_blank(false),
            stats_final_cp: stats_out_blank(false),
            registry: CorrelationRegistry::new(),
            held: HeldCopies::default(),
            copy_attribution: String::new(),
            closing_error: false,
            snapshots_present: false,
            attach_ns: 0,
            close_ns: 0,
            programs_ended: false,
            too_late: 0,
            checkpoints_missed: 0,
            ready_ns: 0,
            workload: None,
            attempt_attach_done_ns: 0,
            secondary_causes: Vec::new(),
            signal_error: String::new(),
            fault: String::new(),
            block_lost: false,
            output_fs: String::new(),
            pool_final: NormalizedPoolSample::default(),
            pool_final_ts: 0,
            refused_maps: None,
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
            context_block: BlockReadings::default(),
            context_tables: [None; 2],
            context_folders: [None, None],
            context_network: [None, None],
            context_samples: 0,
            context_next_ts: 0,
            context_outer_bounded: false,
            pool_reason: String::new(),
            pool_untracked: false,
            pool_peak_refused: false,
            pool_next_ts: 0,
            stop_ctl: StopController::new(),
            ready_out: None,
            stop_drained: 0,
            stop_drain_busy: false,
            attempt_closed: false,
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
                drained_records: 0,
                has_drained: false,
                busy_at_drain: false,
                counters_valid: false,
            },
            has_stop_evidence: false,
            live: LivenessTally::new(),
            lifetimes_data: LifetimesCapture::new(),
            lifetimes_missing: Vec::new(),
            lifetimes_counts: Vec::new(),
            lifetimes_close: LifetimesCloseHealth::clean(),
            lifetimes_done: false,
            lifetimes_resolved: None,
            lifetimes_emit_failed: false,
            lifetimes_stored: 0,
            dma_data: DmaCapture::default(),
            dma_counts: Vec::new(),
            dma_close: DmaCloseHealth::clean(),
            dma_done: false,
            dma_queues_resolved: None,
            dma_ops_resolved: None,
            dma_emit_failed: false,
            #[cfg(test)]
            synthetic_fixture: false,
            assembling_checkpoint: false,
            lifetimes_open_ns: 0,
            lifetimes_close_ns: 0,
            dma_open_ns: 0,
            dma_close_ns: 0,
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

    /// Keep the first reason in words, for the last message and the session.
    fn note_fault(&mut self, why: &str) {
        let why = if why.is_empty() {
            "the event file cannot be written"
        } else {
            why
        };
        if self.fault.is_empty() {
            self.fault = why.to_string();
            self.note_unknown(format!("error shutdown: {why}"));
        }
    }

    /// End the recording with an error; what is recorded so far is saved.
    fn fail(&mut self, why: &str) {
        self.note_fault(why);
        self.latch("error".to_string());
        self.result_state = "error".to_string();
    }

    /// A record of the end cannot be written: say why, and end with an error.
    /// The records of the kernel are all there, so this is no loss of them.
    fn fail_closing(&mut self, why: &str) {
        if self.fault.is_empty() {
            self.fault = why.to_string();
        }
        self.closing_error = true;
        self.result_state = "error".to_string();
    }

    /// Write the lines that `next` gives: all of them, or none.
    fn write_group<W: WriterSource>(
        &mut self,
        writer: &mut W,
        mut next: impl FnMut(&mut Self) -> Option<Result<GroupLine, String>>,
    ) -> Group {
        let begun = writer.group_begin();
        if !begun.ok {
            self.broken("the event file cannot be written any more");
            return Group::Broken;
        }
        let before = self.stored.clone();
        let mut undone = None;
        while let Some(line) = next(self) {
            let line = match line {
                Ok(line) => line,
                Err(why) => {
                    undone = Some(why);
                    break;
                }
            };
            let wrote = writer.append_closing(&line.text);
            if wrote.kind == "fatal" || wrote.kind == "misuse" {
                self.broken(&wrote.message);
                return Group::Broken;
            }
            if !wrote.ok {
                undone = Some(wrote.message);
                break;
            }
            self.account_line(&line.text, line.kind);
            self.stored.last_ts = self.stored.last_ts.max(line.ts);
        }
        let ended = match undone {
            None => writer.group_end(),
            Some(_) => writer.group_abort(begun.mark),
        };
        if !ended.ok {
            self.broken(&ended.message);
            return Group::Broken;
        }
        match undone {
            None => Group::Written,
            Some(why) => {
                self.stored = before;
                Group::Undone(why)
            }
        }
    }

    /// Write facts of one hook as a group.
    fn write_facts<'a, W: WriterSource>(
        &mut self,
        writer: &mut W,
        mut facts: impl Iterator<Item = (&'a ExposureFact, u64, &'a str)>,
        backend: &str,
    ) -> Group {
        self.write_group(writer, |c| {
            let (fact, ts, hook) = facts.next()?;
            let text = c.fact_event(fact, ts, hook, backend);
            Some(text.map_err(unencoded).map(|text| GroupLine {
                text,
                kind: "exposure_fact",
                ts,
            }))
        })
    }

    /// No session can be written any more.
    fn broken(&mut self, why: &str) -> String {
        self.note_fault(why);
        self.result_state = "unfinalizable".to_string();
        "unfinalizable".to_string()
    }

    /// Record whether the programs were switched off.
    ///
    /// Misuse is impossible by construction (ready runs
    /// close exactly once); the fallback keeps evidence
    /// total and loud if it ever happens.
    fn stop_close(&mut self, closed: bool) {
        let res = if closed {
            self.stop_ctl.close_admission()
        } else {
            self.stop_ctl.fail_close()
        };
        if res.is_err() {
            self.misused_stop();
        }
    }

    fn misused_stop(&mut self) {
        self.stop_misuse = true;
        self.note_fault("stop protocol misuse");
        self.result_state = "error".to_string();
    }

    fn stop_record_drain(&mut self, records: i64, busy: bool) {
        if self.stop_ctl.drain(records, busy).is_err() {
            self.misused_stop();
        }
    }

    /// True when it is proven that nothing was still running or moving after
    /// the end: the programs were switched off and waited for, the buffers were
    /// read to the end, the counters agree with the records, and a last look at
    /// all of them finds the same. Else the recording is only partial.
    fn quiescence_equivalent<K: KernelSource>(&mut self, kernel: &mut K, drain_busy: bool) -> bool {
        if !self.cfg.has_attempt || !self.attempt_closed {
            return false;
        }
        let returns = self.cfg.has_lifecycle || self.cfg.has_copy || self.cfg.has_lifetimes;
        if returns && !self.programs_ended {
            return false;
        }
        if drain_busy {
            return false;
        }
        if !self.stop_counters_valid() {
            return false;
        }
        if !self.loss_known() {
            return false;
        }
        if !self.unknown_cause.is_empty() {
            return false;
        }
        // Nothing came after the last counters were read.
        if self.confirm_batches != 0 {
            return false;
        }
        if !self.has_final_stats
            || self.stats_final.received != self.stats_drain.received
            || self.stats_final.malformed != self.stats_drain.malformed
        {
            return false;
        }
        // The last look: counters, statistics and an empty buffer.
        let fresh = kernel.read_full_at(0);
        if !fresh.ok || fresh.vals != self.end_vals {
            return false;
        }
        let stats = kernel.stats();
        if !stats.ok
            || stats.received != self.stats_final.received
            || stats.delivered != self.stats_final.delivered
            || stats.malformed != self.stats_final.malformed
        {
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
        self.stored
            .attempts
            .saturating_add(self.stored.maps)
            .saturating_add(self.stored.unmaps)
            .saturating_add(self.stored.copies)
            .saturating_add(self.stored.syncs)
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

    /// Finalize stop evidence over the close-out window.
    ///
    /// Elapsed runs from the end to the finalize stamp (one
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
        if t1_ns >= self.close_ns {
            let delta = t1_ns - self.close_ns;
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
                drained_records: 0,
                has_drained: false,
                busy_at_drain: false,
                counters_valid: false,
            };
        } else {
            match self.stop_ctl.finalize_over_budget(ms) {
                Ok(ev) => {
                    self.stop_evidence = ev;
                }
                Err(_) => {
                    self.misused_stop();
                    self.stop_evidence = StopEvidence {
                        outcome: "partial".to_string(),
                        reason: "stop protocol misuse".to_string(),
                        stop_budget_ms: STOP_BUDGET_MS,
                        elapsed_ms: ms,
                        admission_closed: false,
                        quiescence_observed: false,
                        drained_records: 0,
                        has_drained: false,
                        busy_at_drain: false,
                        counters_valid: false,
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
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        self.run_with(kernel, &mut lifetimes, &mut dma, clock, signal, writer)
    }

    /// Full run with explicit lifetimes and DMA sources.
    pub fn run_with<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        lifetimes: &mut dyn LifetimesKernel,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> RunResult {
        let refusal = self.startup_with(kernel, lifetimes, dma, clock, signal, writer);
        if !refusal.is_empty() {
            if self.cfg.has_lifetimes {
                let _ = lifetimes.close();
            }
            if self.cfg.has_dma {
                let _ = dma.close();
            }
            return self.refuse(kernel, writer, refusal);
        }
        let mut stop = self.poll_loop_with(kernel, lifetimes, dma, clock, signal, writer);
        if stop == "unfinalizable" {
            return self.drop_unfinalizable(writer);
        }
        let has_lifetimes = self.cfg.has_lifetimes && !self.cfg.lifetimes_cell.is_empty();
        let has_dma = self.cfg.has_dma && !self.cfg.dma_cell.is_empty();
        // The closing sweep belongs inside the lifetimes window, and no other
        // channel may wait for it: it comes last, then this one closes.
        let lifetimes_last = has_lifetimes && self.sweeps_direct_map() && stop != "error-path";
        self.end_window(kernel, clock);
        if has_dma {
            self.shut_dma(dma);
        }
        if has_lifetimes && !lifetimes_last {
            self.shut_lifetimes(lifetimes, self.close_ns);
        }
        self.settle(kernel, clock);
        if stop != "error-path" {
            stop = self.store_rest(kernel, clock, writer);
        }
        if stop != "unfinalizable" {
            if self.block_lost {
                // They would name records that are not in the file.
                self.rejected += self.held.len() as u64;
                self.held = HeldCopies::default();
            }
            self.flush_held(writer);
            let wrote = self.write_block(writer);
            if !wrote.is_empty() {
                stop = wrote;
            }
        }
        if stop == "unfinalizable" {
            return self.drop_unfinalizable(writer);
        }
        // After a failed write there is no sweep to wait for.
        let sweep_first = lifetimes_last && stop != "error-path";
        if lifetimes_last && !sweep_first {
            let now = clock.now();
            self.shut_lifetimes(lifetimes, now);
        }
        if has_lifetimes && !sweep_first {
            self.close_lifetimes(lifetimes, clock, writer);
        }
        if has_dma {
            self.close_dma(dma, clock);
        }
        // Dma resolves after the attempt channel
        // drains and reconciles, never at device
        // close: attempt coverage means a settled
        // stream, which only the close below proves.
        // The error path resolves with that coverage
        // unproved (unknown paths, outer results preserved).
        if stop == "error-path" {
            if has_dma {
                self.resolve_emit_dma(writer);
            }
            return self.error_close(kernel, clock, signal, writer);
        }
        self.normal_close(kernel, clock, signal);
        if sweep_first {
            let now = clock.now();
            self.shut_lifetimes(lifetimes, now);
            self.close_lifetimes(lifetimes, clock, writer);
        }
        // Not between the closing sweep and this close: it can take long.
        self.read_guest_facts();
        if has_dma {
            self.resolve_emit_dma(writer);
        }
        if self.result_state == "unfinalizable" {
            return self.drop_unfinalizable(writer);
        }
        self.finish(clock, writer)
    }

    /// No call that begins after `close_ns` is recorded; one that runs still
    /// tells its end.
    fn shut_lifetimes(&mut self, lifetimes: &mut dyn LifetimesKernel, close_ns: u64) {
        let closed = lifetimes.control(&encode_lifetimes_control(
            self.start_ns.max(1),
            self.attach_ns,
            close_ns,
            false,
            true,
        ));
        // Stamp the lifetime observation close from the
        // control transition: the boundary holds even when
        // the write itself failed (health carries that).
        self.lifetimes_close_ns = close_ns;
        if !closed.ok {
            self.lifetimes_close.control_ok = false;
            self.fail("object-lifetimes: the kernel refused to close its programs");
        }
    }

    /// Read what is left of the closed source, then resolve and persist fact
    /// lines. Its hooks stay until the recording is written.
    fn close_lifetimes<C: ClockSource, W: WriterSource>(
        &mut self,
        lifetimes: &mut dyn LifetimesKernel,
        clock: &mut C,
        writer: &mut W,
    ) {
        // Close health grades the persisted coverage: control
        // covers both control writes, drain covers record and
        // counter collection. Mid-run drain failures stick (the
        // poll path clears the leg directly), so a close after a
        // failed drain never claims clean.
        let mut close = LifetimesCloseHealth::clean();
        close.control_ok = self.lifetimes_close.control_ok;
        let close_ns = clock.now();
        let deadline = sat_add_u64(close_ns, ADMISSION_STOP_NS).0;
        let open_until = sat_add_u64(close_ns, OPEN_CALLS_NS).0;
        // Settle proves the cutoff: ACTIVE at zero means no
        // operation is still outstanding. A deadline break
        // or iteration exhaustion without settle leaves the
        // cutoff unproved, so the drain leg fails (the
        // error-path break is already graded sticky).
        let mut drain_settled = false;
        for _ in 0..10000 {
            if clock.now() >= open_until {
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
            self.start_ns.max(1),
            self.attach_ns,
            self.lifetimes_close_ns,
            false,
            false,
        ));
        if !disabled.ok {
            close.control_ok = false;
        }
        // Quiet is only a bounded observation cut, never closure proof.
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
        for _ in 0..DRAIN_MAX_POLLS {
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
            if self
                .lifetimes_data
                .consume(&polled.data, self.start_ns.max(1))
                == super::lifetimes::Consumed::Invalid
            {
                close.drain_ok = false;
                self.fail("object-lifetimes: a record from the kernel could not be read");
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
        // Counted from the attach on, and told in the last sample.
        self.refused_maps = lifetimes.refused_maps();
        self.sharers =
            super::sharer::Sharers::read(lifetimes, &self.lifetimes_data.observations, || {
                let reader = open_evidence_reader(&self.cfg.direct_map_root).ok()?;
                read_evidence(&reader, "/proc/modules", MODULES_CAP).ok()
            });
        self.lifetimes_data.fold_counters(&final_counters);
        close.drain_ok = close.drain_ok && self.lifetimes_close.drain_ok;
        self.lifetimes_close = close;
        self.lifetimes_done = true;
        // A failed close leg degrades uncertainty exactly
        // like transport loss: the window and cutoff are
        // unproved, so loss is unknown on every object.
        if !self.lifetimes_close.ok() {
            self.lifetimes_data.lose();
        }
        self.resolve_lifetimes();
        self.emit_lifetimes_facts(writer);
    }

    /// Resolve retained observations over the lifetime observation window.
    /// Close runs before the final window end exists, but
    /// the close stamp does exist, and the reader still
    /// enforces the session window on replay. Census inputs
    /// stay empty here (close runs before census
    /// completes); assembly reconciles once samples exist.
    fn resolve_lifetimes(&mut self) {
        let input = ResolverInput {
            observations: self.lifetimes_data.observations.clone(),
            window_start_ns: self.lifetimes_window_start(),
            window_end_ns: self.lifetimes_window_end(u64::MAX),
            transport_loss: self.lifetimes_data.transport_loss,
            census_windows: Vec::new(),
            stored_below: self.lifetimes_stored,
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
            lifetimes.set_base_symbol(inputs.at.base);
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
        if !resolved.facts.is_empty()
            && let Group::Undone(why) = self.write_lifetimes(writer, &mut resolved.facts)
        {
            self.fail_closing(&why);
            self.lifetimes_data.lose();
            self.lifetimes_resolved = None;
            self.lifetimes_emit_failed = true;
            return;
        }
        // A recoverable group failure quarantines the ledger. A fatal
        // writer error never publishes; keeping the ledger mirrors the
        // old behavior without cloning all facts at entry.
        if !self.lifetimes_emit_failed {
            self.lifetimes_resolved = Some(resolved);
        }
    }

    /// Store the sharing calls seen since the last checkpoint, so that a killed
    /// recording has them. What cannot be written now is tried again later.
    fn save_lifetimes<W: WriterSource>(&mut self, writer: &mut W, now: u64) {
        let seen = &self.lifetimes_data.observations;
        let new = seen.partition_point(|obs| obs.ordinal < self.lifetimes_stored);
        let Some(last) = seen.last().filter(|_| new < seen.len()) else {
            return;
        };
        if seen[new..].iter().any(|obs| obs.exit_ns >= now) {
            // Whether it is in the recording shows only at the end.
            return;
        }
        let stored = last.ordinal + 1;
        let mut facts = super::lifetime_resolver::facts_so_far(
            &seen[new..],
            self.lifetimes_window_start(),
            self.lifetimes_data.transport_loss,
        );
        if facts.is_empty() || !matches!(self.write_lifetimes(writer, &mut facts), Group::Undone(_))
        {
            self.lifetimes_stored = stored;
            self.written = self.stored.clone();
        }
    }

    fn write_lifetimes<W: WriterSource>(
        &mut self,
        writer: &mut W,
        facts: &mut [ExposureFact],
    ) -> Group {
        // One envelope for all: there can be many thousand facts.
        let mut event = self.fact_envelope("object-lifetimes:transitions", "fentry_fexit");
        let mut facts = facts.iter_mut();
        self.write_group(writer, |c| {
            let fact = facts.next()?;
            event.seq = c.stored.next_seq;
            event.ts_ns = fact.observed_end;
            c.stored.next_seq += 1;
            std::mem::swap(&mut event.fact, fact);
            let text = encode_event_line(&event);
            std::mem::swap(&mut event.fact, fact);
            Some(text.map_err(unencoded).map(|text| GroupLine {
                text,
                kind: "exposure_fact",
                ts: event.ts_ns,
            }))
        })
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
    /// undecodable bytes fail the run while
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
            self.fail("object-lifetimes: the buffer of the kernel could not be read");
            return "error-path".to_string();
        }
        if polled.data.is_empty() {
            return String::new();
        }
        let now = clock.now();
        if now == u64::MAX {
            self.lifetimes_close.drain_ok = false;
            self.fail("the clock could not be read");
            return "error-path".to_string();
        }
        // Undecodable bytes fail closed;
        // markers and retention overflow stay counted loss.
        // Consume already marks transport loss; the drain
        // leg sticks failed beside it.
        if self
            .lifetimes_data
            .consume(&polled.data, self.start_ns.max(1))
            == super::lifetimes::Consumed::Invalid
        {
            self.lifetimes_close.drain_ok = false;
            self.fail("object-lifetimes: a record from the kernel could not be read");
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
            return "object-lifetimes readiness clock invalid".to_string();
        }
        let control = encode_lifetimes_control(self.start_ns.max(1), start, 0, true, true);
        if !lifetimes.control(&control).ok {
            return "object-lifetimes readiness control failed".to_string();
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
            return "object-lifetimes readiness clock invalid".to_string();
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

    /// No call that begins after the end is recorded; one that runs still
    /// tells its own end.
    fn shut_dma(&mut self, dma: &mut dyn DmaKernel) {
        let closed = dma.control(&encode_dma_control(
            self.start_ns.max(1),
            self.attach_ns,
            self.close_ns,
            false,
            true,
        ));
        // Stamp the dma observation close from the control
        // transition: the boundary holds even when the
        // write itself failed (health carries that).
        self.dma_close_ns = self.close_ns;
        if !closed.ok {
            self.dma_close.control_ok = false;
            self.fail("dma-paths: the kernel refused to close its programs");
        }
    }

    /// Read what is left of the closed source.
    /// Resolution and emission run later (after the
    /// attempt channel drains and reconciles), never
    /// here: coverage means a settled attempt stream.
    /// Mirrors the lifetimes close one channel over.
    fn close_dma<C: ClockSource>(&mut self, dma: &mut dyn DmaKernel, clock: &mut C) {
        // Close health grades the persisted coverage: control
        // covers both control writes, drain covers record and
        // counter collection.
        let mut close = DmaCloseHealth::clean();
        close.control_ok = self.dma_close.control_ok;
        let epoch = self.start_ns.max(1);
        let close_ns = clock.now();
        let deadline = sat_add_u64(close_ns, ADMISSION_STOP_NS).0;
        let open_until = sat_add_u64(close_ns, OPEN_CALLS_NS).0;
        // Settle proves the cutoff: ACTIVE at zero means no
        // operation is still outstanding. A deadline break
        // or iteration exhaustion without settle leaves the
        // cutoff unproved, so the drain leg fails.
        let mut drain_settled = false;
        for _ in 0..10000 {
            if clock.now() >= open_until {
                break;
            }
            // Look before waiting: usually nothing runs.
            let counters = dma.counters();
            if counters.ok
                && counters.values.len() == DMA_NATIVE_COUNTERS
                && counters.values[super::dma::DM_CNT_ACTIVE] == 0
            {
                drain_settled = true;
                break;
            }
            if !self.dma_poll(dma, clock, 10).is_empty() {
                break;
            }
        }
        if !drain_settled {
            close.drain_ok = false;
        }
        let disabled = dma.control(&encode_dma_control(
            epoch,
            self.attach_ns,
            self.dma_close_ns,
            false,
            false,
        ));
        if !disabled.ok {
            close.control_ok = false;
        }
        // Quiet is only a bounded observation cut, never closure proof.
        // An empty poll proves the queue drained; the empty
        // queue must pair with zero outstanding operations
        // and submitted records reconciled with the drain.
        let mut queue_drained = false;
        for _ in 0..DRAIN_MAX_POLLS {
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
                    self.fail("dma-paths: a record from the kernel could not be read");
                    break;
                }
            }
        }
        if !queue_drained {
            close.drain_ok = false;
        }
        // The last reading is stored also when it comes after the deadline:
        // the probes are off, and a total is worth more than none. Then, with
        // calls that never ended, or with records that nobody read, the
        // drain is not proved.
        let last = dma.counters();
        let late = clock.now() >= deadline;
        if late {
            self.dma_data.transport_loss = true;
        } else {
            self.dma_data.fold_counters(&last);
        }
        close.drain_ok &= !late
            && last.ok
            && last.values.len() == DMA_NATIVE_COUNTERS
            && last.values[super::dma::DM_CNT_ACTIVE] == 0
            && last.values[super::dma::DM_CNT_EMITTED] == self.dma_data.drained;
        self.dma_counts = last.values;
        close.drain_ok = close.drain_ok && self.dma_close.drain_ok;
        self.dma_close = close;
        self.dma_done = true;
        // A failed close leg degrades uncertainty exactly
        // like transport loss: the window and cutoff are
        // unproved, so loss is unknown on every object.
        if !self.dma_close.ok() {
            self.dma_data.transport_loss = true;
        }
    }

    /// Resolve the retained dma capture against the
    /// settled attempt stream and persist fact lines
    /// plus outer events. Runs after the attempt
    /// channel drains and reconciles (or, on the error
    /// path, with that coverage unproved). Idempotent through `resolve_dma`.
    fn resolve_emit_dma<W: WriterSource>(&mut self, writer: &mut W) {
        self.resolve_dma();
        self.emit_dma_facts(writer);
        self.emit_dma_outer_events(writer);
    }

    /// Resolve the retained dma capture over the
    /// observation window: queue lines plus outer
    /// operations with the tapped attempts joined.
    fn resolve_dma(&mut self) {
        if self.dma_queues_resolved.is_some() {
            return;
        }
        self.dma_data.order_ops();
        let (queues, ops) = self.dma_resolve_inputs();
        self.dma_queues_resolved = Some(resolve_dma_queues(&queues));
        self.dma_ops_resolved = Some(resolve_dma_operations(&ops));
    }

    /// True when the tapped attempt stream settled
    /// over the dma window: the source was selected,
    /// the normal close drained and reconciled the
    /// attempt channel (switched off, no
    /// attempt-arm userspace drop, drain clean with
    /// nothing omitted, end cut present with valid
    /// counters and count identity plus a readable
    /// zero-failure submit count,
    /// final stats stable), no confirm-phase batch
    /// arrived post-cut, and every
    /// channel-pure attempt loss leg reads zero. The
    /// dma window nests inside the attempt
    /// observation span (open past startup, close
    /// after the end, all ops complete at close), so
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
    /// confirm failure also voids the aggregate; rejected
    /// stays unread (shared): only the attempt-arm flag voids.
    fn dma_attempt_stream_settled(&self) -> bool {
        if !self.cfg.has_attempt {
            return false;
        }
        if !self.attempt_close_reconciled {
            return false;
        }
        if !self.attempt_closed {
            return false;
        }
        // The DMA calls of the devices that a filter left out are recorded too.
        if self.attempt_dropped || self.filtered != 0 {
            return false;
        }
        if self.stop_drain_busy {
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
        if !self.stats_drain.ok {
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
        if self.stats_final.malformed != self.stats_start.malformed {
            return false;
        }
        if !self.attempt_known || self.attempt_missed != 0 {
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
        let mut facts: Vec<(crate::model::exposure::ExposureFact, &str)> = Vec::new();
        if let Some(ops) = self.dma_ops_resolved.as_ref() {
            let hooks = ops.operations.iter().map(|operation| operation.hook);
            facts.extend(ops.facts.iter().cloned().zip(hooks));
        }
        if let Some(queues) = self.dma_queues_resolved.as_ref() {
            facts.extend(queues.facts.iter().cloned().map(|fact| (fact, "dma:paths")));
        }
        if facts.is_empty() {
            return;
        }
        facts.sort_by_key(|(fact, _)| fact.observed_end);
        let count = facts.len() as u64;
        let lines = facts
            .iter()
            .map(|(fact, hook)| (fact, fact.observed_end.max(1), *hook));
        let group = self.write_facts(writer, lines, "fentry_fexit");
        if matches!(group, Group::Written) {
            self.stored.dma_facts += count;
        }
        if let Group::Undone(why) = group {
            self.fail_closing(&why);
            self.dma_data.transport_loss = true;
            self.dma_ops_resolved = None;
            self.dma_queues_resolved = None;
            self.dma_emit_failed = true;
        }
    }

    /// Generation for one dma mapping token: the
    /// probe token partitioned above the lifecycle
    /// generation space, so the shared gphys wire-id
    /// space never collides across channels.
    fn dma_generation(token: u64) -> u64 {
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
        let mut operations = ops.operations.iter();
        let group = self.write_group(writer, |c| {
            loop {
                match c.completion_line(operations.next()?) {
                    Ok(None) => {}
                    Ok(Some(line)) => return Some(Ok(line)),
                    Err(why) => return Some(Err(why)),
                }
            }
        });
        if let Group::Undone(why) = &group {
            self.fail_closing(why);
            self.dma_data.transport_loss = true;
            self.dma_emit_failed = true;
        }
        if !matches!(group, Group::Broken) {
            self.dma_ops_resolved = None;
        }
    }

    /// The line of a map or unmap; none for a call that is stored as a fact only.
    fn completion_line(
        &mut self,
        operation: &super::dma_ledger::DmaOperation,
    ) -> Result<Option<GroupLine>, String> {
        let at = self
            .dma_data
            .ops
            .binary_search_by_key(&operation.ordinal, |completion| completion.ordinal)
            .map_err(|_| "a DMA call without its record".to_string())?;
        let completion = self.dma_data.ops[at].clone();
        let event = match operation.kind {
            super::dma_ledger::DM_OP_MAP => {
                let mut ev = Event::default();
                self.fill_source_hook(&mut ev);
                ev.kind = "map_result".to_string();
                ev.source_hook = operation.hook.to_string();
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
                        let generation = Self::dma_generation(token);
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
                            ev.map_result.wire = true;
                            ev.map_result.has_generation = true;
                            ev.map_result.generation = generation;
                        }
                        // Linked success: the pending
                        // path pairs the attempt's op
                        // id with the carried mapping;
                        // no wire fields.
                    }
                } else if operation.attempt.is_none() {
                    // Unlinked failure: never a mapping.
                    ev.map_result.wire = true;
                }
                // Linked failure: the pending failure
                // arm resolves the op with no mapping
                // minted.
                ev
            }
            super::dma_ledger::DM_OP_UNMAP => {
                let mut ev = Event::default();
                self.fill_source_hook(&mut ev);
                ev.kind = "unmap".to_string();
                ev.source_hook = operation.hook.to_string();
                ev.source_backend = "tracing".to_string();
                ev.ts_ns = completion.exit_ns.max(1);
                // Without a token it releases a mapping that no probe saw.
                if let Some(token) = operation.mapping_token {
                    let generation = Self::dma_generation(token);
                    ev.unmap.has_mapping_id = true;
                    ev.unmap.mapping_id = format!("gen-{generation}");
                    ev.unmap.has_generation = true;
                    ev.unmap.generation = generation;
                }
                ev
            }
            // Coherent alloc/free persist as facts only:
            // no lifecycle event kind names them, so no
            // registry path applies.
            _ => return Ok(None),
        };
        let event = (self.registry.normalize(event, "capture"))
            .map_err(|e| format!("a DMA call does not fit the others: {}", e.message))?;
        let text = encode_event_line(&event).map_err(unencoded)?;
        // They mint identities of their own, so the reader's budget counts
        // them like those of the bounce buffer hooks.
        self.stored.dma += 1;
        let kind = if event.kind == "map_result" {
            self.stored.maps += 1;
            "map_result"
        } else {
            self.stored.unmaps += 1;
            "unmap"
        };
        let ts = event.ts_ns;
        Ok(Some(GroupLine { text, kind, ts }))
    }

    /// Read what is waiting, at most `DMA_DRAIN_PER_TICK` records.
    fn dma_poll<C: ClockSource>(
        &mut self,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        wait_ms: i64,
    ) -> String {
        for _ in 0..super::dma::DMA_DRAIN_PER_TICK {
            let polled = dma.poll(wait_ms);
            if !polled.ok || clock.now() == u64::MAX {
                self.dma_data.transport_loss = true;
                return "closed".to_string();
            }
            if polled.data.is_empty() {
                return String::new();
            }
            // What cannot be read or kept is counted there.
            let _ = self.dma_data.consume(&polled.data, self.start_ns.max(1));
        }
        String::new()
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
                ..RunResult::default()
            };
        }
        // The aggregate-budget refusal carries its frozen
        // code; every other startup refusal stays codeless.
        let code = if reason.starts_with(super::budget::AGGREGATE_OVER_BUDGET) {
            super::budget::AGGREGATE_OVER_BUDGET
        } else {
            ""
        };
        RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic: reason,
            code,
            ..RunResult::default()
        }
    }

    fn extra_channels(&self) -> bool {
        self.cfg.has_lifecycle || self.cfg.has_copy || self.cfg.has_dma
    }

    /// The counters and claims of a pair of programs on one function.
    fn check_second<K: KernelSource>(
        kernel: &mut K,
        channel: i64,
        tag: &str,
        [counters, claims]: [&str; 2],
        slots: u32,
    ) -> Result<(), String> {
        for (name, value_size, max_entries) in [(counters, 8, slots), (claims, 16, 4096)] {
            let map = kernel.map_info_at(channel, name);
            if !map.ok {
                return Err(format!("{tag}: map {name}: {}", map.message));
            }
            let got = (map.map_type, map.key_size, map.value_size, map.max_entries);
            if got != (MAP_TYPE_ARRAY, 4, value_size, max_entries) {
                return Err(format!("{tag}: map {name} is not as it was made"));
            }
        }
        Ok(())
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
            return format!("{tag}: map mv_counts: {}", counts.message);
        }
        if counts.map_type != MAP_TYPE_ARRAY
            || counts.key_size != 4
            || counts.value_size != 8
            || counts.max_entries != 6
        {
            return format!("{tag}: map mv_counts is not as it was made");
        }
        let ring = kernel.map_info_at(channel, ring_map);
        if !ring.ok {
            return format!("{tag}: map {ring_map}: {}", ring.message);
        }
        if ring.map_type != MAP_TYPE_RINGBUF {
            return format!("{tag}: map {ring_map} is not as it was made");
        }
        if ring.max_entries != ring_bytes {
            return format!("{tag}: map {ring_map} has another size");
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
            return Err(opened.message);
        }
        let loaded = kernel.load();
        if !loaded.ok {
            return Err(loaded.message);
        }
        self.copy_attribution = kernel.copy_attribution();
        let counts = kernel.map_info("mv_counts");
        if !counts.ok {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_counts: {}",
                counts.message
            ));
        }
        if counts.map_type != MAP_TYPE_ARRAY
            || counts.key_size != 4
            || counts.value_size != 8
            || counts.max_entries != 6
        {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_counts is not as it was made"
            ));
        }
        let ring = kernel.map_info("mv_attempts");
        if !ring.ok {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_attempts: {}",
                ring.message
            ));
        }
        if ring.map_type != MAP_TYPE_RINGBUF {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_attempts is not as it was made"
            ));
        }
        if self.cfg.has_ring_bytes && ring.max_entries != self.cfg.ring_bytes {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_attempts has another size"
            ));
        }
        // The load-time offset table installs between load
        // and attach: the program reads every attempt field
        // through it, so a bad install refuses here, before
        // any firing can misread.
        let offgeom = kernel.map_info("mv_offsets");
        if !offgeom.ok {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_offsets: {}",
                offgeom.message
            ));
        }
        let offsets_len = crate::platform::trace_offsets::MV_OFFSETS_TABLE_LEN as u32;
        if offgeom.map_type != MAP_TYPE_ARRAY
            || offgeom.key_size != 4
            || offgeom.value_size != offsets_len
            || offgeom.max_entries != 1
        {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: map mv_offsets is not as it was made"
            ));
        }
        let bad = validate_table_extents(
            self.cfg.off_loc,
            self.cfg.off_size,
            self.cfg.off_force,
            self.cfg.off_fixed_end,
        );
        if !bad.is_empty() {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: offsets of the trace event: {bad}"
            ));
        }
        let table = encode_offsets_table(
            self.cfg.off_loc,
            self.cfg.off_size,
            self.cfg.off_force,
            self.cfg.off_fixed_end,
        );
        let installed = kernel.install_offsets(&table);
        if !installed.ok {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: offsets of the trace event: {}",
                installed.message
            ));
        }
        if self.cfg.has_lifecycle {
            let lc_maps = self.check_channel_maps(
                kernel,
                1,
                CAP_MAPPING_LIFECYCLE,
                "mv_lifecycle",
                self.cfg.lifecycle_ring_bytes,
            );
            if !lc_maps.is_empty() {
                return Err(lc_maps);
            }
            Self::check_second(
                kernel,
                1,
                CAP_MAPPING_LIFECYCLE,
                ["mv_map_fb", "mv_map_claims"],
                5,
            )?;
        }
        if self.cfg.has_copy {
            let cp_maps = self.check_channel_maps(
                kernel,
                2,
                CAP_COPY_ACTUAL,
                "mv_copies",
                self.cfg.copy_ring_bytes,
            );
            if !cp_maps.is_empty() {
                return Err(cp_maps);
            }
            Self::check_second(kernel, 2, CAP_COPY_ACTUAL, ["mv_copy_fb", "mv_claims"], 4)?;
        }
        if let Some(n) = self.cfg.one_of {
            let set = kernel.keep_one_of(n);
            if !set.ok {
                return Err(format!("--one-of: {}", set.message));
            }
        }
        if !self.stable_pair_at(kernel, clock, 0) {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: the counters change before the start"
            ));
        }
        self.start_vals = self.end_vals.clone();
        self.start_pair_ts = self.end_pair_ts;
        self.has_start_pair = true;
        self.has_end_cut = false;
        if !all_zero(&self.start_vals) {
            return Err(format!(
                "{CAP_ATTEMPT_TRACE}: the counters are not zero at the start"
            ));
        }
        if self.cfg.has_lifecycle {
            if !self.stable_pair_at(kernel, clock, 1) {
                return Err(format!(
                    "{CAP_MAPPING_LIFECYCLE}: the counters change before the start"
                ));
            }
            self.start_vals_lc = self.end_vals_lc.clone();
            self.has_end_cut_lc = false;
            if !all_zero(&self.start_vals_lc) {
                return Err(format!(
                    "{CAP_MAPPING_LIFECYCLE}: the counters are not zero at the start"
                ));
            }
        }
        if self.cfg.has_copy {
            if !self.stable_pair_at(kernel, clock, 2) {
                return Err(format!(
                    "{CAP_COPY_ACTUAL}: the counters change before the start"
                ));
            }
            self.start_vals_cp = self.end_vals_cp.clone();
            self.has_end_cut_cp = false;
            if !all_zero(&self.start_vals_cp) {
                return Err(format!(
                    "{CAP_COPY_ACTUAL}: the counters are not zero at the start"
                ));
            }
        }
        let baseline = kernel.stats();
        if !baseline.ok {
            return Err(baseline.message);
        }
        self.stats_start = baseline;
        if self.extra_channels() {
            let ch0 = kernel.stats_at(0);
            if !ch0.ok {
                return Err(ch0.message);
            }
            self.stats_start_ch0 = ch0;
            if self.cfg.has_lifecycle {
                let blc = kernel.stats_at(1);
                if !blc.ok {
                    return Err(blc.message);
                }
                self.stats_start_lc = blc;
            }
            if self.cfg.has_copy {
                let bcp = kernel.stats_at(2);
                if !bcp.ok {
                    return Err(bcp.message);
                }
                self.stats_start_cp = bcp;
            }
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
        self.dma_data = DmaCapture::default();
        let epoch = self.start_ns.max(1);
        let prepared = dma.prepare(&encode_dma_control(epoch, 0, 0, false, false));
        if !prepared.ok {
            return Err(prepared.message);
        }
        Ok(())
    }

    /// Transactional start with explicit lifetimes and DMA sources.
    pub fn startup_with<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        lifetimes: &mut dyn LifetimesKernel,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let sig_ready = signal.setup();
        if !sig_ready.ok {
            return format!("signal setup: {}", sig_ready.message);
        }
        self.start_ns = clock.now();
        self.recorded_at = utc_text(clock.utc_seconds());
        self.stored.last_ts = self.start_ns;
        self.session_id = format!("cap-{}-{}", format_u64(self.start_ns), self.cfg.pid);
        // One startup path: the aggregate-budget guard
        // decides first, then every loader entry dispatches
        // in order; over budget refuses with zero entries.
        // The config clone frees the bodies to borrow the
        // collector mutably through dispatch. Exposure-only
        // runs dispatch nothing: no hooks were requested, so
        // nothing opens, loads, or attaches.
        let gate_cfg = self.cfg.clone();
        let started =
            startup_guarded(
                &gate_cfg,
                &[],
                &startup_loaders(&gate_cfg),
                |loader| match loader {
                    BudgetLoader::Ordinary => self.startup_ordinary_phase(kernel, clock),
                    BudgetLoader::Callers => self.startup_callers(),
                    BudgetLoader::Lifetimes => self.startup_lifetimes_prepare(lifetimes),
                    BudgetLoader::Dma => self.startup_dma_prepare(dma),
                    BudgetLoader::Writeback => self.writeback.start(self.cfg.writeback_offsets),
                    // Never dispatched: the lazy DirectMap entry
                    // runs at the first sweep, not at startup.
                    BudgetLoader::DirectMap => Ok(()),
                },
            );
        if let Err(reason) = started {
            return reason;
        }
        // Loader entries dispatched up front through the
        // shared startup path, ordinary first, then
        // lifetimes.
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
                return attached.message;
            }
        }
        if self.writeback.runs() {
            let disks = self.disks_now();
            self.writeback.set_disks(disks);
        }
        // The window floor: every link exists, and no probe
        // records before the gate opens below, so no event is
        // older than the floor (the reader would refuse it) and
        // all channels cover the window from its start.
        self.attach_ns = clock.now();
        // First, so that it counts every attempt that the other program records.
        self.callers.set_gate(true);
        if let Err(why) = self.callers_or_refuse() {
            return why;
        }
        if let Some(no) = self.callers.refused() {
            let left = super::judge::left_out_item(CAP_BOUNCE_CALLERS, &no.message);
            writer.gaps(&[left]);
        }
        if let Err(why) = self.writeback.set_gate(true) {
            return why;
        }
        if self.cfg.has_attempt {
            let opened = kernel.set_gate(true);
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
        if self.cfg.has_copy || self.cfg.has_lifecycle {
            // Arm only after the gate: a call missed before it must not count as recovered.
            let armed = kernel.arm_second(true);
            if !armed.ok {
                return format!("arm the second programs: {}", armed.message);
            }
        }
        if self.cfg.has_lifetimes && !self.cfg.lifetimes_cell.is_empty() {
            self.name_direct_map(lifetimes);
            let told = lifetimes.missing().len();
            let attached = lifetimes.attach();
            if !attached.ok {
                return attached.message;
            }
            self.lifetimes_missing = lifetimes.missing();
            write_refused(
                writer,
                CAP_OBJECT_LIFETIMES,
                &self.lifetimes_missing[told..],
            );
        }
        let told = dma.missing().len();
        if self.cfg.has_dma && !self.cfg.dma_cell.is_empty() {
            let attached = dma.attach();
            if !attached.ok {
                return attached.message;
            }
        }
        self.dma_data.unrecorded = dma.unrecorded();
        self.dma_data.missing = dma.missing();
        write_refused(
            writer,
            super::dma::DMA_CAPABILITY,
            &self.dma_data.missing[told..],
        );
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
                    self.stored.next_seq -= 1;
                    return "output pool baseline unencodable".to_string();
                }
            };
            let mut wrote = writer.append(&line);
            if wrote.ok {
                wrote = writer.flush();
            }
            if !wrote.ok {
                self.stored.next_seq -= 1;
                return format!("output pool baseline {}: {}", wrote.kind, wrote.message);
            }
            self.account_line(&line, "pool_sample");
            if base.0.has_used_bytes || base.0.has_capacity_bytes {
                self.stored.pool_ok = true;
            }
            if base.1 > self.stored.last_ts {
                self.stored.last_ts = base.1;
            }
            self.note_pool_reason(&base.0);
            self.written = self.stored.clone();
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
    /// Say in a checkpoint what only the end of a recording writes.
    fn name_unsaved(&self, snapshot: &mut Session) {
        let at_end = [
            (&self.cfg.dma_cell, super::dma::DMA_CAPABILITY),
            (&self.cfg.mapping_cell, CAP_MAPPING_INVENTORY),
            (&self.cfg.context_cell, CAP_EXPOSURE_CONTEXT),
        ];
        for (cell, name) in at_end {
            if !cell.is_empty() {
                Self::provenance(snapshot, SAVED_AT_END, name);
            }
        }
        if !self.cfg.lifetimes_cell.is_empty() {
            Self::provenance(snapshot, OBJECTS_LEFT_OUT, "written at the end");
            let seen = &self.lifetimes_data.observations;
            let stored = seen.partition_point(|obs| obs.ordinal < self.lifetimes_stored);
            if stored < seen.len() {
                let left = (seen.len() - stored).to_string();
                Self::provenance(snapshot, CALLS_LEFT_OUT, &left);
            }
        }
    }

    /// Snapshot committed metadata without claiming terminal settlement.
    fn checkpoint<W: WriterSource>(&mut self, writer: &mut W, now: u64) -> String {
        // Each time after twice as long, from 0.2 to 10 s: a short recording
        // that is killed has something to recover too.
        let age = now.saturating_sub(self.ready_ns);
        self.checkpoint_next_ns = now.saturating_add(age.clamp(200_000_000, 10_000_000_000));
        if self.checkpoint_generation == u64::MAX {
            self.checkpoint_failures = sat_add_u64(self.checkpoint_failures, 1).0;
            return "checkpoint generation exhausted".to_string();
        }
        self.checkpoint_generation += 1;
        self.save_lifetimes(writer, now);
        let mut note = String::new();
        let snap: Result<Session, EncodeError> = (|| {
            let horizon = now.max(self.stored.last_ts);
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
            snapshot.end_reason = END_IN_PROGRESS.to_string();
            snapshot.has_checkpoint_generation = true;
            snapshot.checkpoint_generation = self.checkpoint_generation;
            snapshot.window_end_ns = horizon + 1;
            snapshot.integrity = self.stored.stream.snapshot();
            if snapshot.integrity.events_bytes != writer.committed_len()
                || snapshot.integrity.line_count != self.stored.next_seq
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
            self.name_unsaved(&mut snapshot);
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
            let canonical = match canonical_commitment(&snapshot) {
                Ok(canonical) => canonical,
                Err(_) => {
                    return Err(EncodeError::new("checkpoint", "commitment unencodable"));
                }
            };
            snapshot.commitment = sha256_hex(canonical.as_bytes());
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

    /// Collect with explicit lifetimes and DMA sources.
    pub fn poll_loop_with<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        lifetimes: &mut dyn LifetimesKernel,
        dma: &mut dyn DmaKernel,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut first_ns = None;
        // After a stop, when the workload was still running.
        let mut stop_by = None;
        // When the counters of what was shared are read next.
        let mut back_next_ns = 0;
        // After an admitted frame.
        let mut gated = false;
        loop {
            // In a flood signals are looked at once a block.
            if !gated || self.block_since.is_none() {
                let sig = self.early_stop.take().unwrap_or_else(|| signal.check());
                if sig.state == "pending" {
                    let waits = self.workload.as_ref().is_some_and(|own| own.waits());
                    if !waits || stop_by.is_some() {
                        self.latch("signal".to_string());
                        return "closed".to_string();
                    }
                    stop_by = Some(clock.now().saturating_add(super::workload::STOPPED_WAIT_NS));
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
                if let Some(by) = stop_by {
                    deadline = deadline.min(by);
                    if now >= deadline || !workload.waits() {
                        self.latch("signal".to_string());
                        return "closed".to_string();
                    }
                }
            }
            let early = self.workload.as_ref().is_some_and(|own| own.may_end(now));
            if early && now >= back_next_ns && self.cfg.has_lifetimes {
                back_next_ns = now.saturating_add(BACK_LOOK_NS);
                match lifetimes.counters().new_memory() {
                    NewMemory::Back => deadline = now,
                    NewMemory::Open => {}
                    NewMemory::Unknown => back_next_ns = u64::MAX,
                }
            }
            if now >= deadline {
                self.latch("duration".to_string());
                return "closed".to_string();
            }
            let checkpoint_due = now >= self.checkpoint_next_ns;
            let mut block_left = BLOCK_NS;
            if writer.unwritten() > 0 {
                let since = *self.block_since.get_or_insert(now);
                block_left = BLOCK_NS.saturating_sub(now.saturating_sub(since));
            }
            if checkpoint_due || block_left == 0 || writer.unwritten() >= BLOCK_BYTES {
                let wrote = self.write_block(writer);
                if !wrote.is_empty() {
                    return wrote;
                }
            }
            if checkpoint_due {
                let missed = self.checkpoint(writer, now);
                self.checkpoints_missed = match missed.as_str() {
                    "" => 0,
                    _ => self.checkpoints_missed + 1,
                };
                if self.checkpoints_missed == 2 {
                    self.fail(&format!("two checkpoints in a row failed: {missed}"));
                    return "error-path".to_string();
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
            if writer.unwritten() > 0 {
                wait = wait.min(block_left.div_ceil(1_000_000) as i64);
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
                self.fail(&format!(
                    "a buffer of the kernel could not be read: {}",
                    out.message
                ));
                return "error-path".to_string();
            }
            let verdict = self.admit(&out.frame, writer);
            if !verdict.is_empty() {
                return verdict;
            }
            gated = true;
        }
    }

    /// Dispose one delivered batch; "" continues the loop.
    fn admit<W: WriterSource>(&mut self, payload: &[u8], writer: &mut W) -> String {
        if payload.len() == PAYLOAD_LEN {
            return self.admit_attempt(payload, writer);
        }
        if payload.len() == LC_LEN {
            return self.admit_lifecycle(payload, writer);
        }
        if payload.len() == CP_LEN {
            return self.admit_copy(payload, writer);
        }
        self.rejected += 1;
        self.fail("a record of an unknown kind came from the kernel");
        "error-path".to_string()
    }

    /// Write the collected lines; "" goes on, else how the recording ends.
    fn write_block<W: WriterSource>(&mut self, writer: &mut W) -> String {
        let wrote = writer.flush();
        self.block_since = None;
        if wrote.ok {
            self.written = self.stored.clone();
            return String::new();
        }
        self.write_failed += self.stored.records - self.written.records;
        self.stored = self.written.clone();
        self.dma_data.keep_attempts(self.stored.tapped);
        self.block_lost = true;
        self.lost_write(&wrote)
    }

    /// How the recording ends after a failed write.
    fn lost_write(&mut self, wrote: &super::live::AppendOut) -> String {
        if wrote.kind == "fatal" || wrote.kind == "misuse" {
            return self.broken(&wrote.message);
        }
        self.fail(&wrote.message);
        "error-path".to_string()
    }

    /// Whether the costliest next record (a map plus its mapping) still fits
    /// what the reader tracks, so that it takes the recording. Counter events
    /// add no ids.
    fn has_room(&self) -> bool {
        let room = identity_estimate(
            self.stored.attempts,
            self.stored.maps,
            self.stored.maps_ok,
            self.stored.unmaps,
            self.stored.copies,
            self.stored.syncs,
        );
        !op_limited(room + 2)
    }

    /// The record at hand no longer fits: it is lost, and the recording ends.
    fn size_limit(&mut self) -> String {
        self.latch("size_limit".to_string());
        self.size_omitted += 1;
        "closed".to_string()
    }

    fn account_line(&mut self, line: &[u8], kind: &str) {
        if self.stored.stream.commit(line, kind).is_err() {
            // Internal accounting failure cannot authorize a final session.
            self.broken("the counts of the written lines do not fit");
        }
    }

    /// Map and unmap lines of the bounce buffer hooks, without those of DMA calls.
    fn persisted_bounce_maps(&self) -> u64 {
        (self.stored.maps + self.stored.unmaps).saturating_sub(self.stored.dma)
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
            self.stored.records += 1;
            self.stored.bytes += byte_count;
            if ts_ns > self.stored.last_ts {
                self.stored.last_ts = ts_ns;
            }
            if kind == "bounce_attempt" {
                self.stored.attempts += 1;
            } else if kind == "map_result" {
                self.stored.maps += 1;
            } else if kind == "unmap" {
                self.stored.unmaps += 1;
            } else if kind == "copy" {
                self.stored.copies += 1;
            } else if kind == "sync_request" {
                self.stored.syncs += 1;
            }
            return String::new();
        }
        if wrote.kind == "refused" {
            self.stored.next_seq -= 1;
            return self.size_limit();
        }
        self.stored.next_seq -= 1;
        self.write_failed += 1;
        self.lost_write(&wrote)
    }

    fn admit_attempt<W: WriterSource>(&mut self, payload: &[u8], writer: &mut W) -> String {
        let attempt: DecodedAttempt = match decode_payload(payload) {
            Ok(a) => a,
            Err(_) => {
                self.rejected += 1;
                self.fail("a record from the kernel could not be read");
                return "error-path".to_string();
            }
        };
        if !self.has_room() {
            return self.size_limit();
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
            self.others
                .insert(String::from_utf8_lossy(&attempt.name).into_owned());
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
                    return self.broken("a record has numbers that cannot be");
                }
                self.fail(&format!(
                    "a record from the kernel could not be read: {}",
                    e.reason
                ));
                return "error-path".to_string();
            }
        };
        self.live.note_attempt(attempt.ktime);
        if normalized.requested_bytes > u64::MAX - self.stored.bytes {
            return self.size_limit();
        }
        let line = match self.encode_attempt(&normalized) {
            Ok(line) => line,
            Err(_) => {
                self.stored.next_seq -= 1;
                return self.broken("a record could not be written as JSON");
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
    /// reconstructing them after copy processing.
    /// Registry-only: the persisted
    /// attempt line already went out, so nothing here
    /// double-persists. The hook mirrors the pin shape
    /// (any admitted dma hook opens; the attempt arm
    /// ignores namespace).
    fn tap_dma_attempt(&mut self, normalized: &NormalizedAttempt) {
        if !self.cfg.has_dma || self.cfg.dma_cell.is_empty() {
            return;
        }
        self.stored.tapped += 1;
        self.dma_data.push_attempt(
            DmaBounceAttempt {
                operation_id: normalized.operation_id.clone(),
                requested_bytes: normalized.requested_bytes,
                at_ns: normalized.ts_ns,
                thread: normalized.thread,
            },
            &normalized.device_id,
        );
        let ev = Event {
            session_id: self.session_id.clone(),
            seq: self.stored.next_seq,
            ts_ns: normalized.ts_ns.max(1),
            kind: "bounce_attempt".to_string(),
            source_hook: "fentry:dma_map_page_attrs".to_string(),
            source_backend: "tracepoint".to_string(),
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

    fn admit_lifecycle<W: WriterSource>(&mut self, payload: &[u8], writer: &mut W) -> String {
        let decoded: DecodedLifecycle = match decode_lifecycle(payload) {
            Ok(d) => d,
            Err(_) => {
                self.rejected += 1;
                self.fail("a record from the kernel could not be read");
                return "error-path".to_string();
            }
        };
        if !self.has_room() {
            return self.size_limit();
        }
        let mut ev = normalize_lifecycle_event(&decoded);
        if ev.kind == "map_result" {
            self.live.note_map(decoded.ktime, decoded.ok);
        } else if ev.kind == "unmap" {
            self.live
                .note_unmap(decoded.ktime, decoded.dir, decoded.skip_sync);
        }
        if decoded.size > u64::MAX - self.stored.bytes {
            return self.size_limit();
        }
        self.fill_source_hook(&mut ev);
        ev = match self.registry.normalize(ev, "capture") {
            Ok(ev) => ev,
            Err(_) => {
                self.stored.next_seq -= 1;
                self.rejected += 1;
                self.fail("a record could not be joined to its mapping");
                return "error-path".to_string();
            }
        };
        let line = match encode_event_line(&ev) {
            Ok(line) => line,
            Err(_) => {
                self.stored.next_seq -= 1;
                return self.broken("a record could not be written as JSON");
            }
        };
        let ok_map = ev.kind == "map_result" && ev.map_result.success;
        let kind = ev.kind.clone();
        let born =
            (ok_map && ev.map_result.has_mapping_id).then(|| ev.map_result.mapping_id.clone());
        let res = self.persist_line(writer, line, decoded.size, decoded.ktime, &kind);
        if res.is_empty() && ok_map {
            self.stored.maps_ok += 1;
            // Successful slot allocations are bounced bytes;
            // the sum latches on overflow so the sweep
            // quarantines instead of wrapping.
            if !self.stored.bounced_overflowed {
                match self.stored.bounced_bytes.checked_add(decoded.size) {
                    Some(total) => self.stored.bounced_bytes = total,
                    None => self.stored.bounced_overflowed = true,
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

    fn admit_copy<W: WriterSource>(&mut self, payload: &[u8], writer: &mut W) -> String {
        let decoded: DecodedCopy = match decode_copy(payload) {
            Ok(d) => d,
            Err(_) => {
                self.rejected += 1;
                self.fail("a record from the kernel could not be read");
                return "error-path".to_string();
            }
        };
        if !self.has_room() {
            return self.size_limit();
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
                self.fail(&format!(
                    "a record from the kernel could not be read: {}",
                    e.reason
                ));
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
            && let Some(oldest) = self.held.pop_oldest()
        {
            let res = self.persist_copy(writer, oldest);
            if !res.is_empty() {
                return res;
            }
        }
        self.held.push(held);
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
        if byte_count > u64::MAX - self.stored.bytes {
            return self.size_limit();
        }
        ev.seq = self.stored.next_seq;
        self.stored.next_seq += 1;
        ev = match self.registry.normalize(ev, "capture") {
            Ok(ev) => ev,
            Err(_) => {
                self.stored.next_seq -= 1;
                self.rejected += 1;
                self.fail("a record could not be joined to its mapping");
                return "error-path".to_string();
            }
        };
        let line = match encode_event_line(&ev) {
            Ok(line) => line,
            Err(_) => {
                self.stored.next_seq -= 1;
                return self.broken("a record could not be written as JSON");
            }
        };
        let kind = ev.kind.clone();
        self.persist_line(writer, line, byte_count, ktime, &kind)
    }

    /// Persist the held records naming `mapping`, in arrival order.
    fn release_held<W: WriterSource>(&mut self, writer: &mut W, mapping: &str) -> String {
        let mut ready = self.held.take(mapping).into_iter();
        while let Some(h) = ready.next() {
            let res = self.persist_copy(writer, h);
            if !res.is_empty() {
                // Keep the rest for the final flush, which counts them.
                ready.for_each(|h| self.held.push(h));
                return res;
            }
        }
        String::new()
    }

    /// Persist every held record: their mappings never arrived, so each
    /// lands unpaired with its class cause.
    fn flush_held<W: WriterSource>(&mut self, writer: &mut W) {
        while let Some(h) = self.held.pop_oldest() {
            let res = self.persist_copy(writer, h);
            if res == "unfinalizable" || res == "error-path" {
                // Records still held are lost: count them as rejected.
                self.rejected += self.held.len() as u64;
                self.held = HeldCopies::default();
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

impl HeldCopy {
    fn mapping(&self) -> &str {
        match self.ev.kind.as_str() {
            "copy" => &self.ev.copy.mapping_id,
            _ => &self.ev.sync.mapping_id,
        }
    }
}

/// Held copy-ring records at most: past it the oldest lands unpaired.
const HELD_MAX: usize = 4096;

/// The held records. A map record finds its own without a look at the others:
/// in a flood there are thousands of them, and as many map records.
#[derive(Default)]
struct HeldCopies {
    /// By arrival.
    records: BTreeMap<u64, HeldCopy>,
    /// The arrivals of each mapping, oldest first.
    arrivals: HashMap<String, VecDeque<u64>>,
    next: u64,
}

impl HeldCopies {
    fn len(&self) -> usize {
        self.records.len()
    }

    fn push(&mut self, held: HeldCopy) {
        let arrivals = self.arrivals.entry(held.mapping().to_string());
        arrivals.or_default().push_back(self.next);
        self.records.insert(self.next, held);
        self.next += 1;
    }

    fn pop_oldest(&mut self) -> Option<HeldCopy> {
        let (_, held) = self.records.pop_first()?;
        if let Some(arrivals) = self.arrivals.get_mut(held.mapping()) {
            arrivals.pop_front();
            if arrivals.is_empty() {
                self.arrivals.remove(held.mapping());
            }
        }
        Some(held)
    }

    /// The records of one mapping in the order in which they came.
    fn take(&mut self, mapping: &str) -> Vec<HeldCopy> {
        let arrivals = self.arrivals.remove(mapping).unwrap_or_default();
        let held = arrivals.iter().filter_map(|at| self.records.remove(at));
        held.collect()
    }
}

impl Collector {
    /// The one end of the recording. From here on no program records or counts;
    /// the hooks stay until the recording is written, for the kernel can need
    /// a minute to remove them.
    fn end_window<K: KernelSource, C: ClockSource>(&mut self, kernel: &mut K, clock: &mut C) {
        let mut closed = true;
        if self.cfg.has_attempt {
            if self.cfg.has_copy || self.cfg.has_lifecycle {
                // First, so no late exit makes up for a missed entry.
                let disarmed = kernel.arm_second(false);
                if !disarmed.ok {
                    self.note_unknown(format!("disarm failed: {}", disarmed.message));
                }
            }
            if !kernel.set_gate(false).ok {
                closed = kernel.detach().ok;
                if !closed {
                    self.note_unknown("the kernel refused to end the recording".to_string());
                }
            }
        }
        self.close_ns = clock.now();
        self.callers.set_gate(false);
        // The recording names what went wrong, and has all the rest.
        let _ = self.writeback.set_gate(false);
        self.stop_close(closed);
        self.attempt_closed = self.cfg.has_attempt && closed;
        if self.cfg.has_attempt {
            // The kernel counts skipped runs behind a closed gate too.
            kernel.note_misses();
        }
    }

    /// Let the programs end that ran at the end of the recording, and take the
    /// last pool sample.
    fn settle<K: KernelSource, C: ClockSource>(&mut self, kernel: &mut K, clock: &mut C) {
        self.programs_ended = kernel.wait_programs();
        if !self.programs_ended && self.cfg.has_attempt {
            clock.sleep_ms(SETTLE_MS);
        }
        if self.cfg.has_attempt {
            // What the second programs count changes until all have ended.
            self.read_misses(kernel);
            if self.cfg.one_of.is_some() {
                self.left_out = kernel.left_out();
            }
        }
        if self.cfg.has_pool_sample {
            let (sample, _) = self.sample_pool_now(clock);
            self.pool_final = sample;
            self.pool_final_ts = self.close_ns;
            self.pool_has_final = true;
        }
    }

    /// The last moment of the recording. A program that ran at the end can
    /// have stamped its record a little later.
    fn last_moment(&self) -> u64 {
        self.close_ns.max(self.stored.last_ts)
    }

    /// STATS -> CONFIRM, then the closing readings.
    pub fn normal_close<K: KernelSource, C: ClockSource, G: SignalSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
    ) {
        let mut at_end = EndClock {
            end: self.closing_time(),
            clock,
        };
        // A recording without hooks has no buffers and no counters to read.
        let mut drain_busy = false;
        if self.cfg.has_attempt {
            self.read_end_counters(kernel, &mut at_end);
            let drain_stats = kernel.stats();
            if drain_stats.ok {
                self.stats_drain = drain_stats;
            } else {
                self.note_unknown("error shutdown".to_string());
            }
            self.confirm(kernel);
            self.attempt_close_reconciled = true;
            drain_busy = self.stop_drain_busy || !self.stats_drain.ok;
        }
        self.stop_record_drain(self.stop_drained, drain_busy);
        if self.quiescence_equivalent(kernel, drain_busy)
            && self.stop_ctl.observe_quiescence().is_err()
        {
            self.misused_stop();
        }
        // The sample must follow the last drain: a new
        // boundary claim invalidates any earlier sample.
        let valid = self.stop_counters_valid();
        self.stop_ctl.sample_counters(valid);
        let t1 = at_end.clock.now();
        self.stop_finalize(t1);
        self.closing_scans(&mut at_end, signal);
    }

    /// The end counters of every channel; without the first, none.
    fn read_end_counters<K: KernelSource, C: ClockSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
    ) {
        if !self.stable_pair_at(kernel, clock, 0) {
            self.note_unknown("snapshot unresolved".to_string());
            self.has_end_cut = false;
            return;
        }
        if self.cfg.has_lifecycle && !self.stable_pair_at(kernel, clock, 1) {
            self.note_unknown("lc snapshot unresolved".to_string());
            self.has_end_cut_lc = false;
        }
        if self.cfg.has_copy && !self.stable_pair_at(kernel, clock, 2) {
            self.note_unknown("cp snapshot unresolved".to_string());
            self.has_end_cut_cp = false;
        }
    }

    /// The scans of the state at the end, held for the closing records.
    fn closing_scans<C: ClockSource, G: SignalSource>(&mut self, clock: &mut C, signal: &mut G) {
        self.run_mapping_scan(clock);
        self.run_context_close(clock);
        self.run_direct_map_close(clock, signal);
    }

    /// Closing readings tell the state at the end, a little later. A closing
    /// sweep of the direct map takes long and is a part of the recording.
    fn closing_time(&self) -> u64 {
        if self.sweeps_direct_map() || self.close_ns == 0 {
            return u64::MAX;
        }
        self.last_moment()
    }

    /// Store what the buffers hold: it is from before the end. What is not
    /// read [`REST_NS`] after that is counted as lost.
    fn store_rest<K: KernelSource, C: ClockSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        writer: &mut W,
    ) -> String {
        if !self.cfg.has_attempt {
            return String::new();
        }
        let start = clock.now();
        let store_until = checked_add(start, REST_NS);
        let give_up = checked_add(start, DRAIN_MAX_S as u64 * 1000000000);
        let mut full = self.stop_reason == "size_limit";
        let mut before = None;
        for _ in 0..DRAIN_MAX_POLLS {
            let now = clock.now();
            if now >= give_up {
                break;
            }
            let out = self.poll_one(kernel, 0);
            if out.kind == "batch" {
                self.stop_drained += 1;
                if full {
                    self.size_omitted += 1;
                    continue;
                }
                if now >= store_until {
                    self.omit_for_latch();
                    self.too_late += 1;
                    continue;
                }
                let mut verdict = self.admit(&out.frame, writer);
                if verdict.is_empty() && writer.unwritten() >= BLOCK_BYTES {
                    verdict = self.write_block(writer);
                }
                match verdict.as_str() {
                    "" => {}
                    "closed" => full = true,
                    _ => return verdict,
                }
                continue;
            }
            let stats = kernel.stats();
            if out.kind != "timeout" || !stats.ok {
                self.note_unknown("error shutdown".to_string());
                if out.kind != "timeout" {
                    self.result_state = "error".to_string();
                }
                self.stop_drain_busy = true;
                return String::new();
            }
            let counted = Some((stats.received, stats.malformed));
            if before == counted {
                return String::new();
            }
            before = counted;
        }
        self.note_unknown("drain budget exhausted".to_string());
        self.stop_drain_busy = true;
        String::new()
    }

    /// Read skipped program runs once the gates are closed.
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
        // Mappings that neither program recorded; the kernel side checked it.
        let maps = m.lc.map_lost().unwrap_or(u64::MAX);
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
                m.count.saturating_sub(m.lc.unmap_misses)
            } else {
                m.count
            };
            self.has_recursion = true;
            self.rec_deferred = m.deferred;
            self.rec_recovered = m.recovered;
            if m.has_lc_detail {
                self.rec_has_lc_detail = true;
                self.rec_lc = m.lc.clone();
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
            self.rec_lc = m.lc.clone();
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
        // (mapping-lifecycle.mv_map_enter_misses,
        // mapping-lifecycle.mv_map_outer_misses) and bound it. A missed
        // inner is charged once for its map and can hide one
        // further synth. Unlike the bounce_exit exclusion
        // (exit-only misses cannot hide a copy), this residual
        // is real, so a loss above zero, or a probe that raised
        // its flag for such a call, ships the lower-bound label;
        // the counted total stays exact for the unconditional
        // emitters. The hooked unmap joins the excluded set:
        // its misses are unconditionally emitted records, but
        // a later assigned outer synth can repair the same
        // logical cleanup while arriving wire-identical to a
        // hooked record, so no delivered shape can credit the
        // repair and any netting overstates the bound. The raw
        // counter stays in provenance and liveness.
        let mut others = m.attempt;
        let parts = [maps, m.sync_device, m.sync_cpu];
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
                return;
            }
        }
        let final_stats = kernel.stats();
        if !final_stats.ok {
            self.note_unknown("error shutdown".to_string());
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

    /// ERROR_STATS -> FINALIZING; no drain.
    pub fn error_close<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> RunResult {
        let mut at_end = EndClock {
            end: self.closing_time(),
            clock,
        };
        // Exposure-only runs attached nothing: stats and
        // snapshots are skipped.
        if self.cfg.has_attempt {
            let final_stats = kernel.stats();
            if final_stats.ok {
                self.stats_final = final_stats;
                self.has_final_stats = true;
            }
            if self.extra_channels() {
                self.read_channel_finals(kernel);
            }
            self.read_end_counters(kernel, &mut at_end);
        }
        // Same closing scans as the success path: facts and
        // coverage describe the closing span even when the
        // session outcome is already erroring.
        self.closing_scans(&mut at_end, signal);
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
    /// Stamp the explicit source block on one event.
    fn fill_source(&mut self, ev: &mut Event) {
        ev.session_id = self.session_id.clone();
        ev.seq = self.stored.next_seq;
        self.stored.next_seq += 1;
        ev.source_hook = "swiotlb:swiotlb_bounced".to_string();
        ev.source_backend = "tracepoint".to_string();
        ev.source_correlation = "direct".to_string();
    }

    /// Stamp capture fields; keep probe hook/backend/correlation.
    ///
    /// Lifecycle/copy normalizers set the per-probe hook
    /// and backend; the registry sets correlation after
    /// this stamp, so evidence refs carry real seqs.
    fn fill_source_hook(&mut self, ev: &mut Event) {
        self.fill_source_hook_static(ev);
        ev.seq = self.stored.next_seq;
        self.stored.next_seq += 1;
    }

    /// Everything but the seq, which a held record takes when persisted.
    fn fill_source_hook_static(&self, ev: &mut Event) {
        ev.session_id = self.session_id.clone();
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
            Ok(reader) => sample_default_pool(
                &reader,
                POOL_SWIOTLB_POOL_ID,
                POOL_SWIOTLB_UNIT,
                !self.pool_peak_refused,
            ),
            Err(_) => NormalizedPoolSample {
                pool_id: POOL_SWIOTLB_POOL_ID.to_string(),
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
        let seq = self.stored.next_seq;
        self.stored.next_seq += 1;
        let mut ev = self.fact_envelope(hook, backend);
        ev.seq = seq;
        ev.ts_ns = ts_ns;
        ev.fact = fact.clone();
        encode_event_line(&ev)
    }

    fn fact_envelope(&self, hook: &str, backend: &str) -> Event {
        Event {
            session_id: self.session_id.clone(),
            source_hook: hook.to_string(),
            source_backend: backend.to_string(),
            source_correlation: "direct".to_string(),
            kind: "exposure_fact".to_string(),
            has_fact: true,
            ..Default::default()
        }
    }

    fn pool_sample_event(
        &mut self,
        sample: &NormalizedPoolSample,
        ts_ns: u64,
    ) -> Result<Vec<u8>, EncodeError> {
        let seq = self.stored.next_seq;
        self.stored.next_seq += 1;
        let mut ev = Event {
            session_id: self.session_id.clone(),
            seq,
            source_hook: "swiotlb:debugfs".to_string(),
            source_backend: "debugfs".to_string(),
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
            has_unit_bytes: sample.has_unit_bytes,
            unit_bytes: sample.unit_bytes,
            has_hiwater: sample.has_hiwater_bytes,
            hiwater_bytes: sample.hiwater_bytes,
            refused_requests: sample.refused_requests,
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
                ("map", self.stored.maps > 0),
                ("unmap", self.stored.unmaps > 0),
            ];
            empty_relation_under_loss(&mut health.mapping_release, &kinds, detail);
        }
        if self.cfg.has_copy {
            let kinds = [("copy", self.stored.copies > 0)];
            empty_relation_under_loss(&mut health.copy_attribution, &kinds, detail);
            let kinds = [("sync", self.stored.syncs > 0)];
            empty_relation_under_loss(&mut health.sync_attribution, &kinds, detail);
        }
        if self.block_lost || self.dma_emit_failed {
            // The registry still counts the lines that were lost.
            for class in [
                &mut health.mapping_release,
                &mut health.copy_attribution,
                &mut health.sync_attribution,
            ] {
                class.status = "partial".to_string();
                class.has_loss_count = false;
                class.loss_count = 0;
                class.reason = "collected records could not be written".to_string();
                class.evidence_refs.clear();
            }
        }
        out.q_correlation = self.registry.aggregate_of(&health);
        out.q_corr_mapping = health.mapping_release;
        out.q_corr_copy = health.copy_attribution;
        out.q_corr_sync = health.sync_attribution;
    }

    /// True unless the probes saw the release of every failed mapping.
    fn release_unseen(&self) -> bool {
        self.rec_lc.release_unseen
            || self.rec_lc.unmap_misses != 0
            || self.rec_lc.release_misses != 0
            || self.rec_lc.outer_enter_misses != 0
            || self.rec_lc.outer_misses != 0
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
        if self.close_ns == 0 {
            return false;
        }
        self.attempt_attach_done_ns < self.close_ns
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
            format_u64(self.close_ns),
        )
    }

    /// A long recording gets samples to its end, and only a few more of them.
    fn pool_interval_ns(&self) -> u64 {
        let doubled = self.stored.pool_periodic / POOL_SAMPLES_PER_INTERVAL;
        POOL_SAMPLE_INTERVAL_NS << doubled.clamp(0, 16)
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
        self.pool_next_ts = checked_add(now, self.pool_interval_ns());
        let fired = self.sample_pool_now(clock);
        let line = match self.pool_sample_event(&fired.0, fired.1) {
            Ok(line) => line,
            Err(_) => {
                self.stored.next_seq -= 1;
                self.fail("a sample of the bounce pool could not be written as JSON");
                return "error-path".to_string();
            }
        };
        let verdict = self.persist_pool_mid(writer, line, fired.1);
        if !verdict.is_empty() {
            return verdict;
        }
        if fired.0.has_used_bytes || fired.0.has_capacity_bytes {
            self.stored.pool_ok = true;
        }
        self.note_pool_reason(&fired.0);
        self.stored.pool_periodic += 1;
        String::new()
    }

    /// Keep the first read failure. A peak without use is none, and is over
    /// once a sample has a good one.
    fn note_pool_reason(&mut self, sample: &NormalizedPoolSample) {
        self.pool_untracked = sample.reason == POOL_UNTRACKED;
        let read = sample.has_used_bytes && sample.has_capacity_bytes;
        if read && sample.reason == "denied" {
            self.pool_peak_refused = true;
        } else if self.pool_reason.is_empty() && !self.pool_untracked {
            self.pool_reason.clone_from(&sample.reason);
        }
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
            if ts_ns > self.stored.last_ts {
                self.stored.last_ts = ts_ns;
            }
            return String::new();
        }
        if wrote.kind == "refused" {
            self.stored.next_seq -= 1;
            self.latch("size_limit".to_string());
            return "closed".to_string();
        }
        self.stored.next_seq -= 1;
        self.lost_write(&wrote)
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
            Err(e) => {
                self.stored.next_seq -= 1;
                self.fail_closing(&unencoded(e));
                return;
            }
        };
        let wrote = writer.append_closing(&line);
        if wrote.ok {
            self.account_line(&line, "pool_sample");
            if sample.has_used_bytes || sample.has_capacity_bytes {
                self.stored.pool_ok = true;
            }
            if ts_ns > self.stored.last_ts {
                self.stored.last_ts = ts_ns;
            }
            self.note_pool_reason(sample);
            return;
        }
        self.stored.next_seq -= 1;
        self.fail_closing(&wrote.message);
        if wrote.kind == "fatal" || wrote.kind == "misuse" {
            self.broken(&wrote.message);
        }
    }

    /// Run the mapping scan at close: read the three sources,
    /// scan, and project facts. Checkpoints never reach here
    /// (assemble without close), so stored results always
    /// describe the final read span, strictly before the
    /// window end the finish path stamps next.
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
                    platform_cell: self.cfg.census_cell.clone(),
                    evidence_id: handle.to_string(),
                    gap_evidence: vec!["census.direct-map: evidence root unopenable".to_string()],
                };
                self.store_direct_map(record, baseline);
                return;
            }
        };
        let mut backend = direct_map::NativeTraversal::new();
        let (record, slots) = direct_map::capture_traversal(
            &reader,
            &mut backend,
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
                kinds: !baseline,
            },
        );
        self.swept[usize::from(!baseline)] = slots;
        self.store_direct_map(record, baseline);
    }

    /// Whether this capture reads the direct map at both ends.
    fn sweeps_direct_map(&self) -> bool {
        !self.cfg.census_cell.is_empty()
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
        if cfg.has_attempt || cfg.has_lifetimes || cfg.has_dma {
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
        self.guest_facts = reader.map(|reader| super::guest_facts::read(&reader, &self.cfg.guest));
    }

    fn run_mapping_scan<C: ClockSource>(&mut self, clock: &mut C) {
        if self.cfg.mapping_cell.is_empty() {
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
        let shot = scan(&inputs);
        self.mapping = Some(MappingStored {
            facts: project_facts(&shot, start, end),
            residual: shot.residual.to_string(),
            scan: shot,
            start_ns: start,
            end_ns: end,
            emitted: false,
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
            Ok(reader) => (
                context_scan::classify_tick(&context_scan::read_inputs(&reader), tick),
                context_scan::read_swap_pages(&reader),
            ),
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

    fn read_blocks(reader: &EvidenceReader, now: u64) -> BlockReading {
        BlockReading {
            ts_ns: now,
            stack: read_block_stack(reader, &*tables(reader)),
        }
    }

    /// Take the open context sample at tick zero.
    ///
    /// Runs once at readiness when the context cell is
    /// admitted. The open stamp anchors every later tick: ticks count
    /// whole elapsed seconds since this read.
    fn sample_context_open<C: ClockSource>(&mut self, clock: &mut C) {
        if self.cfg.context_cell.is_empty() {
            return;
        }
        let now = clock.now();
        let record = self.context_tick_record(0, now);
        if let Ok(reader) = open_evidence_reader(&self.cfg.context_root) {
            self.context_block.open = Some(Self::read_blocks(&reader, now));
            self.context_network[0] = network::read(&reader, now);
            self.context_folders[0] = Some(folders::read(&reader, &self.cfg.folders, now));
            self.context_tables[0] = dm_ima::read(&reader).ok().map(|found| (now, found));
        }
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
        if self.cfg.context_cell.is_empty() {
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
        // slot below the sample bound, preserving the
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
        if self.cfg.context_cell.is_empty() {
            return;
        }
        let now = clock.now();
        if let Ok(reader) = open_evidence_reader(&self.cfg.context_root) {
            // What the command did to the disks is there now.
            self.context_block.close = Some(Self::read_blocks(&reader, now));
            self.context_network[1] = network::read(&reader, now);
            self.context_folders[1] = Some(folders::read(&reader, &self.cfg.folders, now));
            self.context_tables[1] = dm_ima::read(&reader).ok().map(|found| (now, found));
        }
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
        // No tick, a repeated tick or too many gaps: no scan.
        let scan = if self.context_records.is_empty() {
            None
        } else {
            context_scan::scan_ticks(&self.context_records, self.context_outer_bounded).ok()
        };
        let residual = scan.as_ref().map_or("quarantined", |shot| shot.residual);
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
            emitted: false,
            residual: residual.to_string(),
        });
    }

    /// Control samples, then the block stack.
    fn context_facts(&self) -> Vec<ExposureFact> {
        let Some(scan) = self.context.as_ref().and_then(|c| c.scan.as_ref()) else {
            return Vec::new();
        };
        let mut facts = scan.facts.clone();
        facts.extend(self.context_block.facts());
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
        let ts = self.context.as_ref().map_or(0, |stored| stored.end_ns);
        let lines = facts
            .iter()
            .map(|fact| (fact, ts, "exposure-context:snapshot"));
        let group = self.write_facts(writer, lines, "snapshot");
        if let Group::Undone(why) = &group {
            self.fail_closing(why);
        }
        if let Some(stored) = self.context.as_mut() {
            match group {
                Group::Written => stored.emitted = true,
                // The row must not claim what is not in the file.
                Group::Undone(_) => stored.residual = "quarantined".to_string(),
                Group::Broken => return "unfinalizable".to_string(),
            }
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
        let facts = stored.facts.clone();
        let ts = stored.end_ns;
        let lines = facts
            .iter()
            .map(|fact| (fact, ts, "mapping-inventory:snapshot"));
        let group = self.write_facts(writer, lines, "snapshot");
        if let Group::Undone(why) = &group {
            self.fail_closing(why);
        }
        if let Some(stored) = self.mapping.as_mut() {
            match group {
                Group::Written => stored.emitted = true,
                // The row must not claim what is not in the file.
                Group::Undone(_) => stored.residual = "quarantined".to_string(),
                Group::Broken => return "unfinalizable".to_string(),
            }
        }
        String::new()
    }

    /// Append snapshots (rollback group) + pool + gap; "" or fatal.
    fn closing_records<W: WriterSource>(&mut self, writer: &mut W) -> String {
        if self.snapshots_eligible() {
            let ends = [
                (&self.start_vals, self.start_pair_ts),
                (&self.end_vals, self.end_pair_ts),
            ];
            let values = ends.map(|(vals, ts)| {
                [
                    ("swiotlb.bounce_attempts", vals[CNT_OBSERVED], "count", ts),
                    (
                        "swiotlb.requested_bytes",
                        vals[CNT_OBSERVED_BYTES],
                        "bytes",
                        ts,
                    ),
                ]
            });
            let mut values = values.into_iter().flatten();
            let group = self.write_group(writer, |c| {
                let (id, value, unit, ts) = values.next()?;
                let text = c.snapshot_event(id, value, unit, ts);
                Some(text.map_err(unencoded).map(|text| GroupLine {
                    text,
                    kind: "counter_snapshot",
                    ts: 0,
                }))
            });
            self.snapshots_present = matches!(group, Group::Written);
            match group {
                Group::Written => {}
                Group::Undone(why) => self.fail_closing(&why),
                Group::Broken => return "unfinalizable".to_string(),
            }
        }
        if self.pool_has_final {
            let mut fin = self.pool_final.clone();
            fin.refused_requests = self.refused_maps;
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
                        self.stored.next_seq -= 1;
                        self.fail_closing(&wrote.message);
                        if wrote.kind == "fatal" || wrote.kind == "misuse" {
                            return self.broken(&wrote.message);
                        }
                    }
                }
                Err(e) => {
                    self.stored.next_seq -= 1;
                    self.fail_closing(&unencoded(e));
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
            if final_stats.received < start.received
                || final_stats.delivered < start.delivered
                || final_stats.malformed < start.malformed
            {
                return self.broken(COUNTS_DIFFER);
            }
            let received_d = final_stats.received - start.received;
            let delivered_d = final_stats.delivered - start.delivered;
            let malformed_d = final_stats.malformed - start.malformed;
            // Selection drops are bridge-delivered payloads
            // with a known disposition, so they belong in
            // the delivery identity (never in loss totals).
            let app_total = self.stored.records
                + self.size_omitted
                + self.duration_omitted
                + self.signal_omitted
                + self.rejected
                + self.write_failed
                + self.filtered;
            if delivered_d != app_total {
                return self.broken(COUNTS_DIFFER);
            }
            // A sum that does not fit is not equal either.
            if delivered_d.checked_add(malformed_d) != Some(received_d) {
                return self.broken(COUNTS_DIFFER);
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
        {
            return self.broken(COUNTS_DIFFER);
        }
        let received_d = final_stats.received - start.received;
        if received_d != vals[CNT_EMITTED] {
            self.note_unknown(format!("{tag} ring count unproven"));
        }
        String::new()
    }

    /// Merge the retained signal error with a close note.
    fn diagnostic(&self, note: &str) -> String {
        let mut signal = String::new();
        if !self.signal_error.is_empty() {
            signal = format!("signal: {}", self.signal_error);
        }
        let parts = [&signal, &self.fault, note];
        let told: Vec<&str> = parts.into_iter().filter(|part| !part.is_empty()).collect();
        told.join("; ")
    }

    fn gave_nothing(&self, session: &Session) -> Vec<Empty> {
        // What `--one-of` left out was seen.
        let left = self.left_out.unwrap_or_default();
        let maps = left.maps.saturating_add(left.unmaps);
        let copies = left.copies().saturating_add(left.syncs);
        let of = |name: &str| match name {
            CAP_ATTEMPT_TRACE => Some(self.stored.attempts),
            CAP_MAPPING_LIFECYCLE => Some(self.persisted_bounce_maps().saturating_add(maps)),
            CAP_COPY_ACTUAL => {
                Some((self.stored.copies + self.stored.syncs).saturating_add(copies))
            }
            CAP_DMA_PATHS => Some(self.stored.dma + self.stored.dma_facts),
            CAP_WRITEBACK_DELAY => super::writeback::writes_in(session),
            _ => None,
        };
        // The loss count of the recording does not have that of the DMA calls.
        let lost = |name: &str| {
            let uncounted = self.cfg.one_of.is_some() && self.left_out.is_none();
            !says_no_loss(&session.q_detail)
                || uncounted && matches!(name, CAP_MAPPING_LIFECYCLE | CAP_COPY_ACTUAL)
                || name == CAP_DMA_PATHS && self.dma_data.transport_loss
        };
        let all_counted = |source: &str| {
            let mut rows = session.exposure.sources.iter();
            rows.any(|row| row.source_id == source && row.status == "available")
        };
        let empty = |source: &str| {
            let rows = session.exposure.sources.iter();
            let mut rows = rows.filter(|row| row.source_id.split('.').next() == Some(source));
            let denied =
                |row: &crate::model::exposure::CoverageSource| row.reason == "access-denied";
            let denied = rows.next().is_some_and(denied) && rows.all(denied);
            let why = match of(source) {
                _ if denied => Nothing::Denied,
                // Its own line names the devices that there were.
                Some(0) if self.unmatched() && source == CAP_ATTEMPT_TRACE => return None,
                // Neither the filter nor the loss of records is about it.
                Some(0) if source == CAP_WRITEBACK_DELAY && all_counted(source) => Nothing::Seen,
                Some(0) if source == CAP_WRITEBACK_DELAY => Nothing::Stored,
                Some(0) if self.cfg.has_device_filter => Nothing::OfTheDevice,
                Some(0) if !lost(source) => Nothing::Seen,
                Some(0) => Nothing::Stored,
                _ => return None,
            };
            let source = source.to_string();
            Some(Empty { source, why })
        };
        session.ran().filter_map(empty).collect()
    }

    fn unmatched(&self) -> bool {
        self.cfg.has_device_filter && !self.filter_matched
    }

    /// The devices that the filter left out, by the names that a recording
    /// keeps.
    fn others_seen(&self) -> String {
        let all = || self.others.union(&self.callers.others);
        let named: Vec<&str> = all()
            .map(String::as_str)
            .filter(|n| is_pci_scope(n))
            .collect();
        let shown = named.len().min(MOST_SEEN);
        let mut parts = Vec::new();
        if shown > 0 {
            parts.push(named[..shown].join(", "));
        }
        if named.len() > shown {
            parts.push(format!("{} more", named.len() - shown));
        }
        match all().count() - named.len() {
            0 => {}
            1 => parts.push("1 that is no PCI device".to_string()),
            n => parts.push(format!("{n} that are no PCI devices")),
        }
        parts.join(" and ")
    }

    /// Keep the events file for forensics; no session.
    fn drop_unfinalizable<W: WriterSource>(&mut self, writer: &mut W) -> RunResult {
        // For whoever looks into the file; nothing else reads them.
        let _ = writer.flush();
        writer.discard();
        RunResult {
            exit_code: EXIT_ERROR,
            end_reason: "error".to_string(),
            outcome: "unfinalizable".to_string(),
            diagnostic: self.diagnostic(
                "the recording is not finished; memveil report --allow-partial reads it up to the last checkpoint",
            ),
            ..RunResult::default()
        }
    }

    /// FINALIZING: stamps, closing, assembly, publication.
    fn finish<C: ClockSource, W: WriterSource>(
        &mut self,
        clock: &mut C,
        writer: &mut W,
    ) -> RunResult {
        self.t_close = clock.now().min(self.closing_time());
        let probe = [
            self.t_close,
            self.max_snap_ts,
            self.stored.last_ts,
            self.start_ns,
        ];
        let mut top = 0u64;
        for v in probe {
            if v > top {
                top = v;
            }
        }
        if top == u64::MAX {
            self.note_fault("the clock could not be read");
            return self.drop_unfinalizable(writer);
        }
        self.end_ns = top + 1;
        if !self.evaluate().is_empty() {
            return self.drop_unfinalizable(writer);
        }
        if !self.closing_records(writer).is_empty() {
            return self.drop_unfinalizable(writer);
        }
        if !self.contained() {
            self.note_fault("a record has a time outside the recording");
            return self.drop_unfinalizable(writer);
        }
        let integrity = self.stored.stream.snapshot();
        if integrity.events_bytes != writer.committed_len()
            || integrity.line_count != self.stored.next_seq
        {
            self.note_fault("the event file does not hold what was written");
            return self.drop_unfinalizable(writer);
        }
        let Ok(mut assembled) = self.assemble() else {
            self.note_fault("the session could not be written as JSON");
            return self.drop_unfinalizable(writer);
        };
        assembled.integrity = integrity;
        if let Some(workload) = &self.workload {
            assembled.workload_boundary = Some(workload.boundary());
            if self.cfg.has_copy {
                // The wire represents both hook paths with the entry
                // label. Seal the complete family for marked sessions.
                assembled
                    .cap_copy_actual
                    .hooks
                    .push(crate::capture::lifecycle::HOOK_BOUNCE_EXIT.to_string());
            }
        }
        let mut sealed = seal_readable(&mut assembled);
        if let Err(why) = &sealed
            && !assembled.exposure.objects.is_empty()
        {
            // The one list that grows with the traffic; each call is an event too.
            assembled.exposure.objects = Vec::new();
            Self::provenance(&mut assembled, OBJECTS_LEFT_OUT, &truncate_text(why, 512));
            sealed = seal_readable(&mut assembled);
        }
        let session_text = match sealed {
            Ok(text) => text,
            Err(why) => {
                self.note_fault(&format!("memveil cannot read its own session back: {why}"));
                return self.drop_unfinalizable(writer);
            }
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
                    diagnostic: self.diagnostic(if done.note.is_empty() {
                        "what was recorded before is saved"
                    } else {
                        &done.note
                    }),
                    ..RunResult::default()
                };
            }
            let code = self.final_exit_code(&assembled);
            let late = match self.too_late {
                0 => String::new(),
                late => format!(
                    "records from before the end that are not stored: {late}; the disk or the machine was too slow"
                ),
            };
            return RunResult {
                exit_code: code,
                end_reason: reason,
                outcome: "finalized".to_string(),
                diagnostic: self.diagnostic(&late),
                empty: self.gave_nothing(&assembled),
                unmatched: (self.cfg.has_device_filter && !assembled.filter_matched)
                    .then(|| (self.cfg.device_filter.clone(), self.others_seen())),
                not_complete: if code == EXIT_PARTIAL {
                    crate::analysis::complete::recorded(&assembled)
                } else {
                    Vec::new()
                },
                ..RunResult::default()
            };
        }
        if done.status == "present_unsynced" {
            return RunResult {
                exit_code: EXIT_ERROR,
                end_reason: reason,
                outcome: "present_unsynced".to_string(),
                diagnostic: self.diagnostic(&done.note),
                ..RunResult::default()
            };
        }
        if done.status == "misuse" {
            return RunResult {
                exit_code: EXIT_ERROR,
                end_reason: reason,
                outcome: "unfinalizable".to_string(),
                diagnostic: self.diagnostic("finalize after close"),
                ..RunResult::default()
            };
        }
        RunResult {
            exit_code: EXIT_ERROR,
            end_reason: reason,
            outcome: "unfinalized".to_string(),
            diagnostic: self.diagnostic(&done.note),
            ..RunResult::default()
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

    /// The losses that the collector counts itself, the last ones of
    /// [`DETAIL_LOSS_NAMES`].
    fn counted_losses(&self) -> [u64; DETAIL_LOSS_NAMES.len() - DETAIL_LOSS_READ] {
        [
            self.size_omitted,
            self.duration_omitted,
            self.signal_omitted,
            self.rejected,
            self.write_failed,
        ]
    }

    /// The parts of the detail loss: `None` when the first of them
    /// overflows (the caller voids the closure to unknown rather than
    /// reporting a wrapped count).
    fn detail_losses(&self) -> Option<DetailLosses> {
        let [size, duration, signal, rejected, write] = self.counted_losses();
        Some([
            self.submit_fail_total()?,
            self.stats_final.malformed - self.stats_start.malformed,
            self.recursion_missed,
            size,
            duration,
            signal,
            rejected,
            write,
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
            return self.rec_lc.map_lost().map_or(((0, 0), false), |maps| {
                ((maps, self.rec_lc.unmap_misses), true)
            });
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
                return self.rec_lc.map_lost().map_or(((0, 0), false), |maps| {
                    ((maps, self.rec_lc.unmap_misses), true)
                });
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
        let lost = (base + misses.0.0, base + misses.0.1);
        if self.cfg.one_of.is_none() {
            return (lost, true);
        }
        // What was left out was seen, so no hook was silent for it.
        let Some(left) = self.left_out else {
            return ((0, 0), false);
        };
        // Copies are compared with their maps, see `Sampled`.
        let left = if is_copy {
            (0, left.syncs)
        } else {
            (left.maps, left.unmaps)
        };
        let sum = (lost.0.checked_add(left.0), lost.1.checked_add(left.1));
        match sum {
            (Some(first), Some(second)) => ((first, second), true),
            _ => ((0, 0), false),
        }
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
        let sampled = match (self.cfg.one_of, self.left_out) {
            (Some(one_of), Some(left)) => Some(Sampled {
                one_of,
                maps: left.maps,
                copies_to: left
                    .copies_to_device
                    .saturating_add(left.copies_of_unknown_length),
                copies_from: left.copies_from_device,
                lost: loss_lc.0.0.saturating_sub(left.maps),
            }),
            _ => None,
        };
        let loss = LivenessLoss {
            sampled,
            lc_map: loss_lc.0.0,
            lc_unmap_tol: loss_lc.0.1,
            cp_bounce: loss_cp.0.0,
            cp_sync: loss_cp.0.1,
            known_lc: loss_lc.1,
            known_cp: loss_cp.1,
            lc_unmap: if self.rec_has_lc_detail {
                self.rec_lc.unmap_misses
            } else {
                0
            },
            attempt_transport,
            known_lc_detail: self.rec_has_lc_detail,
            known_attempt_transport,
        };
        evaluate_liveness(
            &self.live,
            self.close_ns,
            true,
            self.cfg.has_lifecycle,
            self.cfg.has_copy,
            &loss,
        )
    }

    /// Attempt transport loss for E1's void: channel-0
    /// submit/malformed, no misses (misses are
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
        self.end_vals[CNT_SUBMIT_FAIL]
            .checked_add(end.malformed - start.malformed)
            .map_or((0, false), |total| (total, true))
    }

    /// One channel's transport pair, decimal-or-unavailable.
    fn channel_triple(
        &self,
        has_cut: bool,
        end_vals: &[u64],
        stats_start: &StatsOut,
        stats_final: &StatsOut,
    ) -> String {
        let mut submit = "unavailable".to_string();
        let mut malformed = "unavailable".to_string();
        if has_cut && submit_valid(end_vals) {
            submit = format_u64(end_vals[CNT_SUBMIT_FAIL]);
        }
        if stats_start.ok && stats_final.ok {
            malformed = format_u64(stats_final.malformed - stats_start.malformed);
        }
        format!("submit_fail={submit} malformed={malformed}")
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
    fn loss_pairs(&self) -> [String; DETAIL_LOSS_READ] {
        let mut submit = "unavailable".to_string();
        let mut malformed = "unavailable".to_string();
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
        }
        [submit, malformed, missed]
    }

    /// Convert a last measured nanosecond to the exclusive end of a
    /// close-scan coverage row. Never widen the containing session or
    /// fabricate coverage for an instant already outside it.
    fn close_fact_coverage_end(last: u64, session_end: u64) -> u64 {
        if last < session_end { last + 1 } else { last }
    }

    /// The disks as they are now, for the writeback delays.
    fn disks_now(&self) -> Option<Disks> {
        let reader = open_evidence_reader(&self.cfg.context_root).ok()?;
        Some(Disks::now(&reader, &*tables(&reader)))
    }

    /// The writeback delays until now, by the disks from the start until now.
    fn writeback_section(&mut self) -> Option<(CoverageSource, BaselineSample)> {
        if self.cfg.writeback_cell.is_empty() || self.end_ns < self.attach_ns {
            return None;
        }
        let disks = self.disks_now();
        let window = (self.attach_ns, self.end_ns);
        self.writeback
            .section(disks, &self.cfg.writeback_cell, window)
    }

    /// The sources that were asked for or that ran.
    fn recorded_sources(&self) -> Vec<RecordedSource> {
        let cfg = &self.cfg;
        source_names()
            .map(|name| RecordedSource {
                name: name.to_string(),
                requested: cfg.requested.iter().any(|asked| asked == name),
                ran: match name {
                    CAP_ATTEMPT_TRACE => cfg.has_attempt,
                    CAP_BOUNCE_CALLERS => cfg.has_callers && self.callers.runs(),
                    CAP_OBJECT_LIFETIMES => cfg.has_lifetimes && !cfg.lifetimes_cell.is_empty(),
                    CAP_DMA_PATHS => cfg.has_dma && !cfg.dma_cell.is_empty(),
                    CAP_MAPPING_LIFECYCLE => cfg.has_lifecycle,
                    CAP_COPY_ACTUAL => cfg.has_copy,
                    CAP_CENSUS => !cfg.census_cell.is_empty(),
                    CAP_MAPPING_INVENTORY => !cfg.mapping_cell.is_empty(),
                    CAP_EXPOSURE_CONTEXT => !cfg.context_cell.is_empty(),
                    CAP_WRITEBACK_DELAY => !cfg.writeback_cell.is_empty() && self.writeback.runs(),
                    _ => false,
                },
            })
            .filter(|source| source.requested || source.ran)
            .collect()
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
        out.product_version = crate::PRODUCT_VERSION.to_string();
        out.recorded_at = self.recorded_at.clone();
        let only = self.cfg.has_device_filter;
        let only = only.then_some(self.cfg.device_filter.as_str());
        out.bounce_callers = self.callers.section(&mut self.table, only);
        self.filter_matched |= only.is_some()
            && out
                .bounce_callers
                .as_ref()
                .is_some_and(|callers| callers.rows.iter().any(|row| row.device_id.is_some()));
        let writeback = self.writeback_section();
        out.sources = self.recorded_sources();
        out.env_mode = env_mode_for(&self.cfg.guest);
        out.env_detection = detection_for(&self.cfg.guest);
        // Test-only ordinary fixtures never load or observe a real adapter.
        #[cfg(test)]
        if self.synthetic_fixture {
            out.synthetic = true;
        }
        out.window_start_ns = self.attach_ns;
        out.window_end_ns = self.end_ns;
        // The end of a workload ends its recording: then the duration is only a limit.
        out.requested_duration_ns = self
            .workload
            .is_none()
            .then(|| self.cfg.duration_s.saturating_mul(1_000_000_000));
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
        out.sample = self.cfg.one_of.map(|one_of| Sample {
            one_of,
            left_out: self.left_out,
        });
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
            });
        }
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
        let attempt_selected = self.cfg.has_attempt;
        if attempt_selected {
            let mut cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} attempts persisted; device detail grouped by observed name scope",
                    self.result_state,
                    format_u64(self.stored.attempts),
                ),
                ..Default::default()
            };
            cap.hooks.push("swiotlb:swiotlb_bounced".to_string());
            out.cap_attempt_trace = cap;
        } else {
            Self::unavailable_cap(&mut out.cap_attempt_trace, "Attempt source not selected.");
        }
        if self.cfg.has_lifecycle {
            let mut lc_cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} map_result/unmap events persisted; v2 wire reports opaque mapping generations when observed",
                    self.result_state,
                    format_u64(self.persisted_bounce_maps()),
                ),
                ..Default::default()
            };
            lc_cap.hooks.push(HOOK_MAP_RESULT.to_string());
            lc_cap.hooks.push(HOOK_MAP_OUTER_ENTER.to_string());
            lc_cap.hooks.push(HOOK_MAP_OUTER.to_string());
            lc_cap.hooks.push(HOOK_UNMAP.to_string());
            lc_cap.hooks.push(HOOK_RELEASE.to_string());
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
                    "capture {}, {} copy events persisted; {}",
                    self.result_state,
                    format_u64(self.stored.copies),
                    self.copy_identity_note(),
                ),
                ..Default::default()
            };
            cp_cap.hooks.push(HOOK_BOUNCE.to_string());
            out.cap_copy_actual = cp_cap;
            let mut sy_cap = Capability {
                status: "partial".to_string(),
                reason: format!(
                    "capture {}, {} sync_request events persisted; {}",
                    self.result_state,
                    format_u64(self.stored.syncs),
                    self.copy_identity_note(),
                ),
                ..Default::default()
            };
            sy_cap.hooks.push(HOOK_SYNC_DEVICE.to_string());
            sy_cap.hooks.push(HOOK_SYNC_CPU.to_string());
            out.cap_sync_requests = sy_cap;
        } else {
            Self::unavailable_cap(&mut out.cap_copy_actual, "No copy source in this capture.");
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
                out.cap_copy_actual.reason += "; liveness verified";
                out.cap_sync_requests.reason += "; liveness verified";
            } else if verdict.cp == "hooks_silent" {
                out.cap_copy_actual.reason += "; liveness hooks silent";
                out.cap_sync_requests.reason += "; liveness hooks silent";
            }
        }
        if self.stored.pool_ok {
            let mut pcap = Capability {
                status: "partial".to_string(),
                ..Default::default()
            };
            let mut cadence = format!(
                "default-pool debugfs samples at capture start and close plus {} periodic samples (every {} s",
                format_u64(self.stored.pool_periodic as u64),
                format_u64(POOL_SAMPLE_INTERVAL_NS / 1000000000),
            );
            let last = self.pool_interval_ns();
            if last > POOL_SAMPLE_INTERVAL_NS {
                let last = format_u64(last / 1000000000);
                cadence += &format!(" at first, every {last} s at the end");
            }
            cadence += ")";
            if !self.pool_reason.is_empty() {
                cadence += &format!("; first read failure: {}", self.pool_reason);
            }
            if self.pool_untracked {
                cadence += "; peak not measured: the kernel gives no usable one";
            } else if self.pool_peak_refused {
                cadence += "; peak not measured: the kernel does not let it be read";
            }
            pcap.reason = cadence;
            pcap.hooks.push("swiotlb:debugfs".to_string());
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
        let pairs = self.loss_pairs();
        let mut scope = format!("{} bounce_attempt", format_u64(self.stored.attempts));
        if self.cfg.has_lifecycle {
            scope += &format!(
                " + {} map_result/unmap",
                format_u64(self.persisted_bounce_maps()),
            );
        }
        if self.cfg.has_copy {
            scope += &format!(
                " + {} copy/sync_request",
                format_u64(self.stored.copies + self.stored.syncs),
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
            out.q_detail.reason =
                detail_reason_unknown(&self.unknown_cause, &pairs, &self.counted_losses());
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
        if self.cfg.attempt_loss_lower_bound && self.cfg.has_attempt {
            // The kernel skips tracepoint programs uncounted (or the
            // live check could not tell), so detail never claims complete.
            out.q_detail.status = "partial".to_string();
            out.q_detail.reason += &format!("; {}", self.loss_bound_reason());
        }
        let lost = known_loss.as_ref().is_some_and(|(total, _)| *total > 0);
        if known_loss.is_some()
            && out.q_detail.has_loss_count
            && self.cfg.has_lifecycle
            && (lost || self.release_unseen())
        {
            // A lost run can hide the record of a failed mapping too, so the
            // true loss may be higher. Without any loss the probe says itself
            // whether it passed one over.
            out.q_detail.status = "partial".to_string();
            out.q_detail.reason += "; ";
            out.q_detail.reason += LIFECYCLE_LOWER_BOUND_LABEL;
        }
        if verdict.copies_missing && verdict.equation != "map->copy" {
            // Another rule is named above; say why no loss count holds.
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
            out.q_detail.reason =
                detail_reason_unknown("reason too long", &pairs, &self.counted_losses());
        }
        out.q_detail.scope = scope;
        if self.snapshots_present && !self.attempt_interval_known() {
            // Both attached-interval stamps must be present and ordered.
            out.q_aggregate.status = "partial".to_string();
            out.q_aggregate.has_loss_count = false;
            out.q_aggregate.reason = aggregate_reason(true, "");
            if self.attempt_attach_done_ns == 0 || self.close_ns == 0 {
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
        let stop = self.stop_evidence.clone();
        out.stop.checkpoint_failures = self.checkpoint_failures;
        out.stop.outcome = stop.outcome.clone();
        out.stop.reason = stop.reason.clone();
        out.stop.budget_ms = stop.stop_budget_ms as u64;
        out.stop.elapsed_ms = stop.elapsed_ms as u64;
        out.stop.admission_closed = stop.admission_closed;
        out.stop.quiescence_observed = stop.quiescence_observed;
        out.stop.drained_records = stop.drained_records as u64;
        out.stop.drain_completed = stop.has_drained;
        out.stop.busy_at_drain = stop.busy_at_drain;
        out.stop.counters_valid = stop.counters_valid;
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
        if let Some(no) = self.callers.refused() {
            let left = super::judge::left_out_item(CAP_BOUNCE_CALLERS, &no.message);
            out.evidence.push(left);
        }
        if let Some(no) = self.writeback.refused() {
            let left = super::judge::left_out_item(CAP_WRITEBACK_DELAY, &no.message);
            out.evidence.push(left);
        }
        if self.unmatched() {
            let seen = match self.others_seen() {
                seen if seen.is_empty() => "none".to_string(),
                seen => seen,
            };
            Self::provenance(&mut out, "filter.devices_seen", &seen);
        }
        // These stamps need an attached channel:
        // hookless runs start and stop a window but
        // attach nothing, so they publish no attach
        // provenance. (The window block still carries
        // the true start/end bounds under honest names.)
        if self.cfg.has_attempt || self.cfg.has_callers || self.writeback.runs() {
            Self::provenance(&mut out, "attach_ns", &format_u64(self.attach_ns));
            Self::provenance(&mut out, "close_ns", &format_u64(self.close_ns));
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
        if self.rec_has_detail {
            Self::provenance(
                &mut out,
                "copy-actual.mv_bounce_misses",
                &format_u64(self.rec_bounce),
            );
            Self::provenance(
                &mut out,
                "copy-actual.mv_bounce_exit_misses",
                &format_u64(self.rec_exit),
            );
            Self::provenance(
                &mut out,
                "copy-actual.mv_sync_device_misses",
                &format_u64(self.rec_sync_device),
            );
            Self::provenance(
                &mut out,
                "copy-actual.mv_sync_cpu_misses",
                &format_u64(self.rec_sync_cpu),
            );
        }
        // Lifecycle detail persists independently of the copy
        // channel (lifecycle-only runs carry it too); the block
        // keeps its historical position after the copy misses.
        if self.rec_has_lc_detail {
            Self::provenance(
                &mut out,
                "mapping-lifecycle.mv_map_result_misses",
                &format_u64(self.rec_lc.map_misses),
            );
            Self::provenance(
                &mut out,
                "mapping-lifecycle.mv_map_enter_misses",
                &format_u64(self.rec_lc.outer_enter_misses),
            );
            Self::provenance(
                &mut out,
                "mapping-lifecycle.mv_map_outer_misses",
                &format_u64(self.rec_lc.outer_misses),
            );
            Self::provenance(
                &mut out,
                "mapping-lifecycle.mv_unmap_misses",
                &format_u64(self.rec_lc.unmap_misses),
            );
            Self::provenance(
                &mut out,
                "mapping-lifecycle.mv_release_misses",
                &format_u64(self.rec_lc.release_misses),
            );
            for (name, calls) in [
                ("mapping-lifecycle.deferred", self.rec_lc.map_deferred),
                ("mapping-lifecycle.recovered", self.rec_lc.map_recovered),
                ("mapping-lifecycle.without_id", self.rec_lc.map_without_id),
            ] {
                Self::provenance(&mut out, name, &format_u64(calls));
            }
        }
        if self.rec_has_detail {
            Self::provenance(
                &mut out,
                "copy-actual.deferred",
                &format_u64(self.rec_deferred),
            );
            Self::provenance(
                &mut out,
                "copy-actual.recovered",
                &format_u64(self.rec_recovered),
            );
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
            Self::provenance(
                &mut out,
                "attempt-trace.liveness-masking",
                &format_u64(bound),
            );
        }
        let (lc_base, lc_base_known) = Self::liveness_channel_base(
            &self.start_vals_lc,
            &self.end_vals_lc,
            self.has_end_cut_lc,
            self.live.seen_lc,
        );
        if lc_base_known {
            Self::provenance(
                &mut out,
                "mapping-lifecycle.liveness-masking",
                &format_u64(lc_base),
            );
        }
        let (cp_base, cp_base_known) = Self::liveness_channel_base(
            &self.start_vals_cp,
            &self.end_vals_cp,
            self.has_end_cut_cp,
            self.live.seen_cp,
        );
        if cp_base_known {
            Self::provenance(
                &mut out,
                "copy-actual.liveness-masking",
                &format_u64(cp_base),
            );
        }
        if self.cfg.has_copy && !self.copy_attribution.is_empty() {
            Self::provenance(&mut out, "copy-actual.attribution", &self.copy_attribution);
        }
        if self.unknown_copy_slot_read != 0 {
            Self::provenance(
                &mut out,
                "copy-actual.unknown-slot-read",
                &format_u64(self.unknown_copy_slot_read),
            );
        }
        if self.unknown_copy_mask_read != 0 {
            Self::provenance(
                &mut out,
                "copy-actual.unknown-mask-read",
                &format_u64(self.unknown_copy_mask_read),
            );
        }
        if self.unknown_copy_bounds != 0 {
            Self::provenance(
                &mut out,
                "copy-actual.unknown-bounds",
                &format_u64(self.unknown_copy_bounds),
            );
        }
        if self.unknown_copy_layout != 0 {
            Self::provenance(
                &mut out,
                "copy-actual.unknown-layout",
                &format_u64(self.unknown_copy_layout),
            );
        }
        if self.unknown_copy_shift != 0 {
            Self::provenance(
                &mut out,
                "copy-actual.unknown-shift",
                &format_u64(self.unknown_copy_shift),
            );
        }
        if !attempt_selected {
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
            // What `--one-of` left out counts too; not read, nothing is known.
            let known = self.cfg.one_of.is_none() || self.left_out.is_some();
            let (lifecycle_ran, copy_ran) = (lifecycle_ran && known, self.cfg.has_copy && known);
            let left = self.left_out.unwrap_or_default();
            let bounced_bytes = (lifecycle_ran && !self.stored.bounced_overflowed)
                .then(|| self.stored.bounced_bytes.checked_add(left.map_bytes))
                .flatten();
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
                attempts: attempt_ran.then_some(self.stored.attempts),
                bounced_bytes,
                bounced_overflowed: lifecycle_ran && bounced_bytes.is_none(),
                maps: lifecycle_ran.then_some(self.stored.maps.saturating_add(left.maps)),
                unmaps: lifecycle_ran.then_some(self.stored.unmaps.saturating_add(left.unmaps)),
                copies: copy_ran.then_some(self.stored.copies.saturating_add(left.copies())),
                loss_measured,
                session_detail_complete,
                terminal_status: out.q_terminal.status.clone(),
                terminal_loss,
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
                    &baseline.platform_cell,
                    &baseline.evidence_id,
                );
                let sample =
                    direct_map::build_traversal_sample(&baseline.outcome, &baseline.evidence_id);
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                out.exposure.samples.push(sample);
                for line in &direct_map::fold_gap_evidence(&baseline.gap_evidence) {
                    Self::provenance(&mut out, "census.direct-map", line);
                }
            }
            if self.end_ns >= self.attach_ns
                && let Some(close) = stored.close.as_ref()
            {
                let coverage = direct_map::build_traversal_coverage(
                    &close.outcome,
                    &close.platform_cell,
                    &close.evidence_id,
                );
                let sample = direct_map::build_traversal_sample(&close.outcome, &close.evidence_id);
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                out.exposure.samples.push(sample);
                for line in &direct_map::fold_gap_evidence(&close.gap_evidence) {
                    Self::provenance(&mut out, "census.direct-map", line);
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
                cell: self.cfg.mapping_cell.clone(),
                start_ns: stored.start_ns,
                end_ns: stored.end_ns,
                terminal_status: out.q_terminal.status.clone(),
                terminal_loss,
            };
            let (coverage, sample) = if stored.emitted {
                build_coverage(&stored.scan, &ctx)
            } else {
                build_unavailable_coverage(&stored.residual, &ctx)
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
                let last = stored.end_ns.max(self.context_block.last_ns());
                coverage.window_end_ns = Self::close_fact_coverage_end(last, out.window_end_ns);
            }
            out.has_exposure = true;
            out.exposure.sources.push(coverage);
            out.exposure.samples.push(sample);
            if stored.emitted && stored.scan.is_some() {
                let blocks = self.context_block.samples();
                let network = match &self.context_network {
                    [Some(open), Some(close)] => Some(network::sample(open, close)),
                    _ => None,
                };
                out.exposure
                    .samples
                    .extend(blocks.into_iter().chain(network));
                let below = folders::samples(&self.context_folders);
                out.exposure.samples.extend(below);
                let tables = block_facts::table_loads(&self.context_tables);
                out.exposure.samples.extend(tables);
            }
        } else if let Some(ctx) = self.unended_ctx(&self.cfg.context_cell) {
            let row = context_scan::build_unavailable_coverage(UNENDED_REASON, &ctx).0;
            Self::push_unended(&mut out, row);
        }
        if let Some((coverage, sample)) = writeback {
            out.has_exposure = true;
            out.exposure.sources.push(coverage);
            out.exposure.samples.push(sample);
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
                // (same observations, window, and loss:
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
                        start_ns: sample.start_ns,
                        end_ns: sample.end_ns,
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
                        window_start_ns: self.lifetimes_window_start(),
                        window_end_ns: self.lifetimes_window_end(u64::MAX),
                        transport_loss: self.lifetimes_data.transport_loss,
                        census_windows,
                        stored_below: self.lifetimes_stored,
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
                // Before its end nobody knows what still waits in the buffer.
                let close = LifetimesCloseHealth {
                    control_ok: self.lifetimes_close.control_ok,
                    drain_ok: self.lifetimes_close.drain_ok && self.lifetimes_done,
                };
                let coverage = build_lifetimes_coverage(
                    &self.cfg.lifetimes_cell,
                    self.lifetimes_window_start(),
                    self.lifetimes_window_end(self.end_ns),
                    &self.lifetimes_data,
                    &close,
                );
                out.has_exposure = true;
                out.exposure.sources.push(coverage);
                if census_present {
                    out.evidence.push(EvidenceItem {
                        item_type: "object-lifetimes-census-crosscheck".to_string(),
                        source: "object-lifetimes".to_string(),
                        interpretation: truncate_text(&verdict, 512),
                    });
                }
                let loss = self.lifetimes_data.invalid_records + self.lifetimes_data.unretained;
                if loss > 0 {
                    Self::provenance(&mut out, "object-lifetimes", &format!("invalid={loss}"));
                }
                // The resolver's window-drop count persists as one
                // bounded provenance item, never silently: drops
                // are edge effects, not loss, so they ride their
                // own item beside the invalid count.
                if dropped > 0 {
                    Self::provenance(
                        &mut out,
                        "object-lifetimes",
                        &format!("dropped_out_of_window={dropped}"),
                    );
                }
                // The generation-overlap fallback names its
                // cause beside the loss it folds into: the
                // sticky bit is presence-only, so the item is
                // one fixed token, never a count.
                if self.lifetimes_data.overlap_fallback {
                    Self::provenance(&mut out, "object-lifetimes", "generation_overlap_fallback");
                }
            }
        }
        for (part, reason) in &self.lifetimes_missing {
            let line = not_counted(CAP_OBJECT_LIFETIMES, part.name, reason);
            Self::provenance(&mut out, NOT_COUNTED, &clip_gap(line));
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
            for (part, reason) in &self.dma_data.missing {
                let line = not_counted(super::dma::DMA_CAPABILITY, part.name, reason);
                Self::provenance(&mut out, NOT_COUNTED, &clip_gap(line));
            }
            if !self.dma_data.unrecorded.is_empty() {
                Self::provenance(
                    &mut out,
                    "dma-paths.not-recorded",
                    &self.dma_data.unrecorded.join(", "),
                );
            }
            if self.dma_counts.len() == DMA_NATIVE_COUNTERS {
                // Exact even when detail overflowed the ring or the bound.
                use super::dma as d;
                let count = |index: usize| self.dma_counts[index];
                Self::provenance(
                    &mut out,
                    "dma-paths.totals",
                    &format!(
                        "results={} direct_phys_results={} open_calls={} emitted={} unread={} ring_drops={} not_retained={}",
                        count(d::DM_CNT_EXITS),
                        count(d::DM_CNT_PHYS_EXITS),
                        count(d::DM_CNT_ACTIVE),
                        count(d::DM_CNT_EMITTED),
                        count(d::DM_CNT_EMITTED).saturating_sub(self.dma_data.drained),
                        count(d::DM_CNT_RING_DROPS),
                        self.dma_data.not_retained,
                    ),
                );
            }
            if self.dma_emit_failed {
                let coverage =
                    build_unavailable_dma_coverage(&self.cfg.dma_cell, self.attach_ns, self.end_ns);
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
                        "dma-paths",
                        &format!("invalid={}", self.dma_data.invalid_records),
                    );
                }
                // Events outside the window or without a queue are
                // no transport loss: each count has its own item.
                let dropped = queues.dropped_out_of_window + ops.dropped_out_of_window;
                let of_no_queue = self.dma_counts.get(super::dma::DM_CNT_UNLINKED_USE);
                for (what, count) in [
                    ("dropped_out_of_window", dropped),
                    ("queue_events_past_limit", queues.unlinked),
                    ("uses_of_no_known_queue", of_no_queue.copied().unwrap_or(0)),
                ] {
                    if count > 0 {
                        let text = format!("{what}={count}");
                        Self::provenance(&mut out, "dma-paths", &text);
                    }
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
                            "dma-paths",
                            &format!("quarantined_on_bound={quarantined}"),
                        );
                    }
                }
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
        // Last: it judges what every source wrote above.
        let record_verdict = verdict_for_session(&out, self.persisted_detail_total());
        out.has_verdict = true;
        out.verdict_loss_bps = record_verdict
            .ratio_known()
            .then_some(record_verdict.loss_ratio_bps);
        out.verdict_name = record_verdict.name;
        out.verdict_delivered = self.persisted_detail_total();
        Ok(out)
    }

    /// The window of a selected source without a stored scan.
    ///
    /// Both close paths store a scan, so this is a checkpoint. That is not
    /// checked: a missing scan must leave a row, never a gap.
    fn unended_ctx(&self, cell: &str) -> Option<CoverageCtx> {
        (!cell.is_empty() && self.end_ns >= self.attach_ns).then(|| CoverageCtx {
            cell: cell.to_string(),
            start_ns: self.attach_ns,
            end_ns: self.end_ns,
            terminal_status: "unavailable".to_string(),
            terminal_loss: None,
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
    use crate::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, append_out};
    use crate::capture::writer::{EventWriter, WriteError};
    use crate::model::sample::LeftOut;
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
        /// The answer to `--one-of`, and the N that it was asked for.
        pub(crate) keep_out: OpOut,
        /// What was left out for it.
        pub(crate) left_out: Option<LeftOut>,
        /// The answer when the gates are closed.
        pub(crate) shut_out: OpOut,
        held: Vec<PollOut>,
        /// What the buffers hold when the gates are closed.
        pub(crate) at_shut: Vec<PollOut>,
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
                keep_out: ok.clone(),
                left_out: None,
                shut_out: ok.clone(),
                held: Vec::new(),
                at_shut: Vec::new(),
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
            malformed: 0,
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
            if name == "mv_map_fb" {
                return GeomOut {
                    max_entries: 5,
                    ..ok_geom(2, 4, 8, 4)
                };
            }
            if name == "mv_claims" || name == "mv_map_claims" {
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

        fn set_gate(&mut self, open: bool) -> OpOut {
            if !open {
                self.calls.push("shut".to_string());
                if let Some((reads, seen)) = self.arrivals.take() {
                    let waiting = (reads.get() - seen) / 4;
                    let at = self.poll_idx;
                    let new = stop_batches(0, waiting);
                    let new = new.into_iter();
                    let new = new.map(|(out, repeat)| ScriptPollItem { out, repeat });
                    self.polls.splice(at..at, new);
                    self.poll_left = 0;
                }
                self.at_shut.reverse();
                self.held = std::mem::take(&mut self.at_shut);
                return self.shut_out.clone();
            }
            self.calls.push("gate".to_string());
            if let Some(hook) = &mut self.on_gate {
                hook();
            }
            self.gate_out.clone()
        }

        fn keep_one_of(&mut self, n: u64) -> OpOut {
            self.calls.push(format!("keep 1 of {n}"));
            self.keep_out.clone()
        }

        fn left_out(&mut self) -> Option<LeftOut> {
            self.calls.push("read the sample".to_string());
            self.left_out
        }

        fn arm_second(&mut self, armed: bool) -> OpOut {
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
            if let Some(out) = self.held.pop() {
                return out;
            }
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
                    malformed: 0,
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
            self.detach_out.clone()
        }

        fn note_misses(&mut self) {
            self.calls.push("note".to_string());
        }

        fn recursion_misses(&mut self) -> MissOut {
            self.misses_reads += 1;
            self.misses_out.clone()
        }

        fn close(&mut self) -> OpOut {
            self.closes_done += 1;
            self.close_out.clone()
        }
    }

    impl ScriptKernel {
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
        fn utc_seconds(&mut self) -> u64 {
            1_798_171_800
        }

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
        pub(crate) checkpoint_fails: std::ops::Range<i64>,
        /// First checkpoint bytes.
        pub(crate) first_checkpoint: Vec<u8>,
        /// Last checkpoint bytes.
        pub(crate) last_checkpoint: Vec<u8>,
        /// append call count.
        pub(crate) appends: i64,
        /// Collect the lines, as a recording does. Else each is written at once,
        /// so that a script can say what happens at which record.
        pub(crate) blocks: bool,
        /// Writes of a block.
        pub(crate) flushes: i64,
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
                checkpoint_fails: 0..0,
                first_checkpoint: Vec::new(),
                last_checkpoint: Vec::new(),
                appends: 0,
                blocks: false,
                flushes: 0,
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

        fn unwritten(&self) -> usize {
            self.slot.as_ref().map_or(0, EventWriter::unwritten)
        }

        fn flush(&mut self) -> AppendOut {
            let Some(slot) = self.slot.as_mut().filter(|slot| slot.unwritten() > 0) else {
                return append_out(Ok(()));
            };
            self.flushes += 1;
            append_out(slot.flush())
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
                Some(w) if self.blocks => append_out(w.append(line)),
                Some(w) => append_out(w.append(line).and_then(|()| w.flush())),
                None => append_out(Err(WriteError::new("misuse", "append before create"))),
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
            if self.checkpoint_fails.contains(&self.checkpoint_calls) {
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

    /// One ok stats script entry.
    pub(crate) fn stats_ok(received: u64, delivered: u64, malformed: u64) -> StatsOut {
        StatsOut {
            ok: true,
            received,
            delivered,
            malformed,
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

    /// One attempt payload, of thread 0.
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
        out.resize(crate::capture::normalize::PAYLOAD_LEN, 0);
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(r, d, 0));
        }
    }

    /// Steady flow with malformed records.
    pub(crate) fn steady_flow_md(kernel: &mut ScriptKernel, r: u64, d: u64, m: u64) {
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(r, d, m));
        }
    }

    /// Baseline + error-path final (no drain/confirm stats).
    pub(crate) fn err_flow(kernel: &mut ScriptKernel, r: u64, d: u64) {
        kernel.add_stats(stats_ok(0, 0, 0));
        kernel.add_stats(stats_ok(r, d, 0));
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
        let zstats = stats_ok(0, 0, 0);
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

    /// Records that the buffers still hold at the end.
    pub(crate) fn stop_batches(first: u64, count: u64) -> Vec<(PollOut, i64)> {
        (first..first + count)
            .map(|seq| (record_batch(seq, 1_005_000_000 + seq, 64), 1))
            .collect()
    }

    pub(crate) fn failed(message: &str) -> OpOut {
        OpOut {
            ok: false,
            message: message.to_string(),
        }
    }

    /// Standard probe config over one output dir.
    pub(crate) fn base_config(dir: &str, budget: u64) -> super::CollectorConfig {
        use crate::model::session::EvidenceItem;
        let mut cfg = super::CollectorConfig {
            duration_s: 60,
            max_events_bytes: budget,
            output: dir.to_string(),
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
        /// The time of each poll in milliseconds.
        pub(crate) poll_timeouts: Vec<i64>,
        /// Writes of a block.
        pub(crate) flushes: i64,
        /// Checkpoints.
        pub(crate) checkpoints: i64,
        /// Kernel call log.
        pub(crate) calls: Vec<String>,
    }

    /// Options for [`run_case`].
    pub(crate) struct RunOpts {
        /// First misses read.
        pub(crate) misses: MissOut,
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
        /// Lifecycle malformed delta.
        pub(crate) ch1mal: u64,
        /// Copy malformed delta.
        pub(crate) ch2mal: u64,
        /// Strict exit mode.
        pub(crate) strict: bool,
        pub(crate) read_files: bool,
        /// Write in blocks as a recording does; the signal comes after this
        /// many looks. Else each line is written at once.
        pub(crate) blocks: Option<usize>,
        /// A pool sample is the first line.
        pub(crate) pool: bool,
    }

    impl Default for RunOpts {
        fn default() -> Self {
            let ok = OpOut {
                ok: true,
                message: String::new(),
            };
            Self {
                misses: MissOut {
                    ok: true,
                    ..Default::default()
                },
                arm_out: ok.clone(),
                disarm_out: ok,
                channels: 3,
                timeouts: 103,
                confirm_poll_err: false,
                fail_confirm_stats: false,
                lower_bound: false,
                ch1mal: 0,
                ch2mal: 0,
                strict: false,
                read_files: true,
                blocks: None,
                pool: false,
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
        // Many scripts stamp their records before the start of the window: no
        // gate is open then, and the reader refuses it.
        let early = |line: &&str| {
            let event = parse_event(line.as_bytes()).expect("parse event");
            event.kind != "counter_snapshot" && event.ts_ns < s.window_start_ns
        };
        if lines.iter().any(early) {
            return;
        }
        // Every command reads what was recorded.
        let tmp =
            crate::platform::test_support::TestDir::create("memveil-read-back").expect("mkdtemp");
        std::fs::write(tmp.path().join("session.json"), session).expect("session");
        std::fs::write(tmp.path().join("events.ndjson"), events).expect("events");
        let limits = crate::capture::reader::default_limits();
        let mut reader = crate::capture::reader::read_capture(tmp.as_str(), false, limits)
            .unwrap_or_else(|e| panic!("{}", e.message));
        while reader
            .has_more()
            .unwrap_or_else(|e| panic!("{}", e.message))
        {
            if let Err(e) = reader.next_event() {
                panic!("{}", e.message);
            }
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
            pid: 7,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            has_lifecycle: opts.channels >= 2,
            lifecycle_ring_bytes: 8388608,
            has_copy: opts.channels >= 3,
            copy_ring_bytes: 8388608,
            has_pool_sample: opts.pool,
            attempt_loss_lower_bound: opts.lower_bound,
            strict: opts.strict,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.channels = opts.channels;
        kernel.misses_out = opts.misses.clone();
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
        // covers delivered plus malformed on every ring
        // (the close-out bridge identity).
        let total = stats_ok(n + opts.ch1mal + opts.ch2mal, n, opts.ch1mal + opts.ch2mal);
        let ch0n = stats_ok(n - rx1 - rx2, n - rx1 - rx2, 0);
        kernel.add_stats(stats_ok(0, 0, 0));
        if opts.channels >= 2 {
            kernel.add_stats(stats_ok(0, 0, 0));
        }
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        if opts.fail_confirm_stats {
            kernel.add_stats(StatsOut {
                ok: false,
                received: 0,
                delivered: 0,
                malformed: 0,
                message: "confirm stats lost".to_string(),
            });
        } else {
            kernel.add_stats(total.clone());
        }
        if opts.channels >= 2 {
            kernel.add_stats(ch0n);
            kernel.add_stats_at(1, stats_ok(0, 0, 0));
            kernel.add_stats_at(1, stats_ok(rx1 + opts.ch1mal, rx1, opts.ch1mal));
        }
        if opts.channels >= 3 {
            kernel.add_stats_at(2, stats_ok(0, 0, 0));
            kernel.add_stats_at(2, stats_ok(rx2 + opts.ch2mal, rx2, opts.ch2mal));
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
        for _ in 0..opts.blocks.unwrap_or(payloads.len() + 1) {
            signal.add("none");
        }
        signal.add("pending");
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut writer = ScriptWriter::new();
        if opts.blocks.is_some() {
            writer.blocks = true;
            clock.step = 1000;
        }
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
            poll_timeouts: kernel.poll_timeouts.clone(),
            flushes: writer.flushes,
            checkpoints: writer.checkpoint_calls,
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
        /// `--one-of`, and what it left out.
        pub(crate) one_of: Option<u64>,
        pub(crate) left_out: Option<LeftOut>,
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
                one_of: None,
                left_out: None,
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
            pid: 7,
            has_ring_bytes: true,
            ring_bytes: 8388608,
            has_lifecycle: opts.has_lifecycle,
            lifecycle_ring_bytes: 8388608,
            has_copy: opts.has_copy,
            copy_ring_bytes: 8388608,
            one_of: opts.one_of,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        if opts.has_copy {
            kernel.channels = 3;
        } else if opts.has_lifecycle {
            kernel.channels = 2;
        }
        kernel.misses_out = opts.misses.clone();
        kernel.left_out = opts.left_out;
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
        let total = stats_ok(n, n, 0);
        let ch0n = stats_ok(n - rx1 - rx2, n - rx1 - rx2, 0);
        kernel.add_stats(stats_ok(0, 0, 0));
        let mut nch = 1;
        if opts.has_lifecycle {
            nch += 1;
        }
        if opts.has_copy {
            nch += 1;
        }
        if nch >= 2 {
            kernel.add_stats(stats_ok(0, 0, 0));
        }
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        kernel.add_stats(total.clone());
        if nch >= 2 {
            kernel.add_stats(ch0n);
        }
        if opts.has_lifecycle {
            kernel.add_stats_at(1, stats_ok(0, 0, 0));
            kernel.add_stats_at(1, stats_ok(rx1, rx1, 0));
        }
        if opts.has_copy {
            kernel.add_stats_at(2, stats_ok(0, 0, 0));
            kernel.add_stats_at(2, stats_ok(rx2, rx2, 0));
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
            poll_timeouts: kernel.poll_timeouts.clone(),
            flushes: writer.flushes,
            checkpoints: writer.checkpoint_calls,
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
#[path = "callers_tests.rs"]
mod callers_tests;
#[cfg(test)]
#[path = "writeback_record_tests.rs"]
mod writeback_record_tests;

#[cfg(test)]
#[path = "dma_record_tests.rs"]
mod dma_record_tests;

#[cfg(test)]
#[path = "nothing_tests.rs"]
mod nothing_tests;

#[cfg(feature = "test-door")]
impl Collector {
    /// Transactional start; "" means ready, else the reason.
    pub fn startup<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        self.startup_with(kernel, &mut lifetimes, &mut dma, clock, signal, writer)
    }

    /// Collect until a latch; error-path/unfinalizable/closed.
    pub fn poll_loop<K: KernelSource, C: ClockSource, G: SignalSource, W: WriterSource>(
        &mut self,
        kernel: &mut K,
        clock: &mut C,
        signal: &mut G,
        writer: &mut W,
    ) -> String {
        let mut lifetimes = NativeLifetimes::new();
        let mut dma = NativeDma::new();
        self.poll_loop_with(kernel, &mut lifetimes, &mut dma, clock, signal, writer)
    }

    /// Send the ready line somewhere other than stdout.
    pub fn set_ready_out(&mut self, out: Box<dyn std::io::Write>) {
        self.ready_out = Some(out);
    }
}

#[cfg(test)]
mod tests {
    use super::BLOCK_BYTES;
    use super::script::{
        AppendFault, CaseOut, RunOpts, ScriptClock, ScriptKernel, ScriptSignal, ScriptWriter,
        attempt_payload, bad_utf8_batch, base_config, batch_poll, check_integrity,
        count_occurrences, cp_raw, cp_raw_ident, cut, cut5, cuts, err_flow, err_poll, failed,
        lc_raw, mask_output_fs, read_text, record_batch, run_case, short_frame_batch, snap_err,
        snap_ok, stats_ok, std_clock, steady_flow, steady_flow_md, stop_batches, timeout_poll,
        zero_cut, zeros,
    };
    use super::{
        CNT_EMITTED, CNT_FLAGS, Collector, CollectorConfig, DetailLosses, EXIT_ERROR, EXIT_OK,
        EXIT_PARTIAL, EXIT_REFUSAL, FLAG_ARGCNT, FLAG_OBSERVED_WRAP, FLAG_SUBMIT_WRAP,
        LifecycleProgs, MissOut, NativeDma, POOL_SAMPLES_PER_INTERVAL, PollOut, RunResult, SnapOut,
        StatsOut, aggregate_reason, all_zero, byte_coverage_valid, byte_identity, checked_add,
        count_identity, counters_valid, detail_loss_total, detail_reason_known,
        detail_reason_unknown, detection_for, env_mode_for, identity_estimate, op_limited,
        stable_cut, submit_valid,
    };
    use crate::capture::live::WriterSource;
    use crate::capture::writer::faults::{FaultPlan, arm};
    use crate::model::common::utc_text;
    use crate::model::exposure::{
        CAP_ATTEMPT_TRACE, CAP_CENSUS, CAP_COPY_ACTUAL, DETAIL, TERMINAL,
    };
    use crate::model::guest::GuestType;
    use crate::model::sample::{LeftOut, Sample};
    use crate::model::session::{Session, parse_session};
    use crate::platform::hooks::source_names;
    use crate::platform::outcome::OpOut;
    use crate::platform::test_support::TestDir;

    /// The reader of `report` takes the capture as whole and sealed.
    fn assert_reader_verifies(tmp: &TestDir, what: &str) {
        use crate::capture::reader::{default_limits, read_capture};
        let cap = format!("{}/cap", tmp.as_str());
        let mut reader = read_capture(&cap, false, default_limits()).expect(what);
        while reader.has_more().expect(what) {
            reader.next_event().expect(what);
        }
        assert!(reader.integrity_verified, "{what}");
    }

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
            dma_cell: "none".to_string(),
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
            thread: 7,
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
            has_lifetimes: true,
            lifetimes_cell: "cell".to_string(),
            ..CollectorConfig::default()
        };
        let loaders = startup_loaders(&cfg);
        assert_eq!(
            loaders,
            vec![BudgetLoader::Ordinary, BudgetLoader::Lifetimes]
        );
        let overrides = vec![(BudgetLoader::Ordinary, u64::MAX)];
        let mut ran: Vec<BudgetLoader> = Vec::new();
        let outcome = startup_guarded(&cfg, &overrides, &loaders, |loader| {
            ran.push(loader);
            Ok(())
        });
        let reason = outcome.expect_err("over budget refuses");
        assert!(
            reason.starts_with("aggregate-over-budget: total "),
            "{reason}"
        );
        assert!(ran.is_empty(), "zero body runs: {ran:?}");
    }

    #[test]
    fn startup_guarded_dispatches_fit_loaders_in_order() {
        // Fit dispatches every listed loader in
        // order; a body failure stops dispatch with its own
        // message and later bodies never run.
        use crate::capture::budget::BudgetLoader;
        use crate::capture::collector::{startup_guarded, startup_loaders};
        let cfg = CollectorConfig {
            has_attempt: true,
            has_lifetimes: true,
            lifetimes_cell: "cell".to_string(),
            ..CollectorConfig::default()
        };
        let loaders = startup_loaders(&cfg);
        let mut ran: Vec<BudgetLoader> = Vec::new();
        let outcome = startup_guarded(&cfg, &[], &loaders, |loader| {
            ran.push(loader);
            Ok(())
        });
        assert!(outcome.is_ok(), "{outcome:?}");
        assert_eq!(ran, loaders);
        // Body failure stops dispatch.
        let mut ran: Vec<BudgetLoader> = Vec::new();
        let outcome = startup_guarded(&cfg, &[], &loaders, |loader| {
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
        // gate selection minus the lazy DirectMap entry.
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
        let mixed = CollectorConfig {
            has_attempt: true,
            has_lifetimes: true,
            lifetimes_cell: "cell".to_string(),
            census_cell: "cell".to_string(),
            ..CollectorConfig::default()
        };
        assert_eq!(
            startup_loaders(&mixed),
            vec![BudgetLoader::Ordinary, BudgetLoader::Lifetimes]
        );
        // Lifetimes without a cell selects nothing.
        let unbound = CollectorConfig {
            has_attempt: false,
            has_lifetimes: true,
            ..CollectorConfig::default()
        };
        assert!(startup_loaders(&unbound).is_empty());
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
        let mut losses: DetailLosses = [1, 2, 4, 8, 16, 32, 64, 128];
        assert_eq!(detail_loss_total(&losses), Some(255));
        assert_eq!(
            detail_reason_known(255, &losses),
            "detail loss 255 (submit_fail=(1) malformed=(2) recursion_missed=(4) size_omitted=(8) duration_omitted=(16) signal_omitted=(32) rejected=(64) write_failed=(128))"
        );
        losses[7] = u64::MAX;
        assert_eq!(detail_loss_total(&losses), None);
    }

    #[test]
    fn detail_unknown_grammar() {
        let got = detail_reason_unknown(
            "drain budget exhausted",
            &["unavailable", "3", "unavailable"].map(String::from),
            &[0, 9, 0, 0, 0],
        );
        assert_eq!(
            got,
            "detail loss unknown (drain budget exhausted; known: submit_fail=(unavailable) malformed=(3) recursion_missed=(unavailable) size_omitted=(0) duration_omitted=(9) signal_omitted=(0) rejected=(0) write_failed=(0))"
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
            tech: GuestType::SevSnp,
            signals: vec!["sev_snp:cc_blob".to_string()],
            asserted: false,
            conflict: String::new(),
        };
        assert_eq!(env_mode_for(&snp), "sev-snp");
        assert_eq!(detection_for(&snp), "kernel_reported");
        let ordinary = GuestInfo {
            tech: GuestType::None,
            signals: Vec::new(),
            asserted: false,
            conflict: String::new(),
        };
        assert_eq!(env_mode_for(&ordinary), "none");
        assert_eq!(detection_for(&ordinary), "kernel_reported");
        let unknown = GuestInfo {
            tech: GuestType::Unknown,
            signals: Vec::new(),
            asserted: false,
            conflict: String::new(),
        };
        assert_eq!(env_mode_for(&unknown), "unknown");
        assert_eq!(detection_for(&unknown), "unverified");
        let conflicted = GuestInfo {
            tech: GuestType::Tdx,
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
        stats_ok(0, 0, 0)
    }

    fn argcnt_final() -> StatsOut {
        stats_ok(9, 9, 0)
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
        kernel.add_stats(stats_ok(0, 0, 0));
    }

    /// A clock that moves 10 ms per read, shared with what spends time.
    struct SharedClock(std::rc::Rc<std::cell::Cell<u64>>);

    impl super::ClockSource for SharedClock {
        fn utc_seconds(&mut self) -> u64 {
            1_798_171_800
        }

        fn now(&mut self) -> u64 {
            self.0.set(self.0.get() + 10_000_000);
            self.0.get()
        }
        fn sleep_ms(&mut self, _ms: i64) {}
    }

    /// How long the recording goes on after a workload that ended at 1 s, in ms,
    /// when the counters say this at each look, the last of them for good.
    fn waited_ms(line: &str, looks: &[(bool, u64, u64, u64)]) -> (u64, usize) {
        use super::super::lifetimes::{
            FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS, LT_CNT_QUARANTINED, LT_CNT_RETURNED_PAGES,
            LT_CNT_SHARED_PAGES, LifetimesCounters, LifetimesKernel, LifetimesPoll,
        };
        use super::super::workload::WorkloadTracker;
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, FixtureDma};
        use crate::platform::outcome::OpOut;
        use std::io::Write as _;
        use std::os::fd::AsRawFd;
        struct Asleep(u64);
        impl super::ClockSource for Asleep {
            fn utc_seconds(&mut self) -> u64 {
                1_798_171_800
            }
            fn now(&mut self) -> u64 {
                self.0
            }
            fn sleep_ms(&mut self, ms: i64) {
                self.0 += ms as u64 * 1_000_000;
            }
        }
        struct Counting<'a>(FixtureLifetimes, &'a [(bool, u64, u64, u64)], usize);
        impl LifetimesKernel for Counting<'_> {
            fn prepare(&mut self, control: &[u8]) -> OpOut {
                self.0.prepare(control)
            }
            fn attach(&mut self) -> OpOut {
                self.0.attach()
            }
            fn control(&mut self, block: &[u8]) -> OpOut {
                self.0.control(block)
            }
            fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
                self.0.poll(timeout_ms)
            }
            fn counters(&mut self) -> LifetimesCounters {
                let (ok, shared, back, failed) = self.1[self.2.min(self.1.len() - 1)];
                self.2 += 1;
                let mut values = vec![0; LIFETIMES_NATIVE_COUNTERS];
                values[LT_CNT_SHARED_PAGES] = shared;
                values[LT_CNT_RETURNED_PAGES] = back;
                values[LT_CNT_QUARANTINED] = failed;
                LifetimesCounters { ok, values }
            }
            fn close(&mut self) -> OpOut {
                self.0.close()
            }
        }
        const END: u64 = 1_000_000_000;
        let (read, mut write) = std::io::pipe().expect("pipe");
        write.write_all(line.as_bytes()).expect("a line");
        drop(write);
        let path = format!("/proc/self/fd/{}", read.as_raw_fd());
        let mut tracker = WorkloadTracker::open(&path, 5_000_000_000).expect("tracker");
        tracker.mark_ready(1);
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.duration_s = 60;
        cfg.has_attempt = false;
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".into();
        let mut collector = Collector::new(cfg);
        collector.session_id = "cap-7-8".into();
        collector.checkpoint_next_ns = u64::MAX;
        collector.set_workload(Some(tracker));
        let quiet = FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]);
        let mut lifetimes = Counting(quiet, looks, 0);
        assert!(lifetimes.prepare(&[0; 48]).ok && lifetimes.attach().ok);
        let ended = collector.poll_loop_with(
            &mut ScriptKernel::new(),
            &mut lifetimes,
            &mut FixtureDma::new(Vec::new(), vec![0; DMA_NATIVE_COUNTERS]),
            &mut Asleep(END),
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        assert_eq!(
            (ended.as_str(), collector.stop_reason.as_str()),
            ("closed", "duration")
        );
        let boundary = collector.workload.as_ref().expect("a workload").boundary();
        ((boundary.active_end_ns - END) / 1_000_000, lifetimes.2)
    }

    #[test]
    fn a_recording_ends_when_all_that_was_shared_is_back() {
        let line = "complete cap-7-8 900 1000000000 exit 0 until-back\n";
        let (open, back) = ((true, 8, 0, 0), (true, 8, 8, 0));
        // Never before 200 ms: a driver can begin late to free.
        assert_eq!(waited_ms(line, &[back]), (200, 1));
        assert_eq!(waited_ms(line, &[open, (true, 8, 4, 0), back]), (400, 3));
        // The time that was asked for is the limit.
        assert_eq!(waited_ms(line, &[open]).0, 5000);
        // Nothing new was shared: older memory can still come back.
        assert_eq!(waited_ms(line, &[(true, 0, 0, 0)]).0, 5000);
        // A failed call or a counter that was not read decides for good.
        assert_eq!(waited_ms(line, &[(true, 8, 8, 1), back]), (5000, 1));
        assert_eq!(waited_ms(line, &[(false, 8, 8, 0), back]), (5000, 1));
        // Who does not ask for it gets the whole time.
        let whole = "complete cap-7-8 900 1000000000 exit 0\n";
        assert_eq!(waited_ms(whole, &[back]), (5000, 0));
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
        // The duration was only a limit.
        assert_eq!(session.requested_duration_ns, None);
        let boundary = session.workload_boundary.expect("workload boundary");
        let receipt = boundary.receipt.expect("receipt admitted");
        // The receipt left after a start that used all but 0.2 s of the duration.
        assert!(receipt.completion_latest_ns - session.window_start_ns >= 9_800_000_000);
        assert!(boundary.follow_up_complete(), "{boundary:?}");
        assert!(session.window_end_ns - receipt.completion_latest_ns >= FOLLOW_UP_NS);
    }

    /// Keeps the ready line.
    #[derive(Clone, Default)]
    struct ReadyLine(std::rc::Rc<std::cell::RefCell<Vec<u8>>>);

    impl std::io::Write for ReadyLine {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl ReadyLine {
        fn session(&self) -> String {
            let line = String::from_utf8(self.0.borrow().clone()).expect("text");
            let id = line.split_once("session=").expect("a ready line").1;
            id.split_whitespace().next().expect("an id").to_string()
        }
    }

    /// Stopped once the recording runs; then what the test wants, at each look.
    struct Stop<F>(u32, F);

    impl<F: FnMut(u32) -> bool> super::SignalSource for Stop<F> {
        fn setup(&mut self) -> OpOut {
            ScriptSignal::new().setup()
        }
        fn check(&mut self) -> super::SignalOut {
            self.0 += 1;
            let pending = self.0 == 2 || self.0 > 2 && (self.1)(self.0);
            let state = if pending { "pending" } else { "none" };
            super::SignalOut {
                state: state.to_string(),
                message: String::new(),
            }
        }
    }

    #[test]
    fn a_stopped_recording_waits_for_the_end_of_its_workload() {
        use super::super::workload::{STOPPED_WAIT_NS, WorkloadTracker};
        use std::io::Write;
        use std::os::fd::AsRawFd;
        #[derive(Clone, Copy, PartialEq, Debug)]
        enum Then {
            Ends,
            Closes,
            StopsAgain,
            Nothing,
        }
        for then in [Then::Ends, Then::Closes, Then::StopsAgain, Then::Nothing] {
            let tmp = TestDir::create("memveil-stopped-workload").expect("mkdtemp");
            let out = format!("{}/cap", tmp.as_str());
            let mut cfg = base_config(&out, 1 << 20);
            cfg.duration_s = 60;
            let time = std::rc::Rc::new(std::cell::Cell::new(1_000_000_000));
            let (read, write) = std::io::pipe().expect("pipe");
            let path = format!("/proc/self/fd/{}", read.as_raw_fd());
            let mut collector = Collector::new(cfg);
            let tracker = WorkloadTracker::open(&path, 2_000_000_000).expect("tracker");
            collector.set_workload(Some(tracker));
            let ready = ReadyLine::default();
            collector.set_ready_out(Box::new(ready.clone()));
            let mut kernel = ScriptKernel::new();
            zeros(&mut kernel, 5, 4);
            kernel.add_poll(timeout_poll(), 5000);
            let (mut write, at) = (Some(write), time.clone());
            let mut signal = Stop(0, |look| {
                if look == 9 && then == Then::Ends {
                    let now = at.get();
                    let id = ready.session();
                    let line = format!("complete {id} {now} {now} signal 2\n");
                    let mut pipe = write.take().expect("a pipe");
                    pipe.write_all(line.as_bytes()).expect("a receipt");
                }
                if look == 9 && then == Then::Closes {
                    write = None;
                }
                look == 9 && then == Then::StopsAgain
            });
            let result = collector.run(
                &mut kernel,
                &mut SharedClock(time),
                &mut signal,
                &mut ScriptWriter::new(),
            );
            assert_eq!(result.end_reason, "signal", "{then:?}");
            let looks = signal.0;
            let session = read_text(&format!("{out}/session.json"));
            let session = crate::model::session::parse_session(session.as_bytes());
            let session = session.expect("session parses");
            let boundary = session.workload_boundary.expect("workload boundary");
            let ended = boundary.receipt.map(|receipt| receipt.ended);
            let signal = crate::model::workload::CommandEnd::Signal(2);
            let want = (then == Then::Ends).then_some(Some(signal));
            assert_eq!(ended, want, "{then:?}");
            let waited = boundary.active_end_ns - boundary.readiness_ns;
            match then {
                Then::Nothing => assert!(waited >= STOPPED_WAIT_NS - 100_000_000, "{waited}"),
                _ => assert!((9..=11).contains(&looks), "{then:?}: {looks}"),
            }
        }
    }

    #[test]
    fn ready_after_arm() {
        // Readiness lands after the copy arm: attach_ns < ready_ns over strictly increasing scripted clock reads.
        let tmp = TestDir::create("memveil-collector-ts").expect("mkdtemp");
        let cfg = CollectorConfig {
            output: format!("{}/cap", tmp.as_str()),
            max_events_bytes: 134217728,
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
        let s = stats_ok(0, 0, 0);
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
            kernel.add_stats_at(channel, stats_ok(0, 0, 0));
        }
        zero_stats(&mut kernel);
        (cfg, kernel)
    }

    #[test]
    fn the_sample_is_set_before_any_probe_records() {
        let tmp = TestDir::create("memveil-collector-ts").expect("mkdtemp");
        for (keeps, want, calls) in [
            (true, "", &["keep 1 of 10", "attach", "gate", "arm"][..]),
            (false, "--one-of: map write denied", &["keep 1 of 10"]),
        ] {
            let (mut cfg, mut kernel) = start_case(&tmp);
            cfg.one_of = Some(10);
            if !keeps {
                kernel.keep_out = OpOut {
                    ok: false,
                    message: "map write denied".to_string(),
                };
            }
            let refusal = Collector::new(cfg).startup(
                &mut kernel,
                &mut ScriptClock::new(),
                &mut ScriptSignal::new(),
                &mut ScriptWriter::new(),
            );
            assert_eq!(refusal, want);
            assert_eq!(kernel.calls, calls);
        }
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
        for (attach, calls, want) in [
            (true, vec!["attach"], "no link"),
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
    fn attached_interval_reason_distinguishes_missing_and_unordered() {
        let mut collector = Collector::new(CollectorConfig::default());
        collector.snapshots_present = true;
        let missing = collector.assemble().expect("assemble");
        assert!(missing.q_aggregate.reason.contains("stamp missing"));
        for end in [10u64, 9u64] {
            collector.attempt_attach_done_ns = 10;
            collector.close_ns = end;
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
        collector.close_ns = 1000000000;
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
        reg.close_ns = 1000000000;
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
            pid: 4242,
            strict,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        for (item, repeat) in stop_batches(0, 3) {
            kernel.add_poll(item, repeat);
        }
        kernel.add_poll(timeout_poll(), 300);
        // Stats order: startup, two drain reads, drain
        // snapshot, confirm final. The final carries the
        // three drained batches (received = delivered) so loss
        // closure holds.
        zeros(&mut kernel, 4, 4);
        kernel.add_stats(stats_ok(3, 3, 0));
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
        assert_eq!(s.stop.drained_records, 3);
        assert!(!s.stop.busy_at_drain);
        assert!(s.stop.counters_valid);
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
        // Neither the gates nor the hooks can be closed: partial with the
        // admission reason; the close is not claimed.
        let tmp = TestDir::create("memveil-stop").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 0,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.shut_out = failed("boom");
        kernel.detach_out = failed("boom");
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
        assert!(result.diagnostic.contains("scripted fault"), "{result:?}");
        assert_eq!(writer.appends, 1);
        assert_eq!(writer.committed_len(), 0);
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.end_reason, "error");
        assert!(s.cap_attempt_trace.reason.contains("capture error"));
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
            pid: 4242,
            has_pool_sample: true,
            pool_root: tmp.as_str().to_string(),
            has_attempt: false,
            census_cell: "none".to_string(),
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
        assert!(session.contains("\"exposure\":{"), "{session}");
        let parsed = parse_session(session.as_bytes()).expect("parses");
        assert!(parsed.has_exposure);
        assert_eq!(parsed.exposure.sources.len(), 3);
        assert_eq!(parsed.exposure.sources[0].source_id, "census.sharing");
        assert_eq!(parsed.exposure.sources[1].source_id, "census.direct-map");
        assert_eq!(parsed.exposure.sources[2].source_id, "census.direct-map");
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
            pid: 4242,
            has_pool_sample: true,
            pool_root: tmp.as_str().to_string(),
            has_attempt: false,
            mapping_cell: "none".to_string(),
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
        assert!(session.contains("\"exposure\":{"), "{session}");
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
        // Nothing attached: no attach/close stamps
        // either (the window block keeps the bounds).
        assert!(
            !parsed
                .evidence
                .iter()
                .any(|item| item.source == "attach_ns" || item.source == "close_ns"),
            "hookless sessions carry no attach stamps"
        );
        let coverage = &parsed.exposure.sources[0];
        assert_eq!(coverage.source_id, "mapping-inventory");
        assert_eq!(coverage.status, "available");
        assert_eq!(coverage.reason, "none");
        assert_eq!(coverage.platform_cell, "none");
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
                pid: 4242,
                has_pool_sample: true,
                pool_root: tmp.as_str().to_string(),
                has_attempt: false,
                mapping_cell: "none".to_string(),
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
    fn mapping_only_dax_listing_records_its_retained_count() {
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
                has_attempt: false,
                mapping_cell: "none".into(),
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
            assert!(capture.integrity_verified);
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
            // A list that could not be read says more than two that are not there.
            let reason = match case {
                "failed" => "quarantined",
                _ => "no-safe-source",
            };
            assert_eq!(source.reason, reason, "{case}");
            assert_eq!(
                sample.counts,
                expected
                    .map(|n| vec![("dax-devices".into(), n)])
                    .unwrap_or_default(),
                "{case}"
            );
            assert_eq!(sample.returned, 0, "{case}: listing is not a mapping fact");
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
                has_attempt: false,
                mapping_cell: "none".into(),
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
            assert!(capture.integrity_verified);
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
            pid: 4242,
            has_pool_sample: true,
            pool_root: tmp.as_str().to_string(),
            has_attempt: false,
            mapping_cell: "none".to_string(),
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
        assert_eq!(coverage.source_id, "mapping-inventory");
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
        let text = crate::render::text::render_text(&report);
        let json = crate::render::json::render_json(&report);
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
        cfg.mapping_cell = "none".to_string();
        cfg.requested = vec!["mapping-inventory".to_string()];
        cfg.has_attempt = false;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.mapping = Some(MappingStored {
            scan: scan(&inputs),
            start_ns: 110,
            end_ns: 150,
            facts: Vec::new(),
            emitted: true,
            residual: "none".to_string(),
        });
        collector.stop_reason = "duration".to_string();
        let session = collector.assemble().expect("assemble");
        // The file says what the report says of a source without event records.
        assert_eq!(session.verdict_name, "complete");
        assert_eq!(session.verdict_loss_bps, Some(0));
        let exposure = session.exposure;
        assert_eq!(exposure.sources[0].status, "available");
        assert!(exposure.samples[0].end_ns < exposure.sources[0].window_end_ns);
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
        let shot = scan(&inputs);
        let facts = project_facts(&shot, 100, 200);
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.mapping = Some(MappingStored {
            scan: shot,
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
        assert_eq!(coverage.source_id, "mapping-inventory");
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
        let shot = scan(&inputs);
        let facts = project_facts(&shot, 100, 200);
        assert!(!facts.is_empty());
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.mapping = Some(MappingStored {
            scan: shot,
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
        collector.stored.last_ts = 50;
        let status = collector.mapping_records(&mut writer);
        assert!(status.is_empty(), "{status}");
        assert_eq!(collector.result_state, "error");
        assert_eq!(collector.fault, "scripted fault");
        assert!(collector.closing_error);
        assert_eq!(collector.stored.next_seq, 0);
        assert_eq!(collector.stored.last_ts, 50);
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
        let shot = scan(&inputs);
        let facts = project_facts(&shot, 100, 200);
        assert_eq!(facts.len(), 3);
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.mapping_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.session_id = "cap-1".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.has_end_cut = true;
        collector.start_vals = vec![0, 0, 0, 0, 0, 0];
        collector.end_vals = vec![5, 500, 5, 500, 0, 0];
        collector.start_pair_ts = 90;
        collector.end_pair_ts = 95;
        collector.mapping = Some(MappingStored {
            scan: shot,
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
            ("late-encoding-refusal", 128, None, true),
            ("large-fatal", 128, Some("fatal"), false),
        ] {
            let path = format!("{}/{}", tmp.as_str(), case);
            let mut writer = ScriptWriter::new();
            assert!(writer.create(&path, 4 << 20).ok);
            let cfg = base_config(&path, 4 << 20);
            let mut c = Collector::new(cfg);
            c.session_id = "cap-bounded".into();
            c.recorded_at = utc_text(1_798_171_800);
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
                let mut event = c.fact_envelope("object-lifetimes:transitions", "fentry_fexit");
                event.seq = seq as u64;
                event.ts_ns = f.observed_end;
                event.fact = f.clone();
                expected.extend(crate::model::encode::encode_event_line(&event).unwrap());
            }
            assert_eq!(expected.len() > 64 * 1024, n == 128);
            assert_eq!(c.stored.next_seq, 0);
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
                assert_eq!(c.stored.next_seq, 0);
                assert_eq!(c.stored.last_ts, 0);
                assert_eq!(c.stored.stream.snapshot().events_bytes, 0);
                assert_eq!(writer.committed_len(), 0);
                assert_eq!(writer.appends, if oversize { 127 } else { 2 });
            } else if fault == Some("fatal") {
                assert_eq!(c.result_state, "unfinalizable");
                assert!(c.lifetimes_resolved.is_some());
            } else {
                assert_eq!(c.lifetimes_resolved.as_ref().unwrap().facts, facts);
                assert_eq!(
                    std::fs::read(format!("{path}/events.ndjson")).unwrap(),
                    expected
                );
                assert_eq!(
                    c.stored.stream.snapshot().events_sha256,
                    crate::platform::hash::sha256_hex(&expected)
                );
                assert_eq!(c.stored.next_seq, n);
                assert_eq!(c.stored.stream.snapshot().line_count, n);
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
        cfg.guest.tech = GuestType::SevSnp;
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
        cfg.guest.tech = GuestType::SevSnp;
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
        let sweep = |marked, at: u64, handle: &str| TraversalRecord {
            outcome: TraversalOutcome {
                counts: ClassCounts {
                    slots_4k: 1000,
                    leaves_2m: 0,
                    leaves_1g: 0,
                    unmapped: 0,
                    marked,
                },
                visited_slots: 1000,
                range_slots: 1000,
                gaps: Vec::new(),
                wall_ms: 1,
                complete: true,
                start_ns: at,
                end_ns: at + 100,
                ..TraversalOutcome::default()
            },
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
            .filter(|e| e.item_type == "object-lifetimes-census-crosscheck")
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
        c.recorded_at = utc_text(1_798_171_800);
        c.stop_reason = "duration".to_string();
        let mut session = c.assemble().expect("close");
        session.integrity = c.stored.stream.snapshot();
        session.commitment = crate::model::integrity::EMPTY_SHA256.to_string();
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
        cfg.guest.tech = GuestType::SevSnp;
        cfg.census_cell = "sev-snp".to_string();
        cfg.direct_map_root = format!("{}/no-such-root", tmp.as_str());
        let mut collector = Collector::new(cfg);
        let result = collector.run_with(
            &mut twin.kernel(),
            &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
            &mut NativeDma::new(),
            &mut twin.clock(),
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        let stored = collector.direct_map.as_ref().expect("both sweeps ran");
        let first = &stored.baseline.as_ref().expect("opening").outcome;
        let last = &stored.close.as_ref().expect("closing").outcome;
        assert!(collector.lifetimes_open_ns != 0, "{}", result.diagnostic);
        assert!(collector.lifetimes_open_ns <= first.start_ns);
        assert!(collector.close_ns <= last.start_ns);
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
        cfg.guest.tech = GuestType::SevSnp;
        cfg.census_cell = "sev-snp".to_string();
        cfg.direct_map_root = format!("{}/no-such-root", tmp.as_str());
        let mut clock = twin.clock();
        let mut kernel = twin.kernel();
        kernel.arrivals = Some((clock.shared_reads.clone(), 0));
        let mut collector = Collector::new(cfg);
        collector.run_with(
            &mut kernel,
            &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
            &mut NativeDma::new(),
            &mut clock,
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        assert!(kernel.arrivals.is_none(), "the gates closed");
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
        cfg.guest.tech = GuestType::SevSnp;
        cfg.duration_s = 1;
        // While recording: two rounds are enough for a hundred records.
        let mut c = Collector::new(cfg.clone());
        c.attach_ns = 1;
        c.checkpoint_next_ns = u64::MAX;
        let mut clock = ScriptClock::new();
        clock.add(1000);
        clock.step = 1000;
        let mut signal = ScriptSignal::new();
        signal.add("none");
        signal.add("none");
        signal.add("pending");
        c.poll_loop_with(
            &mut ScriptKernel::new(),
            &mut fixture(100),
            &mut NativeDma::new(),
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
        cfg.mapping_cell = "none".to_string();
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
        cfg.context_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.context = Some(ContextStored {
            scan: None,
            start_ns: 100,
            end_ns: 200,
            emitted: true,
            residual: "quarantined".to_string(),
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.source_id, "exposure-context");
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
            ContextStored, classify_tick, read_inputs, scan_ticks,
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
        let shot = scan_ticks(&[record], false).expect("scans");
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.context = Some(ContextStored {
            scan: Some(shot),
            start_ns: 100,
            end_ns: 200,
            emitted: false,
            residual: "quarantined".to_string(),
        });
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        assert_eq!(session.exposure.sources.len(), 1);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.source_id, "exposure-context");
        assert_eq!(coverage.status, "unavailable");
        assert_eq!(coverage.reason, "quarantined");
        assert!(session.exposure.samples[0].counts.is_empty());
    }

    #[test]
    fn assemble_context_checkpoint_says_unended() {
        // A checkpoint has no stored scan yet: an unavailable
        // row says so, and no number stands beside it.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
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
    fn swap_counters_are_read_on_every_kind_of_guest() {
        for cell in ["none", "sev-snp", "tdx", "hyper-v"] {
            let mut cfg = base_config("/tmp/x", 1 << 20);
            cfg.context_cell = cell.to_string();
            cfg.context_root = context_fixture("full");
            let mut collector = Collector::new(cfg);
            collector.sample_context_open(&mut ScriptClock::new());
            let pages = collector.context_records[0].swap_pages.expect(cell);
            assert_eq!((pages.into_swap, pages.out_of_swap), (12, 7), "{cell}");
        }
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
        cfg.context_cell = "none".to_string();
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
        // it is a gap of each control).
        collector.maybe_sample_context(3_000_000_000);
        assert_eq!(collector.context_records.len(), 2);
        assert_eq!(collector.context_records[1].tick, 2);
        let mut clock = ScriptClock::new();
        clock.add(4_000_000_000);
        collector.session_id = "cap-1".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.run_context_close(&mut clock);
        let stored = collector.context.as_ref().expect("stored");
        assert_eq!(stored.start_ns, 1_000_000_000);
        assert_eq!(stored.end_ns, 4_000_000_000);
        let shot = stored.scan.as_ref().expect("scan");
        assert_eq!(shot.residual, "no-safe-source");
        assert_eq!(shot.gaps.len(), 4);
        assert!(
            shot.gaps
                .iter()
                .all(|gap| (gap.from_tick, gap.to_tick) == (0, 2))
        );
        assert_eq!(shot.facts.len(), 15);
        assert_eq!(shot.facts[0].observed_start, Some(1_000_000_000));
        assert_eq!(shot.facts[10].observed_start, Some(4_000_000_000));
    }

    #[test]
    fn context_alone_stores_the_block_stack_facts_and_count() {
        use crate::capture::block_facts::BlockReading;
        use crate::capture::collector::script::{ScriptClock, ScriptWriter};
        use crate::platform::block_stack::{BlockStack, Consumer, Protection};
        let tmp = TestDir::create("memveil-context-block").expect("mkdtemp");
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        collector.session_id = "cap-1".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.attach_ns = 1;
        collector.end_ns = 4_000_000_000;
        let mut clock = ScriptClock::new();
        clock.add(1_000_000_000);
        collector.sample_context_open(&mut clock);
        clock.add(4_000_000_000);
        collector.run_context_close(&mut clock);
        collector.context_block.close = Some(BlockReading {
            ts_ns: 4_000_000_000,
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
        let mut below = session.exposure.samples.iter();
        assert!(below.all(|s| !s.sample_id.starts_with("folder-")));
        // This guest has no list of network devices.
        let samples = &session.exposure.samples;
        assert!(samples.iter().all(|s| s.sample_id != "network-bytes"));
        // Nor one of measurements, until there are two.
        assert!(
            samples
                .iter()
                .all(|s| s.sample_id != "disk-tables-measured")
        );
        let list = |loads| crate::platform::dm_ima::Measured {
            first: Some(1),
            loads,
        };
        collector.context_tables =
            [(1_000_000_000, 4), (4_000_000_000, 7)].map(|(ts, loads)| Some((ts, list(loads))));
        let session = collector.assemble().expect("assemble");
        let mut samples = session.exposure.samples.iter();
        let tables = samples.find(|s| s.sample_id == "disk-tables-measured");
        let tables = tables.expect("the tables");
        assert_eq!(tables.counts, [("dm-table-loads".to_string(), 3)]);
        assert_eq!(
            (tables.start_ns, tables.end_ns),
            (1_000_000_000, 4_000_000_000)
        );
    }

    #[test]
    fn the_disks_are_those_of_the_end() {
        use crate::capture::block_facts::{
            BASELINE_ID, CHANGED, READ_AT_START, SAMPLE_ID, START_UNREAD,
        };
        use crate::capture::collector::script::ScriptClock;
        const PROC: &str = "20 1 0:5 / /proc rw shared:1 - proc proc rw\n";
        const DISK: &str = "30 1 8:1 / /data rw shared:2 - ext4 /dev/sda1 rw\n";
        let recorded = |at_start: Option<&str>, at_end: Option<&str>| {
            let root = TestDir::create("memveil-context-disks").expect("mkdtemp");
            let put = |name: &str, text: Option<&str>| {
                let path = root.path().join(name);
                std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
                match text {
                    Some(text) => std::fs::write(path, text).expect("file"),
                    None => drop(std::fs::remove_file(path)),
                }
            };
            put("meta.txt", Some("arch=x86_64\nrelease=7.0.0\neuid=0\n"));
            put("proc/swaps", Some("Filename\tType\tSize\tUsed\tPriority\n"));
            put("proc/self/mountinfo", at_start);
            let mut cfg = base_config("/tmp/x", 1 << 20);
            cfg.context_cell = "none".to_string();
            cfg.context_root = root.as_str().to_string();
            let mut collector = Collector::new(cfg);
            collector.session_id = "cap-1".to_string();
            collector.recorded_at = utc_text(1_798_171_800);
            collector.attach_ns = 1;
            collector.end_ns = 4_500_000_000;
            let mut clock = ScriptClock::new();
            clock.add(1_000_000_000);
            clock.add(4_000_000_000);
            collector.sample_context_open(&mut clock);
            put("proc/self/mountinfo", at_end);
            collector.run_context_close(&mut clock);
            let facts = collector.context_block.facts();
            let kinds: Vec<_> = facts
                .iter()
                .map(|f| (f.operation_id.clone(), f.observed_end))
                .collect();
            collector.context.as_mut().expect("stored").emitted = true;
            let session = collector.assemble().expect("assemble");
            let mut rows = session.exposure.sources.iter();
            let row = rows
                .find(|s| s.source_id == "exposure-context")
                .expect("row");
            assert!(facts.iter().all(|f| f.observed_end < row.window_end_ns));
            let count = |id: &str, key: &str| {
                let mut samples = session.exposure.samples.iter();
                let sample = samples.find(|s| s.sample_id == id)?;
                sample.counts.iter().find(|c| c.0 == key).map(|c| c.1)
            };
            let unknown = |id| count(id, "block-unknown");
            (
                kinds,
                [unknown(BASELINE_ID), unknown(SAMPLE_ID)],
                [CHANGED, READ_AT_START, START_UNREAD].map(|key| count(SAMPLE_ID, key)),
            )
        };
        let mounted = format!("{PROC}{DISK}");
        let one = |when: &str, at| vec![(format!("block-stack-{when}"), at)];
        // The command mounted it, unmounted it, or did nothing.
        assert_eq!(
            recorded(Some(PROC), Some(&mounted)),
            (
                one("close", 4_000_000_000),
                [Some(0), Some(1)],
                [Some(1), None, Some(0)]
            )
        );
        assert_eq!(
            recorded(Some(&mounted), Some(PROC)),
            (vec![], [Some(1), Some(0)], [Some(1), None, Some(0)])
        );
        assert_eq!(
            recorded(Some(&mounted), Some(&mounted)),
            (
                one("close", 4_000_000_000),
                [Some(1), Some(1)],
                [Some(0), None, Some(0)]
            )
        );
        // The end hides its mounts.
        assert_eq!(
            recorded(Some(&mounted), None),
            (
                one("open", 1_000_000_000),
                [None, Some(1)],
                [None, Some(1), None]
            )
        );
        // The start did: nobody knows what the command changed.
        assert_eq!(
            recorded(None, Some(&mounted)),
            (
                one("close", 4_000_000_000),
                [Some(0), Some(1)],
                [Some(0), None, Some(1)]
            )
        );
    }

    #[test]
    fn context_close_advances_past_same_second_tick() {
        // The close sample may land in its predecessor's
        // second: the close tick advances past it so
        // sample handles stay unique, while the observed
        // interval keeps the exact read time.
        use crate::capture::collector::script::ScriptClock;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(1_000_000_000);
        collector.sample_context_open(&mut clock);
        let mut clock = ScriptClock::new();
        clock.add(1_500_000_000);
        collector.session_id = "cap-1".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.run_context_close(&mut clock);
        let stored = collector.context.as_ref().expect("stored");
        let shot = stored.scan.as_ref().expect("scan");
        assert_eq!(shot.residual, "no-safe-source");
        assert_eq!(shot.facts[0].operation_id, "exposure-context-sample-0");
        assert_eq!(shot.facts[0].observed_start, Some(1_000_000_000));
        assert_eq!(shot.facts.len(), 10);
        assert_eq!(shot.facts[5].operation_id, "exposure-context-sample-1");
        assert_eq!(shot.facts[5].observed_start, Some(1_500_000_000));
    }

    #[test]
    fn context_resample_cap_stops_bounded() {
        // Resampling stops once the held samples plus a
        // worst-case resample and close tick would
        // exceed the reader bound: the stop marks
        // bounded and the close sample still fits.
        use crate::capture::exposure_context_scan::{MAX_CONTEXT_SAMPLES, MAX_TICK_SAMPLES};
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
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
        cfg.context_cell = "none".to_string();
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
        cfg.context_cell = "none".to_string();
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
        // A refused scan (a tick recorded twice) stores no scan:
        // emission is vacuous and assembly downgrades to
        // an unavailable/quarantined row instead of
        // claiming or skipping.
        use crate::capture::collector::script::ScriptClock;
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
        cfg.context_root = context_fixture("full");
        let mut collector = Collector::new(cfg);
        let mut clock = ScriptClock::new();
        clock.add(100);
        clock.add(100);
        clock.add(200);
        collector.sample_context_open(&mut clock);
        collector.sample_context_open(&mut clock);
        collector.run_context_close(&mut clock);
        let stored = collector.context.as_ref().expect("stored");
        assert!(stored.scan.is_none());
        assert!(!stored.emitted);
        assert_eq!(stored.residual, "quarantined");
        assert!(collector.context_facts().is_empty());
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
            ContextStored, classify_tick, read_inputs, scan_ticks,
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
        let shot = scan_ticks(&[record], false).expect("scans");
        assert!(!shot.facts.is_empty());
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.context_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.context = Some(ContextStored {
            scan: Some(shot),
            start_ns: 100,
            end_ns: 200,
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
        collector.stored.last_ts = 50;
        let status = collector.context_records(&mut writer);
        assert!(status.is_empty(), "{status}");
        assert_eq!(collector.result_state, "error");
        assert!(collector.closing_error);
        assert_eq!(collector.stored.next_seq, 0);
        assert_eq!(collector.stored.last_ts, 50);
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
            ..Default::default()
        };
        let ordinary = Collector::new(cfg.clone())
            .assemble()
            .expect("ordinary session");
        assert_eq!(ordinary.cap_attempt_trace.status, "partial");
        assert_eq!(
            ordinary.cap_attempt_trace.hooks,
            ["swiotlb:swiotlb_bounced"]
        );
        cfg.has_attempt = false;
        let exposure = Collector::new(cfg)
            .assemble()
            .expect("exposure-only session");
        assert_eq!(exposure.cap_attempt_trace.status, "unavailable");
        assert!(exposure.cap_attempt_trace.hooks.is_empty());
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
        cfg.census_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.stored.attempts = 5;
        collector.pool_final = crate::capture::pools::NormalizedPoolSample {
            pool_id: "default".to_string(),
            has_used_bytes: true,
            used_bytes: 1024,
            has_capacity_bytes: true,
            capacity_bytes: 4096,
            has_unit_bytes: true,
            unit_bytes: 2048,
            ..Default::default()
        };
        let session = collector.assemble().expect("assemble");
        assert!(session.has_exposure);
        let coverage = &session.exposure.sources[0];
        assert_eq!(coverage.status, "partial");
        assert_eq!(coverage.platform_cell, "none");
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
    fn the_counts_at_the_end_have_what_a_sample_left_out() {
        let left = LeftOut {
            maps: 30,
            map_bytes: 1000,
            unmaps: 20,
            ..LeftOut::default()
        };
        for (left_out, want) in [(Some(left), Some([8000, 33, 22])), (None, None)] {
            let mut cfg = base_config("/tmp/x", 1 << 20);
            cfg.census_cell = "none".to_string();
            cfg.has_attempt = true;
            cfg.has_lifecycle = true;
            cfg.one_of = Some(10);
            let mut collector = Collector::new(cfg);
            collector.attach_ns = 100;
            collector.end_ns = 200;
            collector.stored.attempts = 33;
            collector.stored.maps = 3;
            collector.stored.maps_ok = 3;
            collector.stored.unmaps = 2;
            collector.stored.bounced_bytes = 7000;
            collector.left_out = left_out;
            let session = collector.assemble().expect("assemble");
            let count = |name: &str| {
                let mut counts = session.exposure.samples.iter().flat_map(|row| &row.counts);
                counts.find(|(of, _)| of == name).map(|(_, n)| *n)
            };
            let names = ["bounced-bytes", "maps-observed", "unmaps-observed"];
            assert_eq!(names.map(count), want.map_or([None; 3], |n| n.map(Some)));
        }
    }

    #[test]
    fn assemble_sweep_bounced_bytes_need_slot_successes() {
        // Lifecycle ran with two successful slot
        // allocations: bounced bytes sum their sizes, not
        // requested bytes. Overflow latches the sum to
        // unobserved with the overflow flag.
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "none".to_string();
        cfg.has_attempt = true;
        cfg.has_lifecycle = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.stored.attempts = 5;
        collector.stored.maps = 3;
        collector.stored.maps_ok = 2;
        collector.stored.bounced_bytes = 7000;
        let session = collector.assemble().expect("assemble");
        let bytes = &session.exposure.samples[0];
        assert!(
            bytes
                .counts
                .iter()
                .any(|(name, value)| name == "bounced-bytes" && *value == 7000)
        );

        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "none".to_string();
        cfg.has_attempt = true;
        cfg.has_lifecycle = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.stored.attempts = 5;
        collector.stored.maps = 3;
        collector.stored.maps_ok = 2;
        collector.stored.bounced_overflowed = true;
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

    fn pool_collector(pool_root: &str) -> Collector {
        let cfg = CollectorConfig {
            has_pool_sample: true,
            pool_root: pool_root.to_string(),
            ..Default::default()
        };
        let mut coll = Collector::new(cfg);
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
    fn the_time_between_pool_samples_doubles_after_each_4096() {
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let mut coll = pool_collector(&pool_fixture("debugfs-ok"));
        let mut writer = pool_writer(&tmp);
        for (taken, seconds) in [(0, 1), (4094, 1), (4095, 1), (4096, 2), (3 * 4096, 8)] {
            coll.stored.pool_periodic = taken;
            coll.pool_next_ts = 1000000000;
            assert_eq!(drive_tick(&mut coll, &mut writer, 1000000000), "");
            assert_eq!(coll.stored.pool_periodic, taken + 1);
            assert_eq!(coll.pool_next_ts, 1000000000 * (1 + seconds));
        }
        // A day at one second first.
        let (mut coll, mut time) = (pool_collector(""), 0);
        while time < 24 * 3600 * 1_000_000_000 {
            time += coll.pool_interval_ns();
            coll.stored.pool_periodic += 1;
        }
        assert_eq!(coll.stored.pool_periodic, 17944);
    }

    #[test]
    fn the_session_names_both_times_between_pool_samples() {
        let mut coll = pool_collector(&pool_fixture("debugfs-ok"));
        coll.stored.pool_ok = true;
        for (taken, want) in [
            (7, "plus 7 periodic samples (every 1 s)"),
            (
                9000,
                "plus 9000 periodic samples (every 1 s at first, every 4 s at the end)",
            ),
        ] {
            coll.stored.pool_periodic = taken;
            let reason = coll.assemble().expect("assemble").cap_pool_stats.reason;
            assert!(reason.ends_with(want), "{reason}");
        }
    }

    #[test]
    fn an_untracked_peak_is_not_a_read_failure() {
        let mut coll = pool_collector(&pool_fixture("debugfs-ok"));
        coll.stored.pool_ok = true;
        let sample = |reason: &str| crate::capture::pools::NormalizedPoolSample {
            reason: reason.into(),
            ..Default::default()
        };
        coll.note_pool_reason(&sample("untracked"));
        let reason = coll.assemble().expect("assemble").cap_pool_stats.reason;
        assert!(reason.contains("peak not measured"), "{reason}");
        assert!(!reason.contains("read failure"), "{reason}");
        // Nor is a peak that a locked down kernel keeps to itself.
        let mut refused = pool_collector(&pool_fixture("debugfs-ok"));
        refused.stored.pool_ok = true;
        refused.note_pool_reason(&crate::capture::pools::NormalizedPoolSample {
            has_used_bytes: true,
            has_capacity_bytes: true,
            ..sample("denied")
        });
        let (next, _) = refused.sample_pool_now(&mut ScriptClock::new());
        assert!(next.has_used_bytes && !next.has_hiwater_bytes);
        let reason = refused.assemble().expect("assemble").cap_pool_stats.reason;
        assert!(reason.contains("does not let it be read"), "{reason}");
        assert!(!reason.contains("read failure"), "{reason}");
        // A real failure after it is still named.
        coll.note_pool_reason(&sample("denied"));
        let reason = coll.assemble().expect("assemble").cap_pool_stats.reason;
        assert!(reason.contains("first read failure: denied"), "{reason}");
        assert!(!reason.contains("peak not measured"), "{reason}");
    }

    /// A recording of `count` attempts that writes in blocks, then a signal
    /// after `quiet` looks for one.
    fn run_blocks(count: u64, quiet: usize) -> CaseOut {
        run_blocks_after(count, quiet, false)
    }

    fn run_blocks_after(count: u64, quiet: usize, pool: bool) -> CaseOut {
        let tmp = TestDir::create("memveil-blocks").expect("mkdtemp");
        let record = |seq| attempt_payload(seq, 1_000_000 + seq, 64, "dev");
        let bytes = count * 64;
        let opts = RunOpts {
            channels: if pool { 3 } else { 1 },
            blocks: Some(quiet),
            pool,
            timeouts: 200,
            ..RunOpts::default()
        };
        run_case(
            tmp.as_str(),
            (1..=count).map(record).collect(),
            cut(count, bytes, 0, 0),
            zero_cut(),
            0,
            zero_cut(),
            0,
            &opts,
        )
    }

    #[test]
    fn a_flood_is_written_in_blocks() {
        let c = run_blocks(3000, 17);
        assert_eq!(c.end_reason, "signal");
        assert_eq!(c.events.matches("bounce_attempt").count(), 3000);
        // One write for each 64 KiB, not one for each record.
        let blocks = c.events.len().div_ceil(BLOCK_BYTES) as i64;
        assert!((2..=blocks).contains(&c.flushes), "{}", c.flushes);
        // Once a block, and once for each wait that brought nothing.
        assert_eq!(c.signal_checks, 18);
        // By time only, so none after the first.
        assert_eq!(c.checkpoints, 1);
    }

    #[test]
    fn a_line_waits_a_tenth_of_a_second_at_most() {
        let c = run_blocks(1, 3);
        // The record, the rest of its tenth of a second, and a whole wait.
        assert_eq!(c.poll_timeouts[..3], [100, 100, 100]);
        assert_eq!(c.flushes, 1);
        assert_eq!(c.events.matches("bounce_attempt").count(), 1);
    }

    #[test]
    fn a_block_that_cannot_be_written_is_lost_whole_and_counted() {
        // The first write is the checkpoint, the next ones are blocks: the last
        // lines go after a tenth of a second.
        for (fail_from, count, pool) in [(2, 100, false), (3, 300, false), (3, 100, true)] {
            let _armed = arm(FaultPlan {
                pwrite_fail_from: Some(fail_from),
                pwrite_fail_errno: libc::ENOSPC,
                pwrite_fail_tags: vec!["events.ndjson"],
                ..FaultPlan::default()
            });
            let c = run_blocks_after(count, 17, pool);
            assert_eq!(
                (c.end_reason.as_str(), c.outcome.as_str()),
                ("error", "error")
            );
            assert_eq!(
                c.diagnostic,
                "cannot write the event file: No space left on device (os error 28); \
                 what was recorded before is saved"
            );
            assert!(c.session.contains("No space left on device"));
            let read = parse_session(c.session.as_bytes()).expect("the reader takes it");
            assert_ne!(read.q_correlation.status, "complete_for_scope");
            let stored = c.events.matches("bounce_attempt").count();
            assert_eq!(stored > 0, fail_from == 3 && !pool);
            let lost = c.session.split("write_failed=(").nth(1).expect("the loss");
            let lost = lost.split(')').next().expect("a number");
            let lost: usize = lost.parse().expect("a number");
            assert!(lost > 0);
            assert_eq!(stored + lost, count as usize);
        }
    }

    #[test]
    fn checkpoint_cadence_and_failure_counter() {
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 35,
            output: format!("{}/checkpoint-cadence", tmp.as_str()),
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
        writer.checkpoint_fails = 2..3;
        let mut collector = Collector::new(cfg);
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.outcome, "finalized");
        // After 0, 1, 2, 4, 8, 16 and 26 s.
        assert_eq!(writer.checkpoint_calls, 7);
        let first = parse_session(&writer.first_checkpoint).expect("first");
        let last = parse_session(&writer.last_checkpoint).expect("last");
        assert_eq!(first.integrity.line_count, 0);
        assert_eq!(first.checkpoint_generation, 1);
        assert_eq!(last.checkpoint_generation, 7);
        assert_eq!(last.window_end_ns - first.window_end_ns, 26000000000);
        assert_eq!(last.stop.checkpoint_failures, 1);
        let final_text = read_text(&format!("{}/checkpoint-cadence/session.json", tmp.as_str()));
        let final_parsed = parse_session(final_text.as_bytes()).expect("final");
        assert_eq!(final_parsed.stop.checkpoint_failures, 1);
    }

    #[test]
    fn two_failed_checkpoints_in_a_row_end_the_recording() {
        let tmp = TestDir::create("memveil-pool-timer").expect("mkdtemp");
        let mut run = QRun::base("checkpoints");
        run.polls = vec![(timeout_poll(), 300)];
        run.clock_step = 500_000_000;
        let mut cfg = run.config(&tmp);
        cfg.duration_s = 60;
        let mut writer = ScriptWriter::new();
        writer.checkpoint_fails = 3..100;
        let result = Collector::new(cfg).run(
            &mut run.kernel(),
            &mut run.clock(),
            &mut ScriptSignal::new(),
            &mut writer,
        );
        assert_eq!(writer.checkpoint_calls, 4);
        assert_eq!(result.exit_code, EXIT_ERROR);
        assert_eq!(result.outcome, "error");
        assert_eq!(
            result.diagnostic,
            "two checkpoints in a row failed: scripted checkpoint failure; \
             what was recorded before is saved"
        );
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
        cfg.census_cell = "none".to_string();
        cfg.has_attempt = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.stored.attempts = 5;
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        let snap = parse_session(&writer.last_checkpoint).expect("checkpoint parses");
        assert!(!snap.finalized());
        assert!(snap.has_exposure);
        assert_eq!(snap.exposure.sources.len(), 1);
        let source = &snap.exposure.sources[0];
        assert_eq!(source.source_id, "census.sharing");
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
    fn a_recording_names_what_was_asked_for_and_what_ran() {
        let mut cfg = base_config("cap", 1 << 20);
        cfg.duration_s = 7;
        cfg.requested = vec![CAP_COPY_ACTUAL.to_string(), CAP_CENSUS.to_string()];
        cfg.census_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        let names = |c: &mut Collector| {
            let list = c.recorded_sources().into_iter();
            let list = list.map(|source| (source.name, source.requested, source.ran));
            list.collect::<Vec<_>>()
        };
        let row = |name: &str, requested, ran| (name.to_string(), requested, ran);
        let attempts = row(CAP_ATTEMPT_TRACE, false, true);
        let want = [
            attempts,
            row(CAP_COPY_ACTUAL, true, false),
            row(CAP_CENSUS, true, true),
        ];
        assert_eq!(names(&mut collector), want);
        let asked = |c: &mut Collector| c.assemble().expect("assemble").requested_duration_ns;
        assert_eq!(asked(&mut collector), Some(7_000_000_000));
        // Every field that starts a source has its name in the list.
        for (at, name) in source_names().enumerate() {
            let mut cfg = base_config("cap", 1 << 20);
            (cfg.has_attempt, cfg.has_callers) = (at == 0, at == 3);
            (cfg.has_lifetimes, cfg.has_dma) = (at == 5, at == 6);
            (cfg.lifetimes_cell, cfg.dma_cell) = ("c".to_string(), "c".to_string());
            (cfg.has_lifecycle, cfg.has_copy) = (at == 1, at == 2);
            let cell = |nth| if at == nth { "c" } else { "" }.to_string();
            (cfg.census_cell, cfg.mapping_cell) = (cell(4), cell(7));
            cfg.context_cell = cell(8);
            cfg.writeback_cell = cell(9);
            let mut collector = Collector::new(cfg);
            collector.set_callers(Box::new(super::callers_tests::ScriptCallers::default()));
            collector.set_writeback(Box::new(
                super::writeback_record_tests::ScriptWriteback::default(),
            ));
            assert_eq!(names(&mut collector), [row(name, false, true)]);
        }
    }

    #[test]
    fn a_checkpoint_of_every_kind_recovers() {
        // A checkpoint is sealed too, or the reader refuses the recording.
        use crate::capture::reader::{default_limits, read_capture};
        use std::os::fd::AsRawFd;
        let cell = || "none".to_string();
        let mapping_context: &[&str] = &["mapping-inventory", "exposure-context"];
        let cases: [(&str, &[&str]); 11] = [
            ("census", &["census.sharing"]),
            ("mapping", &["mapping-inventory"]),
            ("context", &["exposure-context"]),
            ("mapping context", mapping_context),
            ("attempt mapping context", mapping_context),
            ("object-lifetimes", &["object-lifetimes"]),
            ("dma", &["dma-paths"]),
            ("attempt", &[]),
            ("attempt filter", &[]),
            // The workload boundary is written only at the end.
            ("attempt workload", &[]),
            ("object-lifetimes workload", &["object-lifetimes"]),
        ];
        // The readiness checkpoint has no line yet, a later one has. The
        // third form also has a fact of the first source.
        for ((selected, sources), lines) in cases.into_iter().flat_map(|case| {
            let most = if case.1.is_empty() { 1 } else { 2 };
            (0..=most).map(move |lines| (case, lines as u64))
        }) {
            let what = format!("{selected}, {lines} lines");
            let tmp = TestDir::create("memveil-killed").expect("mkdtemp");
            let path = format!("{}/cap", tmp.as_str());
            let mut cfg = base_config(&path, 1 << 20);
            let has = |word: &str| selected.split(' ').any(|part| part == word);
            cfg.has_attempt = has("attempt");
            if has("filter") {
                cfg.has_device_filter = true;
                cfg.device_filter = "virtio0".to_string();
            }
            for (word, slot) in [
                ("census", &mut cfg.census_cell),
                ("mapping", &mut cfg.mapping_cell),
                ("context", &mut cfg.context_cell),
                ("object-lifetimes", &mut cfg.lifetimes_cell),
                ("dma", &mut cfg.dma_cell),
            ] {
                if has(word) {
                    *slot = cell();
                }
            }
            cfg.has_lifetimes = has("object-lifetimes");
            cfg.has_dma = has("dma");
            let mut collector = Collector::new(cfg);
            collector.attach_ns = 100;
            collector.session_id = "cap-100-4242".to_string();
            collector.recorded_at = utc_text(1_798_171_800);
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
                (fact.observed_start, fact.observed_end) = (Some(500), 600);
                if sources[0] == "exposure-context" {
                    fact.bytes = None;
                    fact.bytes_reason = crate::model::exposure::LENGTH_NONE.to_string();
                }
                let line =
                    collector.fact_event(&fact, 600, "exposure-context:snapshot", "snapshot");
                let line = line.expect("fact line");
                assert!(writer.append(&line).ok, "{what}");
                collector.account_line(&line, "exposure_fact");
                collector.stored.last_ts = 600;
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
            let session = parse_session(&saved).expect("parses");
            // The file goes on; what the reader recovers was cut off.
            let ends = [&session.end_reason, &reader.session.end_reason];
            assert_eq!(ends, ["in_progress", "cut_off"], "{what}");
            // Only a finished recording has compared the calls.
            assert_eq!(session.exposure.sharing, None, "{what}");
            let rows = &session.exposure.sources;
            let ids: Vec<&str> = rows.iter().map(|row| row.source_id.as_str()).collect();
            assert_eq!(ids, sources, "{what}");
            for row in rows {
                if !["mapping-inventory", "exposure-context"].contains(&row.source_id.as_str()) {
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

    /// A recording of sharing calls, one each nanosecond from 150 on.
    fn sharing_calls(path: &str, count: u64) -> Collector {
        let mut cfg = base_config(path, 1 << 30);
        cfg.has_attempt = false;
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".to_string();
        cfg.guest.tech = GuestType::SevSnp;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        share(&mut collector, 0..count, |call| call + 1);
        collector
    }

    fn share(collector: &mut Collector, calls: std::ops::Range<u64>, token: fn(u64) -> u64) {
        use memveil_ebpf_common::{Lifetime, MV_LT_CREATED, MV_LT_DIR_SHARE, encode_lifetime};
        for call in calls {
            let raw = encode_lifetime(&Lifetime {
                epoch: 1,
                transition: MV_LT_CREATED,
                dir: MV_LT_DIR_SHARE,
                seq: call,
                entry_ns: 150 + call,
                exit_ns: 151 + call,
                token: token(call),
                generation: 1,
                pages: 1,
                result: 0,
                start_page: 0x47000 + call,
                stack: 0,
            });
            let seen = collector.lifetimes_data.consume(&raw, 1);
            assert!(seen == crate::capture::lifetimes::Consumed::Observation);
        }
    }

    /// The ids of the sharing calls that a reader finds.
    fn stored_calls(path: &str, cut_off: bool) -> (Session, Vec<String>) {
        use crate::capture::reader::{default_limits, read_capture};
        let mut reader = read_capture(path, cut_off, default_limits()).expect("read");
        let mut ids = Vec::new();
        while reader.has_more().expect("more") {
            let event = reader.next_event().expect("event");
            ids.push(event.fact.evidence_id.clone());
        }
        (reader.session.clone(), ids)
    }

    #[test]
    fn a_killed_recording_has_its_sharing_calls_and_a_finished_one_has_each_once() {
        let tmp = TestDir::create("memveil-saved-calls").expect("mkdtemp");
        for killed in [true, false] {
            let path = format!("{}/{killed}", tmp.as_str());
            let mut collector = sharing_calls(&path, 3);
            let mut writer = ScriptWriter::new();
            assert!(writer.create(&path, 1 << 30).ok);
            assert_eq!(collector.checkpoint(&mut writer, 1000), "");
            share(&mut collector, 3..5, |call| call + 1);
            assert_eq!(collector.checkpoint(&mut writer, 2000), "");
            // Nothing new: nothing is written.
            assert_eq!(collector.checkpoint(&mut writer, 3000), "");
            let all: Vec<String> = (0..7)
                .map(|call| format!("lt-{}-1-{call}", call + 1))
                .collect();
            share(&mut collector, 5..7, |call| call + 1);
            if killed {
                drop(writer);
                let (session, ids) = stored_calls(&path, true);
                assert_eq!(ids, all[..5]);
                let gaps = crate::model::session::gap_lines(&session.evidence);
                assert_eq!(
                    gaps,
                    ["the list of shared objects is not in this recording; each of their calls is"]
                );
                continue;
            }
            collector.lifetimes_done = true;
            collector.latch("duration".to_string());
            collector.resolve_lifetimes();
            collector.emit_lifetimes_facts(&mut writer);
            let result = collector.finish(&mut ScriptClock::new(), &mut writer);
            assert_eq!(result.outcome, "finalized", "{}", result.diagnostic);
            let (session, ids) = stored_calls(&path, false);
            assert_eq!(ids, all);
            assert_eq!(session.exposure.objects.len(), 7);
            assert_eq!(session.exposure.objects[0].state_evidence, all[..1]);
        }
    }

    #[test]
    fn a_killed_recording_counts_the_sharing_calls_that_it_could_not_save() {
        let tmp = TestDir::create("memveil-unsaved-calls").expect("mkdtemp");
        let path = format!("{}/cap", tmp.as_str());
        let mut collector = sharing_calls(&path, 3);
        let mut writer = ScriptWriter::new();
        assert!(writer.create(&path, 1 << 30).ok);
        assert_eq!(collector.checkpoint(&mut writer, 1000), "");
        share(&mut collector, 3..5, |call| call + 1);
        writer.append_faults.push(AppendFault {
            at: 5,
            kind: "io".to_string(),
        });
        assert_eq!(collector.checkpoint(&mut writer, 2000), "");
        drop(writer);
        let (session, ids) = stored_calls(&path, true);
        assert_eq!(ids.len(), 3);
        let source = &session.exposure.sources[0];
        assert_eq!(
            (source.status.as_str(), source.quality[1].loss),
            ("partial", None)
        );
        assert_eq!(
            crate::model::session::gap_lines(&session.evidence),
            [
                "the list of shared objects is not in this recording, nor are the last 2 of their calls"
            ]
        );
    }

    #[test]
    fn a_checkpoint_says_what_only_the_end_writes() {
        let tmp = TestDir::create("memveil-unsaved").expect("mkdtemp");
        let path = format!("{}/cap", tmp.as_str());
        let mut collector = sharing_calls(&path, 0);
        collector.cfg.lifetimes_cell = String::new();
        collector.cfg.has_dma = true;
        for cell in [
            &mut collector.cfg.dma_cell,
            &mut collector.cfg.mapping_cell,
            &mut collector.cfg.context_cell,
        ] {
            *cell = "sev-snp".to_string();
        }
        let mut writer = ScriptWriter::new();
        assert!(writer.create(&path, 1 << 20).ok);
        assert_eq!(collector.checkpoint(&mut writer, 1000), "");
        drop(writer);
        let (session, _) = stored_calls(&path, true);
        let said = crate::model::session::gap_lines(&session.evidence);
        let names = ["dma-paths", "mapping-inventory", "exposure-context"];
        let want = names.map(|name| {
            format!("{name}: saved only when a recording ends, and this one was cut off")
        });
        assert_eq!(said, want);
    }

    #[test]
    fn a_session_that_its_reader_refuses_goes_without_its_objects() {
        let tmp = TestDir::create("memveil-readable").expect("mkdtemp");
        let path = format!("{}/cap", tmp.as_str());
        let mut collector = sharing_calls(&path, 65_536);
        collector.lifetimes_done = true;
        collector.latch("duration".to_string());
        // Every call is stored, and the session of all objects has 20 MB.
        let mut writer = ScriptWriter::new();
        assert!(writer.create(&path, 1 << 30).ok);
        collector.resolve_lifetimes();
        collector.emit_lifetimes_facts(&mut writer);
        let result = collector.finish(&mut ScriptClock::new(), &mut writer);
        assert_eq!(result.outcome, "finalized", "{}", result.diagnostic);
        let (session, ids) = stored_calls(&path, false);
        assert_eq!(ids.len(), 65_536);
        assert!(session.exposure.objects.is_empty());
        assert_eq!(
            crate::model::session::gap_lines(&session.evidence),
            ["the list of shared objects is not in this recording; each of their calls is"]
        );
        // One that cannot be read without them either is not finished.
        let path = format!("{}/broken", tmp.as_str());
        let mut collector = sharing_calls(&path, 0);
        collector.session_id = String::new();
        let mut writer = ScriptWriter::new();
        assert!(writer.create(&path, 1 << 20).ok);
        let result = collector.finish(&mut ScriptClock::new(), &mut writer);
        assert_eq!(
            (result.exit_code, result.outcome.as_str()),
            (EXIT_ERROR, "unfinalizable")
        );
        assert!(
            result
                .diagnostic
                .starts_with("memveil cannot read its own session back: ")
        );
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
        cfg.guest.tech = GuestType::SevSnp;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.lifetimes_data.consume(
            &encode_lifetime(&Lifetime {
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
            }),
            1,
        );
        let mut writer = ScriptWriter::new();
        let made = writer.create(&collector.cfg.output.clone(), 1 << 20);
        assert!(made.ok);
        let note = collector.checkpoint(&mut writer, 1000);
        assert_eq!(note, "");
        assert!(!collector.assembling_checkpoint);
        let snap = parse_session(&writer.last_checkpoint).expect("checkpoint parses");
        assert!(!snap.finalized());
        let row = snap
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "object-lifetimes")
            .expect("object-lifetimes row");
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
        cfg.census_cell = "none".to_string();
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
        cfg.census_cell = "none".to_string();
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
                        marked: 0,
                    },
                    visited_slots: 1039,
                    range_slots: 1039,
                    gaps: Vec::new(),
                    wall_ms: 3,
                    complete: true,
                    start_ns: 100,
                    end_ns: 3_000_100,
                    ..TraversalOutcome::default()
                },
                platform_cell: "none".to_string(),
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
            .find(|source| source.source_id == "census.direct-map")
            .expect("baseline row");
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
        cfg.census_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.direct_map = Some(DirectMapStored {
            baseline: None,
            close: Some(TraversalRecord {
                outcome: TraversalOutcome::refused("quarantined", 100, 200),
                platform_cell: "none".to_string(),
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
                .all(|source| source.source_id != "census.direct-map"),
            "open window withholds the close row"
        );
        collector.end_ns = 200;
        let session = collector.assemble().expect("assemble");
        assert!(
            session
                .exposure
                .sources
                .iter()
                .any(|source| source.source_id == "census.direct-map"),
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
        cfg.census_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.direct_map = Some(DirectMapStored {
            baseline: Some(TraversalRecord {
                outcome: TraversalOutcome {
                    counts: ClassCounts {
                        slots_4k: 10,
                        leaves_2m: 2,
                        leaves_1g: 0,
                        unmapped: 5,
                        marked: 0,
                    },
                    visited_slots: 1039,
                    range_slots: 1039,
                    gaps: Vec::new(),
                    wall_ms: 3,
                    complete: true,
                    start_ns: 100,
                    end_ns: 3_000_100,
                    ..TraversalOutcome::default()
                },
                platform_cell: "none".to_string(),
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
            .find(|source| source.source_id == "census.direct-map")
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
        cfg.census_cell = "none".to_string();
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
            snap.window_end_ns > sample.end_ns,
            "checkpoint horizon {} predates baseline end {}",
            snap.window_end_ns,
            sample.end_ns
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
        cfg.census_cell = "none".to_string();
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
        cfg.census_cell = "none".to_string();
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

    type Order = std::rc::Rc<std::cell::RefCell<Vec<String>>>;

    /// A source that notes its calls in an order shared with the ready line.
    struct Noted<T>(T, &'static str, Order);

    impl<T> Noted<T> {
        fn note(&self, what: &str) {
            self.2.borrow_mut().push(format!("{}:{what}", self.1));
        }
    }

    macro_rules! noted_source {
        ($module:ident, $source:ident, $fixture:ident, $poll:ident, $counters:ident) => {
            impl crate::capture::$module::$source for Noted<crate::capture::$module::$fixture> {
                fn prepare(&mut self, control: &[u8]) -> OpOut {
                    self.0.prepare(control)
                }
                fn attach(&mut self) -> OpOut {
                    self.note("attach");
                    self.0.attach()
                }
                fn control(&mut self, value: &[u8]) -> OpOut {
                    self.note("control");
                    self.0.control(value)
                }
                fn poll(&mut self, timeout_ms: i64) -> crate::capture::$module::$poll {
                    self.0.poll(timeout_ms)
                }
                fn counters(&mut self) -> crate::capture::$module::$counters {
                    self.0.counters()
                }
                fn close(&mut self) -> OpOut {
                    self.0.close()
                }
            }
        };
    }
    noted_source!(
        lifetimes,
        LifetimesKernel,
        FixtureLifetimes,
        LifetimesPoll,
        LifetimesCounters
    );
    noted_source!(dma, DmaKernel, FixtureDma, DmaPoll, DmaCounters);

    /// Notes each write of the ready line.
    struct NotedReady(Order);

    impl std::io::Write for NotedReady {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.borrow_mut().push("ready".to_string());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Record attempts, lifetimes and DMA for a second; the order of calls.
    fn run_three_sources(
        writer: &mut ScriptWriter,
        change: impl FnOnce(&mut CollectorConfig, &mut ScriptKernel),
    ) -> (super::RunResult, Vec<String>, ScriptKernel) {
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, FixtureDma};
        use crate::capture::lifetimes::{
            FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS, LT_CNT_EMITTED,
        };
        use memveil_ebpf_common::{Lifetime, MV_LT_DIR_SHARE, MV_LT_LIVE};
        let tmp = TestDir::create("memveil-three-sources").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/cap", tmp.as_str()), 1 << 27);
        cfg.duration_s = 1;
        cfg.has_lifetimes = true;
        cfg.lifetimes_cell = "sev-snp".to_string();
        cfg.guest.tech = GuestType::SevSnp;
        cfg.has_dma = true;
        cfg.dma_cell = "sev-snp".to_string();
        let order = Order::default();
        let mut kernel = ScriptKernel::new();
        let gate = order.clone();
        kernel.on_gate = Some(Box::new(move || {
            gate.borrow_mut().push("kernel:gate".to_string());
        }));
        zeros(&mut kernel, 5, 4);
        kernel.add_poll(timeout_poll(), 2000);
        change(&mut cfg, &mut kernel);
        // One share, so that closing this source writes a line.
        let share = Lifetime {
            transition: MV_LT_LIVE,
            dir: MV_LT_DIR_SHARE,
            entry_ns: 200_000_000,
            exit_ns: 200_000_100,
            token: 7,
            generation: 1,
            pages: 3,
            start_page: 0x47000,
            seq: 0,
            epoch: 0,
            result: 0,
            stack: 0,
        };
        let mut counters = vec![0; LIFETIMES_NATIVE_COUNTERS];
        counters[LT_CNT_EMITTED] = 1;
        let mut lifetimes = Noted(
            FixtureLifetimes::new_relative(vec![share], counters),
            "lifetimes",
            order.clone(),
        );
        let mut dma = Noted(
            FixtureDma::new(Vec::new(), vec![0; DMA_NATIVE_COUNTERS]),
            "dma",
            order.clone(),
        );
        let mut clock = ScriptClock::new();
        clock.add(1_000_000_000);
        clock.step = 100_000_000;
        let mut collector = Collector::new(cfg);
        collector.set_ready_out(Box::new(NotedReady(order.clone())));
        let result = collector.run_with(
            &mut kernel,
            &mut lifetimes,
            &mut dma,
            &mut clock,
            &mut ScriptSignal::new(),
            writer,
        );
        let order = order.borrow().clone();
        (result, order, kernel)
    }

    #[test]
    fn ready_comes_after_every_selected_source() {
        let (result, order, _) = run_three_sources(&mut ScriptWriter::new(), |_, _| ());
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        let at = |what: &str| order.iter().position(|call| call == what);
        let ready = at("ready").expect("a ready line");
        let gate = at("kernel:gate").expect("the gate opened");
        assert!(gate < ready, "{order:?}");
        for source in ["lifetimes", "dma"] {
            let attach = at(&format!("{source}:attach")).expect("attached");
            let open = order[attach..ready.max(attach)]
                .iter()
                .any(|call| *call == format!("{source}:control"));
            assert!(open, "{source} attached and opened before ready: {order:?}");
        }
    }

    #[test]
    fn a_write_error_at_the_end_comes_after_the_end_of_every_source() {
        // The first line is the share, written before the attempt probes close.
        let mut writer = ScriptWriter::new();
        writer.append_faults.push(AppendFault {
            at: 1,
            kind: "fatal".to_string(),
        });
        let (result, order, kernel) = run_three_sources(&mut writer, |_, _| ());
        assert_eq!(result.exit_code, 1, "{}", result.diagnostic);
        assert_eq!(result.outcome, "unfinalizable");
        assert_eq!(writer.discards, 1);
        assert_eq!(kernel.calls, ["attach", "gate", "shut", "note"]);
        let ready = order.iter().position(|call| call == "ready");
        for source in ["lifetimes:control", "dma:control"] {
            let mut after = order[ready.expect("ready")..].iter();
            assert!(after.any(|call| call == source), "{order:?}");
        }
    }

    /// The sweep of `census` comes last, but not after an error.
    #[test]
    fn a_full_disk_at_the_end_leaves_no_source_open() {
        for census in [false, true] {
            let mut writer = ScriptWriter::new();
            // The first line is the share, stored at a checkpoint.
            writer.append_faults.push(AppendFault {
                at: 2,
                kind: "io".to_string(),
            });
            let (result, order, _) = run_three_sources(&mut writer, |cfg, kernel| {
                if census {
                    cfg.census_cell = "sev-snp".to_string();
                }
                kernel.at_shut = vec![record_batch(0, 1_500_000_000, 64)];
            });
            assert_eq!(result.exit_code, 1, "{result:?}");
            assert!(result.diagnostic.contains("scripted fault"), "{result:?}");
            let gate = order.iter().rposition(|call| call == "kernel:gate");
            for source in ["lifetimes:control", "dma:control"] {
                let mut after = order[gate.expect("gate")..].iter();
                assert!(after.any(|call| call == source), "{census}: {order:?}");
            }
        }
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
        let combined: [fn(&mut CollectorConfig); 3] = [
            |cfg| cfg.has_attempt = true,
            |cfg| cfg.has_lifetimes = true,
            |cfg| cfg.has_dma = true,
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
                        marked: 0,
                    },
                    visited_slots: 1_048_576,
                    range_slots: 1_310_720,
                    gaps,
                    wall_ms: 40,
                    complete: false,
                    start_ns: 100,
                    end_ns: 40_000_100,
                    ..TraversalOutcome::default()
                },
                platform_cell: "none".to_string(),
                evidence_id: handle.to_string(),
                gap_evidence,
            }
        }
        let mut cfg = base_config("/tmp/x", 1 << 20);
        cfg.census_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.stop_reason = "duration".to_string();
        // The second sweep is later than the first.
        let mut close = heavy(TRAVERSAL_CLOSE_HANDLE);
        close.outcome.start_ns += 50_000_000;
        close.outcome.end_ns += 50_000_000;
        collector.direct_map = Some(DirectMapStored {
            baseline: Some(heavy(TRAVERSAL_BASELINE_HANDLE)),
            close: Some(close),
        });
        let mut session = collector.assemble().expect("assemble");
        session.integrity = collector.stored.stream.snapshot();
        session.commitment = crate::model::integrity::EMPTY_SHA256.to_string();
        let encoded = encode_session(&session).expect("encode");
        let replay = parse_session(encoded.as_bytes()).expect("gap-heavy session replays");
        assert!(replay.evidence.len() <= 64);
        let rows: Vec<_> = replay
            .exposure
            .sources
            .iter()
            .filter(|source| source.source_id == "census.direct-map")
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.status == "partial"));
    }

    #[test]
    fn evaluate_bridge_overflow_unfinalizable() {
        // A delivered-plus-malformed sum past u64::MAX fails the
        // run closed ("unfinalizable") instead of trapping.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.has_final_stats = true;
        collector.stats_start = stats_ok(0, 0, 0);
        collector.stats_final = stats_ok(u64::MAX, u64::MAX, 1);
        collector.stored.records = u64::MAX;
        assert_eq!(collector.evaluate(), "unfinalizable");
    }

    #[test]
    fn submit_fail_total_checked() {
        // The cross-channel submit_fail sum refuses to wrap:
        // None on overflow, Some otherwise.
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
            &[(); 3].map(|()| big.clone()),
            &[u64::MAX; 5],
        );
        assert!(reason.chars().count() <= super::DETAIL_REASON_MAX_CHARS);
        assert!(reason.starts_with("detail loss unknown (reason too long; known: "));
        assert!(reason.ends_with(')'));
    }

    #[test]
    fn liveness_attempt_transport_ignores_other_channels() {
        // E1 voids on channel-0 transport only: pooled
        // malformed from other channels must not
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
        collector.attempt_missed = 50;
        assert_eq!(collector.liveness_attempt_transport(), (0, true));
        collector.stats_final_ch0.malformed = 10;
        assert_eq!(collector.liveness_attempt_transport(), (10, true));
        collector.has_end_cut = false;
        assert_eq!(collector.liveness_attempt_transport(), (0, false));
        let mut solo = Collector::new(CollectorConfig::default());
        solo.has_end_cut = true;
        solo.end_vals = cut(1, 0, 1, 0);
        solo.stats_start = super::stats_out_blank(true);
        solo.stats_final = super::stats_out_blank(true);
        solo.stats_final.malformed = 10;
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
        assert!(c.session.contains(
            "\"source\":\"mapping-lifecycle.liveness-masking\",\"interpretation\":\"3\""
        ));
        assert!(!c.session.contains("copy-actual.liveness-masking"));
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
        c.recorded_at = utc_text(1_798_171_800);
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
            "attempt-trace.liveness-masking",
            "mapping-lifecycle.liveness-masking",
            "copy-actual.liveness-masking",
        ] {
            assert!(full.iter().any(|e| e.source == source), "{source}");
        }
        assert_eq!(
            full.last().expect("items").source,
            "copy-actual.attribution"
        );
        assert!(full.len() <= MAX_EVIDENCE_ITEMS, "{}", full.len());
        // Fill up to the limit.
        for i in full.len()..MAX_EVIDENCE_ITEMS {
            let mut item = full[0].clone();
            item.interpretation = format!("filler {i}");
            c.cfg.evidence.push(item);
        }
        let full = c.assemble().expect("assemble").evidence;
        assert_eq!(full.len(), MAX_EVIDENCE_ITEMS);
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
            platform_cell: "sev-snp".to_string(),
            evidence_id: direct_map::TRAVERSAL_BASELINE_HANDLE.to_string(),
            gap_evidence: vec!["census.direct-map: x".to_string(); 20],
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
        let c = one_attempt_run(&tmp, misses_of(0, 0));
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session
                .contains("\"source\":\"attempt-trace.liveness-masking\",\"interpretation\":\"0\"")
        );
        assert!(!c.session.contains("mapping-lifecycle.liveness-masking"));
        assert!(!c.session.contains("copy-actual.liveness-masking"));
    }

    #[test]
    fn detail_losses_have_every_counter() {
        // Each counter of the collector gets a power of two of its own.
        let mut collector = Collector::new(CollectorConfig::default());
        collector.has_end_cut = true;
        collector.end_vals = cut5(1, 0, 0, 0, 1);
        collector.has_final_stats = true;
        collector.stats_start = stats_ok(0, 0, 0);
        collector.stats_final = stats_ok(0, 0, 0);
        collector.stats_start.malformed = 100;
        collector.stats_final.malformed = 102;
        collector.recursion_missed = 4;
        collector.size_omitted = 8;
        collector.duration_omitted = 16;
        collector.signal_omitted = 32;
        collector.rejected = 64;
        collector.write_failed = 128;
        let losses = collector.detail_losses().expect("no overflow");
        assert_eq!(losses, [1, 2, 4, 8, 16, 32, 64, 128]);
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(5, 5, 0));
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

    #[test]
    fn a_filter_without_a_match_names_only_pci_devices() {
        let (tmp, mut kernel) = canary_kernel();
        let dir = format!("{}/cap", tmp.as_str());
        let mut cfg = base_config(&dir, 134217728);
        cfg.has_device_filter = true;
        cfg.device_filter = "nvme0n1".to_string();
        cfg.strict = true;
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let result = collector.run(
            &mut kernel,
            &mut std_clock(12),
            &mut ScriptSignal::new(),
            &mut writer,
        );
        let seen = "0000:00:0c.0 and 4 that are no PCI devices".to_string();
        let filter = "nvme0n1".to_string();
        assert_eq!(result.unmatched, Some((filter, seen.clone())));
        assert_eq!(result.exit_code, 4);
        let why =
            "not complete: attempt-trace: no device matched the filter, so no attempt was counted";
        assert_eq!(result.not_complete[0], why);
        let session = read_text(&format!("{dir}/session.json"));
        assert!(session.contains(&seen) && !session.contains("nvme0n1"));
        assert!(!session.contains("canary-alice") && !session.contains("ffff888012345000"));
    }

    #[test]
    fn a_strict_scan_judges_only_the_scan() {
        for (root, code, why) in [
            ("full", 0, vec![]),
            (
                "denied-iomem",
                4,
                vec!["not complete: mapping-inventory: the kernel refused a read".to_string()],
            ),
        ] {
            let tmp = TestDir::create("memveil-strict-scan").expect("mkdtemp");
            let mut cfg = base_config(&format!("{}/cap", tmp.as_str()), 134217728);
            (cfg.has_attempt, cfg.strict) = (false, true);
            cfg.mapping_cell = "none".to_string();
            cfg.mapping_root = mapping_fixture(root);
            let mut clock = ScriptClock::new();
            clock.add(0);
            let mut signal = ScriptSignal::new();
            signal.add("pending");
            let result = Collector::new(cfg).run(
                &mut ScriptKernel::new(),
                &mut clock,
                &mut signal,
                &mut ScriptWriter::new(),
            );
            assert_eq!(
                (result.exit_code, result.not_complete),
                (code, why),
                "{root}"
            );
        }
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(5, 5, 0));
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(1, 1, 0));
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
            std_clock(1),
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(1, 1, 0));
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
            std_clock(1),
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..4 {
            kernel.add_stats(stats_ok(2, 2, 0));
        }
        cuts(&mut kernel, 2, 128, 1, 64, 1, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(2),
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
        kernel.add_stats(stats_ok(0, 0, 0));
        for _ in 0..3 {
            kernel.add_stats(stats_ok(0, 0, 0));
        }
        kernel.add_stats(stats_ok(1, 1, 0));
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
        kernel.add_poll(timeout_poll(), 104);
        kernel.add_stats(stats_ok(0, 0, 0));
        kernel.add_stats(stats_ok(0, 0, 0));
        kernel.add_stats(stats_ok(0, 0, 0));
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
        let zstats = stats_ok(0, 0, 0);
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
        // The buffers never get empty and the clock stands still after the
        // time for storing: the number of reads ends it, busy, unknown.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        let reads = super::DRAIN_MAX_POLLS;
        kernel.add_poll(record_batch(0, base + 10, 64), reads);
        kernel.add_poll(timeout_poll(), 100);
        kernel.add_stats(stats_ok(0, 0, 0));
        let flow = stats_ok(reads as u64, reads as u64, 0);
        kernel.add_stats(flow.clone());
        kernel.add_stats(flow);
        let bytes = 64 * reads as u64;
        cuts(&mut kernel, reads as u64, bytes, reads as u64, bytes, 0, 0);
        let mut clock = ScriptClock::new();
        clock.step = 0;
        for i in 0..9 {
            clock.add(base + i);
        }
        clock.add(base + super::REST_NS + 10);
        let p = run_probe_dur(&tmp, &mut kernel, clock, ScriptSignal::new(), 0);
        assert_eq!(p.exit_code, 0, "{}", p.diagnostic);
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("drain budget exhausted"));
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.drained_records, reads as u64);
        assert!(s.stop.busy_at_drain);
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
            std_clock(1),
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
            std_clock(2),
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
        // Known combo: malformed + omitted + rejected.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(bad_utf8_batch(1, base + 11, 32), 1);
        kernel.add_poll(timeout_poll(), 1);
        kernel.add_poll(record_batch(99, base + 12, 48), 1);
        kernel.add_poll(timeout_poll(), 102);
        steady_flow_md(&mut kernel, 5, 3, 2);
        cuts(&mut kernel, 5, 144, 5, 144, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(3),
            ScriptSignal::new(),
            134217728,
        );
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.outcome, "finalized");
        // The third record waited in the buffer at the end and is stored:
        // 2 malformed + 1 rejected.
        assert!(p.session.contains("detail loss 3 (submit_fail=(0)"));
        assert_eq!(
            count_occurrences(&p.events, "\"kind\":\"bounce_attempt\""),
            2
        );
        let session = parse_session(p.session.as_bytes()).expect("parse session");
        assert!(session.q_detail.has_loss_count);
        assert_eq!(session.q_detail.loss_count, 3);
        assert!(p.session.contains("malformed=(2)"));
        assert!(p.session.contains("duration_omitted=(0)"));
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
        // Hard poll error after one malformed record, exit 1.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        let base = 1000000000u64;
        kernel.add_poll(record_batch(0, base + 10, 64), 1);
        kernel.add_poll(err_poll(), 1);
        kernel.add_stats(stats_ok(0, 0, 0));
        kernel.add_stats(stats_ok(2, 1, 1));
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
        kernel.add_stats(stats_ok(0, 0, 0));
        kernel.add_stats(stats_ok(1, 1, 0));
        kernel.add_stats(stats_ok(1, 1, 0));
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
        kernel.add_stats(stats_ok(0, 0, 0));
        kernel.add_stats(stats_ok(1, 1, 0));
        kernel.add_stats(stats_ok(1, 1, 0));
        cuts(&mut kernel, 1, 0, 1, 0, 0, 0);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let p = run_probe(&tmp, &mut kernel, std_clock(0), signal, 134217728);
        assert_eq!(p.exit_code, EXIT_ERROR);
        assert_eq!(p.end_reason, "error");
    }

    #[test]
    fn probe_errdetfail() {
        // Collection error + a recording that cannot be ended: the latter first.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.shut_out = failed("scripted gate failure");
        kernel.detach_out = failed("scripted detach failure");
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
                .contains("the kernel refused to end the recording")
        );
        let s = stop_session(&format!("{}/cap", tmp.as_str()));
        assert_eq!(s.stop.reason, "admission close failed");
    }

    #[test]
    fn probe_combinederr() {
        // Error + no end + unresolved snap.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.shut_out = failed("scripted gate failure");
        kernel.detach_out = failed("scripted detach failure");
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
                .contains("the kernel refused to end the recording")
        );
        assert!(p.session.contains("snapshot unresolved"));
    }

    #[test]
    fn probe_siginhand() {
        // Signal trips with a record in hand: it is stored, exit 0.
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
        let p = run_probe(&tmp, &mut kernel, std_clock(1), signal, 134217728);
        assert_eq!(p.exit_code, 0);
        assert_eq!(p.end_reason, "signal");
        assert_eq!(p.outcome, "finalized");
        assert!(p.session.contains("signal_omitted=(0)"));
        assert_eq!(
            count_occurrences(&p.events, "\"kind\":\"bounce_attempt\""),
            1
        );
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
        assert!(
            result
                .diagnostic
                .contains("the counters are not zero at the start")
        );
    }

    #[test]
    fn probe_clockseam() {
        // A jump of the clock after the end does not move the end.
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
        assert!(s.window_end_ns < latch + 1000000000);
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
        kernel.add_poll(timeout_poll(), 104);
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
        kernel.add_poll(record_batch(0, base + 10, 64), 260);
        kernel.add_poll(timeout_poll(), 102);
        kernel.add_stats(stats_ok(0, 0, 0));
        let flow = stats_ok(260, 260, 0);
        for _ in 0..4 {
            kernel.add_stats(flow.clone());
        }
        cuts(&mut kernel, 260, 16640, 260, 16640, 0, 0);
        let p = run_probe(
            &tmp,
            &mut kernel,
            std_clock(520),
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
            std_clock(1),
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
        // Four samples each second, then one every two seconds to the end.
        let tmp = TestDir::create("memveil-probe").expect("mkdtemp");
        let mut kernel = ScriptKernel::new();
        kernel.add_poll(timeout_poll(), 200);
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
        cfg.duration_s = 150;
        cfg.has_pool_sample = true;
        cfg.pool_root = pool_fixture("debugfs-ok");
        let mut collector = Collector::new(cfg);
        // Four samples before the time between them doubles.
        collector.stored.pool_periodic = POOL_SAMPLES_PER_INTERVAL - 4;
        let mut signal = ScriptSignal::new();
        let result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        assert_eq!(result.exit_code, 0);
        let session = read_text(&format!("{dir}/session.json"));
        assert!(session.contains("(every 1 s at first, every 2 s at the end)"));
        let events = read_text(&format!("{dir}/events.ndjson"));
        assert_eq!(events.lines().count(), 1 + 4 + 71 + 4 + 1);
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
            lc: LifecycleProgs {
                map_misses: lc_map,
                unmap_misses: lc_unmap,
                ..LifecycleProgs::default()
            },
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
        one_copy_run_opts(tmp, misses, &RunOpts::default())
    }

    fn one_copy_run_opts(tmp: &TestDir, misses: MissOut, base: &RunOpts) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
            timeouts: base.timeouts,
            confirm_poll_err: base.confirm_poll_err,
            fail_confirm_stats: base.fail_confirm_stats,
            lower_bound: base.lower_bound,
            strict: base.strict,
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
        let opts = RunOpts {
            misses,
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

    fn one_attempt_run(tmp: &TestDir, misses: MissOut) -> super::script::CaseOut {
        let opts = RunOpts {
            misses,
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
        let opts = RunOpts {
            misses,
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
        let opts = RunOpts {
            misses,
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
    fn held_copies_leave_by_mapping_or_by_age() {
        use super::{HeldCopies, HeldCopy};
        let mut held = HeldCopies::default();
        for (at, mapping) in ["a", "b", "a", "c", "b"].into_iter().enumerate() {
            let mut ev = crate::model::event::Event::default();
            // A sync has its mapping in another place.
            if mapping == "b" {
                ev.kind = "sync_request".to_string();
                ev.sync.mapping_id = mapping.to_string();
            } else {
                ev.kind = "copy".to_string();
                ev.copy.mapping_id = mapping.to_string();
            }
            let (ktime, byte_count) = (at as u64, 0);
            held.push(HeldCopy {
                ev,
                byte_count,
                ktime,
            });
        }
        let times = |of: Vec<HeldCopy>| of.iter().map(|held| held.ktime).collect::<Vec<_>>();
        assert_eq!(held.pop_oldest().map(|held| held.ktime), Some(0));
        assert_eq!(times(held.take("b")), [1, 4]);
        assert_eq!(times(held.take("b")), []);
        assert_eq!(times(held.take("a")), [2]);
        assert_eq!((held.len(), held.arrivals.len()), (1, 1));
        assert_eq!(held.pop_oldest().map(|held| held.ktime), Some(3));
        assert!(held.pop_oldest().is_none() && held.arrivals.is_empty());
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
        let verdict = collector.admit(&old, &mut ScriptWriter::new());
        assert_eq!(verdict, "error-path");
        assert_eq!(collector.rejected, 1);
        assert_eq!(collector.stored.copies, 0);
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
                .contains("\"source\":\"copy-actual.unknown-layout\",\"interpretation\":\"2\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy-actual.unknown-shift\",\"interpretation\":\"1\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy-actual.unknown-slot-read\",\"interpretation\":\"1\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy-actual.unknown-mask-read\",\"interpretation\":\"1\"")
        );
        assert!(
            c.session
                .contains("\"source\":\"copy-actual.unknown-bounds\",\"interpretation\":\"1\"")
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
                .contains("channels attempt:(submit_fail=0 malformed=0)")
        );
    }

    #[test]
    fn detail_loss_names_its_channel() {
        // Per-channel transport loss rides in a channels suffix
        // after the pooled pairs; the pooled totals stay first.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let payloads = vec![cp_raw(2, 3, 1, 101, 1001, 4096, 4096, 0)];
        let opts = RunOpts {
            ch2mal: 3,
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
        assert!(c.session.contains("malformed=(3)"));
        assert!(c.session.contains("copy:(submit_fail=3 malformed=3)"));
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
    fn the_identity_budget_has_an_end() {
        // The recording ends while the costliest next record (a map
        // plus its mapping, cost 2) still fits under the
        // reader-mirroring identity budget.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: format!("{}/cap", tmp.as_str()),
            pid: 7,
            ..Default::default()
        };
        let mut collector = Collector::new(cfg.clone());
        collector.stored.attempts = 4194302;
        assert!(!collector.has_room());
        let mut collector2 = Collector::new(cfg);
        collector2.stored.maps = 2097150;
        collector2.stored.maps_ok = 2097150;
        assert!(collector2.has_room());
    }

    #[test]
    fn zero_recursion_misses_stay_complete() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, misses_of(0, 0));
        assert!(c.session.contains("detail loss 0 (submit_fail=(0)"));
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(
            !c.session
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
        assert!(c.session.contains("\"integrity\":{\"events_bytes\""));
        assert_eq!(c.exit_code, EXIT_ERROR);
        assert_eq!(c.end_reason, "error");
        assert_eq!(c.outcome, "error");
        let lines: Vec<&str> = c.events.lines().collect();
        assert_eq!(lines.len(), 5);
        for line in lines.iter().take(4) {
            assert!(line.contains("\"kind\":\"counter_snapshot\""));
        }
        assert!(lines[4].contains("\"kind\":\"gap\""));
        assert!(lines[4].contains("\"reason\":\"detail closure unproven: error shutdown: a record of an unknown kind came from the kernel\""));
    }

    #[test]
    fn lifecycle_geometry_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 1073741824,
            output: format!("{}/cap", tmp.as_str()),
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
        assert!(
            result
                .diagnostic
                .contains("mapping-lifecycle: map mv_lifecycle is not")
        );
        assert!(!std::path::Path::new(&format!("{}/cap/events.ndjson", tmp.as_str())).exists());
    }

    #[test]
    fn mapping_churn_persists_every_pair() {
        // 500 map/unmap cycles persist as 1000 paired records
        // plus 4 snapshots.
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
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(
            !c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(c.session.contains("copy-actual.mv_bounce_misses"));
        assert!(c.session.contains("copy-actual.deferred"));
        assert!(c.session.contains("copy-actual.recovered"));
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
        assert!(c.session.contains("copy-actual.mv_bounce_misses"));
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
        assert!(result.diagnostic.contains("copy-actual: map mv_copy_fb:"));
    }

    #[test]
    fn copy_fb_wrong_type_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut fb = good_fb();
        fb.map_type = 1;
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_copy_fb is not")
        );
    }

    #[test]
    fn copy_fb_wrong_key_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut fb = good_fb();
        fb.key_size = 8;
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_copy_fb is not")
        );
    }

    #[test]
    fn copy_fb_wrong_value_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut fb = good_fb();
        fb.value_size = 4;
        let result = run_geom(&tmp, fb, good_claims());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_copy_fb is not")
        );
    }

    #[test]
    fn copy_claims_wrong_type_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.map_type = 1;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_claims is not")
        );
    }

    #[test]
    fn copy_claims_wrong_key_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.key_size = 8;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_claims is not")
        );
    }

    #[test]
    fn copy_claims_wrong_value_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.value_size = 8;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_claims is not")
        );
    }

    #[test]
    fn copy_claims_wrong_max_refuses() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let mut claims = good_claims();
        claims.max_entries = 1024;
        let result = run_geom(&tmp, good_fb(), claims);
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert!(
            result
                .diagnostic
                .contains("copy-actual: map mv_claims is not")
        );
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
        assert!(c.diagnostic.contains("arm the second programs"));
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
        assert!(c.session.contains("disarm failed"));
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
        assert_eq!(c.calls, ["attach", "gate", "arm", "disarm", "shut", "note"]);
    }

    #[test]
    fn copy_disarm_precedes_detach_on_error_close() {
        // The error path disarms before detach like the normal close.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_copy_run(&tmp, misses_of(0, 0));
        assert_eq!(c.outcome, "error");
        assert_eq!(c.calls, ["attach", "gate", "arm", "disarm", "shut", "note"]);
    }

    #[test]
    fn the_end_is_one_moment_for_all_sources() {
        let tmp = TestDir::create("memveil-end").expect("mkdtemp");
        let mut cfg = base_config(&format!("{}/cap", tmp.as_str()), 134217728);
        cfg.has_copy = true;
        for (gates, hooks, closed) in [
            (true, true, true),
            (false, true, true),
            (false, false, false),
        ] {
            let mut kernel = ScriptKernel::new();
            kernel.misses_out = stable_detail();
            if !gates {
                kernel.shut_out = failed("no gate");
            }
            if !hooks {
                kernel.detach_out = failed("no detach");
            }
            let mut clock = ScriptClock::new();
            clock.add(500);
            let mut collector = Collector::new(cfg.clone());
            collector.stop_ctl.mark_ready();
            collector.end_window(&mut kernel, &mut clock);
            // Copy entries stop first; the hooks go only when a gate stays open.
            let mut calls = vec!["disarm", "shut"];
            if !gates {
                calls.push("detach");
            }
            // Skipped runs behind the closed gates are no loss: noted now.
            calls.push("note");
            assert_eq!(kernel.calls, calls);
            assert_eq!(collector.close_ns, 500);
            assert_eq!(collector.attempt_closed, closed);
            // The second programs still count until all have ended.
            assert_eq!(kernel.misses_reads, 0);
            collector.settle(&mut kernel, &mut clock);
            assert_eq!(kernel.misses_reads, 1);
        }
    }

    #[test]
    fn a_failed_last_look_makes_the_loss_unknown() {
        for poll in [true, false] {
            let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
            let base = RunOpts {
                timeouts: if poll { 3 } else { RunOpts::default().timeouts },
                confirm_poll_err: poll,
                fail_confirm_stats: !poll,
                ..RunOpts::default()
            };
            let c = one_copy_run_opts(&tmp, stable_detail(), &base);
            assert_eq!(c.outcome, if poll { "error" } else { "finalized" });
            assert!(c.session.contains("error shutdown"));
            let detail = "\"detail\":{\"status\":\"partial\",\"loss_count\":null,";
            assert!(c.session.contains(detail));
        }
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
                    let mut writer = opened_writer(&dir);
                    let verdict = collector.admit_lifecycle(&lc_unmap_frame(0), &mut writer);
                    assert_eq!(verdict, "");
                }
                let mut kernel = ScriptKernel::new();
                kernel.misses_out = MissOut {
                    ok: true,
                    count: 1,
                    attempt: 0,
                    has_copy_detail,
                    has_lc_detail: true,
                    lc: LifecycleProgs {
                        unmap_misses: 1,
                        ..LifecycleProgs::default()
                    },
                    ..Default::default()
                };
                collector.read_misses(&mut kernel);
                let tag = format!("copy_detail={has_copy_detail} delivered={delivered}");
                assert!(collector.has_recursion, "{tag}");
                assert_eq!(collector.recursion_missed, 0, "{tag}");
                assert_eq!(collector.rec_lc.unmap_misses, 1, "{tag}");
            }
        }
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
            lc: LifecycleProgs {
                map_misses: 7,
                outer_enter_misses: 2,
                outer_misses: 3,
                unmap_misses: 11,
                ..LifecycleProgs::default()
            },
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("recursion_missed=(7)"));
        assert!(c.session.contains("mapping-lifecycle.mv_map_enter_misses"));
        assert!(c.session.contains("mapping-lifecycle.mv_map_outer_misses"));
    }

    #[test]
    fn concealment_label_fires_on_outer_triggers() {
        // What these programs miss is in no sum: the loss of 0 is a lower
        // bound, so the detail is partial.
        let with = |change: fn(&mut LifecycleProgs)| {
            let mut lc = LifecycleProgs::default();
            change(&mut lc);
            lc
        };
        for lc in [
            with(|lc| lc.outer_enter_misses = 2),
            with(|lc| lc.outer_misses = 3),
            with(|lc| lc.unmap_misses = 11),
            with(|lc| lc.release_misses = 1),
        ] {
            let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
            let misses = MissOut {
                ok: true,
                has_copy_detail: true,
                has_lc_detail: true,
                lc: lc.clone(),
                ..MissOut::default()
            };
            let c = one_lc_run(&tmp, misses);
            assert_eq!(c.outcome, "finalized");
            for text in [
                "lifecycle loss counts are a lower bound",
                "\"detail\":{\"status\":\"partial\",\"loss_count\":\"0\",",
            ] {
                assert!(c.session.contains(text), "{lc:?}");
            }
        }
    }

    #[test]
    fn a_recording_of_mappings_without_loss_is_complete() {
        // The probe raises a flag for each release that it may have missed.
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
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(
            !c.session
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
            lc: LifecycleProgs {
                map_misses: 7,
                ..LifecycleProgs::default()
            },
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
            lc: LifecycleProgs {
                map_misses: 7,
                outer_enter_misses: 2,
                outer_misses: 3,
                unmap_misses: 11,
                ..LifecycleProgs::default()
            },
            ..MissOut::default()
        };
        let c = one_lc_run(&tmp, misses);
        assert_eq!(c.outcome, "finalized");
        assert!(c.session.contains("mapping-lifecycle.mv_map_result_misses"));
        assert!(c.session.contains("mapping-lifecycle.mv_map_enter_misses"));
        assert!(c.session.contains("mapping-lifecycle.mv_map_outer_misses"));
        assert!(c.session.contains("mapping-lifecycle.mv_unmap_misses"));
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
    fn lifecycle_only_detail_failure_names_lifecycle_channel() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_lc_run(
            &tmp,
            detail_failed(0, "mapping-lifecycle: lifecycle program count"),
        );
        assert_eq!(c.outcome, "finalized");
        assert!(
            c.session.contains(
                "lifecycle detail unreadable: mapping-lifecycle: lifecycle program count"
            )
        );
        assert!(!c.session.contains("copy detail unreadable"));
    }

    #[test]
    fn error_close_lifecycle_only_detail_failure_names_channel() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = error_lc_run(
            &tmp,
            detail_failed(0, "mapping-lifecycle: lifecycle program count"),
        );
        assert_eq!(c.outcome, "error");
        assert!(
            c.session.contains(
                "lifecycle detail unreadable: mapping-lifecycle: lifecycle program count"
            )
        );
    }

    #[test]
    fn wrapped_fallback_keeps_attempt_count() {
        // Wrapped fallback counters poison detail, not a read attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(
            &tmp,
            detail_failed(3, "copy-actual: fallback counters wrapped"),
        );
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
                .contains("copy detail unreadable: copy-actual: fallback counters wrapped")
        );
    }

    #[test]
    fn frame_lost_fallback_keeps_attempt_count() {
        // A lost frame names itself, never a counter wrap.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "copy-actual: fallback frame lost"));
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
                .contains("copy detail unreadable: copy-actual: fallback frame lost")
        );
    }

    #[test]
    fn unreadable_fallback_keeps_attempt_count() {
        // An unreadable fallback map poisons detail, not the attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(
            &tmp,
            detail_failed(3, "copy-actual: fallback: short fallback read"),
        );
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
                .contains("copy detail unreadable: copy-actual: fallback: short fallback read")
        );
    }

    #[test]
    fn unreadable_lifecycle_misses_keep_attempt_count() {
        // Unreadable lifecycle misses poison detail, not the attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(
            &tmp,
            detail_failed(3, "mapping-lifecycle: lifecycle program count"),
        );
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
                .contains("copy detail unreadable: mapping-lifecycle: lifecycle program count")
        );
    }

    #[test]
    fn unreadable_copy_misses_keep_attempt_count() {
        // Unreadable copy misses poison detail, not the attempt count.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = one_copy_run(&tmp, detail_failed(3, "copy-actual: copy program count"));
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
                .contains("copy detail unreadable: copy-actual: copy program count")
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

    /// 200 maps on record and no copy, as above, with `--one-of 8`.
    fn sampled_run(tmp: &TestDir, left_out: Option<LeftOut>) -> super::script::CaseOut {
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        let vals = live_clock_values(1000000000, true, true);
        let attach = live_attach(&vals, true, true);
        let payloads = (0..200)
            .map(|i| lc_raw(1, 1, 1, 1000 + i, attach + i * 15000000, 4096, 1000 + i))
            .collect();
        let opts = LiveOpts {
            duration_s: 3600,
            one_of: Some(8),
            left_out,
            ..LiveOpts::default()
        };
        run_live_case(
            tmp.as_str(),
            payloads,
            vals,
            zero_cut(),
            cut(200, 819200, 200, 819200),
            200,
            zero_cut(),
            0,
            &opts,
        )
    }

    #[test]
    fn what_a_sample_left_out_was_seen() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let left = LeftOut {
            maps: 1400,
            map_bytes: 1400 * 4096,
            copies_to_device: 1600,
            copies_to_device_bytes: 1600 * 4096,
            ..LeftOut::default()
        };
        let c = sampled_run(&tmp, Some(left));
        assert_eq!(c.exit_code, 0);
        assert!(!c.session.contains("hooks silent"), "{}", c.session);
        assert!(c.session.contains("; liveness verified"));
        let read = crate::model::session::parse_session(c.session.as_bytes()).expect("reads");
        let want = Sample {
            one_of: 8,
            left_out: Some(left),
        };
        assert_eq!(read.sample, Some(want));
        assert_eq!(
            (read.q_detail.has_loss_count, read.q_detail.loss_count),
            (true, 0),
            "left out is not lost"
        );
        assert_eq!(c.events.matches("\"kind\":\"map_result\"").count(), 200);
    }

    #[test]
    fn without_the_option_nothing_is_said_of_a_sample() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let misses = MissOut {
            ok: true,
            has_copy_detail: true,
            has_lc_detail: true,
            ..Default::default()
        };
        let c = run_copy_liveness(&tmp, 0, 100, 100, misses);
        assert!(c.session.contains("; liveness verified"));
        assert!(!c.session.contains("\"sample\""), "{}", c.session);
        assert!(!c.calls.iter().any(|call| call.contains("sample")));
    }

    #[test]
    fn a_sample_hides_no_silent_hook() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let left = LeftOut {
            maps: 1400,
            map_bytes: 1400 * 4096,
            ..LeftOut::default()
        };
        let c = sampled_run(&tmp, Some(left));
        assert!(c.session.contains("hooks silent: map->copy"));
        // Half of the copies of the others are missing.
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let left = LeftOut {
            copies_to_device: 800,
            copies_to_device_bytes: 800 * 4096,
            ..left
        };
        let c = sampled_run(&tmp, Some(left));
        // Too short to prove it: most maps can have been near its ends.
        assert!(
            c.session.contains("liveness unverified (1472 vs 800)"),
            "{}",
            c.session
        );
    }

    #[test]
    fn a_sample_that_nobody_counted_is_not_whole() {
        let tmp = TestDir::create("memveil-lc").expect("mkdtemp");
        let c = sampled_run(&tmp, None);
        let read = crate::model::session::parse_session(c.session.as_bytes()).expect("reads");
        let want = Sample {
            one_of: 8,
            left_out: None,
        };
        assert_eq!(read.sample, Some(want));
        assert_ne!(read.q_detail.status, "complete_for_scope");
        assert!(!c.session.contains("hooks silent"));
        assert!(!c.session.contains("; liveness verified"));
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
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(
            !c.session
                .contains("lifecycle loss counts are a lower bound")
        );
        assert!(c.session.contains("; liveness verified"));
    }

    #[test]
    fn marked_native_copy_reaches_the_report() {
        use super::script::{LiveOpts, live_attach, live_clock_values, run_live_case};
        use crate::analysis::engine::Analyzer;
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
        let mut analyzer = Analyzer::new(reader.session.clone());
        while reader.has_more().unwrap() {
            analyzer.consume(&reader.next_event().unwrap()).unwrap();
        }
        assert!(reader.integrity_verified && !reader.partial);
        let end = reader.session.window_end_ns;
        let rep = analyzer.finish(end, false).unwrap();
        let mut rows = rep.metrics.iter();
        let bytes = rows
            .find(|m| m.name == "copy_original_to_bounce_bytes" && !m.has_device_id)
            .expect("a row");
        assert_eq!((bytes.has_value, bytes.value), (true, 4096));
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
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(
            !c.session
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
            "; copies missing, loss unknown",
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
        cfg.dma_cell = "none".to_string();
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 900;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.stored.maps = 3;
        collector.stored.unmaps = 2;
        collector.dma_data.ops.push(OpCompletion {
            epoch: 1,
            token: 7,
            kind: DM_OP_MAP,
            size_bytes: Ok(4096),
            dir: 1,
            nents: 0,
            direct: false,
            list: false,
            thread: 7,
            entry_ns: 200,
            exit_ns: 300,
            result: 0,
            ordinal: 1,
        });
        let mut writer = ScriptWriter::new();
        assert!(writer.create(&path, 1 << 20).ok);
        collector.resolve_emit_dma(&mut writer);
        assert_eq!(collector.stored.maps, 4, "the DMA record is written");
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
            misses: detail_failed(0, "copy-actual: copy program count"),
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
        let end = 11400000007u64;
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
                end - 25000000 - i * 35000000,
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
                .contains("\"source\":\"close_ns\",\"interpretation\":\"11400000007\"")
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
        let end = 9700000007u64;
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
                end - 25000000 - i * 42000000,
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
                .contains("\"source\":\"close_ns\",\"interpretation\":\"9700000007\"")
        );
        assert!(
            c.session
                .contains("\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\",")
        );
        assert!(
            !c.session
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
        collector.close_ns = 200;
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
        // the recorded sealed outputs for this exact script.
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
        let bare = strip_commitment(&c.session).replace(GOLDEN_INTEGRITY, "");
        let golden = GOLDEN_SESSION.replace("0.1.1", crate::PRODUCT_VERSION);
        assert_eq!(mask_output_fs(&bare), mask_output_fs(&golden));
    }

    fn strip_commitment(session: &str) -> String {
        let key = r#","commitment":""#;
        let start = session.find(key).expect("sealed");
        // The digest and its closing quote.
        let end = start + key.len() + 65;
        format!("{}{}", &session[..start], &session[end..])
    }

    const GOLDEN_EVENTS: &str = r#"{"schema_version":"0.7","session_id":"cap-0-7","seq":"0","ts_ns":"1001","kind":"copy","source":{"hook":"fentry:swiotlb_bounce","backend":"tracing","correlation":"unpaired"},"data":{"operation_id":"lc-101","mapping_id":null,"direction":"original_to_bounce","bytes":"4096"}}
{"schema_version":"0.7","session_id":"cap-0-7","seq":"1","ts_ns":"1002","kind":"copy","source":{"hook":"fentry:swiotlb_bounce","backend":"tracing","correlation":"unpaired"},"data":{"operation_id":"lc-102","mapping_id":null,"direction":"original_to_bounce","bytes":"1024"}}
{"schema_version":"0.7","session_id":"cap-0-7","seq":"2","ts_ns":"2000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","correlation":"direct"},"data":{"counter_id":"swiotlb.bounce_attempts","value":"0","unit":"count"}}
{"schema_version":"0.7","session_id":"cap-0-7","seq":"3","ts_ns":"2000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","correlation":"direct"},"data":{"counter_id":"swiotlb.requested_bytes","value":"0","unit":"bytes"}}
{"schema_version":"0.7","session_id":"cap-0-7","seq":"4","ts_ns":"13000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","correlation":"direct"},"data":{"counter_id":"swiotlb.bounce_attempts","value":"0","unit":"count"}}
{"schema_version":"0.7","session_id":"cap-0-7","seq":"5","ts_ns":"13000000","kind":"counter_snapshot","source":{"hook":"swiotlb:swiotlb_bounced","backend":"tracepoint","correlation":"direct"},"data":{"counter_id":"swiotlb.requested_bytes","value":"0","unit":"bytes"}}
"#;
    const GOLDEN_INTEGRITY: &str = r#","integrity":{"events_bytes":"1616","line_count":"6","first_seq":"0","last_seq":"5","events_sha256":"735b073a273bf01fed91c6b21f46915a282f7986f25bd68036b767f6f443abc6","kinds":{"bounce_attempt":"0","map_result":"0","unmap":"0","copy":"2","sync_request":"0","pool_sample":"0","gap":"0","counter_snapshot":"4","exposure_fact":"0"}}"#;
    const GOLDEN_SESSION: &str = r#"{"schema_version":"0.7","session_id":"cap-0-7","synthetic":false,"product":{"name":"memveil","version":"0.1.1"},"recorded_at":"2026-12-25T04:10:00Z","sources":[{"name":"attempt-trace","requested":false,"ran":true},{"name":"mapping-lifecycle","requested":false,"ran":true},{"name":"copy-actual","requested":false,"ran":true}],"environment":{"mode":"unknown","detection":"unverified","evidence":[{"type":"provenance","source":"attach_ns","interpretation":"7000000"},{"type":"provenance","source":"close_ns","interpretation":"13000000"},{"type":"provenance","source":"drain_closure","interpretation":"proven"},{"type":"provenance","source":"measurement_scope","interpretation":"ordinals below observed at the end cut"},{"type":"provenance","source":"output.fs","interpretation":"FS"},{"type":"provenance","source":"attempt-trace.liveness-masking","interpretation":"0"},{"type":"provenance","source":"mapping-lifecycle.liveness-masking","interpretation":"0"},{"type":"provenance","source":"copy-actual.liveness-masking","interpretation":"0"}]},"capture":{"window":{"start_ns":"7000000","end_ns":"13000001","baseline_start_ns":"2000000"},"filters":{},"requested_duration_ns":"60000000000","end_reason":"signal"},"device_catalog":{"devices":[]},"capabilities":{"attempt-trace":{"status":"partial","reason":"capture ok, 0 attempts persisted; device detail grouped by observed name scope","hooks":["swiotlb:swiotlb_bounced"]},"mapping-lifecycle":{"status":"partial","reason":"capture ok, 0 map_result/unmap events persisted; v2 wire reports opaque mapping generations when observed","hooks":["fexit:swiotlb_tbl_map_single","fentry:swiotlb_map","fexit:swiotlb_map","fentry:__swiotlb_tbl_unmap_single","fentry:swiotlb_release_slots"]},"copy-actual":{"status":"partial","reason":"capture ok, 2 copy events persisted; mapping identity not reported","hooks":["fentry:swiotlb_bounce"]},"copy-actual.sync-requests":{"status":"partial","reason":"capture ok, 0 sync_request events persisted; mapping identity not reported","hooks":["fentry:__swiotlb_sync_single_for_device","fentry:__swiotlb_sync_single_for_cpu"]},"pool-stats":{"status":"unavailable","reason":"No pool source in this capture.","hooks":[]}},"quality":{"detail":{"status":"complete_for_scope","loss_count":"0","scope":"0 bounce_attempt + 0 map_result/unmap + 2 copy/sync_request events","reason":"detail loss 0 (submit_fail=(0) malformed=(0) recursion_missed=(0) size_omitted=(0) duration_omitted=(0) signal_omitted=(0) rejected=(0) write_failed=(0)); channels attempt:(submit_fail=0 malformed=0) lifecycle:(submit_fail=0 malformed=0) copy:(submit_fail=0 malformed=0)","evidence_refs":[]},"aggregate":{"status":"complete_for_scope","loss_count":"0","scope":"counter snapshots (attempt channel) attached [8000000,13000000)","reason":"counter snapshots present (valid cut, identity holds, coverage valid)","evidence_refs":[]},"correlation":{"status":"partial","loss_count":null,"scope":"correlated lifecycle events","reason":"copy_attribution partial (copy without mapping identity)","evidence_refs":["capture:seq=0","capture:seq=1"],"relations":{"mapping_release":{"status":"complete_for_scope","loss_count":"0","scope":"mapping and release pairing","reason":"all mapping and release relationships paired","evidence_refs":[]},"copy_attribution":{"status":"partial","loss_count":null,"scope":"copy attribution","reason":"copy without mapping identity","evidence_refs":["capture:seq=0","capture:seq=1"]},"sync_attribution":{"status":"complete_for_scope","loss_count":"0","scope":"sync attribution","reason":"all sync attribution relationships paired","evidence_refs":[]}}},"terminal":{"status":"partial","loss_count":null,"scope":"capture finalization","reason":"stop partial: quiescence unproven","evidence_refs":[]}},"stop":{"checkpoint_failures":"0","outcome":"partial","reason":"quiescence unproven","budget_ms":"5000","elapsed_ms":"110","admission_closed":true,"quiescence_observed":false,"drained_records":"0","drain_completed":true,"busy_at_drain":false,"counters_valid":true},"verdict":{"name":"partial_known_loss","loss_ratio_bps":"0","delivered":"2"}}"#;
    /// Dma mirror: the accounting read on the sibling channel
    /// carries the same deadline — a late read fails the
    /// drain instead of publishing terminal completeness.
    /// The script lands the deadline on the final gate read:
    /// the close stamp, the settle top, then drain top/pre/sample.
    #[test]
    fn dma_close_late_final_read_fails_drain() {
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, DmaKernel, FixtureDma};
        let mut collector = Collector::new(CollectorConfig::default());
        let mut dma = FixtureDma::new(Vec::new(), vec![0u64; DMA_NATIVE_COUNTERS]);
        DmaKernel::prepare(&mut dma, &[]);
        let deadline = 1000 + 5_000_000_000u64;
        let mut clock = ScriptClock::new();
        for _ in 0..5 {
            clock.add(1000);
        }
        clock.add(deadline);
        collector.close_dma(&mut dma, &mut clock);
        assert!(!collector.dma_close.drain_ok);
        assert!(collector.dma_close.control_ok);
        assert!(collector.dma_data.transport_loss);
        // The totals are still worth keeping.
        assert_eq!(collector.dma_counts.len(), DMA_NATIVE_COUNTERS);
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
        for _ in 0..6 {
            clock.add(1000);
        }
        clock.add(deadline - 1);
        collector.close_dma(&mut dma, &mut clock);
        assert!(collector.dma_close.ok());
        assert!(!collector.dma_data.transport_loss);
    }

    /// Counting dma transport: delegates to the scripted
    /// fixture while counting observation calls.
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

        fn close(&mut self) -> OpOut {
            self.inner.close()
        }
    }

    /// Dma mirror: a record arriving exactly on the deadline
    /// is discarded on the sibling channel too: one poll, drain
    /// failed, cleanup unconditional. Only the totals are read.
    #[test]
    fn dma_close_ready_at_expiry_discards_the_record() {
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
            thread: 0,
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
        for _ in 0..3 {
            clock.add(1000);
        }
        for _ in 0..4 {
            clock.add(deadline);
        }
        collector.close_dma(&mut dma, &mut clock);
        assert_eq!(dma.polls, 1);
        // The look at the running calls, and the totals.
        assert_eq!(dma.counters_reads, 2);
        assert_eq!(collector.dma_data.drained, 0);
        assert!(!collector.dma_close.drain_ok);
        assert!(collector.dma_close.control_ok);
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
        clock: Vec<u64>,
        clock_step: u64,
    }

    impl QRun {
        fn base(tag: &str) -> Self {
            let zero = snap_ok(0, 0, 0, 0, 0, 0);
            // Three programs ran and submitted cleanly, matching
            // the three drained batches and the stats deltas, so
            // the close-out bridge identity holds exactly.
            let cut = snap_ok(3, 192, 3, 192, 0, 0);
            let drained = stats_ok(3, 3, 0);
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
                    stats_ok(0, 0, 0),
                    stats_ok(0, 0, 0),
                    stats_ok(0, 0, 0),
                    drained.clone(),
                    drained.clone(),
                    drained,
                ],
                stats1: Vec::new(),
                stats2: Vec::new(),
                snaps: vec![zero.clone(), zero, cut.clone(), cut.clone(), cut],
                snaps1: Vec::new(),
                snaps2: Vec::new(),
                polls: [stop_batches(0, 3), vec![(timeout_poll(), 300)]].concat(),
                misses: MissOut {
                    ok: true,
                    ..Default::default()
                },
                clock: vec![1000000000],
                clock_step: 1000000,
            }
        }

        fn config(&self, tmp: &TestDir) -> CollectorConfig {
            CollectorConfig {
                duration_s: 0,
                max_events_bytes: 134217728,
                output: format!("{}/cap", tmp.as_str()),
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
                    "none".to_string()
                } else {
                    String::new()
                },
                mapping_cell: if self.mapping {
                    "none".to_string()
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
            if !self.detach_ok {
                kernel.shut_out = failed("boom");
                kernel.detach_out = failed("boom");
            }
            kernel.misses_out = self.misses.clone();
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
            .find(|source| source.source_id == "census.sharing")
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
        cfg.census_cell = "none".to_string();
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
        collector.stats_final = stats_ok(0, 0, 0);
        collector.has_final_stats = true;
        collector.has_recursion = true;
        // A failed mapping whose release may be missing.
        collector.rec_lc.release_unseen = true;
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
            .find(|source| source.source_id == "census.sharing")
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
            stats_ok(0, 0, 0),
            stats_ok(0, 0, 0),
            stats_ok(0, 0, 0),
            stats_ok(0, 0, 0),
            stats_ok(3, 3, 0),
            stats_ok(3, 3, 0),
            stats_ok(3, 3, 0),
        ];
        lc.stats1 = vec![stats_ok(0, 0, 0), stats_ok(0, 0, 0)];
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let cut = snap_ok(3, 192, 3, 192, 0, 0);
        lc.snaps = vec![zero.clone(), zero, cut.clone(), cut];
        let lz = snap_ok(0, 0, 0, 0, 0, 0);
        lc.snaps1 = vec![lz.clone(), lz.clone(), lz.clone(), lz];
        let (_tmp, s, _, _) = lc.run();
        assert_unsettled("lifecycle-armed", &s);

        // row-03 copy-armed: excluded by Q0 however quiet.
        let mut cp = QRun::base("s2-copy");
        cp.has_copy = true;
        cp.stats = vec![
            stats_ok(0, 0, 0),
            stats_ok(0, 0, 0),
            stats_ok(0, 0, 0),
            stats_ok(0, 0, 0),
            stats_ok(3, 3, 0),
            stats_ok(3, 3, 0),
            stats_ok(3, 3, 0),
        ];
        cp.stats2 = vec![stats_ok(0, 0, 0), stats_ok(0, 0, 0)];
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let cut = snap_ok(3, 192, 3, 192, 0, 0);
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
            malformed: 0,
            message: "boom".to_string(),
        };
        let (_tmp, s, _, _) = db.run();
        assert_unsettled("drain-busy", &s);
        assert!(s.stop.busy_at_drain);

        // row-08 unstable cut: the end snapshot never stabilizes.
        let mut uc = QRun::base("s2-unstable");
        let zero = snap_ok(0, 0, 0, 0, 0, 0);
        let alt = snap_ok(4, 0, 4, 0, 0, 0);
        let cut = snap_ok(3, 192, 3, 192, 0, 0);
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
        cb.polls = [
            stop_batches(0, 3),
            vec![(timeout_poll(), 2)],
            stop_batches(3, 1),
            vec![(timeout_poll(), 300)],
        ]
        .concat();
        cb.stats[4] = stats_ok(4, 4, 0);
        cb.stats[5] = stats_ok(4, 4, 0);
        let (_tmp, s, _, _) = cb.run();
        assert_unsettled("confirm-batch", &s);

        // row-13 incoherent final stats: the re-read contradicts
        // the drain snapshot with no batch to explain it, so the
        // close-out bridge refuses to finalize at all. Louder
        // than partial, and never settled: no session exists to
        // carry a loss count.
        let mut mf = QRun::base("s2-moved-final");
        mf.stats[4] = stats_ok(4, 3, 0);
        let (tmp, result) = mf.launch();
        assert_eq!(result.exit_code, 1, "moved-final");
        assert!(
            std::fs::read(format!("{}/cap/session.json", tmp.as_str())).is_err(),
            "moved-final: no session finalizes"
        );

        // row-16 unreadable fresh counters: the equivalence
        // re-read itself fails.
        let mut fc = QRun::base("s2-fresh-counters");
        fc.snaps.truncate(4);
        let (_tmp, s, _, _) = fc.run();
        assert_unsettled("fresh-counters-unreadable", &s);

        // row-17 stale fresh stats: the re-read stats disagree
        // with the confirm final, readable and wrong.
        let mut fs = QRun::base("s2-fresh-stats");
        fs.stats[5] = stats_ok(9, 9, 0);
        let (_tmp, s, _, _) = fs.run();
        assert_unsettled("fresh-stats-stale", &s);
        // row-17b unreadable fresh stats: same gate, no read.
        let mut fu = QRun::base("s2-fresh-stats-unreadable");
        fu.stats.truncate(5);
        let (_tmp, s, _, _) = fu.run();
        assert_unsettled("fresh-stats-unreadable", &s);

        // row-19 equivalence poll batch: a record arrives at the
        // quiesce point itself.
        let mut pb = QRun::base("s2-poll-batch");
        pb.polls = [
            stop_batches(0, 3),
            vec![(timeout_poll(), 102)],
            stop_batches(3, 1),
            vec![(timeout_poll(), 200)],
        ]
        .concat();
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
        kernel.add_stats(stats_ok(0, 0, 0));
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
        collector.session_id = "cap-1".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.latch("duration".to_string());
        collector.end_window(&mut kernel, &mut clock);
        let result = collector.error_close(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut writer,
        );
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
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

    /// Drain-budget expiry with ready records: thirteen 1s
    /// stamps cover startup through the third drain batch, then
    /// the clock jumps past the drain budget on the fourth drain
    /// iteration. Fifty batches wait past confirm's polls, so the
    /// stop expires with records ready and never drained. Shared
    /// by the S3 budget row and S7.
    fn budget_expiry_run(tag: &str) -> (TestDir, Session) {
        let mut run = QRun::base(tag);
        run.clock = vec![1000000000u64; 13];
        run.clock.push(32000000000);
        run.polls = [
            stop_batches(0, 3),
            vec![(timeout_poll(), 102)],
            stop_batches(3, 50),
            vec![(timeout_poll(), 300)],
        ]
        .concat();
        let (tmp, s, _, _) = run.run();
        (tmp, s)
    }

    #[test]
    fn records_that_wait_at_the_end_are_stored_for_five_seconds() {
        for (jump, stored) in [(2, 3), (super::REST_NS / 1_000_000_000 + 1, 2)] {
            let mut run = QRun::base("rest");
            run.clock = vec![1000000000u64; 11];
            run.clock.push((1 + jump) * 1_000_000_000);
            let (tmp, result) = run.launch();
            assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
            let late = "records from before the end that are not stored: 1; \
                        the disk or the machine was too slow";
            assert_eq!(result.diagnostic, if stored == 3 { "" } else { late });
            let cap = format!("{}/cap", tmp.as_str());
            let events = read_text(&format!("{cap}/events.ndjson"));
            let attempts = count_occurrences(&events, "\"kind\":\"bounce_attempt\"");
            assert_eq!(attempts, stored);
            let session = parse_session(read_text(&format!("{cap}/session.json")).as_bytes());
            let session = session.expect("parse");
            assert_eq!(session.stop.drained_records, 3);
            assert_eq!(session.q_detail.loss_count, 3 - stored as u64);
        }
    }

    #[test]
    fn a_record_stamped_a_little_after_the_end_is_inside_the_window() {
        let tmp = TestDir::create("memveil-end").expect("mkdtemp");
        let mut run = QRun::base("late");
        let end = 1_100_000_000;
        run.polls = vec![
            (record_batch(0, 1_005_000_000, 64), 1),
            (record_batch(1, 1_006_000_000, 64), 1),
            (record_batch(2, end, 64), 1),
            (timeout_poll(), 300),
        ];
        let mut collector = Collector::new(run.config(&tmp));
        let result = collector.run(
            &mut run.kernel(),
            &mut run.clock(),
            &mut ScriptSignal::new(),
            &mut ScriptWriter::new(),
        );
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        assert!(collector.close_ns < end, "{}", collector.close_ns);
        assert_eq!(collector.end_ns, end + 1);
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
        kernel.add_stats(stats_ok(0, 0, 0));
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
        collector.session_id = "cap-1".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.latch("duration".to_string());
        collector.end_window(&mut kernel, &mut clock);
        let result = collector.error_close(
            &mut kernel,
            &mut clock,
            &mut ScriptSignal::new(),
            &mut writer,
        );
        assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
        let s = collector.assemble().expect("assemble");
        assert_eq!(s.q_terminal.status, "partial", "drain");
        assert!(!s.q_terminal.has_loss_count, "drain");

        // BUSY: the drain boundary never proved.
        let mut busy = QRun::base("s3-busy");
        busy.stats[2] = StatsOut {
            ok: false,
            received: 0,
            delivered: 0,
            malformed: 0,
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
        let mut collector = Collector::new(cfg);
        collector.normal_close(&mut kernel, &mut clock, &mut ScriptSignal::new());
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

    /// S4: a hookless capture never settles.
    ///
    /// PIN: exposure-only runs attach no attempt transport, so
    /// the terminal leg stays partial with unknown loss however
    /// complete the sweep reads.
    #[test]
    fn hookless_capture_scope_never_settles() {
        let mut run = QRun::base("s4-hookless");
        run.has_attempt = false;
        run.census = true;
        let (_tmp, s, _events, _session_text) = run.run();
        assert_eq!(s.q_terminal.status, "partial");
        assert!(!s.q_terminal.has_loss_count);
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
        cfg.census_cell = "none".to_string();
        cfg.lifetimes_cell = "none".to_string();
        cfg.has_lifetimes = true;
        let mut collector = Collector::new(cfg);
        collector.attach_ns = 100;
        collector.end_ns = 200;
        collector.session_id = "cap-100-4242".to_string();
        collector.recorded_at = utc_text(1_798_171_800);
        collector.stored.attempts = 5;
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

    /// S8: a settled scope with nonzero detail loss keeps a
    /// sub-window mapping row.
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
    fn terminal_zero_with_positive_detail_loss_keeps_a_sub_window_row() {
        let mut run = QRun::base("s8-map");
        run.mapping = true;
        // Two records found no room in the buffer.
        let full = snap_ok(5, 320, 3, 192, 2, 0);
        run.snaps[2..5].fill(full);
        let (_tmp, s, events, _session_text) = run.run();
        // Session detail loss is exactly counted and nonzero.
        assert!(s.q_detail.has_loss_count);
        assert_eq!(s.q_detail.loss_count, 2);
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
            .find(|source| source.source_id == "mapping-inventory")
            .expect("mapping row assembles");
        let span_start = row.window_start_ns;
        let span_end = row.window_end_ns;
        assert!(
            span_start < span_end,
            "ordered row span inside the session window"
        );
        assert!(span_end <= s.window_end_ns, "sub-window span");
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
    }

    /// S22: attempt-only end to end over shipping formats.
    ///
    /// Scripted fidelity of "a real complete capture must reach
    /// settled"; guest fidelity is the route recapture. Census
    /// rows give the session an exposure block without
    /// disturbing the attempt-stream proof.
    #[test]
    fn scripted_complete_capture_reaches_settled() {
        let mut script = QRun::base("s22-e2e");
        script.census = true;
        let (_tmp, s, _, _) = script.run();
        assert_reader_verifies(&_tmp, "settled scope");
        assert_eq!(s.q_terminal.status, "complete_for_scope", "settled scope");
        assert_eq!(
            s.q_terminal
                .has_loss_count
                .then_some(s.q_terminal.loss_count),
            Some(0),
            "settled scope"
        );
        assert!(s.finalized(), "settled scope");
    }

    /// Exposure line stamps bind scripted bundles to evaluation.
    ///
    /// RED: the writer emits non-fact lines at the legacy
    /// envelope stamp while the exposure contract requires the
    /// exposure stamp on every line, so a scripted exposure
    /// bundle reads unverified. The writer fix stamps the exposure
    /// line version on every event line of an exposure run; the legacy
    /// control below proves runs without an exposure selection
    /// keep their stamps and their bindings byte-identically.
    #[test]
    fn scripted_exposure_lines_verify_under_exposure_contract() {
        // Exposure arm: an attempt-only census run settles and
        // seals, so its bundle must verify and bind.
        let mut script = QRun::base("seal-lines-census");
        script.census = true;
        let (_tmp, session, events, _) = script.run();
        assert!(session.has_exposure, "census run carries exposure");
        for line in events.lines() {
            assert!(
                line.contains("\"schema_version\":\"0.7\""),
                "exposure stamp on every line: {line}"
            );
        }
        assert_reader_verifies(&_tmp, "exposure bundle verifies");
        assert_eq!(session.q_terminal.status, "complete_for_scope");
        assert!(session.finalized());
        // Legacy control: a run with no exposure selection keeps
        // legacy stamps and still verifies under the legacy contract.
        let plain = QRun::base("seal-lines-plain");
        let (_tmp, session, _, _) = plain.run();
        assert!(!session.has_exposure, "plain run carries no exposure");
        assert_reader_verifies(&_tmp, "legacy bundle still verifies");
    }
}
