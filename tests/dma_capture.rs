// SPDX-License-Identifier: GPL-3.0-or-later
//! Dma-paths capture tests: the dma channel end to end over
//! scripted fixture kernels (no BPF, no privileges).
//!
//! A dma-only run pairs unlinked completions wire-style with
//! minted mappings; a mixed attempts-plus-dma run links the
//! outer map through the pending path with the attempt
//! cited; a dangling release resolves unknown with the
//! frozen miss cause. Coverage rows, objects, facts, and
//! outer events persist in every shape.

use memveil::capture::buffers::FixtureBuffers;
use memveil::capture::collector::{
    ClockSource, Collector, CollectorConfig, GeomOut, KernelSource, MAP_TYPE_ARRAY,
    MAP_TYPE_RINGBUF, MissOut, PollOut, SignalSource, SnapOut, StatsOut,
};
use memveil::capture::dma::{
    DM_CNT_ACTIVE, DM_CNT_EMITTED, DM_CNT_RING_DROPS, DMA_NATIVE_COUNTERS, DmaCounters, DmaKernel,
    DmaPoll, FixtureDma,
};
use memveil::capture::journal_capture::{JournalCounters, JournalKernel, JournalPoll};
use memveil::capture::lifetimes::FixtureLifetimes;
use memveil::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, LiveWriter, WriterSource};
use memveil::model::event::parse_event;
use memveil::model::session::parse_session;
use memveil::platform::narrow::MV_OFFSETS_TABLE_LEN;
use memveil::platform::outcome::OpOut;
use memveil::platform::signal::SignalOut;
use memveil_ebpf_common::{
    Dma, MV_DMA_OP_ALLOC, MV_DMA_OP_FREE, MV_DMA_OP_MAP, MV_DMA_OP_UNMAP, MV_DMA_QUEUE_CREATE,
    MV_DMA_QUEUE_RETIRE, MV_DMA_QUEUE_USE, MV_DMA_USE_ADD,
};
use std::path::PathBuf;
use std::process::Command;

fn ok() -> OpOut {
    OpOut {
        ok: true,
        message: String::new(),
    }
}

/// Idle kernel: dma-only runs never deliver through it.
struct IdleKernel;

impl KernelSource for IdleKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        let (map_type, key_size, value_size, max_entries) = match name {
            "mv_counts" => (MAP_TYPE_ARRAY, 4, 8, 6),
            "mv_attempts" => (MAP_TYPE_RINGBUF, 0, 0, 8_388_608),
            "mv_offsets" => (MAP_TYPE_ARRAY, 4, MV_OFFSETS_TABLE_LEN as u32, 1),
            _ => (0, 0, 0, 0),
        };
        GeomOut {
            ok: true,
            map_type,
            key_size,
            value_size,
            max_entries,
            message: String::new(),
        }
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        self.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64, _capacity: u32) -> PollOut {
        PollOut {
            kind: "timeout".to_string(),
            frame: Vec::new(),
            required: 0,
            message: String::new(),
        }
    }
    fn stats(&mut self) -> StatsOut {
        StatsOut {
            ok: true,
            received: 0,
            delivered: 0,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: String::new(),
        }
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        self.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        SnapOut {
            ok: true,
            vals: vec![0, 0, 0, 0, 0, 0],
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        MissOut {
            ok: true,
            count: 0,
            message: String::new(),
            attempt: 0,
            has_copy_detail: false,
            has_lc_detail: false,
            bounce: 0,
            exit_misses: 0,
            sync_device: 0,
            sync_cpu: 0,
            lc_map: 0,
            lc_outer_enter: 0,
            lc_outer: 0,
            lc_unmap: 0,
            lc_release: 0,
            deferred: 0,
            recovered: 0,
            detail_error: String::new(),
        }
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

/// One scripted attempt batch: the wire layout mirrors the
/// collector's attempt payload (magic, version, flags, seq,
/// ktime, size, name), padded to 98 bytes.
fn attempt_batch(seq: u64, ktime: u64, size: u64, name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x3741564Du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&ktime.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    while out.len() < 98 {
        out.push(0);
    }
    out
}

/// A kernel serving one attempt batch, then timeouts.
struct AttemptKernel {
    served: bool,
    ktime: u64,
    size: u64,
}

impl KernelSource for AttemptKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64, _capacity: u32) -> PollOut {
        if self.served {
            return PollOut {
                kind: "timeout".to_string(),
                frame: Vec::new(),
                required: 0,
                message: String::new(),
            };
        }
        self.served = true;
        let payload = attempt_batch(1, self.ktime, self.size, "0000:00:0c.0");
        let required = payload.len() as u32;
        PollOut {
            kind: "batch".to_string(),
            frame: payload,
            required,
            message: String::new(),
        }
    }
    fn stats(&mut self) -> StatsOut {
        let delivered = u64::from(self.served);
        StatsOut {
            ok: true,
            received: delivered,
            delivered,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: String::new(),
        }
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        self.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        let vals = if self.served {
            vec![1, 64, 1, 64, 0, 0]
        } else {
            vec![0, 0, 0, 0, 0, 0]
        };
        SnapOut {
            ok: true,
            vals,
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

struct ScriptClock {
    now_ns: u64,
}

impl ClockSource for ScriptClock {
    fn now(&mut self) -> u64 {
        self.now_ns += 1_000_000;
        self.now_ns
    }
    fn sleep_ms(&mut self, _ms: i64) {}
}

struct QuietSignal;

impl SignalSource for QuietSignal {
    fn setup(&mut self) -> OpOut {
        ok()
    }
    fn check(&mut self) -> SignalOut {
        SignalOut {
            state: "none".to_string(),
            message: String::new(),
        }
    }
}

/// Idle journal: dma runs never arm it.
struct IdleJournal;

impl JournalKernel for IdleJournal {
    fn prepare(&mut self, _control: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn control(&mut self, _value: &[u8]) -> OpOut {
        ok()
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
        ok()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

/// Scripted relative offsets clear the confirmed opening:
/// the collector stamps the observation boundary after the
/// control write (one scripted tick past the anchored
/// control start), so relative fixtures start past that
/// tick. A zero entry is the unknown-entry marker, not
/// offset zero: it survives the skew as unknown.
const REL_SKEW_NS: u64 = 2_000_000;

fn skew_one(record: Dma) -> Dma {
    let mut out = record;
    if out.entry_ns != 0 {
        out.entry_ns += REL_SKEW_NS;
    }
    out.exit_ns += REL_SKEW_NS;
    out
}

fn skew_all(records: Vec<Dma>) -> Vec<Dma> {
    records.into_iter().map(skew_one).collect()
}

fn queue_create(token: u64, generation: u64, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_QUEUE_CREATE,
        flags: 0,
        dir: 0,
        seq: 0,
        entry_ns: exit_ns,
        exit_ns,
        token,
        idem: generation,
        vdev_index: 0,
        queue_index: 3,
        num_or_nents: 256,
        result: 0,
    }
}

fn queue_retire(token: u64, generation: u64, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_QUEUE_RETIRE,
        token,
        idem: generation,
        exit_ns,
        ..queue_create(token, generation, exit_ns)
    }
}

fn queue_use(token: u64, generation: u64, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_QUEUE_USE,
        token,
        idem: generation,
        exit_ns,
        num_or_nents: MV_DMA_USE_ADD,
        ..queue_create(token, generation, exit_ns)
    }
}

fn op_map(token: u64, size: u64, dir: u16, entry_ns: u64, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_OP_MAP,
        flags: 0,
        dir,
        seq: 0,
        entry_ns,
        exit_ns,
        token,
        idem: size,
        vdev_index: 0,
        queue_index: 0,
        num_or_nents: 0,
        result: 0,
    }
}

fn op_unmap(size: u64, dir: u16, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_OP_UNMAP,
        token: 0,
        idem: size,
        entry_ns: exit_ns,
        exit_ns,
        ..op_map(0, size, dir, 0, exit_ns)
    }
}

fn op_alloc(token: u64, size: u64, entry_ns: u64, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_OP_ALLOC,
        dir: 3,
        token,
        idem: size,
        entry_ns,
        exit_ns,
        ..op_map(token, size, 3, entry_ns, exit_ns)
    }
}

fn op_free(size: u64, exit_ns: u64) -> Dma {
    Dma {
        kind: MV_DMA_OP_FREE,
        ..op_unmap(size, 3, exit_ns)
    }
}

fn dma_counters(emitted: u64) -> Vec<u64> {
    let mut counters = vec![0u64; DMA_NATIVE_COUNTERS];
    counters[DM_CNT_EMITTED] = emitted;
    counters[DM_CNT_ACTIVE] = 0;
    counters
}

fn dma_config(output: &str, attempts: bool) -> CollectorConfig {
    CollectorConfig {
        output: output.to_string(),
        max_events_bytes: 1 << 27,
        has_attempt: attempts,
        has_journal: false,
        journal_only: false,
        profile_id: "matrix-dma".to_string(),
        has_dma: true,
        dma_cell: "ordinary-linux".to_string(),
        dma_profile: "matrix-dma".to_string(),
        duration_s: 1,
        ..Default::default()
    }
}

fn run_dma_capture<K: KernelSource>(
    tag: &str,
    kernel: &mut K,
    attempts: bool,
    records: Vec<Dma>,
) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    // The scripted submissions reconcile with the drain:
    // EMITTED counts exactly the scripted records.
    let emitted = records.len() as u64;
    let mut dma = FixtureDma::new_relative(skew_all(records), dma_counters(emitted));
    let cfg = dma_config(out.to_str().unwrap(), attempts);
    run_dma_capture_core(&out, kernel, cfg, &mut dma)
}

fn run_dma_capture_core<K: KernelSource>(
    out: &std::path::Path,
    kernel: &mut K,
    cfg: CollectorConfig,
    dma: &mut dyn memveil::capture::dma::DmaKernel,
) -> PathBuf {
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    run_dma_capture_clocked(out, kernel, cfg, dma, &mut clock)
}

fn run_dma_capture_clocked<K: KernelSource, C: ClockSource>(
    out: &std::path::Path,
    kernel: &mut K,
    cfg: CollectorConfig,
    dma: &mut dyn memveil::capture::dma::DmaKernel,
    clock: &mut C,
) -> PathBuf {
    let mut collector = Collector::new(cfg);
    let mut journal = IdleJournal;
    let mut lifetimes = FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
    let mut buffers_idle = FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_journal(
        kernel,
        &mut journal,
        &mut lifetimes,
        dma,
        &mut buffers_idle,
        &mut *clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    out.to_path_buf()
}

/// The one event line of a kind, else panic.
fn event_line<'a>(events: &'a str, kind: &str) -> &'a str {
    let marker = format!("\"kind\":\"{kind}\"");
    let mut found = None;
    for line in events.lines() {
        if line.contains(&marker) {
            assert!(found.is_none(), "one {kind} line");
            found = Some(line);
        }
    }
    found.expect("kind line persists")
}

fn dma_coverage(
    session: &memveil::model::session::Session,
) -> &memveil::model::exposure::CoverageSource {
    session
        .exposure
        .sources
        .iter()
        .find(|source| source.source_id == "dma-virtio-paths")
        .expect("dma coverage row persists")
}

/// A fixture source on a kernel with entry points no hook records.
struct GapDma {
    inner: FixtureDma,
    gaps: Vec<String>,
}

impl memveil::capture::dma::DmaKernel for GapDma {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }
    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }
    fn unrecorded(&self) -> Vec<String> {
        self.gaps.clone()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        self.inner.control(value)
    }
    fn poll(&mut self, timeout_ms: i64) -> memveil::capture::dma::DmaPoll {
        self.inner.poll(timeout_ms)
    }
    fn counters(&mut self) -> memveil::capture::dma::DmaCounters {
        self.inner.counters()
    }
    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }
    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

/// Ticks slowly enough to poll past the retention bound in one window.
struct FineClock {
    now_ns: u64,
}

impl ClockSource for FineClock {
    fn now(&mut self) -> u64 {
        self.now_ns += 10_000;
        self.now_ns
    }
    fn sleep_ms(&mut self, ms: i64) {
        self.now_ns += ms.max(0) as u64 * 1_000_000;
    }
}

/// Releases past the retention bound, with the last ones still queued when the
/// hooks detach: a device that stays busy through the close.
struct BusyDma {
    total: u64,
    served: u64,
    held_back: u64,
    base_ns: u64,
    detached: bool,
}

impl memveil::capture::dma::DmaKernel for BusyDma {
    fn prepare(&mut self, _control: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        let mut start = [0u8; 8];
        start.copy_from_slice(&value[8..16]);
        if u64::from_le_bytes(start) != 0 && self.base_ns == 0 {
            self.base_ns = u64::from_le_bytes(start);
        }
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64) -> memveil::capture::dma::DmaPoll {
        let ready = if self.detached {
            self.total
        } else {
            self.total - self.held_back
        };
        let data = if self.base_ns != 0 && self.served < ready {
            self.served += 1;
            memveil_ebpf_common::encode_dma(&op_unmap(4096, 1, self.base_ns + REL_SKEW_NS + 1))
                .to_vec()
        } else {
            Vec::new()
        };
        memveil::capture::dma::DmaPoll { ok: true, data }
    }
    fn counters(&mut self) -> memveil::capture::dma::DmaCounters {
        memveil::capture::dma::DmaCounters {
            ok: true,
            values: dma_counters(self.total),
        }
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn a_busy_device_at_close_is_loss_not_failure() {
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-busy-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let bound = memveil::capture::dma::DMA_MAX_RETAINED as u64;
    let mut dma = BusyDma {
        total: bound + 8,
        served: 0,
        held_back: 4,
        base_ns: 0,
        detached: false,
    };
    let cfg = dma_config(out.to_str().unwrap(), false);
    // The helper asserts exit 0.
    let mut clock = FineClock { now_ns: 1_000_000 };
    let out = run_dma_capture_clocked(&out, &mut IdleKernel, cfg, &mut dma, &mut clock);
    assert_eq!(dma.served, bound + 8, "the close drains every record");
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).reason, "quarantined");
    let totals = session
        .evidence
        .iter()
        .find(|item| item.source == "dma-virtio-paths.totals")
        .expect("totals persist");
    assert!(
        totals.interpretation.ends_with("not_retained=8"),
        "{}",
        totals.interpretation
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn direct_maps_name_their_own_hook_and_gaps_stay_visible() {
    let direct = |record: Dma| Dma {
        flags: memveil_ebpf_common::MV_DMA_FLAG_DIRECT,
        ..record
    };
    let records = vec![
        direct(op_map(9, 4096, 1, 100, 150)),
        direct(op_unmap(4096, 1, 200)),
        op_map(10, 8192, 2, 300, 350),
    ];
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-direct-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut dma = GapDma {
        inner: FixtureDma::new_relative(skew_all(records), dma_counters(3)),
        gaps: vec!["dma_map_sgtable".to_string(), "dma_iova_link".to_string()],
    };
    let cfg = dma_config(out.to_str().unwrap(), false);
    let out = run_dma_capture_core(&out, &mut IdleKernel, cfg, &mut dma);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    let coverage = dma_coverage(&session);
    assert_eq!(
        (coverage.status.as_str(), coverage.reason.as_str()),
        ("partial", "channel-not-recorded")
    );
    let noted = |source: &str| {
        session
            .evidence
            .iter()
            .find(|item| item.source == source)
            .map(|item| item.interpretation.clone())
            .expect("provenance persists")
    };
    assert_eq!(
        noted("dma-virtio-paths.not_recorded"),
        "dma_map_sgtable, dma_iova_link"
    );
    assert!(noted("dma-virtio-paths.totals").contains("emitted=3 ring_drops=0 not_retained=0"));
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let count = |text: &str| events.matches(text).count();
    assert_eq!(count("\"hook\":\"fexit:dma_map_phys\""), 1);
    assert_eq!(count("\"hook\":\"fentry:dma_unmap_phys\""), 1);
    assert_eq!(count("\"hook\":\"fexit:dma_map_page_attrs\""), 1);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn dma_only_capture_pairs_unlinked_wire() {
    // No attempt source selected: the outer map still
    // pairs wire-style with a minted mapping (the outer
    // result is preserved), but its path resolves
    // unknown — attempt coverage is insufficient to
    // claim direct. The release stays unlinked-unknown
    // with the miss identity, and the queue create
    // persists its transition fact plus object.
    let mut kernel = IdleKernel;
    let out = run_dma_capture(
        "unlinked-wire",
        &mut kernel,
        false,
        vec![
            queue_create(5, 1, 40),
            op_map(9, 4096, 1, 100, 150),
            op_unmap(4096, 1, 200),
        ],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    let coverage = dma_coverage(&session);
    assert_eq!(coverage.status, "available");
    assert_eq!(coverage.capability, "dma-paths");
    assert_eq!(session.exposure.objects.len(), 1);
    assert_eq!(session.exposure.objects[0].object_class, "queue");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(events.contains("\"kind\":\"map_result\""), "map persists");
    assert!(events.contains("\"kind\":\"unmap\""), "unmap persists");
    assert!(
        events.contains("\"wire_identity\":\"known\""),
        "unlinked map mints wire-style"
    );
    assert!(
        events.contains("map-to-device-unknown"),
        "unknown fact persists without attempt coverage: {events}"
    );
    assert!(
        events.contains("unmap-to-device-unknown"),
        "release fact persists unlinked"
    );
    let unmap = event_line(&events, "unmap");
    assert!(
        unmap.contains("\"wire_identity\":\"miss\""),
        "release without identity carries miss: {unmap}"
    );
    assert!(
        events.contains("\"kind\":\"exposure_fact\""),
        "fact lines persist"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn unknown_list_size_is_shown_with_its_reason_and_never_summed() {
    // One map of 4096 bytes and one whose list was too long to read.
    let mut long = op_map(10, 0, 1, 1_300_000, 1_400_000);
    long.flags = 1 << 3;
    let out = run_dma_capture(
        "unsized",
        &mut IdleKernel,
        false,
        vec![op_map(9, 4096, 1, 1_100_000, 1_200_000), long],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let parsed: Vec<_> = events
        .lines()
        .map(|line| parse_event(line.as_bytes()).expect("line parses"))
        .collect();
    let map = parsed
        .iter()
        .find(|ev| ev.kind == "map_result" && !ev.map_result.has_mapped_bytes)
        .expect("the unsized map is kept");
    assert!(map.map_result.success);
    assert_eq!(map.map_result.mapped_bytes_reason, "scatter-list-too-long");
    let fact = parsed
        .iter()
        .find(|ev| ev.kind == "exposure_fact" && ev.fact.length_bytes.is_none())
        .expect("the unsized fact is kept");
    assert_eq!(fact.fact.length_bytes_reason, "scatter-list-too-long");
    for format in ["text", "markdown"] {
        let report = run_report(&out, &["--format", format]);
        assert!(
            report.contains("scatter-list-too-long"),
            "{format}: {report}"
        );
        assert!(
            report.contains("1 mapping of unknown size; bytes withheld"),
            "{format}: {report}"
        );
        assert!(!report.contains("mapped_bytes_total = 4096"), "{report}");
    }
}

#[test]
fn dma_attempt_link_takes_pending_path() {
    // One attempt inside the outer map window: the pre-pass
    // join links them, the map cites the attempt op through
    // the pending path (no wire fields on the linked map),
    // and the fact reads bounced.
    let mut kernel = AttemptKernel {
        served: false,
        ktime: 500_000_000,
        size: 4096,
    };
    let out = run_dma_capture(
        "linked-pending",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 800_000_000), op_unmap(4096, 1, 200)],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "available");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("\"kind\":\"bounce_attempt\""),
        "attempt persists"
    );
    assert!(
        events.contains("map-to-device-bounced"),
        "linked fact reads bounced: {events}"
    );
    // The linked map cites the attempt op id (op1: seq 1)
    // and pairs through the pending store: paired lines
    // carry direct correlation, and no wire identity is
    // minted for the linked completion.
    assert!(events.contains("\"operation_id\":\"op1\""), "op cited");
    let map = event_line(&events, "map_result");
    assert!(
        map.contains("\"wire_generation\":null"),
        "linked map carries no wire fields: {map}"
    );
    assert!(
        map.contains("\"mapping_id\":\"gen-"),
        "linked map carries its mapping: {map}"
    );
    assert!(
        map.contains("\"correlation\":\"direct\""),
        "linked map pairs through pending: {map}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_dangling_unmap_resolves_unknown() {
    // An unmap with no live mapping resolves unknown with
    // the frozen miss cause: the release persists, the row
    // stays available, and nothing mints.
    let mut kernel = IdleKernel;
    let out = run_dma_capture(
        "dangling-miss",
        &mut kernel,
        false,
        vec![op_unmap(4096, 1, 200)],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "available");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(events.contains("\"kind\":\"unmap\""), "release persists");
    assert!(
        events.contains("\"wire_identity\":\"miss\""),
        "dangling release carries miss: {events}"
    );
    let unmap = event_line(&events, "unmap");
    assert!(
        unmap.contains("\"correlation\":\"unpaired\""),
        "dangling release reads unpaired: {unmap}"
    );
    assert_eq!(session.q_corr_mapping.status, "partial");
    assert!(
        session
            .q_corr_mapping
            .reason
            .contains("release of unknown mapping"),
        "frozen cause persists: {}",
        session.q_corr_mapping.reason
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_coherent_cycle_persists_facts_only() {
    // Alloc/free cycles persist dma-operation facts with
    // no lifecycle event kind: no map_result, no unmap.
    let mut kernel = IdleKernel;
    let out = run_dma_capture(
        "coherent-facts",
        &mut kernel,
        false,
        vec![op_alloc(11, 8192, 100, 150), op_free(8192, 250)],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "available");
    assert!(session.exposure.objects.is_empty());
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(!events.contains("\"kind\":\"map_result\""), "no map event");
    assert!(!events.contains("\"kind\":\"unmap\""), "no unmap event");
    assert!(
        events.contains("alloc-none-unknown"),
        "alloc fact persists without attempt coverage: {events}"
    );
    assert!(
        events.contains("free-none-unknown"),
        "free fact persists unlinked"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_queue_use_window_aggregates_counts() {
    // Create + use + retire on one line: the transition
    // facts persist per event and one windowed use fact
    // aggregates the use counts with path unknown.
    let mut kernel = IdleKernel;
    let out = run_dma_capture(
        "use-window",
        &mut kernel,
        false,
        vec![
            queue_create(5, 1, 40),
            queue_use(5, 1, 100),
            queue_use(5, 1, 110),
            queue_retire(5, 1, 200),
        ],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "available");
    assert_eq!(session.exposure.objects.len(), 1);
    assert_eq!(session.exposure.objects[0].state, "retired");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(events.contains("uses-unknown"), "use window persists");
    for format in ["text", "markdown"] {
        let report = run_report(&out, &["--format", format]);
        assert!(
            report.contains("virtio queues: 1 retained generation, 1 use window, 2 observed use-hook calls (not I/O operations)"),
            "capture replay counts uses, not queue presence: {report}"
        );
    }
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_tick_drain_clears_backlog_past_close_budget() {
    // A chatty channel (10.6k queue uses, then 300 oracle
    // map/unmap pairs) exceeds what one-record ticks plus
    // the 10k close drain can absorb: the tick must clear
    // the backlog itself, or the close reconciliation
    // fails and the tail — every oracle map here — never
    // persists.
    let mut kernel = IdleKernel;
    let mut records = Vec::new();
    for i in 0..10_600u64 {
        records.push(queue_use(7, 1, 40 + i));
    }
    for i in 0..300u64 {
        let at = 20_000 + i * 10;
        records.push(op_map(1000 + i, 4096, 1, at, at + 5));
        records.push(op_unmap(4096, 1, at + 6));
    }
    let out = run_dma_capture("drain-backlog", &mut kernel, false, records);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "available");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert_eq!(
        events.matches("\"kind\":\"map_result\"").count(),
        300,
        "every oracle map persists"
    );
    assert_eq!(
        events.matches("\"kind\":\"unmap\"").count(),
        300,
        "every oracle unmap persists"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_outer_events_carry_readable_backends() {
    // Report reads every persisted line strictly: dma
    // outer map/unmap lines must carry a valid backend
    // (the tracing vocabulary, like the lifecycle
    // channel's identical hooks), or report rejects the
    // whole capture.
    let mut kernel = IdleKernel;
    let out = run_dma_capture(
        "readable-backend",
        &mut kernel,
        false,
        vec![op_map(9, 4096, 1, 100, 150), op_unmap(4096, 1, 200)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    for (index, line) in events.lines().enumerate() {
        parse_event(line.as_bytes()).unwrap_or_else(|err| panic!("line {index} parses: {err:?}"));
    }
    for kind in ["map_result", "unmap"] {
        let line = event_line(&events, kind);
        assert!(
            line.contains("\"backend\":\"tracing\""),
            "{kind} carries the tracing backend: {line}"
        );
    }
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_unrelated_queue_use_never_attributes_ops() {
    // Attempt source selected, zero attempts: ops resolve
    // direct, but queue observations beside them stay
    // unattributed co-occurrence — the op facts carry no
    // device-sharing claim. The transition-only shape
    // (create/retire with no use at all) attributes
    // nothing either.
    let shapes = [
        (
            "unrelated-use",
            vec![queue_use(5, 1, 100), op_map(9, 4096, 1, 200, 250)],
            true,
        ),
        (
            "transitions-only",
            vec![
                queue_create(5, 1, 40),
                op_map(9, 4096, 1, 200, 250),
                queue_retire(5, 1, 300),
            ],
            false,
        ),
    ];
    for (tag, records, uses) in shapes {
        let mut kernel = IdleKernel;
        let out = run_dma_capture(tag, &mut kernel, true, records);
        let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
        let mut op_facts = 0;
        for line in events.lines() {
            if line.contains("\"kind\":\"exposure_fact\"")
                && line.contains("\"direction\":\"map-to-device-direct\"")
            {
                op_facts += 1;
                assert!(
                    line.contains("\"peer_class\":\"none-observed\""),
                    "{tag}: direct op beside queue records claims no sharing: {line}"
                );
            }
        }
        assert_eq!(op_facts, 1, "{tag}: one direct op fact persists");
        assert_eq!(
            events.contains("uses-unknown"),
            uses,
            "{tag}: use-window co-occurrence recorded separately"
        );
        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }
}

/// One MVCP v2 known copy frame (56 bytes): kind copy,
/// to-device + known flags, reason none, no mapping identity.
fn copy_frame(seq: u64, ktime: u64, requested: u64, effective: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x5043_564Du32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&0x3u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&ktime.to_le_bytes());
    out.extend_from_slice(&requested.to_le_bytes());
    out.extend_from_slice(&effective.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out
}

fn op_map_failed(token: u64, size: u64, dir: u16, entry_ns: u64, exit_ns: u64) -> Dma {
    Dma {
        result: -1,
        ..op_map(token, size, dir, entry_ns, exit_ns)
    }
}

/// A kernel serving scripted attempt/copy frames in
/// order (copy channel maps included), then timeouts.
struct ScriptedKernel {
    frames: Vec<Vec<u8>>,
    served: usize,
}

impl KernelSource for ScriptedKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, channel: i64, name: &str) -> GeomOut {
        if channel == 2 {
            if name == "mv_counts" {
                return IdleKernel.map_info(name);
            }
            let geom = match name {
                "mv_copies" => (MAP_TYPE_RINGBUF, 0, 0, 8_388_608),
                "mv_copy_fb" => (MAP_TYPE_ARRAY, 4, 8, 4),
                "mv_claims" => (MAP_TYPE_ARRAY, 4, 16, 4096),
                _ => (0, 0, 0, 0),
            };
            return GeomOut {
                ok: true,
                map_type: geom.0,
                key_size: geom.1,
                value_size: geom.2,
                max_entries: geom.3,
                message: String::new(),
            };
        }
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64, _capacity: u32) -> PollOut {
        if self.served >= self.frames.len() {
            return PollOut {
                kind: "timeout".to_string(),
                frame: Vec::new(),
                required: 0,
                message: String::new(),
            };
        }
        let frame = self.frames[self.served].clone();
        self.served += 1;
        let required = frame.len() as u32;
        PollOut {
            kind: "batch".to_string(),
            frame,
            required,
            message: String::new(),
        }
    }
    fn stats(&mut self) -> StatsOut {
        let delivered = self.served as u64;
        StatsOut {
            ok: true,
            received: delivered,
            delivered,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: String::new(),
        }
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        self.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        let served = self.served as u64;
        SnapOut {
            ok: true,
            vals: vec![served, served * 64, served, served * 64, 0, 0],
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_copy_then_outer_failure_retains_without_mapping() {
    // A copy followed by outer failure, end to end: the
    // copy persists, the failure resolves the linked op
    // with no mapping minted, and the whole capture
    // replays. No outer success is claimed anywhere.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-copyfail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = ScriptedKernel {
        frames: vec![
            attempt_batch(1, 500_000_000, 4096, "0000:00:0c.0"),
            copy_frame(7, 501_000_000, 4096, 4096),
        ],
        served: 0,
    };
    let mut cfg = dma_config(out.to_str().unwrap(), true);
    cfg.has_copy = true;
    cfg.copy_ring_bytes = 8_388_608;
    let mut dma = FixtureDma::new_relative(
        skew_all(vec![op_map_failed(9, 4096, 1, 100, 800_000_000)]),
        dma_counters(1),
    );
    let out = run_dma_capture_core(&out, &mut kernel, cfg, &mut dma);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "available");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    for (index, line) in events.lines().enumerate() {
        parse_event(line.as_bytes()).unwrap_or_else(|err| panic!("line {index} parses: {err:?}"));
    }
    assert!(events.contains("\"kind\":\"copy\""), "copy retained");
    let map = event_line(&events, "map_result");
    let parsed = parse_event(map.as_bytes()).expect("failure parses");
    assert!(!parsed.map_result.success, "outer failure recorded");
    assert_eq!(
        parsed.map_result.operation_id, "op1",
        "failure cites the attempt op"
    );
    assert!(
        !parsed.map_result.has_mapping_id,
        "a failed outer mints no mapping"
    );
    assert_eq!(
        parsed.source_correlation, "direct",
        "failure resolves pending"
    );
    let fact = event_line(&events, "exposure_fact");
    let parsed = parse_event(fact.as_bytes()).expect("fact parses");
    assert_eq!(parsed.fact.direction, "map-to-device-bounced");
    assert_eq!(parsed.fact.native_result, Some(-1));
    // Replay proof: the same
    // capture replays through the ordinary reader
    // (`memveil report`), which must show the copy's
    // effective bytes and its unpaired attribution
    // beside the failed outer result and the absent
    // mapping — not just the persisted lines above.
    let text = run_report(&out, &[]);
    // This kernel never reads its miss counters, so the count is a floor.
    assert!(
        text.contains("copy_original_to_bounce_bytes = at least 4096 bytes"),
        "replay measures the copy's effective bytes: {text}"
    );
    assert!(
        text.contains("1 unpaired copy events excluded from copy attribution"),
        "replay leaves the record-local copy unattributed: {text}"
    );
    assert!(
        text.contains("dmo-9-0 [dma-virtio-paths] dma-operation result peer=device result=-1"),
        "replay shows the failed outer result: {text}"
    );
    assert!(
        text.contains("No completed lifetimes."),
        "replay completes the lifetime section: {text}"
    );
    assert!(
        !text.contains("mappings still open"),
        "replay mints no mapping for the failed outer: {text}"
    );
    let json = run_report(&out, &["--format", "json"]);
    assert!(
        json.contains("\"name\": \"copy_original_to_bounce_bytes\", \"value\": \"4096\""),
        "replay JSON carries the exact effective bytes: {json}"
    );
    // Assert the unpaired count VALUE
    // inside the copy_attribution relation — the key
    // alone renders with no copies present, so only
    // the status and loss count prove the pairing
    // outcome reached JSON.
    let attr = json
        .split("\"copy_attribution\"")
        .nth(1)
        .expect("replay JSON carries copy attribution");
    let attr = attr
        .split("\"sync_attribution\"")
        .next()
        .expect("relations render in order");
    assert!(
        attr.contains("\"status\": \"partial\""),
        "replay JSON marks the unpaired copy partial: {json}"
    );
    assert!(
        attr.contains("\"loss_count\": \"1\""),
        "replay JSON counts one unpaired copy: {json}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_gap_record_drops_counted_at_confirmed_open() {
    // The observation boundary is the confirmed
    // post-write readback: a record between the control
    // start and the confirmed stamp drops counted as an
    // edge effect, while a record past the stamp
    // resolves.
    let mut kernel = IdleKernel;
    // Unskewed offsets: the gap record sits between the
    // control start and the confirmed stamp, the edge
    // record past the stamp.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-gap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let cfg = dma_config(out.to_str().unwrap(), false);
    let mut dma = FixtureDma::new_relative(
        vec![
            op_map(9, 4096, 1, 400_000, 500_000),
            op_map(10, 4096, 1, 1_500_000, 1_600_000),
        ],
        dma_counters(2),
    );
    let out = run_dma_capture_core(&out, &mut kernel, cfg, &mut dma);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert_eq!(
        events.matches("\"dma-operation\"").count(),
        1,
        "only the post-boundary op resolves: {events}"
    );
    assert!(
        session
            .evidence
            .iter()
            .any(|item| item.source == "dma-virtio-paths"
                && item.interpretation == "dropped_out_of_window=1"),
        "gap record drops counted"
    );
    // Replay proof: the same
    // capture replays through the normal reader,
    // which must show the confirmed boundary, the
    // one retained operation, and the counted gap.
    // The confirmed stamp sits exactly one scripted
    // tick past the control anchor, and the anchor
    // falls out of the retained op's own start
    // minus its known 1.5 ms relative entry — no
    // self-read of the persisted window start.
    let fact = event_line(&events, "exposure_fact");
    let parsed = parse_event(fact.as_bytes()).expect("retained fact parses");
    assert_eq!(parsed.fact.direction, "map-to-device-unknown");
    let anchor = parsed
        .fact
        .observed_start
        .checked_sub(1_500_000)
        .expect("anchor inside the observed start");
    let confirmed = anchor.checked_add(1_000_000).expect("confirmed stamp");
    let coverage = dma_coverage(&session);
    assert_eq!(
        coverage.window_start_ns, confirmed,
        "the persisted boundary is the confirmed stamp"
    );
    let text = run_report(&out, &[]);
    assert!(
        text.contains(&format!("window=[{confirmed},")),
        "replay shows the confirmed boundary: {text}"
    );
    assert!(
        text.contains("exposure facts (1):"),
        "replay retains exactly one operation: {text}"
    );
    assert!(
        text.contains("dmo-10-1 [dma-virtio-paths] dma-operation"),
        "replay retains the post-boundary op: {text}"
    );
    assert!(
        !text.contains("dmo-9-"),
        "replay drops the gap record: {text}"
    );
    // The reader surfaces the counted
    // gap in JSON too — assert the surfaced gap
    // count, not just the persisted session evidence
    // and the replay absence-effect.
    let json = run_report(&out, &["--format", "json"]);
    assert!(
        json.contains("dropped_out_of_window=1"),
        "replay JSON surfaces the gap count: {json}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A scripted clock with a fixture-shared jump: polls can
/// move time past the close deadline mid-drain. The tick
/// is shared with the fixture so recorded polls read the
/// same scripted time without advancing it.
struct JumpClock {
    now_ns: std::rc::Rc<std::cell::Cell<u64>>,
    jump: std::rc::Rc<std::cell::Cell<u64>>,
}

impl ClockSource for JumpClock {
    fn now(&mut self) -> u64 {
        self.now_ns.set(self.now_ns.get() + 1_000_000);
        self.now_ns.get() + self.jump.get()
    }
    fn sleep_ms(&mut self, _ms: i64) {}
}

/// A dma fixture for the close-deadline pins. The
/// exhaustion pin jumps the shared clock past the close
/// deadline on a scripted post-close empty poll: the
/// first close loop settles before the jump, the second
/// loop's top-check passes before it, and only a
/// post-counter deadline re-check can refuse the
/// terminal claim. The wait-cap pin instead holds the
/// first loop unsettled with no jump, so scripted ticks
/// burn the bound while the loop keeps polling. The
/// per-poll pin withholds records until close, jumps
/// near the deadline on the first post-close poll, and
/// advances the shared tick on every data poll, so one
/// call spans several polls with a moving clock. Every
/// poll records its granted timeout for the cap pins.
struct DeadlineDma {
    records: Vec<Dma>,
    counters: Vec<u64>,
    open: bool,
    base_ns: u64,
    closed: bool,
    post_close_empties: u32,
    jump: std::rc::Rc<std::cell::Cell<u64>>,
    /// Fires the jump on this post-close empty poll
    /// (None disables it: the deadline then exhausts
    /// by scripted ticks alone).
    jump_on_empty: Option<u32>,
    /// Holds ACTIVE nonzero once closed, so the first
    /// close loop keeps polling until the bound burns.
    hold_active_after_close: bool,
    /// Withholds scripted records until the close
    /// write, so the close drain (not the ticks)
    /// consumes them.
    hold_until_close: bool,
    /// Fires this jump on the first post-close poll
    /// (None disables it), before recording it.
    jump_on_first_post_close: Option<u64>,
    /// Advances the shared tick by this many ns on
    /// every data poll (0 disables it).
    advance_per_data_poll_ns: u64,
    /// True once the first-post-close jump fired.
    jump_fired: bool,
    /// The shared scripted tick: a poll-time read (plus
    /// the jump) equals the caller's last `now`, since
    /// neither advances between the two.
    tick: std::rc::Rc<std::cell::Cell<u64>>,
    /// Every poll's (timeout_ms, now_ns, closed).
    waits: std::rc::Rc<std::cell::RefCell<Vec<(i64, u64, bool)>>>,
    /// True per poll that served a record, in lockstep
    /// with `waits`.
    data_flags: std::rc::Rc<std::cell::RefCell<Vec<bool>>>,
    /// The close-epoch end carried by the disable
    /// control: the same shadowed close read the
    /// deadline adds the bound to.
    close_end_ns: std::rc::Rc<std::cell::Cell<u64>>,
}

impl DmaKernel for DeadlineDma {
    fn prepare(&mut self, _control: &[u8]) -> OpOut {
        self.open = true;
        ok()
    }
    fn attach(&mut self) -> OpOut {
        OpOut {
            ok: self.open,
            message: String::new(),
        }
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        if self.open && value.len() == memveil::capture::dma::CONTROL_LEN {
            let mut start = [0u8; 8];
            let mut end = [0u8; 8];
            let mut flag = [0u8; 8];
            let mut observe = [0u8; 8];
            start.copy_from_slice(&value[8..16]);
            end.copy_from_slice(&value[16..24]);
            flag.copy_from_slice(&value[24..32]);
            observe.copy_from_slice(&value[32..40]);
            if u64::from_le_bytes(flag) != 0 {
                self.base_ns = u64::from_le_bytes(start);
            } else if u64::from_le_bytes(end) != 0 {
                self.closed = true;
                if u64::from_le_bytes(observe) == 0 {
                    // The disable write carries the
                    // shadowed close read the deadline
                    // is computed from.
                    self.close_end_ns.set(u64::from_le_bytes(end));
                }
            }
        }
        OpOut {
            ok: self.open && value.len() == memveil::capture::dma::CONTROL_LEN,
            message: String::new(),
        }
    }
    fn poll(&mut self, timeout_ms: i64) -> DmaPoll {
        if self.closed && !self.jump_fired {
            self.jump_fired = true;
            if let Some(amount) = self.jump_on_first_post_close {
                self.jump.set(self.jump.get() + amount);
            }
        }
        self.waits
            .borrow_mut()
            .push((timeout_ms, self.tick.get() + self.jump.get(), self.closed));
        if !self.open {
            self.data_flags.borrow_mut().push(false);
            return DmaPoll {
                ok: false,
                data: Vec::new(),
            };
        }
        if !self.records.is_empty() && (!self.hold_until_close || self.closed) {
            let mut record = self.records.remove(0);
            if record.entry_ns != 0 {
                record.entry_ns = self.base_ns.saturating_add(record.entry_ns);
            }
            record.exit_ns = self.base_ns.saturating_add(record.exit_ns);
            let advance = self.advance_per_data_poll_ns;
            self.tick.set(self.tick.get() + advance);
            self.data_flags.borrow_mut().push(true);
            return DmaPoll {
                ok: true,
                data: memveil_ebpf_common::encode_dma(&record).to_vec(),
            };
        }
        self.data_flags.borrow_mut().push(false);
        if self.closed {
            self.post_close_empties += 1;
            if Some(self.post_close_empties) == self.jump_on_empty {
                self.jump.set(self.jump.get() + 10_000_000_000);
            }
        }
        DmaPoll {
            ok: true,
            data: Vec::new(),
        }
    }
    fn counters(&mut self) -> DmaCounters {
        let mut values = self.counters.clone();
        if self.closed && self.hold_active_after_close {
            values[DM_CNT_ACTIVE] = 1;
        }
        DmaCounters {
            ok: self.open,
            values,
        }
    }
    fn detach(&mut self) -> OpOut {
        ok()
    }
    fn close(&mut self) -> OpOut {
        self.open = false;
        ok()
    }
}

#[test]
fn dma_close_deadline_exhaustion_refuses_terminal() {
    // The deadline exhausts inside the close drain (past
    // the first loop's settle, inside the second loop's
    // poll): the counters still read clean, but terminal
    // completeness is refused — the row quarantines
    // instead of claiming complete. Drained data still
    // persists; only the completeness claim is refused.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-deadline-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = IdleKernel;
    let cfg = dma_config(out.to_str().unwrap(), false);
    let jump = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let tick = std::rc::Rc::new(std::cell::Cell::new(1_000_000u64));
    let waits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let data_flags = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let close_end_ns = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let mut dma = DeadlineDma {
        records: vec![
            op_map(9, 4096, 1, 2_000_000, 2_000_005),
            op_map(10, 4096, 1, 2_000_010, 2_000_015),
            op_map(11, 4096, 1, 2_000_020, 2_000_025),
        ],
        counters: dma_counters(3),
        open: false,
        base_ns: 0,
        closed: false,
        post_close_empties: 0,
        jump: jump.clone(),
        jump_on_empty: Some(2),
        hold_active_after_close: false,
        hold_until_close: false,
        jump_on_first_post_close: None,
        advance_per_data_poll_ns: 0,
        jump_fired: false,
        tick: tick.clone(),
        waits: waits.clone(),
        data_flags: data_flags.clone(),
        close_end_ns: close_end_ns.clone(),
    };
    let mut clock = JumpClock { now_ns: tick, jump };
    let out = run_dma_capture_clocked(&out, &mut kernel, cfg, &mut dma, &mut clock);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    let coverage = dma_coverage(&session);
    assert_eq!(
        coverage.status, "partial",
        "deadline exhaustion refuses terminal completeness"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert_eq!(
        events.matches("\"dma-operation\"").count(),
        3,
        "drained data still persists"
    );
    assert_deadline_waits_capped(&waits.borrow(), close_end_ns.get());
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// The close-drain bound both close loops share
/// (`JOURNAL_STOP_NS` in `src/capture/collector.rs`):
/// the deadline is the close read plus this bound.
const CLOSE_BOUND_NS: u64 = 5_000_000_000;

/// The per-call wait the first close loop requests
/// (`dma_poll_deadline(dma, clock, 10, deadline)`):
/// the cap under test is this request cut to the
/// remaining bound.
const CLOSE_WAIT_MS: i64 = 10;

/// Pin the per-poll wait cap: every recorded
/// post-close wait must sit at or under the remaining
/// bound computed from its own poll time. Pre-close
/// polls carry no deadline and are skipped. Returns
/// the smallest post-close cap observed, so the
/// wait-cap pins can prove the capping regime
/// actually engaged (a pin that never sees remaining
/// < 10 ms proves nothing about the cap).
fn assert_deadline_waits_capped(waits: &[(i64, u64, bool)], close_end_ns: u64) -> i64 {
    assert_ne!(
        close_end_ns, 0,
        "the close path must reach the disable write"
    );
    let deadline = close_end_ns.saturating_add(CLOSE_BOUND_NS);
    let mut post_close = 0u32;
    let mut min_cap = CLOSE_WAIT_MS;
    for (timeout_ms, now_ns, closed) in waits {
        if !closed {
            continue;
        }
        post_close += 1;
        let remaining_ms =
            (deadline.saturating_sub(*now_ns) / 1_000_000).min(i64::MAX as u64) as i64;
        let cap = CLOSE_WAIT_MS.min(remaining_ms.max(0));
        min_cap = min_cap.min(cap);
        assert!(
            *timeout_ms <= cap,
            "post-close wait {timeout_ms} ms exceeds the remaining cap {cap} ms at {now_ns} ns"
        );
    }
    assert!(post_close > 0, "the close drain must poll at least once");
    min_cap
}

/// The close-drain wait cap (per-poll): with the
/// first close loop held unsettled and no jump, the
/// 1 ms scripted ticks burn the 5 s bound while the
/// loop keeps polling, so late polls must carry waits
/// below the 10 ms request. Every recorded post-close
/// wait is judged against the remaining bound at its
/// own poll time, and the pin fails unless the capping
/// regime actually engaged.
///
/// The cap is per POLL: `dma_poll_deadline` re-reads
/// the clock and re-caps the wait inside its drain
/// loop, so each blocking poll carries its own
/// remaining bound (the multi-poll pin below proves
/// the recomputation). The loop-1 post-counter re-check
/// stays defense-in-depth — outcome-redundant given
/// the second loop's own top-check — while the wait
/// cap is the load-bearing half: it bounds real close
/// latency, and an uncapped-wait regression fails this
/// pin while passing the exhaustion pin above.
#[test]
fn dma_close_waits_cap_to_remaining_bound() {
    // Held unsettled, the first close loop polls until
    // the bound burns: terminal completeness is refused
    // (partial) and every granted wait stays capped to
    // the remaining bound at its poll time.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-waitcap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = IdleKernel;
    let cfg = dma_config(out.to_str().unwrap(), false);
    let jump = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let tick = std::rc::Rc::new(std::cell::Cell::new(1_000_000u64));
    let waits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let close_end_ns = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let data_flags = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut dma = DeadlineDma {
        records: Vec::new(),
        counters: dma_counters(0),
        open: false,
        base_ns: 0,
        closed: false,
        post_close_empties: 0,
        jump: jump.clone(),
        jump_on_empty: None,
        hold_active_after_close: true,
        hold_until_close: false,
        jump_on_first_post_close: None,
        advance_per_data_poll_ns: 0,
        jump_fired: false,
        tick: tick.clone(),
        waits: waits.clone(),
        data_flags: data_flags.clone(),
        close_end_ns: close_end_ns.clone(),
    };
    let mut clock = JumpClock { now_ns: tick, jump };
    let out = run_dma_capture_clocked(&out, &mut kernel, cfg, &mut dma, &mut clock);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    let coverage = dma_coverage(&session);
    assert_eq!(
        coverage.status, "partial",
        "an unsettled close drain refuses terminal completeness"
    );
    let min_cap = assert_deadline_waits_capped(&waits.borrow(), close_end_ns.get());
    assert!(
        min_cap < CLOSE_WAIT_MS,
        "the capping regime must engage (min cap {min_cap} ms over {} polls)",
        waits.borrow().len()
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// Run the ordinary capture reader (`memveil report`)
/// over one fixture capture; the replay must exit 0.
fn run_report(out: &std::path::Path, extra: &[&str]) -> String {
    let bin = PathBuf::from(env!("CARGO_BIN_EXE_memveil"));
    let output = Command::new(bin)
        .arg("report")
        .args(extra)
        .arg(out)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run memveil report");
    assert!(
        output.status.success(),
        "report exits 0: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).to_string()
}

/// A kernel serving one attempt batch only after
/// detach: the close drain consumes it (counted) but
/// never persists or taps it — the late attempt.
struct LateAttemptKernel {
    detached: bool,
    served: bool,
    ktime: u64,
}

impl KernelSource for LateAttemptKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64, _capacity: u32) -> PollOut {
        if !self.detached || self.served {
            return PollOut {
                kind: "timeout".to_string(),
                frame: Vec::new(),
                required: 0,
                message: String::new(),
            };
        }
        self.served = true;
        let payload = attempt_batch(1, self.ktime, 4096, "0000:00:0c.0");
        let required = payload.len() as u32;
        PollOut {
            kind: "batch".to_string(),
            frame: payload,
            required,
            message: String::new(),
        }
    }
    fn stats(&mut self) -> StatsOut {
        let delivered = u64::from(self.served);
        StatsOut {
            ok: true,
            received: delivered,
            delivered,
            staged: 0,
            malformed: 0,
            dropped: 0,
            message: String::new(),
        }
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        self.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        let vals = if self.served {
            vec![1, 64, 1, 64, 0, 0]
        } else {
            vec![0, 0, 0, 0, 0, 0]
        };
        SnapOut {
            ok: true,
            vals,
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_late_attempt_resolves_unknown_not_direct() {
    // The attempt source is selected
    // and one overlapping attempt exists, but it
    // arrives after detach — the close drain consumes
    // it without persisting or tapping it. The
    // attempt stream never settles over the operation
    // interval, so the outer result persists with an
    // unknown path, never a false direct. The control
    // run serves the same overlapping geometry
    // in-loop and links bounced, proving the attempt
    // would have linked had the stream settled.
    // The wide op window covers any startup-tick
    // anchor; the attempt lands mid-window.
    let ktime = 500_000_000;
    let mut kernel = LateAttemptKernel {
        detached: false,
        served: false,
        ktime,
    };
    let out = run_dma_capture(
        "late-attempt",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 800_000_000)],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert!(
        session.q_detail.has_loss_count && session.q_detail.loss_count == 1,
        "the late batch drops counted: {}",
        session.q_detail.reason
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "the late attempt voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never false direct on an unsettled stream: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
    let mut kernel = AttemptKernel {
        served: false,
        ktime,
        size: 4096,
    };
    let out = run_dma_capture(
        "late-control",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 800_000_000)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-bounced"),
        "the same geometry links in-loop: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_transport_loss_blocks_direct() {
    // A clean settled attempt stream
    // with zero attempts, but the dma ring dropped a
    // record — transport loss voids the coverage even
    // so, and the outer result persists unknown. The
    // row quarantines while the data persists.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-tloss-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = IdleKernel;
    let cfg = dma_config(out.to_str().unwrap(), true);
    let mut counters = dma_counters(1);
    counters[DM_CNT_RING_DROPS] = 1;
    let mut dma = FixtureDma::new_relative(skew_all(vec![op_map(9, 4096, 1, 100, 150)]), counters);
    let out = run_dma_capture_core(&out, &mut kernel, cfg, &mut dma);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(dma_coverage(&session).status, "partial");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "transport loss voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct on a lossy stream: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A kernel with one channel-pure attempt loss leg
/// nonzero (stable, so the drain still exits clean):
/// malformed/dropped deltas, submit failures, or
/// skipped attempt programs. Stats legs read zero
/// until detach (no loss predates the capture) and
/// the loss value after, so the close delta is exact.
struct LossyKernel {
    detached: bool,
    malformed: u64,
    dropped: u64,
    submit_fail: u64,
    attempt_missed: u64,
}

impl KernelSource for LossyKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64, _capacity: u32) -> PollOut {
        PollOut {
            kind: "timeout".to_string(),
            frame: Vec::new(),
            required: 0,
            message: String::new(),
        }
    }
    fn stats(&mut self) -> StatsOut {
        // Balanced books: every received record is
        // delivered, staged, malformed, or dropped, so
        // the collector's accounting identity holds and
        // only the loss leg under test voids coverage.
        let (malformed, dropped) = if self.detached {
            (self.malformed, self.dropped)
        } else {
            (0, 0)
        };
        StatsOut {
            ok: true,
            received: malformed + dropped,
            delivered: 0,
            staged: 0,
            malformed,
            dropped,
            message: String::new(),
        }
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        self.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        // The end cut balances too: observed equals
        // emitted plus submit failures, and emitted
        // equals the received delta. Start snapshots
        // read zero (no loss predates the capture).
        let (received, submit_fail) = if self.detached {
            (self.malformed + self.dropped, self.submit_fail)
        } else {
            (0, 0)
        };
        let observed = received + submit_fail;
        SnapOut {
            ok: true,
            vals: vec![
                observed,
                observed * 64,
                received,
                received * 64,
                submit_fail,
                0,
            ],
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        MissOut {
            ok: true,
            count: self.attempt_missed,
            message: String::new(),
            attempt: self.attempt_missed,
            ..IdleKernel.recursion_misses()
        }
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_attempt_loss_legs_void_coverage() {
    // Each channel-pure attempt loss
    // leg — a malformed record, a dropped record, a
    // failed ring submission, a skipped attempt
    // program — voids the settled stream even though
    // the drain exits clean: the outer result
    // persists unknown, never direct.
    let legs = [
        (
            "malformed",
            LossyKernel {
                detached: false,
                malformed: 1,
                dropped: 0,
                submit_fail: 0,
                attempt_missed: 0,
            },
        ),
        (
            "dropped",
            LossyKernel {
                detached: false,
                malformed: 0,
                dropped: 1,
                submit_fail: 0,
                attempt_missed: 0,
            },
        ),
        (
            "submit-fail",
            LossyKernel {
                detached: false,
                malformed: 0,
                dropped: 0,
                submit_fail: 1,
                attempt_missed: 0,
            },
        ),
        (
            "missed",
            LossyKernel {
                detached: false,
                malformed: 0,
                dropped: 0,
                submit_fail: 0,
                attempt_missed: 1,
            },
        ),
    ];
    for (tag, mut kernel) in legs {
        let out = run_dma_capture(
            &format!("lossleg-{tag}"),
            &mut kernel,
            true,
            vec![op_map(9, 4096, 1, 100, 150)],
        );
        let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
        assert!(
            events.contains("map-to-device-unknown"),
            "{tag}: the loss leg voids direct: {events}"
        );
        assert!(
            !events.contains("map-to-device-direct"),
            "{tag}: never direct on a lossy stream: {events}"
        );
        let _ = std::fs::remove_dir_all(out.parent().unwrap());
    }
}

/// A kernel whose miss count moves after the first
/// close read: the first read reports zero skips and
/// the settle re-read reports one — post-snapshot
/// activity the collector itself voids.
struct MissMoveKernel {
    miss_calls: u64,
}

impl KernelSource for MissMoveKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
        IdleKernel.poll(timeout_ms, capacity)
    }
    fn stats(&mut self) -> StatsOut {
        IdleKernel.stats()
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        IdleKernel.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        IdleKernel.read_full()
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        IdleKernel.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        self.miss_calls += 1;
        let moved = if self.miss_calls == 1 { 0 } else { 1 };
        MissOut {
            ok: true,
            count: moved,
            attempt: moved,
            message: String::new(),
            ..IdleKernel.recursion_misses()
        }
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_miss_move_voids_coverage() {
    // The first close miss read
    // reports zero skips but the settle re-read
    // moves to one — the collector's own void
    // signal fires, so the settled predicate must
    // honor it: the outer result persists unknown,
    // never direct.
    let mut kernel = MissMoveKernel { miss_calls: 0 };
    let out = run_dma_capture(
        "missmove",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "the miss move voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct past a moved miss read: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A kernel with a broken end-cut count identity:
/// seven observed attempts against zero emitted
/// and zero submit failures — readable, zero
/// failures, but violating observed == emitted +
/// failed.
struct BadIdentityKernel {
    detached: bool,
}

impl KernelSource for BadIdentityKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
        IdleKernel.poll(timeout_ms, capacity)
    }
    fn stats(&mut self) -> StatsOut {
        IdleKernel.stats()
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        IdleKernel.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        let vals = if self.detached {
            vec![7, 448, 0, 0, 0, 0]
        } else {
            vec![0, 0, 0, 0, 0, 0]
        };
        SnapOut {
            ok: true,
            vals,
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_broken_count_identity_voids_coverage() {
    // The end cut reads clean
    // (no wrap flags, zero submit failures) but
    // violates the count identity — seven observed
    // against zero emitted. Submit readability
    // alone cannot settle the stream: the outer
    // result persists unknown, never direct.
    let mut kernel = BadIdentityKernel { detached: false };
    let out = run_dma_capture(
        "badident",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "the broken identity voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct on unproved counts: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// One scripted attempt batch with a non-UTF8
/// device name: decodes, then drops at the
/// attempt arm pre-check (rejected, continue).
fn bad_utf8_attempt_batch(seq: u64, ktime: u64, size: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x3741564Du32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&ktime.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&3u16.to_le_bytes());
    out.extend_from_slice(&[0xff, 0xfe, 0xfd]);
    while out.len() < 98 {
        out.push(0);
    }
    out
}

#[test]
fn dma_dropped_attempt_voids_coverage() {
    // A decodable attempt frame
    // with a non-UTF8 name drops at the attempt
    // arm before persist+tap — the stream never
    // settles over the operation interval, so the
    // outer result persists unknown, never direct.
    // The control run serves the same geometry
    // valid-named in-loop and links bounced,
    // proving the drop is what voids.
    let mut kernel = ScriptedKernel {
        frames: vec![bad_utf8_attempt_batch(1, 500_000_000, 4096)],
        served: 0,
    };
    let out = run_dma_capture(
        "dropattempt",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 800_000_000)],
    );
    let session_raw = std::fs::read_to_string(out.join("session.json")).expect("session reads");
    assert!(
        session_raw.contains("rejected=(1)"),
        "the bad-name attempt drops counted: {session_raw}"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "the dropped attempt voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct past a dropped attempt: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
    let mut kernel = ScriptedKernel {
        frames: vec![attempt_batch(1, 500_000_000, 4096, "0000:00:0c.0")],
        served: 0,
    };
    let out = run_dma_capture(
        "dropattempt-control",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 800_000_000)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-bounced"),
        "the same geometry links in-loop: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// One scripted copy frame with unknown effective
/// length (KNOWN clear, SLOT_READ reason): decodes,
/// then drops at the copy arm (rejected, continue).
fn unknown_copy_frame(seq: u64, ktime: u64, requested: u64) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x5043_564Du32.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&0x1u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&seq.to_le_bytes());
    out.extend_from_slice(&ktime.to_le_bytes());
    out.extend_from_slice(&requested.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u64.to_le_bytes());
    out
}

#[test]
fn dma_copy_channel_drop_keeps_direct() {
    // No over-void: a copy-channel
    // drop (unknown effective length) counts in
    // rejected but must NOT void dma coverage —
    // copies are not join inputs, so only the
    // attempt arm's flag settles. The unlinked op
    // still resolves direct.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-cpdrop-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = ScriptedKernel {
        frames: vec![unknown_copy_frame(7, 501_000_000, 4096)],
        served: 0,
    };
    let mut cfg = dma_config(out.to_str().unwrap(), true);
    cfg.has_copy = true;
    cfg.copy_ring_bytes = 8_388_608;
    let mut dma = FixtureDma::new_relative(
        skew_all(vec![op_map(9, 4096, 1, 100, 150)]),
        dma_counters(1),
    );
    let out = run_dma_capture_core(&out, &mut kernel, cfg, &mut dma);
    let session_raw = std::fs::read_to_string(out.join("session.json")).expect("session reads");
    assert!(
        session_raw.contains("rejected=(1)"),
        "the unknown copy drops counted: {session_raw}"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-direct"),
        "a copy-channel drop never voids dma: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A kernel identical to IdleKernel except
/// detach fails (probes possibly live).
struct DetachFailKernel;

impl KernelSource for DetachFailKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
        IdleKernel.poll(timeout_ms, capacity)
    }
    fn stats(&mut self) -> StatsOut {
        IdleKernel.stats()
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        IdleKernel.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        IdleKernel.read_full()
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        IdleKernel.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        OpOut {
            ok: false,
            message: "detach refused".to_string(),
        }
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_detach_failure_voids_coverage() {
    // Detach leg: a failed detach
    // with an otherwise clean stream voids coverage — the
    // shutdown evidence is unresolved, so the
    // outer result persists unknown, never direct.
    let mut kernel = DetachFailKernel;
    let out = run_dma_capture(
        "detachfail",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "detach failure voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct on unverified detach: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A kernel failing stats reads in a scripted
/// post-detach window (1-based call numbers):
/// the drain, drain-cut, and confirm reads land
/// on calls 1-2, 3, and 4.
struct FlakyStatsKernel {
    detached: bool,
    post_detach_stats: u64,
    fail_from: u64,
    fail_to: u64,
}

impl KernelSource for FlakyStatsKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
        IdleKernel.poll(timeout_ms, capacity)
    }
    fn stats(&mut self) -> StatsOut {
        if !self.detached {
            return IdleKernel.stats();
        }
        self.post_detach_stats += 1;
        if self.post_detach_stats >= self.fail_from && self.post_detach_stats < self.fail_to {
            return StatsOut {
                ok: false,
                received: 0,
                delivered: 0,
                staged: 0,
                malformed: 0,
                dropped: 0,
                message: "scripted stats failure".to_string(),
            };
        }
        IdleKernel.stats()
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        IdleKernel.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        IdleKernel.read_full()
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        IdleKernel.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_drain_stats_failure_voids_coverage() {
    // Drain-busy leg: the drain's
    // first stats read fails (the later drain-cut and confirm
    // reads recover), so the drain stays busy with
    // every other leg clean — the outer result
    // persists unknown, never direct.
    let mut kernel = FlakyStatsKernel {
        detached: false,
        post_detach_stats: 0,
        fail_from: 1,
        fail_to: 2,
    };
    let out = run_dma_capture(
        "drainstatfail",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "drain stats failure voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct on a busy drain: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_confirm_stats_failure_voids_coverage() {
    // Final-stats leg: the drain
    // and drain-cut reads succeed but the confirm re-read fails,
    // so no final stats anchor the stream — the
    // outer result persists unknown, never direct.
    // The failure also voids the attempt aggregate
    // (the miss-move leg voids it too), so this pin
    // guards the pair: only the double removal
    // resolves direct.
    let mut kernel = FlakyStatsKernel {
        detached: false,
        post_detach_stats: 0,
        fail_from: 4,
        fail_to: u64::MAX,
    };
    let out = run_dma_capture(
        "confirmstatfail",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "confirm stats failure voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct without final stats: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_join_exhaustion_degrades_operation_fact_quality() {
    // 1001 broad operations each overlap 1001 smaller-sized
    // attempts. The real overlap candidates exhaust the
    // million-pair budget, so the candidate relation
    // is unprovable: every op resolves unknown AND
    // the persisted operation facts carry partial
    // detail and identity quality (not the complete
    // block the pre-fix resolver stamped before the
    // collector marked the truncation).
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-trunc-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut frames = Vec::new();
    for seq in 1..=1001u64 {
        frames.push(attempt_batch(seq, 500_000_000 + seq, 2048, "0000:00:0c.0"));
    }
    let mut kernel = ScriptedKernel { frames, served: 0 };
    let mut cfg = dma_config(out.to_str().unwrap(), true);
    cfg.duration_s = 30;
    let mut records = Vec::new();
    for i in 0..1001u64 {
        records.push(op_map(1000 + i, 4096, 1, 100, 800_000_000 + i));
    }
    let mut dma = FixtureDma::new_relative(skew_all(records), dma_counters(1001));
    let out = run_dma_capture_core(&out, &mut kernel, cfg, &mut dma);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(
        dma_coverage(&session).status,
        "partial",
        "truncation quarantines the row"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let mut op_facts = 0u32;
    assert_eq!(events.matches("\"kind\":\"bounce_attempt\"").count(), 1001);
    for line in events.lines() {
        if !line.contains("\"kind\":\"exposure_fact\"") {
            continue;
        }
        let parsed = parse_event(line.as_bytes()).expect("fact parses");
        if parsed.fact.kind != "dma-operation" {
            continue;
        }
        op_facts += 1;
        assert!(
            parsed.fact.direction.ends_with("-unknown"),
            "truncated ops resolve unknown: {}",
            parsed.fact.direction
        );
        assert_eq!(
            parsed.fact.quality[0].status, "partial",
            "truncation degrades detail quality"
        );
        assert_eq!(
            parsed.fact.quality[2].status, "partial",
            "truncation degrades identity quality"
        );
    }
    assert_eq!(op_facts, 1001, "every op persists its fact");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn dma_failed_close_degrades_fact_terminal_quality() {
    // The close drain exhausts its
    // deadline with clean counters, so the row
    // quarantines — and the persisted facts carry
    // partial terminal quality beside it (not the
    // complete terminal block the pre-fix helper
    // stamped while the source row read partial).
    // The pin extends to the queue
    // leg: queue facts share the helper, so the
    // transition and use-window facts persist
    // partial terminal quality beside the ops.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-termq-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = IdleKernel;
    let cfg = dma_config(out.to_str().unwrap(), false);
    let jump = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let tick = std::rc::Rc::new(std::cell::Cell::new(1_000_000u64));
    let waits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let data_flags = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let close_end_ns = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let mut dma = DeadlineDma {
        records: vec![
            op_map(9, 4096, 1, 2_000_000, 2_000_005),
            op_map(10, 4096, 1, 2_000_010, 2_000_015),
            op_map(11, 4096, 1, 2_000_020, 2_000_025),
            queue_create(3, 1, 2_000_030),
            queue_use(3, 1, 2_000_035),
        ],
        counters: dma_counters(5),
        open: false,
        base_ns: 0,
        closed: false,
        post_close_empties: 0,
        jump: jump.clone(),
        jump_on_empty: Some(2),
        hold_active_after_close: false,
        hold_until_close: false,
        jump_on_first_post_close: None,
        advance_per_data_poll_ns: 0,
        jump_fired: false,
        tick: tick.clone(),
        waits: waits.clone(),
        data_flags: data_flags.clone(),
        close_end_ns: close_end_ns.clone(),
    };
    let mut clock = JumpClock { now_ns: tick, jump };
    let out = run_dma_capture_clocked(&out, &mut kernel, cfg, &mut dma, &mut clock);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    assert_eq!(
        dma_coverage(&session).status,
        "partial",
        "deadline exhaustion quarantines the row"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let mut op_facts = 0u32;
    let mut queue_facts = 0u32;
    for line in events.lines() {
        if !line.contains("\"kind\":\"exposure_fact\"") {
            continue;
        }
        let parsed = parse_event(line.as_bytes()).expect("fact parses");
        if parsed.fact.kind == "dma-operation" {
            op_facts += 1;
            assert_eq!(
                parsed.fact.quality[4].status, "partial",
                "a failed close degrades terminal quality"
            );
        } else if parsed.fact.kind == "queue-transition" || parsed.fact.kind == "queue-use-window" {
            queue_facts += 1;
            assert_eq!(
                parsed.fact.quality[4].status, "partial",
                "a failed close degrades queue terminal quality"
            );
        }
    }
    assert_eq!(op_facts, 3, "drained data still persists");
    assert_eq!(queue_facts, 2, "the queue leg persists its facts");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// The close-drain per-poll cap plus the expiry
/// stop: one `dma_poll_deadline` call spans several
/// polls while the shared clock advances 3 ms between
/// polls, starting 12 ms from the deadline. Every
/// granted wait must cap to the remaining bound at its
/// own poll time — a per-call computation grants
/// every poll the opening 10 ms and overruns the bound
/// mid-call. Past expiry the finite-deadline drain
/// stops with zero further polls, and the record whose
/// own poll crossed the cutoff is discarded (only
/// in-bound drained records persist): consecutive data
/// polls prove one call (a call ends only on empty,
/// error, expiry, or the 10k poll limit, and this run
/// polls dozens of times with no errors).
#[test]
fn dma_close_per_poll_cap_binds_mid_call_clock() {
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-perpoll-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = IdleKernel;
    let cfg = dma_config(out.to_str().unwrap(), false);
    let jump = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let tick = std::rc::Rc::new(std::cell::Cell::new(1_000_000u64));
    let waits = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let data_flags = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let close_end_ns = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let mut records = Vec::new();
    for i in 0..5u64 {
        let at = 2_000_000 + i * 10;
        records.push(op_map(100 + i, 4096, 1, at, at + 5));
    }
    let mut dma = DeadlineDma {
        records,
        counters: dma_counters(5),
        open: false,
        base_ns: 0,
        closed: false,
        post_close_empties: 0,
        jump: jump.clone(),
        jump_on_empty: None,
        hold_active_after_close: false,
        hold_until_close: true,
        // The close read precedes the first post-close
        // poll by exactly two scripted ticks (the
        // loop-1 top-check plus the call's own read),
        // so this jump lands 12 ms from the deadline.
        jump_on_first_post_close: Some(CLOSE_BOUND_NS - 14_000_000),
        advance_per_data_poll_ns: 3_000_000,
        jump_fired: false,
        tick: tick.clone(),
        waits: waits.clone(),
        data_flags: data_flags.clone(),
        close_end_ns: close_end_ns.clone(),
    };
    let mut clock = JumpClock { now_ns: tick, jump };
    let out = run_dma_capture_clocked(&out, &mut kernel, cfg, &mut dma, &mut clock);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("dma session parses");
    // The advancing clock legitimately burns the
    // bound mid-drain (15 ms past a 12 ms remainder),
    // so the row quarantines while the drained data
    // persists — the pin is about the wait caps and
    // the expiry stop, not the settlement outcome.
    assert_eq!(
        dma_coverage(&session).status,
        "partial",
        "the burned bound quarantines the row"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let min_cap = assert_deadline_waits_capped(&waits.borrow(), close_end_ns.get());
    assert!(
        min_cap < CLOSE_WAIT_MS,
        "the capping regime must engage (min cap {min_cap} ms)"
    );
    let waits = waits.borrow();
    let data_flags = data_flags.borrow();
    assert_eq!(waits.len(), data_flags.len());
    assert!(
        waits.len() < 10_000,
        "the run stays far below the per-call poll limit"
    );
    let data_polls = data_flags.iter().filter(|flag| **flag).count();
    let persisted = events.matches("\"dma-operation\"").count();
    let deadline = close_end_ns.get().saturating_add(CLOSE_BOUND_NS);
    // Post-poll expiry discards the record whose poll
    // crossed the cutoff: a data poll persists its record
    // exactly when its post-poll clock still precedes the
    // deadline (recorded poll-time now plus the 3 ms poll
    // advance plus the 1 ms post-poll read tick).
    let mut expect_persisted = 0;
    for ((_, now_ns, _), is_data) in waits.iter().zip(data_flags.iter()) {
        if *is_data && now_ns.saturating_add(4_000_000) < deadline {
            expect_persisted += 1;
        }
    }
    assert_eq!(
        persisted, expect_persisted,
        "every in-bound drained record persists, no more"
    );
    assert_eq!(
        data_polls - persisted,
        1,
        "exactly the crossing poll discards its record"
    );
    // Zero further polls once the clock reaches the
    // finite deadline: every recorded post-close poll
    // predates expiry (past-expiry consumption would
    // record polls at and past it).
    for (timeout_ms, now_ns, closed) in waits.iter() {
        if *closed {
            assert!(
                *now_ns < deadline,
                "no poll at or past expiry (wait {timeout_ms} ms at {now_ns} ns)"
            );
        }
    }
    assert!(
        (2..5).contains(&data_polls),
        "expiry stops the drain mid-records ({data_polls} of 5 drained)"
    );
    // All data polls arrive consecutively in one shared
    // call, with an advancing clock and a biting cap
    // across them.
    let run = data_flags
        .iter()
        .position(|flag| *flag)
        .expect("the drain serves data");
    assert!(
        data_flags[run..run + data_polls].iter().all(|flag| *flag),
        "every data poll shares one call"
    );
    assert!(
        waits[run].2,
        "the shared call runs post-close under a deadline"
    );
    for k in 0..data_polls - 1 {
        assert!(
            waits[run + k + 1].1 > waits[run + k].1,
            "the clock advances between polls in one call"
        );
    }
    assert!(
        waits[run + data_polls - 1].0 < waits[run].0,
        "the per-poll cap bites mid-call ({} ms to {} ms)",
        waits[run].0,
        waits[run + data_polls - 1].0
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// End cut with a set OBSERVED_WRAP flag but
/// holding count identity: [observed=5, bytes,
/// emitted=5, bytes, fail=0, flags=1].
/// Submit-valid, zero failures, identity holds —
/// only the counters_valid sub-line voids.
struct BadFlagsKernel {
    detached: bool,
}

impl KernelSource for BadFlagsKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
        IdleKernel.poll(timeout_ms, capacity)
    }
    fn stats(&mut self) -> StatsOut {
        IdleKernel.stats()
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        IdleKernel.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        let vals = if self.detached {
            vec![5, 320, 5, 320, 0, 1]
        } else {
            vec![0, 0, 0, 0, 0, 0]
        };
        SnapOut {
            ok: true,
            vals,
            message: String::new(),
        }
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_wrap_flags_only_voids_coverage() {
    // The end cut reads submit-valid
    // with zero failures and a holding count
    // identity (5 observed == 5 emitted + 0), but
    // the OBSERVED_WRAP flag is set — wrapped
    // counters alone void the stream. The outer
    // result persists unknown, never direct; the
    // pin fails if the counters_valid sub-line is
    // removed (sole-guard).
    let mut kernel = BadFlagsKernel { detached: false };
    let out = run_dma_capture(
        "wrapflags",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "wrap flags alone void direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct on wrapped counters: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// Kernel whose full-counter reads fail after
/// detach: no stable end pair ever agrees, so no
/// end cut stores. Pre-detach reads are clean
/// zeros (the start snapshot requires it).
struct FailEndKernel {
    detached: bool,
}

impl KernelSource for FailEndKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn map_info_at(&mut self, _channel: i64, name: &str) -> GeomOut {
        IdleKernel.map_info(name)
    }
    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn open_gate(&mut self) -> OpOut {
        ok()
    }
    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        ok()
    }
    fn poll(&mut self, timeout_ms: i64, capacity: u32) -> PollOut {
        IdleKernel.poll(timeout_ms, capacity)
    }
    fn stats(&mut self) -> StatsOut {
        IdleKernel.stats()
    }
    fn stats_at(&mut self, _channel: i64) -> StatsOut {
        IdleKernel.stats()
    }
    fn read_full(&mut self) -> SnapOut {
        if self.detached {
            return SnapOut {
                ok: false,
                vals: Vec::new(),
                message: "end cut unreadable".to_string(),
            };
        }
        IdleKernel.read_full()
    }
    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.read_full()
    }
    fn channel_count(&self) -> i64 {
        0
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        ok()
    }
    fn recursion_misses(&mut self) -> MissOut {
        IdleKernel.recursion_misses()
    }
    fn close(&mut self) -> OpOut {
        ok()
    }
}

#[test]
fn dma_unresolved_end_snapshot_voids_coverage() {
    // Post-detach counter reads fail,
    // so no end cut stores — yet the cut store still
    // holds the stale all-zero start vector, which
    // passes the content leg (valid, identity,
    // submit-clean). Only the end-cut flag voids:
    // the outer result persists unknown, never
    // direct; the pin fails if the flag leg is
    // removed (sole-guard).
    let mut kernel = FailEndKernel { detached: false };
    let out = run_dma_capture(
        "noendcut",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 150)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "the unresolved end cut voids: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct without an end cut: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// WriterSource over LiveWriter that refuses the
/// first plain append with kind "refused" (the
/// size-gate shape) and delegates everything else —
/// closing lines still persist through the closing
/// reserve, so the latched run finalizes.
struct RefuseOnceWriter {
    inner: LiveWriter,
    appends: usize,
    refused: usize,
}

impl WriterSource for RefuseOnceWriter {
    fn create(&mut self, path: &str, budget: u64) -> CreateOut {
        self.inner.create(path, budget)
    }
    fn append(&mut self, line: &[u8]) -> AppendOut {
        self.appends += 1;
        if self.refused == 0 {
            self.refused += 1;
            return AppendOut {
                ok: false,
                kind: "refused".to_string(),
                message: "size gate (fix-9 pin)".to_string(),
            };
        }
        self.inner.append(line)
    }
    fn append_closing(&mut self, line: &[u8]) -> AppendOut {
        self.inner.append_closing(line)
    }
    fn group_begin(&mut self) -> GroupOut {
        self.inner.group_begin()
    }
    fn group_end(&mut self) -> AppendOut {
        self.inner.group_end()
    }
    fn group_abort(&mut self, mark: u64) -> AppendOut {
        self.inner.group_abort(mark)
    }
    fn checkpoint(&mut self, session: &[u8]) -> AppendOut {
        self.inner.checkpoint(session)
    }
    fn finalize(&mut self, session: &[u8]) -> FinalOut {
        self.inner.finalize(session)
    }
    fn abandon(&mut self) -> String {
        self.inner.abandon()
    }
    fn discard(&mut self) {
        self.inner.discard()
    }
    fn committed_len(&self) -> u64 {
        self.inner.committed_len()
    }
    fn finalized_identity(&self) -> Vec<u64> {
        self.inner.finalized_identity()
    }
}

/// Run helper with an injected writer: identical to
/// run_dma_capture_clocked except the caller owns
/// the WriterSource, so a scripted size-gate refusal
/// latches the run without touching shipped code.
fn run_dma_capture_with_writer<K: KernelSource, C: ClockSource, W: WriterSource>(
    out: &std::path::Path,
    kernel: &mut K,
    cfg: CollectorConfig,
    dma: &mut dyn memveil::capture::dma::DmaKernel,
    clock: &mut C,
    writer: &mut W,
) -> PathBuf {
    let mut collector = Collector::new(cfg);
    let mut journal = IdleJournal;
    let mut lifetimes = FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
    let mut buffers_idle = FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let mut signal = QuietSignal;
    let result = collector.run_with_journal(
        kernel,
        &mut journal,
        &mut lifetimes,
        dma,
        &mut buffers_idle,
        &mut *clock,
        &mut signal,
        writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    out.to_path_buf()
}

#[test]
fn dma_size_limit_latch_voids_coverage() {
    // The writer refuses the in-loop
    // attempt line (size gate), so the run latches
    // size_limit with one size omission — and the
    // refused line never taps the join, so the outer
    // op stays unlinked even though the attempt lands
    // mid-window. The op window ends milliseconds in,
    // so it completes before the refusal closes the
    // run (the rebased op sits ~10-12 ms inside
    // the 9-14 ms window; the attempt lands
    // mid-window with ms margins);
    // the dma record is already consumed (dma polls
    // before the attempt arm each tick), the close is
    // quiet (nothing drain-consumed, no confirm
    // batches), and the closing facts persist through
    // the closing reserve. Only the omit-trio leg
    // voids: the outer result persists unknown, never
    // direct; the pin fails if the trio leg is removed
    // (sole-guard). The control run persists the same
    // geometry through a plain writer and links
    // bounced, proving the refusal is what voids.
    let dir = std::env::temp_dir().join(format!("memveil-dmcap-sizelatch-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut kernel = ScriptedKernel {
        frames: vec![attempt_batch(1, 11_000_000, 4096, "0000:00:0c.0")],
        served: 0,
    };
    let cfg = dma_config(out.to_str().unwrap(), true);
    let mut dma = FixtureDma::new_relative(
        skew_all(vec![op_map(9, 4096, 1, 100, 2_000_000)]),
        dma_counters(1),
    );
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut writer = RefuseOnceWriter {
        inner: LiveWriter::new(),
        appends: 0,
        refused: 0,
    };
    let out =
        run_dma_capture_with_writer(&out, &mut kernel, cfg, &mut dma, &mut clock, &mut writer);
    assert_eq!(writer.appends, 1, "exactly one plain append fires");
    assert_eq!(writer.refused, 1, "the attempt line hits the size gate");
    let session_raw = std::fs::read_to_string(out.join("session.json")).expect("session reads");
    assert!(
        session_raw.contains("size_omitted=(1)"),
        "the refusal latches one size omission: {session_raw}"
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-unknown"),
        "the latched run voids direct: {events}"
    );
    assert!(
        !events.contains("map-to-device-direct"),
        "never direct past a size latch: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
    let mut kernel = ScriptedKernel {
        frames: vec![attempt_batch(1, 11_000_000, 4096, "0000:00:0c.0")],
        served: 0,
    };
    let out = run_dma_capture(
        "sizelatch-control",
        &mut kernel,
        true,
        vec![op_map(9, 4096, 1, 100, 2_000_000)],
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("map-to-device-bounced"),
        "the same geometry links past a plain writer: {events}"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}
