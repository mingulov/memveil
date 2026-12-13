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

use memveil::capture::collector::{
    ClockSource, Collector, CollectorConfig, GeomOut, KernelSource, MAP_TYPE_ARRAY,
    MAP_TYPE_RINGBUF, MissOut, PollOut, SignalSource, SnapOut, StatsOut,
};
use memveil::capture::dma::{DM_CNT_ACTIVE, DM_CNT_EMITTED, DMA_NATIVE_COUNTERS, FixtureDma};
use memveil::capture::journal_capture::{JournalCounters, JournalKernel, JournalPoll};
use memveil::capture::lifetimes::FixtureLifetimes;
use memveil::capture::live::LiveWriter;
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
    let mut collector = Collector::new(dma_config(out.to_str().unwrap(), attempts));
    let mut journal = IdleJournal;
    let mut lifetimes = FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
    // The scripted submissions reconcile with the drain:
    // EMITTED counts exactly the scripted records.
    let emitted = records.len() as u64;
    let mut dma = FixtureDma::new_relative(skew_all(records), dma_counters(emitted));
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_journal(
        kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    out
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

#[test]
fn dma_only_capture_pairs_unlinked_wire() {
    // No attempts: the outer map pairs wire-style with a
    // minted mapping, the unmap retires it, and the queue
    // create persists its transition fact plus object.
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
        events.contains("map-to-device-direct"),
        "direct fact persists: {events}"
    );
    assert!(
        events.contains("unmap-to-device-direct"),
        "release fact persists"
    );
    assert!(
        events.contains("\"kind\":\"exposure_fact\""),
        "fact lines persist"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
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
        events.contains("alloc-none-direct"),
        "alloc fact persists: {events}"
    );
    assert!(events.contains("free-none-direct"), "free fact persists");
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
