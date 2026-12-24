// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes capture tests: the mixed journal-plus-
//! lifetimes envelope end to end, plus the versioned
//! commitment writer/verifier pair.
//!
//! A scripted mixed run (fixture kernels, no BPF, no
//! privileges) emits session 0.3.1 with a verified
//! commitment and one resolved identity line; tampering any
//! committed field with fixed event bytes fails
//! verification for ordinary and mixed captures alike,
//! while legacy v1-only documents keep replaying.
//! Lifetimes-only scripted runs pin the capture-wide
//! ordinal identity and chronology order across CPUs.

use memveil::analysis::exposure_policy::{EvalInput, evaluate};
use memveil::capture::collector::{
    ClockSource, Collector, CollectorConfig, GeomOut, KernelSource, MAP_TYPE_ARRAY,
    MAP_TYPE_RINGBUF, MissOut, PollOut, SignalSource, SnapOut, StatsOut,
};
use memveil::capture::journal_capture::{JournalKernel, JournalPoll, encode_journal_control};
use memveil::capture::lifetimes::{
    CONTROL_LEN, FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS, LT_CNT_ACTIVE, LT_CNT_EMITTED,
    LT_CNT_EXITS, LT_CNT_OVERFLOW, LT_CNT_UNMATCHED, LT_OVERFLOW_OVERLAP_BIT, LifetimesCounters,
    LifetimesKernel, LifetimesPoll, NativeLifetimes, encode_lifetimes_control,
};
use memveil::capture::live::LiveWriter;
use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::event::parse_event;
use memveil::model::exposure::TERMINAL;
use memveil::model::session::{Session, parse_session};
use memveil::platform::clock::MonoClock;
use memveil::platform::hash::sha256_hex;
use memveil::platform::narrow::MV_OFFSETS_TABLE_LEN;
use memveil::platform::outcome::OpOut;
use memveil::platform::policy_reader::parse_policy_text;
use memveil::platform::signal::SignalOut;
use memveil_ebpf_common::{
    Lifetime, MV_CP_FLAG_KNOWN, MV_CP_FLAG_TO_DEVICE, MV_CP_KIND_COPY, MV_CP_LEN, MV_CP_MAGIC,
    MV_CP_VERSION, MV_LC_FLAG_OK, MV_LC_KIND_MAP, MV_LC_LEN, MV_LC_MAGIC, MV_LC_VERSION,
    MV_LT_CREATED, MV_LT_DIR_RESTORE, MV_LT_DIR_SHARE, MV_LT_LIVE, MV_LT_QUARANTINED,
    MV_LT_RELEASED,
};
use std::path::PathBuf;

fn ok() -> OpOut {
    OpOut {
        ok: true,
        message: String::new(),
    }
}

/// Idle kernel: exposure-only runs never open it.
struct IdleKernel;

impl KernelSource for IdleKernel {
    fn open_session(&mut self) -> OpOut {
        ok()
    }
    fn load(&mut self) -> OpOut {
        ok()
    }
    fn map_info(&mut self, name: &str) -> GeomOut {
        // Attempt-channel geometries, so attempts-enabled
        // captures clear the load-time gate; the leg stays
        // idle (polls time out, stats stay zero).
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
    fn map_info_at(&mut self, _channel: i64, _name: &str) -> GeomOut {
        self.map_info(_name)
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

/// One scripted attempt batch: the wire layout mirrors
/// the collector's attempt payload (magic, version,
/// flags, seq, ktime, size, name), padded to 98 bytes.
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

/// A non-idle legacy kernel: one real attempt batch, then
/// timeouts. Stats and snapshots flip from zeros to the
/// consistent one-delivery cut once the batch serves, so
/// the close-out bridge identity holds exactly.
struct EmittingKernel {
    served: bool,
}

impl KernelSource for EmittingKernel {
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
        let payload = attempt_batch(1, 500_000_000, 64, "0000:00:0c.0");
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

/// Scripted relative offsets clear the confirmed opening:
/// the collector stamps the observation boundary after the
/// control write (one scripted tick past the anchored
/// control start), so relative fixtures start past that
/// tick. A zero entry is the unmatched-exit marker, not
/// offset zero: it survives the skew as unknown.
const REL_SKEW_NS: u64 = 2_000_000;

fn skew_one(record: Lifetime) -> Lifetime {
    let mut out = record;
    if out.entry_ns != 0 {
        out.entry_ns += REL_SKEW_NS;
    }
    out.exit_ns += REL_SKEW_NS;
    out
}

fn skew_all(records: Vec<Lifetime>) -> Vec<Lifetime> {
    records.into_iter().map(skew_one).collect()
}

/// Scripted journal: one matched share result served
/// from the close drain, then idle. The row overlaps the
/// skewed lifetimes record past the confirmed opening, so
/// it must arrive once the observation cut covers it;
/// close-time rows tap corroboration exactly like
/// run-phase rows, and the close-time join links them.
struct OneJournal {
    sent: bool,
    control: Vec<u8>,
}

impl JournalKernel for OneJournal {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.control = control.to_vec();
        ok()
    }
    fn attach(&mut self) -> OpOut {
        ok()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        self.control = value.to_vec();
        ok()
    }
    fn poll(&mut self, _timeout_ms: i64) -> JournalPoll {
        // Idle while admission is open; serve once the
        // close control lands (the close drain consumes
        // with a cut past the row).
        if self.sent || self.control.len() != 48 || self.control[24] != 0 {
            return JournalPoll {
                ok: true,
                data: Vec::new(),
            };
        }
        let mut epoch_bytes = [0u8; 8];
        let mut start_bytes = [0u8; 8];
        epoch_bytes.copy_from_slice(&self.control[0..8]);
        start_bytes.copy_from_slice(&self.control[8..16]);
        let epoch = u64::from_le_bytes(epoch_bytes);
        let start = u64::from_le_bytes(start_bytes);
        let mut raw = vec![0u8; 72];
        raw[0..4].copy_from_slice(&0x524A_564Du32.to_le_bytes());
        raw[4..6].copy_from_slice(&1u16.to_le_bytes());
        raw[6..8].copy_from_slice(&1u16.to_le_bytes());
        raw[8..10].copy_from_slice(&1u16.to_le_bytes());
        raw[10..12].copy_from_slice(&1u16.to_le_bytes());
        raw[12..16].copy_from_slice(&0u32.to_le_bytes());
        raw[16..24].copy_from_slice(&0u64.to_le_bytes());
        raw[24..32].copy_from_slice(&(start + REL_SKEW_NS + 2_000_000).to_le_bytes());
        raw[32..40].copy_from_slice(&epoch.to_le_bytes());
        raw[40..48].copy_from_slice(&1u64.to_le_bytes());
        raw[48..56].copy_from_slice(&(start + REL_SKEW_NS + 10).to_le_bytes());
        raw[56..60].copy_from_slice(&3i32.to_le_bytes());
        raw[60..64].copy_from_slice(&0i32.to_le_bytes());
        self.sent = true;
        JournalPoll {
            ok: true,
            data: raw,
        }
    }
    fn counters(&mut self) -> memveil::capture::journal_capture::JournalCounters {
        memveil::capture::journal_capture::JournalCounters {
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

fn mixed_config(output: &str) -> CollectorConfig {
    CollectorConfig {
        output: output.to_string(),
        max_events_bytes: 1 << 27,
        has_attempt: false,
        has_journal: true,
        journal_only: false,
        journal_callers: false,
        journal_profile: "matrix-journal".to_string(),
        journal_evidence_class: "source_reviewed_provisional".to_string(),
        profile_id: "matrix-lifetimes".to_string(),
        has_lifetimes: true,
        lifetimes_cell: "sev-snp".to_string(),
        lifetimes_profile: "matrix-lifetimes".to_string(),
        duration_s: 1,
        ..Default::default()
    }
}

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_memveil"))
}

fn run_mixed_capture(tag: &str) -> PathBuf {
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    run_mixed_capture_with(tag, &mut journal)
}

#[test]
fn mixed_capture_keeps_independent_native_callback_widths() {
    let capture = run_mixed_capture("conversion-timing-independence");
    let result = std::process::Command::new(bin())
        .args(["report", "--format", "conversion-timing"])
        .arg(&capture)
        .output()
        .expect("run conversion timing report");
    assert_eq!(result.status.code(), Some(0), "{:?}", result.stderr);
    let body = String::from_utf8_lossy(&result.stdout);
    let (journal, typed) = body.split_once(r#","object_lifetimes":"#).unwrap();
    let (lifetimes, tdx) = typed.split_once(r#","tdx_conversions":"#).unwrap();
    assert!(journal.contains(r#""journal":{"profile_id":"matrix-journal""#));
    assert!(journal.contains(r#""matched_operations":"1""#));
    assert!(journal.contains(r#""min_ns":"1999990","max_ns":"1999990""#));
    assert!(lifetimes.contains(r#""records":"1""#));
    assert!(lifetimes.contains(r#""min_ns":"6","max_ns":"6""#));
    let (journal_pooled, journal_sizes) =
        journal.split_once(r#","requested_size_bands":"#).unwrap();
    assert_eq!(journal_pooled.matches(r#""samples":"1""#).count(), 1);
    assert!(journal_sizes.contains(r#""requested_pages_band":"2-16","samples":"1""#));
    let (callback_widths, _) = lifetimes.split_once(r#","paired_callback_gap":"#).unwrap();
    assert_eq!(callback_widths.matches(r#""samples":"1""#).count(), 1);
    assert_eq!(tdx, "null}\n");
    let _ = std::fs::remove_dir_all(capture.parent().unwrap());
}

/// A journal leg that stays silent: the session still
/// seals a journal block, but no journal event line
/// exists for the per-event profile check.
struct NeverJournal;

impl JournalKernel for NeverJournal {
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
    fn counters(&mut self) -> memveil::capture::journal_capture::JournalCounters {
        memveil::capture::journal_capture::JournalCounters {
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

fn run_mixed_capture_with<J: JournalKernel>(tag: &str, journal: &mut J) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let record = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 12,
        exit_ns: 18,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    // Control-relative offsets: the fixture journal emits
    // one share of 3 pages overlapping the skewed
    // lifetimes record on the installed control epoch, so
    // the rebased record joins it on (epoch, direction,
    // pages) with agreeing results, and the close-time
    // join links them under any scripted clock.
    let mut collector = Collector::new(mixed_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![skew_one(record)], counters);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        journal,
        &mut lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    out
}

fn lifetimes_only_config(output: &str) -> CollectorConfig {
    CollectorConfig {
        output: output.to_string(),
        max_events_bytes: 1 << 27,
        has_attempt: false,
        has_journal: false,
        journal_only: false,
        // The ordinary capture profile is independent of the selected
        // object-lifetimes source document.
        profile_id: "matrix-capture".to_string(),
        has_lifetimes: true,
        lifetimes_cell: "sev-snp".to_string(),
        lifetimes_profile: "matrix-lifetimes".to_string(),
        duration_s: 1,
        ..Default::default()
    }
}

fn run_lifetimes_capture(tag: &str, records: Vec<Lifetime>) -> PathBuf {
    // Scripted submissions reconcile with the drain: the
    // fixture submits exactly the scripted records.
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = records.len() as u64;
    let mut lifetimes = FixtureLifetimes::new_relative(skew_all(records), counters);
    let (out, exit) = run_lifetimes_capture_with(tag, &mut lifetimes);
    assert_eq!(exit, 0);
    out
}

fn run_lifetimes_capture_with(tag: &str, lifetimes: &mut dyn LifetimesKernel) -> (PathBuf, i64) {
    run_lifetimes_capture_below("", tag, lifetimes)
}

/// `root` holds the evidence tree; empty is this machine.
fn run_lifetimes_capture_below(
    root: &str,
    tag: &str,
    lifetimes: &mut dyn LifetimesKernel,
) -> (PathBuf, i64) {
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    run_lifetimes_capture_at(root, tag, lifetimes, 1, &mut clock, &mut QuietSignal)
}

fn run_lifetimes_capture_at(
    root: &str,
    tag: &str,
    lifetimes: &mut dyn LifetimesKernel,
    duration_s: u64,
    clock: &mut impl ClockSource,
    signal: &mut impl SignalSource,
) -> (PathBuf, i64) {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut config = lifetimes_only_config(out.to_str().unwrap());
    config.direct_map_root = root.to_string();
    config.duration_s = duration_s;
    let mut collector = Collector::new(config);
    let mut kernel = IdleKernel;
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        clock,
        signal,
        &mut writer,
    );
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    (out, result.exit_code)
}

fn report_text(dir: &std::path::Path) -> std::process::Output {
    std::process::Command::new(bin())
        .arg("report")
        .arg(dir)
        .current_dir(repo_root())
        .output()
        .expect("run report")
}

#[test]
fn cross_cpu_rewound_sequence_releases_through_replay() {
    // A share with wire sequence 10 on one CPU
    // followed by its restore with wire sequence 0 on
    // another. Exit times order the persisted line, so the
    // object releases (per-CPU order would strand it
    // restore-pending), and replay verifies clean.
    let share = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 10,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let restore = Lifetime {
        transition: MV_LT_RELEASED,
        dir: MV_LT_DIR_RESTORE,
        seq: 0,
        entry_ns: 160,
        exit_ns: 200,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let out = run_lifetimes_capture("rewound-sequence", vec![share, restore]);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    assert_eq!(session.exposure.objects.len(), 1);
    let only = &session.exposure.objects[0];
    assert_eq!(only.lifecycle_status, "released");
    assert_eq!(only.state, "steady");
    assert!(
        only.state_evidence.contains(&"lt-7-1-0".to_string()),
        "share fact cited: {:?}",
        only.state_evidence
    );
    assert!(
        only.state_evidence.contains(&"lt-7-1-1".to_string()),
        "restore fact cited: {:?}",
        only.state_evidence
    );
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(events.contains("lt-7-1-0"), "share fact persists");
    assert!(events.contains("lt-7-1-1"), "restore fact persists");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let latency = std::process::Command::new(bin())
        .args(["report", "--strict", "--format", "conversion-timing"])
        .arg(&out)
        .output()
        .expect("run conversion timing report");
    assert_eq!(latency.status.code(), Some(0), "{:?}", latency.stderr);
    let body = String::from_utf8_lossy(&latency.stdout);
    assert!(body.contains("\"kind\":\"conversion-timing\""));
    assert!(body.contains("\"object_lifetimes\":"));
    assert!(body.contains("\"min_ns\":\"50\",\"max_ns\":\"50\""));
    assert!(body.contains("\"min_ns\":\"40\",\"max_ns\":\"40\""));
    assert!(body.contains("\"unknown_entry\":\"0\""));
    assert!(
        body.contains(r#""paired_callback_gap":{"status":"retained-scope","samples":"1""#),
        "retained pair stays qualified under the lifetime source profile: {body}"
    );
    assert!(body.contains(
        r#""boundary":"share-return-to-restore-entry","gap_ns":{"min_ns":"10","max_ns":"10""#
    ));
    assert!(!body.contains("lt-7"));
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn verified_single_callbacks_report_distances_to_source_boundaries_through_replay() {
    let early_share = Lifetime {
        transition: MV_LT_CREATED,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let later_share = Lifetime {
        seq: 1,
        token: 8,
        entry_ns: 300,
        exit_ns: 350,
        ..early_share
    };
    let restore = Lifetime {
        dir: MV_LT_DIR_RESTORE,
        transition: MV_LT_RELEASED,
        seq: 2,
        token: 9,
        entry_ns: 500,
        exit_ns: 550,
        ..early_share
    };
    let quarantined = Lifetime {
        transition: MV_LT_QUARANTINED,
        seq: 3,
        token: 10,
        entry_ns: 700,
        exit_ns: 750,
        ..early_share
    };
    let out = run_lifetimes_capture(
        "single-callback-window-distance",
        vec![early_share, later_share, restore, quarantined],
    );
    let session = parse_session(&std::fs::read(out.join("session.json")).unwrap()).unwrap();
    let source = session
        .exposure
        .sources
        .iter()
        .find(|row| row.source_id == "object-lineage")
        .unwrap();
    assert!(
        session.window_end_ns > source.window_end_ns,
        "must use source close, not finalization"
    );
    assert!(
        source.window_start_ns > session.window_start_ns,
        "must use source start, not generic capture start"
    );
    let facts: Vec<_> = std::fs::read_to_string(out.join("events.ndjson"))
        .unwrap()
        .lines()
        .map(|line| parse_event(line.as_bytes()).unwrap())
        .filter(|ev| ev.has_fact && ev.fact.source_id == "object-lineage")
        .map(|ev| ev.fact)
        .collect();
    assert_eq!(facts.len(), 4);
    // These are elapsed positions in the declared source window. No
    // unobserved callback position or wrapper length enters the oracle.
    let early = source.window_end_ns - facts[0].observed_end;
    let late = source.window_end_ns - facts[1].observed_end;
    let leading = facts[2].observed_start - source.window_start_ns;
    assert_eq!(early - late, 200);
    let replay = std::process::Command::new(bin())
        .args(["report", "--strict", "--format", "conversion-timing"])
        .arg(&out)
        .output()
        .unwrap();
    assert_eq!(replay.status.code(), Some(0), "{:?}", replay.stderr);
    let body = String::from_utf8_lossy(&replay.stdout);
    let (_, gap) = body.split_once(r#""paired_callback_gap":"#).unwrap();
    assert!(gap.contains(
        r#""status":"retained-scope","samples":"0","missing_share":"1","missing_restore":"3""#
    ));
    assert!(gap.contains(&format!(
        r#""unpaired_boundary_distances_ns":{{"source_start_to_restore_entry":{{"samples":"1","min_ns":"{leading}","max_ns":"{leading}"}},"share_return_to_source_end":{{"samples":"2","min_ns":"{late}","max_ns":"{early}"}}}}"#
    )), "must measure only eligible positions inside the source window: {gap}");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn cross_cpu_equal_sequences_stay_distinct_through_replay() {
    // Equal wire sequences on two CPUs share one
    // line but persist distinct ordinal fact handles, and
    // replay verifies clean.
    let first = Lifetime {
        transition: MV_LT_CREATED,
        dir: MV_LT_DIR_SHARE,
        seq: 5,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let second = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 5,
        entry_ns: 160,
        exit_ns: 200,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let out = run_lifetimes_capture("equal-sequences", vec![first, second]);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    assert_eq!(session.exposure.objects.len(), 1);
    assert_eq!(session.exposure.objects[0].lifecycle_status, "live");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(events.contains("lt-7-1-0"), "first fact persists");
    assert!(events.contains("lt-7-1-1"), "second fact persists");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let latency = std::process::Command::new(bin())
        .args(["report", "--format", "conversion-timing"])
        .arg(&out)
        .output()
        .expect("run conversion timing report");
    assert_eq!(latency.status.code(), Some(0), "{:?}", latency.stderr);
    let body = String::from_utf8_lossy(&latency.stdout);
    let gap = body.split_once(r#""paired_callback_gap":"#).unwrap().1;
    assert!(gap.contains(r#""status":"retained-scope","samples":"0""#));
    assert!(gap.contains(r#""ambiguous":"1""#));
    assert!(
        gap.contains(r#""share_return_to_source_end":{"samples":"0","min_ns":null,"max_ns":null}"#)
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn unmatched_exit_preserves_quarantine_through_replay() {
    // An unmatched restore exit (entry unknown)
    // against a previously observed range preserves the
    // observed quarantine with an explicitly unknown entry
    // boundary, and replay verifies clean.
    let share = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let unmatched = Lifetime {
        transition: MV_LT_QUARANTINED,
        dir: MV_LT_DIR_RESTORE,
        seq: 1,
        entry_ns: 0,
        exit_ns: 200,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let out = run_lifetimes_capture("unmatched-exit", vec![share, unmatched]);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    assert_eq!(session.exposure.objects.len(), 1);
    let only = &session.exposure.objects[0];
    assert_eq!(only.lifecycle_status, "quarantined");
    assert_eq!(only.state, "restore-failed");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let restore = events
        .lines()
        .find(|line| line.contains("lt-7-1-1"))
        .expect("restore fact persists");
    assert!(
        restore.contains(r#""observed_interval":{"start":"0""#),
        "unknown entry boundary persists: {restore}"
    );
    assert!(
        !session
            .evidence
            .iter()
            .any(|item| item.interpretation.contains("dropped_out_of_window")),
        "nothing drops: the unknown entry is kept"
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let markdown = std::process::Command::new(bin())
        .args(["report", "--format", "markdown"])
        .arg(&out)
        .output()
        .expect("run Markdown report");
    assert!(markdown.status.success(), "{:?}", markdown.stderr);
    let rows = [&report, &markdown].map(|output| {
        let body = String::from_utf8_lossy(&output.stdout);
        body.lines()
            .filter(|line| line.contains("lifetime-transition"))
            .map(str::to_owned)
            .collect::<Vec<_>>()
    });
    assert!(
        rows.iter().all(|rows| rows.len() == 2
            && rows[0].contains("callback=share")
            && rows[0].contains("[7000100,7000150)")
            && rows[1].contains("callback=restore")
            && rows[1].contains("entry unknown; return at 7000200 ns")
            && !rows[1].contains("[0,")),
        "both reports must keep the known pair of boundaries but label the unknown entry: {rows:?}"
    );
    let latency = std::process::Command::new(bin())
        .args(["report", "--format", "conversion-timing"])
        .arg(&out)
        .output()
        .expect("run conversion timing report");
    assert_eq!(latency.status.code(), Some(0), "{:?}", latency.stderr);
    let body = String::from_utf8_lossy(&latency.stdout);
    assert!(body.contains("\"kind\":\"conversion-timing\""));
    assert!(body.contains("\"object_lifetimes\":"));
    assert!(body.contains("\"min_ns\":\"50\",\"max_ns\":\"50\""));
    assert!(body.contains("\"unknown_entry\":\"1\""));
    assert!(!body.contains("\"min_ns\":\"200\""));
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn window_drops_persist_bounded_count() {
    // Genuinely out-of-window
    // observations drop counted, and the bounded count
    // persists beside the invalid line.
    let dir =
        std::env::temp_dir().join(format!("memveil-ltcap-window-drops-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let below = |seq: u64| Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq,
        entry_ns: 10,
        exit_ns: 20,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    // Absolute scripted times far below any scripted
    // attach floor: both observations drop.
    let mut collector = Collector::new(lifetimes_only_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut submitted = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    submitted[LT_CNT_EMITTED] = 2;
    let mut lifetimes = FixtureLifetimes::new(vec![below(0), below(1)], submitted);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    assert!(session.exposure.objects.is_empty());
    assert!(
        session.evidence.iter().any(|item| {
            item.item_type == "provenance"
                && item.source == "object-lineage"
                && item.interpretation == "dropped_out_of_window=2"
        }),
        "bounded drop count persists: {:?}",
        session
            .evidence
            .iter()
            .map(|item| &item.interpretation)
            .collect::<Vec<_>>()
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn delayed_exit_quarantines_bound_generation_through_replay() {
    // Delayed-share interleaving, as the probe emits it: a
    // restore exits after a share minted the next generation
    // on the same token. The delayed exit quarantines its
    // bound generation and leaves the new generation live.
    let share_old = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let share_new = Lifetime {
        transition: MV_LT_CREATED,
        dir: MV_LT_DIR_SHARE,
        seq: 1,
        entry_ns: 200,
        exit_ns: 250,
        token: 7,
        generation: 2,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let delayed = Lifetime {
        transition: MV_LT_QUARANTINED,
        dir: MV_LT_DIR_RESTORE,
        seq: 2,
        entry_ns: 120,
        exit_ns: 300,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let out = run_lifetimes_capture("delayed-exit", vec![share_old, share_new, delayed]);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    assert_eq!(session.exposure.objects.len(), 2);
    let old = session
        .exposure
        .objects
        .iter()
        .find(|o| o.generation == 1)
        .expect("bound generation persists");
    assert_eq!(old.lifecycle_status, "quarantined");
    assert_eq!(old.state, "restore-failed");
    let new = session
        .exposure
        .objects
        .iter()
        .find(|o| o.generation == 2)
        .expect("new generation persists");
    assert_eq!(new.lifecycle_status, "created");
    assert_eq!(new.state, "restore-pending");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn generation_overlap_fallback_persists_uncertainty_through_replay() {
    // When the probe takes the
    // generation-overlap fallback (bounded lock acquire
    // failed), the session persists the uncertainty: the
    // bound generation quarantines, the overlap sticky bit
    // folds into transport loss (every object loss-unknown),
    // and one bounded provenance item names the cause.
    // Replay still verifies the sealed commitment.
    let share_old = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let share_new = Lifetime {
        transition: MV_LT_CREATED,
        dir: MV_LT_DIR_SHARE,
        seq: 1,
        entry_ns: 200,
        exit_ns: 250,
        token: 7,
        generation: 2,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let delayed = Lifetime {
        transition: MV_LT_QUARANTINED,
        dir: MV_LT_DIR_RESTORE,
        seq: 2,
        entry_ns: 120,
        exit_ns: 300,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 3;
    counters[LT_CNT_OVERFLOW] = 1u64 << LT_OVERFLOW_OVERLAP_BIT;
    let mut lifetimes =
        FixtureLifetimes::new_relative(skew_all(vec![share_old, share_new, delayed]), counters);
    let (out, exit) = run_lifetimes_capture_with("generation-overlap", &mut lifetimes);
    assert_eq!(exit, 0);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    assert_eq!(session.exposure.objects.len(), 2);
    let old = session
        .exposure
        .objects
        .iter()
        .find(|o| o.generation == 1)
        .expect("bound generation persists");
    assert_eq!(old.lifecycle_status, "quarantined");
    for object in &session.exposure.objects {
        assert!(
            object.uncertainty.loss_unknown,
            "overlap folds into loss: {:?}",
            object.uncertainty
        );
    }
    assert!(
        session.evidence.iter().any(|item| {
            item.item_type == "provenance"
                && item.source == "object-lineage"
                && item.interpretation == "generation_overlap_fallback"
        }),
        "overlap fallback named: {:?}",
        session
            .evidence
            .iter()
            .map(|item| (&item.source, &item.interpretation))
            .collect::<Vec<_>>()
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A lifetimes fixture that fails one close leg: control
/// writes numbered from `fail_control_from` (1-based; the
/// readiness write is first, the close writes follow),
/// polls numbered from `fail_poll_from`, or every detach.
struct FailLegLifetimes {
    inner: FixtureLifetimes,
    fail_control_from: usize,
    fail_poll_from: usize,
    fail_detach: bool,
    controls: usize,
    polls: usize,
}

impl FailLegLifetimes {
    fn wrap(records: Vec<Lifetime>) -> Self {
        let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
        counters[LT_CNT_EMITTED] = records.len() as u64;
        Self {
            inner: FixtureLifetimes::new_relative(skew_all(records), counters),
            fail_control_from: usize::MAX,
            fail_poll_from: usize::MAX,
            fail_detach: false,
            controls: 0,
            polls: 0,
        }
    }
}

impl LifetimesKernel for FailLegLifetimes {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }

    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        self.controls += 1;
        if self.controls >= self.fail_control_from {
            return OpOut {
                ok: false,
                message: "injected control failure".to_string(),
            };
        }
        self.inner.control(value)
    }

    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
        self.polls += 1;
        if self.polls >= self.fail_poll_from {
            return LifetimesPoll {
                ok: false,
                data: Vec::new(),
            };
        }
        self.inner.poll(timeout_ms)
    }

    fn counters(&mut self) -> LifetimesCounters {
        self.inner.counters()
    }

    fn detach(&mut self) -> OpOut {
        if self.fail_detach {
            return OpOut {
                ok: false,
                message: "injected detach failure".to_string(),
            };
        }
        self.inner.detach()
    }

    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

fn one_share(seq: u64) -> Lifetime {
    Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq,
        entry_ns: 100,
        exit_ns: 150,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    }
}

fn assert_quarantined_row(out: &std::path::Path, leg: &str) {
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    let row = session
        .exposure
        .sources
        .iter()
        .find(|source| source.source_id == "object-lineage")
        .expect("lifetimes row");
    assert_eq!(row.status, "partial", "{leg} degrades status");
    assert_eq!(row.reason, "quarantined", "{leg} degrades reason");
    assert_eq!(
        row.quality[TERMINAL].status, "partial",
        "{leg} unproves terminal"
    );
    assert_eq!(
        row.quality[TERMINAL].loss, None,
        "{leg} claims no zero loss"
    );
    for object in &session.exposure.objects {
        assert!(
            object.uncertainty.loss_unknown,
            "{leg} marks loss unknown: {:?}",
            object.uncertainty
        );
    }
}

#[test]
fn close_control_failure_degrades_persisted_coverage() {
    // Failed close-time control writes degrade
    // the persisted row and every resolved object.
    let mut lifetimes = FailLegLifetimes::wrap(vec![one_share(0)]);
    lifetimes.fail_control_from = 2;
    let (out, _) = run_lifetimes_capture_with("close-control", &mut lifetimes);
    assert_quarantined_row(&out, "control");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn close_drain_failure_degrades_persisted_coverage() {
    // A failed drain degrades the persisted row.
    // The first polls serve the scripted record, then the
    // drain fails; the retained record still resolves, with
    // loss unknown.
    let mut lifetimes = FailLegLifetimes::wrap(vec![one_share(0)]);
    lifetimes.fail_poll_from = 2;
    let (out, _) = run_lifetimes_capture_with("close-drain", &mut lifetimes);
    assert_quarantined_row(&out, "drain");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn close_detach_failure_degrades_persisted_coverage() {
    // A failed detach degrades the persisted row
    // and every resolved object.
    let mut lifetimes = FailLegLifetimes::wrap(vec![one_share(0)]);
    lifetimes.fail_detach = true;
    let (out, _) = run_lifetimes_capture_with("close-detach", &mut lifetimes);
    assert_quarantined_row(&out, "detach");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A lifetimes fixture whose counters show an early
/// ACTIVE zero (the close drain settles on it) followed
/// by a nonzero final count (a straggler entry admitted
/// before close retains after the sample).
struct EarlyZeroLifetimes {
    inner: FixtureLifetimes,
    counters_calls: usize,
}

impl LifetimesKernel for EarlyZeroLifetimes {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }

    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        self.inner.control(value)
    }

    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
        self.inner.poll(timeout_ms)
    }

    fn counters(&mut self) -> LifetimesCounters {
        self.counters_calls += 1;
        let mut values = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
        values[LT_CNT_EMITTED] = 1;
        if self.counters_calls >= 2 {
            values[LT_CNT_ACTIVE] = 1;
        }
        LifetimesCounters { ok: true, values }
    }

    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }

    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

#[test]
fn early_zero_then_nonzero_final_degrades_persisted_coverage() {
    // An early ACTIVE==0 sample
    // followed by an empty poll must not claim terminal
    // completeness when the final outstanding count is
    // nonzero — the cutoff stays unsettled, the row
    // quarantines, and replay still verifies.
    let mut lifetimes = EarlyZeroLifetimes {
        inner: FixtureLifetimes::new_relative(
            vec![skew_one(one_share(0))],
            vec![0u64; LIFETIMES_NATIVE_COUNTERS],
        ),
        counters_calls: 0,
    };
    let (out, exit) = run_lifetimes_capture_with("earlyzero", &mut lifetimes);
    assert_eq!(exit, 0);
    assert_quarantined_row(&out, "early-zero");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn submitted_drain_mismatch_degrades_persisted_coverage() {
    // Submitted records (EMITTED) must
    // reconcile with the drain before completeness is
    // claimed. Two submitted with one drained leaves the
    // cutoff unsettled even with ACTIVE at zero.
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 2;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![skew_one(one_share(0))], counters);
    let (out, exit) = run_lifetimes_capture_with("drain-mismatch", &mut lifetimes);
    assert_eq!(exit, 0);
    assert_quarantined_row(&out, "reconcile");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// Shared (ACTIVE, EMITTED) counter-read log.
type CounterLog = std::rc::Rc<std::cell::RefCell<Vec<(u64, u64)>>>;

/// A lifetimes fixture whose counter reads agree until the
/// final accounting snapshot: the drain settles and
/// validates, then only the last read disagrees (a
/// straggler submission landing after the validated
/// sample). Every read is logged so the test proves the
/// disagreement sits on the last read alone.
struct FinalDisagreeLifetimes {
    inner: FixtureLifetimes,
    /// Reads served so far.
    calls: usize,
    /// First disagreeing read (1-based); earlier reads agree.
    disagree_from: usize,
    /// ACTIVE value on disagreeing reads.
    late_active: u64,
    /// EMITTED value on disagreeing reads.
    late_emitted: u64,
    /// (ACTIVE, EMITTED) per read, in order.
    log: CounterLog,
}

impl LifetimesKernel for FinalDisagreeLifetimes {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }

    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        self.inner.control(value)
    }

    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
        self.inner.poll(timeout_ms)
    }

    fn counters(&mut self) -> LifetimesCounters {
        self.calls += 1;
        let mut values = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
        values[LT_CNT_EMITTED] = 1;
        if self.calls >= self.disagree_from {
            values[LT_CNT_ACTIVE] = self.late_active;
            values[LT_CNT_EMITTED] = self.late_emitted;
        }
        self.log
            .borrow_mut()
            .push((values[LT_CNT_ACTIVE], values[LT_CNT_EMITTED]));
        LifetimesCounters { ok: true, values }
    }

    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }

    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

fn run_final_disagree(
    tag: &str,
    leg: &str,
    late_active: u64,
    late_emitted: u64,
) -> (CounterLog, PathBuf) {
    let log = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let mut lifetimes = FinalDisagreeLifetimes {
        inner: FixtureLifetimes::new_relative(
            vec![skew_one(one_share(0))],
            vec![0u64; LIFETIMES_NATIVE_COUNTERS],
        ),
        calls: 0,
        // Settle, validation, then the final accounting
        // snapshot: only that last read disagrees.
        disagree_from: 3,
        late_active,
        late_emitted,
        log: log.clone(),
    };
    let (out, exit) = run_lifetimes_capture_with(tag, &mut lifetimes);
    assert_eq!(exit, 0);
    assert_quarantined_row(&out, leg);
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    (log, out)
}

fn assert_only_last_disagrees(log: &CounterLog, leg: &str, late_active: u64, late_emitted: u64) {
    let reads = log.borrow();
    assert!(
        reads.len() >= 3,
        "{leg}: settle, validation, and final reads ran: {reads:?}"
    );
    for (i, (active, emitted)) in reads.iter().enumerate() {
        if i + 1 < reads.len() {
            assert_eq!((*active, *emitted), (0, 1), "{leg}: read {} agrees", i + 1);
        } else {
            assert_eq!(
                (*active, *emitted),
                (late_active, late_emitted),
                "{leg}: only the last read disagrees"
            );
        }
    }
}

#[test]
fn final_active_nonzero_degrades_persisted_coverage() {
    // The final counter snapshot used for accounting
    // validates like the drain sample: a nonzero ACTIVE on
    // that last read alone (a straggler still outstanding
    // after the validated sample) degrades the row instead
    // of yielding complete terminal coverage.
    let (log, out) = run_final_disagree("final-active", "final-active", 1, 1);
    assert_only_last_disagrees(&log, "final-active", 1, 1);
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn final_emitted_changed_degrades_persisted_coverage() {
    // The final counter snapshot used for accounting
    // validates like the drain sample: a changed EMITTED
    // count on that last read alone (a straggler
    // submission landing after the validated sample)
    // degrades the row instead of yielding complete
    // terminal coverage.
    let (log, out) = run_final_disagree("final-emitted", "final-emitted", 0, 2);
    assert_only_last_disagrees(&log, "final-emitted", 0, 2);
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn close_drain_deadline_degrades_persisted_coverage() {
    // An unsettled close drain (ACTIVE stuck
    // nonzero past the deadline) degrades the persisted
    // row and every resolved object, without failing the
    // run; replay still verifies the sealed commitment.
    let mut stuck = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    stuck[LT_CNT_ACTIVE] = 1;
    stuck[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![skew_one(one_share(0))], stuck);
    let (out, exit) = run_lifetimes_capture_with("drain-deadline", &mut lifetimes);
    assert_eq!(exit, 0);
    assert_quarantined_row(&out, "deadline");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

fn tamper_session_struct(out: &std::path::Path, mutate: impl FnOnce(&mut Session)) {
    // Re-encode the parsed session with the sealed
    // commitment untouched and event bytes fixed: any
    // committed-field mutation must fail verification.
    let raw = std::fs::read(out.join("session.json")).expect("session reads");
    let mut session = parse_session(&raw).expect("parses");
    mutate(&mut session);
    let text = encode_session(&session).expect("re-encodes");
    std::fs::write(out.join("session.json"), text).expect("session writes");
}

fn assert_commitment_mismatch(out: &std::path::Path, field: &str) {
    let report = report_text(out);
    assert_eq!(
        report.status.code(),
        Some(2),
        "{field}: stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stderr).contains("commitment mismatch"),
        "{field}: replay must reject"
    );
}

#[test]
fn commitment_binds_object_lifecycle_status() {
    // Mutating a policy-consumed object field
    // with event bytes fixed fails verification.
    let out = run_mixed_capture("lifecycle-status");
    tamper_session_struct(&out, |session| {
        assert_eq!(session.exposure.objects.len(), 1);
        assert_eq!(session.exposure.objects[0].lifecycle_status, "live");
        session.exposure.objects[0].lifecycle_status = "released".to_string();
    });
    assert_commitment_mismatch(&out, "lifecycle_status");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_object_uncertainty() {
    // The uncertainty flags are committed
    // independently of the status above.
    let out = run_mixed_capture("object-uncertainty");
    tamper_session_struct(&out, |session| {
        assert_eq!(session.exposure.objects.len(), 1);
        session.exposure.objects[0].uncertainty.loss_unknown = true;
    });
    assert_commitment_mismatch(&out, "uncertainty.loss_unknown");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_object_state() {
    // The object state label is committed
    // independently of status and uncertainty.
    let out = run_mixed_capture("object-state");
    tamper_session_struct(&out, |session| {
        assert_eq!(session.exposure.objects.len(), 1);
        assert_eq!(session.exposure.objects[0].state, "restore-pending");
        session.exposure.objects[0].state = "steady".to_string();
    });
    assert_commitment_mismatch(&out, "state");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_terminal_status() {
    // The session terminal channel is
    // committed independently of the objects above.
    let out = run_mixed_capture("terminal-status");
    tamper_session_struct(&out, |session| {
        session.q_terminal.status = if session.q_terminal.status == "complete_for_scope" {
            "partial".to_string()
        } else {
            "complete_for_scope".to_string()
        };
    });
    assert_commitment_mismatch(&out, "q_terminal.status");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_terminal_loss() {
    // The terminal loss count is committed
    // independently of the terminal status above.
    let out = run_mixed_capture("terminal-loss");
    tamper_session_struct(&out, |session| {
        session.q_terminal.has_loss_count = true;
        session.q_terminal.loss_count = session.q_terminal.loss_count.wrapping_add(1);
    });
    assert_commitment_mismatch(&out, "q_terminal.loss_count");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_v3_binds_session_detail_status() {
    // The session detail channel is committed
    // independently of the terminal channel above: flipping
    // only the detail status with event bytes fixed fails
    // verification.
    let out = run_mixed_capture("detail-status");
    tamper_session_struct(&out, |session| {
        session.q_detail.status = if session.q_detail.status == "complete_for_scope" {
            "partial".to_string()
        } else {
            "complete_for_scope".to_string()
        };
    });
    assert_commitment_mismatch(&out, "q_detail.status");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_v3_binds_session_detail_loss() {
    // The detail loss count is committed independently of
    // the detail status above: flipping only the loss with
    // event bytes fixed fails verification.
    let out = run_mixed_capture("detail-loss");
    tamper_session_struct(&out, |session| {
        session.q_detail.has_loss_count = true;
        session.q_detail.loss_count = session.q_detail.loss_count.wrapping_add(1);
    });
    assert_commitment_mismatch(&out, "q_detail.loss_count");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_v3_binds_baseline_cut() {
    // The baseline cut is committed: changing only the
    // cut with event bytes fixed fails verification. The
    // cut goes from absent to zero, so every admitted
    // counter line stays admitted.
    let out = run_mixed_capture("baseline-cut");
    tamper_session_struct(&out, |session| {
        // The run vouches no cut; setting the cut from
        // absent is the only cut change. Zero keeps every
        // counter line admitted, so only the commitment can
        // catch the move.
        assert!(!session.has_baseline_start_ns, "no vouched cut");
        session.has_baseline_start_ns = true;
        session.baseline_start_ns = 0;
    });
    assert_commitment_mismatch(&out, "baseline_start_ns");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// Sealed contracts control: the base for the uncommitted
/// specimen.
const S18_SEALED: &str = include_str!("exposure/fixtures/contracts/sealed_snapshot.json");

/// Absence rule over the specimen's covered source with a
/// semantics no specimen fact carries.
const S18_ABSENCE_POLICY: &str = r#"{
  "schema": "policy",
  "schema_version": "0.2.0",
  "policy_id": "b8s1-s18",
  "subject_scope": "b8s1-s18",
  "applies_to": {"platform": "ordinary-linux", "source_profiles": {"sharing-census": "synthetic-census-1"}},
  "required_sources": ["sharing-census"],
  "clock": "guest_monotonic_active",
  "role_bindings": {},
  "rules": [
    {
      "rule_id": "no-unexpected-request",
      "selector": {"capability": "census", "source_id": "sharing-census", "semantics": "request"},
      "permitted": "allowlisted-only",
      "limit": {"window": "capture", "max": "0"},
      "obligation": null
    }
  ],
  "exceptions": []
}"#;

/// Byte span of the session object inside snapshot bytes.
fn b8s1_session_span(snapshot: &str) -> (usize, usize) {
    let key = "\"session\"";
    let at = snapshot.find(key).expect("session key");
    let open = snapshot[at..].find('{').expect("session open") + at;
    let bytes = snapshot.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    let mut end = open;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        if in_string {
            if escape {
                escape = false;
            } else if *byte == b'\\' {
                escape = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(depth == 0 && end > open, "balanced session object");
    (open, end)
}

/// Strip the commitment object from session JSON, if present.
fn b8s1_strip_commitment(session_text: &str) -> String {
    let key = "\"commitment\"";
    let Some(at) = session_text.find(key) else {
        return session_text.to_string();
    };
    let bytes = session_text.as_bytes();
    let open = session_text[at..].find('{').expect("commitment open") + at;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    let mut end = open;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        if in_string {
            if escape {
                escape = false;
            } else if *byte == b'\\' {
                escape = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(depth == 0 && end > open, "balanced commitment object");
    // Drop one adjacent comma: the preceding comma when the
    // commitment is not the first key, else the following one.
    let before = session_text[..at].trim_end();
    let (cut_start, cut_end) = if before.ends_with(',') {
        (before.len() - 1, end)
    } else {
        let after = session_text[end..].trim_start();
        assert!(after.starts_with(','), "trailing comma");
        (at, end + (session_text[end..].len() - after.len()) + 1)
    };
    format!("{}{}", &session_text[..cut_start], &session_text[cut_end..])
}

/// Decode one snapshot event line (JSON string escapes) to
/// its literal bytes.
fn b8s1_unescape(line: &str) -> String {
    let mut out = String::new();
    let mut chars = line.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('"') => out.push('"'),
            Some('u') => {
                let hex: String = chars.by_ref().take(4).collect();
                let code = u32::from_str_radix(&hex, 16).expect("unicode escape");
                out.push(char::from_u32(code).expect("scalar value"));
            }
            Some(other) => panic!("bad escape \\{other}"),
            None => panic!("trailing backslash"),
        }
    }
    out
}

/// Literal event stream bytes of a snapshot: the unescaped
/// event lines concatenated.
fn b8s1_event_bytes(snapshot: &str) -> Vec<u8> {
    let key = "\"event_lines\"";
    let at = snapshot.find(key).expect("event lines key");
    let open = snapshot[at..].find('[').expect("lines open") + at;
    let bytes = snapshot.as_bytes();
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escape = false;
    let mut end = open;
    for (i, byte) in bytes.iter().enumerate().skip(open) {
        if in_string {
            if escape {
                escape = false;
            } else if *byte == b'\\' {
                escape = true;
            } else if *byte == b'"' {
                in_string = false;
            }
            continue;
        }
        match byte {
            b'"' => in_string = true,
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    end = i + 1;
                    break;
                }
            }
            _ => {}
        }
    }
    assert!(depth == 0 && end > open, "balanced lines array");
    let mut literal = String::new();
    let mut count = 0usize;
    for line in snapshot[open..end].lines() {
        let trimmed = line.trim();
        if trimmed == "[" || trimmed == "]" {
            continue;
        }
        let content = trimmed
            .trim_start_matches('"')
            .trim_end_matches("\",")
            .trim_end_matches('"');
        literal.push_str(&b8s1_unescape(content));
        count += 1;
    }
    assert_eq!(count, 3, "three sealed lines");
    literal.into_bytes()
}

#[test]
fn uncommitted_capture_replays_but_proves_no_absence() {
    // A capture without a metadata commitment still replays
    // through report, while policy absence stays inconclusive.
    // The specimen is made at run time; no fixture bytes are
    // committed for it.
    let (open, end) = b8s1_session_span(S18_SEALED);
    let stripped = b8s1_strip_commitment(&S18_SEALED[open..end]);
    let (open, end) = b8s1_session_span(S18_SEALED);
    let snapshot = format!("{}{}{}", &S18_SEALED[..open], stripped, &S18_SEALED[end..]);
    // The seal chain runs through the same functions the
    // reader dispatch uses: the event digest recomputes over
    // the literal stream bytes.
    let (open, end) = b8s1_session_span(&snapshot);
    let session = parse_session(&snapshot.as_bytes()[open..end]).expect("stripped parses");
    let events = b8s1_event_bytes(&snapshot);
    assert_eq!(
        sha256_hex(&events),
        session.integrity.events_sha256,
        "event digest recomputes"
    );
    // Report arm (pin): replay verifies the events and reports
    // the missing commitment.
    let dir = std::env::temp_dir().join(format!("memveil-b8s1-s18-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let out = dir.join("cap");
    std::fs::create_dir_all(&out).expect("scratch dir");
    std::fs::write(out.join("session.json"), &snapshot[open..end]).expect("session writes");
    std::fs::write(out.join("events.ndjson"), &events).expect("events write");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=absent"),
        "replay reports no commitment"
    );
    let _ = std::fs::remove_dir_all(&dir);
    // Policy arm: absence stays inconclusive.
    let input =
        EvalInput::from_snapshot(&snapshot, "b8s1-s18".to_string()).expect("specimen binds");
    let policy = parse_policy_text(S18_ABSENCE_POLICY).expect("parse");
    let out = evaluate(&policy, &input).expect("evaluates");
    assert_eq!(out.results.len(), 1, "one rule result");
    assert_eq!(out.results[0].result, "inconclusive");
}

#[test]
fn commitment_binds_journal_block_profile() {
    // The mixed journal block's own profile
    // binding is committed, so an empty journal leg keeps
    // its cross-check where the per-event check is vacuous.
    // The caps keep the true profile: only the block copy
    // mutates. (On a non-empty leg the per-event check
    // already refuses first; the empty leg is the case the
    // commitment closes.)
    let mut journal = NeverJournal;
    let out = run_mixed_capture_with("journal-profile", &mut journal);
    let raw = std::fs::read(out.join("session.json")).expect("session reads");
    let session = parse_session(&raw).expect("parses");
    assert!(session.has_journal);
    assert_eq!(session.journal.profile_id, "matrix-journal");
    assert!(
        !session.exposure.objects[0]
            .state_evidence
            .iter()
            .any(|id| id.starts_with("jr-")),
        "journal leg stays empty"
    );
    tamper_session_struct(&out, |session| {
        session.journal.profile_id = "matrix-journal-tampered".to_string();
    });
    assert_commitment_mismatch(&out, "journal.profile_id");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_journal_block_counter() {
    // Journal block counters are committed
    // independently of the profile binding above.
    let out = run_mixed_capture("journal-counter");
    tamper_session_struct(&out, |session| {
        assert!(session.has_journal);
        let first = &mut session.journal.counters[0];
        first.has = true;
        first.value = first.value.wrapping_add(1);
    });
    assert_commitment_mismatch(&out, "journal.counters");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

fn mixed_attempt_config(output: &str) -> CollectorConfig {
    let mut cfg = mixed_config(output);
    cfg.profile_id = "matrix-capture".to_string();
    cfg.has_attempt = true;
    cfg
}

fn run_mixed_attempt_capture(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let record = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 12,
        exit_ns: 18,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let mut collector = Collector::new(mixed_attempt_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut submitted = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    submitted[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![skew_one(record)], submitted);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    out
}

#[test]
fn mixed_attempt_capture_emits_031_with_verified_commitment() {
    // The with-legacy envelope variant
    // (journal plus lifetimes plus attempts) captures to
    // session 0.3.1 with a verified commitment; the
    // attempt leg stays idle but bound.
    let out = run_mixed_attempt_capture("attempt-capture");
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("mixed session parses");
    assert!(session.has_journal);
    assert!(session.has_exposure);
    assert_eq!(session.exposure.objects.len(), 1);
    assert_eq!(session.cap_bounce_attempts.status, "partial");
    assert_eq!(
        session.cap_bounce_attempts.hooks,
        vec!["swiotlb:swiotlb_bounced".to_string()]
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

fn run_mixed_attempt_capture_with<K: KernelSource>(tag: &str, kernel: &mut K) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let record = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 12,
        exit_ns: 18,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let mut collector = Collector::new(mixed_attempt_config(out.to_str().unwrap()));
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut submitted = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    submitted[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![skew_one(record)], submitted);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    out
}

#[test]
fn packaged_bindings_persist_nonidle_legacy_events_through_mixed_replay() {
    // The packaged SNP document binds
    // the legacy selections, and a mixed capture with a
    // NON-idle legacy channel persists the legacy event
    // through replay with a verified commitment. The
    // attempt leg emits one real batch here (the idle
    // variant stays pinned above).
    let bytes = std::fs::read(repo_root().join("profiles/linux-7.0.14-x86-lifetimes-snp.json"))
        .expect("packaged doc reads");
    let doc =
        memveil::platform::profiles::parse_profile_bytes(&bytes).expect("packaged doc parses");
    let caps: Vec<String> = doc.caps.iter().map(|cap| cap.id.clone()).collect();
    assert!(
        caps.iter().any(|cap| cap == "mapping-lifecycle"),
        "packaged lifecycle binding: {caps:?}"
    );
    assert!(
        caps.iter().any(|cap| cap == "copy-actual"),
        "packaged copy binding: {caps:?}"
    );
    let mut kernel = EmittingKernel { served: false };
    let out = run_mixed_attempt_capture_with("nonidle-legacy", &mut kernel);
    let session_text = std::fs::read_to_string(out.join("session.json")).expect("session reads");
    let session = parse_session(session_text.as_bytes()).expect("mixed session parses");
    assert!(session.has_journal);
    assert!(session.has_exposure);
    assert_eq!(session.exposure.objects.len(), 1);
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    let rows: Vec<_> = events
        .lines()
        .map(|line| parse_event(line.as_bytes()).expect("writer event parses"))
        .collect();
    let attempt = rows
        .iter()
        .find(|event| event.kind == "bounce_attempt")
        .expect("legacy event persists");
    assert_eq!(attempt.source_profile_id, "matrix-capture");
    let journal = rows
        .iter()
        .find(|event| event.has_journal)
        .expect("journal event persists");
    assert_eq!(journal.source_profile_id, "matrix-journal");
    let source = session
        .exposure
        .sources
        .iter()
        .find(|source| source.source_id == "object-lineage")
        .expect("life coverage persists");
    assert_eq!(source.profile_id, "matrix-lifetimes");
    let lifetime = rows
        .iter()
        .find(|event| event.has_fact && event.fact.source_id == "object-lineage")
        .expect("life event persists");
    assert_eq!(lifetime.source_profile_id, source.profile_id);
    assert!(
        session_text.contains("\"name\":\"0000:00:0c.0\""),
        "legacy device cataloged"
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// One scripted lifecycle batch: a successful map of
/// 4096 bytes on generation 41 (44-byte MVLC v2).
fn lc_batch(seq: u64, ktime: u64) -> Vec<u8> {
    let mut out = vec![0u8; MV_LC_LEN];
    out[0..4].copy_from_slice(&MV_LC_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&MV_LC_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&MV_LC_KIND_MAP.to_le_bytes());
    out[8..10].copy_from_slice(&MV_LC_FLAG_OK.to_le_bytes());
    out[10..12].copy_from_slice(&1u16.to_le_bytes());
    out[12..20].copy_from_slice(&seq.to_le_bytes());
    out[20..28].copy_from_slice(&ktime.to_le_bytes());
    out[28..36].copy_from_slice(&4096u64.to_le_bytes());
    out[36..44].copy_from_slice(&41u64.to_le_bytes());
    out
}

/// One scripted copy batch: a known 4096-byte executed
/// copy toward the device (56-byte MVCP v2).
fn cp_batch(seq: u64, ktime: u64) -> Vec<u8> {
    let mut out = vec![0u8; MV_CP_LEN];
    out[0..4].copy_from_slice(&MV_CP_MAGIC.to_le_bytes());
    out[4..6].copy_from_slice(&MV_CP_VERSION.to_le_bytes());
    out[6..8].copy_from_slice(&MV_CP_KIND_COPY.to_le_bytes());
    out[8..10].copy_from_slice(&(MV_CP_FLAG_TO_DEVICE | MV_CP_FLAG_KNOWN).to_le_bytes());
    out[10..12].copy_from_slice(&1u16.to_le_bytes());
    out[12..20].copy_from_slice(&seq.to_le_bytes());
    out[20..28].copy_from_slice(&ktime.to_le_bytes());
    out[28..36].copy_from_slice(&4096u64.to_le_bytes());
    out[36..44].copy_from_slice(&4096u64.to_le_bytes());
    out[44..46].copy_from_slice(&0u16.to_le_bytes());
    out
}

/// A non-idle legacy kernel for the lifecycle and copy
/// legs: one map batch and one copy batch, then timeouts.
/// The attempt leg stays idle (zeros). Per-channel stats
/// and snapshots flip from zeros to the consistent
/// one-delivery cut once each batch serves, so the
/// close-out bridge identity holds exactly per channel.
struct LcCpKernel {
    served_lc: bool,
    served_cp: bool,
}

impl LcCpKernel {
    fn lc_stats(&self) -> StatsOut {
        let delivered = u64::from(self.served_lc);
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

    fn cp_stats(&self) -> StatsOut {
        let delivered = u64::from(self.served_cp);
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

    fn lc_snap(&self) -> SnapOut {
        let vals = if self.served_lc {
            vec![1, 4096, 1, 4096, 0, 0]
        } else {
            vec![0, 0, 0, 0, 0, 0]
        };
        SnapOut {
            ok: true,
            vals,
            message: String::new(),
        }
    }

    fn cp_snap(&self) -> SnapOut {
        let vals = if self.served_cp {
            vec![1, 4096, 1, 4096, 0, 0]
        } else {
            vec![0, 0, 0, 0, 0, 0]
        };
        SnapOut {
            ok: true,
            vals,
            message: String::new(),
        }
    }
}

impl KernelSource for LcCpKernel {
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
        let geom = match (channel, name) {
            (1, "mv_counts") | (2, "mv_counts") => Some((MAP_TYPE_ARRAY, 4, 8, 6)),
            (1, "mv_lifecycle") => Some((MAP_TYPE_RINGBUF, 0, 0, 8_388_608)),
            (2, "mv_copies") => Some((MAP_TYPE_RINGBUF, 0, 0, 8_388_608)),
            (2, "mv_copy_fb") => Some((MAP_TYPE_ARRAY, 4, 8, 4)),
            (2, "mv_claims") => Some((MAP_TYPE_ARRAY, 4, 16, 4096)),
            _ => None,
        };
        match geom {
            Some((map_type, key_size, value_size, max_entries)) => GeomOut {
                ok: true,
                map_type,
                key_size,
                value_size,
                max_entries,
                message: String::new(),
            },
            None => GeomOut {
                ok: false,
                map_type: 0,
                key_size: 0,
                value_size: 0,
                max_entries: 0,
                message: "bad channel".to_string(),
            },
        }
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
        let frame = if !self.served_lc {
            self.served_lc = true;
            lc_batch(1, 500_000_000)
        } else if !self.served_cp {
            self.served_cp = true;
            cp_batch(1, 500_000_001)
        } else {
            return PollOut {
                kind: "timeout".to_string(),
                frame: Vec::new(),
                required: 0,
                message: String::new(),
            };
        };
        let required = frame.len() as u32;
        PollOut {
            kind: "batch".to_string(),
            frame,
            required,
            message: String::new(),
        }
    }
    fn stats(&mut self) -> StatsOut {
        // Pooled bridge stats cover every served batch on
        // any channel (the delivery identity sums them).
        let delivered = u64::from(self.served_lc) + u64::from(self.served_cp);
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
    fn stats_at(&mut self, channel: i64) -> StatsOut {
        match channel {
            0 => IdleKernel.stats(),
            1 => self.lc_stats(),
            2 => self.cp_stats(),
            _ => StatsOut {
                ok: false,
                received: 0,
                delivered: 0,
                staged: 0,
                malformed: 0,
                dropped: 0,
                message: "bad channel".to_string(),
            },
        }
    }
    fn read_full(&mut self) -> SnapOut {
        IdleKernel.read_full()
    }
    fn read_full_at(&mut self, channel: i64) -> SnapOut {
        match channel {
            0 => self.read_full(),
            1 => self.lc_snap(),
            2 => self.cp_snap(),
            _ => SnapOut {
                ok: false,
                vals: Vec::new(),
                message: "bad channel".to_string(),
            },
        }
    }
    fn channel_count(&self) -> i64 {
        3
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

fn mixed_lccp_config(output: &str) -> CollectorConfig {
    let mut cfg = mixed_attempt_config(output);
    cfg.has_lifecycle = true;
    cfg.has_copy = true;
    cfg.lifecycle_ring_bytes = 8_388_608;
    cfg.copy_ring_bytes = 8_388_608;
    cfg
}

fn run_mixed_lccp_capture(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let record = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 12,
        exit_ns: 18,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let mut collector = Collector::new(mixed_lccp_config(out.to_str().unwrap()));
    let mut kernel = LcCpKernel {
        served_lc: false,
        served_cp: false,
    };
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut submitted = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    submitted[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![skew_one(record)], submitted);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    assert!(out.join("events.ndjson").is_file());
    out
}

#[test]
fn packaged_lifecycle_copy_events_persist_through_mixed_replay() {
    // A mixed capture with non-idle lifecycle and copy
    // legs persists one lifecycle event and one copy event
    // through replay with a verified commitment: the
    // packaged selections carry real legacy events, not
    // just the attempt bounce.
    let out = run_mixed_lccp_capture("lccp-events");
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("mixed session parses");
    assert!(session.has_journal);
    assert!(session.has_exposure);
    assert_eq!(session.exposure.objects.len(), 1);
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("\"kind\":\"map_result\""),
        "lifecycle event persists"
    );
    assert!(events.contains("\"kind\":\"copy\""), "copy event persists");
    assert!(
        session
            .cap_mapping_lifecycle
            .hooks
            .contains(&"fexit:swiotlb_tbl_map_single".to_string()),
        "lifecycle leg admitted: {:?}",
        session.cap_mapping_lifecycle.hooks
    );
    assert!(
        session
            .cap_copy_bytes
            .hooks
            .contains(&"fentry:swiotlb_bounce".to_string()),
        "copy leg admitted: {:?}",
        session.cap_copy_bytes.hooks
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn mixed_capture_emits_031_with_verified_commitment() {
    let out = run_mixed_capture("mixed");
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("mixed session parses");
    assert!(session.has_journal && session.has_exposure);
    assert!(session.has_commitment);
    assert_eq!(session.exposure.objects.len(), 1);
    let only = &session.exposure.objects[0];
    assert_eq!(only.object_token, "lt-7");
    assert_eq!(only.generation, 1);
    assert!(
        only.state_evidence.iter().any(|id| id.starts_with("jr-")),
        "journal linked: {:?}",
        only.state_evidence
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    let stdout = String::from_utf8_lossy(&report.stdout);
    assert!(stdout.contains("; commitment=verified"), "{stdout}");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

fn run_mixed_capture_with_lt<J: JournalKernel, L: LifetimesKernel>(
    tag: &str,
    journal: &mut J,
    lifetimes: &mut L,
) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("run");
    let mut collector = Collector::new(mixed_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        journal,
        lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    out
}

#[test]
fn mixed_capture_does_not_cite_journal_when_unknown_lifetime_may_compete() {
    let known = Lifetime {
        transition: MV_LT_LIVE,
        dir: MV_LT_DIR_SHARE,
        seq: 0,
        entry_ns: 12,
        exit_ns: 18,
        token: 7,
        generation: 1,
        epoch: 0,
        pages: 3,
        result: 0,
        start_page: 0x47000,
        stack: 0,
    };
    let unknown = Lifetime {
        transition: MV_LT_QUARANTINED,
        seq: 1,
        entry_ns: 0,
        exit_ns: 20,
        token: 8,
        ..known
    };
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 2;
    let mut lifetimes = FixtureLifetimes::new_relative(skew_all(vec![known, unknown]), counters);
    let mut journal = OneJournal {
        sent: false,
        control: vec![],
    };
    let out = run_mixed_capture_with_lt("unknown-competitor", &mut journal, &mut lifetimes);
    let session = parse_session(&std::fs::read(out.join("session.json")).unwrap()).unwrap();
    assert_eq!(session.exposure.objects.len(), 2);
    for line in &session.exposure.objects {
        assert_eq!(line.state_evidence.len(), 1);
        assert!(line.state_evidence[0].starts_with("lt-"));
    }
    let report = report_text(&out);
    assert_eq!(report.status.code(), Some(0), "{:?}", report.stderr);
    assert!(String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"));
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn lifetime_bounds_exclude_blind_edges_in_mixed_capture() {
    // The lifetimes coverage row spans
    // lifetime observation, never the session. A mixed
    // capture resolving absolute observations across both
    // blind edges (attach-to-open, close-to-finalization)
    // drops every observation outside the stamped control
    // transitions and keeps the row strictly inside the
    // session window.
    let mut records = Vec::new();
    for i in 0..101u64 {
        let exit_ns = i * 100_000_000;
        records.push(Lifetime {
            transition: MV_LT_LIVE,
            dir: MV_LT_DIR_SHARE,
            seq: i,
            entry_ns: exit_ns.saturating_sub(10),
            exit_ns,
            token: 1000 + i,
            generation: 1,
            epoch: 0,
            pages: 3,
            result: 0,
            start_page: 0x428000,
            stack: 0,
        });
    }
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = records.len() as u64;
    let mut lifetimes = FixtureLifetimes::new(records, counters);
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let out = run_mixed_capture_with_lt("lifetime-bounds", &mut journal, &mut lifetimes);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    let row = session
        .exposure
        .sources
        .iter()
        .find(|row| row.source_id == "object-lineage")
        .expect("lifetimes row persists");
    assert!(
        row.window_start_ns > session.window_start_ns,
        "lead blind edge excluded: row {} vs session {}",
        row.window_start_ns,
        session.window_start_ns
    );
    assert!(
        row.window_end_ns < session.window_end_ns,
        "trail blind edge excluded: row {} vs session {}",
        row.window_end_ns,
        session.window_end_ns
    );
    let inside: Vec<u64> = (0..101u64)
        .filter(|i| {
            let exit = i * 100_000_000;
            exit >= row.window_start_ns && exit < row.window_end_ns
        })
        .collect();
    let dropped = session
        .evidence
        .iter()
        .find(|item| {
            item.item_type == "provenance"
                && item.source == "object-lineage"
                && item.interpretation.starts_with("dropped_out_of_window=")
        })
        .expect("window drops persist");
    assert_eq!(
        dropped.interpretation,
        format!("dropped_out_of_window={}", 101 - inside.len()),
        "both edges drop counted"
    );
    assert_eq!(
        session.exposure.objects.len(),
        inside.len(),
        "only in-window observations resolve"
    );
    let mut want: Vec<String> = inside.iter().map(|i| format!("lt-{}", 1000 + i)).collect();
    want.sort();
    let mut got: Vec<String> = session
        .exposure
        .objects
        .iter()
        .map(|object| object.object_token.clone())
        .collect();
    got.sort();
    assert_eq!(got, want, "no blind-edge object persists");
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// A scripted clock on shared state, so a kernel
/// wrapper can model a slow control write by advancing
/// time inside the call.
struct SharedClock {
    now_ns: std::rc::Rc<std::cell::Cell<u64>>,
    step_ns: u64,
}

impl ClockSource for SharedClock {
    fn now(&mut self) -> u64 {
        let next = self.now_ns.get().saturating_add(self.step_ns);
        self.now_ns.set(next);
        next
    }
    fn sleep_ms(&mut self, _ms: i64) {}
}

/// A lifetimes fixture modelling a slow admission-open
/// control write: the first open control advances the
/// shared clock by the delay before delegating, and
/// stashes the pre-write start the block carried.
struct DelayControlLifetimes {
    inner: FixtureLifetimes,
    now_ns: std::rc::Rc<std::cell::Cell<u64>>,
    delay_ns: u64,
    delayed: bool,
    pre_start: std::rc::Rc<std::cell::Cell<u64>>,
}

impl LifetimesKernel for DelayControlLifetimes {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }

    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        if !self.delayed && value.len() == CONTROL_LEN {
            let mut open = [0u8; 8];
            open.copy_from_slice(&value[24..32]);
            if u64::from_le_bytes(open) != 0 {
                let mut start = [0u8; 8];
                start.copy_from_slice(&value[8..16]);
                self.pre_start.set(u64::from_le_bytes(start));
                self.now_ns
                    .set(self.now_ns.get().saturating_add(self.delay_ns));
                self.delayed = true;
            }
        }
        self.inner.control(value)
    }

    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
        self.inner.poll(timeout_ms)
    }

    fn counters(&mut self) -> LifetimesCounters {
        self.inner.counters()
    }

    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }

    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

#[test]
fn delayed_control_opens_at_confirmed_boundary() {
    // The admission-open boundary is stamped after the
    // control write succeeds, never before it. A slow
    // open (the clock jumps inside the control call)
    // leaves a blind gap between the pre-write sample and
    // the enabling write: scripted observations across
    // that gap must drop counted, and the persisted row
    // must open past the gap. Coverage and resolution
    // share the one confirmed boundary: every resolved
    // object sits inside the row, and the drop count is
    // exact.
    const DELAY_NS: u64 = 1_000_000_000_000;
    const STEP_NS: u64 = 50_000_000_000;
    const COUNT: u64 = 41;
    let mut records = Vec::new();
    for i in 0..COUNT {
        let exit_ns = i * STEP_NS;
        records.push(Lifetime {
            transition: MV_LT_LIVE,
            dir: MV_LT_DIR_SHARE,
            seq: i,
            entry_ns: exit_ns.saturating_sub(10),
            exit_ns,
            token: 2000 + i,
            generation: 1,
            epoch: 0,
            pages: 3,
            result: 0,
            start_page: 0x810000,
            stack: 0,
        });
    }
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = COUNT;
    let now_ns = std::rc::Rc::new(std::cell::Cell::new(1_000_000u64));
    let pre_start = std::rc::Rc::new(std::cell::Cell::new(0u64));
    let mut lifetimes = DelayControlLifetimes {
        inner: FixtureLifetimes::new(records, counters),
        now_ns: now_ns.clone(),
        delay_ns: DELAY_NS,
        delayed: false,
        pre_start: pre_start.clone(),
    };
    let dir = std::env::temp_dir().join(format!(
        "memveil-ltcap-delayed-control-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut collector = Collector::new(mixed_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut clock = SharedClock {
        now_ns: now_ns.clone(),
        step_ns: 1_000_000,
    };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let mut dma_idle = memveil::capture::dma::FixtureDma::new(
        Vec::new(),
        vec![0u64; memveil::capture::dma::DMA_NATIVE_COUNTERS],
    );
    let mut buffers_idle = memveil::capture::buffers::FixtureBuffers::new(
        Vec::new(),
        vec![0u64; memveil::capture::buffers::BUFFERS_NATIVE_COUNTERS],
        Vec::new(),
    );
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(lifetimes.delayed, "the open control delayed");
    let pre = pre_start.get();
    assert!(pre > 0, "the open block carried a start");
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("lifetimes session parses");
    let row = session
        .exposure
        .sources
        .iter()
        .find(|row| row.source_id == "object-lineage")
        .expect("lifetimes row persists");
    assert!(
        row.window_start_ns > pre.saturating_add(DELAY_NS / 2),
        "confirmed opening past the blind gap: row {} vs pre-write {pre}",
        row.window_start_ns,
    );
    assert!(
        row.window_start_ns > session.window_start_ns,
        "lead blind edge excluded: row {} vs session {}",
        row.window_start_ns,
        session.window_start_ns
    );
    // Every blind-gap observation drops: no object cites a
    // gap exit.
    for i in 0..COUNT {
        let exit = i * STEP_NS;
        if exit > pre && exit < pre.saturating_add(DELAY_NS) {
            let token = format!("lt-{}", 2000 + i);
            assert!(
                session
                    .exposure
                    .objects
                    .iter()
                    .all(|object| object.object_token != token),
                "gap exit {exit} resolves no object"
            );
        }
    }
    // Coverage and resolution share the boundary: objects
    // sit inside the row and the drop count is exact.
    let inside: Vec<u64> = (0..COUNT)
        .filter(|i| {
            let exit = i * STEP_NS;
            exit >= row.window_start_ns && exit < row.window_end_ns
        })
        .collect();
    for object in &session.exposure.objects {
        assert!(
            inside
                .iter()
                .any(|i| object.object_token == format!("lt-{}", 2000 + i)),
            "object inside the row: {}",
            object.object_token
        );
    }
    let dropped = session
        .evidence
        .iter()
        .find(|item| {
            item.item_type == "provenance"
                && item.source == "object-lineage"
                && item.interpretation.starts_with("dropped_out_of_window=")
        })
        .expect("window drops persist");
    assert_eq!(
        dropped.interpretation,
        format!("dropped_out_of_window={}", COUNT - inside.len() as u64),
        "gap drops counted exactly"
    );
    assert_eq!(
        session.exposure.objects.len(),
        inside.len(),
        "only in-window observations resolve"
    );
    let report = report_text(&out);
    assert_eq!(
        report.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    assert!(
        String::from_utf8_lossy(&report.stdout).contains("; commitment=verified"),
        "replay verifies"
    );
    let _ = std::fs::remove_dir_all(dir);
}

fn seal_fixture(name: &str, tag: &str) -> PathBuf {
    // Seal a v1-only reader fixture with a valid commitment:
    // parse, canonically seal, re-encode, stage beside the
    // untouched events file.
    let dir = std::env::temp_dir().join(format!("memveil-ltseal-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("seal dir");
    let fixture = repo_root().join("tests/fixtures/reader").join(name);
    let mut session =
        parse_session(&std::fs::read(fixture.join("session.json")).expect("fixture session reads"))
            .expect("fixture parses");
    let canonical = canonical_commitment(&session).expect("canonical seals");
    session.has_commitment = true;
    session.commitment.sealed_sha256 = sha256_hex(canonical.as_bytes());
    let text = encode_session(&session).expect("sealed encodes");
    let back = parse_session(text.as_bytes()).expect("sealed parses");
    assert!(back.has_commitment);
    std::fs::write(dir.join("session.json"), text).expect("sealed writes");
    std::fs::copy(fixture.join("events.ndjson"), dir.join("events.ndjson")).expect("events copy");
    dir
}

fn tamper(dir: &std::path::Path, from: &str, to: &str) {
    // Flip one committed field with event bytes fixed: the
    // events file stays byte-identical by construction.
    let path = dir.join("session.json");
    let text = std::fs::read_to_string(&path).expect("session reads");
    assert!(text.contains(from), "needle present");
    std::fs::write(path, text.replacen(from, to, 1)).expect("tamper writes");
}

#[test]
fn ordinary_commitment_tamper_rejected_events_fixed() {
    let dir = seal_fixture("exposure-030", "ord");
    let clean = report_text(&dir);
    assert_eq!(clean.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&clean.stdout).contains("; commitment=verified"),
        "sealed ordinary verifies"
    );
    tamper(
        &dir,
        "\"end_ns\":\"4000000000\"",
        "\"end_ns\":\"4000000001\"",
    );
    let report = report_text(&dir);
    assert_eq!(report.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&report.stderr).contains("commitment mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mixed_commitment_tamper_rejected_events_fixed() {
    let out = run_mixed_capture("tamper");
    tamper(&out, "matrix-journal", "matrix-journal-tampered");
    let report = report_text(&out);
    assert_eq!(report.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&report.stderr).contains("commitment mismatch"),
        "stderr: {}",
        String::from_utf8_lossy(&report.stderr)
    );
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn shipped_sources_carry_no_debug_markers() {
    // Leftover debug prints on shipped paths pollute the stderr
    // diagnostic channel (and the budget timeline); fail closed
    // on the marker in shipped sources.
    let mut stack = vec![repo_root().join("src"), repo_root().join("crates")];
    let mut hits = Vec::new();
    while let Some(dir) = stack.pop() {
        let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
            .expect("shipped sources readable")
            .flatten()
            .map(|entry| entry.path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                stack.push(path);
                continue;
            }
            if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("source reads");
            for (number, line) in text.lines().enumerate() {
                if line.contains("dbg!") || line.contains("(\"DBG") {
                    hits.push(format!(
                        "{}:{}: {}",
                        path.display(),
                        number + 1,
                        line.trim()
                    ));
                }
            }
        }
    }
    assert!(hits.is_empty(), "debug markers: {hits:?}");
}

/// One share of 4 pages, of which 2 are returned.
fn sharing_records(first: u64) -> Vec<Lifetime> {
    let call = |seq, dir, start_page, pages, entry_ns, transition| Lifetime {
        transition,
        dir,
        seq,
        entry_ns,
        exit_ns: entry_ns + 10,
        token: 7 + seq,
        generation: 1,
        epoch: 0,
        pages,
        result: 0,
        start_page,
        stack: 0,
    };
    vec![
        call(0, MV_LT_DIR_SHARE, first, 4, 100, MV_LT_LIVE),
        call(1, MV_LT_DIR_RESTORE, first, 2, 200, MV_LT_QUARANTINED),
    ]
}

#[test]
fn sharing_section_is_sealed() {
    let out = run_lifetimes_capture("sharing-sealed", sharing_records(0x47000));
    let path = out.join("session.json");
    let text = std::fs::read_to_string(&path).expect("session reads");
    let session = parse_session(text.as_bytes()).expect("session parses");
    let sharing = session.exposure.sharing.expect("section stored");
    assert!(sharing.complete, "{}", sharing.reason);
    assert_eq!((sharing.shared_pages, sharing.returned_pages), (4, 2));
    assert_eq!(sharing.ranges.len(), 1);
    // This recording had no page-table sweeps.
    assert_eq!(sharing.crosscheck, "unknown");
    assert_eq!(sharing.crosscheck_reason, "sweep-missing");
    let edits = [
        (
            r#""returned_unseen_pages":"0""#,
            r#""returned_unseen_pages":"1""#,
        ),
        (
            r#""failed_unseen_pages":"0""#,
            r#""failed_unseen_pages":"1""#,
        ),
        (
            r#""complete":true,"reason":"complete","ranges""#,
            r#""complete":false,"reason":"share-failed","ranges""#,
        ),
        (r#""failed_pages":"0""#, r#""failed_pages":"1""#),
    ];
    for (from, to) in edits {
        let edited = text.replacen(from, to, 1);
        assert_ne!(edited, text, "{from}");
        std::fs::write(&path, edited).expect("edit");
        assert_commitment_mismatch(&out, from);
    }
    // Without the section the seal fails too.
    let mut bare = parse_session(text.as_bytes()).expect("session parses");
    bare.exposure.sharing = None;
    std::fs::write(&path, encode_session(&bare).expect("encodes")).expect("edit");
    assert_commitment_mismatch(&out, "section removed");
    std::fs::write(&path, &text).expect("restore");
    assert_eq!(report_text(&out).status.code(), Some(0));
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

/// Delivers the fixture's records with one byte flipped, or cut short.
struct Damaged {
    inner: FixtureLifetimes,
    flip: Option<usize>,
    keep: usize,
}

impl LifetimesKernel for Damaged {
    fn prepare(&mut self, block: &[u8]) -> OpOut {
        self.inner.prepare(block)
    }
    fn control(&mut self, block: &[u8]) -> OpOut {
        self.inner.control(block)
    }
    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }
    fn poll(&mut self, timeout_ms: i64) -> LifetimesPoll {
        let mut out = self.inner.poll(timeout_ms);
        out.data.truncate(self.keep);
        if let Some(byte) = self.flip.and_then(|at| out.data.get_mut(at)) {
            *byte ^= 0xff;
        }
        out
    }
    fn counters(&mut self) -> LifetimesCounters {
        self.inner.counters()
    }
    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }
    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
    fn direct_map_base(&mut self) -> Option<u64> {
        self.inner.direct_map_base()
    }
    fn share_stack(&mut self, key: u64) -> Option<Vec<String>> {
        self.inner.share_stack(key)
    }
    fn names_refused(&self) -> bool {
        self.inner.names_refused()
    }
}

const STACK: u64 = memveil_ebpf_common::MV_LT_STACK_KEY | 7;
/// Address of a frame without a symbol.
const PLANTED_FRAME: u64 = 0xffff_ffff_c0a5_7ac3;

/// Records whose shares have [`STACK`] as their stack.
fn with_stack(mut records: Vec<Lifetime>) -> Vec<Lifetime> {
    for record in records.iter_mut().filter(|r| r.dir == MV_LT_DIR_SHARE) {
        record.stack = STACK;
    }
    records
}

#[test]
fn sharers_are_stored_with_the_state_of_their_module() {
    let frames = [
        "bpf_prog_9b8d6f02d6b5c0a1_mv_lt_dec_name",
        "alloc_shared_pages.constprop.0",
        "snp_msg_alloc",
        "cleanup_module [sev_guest]",
    ];
    let live = "sev_guest 32768 0 - Live 0xffffffffc0a00000\n";
    for (tag, modules, refused, want) in [
        ("loaded", Some(live), false, ("snp_msg_alloc", Some(true))),
        ("gone", Some(""), false, ("snp_msg_alloc", Some(false))),
        ("no-list", None, false, ("snp_msg_alloc", None)),
        ("refused", Some(live), true, ("unknown", None)),
    ] {
        let root =
            std::env::temp_dir().join(format!("memveil-sharer-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("proc")).expect("tree");
        std::fs::write(
            root.join("meta.txt"),
            "arch=x86_64\nrelease=7.2.13\neuid=0\n",
        )
        .expect("meta");
        if let Some(modules) = modules {
            std::fs::write(root.join("proc/modules"), modules).expect("modules");
        }
        let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
        counters[LT_CNT_EMITTED] = 2;
        let stacks = (!refused).then(|| vec![(STACK, frames.map(str::to_string).to_vec())]);
        let records = skew_all(with_stack(sharing_records(0x47000)));
        let mut kernel = FixtureLifetimes::new_relative(records, counters).with_stacks(stacks);
        let root_text = root.to_string_lossy();
        let (out, exit) =
            run_lifetimes_capture_below(&root_text, &format!("sharer-{tag}"), &mut kernel);
        assert_eq!(exit, 0, "{tag}");
        let text = std::fs::read(out.join("session.json")).expect("session reads");
        let sharing = parse_session(&text)
            .expect("parses")
            .exposure
            .sharing
            .expect("stored");
        // A missing name takes nothing from the account.
        assert_eq!(
            (sharing.shared_pages, sharing.returned_pages),
            (4, 2),
            "{tag}"
        );
        let sharer = sharing.ranges[0].sharer.as_ref().expect("stored");
        assert_eq!(
            (sharer.function.as_str(), sharer.module_loaded_at_end),
            want,
            "{tag}"
        );
        assert_eq!(sharer.module.is_some(), !refused, "{tag}");
        let _ = std::fs::remove_dir_all(out.parent().unwrap());
        let _ = std::fs::remove_dir_all(&root);
    }
}

const PLANTED_PAGE: u64 = 0x5EC2E7;
/// First page of the direct map that holds it.
const PLANTED_BASE: u64 = 0x5E1D2C;

/// Evidence tree of a guest with RAM up to 1 GiB.
fn planted_tree() -> String {
    let root = std::env::temp_dir().join("tree");
    std::fs::create_dir_all(root.join("proc")).expect("tree");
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
        std::fs::write(root.join(name), text).expect(name);
    }
    root.to_string_lossy().into_owned()
}

/// Every spelling of the planted page or its address, in any case.
fn assert_no_planted_page(what: &str, bytes: &[u8]) {
    assert!(
        !bytes
            .windows(4)
            .any(|w| w == (PLANTED_PAGE as u32).to_le_bytes()),
        "{what}: raw bytes"
    );
    let text = String::from_utf8_lossy(bytes).to_lowercase();
    let address = PLANTED_PAGE << 12;
    for spelling in [
        PLANTED_PAGE.to_string(),
        format!("{PLANTED_PAGE:x}"),
        address.to_string(),
        "231, 194, 94".to_string(),
        "e7c25e".to_string(),
        PLANTED_BASE.to_string(),
        (PLANTED_BASE << 12).to_string(),
        format!("{PLANTED_FRAME:x}"),
        PLANTED_FRAME.to_string(),
        STACK.to_string(),
        format!("{STACK:x}"),
        format!("{:x}", PLANTED_BASE << 12),
    ] {
        assert!(!text.contains(&spelling), "{what}: {spelling}");
    }
}

fn assert_no_planted_page_below(dir: &std::path::Path) -> usize {
    let mut files = 0;
    for entry in std::fs::read_dir(dir).expect("directory") {
        let path = entry.expect("entry").path();
        assert_no_planted_page("file name", path.to_string_lossy().as_bytes());
        if path.is_dir() {
            files += assert_no_planted_page_below(&path);
        } else {
            let bytes = std::fs::read(&path).expect("file reads");
            assert_no_planted_page(&path.to_string_lossy(), &bytes);
            files += 1;
        }
    }
    files
}

/// A named caller, then a frame that is an address in every spelling.
fn planted_frames() -> Vec<String> {
    vec![
        "vring_alloc_queue".to_string(),
        format!("0x{PLANTED_FRAME:x}"),
        format!("probe+0x{PLANTED_FRAME:x}/0x20 [planted]"),
        format!("{PLANTED_FRAME:x}"),
    ]
}

/// Runs in a process of its own, so that all it prints can be read.
#[test]
fn planted_page_recorder() {
    if std::env::var_os("MEMVEIL_TEST_PLANTED").is_none() {
        return;
    }
    let root = planted_tree();
    let run = |tag: &str, fixture: &mut Damaged| run_lifetimes_capture_below(&root, tag, fixture);
    let damaged = |flip, keep| {
        let mut records = with_stack(sharing_records(PLANTED_PAGE));
        // Of another share, so only the base shows that both are of one map.
        let mut other = records[1];
        (other.start_page, other.pages) = (PLANTED_PAGE + 8, 1);
        (other.seq, other.token) = (2, 9);
        (other.entry_ns, other.exit_ns) = (300, 310);
        records.push(other);
        let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
        counters[LT_CNT_EMITTED] = records.len() as u64;
        Damaged {
            inner: FixtureLifetimes::new_relative(skew_all(records), counters)
                .with_direct_map(PLANTED_BASE << 12)
                .with_stacks(Some(vec![(STACK, planted_frames())])),
            flip,
            keep,
        }
    };
    let (out, exit) = run("planted-good", &mut damaged(None, usize::MAX));
    assert_eq!(exit, 0);
    let text = std::fs::read(out.join("session.json")).expect("session reads");
    let session = parse_session(&text).expect("session parses");
    let sharing = session.exposure.sharing.expect("section stored");
    assert!(sharing.complete, "{}", sharing.reason);
    assert_eq!(sharing.returned_unseen_pages, 1);
    let sharer = sharing.ranges[0].sharer.as_ref().expect("stored");
    assert_eq!(sharer.function, "vring_alloc_queue");
    assert_eq!(
        (sharer.module.as_deref(), sharer.reason.as_str()),
        (None, "symbol-not-found")
    );
    let mut refused = 0;
    for at in 0..88 {
        let tag = format!("planted-flip-{at}");
        let (_, exit) = run(&tag, &mut damaged(Some(at), usize::MAX));
        refused += usize::from(exit != 0);
    }
    // Magic, version, transition, flags, direction and the reserved fields.
    assert!(refused >= 14, "{refused}");
    for keep in [1, 40, 72, 80, 87] {
        let tag = format!("planted-cut-{keep}");
        let (_, exit) = run(&tag, &mut damaged(None, keep));
        assert_ne!(exit, 0);
    }
}

#[test]
fn planted_page_number_never_leaves_memory() {
    let dir = std::env::temp_dir().join(format!("memveil-planted-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let run = std::process::Command::new(std::env::current_exe().expect("own path"))
        .args(["--exact", "planted_page_recorder", "--nocapture"])
        .env("MEMVEIL_TEST_PLANTED", "1")
        .env("TMPDIR", &dir)
        .output()
        .expect("recorder runs");
    let shown = String::from_utf8_lossy(&run.stdout);
    assert!(
        run.status.success() && shown.contains("ready session="),
        "{shown}{}",
        String::from_utf8_lossy(&run.stderr)
    );
    assert_no_planted_page("recorder stdout", &run.stdout);
    assert_no_planted_page("recorder stderr", &run.stderr);
    // Two files for each of the good, 88 flipped and 5 cut captures, and the tree.
    assert!(assert_no_planted_page_below(&dir) >= 2 * 94 + 4);
    let mut read = 0;
    for entry in std::fs::read_dir(&dir).expect("captures") {
        let path = entry.expect("entry").path();
        if path.ends_with("tree") {
            continue;
        }
        let good = path.to_string_lossy().contains("planted-good");
        for format in [
            &["text"][..],
            &["json"],
            &["markdown"],
            &["conversion-timing"],
            &["text", "--assessment"],
            &["json", "--assessment"],
        ] {
            let out = std::process::Command::new(bin())
                .args(["report", "--format"])
                .args(format)
                .arg(path.join("cap"))
                .output()
                .expect("report runs");
            assert_no_planted_page(&format.join(" "), &out.stdout);
            assert_no_planted_page(&format.join(" "), &out.stderr);
            if good {
                assert_eq!(out.status.code(), Some(0), "{format:?}");
                read += 1;
            }
        }
    }
    assert_eq!(read, 6);
    let _ = std::fs::remove_dir_all(&dir);
}

const WITNESS: &str = "/sys/module/memveil_shared_witness/parameters/command";

/// Runs its commands once, some time into the recording.
struct Witness {
    commands: &'static [&'static str],
    unload: bool,
    start: Option<std::time::Instant>,
}

impl SignalSource for Witness {
    fn setup(&mut self) -> OpOut {
        ok()
    }
    fn check(&mut self) -> SignalOut {
        let start = *self.start.get_or_insert_with(std::time::Instant::now);
        if start.elapsed().as_millis() > 300 {
            for command in std::mem::take(&mut self.commands) {
                std::fs::write(WITNESS, command).expect(command);
            }
            if std::mem::take(&mut self.unload) {
                let run = std::process::Command::new("rmmod")
                    .arg("memveil_shared_witness")
                    .status();
                assert!(run.expect("rmmod runs").success());
            }
        }
        QuietSignal.check()
    }
}

/// Give the journal's labels `direct` and `outer` to the code of the witness
/// module and to its caller in the kernel, in the table that the probe reads.
fn label_witness(direct: u32, outer: u32) {
    let text = std::fs::read_to_string("/proc/kallsyms").expect("symbols");
    let symbols: Vec<(u64, &str)> = text
        .lines()
        .filter_map(|line| {
            let (at, rest) = line.split_once(' ')?;
            let code = rest.starts_with(['t', 'T']);
            code.then_some((u64::from_str_radix(at, 16).ok()?, &rest[2..]))
        })
        .collect();
    let module = |name: &str| name.ends_with("[memveil_shared_witness]");
    let own = symbols.iter().filter(|(_, n)| module(n)).map(|(at, _)| *at);
    let own: Vec<u64> = own.collect();
    let start = symbols.iter().find(|(_, n)| *n == "param_attr_store");
    let start = start.expect("symbol").0;
    let end = symbols.iter().map(|(at, _)| *at).filter(|at| *at > start);
    let ranges = [
        (
            direct,
            *own.iter().min().unwrap(),
            own.iter().max().unwrap() + 4096,
        ),
        (outer, start, end.min().unwrap()),
    ];
    let info = aya::maps::loaded_maps()
        .map(|map| map.expect("map reads"))
        .find(|map| map.name() == b"mv_jr_symbols")
        .expect("journal is loaded");
    let data = aya::maps::MapData::from_id(info.id()).expect("map opens");
    let mut map =
        aya::maps::Array::<_, [u8; 24]>::try_from(aya::maps::Map::Array(data)).expect("array");
    for label in 0..10 {
        map.set(label, [0; 24], 0).expect("cleared");
    }
    for (label, start, end) in ranges {
        let mut value = [0; 24];
        value[..8].copy_from_slice(&start.to_le_bytes());
        value[8..16].copy_from_slice(&end.to_le_bytes());
        map.set(label - 1, value, 0).expect("written");
    }
}

/// Caller status, class and label of one share, with those labels.
fn journal_caller(direct: u32, outer: u32) -> [u16; 3] {
    use memveil::capture::journal_kernel::JournalKernel as Native;
    let object = memveil::platform::runtime::embedded_object("journal");
    let mut kernel = Native::new();
    kernel.setup(object.expect("embedded").to_vec(), false);
    let control = |on| encode_journal_control(1, 1, 0, on, on, true);
    assert!(kernel.prepare(&control(false)).ok && kernel.attach().ok);
    label_witness(direct, outer);
    assert!(kernel.control(&control(true)).ok);
    std::fs::write(WITNESS, "share 9 1").expect("shares");
    let raw = kernel.poll(1000).data;
    assert!(kernel.close().ok);
    std::fs::write(WITNESS, "return 9 0 1").expect("returns");
    let at = |off: usize| u16::from_le_bytes([raw[off], raw[off + 1]]);
    [at(64), at(66), at(68)]
}

#[test]
#[ignore = "needs root and the witness module in a throwaway VM"]
fn live_journal_sees_the_direct_caller() {
    // Labels 4 and 9 are of two classes: seeing both is ambiguous.
    let two = journal_caller(4, 9);
    // Labels 7 and 9 are of one class: the lower one counts.
    let one = journal_caller(7, 9);
    println!("vm-sweep: journal callers {two:?} {one:?}");
    assert_eq!((two, one), ([3, 0, 0], [1, 3, 7]));
    println!("vm-sweep: the journal saw the direct caller");
}

#[test]
#[ignore = "needs root and the witness module in a throwaway VM"]
fn live_calls_after_the_close_are_no_gap() {
    // Exits and unmatched exits after one share under this control block.
    let after = |end_ns, open| {
        let mut kernel = NativeLifetimes::new();
        assert!(kernel.setup_embedded());
        let control = |end_ns, open| encode_lifetimes_control(1, 1, end_ns, open, true);
        assert!(kernel.prepare(&control(0, false)).ok && kernel.attach().ok);
        assert!(kernel.control(&control(0, true)).ok);
        assert!(kernel.control(&control(end_ns, open)).ok);
        std::fs::write(WITNESS, "share 9 1").expect("shares");
        let counters = kernel.counters();
        assert!(counters.ok && kernel.close().ok);
        std::fs::write(WITNESS, "return 9 0 1").expect("returns");
        (
            counters.values[LT_CNT_EXITS],
            counters.values[LT_CNT_UNMATCHED],
        )
    };
    assert_eq!(after(0, true), (1, 0), "recorded");
    assert_eq!(after(1, false), (0, 0), "began after the close");
    // Refused, but it began before the close or before the recording.
    assert_eq!(after(u64::MAX, false), (1, 1), "began before the close");
    assert_eq!(after(0, false), (1, 1), "began before the recording");
}

#[test]
#[ignore = "needs root and the witness module in a throwaway VM"]
fn live_shares_name_the_witness_module() {
    let record = |tag, commands, unload| {
        let mut kernel = NativeLifetimes::new();
        assert!(kernel.setup_embedded());
        let mut witness = Witness {
            commands,
            unload,
            start: None,
        };
        let (out, exit) =
            run_lifetimes_capture_at("", tag, &mut kernel, 3, &mut MonoClock::new(), &mut witness);
        assert_eq!(exit, 0, "{tag}");
        let text = std::fs::read_to_string(out.join("session.json")).expect("session reads");
        assert!(!text.contains("0xffff") && !text.contains("+0x"));
        let session = parse_session(text.as_bytes()).expect("parses");
        let ranges = session.exposure.sharing.expect("stored").ranges;
        println!(
            "vm-sweep: sharers {:?}",
            ranges.iter().map(|r| &r.sharer).collect::<Vec<_>>()
        );
        ranges
    };
    let kept = record(
        "live-loaded",
        &["share 1 4", "return 1 0 2", "share 2 1"],
        false,
    );
    let gone = record("live-gone", &["share 3 1"], true);
    let pages = |ranges: &[memveil::model::sharing::SharedRange]| -> Vec<_> {
        ranges.iter().map(|r| (r.pages, r.returned_pages)).collect()
    };
    assert_eq!(pages(&kept), [(4, 2), (1, 0)]);
    // Loaded with leave=1: unload returns nothing.
    assert_eq!(pages(&gone), [(1, 0)]);
    for (range, loaded) in kept.iter().map(|r| (r, true)).chain([(&gone[0], false)]) {
        let sharer = range.sharer.as_ref().expect("stored");
        // The compiler may have inlined the innermost ones.
        assert!(
            sharer.function.starts_with("witness_"),
            "{}",
            sharer.function
        );
        assert_eq!(sharer.module.as_deref(), Some("memveil_shared_witness"));
        assert_eq!(sharer.module_loaded_at_end, Some(loaded));
        assert_eq!(sharer.reason, "named");
    }
    println!("vm-sweep: 3 shares named the module");
}
