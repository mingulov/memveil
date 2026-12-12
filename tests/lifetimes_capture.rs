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

use memveil::capture::collector::{
    ClockSource, Collector, CollectorConfig, GeomOut, KernelSource, MAP_TYPE_ARRAY,
    MAP_TYPE_RINGBUF, MissOut, PollOut, SignalSource, SnapOut, StatsOut,
};
use memveil::capture::journal_capture::{JournalKernel, JournalPoll};
use memveil::capture::lifetimes::{
    FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS, LT_CNT_ACTIVE, LT_CNT_EMITTED, LT_CNT_OVERFLOW,
    LT_OVERFLOW_OVERLAP_BIT, LifetimesCounters, LifetimesKernel, LifetimesPoll,
};
use memveil::capture::live::LiveWriter;
use memveil::model::encode::{canonical_commitment, encode_session};
use memveil::model::exposure::TERMINAL;
use memveil::model::session::{Session, parse_session};
use memveil::platform::hash::sha256_hex;
use memveil::platform::narrow::MV_OFFSETS_TABLE_LEN;
use memveil::platform::outcome::OpOut;
use memveil::platform::signal::SignalOut;
use memveil_ebpf_common::{
    Lifetime, MV_LT_CREATED, MV_LT_DIR_RESTORE, MV_LT_DIR_SHARE, MV_LT_LIVE, MV_LT_QUARANTINED,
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

/// Scripted journal: one matched share result, then idle.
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
        if self.sent || self.control.len() != 48 || self.control[24] == 0 {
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
        raw[24..32].copy_from_slice(&(start + 2_000_000).to_le_bytes());
        raw[32..40].copy_from_slice(&epoch.to_le_bytes());
        raw[40..48].copy_from_slice(&1u64.to_le_bytes());
        raw[48..56].copy_from_slice(&(start + 10).to_le_bytes());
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
    };
    // Control-relative offsets: the fixture journal emits
    // one share of 3 pages at [start+10, start+20] on the
    // installed control epoch, so the rebased lifetimes
    // record overlaps it on (epoch, direction, pages)
    // with agreeing results, and the close-time join
    // links them under any scripted clock.
    let mut collector = Collector::new(mixed_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![record], counters);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_journal(
        &mut kernel,
        journal,
        &mut lifetimes,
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
        profile_id: "matrix-lifetimes".to_string(),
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
    let mut lifetimes = FixtureLifetimes::new_relative(records, counters);
    let (out, exit) = run_lifetimes_capture_with(tag, &mut lifetimes);
    assert_eq!(exit, 0);
    out
}

fn run_lifetimes_capture_with(tag: &str, lifetimes: &mut dyn LifetimesKernel) -> (PathBuf, i64) {
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    let out = dir.join("cap");
    let mut collector = Collector::new(lifetimes_only_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        lifetimes,
        &mut clock,
        &mut signal,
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
    // Tier-2 F1: a share with wire sequence 10 on one CPU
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
    };
    let out = run_lifetimes_capture("f1-rewind", vec![share, restore]);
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
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn cross_cpu_equal_sequences_stay_distinct_through_replay() {
    // Tier-2 F1: equal wire sequences on two CPUs share one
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
    };
    let out = run_lifetimes_capture("f1-collide", vec![first, second]);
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
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn unmatched_exit_preserves_quarantine_through_replay() {
    // Tier-2 F3: an unmatched restore exit (entry unknown)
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
    };
    let out = run_lifetimes_capture("f3-unmatched", vec![share, unmatched]);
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
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn window_drops_persist_bounded_count() {
    // Tier-2 F3 (ex-P3-1): genuinely out-of-window
    // observations drop counted, and the bounded count
    // persists beside the invalid line.
    let dir = std::env::temp_dir().join(format!("memveil-ltcap-f3-drops-{}", std::process::id()));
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
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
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
    // Tier-2 F2 interleaving, as the probe now emits it: a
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
    };
    let out = run_lifetimes_capture("f2-delayed", vec![share_old, share_new, delayed]);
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
    // Tier-2 r2 F2-reopen: when the probe takes the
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
    };
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 3;
    counters[LT_CNT_OVERFLOW] = 1u64 << LT_OVERFLOW_OVERLAP_BIT;
    let mut lifetimes =
        FixtureLifetimes::new_relative(vec![share_old, share_new, delayed], counters);
    let (out, exit) = run_lifetimes_capture_with("f2-overlap", &mut lifetimes);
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
            inner: FixtureLifetimes::new_relative(records, counters),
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
    // Tier-2 F4: failed close-time control writes degrade
    // the persisted row and every resolved object.
    let mut lifetimes = FailLegLifetimes::wrap(vec![one_share(0)]);
    lifetimes.fail_control_from = 2;
    let (out, _) = run_lifetimes_capture_with("f4-control", &mut lifetimes);
    assert_quarantined_row(&out, "control");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn close_drain_failure_degrades_persisted_coverage() {
    // Tier-2 F4: a failed drain degrades the persisted row.
    // The first polls serve the scripted record, then the
    // drain fails; the retained record still resolves, with
    // loss unknown.
    let mut lifetimes = FailLegLifetimes::wrap(vec![one_share(0)]);
    lifetimes.fail_poll_from = 2;
    let (out, _) = run_lifetimes_capture_with("f4-drain", &mut lifetimes);
    assert_quarantined_row(&out, "drain");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn close_detach_failure_degrades_persisted_coverage() {
    // Tier-2 F4: a failed detach degrades the persisted row
    // and every resolved object.
    let mut lifetimes = FailLegLifetimes::wrap(vec![one_share(0)]);
    lifetimes.fail_detach = true;
    let (out, _) = run_lifetimes_capture_with("f4-detach", &mut lifetimes);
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
    // Tier-2 r2 F4-reopen: an early ACTIVE==0 sample
    // followed by an empty poll must not claim terminal
    // completeness when the final outstanding count is
    // nonzero — the cutoff stays unsettled, the row
    // quarantines, and replay still verifies.
    let mut lifetimes = EarlyZeroLifetimes {
        inner: FixtureLifetimes::new_relative(
            vec![one_share(0)],
            vec![0u64; LIFETIMES_NATIVE_COUNTERS],
        ),
        counters_calls: 0,
    };
    let (out, exit) = run_lifetimes_capture_with("f4-earlyzero", &mut lifetimes);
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
    // Tier-2 r2 F4-reopen: submitted records (EMITTED) must
    // reconcile with the drain before completeness is
    // claimed. Two submitted with one drained leaves the
    // cutoff unsettled even with ACTIVE at zero.
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = 2;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![one_share(0)], counters);
    let (out, exit) = run_lifetimes_capture_with("f4-reconcile", &mut lifetimes);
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

#[test]
fn close_drain_deadline_degrades_persisted_coverage() {
    // Tier-1 P2-1: an unsettled close drain (ACTIVE stuck
    // nonzero past the deadline) degrades the persisted
    // row and every resolved object, without failing the
    // run; replay still verifies the sealed commitment.
    let mut stuck = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    stuck[LT_CNT_ACTIVE] = 1;
    stuck[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![one_share(0)], stuck);
    let (out, exit) = run_lifetimes_capture_with("f4-deadline", &mut lifetimes);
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
    // Tier-2 F6: mutating a policy-consumed object field
    // with event bytes fixed fails verification.
    let out = run_mixed_capture("f6-status");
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
    // Tier-2 F6: the uncertainty flags are committed
    // independently of the status above.
    let out = run_mixed_capture("f6-uncertainty");
    tamper_session_struct(&out, |session| {
        assert_eq!(session.exposure.objects.len(), 1);
        session.exposure.objects[0].uncertainty.loss_unknown = true;
    });
    assert_commitment_mismatch(&out, "uncertainty.loss_unknown");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_object_state() {
    // Tier-2 F6: the object state label is committed
    // independently of status and uncertainty.
    let out = run_mixed_capture("f6-state");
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
    // Tier-2 F6: the session terminal channel is
    // committed independently of the objects above.
    let out = run_mixed_capture("f6-terminal");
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
    // Tier-2 F6: the terminal loss count is committed
    // independently of the terminal status above.
    let out = run_mixed_capture("f6-tloss");
    tamper_session_struct(&out, |session| {
        session.q_terminal.has_loss_count = true;
        session.q_terminal.loss_count = session.q_terminal.loss_count.wrapping_add(1);
    });
    assert_commitment_mismatch(&out, "q_terminal.loss_count");
    let _ = std::fs::remove_dir_all(out.parent().unwrap());
}

#[test]
fn commitment_binds_journal_block_profile() {
    // Tier-2 F6: the mixed journal block's own profile
    // binding is committed, so an empty journal leg keeps
    // its cross-check where the per-event check is vacuous.
    // The caps keep the true profile: only the block copy
    // mutates. (On a non-empty leg the per-event check
    // already refuses first; the empty leg is the case the
    // commitment closes.)
    let mut journal = NeverJournal;
    let out = run_mixed_capture_with("f6-jprofile", &mut journal);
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
    // Tier-2 F6: journal block counters are committed
    // independently of the profile binding above.
    let out = run_mixed_capture("f6-jcounter");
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
    };
    let mut collector = Collector::new(mixed_attempt_config(out.to_str().unwrap()));
    let mut kernel = IdleKernel;
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut submitted = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    submitted[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![record], submitted);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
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
    // Tier-2 F7: the with-legacy envelope variant
    // (journal plus lifetimes plus attempts) captures to
    // session 0.3.1 with a verified commitment; the
    // attempt leg stays idle but bound.
    let out = run_mixed_attempt_capture("f7-attempt");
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
    };
    let mut collector = Collector::new(mixed_attempt_config(out.to_str().unwrap()));
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let mut submitted = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    submitted[LT_CNT_EMITTED] = 1;
    let mut lifetimes = FixtureLifetimes::new_relative(vec![record], submitted);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_journal(
        kernel,
        &mut journal,
        &mut lifetimes,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    out
}

#[test]
fn packaged_bindings_persist_nonidle_legacy_events_through_mixed_replay() {
    // Tier-2 r2 F7-reopen: the packaged SNP document binds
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
    let out = run_mixed_attempt_capture_with("f7-nonidle", &mut kernel);
    let session_text = std::fs::read_to_string(out.join("session.json")).expect("session reads");
    let session = parse_session(session_text.as_bytes()).expect("mixed session parses");
    assert!(session.has_journal);
    assert!(session.has_exposure);
    assert_eq!(session.exposure.objects.len(), 1);
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(
        events.contains("\"kind\":\"bounce_attempt\""),
        "legacy event persists"
    );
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
    let result = collector.run_with_journal(
        &mut kernel,
        journal,
        lifetimes,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    out
}

#[test]
fn lifetime_bounds_exclude_blind_edges_in_mixed_capture() {
    // Tier-2 r2 R2-F1: the lifetimes coverage row spans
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
        });
    }
    let mut counters = vec![0u64; LIFETIMES_NATIVE_COUNTERS];
    counters[LT_CNT_EMITTED] = records.len() as u64;
    let mut lifetimes = FixtureLifetimes::new(records, counters);
    let mut journal = OneJournal {
        sent: false,
        control: Vec::new(),
    };
    let out = run_mixed_capture_with_lt("r2f1-bounds", &mut journal, &mut lifetimes);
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
fn legacy_v1_only_replays_without_commitment() {
    for name in ["exposure-030", "lifetimes-combined-040-a"] {
        let dir = repo_root().join("tests/fixtures/reader").join(name);
        let report = report_text(&dir);
        assert_eq!(report.status.code(), Some(0), "{name}");
        assert!(
            String::from_utf8_lossy(&report.stdout).contains("; commitment=absent"),
            "{name} stays v1-only"
        );
    }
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
