// SPDX-License-Identifier: GPL-3.0-or-later
//! Conversion-journal integration matrix: dispatch, mixed
//! ordinary/journal runs, attach/read/control/write failure,
//! stop race/timeout, initial/open checkpoints, writer/reader
//! round-trip, and lease-gated guest legs.
//!
//! Offline legs run unconditionally on the build host through
//! typed injection plus the real admission entry point; they
//! never load, attach, or need privileges. Guest legs run ONLY
//! when a lease variable names the leased isolated harness as
//! `user@host:port`: `MEMVEIL_JOURNAL_LEASE` for the eligible
//! (6.11+) harness running the positive legs, and
//! `MEMVEIL_JOURNAL_LEASE_SUBFLOOR` for the below-floor
//! harness running the refusal legs. Without its lease a leg
//! self-skips with a printed receipt. Guest legs never fail
//! for a missing lease, hang (every remote command carries
//! timeouts), provision, or touch any other machine.

use memveil::capture::collector::{
    ClockSource, Collector, CollectorConfig, EXIT_ERROR, GeomOut, KernelSource, MAP_TYPE_ARRAY,
    MAP_TYPE_RINGBUF, MissOut, PollOut, SignalSource, SnapOut, StatsOut,
};
use memveil::capture::journal_capture::{
    JOURNAL_NATIVE_COUNTERS, JournalCounters, JournalKernel, JournalPoll,
};
use memveil::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, LiveWriter, WriterSource};
use memveil::capture::run::{RecordOptions, run_collector_with};
use memveil::model::event::parse_event;
use memveil::model::session::parse_session;
use memveil::platform::hash::sha256_hex;
use memveil::platform::journal_profile::{JOURNAL_CANDIDATE_ID, JOURNAL_SNP_ID};
use memveil::platform::outcome::OpOut;
use memveil::platform::signal::SignalOut;

fn ok_out() -> OpOut {
    OpOut {
        ok: true,
        message: String::new(),
    }
}

/// Scripted ordinary kernel: admitted geometry, quiet polls.
struct ScriptKernel {
    calls: Vec<String>,
}

impl ScriptKernel {
    fn new() -> Self {
        Self { calls: Vec::new() }
    }
}

impl KernelSource for ScriptKernel {
    fn open_session(&mut self) -> OpOut {
        self.calls.push("open".to_string());
        ok_out()
    }

    fn load(&mut self) -> OpOut {
        self.calls.push("load".to_string());
        ok_out()
    }

    fn map_info(&mut self, name: &str) -> GeomOut {
        self.calls.push("map_info".to_string());
        let geom = match name {
            "mv_counts" => Some((MAP_TYPE_ARRAY, 4, 8, 6)),
            "mv_attempts" => Some((MAP_TYPE_RINGBUF, 0, 0, 0)),
            "mv_offsets" => Some((
                MAP_TYPE_ARRAY,
                4,
                memveil::platform::narrow::MV_OFFSETS_TABLE_LEN as u32,
                1,
            )),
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
                message: "scripted".to_string(),
            },
        }
    }

    fn map_info_at(&mut self, _channel: i64, _name: &str) -> GeomOut {
        self.calls.push("map_info_at".to_string());
        GeomOut {
            ok: false,
            map_type: 0,
            key_size: 0,
            value_size: 0,
            max_entries: 0,
            message: "scripted".to_string(),
        }
    }

    fn install_offsets(&mut self, _table: &[u8]) -> OpOut {
        self.calls.push("install_offsets".to_string());
        ok_out()
    }

    fn attach(&mut self) -> OpOut {
        self.calls.push("attach".to_string());
        ok_out()
    }

    fn set_copy_armed(&mut self, _armed: bool) -> OpOut {
        self.calls.push("set_copy_armed".to_string());
        ok_out()
    }

    fn poll(&mut self, _timeout_ms: i64, _capacity: u32) -> PollOut {
        self.calls.push("poll".to_string());
        PollOut {
            kind: "timeout".to_string(),
            frame: Vec::new(),
            required: 0,
            message: String::new(),
        }
    }

    fn stats(&mut self) -> StatsOut {
        self.calls.push("stats".to_string());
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
        self.calls.push("stats_at".to_string());
        self.stats()
    }

    fn read_full(&mut self) -> SnapOut {
        self.calls.push("read_full".to_string());
        SnapOut {
            ok: true,
            vals: vec![0, 0, 0, 0, 0, 0],
            message: String::new(),
        }
    }

    fn read_full_at(&mut self, _channel: i64) -> SnapOut {
        self.calls.push("read_full_at".to_string());
        self.read_full()
    }

    fn channel_count(&self) -> i64 {
        1
    }

    fn detach(&mut self) -> OpOut {
        self.calls.push("detach".to_string());
        ok_out()
    }

    fn recursion_misses(&mut self) -> MissOut {
        self.calls.push("recursion_misses".to_string());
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
        self.calls.push("close".to_string());
        ok_out()
    }
}

/// Scripted monotonic clock.
struct ScriptClock {
    now_ns: u64,
    step: u64,
}

impl ScriptClock {
    fn new(start: u64, step: u64) -> Self {
        Self {
            now_ns: start,
            step,
        }
    }
}

impl ClockSource for ScriptClock {
    fn now(&mut self) -> u64 {
        let out = self.now_ns;
        self.now_ns = self.now_ns.saturating_add(self.step);
        out
    }

    fn sleep_ms(&mut self, _ms: i64) {}
}

/// Signal source that goes pending from the Nth check on.
struct StepSignal {
    checks: u64,
    fire_at: u64,
}

impl StepSignal {
    fn new(fire_at: u64) -> Self {
        Self { checks: 0, fire_at }
    }

    fn quiet() -> Self {
        Self::new(u64::MAX)
    }
}

impl SignalSource for StepSignal {
    fn setup(&mut self) -> OpOut {
        ok_out()
    }

    fn check(&mut self) -> SignalOut {
        self.checks += 1;
        SignalOut {
            state: if self.checks >= self.fire_at {
                "pending".to_string()
            } else {
                "none".to_string()
            },
            message: String::new(),
        }
    }
}

/// Recording writer with scripted residual and fatal-append fault.
struct MemWriter {
    lines: Vec<Vec<u8>>,
    checkpoints: Vec<Vec<u8>>,
    session_bytes: Vec<u8>,
    finalized: bool,
    committed: u64,
    created: bool,
    created_path: String,
    residual: String,
    /// 1-based append ordinal that fails fatal; 0 never fails.
    fail_append_at: u64,
    appends: u64,
    discards: u64,
}

impl MemWriter {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            checkpoints: Vec::new(),
            session_bytes: Vec::new(),
            finalized: false,
            committed: 0,
            created: false,
            created_path: String::new(),
            residual: String::new(),
            fail_append_at: 0,
            appends: 0,
            discards: 0,
        }
    }
}

impl WriterSource for MemWriter {
    fn create(&mut self, path: &str, _budget: u64) -> CreateOut {
        self.created = true;
        self.created_path = path.to_string();
        CreateOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn append(&mut self, line: &[u8]) -> AppendOut {
        self.appends += 1;
        if self.fail_append_at != 0 && self.appends == self.fail_append_at {
            return AppendOut {
                ok: false,
                kind: "fatal".to_string(),
                message: "scripted matrix fault".to_string(),
            };
        }
        self.lines.push(line.to_vec());
        self.committed += line.len() as u64;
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
        GroupOut {
            ok: true,
            mark: self.committed,
            kind: String::new(),
        }
    }

    fn group_end(&mut self) -> AppendOut {
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn group_abort(&mut self, mark: u64) -> AppendOut {
        self.committed = mark;
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn checkpoint(&mut self, session: &[u8]) -> AppendOut {
        self.checkpoints.push(session.to_vec());
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn finalize(&mut self, session: &[u8]) -> FinalOut {
        self.session_bytes = session.to_vec();
        self.finalized = true;
        FinalOut {
            status: "finalized".to_string(),
            note: String::new(),
        }
    }

    fn abandon(&mut self) -> String {
        self.residual.clone()
    }

    fn discard(&mut self) {
        self.discards += 1;
    }

    fn committed_len(&self) -> u64 {
        self.committed
    }

    fn finalized_identity(&self) -> Vec<u64> {
        Vec::new()
    }
}

/// Scripted journal source: one matched record while open, plus
/// independent attach/control/read/counters/close fault flags.
struct MatrixJournal {
    control_bytes: Vec<u8>,
    calls: Vec<String>,
    sent: bool,
    attach_fail: bool,
    control_fail: bool,
    poll_fail: bool,
    counters_fail: bool,
    close_fail: bool,
}

impl MatrixJournal {
    fn new() -> Self {
        Self {
            control_bytes: Vec::new(),
            calls: Vec::new(),
            sent: false,
            attach_fail: false,
            control_fail: false,
            poll_fail: false,
            counters_fail: false,
            close_fail: false,
        }
    }

    fn control_u64(&self, offset: usize) -> u64 {
        let mut value: u64 = 0;
        for i in 0..8 {
            value |= u64::from(self.control_bytes[offset + i]) << (8 * i);
        }
        value
    }
}

impl JournalKernel for MatrixJournal {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.calls.push("prepare".to_string());
        self.control_bytes = control.to_vec();
        ok_out()
    }

    fn attach(&mut self) -> OpOut {
        self.calls.push("attach".to_string());
        OpOut {
            ok: !self.attach_fail,
            message: if self.attach_fail {
                "journal attach failed: set_memory_decrypted".to_string()
            } else {
                String::new()
            },
        }
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        let open = value.len() == 48 && value[24] == 1;
        self.calls.push(if open {
            "open".to_string()
        } else {
            "close-admission".to_string()
        });
        self.control_bytes = value.to_vec();
        OpOut {
            ok: !self.control_fail,
            message: if self.control_fail {
                "scripted control".to_string()
            } else {
                String::new()
            },
        }
    }

    fn poll(&mut self, _timeout_ms: i64) -> JournalPoll {
        if self.poll_fail {
            return JournalPoll {
                ok: false,
                data: Vec::new(),
            };
        }
        if self.sent || self.control_bytes.len() != 48 || self.control_bytes[24] == 0 {
            return JournalPoll {
                ok: true,
                data: Vec::new(),
            };
        }
        let epoch = self.control_u64(0);
        let start = self.control_u64(8);
        let mut raw = vec![0u8; 72];
        raw[0..4].copy_from_slice(&0x524A_564Du32.to_le_bytes());
        raw[4..6].copy_from_slice(&1u16.to_le_bytes());
        raw[6..8].copy_from_slice(&1u16.to_le_bytes());
        raw[8..10].copy_from_slice(&1u16.to_le_bytes());
        raw[10..12].copy_from_slice(&1u16.to_le_bytes());
        raw[16..24].copy_from_slice(&0u64.to_le_bytes());
        raw[24..32].copy_from_slice(&(start + 1).to_le_bytes());
        raw[32..40].copy_from_slice(&epoch.to_le_bytes());
        raw[40..48].copy_from_slice(&1u64.to_le_bytes());
        raw[48..56].copy_from_slice(&start.to_le_bytes());
        raw[56..60].copy_from_slice(&3i32.to_le_bytes());
        raw[60..64].copy_from_slice(&0i32.to_le_bytes());
        self.sent = true;
        JournalPoll {
            ok: true,
            data: raw,
        }
    }

    fn counters(&mut self) -> JournalCounters {
        let mut values = vec![0u64; JOURNAL_NATIVE_COUNTERS];
        if self.sent {
            values[0] = 1;
            values[1] = 1;
            values[2] = 1;
            values[14] = 1;
        }
        JournalCounters {
            ok: !self.counters_fail,
            values,
        }
    }

    fn detach(&mut self) -> OpOut {
        self.calls.push("detach".to_string());
        ok_out()
    }

    fn close(&mut self) -> OpOut {
        self.calls.push("release".to_string());
        OpOut {
            ok: !self.close_fail,
            message: if self.close_fail {
                "scripted close".to_string()
            } else {
                String::new()
            },
        }
    }
}

fn journal_only_config() -> CollectorConfig {
    CollectorConfig {
        has_journal: true,
        journal_only: true,
        journal_callers: false,
        journal_profile: JOURNAL_CANDIDATE_ID.to_string(),
        journal_evidence_class: "source_reviewed_provisional".to_string(),
        duration_s: 1,
        ..Default::default()
    }
}

fn mixed_config() -> CollectorConfig {
    CollectorConfig {
        has_journal: true,
        journal_only: false,
        journal_callers: false,
        journal_profile: JOURNAL_CANDIDATE_ID.to_string(),
        journal_evidence_class: "source_reviewed_provisional".to_string(),
        profile_id: "matrix-mixed-profile".to_string(),
        duration_s: 1,
        ..Default::default()
    }
}

fn scratch(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("memveil-jm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    root
}

fn write_profile(dir: &std::path::Path, name: &str, body: &str) {
    let lane = dir.join("journal-candidates");
    std::fs::create_dir_all(&lane).expect("candidates dir");
    std::fs::write(lane.join(name), body).expect("profile body");
}

fn candidate_body() -> String {
    std::fs::read_to_string("profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json")
        .expect("carried candidate reads")
}

/// Fixed fixture config bytes: the profile binds their digest
/// exactly, so dispatch tests never read the live host config.
const FIXTURE_CONFIG: &[u8] = b"CONFIG_X86_64=y\nCONFIG_BPF=y\n";

/// Fixed fixture BTF bytes: the profile binds their digest
/// exactly, so dispatch tests never read the live host BTF.
const FIXTURE_BTF_LEN: usize = 256;

/// Controlled fixture evidence root: a guest directory with a
/// fixed release, fixed config bytes, and fixed BTF bytes, plus
/// an optional meta.txt guest-tech note. Only machine
/// architecture and page size come from the live host (host
/// properties dispatch never root-joins, always measurable).
/// The fixture carries no cpuinfo and no guest nodes, so the
/// verdict is unknown and a note applies cleanly; without a
/// note the verdict stays unknown with no conflict. Fixture
/// notes never escape into live runs (live readers never
/// assert). Returns the guest path with the bound config and
/// BTF digests. Nothing here self-skips.
fn fixture_guest(
    root: &std::path::Path,
    release: &str,
    asserted: &str,
) -> (std::path::PathBuf, String, String) {
    let guest = root.join("guest");
    std::fs::create_dir_all(guest.join("proc/sys/kernel")).expect("proc fixture");
    std::fs::create_dir_all(guest.join("sys/kernel/btf")).expect("btf fixture");
    std::fs::create_dir_all(guest.join("boot")).expect("boot fixture");
    let arch = std::env::consts::ARCH.to_string();
    let mut meta = format!("arch={arch}\nrelease={release}\neuid=0\n");
    if !asserted.is_empty() {
        meta.push_str(&format!("asserted_guest_tech={asserted}\n"));
    }
    std::fs::write(guest.join("meta.txt"), meta).expect("meta fixture");
    // Corroborating evidence for the asserted verdict: SNP
    // fixtures stage the attestation node with SNP cpu
    // flags, while unasserted fixtures stage plain
    // hypervisor flags. Either way the flags read, so the
    // absent VMBus proves a Hyper-V-absent peer.
    if asserted == "snp" {
        std::fs::create_dir_all(guest.join("dev")).expect("dev fixture");
        std::fs::write(guest.join("dev/sev-guest"), b"").expect("sev node");
        std::fs::write(
            guest.join("proc/cpuinfo"),
            b"processor\t: 0\nflags\t\t: fpu sev sev_snp hypervisor\n",
        )
        .expect("cpuinfo");
    } else {
        std::fs::write(
            guest.join("proc/cpuinfo"),
            b"processor\t: 0\nflags\t\t: fpu hypervisor\n",
        )
        .expect("cpuinfo");
    }
    std::fs::write(
        guest.join("proc/sys/kernel/osrelease"),
        format!("{release}\n"),
    )
    .expect("release");
    std::fs::write(guest.join(format!("boot/config-{release}")), FIXTURE_CONFIG).expect("config");
    let btf_bytes = vec![0x42u8; FIXTURE_BTF_LEN];
    std::fs::write(guest.join("sys/kernel/btf/vmlinux"), &btf_bytes).expect("btf");
    let config = sha256_hex(FIXTURE_CONFIG);
    let btf = sha256_hex(&btf_bytes);
    (guest, config, btf)
}

/// Live host properties dispatch never root-joins: machine
/// architecture and page size, always measurable.
fn host_props() -> (String, u64) {
    let arch = std::env::consts::ARCH.to_string();
    // SAFETY: sysconf with a valid name; -1 means unknown.
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    assert!(pages > 0, "page size must be measurable");
    (arch, pages as u64)
}

/// An admitted SNP production document binding the given
/// values. String surgery on the carried candidate keeps the
/// closed shape byte-identical outside the rebound fields,
/// then appends the declared `snp` runtime technology.
fn snp_body(config: &str, btf: &str, object: &str, arch: &str, pages: u64) -> String {
    let bound = candidate_body()
        .replacen(JOURNAL_CANDIDATE_ID, JOURNAL_SNP_ID, 1)
        .replacen("\"status\": \"unadmitted\"", "\"status\": \"admitted\"", 1)
        .replacen(
            "\"evidence_class\": \"source_reviewed_provisional\"",
            "\"evidence_class\": \"admitted\"",
            1,
        )
        .replacen(
            "\"architecture\": \"x86_64\"",
            &format!("\"architecture\": \"{arch}\""),
            1,
        )
        .replacen(
            "\"page_size\": \"4096\"",
            &format!("\"page_size\": \"{pages}\""),
            1,
        )
        .replacen(
            "\"config_sha256\": null",
            &format!("\"config_sha256\": \"{config}\""),
            1,
        )
        .replacen(
            "\"btf_sha256\": null",
            &format!("\"btf_sha256\": \"{btf}\""),
            1,
        )
        .replacen(
            "\"object_sha256\": null",
            &format!("\"object_sha256\": \"{object}\""),
            1,
        );
    let trimmed = bound.trim_end();
    assert!(trimmed.ends_with('}'), "candidate shape keeps one document");
    let inner = &trimmed[..trimmed.len() - 1];
    format!("{inner},\n  \"runtime_technology\": \"snp\"\n}}\n")
}

/// A provisional-id document with the most favorable
/// declarations possible: admitted status word and exactly
/// rebound legs. Shipping dispatch still refuses the
/// provisional id itself.
fn rebound_provisional_body(
    config: &str,
    btf: &str,
    object: &str,
    arch: &str,
    pages: u64,
) -> String {
    candidate_body()
        .replacen("\"status\": \"unadmitted\"", "\"status\": \"admitted\"", 1)
        .replacen(
            "\"architecture\": \"x86_64\"",
            &format!("\"architecture\": \"{arch}\""),
            1,
        )
        .replacen(
            "\"page_size\": \"4096\"",
            &format!("\"page_size\": \"{pages}\""),
            1,
        )
        .replacen(
            "\"config_sha256\": null",
            &format!("\"config_sha256\": \"{config}\""),
            1,
        )
        .replacen(
            "\"btf_sha256\": null",
            &format!("\"btf_sha256\": \"{btf}\""),
            1,
        )
        .replacen(
            "\"object_sha256\": null",
            &format!("\"object_sha256\": \"{object}\""),
            1,
        )
}

/// Non-ELF object bytes with a valid length: dispatch resolves
/// and hashes them, then the native prepare refuses on the
/// magic before any privilege use. Deterministic with or
/// without privileges.
fn garbage_object(dir: &std::path::Path) -> (std::path::PathBuf, String) {
    let path = dir.join("garbage.bpf.o");
    let bytes = vec![0xAAu8; 100];
    std::fs::write(&path, &bytes).expect("garbage object");
    (path, sha256_hex(&bytes))
}

/// Parse one `user@host:port` lease value, or None with a
/// printed receipt when the variable is unset or malformed.
/// No lease shape ever skips silently.
fn parse_lease(var: &str, raw: &str) -> Option<(String, String, String)> {
    if raw.is_empty() {
        eprintln!("guest leg skipped: no lease (set {var}=user@host:port)");
        return None;
    }
    let (user_host, port) = raw.rsplit_once(':').unwrap_or(("", ""));
    let (user, host) = user_host.split_once('@').unwrap_or(("", ""));
    if user.is_empty() || host.is_empty() || port.is_empty() {
        eprintln!("guest leg skipped: malformed {var} (want user@host:port)");
        return None;
    }
    Some((user.to_string(), host.to_string(), port.to_string()))
}

/// Eligible-harness lease for the positive guest legs.
fn lease_ssh() -> Option<(String, String, String)> {
    let raw = std::env::var("MEMVEIL_JOURNAL_LEASE").unwrap_or_default();
    parse_lease("MEMVEIL_JOURNAL_LEASE", &raw)
}

/// Below-floor-harness lease for the refusal guest legs.
fn lease_ssh_subfloor() -> Option<(String, String, String)> {
    let raw = std::env::var("MEMVEIL_JOURNAL_LEASE_SUBFLOOR").unwrap_or_default();
    parse_lease("MEMVEIL_JOURNAL_LEASE_SUBFLOOR", &raw)
}

fn ssh_args(user: &str, host: &str, port: &str) -> Vec<String> {
    vec![
        "-o".to_string(),
        "BatchMode=yes".to_string(),
        "-o".to_string(),
        "StrictHostKeyChecking=no".to_string(),
        "-o".to_string(),
        "ConnectTimeout=10".to_string(),
        "-p".to_string(),
        port.to_string(),
        format!("{user}@{host}"),
    ]
}

/// Run one remote command; every leg passes its own `timeout`.
fn ssh_run(user: &str, host: &str, port: &str, script: &str) -> std::process::Output {
    let mut args = ssh_args(user, host, port);
    args.push(script.to_string());
    std::process::Command::new("ssh")
        .args(&args)
        .output()
        .expect("ssh runs")
}

fn scp_to(user: &str, host: &str, port: &str, local: &str, remote: &str) {
    let status = std::process::Command::new("scp")
        .args([
            "-P",
            port,
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "ConnectTimeout=10",
            local,
            &format!("{user}@{host}:{remote}"),
        ])
        .status()
        .expect("scp runs");
    assert!(status.success(), "scp {local} -> {remote} failed");
}

/// Newest linked journal object, honoring an explicit
/// `CARGO_TARGET_DIR` like cargo itself.
fn built_journal_object() -> Option<Vec<u8>> {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target = match std::env::var("CARGO_TARGET_DIR") {
        Ok(dir) if !dir.is_empty() => {
            let path = std::path::PathBuf::from(&dir);
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
        _ => root.join("target"),
    };
    let mut cands = Vec::new();
    for profile in ["debug", "release"] {
        let base = target.join(profile).join("build").join("memveil");
        let Ok(entries) = std::fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let obj = entry
                .path()
                .join("out")
                .join("ebpf-target")
                .join("bpfel-unknown-none")
                .join("release")
                .join("memveil-ebpf-journal");
            if obj.is_file() {
                cands.push(obj);
            }
        }
    }
    cands
        .into_iter()
        .filter_map(|path| {
            let modified = std::fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .ok()?;
            let bytes = std::fs::read(&path).ok()?;
            Some((modified, bytes))
        })
        .max_by(|left, right| left.0.cmp(&right.0))
        .map(|(_, bytes)| bytes)
}

#[test]
fn dispatch_unadmitted_profile_refuses_before_resources() {
    // The carried candidate (unadmitted, null bindings) refuses
    // at the status gate with the bare frozen code before
    // native or output creation, over a controlled fixture
    // root (fixed release/config/BTF) — never the live host.
    let root = scratch("ref");
    let (guest, _, _) = fixture_guest(&root, "7.2.13-test", "");
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &candidate_body(),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: JOURNAL_CANDIDATE_ID.to_string(),
        has_profile: true,
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.diagnostic, "journal_profile_not_admitted");
    assert!(
        result.fix.contains("not admitted"),
        "status gate names admission: {}",
        result.fix
    );
    assert!(!out.exists());
    assert!(!writer.created);
    assert!(writer.lines.is_empty());
    assert!(!writer.finalized);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_refusal_form_is_bare_code_with_fix() {
    // One documented refusal form: the diagnostic carries the
    // bare frozen code alone, and the fix line names the failed
    // discovery gate. Absent, invalid, and unadmitted profiles
    // share the code and differ only in guidance. Every leg
    // runs over a controlled fixture root, never the live host.
    let root = scratch("form");
    let (guest, _, _) = fixture_guest(&root, "7.2.13-test", "");
    let guest = guest.to_str().expect("utf-8").to_string();
    let out = root.join("cap");
    let run = |profiles: &str| {
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "conversion-journal".to_string(),
            profile: JOURNAL_CANDIDATE_ID.to_string(),
            has_profile: true,
            ..Default::default()
        };
        let mut writer = MemWriter::new();
        run_collector_with(&guest, profiles, opts, &mut writer)
    };
    let absent = run(root.to_str().expect("utf-8"));
    assert_eq!(absent.exit_code, 3);
    assert_eq!(absent.diagnostic, "journal_profile_not_admitted");
    assert!(
        absent.fix.contains("unavailable"),
        "absent fix: {}",
        absent.fix
    );
    let bad = root.join("bad.json");
    std::fs::write(&bad, "{not json").expect("bad profile");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: bad.to_str().expect("utf-8").to_string(),
        has_profile: true,
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let invalid = run_collector_with(&guest, root.to_str().expect("utf-8"), opts, &mut writer);
    assert_eq!(invalid.exit_code, 3);
    assert_eq!(invalid.diagnostic, "journal_profile_not_admitted");
    assert!(
        invalid.fix.contains("invalid"),
        "invalid-document fix names invalidity: {}",
        invalid.fix
    );
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &candidate_body(),
    );
    let unadmitted = run(root.to_str().expect("utf-8"));
    assert_eq!(unadmitted.exit_code, 3);
    assert_eq!(unadmitted.diagnostic, "journal_profile_not_admitted");
    assert!(
        unadmitted.fix.contains("not admitted"),
        "carried fix: {}",
        unadmitted.fix
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_provisional_profile_refuses_despite_rebound_evidence() {
    // The provisional id refuses in shipping dispatch even
    // with an admitted status word and exactly rebound
    // fixture legs: a profile edit alone (or a misplaced
    // document) never reaches native startup. The fixture
    // evidence is fully controlled (fixed release, config,
    // and BTF bytes), so this exercises the contract on any
    // host with no self-skip.
    let root = scratch("provref");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test", "");
    let (obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        "linux-7.0.14-x86-journal-provisional.json",
        &rebound_provisional_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: JOURNAL_CANDIDATE_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(
        result.diagnostic, "journal_profile_not_admitted",
        "provisional id reached past dispatch"
    );
    assert!(
        result.fix.contains("not admitted"),
        "provisional fix names the gate: {}",
        result.fix
    );
    assert!(writer.lines.is_empty());
    assert!(!writer.created);
    assert!(!writer.finalized);
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_snp_profile_with_asserted_verdict_reaches_native() {
    // Positive path: an admitted production profile whose
    // bindings match the rebound fixture evidence, with a
    // fixture-asserted SNP guest verdict (meta.txt note,
    // never live), passes admission, so the native prepare
    // is attempted. The staged object is deliberately
    // non-ELF, so prepare refuses on the magic before any
    // privilege use; the native-attempt diagnostic (instead
    // of the frozen code) is the observable. Output creation
    // runs only after a successful prepare, so the refused
    // native attempt correctly creates no output. Fully
    // controlled fixture: no live config/BTF, no self-skip.
    let root = scratch("pos");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test", "snp");
    let (obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{JOURNAL_SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: JOURNAL_SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(
        result.diagnostic, "journal open/load unavailable",
        "admission refused instead of reaching native"
    );
    assert!(!writer.created);
    assert!(!out.exists());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_mixed_admitted_journal_falls_through_to_ordinary() {
    // Mixed request, admitted production journal, broken
    // ordinary side: the journal admits first (explicit SNP
    // selection over controlled fixture evidence with a
    // fixture-asserted verdict) and the ordinary refusal
    // surfaces, so the diagnostic names the ordinary stage,
    // never the frozen journal code. No live config/BTF, no
    // self-skip.
    let root = scratch("mix");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test", "snp");
    let (obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{JOURNAL_SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "attempt-trace,conversion-journal".to_string(),
        profile: JOURNAL_SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert!(
        !result
            .diagnostic
            .starts_with("journal_profile_not_admitted"),
        "journal refused a matching admission: {}",
        result.diagnostic
    );
    assert!(
        result.diagnostic.starts_with("cannot load profiles"),
        "ordinary stage did not surface: {}",
        result.diagnostic
    );
    let _ = std::fs::remove_dir_all(&root);
}

fn copy_dir(src: &std::path::Path, dest: &std::path::Path) {
    std::fs::create_dir_all(dest).expect("copy dest");
    let entries = std::fs::read_dir(src).expect("copy src");
    for entry in entries.flatten() {
        let from = entry.path();
        let to = dest.join(entry.file_name());
        if from.is_dir() {
            copy_dir(&from, &to);
        } else {
            std::fs::copy(&from, &to).expect("copy file");
        }
    }
}

#[test]
fn dispatch_mixed_observe_refuses_channel_less() {
    // Journal-plus-observe mixed request with an admitted
    // production journal (explicit SNP selection over
    // controlled fixture evidence with a fixture-asserted
    // verdict): the journal admits, the stripped observe-only
    // ordinary stage refuses channel-less (observe has no
    // contract), never with the frozen journal code and never
    // silently dropped. No live config/BTF, no self-skip.
    let root = scratch("obs");
    copy_dir(std::path::Path::new("tests/fixtures/scan/profiles"), &root);
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test", "snp");
    let (obj_path, obj_sha) = garbage_object(&root);
    write_profile(
        &root,
        &format!("{JOURNAL_SNP_ID}.json"),
        &snp_body(&config, &btf, &obj_sha, &arch, pages),
    );
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal,conversion-observe".to_string(),
        profile: JOURNAL_SNP_ID.to_string(),
        has_profile: true,
        object: "tests/fixtures/elf/ok.o".to_string(),
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert!(
        !result
            .diagnostic
            .starts_with("journal_profile_not_admitted"),
        "journal refused a matching admission: {}",
        result.diagnostic
    );
    assert!(
        result.diagnostic.contains("has no record channel"),
        "observe refusal did not surface: {}",
        result.diagnostic
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_mixed_unadmitted_journal_refuses_first() {
    // Mixed request, undiscoverable journal: the journal
    // discovery refusal wins before the ordinary stage runs.
    // Controlled fixture root, never the live host.
    let root = scratch("mixref");
    let (guest, _, _) = fixture_guest(&root, "7.2.13-test", "");
    let out = root.join("cap");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "attempt-trace,conversion-journal".to_string(),
        profile: JOURNAL_CANDIDATE_ID.to_string(),
        has_profile: true,
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(
        guest.to_str().expect("utf-8"),
        root.to_str().expect("utf-8"),
        opts,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert!(
        result
            .diagnostic
            .starts_with("journal_profile_not_admitted"),
        "{}",
        result.diagnostic
    );
    assert!(
        result.fix.contains("unavailable"),
        "discovery gate names unavailability: {}",
        result.fix
    );
    assert!(!writer.created);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_floor_precedes_status_on_subfloor_fixture() {
    // Gate precedence is pinned, not host-dependent: over a
    // controlled below-floor fixture root, the carried
    // unadmitted profile refuses at the floor gate (never
    // the status gate), even with an admitted status word
    // and exactly rebound legs.
    for name in ["carried", "rebound"] {
        let root = scratch(name);
        let (guest, config, btf) = fixture_guest(&root, "6.8-test", "");
        let (arch, pages) = host_props();
        let (obj_path, obj_sha) = garbage_object(&root);
        let body = if name == "rebound" {
            rebound_provisional_body(&config, &btf, &obj_sha, &arch, pages)
        } else {
            candidate_body()
        };
        write_profile(&root, "linux-7.0.14-x86-journal-provisional.json", &body);
        let out = root.join("cap");
        let mut opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "conversion-journal".to_string(),
            profile: JOURNAL_CANDIDATE_ID.to_string(),
            has_profile: true,
            ..Default::default()
        };
        // The rebound case binds every leg, including the
        // hashed object it selects: the floor must win over
        // an otherwise fully rebound admission.
        if name == "rebound" {
            opts.journal_object = obj_path.to_str().expect("utf-8").to_string();
        }
        let mut writer = MemWriter::new();
        let result = run_collector_with(
            guest.to_str().expect("utf-8"),
            root.to_str().expect("utf-8"),
            opts,
            &mut writer,
        );
        assert_eq!(result.exit_code, 3, "{name}: {}", result.diagnostic);
        assert_eq!(result.diagnostic, "journal_profile_not_admitted", "{name}");
        assert!(
            result.fix.contains("needs kernel") && result.fix.contains("(this kernel: "),
            "{name}: floor gate wins: {}",
            result.fix
        );
        assert!(!writer.created);
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[test]
fn dispatch_profile_edit_alone_never_admits() {
    // Flipping the status word without bindings (or with forged
    // bindings that match nothing) still refuses at its own
    // gate: a profile edit alone is not admission. Controlled
    // fixture root (fixed release/config/BTF), never the live
    // host — the intended gate, not the host's floor, decides.
    let root = scratch("edit");
    let (guest, _, _) = fixture_guest(&root, "7.2.13-test", "");
    let guest = guest.to_str().expect("utf-8").to_string();
    let flipped =
        candidate_body().replacen("\"status\": \"unadmitted\"", "\"status\": \"admitted\"", 1);
    write_profile(&root, "linux-7.0.14-x86-journal-provisional.json", &flipped);
    let out = root.join("cap");
    let run = || {
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "conversion-journal".to_string(),
            profile: JOURNAL_CANDIDATE_ID.to_string(),
            has_profile: true,
            ..Default::default()
        };
        let mut writer = MemWriter::new();
        let result = run_collector_with(&guest, root.to_str().expect("utf-8"), opts, &mut writer);
        assert!(!writer.created);
        result
    };
    // The provisional id refuses at the status gate whatever
    // its status word declares.
    let edited = run();
    assert_eq!(edited.exit_code, 3);
    assert_eq!(edited.diagnostic, "journal_profile_not_admitted");
    assert!(
        edited.fix.contains("not admitted"),
        "status gate names admission: {}",
        edited.fix
    );
    let forged = rebound_provisional_body(
        &"00".repeat(32),
        &"11".repeat(32),
        &"22".repeat(32),
        "forged-arch",
        1,
    );
    write_profile(&root, "linux-7.0.14-x86-journal-provisional.json", &forged);
    let forged_out = run();
    assert_eq!(forged_out.exit_code, 3);
    assert_eq!(forged_out.diagnostic, "journal_profile_not_admitted");
    assert!(
        forged_out.fix.contains("not admitted"),
        "status gate still names admission: {}",
        forged_out.fix
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn dispatch_evidence_mismatch_matrix() {
    // Admitted production status with exactly one rebound leg
    // wrong refuses on every leg: config, BTF, object,
    // architecture, page size. Each refusal names its leg in
    // the fix line. Explicit SNP selection over controlled
    // fixture evidence with no verdict note (unknown verdict,
    // no conflict): binding legs refuse before runtime. No
    // live config/BTF, no self-skip.
    let root = scratch("mm");
    let (arch, pages) = host_props();
    let (guest, config, btf) = fixture_guest(&root, "7.2.13-test", "");
    let guest = guest.to_str().expect("utf-8").to_string();
    let profiles = root.to_str().expect("utf-8").to_string();
    let (obj_path, obj_sha) = garbage_object(&root);
    let wrong = "ff".repeat(32);
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "config",
            snp_body(&wrong, &btf, &obj_sha, &arch, pages),
            "config",
        ),
        (
            "btf",
            snp_body(&config, &wrong, &obj_sha, &arch, pages),
            "btf",
        ),
        (
            "object",
            snp_body(&config, &btf, &wrong, &arch, pages),
            "object",
        ),
    ];
    for (leg, body, fix_word) in cases {
        write_profile(&root, &format!("{JOURNAL_SNP_ID}.json"), &body);
        let out = root.join(format!("cap-{leg}"));
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "conversion-journal".to_string(),
            profile: JOURNAL_SNP_ID.to_string(),
            has_profile: true,
            journal_object: obj_path.to_str().expect("utf-8").to_string(),
            ..Default::default()
        };
        let mut writer = MemWriter::new();
        let result = run_collector_with(&guest, &profiles, opts, &mut writer);
        assert_eq!(result.exit_code, 3, "{leg}: {}", result.diagnostic);
        assert_eq!(result.diagnostic, "journal_profile_not_admitted", "{leg}");
        assert!(
            result.fix.contains(fix_word),
            "{leg} fix names no leg: {}",
            result.fix
        );
        assert!(!writer.created, "{leg} created output");
    }
    // Architecture and page size bind from the same carried
    // profile fields the host properties must match.
    let wrong_arch = if arch == "aarch64" {
        "x86_64"
    } else {
        "aarch64"
    };
    let arch_body = snp_body(&config, &btf, &obj_sha, wrong_arch, pages);
    write_profile(&root, &format!("{JOURNAL_SNP_ID}.json"), &arch_body);
    let out = root.join("cap-arch");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: JOURNAL_SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(&guest, &profiles, opts, &mut writer);
    assert_eq!(result.exit_code, 3);
    assert_eq!(result.diagnostic, "journal_profile_not_admitted");
    assert!(result.fix.contains("architecture"), "fix: {}", result.fix);
    let wrong_pages = if pages == 8192 { 4096 } else { 8192 };
    let page_body = snp_body(&config, &btf, &obj_sha, &arch, wrong_pages);
    write_profile(&root, &format!("{JOURNAL_SNP_ID}.json"), &page_body);
    let out = root.join("cap-page");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: "conversion-journal".to_string(),
        profile: JOURNAL_SNP_ID.to_string(),
        has_profile: true,
        journal_object: obj_path.to_str().expect("utf-8").to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(&guest, &profiles, opts, &mut writer);
    assert_eq!(result.exit_code, 3);
    assert_eq!(result.diagnostic, "journal_profile_not_admitted");
    assert!(result.fix.contains("page"), "fix: {}", result.fix);
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn matrix_mixed_collection_uses_both_sources() {
    // Mixed ordinary/journal run: the ordinary session opens,
    // polls, detaches, and closes while the journal prepares,
    // attaches, emits one record, detaches, and releases.
    let mut collector = Collector::new(mixed_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(writer.finalized);
    for want in ["open", "load", "detach"] {
        assert!(
            kernel.calls.iter().any(|call| call == want),
            "ordinary {want} missing: {:?}",
            kernel.calls
        );
    }
    for want in ["prepare", "attach", "detach", "release"] {
        assert!(
            journal.calls.iter().any(|call| call == want),
            "journal {want} missing: {:?}",
            journal.calls
        );
    }
    // The ordinary side adds its own closing lines; exactly one
    // persisted line carries journal data.
    let mut journal_lines = 0;
    for line in &writer.lines {
        if !line
            .windows(b"transition_result".len())
            .any(|window| window == b"transition_result")
        {
            continue;
        }
        let event = parse_event(line).expect("journal line parses");
        assert!(event.has_journal);
        journal_lines += 1;
        assert_eq!(event.journal.requested_bytes.value, 12288);
    }
    assert_eq!(journal_lines, 1);
    let session = parse_session(&writer.session_bytes).expect("session parses");
    assert!(session.has_journal);
    assert_eq!(session.journal.counters[0].value, 1);
}

#[test]
fn matrix_attach_failure_refuses_cleanly() {
    // Journal-only attach failure with a clean rollback refuses
    // with the bare reason: no residual, no close detail.
    let mut collector = Collector::new(journal_only_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    journal.attach_fail = true;
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.outcome, "refused");
    assert_eq!(
        result.diagnostic,
        "journal attach failed: set_memory_decrypted"
    );
    assert!(
        journal.calls.iter().any(|call| call == "release"),
        "rollback close skipped: {:?}",
        journal.calls
    );
    assert!(!writer.finalized);
}

#[test]
fn matrix_journal_only_refusal_carries_rollback_detail() {
    // Journal-only refusal with a failed rollback reports
    // refusal-rollback-failed with the writer residual and the
    // close detail, like the ordinary refusal path.
    let mut collector = Collector::new(journal_only_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    journal.attach_fail = true;
    journal.close_fail = true;
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    writer.residual = "scripted residual".to_string();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, EXIT_ERROR, "{}", result.diagnostic);
    assert_eq!(result.outcome, "refusal-rollback-failed");
    assert_eq!(
        result.diagnostic,
        "journal attach failed: set_memory_decrypted; writer residual: scripted residual; close: scripted close"
    );
}

#[test]
fn matrix_control_write_failure_refuses() {
    // A failed readiness control write refuses before any
    // record can flow.
    let mut collector = Collector::new(journal_only_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    journal.control_fail = true;
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
    assert_eq!(result.outcome, "refused");
    assert_eq!(result.diagnostic, "journal readiness control failed");
    assert!(writer.lines.is_empty());
}

#[test]
fn matrix_read_failure_goes_error_path() {
    // A failed ring read takes the error path: exit 1 with the
    // error outcome after the close sequence runs.
    let mut collector = Collector::new(journal_only_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    journal.poll_fail = true;
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, EXIT_ERROR, "{}", result.diagnostic);
    assert_eq!(result.outcome, "error");
    assert!(
        journal.calls.iter().any(|call| call == "detach"),
        "close sequence skipped: {:?}",
        journal.calls
    );
}

#[test]
fn matrix_write_failure_marks_unfinalizable() {
    // A fatal writer failure during the journal poll marks the
    // run unfinalizable: exit 1, events kept, no session.
    let mut collector = Collector::new(journal_only_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    writer.fail_append_at = 1;
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, EXIT_ERROR, "{}", result.diagnostic);
    assert_eq!(result.outcome, "unfinalizable");
    assert_eq!(writer.discards, 1);
    assert!(!writer.finalized);
}

#[test]
fn matrix_stop_signal_closes_journal_run() {
    // A stop arriving mid-run latches the signal stop and still
    // finalizes: the partial prefix is honest output.
    let mut collector = Collector::new(journal_only_config());
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::new(3);
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert_eq!(result.end_reason, "signal");
    assert!(writer.finalized);
    let session = parse_session(&writer.session_bytes).expect("session parses");
    // The latch survives in end_reason; the session stop reason
    // carries the journal closure assessment instead.
    assert_eq!(
        session.stop.reason,
        "Journal closure unproved; quiet transport is not synchronization."
    );
    assert!(session.has_journal);
}

#[test]
fn matrix_duration_timeout_closes_journal_run() {
    // A zero duration budget times out before any record: the
    // empty prefix still finalizes with the duration stop.
    let mut cfg = journal_only_config();
    cfg.duration_s = 0;
    let mut collector = Collector::new(cfg);
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert_eq!(result.end_reason, "duration");
    assert!(writer.lines.is_empty());
    assert!(writer.finalized);
    let session = parse_session(&writer.session_bytes).expect("session parses");
    assert_eq!(
        session.stop.reason,
        "Journal closure unproved; quiet transport is not synchronization."
    );
}

#[test]
fn matrix_initial_and_open_checkpoints() {
    // The readiness checkpoint carries the initial admission
    // state, a mid-run checkpoint the open state, and the final
    // session the closed state, all in the frozen fixture
    // vocabulary (not_opened / admission_open).
    let mut cfg = journal_only_config();
    cfg.duration_s = 30;
    let mut collector = Collector::new(cfg);
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    let mut clock = ScriptClock::new(1_000_000_000, 1_000_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = MemWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(
        writer.checkpoints.len() >= 2,
        "want initial + open checkpoints, got {}",
        writer.checkpoints.len()
    );
    let initial = parse_session(&writer.checkpoints[0]).expect("initial parses");
    assert_eq!(initial.stop.outcome, "partial");
    assert!(!initial.journal.admission_start_ns.has);
    assert_eq!(initial.journal.admission_start_reason, "not_opened");
    assert_eq!(initial.journal.admission_end_reason, "not_opened");
    let open = parse_session(&writer.checkpoints[1]).expect("open parses");
    assert!(open.journal.admission_start_ns.has);
    assert!(open.journal.admission_start_reason.is_empty());
    assert!(!open.journal.admission_end_ns.has);
    assert_eq!(open.journal.admission_end_reason, "admission_open");
    let session = parse_session(&writer.session_bytes).expect("session parses");
    assert!(session.journal.admission_start_ns.has);
    assert!(session.journal.admission_end_ns.has);
    assert!(session.journal.admission_end_reason.is_empty());
}

#[test]
fn matrix_writer_reader_roundtrip() {
    // A journal-only run through the real file writer produces
    // an events file and a session file that both parse: every
    // persisted line validates and the session carries the
    // journal block with the emitted counter.
    let root = scratch("rr");
    let out = root.join("cap");
    let mut cfg = journal_only_config();
    cfg.output = out.to_str().expect("utf-8").to_string();
    let mut collector = Collector::new(cfg);
    let mut kernel = ScriptKernel::new();
    let mut journal = MatrixJournal::new();
    let mut clock = ScriptClock::new(1000, 100_000_000);
    let mut signal = StepSignal::quiet();
    let mut writer = LiveWriter::new();
    let mut lifetimes_idle = memveil::capture::lifetimes::FixtureLifetimes::new(
        Vec::new(),
        vec![0u64; memveil::capture::lifetimes::LIFETIMES_NATIVE_COUNTERS],
    );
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
        &mut lifetimes_idle,
        &mut dma_idle,
        &mut buffers_idle,
        &mut clock,
        &mut signal,
        &mut writer,
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    let events = std::fs::read(out.join("events.ndjson")).expect("events file");
    let text = String::from_utf8(events).expect("events UTF-8");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let event = parse_event(lines[0].as_bytes()).expect("event parses");
    assert!(event.has_journal);
    assert_eq!(event.journal.requested_bytes.value, 12288);
    let session_bytes = std::fs::read(out.join("session.json")).expect("session file");
    let session = parse_session(&session_bytes).expect("session parses");
    assert!(session.has_journal);
    assert!(session.has_integrity);
    assert_eq!(session.journal.counters[0].value, 1);
    let _ = std::fs::remove_dir_all(&root);
}

/// Test-mint script: writes an admitted-shaped profile binding
/// the guest's own live config/BTF/object measurements plus its
/// machine and page size. Nonqualifying harness use only; the
/// profile is never shipped.
const MINT_SCRIPT: &str = r#"
import gzip, hashlib, json, os
cfg_src = ""
if os.path.exists("/proc/config.gz"):
    raw = open("/proc/config.gz", "rb").read()
    cfg_src = "gz"
    cfg = hashlib.sha256(gzip.decompress(raw)).hexdigest()
else:
    rel = open("/proc/sys/kernel/osrelease").read().strip()
    raw = open("/boot/config-" + rel, "rb").read()
    cfg_src = "file"
    cfg = hashlib.sha256(raw).hexdigest()
btf = hashlib.sha256(open("/sys/kernel/btf/vmlinux", "rb").read()).hexdigest()
obj = hashlib.sha256(open("/tmp/mv-matrix-__TAG__-journal.o", "rb").read()).hexdigest()
arch = os.uname().machine
pages = str(os.sysconf("SC_PAGE_SIZE"))
prof = {
    "contract": "memveil-journal-profile/1",
    "profile_id": "linux-7.0.14-x86-journal-provisional",
    "status": "admitted",
    "evidence_class": "source_reviewed_provisional",
    "linux_commit": "458c6079fc1d41d564c37679c8ace02cd83ee817",
    "architecture": arch,
    "page_size": pages,
    "transient_key": {"fields": ["current_task_pointer"], "helper": "bpf_get_current_task_btf",
                      "btf_field": "task_struct.start_boottime:u64", "read": "bounded",
                      "persistence": "none", "loss_rule": "test"},
    "source_files": [],
    "config_sha256": cfg,
    "btf_sha256": btf,
    "object_sha256": obj,
    "required_config": [],
    "required_btf": "test",
    "hooks": ["fentry/set_memory_decrypted"],
    "native_result": "test",
    "effect": "request_only",
    "caller_labels": {"a": "owned"},
    "admission_required": ["exact_config_btf_object"],
}
os.makedirs("/tmp/mv-matrix-__TAG__-profiles/journal-candidates", exist_ok=True)
json.dump(prof, open("/tmp/mv-matrix-__TAG__-profiles/journal-candidates/linux-7.0.14-x86-journal-provisional.json", "w"))
print("MINTED src=" + cfg_src)
"#;

/// Ship the test binary plus the built journal object to the
/// guest and mint the test profile. `tag` isolates one leg's
/// guest paths so parallel legs never share files. Returns the
/// staged binary and object sizes for the receipt.
/// Tracing-link counting is guest-global, so the guest legs
/// must still run serially (`--test-threads=1`): a concurrent
/// leg's links would corrupt the peak assertion either way.
fn guest_stage(user: &str, host: &str, port: &str, tag: &str) -> (usize, usize) {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let target = match std::env::var("CARGO_TARGET_DIR") {
        Ok(dir) if !dir.is_empty() => {
            let path = std::path::PathBuf::from(&dir);
            if path.is_absolute() {
                path
            } else {
                root.join(path)
            }
        }
        _ => root.join("target"),
    };
    let binary = target.join("debug").join("memveil");
    assert!(binary.is_file(), "run cargo build first");
    let elf = built_journal_object().expect("built journal object");
    assert!(!elf.is_empty());
    let stage = scratch(&format!("gstage-{tag}"));
    let obj = stage.join("memveil-ebpf-journal");
    std::fs::write(&obj, &elf).expect("stage object");
    scp_to(
        user,
        host,
        port,
        binary.to_str().expect("utf-8"),
        &format!("/tmp/mv-matrix-{tag}-memveil"),
    );
    scp_to(
        user,
        host,
        port,
        obj.to_str().expect("utf-8"),
        &format!("/tmp/mv-matrix-{tag}-journal.o"),
    );
    let mint = MINT_SCRIPT.replace("__TAG__", tag);
    let out = ssh_run(
        user,
        host,
        port,
        &format!("timeout 60 python3 - <<'PYEOF'\n{mint}\nPYEOF"),
    );
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "guest mint failed: {text}");
    assert!(text.contains("MINTED"), "guest mint failed: {text}");
    let _ = std::fs::remove_dir_all(&stage);
    (
        std::fs::metadata(&binary).expect("binary size").len() as usize,
        elf.len(),
    )
}

fn guest_cleanup(user: &str, host: &str, port: &str, tag: &str) {
    ssh_run(
        user,
        host,
        port,
        &format!(
            "rm -rf /tmp/mv-matrix-{tag}-cap /tmp/mv-matrix-{tag}-run.log \
/tmp/mv-matrix-{tag}-profiles /tmp/mv-matrix-{tag}-memveil /tmp/mv-matrix-{tag}-journal.o"
        ),
    );
}

#[test]
fn guest_program_prepares_on_guest_kernel() {
    // Lease-gated prepare gate on the eligible (6.11+)
    // harness: a short journal-only record must finalize with
    // exit 0 past the whole prepare stage (object parse,
    // eight-map geometry, birth-offset install, initial
    // counters, control write/readback). The Aya loader is the
    // only load path for this object (bpftool/libbpf rejects
    // its map sections before any verifier runs), and tracing
    // programs load lazily at attach time, so prepare success
    // proves the load path while the verifier verdict itself
    // comes from the attach leg below. Without a lease this
    // self-skips with a receipt.
    let Some((user, host, port)) = lease_ssh() else {
        return;
    };
    let Some(_) = built_journal_object() else {
        eprintln!("guest leg skipped: no built journal object; run cargo build first");
        return;
    };
    guest_cleanup(&user, &host, &port, "g1");
    let (binary_len, elf_len) = guest_stage(&user, &host, &port, "g1");
    eprintln!("guest prepare: staged binary={binary_len} object={elf_len}");
    let out = ssh_run(
        &user,
        &host,
        &port,
        "timeout 120 sudo /tmp/mv-matrix-g1-memveil record --output /tmp/mv-matrix-g1-cap \
--capability conversion-journal --duration 1 \
--journal-object /tmp/mv-matrix-g1-journal.o \
--profiles-dir /tmp/mv-matrix-g1-profiles 2>&1; echo GUEST_RC=$?",
    );
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    eprintln!("guest prepare output: {text}");
    guest_cleanup(&user, &host, &port, "g1");
    assert!(
        text.contains("GUEST_RC=0"),
        "guest prepare did not exit 0: {text}"
    );
    assert!(
        text.contains("outcome=finalized"),
        "guest prepare did not finalize: {text}"
    );
    for stage in [
        "journal open/load unavailable",
        "journal map geometry",
        "journal offsets unavailable",
        "journal initial counters unavailable",
        "journal initial counters nonzero",
        "journal caller map unavailable",
        "journal control unavailable",
        "journal control write/readback failed",
    ] {
        assert!(
            !text.contains(stage),
            "guest prepare failed at {stage}: {text}"
        );
    }
}

#[test]
fn guest_end_to_end_attach_oracle_detach() {
    // Lease-gated: the test binary records a short journal-only
    // capture on the eligible (6.11+) isolated guest under a
    // test-minted admitted profile (nonqualifying harness; the
    // profile binds the guest's own live config/BTF/object
    // measurements and is never shipped). Four live tracing
    // links prove the kernel verifier accepted all four
    // programs (tracing programs load at attach time); the
    // oracle check further covers the session shape (a journal
    // block is present) and clean detach (no residual links).
    // It asserts shape only, not record validity. Without a
    // lease this self-skips with a receipt.
    // Duration 12 covers the measured attach latency on the
    // eligible harness (about 3 s prepare plus a slow verifier
    // load of the second program) with headroom for the hold
    // phase the peak sampler must observe; the sampler ceiling
    // covers the whole run.
    let Some((user, host, port)) = lease_ssh() else {
        return;
    };
    let Some(_) = built_journal_object() else {
        eprintln!("guest leg skipped: no built journal object; run cargo build first");
        return;
    };
    guest_cleanup(&user, &host, &port, "g2");
    let (binary_len, elf_len) = guest_stage(&user, &host, &port, "g2");
    eprintln!("guest oracle: staged binary={binary_len} object={elf_len}");
    let run = "BASE=$(sudo bpftool link show 2>/dev/null | grep -cE '^[0-9]+: tracing' || true); \
BASE=${BASE:-0}; \
timeout 120 sudo /tmp/mv-matrix-g2-memveil record --output /tmp/mv-matrix-g2-cap \
--capability conversion-journal --duration 12 \
--journal-object /tmp/mv-matrix-g2-journal.o \
--profiles-dir /tmp/mv-matrix-g2-profiles > /tmp/mv-matrix-g2-run.log 2>&1 & \
CAP_PID=$!; PEAK=0; \
for i in $(seq 1 70); do \
  if ! kill -0 $CAP_PID 2>/dev/null; then break; fi; \
  N=$(sudo bpftool link show 2>/dev/null | grep -cE '^[0-9]+: tracing' || true); \
  N=${N:-0}; \
  if [ \"$N\" -gt \"$PEAK\" ]; then PEAK=$N; fi; \
  sleep 0.2; \
done; \
wait $CAP_PID; RC=$?; echo GUEST_RC=$RC BASE_LINKS=$BASE PEAK_LINKS=$PEAK; \
sudo chmod -R a+r /tmp/mv-matrix-g2-cap 2>/dev/null; \
cat /tmp/mv-matrix-g2-run.log";
    let out = ssh_run(&user, &host, &port, run);
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    eprintln!("guest end-to-end output: {text}");
    assert!(text.contains("GUEST_RC=0"), "guest capture failed: {text}");
    let base = text
        .split("BASE_LINKS=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|raw| raw.parse::<i64>().ok())
        .expect("baseline link count");
    let peak = text
        .split("PEAK_LINKS=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|raw| raw.parse::<i64>().ok())
        .expect("peak link count");
    assert_eq!(
        peak,
        base + 4,
        "guest attach did not add four tracing links: {text}"
    );
    let verify = r#"
import json
sess = json.load(open("/tmp/mv-matrix-g2-cap/session.json"))
j = sess.get("journal", {})
counters = j.get("counters", {})
print("ORACLE has_journal=%s closure=%s entries=%s drops=%s invalid=%s missed=%s" % (
    "journal" in sess, j.get("closure"), counters.get("entries"),
    counters.get("ring_drops"), counters.get("invalid_records"),
    counters.get("missed_callbacks")))
lines = [line for line in open("/tmp/mv-matrix-g2-cap/events.ndjson").read().splitlines() if line.strip()]
print("ORACLE events=%d" % len(lines))
"#;
    let out = ssh_run(
        &user,
        &host,
        &port,
        &format!("timeout 60 python3 - <<'PYEOF'\n{verify}\nPYEOF"),
    );
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    eprintln!("guest oracle output: {text}");
    assert!(
        text.contains("ORACLE has_journal=True"),
        "no journal block: {text}"
    );
    let out = ssh_run(
        &user,
        &host,
        &port,
        "timeout 60 sudo bpftool link show 2>/dev/null | grep -cE '^[0-9]+: tracing' || true",
    );
    let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
    guest_cleanup(&user, &host, &port, "g2");
    let after = text.parse::<i64>().unwrap_or(-1);
    assert_eq!(after, base, "residual tracing links after detach: {text}");
    eprintln!("guest oracle: attach +4 links mid-run, detach clean, session shape checked");
}

#[test]
fn guest_floor_refuses_prepare_below_611() {
    // Lease-gated floor refusal on the below-floor harness: a
    // journal-only record refuses with the frozen exit-3 code
    // before any native or output creation, and the fix line
    // names the 6.11 floor. Without a lease this self-skips
    // with a receipt.
    let Some((user, host, port)) = lease_ssh_subfloor() else {
        return;
    };
    let Some(_) = built_journal_object() else {
        eprintln!("guest leg skipped: no built journal object; run cargo build first");
        return;
    };
    guest_cleanup(&user, &host, &port, "g3");
    let (binary_len, elf_len) = guest_stage(&user, &host, &port, "g3");
    eprintln!("guest floor-refusal: staged binary={binary_len} object={elf_len}");
    let out = ssh_run(
        &user,
        &host,
        &port,
        "timeout 120 sudo /tmp/mv-matrix-g3-memveil record --output /tmp/mv-matrix-g3-cap \
--capability conversion-journal --duration 1 \
--journal-object /tmp/mv-matrix-g3-journal.o \
--profiles-dir /tmp/mv-matrix-g3-profiles 2>&1; echo GUEST_RC=$?; \
test -e /tmp/mv-matrix-g3-cap && echo CAP_EXISTS || echo CAP_ABSENT",
    );
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    eprintln!("guest floor-refusal output: {text}");
    guest_cleanup(&user, &host, &port, "g3");
    assert!(
        text.contains("GUEST_RC=3"),
        "below-floor record did not refuse with exit 3: {text}"
    );
    assert!(
        text.contains("memveil record: journal_profile_not_admitted"),
        "below-floor refusal lacks the frozen code: {text}"
    );
    assert!(
        text.contains("memveil record: fix: capability conversion-journal needs kernel 6.11+"),
        "below-floor refusal fix does not name the floor: {text}"
    );
    assert!(
        text.contains("CAP_ABSENT"),
        "below-floor refusal created output: {text}"
    );
    assert!(
        !text.contains("outcome=finalized"),
        "below-floor refusal finalized: {text}"
    );
}

#[test]
fn guest_floor_refuses_attach_below_611() {
    // Lease-gated floor refusal with link accounting on the
    // below-floor harness: the record refuses with the frozen
    // exit-3 code and creates no tracing links, so the link
    // count after the run equals the baseline. Without a lease
    // this self-skips with a receipt.
    let Some((user, host, port)) = lease_ssh_subfloor() else {
        return;
    };
    let Some(_) = built_journal_object() else {
        eprintln!("guest leg skipped: no built journal object; run cargo build first");
        return;
    };
    guest_cleanup(&user, &host, &port, "g4");
    let (binary_len, elf_len) = guest_stage(&user, &host, &port, "g4");
    eprintln!("guest floor-attach-refusal: staged binary={binary_len} object={elf_len}");
    let run = "BASE=$(sudo bpftool link show 2>/dev/null | grep -cE '^[0-9]+: tracing' || true); \
BASE=${BASE:-0}; \
timeout 120 sudo /tmp/mv-matrix-g4-memveil record --output /tmp/mv-matrix-g4-cap \
--capability conversion-journal --duration 4 \
--journal-object /tmp/mv-matrix-g4-journal.o \
--profiles-dir /tmp/mv-matrix-g4-profiles 2>&1; RC=$?; \
AFTER=$(sudo bpftool link show 2>/dev/null | grep -cE '^[0-9]+: tracing' || true); \
AFTER=${AFTER:-0}; \
echo GUEST_RC=$RC BASE_LINKS=$BASE AFTER_LINKS=$AFTER";
    let out = ssh_run(&user, &host, &port, run);
    let text =
        String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    eprintln!("guest floor-attach-refusal output: {text}");
    guest_cleanup(&user, &host, &port, "g4");
    assert!(
        text.contains("GUEST_RC=3"),
        "below-floor record did not refuse with exit 3: {text}"
    );
    assert!(
        text.contains("memveil record: journal_profile_not_admitted"),
        "below-floor refusal lacks the frozen code: {text}"
    );
    let base = text
        .split("BASE_LINKS=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|raw| raw.parse::<i64>().ok())
        .expect("baseline link count");
    let after = text
        .split("AFTER_LINKS=")
        .nth(1)
        .and_then(|tail| tail.split_whitespace().next())
        .and_then(|raw| raw.parse::<i64>().ok())
        .expect("after link count");
    assert_eq!(
        after, base,
        "below-floor refusal created tracing links: {text}"
    );
}
