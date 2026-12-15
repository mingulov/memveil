// SPDX-License-Identifier: GPL-3.0-or-later
//! Host run-path contract: the FixtureHost collector run
//! end to end — gather to admit to assemble — plus the
//! close-proof legs.
//!
//! A guest-asserted fixture root gathers, admits, and
//! assembles a synthetic session (never live); its
//! unasserted twin assembles live. One admitted run emits
//! exactly four coverage rows with the N/A and
//! lease-pending fallbacks. Loss forcing renders the
//! exact counted sum, and a close whose final counters
//! never read renders detail loss `None`, never a sum.
//! Offline legs run unconditionally on the build host;
//! they never load, attach, or need privileges.

use memveil::capture::collector::{ClockSource, Collector, CollectorConfig, SignalSource};
use memveil::capture::host::{
    FixtureHost, HOST_NATIVE_COUNTERS, HOST_VMBUS_COUNTERS, HT_CNT_ACTIVE, HT_CNT_EMITTED,
    HT_CNT_RING_DROPS, HT_VB_ACTIVE, HT_VB_EMITTED, HostCounters, HostHookDetail, HostHookVerdict,
    HostKernel, HostLoader, HostPoll, HostReadiness, admit_host, gather_host_evidence,
};
use memveil::capture::live::LiveWriter;
use memveil::model::host::HostSelection;
use memveil::model::session::parse_session;
use memveil::platform::host_profile::{HOST_SNP_ID, HostProfileBinding};
use memveil::platform::outcome::OpOut;
use memveil::platform::signal::SignalOut;
use memveil_ebpf_common::{
    Host, MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED, MV_HT_GHCB_USE, MV_HT_SOURCE_GHCB,
};
use std::path::PathBuf;

fn ok() -> OpOut {
    OpOut {
        ok: true,
        message: String::new(),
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

/// A counters backend that never reads: every snapshot
/// fails, so the close proof fails its stability and
/// accounting legs and detail loss must read `None`.
struct FailCountersHost {
    inner: FixtureHost,
}

impl HostKernel for FailCountersHost {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }
    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        self.inner.control(value)
    }
    fn poll(&mut self, timeout_ms: i64) -> HostPoll {
        self.inner.poll(timeout_ms)
    }
    fn counters(&mut self) -> HostCounters {
        HostCounters {
            ok: false,
            values: Vec::new(),
        }
    }
    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }
    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

fn fixture_root(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/capabilities")
        .join(name)
        .to_str()
        .expect("utf-8")
        .to_string()
}

fn scratch(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("memveil-hcap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("scratch dir");
    dir
}

/// One valid GHCB record, control-relative: the
/// admission epoch rebases it onto the run, so it
/// ingests as a fact under any scripted clock.
fn ghcb_record() -> Host {
    Host {
        kind: MV_HT_GHCB_USE,
        flags: MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT,
        source: MV_HT_SOURCE_GHCB,
        seq: 1,
        entry_ns: 100,
        exit_ns: 200,
        token: 5,
        generation: 0,
        epoch: 9,
        pages: 0,
        result: 0,
        aux: 0,
    }
}

fn ok_inventory() -> Vec<HostHookVerdict> {
    ["fentry/sev_es_ghcb_hv_call", "fexit/sev_es_ghcb_hv_call"]
        .iter()
        .map(|hook| HostHookVerdict {
            hook: hook.to_string(),
            ok: true,
            detail: HostHookDetail::Ok,
        })
        .collect()
}

/// Staged SNP binding: identity legs fill from gathered
/// evidence at the call site; technology, topology, bin,
/// and sources are the frozen standalone tuple.
fn staged_snp_binding() -> HostProfileBinding {
    HostProfileBinding {
        profile_id: HOST_SNP_ID.to_string(),
        status: "admitted".to_string(),
        evidence_class: "admitted".to_string(),
        required_technology: "snp".to_string(),
        required_topology: String::new(),
        architecture: String::new(),
        page_size: 0,
        config_sha256: String::new(),
        btf_sha256: String::new(),
        object_sha256: String::new(),
        host_bin: "host-ghcb".to_string(),
        host_sources: vec!["ghcb-exceptions".to_string()],
    }
}

fn host_config(output: &str, loader: HostLoader, cell: &str, profile: &str) -> CollectorConfig {
    CollectorConfig {
        output: output.to_string(),
        max_events_bytes: 1 << 27,
        duration_s: 1,
        profile_id: profile.to_string(),
        host_loader: loader,
        host_cell: cell.to_string(),
        host_profile: profile.to_string(),
        ..Default::default()
    }
}

fn run_host<H: HostKernel>(
    tag: &str,
    loader: HostLoader,
    readiness: HostReadiness,
    host: &mut H,
) -> PathBuf {
    let dir = scratch(tag);
    let out = dir.join("cap");
    let cell = readiness.cell.clone();
    let profile = readiness.profile_id.clone();
    let mut collector = Collector::new(host_config(
        out.to_str().expect("utf-8"),
        loader,
        &cell,
        &profile,
    ));
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_host(host, readiness, &mut clock, &mut signal, &mut writer);
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    out
}

fn row<'a>(
    session: &'a memveil::model::session::Session,
    source: &str,
) -> &'a memveil::model::exposure::CoverageSource {
    session
        .exposure
        .sources
        .iter()
        .find(|row| row.source_id == source)
        .unwrap_or_else(|| panic!("{source} row assembles"))
}

#[test]
fn guest_asserted_root_assembles_synthetic_session() {
    // The full gather-to-admit-to-assemble chain over the
    // user-asserted-snp root: gather carries the guest
    // assertion, admission ORs it into readiness, and the
    // run assembles synthetic with capture_mode synthetic
    // — an asserted fixture never assembles as live.
    let root = fixture_root("user-asserted-snp");
    let object = b"host-test-object";
    let mut binding = staged_snp_binding();
    let mut evidence = gather_host_evidence(&root, Some(object), &binding);
    assert!(evidence.guest_asserted, "gather carries the guest axis");
    assert_eq!(evidence.guest_tech, "snp");
    assert!(evidence.guest_conflict.is_empty());
    // Stage the orthogonal legs (floor, identity hashes,
    // hook inventory, the unknown Hyper-V leg of this
    // cpuinfo-less root) so admission judges the guest
    // assertion axis, not the fixture's unshaped legs.
    evidence.release = "9.9.9-test".to_string();
    evidence.config_sha256 = "aa".to_string();
    evidence.btf_sha256 = "bb".to_string();
    evidence.hyperv = memveil::platform::evidence::HypervInfo {
        present: "absent".to_string(),
        isolation: "unknown".to_string(),
        paravisor: "unknown".to_string(),
        asserted: false,
        conflict: String::new(),
    };
    evidence.hook_inventory = ok_inventory();
    binding.architecture.clone_from(&evidence.architecture);
    binding.page_size = evidence.page_size;
    binding.config_sha256.clone_from(&evidence.config_sha256);
    binding.btf_sha256.clone_from(&evidence.btf_sha256);
    binding.object_sha256.clone_from(&evidence.object_sha256);
    let readiness = match admit_host(HostSelection { host: true }, &binding, &evidence) {
        memveil::capture::host::HostDispatch::Ready(ready) => ready,
        memveil::capture::host::HostDispatch::Refused(refusal) => {
            panic!("staged asserted pair refused: {}", refusal.fix)
        }
    };
    assert!(readiness.asserted, "either axis asserted");
    assert_eq!(readiness.cell, "sev-snp");
    let mut counters = vec![0u64; HOST_NATIVE_COUNTERS];
    counters[HT_CNT_EMITTED] = 1;
    let mut host = FixtureHost::new_relative(vec![ghcb_record()], counters);
    let out = run_host("asserted", HostLoader::Ghcb, readiness, &mut host);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    assert!(session.synthetic, "asserted run is synthetic");
    assert_eq!(session.capture_mode, "synthetic");
    assert_eq!(session.exposure.sources.len(), 4);
    let admitted = row(&session, "ghcb-exceptions");
    assert_eq!(admitted.status, "available");
    assert_eq!(admitted.reason, "none");
    assert_eq!(admitted.platform_cell, "sev-snp");
    assert_eq!(admitted.quality[0].status, "complete_for_scope");
    assert_eq!(admitted.quality[0].loss, Some(0));
    for source in ["tdx-conversions", "tdx-ve-metadata", "vmbus-channels"] {
        let fallback = row(&session, source);
        assert_eq!(fallback.status, "not_applicable", "{source}");
        assert_eq!(fallback.reason, "not-applicable-platform", "{source}");
    }
    // The fact emits as an event line (GHCB facts mint
    // no objects; only VMBus lineages do).
    assert!(session.exposure.objects.is_empty());
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    assert!(events.contains("ghcb-exceptions"), "the fact persists");
    assert!(events.contains("htop-"), "the operation persists");
}

#[test]
fn unasserted_run_assembles_live_session() {
    // The no-over-void twin: an unasserted run over the
    // same staged legs assembles live, so synthetic
    // labels assertion, not the run path itself.
    let mut binding = staged_snp_binding();
    binding.architecture = std::env::consts::ARCH.to_string();
    binding.page_size = 4096;
    binding.config_sha256 = "aa".to_string();
    binding.btf_sha256 = "bb".to_string();
    binding.object_sha256 = "cc".to_string();
    let evidence = memveil::capture::host::HostRuntimeEvidence {
        release: "9.9.9-test".to_string(),
        architecture: std::env::consts::ARCH.to_string(),
        page_size: 4096,
        config_sha256: "aa".to_string(),
        btf_sha256: "bb".to_string(),
        object_sha256: "cc".to_string(),
        guest_tech: "snp".to_string(),
        guest_conflict: String::new(),
        guest_asserted: false,
        hyperv: memveil::platform::evidence::HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            conflict: String::new(),
        },
        hook_inventory: ok_inventory(),
    };
    let readiness = match admit_host(HostSelection { host: true }, &binding, &evidence) {
        memveil::capture::host::HostDispatch::Ready(ready) => ready,
        memveil::capture::host::HostDispatch::Refused(refusal) => {
            panic!("staged live pair refused: {}", refusal.fix)
        }
    };
    assert!(!readiness.asserted);
    let mut host = FixtureHost::new_relative(Vec::new(), vec![0u64; HOST_NATIVE_COUNTERS]);
    let out = run_host("live", HostLoader::Ghcb, readiness, &mut host);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    assert!(!session.synthetic, "unasserted run is live");
    assert_eq!(session.capture_mode, "live");
    assert_eq!(session.exposure.sources.len(), 4);
}

#[test]
fn hyperv_cell_assembles_lease_pending_fallbacks() {
    // A Hyper-V cell run assembles its admitted VMBus row
    // with the three undecided pairs as unavailable with
    // lease-pending: never N/A, never available.
    let readiness = HostReadiness {
        profile_id: "linux-7.0.14-x86-host-hyperv-snp-paravisor".to_string(),
        evidence_class: "admitted".to_string(),
        evidence: memveil::capture::host::HostRuntimeEvidence {
            page_size: 4096,
            ..Default::default()
        },
        cell: "hyper-v".to_string(),
        bin: "host-vmbus".to_string(),
        sources: vec!["vmbus-channels".to_string()],
        epoch: 0,
        asserted: false,
        birth_offset: 0,
        format_offsets: Vec::new(),
    };
    // The VMBus close proof reads its own active and
    // emitted legs, never the pairing indices.
    let mut counters = vec![0u64; HOST_VMBUS_COUNTERS];
    counters[HT_VB_ACTIVE] = 0;
    counters[HT_VB_EMITTED] = 0;
    let mut host = FixtureHost::new_relative(Vec::new(), counters);
    let out = run_host("hyperv", HostLoader::Vmbus, readiness, &mut host);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    assert_eq!(session.exposure.sources.len(), 4);
    let admitted = row(&session, "vmbus-channels");
    assert_eq!(admitted.status, "available");
    assert_eq!(admitted.platform_cell, "hyper-v");
    for source in ["ghcb-exceptions", "tdx-conversions", "tdx-ve-metadata"] {
        let fallback = row(&session, source);
        assert_eq!(fallback.status, "unavailable", "{source}");
        assert_eq!(fallback.reason, "lease-pending", "{source}");
    }
}

#[test]
fn host_loss_forcing_renders_exact_counted_sum() {
    // Forced ring drops render their exact counted sum on
    // a proved close: partial with Some(2), never a zero
    // and never unknown.
    let readiness = HostReadiness {
        profile_id: HOST_SNP_ID.to_string(),
        evidence_class: "admitted".to_string(),
        evidence: memveil::capture::host::HostRuntimeEvidence {
            page_size: 4096,
            ..Default::default()
        },
        cell: "sev-snp".to_string(),
        bin: "host-ghcb".to_string(),
        sources: vec!["ghcb-exceptions".to_string()],
        epoch: 0,
        asserted: false,
        birth_offset: 0,
        format_offsets: Vec::new(),
    };
    let mut counters = vec![0u64; HOST_NATIVE_COUNTERS];
    counters[HT_CNT_ACTIVE] = 0;
    counters[HT_CNT_EMITTED] = 0;
    counters[HT_CNT_RING_DROPS] = 2;
    let mut host = FixtureHost::new_relative(Vec::new(), counters);
    let out = run_host("loss", HostLoader::Ghcb, readiness, &mut host);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    let admitted = row(&session, "ghcb-exceptions");
    assert_eq!(admitted.status, "partial");
    assert_eq!(admitted.quality[0].status, "partial");
    assert_eq!(admitted.quality[0].loss, Some(2));
}

#[test]
fn host_unread_counters_render_detail_none() {
    // A close whose final counters never read renders
    // detail loss None — even with zero counted drops —
    // and the unsettled legs read None with it.
    let readiness = HostReadiness {
        profile_id: HOST_SNP_ID.to_string(),
        evidence_class: "admitted".to_string(),
        evidence: memveil::capture::host::HostRuntimeEvidence {
            page_size: 4096,
            ..Default::default()
        },
        cell: "sev-snp".to_string(),
        bin: "host-ghcb".to_string(),
        sources: vec!["ghcb-exceptions".to_string()],
        epoch: 0,
        asserted: false,
        birth_offset: 0,
        format_offsets: Vec::new(),
    };
    let inner = FixtureHost::new_relative(Vec::new(), vec![0u64; HOST_NATIVE_COUNTERS]);
    let mut host = FailCountersHost { inner };
    let out = run_host("unread", HostLoader::Ghcb, readiness, &mut host);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    let admitted = row(&session, "ghcb-exceptions");
    assert_eq!(admitted.status, "partial");
    assert_eq!(admitted.quality[0].status, "partial");
    assert_eq!(admitted.quality[0].loss, None);
    assert_eq!(admitted.quality[4].status, "partial");
    assert_eq!(admitted.quality[4].loss, None);
}
