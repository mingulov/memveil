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
use memveil::capture::reader::{default_limits, read_capture};
use memveil::model::host::HostSelection;
use memveil::model::session::{MAX_OBJECT_STATE_EVIDENCE, parse_session};
use memveil::platform::host_profile::{HOST_SNP_ID, HOST_TDX_ID, HostProfileBinding};
use memveil::platform::outcome::OpOut;
use memveil::platform::signal::SignalOut;
use memveil_ebpf_common::{
    Host, MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED, MV_HT_GHCB_USE, MV_HT_SOURCE_GHCB,
    MV_HT_SOURCE_TDX_CONVERSIONS, MV_HT_SOURCE_TDX_VE, MV_HT_SOURCE_VMBUS, MV_HT_TDX_REQUEST,
    MV_HT_TDX_RESULT, MV_HT_VE_OBSERVE, MV_HT_VMBUS_OFFER, MV_HT_VMBUS_OPEN, MV_HT_VMBUS_RESCIND,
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
        document_source: String::new(),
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
        // Match the native host-only path: no ordinary attempt channel.
        has_attempt: false,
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
    run_host_for(tag, loader, readiness, host, 1)
}

fn run_host_for<H: HostKernel>(
    tag: &str,
    loader: HostLoader,
    readiness: HostReadiness,
    host: &mut H,
    duration_s: u64,
) -> PathBuf {
    let dir = scratch(tag);
    let out = dir.join("cap");
    let cell = readiness.cell.clone();
    let profile = readiness.profile_id.clone();
    let mut config = host_config(out.to_str().expect("utf-8"), loader, &cell, &profile);
    config.duration_s = duration_s;
    let mut collector = Collector::new(config);
    let mut clock = ScriptClock { now_ns: 1_000_000 };
    let mut signal = QuietSignal;
    let mut writer = LiveWriter::new();
    let result = collector.run_with_host(host, readiness, &mut clock, &mut signal, &mut writer);
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    out
}

/// The `host-interfaces` provenance values, in order.
fn host_provenance(session: &memveil::model::session::Session) -> Vec<&str> {
    session
        .evidence
        .iter()
        .filter(|item| item.item_type == "provenance" && item.source == "host-interfaces")
        .map(|item| item.interpretation.as_str())
        .collect()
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
fn gathered_conflict_asks_for_root_when_evidence_is_unreadable() {
    let binding = staged_snp_binding();
    let root = format!(
        "{}/tests/fixtures/gate/cc-vmpl-denied-nonode",
        env!("CARGO_MANIFEST_DIR")
    );
    let conflict = gather_host_evidence(&root, None, &binding).guest_conflict;
    assert!(conflict.contains("sudo"), "{conflict}");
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
        isolation_stated: false,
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
    // The probe's own count is recorded beside the kept facts.
    assert_eq!(host_provenance(&session), ["emitted=1"]);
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
        document_source: String::new(),
        release: "9.9.9-test".to_string(),
        architecture: std::env::consts::ARCH.to_string(),
        page_size: 4096,
        config_sha256: "aa".to_string(),
        btf_sha256: "bb".to_string(),
        object_sha256: "cc".to_string(),
        guest_tech: "snp".to_string(),
        guest_conflict: String::new(),
        guest_fix: String::new(),
        guest_asserted: false,
        hyperv: memveil::platform::evidence::HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        },
        hook_inventory: ok_inventory(),
        live_hooks: None,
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

fn capture_tdx_example() -> PathBuf {
    // Inert transport records, not a workload on the platform.
    // Aux 1 and 2 distinguish the share and restore requests
    // even when both operations have the same size. A VE result
    // belongs to its own source and has no conversion direction.
    let mut readiness = ghcb_ready();
    readiness.profile_id = HOST_TDX_ID.to_string();
    readiness.cell = "tdx-standalone".to_string();
    readiness.bin = "host-tdx".to_string();
    readiness.sources = vec!["tdx-conversions".to_string(), "tdx-ve-metadata".to_string()];
    let records = [
        (MV_HT_TDX_REQUEST, 1, 101, 2, 0),
        (MV_HT_TDX_RESULT, 1, 101, 2, 0),
        (MV_HT_TDX_REQUEST, 2, 102, 2, 0),
        (MV_HT_TDX_RESULT, 2, 102, 2, -5),
        (MV_HT_VE_OBSERVE, 0, 103, 0, -1),
    ]
    .into_iter()
    .enumerate()
    .map(|(i, (kind, aux, token, pages, result))| {
        let start = (i as u64 + 2) * 1_000_000;
        let ve = kind == MV_HT_VE_OBSERVE;
        Host {
            kind,
            aux,
            source: if ve {
                MV_HT_SOURCE_TDX_VE
            } else {
                MV_HT_SOURCE_TDX_CONVERSIONS
            },
            flags: if ve {
                MV_HT_FLAG_HAS_RESULT
            } else {
                MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT
            },
            seq: i as u64 + 1,
            entry_ns: if ve { 0 } else { start },
            exit_ns: start + 10,
            token,
            generation: 0,
            epoch: 9,
            pages,
            result,
        }
    })
    .collect();
    let mut counters = vec![0u64; HOST_NATIVE_COUNTERS];
    counters[HT_CNT_EMITTED] = 5;
    let mut host = FixtureHost::new_relative(records, counters);
    run_host("tdx-directions", HostLoader::Tdx, readiness, &mut host)
}

fn check_tdx_example(out: &std::path::Path) {
    let mut reader = read_capture(out.to_str().expect("UTF-8"), false, default_limits())
        .expect("capture reopens");
    assert!(reader.session.synthetic);
    let attempts = &reader.session.cap_bounce_attempts;
    assert_eq!(attempts.status, "unavailable");
    assert!(attempts.hooks.is_empty());
    assert!(!attempts.has_profile_id);
    assert!(reader.session.exposure.objects.is_empty());
    assert_eq!(row(&reader.session, "tdx-conversions").status, "available");
    assert_eq!(row(&reader.session, "tdx-ve-metadata").status, "available");
    assert_eq!(
        row(&reader.session, "ghcb-exceptions").status,
        "not_applicable"
    );
    let mut facts = Vec::new();
    while reader.has_more().expect("read cursor") {
        let event = reader.next_event().expect("retained event");
        assert!(event.exposure_version && event.has_fact);
        let scope = row(&reader.session, &event.fact.source_id);
        assert!(event.fact.observed_start >= scope.window_start_ns);
        assert!(event.fact.observed_end < scope.window_end_ns);
        facts.push(event.fact);
    }
    let got: Vec<_> = facts
        .iter()
        .map(|f| {
            (
                f.source_id.as_str(),
                f.kind.as_str(),
                f.direction.as_str(),
                f.length_bytes.expect("known length"),
                f.native_result,
            )
        })
        .collect();
    assert_eq!(
        got,
        [
            (
                "tdx-conversions",
                "conversion-request",
                "share",
                8192,
                Some(0)
            ),
            (
                "tdx-conversions",
                "conversion-result",
                "share",
                8192,
                Some(0)
            ),
            (
                "tdx-conversions",
                "conversion-request",
                "restore",
                8192,
                Some(0)
            ),
            (
                "tdx-conversions",
                "conversion-result",
                "restore",
                8192,
                Some(-5)
            ),
            (
                "tdx-ve-metadata",
                "exit-observe",
                "guest-to-host",
                8,
                Some(-1)
            ),
        ],
    );
    assert_eq!(facts[0].operation_id, facts[1].operation_id);
    assert_eq!(facts[2].operation_id, facts[3].operation_id);
    assert_ne!(facts[1].operation_id, facts[2].operation_id);
    assert_eq!(facts[3].semantics, "native_rejection");
    assert!(facts.iter().all(|f| !f.object_token.present));

    let report = std::process::Command::new(env!("CARGO_BIN_EXE_memveil"))
        .args(["report", "--format", "text"])
        .arg(out)
        .output()
        .expect("report");
    assert_eq!(report.status.code(), Some(0), "{:?}", report.stderr);
    let report = String::from_utf8(report.stdout).expect("report UTF-8");
    assert!(report.starts_with("summary: window "), "{report}");
    assert!(!report.contains("summary: attempts"), "{report}");
    assert!(report.contains("attempts uncounted"));
    assert!(!report.contains("proves bounce attempts were counted"));
    assert!(report.contains("tdx-conversions/host-interfaces: available"));
    assert!(report.contains("tdx-ve-metadata/host-interfaces: available"));
    assert!(report.contains("exposure facts (5)"));
    assert!(report.contains("[tdx-conversions] conversion-result native_rejection"));
    assert!(report.contains("[tdx-ve-metadata] exit-observe native_rejection"));
    assert!(report.contains("exposure objects (0)"));
    assert!(report.contains("integrity: verified"));
    assert!(report.contains("commitment=verified"));
}

#[test]
fn tdx_capture_retains_requested_directions_and_separate_ve_source() {
    let out = capture_tdx_example();
    check_tdx_example(&out);
    if let Some(destination) = std::env::var_os("MEMVEIL_SYNTHETIC_TDX_EXAMPLE_OUT") {
        let destination = PathBuf::from(destination);
        std::fs::create_dir(&destination).expect("example output directory must not exist");
        for name in ["session.json", "events.ndjson"] {
            std::fs::copy(out.join(name), destination.join(name)).expect("copy synthetic capture");
        }
    }
    std::fs::remove_dir_all(out.parent().expect("scratch parent")).expect("clean fixture");
}

#[test]
fn distributed_tdx_example_replays_with_original_provenance() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/tdx-interfaces");
    check_tdx_example(&path);
}

#[test]
fn busy_vmbus_lineage_replays_with_bounded_state_evidence_and_no_lost_facts() {
    // All rows fit the host fact retention bound. It is the
    // per-object reference list, not the capture, that must
    // remain bounded while preserving the late release witness.
    let count = MAX_OBJECT_STATE_EVIDENCE + 2;
    let records = (0..count)
        .map(|i| {
            let (kind, aux) = if i == 0 {
                (MV_HT_VMBUS_OFFER, 1)
            } else if i + 1 == count {
                (MV_HT_VMBUS_RESCIND, 2)
            } else {
                (MV_HT_VMBUS_OPEN, 3)
            };
            let ts = (i as u64 + 1) * 100;
            Host {
                kind,
                aux,
                flags: MV_HT_FLAG_HAS_RESULT,
                source: MV_HT_SOURCE_VMBUS,
                seq: i as u64 + 1,
                entry_ns: ts,
                exit_ns: ts,
                token: 42,
                generation: 1,
                epoch: 9,
                pages: 0,
                result: 0,
            }
        })
        .collect();
    let mut counters = vec![0u64; HOST_VMBUS_COUNTERS];
    counters[HT_VB_EMITTED] = count as u64;
    let mut host = FixtureHost::new_relative(records, counters);
    let out = run_host_for(
        "vmbus-evidence",
        HostLoader::Vmbus,
        vmbus_ready(),
        &mut host,
        20,
    );
    let mut reader = read_capture(out.to_str().expect("UTF-8"), false, default_limits())
        .expect("busy capture must remain readable");
    assert_eq!(row(&reader.session, "vmbus-channels").status, "available");
    assert_eq!(reader.session.exposure.objects.len(), 1);
    let object = &reader.session.exposure.objects[0];
    assert_eq!(object.lifecycle_status, "released");
    assert_eq!(object.state_evidence.len(), MAX_OBJECT_STATE_EVIDENCE - 1);
    assert!(!object.uncertainty.events_missed);
    let mut total = 0;
    let mut late = None;
    while reader.has_more().expect("read cursor") {
        let event = reader.next_event().expect("retained event");
        assert!(event.has_fact);
        total += 1;
        if event.fact.kind == "channel-teardown" {
            late = Some(event.fact.evidence_id);
        }
    }
    assert_eq!(total, count, "links cap does not drop fact lines");
    assert_eq!(
        reader.session.exposure.objects[0].state_evidence.last(),
        late.as_ref(),
        "the release state retains its determining witness",
    );
    std::fs::remove_dir_all(out.parent().expect("scratch parent")).expect("clean fixture");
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
    // Unread counters give no emitted count, never a zero.
    assert!(
        host_provenance(&session)
            .iter()
            .all(|value| !value.starts_with("emitted=")),
        "{:?}",
        host_provenance(&session)
    );
}

use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

/// A clock shared with the observed host: every read
/// advances the same cell the host script observes.
struct SharedClock(Rc<Cell<u64>>);

impl ClockSource for SharedClock {
    fn now(&mut self) -> u64 {
        self.0.set(self.0.get() + 1_000_000);
        self.0.get()
    }
    fn sleep_ms(&mut self, _: i64) {}
}

/// A fixture host that timestamps the close handshake:
/// the close-control confirmation and the detach
/// confirmation (or its failed attempt) on the shared
/// clock, plus an optional post-close poll delay.
struct ObservedHost {
    inner: FixtureHost,
    time: Rc<Cell<u64>>,
    close_requested: bool,
    close_confirmed: u64,
    detach_confirmed: u64,
    detach_attempt: u64,
    detach_ok: bool,
    close_poll_delay: u64,
}

impl ObservedHost {
    fn fresh(inner: FixtureHost) -> Self {
        Self {
            inner,
            time: Rc::new(Cell::new(0)),
            close_requested: false,
            close_confirmed: 0,
            detach_confirmed: 0,
            detach_attempt: 0,
            detach_ok: true,
            close_poll_delay: 0,
        }
    }
}

impl HostKernel for ObservedHost {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }
    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        let closed = value.len() > 32 && value[24] == 0 && value[32] == 1;
        let result = self.inner.control(value);
        if closed {
            self.close_requested = true;
            self.time.set(self.time.get() + 20_000_000);
            self.close_confirmed = self.time.get();
        }
        result
    }
    fn poll(&mut self, timeout_ms: i64) -> HostPoll {
        if self.close_poll_delay == 0 {
            return self.inner.poll(timeout_ms);
        }
        if !self.close_requested {
            return HostPoll {
                ok: true,
                data: Vec::new(),
            };
        }
        self.time
            .set(self.time.get() + std::mem::take(&mut self.close_poll_delay));
        self.inner.poll(timeout_ms)
    }
    fn counters(&mut self) -> HostCounters {
        self.inner.counters()
    }
    fn detach(&mut self) -> OpOut {
        self.detach_attempt = self.time.get();
        self.time.set(self.time.get() + 10_000_000);
        self.detach_confirmed = self.time.get();
        if !self.detach_ok {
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

fn ghcb_ready() -> HostReadiness {
    HostReadiness {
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
        asserted: true,
        birth_offset: 0,
        format_offsets: Vec::new(),
    }
}

fn vmbus_ready() -> HostReadiness {
    let mut ready = ghcb_ready();
    ready.cell = "hyper-v".to_string();
    ready.bin = "host-vmbus".to_string();
    ready.sources = vec!["vmbus-channels".to_string()];
    ready
}

fn run_observed(
    tag: &str,
    loader: HostLoader,
    ready: HostReadiness,
    host: &mut ObservedHost,
) -> memveil::model::session::Session {
    let out = scratch(tag).join("cap");
    let mut collector = Collector::new(host_config(
        out.to_str().expect("utf-8"),
        loader,
        &ready.cell.clone(),
        &ready.profile_id.clone(),
    ));
    let mut clock = SharedClock(Rc::clone(&host.time));
    let result = collector.run_with_host(
        host,
        ready,
        &mut clock,
        &mut QuietSignal,
        &mut LiveWriter::new(),
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses")
}

#[test]
fn host_window_end_is_confirmed() {
    // Frozen §8 window honesty: the persisted window
    // end is a confirmed boundary — at or past both
    // the close readback and the confirmed detach —
    // never a pre-write stamp.
    let mut host = ObservedHost::fresh(FixtureHost::new_relative(
        Vec::new(),
        vec![0u64; HOST_NATIVE_COUNTERS],
    ));
    let session = run_observed("stamp", HostLoader::Ghcb, ghcb_ready(), &mut host);
    let admitted = row(&session, "ghcb-exceptions");
    assert_eq!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, Some(0));
    assert!(
        admitted.window_end_ns >= host.close_confirmed,
        "end {} precedes close readback {}",
        admitted.window_end_ns,
        host.close_confirmed
    );
    assert!(
        admitted.window_end_ns >= host.detach_confirmed,
        "end {} precedes confirmed detach {}",
        admitted.window_end_ns,
        host.detach_confirmed
    );
}

#[test]
fn host_window_end_is_confirmed_vmbus() {
    // The VMBus mirror: the confirmed-end rule holds
    // on the tracepoint loader too.
    let mut counters = vec![0u64; HOST_VMBUS_COUNTERS];
    counters[HT_VB_ACTIVE] = 0;
    counters[HT_VB_EMITTED] = 0;
    let mut host = ObservedHost::fresh(FixtureHost::new_relative(Vec::new(), counters));
    let session = run_observed("stamp-vmbus", HostLoader::Vmbus, vmbus_ready(), &mut host);
    let admitted = row(&session, "vmbus-channels");
    assert_eq!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, Some(0));
    assert!(
        admitted.window_end_ns >= host.close_confirmed,
        "end {} precedes close readback {}",
        admitted.window_end_ns,
        host.close_confirmed
    );
    assert!(
        admitted.window_end_ns >= host.detach_confirmed,
        "end {} precedes confirmed detach {}",
        admitted.window_end_ns,
        host.detach_confirmed
    );
}

#[test]
fn host_unconfirmed_close_degrades_row() {
    // The close-proof interaction arm: without a
    // confirmed detach the window falls back past the
    // failed attempt (never a pre-write stamp), and
    // the row degrades — never available with a
    // terminal zero.
    let mut host = ObservedHost::fresh(FixtureHost::new_relative(
        Vec::new(),
        vec![0u64; HOST_NATIVE_COUNTERS],
    ));
    host.detach_ok = false;
    let session = run_observed("stamp-fail", HostLoader::Ghcb, ghcb_ready(), &mut host);
    let admitted = row(&session, "ghcb-exceptions");
    assert!(
        admitted.window_end_ns >= host.detach_attempt,
        "end {} precedes the failed detach attempt {}",
        admitted.window_end_ns,
        host.detach_attempt
    );
    assert_ne!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, None);
}

fn deadline_config(output: &str, loader: HostLoader, cell: &str, profile: &str) -> CollectorConfig {
    let mut cfg = host_config(output, loader, cell, profile);
    cfg.duration_s = 0;
    cfg
}

/// A frozen clock: reads return the cell the deadline
/// script sets to absolute arrival times.
struct SetClock(Rc<Cell<u64>>);

impl ClockSource for SetClock {
    fn now(&mut self) -> u64 {
        self.0.get()
    }
    fn sleep_ms(&mut self, _: i64) {}
}

/// Absolute script times for the deadline pins. The
/// stop bound mirrors the collector's five-second
/// stop window past the close readback.
const DEADLINE_T0: u64 = 1_000_000_000;
const DEADLINE_CLOSE_T: u64 = DEADLINE_T0 + 20_000_000;
const DEADLINE_DETACH_T: u64 = DEADLINE_CLOSE_T + 10_000_000;
const DEADLINE_STOP_NS: u64 = 5_000_000_000;

fn deadline_bound() -> u64 {
    DEADLINE_CLOSE_T + DEADLINE_STOP_NS
}

/// A fixture host that serves each post-close poll at
/// a scripted absolute arrival time: pre-close polls
/// stay empty, and `hold_until_detach` keeps records
/// queued for the post-detach drain loop.
struct DeadlineHost {
    inner: FixtureHost,
    time: Rc<Cell<u64>>,
    close_requested: bool,
    close_confirmed: u64,
    detached: bool,
    arrivals: Vec<u64>,
    hold_until_detach: bool,
}

impl DeadlineHost {
    fn fresh(records: Vec<Host>, arrivals: Vec<u64>, hold_until_detach: bool) -> Self {
        let mut counters = vec![0u64; HOST_NATIVE_COUNTERS];
        counters[HT_CNT_EMITTED] = records.len() as u64;
        Self {
            inner: FixtureHost::new_relative(records, counters),
            time: Rc::new(Cell::new(DEADLINE_T0)),
            close_requested: false,
            close_confirmed: 0,
            detached: false,
            arrivals,
            hold_until_detach,
        }
    }
}

impl HostKernel for DeadlineHost {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }
    fn attach(&mut self) -> OpOut {
        self.inner.attach()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        let closed = value.len() > 32 && value[24] == 0 && value[32] == 1;
        let result = self.inner.control(value);
        if closed {
            self.close_requested = true;
            self.time.set(DEADLINE_CLOSE_T);
            self.close_confirmed = DEADLINE_CLOSE_T;
        }
        result
    }
    fn poll(&mut self, timeout_ms: i64) -> HostPoll {
        if !self.close_requested {
            return HostPoll {
                ok: true,
                data: Vec::new(),
            };
        }
        if self.hold_until_detach && !self.detached {
            return HostPoll {
                ok: true,
                data: Vec::new(),
            };
        }
        if !self.arrivals.is_empty() {
            let arrival = self.arrivals.remove(0);
            self.time.set(arrival);
        }
        self.inner.poll(timeout_ms)
    }
    fn counters(&mut self) -> HostCounters {
        self.inner.counters()
    }
    fn detach(&mut self) -> OpOut {
        self.detached = true;
        self.time.set(DEADLINE_DETACH_T);
        self.inner.detach()
    }
    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

fn run_deadline(tag: &str, host: &mut DeadlineHost) -> (memveil::model::session::Session, String) {
    let out = scratch(tag).join("cap");
    let ready = ghcb_ready();
    let mut collector = Collector::new(deadline_config(
        out.to_str().expect("utf-8"),
        HostLoader::Ghcb,
        &ready.cell.clone(),
        &ready.profile_id.clone(),
    ));
    let mut clock = SetClock(Rc::clone(&host.time));
    let result = collector.run_with_host(
        host,
        ready,
        &mut clock,
        &mut QuietSignal,
        &mut LiveWriter::new(),
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert!(out.join("session.json").is_file());
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    let events = std::fs::read_to_string(out.join("events.ndjson")).expect("events read");
    (session, events)
}

/// One valid GHCB record with control-relative times.
fn deadline_record() -> Host {
    let mut record = ghcb_record();
    record.entry_ns = 2_000_000;
    record.exit_ns = 3_000_000;
    record
}

fn host_fact_count(events: &str) -> usize {
    events.lines().filter(|line| line.contains("htop-")).count()
}

#[test]
fn host_record_at_last_legal_instant_is_retained() {
    // Frozen pin 9, at-boundary arm: a record returned
    // at the last legal instant (one tick before the
    // stop bound) persists, and the clean close keeps
    // the row available with a terminal zero — the
    // no-over-void control for the drop arms below.
    let mut host = DeadlineHost::fresh(vec![deadline_record()], vec![deadline_bound() - 1], false);
    let (session, events) = run_deadline("expiry-keep", &mut host);
    assert_eq!(host.close_confirmed, DEADLINE_CLOSE_T);
    assert_eq!(host_fact_count(&events), 1);
    let admitted = row(&session, "ghcb-exceptions");
    assert_eq!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, Some(0));
}

#[test]
fn host_record_at_deadline_is_not_retained() {
    // Frozen pin 9, at-deadline arm: a record returned
    // exactly at the stop bound drops — expiry consumes
    // zero further records — and the unproved cutoff
    // degrades the row, never available with a terminal
    // zero.
    let mut host = DeadlineHost::fresh(vec![deadline_record()], vec![deadline_bound()], false);
    let (session, events) = run_deadline("expiry-exact", &mut host);
    assert_eq!(host.close_confirmed, DEADLINE_CLOSE_T);
    assert_eq!(host_fact_count(&events), 0);
    let admitted = row(&session, "ghcb-exceptions");
    assert_ne!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, None);
}

#[test]
fn host_record_past_deadline_is_not_retained() {
    // Frozen pin 9, past-deadline arm: a record returned
    // a full second past the stop bound drops with the
    // same degraded row.
    let mut host = DeadlineHost::fresh(
        vec![deadline_record()],
        vec![deadline_bound() + 1_000_000_000],
        false,
    );
    let (session, events) = run_deadline("expiry-late", &mut host);
    assert_eq!(host.close_confirmed, DEADLINE_CLOSE_T);
    assert_eq!(host_fact_count(&events), 0);
    let admitted = row(&session, "ghcb-exceptions");
    assert_ne!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, None);
}

#[test]
fn host_second_drain_record_before_deadline_is_retained() {
    // The post-detach drain mirror: a straggler served
    // from the second drain loop before the stop bound
    // persists with a clean close.
    let mut host = DeadlineHost::fresh(vec![deadline_record()], vec![deadline_bound() - 1], true);
    let (session, events) = run_deadline("expiry-drain-keep", &mut host);
    assert_eq!(host.close_confirmed, DEADLINE_CLOSE_T);
    assert_eq!(host_fact_count(&events), 1);
    let admitted = row(&session, "ghcb-exceptions");
    assert_eq!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, Some(0));
}

#[test]
fn host_second_drain_record_past_deadline_is_not_retained() {
    // The post-detach drain mirror: a straggler served
    // from the second drain loop at the stop bound
    // drops, and the unproved cutoff degrades the row.
    let mut host = DeadlineHost::fresh(vec![deadline_record()], vec![deadline_bound()], true);
    let (session, events) = run_deadline("expiry-drain-late", &mut host);
    assert_eq!(host.close_confirmed, DEADLINE_CLOSE_T);
    assert_eq!(host_fact_count(&events), 0);
    let admitted = row(&session, "ghcb-exceptions");
    assert_ne!(admitted.status, "available");
    assert_eq!(admitted.quality[4].loss, None);
}

/// Notes the host calls and the ready line in one order.
struct LoggedHost {
    inner: FixtureHost,
    log: Rc<RefCell<Vec<String>>>,
}

impl HostKernel for LoggedHost {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }
    fn attach(&mut self) -> OpOut {
        self.log.borrow_mut().push("attach".to_string());
        self.inner.attach()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        self.log.borrow_mut().push("control".to_string());
        self.inner.control(value)
    }
    fn poll(&mut self, timeout_ms: i64) -> HostPoll {
        self.inner.poll(timeout_ms)
    }
    fn counters(&mut self) -> HostCounters {
        self.inner.counters()
    }
    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }
    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

struct ReadySink(Rc<RefCell<Vec<String>>>);

impl std::io::Write for ReadySink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .borrow_mut()
            .push(String::from_utf8_lossy(buf).into_owned());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn host_only_recording_prints_ready_after_it_opens() {
    let log = Rc::new(RefCell::new(Vec::new()));
    let out = scratch("ready").join("cap");
    let readiness = ghcb_ready();
    let mut collector = Collector::new(host_config(
        out.to_str().expect("utf-8"),
        HostLoader::Ghcb,
        &readiness.cell.clone(),
        &readiness.profile_id.clone(),
    ));
    collector.set_ready_out(Box::new(ReadySink(Rc::clone(&log))));
    let mut host = LoggedHost {
        inner: FixtureHost::new_relative(Vec::new(), vec![0u64; HOST_NATIVE_COUNTERS]),
        log: Rc::clone(&log),
    };
    let result = collector.run_with_host(
        &mut host,
        readiness,
        &mut ScriptClock { now_ns: 1_000_000 },
        &mut QuietSignal,
        &mut LiveWriter::new(),
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    let order = log.borrow();
    assert_eq!(order[..2], ["attach", "control"], "{order:?}");
    assert_eq!(
        order[2],
        format!("ready session={} start_ns=2000000\n", session.session_id),
        "{order:?}"
    );
}

/// A host channel whose attach takes 9.8 s.
struct SlowHost {
    inner: FixtureHost,
    time: Rc<Cell<u64>>,
    refuse_open: bool,
}

impl HostKernel for SlowHost {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        self.inner.prepare(control)
    }
    fn attach(&mut self) -> OpOut {
        self.time.set(self.time.get() + 9_800_000_000);
        self.inner.attach()
    }
    fn control(&mut self, value: &[u8]) -> OpOut {
        if self.refuse_open {
            return OpOut {
                ok: false,
                message: "scripted".to_string(),
            };
        }
        self.inner.control(value)
    }
    fn poll(&mut self, timeout_ms: i64) -> HostPoll {
        self.inner.poll(timeout_ms)
    }
    fn counters(&mut self) -> HostCounters {
        self.inner.counters()
    }
    fn detach(&mut self) -> OpOut {
        self.inner.detach()
    }
    fn close(&mut self) -> OpOut {
        self.inner.close()
    }
}

/// Records the clock at the moment the ready line is written.
struct StampSink(Rc<Cell<u64>>, Rc<Cell<u64>>);

impl std::io::Write for StampSink {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.1.set(self.0.get());
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_slow_host_attach_keeps_the_whole_duration() {
    let time = Rc::new(Cell::new(0));
    let ready = Rc::new(Cell::new(0));
    let out = scratch("slow").join("cap");
    let readiness = ghcb_ready();
    let mut config = host_config(
        out.to_str().expect("utf-8"),
        HostLoader::Ghcb,
        &readiness.cell.clone(),
        &readiness.profile_id.clone(),
    );
    config.duration_s = 10;
    let mut collector = Collector::new(config);
    collector.set_ready_out(Box::new(StampSink(Rc::clone(&time), Rc::clone(&ready))));
    let mut host = SlowHost {
        inner: FixtureHost::new_relative(Vec::new(), vec![0u64; HOST_NATIVE_COUNTERS]),
        time: Rc::clone(&time),
        refuse_open: false,
    };
    let result = collector.run_with_host(
        &mut host,
        readiness,
        &mut SharedClock(Rc::clone(&time)),
        &mut QuietSignal,
        &mut LiveWriter::new(),
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    let session = parse_session(&std::fs::read(out.join("session.json")).expect("session reads"))
        .expect("host session parses");
    let after = session.window_end_ns - ready.get();
    assert!(
        (10_000_000_000..10_500_000_000).contains(&after),
        "{after} ns after ready"
    );
}

#[test]
fn a_host_channel_that_fails_to_open_prints_no_ready() {
    let time = Rc::new(Cell::new(0));
    let ready = Rc::new(Cell::new(0));
    let out = scratch("refused").join("cap");
    let readiness = ghcb_ready();
    let mut collector = Collector::new(host_config(
        out.to_str().expect("utf-8"),
        HostLoader::Ghcb,
        &readiness.cell.clone(),
        &readiness.profile_id.clone(),
    ));
    collector.set_ready_out(Box::new(StampSink(Rc::clone(&time), Rc::clone(&ready))));
    let mut host = SlowHost {
        inner: FixtureHost::new_relative(Vec::new(), vec![0u64; HOST_NATIVE_COUNTERS]),
        time: Rc::clone(&time),
        refuse_open: true,
    };
    let result = collector.run_with_host(
        &mut host,
        readiness,
        &mut SharedClock(Rc::clone(&time)),
        &mut QuietSignal,
        &mut LiveWriter::new(),
    );
    assert_ne!(result.exit_code, 0);
    assert_eq!(ready.get(), 0, "no ready line: {}", result.diagnostic);
}
