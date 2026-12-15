// SPDX-License-Identifier: GPL-3.0-or-later
//! Host matrix contract: the source-by-cell truth table as
//! data, normalization drops, the host-only composition
//! matrix, and budget singularity.
//!
//! A host-only capture emits exactly four host coverage
//! rows, one per catalog host source: admitted sources
//! through the admitted builder; inapplicable sources as
//! `not_applicable`; undecided Hyper-V pairs as
//! `unavailable` with `lease-pending`. Normalization drops
//! off-matrix wire counted and never renders it. Mixing
//! host interfaces with any other capability refuses with
//! the frozen mixed-envelope diagnostic before admission,
//! attach, or output. Offline legs run unconditionally on
//! the build host; they never load, attach, or need
//! privileges.

use memveil::capture::budget::{BudgetLoader, evaluate_budget};
use memveil::capture::collector::{CollectorConfig, select_loaders};
use memveil::capture::host::{
    HostCapture, HostCloseHealth, HostLoader, HostReadiness, HostRuntimeEvidence,
    build_host_coverage, build_unavailable_host_coverage, normalize_host,
};
use memveil::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, WriterSource};
use memveil::capture::run::{RecordOptions, run_collector_with};
use memveil_ebpf_common::{
    Host, MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED, MV_HT_GHCB_USE, MV_HT_SOURCE_GHCB,
    MV_HT_SOURCE_TDX_CONVERSIONS, MV_HT_TDX_REQUEST,
};

fn snp_readiness() -> HostReadiness {
    HostReadiness {
        profile_id: "linux-7.0.14-x86-host-snp".to_string(),
        evidence_class: "admitted".to_string(),
        evidence: HostRuntimeEvidence::default(),
        cell: "sev-snp".to_string(),
        bin: "host-ghcb".to_string(),
        sources: vec!["ghcb-exceptions".to_string()],
        epoch: 9,
        asserted: false,
        birth_offset: 0,
        format_offsets: Vec::new(),
    }
}

fn clean_capture() -> HostCapture {
    HostCapture {
        transport_loss: false,
        detail_loss: Some(0),
        identity_clean: true,
        counters_read: true,
    }
}

fn clean_close() -> HostCloseHealth {
    HostCloseHealth {
        detach_ok: true,
        counters_stable: true,
        active_zero: true,
        accounted: true,
    }
}

#[test]
fn host_truth_table_admitted_sources_observe() {
    // Each applicable (source, cell) pair observes through
    // the admitted builder on a clean close: available with
    // complete detail and a proven-zero terminal.
    for (source, cell, profile, bin, sources) in [
        (
            "ghcb-exceptions",
            "sev-snp",
            "linux-7.0.14-x86-host-snp",
            "host-ghcb",
            vec!["ghcb-exceptions".to_string()],
        ),
        (
            "tdx-conversions",
            "tdx-standalone",
            "linux-7.0.14-x86-host-tdx",
            "host-tdx",
            vec!["tdx-conversions".to_string(), "tdx-ve-metadata".to_string()],
        ),
        (
            "tdx-ve-metadata",
            "tdx-standalone",
            "linux-7.0.14-x86-host-tdx",
            "host-tdx",
            vec!["tdx-conversions".to_string(), "tdx-ve-metadata".to_string()],
        ),
        (
            "vmbus-channels",
            "hyper-v",
            "linux-7.0.14-x86-host-hyperv-snp-paravisor",
            "host-vmbus",
            vec!["vmbus-channels".to_string()],
        ),
    ] {
        let readiness = HostReadiness {
            profile_id: profile.to_string(),
            cell: cell.to_string(),
            bin: bin.to_string(),
            sources,
            ..snp_readiness()
        };
        let row = build_host_coverage(
            source,
            &readiness,
            100,
            200,
            &clean_capture(),
            &clean_close(),
        );
        assert_eq!(row.source_id, source, "source {source}");
        assert_eq!(row.capability, "host-interfaces", "source {source}");
        assert_eq!(row.profile_id, profile, "source {source}");
        assert_eq!(row.platform_cell, cell, "source {source}");
        assert_eq!(row.status, "available", "source {source}");
        assert_eq!(row.reason, "none", "source {source}");
        assert_eq!(
            row.quality[0].status, "complete_for_scope",
            "source {source}"
        );
        assert_eq!(row.quality[0].loss, Some(0), "source {source}");
        assert_eq!(
            row.quality[4].status, "complete_for_scope",
            "source {source}"
        );
        assert_eq!(row.quality[4].loss, Some(0), "source {source}");
        row.validate().expect("admitted row validates");
    }
}

#[test]
fn host_truth_table_inapplicable_and_undecided_rows() {
    // Code-gated N/A pairs read not_applicable with the
    // platform reason; the three undecided Hyper-V pairs
    // read unavailable with lease-pending: never N/A, never
    // available, never zero.
    for (source, cell) in [
        ("ghcb-exceptions", "tdx-standalone"),
        ("tdx-conversions", "sev-snp"),
        ("tdx-ve-metadata", "sev-snp"),
        ("vmbus-channels", "sev-snp"),
        ("vmbus-channels", "tdx-standalone"),
    ] {
        let row = build_unavailable_host_coverage(
            source,
            "linux-7.0.14-x86-host-snp",
            cell,
            "not_applicable",
            "not-applicable-platform",
            100,
            200,
        );
        assert_eq!(row.status, "not_applicable", "source {source} cell {cell}");
        assert_eq!(
            row.reason, "not-applicable-platform",
            "source {source} cell {cell}"
        );
        row.validate().expect("N/A row validates");
    }
    for source in ["ghcb-exceptions", "tdx-conversions", "tdx-ve-metadata"] {
        let row = build_unavailable_host_coverage(
            source,
            "linux-7.0.14-x86-host-hyperv-snp-paravisor",
            "hyper-v",
            "unavailable",
            "lease-pending",
            100,
            200,
        );
        assert_eq!(row.status, "unavailable", "source {source}");
        assert_eq!(row.reason, "lease-pending", "source {source}");
        row.validate().expect("undecided row validates");
    }
}

#[test]
fn host_early_zero_settle_needs_close_proof() {
    // A host capture whose close proof fails renders
    // terminal None, never Some(0); the clean-close twin
    // renders Some(0) as the no-over-void control.
    let readiness = snp_readiness();
    for close in [
        HostCloseHealth {
            detach_ok: false,
            ..clean_close()
        },
        HostCloseHealth {
            counters_stable: false,
            ..clean_close()
        },
        HostCloseHealth {
            active_zero: false,
            ..clean_close()
        },
        HostCloseHealth {
            accounted: false,
            ..clean_close()
        },
    ] {
        let row = build_host_coverage(
            "ghcb-exceptions",
            &readiness,
            100,
            200,
            &clean_capture(),
            &close,
        );
        assert_eq!(row.status, "partial");
        assert_eq!(row.quality[4].loss, None);
    }
    let row = build_host_coverage(
        "ghcb-exceptions",
        &readiness,
        100,
        200,
        &clean_capture(),
        &clean_close(),
    );
    assert_eq!(row.quality[4].loss, Some(0));
}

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

#[test]
fn host_normalization_renders_matrix_wire() {
    // A valid matrix record renders its frozen fact: the
    // source's peer and namespace, the event-handler
    // caller, guest-monotonic interval, and the operation
    // and evidence handles.
    let readiness = HostReadiness {
        evidence: HostRuntimeEvidence {
            release: "9.9.9-test".to_string(),
            ..HostRuntimeEvidence::default()
        },
        ..snp_readiness()
    };
    let record = ghcb_record();
    let fact = normalize_host(&record, &readiness, 1).expect("matrix wire renders");
    assert_eq!(fact.source_id, "ghcb-exceptions");
    assert_eq!(fact.peer_class, "host-hypervisor");
    assert_eq!(fact.caller_class, "event-handler");
    assert_eq!(fact.direction, "guest-to-host");
    assert_eq!(fact.kind, "interface-use");
    assert_eq!(fact.semantics, "result");
    assert_eq!(fact.native_result, Some(0));
    assert_eq!(fact.epoch, 9);
    assert_eq!(fact.operation_id, "htop-9-5");
    assert_eq!(fact.evidence_id, "ht-9-1");
    assert_eq!(fact.generation, 1);
    assert_eq!(fact.clock_domain, "guest_monotonic_active");
    assert_eq!(fact.observed_start, 100);
    assert_eq!(fact.observed_end, 200);
    assert_eq!(fact.observed_uncertainty, 0);
    assert!(!fact.object_token.present);
}

#[test]
fn host_normalization_drops_off_matrix_wire() {
    // Off-matrix sources, foreign epochs, and undecodable
    // bytes drop counted (None): nothing renders under a
    // source outside the admitted set.
    let readiness = snp_readiness();
    let mut foreign_source = ghcb_record();
    foreign_source.source = MV_HT_SOURCE_TDX_CONVERSIONS;
    foreign_source.kind = MV_HT_TDX_REQUEST;
    assert!(normalize_host(&foreign_source, &readiness, 1).is_none());
    // The readiness carries the admitted capture epoch (9
    // here); a record from another window drops even when
    // every other field is valid.
    let mut foreign_epoch = ghcb_record();
    foreign_epoch.epoch = 10;
    assert!(normalize_host(&foreign_epoch, &readiness, 1).is_none());
}

struct MemWriter {
    lines: Vec<Vec<u8>>,
    finalized: bool,
    committed: u64,
    created: bool,
}

impl MemWriter {
    fn new() -> Self {
        Self {
            lines: Vec::new(),
            finalized: false,
            committed: 0,
            created: false,
        }
    }
}

impl WriterSource for MemWriter {
    fn create(&mut self, _path: &str, _budget: u64) -> CreateOut {
        self.created = true;
        CreateOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn append(&mut self, line: &[u8]) -> AppendOut {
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

    fn checkpoint(&mut self, _session: &[u8]) -> AppendOut {
        AppendOut {
            ok: true,
            kind: String::new(),
            message: String::new(),
        }
    }

    fn finalize(&mut self, _session: &[u8]) -> FinalOut {
        self.finalized = true;
        FinalOut {
            status: "finalized".to_string(),
            note: String::new(),
        }
    }

    fn abandon(&mut self) -> String {
        String::new()
    }

    fn discard(&mut self) {}

    fn committed_len(&self) -> u64 {
        self.committed
    }

    fn finalized_identity(&self) -> Vec<u64> {
        Vec::new()
    }
}

fn record_caps(capabilities: &str) -> (i64, String, String, String, bool) {
    let root = std::env::temp_dir().join(format!(
        "memveil-hmx-{}-{}",
        std::process::id(),
        capabilities.len()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    let out = root.join("out.jsonl");
    let opts = RecordOptions {
        output: out.to_str().expect("utf-8").to_string(),
        capabilities: capabilities.to_string(),
        ..Default::default()
    };
    let mut writer = MemWriter::new();
    let result = run_collector_with(root.to_str().expect("utf-8"), "profiles", opts, &mut writer);
    let touched = out.exists() || writer.created || !writer.lines.is_empty() || writer.finalized;
    let _ = std::fs::remove_dir_all(&root);
    (
        result.exit_code,
        result.diagnostic,
        result.fix,
        result.code,
        touched,
    )
}

#[test]
fn host_mixed_selections_refuse_atomically() {
    // Host interfaces with any other capability refuse with
    // the frozen mixed-envelope diagnostic before admission,
    // attach, or output: no output file, no writer touch.
    for capabilities in [
        "host-interfaces,attempt-trace",
        "attempt-trace,host-interfaces",
        "host-interfaces,conversion-journal",
        "conversion-journal,host-interfaces",
        "host-interfaces,object-lifetimes",
        "host-interfaces,census",
        "host-interfaces,dma-paths",
        "host-interfaces,shared-buffers",
        "host-interfaces,mapping-inventory",
        "host-interfaces,exposure-context",
    ] {
        let (exit, diagnostic, _fix, code, touched) = record_caps(capabilities);
        assert_eq!(exit, 3, "caps {capabilities}");
        assert_eq!(
            diagnostic,
            "host interfaces cannot record with other selections: mixed envelope unsupported",
            "caps {capabilities}"
        );
        assert_eq!(code, "mixed-envelope-unsupported", "caps {capabilities}");
        assert!(!touched, "caps {capabilities} touched output");
    }
}

#[test]
fn host_budget_singularity_selects_one_loader() {
    // Selection over every HostLoader variant yields at
    // most one host loader by construction; a set cell
    // with a set loader yields exactly its loader.
    for (loader, want) in [
        (HostLoader::None, None),
        (HostLoader::Ghcb, Some(BudgetLoader::HostGhcb)),
        (HostLoader::Tdx, Some(BudgetLoader::HostTdx)),
        (HostLoader::Vmbus, Some(BudgetLoader::HostVmbus)),
    ] {
        let cfg = CollectorConfig {
            host_loader: loader,
            host_cell: "sev-snp".to_string(),
            ..CollectorConfig::default()
        };
        let selected = select_loaders(&cfg);
        let host: Vec<BudgetLoader> = selected
            .into_iter()
            .filter(|loader| {
                matches!(
                    loader,
                    BudgetLoader::HostGhcb | BudgetLoader::HostTdx | BudgetLoader::HostVmbus
                )
            })
            .collect();
        assert!(host.len() <= 1, "loader {loader:?} selects {host:?}");
        assert_eq!(host.first().copied(), want, "loader {loader:?}");
    }
    // An empty cell disables the channel even with a set loader.
    let cfg = CollectorConfig {
        host_loader: HostLoader::Ghcb,
        ..CollectorConfig::default()
    };
    assert!(select_loaders(&cfg).is_empty());
    // The frozen charges flow through evaluation.
    let verdict = evaluate_budget(&[BudgetLoader::HostGhcb], 8);
    assert_eq!(verdict.total, 9044232 + 16 * 8);
    let verdict = evaluate_budget(&[BudgetLoader::HostTdx, BudgetLoader::HostVmbus], 8);
    assert_eq!(verdict.total, 9044228 + 8471496 + 8 * 8 + 8 * 8);
}
