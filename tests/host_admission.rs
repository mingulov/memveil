// SPDX-License-Identifier: GPL-3.0-or-later
//! Host admission contract: the frozen gate order over
//! discovered bindings and rebound evidence, plus discovery
//! parity and the record entry path.
//!
//! Gate 0 refuses unrequested selections internally; gate 1
//! enforces the 6.11 floor; gates 2-7 bind status,
//! architecture, page size, config, BTF, and object exactly;
//! gate 8 verifies the bin's hook inventory; gate 9 binds
//! the declared runtime technology; gate 10 binds the
//! declared peer topology; gate 11 runs the declared check.
//! Every refusal carries its frozen code and fix line, and
//! precedence follows gate order. Offline legs run
//! unconditionally on the build host; they never load,
//! attach, or need privileges.

use memveil::capture::host::{
    HostDispatch, HostHookDetail, HostHookVerdict, HostRuntimeEvidence, admit_host,
    fix_for_host_discovery, gather_host_evidence,
};
use memveil::capture::live::{AppendOut, CreateOut, FinalOut, GroupOut, WriterSource};
use memveil::capture::run::{RecordOptions, run_collector_with};
use memveil::model::host::{
    HOST_HOOKS_NOT_USABLE, HOST_PEER_TOPOLOGY_NOT_BOUND, HOST_PROFILE_NOT_ADMITTED,
    HOST_RUNTIME_TECHNOLOGY_NOT_BOUND, HostSelection,
};
use memveil::platform::evidence::HypervInfo;
use memveil::platform::host_profile::{
    HOST_CANDIDATE_ID, HOST_HYPERV_SNP_PARAVISOR_ID, HOST_LIVE_ID, HOST_SNP_ID, HOST_TDX_ID,
    HostDiscoveryFailure, HostProfileBinding, discover_host_binding, live_host_binding,
    parse_host_binding,
};

/// Frozen binding refusal (spelled literally so the pin
/// survives const renames).
const BINDING_CODE: &str = "host_profile_not_admitted";
/// Frozen runtime refusal.
const RUNTIME_CODE: &str = "host_runtime_technology_not_bound";
/// Frozen topology refusal.
const TOPOLOGY_CODE: &str = "host_peer_topology_not_bound";

fn host_only() -> HostSelection {
    HostSelection { host: true }
}

fn absent_hyperv() -> HypervInfo {
    HypervInfo {
        present: "absent".to_string(),
        isolation: "unknown".to_string(),
        paravisor: "unknown".to_string(),
        asserted: false,
        isolation_stated: false,
        conflict: String::new(),
    }
}

fn present_hyperv(paravisor: &str) -> HypervInfo {
    HypervInfo {
        present: "present".to_string(),
        isolation: "snp".to_string(),
        paravisor: paravisor.to_string(),
        asserted: true,
        isolation_stated: false,
        conflict: String::new(),
    }
}

fn ok_inventory(bin: &str) -> Vec<HostHookVerdict> {
    let hooks: &[&str] = match bin {
        "host-ghcb" => &["fentry/sev_es_ghcb_hv_call", "fexit/sev_es_ghcb_hv_call"],
        "host-tdx" => &[
            "fentry/tdx_enc_status_change_prepare",
            "fexit/tdx_enc_status_change_prepare",
            "fentry/tdx_enc_status_change_finish",
            "fexit/tdx_enc_status_change_finish",
            "fexit/tdx_handle_virt_exception",
        ],
        _ => &[
            "hyperv:vmbus_onoffer",
            "hyperv:vmbus_onoffer_rescind",
            "hyperv:vmbus_open",
            "hyperv:vmbus_onopen_result",
            "hyperv:vmbus_close_internal",
            "hyperv:vmbus_release_relid",
            "hyperv:vmbus_establish_gpadl_header",
            "hyperv:vmbus_establish_gpadl_body",
            "hyperv:vmbus_ongpadl_created",
            "hyperv:vmbus_teardown_gpadl",
            "hyperv:vmbus_ongpadl_torndown",
            "hyperv:vmbus_negotiate_version",
            "hyperv:vmbus_onversion_response",
            "hyperv:vmbus_request_offers",
            "hyperv:vmbus_send_modifychannel",
            "hyperv:vmbus_onmodifychannel_response",
            "hyperv:vmbus_send_tl_connect_request",
        ],
    };
    hooks
        .iter()
        .map(|hook| HostHookVerdict {
            hook: hook.to_string(),
            ok: true,
            detail: HostHookDetail::Ok,
        })
        .collect()
}

/// One exactly-rebound SNP pair: the production id, admitted
/// status, matching legs, SNP runtime evidence on a
/// Hyper-V-absent host, and a verified hook inventory.
fn bound_pair() -> (HostProfileBinding, HostRuntimeEvidence) {
    let binding = HostProfileBinding {
        document_source: String::new(),
        profile_id: HOST_SNP_ID.to_string(),
        status: "admitted".to_string(),
        evidence_class: "admitted".to_string(),
        required_technology: "snp".to_string(),
        required_topology: String::new(),
        architecture: "x86_64".to_string(),
        page_size: 4096,
        config_sha256: "aa".to_string(),
        btf_sha256: "bb".to_string(),
        object_sha256: "cc".to_string(),
        host_bin: "host-ghcb".to_string(),
        host_sources: vec!["ghcb-exceptions".to_string()],
    };
    let evidence = HostRuntimeEvidence {
        document_source: String::new(),
        release: "9.9.9-test".to_string(),
        architecture: "x86_64".to_string(),
        page_size: 4096,
        config_sha256: "aa".to_string(),
        btf_sha256: "bb".to_string(),
        object_sha256: "cc".to_string(),
        guest_tech: "snp".to_string(),
        guest_conflict: String::new(),
        guest_fix: String::new(),
        guest_asserted: false,
        hyperv: absent_hyperv(),
        hook_inventory: ok_inventory("host-ghcb"),
        live_hooks: None,
    };
    (binding, evidence)
}

/// The built-in SNP binding with live checks passed, below the old floor.
fn live_pair() -> (HostProfileBinding, HostRuntimeEvidence) {
    let binding = live_host_binding("cc".to_string());
    let mut evidence = bound_pair().1;
    evidence.release = "5.14.0-test".to_string();
    evidence.config_sha256 = String::new();
    evidence.btf_sha256 = String::new();
    evidence.live_hooks = Some(Ok(()));
    (binding, evidence)
}

fn refusal(binding: &HostProfileBinding, evidence: &HostRuntimeEvidence) -> (String, String) {
    match admit_host(host_only(), binding, evidence) {
        HostDispatch::Refused(refusal) => (refusal.reason, refusal.fix),
        HostDispatch::Ready(_) => ("ready".to_string(), String::new()),
    }
}

#[test]
fn built_in_binding_admits_on_live_checks_alone() {
    // No config or BTF hash and no version floor: the live checks decide.
    let (binding, evidence) = live_pair();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Ready(ready) => assert_eq!(ready.profile_id, HOST_LIVE_ID),
        HostDispatch::Refused(refusal) => panic!("refused: {}", refusal.fix),
    }
}

#[test]
fn built_in_binding_refuses_each_failed_live_leg() {
    let (binding, good) = live_pair();
    let mut evidence = good.clone();
    evidence.live_hooks = Some(Err("sev_es_ghcb_hv_call: gone".to_string()));
    assert_eq!(
        refusal(&binding, &evidence),
        (
            HOST_HOOKS_NOT_USABLE.to_string(),
            "sev_es_ghcb_hv_call: gone".to_string()
        )
    );
    evidence.live_hooks = None;
    assert_eq!(refusal(&binding, &evidence).0, HOST_HOOKS_NOT_USABLE);
    let mut evidence = good.clone();
    evidence.object_sha256 = "other".to_string();
    assert_eq!(refusal(&binding, &evidence).0, BINDING_CODE);
    for (tech, word) in [("ordinary", "found: ordinary"), ("tdx", "found: tdx")] {
        let mut evidence = good.clone();
        evidence.guest_tech = tech.to_string();
        let (code, fix) = refusal(&binding, &evidence);
        assert_eq!(code, RUNTIME_CODE, "{tech}");
        assert!(
            fix.starts_with("needs an identified SEV-SNP guest"),
            "{fix}"
        );
        assert!(fix.contains(word), "{fix}");
    }
    // Root cannot settle a contradiction: the refusal names it.
    let mut evidence = good.clone();
    evidence.guest_tech = "unknown".to_string();
    evidence.guest_conflict = "load the sev-guest module".to_string();
    evidence.guest_fix = evidence.guest_conflict.clone();
    assert_eq!(
        refusal(&binding, &evidence).1,
        "needs an identified SEV-SNP guest (found: unknown; load the sev-guest module)"
    );
    let mut evidence = good;
    evidence.hyperv = present_hyperv("present");
    assert_eq!(refusal(&binding, &evidence).0, TOPOLOGY_CODE);
}

#[test]
fn an_unknown_guest_is_told_to_use_sudo_only_where_it_helps() {
    let (binding, good) = live_pair();
    let fix = |root: &str| {
        let found = gather_host_evidence(root, None, &binding);
        assert!(["", "unknown"].contains(&&*found.guest_tech), "{root}");
        let evidence = HostRuntimeEvidence {
            guest_tech: found.guest_tech,
            guest_conflict: found.guest_conflict,
            guest_fix: found.guest_fix,
            hyperv: found.hyperv,
            ..good.clone()
        };
        let (code, fix) = refusal(&binding, &evidence);
        assert_eq!(code, RUNTIME_CODE, "{root}");
        fix
    };
    let flag = fix(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/gate/cc-sev-nonode"
    ));
    assert!(flag.contains("cpu flag sev"), "{flag}");
    assert!(!flag.contains("sudo"), "{flag}");
    let denied = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/capabilities/denied-guest-node"
    );
    for root in [denied, "/nonexistent"] {
        let fix = fix(root);
        assert!(fix.contains("run as root (sudo)"), "{root}: {fix}");
    }
}

#[test]
fn named_snp_profile_still_needs_its_hashes() {
    // Live checks passing does not stand in for a named profile's bindings.
    let (binding, mut evidence) = bound_pair();
    evidence.live_hooks = Some(Ok(()));
    evidence.config_sha256 = "other".to_string();
    assert_eq!(refusal(&binding, &evidence).0, BINDING_CODE);
}

#[test]
fn host_codes_pin_frozen_spellings() {
    assert_eq!(HOST_PROFILE_NOT_ADMITTED, BINDING_CODE);
    assert_eq!(HOST_RUNTIME_TECHNOLOGY_NOT_BOUND, RUNTIME_CODE);
    assert_eq!(HOST_PEER_TOPOLOGY_NOT_BOUND, TOPOLOGY_CODE);
}

#[test]
fn host_gate_zero_refuses_unrequested() {
    // An unrequested selection refuses internally, mirroring
    // the journal gate: no catalog row rides it.
    let (binding, evidence) = bound_pair();
    match admit_host(HostSelection { host: false }, &binding, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.exit_code, 3);
            assert_eq!(refusal.reason, "host_not_requested");
            assert_eq!(refusal.fix, "request host-interfaces to use host admission");
        }
        HostDispatch::Ready(_) => panic!("unrequested host selection admitted"),
    }
}

#[test]
fn host_release_alone_never_refuses() {
    // The binding and the live checks decide; a release string,
    // even an unparseable one, is never a gate.
    let (binding, _) = bound_pair();
    for release in [
        "5.14.0-775.el9.x86_64",
        "5.15.0",
        "6.10.14",
        "6.11.0",
        "7.2.13",
        "",
        "bogus",
    ] {
        let mut evidence = bound_pair().1;
        evidence.release = release.to_string();
        assert!(
            matches!(
                admit_host(host_only(), &binding, &evidence),
                HostDispatch::Ready(_)
            ),
            "release {release:?} refused by its version"
        );
    }
}

#[test]
fn host_gate_two_refuses_provisional_and_status() {
    // The provisional id never admits whatever its document
    // declares, and any non-admitted status refuses with the
    // status fix.
    let (_, evidence) = bound_pair();
    let mut provisional = bound_pair().0;
    provisional.profile_id = HOST_CANDIDATE_ID.to_string();
    provisional.status = "admitted".to_string();
    match admit_host(host_only(), &provisional, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, BINDING_CODE);
            assert_eq!(refusal.fix, "profile is not admitted for this host");
        }
        HostDispatch::Ready(_) => panic!("provisional id admitted"),
    }
    let mut unadmitted = bound_pair().0;
    unadmitted.status = "unadmitted".to_string();
    match admit_host(host_only(), &unadmitted, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, BINDING_CODE);
            assert_eq!(refusal.fix, "profile is not admitted for this host");
        }
        HostDispatch::Ready(_) => panic!("unadmitted status admitted"),
    }
}

#[test]
fn host_binding_legs_refuse_alone_with_frozen_fixes() {
    // Each of gates 3-7 refuses alone with its frozen fix
    // when every other leg matches.
    let legs: Vec<(&str, &str)> = vec![
        (
            "architecture",
            "host architecture is not bound by the profile",
        ),
        ("page", "host page size is not bound by the profile"),
        (
            "config",
            "config binding mismatch: the profile does not bind this host",
        ),
        (
            "btf",
            "btf binding mismatch: the profile does not bind this host",
        ),
        (
            "object",
            "object binding mismatch: the profile does not bind this object",
        ),
    ];
    for (leg, fix) in legs {
        let (binding, mut evidence) = bound_pair();
        match leg {
            "architecture" => evidence.architecture = "aarch64".to_string(),
            "page" => evidence.page_size = 8192,
            "config" => evidence.config_sha256 = "zz".to_string(),
            "btf" => evidence.btf_sha256 = "zz".to_string(),
            "object" => evidence.object_sha256 = "zz".to_string(),
            _ => unreachable!(),
        }
        match admit_host(host_only(), &binding, &evidence) {
            HostDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, BINDING_CODE, "leg {leg}");
                assert_eq!(refusal.fix, fix, "leg {leg}");
            }
            HostDispatch::Ready(_) => panic!("leg {leg} mismatch admitted"),
        }
    }
    // Null bindings never wildcard, on either side.
    let (mut binding, evidence) = bound_pair();
    binding.config_sha256 = String::new();
    assert!(matches!(
        admit_host(host_only(), &binding, &evidence),
        HostDispatch::Refused(_)
    ));
}

#[test]
fn host_gate_precedence_follows_gate_order() {
    // A binding mismatch reports the binding code even when
    // the runtime leg would also fail; a runtime mismatch
    // reports the runtime code even when the topology leg
    // would also fail.
    let (mut binding, mut evidence) = bound_pair();
    binding.config_sha256 = "zz".to_string();
    evidence.guest_tech = "ordinary".to_string();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => assert_eq!(refusal.reason, BINDING_CODE),
        HostDispatch::Ready(_) => panic!("double failure admitted"),
    }
    let (binding, mut evidence) = bound_pair();
    evidence.guest_tech = "ordinary".to_string();
    evidence.hyperv = present_hyperv("present");
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => assert_eq!(refusal.reason, RUNTIME_CODE),
        HostDispatch::Ready(_) => panic!("double failure admitted"),
    }
}

#[test]
fn host_hook_leg_triages_five_details() {
    // BTF lookup error, absent function, prototype
    // mismatch, absent mandatory format, and field drift
    // each refuse binding with their distinct frozen fix:
    // lookup error never reads as true absence.
    let (binding, _) = bound_pair();
    let first = "sev_es_ghcb_hv_call";
    for (detail, fix) in [
        (
            HostHookDetail::LookupError,
            format!("hook {first} is not bound by the profile"),
        ),
        (
            HostHookDetail::Absent,
            format!("hook {first} is not bound by the profile"),
        ),
        (
            HostHookDetail::PrototypeMismatch,
            format!("hook {first} signature is not bound by the profile"),
        ),
        (
            HostHookDetail::FormatAbsent,
            format!("hook {first} is not bound by the profile"),
        ),
        (
            HostHookDetail::FieldDrift,
            format!("hook {first} format is not bound by the profile"),
        ),
    ] {
        let mut evidence = bound_pair().1;
        evidence.hook_inventory = vec![HostHookVerdict {
            hook: format!("fentry/{first}"),
            ok: false,
            detail,
        }];
        match admit_host(host_only(), &binding, &evidence) {
            HostDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, BINDING_CODE, "detail {detail:?}");
                assert_eq!(refusal.fix, fix, "detail {detail:?}");
            }
            HostDispatch::Ready(_) => panic!("failed hook {detail:?} admitted"),
        }
    }
}

#[test]
fn host_hook_leg_refuses_incomplete_inventory() {
    // A valid bin with an empty hand-built inventory
    // refuses on its first mandatory hook with the
    // absent-hook fix; a partial inventory whose
    // present entries all pass still refuses on its
    // first missing hook. The full-inventory positive
    // is the exact-rebind admission below.
    let (binding, mut evidence) = bound_pair();
    evidence.hook_inventory = Vec::new();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, BINDING_CODE);
            assert_eq!(
                refusal.fix,
                "hook sev_es_ghcb_hv_call is not bound by the profile"
            );
        }
        HostDispatch::Ready(_) => panic!("empty inventory admitted"),
    }
    let mut evidence = bound_pair().1;
    evidence.hook_inventory = vec![HostHookVerdict {
        hook: "fentry/sev_es_ghcb_hv_call".to_string(),
        ok: true,
        detail: HostHookDetail::Ok,
    }];
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, BINDING_CODE);
            assert_eq!(
                refusal.fix,
                "hook sev_es_ghcb_hv_call is not bound by the profile"
            );
        }
        HostDispatch::Ready(_) => panic!("partial inventory admitted"),
    }
}

#[test]
fn host_asserted_bit_ors_both_axes() {
    // Readiness asserts when either evidence axis
    // asserts: the guest axis alone, the Hyper-V axis
    // alone (its paravisor Ready twin), and neither.
    let (binding, mut evidence) = bound_pair();
    evidence.guest_asserted = true;
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Ready(ready) => assert!(ready.asserted),
        HostDispatch::Refused(refusal) => {
            panic!("guest-asserted pair refused: {}", refusal.fix)
        }
    }
    let mut paravisor = bound_pair().0;
    paravisor.profile_id = HOST_HYPERV_SNP_PARAVISOR_ID.to_string();
    paravisor.required_topology = "hyperv-paravisor".to_string();
    paravisor.host_bin = "host-vmbus".to_string();
    paravisor.host_sources = vec!["vmbus-channels".to_string()];
    let mut evidence = bound_pair().1;
    evidence.hyperv = present_hyperv("present");
    evidence.hook_inventory = ok_inventory("host-vmbus");
    match admit_host(host_only(), &paravisor, &evidence) {
        HostDispatch::Ready(ready) => assert!(ready.asserted),
        HostDispatch::Refused(refusal) => {
            panic!("hyperv-asserted pair refused: {}", refusal.fix)
        }
    }
    let (binding, evidence) = bound_pair();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Ready(ready) => assert!(!ready.asserted),
        HostDispatch::Refused(refusal) => {
            panic!("unasserted pair refused: {}", refusal.fix)
        }
    }
}

#[test]
fn host_runtime_leg_binds_declared_technology() {
    // The same image under the wrong technology refuses at
    // gate 9 even when gates 1-8 match; SNP evidence never
    // satisfies a TDX binding and the mirror holds; an
    // undeclared technology refuses instead of skipping.
    let (binding, mut evidence) = bound_pair();
    evidence.guest_tech = "ordinary".to_string();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, RUNTIME_CODE);
            assert_eq!(
                refusal.fix,
                "snp runtime evidence is not bound by the profile"
            );
        }
        HostDispatch::Ready(_) => panic!("wrong-technology image admitted"),
    }
    let mut tdx_binding = bound_pair().0;
    tdx_binding.profile_id = HOST_TDX_ID.to_string();
    tdx_binding.required_technology = "tdx".to_string();
    tdx_binding.host_bin = "host-tdx".to_string();
    tdx_binding.host_sources = vec!["tdx-conversions".to_string(), "tdx-ve-metadata".to_string()];
    let mut evidence = bound_pair().1;
    evidence.hook_inventory = ok_inventory("host-tdx");
    match admit_host(host_only(), &tdx_binding, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, RUNTIME_CODE);
            assert_eq!(
                refusal.fix,
                "tdx runtime evidence is not bound by the profile"
            );
        }
        HostDispatch::Ready(_) => panic!("SNP evidence satisfied a TDX binding"),
    }
    let mut tdx_evidence = bound_pair().1;
    tdx_evidence.guest_tech = "tdx".to_string();
    match admit_host(host_only(), &binding, &tdx_evidence) {
        HostDispatch::Refused(refusal) => assert_eq!(refusal.reason, RUNTIME_CODE),
        HostDispatch::Ready(_) => panic!("TDX evidence satisfied an SNP binding"),
    }
    let mut undeclared = bound_pair().0;
    undeclared.required_technology = String::new();
    match admit_host(host_only(), &undeclared, &bound_pair().1) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, RUNTIME_CODE);
            assert_eq!(
                refusal.fix,
                "no runtime technology is declared by the profile"
            );
        }
        HostDispatch::Ready(_) => panic!("undeclared technology admitted"),
    }
}

#[test]
fn host_topology_leg_binds_declared_peer() {
    // Unknown peers refuse before any allocation; Hyper-V
    // presence under a standalone binding refuses (never
    // the standalone cell); mismatched topologies refuse;
    // exact matches admit.
    let (binding, mut evidence) = bound_pair();
    evidence.hyperv = present_hyperv("present");
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => {
            assert_eq!(refusal.reason, TOPOLOGY_CODE);
            assert_eq!(refusal.fix, "peer topology is not bound by the profile");
        }
        HostDispatch::Ready(_) => panic!("Hyper-V presence admitted under a standalone binding"),
    }
    evidence.hyperv = HypervInfo::default();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => assert_eq!(refusal.reason, TOPOLOGY_CODE),
        HostDispatch::Ready(_) => panic!("unknown peer admitted"),
    }
    let mut paravisor = bound_pair().0;
    paravisor.profile_id = HOST_HYPERV_SNP_PARAVISOR_ID.to_string();
    paravisor.required_topology = "hyperv-paravisor".to_string();
    paravisor.host_bin = "host-vmbus".to_string();
    paravisor.host_sources = vec!["vmbus-channels".to_string()];
    let mut evidence = bound_pair().1;
    evidence.hyperv = present_hyperv("absent");
    evidence.hook_inventory = ok_inventory("host-vmbus");
    match admit_host(host_only(), &paravisor, &evidence) {
        HostDispatch::Refused(refusal) => assert_eq!(refusal.reason, TOPOLOGY_CODE),
        HostDispatch::Ready(_) => panic!("host topology admitted under a paravisor binding"),
    }
    evidence.hyperv = present_hyperv("present");
    match admit_host(host_only(), &paravisor, &evidence) {
        HostDispatch::Ready(ready) => {
            assert_eq!(ready.profile_id, HOST_HYPERV_SNP_PARAVISOR_ID);
            assert_eq!(ready.cell, "hyper-v");
            assert_eq!(ready.bin, "host-vmbus");
        }
        HostDispatch::Refused(refusal) => {
            panic!("matching paravisor binding refused: {}", refusal.fix)
        }
    }
}

#[test]
fn host_exact_rebind_admits_with_readiness() {
    // The exactly-rebound pair admits with its full
    // readiness: profile, cell, bin, sources, and the
    // unasserted bit.
    let (binding, evidence) = bound_pair();
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Ready(ready) => {
            assert_eq!(ready.profile_id, HOST_SNP_ID);
            assert_eq!(ready.evidence_class, "admitted");
            assert_eq!(ready.cell, "sev-snp");
            assert_eq!(ready.bin, "host-ghcb");
            assert_eq!(ready.sources, vec!["ghcb-exceptions".to_string()]);
            assert!(!ready.asserted);
        }
        HostDispatch::Refused(refusal) => {
            panic!("exact rebind refused: {} / {}", refusal.reason, refusal.fix)
        }
    }
}

#[test]
fn host_discovery_fix_lines_pin() {
    assert_eq!(
        fix_for_host_discovery(HostDiscoveryFailure::Unavailable),
        "candidate profile unavailable for this host"
    );
    assert_eq!(
        fix_for_host_discovery(HostDiscoveryFailure::Invalid),
        "candidate profile is invalid"
    );
}

fn scratch(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("memveil-hadm-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch");
    root
}

fn candidate_doc(id: &str, status: &str, class: &str, extra: &str, hooks: &str) -> String {
    format!(
        "{{\"contract\": \"memveil-host-profile/1\", \"profile_id\": \"{id}\", \
         \"status\": \"{status}\", \"evidence_class\": \"{class}\", \
         \"linux_commit\": \"458c6079fc1d41d564c37679c8ace02cd83ee817\", \
         \"architecture\": \"x86_64\", \"page_size\": \"4096\", \
         \"transient_key\": {{\"fields\": [\"a\"], \"helper\": \"h\", \
         \"btf_field\": \"b\", \"read\": \"r\", \"persistence\": \"p\", \"loss_rule\": \"l\"}}, \
         \"source_files\": [], \"config_sha256\": null, \"btf_sha256\": null, \
         \"object_sha256\": null, \"required_config\": [], \
         \"required_btf\": \"prose\", \"hooks\": [{hooks}], \
         \"native_result\": \"prose\", \"effect\": \"request_only\", \
         \"admission_required\": []{extra}}}"
    )
}

fn snp_doc() -> String {
    candidate_doc(
        HOST_SNP_ID,
        "admitted",
        "admitted",
        ", \"runtime_technology\": \"snp\", \"host_bin\": \"host-ghcb\", \
         \"host_sources\": [\"ghcb-exceptions\"]",
        "\"fentry/sev_es_ghcb_hv_call\", \"fexit/sev_es_ghcb_hv_call\"",
    )
}

#[test]
fn host_discovery_parity_default_by_id_by_path() {
    // No explicit selection resolves the provisional
    // default; a known id resolves its own file; any other
    // value resolves verbatim as a path; a misplaced valid
    // document fails closed.
    let root = scratch("discover");
    let lane = root.join("host-candidates");
    std::fs::create_dir_all(&lane).expect("lane");
    let provisional = candidate_doc(
        HOST_CANDIDATE_ID,
        "unadmitted",
        "source_reviewed_provisional",
        "",
        "",
    );
    std::fs::write(lane.join(format!("{HOST_CANDIDATE_ID}.json")), &provisional)
        .expect("provisional");
    std::fs::write(lane.join(format!("{HOST_SNP_ID}.json")), snp_doc()).expect("snp");
    let dir = root.to_str().expect("utf-8");
    let default = discover_host_binding(dir, "", false).expect("default discovers");
    assert_eq!(default.profile_id, HOST_CANDIDATE_ID);
    let by_id = discover_host_binding(dir, HOST_SNP_ID, true).expect("by-id discovers");
    assert_eq!(by_id.profile_id, HOST_SNP_ID);
    assert_eq!(by_id.required_technology, "snp");
    let foreign = root.join("foreign.json");
    std::fs::write(&foreign, snp_doc()).expect("foreign");
    let by_path = discover_host_binding(dir, foreign.to_str().expect("utf-8"), true)
        .expect("by-path discovers");
    assert_eq!(by_path.profile_id, HOST_SNP_ID);
    // A misplaced valid document (the SNP body under the
    // provisional name) fails closed on by-id selection.
    std::fs::write(lane.join(format!("{HOST_CANDIDATE_ID}.json")), snp_doc()).expect("misplaced");
    assert_eq!(
        discover_host_binding(dir, HOST_CANDIDATE_ID, true),
        Err(HostDiscoveryFailure::Invalid)
    );
    assert_eq!(
        parse_host_binding(b"not json"),
        Err(HostDiscoveryFailure::Invalid)
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn host_gather_degrades_to_empty() {
    // An unreadable root degrades every leg to empty, which
    // refuses; the Hyper-V verdict reads all-unknown, never
    // a fabricated absent.
    let binding = bound_pair().0;
    let evidence = gather_host_evidence("/no-such-memveil-root", None, &binding);
    assert!(evidence.release.is_empty());
    assert!(evidence.config_sha256.is_empty());
    assert!(evidence.btf_sha256.is_empty());
    assert!(evidence.object_sha256.is_empty());
    assert!(evidence.guest_tech.is_empty());
    assert_eq!(evidence.hyperv, HypervInfo::default());
    match admit_host(host_only(), &binding, &evidence) {
        HostDispatch::Refused(refusal) => assert_eq!(refusal.reason, BINDING_CODE),
        HostDispatch::Ready(_) => panic!("empty evidence admitted"),
    }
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

#[test]
fn host_record_entry_refuses_through_host_admission() {
    // With no selector the built-in binding checks the
    // running kernel (this root has no BTF); naming the
    // provisional profile refuses with the binding code.
    // Both refusals precede attach and output creation.
    for (profile, want) in [
        ("", "host_hooks_not_usable"),
        (HOST_CANDIDATE_ID, BINDING_CODE),
    ] {
        let root = scratch("entry");
        let out = root.join("out.jsonl");
        let opts = RecordOptions {
            output: out.to_str().expect("utf-8").to_string(),
            capabilities: "host-interfaces".to_string(),
            profile: profile.to_string(),
            has_profile: !profile.is_empty(),
            ..Default::default()
        };
        let mut writer = MemWriter::new();
        let result =
            run_collector_with(root.to_str().expect("utf-8"), "profiles", opts, &mut writer);
        assert_eq!(result.exit_code, 3, "{}", result.diagnostic);
        assert_eq!(result.diagnostic, want, "{}", result.fix);
        assert!(!out.exists());
        assert!(!writer.created);
        assert!(writer.lines.is_empty());
        assert!(!writer.finalized);
        let _ = std::fs::remove_dir_all(&root);
    }
}
