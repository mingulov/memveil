// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-interfaces producer: admission, evidence gather,
//! normalization, and coverage builders for the four catalog
//! host sources (`ghcb-exceptions`, `tdx-conversions`,
//! `tdx-ve-metadata`, `vmbus-channels`).
//!
//! [`admit_host`] is pure: a capability selection, one
//! discovered profile binding, and one rebound evidence set
//! decide attachment readiness or a typed refusal. It
//! performs no I/O, consults no registry, and honors no
//! override. Readiness means an attach attempt may proceed,
//! never qualification.
//!
//! The refusal keeps one documented form: the bare frozen
//! diagnostic plus a fix line naming the failed gate. No
//! hashes, paths, or lengths leak into either line.

use super::collector::EXIT_REFUSAL;
use super::lifetimes::resolve_birth_offset;
use crate::bpf::attach::{
    AttachKind, AttachSpec, host_ghcb_specs, host_tdx_specs, host_vmbus_specs,
};
use crate::bpf::maps::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF};
use crate::bpf::poll::open_consumer;
use crate::model::exposure::{
    ChannelQuality, CoverageSource, ExposureFact, ExposureObject, Maybe, Uncertainty,
    example_quality,
};
use crate::model::host::{
    HOST_HOOKS_NOT_USABLE, HOST_PEER_TOPOLOGY_NOT_BOUND, HOST_PROFILE_NOT_ADMITTED,
    HOST_RUNTIME_TECHNOLOGY_NOT_BOUND, HOST_STATUS_ADMITTED, HostSelection, host_admission,
};
use crate::model::session::MAX_OBJECT_STATE_EVIDENCE;
use crate::platform::artifact_files::join_root;
use crate::platform::btf::{read_btf_func_sig, resolve_btf_member};
use crate::platform::evidence::{
    GuestInfo, HypervInfo, detect_environment, guest_conflict_detail,
    platform_cell_for_environment, topology_matches, unknown_guest_fix, unknown_guest_hint,
};
use crate::platform::hash::sha256_hex;
use crate::platform::host_profile::{
    HOST_CANDIDATE_ID, HOST_LIVE_ID, HostDiscoveryFailure, HostProfileBinding,
    discover_host_binding, live_host_binding,
};
use crate::platform::live_hooks::{LiveHook, check_live_hooks};
use crate::platform::narrow::MAX_NARROW_FORMAT_BYTES;
use crate::platform::narrow::{MAX_NARROW_BTF_BYTES, read_live_config};
use crate::platform::outcome::OpOut;
use crate::platform::profiles::frozen_sig_matches;
use crate::platform::reader::read_evidence;
use crate::platform::reader::{EvidenceReader, open_evidence_reader, read_host_file};
use crate::platform::runtime::embedded_object;
use crate::platform::tracefs::TracefsProbe;
use crate::platform::tracefs::{probe_tracefs, tracefs_translate};
use aya::maps::{Array, Map, MapData, RingBuf};
use aya::programs::fentry::FEntryLinkId;
use aya::programs::fexit::FExitLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya::programs::{FEntry, FExit, TracePoint};
use aya::{Btf, Ebpf, EbpfLoader};
use memveil_ebpf_common::mv_ht_vb_field_offset_usable;
use memveil_ebpf_common::{
    Host, MV_HT_GHCB_USE, MV_HT_SOURCE_GHCB, MV_HT_SOURCE_TDX_CONVERSIONS, MV_HT_SOURCE_TDX_VE,
    MV_HT_SOURCE_VMBUS, MV_HT_TDX_REQUEST, MV_HT_TDX_RESULT, MV_HT_VE_OBSERVE, MV_HT_VMBUS_CLOSE,
    MV_HT_VMBUS_GPADL_BODY, MV_HT_VMBUS_GPADL_CREATED, MV_HT_VMBUS_GPADL_HEADER,
    MV_HT_VMBUS_GPADL_TEARDOWN, MV_HT_VMBUS_GPADL_TORNDOWN, MV_HT_VMBUS_OBSERVE, MV_HT_VMBUS_OFFER,
    MV_HT_VMBUS_OPEN, MV_HT_VMBUS_OPEN_RESULT, MV_HT_VMBUS_RELEASE, MV_HT_VMBUS_RESCIND,
};
use memveil_ebpf_common::{decode_host, encode_host};
use std::collections::{BTreeMap, HashSet};
use std::time::{Duration, Instant};

/// Catalog capability this producer serves.
pub const HOST_CAPABILITY: &str = "host-interfaces";
/// Capture phase of the producer.
pub const HOST_PHASE: &str = "observed";

/// The one host loader a capture admits, by construction.
///
/// A capture names at most one variant: two host loaders in
/// one capture are unconstructible, not asserted away.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HostLoader {
    /// No host loader selected.
    #[default]
    None,
    /// The GHCB pairing bin (`host-ghcb`).
    Ghcb,
    /// The TDX pairing bin (`host-tdx`).
    Tdx,
    /// The VMBus tracepoint bin (`host-vmbus`).
    Vmbus,
}

/// One hook-inventory verdict: the frozen hook string, whether
/// it verified, and the distinguishing detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHookVerdict {
    /// Frozen hook string (`fentry/...`, `fexit/...`, or `hyperv:...`).
    pub hook: String,
    /// True when the hook verified on the admitted image.
    pub ok: bool,
    /// The distinguishing detail.
    pub detail: HostHookDetail,
}

/// Hook-inventory detail: lookup error, absence, prototype
/// mismatch, and the tracepoint pair are never conflated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostHookDetail {
    /// The hook verified.
    Ok,
    /// The BTF lookup itself failed.
    LookupError,
    /// No BTF function (or no mandatory tracepoint format).
    Absent,
    /// The BTF prototype differs from the frozen spelling.
    PrototypeMismatch,
    /// A mandatory tracepoint has no tracefs format.
    FormatAbsent,
    /// A mandatory read field drifted in size or sign.
    FieldDrift,
}

/// Runtime evidence rebound at dispatch time.
///
/// Every leg is observed, never declared: empty strings and a
/// zero page size mean unobservable, and any unobservable leg
/// refuses. The release is recorded for the oracle and gates
/// nothing; the profile binds
/// no release string, so it never profile-matches. The guest
/// verdict binds the declared runtime technology; the
/// Hyper-V verdict binds the declared peer topology; the
/// hook inventory binds the bin's mandatory hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostRuntimeEvidence {
    /// Where the named profile came from and its digest; "" when none was named.
    pub document_source: String,
    /// Live kernel release (recorded, never a gate).
    pub release: String,
    /// Live machine architecture.
    pub architecture: String,
    /// Live page size, or 0 when the query fails.
    pub page_size: u64,
    /// Live config hash, or "" when unmeasurable.
    pub config_sha256: String,
    /// Live BTF hash, or "" when unmeasurable.
    pub btf_sha256: String,
    /// Staged object hash, or "" when no bytes staged.
    pub object_sha256: String,
    /// Observed guest technology, or "" when undetectable.
    pub guest_tech: String,
    /// Guest verdict contradiction as refusals show it, or "" when none.
    pub guest_conflict: String,
    /// What a refusal says about a guest of unknown type.
    pub guest_fix: String,
    /// True when a fixture-only guest assertion contributed.
    pub guest_asserted: bool,
    /// Observed Hyper-V topology verdict.
    pub hyperv: HypervInfo,
    /// Per-hook inventory over the binding's bin.
    pub hook_inventory: Vec<HostHookVerdict>,
    /// Live checks for the built-in binding; `None` when not run.
    pub live_hooks: Option<Result<(), String>>,
}

/// Attachment readiness: which profile admitted, on what evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostReadiness {
    /// Admitted profile id.
    pub profile_id: String,
    /// Evidence class the admitted profile declares.
    pub evidence_class: String,
    /// The rebound evidence the decision matched.
    pub evidence: HostRuntimeEvidence,
    /// Admitted platform cell.
    pub cell: String,
    /// Admitted eBPF bin.
    pub bin: String,
    /// Admitted source ids in catalog order.
    pub sources: Vec<String>,
    /// Capture admission epoch wire records must carry.
    pub epoch: u64,
    /// True when either evidence axis asserted (fixture only).
    pub asserted: bool,
    /// Host-resolved task-birth offset for pairing bins.
    pub birth_offset: u64,
    /// Host-resolved tracefs field offsets for the VMBus bin.
    pub format_offsets: Vec<u64>,
}

/// Typed refusal: exit code plus the documented code/fix pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRefusal {
    /// Always the exit-3 refusal code.
    pub exit_code: i64,
    /// Bare frozen reason.
    pub reason: String,
    /// Operator guidance naming the failed gate.
    pub fix: String,
}

/// Admission decision: readiness or typed refusal.
// The ready arm carries the rebound evidence by value: dispatch
// is cold-path, so the size gap is not worth a box.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostDispatch {
    /// Attachment may proceed behind this readiness.
    Ready(HostReadiness),
    /// The request refuses before native/output creation.
    Refused(HostRefusal),
}

fn refused(reason: &str, fix: &str) -> HostDispatch {
    HostDispatch::Refused(HostRefusal {
        exit_code: EXIT_REFUSAL,
        reason: reason.to_string(),
        fix: fix.to_string(),
    })
}

/// Fix line for a discovery failure.
pub fn fix_for_host_discovery(failure: HostDiscoveryFailure) -> String {
    match failure {
        HostDiscoveryFailure::Unavailable => {
            "candidate profile unavailable for this host".to_string()
        }
        HostDiscoveryFailure::Invalid => "candidate profile is invalid".to_string(),
    }
}

/// Frozen per-bin hook tables, in inventory order.
/// Pairing bins pin `fentry`/`fexit` function hooks; the
/// VMBus bin pins 17 `hyperv:` tracepoint hooks.
const GHCB_HOOKS: [&str; 2] = ["fentry/sev_es_ghcb_hv_call", "fexit/sev_es_ghcb_hv_call"];
const TDX_HOOKS: [&str; 5] = [
    "fentry/tdx_enc_status_change_prepare",
    "fexit/tdx_enc_status_change_prepare",
    "fentry/tdx_enc_status_change_finish",
    "fexit/tdx_enc_status_change_finish",
    "fexit/tdx_handle_virt_exception",
];
const VMBUS_HOOKS: [&str; 17] = [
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
];

/// Frozen hook inventory for one bin name.
fn bin_hooks(host_bin: &str) -> Option<&'static [&'static str]> {
    match host_bin {
        "host-ghcb" => Some(&GHCB_HOOKS),
        "host-tdx" => Some(&TDX_HOOKS),
        "host-vmbus" => Some(&VMBUS_HOOKS),
        _ => None,
    }
}

/// Bare hook name for fix lines: the text after the
/// `fentry/`, `fexit/`, or `hyperv:` prefix.
fn bare_hook(hook: &str) -> &str {
    hook.split(['/', ':']).next_back().unwrap_or(hook)
}

/// True for the six optional §3.4 events, which never
/// refuse admission whatever their verdict.
fn is_optional_hook(hook: &str) -> bool {
    matches!(
        hook,
        "hyperv:vmbus_negotiate_version"
            | "hyperv:vmbus_onversion_response"
            | "hyperv:vmbus_request_offers"
            | "hyperv:vmbus_send_modifychannel"
            | "hyperv:vmbus_onmodifychannel_response"
            | "hyperv:vmbus_send_tl_connect_request"
    )
}

/// Frozen prototypes, transcribed from the admitted
/// image's BTF spellings the candidate documents
/// record. Every pairing hook and inventory-only
/// symbol resolves its FUNC against exactly one.
const SIG_GHCB: &str = "enum es_result sev_es_ghcb_hv_call(struct ghcb *ghcb, struct es_em_ctxt *ctxt, u64 exit_code, u64 exit_info_1, u64 exit_info_2)";
const SIG_TDX_PREPARE: &str =
    "int tdx_enc_status_change_prepare(unsigned long vaddr, int numpages, bool enc)";
const SIG_TDX_FINISH: &str =
    "int tdx_enc_status_change_finish(unsigned long vaddr, int numpages, bool enc)";
const SIG_TDX_CHANGED: &str =
    "bool tdx_enc_status_changed(unsigned long vaddr, int numpages, bool enc)";
const SIG_TDX_VE: &str = "bool tdx_handle_virt_exception(struct pt_regs *regs, struct ve_info *ve)";
const SIG_TDX_GET_VE: &str = "void tdx_get_ve_info(struct ve_info *ve)";
const SIG_EXC_VE: &str = "void exc_virtualization_exception(struct pt_regs *regs)";

/// The hook the built-in SNP binding attaches.
pub const HOST_LIVE_HOOKS: [LiveHook; 1] = [("sev_es_ghcb_hv_call", SIG_GHCB)];

/// `es_result` values the GHCB exit reading assumes.
const ES_RESULT_VALUES: [(&str, u32); 6] = [
    ("ES_OK", 0),
    ("ES_UNSUPPORTED", 1),
    ("ES_VMM_ERROR", 2),
    ("ES_DECODE_FAILED", 3),
    ("ES_EXCEPTION", 4),
    ("ES_RETRY", 5),
];

/// Check the `es_result` values in this kernel's BTF.
pub fn check_es_result(btf: &[u8]) -> Result<(), String> {
    let parsed = crate::bpf::btf::Btf::parse(btf)
        .map_err(|_| "this kernel's BTF is not readable".to_string())?;
    for (name, want) in ES_RESULT_VALUES {
        match parsed.enum_value("es_result", name) {
            Ok(value) if value == want => {}
            Ok(value) => {
                return Err(format!(
                    "es_result {name} is {value}, the probe reads {want}"
                ));
            }
            Err(_) => return Err(format!("es_result {name} is not in this kernel's BTF")),
        }
    }
    Ok(())
}

/// The binding a request selects: the named profile, else the built-in one.
pub fn select_host_binding(
    profiles_dir: &str,
    selector: &str,
    has_selector: bool,
) -> Result<HostProfileBinding, HostDiscoveryFailure> {
    if has_selector {
        return discover_host_binding(profiles_dir, selector, true);
    }
    Ok(live_host_binding(
        embedded_object("host-ghcb")
            .map(sha256_hex)
            .unwrap_or_default(),
    ))
}

/// Frozen signature for one hooked or inventoried function.
pub fn frozen_sig_for(function: &str) -> Option<&'static str> {
    match function {
        "sev_es_ghcb_hv_call" => Some(SIG_GHCB),
        "tdx_enc_status_change_prepare" => Some(SIG_TDX_PREPARE),
        "tdx_enc_status_change_finish" => Some(SIG_TDX_FINISH),
        "tdx_enc_status_changed" => Some(SIG_TDX_CHANGED),
        "tdx_handle_virt_exception" => Some(SIG_TDX_VE),
        "tdx_get_ve_info" => Some(SIG_TDX_GET_VE),
        "exc_virtualization_exception" => Some(SIG_EXC_VE),
        _ => None,
    }
}

/// Inventory-only TDX symbols: BTF FUNC plus frozen
/// prototype at the hook leg, never hooked.
const TDX_INVENTORY_ONLY: [&str; 3] = [
    "tdx_enc_status_changed",
    "tdx_get_ve_info",
    "exc_virtualization_exception",
];

/// One §3.4 read field: name plus its frozen (size,
/// signed) pair. Offsets are image-probed, never
/// frozen; widths and signs are compiled-in per
/// slot (ids and status u32, `ret` i32).
struct VmbusReadField {
    name: &'static str,
    size: i64,
    signed: bool,
}

/// One §3.4 hooked event with its complete read set,
/// in aux order. The table is the whole probe: any
/// mandatory event absent, or any read field
/// missing, resized, or re-signed, fails the bin.
const VMBUS_READ_FIELDS: [(&str, &[VmbusReadField]); 17] = [
    (
        "vmbus_onoffer",
        &[VmbusReadField {
            name: "child_relid",
            size: 4,
            signed: false,
        }],
    ),
    (
        "vmbus_onoffer_rescind",
        &[VmbusReadField {
            name: "child_relid",
            size: 4,
            signed: false,
        }],
    ),
    (
        "vmbus_open",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "gpadlhandle",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_onopen_result",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "status",
                size: 4,
                signed: false,
            },
        ],
    ),
    (
        "vmbus_close_internal",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_release_relid",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_establish_gpadl_header",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "gpadl",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_establish_gpadl_body",
        &[
            VmbusReadField {
                name: "gpadl",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_ongpadl_created",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "gpadl",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "status",
                size: 4,
                signed: false,
            },
        ],
    ),
    (
        "vmbus_teardown_gpadl",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "gpadl",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_ongpadl_torndown",
        &[VmbusReadField {
            name: "gpadl",
            size: 4,
            signed: false,
        }],
    ),
    (
        "vmbus_negotiate_version",
        &[VmbusReadField {
            name: "ret",
            size: 4,
            signed: true,
        }],
    ),
    ("vmbus_onversion_response", &[]),
    (
        "vmbus_request_offers",
        &[VmbusReadField {
            name: "ret",
            size: 4,
            signed: true,
        }],
    ),
    (
        "vmbus_send_modifychannel",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "ret",
                size: 4,
                signed: true,
            },
        ],
    ),
    (
        "vmbus_onmodifychannel_response",
        &[
            VmbusReadField {
                name: "child_relid",
                size: 4,
                signed: false,
            },
            VmbusReadField {
                name: "status",
                size: 4,
                signed: false,
            },
        ],
    ),
    (
        "vmbus_send_tl_connect_request",
        &[VmbusReadField {
            name: "ret",
            size: 4,
            signed: true,
        }],
    ),
];

/// Slot index table for `mv_ht_offs`: (event, read
/// field) pairs in event order, read fields in
/// table order. Thirty used slots of 64.
pub fn vmbus_slots() -> Vec<(&'static str, &'static str)> {
    let mut slots = Vec::new();
    for (event, fields) in &VMBUS_READ_FIELDS {
        for field in *fields {
            slots.push((*event, field.name));
        }
    }
    slots
}

/// The built-in binding's refusal when the guest is not a known SNP guest.
fn snp_guest_fix(evidence: &HostRuntimeEvidence) -> String {
    let found = match evidence.guest_tech.as_str() {
        "" | "unknown" => format!("unknown; {}", evidence.guest_fix),
        _ if !evidence.guest_conflict.is_empty() => "conflicting signals".to_string(),
        tech => tech.to_string(),
    };
    format!("needs an identified SEV-SNP guest (found: {found})")
}

/// Pure admission: selection plus bindings plus rebound evidence.
///
/// Gate order is fixed: not-requested, provisional
/// id and status, architecture, page size, config, BTF,
/// object, hook inventory, runtime technology, peer
/// topology, then the declared check. Every binding must be
/// present on both sides and equal; null bindings and
/// unobservable evidence refuse. The provisional id always
/// refuses here, whatever its status word declares.
///
/// Shipped gates 0-11 plus the defensive cell refusal:
/// the hook leg judges the gathered inventory hook by
/// hook (coverage-checked against the bin table, so a
/// short hand-built inventory refuses), then runtime,
/// topology, and the declared check decide.
pub fn admit_host(
    selection: HostSelection,
    binding: &HostProfileBinding,
    evidence: &HostRuntimeEvidence,
) -> HostDispatch {
    if !selection.host {
        return refused(
            "host_not_requested",
            "request host-interfaces to use host admission",
        );
    }
    let live = binding.profile_id == HOST_LIVE_ID;
    if binding.profile_id == HOST_CANDIDATE_ID || binding.status != "admitted" {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "profile is not admitted for this host",
        );
    }
    if binding.architecture.is_empty()
        || evidence.architecture.is_empty()
        || binding.architecture != evidence.architecture
    {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "host architecture is not bound by the profile",
        );
    }
    if binding.page_size == 0 || evidence.page_size == 0 || binding.page_size != evidence.page_size
    {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "host page size is not bound by the profile",
        );
    }
    if live {
        match &evidence.live_hooks {
            Some(Ok(())) => {}
            Some(Err(missing)) => return refused(HOST_HOOKS_NOT_USABLE, missing),
            None => {
                return refused(
                    HOST_HOOKS_NOT_USABLE,
                    "the hooks were not checked on this kernel",
                );
            }
        }
    } else if binding.config_sha256.is_empty()
        || evidence.config_sha256.is_empty()
        || binding.config_sha256 != evidence.config_sha256
    {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "config binding mismatch: the profile does not bind this host",
        );
    }
    if !live
        && (binding.btf_sha256.is_empty()
            || evidence.btf_sha256.is_empty()
            || binding.btf_sha256 != evidence.btf_sha256)
    {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "btf binding mismatch: the profile does not bind this host",
        );
    }
    if binding.object_sha256.is_empty()
        || evidence.object_sha256.is_empty()
        || binding.object_sha256 != evidence.object_sha256
    {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "object binding mismatch: the profile does not bind this object",
        );
    }
    // Gate 8: the gathered hook inventory judges hook
    // by hook in inventory order; the first failed
    // entry refuses with its detail fix. The gather
    // always emits the bin's full table (its own
    // invariant), so the pure leg judges entries,
    // never live state, and a short hand-built
    // inventory refuses on its first missing
    // mandatory hook below. Optional VMBus events
    // never refuse: absence and drift there are
    // coverage gaps, not admission failures.
    if bin_hooks(&binding.host_bin).is_none() {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "profile is not admitted for this host",
        );
    }
    for verdict in &evidence.hook_inventory {
        if verdict.ok || is_optional_hook(verdict.hook.as_str()) {
            continue;
        }
        let bare = bare_hook(verdict.hook.as_str());
        let fix = match verdict.detail {
            HostHookDetail::PrototypeMismatch => {
                format!("hook {bare} signature is not bound by the profile")
            }
            HostHookDetail::FieldDrift => {
                format!("hook {bare} format is not bound by the profile")
            }
            HostHookDetail::Ok
            | HostHookDetail::LookupError
            | HostHookDetail::Absent
            | HostHookDetail::FormatAbsent => {
                format!("hook {bare} is not bound by the profile")
            }
        };
        return refused(HOST_PROFILE_NOT_ADMITTED, &fix);
    }
    // Coverage: hand-built evidence can name a valid bin
    // with a short inventory, so the pure leg refuses
    // unless every mandatory bin-table hook carries an
    // entry, with the absent-hook fix. Optional VMBus
    // events never refuse, here or above. Gather always
    // emits the full table, so this fires only on
    // incomplete hand-built evidence.
    if let Some(required) = bin_hooks(&binding.host_bin) {
        for hook in required {
            if is_optional_hook(hook) {
                continue;
            }
            let covered = evidence
                .hook_inventory
                .iter()
                .any(|verdict| verdict.hook == *hook);
            if !covered {
                return refused(
                    HOST_PROFILE_NOT_ADMITTED,
                    &format!("hook {} is not bound by the profile", bare_hook(hook)),
                );
            }
        }
    }
    // Gate 9: the declared runtime technology binds the
    // observed guest verdict, contradiction included.
    if binding.required_technology.is_empty() {
        return refused(
            HOST_RUNTIME_TECHNOLOGY_NOT_BOUND,
            "no runtime technology is declared by the profile",
        );
    }
    if live && (evidence.guest_tech != "snp" || !evidence.guest_conflict.is_empty()) {
        return refused(HOST_RUNTIME_TECHNOLOGY_NOT_BOUND, &snp_guest_fix(evidence));
    }
    if evidence.guest_tech != binding.required_technology || !evidence.guest_conflict.is_empty() {
        let fix = format!(
            "{} runtime evidence is not bound by the profile",
            binding.required_technology
        );
        return refused(HOST_RUNTIME_TECHNOLOGY_NOT_BOUND, &fix);
    }
    // Gate 10: the declared peer topology binds the
    // observed Hyper-V verdict through the shared rule.
    if !topology_matches(&binding.required_topology, &evidence.hyperv) {
        return refused(
            HOST_PEER_TOPOLOGY_NOT_BOUND,
            if evidence.hyperv.conflict.is_empty() {
                "peer topology is not bound by the profile"
            } else {
                &evidence.hyperv.conflict
            },
        );
    }
    // Gate 11: the declared check runs last over the
    // status word the runtime legs already proved;
    // only its success reaches readiness.
    let check = host_admission(selection, HOST_STATUS_ADMITTED);
    if check.exit_code != 0 {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "host admission refused by the declared check",
        );
    }
    let guest = GuestInfo {
        tech: evidence.guest_tech.clone(),
        signals: Vec::new(),
        asserted: false,
        conflict: evidence.guest_conflict.clone(),
    };
    let Some(cell) = platform_cell_for_environment(&guest, &evidence.hyperv) else {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "profile is not admitted for this host",
        );
    };
    HostDispatch::Ready(HostReadiness {
        profile_id: binding.profile_id.clone(),
        evidence_class: binding.evidence_class.clone(),
        evidence: evidence.clone(),
        cell: cell.to_string(),
        bin: binding.host_bin.clone(),
        sources: binding.host_sources.clone(),
        epoch: 0,
        asserted: evidence.guest_asserted || evidence.hyperv.asserted,
        birth_offset: 0,
        format_offsets: Vec::new(),
    })
}

/// One parsed tracefs format field with its signed bit.
struct HostFormatField {
    name: String,
    offset: i64,
    size: i64,
    signed: bool,
}

/// Strict-parse one `field:TYPE NAME; offset:O; size:S;
/// signed:G;` line. The shared format parser drops
/// the signed bit the re-signed check needs, so the
/// VMBus probe owns this small strict parser.
fn parse_host_format_line(line: &[u8]) -> Option<HostFormatField> {
    let mut parts = line.split(|byte| *byte == b'\t');
    let head = parts.next()?;
    let off = parts.next()?;
    let siz = parts.next()?;
    let sign = parts.next()?;
    if !head.starts_with(b"field:") || head.last() != Some(&b';') {
        return None;
    }
    let inner = head.get(6..head.len() - 1)?;
    let cut = inner.iter().rposition(|byte| *byte == b' ')?;
    if cut == 0 || cut + 1 >= inner.len() {
        return None;
    }
    if !off.starts_with(b"offset:") || off.last() != Some(&b';') || off.len() <= 8 {
        return None;
    }
    if !siz.starts_with(b"size:") || siz.last() != Some(&b';') || siz.len() <= 6 {
        return None;
    }
    if !sign.starts_with(b"signed:") || sign.last() != Some(&b';') || sign.len() != 9 {
        return None;
    }
    let offset = parse_format_decimal(off.get(7..off.len() - 1)?)?;
    let size = parse_format_decimal(siz.get(5..siz.len() - 1)?)?;
    let signed = match sign.get(7..8)? {
        b"0" => false,
        b"1" => true,
        _ => return None,
    };
    let ftype = std::str::from_utf8(&inner[..cut]).ok()?;
    let name = std::str::from_utf8(&inner[cut + 1..]).ok()?;
    if ftype.is_empty() || name.is_empty() || ftype.contains('\0') || name.contains('\0') {
        return None;
    }
    Some(HostFormatField {
        name: name.to_string(),
        offset,
        size,
        signed,
    })
}

/// Small decimal value, or `None` on any malformation.
fn parse_format_decimal(digits: &[u8]) -> Option<i64> {
    if digits.is_empty() || digits.len() > 10 {
        return None;
    }
    let mut value: i64 = 0;
    for byte in digits {
        if !byte.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(i64::from(byte - b'0'))?;
    }
    Some(value)
}

/// Strict-parse one tracefs event format: every
/// `field:` line must parse, names must be unique.
fn parse_host_format(data: &[u8]) -> Option<Vec<HostFormatField>> {
    let mut fields = Vec::new();
    for line in data.split(|byte| *byte == b'\n') {
        let mut start = 0;
        while start < line.len() && (line[start] == b'\t' || line[start] == b' ') {
            start += 1;
        }
        if start >= line.len() {
            continue;
        }
        let body = &line[start..];
        if !body.starts_with(b"field:") {
            continue;
        }
        let field = parse_host_format_line(body)?;
        if fields
            .iter()
            .any(|seen: &HostFormatField| seen.name == field.name)
        {
            return None;
        }
        fields.push(field);
    }
    Some(fields)
}

/// Verdict for one `fentry`/`fexit` hook or
/// inventory-only symbol against BTF bytes.
fn probe_btf_hook(btf: Option<&[u8]>, function: &str) -> HostHookVerdict {
    let hook = function.to_string();
    let failed = |detail: HostHookDetail| HostHookVerdict {
        hook: hook.clone(),
        ok: false,
        detail,
    };
    let Some(bytes) = btf else {
        return failed(HostHookDetail::LookupError);
    };
    let Some(frozen) = frozen_sig_for(function) else {
        return failed(HostHookDetail::LookupError);
    };
    let sig = read_btf_func_sig(bytes, function);
    if !sig.ok {
        // Same-crate contract: only true absence spells
        // "not found"; every other message is a lookup
        // error, never read as absence.
        if sig.message == format!("function {function} not found") {
            return failed(HostHookDetail::Absent);
        }
        return failed(HostHookDetail::LookupError);
    }
    if !frozen_sig_matches(&sig, frozen, function) {
        return failed(HostHookDetail::PrototypeMismatch);
    }
    HostHookVerdict {
        hook,
        ok: true,
        detail: HostHookDetail::Ok,
    }
}

/// Offsets of the wanted fields in slot order, or `None` when one
/// is missing, changed size or sign, or sits where the probe
/// cannot read it.
fn vmbus_field_offsets(fields: &[HostFormatField], wanted: &[VmbusReadField]) -> Option<Vec<u64>> {
    let mut offsets = Vec::new();
    for want in wanted {
        let found = fields.iter().find(|field| field.name == want.name)?;
        let offset = u64::try_from(found.offset).ok()?;
        if found.size != want.size
            || found.signed != want.signed
            || !mv_ht_vb_field_offset_usable(offset)
        {
            return None;
        }
        offsets.push(offset);
    }
    Some(offsets)
}

/// Verdict plus probed offsets for one `hyperv:`
/// event: the `id` and `format` files must both
/// read, and every read field must sit at its
/// frozen (size, signed) pair.
fn probe_vmbus_event(
    reader: Option<&EvidenceReader>,
    probe: Option<&TracefsProbe>,
    event: &str,
) -> (HostHookVerdict, Vec<u64>) {
    let hook = format!("hyperv:{event}");
    let failed = |detail: HostHookDetail| {
        (
            HostHookVerdict {
                hook: hook.clone(),
                ok: false,
                detail,
            },
            Vec::new(),
        )
    };
    let (Some(reader), Some(probe)) = (reader, probe) else {
        return failed(HostHookDetail::FormatAbsent);
    };
    let wanted = VMBUS_READ_FIELDS
        .iter()
        .find(|(name, _)| *name == event)
        .map(|(_, fields)| *fields)
        .unwrap_or(&[]);
    let id_path = tracefs_translate(
        probe,
        &format!("/sys/kernel/tracing/events/hyperv/{event}/id"),
    );
    if read_evidence(reader, &id_path, MAX_NARROW_FORMAT_BYTES).is_err() {
        return failed(HostHookDetail::FormatAbsent);
    }
    let format_path = tracefs_translate(
        probe,
        &format!("/sys/kernel/tracing/events/hyperv/{event}/format"),
    );
    let Ok(format_bytes) = read_evidence(reader, &format_path, MAX_NARROW_FORMAT_BYTES) else {
        return failed(HostHookDetail::FormatAbsent);
    };
    let Some(fields) = parse_host_format(&format_bytes) else {
        return failed(HostHookDetail::FieldDrift);
    };
    let Some(offsets) = vmbus_field_offsets(&fields, wanted) else {
        return failed(HostHookDetail::FieldDrift);
    };
    (
        HostHookVerdict {
            hook,
            ok: true,
            detail: HostHookDetail::Ok,
        },
        offsets,
    )
}

/// Rebind the evidence half at dispatch time.
///
/// Release, config, BTF, and both environment verdicts read
/// under `root` ("" for the live host); machine and page size
/// are host properties. The staged object bytes hash here;
/// `None` leaves the object leg empty. Every read failure
/// degrades to empty, which refuses.
///
/// The BTF bytes hash once for the binding leg and stay
/// retained for the hook inventory: pairing hooks and
/// inventory-only symbols resolve FUNC plus frozen
/// prototype from those same bytes, while VMBus events
/// probe `id` plus `format` under the same root. The
/// inventory always covers the binding's full table in
/// table order (plus inventory-only symbols for the TDX
/// bin): completeness is this function's invariant, and
/// the pure gate judges the entries it computed.
pub fn gather_host_evidence(
    root: &str,
    object_bytes: Option<&[u8]>,
    binding: &HostProfileBinding,
) -> HostRuntimeEvidence {
    let release = std::fs::read_to_string(join_root(root, "/proc/sys/kernel/osrelease"))
        .map(|text| text.trim().to_string())
        .unwrap_or_default();
    let architecture = std::env::consts::ARCH.to_string();
    // SAFETY: sysconf with a valid name; -1 means unknown.
    let pages = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = if pages > 0 {
        u64::try_from(pages).unwrap_or(0)
    } else {
        0
    };
    let config = read_live_config(root, &release);
    let config_sha256 = if config.src.is_empty() || config.value.state != "value" {
        String::new()
    } else {
        config.value.value.clone()
    };
    let btf_bytes = read_host_file(
        &join_root(root, "/sys/kernel/btf/vmlinux"),
        "btf",
        MAX_NARROW_BTF_BYTES,
    )
    .ok();
    let btf_sha256 = btf_bytes
        .as_ref()
        .map(|raw| sha256_hex(raw))
        .unwrap_or_default();
    let object_sha256 = object_bytes.map(sha256_hex).unwrap_or_default();
    let reader = open_evidence_reader(root).ok();
    let (guest_tech, guest_conflict, guest_fix, guest_asserted, hyperv) = match &reader {
        Some(reader) => {
            let env = detect_environment(reader);
            let conflict = guest_conflict_detail(&env.guest);
            let fix = unknown_guest_fix(&env.guest, &env.hyperv);
            (
                env.guest.tech,
                conflict,
                fix,
                env.guest.asserted,
                env.hyperv,
            )
        }
        None => {
            let hyperv = HypervInfo::default();
            let fix = unknown_guest_hint("", &hyperv);
            (String::new(), String::new(), fix, false, hyperv)
        }
    };
    let trace_probe = reader.as_ref().map(probe_tracefs);
    let mut hook_inventory = Vec::new();
    if let Some(required) = bin_hooks(&binding.host_bin) {
        for hook in required {
            if let Some(event) = hook.strip_prefix("hyperv:") {
                let (verdict, _) = probe_vmbus_event(reader.as_ref(), trace_probe.as_ref(), event);
                hook_inventory.push(verdict);
            } else {
                let mut verdict = probe_btf_hook(btf_bytes.as_deref(), bare_hook(hook));
                verdict.hook = hook.to_string();
                hook_inventory.push(verdict);
            }
        }
    }
    if binding.host_bin == "host-tdx" {
        for symbol in &TDX_INVENTORY_ONLY {
            hook_inventory.push(probe_btf_hook(btf_bytes.as_deref(), symbol));
        }
    }
    let live_hooks = (binding.profile_id == HOST_LIVE_ID).then(|| {
        check_live_hooks(root, &HOST_LIVE_HOOKS)?;
        check_es_result(btf_bytes.as_deref().unwrap_or_default())
    });
    HostRuntimeEvidence {
        document_source: binding.document_source.clone(),
        release,
        architecture,
        page_size,
        config_sha256,
        btf_sha256,
        object_sha256,
        guest_tech,
        guest_conflict,
        guest_fix,
        guest_asserted,
        hyperv,
        hook_inventory,
        live_hooks,
    }
}

/// One host offset preflight verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostPreflight {
    /// True when every offset resolved.
    pub ok: bool,
    /// Host-resolved task-birth offset (pairing bins).
    pub birth_offset: u64,
    /// Host-resolved tracefs field offsets in slot
    /// order (VMBus bin); empty for pairing bins.
    pub format_offsets: Vec<u64>,
    /// Binding refusal fix; empty on success.
    pub reason: String,
}

/// Resolve the §4 offsets after `Ready` and before any
/// loader call: the task-birth offset for pairing bins
/// exactly like the lifetimes preflight, the tracefs
/// field table for the VMBus bin. Any failure refuses
/// binding. A VMBus event the gate tolerated as an
/// optional gap resolves zero slots (no program reads
/// them); any other re-probe failure refuses.
pub fn host_preflight(root: &str, readiness: &HostReadiness) -> HostPreflight {
    let refused = |reason: String| HostPreflight {
        ok: false,
        birth_offset: 0,
        format_offsets: Vec::new(),
        reason,
    };
    match readiness.bin.as_str() {
        "host-ghcb" | "host-tdx" => {
            let Ok(btf) = read_host_file(
                &join_root(root, "/sys/kernel/btf/vmlinux"),
                "btf",
                MAX_NARROW_BTF_BYTES,
            ) else {
                return refused("host offsets unavailable: btf unreadable".to_string());
            };
            let resolved = resolve_btf_member(&btf, "task_struct", "start_boottime");
            if !resolved.ok {
                return refused(format!("host offsets unavailable: {}", resolved.message));
            }
            if resolved.ambiguous {
                return refused(
                    "host offsets unavailable: task_struct.start_boottime ambiguous".to_string(),
                );
            }
            if resolved.bitfield {
                return refused(
                    "host offsets unavailable: task_struct.start_boottime is a bitfield"
                        .to_string(),
                );
            }
            if !resolved.found {
                return refused(
                    "host offsets unavailable: task_struct.start_boottime not found".to_string(),
                );
            }
            if resolved.bit_size != 64 || resolved.bit_offset < 0 || resolved.bit_offset % 8 != 0 {
                return refused(format!(
                    "host offsets unavailable: task_struct.start_boottime size {}",
                    resolved.bit_size
                ));
            }
            match resolve_birth_offset(&btf) {
                Some(birth_offset) => HostPreflight {
                    ok: true,
                    birth_offset,
                    format_offsets: Vec::new(),
                    reason: String::new(),
                },
                None => refused(
                    "host offsets unavailable: task_struct.start_boottime unusable".to_string(),
                ),
            }
        }
        "host-vmbus" => {
            let Ok(reader) = open_evidence_reader(root) else {
                return refused("host offsets unavailable: vmbus formats unreadable".to_string());
            };
            let probe = probe_tracefs(&reader);
            let mut format_offsets = Vec::new();
            for (event, fields) in &VMBUS_READ_FIELDS {
                let (verdict, offsets) = probe_vmbus_event(Some(&reader), Some(&probe), event);
                if verdict.ok {
                    format_offsets.extend(offsets);
                    continue;
                }
                // The gate tolerated this optional event:
                // its slots resolve zero and no program
                // reads them. Anything else refuses.
                let hook = format!("hyperv:{event}");
                let tolerated =
                    is_optional_hook(&hook)
                        && readiness.evidence.hook_inventory.iter().any(|seen| {
                            seen.hook == hook && !seen.ok && seen.detail == verdict.detail
                        });
                if !tolerated {
                    return refused(format!(
                        "host offsets unavailable: {event} format {}",
                        if verdict.detail == HostHookDetail::FieldDrift {
                            "drifted"
                        } else {
                            "unreadable"
                        }
                    ));
                }
                format_offsets.extend(std::iter::repeat_n(0, fields.len()));
            }
            HostPreflight {
                ok: true,
                birth_offset: 0,
                format_offsets,
                reason: String::new(),
            }
        }
        _ => refused("profile is not admitted for this host".to_string()),
    }
}

/// Attach specs for one host loader, in attach order.
pub fn host_attach_specs(bin: HostLoader) -> Vec<AttachSpec> {
    match bin {
        HostLoader::Ghcb => host_ghcb_specs(),
        HostLoader::Tdx => host_tdx_specs(),
        HostLoader::Vmbus => host_vmbus_specs(),
        HostLoader::None => Vec::new(),
    }
}

/// Frozen source row: wire discriminant, catalog id,
/// peer, subject, and namespace. Peer and namespace
/// come from this table through readiness, never from
/// the wire.
struct HostSourceRow {
    source: u16,
    id: &'static str,
    peer: &'static str,
    subject: &'static str,
    namespace: &'static str,
}

const HOST_SOURCE_ROWS: [HostSourceRow; 4] = [
    HostSourceRow {
        source: MV_HT_SOURCE_GHCB,
        id: "ghcb-exceptions",
        peer: "host-hypervisor",
        subject: "guest-kernel-cc-platform",
        namespace: "interface_register",
    },
    HostSourceRow {
        source: MV_HT_SOURCE_TDX_CONVERSIONS,
        id: "tdx-conversions",
        peer: "host-tdx-module",
        subject: "guest-kernel-cc-platform",
        namespace: "guest_physical",
    },
    HostSourceRow {
        source: MV_HT_SOURCE_TDX_VE,
        id: "tdx-ve-metadata",
        peer: "host-tdx-module",
        subject: "guest-kernel-cc-platform",
        namespace: "interface_register",
    },
    HostSourceRow {
        source: MV_HT_SOURCE_VMBUS,
        id: "vmbus-channels",
        peer: "host-or-paravisor",
        subject: "guest-kernel-vmbus",
        namespace: "channel_relid",
    },
];

/// Frozen source row for one wire discriminant.
fn host_source_row(source: u16) -> Option<&'static HostSourceRow> {
    HOST_SOURCE_ROWS.iter().find(|row| row.source == source)
}

/// Frozen source row for one catalog source id.
fn host_source_row_by_id(source_id: &str) -> Option<&'static HostSourceRow> {
    HOST_SOURCE_ROWS.iter().find(|row| row.id == source_id)
}

/// True when the kind belongs to the wire source.
/// Decode owns this agreement; normalization
/// re-checks it so a forged struct drops here too.
fn host_kind_in_source(kind: u16, source: u16) -> bool {
    match source {
        MV_HT_SOURCE_GHCB => kind == MV_HT_GHCB_USE,
        MV_HT_SOURCE_TDX_CONVERSIONS => kind == MV_HT_TDX_REQUEST || kind == MV_HT_TDX_RESULT,
        MV_HT_SOURCE_TDX_VE => kind == MV_HT_VE_OBSERVE,
        MV_HT_SOURCE_VMBUS => (MV_HT_VMBUS_OFFER..=MV_HT_VMBUS_OBSERVE).contains(&kind),
        _ => false,
    }
}

/// One rendered result: semantics plus the native
/// result or its null reason.
struct HostResult {
    semantics: &'static str,
    native_result: Option<i64>,
    reason: &'static str,
}

/// Result-class mapping: zero is `result`, non-zero
/// is the peer's `native_rejection`.
fn result_mapping(value: i32) -> HostResult {
    if value == 0 {
        HostResult {
            semantics: "result",
            native_result: Some(0),
            reason: "",
        }
    } else {
        HostResult {
            semantics: "native_rejection",
            native_result: Some(i64::from(value)),
            reason: "",
        }
    }
}

/// Result-class mapping for the unsigned `status`
/// read-field events (frozen §3.4): zero is
/// `result`, non-zero is the peer's
/// `native_rejection`, carried zero-extended.
fn result_mapping_unsigned(value: i32) -> HostResult {
    let unsigned = i64::from(value as u32);
    if unsigned == 0 {
        HostResult {
            semantics: "result",
            native_result: Some(0),
            reason: "",
        }
    } else {
        HostResult {
            semantics: "native_rejection",
            native_result: Some(unsigned),
            reason: "",
        }
    }
}

/// Normalize one decoded wire record into a persisted fact.
///
/// Drops (off-matrix sources, foreign epochs, kind
/// violations, unattributable markers) normalize to
/// `None`: the caller counts them as transport loss,
/// never as facts. Lineage drops (attach without a
/// rendered offer) are the ingest's stateful gate,
/// not this pure renderer: an offer renders
/// `channel-offer` at generation 1 and
/// `channel-reoffer` past it from the wire alone.
pub fn normalize_host(
    record: &Host,
    readiness: &HostReadiness,
    ordinal: u64,
) -> Option<ExposureFact> {
    let row = host_source_row(record.source)?;
    if !host_kind_in_source(record.kind, record.source) {
        return None;
    }
    if !readiness.sources.iter().any(|id| id == row.id) {
        return None;
    }
    if record.epoch != readiness.epoch || record.token == 0 {
        return None;
    }
    let rendered = render_host_kind(record, readiness.evidence.page_size)?;
    let observed_start = if record.entry_ns == 0 {
        record.exit_ns
    } else {
        record.entry_ns
    };
    Some(ExposureFact {
        evidence_id: format!("ht-{}-{ordinal}", record.epoch),
        source_id: row.id.to_string(),
        epoch: record.epoch,
        operation_id: format!("htop-{}-{}", record.epoch, record.token),
        parent_operation_id: Maybe {
            present: false,
            value: None,
            reason: String::new(),
        },
        kind: rendered.kind.to_string(),
        direction: rendered.direction.to_string(),
        object_token: if rendered.object {
            Maybe {
                present: true,
                value: Some(record.token.to_string()),
                reason: String::new(),
            }
        } else {
            Maybe {
                present: false,
                value: None,
                reason: String::new(),
            }
        },
        generation: if record.generation == 0 {
            1
        } else {
            record.generation
        },
        offset: 0,
        length_bytes: Some(rendered.length_bytes),
        length_bytes_reason: String::new(),
        native_result: rendered.result.native_result,
        native_result_reason: rendered.result.reason.to_string(),
        caller_class: "event-handler".to_string(),
        peer_class: row.peer.to_string(),
        clock_domain: "guest_monotonic_active".to_string(),
        observed_start,
        observed_end: record.exit_ns,
        observed_uncertainty: 0,
        semantics: rendered.result.semantics.to_string(),
        quality: example_quality(),
    })
}

/// One rendered kind: fact kind, direction, length,
/// result, and whether the token persists as an
/// object.
struct RenderedKind {
    kind: &'static str,
    direction: &'static str,
    length_bytes: u64,
    result: HostResult,
    object: bool,
}

/// No-result rows carry wire `HAS_RESULT` clear and
/// render null plus `result-not-carried`.
fn no_result() -> HostResult {
    HostResult {
        semantics: "result",
        native_result: None,
        reason: "result-not-carried",
    }
}

/// Render one wire kind under the admitted page size.
/// Pairing kinds fix their shape from the kind word;
/// VMBus dedicated kinds pin their own aux code while
/// kind 27 separates the six optional events by aux.
fn render_host_kind(record: &Host, page_size: u64) -> Option<RenderedKind> {
    match record.source {
        MV_HT_SOURCE_GHCB => {
            if record.kind != MV_HT_GHCB_USE || record.aux != 0 {
                return None;
            }
            Some(RenderedKind {
                kind: "interface-use",
                direction: "guest-to-host",
                length_bytes: 8,
                result: result_mapping(record.result),
                object: false,
            })
        }
        MV_HT_SOURCE_TDX_CONVERSIONS => {
            // Conversion direction comes from the requested wrapper
            // operation, not the transport leg or the resulting state.
            let direction = match record.aux {
                1 => "share",
                2 => "restore",
                _ => return None,
            };
            let length_bytes = if record.pages > 0 {
                u64::try_from(record.pages)
                    .unwrap_or(0)
                    .saturating_mul(page_size)
            } else {
                0
            };
            match record.kind {
                MV_HT_TDX_REQUEST => Some(RenderedKind {
                    kind: "conversion-request",
                    direction,
                    length_bytes,
                    result: HostResult {
                        semantics: "request",
                        native_result: Some(i64::from(record.result)),
                        reason: "",
                    },
                    object: false,
                }),
                MV_HT_TDX_RESULT => {
                    let result = result_mapping(record.result);
                    Some(RenderedKind {
                        kind: "conversion-result",
                        direction,
                        length_bytes,
                        result,
                        object: false,
                    })
                }
                _ => None,
            }
        }
        MV_HT_SOURCE_TDX_VE => {
            if record.kind != MV_HT_VE_OBSERVE || record.aux != 0 {
                return None;
            }
            Some(RenderedKind {
                kind: "exit-observe",
                direction: "guest-to-host",
                length_bytes: 8,
                result: result_mapping(record.result),
                object: false,
            })
        }
        MV_HT_SOURCE_VMBUS => render_vmbus_kind(record),
        _ => None,
    }
}

/// Render one VMBus kind: dedicated kinds pin their
/// own aux code; kind 27 separates aux 12..17.
fn render_vmbus_kind(record: &Host) -> Option<RenderedKind> {
    let carried = || HostResult {
        semantics: "",
        native_result: Some(i64::from(record.result)),
        reason: "",
    };
    let (kind, semantics, direction, object) = match (record.kind, record.aux) {
        (MV_HT_VMBUS_OFFER, 1) => {
            let kind = if record.generation > 1 {
                "channel-reoffer"
            } else {
                "channel-offer"
            };
            (kind, "lifecycle", "host-to-guest", true)
        }
        (MV_HT_VMBUS_RESCIND, 2) => ("channel-teardown", "lifecycle", "host-to-guest", true),
        (MV_HT_VMBUS_OPEN, 3) => ("channel-attach", "request", "guest-to-host", true),
        (MV_HT_VMBUS_OPEN_RESULT, 4) => ("channel-observe", "result", "host-to-guest", true),
        (MV_HT_VMBUS_CLOSE, 5) => ("channel-teardown", "request", "guest-to-host", true),
        (MV_HT_VMBUS_RELEASE, 6) => ("channel-teardown", "result", "guest-to-host", true),
        (MV_HT_VMBUS_GPADL_HEADER, 7) => ("gpadl-establish", "request", "guest-to-host", true),
        (MV_HT_VMBUS_GPADL_BODY, 8) => ("gpadl-transfer", "request", "guest-to-host", true),
        (MV_HT_VMBUS_GPADL_CREATED, 9) => ("gpadl-ack", "result", "host-to-guest", true),
        (MV_HT_VMBUS_GPADL_TEARDOWN, 10) => ("gpadl-teardown", "request", "guest-to-host", true),
        (MV_HT_VMBUS_GPADL_TORNDOWN, 11) => ("gpadl-teardown", "result", "host-to-guest", true),
        (MV_HT_VMBUS_OBSERVE, 12) => ("channel-observe", "request", "guest-to-host", false),
        (MV_HT_VMBUS_OBSERVE, 13) => ("channel-observe", "result", "host-to-guest", false),
        (MV_HT_VMBUS_OBSERVE, 14) => ("channel-observe", "request", "guest-to-host", false),
        (MV_HT_VMBUS_OBSERVE, 15) => ("channel-observe", "request", "guest-to-host", true),
        (MV_HT_VMBUS_OBSERVE, 16) => ("channel-observe", "result", "host-to-guest", true),
        (MV_HT_VMBUS_OBSERVE, 17) => ("channel-observe", "request", "guest-to-host", false),
        _ => return None,
    };
    // Object-bearing kinds carry a minted generation;
    // tokenless kinds carry wire zero rendered as 1.
    if object && record.generation == 0 {
        return None;
    }
    if !object && record.generation != 0 {
        return None;
    }
    let result = match (record.kind, record.aux, semantics) {
        // No-result rows render null plus the closed reason.
        (_, 11, _) | (_, 13, _) => no_result(),
        // The pinned transfer exception: a non-zero body
        // result is the peer's answer, hence rejection.
        (MV_HT_VMBUS_GPADL_BODY, _, _) if record.result != 0 => result_mapping(record.result),
        // The three `status` events carry unsigned 32-bit
        // zero-extended; every other result row carries
        // signed `ret`.
        (MV_HT_VMBUS_OPEN_RESULT, 4, _)
        | (MV_HT_VMBUS_GPADL_CREATED, 9, _)
        | (MV_HT_VMBUS_OBSERVE, 16, _) => result_mapping_unsigned(record.result),
        (_, _, "result") => result_mapping(record.result),
        _ => {
            let mut base = carried();
            base.semantics = semantics;
            base
        }
    };
    Some(RenderedKind {
        kind,
        direction,
        length_bytes: 0,
        result,
        object,
    })
}

/// One ingest outcome for a decoded wire record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum HostIngestOut {
    /// A rendered fact to persist.
    Fact(ExposureFact),
    /// A counted transport drop (decode-adjacent loss).
    Drop,
    /// A counted identity failure (lineage violation).
    IdentityFailure,
}

/// Stateful VMBus lineage ingest over the pure renderer.
///
/// An attach fact renders only when an offer for the
/// same `(token, generation)` already rendered earlier
/// in ordinal order; otherwise the record drops as an
/// identity failure. Teardown of one lineage never
/// releases another: joins are token-plus-generation
/// only, never geometry, never the token alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostIngest {
    offered: HashSet<(u64, u64)>,
}

impl HostIngest {
    /// An empty lineage table.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one decoded record in ordinal order.
    pub fn ingest(
        &mut self,
        record: &Host,
        readiness: &HostReadiness,
        ordinal: u64,
    ) -> HostIngestOut {
        let Some(fact) = normalize_host(record, readiness, ordinal) else {
            return HostIngestOut::Drop;
        };
        if record.source != MV_HT_SOURCE_VMBUS {
            return HostIngestOut::Fact(fact);
        }
        let lineage = (record.token, record.generation);
        if record.kind == MV_HT_VMBUS_OFFER {
            self.offered.insert(lineage);
            return HostIngestOut::Fact(fact);
        }
        if record.kind == MV_HT_VMBUS_OPEN && !self.offered.contains(&lineage) {
            return HostIngestOut::IdentityFailure;
        }
        HostIngestOut::Fact(fact)
    }
}

/// One host capture's counted loss and identity health.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCapture {
    /// True when any transport loss was counted.
    pub transport_loss: bool,
    /// Exact counted detail loss, when final counters read.
    pub detail_loss: Option<u64>,
    /// True when no identity failure or lineage drop counted.
    pub identity_clean: bool,
    /// True when the final counters read succeeded. Detail
    /// loss renders only then; an unread close renders
    /// `None`, never a counted sum.
    pub counters_read: bool,
}

/// One host close's four-leg health.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostCloseHealth {
    /// Detach succeeded.
    pub detach_ok: bool,
    /// Two consecutive final counter reads are identical.
    pub counters_stable: bool,
    /// Active operations (or lineages) read zero.
    pub active_zero: bool,
    /// Emitted equals retained plus counted drops.
    pub accounted: bool,
}

impl HostCloseHealth {
    /// True only when every close leg holds.
    pub fn ok(&self) -> bool {
        self.detach_ok && self.counters_stable && self.active_zero && self.accounted
    }
}

/// Assemble one admitted host coverage row.
///
/// Detail loss is the exact counted sum whenever final
/// counters read, else `None`; aggregate and terminal
/// read `Some(0)` only under the host close proof;
/// identity and baseline read complete only when no
/// identity failure or lineage drop was counted. An
/// optional VMBus event absent or drifted lands as
/// `partial` / `channel-not-recorded` with detail
/// `partial` and loss `None`: absent optional facts
/// are uncounted, never zero, never silence.
pub fn build_host_coverage(
    source_id: &str,
    readiness: &HostReadiness,
    window_start_ns: u64,
    window_end_ns: u64,
    capture: &HostCapture,
    close: &HostCloseHealth,
) -> CoverageSource {
    let (subject_id, address_namespace) = match host_source_row_by_id(source_id) {
        Some(row) => (row.subject, row.namespace),
        None => ("capture-evidence", "not_applicable"),
    };
    // The optional gap stands exactly when a gathered
    // optional verdict failed; admission already
    // refused every failed mandatory hook.
    let gap = source_id == "vmbus-channels"
        && readiness
            .evidence
            .hook_inventory
            .iter()
            .any(|verdict| !verdict.ok && is_optional_hook(verdict.hook.as_str()));
    let lossy = capture.transport_loss || !capture.counters_read || capture.detail_loss != Some(0);
    let (status, reason) = if gap {
        ("partial", "channel-not-recorded")
    } else if lossy || !close.ok() || !capture.identity_clean {
        ("partial", "quarantined")
    } else {
        ("available", "none")
    };
    let (detail_status, detail_loss) = if gap {
        ("partial", None)
    } else if lossy {
        (
            "partial",
            if capture.counters_read {
                capture.detail_loss
            } else {
                None
            },
        )
    } else {
        ("complete_for_scope", Some(0))
    };
    let (settled_status, settled_loss) = if close.ok() {
        ("complete_for_scope", Some(0))
    } else {
        ("partial", None)
    };
    let (identity_status, identity_loss) = if capture.identity_clean {
        ("complete_for_scope", Some(0))
    } else {
        ("partial", None)
    };
    CoverageSource {
        source_id: source_id.to_string(),
        capability: HOST_CAPABILITY.to_string(),
        profile_id: readiness.profile_id.clone(),
        subject_id: subject_id.to_string(),
        platform_cell: readiness.cell.clone(),
        address_namespace: address_namespace.to_string(),
        phase: HOST_PHASE.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        window_start_ns,
        window_end_ns,
        quality: [
            ChannelQuality {
                status: detail_status.to_string(),
                loss: detail_loss,
            },
            ChannelQuality {
                status: settled_status.to_string(),
                loss: settled_loss,
            },
            ChannelQuality {
                status: identity_status.to_string(),
                loss: identity_loss,
            },
            ChannelQuality {
                status: identity_status.to_string(),
                loss: identity_loss,
            },
            ChannelQuality {
                status: settled_status.to_string(),
                loss: settled_loss,
            },
        ],
    }
}

/// Fallback status for one non-admitted (source, cell)
/// pair: the §2 truth table. Code-gated N/A pairs read
/// `not_applicable`; the three undecided Hyper-V pairs
/// read `unavailable` with `lease-pending`; a source
/// applicable on the cell but outside the binding's set
/// reads `disabled` (defensive: impossible for the
/// legal tuples).
pub fn host_fallback_status(source: &str, cell: &str) -> (&'static str, &'static str) {
    match (source, cell) {
        ("ghcb-exceptions", "tdx-standalone")
        | ("tdx-conversions", "sev-snp")
        | ("tdx-ve-metadata", "sev-snp")
        | ("vmbus-channels", "sev-snp")
        | ("vmbus-channels", "tdx-standalone") => ("not_applicable", "not-applicable-platform"),
        ("ghcb-exceptions", "hyper-v")
        | ("tdx-conversions", "hyper-v")
        | ("tdx-ve-metadata", "hyper-v") => ("unavailable", "lease-pending"),
        _ => ("disabled", "cell-unselected"),
    }
}

/// Assemble one non-admitted host coverage row: N/A sources,
/// undecided sources, and sources outside the binding's set.
pub fn build_unavailable_host_coverage(
    source_id: &str,
    profile_id: &str,
    platform_cell: &str,
    status: &str,
    reason: &str,
    window_start_ns: u64,
    window_end_ns: u64,
) -> CoverageSource {
    let (subject_id, address_namespace) = match host_source_row_by_id(source_id) {
        Some(row) => (row.subject, row.namespace),
        None => ("capture-evidence", "not_applicable"),
    };
    CoverageSource {
        source_id: source_id.to_string(),
        capability: HOST_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: subject_id.to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: address_namespace.to_string(),
        phase: HOST_PHASE.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        window_start_ns,
        window_end_ns,
        quality: [
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "unavailable".to_string(),
                loss: None,
            },
        ],
    }
}

/// Bin name for one host loader.
pub fn host_bin_for_loader(loader: HostLoader) -> &'static str {
    match loader {
        HostLoader::Ghcb => "host-ghcb",
        HostLoader::Tdx => "host-tdx",
        HostLoader::Vmbus => "host-vmbus",
        HostLoader::None => "",
    }
}

/// Host loader for one bin name.
pub fn host_loader_for_bin(bin: &str) -> HostLoader {
    match bin {
        "host-ghcb" => HostLoader::Ghcb,
        "host-tdx" => HostLoader::Tdx,
        "host-vmbus" => HostLoader::Vmbus,
        _ => HostLoader::None,
    }
}

/// Host control block length in bytes (lifetimes layout verbatim).
pub const HOST_CONTROL_LEN: usize = 48;
/// Ring poll sleep step while waiting for a record.
const HOST_POLL_STEP: Duration = Duration::from_millis(2);
/// Per-CPU array map type (linux `BPF_MAP_TYPE_PERCPU_ARRAY`).
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;

/// Retained host facts per capture (lifetimes bound).
/// GHCB and TDX facts past it are thinned to an even
/// sample of the whole window; VMBus keeps its prefix,
/// since lineage joins need every earlier offer. Either
/// way each record not kept is one counted detail drop.
pub const HOST_MAX_RETAINED: usize = 65536;

/// Pairing-bin native counter count.
pub const HOST_NATIVE_COUNTERS: usize = 16;
/// Counter index: entries.
pub const HT_CNT_ENTRIES: usize = 0;
/// Counter index: exits.
pub const HT_CNT_EXITS: usize = 1;
/// Counter index: matched exits.
pub const HT_CNT_MATCHED: usize = 2;
/// Counter index: unmatched exits.
pub const HT_CNT_UNMATCHED: usize = 3;
/// Counter index: emitted records.
pub const HT_CNT_EMITTED: usize = 4;
/// Counter index: ring reserve failures.
pub const HT_CNT_RING_DROPS: usize = 5;
/// Counter index: operation budget exhaustion.
pub const HT_CNT_OP_EXHAUSTION: usize = 6;
/// Counter index: range-table budget exhaustion.
pub const HT_CNT_RANGE_EXHAUSTION: usize = 7;
/// Counter index: token space exhaustion.
pub const HT_CNT_TOKEN_EXHAUSTION: usize = 8;
/// Counter index: task identity read failures.
pub const HT_CNT_IDENTITY_FAILURE: usize = 9;
/// Counter index: nesting budget exhaustion.
pub const HT_CNT_NESTING_EXHAUSTION: usize = 10;
/// Counter index: sticky overflow bits.
pub const HT_CNT_OVERFLOW: usize = 11;
/// Counter index: currently retained operations.
pub const HT_CNT_ACTIVE: usize = 12;
/// Counter index: last assigned operation token.
pub const HT_CNT_NEXT_TOKEN: usize = 13;
/// Counter index: quarantined records emitted.
pub const HT_CNT_QUARANTINED: usize = 14;
/// Counter index: nested entries dropped (GHCB bin only).
pub const HT_CNT_NESTED_DROPPED: usize = 15;

/// VMBus-bin native counter count.
pub const HOST_VMBUS_COUNTERS: usize = 12;
/// Counter index: events seen.
pub const HT_VB_SEEN: usize = 0;
/// Counter index: emitted records.
pub const HT_VB_EMITTED: usize = 1;
/// Counter index: ring reserve failures.
pub const HT_VB_RING_DROPS: usize = 2;
/// Counter index: channel-table exhaustion.
pub const HT_VB_CHANNEL_EXHAUSTION: usize = 3;
/// Counter index: gpadl-table exhaustion.
pub const HT_VB_GPADL_EXHAUSTION: usize = 4;
/// Counter index: token space exhaustion.
pub const HT_VB_TOKEN_EXHAUSTION: usize = 5;
/// Counter index: probed-offset read failures.
pub const HT_VB_IDENTITY_FAILURE: usize = 6;
/// Counter index: optional event present but unprobed.
pub const HT_VB_FORMAT_DROPS: usize = 7;
/// Counter index: sticky overflow bits.
pub const HT_VB_OVERFLOW: usize = 8;
/// Counter index: active lineages.
pub const HT_VB_ACTIVE: usize = 9;
/// Counter index: last assigned token.
pub const HT_VB_NEXT_TOKEN: usize = 10;
/// Counter index: quarantined records emitted.
pub const HT_VB_QUARANTINED: usize = 11;

/// Native counter count for one host loader.
pub fn host_counter_count(loader: HostLoader) -> usize {
    match loader {
        HostLoader::Vmbus => HOST_VMBUS_COUNTERS,
        HostLoader::Ghcb | HostLoader::Tdx => HOST_NATIVE_COUNTERS,
        HostLoader::None => 0,
    }
}

/// Expected live geometry: (name, type, key, value, max entries).
pub const EXPECTED_HT_TDX_MAPS: [(&str, u32, u32, u32, u32); 8] = [
    ("mv_ht_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_ht_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 16),
    ("mv_ht_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_ht_tasks", BPF_MAP_TYPE_HASH, 32, 16, 4096),
    ("mv_ht_ops", BPF_MAP_TYPE_HASH, 32, 40, 4096),
    ("mv_ht_ranges", BPF_MAP_TYPE_HASH, 16, 24, 4096),
    ("mv_host", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_ht_offs", BPF_MAP_TYPE_ARRAY, 4, 8, 1),
];

/// Expected live geometry for the GHCB bin: the TDX set
/// without the range table it never uses, plus the per-CPU
/// recursion guard.
pub const EXPECTED_HT_GHCB_MAPS: [(&str, u32, u32, u32, u32); 8] = [
    ("mv_ht_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_ht_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 16),
    ("mv_ht_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_ht_tasks", BPF_MAP_TYPE_HASH, 32, 16, 4096),
    ("mv_ht_ops", BPF_MAP_TYPE_HASH, 32, 40, 4096),
    ("mv_host", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_ht_offs", BPF_MAP_TYPE_ARRAY, 4, 8, 1),
    ("mv_ht_guard", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
];

/// Expected live geometry for the VMBus bin: channel
/// and GPADL state plus the 64-slot offset table.
pub const EXPECTED_HT_VMBUS_MAPS: [(&str, u32, u32, u32, u32); 7] = [
    ("mv_ht_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_ht_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 12),
    ("mv_ht_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_ht_channels", BPF_MAP_TYPE_HASH, 8, 32, 1024),
    ("mv_ht_gpadls", BPF_MAP_TYPE_HASH, 8, 32, 1024),
    ("mv_host", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_ht_offs", BPF_MAP_TYPE_ARRAY, 4, 8, 64),
];

/// Declared non-per-CPU bytes: the §9 pairing geometry.
pub const HOST_TDX_MAPS_NONPERCPU: u64 = 9044228;
/// Declared non-per-CPU bytes: pairing plus the guard key.
pub const HOST_GHCB_MAPS_NONPERCPU: u64 = 9044232;
/// Declared non-per-CPU bytes: the §9 tracepoint geometry.
pub const HOST_VMBUS_MAPS_NONPERCPU: u64 = 8471496;

/// Encode one 48-byte host admission control block.
pub fn encode_host_control(
    epoch: u64,
    start_ns: u64,
    end_ns: u64,
    open: bool,
    observe: bool,
) -> [u8; HOST_CONTROL_LEN] {
    let mut out = [0u8; HOST_CONTROL_LEN];
    out[0..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..16].copy_from_slice(&start_ns.to_le_bytes());
    out[16..24].copy_from_slice(&end_ns.to_le_bytes());
    out[24..32].copy_from_slice(&(open as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(observe as u64).to_le_bytes());
    out
}

/// One ring poll outcome.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostPoll {
    /// False on transport failure; true with empty data on timeout.
    pub ok: bool,
    /// One raw wire record, or empty on timeout.
    pub data: Vec<u8>,
}

/// One native counter snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostCounters {
    /// False when the counters are unreadable.
    pub ok: bool,
    /// Native counters in `HT_CNT_*` / `HT_VB_*` order.
    pub values: Vec<u64>,
}

/// Owned host tracing transport contract.
///
/// Method signatures only: prepare opens the object, attach
/// enables the hooks, control writes the admission window,
/// poll/counters read records and counters, detach/close
/// release. Mirrors the lifetimes transport one channel over.
pub trait HostKernel {
    /// Open the host object and check it into a readable state.
    fn prepare(&mut self, control: &[u8]) -> OpOut;
    /// Attach the host hooks.
    fn attach(&mut self) -> OpOut;
    /// Write the admission control block with readback.
    fn control(&mut self, value: &[u8]) -> OpOut;
    /// Poll one ring record, waiting at most `timeout_ms`.
    fn poll(&mut self, timeout_ms: i64) -> HostPoll;
    /// Read back the native counters.
    fn counters(&mut self) -> HostCounters;
    /// Detach the host hooks.
    fn detach(&mut self) -> OpOut;
    /// Close the host object.
    fn close(&mut self) -> OpOut;
}

/// Fixture host source: scripted records and counters.
///
/// `poll` serves each scripted record once (in order) as wire
/// bytes, then idles; `counters` serves the scripted vector.
/// Control writes validate the length only. Relative
/// fixtures rebase scripted epochs and timestamps onto the
/// installed control block, so scripted joins stay exact
/// under any scripted clock.
pub struct FixtureHost {
    /// Scripted records in serve order.
    records: Vec<Host>,
    /// Scripted counters.
    counters: Vec<u64>,
    /// True once prepared.
    open: bool,
    /// True when records carry control-relative times.
    relative: bool,
    /// Installed control epoch.
    epoch: u64,
    /// Installed control start.
    base_ns: u64,
}

impl FixtureHost {
    /// Script one record/counter outcome.
    pub fn new(records: Vec<Host>, counters: Vec<u64>) -> Self {
        Self {
            records,
            counters,
            open: false,
            relative: false,
            epoch: 0,
            base_ns: 0,
        }
    }

    /// Script records with entry/exit as offsets from the
    /// admission-open control start (epochs rebase onto
    /// the admission-open control epoch).
    pub fn new_relative(records: Vec<Host>, counters: Vec<u64>) -> Self {
        Self {
            records,
            counters,
            open: false,
            relative: true,
            epoch: 0,
            base_ns: 0,
        }
    }

    /// Rebase one scripted record onto the installed control.
    /// A scripted entry of zero is the exit-only marker,
    /// not offset zero: it survives rebasing as unknown.
    fn rebase(&self, record: &Host) -> Host {
        if !self.relative {
            return *record;
        }
        let mut rebased = *record;
        rebased.epoch = self.epoch;
        if record.entry_ns != 0 {
            rebased.entry_ns = self.base_ns.saturating_add(record.entry_ns);
        }
        rebased.exit_ns = self.base_ns.saturating_add(record.exit_ns);
        rebased
    }
}

impl HostKernel for FixtureHost {
    fn prepare(&mut self, _control: &[u8]) -> OpOut {
        self.open = true;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn attach(&mut self) -> OpOut {
        OpOut {
            ok: self.open,
            message: String::new(),
        }
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        // Relative fixtures anchor to the admission-open
        // control block: records emit while admission is
        // open, so close-time rewrites (which restate the
        // attach frame) must not move the anchor.
        if self.open && value.len() == HOST_CONTROL_LEN {
            let mut open = [0u8; 8];
            open.copy_from_slice(&value[24..32]);
            if u64::from_le_bytes(open) != 0 {
                let mut epoch = [0u8; 8];
                let mut base = [0u8; 8];
                epoch.copy_from_slice(&value[0..8]);
                base.copy_from_slice(&value[8..16]);
                self.epoch = u64::from_le_bytes(epoch);
                self.base_ns = u64::from_le_bytes(base);
            }
        }
        OpOut {
            ok: self.open && value.len() == HOST_CONTROL_LEN,
            message: String::new(),
        }
    }

    fn poll(&mut self, _timeout_ms: i64) -> HostPoll {
        if !self.open || self.records.is_empty() {
            return HostPoll {
                ok: true,
                data: Vec::new(),
            };
        }
        let record = self.rebase(&self.records[0]);
        self.records.remove(0);
        HostPoll {
            ok: true,
            data: encode_host(&record).to_vec(),
        }
    }

    fn counters(&mut self) -> HostCounters {
        HostCounters {
            ok: self.open,
            values: self.counters.clone(),
        }
    }

    fn detach(&mut self) -> OpOut {
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn close(&mut self) -> OpOut {
        self.open = false;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }
}

/// One host capture's retained facts and counted loss.
#[derive(Debug, Clone, Default)]
pub struct HostCaptureData {
    /// Retained facts in ingest order.
    pub facts: Vec<ExposureFact>,
    /// True when any transport loss was counted.
    pub transport_loss: bool,
    /// Exact counted detail loss.
    pub detail_drops: u64,
    /// Counted identity failures.
    pub identity_failures: u64,
    /// Next capture-wide ingest ordinal.
    pub next_ordinal: u64,
    /// VMBus lineage table.
    pub ingest: HostIngest,
    /// True when the close's final counters read.
    pub final_counters_read: bool,
    /// GHCB and TDX facts rendered so far, kept or not.
    pub rendered: u64,
    /// One kept fact per this many rendered (0 reads as 1).
    pub stride: u64,
}

impl HostCaptureData {
    /// An empty capture.
    pub fn new() -> Self {
        Self::default()
    }

    /// Count one exact detail drop.
    fn count_drop(&mut self) {
        self.detail_drops = self.detail_drops.saturating_add(1);
        self.transport_loss = true;
    }

    /// Consume one raw ring record. Decode failures,
    /// normalization drops and markers count as detail loss;
    /// attach-without-offer counts as an identity failure.
    /// VMBus: only the retained prefix updates lineage state,
    /// and once full every row is a counted detail drop. GHCB
    /// and TDX facts stand alone, so past the bound they are
    /// thinned to an even sample of the whole window.
    pub fn consume(&mut self, raw: &[u8], readiness: &HostReadiness) {
        self.next_ordinal = self.next_ordinal.saturating_add(1);
        let record = match decode_host(raw) {
            Ok(record) => record,
            Err(_) => {
                self.count_drop();
                return;
            }
        };
        let vmbus = record.source == MV_HT_SOURCE_VMBUS;
        if vmbus && self.facts.len() >= HOST_MAX_RETAINED {
            self.count_drop();
            return;
        }
        match self.ingest.ingest(&record, readiness, self.next_ordinal) {
            HostIngestOut::Fact(fact) if vmbus => self.facts.push(fact),
            HostIngestOut::Fact(fact) => self.keep_even(fact),
            HostIngestOut::Drop => self.count_drop(),
            HostIngestOut::IdentityFailure => {
                self.identity_failures = self.identity_failures.saturating_add(1);
            }
        }
    }

    /// Keep every `stride`-th rendered fact. When full, drop every
    /// other kept fact and double the stride, so the kept facts stay
    /// evenly spread over the window and in ring order.
    fn keep_even(&mut self, fact: ExposureFact) {
        let index = self.rendered;
        self.rendered = self.rendered.saturating_add(1);
        if !index.is_multiple_of(self.stride.max(1)) {
            self.count_drop();
            return;
        }
        if self.facts.len() >= HOST_MAX_RETAINED {
            let before = self.facts.len();
            let mut position = 0usize;
            self.facts.retain(|_| {
                position += 1;
                position % 2 == 1
            });
            let evicted = (before - self.facts.len()) as u64;
            self.detail_drops = self.detail_drops.saturating_add(evicted);
            self.transport_loss = true;
            self.stride = self.stride.max(1).saturating_mul(2);
            if !index.is_multiple_of(self.stride) {
                self.count_drop();
                return;
            }
        }
        self.facts.push(fact);
    }

    /// Fold one native counter snapshot into the loss
    /// counts: ring drops join the exact detail sum,
    /// while exhaustion, identity, format, and overflow
    /// signals mark transport loss. Short vectors refuse
    /// loudly. Counter meanings are per-bin (§4).
    pub fn fold_counters(&mut self, counters: &HostCounters, loader: HostLoader) {
        if !counters.ok || counters.values.len() != host_counter_count(loader) {
            self.transport_loss = true;
            return;
        }
        let (ring_drops, loss) = match loader {
            HostLoader::Vmbus => (
                counters.values[HT_VB_RING_DROPS],
                counters.values[HT_VB_CHANNEL_EXHAUSTION]
                    | counters.values[HT_VB_GPADL_EXHAUSTION]
                    | counters.values[HT_VB_TOKEN_EXHAUSTION]
                    | counters.values[HT_VB_IDENTITY_FAILURE]
                    | counters.values[HT_VB_FORMAT_DROPS]
                    | counters.values[HT_VB_OVERFLOW],
            ),
            HostLoader::Ghcb | HostLoader::Tdx => (
                counters.values[HT_CNT_RING_DROPS],
                counters.values[HT_CNT_OP_EXHAUSTION]
                    | counters.values[HT_CNT_RANGE_EXHAUSTION]
                    | counters.values[HT_CNT_TOKEN_EXHAUSTION]
                    | counters.values[HT_CNT_IDENTITY_FAILURE]
                    | counters.values[HT_CNT_NESTING_EXHAUSTION]
                    | counters.values[HT_CNT_UNMATCHED]
                    | counters.values[HT_CNT_OVERFLOW],
            ),
            HostLoader::None => return,
        };
        self.detail_drops = self.detail_drops.saturating_add(ring_drops);
        if ring_drops != 0 || loss != 0 {
            self.transport_loss = true;
        }
        let identity = match loader {
            HostLoader::Vmbus => counters.values[HT_VB_IDENTITY_FAILURE],
            HostLoader::Ghcb | HostLoader::Tdx => counters.values[HT_CNT_IDENTITY_FAILURE],
            HostLoader::None => 0,
        };
        self.identity_failures = self.identity_failures.saturating_add(identity);
    }

    /// Drained records for the close accounting leg:
    /// retained facts plus counted detail drops.
    pub fn drained(&self) -> u64 {
        self.detail_drops.saturating_add(self.facts.len() as u64)
    }
}

fn refused_op(message: &str) -> OpOut {
    OpOut {
        ok: false,
        message: message.to_string(),
    }
}

fn map_data(map: &Map) -> Option<&MapData> {
    match map {
        Map::Array(data) | Map::HashMap(data) | Map::PerCpuArray(data) | Map::RingBuf(data) => {
            Some(data)
        }
        _ => None,
    }
}

/// Live geometry of one loaded map.
fn live_geometry(bpf: &Ebpf, name: &str) -> Option<(u32, u32, u32, u32)> {
    let map = bpf.map(name)?;
    let data = map_data(map)?;
    let info = data.info().ok()?;
    let map_type = info.map_type().ok()? as u32;
    Some((
        map_type,
        info.key_size(),
        info.value_size(),
        info.max_entries(),
    ))
}

fn read_array_u64(bpf: &Ebpf, name: &str, key: u32) -> Option<u64> {
    let map = bpf.map(name)?;
    let array = Array::<_, u64>::try_from(map).ok()?;
    array.get(&key, 0).ok()
}

fn read_array_bytes<const N: usize>(bpf: &Ebpf, name: &str, key: u32) -> Option<[u8; N]> {
    let map = bpf.map(name)?;
    let array = Array::<_, [u8; N]>::try_from(map).ok()?;
    array.get(&key, 0).ok()
}

fn write_array_u64(bpf: &mut Ebpf, name: &str, key: u32, value: u64) -> bool {
    let Some(map) = bpf.map_mut(name) else {
        return false;
    };
    let Ok(mut array) = Array::<_, u64>::try_from(map) else {
        return false;
    };
    array.set(key, value, 0).is_ok()
}

fn write_array_bytes<const N: usize>(bpf: &mut Ebpf, name: &str, key: u32, value: [u8; N]) -> bool {
    let Some(map) = bpf.map_mut(name) else {
        return false;
    };
    let Ok(mut array) = Array::<_, [u8; N]>::try_from(map) else {
        return false;
    };
    array.set(key, value, 0).is_ok()
}

/// One live host attach link.
enum HostLink {
    /// Entry program with its link id.
    Enter { program: String, id: FEntryLinkId },
    /// Exit program with its link id.
    Exit { program: String, id: FExitLinkId },
    /// Tracepoint program with its link id.
    Trace {
        program: String,
        id: TracePointLinkId,
    },
}

/// One owned native host session.
struct HostNativeSession {
    /// Loaded object; dropped on close.
    bpf: Ebpf,
    /// Pinned ring consumer for the session's life.
    consumer: RingBuf<MapData>,
    /// Live attach links in attach order.
    links: Vec<HostLink>,
}

/// Native host source: explicit ELF bytes plus one owned session.
pub struct NativeHost {
    /// Object bytes to load at prepare.
    elf: Vec<u8>,
    /// The one loader this backend serves.
    loader: HostLoader,
    /// Preflighted birth offset (pairing bins).
    birth_offset: u64,
    /// True when the birth offset was preflighted.
    has_birth_offset: bool,
    /// Preflighted format offsets in slot order (VMBus bin).
    format_offsets: Vec<u64>,
    /// Tracepoint events to skip at attach (absent
    /// optional events only; anything else refuses).
    skip_events: Vec<String>,
    /// Owned session while open.
    session: Option<HostNativeSession>,
}

impl NativeHost {
    /// A closed source; call [`NativeHost::setup`] next.
    pub fn new() -> Self {
        Self {
            elf: Vec::new(),
            loader: HostLoader::None,
            birth_offset: 0,
            has_birth_offset: false,
            format_offsets: Vec::new(),
            skip_events: Vec::new(),
            session: None,
        }
    }

    /// Stage the object bytes for one loader.
    pub fn setup(&mut self, elf: Vec<u8>, loader: HostLoader) {
        self.elf = elf;
        self.loader = loader;
    }

    /// Carry the admission-preflighted birth offset into
    /// the loader: prepare writes it verbatim instead of
    /// re-resolving.
    pub fn set_preflighted_birth(&mut self, offset: u64) {
        self.birth_offset = offset;
        self.has_birth_offset = true;
    }

    /// Carry the admission-preflighted format table into
    /// the loader: prepare writes it verbatim in slot
    /// order instead of re-resolving.
    pub fn set_preflighted_formats(&mut self, offsets: Vec<u64>) {
        self.format_offsets = offsets;
    }

    /// Skip these tracepoint events at attach. Only
    /// optional events skip; naming a mandatory hook
    /// refuses attach.
    pub fn set_skip_events(&mut self, events: Vec<String>) {
        self.skip_events = events;
    }

    /// Stage the embedded object bytes for the loader, when present.
    pub fn setup_embedded(&mut self, loader: HostLoader) -> bool {
        match embedded_object(host_bin_for_loader(loader)) {
            Some(bytes) => {
                self.setup(bytes.to_vec(), loader);
                true
            }
            None => false,
        }
    }

    /// Write the preflighted offsets into `mv_ht_offs`
    /// with readback: the birth offset at slot 0 for
    /// pairing bins, the format table in slot order for
    /// the VMBus bin.
    fn install_offsets(bpf: &mut Ebpf, loader: HostLoader, birth: u64, formats: &[u64]) -> bool {
        match loader {
            HostLoader::Ghcb | HostLoader::Tdx => {
                if birth == 0 {
                    return false;
                }
                if !write_array_u64(bpf, "mv_ht_offs", 0, birth) {
                    return false;
                }
                read_array_u64(bpf, "mv_ht_offs", 0) == Some(birth)
            }
            HostLoader::Vmbus => {
                if formats.len() != vmbus_slots().len() {
                    return false;
                }
                for (index, offset) in formats.iter().enumerate() {
                    let key = index as u32;
                    if !write_array_u64(bpf, "mv_ht_offs", key, *offset) {
                        return false;
                    }
                    if read_array_u64(bpf, "mv_ht_offs", key) != Some(*offset) {
                        return false;
                    }
                }
                true
            }
            HostLoader::None => false,
        }
    }

    /// Detach every live link in reverse order.
    fn detach_links(session: &mut HostNativeSession) -> bool {
        let links = std::mem::take(&mut session.links);
        let mut ok = true;
        for link in links.into_iter().rev() {
            let detached = match link {
                HostLink::Enter { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
                HostLink::Exit { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
                HostLink::Trace { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut TracePoint, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
            };
            if !detached {
                ok = false;
            }
        }
        ok
    }
}

impl Default for NativeHost {
    fn default() -> Self {
        Self::new()
    }
}

impl HostKernel for NativeHost {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        if self.session.is_some() {
            return refused_op("host already open");
        }
        if self.elf.len() < 64 || self.elf[0..4] != [0x7f, b'E', b'L', b'F'] {
            return refused_op("host open/load unavailable");
        }
        let mut loader = EbpfLoader::new();
        let live_btf = Btf::from_sys_fs().ok();
        loader.btf(live_btf.as_ref());
        let mut bpf = match loader.load(&self.elf) {
            Ok(bpf) => bpf,
            Err(_) => return refused_op("host open/load unavailable"),
        };
        let expected: &[(&str, u32, u32, u32, u32)] = match self.loader {
            HostLoader::Ghcb => &EXPECTED_HT_GHCB_MAPS,
            HostLoader::Tdx => &EXPECTED_HT_TDX_MAPS,
            HostLoader::Vmbus => &EXPECTED_HT_VMBUS_MAPS,
            HostLoader::None => return refused_op("host open/load unavailable"),
        };
        for (name, want_type, want_key, want_value, want_max) in expected {
            let geometry = live_geometry(&bpf, name);
            if geometry != Some((*want_type, *want_key, *want_value, *want_max)) {
                return refused_op("host map geometry");
            }
        }
        if !self.has_birth_offset && self.loader != HostLoader::Vmbus {
            return refused_op("host offsets unavailable");
        }
        if !Self::install_offsets(
            &mut bpf,
            self.loader,
            self.birth_offset,
            &self.format_offsets,
        ) {
            return refused_op("host offsets unavailable");
        }
        let consumer = match bpf.map("mv_host") {
            Some(map) => match open_consumer(map, "mv_host") {
                Ok(consumer) => consumer,
                Err(_) => return refused_op("host open/load unavailable"),
            },
            None => return refused_op("host open/load unavailable"),
        };
        let session = HostNativeSession {
            bpf,
            consumer,
            links: Vec::new(),
        };
        for index in 0..host_counter_count(self.loader) {
            match read_array_u64(&session.bpf, "mv_ht_counts", index as u32) {
                Some(0) => {}
                _ => return refused_op("host initial counters unavailable"),
            }
        }
        self.session = Some(session);
        self.control(control)
    }

    fn attach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused_op("host not open");
        };
        if !session.links.is_empty() {
            return refused_op("host attach failed");
        }
        let live_btf = match Btf::from_sys_fs() {
            Ok(btf) => btf,
            Err(_) => return refused_op("host attach failed"),
        };
        for spec in host_attach_specs(self.loader) {
            if spec.kind == AttachKind::Tracepoint
                && self.skip_events.iter().any(|event| event == &spec.target_b)
            {
                // Absent optional events skip their program;
                // a skip naming a mandatory hook refuses.
                if !is_optional_hook(&format!("hyperv:{}", spec.target_b)) {
                    Self::detach_links(session);
                    return refused_op("host attach failed");
                }
                continue;
            }
            let loaded = match spec.kind {
                AttachKind::FEntry => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.load(&spec.target_a, &live_btf).is_ok()),
                AttachKind::FExit => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.load(&spec.target_a, &live_btf).is_ok()),
                AttachKind::Tracepoint => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut TracePoint, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some(),
            };
            if !loaded {
                Self::detach_links(session);
                return refused_op("host attach failed");
            }
            let link = match spec.kind {
                AttachKind::FEntry => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .and_then(|typed| typed.attach().ok())
                    .map(|id| HostLink::Enter {
                        program: spec.program.clone(),
                        id,
                    }),
                AttachKind::FExit => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .and_then(|typed| typed.attach().ok())
                    .map(|id| HostLink::Exit {
                        program: spec.program.clone(),
                        id,
                    }),
                AttachKind::Tracepoint => session
                    .bpf
                    .program_mut(&spec.program)
                    .and_then(|raw| {
                        let typed: Result<&mut TracePoint, _> = raw.try_into();
                        typed.ok()
                    })
                    .and_then(|typed| typed.attach(&spec.target_a, &spec.target_b).ok())
                    .map(|id| HostLink::Trace {
                        program: spec.program.clone(),
                        id,
                    }),
            };
            match link {
                Some(link) => session.links.push(link),
                None => {
                    Self::detach_links(session);
                    return refused_op("host attach failed");
                }
            }
        }
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused_op("host control unavailable");
        };
        if value.len() != HOST_CONTROL_LEN {
            return refused_op("host control unavailable");
        }
        let mut block = [0u8; HOST_CONTROL_LEN];
        block.copy_from_slice(value);
        if !write_array_bytes(&mut session.bpf, "mv_ht_control", 0, block) {
            return refused_op("host control write/readback failed");
        }
        match read_array_bytes::<HOST_CONTROL_LEN>(&session.bpf, "mv_ht_control", 0) {
            Some(actual) if actual == block => OpOut {
                ok: true,
                message: String::new(),
            },
            _ => refused_op("host control write/readback failed"),
        }
    }

    fn poll(&mut self, timeout_ms: i64) -> HostPoll {
        let Some(session) = self.session.as_mut() else {
            return HostPoll {
                ok: false,
                data: Vec::new(),
            };
        };
        let wait = u64::from(timeout_ms.clamp(0, u32::MAX as i64) as u32);
        let deadline = Instant::now() + Duration::from_millis(wait);
        loop {
            if let Some(item) = session.consumer.next() {
                return HostPoll {
                    ok: true,
                    data: item.to_vec(),
                };
            }
            if Instant::now() >= deadline {
                return HostPoll {
                    ok: true,
                    data: Vec::new(),
                };
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            std::thread::sleep(remaining.min(HOST_POLL_STEP));
        }
    }

    fn counters(&mut self) -> HostCounters {
        let empty = HostCounters {
            ok: false,
            values: Vec::new(),
        };
        let Some(session) = self.session.as_ref() else {
            return empty;
        };
        let mut values = Vec::with_capacity(host_counter_count(self.loader));
        for index in 0..host_counter_count(self.loader) {
            match read_array_u64(&session.bpf, "mv_ht_counts", index as u32) {
                Some(value) => values.push(value),
                None => return empty,
            }
        }
        HostCounters { ok: true, values }
    }

    fn detach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return OpOut {
                ok: true,
                message: String::new(),
            };
        };
        if Self::detach_links(session) {
            OpOut {
                ok: true,
                message: String::new(),
            }
        } else {
            refused_op("host detach failed")
        }
    }

    fn close(&mut self) -> OpOut {
        if self.session.is_none() {
            return OpOut {
                ok: true,
                message: String::new(),
            };
        }
        let detach_ok = match self.session.as_mut() {
            Some(session) => Self::detach_links(session),
            None => true,
        };
        if !detach_ok {
            return refused_op("host close failed");
        }
        self.session = None;
        OpOut {
            ok: true,
            message: String::new(),
        }
    }
}

/// Mint channel and GPADL objects from retained
/// VMBus facts: one object per observed
/// `(token, generation)` lineage on an
/// object-bearing fact. Channels read class
/// `channel`, GPADL transfers class `buffer`, both
/// under `channel_relid` originated at
/// `vmbus-channels`. Teardown of one lineage never
/// touches another: grouping is token-plus-generation
/// only. A lineage with any rejection quarantines;
/// with any answered teardown releases; else it
/// stands live. A teardown send never proves
/// release: only the peer's answer (result) or a
/// host-driven lifecycle leg (rescind) retires the
/// lineage. No revert boundary exists in v1, so
/// none is set.
pub fn build_host_objects(facts: &[ExposureFact], transport_loss: bool) -> Vec<ExposureObject> {
    type Witness<'a> = (usize, &'a str);

    #[derive(Default)]
    struct Lineage<'a> {
        evidence: Vec<Witness<'a>>,
        buffer: Option<Witness<'a>>,
        rejection: Option<Witness<'a>>,
        release: Option<Witness<'a>>,
    }

    // Sort lineages by their canonical (opaque token, generation)
    // key without rescanning the event stream per object. Evidence
    // remains in the original event order within each lineage.
    let mut lineages = BTreeMap::<(&str, u64), Lineage<'_>>::new();
    for (ordinal, fact) in facts.iter().enumerate() {
        if fact.source_id != "vmbus-channels" || !fact.object_token.present {
            continue;
        }
        let Some(token) = fact.object_token.value.as_deref().filter(|s| !s.is_empty()) else {
            continue;
        };
        let row = lineages.entry((token, fact.generation)).or_default();
        let witness = (ordinal, fact.evidence_id.as_str());
        if fact.kind.starts_with("gpadl-") {
            row.buffer.get_or_insert(witness);
        }
        if fact.semantics == "native_rejection" {
            row.rejection.get_or_insert(witness);
        }
        // A send is not release; only the response or rescind is.
        if fact.kind.contains("teardown") && fact.semantics != "request" {
            row.release.get_or_insert(witness);
        }
        if row.evidence.len() < MAX_OBJECT_STATE_EVIDENCE {
            row.evidence.push(witness);
        }
    }

    lineages
        .into_iter()
        .map(|((token, generation), mut row)| {
            let class = if row.buffer.is_some() {
                "buffer"
            } else {
                "channel"
            };
            let (lifecycle_status, state) = if row.rejection.is_some() {
                ("quarantined", "quarantined")
            } else if row.release.is_some() {
                ("released", "steady")
            } else {
                ("live", "active")
            };
            let mut required = [row.buffer, row.rejection.or(row.release)];
            let prefix_end = row.evidence.last().map(|(ordinal, _)| *ordinal);
            if required
                .iter()
                .flatten()
                .any(|(ordinal, _)| Some(*ordinal) > prefix_end)
            {
                // All facts are still present in the event stream,
                // but the session's references must fit its reader
                // bound. Save a late decisive class or status link.
                row.evidence
                    .truncate(MAX_OBJECT_STATE_EVIDENCE - required.len());
                let prefix_end = row.evidence.last().map(|(ordinal, _)| *ordinal);
                required.sort_unstable_by_key(|witness| witness.map(|(ordinal, _)| ordinal));
                row.evidence.extend(
                    required
                        .into_iter()
                        .flatten()
                        .filter(|(ordinal, _)| Some(*ordinal) > prefix_end),
                );
                row.evidence.dedup_by_key(|(ordinal, _)| *ordinal);
            }
            ExposureObject {
                object_token: token.to_string(),
                generation,
                object_class: class.to_string(),
                namespace: "channel_relid".to_string(),
                origin_source: "vmbus-channels".to_string(),
                lifecycle_status: lifecycle_status.to_string(),
                state: state.to_string(),
                state_evidence: row
                    .evidence
                    .into_iter()
                    .map(|(_, id)| id.to_string())
                    .collect(),
                expected_boundary: None,
                uncertainty: Uncertainty {
                    alias_unknown: false,
                    reuse_unknown: false,
                    loss_unknown: transport_loss || row.rejection.is_some(),
                    events_missed: transport_loss,
                },
            }
        })
        .collect()
}

/// Parse-check the host object geometry without
/// loading: the bin's frozen programs plus its frozen
/// maps at their exact geometry, nothing more.
pub fn check_host_object_geometry(elf: &[u8], loader: HostLoader) -> bool {
    let object = match aya_obj::Object::parse(elf) {
        Ok(object) => object,
        Err(_) => return false,
    };
    let specs = host_attach_specs(loader);
    if specs.is_empty() || object.programs.len() != specs.len() {
        return false;
    }
    for spec in &specs {
        if !object.programs.contains_key(spec.program.as_str()) {
            return false;
        }
    }
    let expected: &[(&str, u32, u32, u32, u32)] = match loader {
        HostLoader::Ghcb => &EXPECTED_HT_GHCB_MAPS,
        HostLoader::Tdx => &EXPECTED_HT_TDX_MAPS,
        HostLoader::Vmbus => &EXPECTED_HT_VMBUS_MAPS,
        HostLoader::None => return false,
    };
    if object.maps.len() != expected.len() {
        return false;
    }
    for (name, want_type, want_key, want_value, want_max) in expected {
        let Some(map) = object.maps.get(*name) else {
            return false;
        };
        if map.map_type() != *want_type
            || map.key_size() != *want_key
            || map.value_size() != *want_value
            || map.max_entries() != *want_max
        {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use memveil_ebpf_common::{MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED};

    /// A BTF image holding one `es_result` enum with these values.
    fn es_result_btf(values: &[(&str, u32)]) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut intern = |name: &str| {
            let offset = strings.len() as u32;
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
            offset
        };
        let mut types = Vec::new();
        types.extend_from_slice(&intern("es_result").to_le_bytes());
        types.extend_from_slice(&((6u32 << 24) | values.len() as u32).to_le_bytes());
        types.extend_from_slice(&4u32.to_le_bytes());
        for (name, value) in values {
            types.extend_from_slice(&intern(name).to_le_bytes());
            types.extend_from_slice(&value.to_le_bytes());
        }
        let mut out = Vec::new();
        out.extend_from_slice(&0xeb9fu16.to_le_bytes());
        out.extend_from_slice(&[1, 0]);
        for word in [
            24,
            0,
            types.len() as u32,
            types.len() as u32,
            strings.len() as u32,
        ] {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&types);
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn es_result_check_needs_every_value_the_exit_reads() {
        assert_eq!(check_es_result(&es_result_btf(&ES_RESULT_VALUES)), Ok(()));
        let mut moved = ES_RESULT_VALUES;
        moved[0].1 = 7;
        assert_eq!(
            check_es_result(&es_result_btf(&moved)),
            Err("es_result ES_OK is 7, the probe reads 0".to_string())
        );
        assert_eq!(
            check_es_result(&es_result_btf(&ES_RESULT_VALUES[..5])),
            Err("es_result ES_RETRY is not in this kernel's BTF".to_string())
        );
        assert!(check_es_result(b"not btf").is_err());
    }

    fn readiness_for(sources: &[&str]) -> HostReadiness {
        HostReadiness {
            profile_id: "test".to_string(),
            evidence_class: "test".to_string(),
            evidence: HostRuntimeEvidence {
                document_source: String::new(),
                page_size: 4096,
                ..Default::default()
            },
            cell: "sev-snp".to_string(),
            bin: "host-ghcb".to_string(),
            sources: sources.iter().map(|id| id.to_string()).collect(),
            epoch: 9,
            asserted: false,
            birth_offset: 0,
            format_offsets: Vec::new(),
        }
    }

    fn record(source: u16, kind: u16, aux: u16) -> Host {
        Host {
            kind,
            flags: 0,
            source,
            seq: 0,
            entry_ns: 100,
            exit_ns: 200,
            token: 5,
            generation: 0,
            epoch: 9,
            pages: 0,
            result: 0,
            aux,
        }
    }

    #[test]
    fn slots_table_covers_thirty_used() {
        let slots = vmbus_slots();
        assert_eq!(slots.len(), 30);
        assert_eq!(slots[0], ("vmbus_onoffer", "child_relid"));
        assert_eq!(slots[29], ("vmbus_send_tl_connect_request", "ret"));
        // The version-response event reads nothing.
        assert!(
            !slots
                .iter()
                .any(|(event, _)| *event == "vmbus_onversion_response")
        );
        // Table order matches hook order.
        let events: Vec<&str> = VMBUS_READ_FIELDS.iter().map(|(event, _)| *event).collect();
        let hooks: Vec<&str> = VMBUS_HOOKS
            .iter()
            .map(|hook| hook.strip_prefix("hyperv:").unwrap_or(hook))
            .collect();
        assert_eq!(events, hooks);
    }

    #[test]
    fn slots_table_pins_every_offset_slot() {
        // The BPF bin compiles this table in as its SLOT_*
        // constants, so the host side pins every (event,
        // field) pair literally: any reorder or rename
        // fails here before it can desync the probe reads.
        let slots = vmbus_slots();
        let want: [(&str, &str); 30] = [
            ("vmbus_onoffer", "child_relid"),
            ("vmbus_onoffer_rescind", "child_relid"),
            ("vmbus_open", "child_relid"),
            ("vmbus_open", "gpadlhandle"),
            ("vmbus_open", "ret"),
            ("vmbus_onopen_result", "child_relid"),
            ("vmbus_onopen_result", "status"),
            ("vmbus_close_internal", "child_relid"),
            ("vmbus_close_internal", "ret"),
            ("vmbus_release_relid", "child_relid"),
            ("vmbus_release_relid", "ret"),
            ("vmbus_establish_gpadl_header", "child_relid"),
            ("vmbus_establish_gpadl_header", "gpadl"),
            ("vmbus_establish_gpadl_header", "ret"),
            ("vmbus_establish_gpadl_body", "gpadl"),
            ("vmbus_establish_gpadl_body", "ret"),
            ("vmbus_ongpadl_created", "child_relid"),
            ("vmbus_ongpadl_created", "gpadl"),
            ("vmbus_ongpadl_created", "status"),
            ("vmbus_teardown_gpadl", "child_relid"),
            ("vmbus_teardown_gpadl", "gpadl"),
            ("vmbus_teardown_gpadl", "ret"),
            ("vmbus_ongpadl_torndown", "gpadl"),
            ("vmbus_negotiate_version", "ret"),
            ("vmbus_request_offers", "ret"),
            ("vmbus_send_modifychannel", "child_relid"),
            ("vmbus_send_modifychannel", "ret"),
            ("vmbus_onmodifychannel_response", "child_relid"),
            ("vmbus_onmodifychannel_response", "status"),
            ("vmbus_send_tl_connect_request", "ret"),
        ];
        assert_eq!(slots.len(), want.len());
        for (index, pair) in want.iter().enumerate() {
            assert_eq!(slots[index], *pair, "slot {index}");
        }
    }

    #[test]
    fn vmbus_offsets_must_be_readable_by_the_probe() {
        let want = [VmbusReadField {
            name: "child_relid",
            size: 4,
            signed: false,
        }];
        let field = |offset| HostFormatField {
            name: "child_relid".to_string(),
            offset,
            size: 4,
            signed: false,
        };
        assert_eq!(vmbus_field_offsets(&[field(8)], &want), Some(vec![8]));
        assert_eq!(vmbus_field_offsets(&[field(2044)], &want), Some(vec![2044]));
        // Inside the common header, past the record, or negative.
        for offset in [-1, 0, 7, 2045, 4096] {
            assert_eq!(
                vmbus_field_offsets(&[field(offset)], &want),
                None,
                "{offset}"
            );
        }
    }

    #[test]
    fn format_parser_checks_signed_and_shape() {
        let good = b"name: vmbus_open\nID: 42\nformat:\n\tfield:unsigned int child_relid;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:int ret;\toffset:12;\tsize:4;\tsigned:1;\n";
        let fields = parse_host_format(good).expect("good format parses");
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].name, "child_relid");
        assert_eq!(fields[0].offset, 8);
        assert!(!fields[0].signed);
        assert!(fields[1].signed);
        // A re-signed field parses (the probe compares the bit).
        let resigned = b"field:unsigned int child_relid;\toffset:8;\tsize:4;\tsigned:1;\n";
        let fields = parse_host_format(resigned).expect("signed bit parses");
        assert!(fields[0].signed);
        // Malformed lines refuse.
        for bad in [
            "field:unsigned int child_relid;\toffset:8;\tsize:4;\n",
            "field:unsigned int child_relid;\toffset:x;\tsize:4;\tsigned:0;\n",
            "field:unsigned int child_relid;\toffset:8;\tsize:4;\tsigned:2;\n",
            "field:;\toffset:8;\tsize:4;\tsigned:0;\n",
        ] {
            assert!(parse_host_format(bad.as_bytes()).is_none(), "{bad}");
        }
        // Duplicate names refuse.
        let dup = b"field:unsigned int a;\toffset:0;\tsize:4;\tsigned:0;\nfield:unsigned int a;\toffset:4;\tsize:4;\tsigned:0;\n";
        assert!(parse_host_format(dup).is_none());
    }

    #[test]
    fn optional_hook_failures_never_refuse() {
        let binding = HostProfileBinding {
            document_source: String::new(),
            profile_id: "test".to_string(),
            status: "admitted".to_string(),
            evidence_class: "test".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            page_size: 4096,
            config_sha256: "c".to_string(),
            btf_sha256: "b".to_string(),
            object_sha256: "o".to_string(),
            required_technology: "snp".to_string(),
            required_topology: String::new(),
            host_bin: "host-vmbus".to_string(),
            host_sources: vec!["vmbus-channels".to_string()],
        };
        let absent = || HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        };
        let mandatory: Vec<HostHookVerdict> = VMBUS_HOOKS
            .iter()
            .filter(|hook| !is_optional_hook(hook))
            .map(|hook| HostHookVerdict {
                hook: hook.to_string(),
                ok: true,
                detail: HostHookDetail::Ok,
            })
            .collect();
        let optional: Vec<HostHookVerdict> = VMBUS_HOOKS
            .iter()
            .filter(|hook| is_optional_hook(hook))
            .map(|hook| HostHookVerdict {
                hook: hook.to_string(),
                ok: false,
                detail: HostHookDetail::FormatAbsent,
            })
            .collect();
        assert_eq!(optional.len(), 6);
        let mut inventory = mandatory.clone();
        inventory.extend(optional);
        let evidence = HostRuntimeEvidence {
            document_source: String::new(),
            release: "7.0.14-test".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            page_size: 4096,
            config_sha256: "c".to_string(),
            btf_sha256: "b".to_string(),
            object_sha256: "o".to_string(),
            guest_tech: "snp".to_string(),
            hyperv: absent(),
            hook_inventory: inventory,
            ..Default::default()
        };
        let selection = HostSelection { host: true };
        assert!(matches!(
            admit_host(selection, &binding, &evidence),
            HostDispatch::Ready(_)
        ));
        // One failed mandatory hook still refuses.
        let mut inventory = mandatory;
        inventory[0].ok = false;
        inventory[0].detail = HostHookDetail::FormatAbsent;
        let evidence = HostRuntimeEvidence {
            document_source: String::new(),
            release: "7.0.14-test".to_string(),
            architecture: std::env::consts::ARCH.to_string(),
            page_size: 4096,
            config_sha256: "c".to_string(),
            btf_sha256: "b".to_string(),
            object_sha256: "o".to_string(),
            guest_tech: "snp".to_string(),
            hyperv: absent(),
            hook_inventory: inventory,
            ..Default::default()
        };
        match admit_host(selection, &binding, &evidence) {
            HostDispatch::Refused(refusal) => {
                assert_eq!(refusal.reason, HOST_PROFILE_NOT_ADMITTED);
                assert!(refusal.fix.contains("vmbus_onoffer"));
            }
            HostDispatch::Ready(_) => panic!("mandatory failure must refuse"),
        }
    }

    #[test]
    fn optional_gap_renders_channel_not_recorded() {
        // Pin 21: every mandatory event present but one
        // optional event absent renders partial with the
        // gap reason and an uncounted detail channel.
        let mut readiness = readiness_for(&["vmbus-channels"]);
        readiness.cell = "hyper-v".to_string();
        readiness.bin = "host-vmbus".to_string();
        readiness.evidence.hook_inventory = vec![
            HostHookVerdict {
                hook: "hyperv:vmbus_onoffer".to_string(),
                ok: true,
                detail: HostHookDetail::Ok,
            },
            HostHookVerdict {
                hook: "hyperv:vmbus_request_offers".to_string(),
                ok: false,
                detail: HostHookDetail::FormatAbsent,
            },
        ];
        let capture = HostCapture {
            transport_loss: false,
            detail_loss: Some(0),
            identity_clean: true,
            counters_read: true,
        };
        let row = build_host_coverage(
            "vmbus-channels",
            &readiness,
            100,
            200,
            &capture,
            &HostCloseHealth {
                detach_ok: true,
                counters_stable: true,
                active_zero: true,
                accounted: true,
            },
        );
        assert_eq!(row.status, "partial");
        assert_eq!(row.reason, "channel-not-recorded");
        assert_eq!(row.quality[0].status, "partial");
        assert_eq!(row.quality[0].loss, None);
        row.validate().expect("gap row validates");
    }

    #[test]
    fn optional_present_twin_renders_complete_detail() {
        // Pin 21 no-over-void twin: every mandatory and
        // optional event present renders available with a
        // complete detail channel, so the gap above is
        // the gap, not the builder's only shape.
        let mut readiness = readiness_for(&["vmbus-channels"]);
        readiness.cell = "hyper-v".to_string();
        readiness.bin = "host-vmbus".to_string();
        readiness.evidence.hook_inventory = vec![
            HostHookVerdict {
                hook: "hyperv:vmbus_onoffer".to_string(),
                ok: true,
                detail: HostHookDetail::Ok,
            },
            HostHookVerdict {
                hook: "hyperv:vmbus_request_offers".to_string(),
                ok: true,
                detail: HostHookDetail::Ok,
            },
        ];
        let capture = HostCapture {
            transport_loss: false,
            detail_loss: Some(0),
            identity_clean: true,
            counters_read: true,
        };
        let row = build_host_coverage(
            "vmbus-channels",
            &readiness,
            100,
            200,
            &capture,
            &HostCloseHealth {
                detach_ok: true,
                counters_stable: true,
                active_zero: true,
                accounted: true,
            },
        );
        assert_eq!(row.status, "available");
        assert_eq!(row.reason, "none");
        assert_eq!(row.quality[0].status, "complete_for_scope");
        assert_eq!(row.quality[0].loss, Some(0));
        row.validate().expect("twin row validates");
    }

    #[test]
    fn detail_loss_unread_counters_yields_none() {
        // Detail loss is the exact counted sum whenever
        // final counters read, else None: an unread close
        // renders None even on a counted zero, never a
        // sum over unobserved ring drops.
        let readiness = readiness_for(&["ghcb-exceptions"]);
        let close = HostCloseHealth {
            detach_ok: true,
            counters_stable: false,
            active_zero: true,
            accounted: false,
        };
        for detail in [Some(0), Some(3)] {
            let capture = HostCapture {
                transport_loss: true,
                detail_loss: detail,
                identity_clean: true,
                counters_read: false,
            };
            let row =
                build_host_coverage("ghcb-exceptions", &readiness, 100, 200, &capture, &close);
            assert_eq!(row.status, "partial", "detail {detail:?}");
            assert_eq!(row.quality[0].status, "partial", "detail {detail:?}");
            assert_eq!(row.quality[0].loss, None, "detail {detail:?}");
        }
        // The read twin renders the exact counted sum.
        let capture = HostCapture {
            transport_loss: true,
            detail_loss: Some(3),
            identity_clean: true,
            counters_read: true,
        };
        let row = build_host_coverage(
            "ghcb-exceptions",
            &readiness,
            100,
            200,
            &capture,
            &HostCloseHealth {
                detach_ok: true,
                counters_stable: true,
                active_zero: true,
                accounted: true,
            },
        );
        assert_eq!(row.status, "partial");
        assert_eq!(row.quality[0].status, "partial");
        assert_eq!(row.quality[0].loss, Some(3));
    }

    #[test]
    fn detail_loss_exact_zero_renders_some_zero() {
        // Some(0) renders only on an exact counted zero
        // with counters read: the complete twin of the
        // unread arm above.
        let readiness = readiness_for(&["ghcb-exceptions"]);
        let capture = HostCapture {
            transport_loss: false,
            detail_loss: Some(0),
            identity_clean: true,
            counters_read: true,
        };
        let row = build_host_coverage(
            "ghcb-exceptions",
            &readiness,
            100,
            200,
            &capture,
            &HostCloseHealth {
                detach_ok: true,
                counters_stable: true,
                active_zero: true,
                accounted: true,
            },
        );
        assert_eq!(row.status, "available");
        assert_eq!(row.quality[0].status, "complete_for_scope");
        assert_eq!(row.quality[0].loss, Some(0));
        // Any counted drop renders its exact sum instead.
        let capture = HostCapture {
            transport_loss: true,
            detail_loss: Some(1),
            identity_clean: true,
            counters_read: true,
        };
        let row = build_host_coverage(
            "ghcb-exceptions",
            &readiness,
            100,
            200,
            &capture,
            &HostCloseHealth {
                detach_ok: true,
                counters_stable: true,
                active_zero: true,
                accounted: true,
            },
        );
        assert_eq!(row.quality[0].status, "partial");
        assert_eq!(row.quality[0].loss, Some(1));
    }

    #[test]
    fn fallback_status_follows_truth_table() {
        // N/A pairs.
        for (source, cell) in [
            ("ghcb-exceptions", "tdx-standalone"),
            ("tdx-conversions", "sev-snp"),
            ("tdx-ve-metadata", "sev-snp"),
            ("vmbus-channels", "sev-snp"),
            ("vmbus-channels", "tdx-standalone"),
        ] {
            assert_eq!(
                host_fallback_status(source, cell),
                ("not_applicable", "not-applicable-platform"),
                "{source} on {cell}"
            );
        }
        // Undecided Hyper-V pairs.
        for source in ["ghcb-exceptions", "tdx-conversions", "tdx-ve-metadata"] {
            assert_eq!(
                host_fallback_status(source, "hyper-v"),
                ("unavailable", "lease-pending"),
                "{source} on hyper-v"
            );
        }
        // Admitted pair renders through the admitted builder.
        let readiness = readiness_for(&["ghcb-exceptions"]);
        let capture = HostCapture {
            transport_loss: false,
            detail_loss: Some(0),
            identity_clean: true,
            counters_read: true,
        };
        let row = build_host_coverage(
            "ghcb-exceptions",
            &readiness,
            100,
            200,
            &capture,
            &HostCloseHealth {
                detach_ok: true,
                counters_stable: true,
                active_zero: true,
                accounted: true,
            },
        );
        assert_eq!(row.status, "available");
        // Defensive: applicable but outside the set.
        assert_eq!(
            host_fallback_status("ghcb-exceptions", "sev-snp"),
            ("disabled", "cell-unselected")
        );
    }

    #[test]
    fn normalize_renders_pairing_kinds() {
        let ghcb = readiness_for(&["ghcb-exceptions"]);
        let fact = normalize_host(&record(MV_HT_SOURCE_GHCB, MV_HT_GHCB_USE, 0), &ghcb, 7)
            .expect("ghcb renders");
        assert_eq!(fact.kind, "interface-use");
        assert_eq!(fact.direction, "guest-to-host");
        assert_eq!(fact.semantics, "result");
        assert_eq!(fact.native_result, Some(0));
        assert_eq!(fact.length_bytes, Some(8));
        assert_eq!(fact.generation, 1);
        assert!(!fact.object_token.present);
        fact.validate().expect("ghcb fact validates");
        let mut rejected = record(MV_HT_SOURCE_GHCB, MV_HT_GHCB_USE, 0);
        rejected.result = 2;
        let fact = normalize_host(&rejected, &ghcb, 7).expect("rejection renders");
        assert_eq!(fact.semantics, "native_rejection");
        assert_eq!(fact.native_result, Some(2));

        let conv = readiness_for(&["tdx-conversions"]);
        for (aux, direction) in [(1, "share"), (2, "restore")] {
            for (kind, label, semantics, pages) in [
                (MV_HT_TDX_REQUEST, "conversion-request", "request", 3),
                (MV_HT_TDX_RESULT, "conversion-result", "result", 0),
            ] {
                let mut wire = record(MV_HT_SOURCE_TDX_CONVERSIONS, kind, aux);
                wire.pages = pages;
                let fact = normalize_host(&wire, &conv, 7).expect("conversion renders");
                assert_eq!(fact.kind, label);
                assert_eq!(fact.direction, direction, "{label}");
                assert_eq!(fact.semantics, semantics);
                assert_eq!(
                    fact.length_bytes,
                    Some(u64::try_from(pages).unwrap() * 4096)
                );
                fact.validate().expect("conversion fact validates");
            }
        }
        // Missing or unrelated codes must not fall back to a transport label.
        for aux in [0, 3] {
            for kind in [MV_HT_TDX_REQUEST, MV_HT_TDX_RESULT] {
                assert!(
                    normalize_host(&record(MV_HT_SOURCE_TDX_CONVERSIONS, kind, aux), &conv, 7)
                        .is_none()
                );
            }
        }

        let ve = readiness_for(&["tdx-ve-metadata"]);
        let mut observe = record(MV_HT_SOURCE_TDX_VE, MV_HT_VE_OBSERVE, 0);
        observe.entry_ns = 0;
        let fact = normalize_host(&observe, &ve, 7).expect("ve renders");
        assert_eq!(fact.kind, "exit-observe");
        assert_eq!(fact.direction, "guest-to-host");
        assert_eq!(fact.observed_start, 200);
        assert_eq!(fact.observed_end, 200);
        observe.result = -1;
        let fact = normalize_host(&observe, &ve, 7).expect("ve -1 renders");
        assert_eq!(fact.semantics, "native_rejection");
        assert_eq!(fact.native_result, Some(-1));
    }

    #[test]
    fn normalize_renders_vmbus_lineage() {
        let vmbus = readiness_for(&["vmbus-channels"]);
        let mut offer = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OFFER, 1);
        offer.generation = 1;
        let fact = normalize_host(&offer, &vmbus, 7).expect("offer renders");
        assert_eq!(fact.kind, "channel-offer");
        assert_eq!(fact.semantics, "lifecycle");
        assert_eq!(fact.direction, "host-to-guest");
        assert_eq!(fact.object_token.value.as_deref(), Some("5"));
        assert_eq!(fact.generation, 1);
        fact.validate().expect("offer fact validates");
        offer.generation = 2;
        let fact = normalize_host(&offer, &vmbus, 7).expect("reoffer renders");
        assert_eq!(fact.kind, "channel-reoffer");
        let mut attach = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OPEN, 3);
        attach.generation = 1;
        attach.result = 4;
        let fact = normalize_host(&attach, &vmbus, 7).expect("attach renders");
        assert_eq!(fact.kind, "channel-attach");
        assert_eq!(fact.native_result, Some(4));
        // No-result rows render null plus the closed reason.
        let mut torndown = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_GPADL_TORNDOWN, 11);
        torndown.generation = 1;
        let fact = normalize_host(&torndown, &vmbus, 7).expect("torndown renders");
        assert_eq!(fact.native_result, None);
        assert_eq!(fact.native_result_reason, "result-not-carried");
        fact.validate().expect("no-result fact validates");
        // The pinned transfer exception.
        let mut body = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_GPADL_BODY, 8);
        body.generation = 1;
        body.result = 5;
        let fact = normalize_host(&body, &vmbus, 7).expect("body renders");
        assert_eq!(fact.semantics, "native_rejection");
        // Tokenless kinds render generation 1 with no object.
        let tokenless = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OBSERVE, 14);
        let fact = normalize_host(&tokenless, &vmbus, 7).expect("tokenless renders");
        assert_eq!(fact.generation, 1);
        assert!(!fact.object_token.present);
        fact.validate().expect("tokenless fact validates");
    }

    #[test]
    fn peer_status_renders_unsigned_width() {
        // The three `status` read-field events carry
        // unsigned 32-bit zero-extended (frozen §3.4):
        // 0xc0000001 renders 3221225473 on every
        // spelling, through the shipping wire path.
        let vmbus = readiness_for(&["vmbus-channels"]);
        let unsigned = 0xc0000001_u32;
        for (kind, aux) in [
            (MV_HT_VMBUS_OPEN_RESULT, 4),
            (MV_HT_VMBUS_GPADL_CREATED, 9),
            (MV_HT_VMBUS_OBSERVE, 16),
        ] {
            let mut wire = record(MV_HT_SOURCE_VMBUS, kind, aux);
            wire.flags = MV_HT_FLAG_HAS_RESULT;
            wire.entry_ns = 200;
            wire.token = 5;
            wire.generation = 1;
            let mut low = wire;
            low.result = 5;
            let decoded = decode_host(&encode_host(&low)).expect("low decodes");
            let fact = normalize_host(&decoded, &vmbus, 1).expect("low renders");
            assert_eq!(fact.native_result, Some(5), "aux {aux}");
            let mut high = wire;
            high.result = unsigned as i32;
            let decoded = decode_host(&encode_host(&high)).expect("high decodes");
            let fact = normalize_host(&decoded, &vmbus, 1).expect("high renders");
            assert_eq!(fact.semantics, "native_rejection", "aux {aux}");
            assert_eq!(fact.native_result, Some(i64::from(unsigned)), "aux {aux}");
            fact.validate().expect("status fact validates");
        }
        // The sign boundary zero-extends too.
        let mut wire = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OPEN_RESULT, 4);
        wire.flags = MV_HT_FLAG_HAS_RESULT;
        wire.entry_ns = 200;
        wire.token = 5;
        wire.generation = 1;
        wire.result = 0x8000_0000_u32 as i32;
        let decoded = decode_host(&encode_host(&wire)).expect("boundary decodes");
        let fact = normalize_host(&decoded, &vmbus, 1).expect("boundary renders");
        assert_eq!(fact.semantics, "native_rejection");
        assert_eq!(fact.native_result, Some(2_147_483_648));
        // The no-over-void control: signed `ret` rows
        // keep their sign (release carries `ret`, not
        // `status`).
        let mut signed = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_RELEASE, 6);
        signed.flags = MV_HT_FLAG_HAS_RESULT;
        signed.entry_ns = 200;
        signed.token = 5;
        signed.generation = 1;
        signed.result = -5;
        let decoded = decode_host(&encode_host(&signed)).expect("signed decodes");
        let fact = normalize_host(&decoded, &vmbus, 1).expect("signed renders");
        assert_eq!(fact.semantics, "native_rejection");
        assert_eq!(fact.native_result, Some(-5));
    }

    #[test]
    fn normalize_drops_off_matrix() {
        let ghcb = readiness_for(&["ghcb-exceptions"]);
        // Foreign source, foreign epoch, zero token.
        let foreign = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OFFER, 1);
        assert!(normalize_host(&foreign, &ghcb, 7).is_none());
        let mut epoch = record(MV_HT_SOURCE_GHCB, MV_HT_GHCB_USE, 0);
        epoch.epoch = 10;
        assert!(normalize_host(&epoch, &ghcb, 7).is_none());
        let mut marker = record(MV_HT_SOURCE_GHCB, MV_HT_GHCB_USE, 0);
        marker.token = 0;
        assert!(normalize_host(&marker, &ghcb, 7).is_none());
        // Kind/source and kind/aux disagreement.
        let crossed = record(MV_HT_SOURCE_GHCB, MV_HT_TDX_REQUEST, 1);
        assert!(normalize_host(&crossed, &ghcb, 7).is_none());
        let vmbus = readiness_for(&["vmbus-channels"]);
        let slipped = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OFFER, 2);
        assert!(normalize_host(&slipped, &vmbus, 7).is_none());
        // Generation/token agreement.
        let mut zeroed = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OFFER, 1);
        zeroed.generation = 0;
        assert!(normalize_host(&zeroed, &vmbus, 7).is_none());
        let mut keyed = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OBSERVE, 14);
        keyed.generation = 1;
        assert!(normalize_host(&keyed, &vmbus, 7).is_none());
    }

    #[test]
    fn ingest_gates_attach_on_offer() {
        let vmbus = readiness_for(&["vmbus-channels"]);
        let mut ingest = HostIngest::new();
        let mut offer = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OFFER, 1);
        offer.generation = 1;
        let mut attach = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OPEN, 3);
        attach.generation = 1;
        // Attach without an offer is an identity failure.
        assert_eq!(
            ingest.ingest(&attach, &vmbus, 1),
            HostIngestOut::IdentityFailure
        );
        assert!(matches!(
            ingest.ingest(&offer, &vmbus, 2),
            HostIngestOut::Fact(_)
        ));
        assert!(matches!(
            ingest.ingest(&attach, &vmbus, 3),
            HostIngestOut::Fact(_)
        ));
        // Generations never join across lineages.
        let mut attach2 = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OPEN, 3);
        attach2.generation = 2;
        assert_eq!(
            ingest.ingest(&attach2, &vmbus, 4),
            HostIngestOut::IdentityFailure
        );
        // Teardown of a lineage never releases it.
        let mut teardown = record(MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_RESCIND, 2);
        teardown.generation = 1;
        assert!(matches!(
            ingest.ingest(&teardown, &vmbus, 5),
            HostIngestOut::Fact(_)
        ));
        assert!(matches!(
            ingest.ingest(&attach, &vmbus, 6),
            HostIngestOut::Fact(_)
        ));
    }

    #[test]
    fn objects_group_token_plus_generation() {
        let vmbus = readiness_for(&["vmbus-channels"]);
        let fact_for = |kind: u16, aux: u16, token: u64, generation: u64, result: i32| {
            let mut record = record(MV_HT_SOURCE_VMBUS, kind, aux);
            record.token = token;
            record.generation = generation;
            record.result = result;
            normalize_host(&record, &vmbus, 1).expect("renders")
        };
        let facts = vec![
            fact_for(MV_HT_VMBUS_OFFER, 1, 5, 1, 0),
            fact_for(MV_HT_VMBUS_OPEN, 3, 5, 1, 0),
            fact_for(MV_HT_VMBUS_OFFER, 1, 5, 2, 0),
            fact_for(MV_HT_VMBUS_GPADL_HEADER, 7, 9, 1, 0),
            fact_for(MV_HT_VMBUS_RESCIND, 2, 5, 1, 0),
        ];
        let objects = build_host_objects(&facts, false);
        assert_eq!(objects.len(), 3);
        for object in &objects {
            object.validate().expect("object validates");
        }
        let channel = objects
            .iter()
            .find(|o| o.object_token == "5" && o.generation == 1)
            .unwrap();
        assert_eq!(channel.object_class, "channel");
        assert_eq!(channel.lifecycle_status, "released");
        assert_eq!(channel.namespace, "channel_relid");
        let reoffer = objects
            .iter()
            .find(|o| o.object_token == "5" && o.generation == 2)
            .unwrap();
        assert_eq!(reoffer.lifecycle_status, "live");
        let gpadl = objects.iter().find(|o| o.object_token == "9").unwrap();
        assert_eq!(gpadl.object_class, "buffer");
        // A rejection quarantines the lineage.
        let facts = vec![fact_for(MV_HT_VMBUS_OPEN_RESULT, 4, 5, 1, 7)];
        let objects = build_host_objects(&facts, false);
        assert_eq!(objects[0].lifecycle_status, "quarantined");
        assert!(objects[0].uncertainty.loss_unknown);
    }

    #[test]
    fn teardown_request_does_not_release_until_answered() {
        // A teardown send never proves release: a failed
        // GPADL teardown request (native -5) leaves the
        // lineage live, and only the torndown response
        // retires it. The channel close/release pair
        // mirrors the rule; rescind still releases (see
        // objects_group_token_plus_generation).
        let vmbus = readiness_for(&["vmbus-channels"]);
        let fact_for = |kind: u16, aux: u16, token: u64, generation: u64, result: i32| {
            let mut record = record(MV_HT_SOURCE_VMBUS, kind, aux);
            record.token = token;
            record.generation = generation;
            record.result = result;
            normalize_host(&record, &vmbus, 1).expect("renders")
        };
        let live = |objects: &[ExposureObject]| {
            objects
                .iter()
                .find(|o| o.object_token == "9" && o.generation == 1)
                .expect("gpadl lineage")
                .lifecycle_status
                .clone()
        };
        let mut facts = vec![
            fact_for(MV_HT_VMBUS_GPADL_HEADER, 7, 9, 1, 0),
            fact_for(MV_HT_VMBUS_GPADL_CREATED, 9, 9, 1, 0),
        ];
        assert_eq!(live(&build_host_objects(&facts, false)), "live");
        let failed = fact_for(MV_HT_VMBUS_GPADL_TEARDOWN, 10, 9, 1, -5);
        assert_eq!(failed.semantics, "request");
        assert_eq!(failed.native_result, Some(-5));
        facts.push(failed);
        assert_eq!(live(&build_host_objects(&facts, false)), "live");
        facts.push(fact_for(MV_HT_VMBUS_GPADL_TORNDOWN, 11, 9, 1, 0));
        assert_eq!(live(&build_host_objects(&facts, false)), "released");
        // The channel mirror: a close send (even failed)
        // never retires; the release response does.
        let channel = |objects: &[ExposureObject]| {
            objects
                .iter()
                .find(|o| o.object_token == "5" && o.generation == 1)
                .expect("channel lineage")
                .lifecycle_status
                .clone()
        };
        let mut facts = vec![
            fact_for(MV_HT_VMBUS_OFFER, 1, 5, 1, 0),
            fact_for(MV_HT_VMBUS_OPEN, 3, 5, 1, 0),
        ];
        assert_eq!(channel(&build_host_objects(&facts, false)), "live");
        facts.push(fact_for(MV_HT_VMBUS_CLOSE, 5, 5, 1, -5));
        assert_eq!(channel(&build_host_objects(&facts, false)), "live");
        facts.push(fact_for(MV_HT_VMBUS_RELEASE, 6, 5, 1, 0));
        assert_eq!(channel(&build_host_objects(&facts, false)), "released");
    }

    #[test]
    fn control_block_round_trips() {
        let block = encode_host_control(9, 100, 200, true, false);
        assert_eq!(block.len(), HOST_CONTROL_LEN);
        assert_eq!(u64::from_le_bytes(block[0..8].try_into().unwrap()), 9);
        assert_eq!(u64::from_le_bytes(block[8..16].try_into().unwrap()), 100);
        assert_eq!(u64::from_le_bytes(block[16..24].try_into().unwrap()), 200);
        assert_eq!(u64::from_le_bytes(block[24..32].try_into().unwrap()), 1);
        assert_eq!(u64::from_le_bytes(block[32..40].try_into().unwrap()), 0);
    }

    #[test]
    fn fixture_rebase_preserves_exit_only() {
        let records = vec![
            Host {
                kind: MV_HT_TDX_REQUEST,
                flags: MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT,
                source: MV_HT_SOURCE_TDX_CONVERSIONS,
                seq: 0,
                entry_ns: 10,
                exit_ns: 20,
                token: 1,
                generation: 0,
                epoch: 0,
                pages: 0,
                result: 0,
                aux: 1,
            },
            Host {
                kind: MV_HT_VE_OBSERVE,
                flags: MV_HT_FLAG_HAS_RESULT,
                source: MV_HT_SOURCE_TDX_VE,
                seq: 0,
                entry_ns: 0,
                exit_ns: 30,
                token: 1,
                generation: 0,
                epoch: 0,
                pages: 0,
                result: 0,
                aux: 0,
            },
        ];
        let mut fixture = FixtureHost::new_relative(records, vec![0; 16]);
        assert!(fixture.prepare(&[]).ok);
        assert!(
            fixture
                .control(&encode_host_control(9, 1000, 0, true, true))
                .ok
        );
        let first = fixture.poll(0);
        assert!(first.ok && !first.data.is_empty());
        let decoded = decode_host(&first.data).expect("decodes");
        assert_eq!(decoded.epoch, 9);
        assert_eq!(decoded.entry_ns, 1010);
        assert_eq!(decoded.exit_ns, 1020);
        let second = fixture.poll(0);
        let decoded = decode_host(&second.data).expect("decodes");
        assert_eq!(decoded.entry_ns, 0);
        assert_eq!(decoded.exit_ns, 1030);
    }

    #[test]
    fn frozen_signatures_cover_table_hooks() {
        for hook in GHCB_HOOKS.iter().chain(TDX_HOOKS.iter()) {
            let function = bare_hook(hook);
            assert!(frozen_sig_for(function).is_some(), "{function}");
        }
        for symbol in &TDX_INVENTORY_ONLY {
            assert!(frozen_sig_for(symbol).is_some(), "{symbol}");
        }
        assert!(frozen_sig_for("no_such_function").is_none());
        // The GHCB return spells the enum tag, exactly as
        // the BTF side spells enums: a bare name would
        // mismatch loudly at the hook leg (live-falsified
        // on the campaign host).
        let ghcb = crate::platform::profiles::frozen_sig_types(
            frozen_sig_for("sev_es_ghcb_hv_call").expect("ghcb sig"),
            "sev_es_ghcb_hv_call",
        );
        assert!(ghcb.has);
        assert_eq!(ghcb.ret, "enum es_result");
    }
}
