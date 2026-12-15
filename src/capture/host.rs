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
use super::run::ZLIB as GUNZIP_LIB;
use crate::bpf::attach::AttachSpec;
use crate::model::exposure::{CAP_HOST_INTERFACES, ChannelQuality, CoverageSource, ExposureFact};
use crate::model::host::{HOST_PROFILE_NOT_ADMITTED, HostSelection};
use crate::platform::artifact_files::join_root;
use crate::platform::capabilities::{cap_floor_ok, cap_floor_refusal};
use crate::platform::evidence::{HypervInfo, detect_environment};
use crate::platform::hash::sha256_hex;
use crate::platform::host_profile::{HOST_CANDIDATE_ID, HostDiscoveryFailure, HostProfileBinding};
use crate::platform::narrow::{MAX_NARROW_BTF_BYTES, read_live_bytes, read_live_config};
use crate::platform::reader::open_evidence_reader;
use memveil_ebpf_common::Host;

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
/// refuses. The release gates kernel eligibility (the 6.11
/// floor) and is recorded for the oracle; the profile binds
/// no release string, so it never profile-matches. The guest
/// verdict binds the declared runtime technology; the
/// Hyper-V verdict binds the declared peer topology; the
/// hook inventory binds the bin's mandatory hooks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostRuntimeEvidence {
    /// Live kernel release (floor-gated, never profile-matched).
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
    /// Guest verdict contradiction, or "" when none.
    pub guest_conflict: String,
    /// Observed Hyper-V topology verdict.
    pub hyperv: HypervInfo,
    /// Per-hook inventory over the binding's bin.
    pub hook_inventory: Vec<HostHookVerdict>,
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

/// First frozen hook string of one bin, for the scaffold gate.
fn first_bin_hook(host_bin: &str) -> Option<&'static str> {
    match host_bin {
        "host-ghcb" => Some("sev_es_ghcb_hv_call"),
        "host-tdx" => Some("tdx_enc_status_change_prepare"),
        "host-vmbus" => Some("vmbus_onoffer"),
        _ => None,
    }
}

/// Pure admission: selection plus bindings plus rebound evidence.
///
/// Gate order is fixed: not-requested, kernel eligibility
/// (the 6.11 floor from the shared capability table, with
/// its unknown-rule for unparseable releases), provisional
/// id and status, architecture, page size, config, BTF,
/// object, hook inventory, runtime technology, peer
/// topology, then the declared check. Every binding must be
/// present on both sides and equal; null bindings and
/// unobservable evidence refuse. The provisional id always
/// refuses here, whatever its status word declares.
///
/// Scaffold: gates 0-7 decide; the hook leg refuses until
/// inventory verification lands, so gates 9-11 are
/// unreachable.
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
    if !cap_floor_ok(CAP_HOST_INTERFACES, &evidence.release) {
        let fix = cap_floor_refusal(CAP_HOST_INTERFACES, &evidence.release);
        return refused(HOST_PROFILE_NOT_ADMITTED, &fix);
    }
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
    if binding.config_sha256.is_empty()
        || evidence.config_sha256.is_empty()
        || binding.config_sha256 != evidence.config_sha256
    {
        return refused(
            HOST_PROFILE_NOT_ADMITTED,
            "config binding mismatch: the profile does not bind this host",
        );
    }
    if binding.btf_sha256.is_empty()
        || evidence.btf_sha256.is_empty()
        || binding.btf_sha256 != evidence.btf_sha256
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
    // Scaffold: inventory verification is not implemented, so
    // the leg refuses with the first-hook fix until it lands.
    match first_bin_hook(&binding.host_bin) {
        Some(hook) => {
            let fix = format!("hook {hook} is not bound by the profile");
            refused(HOST_PROFILE_NOT_ADMITTED, &fix)
        }
        None => refused(
            HOST_PROFILE_NOT_ADMITTED,
            "profile is not admitted for this host",
        ),
    }
}

/// Rebind the evidence half at dispatch time.
///
/// Release, config, BTF, and both environment verdicts read
/// under `root` ("" for the live host); machine and page size
/// are host properties. The staged object bytes hash here;
/// `None` leaves the object leg empty. Every read failure
/// degrades to empty, which refuses.
///
/// Scaffold: the hook inventory reads empty until the BTF
/// and tracefs probes land.
pub fn gather_host_evidence(
    root: &str,
    object_bytes: Option<&[u8]>,
    _binding: &HostProfileBinding,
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
    let config = read_live_config(root, &release, GUNZIP_LIB);
    let config_sha256 = if config.src.is_empty() || config.value.state != "value" {
        String::new()
    } else {
        config.value.value.clone()
    };
    let btf = read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", MAX_NARROW_BTF_BYTES);
    let btf_sha256 = if btf.state == "value" {
        btf.value.clone()
    } else {
        String::new()
    };
    let object_sha256 = object_bytes.map(sha256_hex).unwrap_or_default();
    let (guest_tech, guest_conflict, hyperv) = match open_evidence_reader(root) {
        Ok(reader) => {
            let env = detect_environment(&reader);
            (env.guest.tech, env.guest.conflict, env.hyperv)
        }
        Err(_) => (String::new(), String::new(), HypervInfo::default()),
    };
    HostRuntimeEvidence {
        release,
        architecture,
        page_size,
        config_sha256,
        btf_sha256,
        object_sha256,
        guest_tech,
        guest_conflict,
        hyperv,
        hook_inventory: Vec::new(),
    }
}

/// Attach specs for one host loader, in attach order.
///
/// Scaffold: no specs until the per-bin programs land.
pub fn host_attach_specs(_bin: HostLoader) -> Vec<AttachSpec> {
    Vec::new()
}

/// Normalize one decoded wire record into a persisted fact.
///
/// Drops (off-matrix sources, foreign epochs, lineage
/// violations, unattributable markers) normalize to `None`:
/// the caller counts them as transport loss, never as facts.
///
/// Scaffold: every record drops until normalization lands.
pub fn normalize_host(
    _record: &Host,
    _readiness: &HostReadiness,
    _ordinal: u64,
) -> Option<ExposureFact> {
    None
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
/// Scaffold: every admitted row reads partial until the
/// settlement builder lands.
pub fn build_host_coverage(
    source_id: &str,
    readiness: &HostReadiness,
    window_start_ns: u64,
    window_end_ns: u64,
    _capture: &HostCapture,
    _close: &HostCloseHealth,
) -> CoverageSource {
    CoverageSource {
        source_id: source_id.to_string(),
        capability: HOST_CAPABILITY.to_string(),
        profile_id: readiness.profile_id.clone(),
        subject_id: "capture-evidence".to_string(),
        platform_cell: readiness.cell.clone(),
        address_namespace: "not_applicable".to_string(),
        phase: HOST_PHASE.to_string(),
        status: "partial".to_string(),
        reason: "quarantined".to_string(),
        window_start_ns,
        window_end_ns,
        quality: [
            ChannelQuality {
                status: "partial".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "partial".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "partial".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "partial".to_string(),
                loss: None,
            },
            ChannelQuality {
                status: "partial".to_string(),
                loss: None,
            },
        ],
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
    let (subject_id, address_namespace) = match source_id {
        "ghcb-exceptions" | "tdx-ve-metadata" => ("guest-kernel-cc-platform", "interface_register"),
        "tdx-conversions" => ("guest-kernel-cc-platform", "guest_physical"),
        "vmbus-channels" => ("guest-kernel-vmbus", "channel_relid"),
        _ => ("capture-evidence", "not_applicable"),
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
