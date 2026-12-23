// SPDX-License-Identifier: GPL-3.0-or-later
//! Host identity and guest-technology evidence for the passive doctor.
//!
//! [`detect_environment`] gathers every profile-independent fact the
//! doctor needs: kernel release/arch, the
//! guest-technology verdict, BTF/config states, and the
//! privilege-denied path list. Scanning is byte-level over capped reads.
//!
//! The function is total: unreadable evidence degrades to explicit
//! unknown/conflict signals, never to an exception. Only structural
//! failures (a bad fixture header) fail, and those surface when the
//! reader is opened, before this module runs.
//!
//! Guest-technology rules are conservative, and every verdict names its
//! sources in `signals`:
//!
//! - `sev-guest` and `tdx-guest` nodes both readable: unknown plus
//!   a conflict. The nodes contradict each other.
//! - One node readable: the matching cpu flag corroborates it
//!   (`sev_snp` for snp, `sev` without `sev_snp` for sev-classic,
//!   `tdx_guest` for tdx). A flag token for the *other* technology
//!   contradicts the node and means unknown plus a conflict, as do
//!   readable flags that lack the node's own token. The tdx verdict
//!   additionally requires the `hypervisor` token: a guest
//!   attestation device with no hypervisor underneath is
//!   contradictory, so node plus flag alone withhold the label.
//!   Unreadable flags mean unknown with an unavailable note.
//! - No nodes: readable flags mean ordinary, recorded explicitly as an
//!   absence-of-node inference; unreadable flags mean unknown. Stray
//!   technology tokens without any node do not contradict the
//!   absence inference: CPUID feature bits are leakable by the
//!   hypervisor, so flags alone never assert.
//! - The SNP-only `sev/vmpl` sysfs node is the kernel's own SNP
//!   proof: with a sev-guest node but flags that lack `sev`,
//!   vmpl content `0`..`3` affirms snp, while denied or
//!   malformed content keeps the conflict. With no guest node at
//!   all, a readable or denied vmpl node means unknown plus a
//!   conflict, never ordinary. A vmpl node that is not denied
//!   contradicts a tdx-guest node, and any vmpl node contradicts a
//!   lone `tdx_guest` flag.
//! - The `sev-guest` platform device ([`P_SEV_DEVICE`]) is the same
//!   kernel's proof where `sev/vmpl` does not exist (existence only):
//!   with a sev-guest node, no technology flags and no vmpl node,
//!   it affirms snp. It never overrules a denied or malformed vmpl.
//!   Without a sev-guest node it means unknown plus a conflict,
//!   never ordinary: the module that creates the node is not loaded,
//!   or it is ([`P_SEV_MODULE`]) and a container hides the node.
//!   Beside a tdx-guest node or a `tdx_guest` flag it contradicts.
//!   Denied, it affirms nothing: a bare node stays a conflict, and
//!   without any node the guest is unknown. A guest identified by
//!   flags or vmpl does not consult it.
//! - Denied nodes or cpuinfo mean unknown, and the path lands in
//!   `denied_paths` so a privilege restriction reads differently
//!   from an absent kernel feature.
//! - A fixture-only user assertion breaks an unknown tie or agrees
//!   with the evidence verdict; when it contradicts the evidence the
//!   verdict is unknown plus a conflict. Live runs never assert.
//! - CPU vendor/model/family lines are never verdict sources. Only
//!   the three corroborating flag tokens are read, and only from
//!   `flags` lines.
//! - Hyper-V states an isolation type in CPUID ([`HypervIsolation`]).
//!   It is the hypervisor's word, not the guest kernel's and not
//!   attested, so it takes away and never proves a technology:
//!   - A guest that would read ordinary is unknown when isolation is
//!     stated. The Hyper-V verdict then names the stated type and
//!     paravisor, present even without a VMBus directory, and maps to
//!     the `hyper-v` cell; a type Linux does not define maps to none.
//!   - A guest the kernel identifies keeps its technology and maps to
//!     the `hyper-v` cell, VMBus directory or not.
//!   - A kernel-shown technology that differs from the stated type is
//!     unknown plus a conflict. An undefined type contradicts nothing,
//!     and no isolation changes nothing: an SNP or TDX guest on KVM
//!     may see Hyper-V leaves without isolation.
//!   - Beside a denied guest source it is a signal only: `sudo`
//!     settles that guest.
//!   - A stated paravisor never binds a profile's peer topology
//!     ([`topology_matches`]).
//!   - VBS is isolation without memory encryption.

use super::btf::MAX_KERNEL_BTF_BYTES;
use super::reader::{
    EVIDENCE_ABSENT, EVIDENCE_DENIED, EVIDENCE_OK, EvidenceReader, bytes_to_text, cpuid,
    exists_f_ok, file_state, read_evidence,
};
use crate::model::exposure::{UNVERIFIED_CELL, is_platform_independent, may_be_unverified};

/// cpuinfo evidence path.
pub const P_CPUINFO: &str = "/proc/cpuinfo";
/// os-release evidence path.
pub const P_OS_RELEASE: &str = "/etc/os-release";
/// Kernel BTF evidence path.
pub const P_BTF: &str = "/sys/kernel/btf/vmlinux";
/// Compressed kernel config evidence path.
pub const P_CONFIG_GZ: &str = "/proc/config.gz";
/// SEV guest device node.
pub const P_SEV_NODE: &str = "/dev/sev-guest";
/// TDX guest device node.
pub const P_TDX_NODE: &str = "/dev/tdx_guest";
/// TSM report directory.
pub const P_TSM_REPORT: &str = "/sys/kernel/config/tsm/report";
/// SNP vmpl sysfs node.
pub const P_SEV_VMPL: &str = "/sys/devices/system/cpu/sev/vmpl";
/// SNP guest platform device.
///
/// Registered as `sev-guest` by `snp_init_platform_device()` only when
/// `cc_platform_has(CC_ATTR_GUEST_SEV_SNP)`: v5.19 to v6.10
/// `arch/x86/kernel/sev.c`, then `arch/x86/coco/sev/core.c`. With no
/// parent and no id, `platform_device_add()` puts it at this path.
/// Loading the sev-guest driver does not create it, and no user
/// interface does. It proves that the guest kernel says it runs as SNP;
/// it is no attestation, and a hostile kernel or module can fake it.
pub const P_SEV_DEVICE: &str = "/sys/devices/platform/sev-guest";
/// Present while the module that makes the node is loaded.
pub const P_SEV_MODULE: &str = "/sys/module/sev_guest";
/// Boot config filename prefix.
pub const P_BOOT_CONFIG_PREFIX: &str = "/boot/config-";

const CPUINFO_CAP: usize = 1_048_576;
const VMPL_CAP: usize = 64;
const OS_RELEASE_CAP: usize = 65_536;
const BTF_CAP: usize = MAX_KERNEL_BTF_BYTES;
const TRIPLE_BOUND: i64 = 2_147_483_647;
const OS_VALUE_KEEP: usize = 64;

/// The kernel BTF read cap, one shared value.
pub fn evidence_btf_cap() -> usize {
    MAX_KERNEL_BTF_BYTES
}

/// A parsed kernel release triple. `ok` is false when unparseable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelTriple {
    /// True when leading digits parsed.
    pub ok: bool,
    /// Major component.
    pub major: i64,
    /// Minor component, default 0.
    pub minor: i64,
    /// Patch component, default 0.
    pub patch: i64,
}

/// Kernel identity. The release is recorded, never a gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KernelInfo {
    /// The release string.
    pub release: String,
    /// The architecture string.
    pub arch: String,
}

/// Guest-technology verdict.
///
/// `tech` is one of `ordinary`, `snp`, `tdx`,
/// `sev-classic`, `unknown`. `signals` names every evidence
/// source behind the verdict (`info:`-prefixed entries are
/// environment context, not verdict sources). `asserted` is true
/// when a fixture-only user assertion contributed.
/// `conflict` is `""` when nothing contradicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestInfo {
    /// The verdict token.
    pub tech: String,
    /// Every evidence source behind the verdict.
    pub signals: Vec<String>,
    /// True when a fixture assertion contributed.
    pub asserted: bool,
    /// The contradiction, or `""`.
    pub conflict: String,
}

impl GuestInfo {
    /// True only for a guest identified, without a conflict, as one whose
    /// memory is encrypted.
    pub fn memory_encrypted(&self) -> bool {
        self.conflict.is_empty() && matches!(self.tech.as_str(), "snp" | "tdx" | "sev-classic")
    }
}

/// Admitted platform cell for a guest verdict, if any.
///
/// `ordinary`, `snp`, and `tdx` map to their exact cells;
/// anything else (`sev-classic`, `unknown`) and any
/// contradicted verdict map to nothing: exposure coverage
/// names an exact cell or refuses, never a guessed one.
pub fn platform_cell_for_guest(guest: &GuestInfo) -> Option<&'static str> {
    if !guest.conflict.is_empty() {
        return None;
    }
    match guest.tech.as_str() {
        "ordinary" => Some("ordinary-linux"),
        "snp" => Some("sev-snp"),
        "tdx" => Some("tdx-standalone"),
        _ => None,
    }
}

/// VMBus evidence path: the bus directory itself classifies
/// presence (an empty directory is present; only a missing
/// path is absent).
pub const P_VMBUS_BUS: &str = "/sys/bus/vmbus";

/// `HYPERV_CPUID_VENDOR_AND_MAX_FUNCTIONS`; this leaf, the next two, the
/// bounds and the bits are from Linux `include/hyperv/hvgdk_mini.h`
/// (in older kernels `arch/x86/include/asm/hyperv-tlfs.h`).
const HV_LEAF_VENDOR: u32 = 0x4000_0000;
/// `HYPERV_CPUID_FEATURES`.
const HV_LEAF_FEATURES: u32 = 0x4000_0003;
/// `HYPERV_CPUID_ISOLATION_CONFIG`.
const HV_LEAF_ISOLATION: u32 = 0x4000_000C;
/// `HYPERV_CPUID_MIN` to `HYPERV_CPUID_MAX`: the maximum leaf Linux accepts.
const HV_LEAF_MAX_RANGE: std::ops::RangeInclusive<u32> = 0x4000_0005..=0x4000_FFFF;
/// `Microsoft Hv` in EBX, ECX, EDX.
const HV_SIGNATURE: [u32; 3] = [0x7263_694D, 0x666F_736F, 0x7648_2074];
/// `HV_ISOLATION` in the features EBX.
const HV_ISOLATION: u32 = 1 << 22;
/// `HV_PARAVISOR_PRESENT` in the isolation EAX.
const HV_PARAVISOR_PRESENT: u32 = 1;
/// `HV_ISOLATION_TYPE` in the isolation EBX.
const HV_ISOLATION_TYPE: u32 = 0xF;

/// What Hyper-V states about this guest's isolation in CPUID.
///
/// The hypervisor's own statement: not the guest kernel's proof, and
/// not attested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HypervIsolation {
    /// False only when Hyper-V says that there is no isolation.
    pub isolated: bool,
    /// `enum hv_isolation_type`: 0 none, 1 VBS, 2 SNP, 3 TDX.
    pub kind: u8,
    /// True when a paravisor runs below this guest's kernel.
    pub paravisor: bool,
}

impl HypervIsolation {
    /// `none`, `vbs`, `snp`, `tdx`, or `unknown`.
    fn name(self) -> &'static str {
        match self.kind {
            0 if !self.isolated => "none",
            1 => "vbs",
            2 => "snp",
            3 => "tdx",
            _ => "unknown",
        }
    }

    /// `present`, `absent`, or `unknown` without an isolation type.
    fn paravisor_state(self) -> &'static str {
        match (self.kind, self.paravisor) {
            (_, true) => "present",
            (0, false) => "unknown",
            _ => "absent",
        }
    }

    /// The verdict signals that name this statement.
    fn signals(self) -> Vec<String> {
        let mut out = vec![match self.name() {
            "unknown" if self.kind == 0 && !self.paravisor => {
                "hyperv-isolation:unknown:unread".to_string()
            }
            "unknown" => format!("hyperv-isolation:unknown:{}", self.kind),
            name => format!("hyperv-isolation:{name}"),
        }];
        let paravisor = self.paravisor_state();
        if paravisor != "unknown" {
            out.push(format!("hyperv-paravisor:{paravisor}"));
        }
        out
    }
}

/// Read the isolation Hyper-V states, `None` when this is not Hyper-V.
///
/// The same decision as Linux `ms_hyperv_platform()` and
/// `ms_hyperv_init_platform()` (`arch/x86/kernel/cpu/mshyperv.c`) and
/// `hv_get_isolation_type()` (`arch/x86/hyperv/ivm.c`): the caller has
/// checked the hypervisor flag, then the signature decides, since other
/// hypervisors give these leaves other meanings. KVM with Hyper-V
/// enlightenments carries this signature too and its own at 0x40000100;
/// it sets no isolation bit, so it reads as none and changes nothing.
fn hyperv_isolation(reader: &EvidenceReader) -> Option<HypervIsolation> {
    let [max, signature @ ..] = cpuid(reader, HV_LEAF_VENDOR)?;
    if signature != HV_SIGNATURE || !HV_LEAF_MAX_RANGE.contains(&max) {
        return None;
    }
    let [_, features, ..] = cpuid(reader, HV_LEAF_FEATURES)?;
    if features & HV_ISOLATION == 0 {
        return Some(HypervIsolation {
            isolated: false,
            kind: 0,
            paravisor: false,
        });
    }
    // Linux reads this leaf without comparing it with the maximum, so a
    // type it holds counts. Zeros past the maximum, or a leaf a fixture
    // lacks, are no statement; within it, type 0 means none. A paravisor
    // alone is not none: Linux then sets up vTOM (`hv_vtom_init()`).
    let leaf = cpuid(reader, HV_LEAF_ISOLATION);
    let [a, b, ..] = leaf.unwrap_or_default();
    let kind = (b & HV_ISOLATION_TYPE) as u8;
    let paravisor = a & HV_PARAVISOR_PRESENT != 0;
    Some(HypervIsolation {
        isolated: kind != 0 || paravisor || leaf.is_none() || max < HV_LEAF_ISOLATION,
        kind,
        paravisor,
    })
}

/// Hyper-V topology verdict: the hypervisor axis beside the
/// isolation-technology axis [`GuestInfo`] carries.
///
/// `present` is `present`, `absent`, or `unknown`;
/// `isolation` is `snp`, `tdx`, `vbs`, `none`, or `unknown`;
/// `paravisor` is `present`, `absent`, or `unknown`.
/// `asserted` is true when a fixture-only topology assertion
/// contributed (live runs never assert). `conflict` is `""`
/// when nothing contradicts. Every axis defaults to
/// `unknown`: Hyper-V presence is proven, never assumed.
/// Without `asserted`, a known paravisor always comes from
/// [`HypervIsolation`]: the hypervisor's unattested word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HypervInfo {
    /// `present`, `absent`, or `unknown`.
    pub present: String,
    /// `snp`, `tdx`, `vbs`, `none`, or `unknown`.
    pub isolation: String,
    /// `present`, `absent`, or `unknown`.
    pub paravisor: String,
    /// True when a fixture assertion contributed.
    pub asserted: bool,
    /// Hyper-V states isolation, whatever its type, over guest sources
    /// that were all read; never set beside an assertion.
    pub isolation_stated: bool,
    /// The contradiction, or `""`.
    pub conflict: String,
}

impl Default for HypervInfo {
    /// All axes unknown, no assertion, no conflict.
    fn default() -> Self {
        Self {
            present: "unknown".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        }
    }
}

/// Split one closed topology assertion into the
/// (isolation, paravisor) pair it binds. Every value
/// denotes a present triple: `hyperv-none` denotes
/// (present, none, unknown), never an absence.
///
/// The meta grammar closes the value, so any other string
/// is unreachable defense.
fn split_topology_assertion(value: &str) -> (&'static str, &'static str) {
    match value {
        "hyperv-snp-paravisor" => ("snp", "present"),
        "hyperv-snp-host" => ("snp", "absent"),
        "hyperv-snp-unknown" => ("snp", "unknown"),
        "hyperv-tdx-paravisor" => ("tdx", "present"),
        "hyperv-tdx-host" => ("tdx", "absent"),
        "hyperv-tdx-unknown" => ("tdx", "unknown"),
        "hyperv-vbs-paravisor" => ("vbs", "present"),
        "hyperv-vbs-host" => ("vbs", "absent"),
        "hyperv-vbs-unknown" => ("vbs", "unknown"),
        "hyperv-none" => ("none", "unknown"),
        _ => ("unknown", "unknown"),
    }
}

/// The frozen cross-assertion text, when an asserted SNP or
/// TDX presence meets a guest assertion of a different
/// technology (including `sev-classic`): differing fixture
/// assertions contradict both verdicts with this one text.
fn cross_assertion_conflict(hyperv_asserted: &str, guest_asserted: &str) -> Option<String> {
    if hyperv_asserted.is_empty() || guest_asserted.is_empty() {
        return None;
    }
    let (isolation, _) = split_topology_assertion(hyperv_asserted);
    if isolation != "snp" && isolation != "tdx" {
        return None;
    }
    if isolation == guest_asserted {
        return None;
    }
    Some(format!(
        "asserted guest tech {guest_asserted} contradicts asserted hyperv topology {hyperv_asserted}"
    ))
}

/// Decide the Hyper-V verdict from the bus, the shared cpu
/// scan with its stated isolation, the finished guest verdict,
/// and the fixture assertions.
///
/// Evidence first (§5.1 rows E1-E10, first match wins),
/// then assertion composition (A1, the cross rule, A2-A4):
/// an assertion fills unknown axes or contradicts, never
/// overrides evidence and never resolves a conflict.
fn detect_hyperv(
    reader: &EvidenceReader,
    guest: &GuestInfo,
    scan: &CpuScan,
) -> (HypervInfo, Vec<String>) {
    let bus = file_state(reader, P_VMBUS_BUS);
    let flags_ok = scan.flags_ok;
    let has_hypervisor = scan.hits.has_hypervisor;
    let bus_state = if bus == EVIDENCE_DENIED {
        "denied"
    } else if bus == EVIDENCE_OK {
        "present"
    } else {
        "absent"
    };
    let flag_state = if !flags_ok {
        "unavailable"
    } else if has_hypervisor {
        "present"
    } else {
        "absent"
    };
    let mut signals = vec![
        format!("vmbus-bus:{bus_state}"),
        format!("hypervisor-flag:{flag_state}"),
    ];
    if let Some(stated) = scan.isolation {
        signals.extend(stated.signals());
    }
    let asserted = reader.asserted_hyperv_topology.clone();
    // Stated isolation fills axes only over a guest verdict that no
    // contradiction and no unreadable source leaves open.
    let stated = scan.isolation.filter(|stated| {
        stated.isolated && guest.conflict.is_empty() && !guest_source_unread(guest)
    });
    let isolated = scan.isolation.is_some_and(|stated| stated.isolated);
    // Evidence rows E1-E10 in row order; only stated isolation
    // fills the paravisor axis.
    let (mut present, mut isolation, mut conflict) = ("unknown", "unknown", String::new());
    if bus == EVIDENCE_DENIED {
        // E1: a denied bus beats every other signal.
    } else if !flags_ok {
        // E2: unreadable flags withhold the verdict.
    } else if bus != EVIDENCE_OK && !isolated {
        // E3: an absent bus reads absent, unless Hyper-V states
        // isolation: only the bus driver is missing then.
        present = "absent";
    } else if !has_hypervisor {
        // E4: a bus without the flag contradicts.
        conflict = "vmbus bus present but hypervisor cpu flag absent".to_string();
    } else if !guest.conflict.is_empty() {
        // E10: the guest contradiction propagates verbatim.
        present = "present";
        conflict = guest.conflict.clone();
    } else {
        present = "present";
        match guest.tech.as_str() {
            // E5/E6: proven isolation over matching tech.
            "snp" => isolation = "snp",
            "tdx" => isolation = "tdx",
            // E7: the none row.
            "ordinary" => {
                isolation = "none";
                signals.push("hyperv:ordinary-hyperv-guest".to_string());
            }
            // E8: sev-classic has no isolation mapping.
            "sev-classic" => {
                conflict =
                    "sev-classic guest technology has no Hyper-V isolation mapping".to_string();
            }
            // E9: unknown tech proves presence only, plus the
            // isolation the hypervisor states.
            _ => isolation = stated.map_or("unknown", HypervIsolation::name),
        }
    }
    let mut paravisor = "unknown";
    if let Some(stated) = stated
        && present == "present"
    {
        paravisor = stated.paravisor_state();
    }
    if asserted.is_empty() {
        return (
            HypervInfo {
                present: present.to_string(),
                isolation: isolation.to_string(),
                paravisor: paravisor.to_string(),
                asserted: false,
                isolation_stated: stated.is_some() && present == "present",
                conflict,
            },
            signals,
        );
    }
    signals.push(format!("asserted-hyperv:{asserted}"));
    let (asserted_isolation, asserted_paravisor) = split_topology_assertion(&asserted);
    if !conflict.is_empty() {
        // A1: an assertion never resolves a conflict.
        return (
            HypervInfo {
                present: "unknown".to_string(),
                isolation: "unknown".to_string(),
                paravisor: "unknown".to_string(),
                asserted: true,
                isolation_stated: false,
                conflict: format!("{conflict}; asserted {asserted} unresolved"),
            },
            signals,
        );
    }
    if let Some(cross) = cross_assertion_conflict(&asserted, &reader.asserted_guest_tech) {
        // The cross rule runs before A2-A4: differing
        // assertions zero the triple with the frozen text.
        return (
            HypervInfo {
                present: "unknown".to_string(),
                isolation: "unknown".to_string(),
                paravisor: "unknown".to_string(),
                asserted: true,
                isolation_stated: false,
                conflict: cross,
            },
            signals,
        );
    }
    // A2: a known evidence axis differing from the
    // asserted triple contradicts. The asserted triple
    // is always present-denoting (no §5.3 value denotes
    // absent), and an unknown asserted paravisor claims
    // nothing and stays unknown, so that it binds nothing.
    let differs = (present != "unknown" && present != "present")
        || (isolation != "unknown" && isolation != asserted_isolation)
        || (paravisor != "unknown"
            && asserted_paravisor != "unknown"
            && paravisor != asserted_paravisor);
    if differs {
        return (
            HypervInfo {
                present: "unknown".to_string(),
                isolation: "unknown".to_string(),
                paravisor: "unknown".to_string(),
                asserted: true,
                isolation_stated: false,
                conflict: format!(
                    "evidence says {present}/{isolation}/{paravisor}, asserted {asserted}"
                ),
            },
            signals,
        );
    }
    // A3/A4: the assertion fills unknown axes; full
    // agreement keeps the evidence triple unchanged.
    if present == "unknown" {
        present = "present";
    }
    if isolation == "unknown" {
        isolation = asserted_isolation;
    }
    (
        HypervInfo {
            present: present.to_string(),
            isolation: isolation.to_string(),
            paravisor: asserted_paravisor.to_string(),
            asserted: true,
            isolation_stated: false,
            conflict: String::new(),
        },
        signals,
    )
}

/// Admitted platform cell for the full environment verdict.
///
/// Either conflict refuses; proven or hypervisor-stated Hyper-V
/// isolation maps to the `hyper-v` cell, VBS included: the cell
/// names the platform, not encrypted memory. A proven non-isolated Hyper-V
/// guest maps to `ordinary-linux`; a proven-absent bus
/// defers to [`platform_cell_for_guest`]; anything unproven
/// maps to nothing.
pub fn platform_cell_for_environment(
    guest: &GuestInfo,
    hyperv: &HypervInfo,
) -> Option<&'static str> {
    if !guest.conflict.is_empty() || !hyperv.conflict.is_empty() {
        return None;
    }
    if hyperv.present == "present" {
        return match hyperv.isolation.as_str() {
            "snp" | "tdx" | "vbs" => Some("hyper-v"),
            "none" if !has_sev_flag_alone(guest) => Some("ordinary-linux"),
            _ => None,
        };
    }
    if hyperv.present == "absent" {
        return platform_cell_for_guest(guest);
    }
    None
}

/// Signal of a guest whose kernel shows `sev` and nothing else.
const SEV_FLAG_ALONE: &str = "cc-flags:without-node:sev";

/// True when the type is unknown because only [`SEV_FLAG_ALONE`] is there.
fn has_sev_flag_alone(guest: &GuestInfo) -> bool {
    guest.tech == "unknown"
        && guest.conflict.is_empty()
        && guest.signals.iter().any(|s| s == SEV_FLAG_ALONE)
}

/// The unreadable guest device path behind an unknown verdict.
///
/// `None` when the verdict resolved, contradicts itself, or is
/// unknown for any other reason.
fn denied_guest_node(guest: &GuestInfo, hyperv: &HypervInfo) -> Option<&'static str> {
    if guest.tech != "unknown" || !guest.conflict.is_empty() || !hyperv.conflict.is_empty() {
        return None;
    }
    let denied = |signal: &str| guest.signals.iter().any(|s| s == signal);
    if denied("sev-node:denied") {
        Some(P_SEV_NODE)
    } else if denied("tdx-node:denied") {
        Some(P_TDX_NODE)
    } else if denied("sev-device:denied") {
        Some(P_SEV_DEVICE)
    } else {
        None
    }
}

/// Coverage label one capability may record on this host.
///
/// Every capability takes the exact cell when the platform is
/// identified. The two hookless scanners read no guest type, so a
/// device node this user cannot read leaves them usable under
/// [`UNVERIFIED_CELL`]: the denied node is never promoted to a
/// technology. Behind the `sev` flag alone the page-table census is
/// usable too: it shows the encryption mark. Anything else refuses.
pub fn platform_cell_for_capability(
    capability: &str,
    guest: &GuestInfo,
    hyperv: &HypervInfo,
) -> Option<&'static str> {
    platform_cell_for_environment(guest, hyperv).or_else(|| {
        let denied =
            is_platform_independent(capability) && denied_guest_node(guest, hyperv).is_some();
        let sev_flag = may_be_unverified(capability)
            && has_sev_flag_alone(guest)
            && hyperv.conflict.is_empty();
        (denied || sev_flag).then_some(UNVERIFIED_CELL)
    })
}

/// How to identify the platform, or `""` when privilege is not
/// what hides it.
pub fn unknown_cell_remedy(guest: &GuestInfo, hyperv: &HypervInfo) -> String {
    denied_guest_node(guest, hyperv).map_or_else(String::new, |node| {
        format!("rerun with sudo: this user cannot read {node}, so the guest type is unverified")
    })
}

/// True when this user could not read some guest evidence.
pub fn guest_source_unread(guest: &GuestInfo) -> bool {
    guest.signals.iter().any(|s| {
        s.ends_with(":denied")
            && ["sev-", "tdx-", "cpu-flags:"]
                .iter()
                .any(|source| s.starts_with(source))
    })
}

/// Whether root, but not this user, would identify an SEV-SNP guest that is
/// not on Hyper-V. The node must be seen to be there: a closed directory
/// does not show it.
pub fn root_would_identify_snp(reader: &EvidenceReader) -> bool {
    if file_state(reader, P_SEV_NODE) != EVIDENCE_DENIED || !exists_f_ok(reader, P_SEV_NODE) {
        return false;
    }
    let (guest, hyperv, _) = detect_with_node(reader, &scan_cpu(reader), EVIDENCE_OK);
    platform_cell_for_environment(&guest, &hyperv) == Some("sev-snp")
}

/// The guest contradiction as a refusal shows it, `""` when none.
///
/// Guest evidence this user could not read may settle it, so then it
/// asks for `sudo` too.
pub fn guest_conflict_detail(guest: &GuestInfo) -> String {
    if guest_source_unread(guest) && !guest.conflict.is_empty() {
        format!(
            "{}; some guest evidence is unreadable, rerun with sudo",
            guest.conflict
        )
    } else {
        guest.conflict.clone()
    }
}

/// In words, what follows `hyperv-isolation:unknown:` in a signal.
pub fn undefined_isolation(kind: &str) -> String {
    match kind {
        "unread" => "isolation but not its type".to_string(),
        "0" => "a paravisor but no isolation type".to_string(),
        _ => format!("an unknown isolation type ({kind})"),
    }
}

/// Why no platform cell covers `cap`, contradiction included.
pub fn unknown_cell_reason(cap: &str, guest: &GuestInfo, hyperv: &HypervInfo) -> String {
    let reason = format!("platform cell unknown for {cap}: guest tech {}", guest.tech);
    let undefined = guest
        .signals
        .iter()
        .find_map(|s| s.strip_prefix("hyperv-isolation:unknown:"));
    if let Some(kind) = undefined
        && guest.conflict.is_empty()
    {
        format!("{reason}, hypervisor states {}", undefined_isolation(kind))
    } else if !guest.conflict.is_empty() {
        format!("{reason} ({})", guest_conflict_detail(guest))
    } else if !hyperv.conflict.is_empty() {
        format!("{reason} ({})", hyperv.conflict)
    } else if has_sev_flag_alone(guest) {
        format!("{reason} ({SEV_FLAG_WORDS})")
    } else {
        reason
    }
}

const SEV_FLAG_WORDS: &str = "the kernel shows cpu flag sev and no guest node";

/// [`unknown_guest_hint`], or what the kernel shows when root cannot help.
pub fn unknown_guest_fix(guest: &GuestInfo, hyperv: &HypervInfo) -> String {
    if has_sev_flag_alone(guest)
        && !guest_source_unread(guest)
        && hyperv.conflict.is_empty()
        && !hyperv.isolation_stated
    {
        format!("{SEV_FLAG_WORDS}, so this is no identified SEV-SNP or TDX guest")
    } else {
        unknown_guest_hint(&guest_conflict_detail(guest), hyperv)
    }
}

/// How a source that needs SNP or TDX names a guest whose type is unknown.
///
/// Root cannot settle contradicting evidence or make the guest kernel
/// show what a paravisor hides, so those are named instead of asking
/// for `sudo`.
pub fn unknown_guest_hint(conflict: &str, hyperv: &HypervInfo) -> String {
    if !conflict.is_empty() {
        conflict.to_string()
    } else if !hyperv.conflict.is_empty() {
        hyperv.conflict.clone()
    } else if hyperv.isolation_stated {
        let what = match hyperv.isolation.as_str() {
            "unknown" => "an unknown type of",
            name => name,
        };
        format!(
            "the hypervisor states {what} isolation, not attested, and this guest's kernel does not show it"
        )
    } else {
        "run as root (sudo) so the guest can be identified".to_string()
    }
}

/// The isolation the hypervisor states, in words, `None` when it
/// states none.
pub fn stated_isolation(guest: &GuestInfo) -> Option<String> {
    let value = |prefix: &str| guest.signals.iter().find_map(|s| s.strip_prefix(prefix));
    let isolation = value("hyperv-isolation:").filter(|name| *name != "none")?;
    let paravisor = value("hyperv-paravisor:").unwrap_or("unknown");
    Some(format!("{isolation} paravisor={paravisor}"))
}

/// True when the observed Hyper-V verdict binds one declared
/// topology: `""` requires a proven-absent bus,
/// `hyperv-paravisor` requires present plus a present
/// paravisor, `hyperv-host` requires present plus an absent
/// paravisor. Any conflict, any unread axis, and any other
/// declared string refuse. Isolation itself is never judged
/// here: the runtime-technology leg owns it. A paravisor nobody
/// asserted is the hypervisor's unattested word and binds nothing.
pub fn topology_matches(required_topology: &str, hyperv: &HypervInfo) -> bool {
    if !hyperv.conflict.is_empty() {
        return false;
    }
    match required_topology {
        "" => hyperv.present == "absent",
        "hyperv-paravisor" => {
            hyperv.asserted && hyperv.present == "present" && hyperv.paravisor == "present"
        }
        "hyperv-host" => {
            hyperv.asserted && hyperv.present == "present" && hyperv.paravisor == "absent"
        }
        _ => false,
    }
}

/// All profile-independent doctor evidence for one reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentEvidence {
    /// Kernel identity.
    pub kernel: KernelInfo,
    /// Guest-technology verdict.
    pub guest: GuestInfo,
    /// Hyper-V topology verdict.
    pub hyperv: HypervInfo,
    /// BTF evidence state.
    pub btf_state: i32,
    /// BTF bytes read, 0 unless present-and-read.
    pub btf_bytes: usize,
    /// config.gz evidence state.
    pub config_gz_state: i32,
    /// os-release ID.
    pub os_id: String,
    /// os-release VERSION_ID.
    pub os_version: String,
    /// Privilege-denied evidence paths.
    pub denied: Vec<String>,
}

/// Confidential-preflight lockdown fact: the kernel gate mode, surfaced.
///
/// Under `confidentiality` collection is impossible; the fact
/// reports that typed inability and the collector attempts no
/// alternative read to complete any other fact, never a bypass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightLockdown {
    /// `none`, `integrity`, `confidentiality`, or `unknown`.
    pub mode: String,
    /// `securityfs`, `cmdline`, `config`, or `none`.
    pub src: String,
}

impl Default for PreflightLockdown {
    fn default() -> Self {
        Self {
            mode: "unknown".to_string(),
            src: "none".to_string(),
        }
    }
}

/// Effective module-signature enforcement from three sources.
///
/// The sysfs parameter is runtime truth; kernel config
/// (`CONFIG_MODULE_SIG_FORCE`) and the `module.sig_enforce`
/// command-line token corroborate it. Any disagreement, or a
/// malformed runtime read, is `unknown`, never a guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightSigEnforce {
    /// `enforced`, `not_enforced`, or `unknown`.
    pub state: String,
    /// On-sources (`sysfs`, `config`, `cmdline`, `+`-joined)
    /// when enforced, observed off-sources when not enforced,
    /// else the unknown cause (`conflicting`, `malformed`,
    /// `denied`, `runtime_unobserved`), or `""` when nothing
    /// observed.
    pub reason: String,
}

impl Default for PreflightSigEnforce {
    fn default() -> Self {
        Self {
            state: "unknown".to_string(),
            reason: String::new(),
        }
    }
}

/// One 0/1/2 sysctl fact: module loading or kexec loading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightSysctl {
    /// `enabled`/`allowed`, `disabled`, or `unknown`.
    pub state: String,
    /// Observed level word (`0`, `1`, `2`), else `""`.
    pub level: String,
    /// `proc` when read, else `none`.
    pub src: String,
}

impl Default for PreflightSysctl {
    fn default() -> Self {
        Self {
            state: "unknown".to_string(),
            level: String::new(),
            src: "none".to_string(),
        }
    }
}

/// Hibernation state: runtime advertisement and build facts.
///
/// `runtime` reads the `/sys/power/state` advertisement only;
/// it never claims a hibernate transition would succeed.
/// `resume` records only whether a resume target is
/// configured; the target value is never read into a fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightHibernation {
    /// `available`, `unavailable`, or `unknown`.
    pub runtime: String,
    /// `platform`, `shutdown`, `reboot`, `suspend`,
    /// `test_resume`, or `unknown`.
    pub method: String,
    /// `yes`, `no`, or `unknown`.
    pub resume: String,
    /// `yes`, `no`, or `unknown`.
    pub compiled: String,
}

impl Default for PreflightHibernation {
    fn default() -> Self {
        Self {
            runtime: "unknown".to_string(),
            method: "unknown".to_string(),
            resume: "unknown".to_string(),
            compiled: "unknown".to_string(),
        }
    }
}

/// Kdump state: crash-image presence plus reservation context.
///
/// `image` is image presence only: it reveals nothing about
/// the second kernel's initramfs, filter, target, or whether
/// a dump ever completed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightKdump {
    /// `loaded`, `not_loaded`, or `unknown`.
    pub image: String,
    /// Canonical decimal reservation bytes, else `""`.
    pub reservation: String,
}

impl Default for PreflightKdump {
    fn default() -> Self {
        Self {
            image: "unknown".to_string(),
            reservation: String::new(),
        }
    }
}

/// One swap source and its resolved backing verdict.
///
/// Labels are sanitized (`dev:` or `file:` plus an
/// allowlisted name, bare `mapper`, or `invalid`); raw paths,
/// mapper names, and dm uuids never reach a fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightSwapBranch {
    /// Sanitized source label.
    pub source: String,
    /// Sanitized canonical device label, else `""`.
    pub device: String,
    /// `encrypted`, `no_encryption_observed`, `memory_only`,
    /// or `unknown`.
    pub verdict: String,
    /// Unknown cause, `null_cipher` for dm-crypt that writes plain
    /// text, else `""`.
    pub reason: String,
}

/// Swap presence and backing protection, kept separate.
///
/// Presence answers whether swap is configured; backing
/// answers what the resolved guest-side topology reports.
/// Unknown or denied evidence never becomes an
/// encrypted/unencrypted assertion in either field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightSwap {
    /// `none`, `present`, or `unknown`.
    pub swap_presence: String,
    /// `enabled`, `disabled`, or `unknown`. A cache only:
    /// never hides the configured persistent backing.
    pub zswap: String,
    /// `kernel_reports_encrypted`,
    /// `no_guest_encryption_observed`, `unknown`, or `""`
    /// (null: no swap, or RAM-only zram without writeback).
    pub backing_protection: String,
    /// Null/unknown cause, else `""`.
    pub backing_reason: String,
    /// One entry per observed swap source, in file order.
    pub branches: Vec<PreflightSwapBranch>,
}

impl Default for PreflightSwap {
    fn default() -> Self {
        Self {
            swap_presence: "unknown".to_string(),
            zswap: "unknown".to_string(),
            backing_protection: String::new(),
            backing_reason: String::new(),
            branches: Vec::new(),
        }
    }
}

/// Bounded confidential-preflight facts for one evidence reader.
///
/// Every field degrades to an explicit unknown; the struct is
/// empty exactly when nothing was observed, and only then
/// does the doctor render its pre-preflight shape.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PreflightFacts {
    /// Lockdown mode, surfaced from the kernel gate.
    pub lockdown: PreflightLockdown,
    /// Effective module-signature enforcement.
    pub module_signature: PreflightSigEnforce,
    /// Module-loading sysctl.
    pub modules_disabled: PreflightSysctl,
    /// Kexec-loading sysctl.
    pub kexec: PreflightSysctl,
    /// Hibernation state.
    pub hibernation: PreflightHibernation,
    /// Kdump state.
    pub kdump: PreflightKdump,
    /// Swap presence and backing.
    pub swap: PreflightSwap,
}

impl PreflightFacts {
    /// True when no preflight fact was observed at all.
    ///
    /// Observed absence (`none` swap, `not_loaded` image) is
    /// knowledge and counts as non-empty; only the full
    /// unknown shape renders the legacy doctor document.
    pub fn is_empty(&self) -> bool {
        if self.lockdown.mode != "unknown" {
            return false;
        }
        if self.module_signature.state != "unknown" || !self.module_signature.reason.is_empty() {
            return false;
        }
        if self.modules_disabled.state != "unknown" || self.kexec.state != "unknown" {
            return false;
        }
        let h = &self.hibernation;
        if h.runtime != "unknown" || h.method != "unknown" || h.resume != "unknown" {
            return false;
        }
        if h.compiled != "unknown" {
            return false;
        }
        if self.kdump.image != "unknown" || !self.kdump.reservation.is_empty() {
            return false;
        }
        let s = &self.swap;
        if s.swap_presence != "unknown" || s.zswap != "unknown" {
            return false;
        }
        if !s.backing_protection.is_empty() || !s.backing_reason.is_empty() {
            return false;
        }
        if !s.branches.is_empty() {
            return false;
        }
        true
    }
}

/// Parse `major[.minor[.patch]]` from a release string.
///
/// Leading digits are the major (required); an optional dotted
/// minor and patch default to 0. Anything after the parsed triple
/// (`-34-generic`, `.0-...`) is ignored. No leading digits
/// means `ok` is false. Components are bounded; overflow makes
/// the release unparseable rather than wrapping.
pub fn parse_kernel_triple(release: &str) -> KernelTriple {
    let bad = KernelTriple {
        ok: false,
        major: 0,
        minor: 0,
        patch: 0,
    };
    let mut parts = Vec::new();
    let mut acc: i64 = 0;
    let mut have_digit = false;
    let mut failed = false;
    for &b in release.as_bytes() {
        if b.is_ascii_digit() {
            let digit = i64::from(b - b'0');
            if acc > (TRIPLE_BOUND - digit) / 10 {
                failed = true;
                break;
            }
            acc = acc * 10 + digit;
            have_digit = true;
        } else if b == 0x2E && parts.len() < 2 {
            if !have_digit {
                failed = true;
                break;
            }
            parts.push(acc);
            acc = 0;
            have_digit = false;
        } else {
            break;
        }
    }
    if failed || !have_digit {
        return bad;
    }
    parts.push(acc);
    let mut minor = 0;
    let mut patch = 0;
    if parts.len() > 1 {
        minor = parts[1];
    }
    if parts.len() > 2 {
        patch = parts[2];
    }
    KernelTriple {
        ok: true,
        major: parts[0],
        minor,
        patch,
    }
}

/// True when a parsed triple reaches `major.minor`.
pub fn triple_ge(t: &KernelTriple, major: i64, minor: i64) -> bool {
    if !t.ok {
        return false;
    }
    if t.major != major {
        return t.major > major;
    }
    t.minor >= minor
}

/// The running kernel's identity. The release is recorded and never
/// a gate: checks on the running kernel decide what it can do.
fn kernel_info(release: &str, arch: &str) -> KernelInfo {
    KernelInfo {
        release: release.to_string(),
        arch: arch.to_string(),
    }
}

/// Which corroborating tokens one cpuinfo scan found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FlagHits {
    sev: bool,
    snp: bool,
    tdx: bool,
    has_hypervisor: bool,
}

/// One shared cpu scan: the cpuinfo state, the token hits,
/// whether the flags read cleanly, and the isolation Hyper-V states.
///
/// Both verdicts share one scan per [`detect_environment`]
/// call: the cpuinfo bytes are read and flag-scanned once,
/// and the guest verdict below consumes the same scan the
/// Hyper-V verdict does.
struct CpuScan {
    cpu: i32,
    hits: FlagHits,
    flags_ok: bool,
    read_error: bool,
    /// The CPU names Intel, which has no SEV.
    intel: bool,
    isolation: Option<HypervIsolation>,
}

/// Read and flag-scan cpuinfo once, then CPUID under a hypervisor.
fn scan_cpu(reader: &EvidenceReader) -> CpuScan {
    let cpu = file_state(reader, P_CPUINFO);
    let mut scan = CpuScan {
        cpu,
        hits: FlagHits {
            sev: false,
            snp: false,
            tdx: false,
            has_hypervisor: false,
        },
        flags_ok: false,
        read_error: false,
        intel: false,
        isolation: None,
    };
    if cpu != EVIDENCE_DENIED && cpu != EVIDENCE_ABSENT {
        match read_evidence(reader, P_CPUINFO, CPUINFO_CAP) {
            Ok(data) => {
                scan.hits = scan_flags(&data);
                scan.intel = names_intel(&data);
                scan.flags_ok = true;
            }
            Err(_) => scan.read_error = true,
        }
    }
    if scan.hits.has_hypervisor {
        scan.isolation = hyperv_isolation(reader);
    }
    scan
}

/// Whether a `vendor_id` line of cpuinfo names Intel.
fn names_intel(cpuinfo: &[u8]) -> bool {
    cpuinfo.split(|b| *b == b'\n').any(|line| {
        let mut parts = line.splitn(2, |b| *b == b':').map(<[u8]>::trim_ascii);
        parts.next() == Some(b"vendor_id") && parts.next() == Some(b"GenuineIntel")
    })
}

/// Scan cpuinfo `flags` lines for sev/sev_snp/tdx_guest.
///
/// Only lines starting with `flags` followed by blanks and a
/// colon are scanned; tokens split on blanks. Matches are whole
/// tokens only: `sev` never matches inside `sev_snp`. One
/// pass serves all four tokens.
fn scan_flags(view: &[u8]) -> FlagHits {
    let mut hit_sev = false;
    let mut hit_snp = false;
    let mut hit_tdx = false;
    let mut hit_hyp = false;
    let mut i = 0;
    let n = view.len();
    while i < n {
        let mut line_end = i;
        while line_end < n && view[line_end] != 0x0A {
            line_end += 1;
        }
        let mut is_flags = line_end - i >= 5;
        if is_flags {
            for (k, &want) in b"flags".iter().enumerate() {
                if view[i + k] != want {
                    is_flags = false;
                    break;
                }
            }
        }
        if is_flags {
            let mut j = i + 5;
            while j < line_end && (view[j] == 0x20 || view[j] == 0x09) {
                j += 1;
            }
            if j < line_end && view[j] == 0x3A {
                let mut t = j + 1;
                while t <= line_end {
                    let mut tend = t;
                    while tend < line_end && view[tend] != 0x20 && view[tend] != 0x09 {
                        tend += 1;
                    }
                    if tend > t {
                        let tok = &view[t..tend];
                        if tok == b"sev" {
                            hit_sev = true;
                        }
                        if tok == b"sev_snp" {
                            hit_snp = true;
                        }
                        if tok == b"tdx_guest" {
                            hit_tdx = true;
                        }
                        if tok == b"hypervisor" {
                            hit_hyp = true;
                        }
                    }
                    t = tend + 1;
                }
            }
        }
        i = line_end + 1;
    }
    FlagHits {
        sev: hit_sev,
        snp: hit_snp,
        tdx: hit_tdx,
        has_hypervisor: hit_hyp,
    }
}

/// ID and VERSION_ID read from os-release bytes.
struct OsVals {
    os_id: String,
    os_version: String,
}

/// Read `key=value` from one os-release line span.
///
/// Returns `None` unless the span starts with `key=`.
/// One pair of surrounding double quotes is stripped; values
/// keep raw bytes up to 64 of them; decoding is lossy downstream.
fn line_value(view: &[u8], start: usize, end: usize, key: &str) -> Option<String> {
    let kbytes = key.as_bytes();
    if end - start <= kbytes.len() {
        return None;
    }
    if view[start..start + kbytes.len()] != kbytes[..] {
        return None;
    }
    if view[start + kbytes.len()] != 0x3D {
        return None;
    }
    let mut vstart = start + kbytes.len() + 1;
    let mut vend = end;
    if vend - vstart >= 2 && view[vstart] == 0x22 && view[vend - 1] == 0x22 {
        vstart += 1;
        vend -= 1;
    }
    if vend - vstart > OS_VALUE_KEEP {
        vend = vstart + OS_VALUE_KEEP;
    }
    if vend > vstart && view[vend - 1] == 0x0D {
        vend -= 1;
    }
    Some(bytes_to_text(&view[vstart..vend]))
}

/// Read ID and VERSION_ID from os-release bytes.
///
/// The first `ID=` and `VERSION_ID=` lines win. Missing keys
/// read as "".
fn os_release_values(view: &[u8]) -> OsVals {
    let mut os_id = String::new();
    let mut os_version = String::new();
    let mut got_id = false;
    let mut got_ver = false;
    let mut i = 0;
    let n = view.len();
    while i < n {
        let mut line_end = i;
        while line_end < n && view[line_end] != 0x0A {
            line_end += 1;
        }
        if !got_id && let Some(hit) = line_value(view, i, line_end, "ID") {
            os_id = hit;
            got_id = true;
        }
        if !got_ver && let Some(hit) = line_value(view, i, line_end, "VERSION_ID") {
            os_version = hit;
            got_ver = true;
        }
        i = line_end + 1;
    }
    OsVals { os_id, os_version }
}

/// True when the release is safe to interpolate into a path.
///
/// Live uname releases always pass. A fixture release holding
/// `/` or `..` would escape the fixture root, so the boot
/// config probe is skipped for it instead.
fn release_path_safe(release: &str) -> bool {
    let mut prev_dot = false;
    for &b in release.as_bytes() {
        if b == 0x2F {
            return false;
        }
        if b == 0x2E && prev_dot {
            return false;
        }
        prev_dot = b == 0x2E;
    }
    true
}

/// True for ASCII whitespace around the vmpl level.
fn is_vmpl_space(b: u8) -> bool {
    b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D
}

/// One vmpl evidence signal, or `""` when absent.
///
/// The kernel prints one decimal level plus a newline; the
/// trimmed content must be exactly `0`..`3` within 8
/// bytes, else `sev-vmpl:malformed`. Denied stays
/// explicit; a read error is malformed, never absent.
fn vmpl_signal(reader: &EvidenceReader) -> String {
    let st = file_state(reader, P_SEV_VMPL);
    if st == EVIDENCE_ABSENT {
        return String::new();
    }
    if st == EVIDENCE_DENIED {
        return "sev-vmpl:denied".to_string();
    }
    let raw = match read_evidence(reader, P_SEV_VMPL, VMPL_CAP) {
        Ok(raw) => raw,
        Err(_) => return "sev-vmpl:malformed".to_string(),
    };
    if raw.is_empty() || raw.len() > 8 {
        return "sev-vmpl:malformed".to_string();
    }
    let mut lo = 0;
    let mut hi = raw.len();
    while lo < hi && is_vmpl_space(raw[lo]) {
        lo += 1;
    }
    while hi > lo && is_vmpl_space(raw[hi - 1]) {
        hi -= 1;
    }
    if hi - lo != 1 {
        return "sev-vmpl:malformed".to_string();
    }
    match raw[lo] {
        48 => "sev-vmpl:0".to_string(),
        49 => "sev-vmpl:1".to_string(),
        50 => "sev-vmpl:2".to_string(),
        51 => "sev-vmpl:3".to_string(),
        _ => "sev-vmpl:malformed".to_string(),
    }
}

/// True for a `sev-vmpl:<n>` level signal.
fn vmpl_is_level(sig: &str) -> bool {
    sig.starts_with("sev-vmpl:") && sig.len() == 10
}

/// One platform device signal, or `""` when absent. Existence only.
fn sev_device_signal(reader: &EvidenceReader) -> &'static str {
    match file_state(reader, P_SEV_DEVICE) {
        EVIDENCE_OK => "sev-device:present",
        EVIDENCE_ABSENT => "",
        _ => "sev-device:denied",
    }
}

/// What contradicts `proof` of an SNP guest that has no sev-guest node.
///
/// Loading the module is advised only where nothing says that the guest
/// is no SNP guest, and the module is not loaded yet.
fn missing_node_conflict(reader: &EvidenceReader, scan: &CpuScan, proof: &str) -> String {
    if scan.hits.tdx {
        return format!("{proof} present with tdx_guest cpu flag");
    }
    if scan.hits.sev && !scan.hits.snp {
        return format!("{proof} present but cpu flags show SEV without SNP");
    }
    if let Some(name @ ("tdx" | "vbs")) = scan.isolation.map(HypervIsolation::name) {
        return format!("{proof} present but the hypervisor states {name} isolation");
    }
    let state = if file_state(reader, P_SEV_MODULE) == EVIDENCE_OK {
        "SNP guest, its sev-guest module is loaded but /dev/sev-guest is not visible here"
    } else {
        "SNP guest with attestation device absent, load the sev-guest module"
    };
    format!("{proof} present without sev-guest node: {state}")
}

/// Decide the guest technology from nodes, flags, and assertion.
///
/// `sev` is the state of the sev-guest node.
///
/// Never fails: every unreadable input becomes an explicit
/// unknown or conflict outcome. Denied paths are re-derived from
/// the verdict signals by the caller.
fn detect_guest(reader: &EvidenceReader, scan: &CpuScan, sev: i32) -> GuestInfo {
    let mut signals = Vec::new();
    let asserted = reader.asserted_guest_tech.clone();
    let tdx = file_state(reader, P_TDX_NODE);
    if sev == EVIDENCE_OK {
        signals.push("sev-node:present".to_string());
    } else if sev == EVIDENCE_DENIED {
        signals.push("sev-node:denied".to_string());
    } else {
        signals.push("sev-node:absent".to_string());
    }
    if tdx == EVIDENCE_OK {
        signals.push("tdx-node:present".to_string());
    } else if tdx == EVIDENCE_DENIED {
        signals.push("tdx-node:denied".to_string());
    } else {
        signals.push("tdx-node:absent".to_string());
    }
    let tsm = file_state(reader, P_TSM_REPORT);
    if tsm != EVIDENCE_ABSENT {
        signals.push("tsm:present".to_string());
    }
    let vmpl_sig = vmpl_signal(reader);
    let vmpl_present = !vmpl_sig.is_empty() && vmpl_sig != "sev-vmpl:denied";
    let device_sig = sev_device_signal(reader);
    let device_present = device_sig == "sev-device:present";
    let cpu = scan.cpu;
    let flags_ok = scan.flags_ok;
    let has_sev = scan.hits.sev;
    let has_snp = scan.hits.snp;
    let has_tdx = scan.hits.tdx;
    let has_hypervisor = scan.hits.has_hypervisor;
    if cpu == EVIDENCE_DENIED {
        signals.push("cpu-flags:denied".to_string());
    } else if cpu == EVIDENCE_ABSENT {
        signals.push("cpu-flags:absent".to_string());
    } else if scan.read_error {
        signals.push("cpu-flags:read-error".to_string());
    } else {
        let mut summary = "cpu-flags:ok:".to_string();
        let mut first = true;
        if has_sev {
            summary += "sev";
            first = false;
        }
        if has_snp {
            if !first {
                summary += "+";
            }
            summary += "sev_snp";
            first = false;
        }
        if has_tdx {
            if !first {
                summary += "+";
            }
            summary += "tdx_guest";
            first = false;
        }
        if first {
            summary += "none";
        }
        signals.push(summary);
    }
    let mut tech = "unknown".to_string();
    let mut conflict = String::new();
    if sev == EVIDENCE_OK && tdx == EVIDENCE_OK {
        conflict = "sev-guest and tdx-guest nodes both present".to_string();
    } else if sev == EVIDENCE_DENIED || tdx == EVIDENCE_DENIED {
        conflict = String::new();
    } else if sev == EVIDENCE_OK {
        if !flags_ok {
            conflict = String::new();
        } else if has_tdx {
            conflict = "sev-guest node present with tdx_guest cpu flag".to_string();
        } else if has_snp {
            tech = "snp".to_string();
        } else if has_sev {
            tech = "sev-classic".to_string();
        } else if vmpl_is_level(&vmpl_sig) {
            tech = "snp".to_string();
            signals.push(vmpl_sig.clone());
        } else if vmpl_sig.is_empty() && device_present {
            tech = "snp".to_string();
            signals.push(device_sig.to_string());
        } else {
            conflict = "sev-guest node present but cpu flags lack sev".to_string();
            if !vmpl_sig.is_empty() {
                signals.push(vmpl_sig.clone());
            }
            if !device_sig.is_empty() {
                signals.push(device_sig.to_string());
            }
        }
    } else if tdx == EVIDENCE_OK {
        if device_present {
            conflict = "tdx-guest node present with sev-guest platform device".to_string();
            signals.push(device_sig.to_string());
            if vmpl_present {
                signals.push(vmpl_sig.clone());
            }
        } else if vmpl_present {
            conflict = "tdx-guest node present with sev vmpl node".to_string();
            signals.push(vmpl_sig.clone());
        } else if !flags_ok {
            conflict = String::new();
        } else if has_sev || has_snp {
            conflict = "tdx-guest node present with sev cpu flags".to_string();
        } else if has_tdx && has_hypervisor {
            tech = "tdx".to_string();
        } else if has_tdx {
            // A guest attestation device with no hypervisor
            // underneath is contradictory: withhold the tdx
            // label instead of asserting it.
            conflict =
                "tdx-guest node present with tdx_guest cpu flag but no hypervisor flag".to_string();
        } else {
            conflict = "tdx-guest node present but cpu flags lack tdx_guest".to_string();
        }
    } else if !vmpl_sig.is_empty() {
        tech = "unknown".to_string();
        conflict = missing_node_conflict(reader, scan, "sev vmpl node");
        signals.push(vmpl_sig.clone());
        if !device_sig.is_empty() {
            signals.push(device_sig.to_string());
        }
    } else if device_present {
        conflict = missing_node_conflict(reader, scan, "sev-guest platform device");
        signals.push(device_sig.to_string());
    } else if flags_ok {
        if has_hypervisor && has_snp {
            tech = "unknown".to_string();
            conflict = "cpu flag sev_snp without guest node:\
                 \u{20}confidential guest with attestation device\
                 \u{20}absent, or flags spoofed"
                .to_string();
            signals.push("cc-flags:without-node:sev_snp".to_string());
        } else if has_hypervisor && has_tdx {
            tech = "unknown".to_string();
            conflict = "cpu flag tdx_guest without guest node:\
                 \u{20}confidential guest with attestation device\
                 \u{20}absent, or flags spoofed"
                .to_string();
            signals.push("cc-flags:without-node:tdx_guest".to_string());
        } else if has_hypervisor && has_sev {
            tech = "unknown".to_string();
            // No contradiction: SEV and SEV-ES guests have no node. No
            // proof either: a host can offer SEV for nested guests.
            signals.push(SEV_FLAG_ALONE.to_string());
            if !device_sig.is_empty() {
                signals.push(device_sig.to_string());
            }
        } else if !device_sig.is_empty() {
            // Denied: absence is unproven, so ordinary is withheld.
            signals.push(device_sig.to_string());
        } else if scan.isolation.is_some_and(|stated| stated.isolated) {
            // Isolation is stated: never ordinary, and no technology
            // the guest kernel does not show.
            tech = "unknown".to_string();
        } else {
            tech = "ordinary".to_string();
            signals.push("ordinary:absent-nodes-inference".to_string());
            // The kernel hides the flag when the host hides a register.
            if has_hypervisor && !scan.intel {
                signals.push("ordinary:sev-not-excluded".to_string());
            }
        }
    } else if !device_sig.is_empty() {
        signals.push(device_sig.to_string());
    }
    let mut used_assertion = false;
    if !asserted.is_empty() {
        signals.push(format!("asserted:{asserted}"));
        if conflict.is_empty() && (tech == "unknown" || tech == asserted) {
            tech = asserted.clone();
            used_assertion = true;
        } else if conflict.is_empty() {
            conflict = format!("evidence says {tech}, asserted {asserted}");
            tech = "unknown".to_string();
            used_assertion = true;
        } else {
            conflict = format!("{conflict}; asserted {asserted} unresolved");
            used_assertion = true;
        }
    }
    // The stated type contradicts any other known technology.
    if let Some(stated) = scan.isolation
        && conflict.is_empty()
        && tech != "unknown"
        && matches!(stated.name(), "snp" | "tdx" | "vbs")
        && tech != stated.name()
    {
        conflict = format!(
            "guest kernel shows {tech} but the hypervisor states {} isolation",
            stated.name()
        );
        tech = "unknown".to_string();
    }
    GuestInfo {
        tech,
        signals,
        asserted: used_assertion,
        conflict,
    }
}

/// Guest and Hyper-V verdict for this state of the sev-guest node.
fn detect_with_node(
    reader: &EvidenceReader,
    scan: &CpuScan,
    sev: i32,
) -> (GuestInfo, HypervInfo, Vec<String>) {
    let mut guest = detect_guest(reader, scan, sev);
    let (hyperv, hyperv_signals) = detect_hyperv(reader, &guest, scan);
    if let Some(cross) = cross_assertion_conflict(
        &reader.asserted_hyperv_topology,
        &reader.asserted_guest_tech,
    ) {
        // Differing fixture assertions contradict both
        // verdicts: the Hyper-V leg already zeroed with
        // the frozen text, so the guest zeroes with it.
        // A guest carrying its own contradiction keeps
        // its more specific text (its tech is already
        // unknown there).
        guest.tech = "unknown".to_string();
        if guest.conflict.is_empty() {
            guest.conflict = cross;
        }
    }
    (guest, hyperv, hyperv_signals)
}

/// Gather all profile-independent doctor evidence. Never fails.
pub fn detect_environment(reader: &EvidenceReader) -> EnvironmentEvidence {
    let kernel = kernel_info(&reader.release, &reader.arch);
    let scan = scan_cpu(reader);
    let sev = file_state(reader, P_SEV_NODE);
    let (mut guest, hyperv, hyperv_signals) = detect_with_node(reader, &scan, sev);
    let mut denied = Vec::new();
    for s in &guest.signals {
        if s == "sev-node:denied" {
            denied.push(P_SEV_NODE.to_string());
        } else if s == "tdx-node:denied" {
            denied.push(P_TDX_NODE.to_string());
        } else if s == "sev-device:denied" {
            denied.push(P_SEV_DEVICE.to_string());
        } else if s == "cpu-flags:denied" {
            denied.push(P_CPUINFO.to_string());
        }
    }
    for s in &hyperv_signals {
        if s == "vmbus-bus:denied" {
            denied.push(P_VMBUS_BUS.to_string());
        }
    }
    let mut info = Vec::new();
    let btf = file_state(reader, P_BTF);
    let mut btf_bytes = 0;
    if btf == EVIDENCE_OK {
        match read_evidence(reader, P_BTF, BTF_CAP) {
            Ok(data) => {
                btf_bytes = data.len();
                info.push(format!("info:btf:present:{btf_bytes}B"));
            }
            Err(_) => info.push("info:btf:read-error".to_string()),
        }
    } else if btf == EVIDENCE_DENIED {
        info.push("info:btf:denied".to_string());
        denied.push(P_BTF.to_string());
    } else {
        info.push("info:btf:absent".to_string());
    }
    let cfg = file_state(reader, P_CONFIG_GZ);
    if cfg == EVIDENCE_OK {
        info.push("info:config-gz:present".to_string());
    } else if cfg == EVIDENCE_DENIED {
        info.push("info:config-gz:denied".to_string());
        denied.push(P_CONFIG_GZ.to_string());
    } else {
        info.push("info:config-gz:absent".to_string());
    }
    let mut os_id = String::new();
    let mut os_version = String::new();
    let osst = file_state(reader, P_OS_RELEASE);
    if osst == EVIDENCE_OK {
        match read_evidence(reader, P_OS_RELEASE, OS_RELEASE_CAP) {
            Ok(osdata) => {
                let vals = os_release_values(&osdata);
                os_id = vals.os_id;
                os_version = vals.os_version;
                info.push(format!("info:os:{os_id}:{os_version}"));
            }
            Err(_) => info.push("info:os:read-error".to_string()),
        }
    } else if osst == EVIDENCE_DENIED {
        info.push("info:os:denied".to_string());
        denied.push(P_OS_RELEASE.to_string());
    } else {
        info.push("info:os:absent".to_string());
    }
    if release_path_safe(&reader.release) {
        let boot = format!("{}{}", P_BOOT_CONFIG_PREFIX, reader.release);
        let bst = file_state(reader, &boot);
        if bst == EVIDENCE_OK {
            info.push("info:boot-config:present".to_string());
        } else if bst == EVIDENCE_DENIED {
            info.push("info:boot-config:denied".to_string());
            denied.push(boot);
        } else {
            info.push("info:boot-config:absent".to_string());
        }
    } else {
        info.push("info:boot-config:skipped-unsafe-release".to_string());
    }
    let mut merged = Vec::new();
    for s in guest.signals {
        merged.push(s);
    }
    for s in hyperv_signals {
        merged.push(s);
    }
    for s in info {
        merged.push(s);
    }
    guest.signals = merged;
    EnvironmentEvidence {
        kernel,
        guest,
        hyperv,
        btf_state: btf,
        btf_bytes,
        config_gz_state: cfg,
        os_id,
        os_version,
        denied,
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CpuScan, FlagHits, GuestInfo, HypervInfo, P_SEV_DEVICE, cross_assertion_conflict,
        detect_environment, detect_hyperv, evidence_btf_cap, parse_kernel_triple,
        platform_cell_for_environment, platform_cell_for_guest, topology_matches,
    };
    use crate::platform::reader::{
        EVIDENCE_ABSENT, EVIDENCE_OK, EvidenceReader, open_evidence_reader,
    };
    use crate::platform::test_support::{capabilities_fixture, gate_fixture};

    fn fx(name: &str) -> String {
        capabilities_fixture(name)
    }

    fn gate(name: &str) -> String {
        gate_fixture(name)
    }

    fn has_signal(signals: &[String], want: &str) -> bool {
        signals.iter().any(|s| s == want)
    }

    /// Constructed cpu scan: the Hyper-V verdict reads
    /// only `flags_ok` and the hypervisor hit.
    fn hyperv_scan(flags_ok: bool, has_hypervisor: bool) -> CpuScan {
        CpuScan {
            cpu: if flags_ok {
                EVIDENCE_OK
            } else {
                EVIDENCE_ABSENT
            },
            hits: FlagHits {
                sev: false,
                snp: false,
                tdx: false,
                has_hypervisor,
            },
            flags_ok,
            read_error: false,
            intel: true,
            isolation: None,
        }
    }

    /// Constructed finished guest verdict.
    fn hyperv_guest(tech: &str, conflict: &str) -> GuestInfo {
        GuestInfo {
            tech: tech.to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: conflict.to_string(),
        }
    }

    /// Fixture bus state plus scripted assertions: the
    /// reader fields overwrite post-open so every
    /// composition row is reachable over three roots.
    fn hyperv_reader(root: &str, topology: &str, guest_asserted: &str) -> EvidenceReader {
        let mut reader = open_evidence_reader(&fx(root)).expect("hyperv pin root opens");
        reader.asserted_hyperv_topology = topology.to_string();
        reader.asserted_guest_tech = guest_asserted.to_string();
        reader
    }

    #[test]
    fn platform_cell_maps_exact_techs_only() {
        let guest = |tech: &str, conflict: &str| GuestInfo {
            tech: tech.to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: conflict.to_string(),
        };
        assert_eq!(
            platform_cell_for_guest(&guest("ordinary", "")),
            Some("ordinary-linux")
        );
        assert_eq!(platform_cell_for_guest(&guest("snp", "")), Some("sev-snp"));
        assert_eq!(
            platform_cell_for_guest(&guest("tdx", "")),
            Some("tdx-standalone")
        );
        assert_eq!(platform_cell_for_guest(&guest("sev-classic", "")), None);
        assert_eq!(platform_cell_for_guest(&guest("unknown", "")), None);
        assert_eq!(
            platform_cell_for_guest(&guest("ordinary", "snp-vs-tdx")),
            None
        );
        assert_eq!(platform_cell_for_guest(&guest("bogus", "")), None);
    }

    fn hyperv(present: &str, isolation: &str, paravisor: &str, asserted: bool) -> HypervInfo {
        HypervInfo {
            present: present.to_string(),
            isolation: isolation.to_string(),
            paravisor: paravisor.to_string(),
            asserted,
            isolation_stated: !asserted && paravisor != "unknown",
            conflict: String::new(),
        }
    }

    #[test]
    fn hyperv_fixture_roots_yield_frozen_verdicts() {
        // One row per Hyper-V fixture root: the frozen verdict
        // triple, the assertion bit, and the environment cell.
        for (root, present, isolation, paravisor, asserted, cell) in [
            (
                "hyperv-snp-7.0",
                "present",
                "snp",
                "present",
                true,
                Some("hyper-v"),
            ),
            (
                "hyperv-tdx-7.0",
                "present",
                "tdx",
                "absent",
                true,
                Some("hyper-v"),
            ),
            (
                "hyperv-ordinary-7.0",
                "present",
                "none",
                "unknown",
                false,
                Some("ordinary-linux"),
            ),
            (
                "hyperv-denied-7.0",
                "unknown",
                "unknown",
                "unknown",
                false,
                None,
            ),
            (
                "hyperv-conflict-7.0",
                "unknown",
                "unknown",
                "unknown",
                false,
                None,
            ),
            (
                "hyperv-sev-classic-7.0",
                "present",
                "unknown",
                "unknown",
                false,
                None,
            ),
        ] {
            let reader = open_evidence_reader(&fx(root)).expect("hyperv root opens");
            let env = detect_environment(&reader);
            assert_eq!(env.hyperv.present, present, "root {root}");
            assert_eq!(env.hyperv.isolation, isolation, "root {root}");
            assert_eq!(env.hyperv.paravisor, paravisor, "root {root}");
            assert_eq!(env.hyperv.asserted, asserted, "root {root}");
            assert_eq!(
                platform_cell_for_environment(&env.guest, &env.hyperv),
                cell,
                "root {root}"
            );
        }
        // Conflict texts stay exact on the two conflict roots.
        let reader = open_evidence_reader(&fx("hyperv-conflict-7.0")).expect("conflict opens");
        let env = detect_environment(&reader);
        assert_eq!(
            env.hyperv.conflict,
            "vmbus bus present but hypervisor cpu flag absent"
        );
        let reader = open_evidence_reader(&fx("hyperv-sev-classic-7.0")).expect("classic opens");
        let env = detect_environment(&reader);
        assert_eq!(
            env.hyperv.conflict,
            "sev-classic guest technology has no Hyper-V isolation mapping"
        );
        // The denied root lists the bus path, exactly like the
        // guest node denials.
        let reader = open_evidence_reader(&fx("hyperv-denied-7.0")).expect("denied opens");
        let env = detect_environment(&reader);
        assert!(env.denied.iter().any(|d| d == "/sys/bus/vmbus"));
    }

    #[test]
    fn hyperv_absent_roots_keep_cells_and_gain_bus_signal() {
        // Pre-existing roots carry no bus: the verdict reads
        // absent with unchanged guest cells, and the merged
        // signals name the absent bus.
        for (root, cell) in [
            ("snp-7.0", Some("sev-snp")),
            ("tdx-7.0", Some("tdx-standalone")),
            ("ordinary-7.0", Some("ordinary-linux")),
        ] {
            let reader = open_evidence_reader(&fx(root)).expect("root opens");
            let env = detect_environment(&reader);
            assert_eq!(env.hyperv.present, "absent", "root {root}");
            assert_eq!(env.hyperv.isolation, "unknown", "root {root}");
            assert_eq!(env.hyperv.paravisor, "unknown", "root {root}");
            assert!(!env.hyperv.asserted, "root {root}");
            assert!(env.hyperv.conflict.is_empty(), "root {root}");
            assert!(
                has_signal(&env.guest.signals, "vmbus-bus:absent"),
                "root {root}"
            );
            assert_eq!(
                platform_cell_for_environment(&env.guest, &env.hyperv),
                cell,
                "root {root}"
            );
        }
    }

    #[test]
    fn hyperv_evidence_rows_e1_e10() {
        // The §5.1 evidence rows over constructed
        // verdicts: first match wins, paravisor unknown
        // on every evidence row, conflict only where the
        // frozen row names one.
        for (root, flags_ok, hyp, tech, gconf, present, isolation, conflict) in [
            // E1: a denied bus beats every other signal.
            (
                "hyperv-denied-7.0",
                true,
                true,
                "snp",
                "",
                "unknown",
                "unknown",
                "",
            ),
            // E2: unreadable flags withhold the verdict on
            // any bus state.
            (
                "hyperv-ordinary-7.0",
                false,
                false,
                "snp",
                "",
                "unknown",
                "unknown",
                "",
            ),
            (
                "ordinary-7.0",
                false,
                false,
                "ordinary",
                "",
                "unknown",
                "unknown",
                "",
            ),
            // E3: an absent bus reads absent over any
            // guest, conflicted guests included, with no
            // conflict of its own.
            (
                "ordinary-7.0",
                true,
                false,
                "snp",
                "nodes disagree",
                "absent",
                "unknown",
                "",
            ),
            (
                "ordinary-7.0",
                true,
                true,
                "sev-classic",
                "",
                "absent",
                "unknown",
                "",
            ),
            // E4: a bus without the flag contradicts.
            (
                "hyperv-ordinary-7.0",
                true,
                false,
                "ordinary",
                "",
                "unknown",
                "unknown",
                "vmbus bus present but hypervisor cpu flag absent",
            ),
            // E5/E6: proven isolation over matching tech.
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "snp",
                "",
                "present",
                "snp",
                "",
            ),
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "tdx",
                "",
                "present",
                "tdx",
                "",
            ),
            // E7: the none row.
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "ordinary",
                "",
                "present",
                "none",
                "",
            ),
            // E8: sev-classic has no isolation mapping.
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "sev-classic",
                "",
                "present",
                "unknown",
                "sev-classic guest technology has no Hyper-V isolation mapping",
            ),
            // E9: unknown tech proves presence only.
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "unknown",
                "",
                "present",
                "unknown",
                "",
            ),
            // E10: a guest contradiction propagates
            // verbatim, whatever the tech.
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "snp",
                "nodes disagree",
                "present",
                "unknown",
                "nodes disagree",
            ),
            (
                "hyperv-ordinary-7.0",
                true,
                true,
                "ordinary",
                "flags disagree",
                "present",
                "unknown",
                "flags disagree",
            ),
        ] {
            let reader = hyperv_reader(root, "", "");
            let (verdict, _) = detect_hyperv(
                &reader,
                &hyperv_guest(tech, gconf),
                &hyperv_scan(flags_ok, hyp),
            );
            assert_eq!(verdict.present, present, "root {root} tech {tech}");
            assert_eq!(verdict.isolation, isolation, "root {root} tech {tech}");
            assert_eq!(verdict.paravisor, "unknown", "root {root} tech {tech}");
            assert!(!verdict.asserted, "root {root} tech {tech}");
            assert_eq!(verdict.conflict, conflict, "root {root} tech {tech}");
        }
        // E7 carries the none-row signal in frozen order.
        let reader = hyperv_reader("hyperv-ordinary-7.0", "", "");
        let (_, signals) = detect_hyperv(
            &reader,
            &hyperv_guest("ordinary", ""),
            &hyperv_scan(true, true),
        );
        assert_eq!(
            signals,
            vec![
                "vmbus-bus:present".to_string(),
                "hypervisor-flag:present".to_string(),
                "hyperv:ordinary-hyperv-guest".to_string(),
            ]
        );
        // E2 names the true bus state with unavailable
        // flags: neither signal ever reads unknown.
        let reader = hyperv_reader("hyperv-ordinary-7.0", "", "");
        let (_, signals) = detect_hyperv(
            &reader,
            &hyperv_guest("snp", ""),
            &hyperv_scan(false, false),
        );
        assert_eq!(
            signals,
            vec![
                "vmbus-bus:present".to_string(),
                "hypervisor-flag:unavailable".to_string(),
            ]
        );
        let reader = hyperv_reader("user-asserted-snp", "", "");
        let (verdict, signals) = detect_hyperv(
            &reader,
            &hyperv_guest("unknown", ""),
            &hyperv_scan(false, false),
        );
        assert_eq!(verdict.present, "unknown");
        assert_eq!(
            signals,
            vec![
                "vmbus-bus:absent".to_string(),
                "hypervisor-flag:unavailable".to_string(),
            ]
        );
    }

    #[test]
    fn hyperv_assertion_rows_a1_a4() {
        // A1: any evidence conflict plus an assertion
        // yields all-unknown with the frozen suffix: an
        // assertion never resolves a conflict.
        for (root, hyp, tech, gconf, value, conflict) in [
            (
                "hyperv-ordinary-7.0",
                true,
                "snp",
                "nodes disagree",
                "hyperv-snp-paravisor",
                "nodes disagree; asserted hyperv-snp-paravisor unresolved",
            ),
            (
                "hyperv-ordinary-7.0",
                false,
                "ordinary",
                "",
                "hyperv-tdx-host",
                "vmbus bus present but hypervisor cpu flag absent; \
                 asserted hyperv-tdx-host unresolved",
            ),
        ] {
            let reader = hyperv_reader(root, value, "");
            let (verdict, signals) =
                detect_hyperv(&reader, &hyperv_guest(tech, gconf), &hyperv_scan(true, hyp));
            assert_eq!(verdict.present, "unknown", "A1 {value}");
            assert_eq!(verdict.isolation, "unknown", "A1 {value}");
            assert_eq!(verdict.paravisor, "unknown", "A1 {value}");
            assert!(verdict.asserted, "A1 {value}");
            assert_eq!(verdict.conflict, conflict, "A1 {value}");
            assert!(
                has_signal(&signals, &format!("asserted-hyperv:{value}")),
                "A1 {value}"
            );
        }
        // A2: a known evidence axis differing from the
        // asserted triple contradicts with the frozen
        // text; no assertion yields present=absent, and
        // hyperv-none denotes a present triple, never an
        // absence.
        for (root, tech, value, conflict) in [
            (
                "hyperv-ordinary-7.0",
                "ordinary",
                "hyperv-snp-paravisor",
                "evidence says present/none/unknown, asserted hyperv-snp-paravisor",
            ),
            (
                "ordinary-7.0",
                "snp",
                "hyperv-snp-paravisor",
                "evidence says absent/unknown/unknown, asserted hyperv-snp-paravisor",
            ),
            (
                "hyperv-ordinary-7.0",
                "snp",
                "hyperv-none",
                "evidence says present/snp/unknown, asserted hyperv-none",
            ),
            (
                "ordinary-7.0",
                "ordinary",
                "hyperv-none",
                "evidence says absent/unknown/unknown, asserted hyperv-none",
            ),
        ] {
            let reader = hyperv_reader(root, value, "");
            let (verdict, signals) =
                detect_hyperv(&reader, &hyperv_guest(tech, ""), &hyperv_scan(true, true));
            assert_eq!(verdict.present, "unknown", "A2 {value} on {root}");
            assert_eq!(verdict.isolation, "unknown", "A2 {value} on {root}");
            assert_eq!(verdict.paravisor, "unknown", "A2 {value} on {root}");
            assert!(verdict.asserted, "A2 {value} on {root}");
            assert_eq!(verdict.conflict, conflict, "A2 {value} on {root}");
            assert!(
                has_signal(&signals, &format!("asserted-hyperv:{value}")),
                "A2 {value} on {root}"
            );
        }
        // A3: no known axis differs and the assertion
        // fills an unknown axis, including the
        // hyperv-none present triple.
        for (tech, value, present, isolation, paravisor) in [
            ("snp", "hyperv-snp-paravisor", "present", "snp", "present"),
            ("unknown", "hyperv-tdx-host", "present", "tdx", "absent"),
            ("unknown", "hyperv-none", "present", "none", "unknown"),
        ] {
            let reader = hyperv_reader("hyperv-ordinary-7.0", value, "");
            let (verdict, signals) =
                detect_hyperv(&reader, &hyperv_guest(tech, ""), &hyperv_scan(true, true));
            assert_eq!(verdict.present, present, "A3 {value}");
            assert_eq!(verdict.isolation, isolation, "A3 {value}");
            assert_eq!(verdict.paravisor, paravisor, "A3 {value}");
            assert!(verdict.asserted, "A3 {value}");
            assert!(verdict.conflict.is_empty(), "A3 {value}");
            assert!(
                has_signal(&signals, &format!("asserted-hyperv:{value}")),
                "A3 {value}"
            );
        }
        // A4: fully agreeing triples keep the evidence.
        for (tech, value) in [
            ("snp", "hyperv-snp-unknown"),
            ("tdx", "hyperv-tdx-unknown"),
            ("ordinary", "hyperv-none"),
        ] {
            let reader = hyperv_reader("hyperv-ordinary-7.0", value, "");
            let (verdict, _) =
                detect_hyperv(&reader, &hyperv_guest(tech, ""), &hyperv_scan(true, true));
            assert!(verdict.asserted, "A4 {value}");
            assert!(verdict.conflict.is_empty(), "A4 {value}");
        }
        let reader = hyperv_reader("hyperv-ordinary-7.0", "hyperv-snp-unknown", "");
        let (verdict, _) =
            detect_hyperv(&reader, &hyperv_guest("snp", ""), &hyperv_scan(true, true));
        assert_eq!(verdict.present, "present");
        assert_eq!(verdict.isolation, "snp");
        assert_eq!(verdict.paravisor, "unknown");
    }

    #[test]
    fn hyperv_cross_assertion_zeroes_both_verdicts() {
        // Differing SNP/TDX assertions contradict both
        // verdicts with the frozen text: the Hyper-V
        // triple zeroes to all-unknown before A2-A4, and
        // the guest verdict zeroes with it, so no cell
        // maps.
        let reader = hyperv_reader("hyperv-tdx-7.0", "hyperv-snp-paravisor", "tdx");
        let env = detect_environment(&reader);
        assert_eq!(env.hyperv.present, "unknown");
        assert_eq!(env.hyperv.isolation, "unknown");
        assert_eq!(env.hyperv.paravisor, "unknown");
        assert!(env.hyperv.asserted);
        assert_eq!(
            env.hyperv.conflict,
            "asserted guest tech tdx contradicts asserted hyperv topology hyperv-snp-paravisor"
        );
        assert_eq!(env.guest.tech, "unknown");
        assert!(env.guest.asserted);
        assert_eq!(
            env.guest.conflict,
            "asserted guest tech tdx contradicts asserted hyperv topology hyperv-snp-paravisor"
        );
        assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
        // Through detect_hyperv alone: the cross rule
        // fires on clean evidence before any A2-A4 fill.
        let (verdict, _) =
            detect_hyperv(&reader, &hyperv_guest("tdx", ""), &hyperv_scan(true, true));
        assert_eq!(verdict.present, "unknown");
        assert_eq!(verdict.isolation, "unknown");
        assert_eq!(verdict.paravisor, "unknown");
        assert!(verdict.asserted);
        assert_eq!(
            verdict.conflict,
            "asserted guest tech tdx contradicts asserted hyperv topology hyperv-snp-paravisor"
        );
        // Agreement, VBS, none, and missing assertions
        // never cross-contradict: the A-table decides.
        for (topology, guest_asserted, tech, present, isolation, paravisor, asserted) in [
            (
                "hyperv-snp-paravisor",
                "snp",
                "snp",
                "present",
                "snp",
                "present",
                true,
            ),
            (
                "hyperv-vbs-paravisor",
                "snp",
                "unknown",
                "present",
                "vbs",
                "present",
                true,
            ),
            (
                "hyperv-none",
                "tdx",
                "ordinary",
                "present",
                "none",
                "unknown",
                true,
            ),
            (
                "hyperv-snp-paravisor",
                "",
                "snp",
                "present",
                "snp",
                "present",
                true,
            ),
            ("", "tdx", "tdx", "present", "tdx", "unknown", false),
        ] {
            let reader = hyperv_reader("hyperv-ordinary-7.0", topology, guest_asserted);
            let (verdict, _) =
                detect_hyperv(&reader, &hyperv_guest(tech, ""), &hyperv_scan(true, true));
            assert_eq!(
                verdict.present, present,
                "no-cross {topology:?}/{guest_asserted:?}"
            );
            assert_eq!(
                verdict.isolation, isolation,
                "no-cross {topology:?}/{guest_asserted:?}"
            );
            assert_eq!(
                verdict.paravisor, paravisor,
                "no-cross {topology:?}/{guest_asserted:?}"
            );
            assert_eq!(
                verdict.asserted, asserted,
                "no-cross {topology:?}/{guest_asserted:?}"
            );
            assert!(
                verdict.conflict.is_empty(),
                "no-cross {topology:?}/{guest_asserted:?}"
            );
        }
    }

    #[test]
    fn environment_cell_truth_table() {
        // The environment cell over constructed verdicts: either
        // conflict refuses; proven isolation maps hyper-v; a
        // proven non-isolated guest maps ordinary; a proven-absent
        // bus defers to the guest mapping; anything unproven maps
        // to nothing.
        let guest = |tech: &str, conflict: &str| GuestInfo {
            tech: tech.to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: conflict.to_string(),
        };
        let conflicted = HypervInfo {
            conflict: "vmbus bus present but hypervisor cpu flag absent".to_string(),
            ..HypervInfo::default()
        };
        for (tech, gconf, hv, cell) in [
            (
                "snp",
                "",
                hyperv("present", "snp", "present", true),
                Some("hyper-v"),
            ),
            (
                "tdx",
                "",
                hyperv("present", "tdx", "absent", true),
                Some("hyper-v"),
            ),
            (
                "ordinary",
                "",
                hyperv("present", "vbs", "present", true),
                Some("hyper-v"),
            ),
            (
                "ordinary",
                "",
                hyperv("present", "none", "unknown", false),
                Some("ordinary-linux"),
            ),
            (
                "snp",
                "",
                hyperv("absent", "unknown", "unknown", false),
                Some("sev-snp"),
            ),
            (
                "tdx",
                "",
                hyperv("absent", "unknown", "unknown", false),
                Some("tdx-standalone"),
            ),
            (
                "ordinary",
                "",
                hyperv("absent", "unknown", "unknown", false),
                Some("ordinary-linux"),
            ),
            ("snp", "", HypervInfo::default(), None),
            (
                "snp",
                "",
                hyperv("present", "unknown", "unknown", false),
                None,
            ),
            (
                "unknown",
                "",
                hyperv("absent", "unknown", "unknown", false),
                None,
            ),
            (
                "snp",
                "nodes disagree",
                hyperv("present", "snp", "present", true),
                None,
            ),
        ] {
            assert_eq!(
                platform_cell_for_environment(&guest(tech, gconf), &hv),
                cell,
                "tech {tech} hv {}/{}",
                hv.present,
                hv.isolation
            );
        }
        assert_eq!(
            platform_cell_for_environment(&guest("snp", ""), &conflicted),
            None
        );
    }

    #[test]
    fn topology_predicate_truth_table() {
        // The shared topology predicate: "" needs a proven-absent
        // bus; each Hyper-V value needs its exact triple; any
        // conflict, unknown axis, or unknown declared string
        // refuses.
        let conflicted = HypervInfo {
            present: "absent".to_string(),
            conflict: "stale".to_string(),
            ..HypervInfo::default()
        };
        for (required, hv, want) in [
            ("", hyperv("absent", "unknown", "unknown", false), true),
            ("", hyperv("present", "snp", "present", true), false),
            ("", HypervInfo::default(), false),
            ("", conflicted.clone(), false),
            (
                "hyperv-paravisor",
                hyperv("present", "snp", "present", true),
                true,
            ),
            (
                "hyperv-paravisor",
                hyperv("present", "tdx", "present", true),
                true,
            ),
            (
                "hyperv-paravisor",
                hyperv("present", "snp", "absent", true),
                false,
            ),
            (
                "hyperv-paravisor",
                hyperv("present", "snp", "unknown", false),
                false,
            ),
            (
                "hyperv-paravisor",
                hyperv("absent", "unknown", "unknown", false),
                false,
            ),
            (
                "hyperv-host",
                hyperv("present", "tdx", "absent", true),
                true,
            ),
            (
                "hyperv-host",
                hyperv("present", "snp", "absent", true),
                true,
            ),
            (
                "hyperv-host",
                hyperv("present", "tdx", "present", true),
                false,
            ),
            (
                "hyperv-host",
                hyperv("present", "tdx", "unknown", false),
                false,
            ),
            ("hyperv-host", HypervInfo::default(), false),
            ("hyperv-host", conflicted.clone(), false),
            (
                "hyperv-vbs",
                hyperv("present", "vbs", "present", true),
                false,
            ),
            ("", hyperv("present", "vbs", "present", true), false),
        ] {
            assert_eq!(
                topology_matches(required, &hv),
                want,
                "required {required:?}"
            );
        }
    }

    #[test]
    fn cross_assertion_table() {
        // An asserted SNP or TDX presence beside a guest
        // assertion of a different technology (including
        // sev-classic) contradicts both verdicts with the
        // one frozen text; agreement, VBS, none, and
        // missing assertions never cross-contradict.
        assert_eq!(
            cross_assertion_conflict("hyperv-snp-paravisor", "tdx").as_deref(),
            Some(
                "asserted guest tech tdx contradicts asserted hyperv topology hyperv-snp-paravisor"
            )
        );
        assert_eq!(
            cross_assertion_conflict("hyperv-tdx-host", "snp").as_deref(),
            Some("asserted guest tech snp contradicts asserted hyperv topology hyperv-tdx-host")
        );
        assert_eq!(
            cross_assertion_conflict("hyperv-snp-unknown", "sev-classic").as_deref(),
            Some(
                "asserted guest tech sev-classic contradicts asserted hyperv topology hyperv-snp-unknown"
            )
        );
        for (hyperv_asserted, guest_asserted) in [
            ("hyperv-snp-paravisor", "snp"),
            ("hyperv-tdx-host", "tdx"),
            ("hyperv-snp-unknown", "snp"),
            ("hyperv-vbs-paravisor", "snp"),
            ("hyperv-vbs-host", "tdx"),
            ("hyperv-none", "tdx"),
            ("hyperv-snp-paravisor", ""),
            ("", "tdx"),
            ("", ""),
        ] {
            assert!(
                cross_assertion_conflict(hyperv_asserted, guest_asserted).is_none(),
                "hyperv {hyperv_asserted:?} guest {guest_asserted:?}"
            );
        }
    }

    #[test]
    fn triple_parse() {
        let t = parse_kernel_triple("7.0.0-34-generic");
        assert!(t.ok);
        assert_eq!(t.major, 7);
        assert_eq!(t.minor, 0);
        assert_eq!(t.patch, 0);
        let u = parse_kernel_triple("6.8.0");
        assert!(u.ok && u.major == 6 && u.minor == 8 && u.patch == 0);
        let v = parse_kernel_triple("7");
        assert!(v.ok && v.major == 7 && v.minor == 0 && v.patch == 0);
        let w = parse_kernel_triple("8.1");
        assert!(w.ok && w.major == 8 && w.minor == 1);
        assert!(!parse_kernel_triple("nope").ok);
        assert!(!parse_kernel_triple("").ok);
        assert!(!parse_kernel_triple("7.").ok);
        assert!(!parse_kernel_triple(".7").ok);
        let x = parse_kernel_triple("7.0.0.0");
        assert!(x.ok && x.major == 7 && x.minor == 0 && x.patch == 0);
        assert!(!parse_kernel_triple("123456789012345678901234567890").ok);
    }

    #[test]
    fn release_is_recorded_and_never_a_gate() {
        for (fixture, release) in [
            ("ordinary-7.0", "7.0.0-34-generic"),
            ("kernel-6.8", "6.8.0-41-generic"),
            ("kernel-5.15", "5.15.0-test"),
        ] {
            let r = open_evidence_reader(&fx(fixture)).expect("fixture opens");
            let env = detect_environment(&r);
            assert_eq!(env.kernel.release, release, "{fixture}");
        }
    }

    #[test]
    fn guest_ordinary() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "ordinary");
        assert!(!env.guest.asserted);
        assert_eq!(env.guest.conflict, "");
        assert_eq!(env.guest.signals.len(), 10);
        assert_eq!(env.guest.signals[0], "sev-node:absent");
        assert_eq!(env.guest.signals[1], "tdx-node:absent");
        assert_eq!(env.guest.signals[2], "cpu-flags:ok:none");
        assert_eq!(env.guest.signals[3], "ordinary:absent-nodes-inference");
        assert_eq!(env.guest.signals[4], "vmbus-bus:absent");
        assert_eq!(env.guest.signals[5], "hypervisor-flag:present");
        assert_eq!(env.guest.signals[6], "info:btf:present:24B");
        assert_eq!(env.guest.signals[7], "info:config-gz:absent");
        assert_eq!(env.guest.signals[8], "info:os:ubuntu:24.04");
        assert_eq!(env.guest.signals[9], "info:boot-config:absent");
    }

    #[test]
    fn guest_snp() {
        let r = open_evidence_reader(&fx("snp-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "snp");
        assert!(!env.guest.asserted);
        assert!(has_signal(&env.guest.signals, "sev-node:present"));
        assert!(has_signal(&env.guest.signals, "cpu-flags:ok:sev+sev_snp"));
    }

    #[test]
    fn guest_tdx() {
        let r = open_evidence_reader(&fx("tdx-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "tdx");
        assert!(has_signal(&env.guest.signals, "cpu-flags:ok:tdx_guest"));
    }

    #[test]
    fn guest_tdx_needs_hypervisor_evidence() {
        // A node plus tdx_guest flag without the hypervisor
        // token withholds the tdx label (unknown plus a
        // conflict), never tdx-standalone. Regresses if the
        // verdict stops requiring hypervisor evidence.
        let r = open_evidence_reader(&fx("tdx-no-hypervisor-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert!(!env.guest.conflict.is_empty());
        assert!(has_signal(&env.guest.signals, "tdx-node:present"));
        assert!(has_signal(&env.guest.signals, "cpu-flags:ok:tdx_guest"));
        assert_eq!(platform_cell_for_guest(&env.guest), None);
    }

    #[test]
    fn guest_tdx_keeps_label_with_hypervisor() {
        // Control: node plus flag plus hypervisor evidence
        // keeps the tdx label and its exact cell.
        let r = open_evidence_reader(&fx("tdx-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "tdx");
        assert_eq!(env.guest.conflict, "");
        assert_eq!(platform_cell_for_guest(&env.guest), Some("tdx-standalone"));
    }

    #[test]
    fn guest_sev_classic() {
        let r = open_evidence_reader(&fx("sev-classic-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "sev-classic");
        assert!(has_signal(&env.guest.signals, "cpu-flags:ok:sev"));
    }

    #[test]
    fn guest_unavailable() {
        let r = open_evidence_reader(&fx("unavailable-evidence")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(env.guest.conflict, "");
        assert!(has_signal(&env.guest.signals, "cpu-flags:absent"));
    }

    #[test]
    fn guest_conflict_nodes() {
        let r = open_evidence_reader(&fx("conflicting-evidence")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(
            env.guest.conflict,
            "sev-guest and tdx-guest nodes both present"
        );
    }

    #[test]
    fn guest_conflict_flags() {
        let r = open_evidence_reader(&fx("conflicting-flags")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(
            env.guest.conflict,
            "sev-guest node present but cpu flags lack sev"
        );
    }

    #[test]
    fn guest_conflict_mixed_sev() {
        let r = open_evidence_reader(&fx("conflicting-flags-sev-tdx")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(
            env.guest.conflict,
            "sev-guest node present with tdx_guest cpu flag"
        );
    }

    #[test]
    fn guest_conflict_mixed_tdx() {
        let r = open_evidence_reader(&fx("conflicting-flags-tdx-sev")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(
            env.guest.conflict,
            "tdx-guest node present with sev cpu flags"
        );
    }

    #[test]
    fn asserted_tiebreak() {
        let r = open_evidence_reader(&fx("user-asserted-snp")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "snp");
        assert!(env.guest.asserted);
        assert!(has_signal(&env.guest.signals, "asserted:snp"));
    }

    #[test]
    fn asserted_agree() {
        let r = open_evidence_reader(&fx("user-asserted-agree")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "snp");
        assert!(env.guest.asserted);
        assert_eq!(env.guest.conflict, "");
    }

    #[test]
    fn asserted_conflict() {
        let r = open_evidence_reader(&fx("user-asserted-conflict")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert!(env.guest.asserted);
        assert_eq!(env.guest.conflict, "evidence says snp, asserted tdx");
    }

    #[test]
    fn denied_guest_node() {
        let r = open_evidence_reader(&fx("denied-guest-node")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(env.denied.len(), 1);
        assert_eq!(env.denied[0], "/dev/sev-guest");
        assert!(has_signal(&env.guest.signals, "sev-node:denied"));
    }

    #[test]
    fn denied_guest_node_admits_only_hookless_sources_unverified() {
        use super::{platform_cell_for_capability, unknown_cell_remedy};
        use crate::model::exposure::{EXPOSURE_CAPABILITIES, UNVERIFIED_CELL};
        let r = open_evidence_reader(&fx("denied-guest-node")).expect("fixture opens");
        let env = detect_environment(&r);
        // The denied node is never promoted to a technology.
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
        for cap in EXPOSURE_CAPABILITIES {
            let hookless = matches!(cap, "mapping-inventory" | "exposure-context");
            assert_eq!(
                platform_cell_for_capability(cap, &env.guest, &env.hyperv),
                hookless.then_some(UNVERIFIED_CELL),
                "{cap}"
            );
        }
        let remedy = unknown_cell_remedy(&env.guest, &env.hyperv);
        assert!(remedy.contains("sudo"), "{remedy}");
        assert!(remedy.contains("/dev/sev-guest"), "{remedy}");
    }

    #[test]
    fn contradicted_or_unexplained_guest_never_reads_as_unverified() {
        use super::{platform_cell_for_capability, unknown_cell_remedy};
        let absent = hyperv("absent", "unknown", "unknown", false);
        let guest = |signal: &str, conflict: &str| GuestInfo {
            tech: "unknown".to_string(),
            signals: vec![signal.to_string()],
            asserted: false,
            conflict: conflict.to_string(),
        };
        for cap in ["mapping-inventory", "exposure-context"] {
            for bad in [
                guest("sev-node:denied", "contradiction"),
                guest("cpu-flags:denied", ""),
                guest("sev-node:present", ""),
            ] {
                assert_eq!(platform_cell_for_capability(cap, &bad, &absent), None);
                assert_eq!(unknown_cell_remedy(&bad, &absent), "");
            }
            let mut contradicted = absent.clone();
            contradicted.conflict = "contradiction".to_string();
            let denied = guest("sev-node:denied", "");
            assert_eq!(
                platform_cell_for_capability(cap, &denied, &contradicted),
                None
            );
            assert_eq!(unknown_cell_remedy(&denied, &contradicted), "");
            let tdx = guest("tdx-node:denied", "");
            assert_eq!(
                platform_cell_for_capability(cap, &tdx, &absent),
                Some("unverified")
            );
            assert!(unknown_cell_remedy(&tdx, &absent).contains("/dev/tdx_guest"));
        }
        // A resolved guest keeps its exact cell.
        let snp = GuestInfo {
            tech: "snp".to_string(),
            ..guest("sev-node:present", "")
        };
        assert_eq!(
            platform_cell_for_capability("mapping-inventory", &snp, &absent),
            Some("sev-snp")
        );
    }

    #[test]
    fn btf_states() {
        let r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.btf_state, EVIDENCE_OK);
        assert_eq!(env.btf_bytes, 24);
        let m = open_evidence_reader(&fx("missing-btf")).expect("fixture opens");
        let menv = detect_environment(&m);
        assert_eq!(menv.btf_state, EVIDENCE_ABSENT);
        assert!(has_signal(&menv.guest.signals, "info:btf:absent"));
    }

    #[test]
    fn hostile_release() {
        let r = open_evidence_reader(&fx("meta-release-hostile")).expect("fixture opens");
        let env = detect_environment(&r);
        assert!(has_signal(
            &env.guest.signals,
            "info:boot-config:skipped-unsafe-release"
        ));
    }

    #[test]
    fn cc_flags_without_node() {
        let snp = detect_environment(
            &open_evidence_reader(&gate("cc-flags-nonode")).expect("fixture opens"),
        );
        assert_eq!(snp.guest.tech, "unknown");
        assert_eq!(
            snp.guest.conflict,
            "cpu flag sev_snp without guest node: confidential guest\
             \u{20}with attestation device absent, or flags spoofed"
        );
        assert!(has_signal(
            &snp.guest.signals,
            "cc-flags:without-node:sev_snp"
        ));
        let tdx = detect_environment(
            &open_evidence_reader(&gate("cc-tdx-nonode")).expect("fixture opens"),
        );
        assert_eq!(tdx.guest.tech, "unknown");
        assert_eq!(
            tdx.guest.conflict,
            "cpu flag tdx_guest without guest node: confidential guest\
             \u{20}with attestation device absent, or flags spoofed"
        );
        let sev = detect_environment(
            &open_evidence_reader(&gate("cc-sev-nonode")).expect("fixture opens"),
        );
        assert_eq!(sev.guest.tech, "unknown");
        // Such a guest never has a node: nothing is missing.
        assert_eq!(sev.guest.conflict, "");
        assert!(has_signal(&sev.guest.signals, "cc-flags:without-node:sev"));
        let host = detect_environment(
            &open_evidence_reader(&gate("cc-flags-host")).expect("fixture opens"),
        );
        assert_eq!(host.guest.tech, "ordinary");
        assert_eq!(host.guest.conflict, "");
        let tsm =
            detect_environment(&open_evidence_reader(&gate("cc-tsm")).expect("fixture opens"));
        assert!(has_signal(&tsm.guest.signals, "tsm:present"));
    }

    #[test]
    fn the_sev_flag_alone_records_without_a_guest_type() {
        use super::{
            platform_cell_for_capability, unknown_cell_reason, unknown_cell_remedy,
            unknown_guest_fix,
        };
        use crate::model::exposure::EXPOSURE_CAPABILITIES;
        let r = open_evidence_reader(&gate("cc-sev-nonode")).expect("fixture opens");
        let env = detect_environment(&r);
        // The same kernel on a Hyper-V that states no isolation.
        let mut on_hyperv = env.hyperv.clone();
        on_hyperv.present = "present".to_string();
        on_hyperv.isolation = "none".to_string();
        for hyperv in [&env.hyperv, &on_hyperv] {
            assert_eq!(platform_cell_for_environment(&env.guest, hyperv), None);
            for cap in EXPOSURE_CAPABILITIES {
                let reads_no_type =
                    matches!(cap, "census" | "mapping-inventory" | "exposure-context");
                assert_eq!(
                    platform_cell_for_capability(cap, &env.guest, hyperv),
                    reads_no_type.then_some("unverified"),
                    "{cap}"
                );
            }
        }
        // Root would not identify it either.
        assert_eq!(unknown_cell_remedy(&env.guest, &env.hyperv), "");
        assert!(!unknown_guest_fix(&env.guest, &env.hyperv).contains("sudo"));
        // It can where this user could not read the device.
        let mut unread = env.guest.clone();
        unread.signals.push("sev-device:denied".to_string());
        assert!(unknown_guest_fix(&unread, &env.hyperv).contains("sudo"));
        let reason = unknown_cell_reason("dma-paths", &env.guest, &env.hyperv);
        assert!(reason.contains("cpu flag sev"), "{reason}");
    }

    #[test]
    fn a_plain_sev_guest_is_not_excluded_without_an_intel_cpu() {
        const SIGNAL: &str = "ordinary:sev-not-excluded";
        let of = |root: String| {
            detect_environment(&open_evidence_reader(&root).expect("fixture opens")).guest
        };
        let amd = of(gate("cc-amd-noflags"));
        assert_eq!((&*amd.tech, &*amd.conflict), ("ordinary", ""));
        assert!(has_signal(&amd.signals, "ordinary:absent-nodes-inference"));
        assert!(has_signal(&amd.signals, SIGNAL));
        // Intel has no SEV, and a host is no guest.
        for root in [fx("ordinary-7.0"), gate("cc-flags-host")] {
            let guest = of(root.clone());
            assert_eq!(guest.tech, "ordinary", "{root}");
            assert!(!has_signal(&guest.signals, SIGNAL), "{root}");
        }
    }

    #[test]
    fn cc_sev_vmpl_affirms_snp() {
        let vmpl =
            detect_environment(&open_evidence_reader(&gate("cc-snp-vmpl")).expect("fixture opens"));
        assert_eq!(vmpl.guest.tech, "snp");
        assert_eq!(vmpl.guest.conflict, "");
        assert!(has_signal(&vmpl.guest.signals, "sev-vmpl:0"));
        let tdx = detect_environment(
            &open_evidence_reader(&gate("cc-snp-vmpl-tdx")).expect("fixture opens"),
        );
        assert_eq!(tdx.guest.tech, "unknown");
        assert_eq!(
            tdx.guest.conflict,
            "sev-guest node present with tdx_guest cpu flag"
        );
        let bad = detect_environment(
            &open_evidence_reader(&gate("cc-snp-vmpl-bad")).expect("fixture opens"),
        );
        assert_eq!(bad.guest.tech, "unknown");
        assert_eq!(
            bad.guest.conflict,
            "sev-guest node present but cpu flags lack sev"
        );
        assert!(has_signal(&bad.guest.signals, "sev-vmpl:malformed"));
        let nonode = detect_environment(
            &open_evidence_reader(&gate("cc-vmpl-nonode")).expect("fixture opens"),
        );
        assert_eq!(nonode.guest.tech, "unknown");
        assert_eq!(
            nonode.guest.conflict,
            "sev vmpl node present without sev-guest node:\
             \u{20}SNP guest with attestation device absent, load the sev-guest module"
        );
        assert!(has_signal(&nonode.guest.signals, "sev-vmpl:0"));
        let denied = detect_environment(
            &open_evidence_reader(&gate("cc-vmpl-denied-nonode")).expect("fixture opens"),
        );
        assert_eq!(denied.guest.tech, "unknown");
        assert_eq!(
            denied.guest.conflict,
            "sev vmpl node present without sev-guest node:\
             \u{20}SNP guest with attestation device absent, load the sev-guest module"
        );
        assert!(has_signal(&denied.guest.signals, "sev-vmpl:denied"));
    }

    #[test]
    fn snp_without_vmpl_is_identified_by_the_platform_device() {
        let r = open_evidence_reader(&fx("snp-device-6.1")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "snp");
        assert_eq!(env.guest.conflict, "");
        assert!(has_signal(&env.guest.signals, "sev-device:present"));
        assert!(has_signal(&env.guest.signals, "cpu-flags:ok:none"));
        assert_eq!(
            platform_cell_for_environment(&env.guest, &env.hyperv),
            Some("sev-snp")
        );
    }

    #[test]
    fn a_bare_node_is_still_a_conflict() {
        let mut r = open_evidence_reader(&fx("conflicting-flags")).expect("fixture opens");
        let bare = detect_environment(&r);
        r.denied.push(P_SEV_DEVICE.to_string());
        let denied = detect_environment(&r);
        for env in [&bare, &denied] {
            assert_eq!(env.guest.tech, "unknown");
            assert_eq!(
                env.guest.conflict,
                "sev-guest node present but cpu flags lack sev"
            );
        }
        assert!(
            !bare
                .guest
                .signals
                .iter()
                .any(|s| s.starts_with("sev-device"))
        );
        assert!(has_signal(&denied.guest.signals, "sev-device:denied"));
        assert_eq!(denied.denied, [P_SEV_DEVICE]);
    }

    #[test]
    fn platform_device_without_node_is_never_ordinary() {
        let mut r = open_evidence_reader(&fx("snp-device-no-node")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(
            env.guest.conflict,
            "sev-guest platform device present without sev-guest node:\
             \u{20}SNP guest with attestation device absent, load the sev-guest module"
        );
        assert!(has_signal(&env.guest.signals, "sev-device:present"));
        assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
        // Both kernel statements are reported where both exist.
        let both = detect_environment(
            &open_evidence_reader(&fx("snp-device-vmpl-no-node")).expect("fixture opens"),
        );
        assert_eq!(both.guest.tech, "unknown");
        assert!(
            both.guest.conflict.contains("load the sev-guest module"),
            "{}",
            both.guest.conflict
        );
        assert!(has_signal(&both.guest.signals, "sev-vmpl:0"));
        assert!(has_signal(&both.guest.signals, "sev-device:present"));
        // Unreadable flags do not hide it either.
        r.denied.push(super::P_CPUINFO.to_string());
        let blind = detect_environment(&r);
        assert_eq!(blind.guest.tech, "unknown");
        assert_eq!(blind.guest.conflict, env.guest.conflict);
    }

    #[test]
    fn module_hint_only_where_loading_it_would_help() {
        use crate::platform::test_support::TestDir;
        let conflict = |module: bool, flags: &str| {
            let tmp = TestDir::create("memveil-module-hint").expect("mkdtemp");
            let root = tmp.as_str();
            for dir in ["proc", &P_SEV_DEVICE[1..]] {
                std::fs::create_dir_all(format!("{root}/{dir}")).expect("mkdir");
            }
            if module {
                std::fs::create_dir_all(format!("{root}/sys/module/sev_guest")).expect("mkdir");
            }
            std::fs::write(
                format!("{root}/meta.txt"),
                "arch=x86_64\nrelease=7.0.0\neuid=0\n",
            )
            .expect("meta");
            std::fs::write(
                format!("{root}/proc/cpuinfo"),
                format!("processor\t: 0\nflags\t\t: fpu hypervisor{flags}\n"),
            )
            .expect("cpuinfo");
            let env = detect_environment(&open_evidence_reader(root).expect("root opens"));
            assert_eq!(env.guest.tech, "unknown");
            env.guest.conflict
        };
        let hint = "load the sev-guest module";
        assert!(conflict(false, "").contains(hint));
        assert_eq!(
            conflict(true, ""),
            "sev-guest platform device present without sev-guest node: SNP guest, its \
             sev-guest module is loaded but /dev/sev-guest is not visible here"
        );
        assert_eq!(
            conflict(false, " sev"),
            "sev-guest platform device present but cpu flags show SEV without SNP"
        );
        // Hyper-V kinds: 2 is SNP, 3 is TDX.
        for (kind, advised) in [(2, true), (3, false)] {
            let guest = detect_environment(&stating(&fx("snp-device-no-node"), 0, kind)).guest;
            assert_eq!(guest.conflict.contains(hint), advised, "{}", guest.conflict);
        }
    }

    #[test]
    fn a_conflict_seen_only_through_hyperv_is_named() {
        use super::{unknown_cell_reason, unknown_guest_hint};
        for (root, words) in [
            (
                "hyperv-conflict-7.0",
                "vmbus bus present but hypervisor cpu flag absent",
            ),
            (
                "hyperv-sev-classic-7.0",
                "sev-classic guest technology has no Hyper-V isolation mapping",
            ),
        ] {
            let env = detect_environment(&open_evidence_reader(&fx(root)).expect("opens"));
            assert_eq!(env.guest.conflict, "", "{root}");
            let reason = unknown_cell_reason("census", &env.guest, &env.hyperv);
            assert!(reason.ends_with(&format!(" ({words})")), "{reason}");
            assert_eq!(unknown_guest_hint("", &env.hyperv), words);
        }
    }

    #[test]
    fn denied_platform_device_without_node_withholds_ordinary() {
        use super::{platform_cell_for_capability, unknown_cell_remedy};
        let mut r = open_evidence_reader(&fx("ordinary-7.0")).expect("fixture opens");
        r.denied.push(P_SEV_DEVICE.to_string());
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(env.guest.conflict, "");
        assert!(has_signal(&env.guest.signals, "sev-device:denied"));
        assert_eq!(env.denied, [P_SEV_DEVICE]);
        assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
        assert_eq!(
            platform_cell_for_capability("mapping-inventory", &env.guest, &env.hyperv),
            Some("unverified")
        );
        assert!(unknown_cell_remedy(&env.guest, &env.hyperv).contains(P_SEV_DEVICE));
        // Reported beside unreadable flags too.
        r.denied.push(super::P_CPUINFO.to_string());
        let blind = detect_environment(&r);
        assert_eq!(blind.guest.tech, "unknown");
        assert!(has_signal(&blind.guest.signals, "sev-device:denied"));
    }

    #[test]
    fn platform_device_with_tdx_is_a_conflict() {
        for (root, conflict) in [
            (
                "snp-device-tdx-node",
                "tdx-guest node present with sev-guest platform device",
            ),
            (
                "snp-device-tdx-flag",
                "sev-guest platform device present with tdx_guest cpu flag",
            ),
        ] {
            let env = detect_environment(&open_evidence_reader(&fx(root)).expect("fixture opens"));
            assert_eq!(env.guest.tech, "unknown", "{root}");
            assert_eq!(env.guest.conflict, conflict, "{root}");
            assert!(has_signal(&env.guest.signals, "sev-device:present"));
        }
    }

    #[test]
    fn vmpl_with_tdx_is_a_conflict() {
        for (root, conflict) in [
            (
                "snp-vmpl-tdx-node",
                "tdx-guest node present with sev vmpl node",
            ),
            (
                "snp-vmpl-tdx-flag",
                "sev vmpl node present with tdx_guest cpu flag",
            ),
        ] {
            let env = detect_environment(&open_evidence_reader(&fx(root)).expect("fixture opens"));
            assert_eq!(env.guest.tech, "unknown", "{root}");
            assert_eq!(env.guest.conflict, conflict, "{root}");
            assert!(has_signal(&env.guest.signals, "sev-vmpl:0"), "{root}");
        }
    }

    #[test]
    fn malformed_or_denied_vmpl_is_not_overruled() {
        let mut r = open_evidence_reader(&fx("snp-device-vmpl-bad")).expect("fixture opens");
        let malformed = detect_environment(&r);
        r.denied.push(super::P_SEV_VMPL.to_string());
        let denied = detect_environment(&r);
        for (env, signal) in [
            (malformed, "sev-vmpl:malformed"),
            (denied, "sev-vmpl:denied"),
        ] {
            assert_eq!(env.guest.tech, "unknown", "{signal}");
            assert_eq!(
                env.guest.conflict,
                "sev-guest node present but cpu flags lack sev"
            );
            assert!(has_signal(&env.guest.signals, signal));
            assert!(has_signal(&env.guest.signals, "sev-device:present"));
        }
    }

    #[test]
    fn identified_guests_ignore_the_platform_device() {
        for (plain, with_device) in [
            ("snp-7.0", "snp-device-flags"),
            ("sev-classic-7.0", "snp-device-sev-classic"),
        ] {
            let read = |name: &str| {
                detect_environment(&open_evidence_reader(&fx(name)).expect("fixture opens"))
            };
            assert_eq!(read(plain), read(with_device), "{with_device}");
        }
        // Same verdict and signals whatever the device reads.
        for root in [
            fx("snp-7.0"),
            fx("sev-classic-7.0"),
            fx("tdx-7.0"),
            fx("denied-guest-node"),
            gate("cc-snp-vmpl"),
            fx("snp-device-vmpl"),
        ] {
            let mut r = open_evidence_reader(&root).expect("fixture opens");
            let before = detect_environment(&r);
            r.denied.push(P_SEV_DEVICE.to_string());
            assert_eq!(detect_environment(&r), before, "{root}");
            assert!(
                !before
                    .guest
                    .signals
                    .iter()
                    .any(|s| s.starts_with("sev-device")),
                "{root}"
            );
        }
    }

    #[test]
    fn platform_device_on_hyperv_is_never_the_plain_snp_cell() {
        let r = open_evidence_reader(&fx("snp-device-hyperv")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "snp");
        assert_eq!(env.hyperv.isolation, "snp");
        assert_eq!(
            platform_cell_for_environment(&env.guest, &env.hyperv),
            Some("hyper-v")
        );
    }

    /// A reader whose CPU states Hyper-V isolation in its leaves.
    fn stating(root: &str, paravisor: u32, kind: u32) -> EvidenceReader {
        let mut r = open_evidence_reader(root).expect("fixture opens");
        r.cpuid = vec![
            (0x4000_0000, [0x4000_000C, HV_SIG[0], HV_SIG[1], HV_SIG[2]]),
            (0x4000_0003, [0, 1 << 22, 0, 0]),
            (0x4000_000C, [paravisor, kind, 0, 0]),
        ];
        r
    }

    /// `Microsoft Hv` in EBX, ECX, EDX.
    const HV_SIG: [u32; 3] = [0x7263_694D, 0x666F_736F, 0x7648_2074];

    #[test]
    fn isolated_guest_is_never_ordinary() {
        for (root, isolation) in [
            ("hyperv-isolated-snp", "snp"),
            ("hyperv-isolated-tdx", "tdx"),
        ] {
            let mut r = open_evidence_reader(&fx(root)).expect("fixture opens");
            let env = detect_environment(&r);
            // The guest kernel shows nothing, so no technology is claimed.
            assert_eq!(env.guest.tech, "unknown", "{root}");
            assert_eq!(env.guest.conflict, "", "{root}");
            assert_eq!(env.hyperv, hyperv("present", isolation, "present", false));
            for signal in [
                format!("hyperv-isolation:{isolation}"),
                "hyperv-paravisor:present".to_string(),
            ] {
                assert!(has_signal(&env.guest.signals, &signal), "{root} {signal}");
            }
            for signal in [
                "ordinary:absent-nodes-inference",
                "hyperv:ordinary-hyperv-guest",
            ] {
                assert!(!has_signal(&env.guest.signals, signal), "{root} {signal}");
            }
            assert_eq!(
                platform_cell_for_environment(&env.guest, &env.hyperv),
                Some("hyper-v"),
                "{root}"
            );
            // No paravisor is named as well.
            r.cpuid[2].1[0] = 0;
            let bare = detect_environment(&r);
            assert_eq!(bare.guest.tech, "unknown", "{root}");
            assert_eq!(bare.hyperv.paravisor, "absent", "{root}");
            assert!(has_signal(&bare.guest.signals, "hyperv-paravisor:absent"));
        }
    }

    #[test]
    fn isolated_guest_without_the_vmbus_directory_is_not_ordinary() {
        let env = detect_environment(&stating(&fx("ordinary-7.0"), 1, 2));
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(env.hyperv, hyperv("present", "snp", "present", false));
        assert_eq!(
            platform_cell_for_environment(&env.guest, &env.hyperv),
            Some("hyper-v")
        );
        // A bus this user cannot read still withholds the cell.
        let env = detect_environment(&stating(&fx("hyperv-denied-7.0"), 1, 2));
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
    }

    #[test]
    fn vbs_isolation_is_named() {
        let r = open_evidence_reader(&fx("hyperv-isolated-vbs")).expect("fixture opens");
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert_eq!(env.guest.conflict, "");
        assert_eq!(env.hyperv, hyperv("present", "vbs", "present", false));
        assert!(has_signal(&env.guest.signals, "hyperv-isolation:vbs"));
        assert_eq!(
            platform_cell_for_environment(&env.guest, &env.hyperv),
            Some("hyper-v")
        );
    }

    #[test]
    fn no_isolation_bit_stays_ordinary() {
        let before = detect_environment(
            &open_evidence_reader(&fx("hyperv-ordinary-7.0")).expect("fixture opens"),
        );
        // Bit absent, whatever the unread leaf holds; then type none.
        let mut no_bit = stating(&fx("hyperv-ordinary-7.0"), 1, 2);
        no_bit.cpuid[1].1[1] = !(1 << 22);
        for r in [no_bit, stating(&fx("hyperv-ordinary-7.0"), 0, 0)] {
            let mut env = detect_environment(&r);
            assert!(has_signal(&env.guest.signals, "hyperv-isolation:none"));
            assert_eq!(env.guest.tech, "ordinary");
            assert_eq!(env.hyperv.isolation, "none");
            assert_eq!(
                platform_cell_for_environment(&env.guest, &env.hyperv),
                Some("ordinary-linux")
            );
            // The added signal is the only difference.
            env.guest.signals.retain(|s| s != "hyperv-isolation:none");
            assert_eq!(env, before);
        }
    }

    #[test]
    fn other_hypervisors_are_not_read() {
        let isolated = || stating(&fx("hyperv-ordinary-7.0"), 1, 2);
        let mut readers = Vec::new();
        // KVM's own signature, then one letter off, at the same leaf.
        for signature in [
            [0x4B4D_564B, 0x564B_4D56, 0x0000_004D],
            [HV_SIG[0], HV_SIG[1], HV_SIG[2] + 1],
        ] {
            let mut r = isolated();
            r.cpuid[0].1[1..].copy_from_slice(&signature);
            readers.push(r);
        }
        // A maximum leaf outside the range Linux accepts.
        for max in [0x4000_0004, 0x4001_0000, 0] {
            let mut r = isolated();
            r.cpuid[0].1[0] = max;
            readers.push(r);
        }
        // No hypervisor flag: the leaves are not defined at all.
        let mut r = stating(&fx("tdx-no-hypervisor-7.0"), 1, 2);
        readers.push(r.clone());
        // Another architecture has no CPUID.
        r = isolated();
        r.arch = "aarch64".to_string();
        readers.push(r);
        for (i, r) in readers.iter().enumerate() {
            let env = detect_environment(r);
            assert!(
                !env.guest
                    .signals
                    .iter()
                    .any(|s| s.starts_with("hyperv-isolation") || s.starts_with("hyperv-paravisor")),
                "{i}: {:?}",
                env.guest.signals
            );
            let mut plain = r.clone();
            plain.cpuid.clear();
            assert_eq!(env, detect_environment(&plain), "{i}");
        }
    }

    #[test]
    fn unknown_isolation_type_is_unknown() {
        use super::unknown_cell_reason;
        for kind in 4..16 {
            // Bits above the type field do not change it.
            let env = detect_environment(&stating(&fx("hyperv-ordinary-7.0"), 1, 0xFF0 | kind));
            assert_eq!(env.guest.tech, "unknown", "{kind}");
            assert_eq!(env.hyperv, hyperv("present", "unknown", "present", false));
            assert!(has_signal(
                &env.guest.signals,
                &format!("hyperv-isolation:unknown:{kind}")
            ));
            assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
            let reason = unknown_cell_reason("census", &env.guest, &env.hyperv);
            assert!(reason.contains("hypervisor states"), "{reason}");
            assert!(reason.contains(&kind.to_string()), "{reason}");
        }
        // Linux reads the type leaf whatever the maximum says.
        let mut r = stating(&fx("hyperv-ordinary-7.0"), 1, 2);
        r.cpuid[0].1[0] = 0x4000_000B;
        let env = detect_environment(&r);
        assert_eq!(env.hyperv, hyperv("present", "snp", "present", false));
        // Within the maximum, type 0 is Hyper-V's word for none.
        let mut r = stating(&fx("hyperv-ordinary-7.0"), 0, 0);
        assert_eq!(detect_environment(&r).guest.tech, "ordinary");
        // Past it, zeros are no statement; a leaf a fixture lacks neither.
        r.cpuid[0].1[0] = 0x4000_000B;
        let mut missing = stating(&fx("hyperv-ordinary-7.0"), 0, 0);
        missing.cpuid.pop();
        for r in [r, missing] {
            let env = undefined_isolation(&r, "unread", "isolation but not its type");
            assert_eq!(env.hyperv.paravisor, "unknown");
            assert!(
                !env.guest
                    .signals
                    .iter()
                    .any(|s| s.starts_with("hyperv-paravisor:"))
            );
        }
    }

    #[test]
    fn a_paravisor_without_an_isolation_type_is_unknown() {
        // Linux sets up vTOM for any paravisor, whatever the type.
        for max in [0x4000_000C, 0x4000_000B] {
            let mut r = stating(&fx("hyperv-ordinary-7.0"), 1, 0);
            r.cpuid[0].1[0] = max;
            let env = undefined_isolation(&r, "0", "a paravisor but no isolation type");
            assert_eq!(env.hyperv.paravisor, "present");
            assert!(has_signal(&env.guest.signals, "hyperv-paravisor:present"));
        }
    }

    /// Isolation of no defined type: unknown guest, no cell, no sudo.
    fn undefined_isolation(
        r: &EvidenceReader,
        code: &str,
        words: &str,
    ) -> super::EnvironmentEvidence {
        use super::{unknown_cell_reason, unknown_guest_hint};
        let env = detect_environment(r);
        assert_eq!(env.guest.tech, "unknown", "{code}");
        assert_eq!(env.guest.conflict, "", "{code}");
        assert!(has_signal(
            &env.guest.signals,
            &format!("hyperv-isolation:unknown:{code}")
        ));
        assert_eq!(env.hyperv.present, "present");
        assert_eq!(env.hyperv.isolation, "unknown");
        assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
        let reason = unknown_cell_reason("census", &env.guest, &env.hyperv);
        assert!(reason.contains(words), "{reason}");
        let hint = unknown_guest_hint("", &env.hyperv);
        assert!(hint.contains("the hypervisor states"), "{hint}");
        assert!(!hint.contains("root"), "{hint}");
        // Root may still settle a source this user could not read.
        let mut denied = r.clone();
        denied.denied.push("/dev/sev-guest".to_string());
        let hint = unknown_guest_hint("", &detect_environment(&denied).hyperv);
        assert!(hint.contains("root"), "{hint}");
        env
    }

    #[test]
    fn isolation_contradicting_the_guest_node_is_a_conflict() {
        for (root, kind, conflict) in [
            (
                "snp-device-hyperv",
                3,
                "guest kernel shows snp but the hypervisor states tdx isolation",
            ),
            (
                "snp-device-hyperv",
                1,
                "guest kernel shows snp but the hypervisor states vbs isolation",
            ),
            (
                "tdx-7.0",
                2,
                "guest kernel shows tdx but the hypervisor states snp isolation",
            ),
            (
                "sev-classic-7.0",
                2,
                "guest kernel shows sev-classic but the hypervisor states snp isolation",
            ),
        ] {
            let env = detect_environment(&stating(&fx(root), 0, kind));
            assert_eq!(env.guest.tech, "unknown", "{root}");
            assert_eq!(env.guest.conflict, conflict, "{root}");
            assert_eq!(platform_cell_for_environment(&env.guest, &env.hyperv), None);
        }
    }

    #[test]
    fn stated_isolation_places_an_identified_guest_on_hyperv() {
        for (root, tech, plain, kind) in [
            ("snp-7.0", "snp", "sev-snp", 2),
            ("snp-device-6.1", "snp", "sev-snp", 2),
            ("tdx-7.0", "tdx", "tdx-standalone", 3),
        ] {
            let read = |paravisor, kind| {
                let env = detect_environment(&stating(&fx(root), paravisor, kind));
                assert_eq!(env.guest.tech, tech, "{root}");
                assert_eq!(env.guest.conflict, "", "{root}");
                (
                    platform_cell_for_environment(&env.guest, &env.hyperv),
                    env.hyperv,
                )
            };
            // No VMBus directory, but the hypervisor is Hyper-V.
            // An undefined type, or a paravisor alone, says as much.
            for kind in [kind, 9, 0] {
                let (cell, verdict) = read(1, kind);
                assert_eq!(verdict, hyperv("present", tech, "present", false));
                assert_eq!(cell, Some("hyper-v"), "{root} {kind}");
            }
            // KVM states none: the plain cell stays.
            let (cell, verdict) = read(0, 0);
            assert_eq!(verdict, hyperv("absent", "unknown", "unknown", false));
            assert_eq!(cell, Some(plain), "{root}");
        }
    }

    #[test]
    fn isolation_leaves_change_no_identified_guest() {
        // Agreement, no isolation and an unknown type leave the guest
        // verdict alone, and the cell where the bus already told it.
        for (root, kinds) in [
            ("snp-7.0", [0, 0, 0]),
            ("tdx-7.0", [0, 0, 0]),
            ("snp-device-hyperv", [2, 0, 9]),
            ("denied-guest-node", [2, 0, 9]),
            ("conflicting-flags", [2, 0, 9]),
        ] {
            let before = detect_environment(&open_evidence_reader(&fx(root)).expect("opens"));
            for kind in kinds {
                let mut env = detect_environment(&stating(&fx(root), kind.min(1), kind));
                env.guest.signals.retain(|s| {
                    !s.starts_with("hyperv-isolation:") && !s.starts_with("hyperv-paravisor:")
                });
                assert_eq!(env.guest, before.guest, "{root} {kind}");
                if kind == 0 {
                    assert_eq!(env.hyperv, before.hyperv, "{root}");
                }
                assert_eq!(env.hyperv.isolation, before.hyperv.isolation);
                assert_eq!(
                    platform_cell_for_environment(&env.guest, &env.hyperv),
                    platform_cell_for_environment(&before.guest, &before.hyperv),
                    "{root} {kind}"
                );
            }
        }
    }

    #[test]
    fn stated_isolation_binds_no_profile_topology() {
        // A paravisor nobody asserted is the hypervisor's word only.
        for (paravisor, required) in [("present", "hyperv-paravisor"), ("absent", "hyperv-host")] {
            assert!(!topology_matches(
                required,
                &hyperv("present", "snp", paravisor, false)
            ));
        }
    }

    #[test]
    fn asserted_topology_meets_stated_isolation() {
        let read = |topology: &str| {
            let mut r = open_evidence_reader(&fx("hyperv-isolated-snp")).expect("fixture opens");
            r.asserted_hyperv_topology = topology.to_string();
            detect_environment(&r).hyperv
        };
        assert_eq!(
            read("hyperv-snp-paravisor"),
            hyperv("present", "snp", "present", true)
        );
        // An assertion that leaves the paravisor open binds none.
        let open = read("hyperv-snp-unknown");
        assert_eq!(open, hyperv("present", "snp", "unknown", true));
        assert!(!topology_matches("hyperv-paravisor", &open));
        for topology in ["hyperv-snp-host", "hyperv-tdx-paravisor", "hyperv-none"] {
            let verdict = read(topology);
            assert_eq!(verdict.present, "unknown", "{topology}");
            assert_eq!(
                verdict.conflict,
                format!("evidence says present/snp/present, asserted {topology}")
            );
        }
        // An asserted technology the statement contradicts is a conflict.
        let mut r = open_evidence_reader(&fx("hyperv-isolated-snp")).expect("fixture opens");
        r.asserted_guest_tech = "tdx".to_string();
        let env = detect_environment(&r);
        assert_eq!(env.guest.tech, "unknown");
        assert!(!env.guest.conflict.is_empty());
    }

    #[test]
    fn btf_cap_is_shared() {
        assert_eq!(evidence_btf_cap(), 67_108_864);
    }

    #[test]
    fn preflight_empty_shape() {
        use super::PreflightFacts;
        assert!(PreflightFacts::default().is_empty());
        let mut facts = PreflightFacts::default();
        facts.lockdown.mode = "none".to_string();
        assert!(!facts.is_empty());
        let mut facts = PreflightFacts::default();
        facts.swap.swap_presence = "none".to_string();
        facts.swap.backing_reason = "not_applicable".to_string();
        assert!(!facts.is_empty());
        let mut facts = PreflightFacts::default();
        facts.kdump.reservation = "0".to_string();
        assert!(!facts.is_empty());
        let mut facts = PreflightFacts::default();
        facts.module_signature.reason = "denied".to_string();
        assert!(!facts.is_empty());
    }
}
