// SPDX-License-Identifier: GPL-3.0-or-later
//! DMA producer: outer completions plus virtio queue-use observations.
//!
//! The dma tracing transport mirrors the lifetimes one: sixteen
//! programs over twelve kernel functions, plus an optional group for
//! kernels that map physical ranges directly, emit MVDM v1 records on
//! the `mv_dma` ring, and this module loads, attaches, polls,
//! decodes, and closes that source. Queue identity reads through
//! host-resolved member offsets, like the parts of a scatter-list
//! entry; outer completions resolve
//! through the [`crate::capture::dma_ledger`] pre-pass join with
//! bounce-attempt evidence. Emission bans hold end to end:
//! NO_ADDRESSES (tokens, counts, and sizes only), NO_FRAMES,
//! NO_TASK_NAMES, NO_DEVICE_NAMES.

use super::dma_ledger::{
    DM_SIZE_ENDED, DM_SIZE_TOO_LONG, DM_SIZE_UNREAD, OpCompletion, OpSize, QueueObservation,
};
use crate::bpf::attach::{AttachKind, AttachSpec, dma_phys_specs};
use crate::bpf::maps::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF};
use crate::bpf::poll::open_consumer;
use crate::model::exposure::{ChannelQuality, CoverageSource};
use crate::platform::btf::{
    btf_funcs_present, read_btf_func_sig, resolve_btf_member, resolve_btf_type,
};
use crate::platform::narrow::MAX_NARROW_BTF_BYTES;
use crate::platform::outcome::OpOut;
use crate::platform::profiles::{frozen_sig_matches, read_live_btf};
use crate::platform::reader::{open_evidence_reader, read_host_file};
use crate::platform::runtime::embedded_object;
use aya::maps::{Array, Map, MapData, RingBuf};
use aya::programs::fentry::FEntryLinkId;
use aya::programs::fexit::FExitLinkId;
use aya::programs::{FEntry, FExit};
use aya::{Btf, Ebpf, EbpfLoader};
use memveil_ebpf_common::{
    Dma, MV_DMA_FLAG_DIRECT, MV_DMA_FLAG_NUM_SATURATED, MV_DMA_FLAG_SIZE, MV_DMA_OP_ALLOC,
    MV_DMA_OP_FREE, MV_DMA_OP_MAP, MV_DMA_OP_UNMAP, MV_DMA_QUEUE_CREATE, MV_DMA_QUEUE_RETIRE,
    MV_DMA_QUEUE_USE, MV_DMA_SIZE_SHIFT, MV_DMA_USE_ADD, MV_DMA_USE_COMPLETE, MV_DMA_USE_KICK,
    MV_DMA_USE_NOTIFY, MV_SG_ENDED, MV_SG_LONG, MV_SG_WHOLE, decode_dma, mv_dm_offset_usable,
};
use std::time::{Duration, Instant};

/// Per-CPU array map type id (absent from the shared map table).
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;

/// Coverage source id.
pub const DMA_SOURCE_ID: &str = "dma-virtio-paths";
/// The only explicit profile that selects the limited native program set.
pub(crate) const DMA_PAGE_PROFILE: &str = "linux-x86-64-dma-page-coherent";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum DmaScope {
    #[default]
    Full,
    PageCoherent,
}

impl DmaScope {
    pub(crate) fn for_profile(profile: &str) -> Self {
        if profile == DMA_PAGE_PROFILE {
            Self::PageCoherent
        } else {
            Self::Full
        }
    }

    pub(crate) fn includes_target(self, target: &str) -> bool {
        self == Self::Full
            || matches!(
                target,
                "dma_map_page_attrs"
                    | "dma_unmap_page_attrs"
                    | "dma_alloc_attrs"
                    | "dma_free_attrs"
            )
    }

    fn subject_id(self) -> &'static str {
        match self {
            Self::Full => DMA_SUBJECT_ID,
            Self::PageCoherent => "guest-driver-dma",
        }
    }

    fn attach_specs(self) -> impl Iterator<Item = AttachSpec> {
        dma_attach_specs()
            .into_iter()
            .filter(move |spec| self.includes_target(&spec.target_a))
    }

    fn wants_phys(self) -> bool {
        self == Self::Full
    }

    fn includes_record(self, observation: &DmaObservation) -> bool {
        self == Self::Full
            || matches!(observation, DmaObservation::Op(completion) if completion.nents == 0)
    }
}
/// Coverage capability id.
pub const DMA_CAPABILITY: &str = "dma-paths";
/// Coverage subject id.
pub const DMA_SUBJECT_ID: &str = "guest-driver-virtio";
/// Coverage address namespace.
pub const DMA_NAMESPACE: &str = "guest_physical";
/// Coverage phase.
pub const DMA_PHASE: &str = "observed";

/// Admission refusal: no bound dma profile.
pub const DMA_PROFILE_NOT_ADMITTED: &str = "dma_profile_not_admitted";

/// Admission control block length in bytes.
pub const CONTROL_LEN: usize = 48;

/// The direct physical-range functions, with the signatures the probe reads.
const PHYS_SIGNATURES: [(&str, &str); 2] = [
    (
        "dma_map_phys",
        "dma_addr_t dma_map_phys(struct device *dev, phys_addr_t phys, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ),
    (
        "dma_unmap_phys",
        "void dma_unmap_phys(struct device *dev, dma_addr_t addr, size_t size, enum dma_data_direction dir, unsigned long attrs)",
    ),
];

/// Kernel DMA entry points that no hook records when the kernel has them.
/// `dma_map_resource` ends in `dma_map_phys` where that exists.
const UNRECORDED_PATHS: [&str; 7] = [
    "dma_map_phys",
    "dma_unmap_phys",
    "dma_map_resource",
    "dma_map_sgtable",
    "dma_iova_link",
    "dma_alloc_pages",
    "dma_alloc_noncontiguous",
];

/// True when live BTF declares both direct functions as the probe reads them.
pub(crate) fn phys_hooks_supported(btf: &[u8]) -> bool {
    PHYS_SIGNATURES.iter().all(|(function, frozen)| {
        let live = read_btf_func_sig(btf, function);
        live.ok && frozen_sig_matches(&live, frozen, function)
    })
}

/// DMA entry points this kernel has and the capture does not record.
/// `phys` tells whether the direct hooks are live.
pub(crate) fn unrecorded_paths(btf: &[u8], phys: bool) -> Vec<String> {
    let Some(present) = btf_funcs_present(btf, &UNRECORDED_PATHS) else {
        return vec!["unknown".to_string()];
    };
    UNRECORDED_PATHS
        .iter()
        .zip(present)
        .filter(|(name, present)| {
            let direct = matches!(
                **name,
                "dma_map_phys" | "dma_unmap_phys" | "dma_map_resource"
            );
            *present && !(phys && direct)
        })
        .map(|(name, _)| name.to_string())
        .collect()
}

/// Live BTF path for offset resolution.
const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// Declared non-per-CPU charge in bytes: control 52,
/// counts 240, sequence key 4, tasks 196608, ops 294912,
/// queues 40960, devs 24576, ring 8388608, offsets 72.
pub const DMA_MAPS_NONPERCPU: u64 = 8946032;
/// Declared per-CPU charge in bytes per CPU: one u64 sequence slot.
pub const DMA_PERCPU_BYTES_PER_CPU: u64 = 8;
/// Most observations retained per capture; completions past it are sampled.
pub const DMA_MAX_RETAINED: usize = 65536;
/// Most ring records one poll tick drains: a chatty
/// channel (queue uses alone pass 10k per capture)
/// overruns one-record ticks, so the tick clears the
/// backlog and the close drain only reconciles the
/// tail. Mirrors the close-drain iteration bound: one
/// tick absorbs what one close drain can.
pub const DMA_DRAIN_PER_TICK: usize = 10_000;
/// Native counter count.
pub const DMA_NATIVE_COUNTERS: usize = 20;
/// DMA ring capacity in bytes.
pub const DMA_RING_BYTES: u32 = 8388608;

/// Expected live map geometry: (name, type, key, value, max).
pub const EXPECTED_DM_MAPS: [(&str, u32, u32, u32, u32); 9] = [
    ("mv_dm_tasks", BPF_MAP_TYPE_HASH, 32, 16, 4096),
    ("mv_dm_ops", BPF_MAP_TYPE_HASH, 32, 40, 4096),
    ("mv_dm_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_dm_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 20),
    ("mv_dm_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_dm_queues", BPF_MAP_TYPE_HASH, 8, 32, 1024),
    ("mv_dm_devs", BPF_MAP_TYPE_HASH, 8, 16, 1024),
    ("mv_dma", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_dm_offs", BPF_MAP_TYPE_ARRAY, 4, 8, DMA_OFFSETS as u32),
];

/// Counter indices in probe order.
pub const DM_CNT_ENTRIES: usize = 0;
/// Exit observations.
pub const DM_CNT_EXITS: usize = 1;
/// Matched exits.
pub const DM_CNT_MATCHED: usize = 2;
/// Unmatched exits.
pub const DM_CNT_UNMATCHED: usize = 3;
/// Emitted records.
pub const DM_CNT_EMITTED: usize = 4;
/// Ring reserve failures.
pub const DM_CNT_RING_DROPS: usize = 5;
/// Operation budget exhaustion.
pub const DM_CNT_OPERATION_EXHAUSTION: usize = 6;
/// Queue-table budget exhaustion.
pub const DM_CNT_QUEUE_EXHAUSTION: usize = 7;
/// Token space exhaustion.
pub const DM_CNT_TOKEN_EXHAUSTION: usize = 8;
/// Task identity read failures.
pub const DM_CNT_IDENTITY_FAILURE: usize = 9;
/// Nesting budget exhaustion.
pub const DM_CNT_NESTING_EXHAUSTION: usize = 10;
/// Sticky overflow bits.
pub const DM_CNT_OVERFLOW: usize = 11;
/// Currently retained operations.
pub const DM_CNT_ACTIVE: usize = 12;
/// Last assigned token.
pub const DM_CNT_NEXT_TOKEN: usize = 13;
/// Quarantined records emitted.
pub const DM_CNT_QUARANTINED: usize = 14;
/// Filtered NULL get_buf completions.
pub const DM_CNT_NULL_COMPLETION: usize = 15;
/// Unattributable queue-use observations.
pub const DM_CNT_UNLINKED_USE: usize = 16;
/// Device-table budget exhaustion.
pub const DM_CNT_DEV_EXHAUSTION: usize = 17;
/// Saturated queue nums emitted.
pub const DM_CNT_SATURATED_NUM: usize = 18;
/// Reserved counter.
pub const DM_CNT_PHYS_EXITS: usize = 19;

/// Sticky overflow bit: a queue-row update took the
/// generation-overlap fallback. Bits 0-14 keep their
/// counter-wrap meaning; the existing whole-word fold
/// grades this bit as transport loss.
pub const DM_OVERFLOW_OVERLAP_BIT: u32 = 15;

/// Attach specs in attach order (the frozen `attach` list).
pub fn dma_attach_specs() -> Vec<AttachSpec> {
    crate::bpf::attach::dma_specs()
}

/// Encode one 48-byte admission control block.
pub fn encode_dma_control(
    epoch: u64,
    start_ns: u64,
    end_ns: u64,
    open: bool,
    observe: bool,
) -> [u8; CONTROL_LEN] {
    let mut out = [0u8; CONTROL_LEN];
    out[0..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..16].copy_from_slice(&start_ns.to_le_bytes());
    out[16..24].copy_from_slice(&end_ns.to_le_bytes());
    out[24..32].copy_from_slice(&(open as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(observe as u64).to_le_bytes());
    out
}

/// One ring poll outcome.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmaPoll {
    /// False on transport failure; true with empty data on timeout.
    pub ok: bool,
    /// One raw wire record, or empty on timeout.
    pub data: Vec<u8>,
}

/// One native counter snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmaCounters {
    /// False when the counters are unreadable.
    pub ok: bool,
    /// Twenty native counters in `DM_CNT_*` order.
    pub values: Vec<u64>,
}

/// Owned dma tracing transport contract.
///
/// Method signatures only: prepare opens the object, attach
/// enables the hooks, control writes the admission window,
/// poll/counters read records and counters, detach/close
/// release. Mirrors the lifetimes transport one channel over.
pub trait DmaKernel {
    /// Open the dma object and check it into a readable state.
    fn prepare(&mut self, control: &[u8]) -> OpOut;
    /// Attach the dma hooks.
    fn attach(&mut self) -> OpOut;
    /// DMA entry points of this kernel that the attached hooks do not record.
    fn unrecorded(&self) -> Vec<String> {
        Vec::new()
    }
    /// Write the admission control block with readback.
    fn control(&mut self, value: &[u8]) -> OpOut;
    /// Poll one ring record, waiting at most `timeout_ms`.
    fn poll(&mut self, timeout_ms: i64) -> DmaPoll;
    /// Read back the native counters.
    fn counters(&mut self) -> DmaCounters;
    /// Detach the dma hooks.
    fn detach(&mut self) -> OpOut;
    /// Close the dma object.
    fn close(&mut self) -> OpOut;
}

/// One normalized dma observation: either a queue event or
/// an outer op completion.
#[derive(Debug, Clone)]
pub enum DmaObservation {
    /// Queue event for the queue ledger.
    Queue(QueueObservation),
    /// Outer completion for the operation ledger.
    Op(OpCompletion),
}

/// The size of one map or unmap, or why the probe did not read it whole.
fn op_size(record: &Dma) -> OpSize {
    match (record.flags & MV_DMA_FLAG_SIZE) >> MV_DMA_SIZE_SHIFT {
        MV_SG_WHOLE => Ok(record.idem),
        MV_SG_LONG => Err(DM_SIZE_TOO_LONG),
        MV_SG_ENDED => Err(DM_SIZE_ENDED),
        _ => Err(DM_SIZE_UNREAD),
    }
}

/// Normalize one decoded wire record into a resolver
/// observation. Undecodable kinds, directions, and
/// use-site codes normalize to `None`: the caller counts
/// them as transport loss evidence, never as observations.
/// The caller supplies the capture-wide ingest ordinal:
/// ring order in production, scripted order in fixtures
/// and tests.
pub fn normalize_dma(record: &Dma, ordinal: u64) -> Option<DmaObservation> {
    match record.kind {
        MV_DMA_QUEUE_CREATE | MV_DMA_QUEUE_USE | MV_DMA_QUEUE_RETIRE => {
            if record.dir != 0 || record.token == 0 || record.idem == 0 {
                return None;
            }
            if record.kind == MV_DMA_QUEUE_USE
                && !matches!(
                    record.num_or_nents,
                    MV_DMA_USE_ADD | MV_DMA_USE_COMPLETE | MV_DMA_USE_KICK | MV_DMA_USE_NOTIFY
                )
            {
                return None;
            }
            Some(DmaObservation::Queue(QueueObservation {
                epoch: 0,
                token: record.token,
                generation: record.idem,
                vdev_index: record.vdev_index,
                queue_index: record.queue_index,
                num: record.num_or_nents,
                num_saturated: record.flags & MV_DMA_FLAG_NUM_SATURATED != 0,
                kind: record.kind,
                site: if record.kind == MV_DMA_QUEUE_USE {
                    record.num_or_nents
                } else {
                    0
                },
                entry_ns: record.entry_ns,
                exit_ns: record.exit_ns,
                result: record.result,
                seq: record.seq,
                ordinal,
            }))
        }
        MV_DMA_OP_MAP | MV_DMA_OP_UNMAP | MV_DMA_OP_ALLOC | MV_DMA_OP_FREE => {
            if record.dir > 3 {
                return None;
            }
            Some(DmaObservation::Op(OpCompletion {
                epoch: 0,
                token: record.token,
                dev_token: 0,
                kind: record.kind,
                size_bytes: op_size(record),
                dir: record.dir,
                nents: if record.kind == MV_DMA_OP_MAP || record.kind == MV_DMA_OP_UNMAP {
                    record.num_or_nents
                } else {
                    0
                },
                direct: record.flags & MV_DMA_FLAG_DIRECT != 0,
                entry_ns: record.entry_ns,
                exit_ns: record.exit_ns,
                result: record.result,
                seq: record.seq,
                ordinal,
            }))
        }
        _ => None,
    }
}

/// Decode one raw ring record into a resolver observation.
/// Returns `None` for undecodable bytes; those count as
/// transport loss.
pub fn decode_observation(raw: &[u8], ordinal: u64) -> Option<DmaObservation> {
    normalize_dma(&decode_dma(raw).ok()?, ordinal)
}

/// One ingest outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consumed {
    /// A resolved observation retained.
    Observation,
    /// A valid observation dropped past the retention bound.
    Capped,
    /// Undecodable bytes counted.
    Invalid,
}

fn refused(message: &str) -> OpOut {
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

/// Read one u64 array slot.
fn read_array_u64(bpf: &Ebpf, name: &str, key: u32) -> Option<u64> {
    let map = bpf.map(name)?;
    let array = Array::<_, u64>::try_from(map).ok()?;
    array.get(&key, 0).ok()
}

/// Read one fixed byte block from an array slot.
fn read_array_bytes<const N: usize>(bpf: &Ebpf, name: &str, key: u32) -> Option<[u8; N]> {
    let map = bpf.map(name)?;
    let array = Array::<_, [u8; N]>::try_from(map).ok()?;
    array.get(&key, 0).ok()
}

/// Write one u64 array slot.
fn write_array_u64(bpf: &mut Ebpf, name: &str, key: u32, value: u64) -> bool {
    let Some(map) = bpf.map_mut(name) else {
        return false;
    };
    let Ok(mut array) = Array::<_, u64>::try_from(map) else {
        return false;
    };
    array.set(key, value, 0).is_ok()
}

/// Write one fixed byte block to an array slot.
fn write_array_bytes<const N: usize>(bpf: &mut Ebpf, name: &str, key: u32, value: [u8; N]) -> bool {
    let Some(map) = bpf.map_mut(name) else {
        return false;
    };
    let Ok(mut array) = Array::<_, [u8; N]>::try_from(map) else {
        return false;
    };
    array.set(key, value, 0).is_ok()
}

/// One live attach link.
enum DmaLink {
    /// Entry program with its link id.
    Enter { program: String, id: FEntryLinkId },
    /// Exit program with its link id.
    Exit { program: String, id: FExitLinkId },
}

/// Load and attach one program; `None` on any failure.
fn attach_spec(bpf: &mut Ebpf, spec: &AttachSpec, live_btf: &Btf) -> Option<DmaLink> {
    let raw = bpf.program_mut(&spec.program)?;
    let program = spec.program.clone();
    match spec.kind {
        AttachKind::FEntry => {
            let typed: &mut FEntry = raw.try_into().ok()?;
            typed.load(&spec.target_a, live_btf).ok()?;
            let id = typed.attach().ok()?;
            Some(DmaLink::Enter { program, id })
        }
        AttachKind::FExit => {
            let typed: &mut FExit = raw.try_into().ok()?;
            typed.load(&spec.target_a, live_btf).ok()?;
            let id = typed.attach().ok()?;
            Some(DmaLink::Exit { program, id })
        }
        AttachKind::Tracepoint => None,
    }
}

/// One owned native dma session.
struct NativeSession {
    /// Loaded object; dropped on close.
    bpf: Ebpf,
    /// Pinned ring consumer for the session's life.
    consumer: RingBuf<MapData>,
    /// Live attach links in attach order.
    links: Vec<DmaLink>,
}

/// One member-offset requirement: the BTF struct, member,
/// and expected bit size for one probe offset.
struct MemberNeed {
    /// BTF struct name.
    aggregate: &'static str,
    /// Member name.
    member: &'static str,
    /// Expected member bit size.
    bits: i64,
}

/// The member legs, in `mv_dm_offs` slot order: queue identity,
/// then the two parts of a scatter-list entry.
const MEMBER_NEEDS: [MemberNeed; 5] = [
    MemberNeed {
        aggregate: "virtqueue",
        member: "index",
        bits: 32,
    },
    MemberNeed {
        aggregate: "virtqueue",
        member: "vdev",
        bits: 64,
    },
    MemberNeed {
        aggregate: "virtio_device",
        member: "index",
        bits: 32,
    },
    MemberNeed {
        aggregate: SG_ENTRY,
        member: "page_link",
        bits: 64,
    },
    MemberNeed {
        aggregate: SG_ENTRY,
        member: "length",
        bits: 32,
    },
];
/// The kernel's scatter-list entry; its size fills the last slot.
const SG_ENTRY: &str = "scatterlist";
/// Probe offset slots: the members, then the size of one entry.
pub const DMA_OFFSETS: usize = MEMBER_NEEDS.len() + 1;

/// Why the probe offsets did not resolve.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffsetRefusal {
    /// True when the BTF itself was not usable.
    pub unknown: bool,
    /// What is missing, by name.
    pub reason: String,
}

/// Resolve the probe offsets from BTF data, or name what is missing.
/// Each member must exist with the expected bit size at a byte
/// offset that passes the shared usability rule
/// (`mv_dm_offset_usable`: below 4096 and 4-aligned, byte 0 usable).
pub fn resolve_dma_offsets(data: &[u8]) -> Result<[u64; DMA_OFFSETS], OffsetRefusal> {
    let refuse = |unknown, what: String| OffsetRefusal {
        unknown,
        reason: format!("dma offsets unavailable: {what}"),
    };
    let mut out = [0u64; DMA_OFFSETS];
    for (slot, need) in out.iter_mut().zip(&MEMBER_NEEDS) {
        let name = format!("{}.{}", need.aggregate, need.member);
        let resolved = resolve_btf_member(data, need.aggregate, need.member);
        if resolved.ambiguous {
            return Err(refuse(false, format!("{name} ambiguous")));
        }
        if !resolved.ok {
            return Err(refuse(true, resolved.message));
        }
        if resolved.bitfield {
            return Err(refuse(false, format!("{name} is a bitfield")));
        }
        if !resolved.found {
            return Err(refuse(false, format!("{name} not found")));
        }
        if resolved.bit_size != need.bits {
            return Err(refuse(false, format!("{name} size {}", resolved.bit_size)));
        }
        let offset = u64::try_from(resolved.bit_offset / 8).unwrap_or(u64::MAX);
        if resolved.bit_offset % 8 != 0 || !mv_dm_offset_usable(offset) {
            return Err(refuse(false, format!("{name} offset unusable")));
        }
        *slot = offset;
    }
    let entry = resolve_btf_type(data, SG_ENTRY, "struct");
    if entry.ambiguous {
        return Err(refuse(false, format!("struct {SG_ENTRY} ambiguous")));
    }
    if !entry.ok {
        return Err(refuse(true, entry.message));
    }
    let size = u64::try_from(entry.bit_size / 8).unwrap_or(0);
    // An entry holds both parts, at the alignment of its pointer.
    if size < (out[3] + 8).max(out[4] + 4) || size % 8 != 0 || !mv_dm_offset_usable(size) {
        return Err(refuse(false, format!("struct {SG_ENTRY} size {size}")));
    }
    out[DMA_OFFSETS - 1] = size;
    Ok(out)
}

/// One preflight verdict: the offsets or a typed refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightVerdict {
    /// True when the offsets resolved and bind.
    pub ok: bool,
    /// Always false: dma preflight never reports unknown.
    pub unknown: bool,
    /// Resolved offsets in slot order.
    pub offsets: [u64; DMA_OFFSETS],
    /// Entry points of this kernel that no hook will record.
    pub unrecorded: Vec<String>,
    /// Refusal reason when not ok.
    pub reason: String,
}

/// True when the embedded-style object bytes parse with the
/// sixteen dma programs, the direct-map group and the nine frozen maps.
pub fn check_dma_object_geometry(elf: &[u8]) -> bool {
    let object = match aya_obj::Object::parse(elf) {
        Ok(object) => object,
        Err(_) => return false,
    };
    let mut specs = dma_attach_specs();
    specs.extend(dma_phys_specs());
    if object.programs.len() != specs.len() {
        return false;
    }
    for spec in &specs {
        if !object.programs.contains_key(spec.program.as_str()) {
            return false;
        }
    }
    if object.maps.len() != EXPECTED_DM_MAPS.len() {
        return false;
    }
    for (name, want_type, want_key, want_value, want_max) in EXPECTED_DM_MAPS {
        let Some(map) = object.maps.get(name) else {
            return false;
        };
        if map.map_type() != want_type
            || map.key_size() != want_key
            || map.value_size() != want_value
            || map.max_entries() != want_max
        {
            return false;
        }
    }
    true
}

/// Passive preflight under one evidence root: the embedded
/// object must be present and parse at the frozen
/// geometry, and the offsets that the probe reads must
/// resolve from the root BTF. Admission refuses case (i)
/// on any failure; the resolved offsets carry into the loader.
pub(crate) fn dma_preflight(root: &str, scope: DmaScope) -> PreflightVerdict {
    let refused_verdict = |reason: String| PreflightVerdict {
        ok: false,
        unknown: false,
        offsets: [0; DMA_OFFSETS],
        unrecorded: Vec::new(),
        reason,
    };
    let unknown_verdict = |reason: String| PreflightVerdict {
        ok: false,
        unknown: true,
        offsets: [0; DMA_OFFSETS],
        unrecorded: Vec::new(),
        reason,
    };
    let Some(elf) = embedded_object("dma") else {
        return refused_verdict("no object: no dma object available".to_string());
    };
    if !check_dma_object_geometry(elf) {
        return refused_verdict("dma map geometry".to_string());
    }
    let reader = match open_evidence_reader(root) {
        Ok(reader) => reader,
        Err(e) => return unknown_verdict(format!("dma offsets unavailable: {e}")),
    };
    let mut btf = Vec::new();
    let bread = read_live_btf(&reader, &mut btf);
    if !bread.ok {
        if bread.unknown {
            return unknown_verdict(format!("dma offsets unavailable: {}", bread.reason));
        }
        return refused_verdict(format!("dma offsets unavailable: {}", bread.reason));
    }
    let phys = scope.wants_phys() && phys_hooks_supported(&btf);
    let unrecorded = unrecorded_paths(&btf, phys);
    // The limited program set never reads a queue or virtio member.
    // Live BTF and every remaining hook signature are still required.
    if scope == DmaScope::PageCoherent {
        return PreflightVerdict {
            ok: true,
            unknown: false,
            offsets: [0; DMA_OFFSETS],
            unrecorded,
            reason: String::new(),
        };
    }
    match resolve_dma_offsets(&btf) {
        Ok(offsets) => PreflightVerdict {
            ok: true,
            unknown: false,
            offsets,
            unrecorded,
            reason: String::new(),
        },
        Err(refusal) if refusal.unknown => unknown_verdict(refusal.reason),
        Err(refusal) => refused_verdict(refusal.reason),
    }
}

/// Native dma source: explicit ELF bytes plus one owned session.
///
/// Native diagnostics never export verifier contents: every failure
/// below reports a fixed dma message, never loader, BTF, or
/// verifier text. Geometry is verified live after load and any gate
/// failure unloads again, so a refused session is never left
/// half-loaded.
pub struct NativeDma {
    /// Object bytes to load at prepare.
    elf: Vec<u8>,
    /// Checked offsets carried from admission preflight.
    preflighted_offsets: Option<[u64; DMA_OFFSETS]>,
    /// The admitted program set; full is the default.
    scope: DmaScope,
    /// Entry points left unrecorded, known once attached.
    unrecorded: Vec<String>,
    /// Owned session while open.
    session: Option<NativeSession>,
}

impl NativeDma {
    /// A closed source; call [`NativeDma::setup`] next.
    pub fn new() -> Self {
        Self {
            elf: Vec::new(),
            preflighted_offsets: None,
            scope: DmaScope::Full,
            unrecorded: Vec::new(),
            session: None,
        }
    }

    /// Stage the object bytes.
    pub fn setup(&mut self, elf: Vec<u8>) {
        self.elf = elf;
    }

    /// Carry the admission-preflighted offsets into the
    /// loader: prepare writes them verbatim instead of
    /// re-resolving.
    pub fn set_preflighted_offsets(&mut self, offsets: [u64; DMA_OFFSETS]) {
        self.preflighted_offsets = Some(offsets);
    }

    pub(crate) fn set_scope(&mut self, scope: DmaScope) {
        self.scope = scope;
    }

    /// Stage the embedded dma object bytes, when present.
    pub fn setup_embedded(&mut self) -> bool {
        match embedded_object("dma") {
            Some(bytes) => {
                self.setup(bytes.to_vec());
                true
            }
            None => false,
        }
    }

    /// Resolve the probe offsets from live
    /// BTF: the carried preflight values when admission
    /// set them, else a live re-resolution.
    fn member_offsets(&self) -> Option<[u64; DMA_OFFSETS]> {
        if let Some(offsets) = self.preflighted_offsets {
            return Some(offsets);
        }
        let data = read_host_file(VMLINUX_BTF, "btf", MAX_NARROW_BTF_BYTES).ok()?;
        resolve_dma_offsets(&data).ok()
    }

    /// Detach every live link in reverse order.
    fn detach_links(session: &mut NativeSession) -> bool {
        let links = std::mem::take(&mut session.links);
        let mut ok = true;
        for link in links.into_iter().rev() {
            let detached = match link {
                DmaLink::Enter { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
                DmaLink::Exit { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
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

impl Default for NativeDma {
    fn default() -> Self {
        Self::new()
    }
}

impl DmaKernel for NativeDma {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        if self.session.is_some() {
            return refused("dma already open");
        }
        if self.elf.len() < 64 || self.elf[0..4] != [0x7f, b'E', b'L', b'F'] {
            return refused("dma open/load unavailable");
        }
        let mut loader = EbpfLoader::new();
        let live_btf = Btf::from_sys_fs().ok();
        loader.btf(live_btf.as_ref());
        let mut bpf = match loader.load(&self.elf) {
            Ok(bpf) => bpf,
            Err(_) => return refused("dma open/load unavailable"),
        };
        for (name, want_type, want_key, want_value, want_max) in EXPECTED_DM_MAPS {
            let geometry = live_geometry(&bpf, name);
            if geometry != Some((want_type, want_key, want_value, want_max)) {
                return refused("dma map geometry");
            }
        }
        if self.scope == DmaScope::Full {
            let Some(offsets) = self.member_offsets() else {
                return refused("dma offsets unavailable");
            };
            for (slot, offset) in offsets.iter().enumerate() {
                if !write_array_u64(&mut bpf, "mv_dm_offs", slot as u32, *offset)
                    || read_array_u64(&bpf, "mv_dm_offs", slot as u32) != Some(*offset)
                {
                    return refused("dma offsets unavailable");
                }
            }
        }
        let consumer = match bpf.map("mv_dma") {
            Some(map) => match open_consumer(map, "mv_dma") {
                Ok(consumer) => consumer,
                Err(_) => return refused("dma open/load unavailable"),
            },
            None => return refused("dma open/load unavailable"),
        };
        let session = NativeSession {
            bpf,
            consumer,
            links: Vec::new(),
        };
        for index in 0..DMA_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_dm_counts", index as u32) {
                Some(0) => {}
                _ => return refused("dma initial counters unavailable"),
            }
        }
        self.session = Some(session);
        self.control(control)
    }

    fn attach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("dma not open");
        };
        if !session.links.is_empty() {
            return refused("dma attach failed");
        }
        let live_btf = match Btf::from_sys_fs() {
            Ok(btf) => btf,
            Err(_) => return refused("dma attach failed"),
        };
        for spec in self.scope.attach_specs() {
            match attach_spec(&mut session.bpf, &spec, &live_btf) {
                Some(link) => session.links.push(link),
                None => {
                    Self::detach_links(session);
                    return refused("dma attach failed");
                }
            }
        }
        // The kernel decides, not its version: distributions backport these
        // functions. A kernel that refuses them keeps the wrappers above.
        let btf = read_host_file(VMLINUX_BTF, "btf", MAX_NARROW_BTF_BYTES).unwrap_or_default();
        let mut phys = self.scope.wants_phys() && phys_hooks_supported(&btf);
        if phys {
            let outer = session.links.len();
            for spec in dma_phys_specs() {
                match attach_spec(&mut session.bpf, &spec, &live_btf) {
                    Some(link) => session.links.push(link),
                    None => {
                        phys = false;
                        break;
                    }
                }
            }
            if !phys {
                let partial = session.links.split_off(outer);
                let kept = std::mem::replace(&mut session.links, partial);
                let detached = Self::detach_links(session);
                session.links = kept;
                if !detached {
                    Self::detach_links(session);
                    return refused("dma attach failed");
                }
            }
        }
        self.unrecorded = unrecorded_paths(&btf, phys);
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    fn unrecorded(&self) -> Vec<String> {
        self.unrecorded.clone()
    }

    fn control(&mut self, value: &[u8]) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("dma control unavailable");
        };
        if value.len() != CONTROL_LEN {
            return refused("dma control unavailable");
        }
        let mut block = [0u8; CONTROL_LEN];
        block.copy_from_slice(value);
        if !write_array_bytes(&mut session.bpf, "mv_dm_control", 0, block) {
            return refused("dma control write/readback failed");
        }
        match read_array_bytes::<CONTROL_LEN>(&session.bpf, "mv_dm_control", 0) {
            Some(actual) if actual == block => OpOut {
                ok: true,
                message: String::new(),
            },
            _ => refused("dma control write/readback failed"),
        }
    }

    fn poll(&mut self, timeout_ms: i64) -> DmaPoll {
        let Some(session) = self.session.as_mut() else {
            return DmaPoll {
                ok: false,
                data: Vec::new(),
            };
        };
        let wait = u64::from(timeout_ms.clamp(0, u32::MAX as i64) as u32);
        let deadline = Instant::now() + Duration::from_millis(wait);
        loop {
            if let Some(item) = session.consumer.next() {
                return DmaPoll {
                    ok: true,
                    data: item.to_vec(),
                };
            }
            if Instant::now() >= deadline {
                return DmaPoll {
                    ok: true,
                    data: Vec::new(),
                };
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn counters(&mut self) -> DmaCounters {
        let Some(session) = self.session.as_mut() else {
            return DmaCounters {
                ok: false,
                values: Vec::new(),
            };
        };
        let mut values = Vec::with_capacity(DMA_NATIVE_COUNTERS);
        for index in 0..DMA_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_dm_counts", index as u32) {
                Some(value) => values.push(value),
                None => {
                    return DmaCounters {
                        ok: false,
                        values: Vec::new(),
                    };
                }
            }
        }
        DmaCounters { ok: true, values }
    }

    fn detach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("dma not open");
        };
        if Self::detach_links(session) {
            OpOut {
                ok: true,
                message: String::new(),
            }
        } else {
            refused("dma detach failed")
        }
    }

    fn close(&mut self) -> OpOut {
        if self.session.take().is_none() {
            return refused("dma not open");
        }
        self.elf.clear();
        OpOut {
            ok: true,
            message: String::new(),
        }
    }
}

/// Most bounce attempts tapped per capture for the
/// pre-pass join. Past the bound the tap stops and marks
/// transport loss instead of growing.
pub const DMA_MAX_ATTEMPTS: usize = 65536;

/// Fixture dma source: scripted records and counters.
///
/// `poll` serves each scripted record once (in order) as wire
/// bytes, then idles; `counters` serves the scripted vector.
/// Control writes validate the length only. Relative
/// fixtures rebase scripted timestamps onto the installed
/// control block, so scripted joins stay exact under any
/// scripted clock. Mirrors the lifetimes fixture one
/// channel over.
pub struct FixtureDma {
    /// Scripted records in serve order.
    records: Vec<Dma>,
    /// Scripted counters.
    counters: Vec<u64>,
    /// True once prepared.
    open: bool,
    /// True when records carry control-relative times.
    relative: bool,
    /// Installed control start.
    base_ns: u64,
}

impl FixtureDma {
    /// Script one record/counter outcome.
    pub fn new(records: Vec<Dma>, counters: Vec<u64>) -> Self {
        Self {
            records,
            counters,
            open: false,
            relative: false,
            base_ns: 0,
        }
    }

    /// Script records with entry/exit as offsets from the
    /// admission-open control start.
    pub fn new_relative(records: Vec<Dma>, counters: Vec<u64>) -> Self {
        Self {
            records,
            counters,
            open: false,
            relative: true,
            base_ns: 0,
        }
    }

    /// Rebase one scripted record onto the installed control.
    /// A scripted entry of zero is the unknown-entry marker,
    /// not offset zero: it survives rebasing as unknown.
    fn rebase(&self, record: &Dma) -> Dma {
        if !self.relative {
            return *record;
        }
        let mut rebased = *record;
        if record.entry_ns != 0 {
            rebased.entry_ns = self.base_ns.saturating_add(record.entry_ns);
        }
        rebased.exit_ns = self.base_ns.saturating_add(record.exit_ns);
        rebased
    }
}

impl DmaKernel for FixtureDma {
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
        if self.open && value.len() == CONTROL_LEN {
            let mut open = [0u8; 8];
            open.copy_from_slice(&value[24..32]);
            if u64::from_le_bytes(open) != 0 {
                let mut base = [0u8; 8];
                base.copy_from_slice(&value[8..16]);
                self.base_ns = u64::from_le_bytes(base);
            }
        }
        OpOut {
            ok: self.open && value.len() == CONTROL_LEN,
            message: String::new(),
        }
    }

    fn poll(&mut self, _timeout_ms: i64) -> DmaPoll {
        if !self.open {
            return DmaPoll {
                ok: false,
                data: Vec::new(),
            };
        }
        match self.records.first().copied() {
            Some(record) => {
                self.records.remove(0);
                let record = self.rebase(&record);
                DmaPoll {
                    ok: true,
                    data: memveil_ebpf_common::encode_dma(&record).to_vec(),
                }
            }
            None => DmaPoll {
                ok: true,
                data: Vec::new(),
            },
        }
    }

    fn counters(&mut self) -> DmaCounters {
        DmaCounters {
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

/// One retained dma capture: queue events plus outer
/// completions with loss evidence.
#[derive(Debug, Clone, Default)]
pub struct DmaCapture {
    scope: DmaScope,
    /// Retained queue events in ring order.
    pub queues: Vec<QueueObservation>,
    /// Retained outer completions in ring order.
    pub ops: Vec<OpCompletion>,
    /// Tapped bounce attempts for the pre-pass join.
    pub attempts: Vec<super::dma_ledger::BounceAttempt>,
    /// Device per tapped attempt, in lockstep with
    /// `attempts`: the (operation id, device id) pairs
    /// the close path opens in the registry ahead of the
    /// outer completions, so linked maps pair through
    /// the existing pending store.
    pub attempt_devices: Vec<(String, String)>,
    /// Ingest ordinals consumed so far.
    pub drained: u64,
    /// Undecodable or over-retention records counted, never silent.
    pub invalid_records: u64,
    /// The part of `invalid_records` that was valid but past the bound.
    pub not_retained: u64,
    /// Completions offered for retention, kept or not.
    ops_offered: u64,
    /// Sampler state; a fixed seed keeps replays reproducible.
    sampler: u64,
    /// Entry points of this kernel that no hook records.
    pub unrecorded: Vec<String>,
    /// True once any loss is evidenced.
    pub transport_loss: bool,
}

impl DmaCapture {
    /// An empty capture.
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn for_scope(scope: DmaScope) -> Self {
        Self {
            scope,
            ..Self::default()
        }
    }

    /// Tap one persisted bounce attempt for the pre-pass
    /// join (bounded, overflow marks transport loss). The
    /// device rides alongside in lockstep: one entry per
    /// attempt, recorded or dropped together.
    pub fn push_attempt(&mut self, attempt: super::dma_ledger::BounceAttempt, device_id: &str) {
        if self.attempts.len() >= DMA_MAX_ATTEMPTS {
            self.transport_loss = true;
            return;
        }
        self.attempt_devices
            .push((attempt.operation_id.clone(), device_id.to_string()));
        self.attempts.push(attempt);
    }

    /// Ingest one raw ring record: decode, stamp the
    /// capture epoch, and retain, or count the loss.
    pub fn consume(&mut self, raw: &[u8], epoch: u64) -> Consumed {
        let ordinal = self.drained;
        let Some(observation) = decode_observation(raw, ordinal) else {
            self.invalid_records += 1;
            self.transport_loss = true;
            return Consumed::Invalid;
        };
        self.drained += 1;
        if !self.scope.includes_record(&observation) {
            self.invalid_records += 1;
            self.transport_loss = true;
            return Consumed::Invalid;
        }
        if self.queues.len() + self.ops.len() >= DMA_MAX_RETAINED {
            self.invalid_records += 1;
            self.not_retained += 1;
            self.transport_loss = true;
            if let DmaObservation::Op(mut completion) = observation {
                completion.epoch = epoch;
                self.sample_op(completion);
            }
            return Consumed::Capped;
        }
        match observation {
            DmaObservation::Queue(mut obs) => {
                obs.epoch = epoch;
                self.queues.push(obs);
            }
            DmaObservation::Op(mut completion) => {
                completion.epoch = epoch;
                self.ops_offered += 1;
                self.ops.push(completion);
            }
        }
        Consumed::Observation
    }

    /// Past the bound each completion has an equal chance to stay, so the
    /// kept detail spans the whole window and not only its start.
    fn sample_op(&mut self, completion: OpCompletion) {
        self.ops_offered += 1;
        // splitmix64
        self.sampler = self.sampler.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.sampler;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let slot = (z ^ (z >> 31)) % self.ops_offered;
        if let Some(kept) = usize::try_from(slot)
            .ok()
            .and_then(|slot| self.ops.get_mut(slot))
        {
            *kept = completion;
        }
    }

    /// Restore ring order after sampling.
    pub(crate) fn order_ops(&mut self) {
        self.ops.sort_unstable_by_key(|op| op.ordinal);
    }

    /// Fold one counter snapshot into loss evidence: any
    /// drop, exhaustion, identity failure, or overflow bit
    /// (including the overlap bit) is transport loss.
    pub fn fold_counters(&mut self, counters: &DmaCounters) {
        if !counters.ok || counters.values.len() != DMA_NATIVE_COUNTERS {
            self.transport_loss = true;
            return;
        }
        let v = &counters.values;
        if v[DM_CNT_RING_DROPS] != 0
            || v[DM_CNT_OPERATION_EXHAUSTION] != 0
            || v[DM_CNT_QUEUE_EXHAUSTION] != 0
            || v[DM_CNT_TOKEN_EXHAUSTION] != 0
            || v[DM_CNT_IDENTITY_FAILURE] != 0
            || v[DM_CNT_NESTING_EXHAUSTION] != 0
            || v[DM_CNT_OVERFLOW] != 0
            || v[DM_CNT_DEV_EXHAUSTION] != 0
        {
            self.transport_loss = true;
        }
    }
}

/// One dma close health grade.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DmaCloseHealth {
    /// Both control writes verified.
    pub control_ok: bool,
    /// Drain settled with reconciled counts.
    pub drain_ok: bool,
    /// Detach and close verified.
    pub detach_ok: bool,
}

impl DmaCloseHealth {
    /// A clean close grade.
    pub fn clean() -> Self {
        Self {
            control_ok: true,
            drain_ok: true,
            detach_ok: true,
        }
    }

    /// True when every leg is clean.
    pub fn ok(&self) -> bool {
        self.control_ok && self.drain_ok && self.detach_ok
    }
}

/// Build one `dma-virtio-paths` coverage row over the dma
/// observation window.
pub fn build_dma_coverage(
    profile_id: &str,
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
    capture: &DmaCapture,
    close: &DmaCloseHealth,
) -> CoverageSource {
    // Frozen source reasons only (the traversal
    // coarsening rule): transport loss or a failed close
    // leg quarantines the row; specifics ride the bounded
    // evidence line the collector assembles beside.
    // Detail degrades on any loss; aggregate and terminal
    // additionally require a clean close (an unsettled
    // cutoff proves no counts and no terminal evidence);
    // identity and baseline stay complete (each published
    // identity is proved, and no baseline is claimed).
    let lossy = capture.transport_loss || !close.ok();
    let scope = DmaScope::for_profile(profile_id);
    let limited = scope == DmaScope::PageCoherent;
    // A kernel path without a hook is a gap even when nothing was lost.
    let gaps = limited || !capture.unrecorded.is_empty();
    let (status, reason) = if lossy {
        ("partial", "quarantined")
    } else if gaps {
        // This is a deliberate subset of the existing source, not a
        // new source id or a claim that the full catalog was observed.
        ("partial", "channel-not-recorded")
    } else {
        ("available", "none")
    };
    let detail = if lossy || gaps {
        "partial"
    } else {
        "complete_for_scope"
    };
    let settled = if close.ok() {
        "complete_for_scope"
    } else {
        "partial"
    };
    let settled_loss = if close.ok() { Some(0) } else { None };
    CoverageSource {
        source_id: DMA_SOURCE_ID.to_string(),
        capability: DMA_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: scope.subject_id().to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: DMA_NAMESPACE.to_string(),
        phase: DMA_PHASE.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        window_start_ns,
        window_end_ns,
        quality: [
            ChannelQuality {
                status: detail.to_string(),
                loss: None,
            },
            ChannelQuality {
                status: if gaps { "partial" } else { settled }.to_string(),
                loss: if gaps { None } else { settled_loss },
            },
            ChannelQuality {
                status: "complete_for_scope".to_string(),
                loss: Some(0),
            },
            ChannelQuality {
                status: if limited {
                    "unavailable"
                } else {
                    "complete_for_scope"
                }
                .to_string(),
                loss: (!limited).then_some(0),
            },
            ChannelQuality {
                status: settled.to_string(),
                loss: settled_loss,
            },
        ],
    }
}

/// Build an unavailable `dma-virtio-paths` coverage row: unwritten
/// facts stay visible as quarantined, never a silent skip.
pub fn build_unavailable_dma_coverage(
    profile_id: &str,
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
) -> CoverageSource {
    let scope = DmaScope::for_profile(profile_id);
    CoverageSource {
        source_id: DMA_SOURCE_ID.to_string(),
        capability: DMA_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: scope.subject_id().to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: DMA_NAMESPACE.to_string(),
        phase: DMA_PHASE.to_string(),
        status: "unavailable".to_string(),
        reason: "quarantined".to_string(),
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

#[cfg(test)]
mod tests {
    use super::*;
    use memveil_ebpf_common::encode_dma;

    fn sample_queue() -> Dma {
        Dma {
            kind: MV_DMA_QUEUE_CREATE,
            flags: 0,
            dir: 0,
            seq: 3,
            entry_ns: 100,
            exit_ns: 150,
            token: 7,
            idem: 2,
            vdev_index: 0,
            queue_index: 1,
            num_or_nents: 256,
            result: 0,
        }
    }

    fn sample_op() -> Dma {
        Dma {
            kind: MV_DMA_OP_MAP,
            flags: 0,
            dir: 1,
            seq: 4,
            entry_ns: 200,
            exit_ns: 260,
            token: 9,
            idem: 4096,
            vdev_index: 0,
            queue_index: 0,
            num_or_nents: 0,
            result: 0,
        }
    }

    #[test]
    fn declared_charge_matches_frozen_formula() {
        // The map-set aggregate accounting rule applied to the
        // dma map set: the per-CPU sequence contributes its
        // key bytes to the shared charge and its value bytes
        // per CPU; every other entry charges key+value, and
        // the ring charges its capacity.
        let mut nonpercpu: u64 = 0;
        let mut percpu_per_cpu: u64 = 0;
        for (name, map_type, key, value, max) in EXPECTED_DM_MAPS {
            let (key, value, max) = (u64::from(key), u64::from(value), u64::from(max));
            if map_type == BPF_MAP_TYPE_RINGBUF {
                assert_eq!((key, value), (0, 0), "{name} ring geometry");
                nonpercpu += max;
            } else if map_type == BPF_MAP_TYPE_PERCPU_ARRAY {
                nonpercpu += max * key;
                percpu_per_cpu += max * value;
            } else if map_type == BPF_MAP_TYPE_ARRAY || map_type == BPF_MAP_TYPE_HASH {
                nonpercpu += max * (key + value);
            } else {
                panic!("{name} has an unchargeable map type {map_type}");
            }
        }
        assert_eq!(EXPECTED_DM_MAPS.len(), 9);
        assert_eq!(nonpercpu, DMA_MAPS_NONPERCPU);
        assert_eq!(nonpercpu, 8946032);
        assert_eq!(percpu_per_cpu, DMA_PERCPU_BYTES_PER_CPU);
        assert_eq!(percpu_per_cpu, 8);
    }

    #[test]
    fn probe_source_agrees_with_geometry() {
        // The producer's expected maps, programs, and counter
        // indices name the probe's own tables: drift fails here.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/dma.rs"))
            .expect("probe source reads");
        for (name, _, _, _, _) in EXPECTED_DM_MAPS {
            assert!(probe.contains(&format!("\"{name}\"")), "probe names {name}");
        }
        for spec in dma_attach_specs() {
            assert!(
                probe.contains(&format!("pub fn {}", spec.program)),
                "probe defines {}",
                spec.program
            );
        }
    }

    #[test]
    fn embedded_object_parses_with_frozen_inventory() {
        // Offline loadable-shape proof (no kernel needed):
        // the embedded object parses, carries the sixteen
        // frozen programs, the seven optional direct-map
        // programs and nine frozen maps, and keeps
        // BTF for the verifier.
        let bytes = crate::platform::runtime::embedded_object("dma").expect("dma object embedded");
        assert!(check_dma_object_geometry(bytes), "dma geometry gates");
        let object = aya_obj::Object::parse(bytes).expect("object parses");
        assert_eq!(object.programs.len(), 16 + dma_phys_specs().len());
        assert_eq!(object.maps.len(), EXPECTED_DM_MAPS.len());
        assert!(object.btf.is_some(), "object keeps BTF");
    }

    #[test]
    fn page_coherent_loader_has_six_original_ordered_hooks_and_no_queue_or_sg() {
        let scope = DmaScope::for_profile(DMA_PAGE_PROFILE);
        let full = DmaScope::for_profile("linux-7.0.14-x86-dma-ordinary");
        assert_eq!(full.attach_specs().count(), 16);
        let admitted: Vec<_> = scope.attach_specs().map(|spec| spec.program).collect();
        assert_eq!(
            admitted,
            [
                "mv_dm_map_page_exit",
                "mv_dm_alloc_exit",
                "mv_dm_map_page_enter",
                "mv_dm_unmap_page",
                "mv_dm_alloc_enter",
                "mv_dm_free",
            ]
        );
    }

    #[test]
    fn attach_order_exits_first() {
        // Exits attach before entries globally: no entry
        // can strand an operation its exit never sees.
        let specs = dma_attach_specs();
        assert_eq!(specs.len(), 16);
        let programs: Vec<&str> = specs.iter().map(|spec| spec.program.as_str()).collect();
        assert_eq!(
            programs,
            vec![
                "mv_dm_create_exit",
                "mv_dm_map_page_exit",
                "mv_dm_map_sg_exit",
                "mv_dm_alloc_exit",
                "mv_dm_get_buf",
                "mv_dm_create_enter",
                "mv_dm_del",
                "mv_dm_add",
                "mv_dm_kick",
                "mv_dm_notify",
                "mv_dm_map_page_enter",
                "mv_dm_unmap_page",
                "mv_dm_map_sg_enter",
                "mv_dm_unmap_sg",
                "mv_dm_alloc_enter",
                "mv_dm_free",
            ]
        );
        let kinds: Vec<AttachKind> = specs.iter().map(|spec| spec.kind).collect();
        assert!(kinds.iter().take(5).all(|kind| *kind == AttachKind::FExit));
        assert!(kinds.iter().skip(5).all(|kind| *kind == AttachKind::FEntry));
    }

    /// Minimal BTF: the named functions, each with the prototype of one
    /// direct-map function (`wide` selects a 64-bit or a 32-bit size_t).
    fn phys_btf(names: &[&str], wide: bool) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut name = |text: &str| {
            let at = strings.len() as u32;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            at
        };
        let mut types: Vec<u32> = Vec::new();
        let bits = if wide { 64 } else { 32 };
        // 1 int, 2 struct device, 3 pointer, 4 phys_addr_t, 5 size_t,
        // 6 enum, 7 long unsigned int, 8 dma_addr_t, 9 u32-sized base.
        types.extend([name("u64"), 1 << 24, 8, 64]);
        types.extend([name("device"), 4 << 24, 0]);
        types.extend([0, 2 << 24, 2]);
        types.extend([name("phys_addr_t"), 8 << 24, 1]);
        types.extend([name("size_t"), 8 << 24, 9]);
        types.extend([name("dma_data_direction"), 6 << 24, 4]);
        types.extend([name("long unsigned int"), 1 << 24, 8, 64]);
        types.extend([name("dma_addr_t"), 8 << 24, 1]);
        types.extend([name("base"), 1 << 24, bits / 8, bits]);
        // 10 map prototype, 11 unmap prototype.
        types.extend([0, (13 << 24) | 5, 8]);
        for (param, ty) in [
            ("dev", 3),
            ("phys", 4),
            ("size", 5),
            ("dir", 6),
            ("attrs", 7),
        ] {
            types.extend([name(param), ty]);
        }
        types.extend([0, (13 << 24) | 5, 0]);
        for (param, ty) in [
            ("dev", 3),
            ("addr", 8),
            ("size", 5),
            ("dir", 6),
            ("attrs", 7),
        ] {
            types.extend([name(param), ty]);
        }
        for function in names {
            let proto = if function.contains("unmap") { 11 } else { 10 };
            types.extend([name(function), (12 << 24) | 1, proto]);
        }
        let type_len = (types.len() * 4) as u32;
        let mut out = Vec::new();
        out.extend_from_slice(&0xEB9Fu16.to_le_bytes());
        out.extend_from_slice(&[1, 0]);
        for word in [24, 0, type_len, type_len, strings.len() as u32] {
            out.extend_from_slice(&u32::to_le_bytes(word));
        }
        for word in types {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn direct_map_support_is_read_from_the_running_kernel() {
        let both = phys_btf(&["dma_map_phys", "dma_unmap_phys"], true);
        assert!(phys_hooks_supported(&both));
        // One side alone would leave maps without releases.
        assert!(!phys_hooks_supported(&phys_btf(&["dma_map_phys"], true)));
        assert!(!phys_hooks_supported(&phys_btf(
            &["dma_map_page_attrs"],
            true
        )));
        // The same names with other types are not the functions the probe reads.
        assert!(!phys_hooks_supported(&phys_btf(
            &["dma_unmap_phys", "dma_map_phys_x"],
            true
        )));
        let swapped = phys_btf(&["dma_map_phys", "dma_unmap_phys"], true);
        let text = String::from_utf8_lossy(&swapped).into_owned();
        assert!(text.contains("phys_addr_t"));
        let mut renamed = swapped.clone();
        let at = renamed
            .windows(11)
            .position(|w| w == b"phys_addr_t")
            .expect("type name present");
        renamed[at..at + 11].copy_from_slice(b"other_types");
        assert!(!phys_hooks_supported(&renamed));
        assert!(!phys_hooks_supported(&[]));
    }

    #[test]
    fn kernel_paths_without_a_hook_are_named() {
        let btf = phys_btf(
            &[
                "dma_map_phys",
                "dma_unmap_phys",
                "dma_map_resource",
                "dma_map_sgtable",
                "dma_iova_link",
            ],
            true,
        );
        assert_eq!(
            unrecorded_paths(&btf, true),
            ["dma_map_sgtable", "dma_iova_link"]
        );
        // Refused hooks put the direct functions on the list as well.
        assert_eq!(unrecorded_paths(&btf, false).len(), 5);
        // A kernel without any of them has no such gap.
        let none = phys_btf(&["dma_map_page_attrs"], true);
        assert!(unrecorded_paths(&none, false).is_empty());
        // Unreadable BTF proves nothing, so it is not "no gap".
        assert_eq!(unrecorded_paths(&[], false), ["unknown"]);
    }

    #[test]
    fn an_unrecorded_path_never_reads_as_complete() {
        let row = |capture: &DmaCapture| {
            build_dma_coverage(
                "matrix-dma",
                "ordinary-linux",
                1,
                2,
                capture,
                &DmaCloseHealth::clean(),
            )
        };
        let mut capture = DmaCapture::new();
        assert_eq!(row(&capture).status, "available");
        capture.unrecorded = vec!["dma_map_sgtable".to_string()];
        let gap = row(&capture);
        assert_eq!(
            (gap.status.as_str(), gap.reason.as_str()),
            ("partial", "channel-not-recorded")
        );
        assert_eq!(gap.quality[0].status, "partial");
        assert_eq!(gap.quality[1].status, "partial");
        assert_eq!(gap.quality[1].loss, None);
        // Loss stays the stronger statement.
        capture.transport_loss = true;
        assert_eq!(row(&capture).reason, "quarantined");
    }

    #[test]
    fn records_past_the_bound_are_counted_apart() {
        let mut capture = DmaCapture::new();
        capture.ops = vec![
            match normalize_dma(&sample_op(), 0) {
                Some(DmaObservation::Op(op)) => op,
                _ => unreachable!("sample is an operation"),
            };
            DMA_MAX_RETAINED
        ];
        let raw = encode_dma(&sample_op());
        assert_eq!(capture.consume(&raw, 1), Consumed::Capped);
        assert_eq!((capture.not_retained, capture.invalid_records), (1, 1));
        assert!(capture.transport_loss);
        assert_eq!(capture.consume(&[0; 4], 1), Consumed::Invalid);
        assert_eq!((capture.not_retained, capture.invalid_records), (1, 2));
    }

    #[test]
    fn detail_past_the_bound_spans_the_whole_window() {
        let mut capture = DmaCapture::new();
        let raw = encode_dma(&sample_op());
        let total = 4 * DMA_MAX_RETAINED as u64;
        for _ in 0..total {
            capture.consume(&raw, 1);
        }
        assert_eq!(capture.ops.len(), DMA_MAX_RETAINED);
        assert_eq!(capture.not_retained, total - DMA_MAX_RETAINED as u64);
        capture.order_ops();
        assert!(capture.ops.windows(2).all(|w| w[0].ordinal < w[1].ordinal));
        // Each quarter of the window keeps about a quarter of the detail.
        for quarter in 0..4 {
            let kept = capture
                .ops
                .iter()
                .filter(|op| op.ordinal * 4 / total == quarter)
                .count();
            let even = DMA_MAX_RETAINED / 4;
            assert!(kept.abs_diff(even) < even / 10, "{quarter}: {kept}");
        }
    }

    #[test]
    fn direct_map_group_marks_before_it_observes() {
        let specs = dma_phys_specs();
        let at = |program: &str| {
            specs
                .iter()
                .position(|spec| spec.program == program)
                .expect("program in group")
        };
        for (first, then) in [
            ("mv_dm_page_clear", "mv_dm_page_mark"),
            ("mv_dm_unpage_clear", "mv_dm_unpage_mark"),
            ("mv_dm_page_mark", "mv_dm_map_phys_enter"),
            ("mv_dm_unpage_mark", "mv_dm_unmap_phys"),
            ("mv_dm_map_phys_exit", "mv_dm_map_phys_enter"),
        ] {
            assert!(at(first) < at(then), "{first} before {then}");
        }
        // The required set stays what profiles bind.
        assert_eq!(dma_attach_specs().len(), 16);
    }

    #[test]
    fn probe_source_pins() {
        // The loader contract pins probe source markers:
        // the channel marker, the counter order, the
        // stale-bound refusal, and the ACTIVE hold rule.
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/crates/ebpf/src/bin/dma.rs");
        let probe = std::fs::read_to_string(&path).expect("probe source reads");
        assert!(probe.contains("memveil-channel:dma"));
        for (name, index) in [
            ("MV_DM_ENTRIES", 0),
            ("MV_DM_EXITS", 1),
            ("MV_DM_MATCHED", 2),
            ("MV_DM_UNMATCHED", 3),
            ("MV_DM_EMITTED", 4),
            ("MV_DM_RING_DROPS", 5),
            ("MV_DM_OPERATION_EXHAUSTION", 6),
            ("MV_DM_QUEUE_EXHAUSTION", 7),
            ("MV_DM_TOKEN_EXHAUSTION", 8),
            ("MV_DM_IDENTITY_FAILURE", 9),
            ("MV_DM_NESTING_EXHAUSTION", 10),
            ("MV_DM_OVERFLOW", 11),
            ("MV_DM_ACTIVE", 12),
            ("MV_DM_NEXT_TOKEN", 13),
            ("MV_DM_QUARANTINED", 14),
            ("MV_DM_NULL_COMPLETION", 15),
            ("MV_DM_UNLINKED_USE", 16),
            ("MV_DM_DEV_EXHAUSTION", 17),
            ("MV_DM_SATURATED_NUM", 18),
            ("MV_DM_PHYS_EXITS", 19),
        ] {
            assert!(
                probe.contains(&format!("{name}: u32 = {index}")),
                "probe pins {name} at {index}"
            );
        }
        // The stale-bound refusal: a bound identity that no
        // longer matches quarantines without touching the row.
        assert!(probe.contains("bound_token != token || bound_generation != generation"));
        assert!(probe.contains("quarantined-on-bound"));
        // ACTIVE spans pairing through submission: entries
        // hold it, matched exits release after submit.
        assert!(probe.contains("fn mv_enter_frame"));
        assert!(probe.contains("MV_DM_ACTIVE"));
        assert!(probe.contains("stays counted as active through"));
        // Single-timestamp sites emit with entry == exit at
        // the call site, never through the pairing frame.
        assert!(probe.contains("entry_ns: now"));
        assert!(probe.contains("exit_ns: now"));
        // Queue identity reads through the shared usability
        // predicate on every build.
        assert!(probe.contains("mv_dm_offset_usable"));
        assert!(probe.contains("mv_member_off"));
    }

    #[test]
    fn probe_overlap_paths_mark_suspect() {
        // Frozen rule: create-after-overlap-fallback mints
        // (token, gen+1). Every overlap path marks the row
        // suspect (lock-free compare-and-swap where the
        // lock fails), so the next create mints anew
        // instead of joining the unproved generation.
        // Structural pin: the probe runs in-kernel only,
        // so the test pins the marking call at each of
        // the five overlap sites plus the mint branch that
        // consumes the flag and the retrying releases that
        // keep a concurrent mark from wedging the row.
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/crates/ebpf/src/bin/dma.rs");
        let probe = std::fs::read_to_string(&path).expect("probe source reads");
        assert!(
            probe.contains("fn mv_queue_mark_suspect"),
            "probe defines the lock-free suspect mark"
        );
        // Join, exit-create (arg-mismatch plus lock-fail),
        // use, and del: five sites mark the row they leave
        // otherwise untouched.
        assert_eq!(
            probe.matches("mv_queue_mark_suspect(row)").count(),
            5,
            "five overlap sites mark suspect"
        );
        // The join mints the next generation on a suspect row.
        let join = probe
            .split("unsafe fn mv_queue_join")
            .nth(1)
            .expect("join reads");
        let join = join.split("\n}\n").next().expect("join ends");
        assert!(join.contains("suspect != 0"), "join reads the suspect flag");
        assert!(join.contains("generation + 1"), "suspect join mints gen+1");
        // Every release retries its compare-and-swap, so a
        // concurrent mark fails the swap at most once.
        for name in [
            "fn mv_queue_unlock(",
            "fn mv_queue_unlock_fresh(",
            "fn mv_queue_unlock_suspect(",
        ] {
            let body = probe.split(name).nth(1).expect("unlock reads");
            let body = body.split("\n}\n").next().expect("unlock ends");
            assert!(
                body.contains("MV_DM_LOCK_RETRIES"),
                "{name} retries its release"
            );
        }
        // Preservation pin (the load-bearing property — call
        // presence alone cannot prove it): a suspect mark
        // must survive a plain release. Parse the KEEP
        // literal from the probe source and require the
        // whole suspect pad (bits 40-47) kept, state
        // (16-31) plus spin (32-39) cleared, num (0-15)
        // plus tail (48-63) kept.
        let suspect_line = probe
            .lines()
            .find(|line| line.contains("const MV_DM_SUSPECT_BIT"))
            .expect("suspect-bit const present");
        let suspect_bit: u32 = suspect_line
            .split('=')
            .nth(1)
            .expect("suspect-bit value present")
            .trim()
            .trim_end_matches(';')
            .trim()
            .parse()
            .expect("suspect-bit parses");
        assert_eq!(suspect_bit, 40, "suspect flag lives at bit 40");
        let keep_line = probe
            .lines()
            .find(|line| line.contains("const MV_DM_LOCK_KEEP"))
            .expect("KEEP const present");
        let hex_start = keep_line.find("0x").expect("KEEP hex present");
        let hex_len = keep_line[hex_start..].find(';').expect("KEEP literal ends");
        let hex: String = keep_line[hex_start..hex_start + hex_len]
            .chars()
            .filter(|c| *c != '_')
            .collect();
        let keep =
            u64::from_str_radix(hex.trim_start_matches("0x"), 16).expect("KEEP parses as hex");
        assert_eq!(
            (keep >> suspect_bit) & 0xFF,
            0xFF,
            "KEEP preserves the whole suspect pad (bits 40-47)"
        );
        assert_eq!(
            keep & 0x0000_00FF_FFFF_0000,
            0,
            "KEEP clears state (16-31) and spin (32-39)"
        );
        assert_eq!(
            keep & 0xFFFF_0000_0000_FFFF,
            0xFFFF_0000_0000_FFFF,
            "KEEP preserves num (0-15) and tail (48-63)"
        );
        // Plain releases publish the exact KEEP
        // shape: the complete want expression must
        // equal the pinned text (whitespace-
        // normalized), so a mark seen in the re-read
        // word survives the retry and no operator
        // evasion (`^`, extra `&`, `!(`, hex
        // literals) can pass. Only the fresh unlock
        // clears the pad explicitly (a new
        // generation starts clean).
        for (name, pinned) in [
            (
                "fn mv_queue_unlock(",
                "(seen & MV_DM_LOCK_KEEP) | ((state as u64) << 16)",
            ),
            (
                "fn mv_queue_unlock_suspect(",
                "(seen & MV_DM_LOCK_KEEP) | ((state as u64) << 16) | (1u64 << MV_DM_SUSPECT_BIT)",
            ),
        ] {
            let body = probe.split(name).nth(1).expect("unlock reads");
            let body = body.split("\n}\n").next().expect("unlock ends");
            let want = body.split("let want =").nth(1).expect("want reads");
            let want = want.split(';').next().expect("want ends");
            let norm: String = want.split_whitespace().collect::<Vec<_>>().join(" ");
            assert_eq!(norm, pinned, "{name} publishes the exact want expression");
        }
        let fresh = probe
            .split("fn mv_queue_unlock_fresh(")
            .nth(1)
            .expect("fresh unlock reads");
        let fresh = fresh.split("\n}\n").next().expect("fresh unlock ends");
        assert!(
            fresh.contains("!(0xFFu64 << MV_DM_SUSPECT_BIT)"),
            "fresh unlock clears the suspect pad explicitly"
        );
    }

    #[test]
    fn decode_splits_queues_and_ops() {
        let queue = decode_observation(&encode_dma(&sample_queue()), 0).expect("queue decodes");
        match queue {
            DmaObservation::Queue(obs) => {
                assert_eq!((obs.token, obs.generation), (7, 2));
                assert_eq!((obs.vdev_index, obs.queue_index), (0, 1));
                assert_eq!(obs.num, 256);
                assert!(!obs.num_saturated);
            }
            DmaObservation::Op(_) => panic!("queue kind decodes as op"),
        }
        let op = decode_observation(&encode_dma(&sample_op()), 1).expect("op decodes");
        match op {
            DmaObservation::Op(completion) => {
                assert_eq!(completion.token, 9);
                assert_eq!(completion.size_bytes, Ok(4096));
                assert_eq!(completion.dir, 1);
            }
            DmaObservation::Queue(_) => panic!("op kind decodes as queue"),
        }
        // Short bytes and undecodable kinds normalize to
        // None: the caller counts them as loss.
        assert!(decode_observation(&[0u8; 10], 2).is_none());
        let mut bad = sample_queue();
        bad.kind = MV_DMA_QUEUE_USE;
        bad.num_or_nents = 9;
        assert!(decode_observation(&encode_dma(&bad), 3).is_none());
    }

    #[test]
    fn unknown_sizes_keep_their_reason() {
        for (why, reason) in [
            (MV_SG_LONG, "scatter-list-too-long"),
            (MV_SG_ENDED, "scatter-list-ended-early"),
            (3, "scatter-list-unreadable"),
        ] {
            let mut record = sample_op();
            record.flags = why << MV_DMA_SIZE_SHIFT;
            record.idem = 0;
            let Some(DmaObservation::Op(op)) = decode_observation(&encode_dma(&record), 0) else {
                panic!("an operation of unknown size is kept");
            };
            assert_eq!(op.size_bytes, Err(reason));
        }
    }

    /// Minimal BTF with the five members, the two of a scatter-list entry
    /// at the given bytes, in an entry of `size` bytes. `rename` hides one.
    fn offsets_btf(link: u32, length: u32, size: u32, rename: &str) -> Vec<u8> {
        entry_btf([(2, link * 8), (1, length * 8)], size, 0, rename)
    }

    /// The same with the type and the raw offset word of both members and
    /// the flag that says a raw offset has a bitfield width in its top byte.
    fn entry_btf(entry: [(u32, u32); 2], size: u32, widths: u32, rename: &str) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut name = |text: &str| {
            let at = strings.len() as u32;
            let text = if text == rename { "other" } else { text };
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            at
        };
        let mut types: Vec<u32> = Vec::new();
        types.extend([name("unsigned int"), 1 << 24, 4, 32]);
        types.extend([name("long unsigned int"), 1 << 24, 8, 64]);
        for (aggregate, bytes, flag, members) in [
            ("virtqueue", 40, 0, [("index", 1, 256), ("vdev", 2, 192)]),
            ("virtio_device", 16, 0, [("index", 1, 0), ("id", 1, 32)]),
            (
                "scatterlist",
                size,
                widths,
                [
                    ("page_link", entry[0].0, entry[0].1),
                    ("length", entry[1].0, entry[1].1),
                ],
            ),
        ] {
            types.extend([name(aggregate), (flag << 31) | (4 << 24) | 2, bytes]);
            for (member, ty, at) in members {
                types.extend([name(member), ty, at]);
            }
        }
        let type_len = (types.len() * 4) as u32;
        let mut out = vec![0x9F, 0xEB, 1, 0];
        for word in [24, 0, type_len, type_len, strings.len() as u32] {
            out.extend_from_slice(&u32::to_le_bytes(word));
        }
        for word in types {
            out.extend_from_slice(&word.to_le_bytes());
        }
        out.extend_from_slice(&strings);
        out
    }

    #[test]
    fn scatter_list_layout_comes_from_the_running_kernel() {
        for size in [24, 32] {
            assert_eq!(
                resolve_dma_offsets(&offsets_btf(0, 12, size, "")),
                Ok([32, 24, 0, 0, 12, u64::from(size)])
            );
        }
        assert_eq!(
            resolve_dma_offsets(&offsets_btf(8, 20, 40, "")),
            Ok([32, 24, 0, 8, 20, 40])
        );
    }

    #[test]
    fn a_missing_scatter_list_part_is_named() {
        for (btf, reason) in [
            (
                offsets_btf(0, 12, 32, "page_link"),
                "dma offsets unavailable: scatterlist.page_link not found",
            ),
            (
                offsets_btf(0, 12, 32, "length"),
                "dma offsets unavailable: scatterlist.length not found",
            ),
            (
                offsets_btf(0, 12, 32, "scatterlist"),
                "dma offsets unavailable: scatterlist.page_link not found",
            ),
            (
                offsets_btf(0, 12, 12, ""),
                "dma offsets unavailable: struct scatterlist size 12",
            ),
            (
                entry_btf([(1, 0), (1, 96)], 32, 0, ""),
                "dma offsets unavailable: scatterlist.page_link size 32",
            ),
            (
                entry_btf([(2, 0), (1, (20 << 24) | 96)], 32, 1, ""),
                "dma offsets unavailable: scatterlist.length is a bitfield",
            ),
        ] {
            let refusal = resolve_dma_offsets(&btf).expect_err(reason);
            assert_eq!((refusal.unknown, refusal.reason.as_str()), (false, reason));
        }
    }

    #[test]
    fn capture_consumes_and_folds() {
        let mut capture = DmaCapture::new();
        assert_eq!(
            capture.consume(&encode_dma(&sample_queue()), 7),
            Consumed::Observation
        );
        assert_eq!(
            capture.consume(&encode_dma(&sample_op()), 7),
            Consumed::Observation
        );
        assert_eq!(capture.queues.len(), 1);
        assert_eq!(capture.ops.len(), 1);
        assert_eq!(capture.drained, 2);
        assert_eq!(capture.queues[0].epoch, 7);
        assert!(!capture.transport_loss);
        assert_eq!(capture.consume(&[0u8; 10], 7), Consumed::Invalid);
        assert!(capture.transport_loss);
        // Counter folds: drops, exhaustion, identity
        // failure, and overflow (including the overlap
        // bit) are all transport loss.
        let mut clean = DmaCapture::new();
        clean.fold_counters(&DmaCounters {
            ok: true,
            values: vec![0u64; DMA_NATIVE_COUNTERS],
        });
        assert!(!clean.transport_loss);
        for index in [
            DM_CNT_RING_DROPS,
            DM_CNT_OPERATION_EXHAUSTION,
            DM_CNT_QUEUE_EXHAUSTION,
            DM_CNT_TOKEN_EXHAUSTION,
            DM_CNT_IDENTITY_FAILURE,
            DM_CNT_NESTING_EXHAUSTION,
            DM_CNT_OVERFLOW,
            DM_CNT_DEV_EXHAUSTION,
        ] {
            let mut lossy = DmaCapture::new();
            let mut values = vec![0u64; DMA_NATIVE_COUNTERS];
            values[index] = 1;
            lossy.fold_counters(&DmaCounters { ok: true, values });
            assert!(lossy.transport_loss, "counter {index} folds to loss");
        }
        // Quarantined emissions and filtered NULL
        // completions are accounted outcomes, not loss.
        for index in [
            DM_CNT_QUARANTINED,
            DM_CNT_NULL_COMPLETION,
            DM_CNT_SATURATED_NUM,
        ] {
            let mut accounted = DmaCapture::new();
            let mut values = vec![0u64; DMA_NATIVE_COUNTERS];
            values[index] = 1;
            accounted.fold_counters(&DmaCounters { ok: true, values });
            assert!(!accounted.transport_loss, "counter {index} is not loss");
        }
    }

    #[test]
    fn coverage_grades_close_and_loss() {
        let capture = DmaCapture::new();
        let clean = build_dma_coverage("p", "cell", 1, 2, &capture, &DmaCloseHealth::clean());
        assert_eq!(clean.status, "available");
        assert_eq!(clean.reason, "none");
        assert_eq!(clean.source_id, "dma-virtio-paths");
        assert_eq!(clean.capability, "dma-paths");
        assert_eq!(clean.subject_id, "guest-driver-virtio");
        let mut lossy_capture = DmaCapture::new();
        lossy_capture.transport_loss = true;
        let partial =
            build_dma_coverage("p", "cell", 1, 2, &lossy_capture, &DmaCloseHealth::clean());
        assert_eq!(partial.status, "partial");
        assert_eq!(partial.reason, "quarantined");
        let failed = DmaCloseHealth {
            control_ok: true,
            drain_ok: false,
            detach_ok: true,
        };
        let unsettled = build_dma_coverage("p", "cell", 1, 2, &capture, &failed);
        assert_eq!(unsettled.status, "partial");
        let unavailable = build_unavailable_dma_coverage("p", "cell", 1, 2);
        assert_eq!(unavailable.status, "unavailable");
    }
}
