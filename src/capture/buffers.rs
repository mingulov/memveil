// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared-buffers producer: the `mv_buffers` ring plus the dmabuf
//! snapshot iterator.
//!
//! The producer owns the buffers BPF session: it preflights the
//! embedded object geometry and the host-resolved member
//! offsets, attaches fourteen programs over thirteen sites (six
//! fexit, two fentry, five tracepoint, one iterator, exits first
//! globally and the iterator last), streams MVBF v1 records off
//! the ring, and enumerates live buffers through the snapshot
//! iterator. Refusals keep one shared shape
//! (`OpOut::refused`): the producer only reports readiness, and
//! the collector decides. Emission bans hold end to end:
//! NO_ADDRESSES (tokens, generations, ino identities, counts,
//! timestamps, sizes, and boolean results only), NO_FRAMES,
//! NO_TASK_NAMES, NO_DEVICE_NAMES.

use super::buffer_ledger::{BufferObservation, EdgeObservation};
use crate::bpf::attach::{AttachKind, AttachSpec};
use crate::bpf::maps::{BPF_MAP_TYPE_ARRAY, BPF_MAP_TYPE_HASH, BPF_MAP_TYPE_RINGBUF};
use crate::bpf::poll::open_consumer;
use crate::model::exposure::{ChannelQuality, CoverageSource};
use crate::platform::btf::{MemberNeed, OffsetRefusal, resolve_member};
use crate::platform::iterator::{FdIterator, IterOutcome};
use crate::platform::narrow::MAX_NARROW_BTF_BYTES;
use crate::platform::outcome::OpOut;
use crate::platform::profiles::{BUFFERS_EVENTS_ONLY_PROFILE, read_live_btf};
use crate::platform::reader::{open_evidence_reader, read_host_file};
use crate::platform::runtime::embedded_object;
use aya::maps::{Array, Map, MapData, RingBuf};
use aya::programs::fentry::FEntryLinkId;
use aya::programs::fexit::FExitLinkId;
use aya::programs::trace_point::TracePointLinkId;
use aya::programs::{FEntry, FExit, Iter, TracePoint};
use aya::{Btf, Ebpf, EbpfLoader};
use memveil_ebpf_common::{
    Bf, MV_BF_ATTACH, MV_BF_DETACH, MV_BF_EXPORT, MV_BF_FD_INSTALL, MV_BF_FLAG_ATTACH_DYNAMIC,
    MV_BF_FLAG_PRE_EXISTING, MV_BF_GET, MV_BF_IOCTL_ALLOC, MV_BF_MAP, MV_BF_MMAP, MV_BF_OFFSETS,
    MV_BF_PUT, MV_BF_RELEASE, MV_BF_UNMAP, decode_bf, mv_bf_offset_usable,
};
use std::time::{Duration, Instant};

/// Per-CPU array map type id (absent from the shared map table).
const BPF_MAP_TYPE_PERCPU_ARRAY: u32 = 6;

/// Coverage source id: heap dmabuf objects.
pub const BUFFERS_SOURCE_ID: &str = "heap-dmabuf-objects";
/// Coverage capability id.
pub const BUFFERS_CAPABILITY: &str = "shared-buffers";
/// Coverage subject id: the guest kernel allocator.
pub const BUFFERS_SUBJECT_ID: &str = "guest-kernel-allocator";
/// Coverage address namespace: session tokens.
pub const BUFFERS_NAMESPACE: &str = "session_token";
/// Coverage phase.
pub const BUFFERS_PHASE: &str = "observed";

/// Admission refusal: no bound buffers profile.
pub const BUFFERS_PROFILE_NOT_ADMITTED: &str = "buffers_profile_not_admitted";

/// Admission control block length in bytes.
pub const BUFFERS_CONTROL_LEN: usize = 48;

/// Live BTF path for offset resolution.
const VMLINUX_BTF: &str = "/sys/kernel/btf/vmlinux";

/// Declared non-per-CPU charge in bytes: control 52,
/// counts 240, sequence key 4, tasks 196608, ops 294912,
/// bufs 196608, edges 163840, pending 98304, ring 8388608,
/// offsets 108.
pub const BUFFERS_MAPS_NONPERCPU: u64 = 9339284;
/// Declared per-CPU charge in bytes per CPU: one u64 sequence slot.
pub const BUFFERS_PERCPU_BYTES_PER_CPU: u64 = 8;
/// All-loader aggregate non-per-CPU charge in bytes (B6 fit anchor).
pub const ALL_LOADERS_MAPS_NONPERCPU: u64 = 114862152;
/// All-loader aggregate per-CPU charge in bytes per CPU.
pub const ALL_LOADERS_PERCPU_BYTES_PER_CPU: u64 = 2360;
/// Most observations retained per capture.
pub const BUFFERS_MAX_RETAINED: usize = 65536;
/// Most ring records one poll tick drains. Mirrors the
/// close-drain iteration bound: one tick absorbs what one
/// close drain can.
pub const BUFFERS_DRAIN_PER_TICK: usize = 10_000;
/// Native counter count.
pub const BUFFERS_NATIVE_COUNTERS: usize = 20;
/// Buffers ring capacity in bytes.
pub const BUFFERS_RING_BYTES: u32 = 8388608;
/// Snapshot scan budget: most bytes visited per scan.
pub const BUFFERS_SCAN_MAX_VISIT_BYTES: u64 = 1 << 20;
/// Snapshot scan budget: most snapshot lines kept per scan.
pub const BUFFERS_SCAN_MAX_LINES: usize = 65536;

/// Expected live map geometry: (name, type, key, value, max).
pub const EXPECTED_BF_MAPS: [(&str, u32, u32, u32, u32); 10] = [
    ("mv_bf_control", BPF_MAP_TYPE_ARRAY, 4, 48, 1),
    ("mv_bf_counts", BPF_MAP_TYPE_ARRAY, 4, 8, 20),
    ("mv_bf_sequence", BPF_MAP_TYPE_PERCPU_ARRAY, 4, 8, 1),
    ("mv_bf_tasks", BPF_MAP_TYPE_HASH, 32, 16, 4096),
    ("mv_bf_ops", BPF_MAP_TYPE_HASH, 32, 40, 4096),
    ("mv_bf_bufs", BPF_MAP_TYPE_HASH, 8, 40, 4096),
    ("mv_bf_edges", BPF_MAP_TYPE_HASH, 8, 32, 4096),
    ("mv_bf_pending", BPF_MAP_TYPE_HASH, 16, 8, 4096),
    ("mv_buffers", BPF_MAP_TYPE_RINGBUF, 0, 0, 8388608),
    ("mv_bf_offs", BPF_MAP_TYPE_ARRAY, 4, 8, MV_BF_OFFSETS as u32),
];

/// Counter indices in probe order.
pub const BF_CNT_ENTRIES: usize = 0;
/// Exit observations.
pub const BF_CNT_EXITS: usize = 1;
/// Matched exits.
pub const BF_CNT_MATCHED: usize = 2;
/// Unmatched exits.
pub const BF_CNT_UNMATCHED: usize = 3;
/// Emitted records.
pub const BF_CNT_EMITTED: usize = 4;
/// Ring reserve failures.
pub const BF_CNT_RING_DROPS: usize = 5;
/// Operation budget exhaustion.
pub const BF_CNT_OPERATION_EXHAUSTION: usize = 6;
/// Buffer-table budget exhaustion.
pub const BF_CNT_BUFFER_EXHAUSTION: usize = 7;
/// Token space exhaustion.
pub const BF_CNT_TOKEN_EXHAUSTION: usize = 8;
/// Task identity read failures.
pub const BF_CNT_IDENTITY_FAILURE: usize = 9;
/// Nesting budget exhaustion.
pub const BF_CNT_NESTING_EXHAUSTION: usize = 10;
/// Sticky overflow bits.
pub const BF_CNT_OVERFLOW: usize = 11;
/// Currently retained operations.
pub const BF_CNT_ACTIVE: usize = 12;
/// Last assigned token.
pub const BF_CNT_NEXT_TOKEN: usize = 13;
/// Quarantined records emitted.
pub const BF_CNT_QUARANTINED: usize = 14;
/// Filtered NULL completions.
pub const BF_CNT_NULL_COMPLETION: usize = 15;
/// Unattributable edge-use observations.
pub const BF_CNT_UNLINKED_USE: usize = 16;
/// Edge/pending-table budget exhaustion.
pub const BF_CNT_EDGE_EXHAUSTION: usize = 17;
/// Completed snapshot scans.
pub const BF_CNT_ITER_RUNS: usize = 18;
/// Truncated snapshot scans.
pub const BF_CNT_ITER_TRUNCATED: usize = 19;

/// Sticky overflow bit: a buffer-row update took the
/// generation-overlap fallback. Bits 0-14 keep their
/// counter-wrap meaning; the existing whole-word fold
/// grades this bit as transport loss.
pub const BF_OVERFLOW_OVERLAP_BIT: u32 = 15;

/// Attach specs in attach order (exits, entries, tracepoints;
/// the iterator attaches last through its own loader).
pub fn buffers_attach_specs() -> Vec<AttachSpec> {
    crate::bpf::attach::buffers_specs()
}

/// Buffers iterator program name in the object.
pub const BUFFERS_ITER_PROGRAM: &str = crate::bpf::attach::BUFFERS_ITER_PROGRAM;
/// Buffers iterator attach target (`bpf_iter_<target>`).
pub const BUFFERS_ITER_TARGET: &str = crate::bpf::attach::BUFFERS_ITER_TARGET;

/// Encode one 48-byte admission control block.
pub fn encode_buffers_control(
    epoch: u64,
    start_ns: u64,
    end_ns: u64,
    open: bool,
    observe: bool,
) -> [u8; BUFFERS_CONTROL_LEN] {
    let mut out = [0u8; BUFFERS_CONTROL_LEN];
    out[0..8].copy_from_slice(&epoch.to_le_bytes());
    out[8..16].copy_from_slice(&start_ns.to_le_bytes());
    out[16..24].copy_from_slice(&end_ns.to_le_bytes());
    out[24..32].copy_from_slice(&(open as u64).to_le_bytes());
    out[32..40].copy_from_slice(&(observe as u64).to_le_bytes());
    out
}

/// One ring poll outcome.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuffersPoll {
    /// False on transport failure; true with empty data on timeout.
    pub ok: bool,
    /// One raw wire record, or empty on timeout.
    pub data: Vec<u8>,
}

/// One native counter snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuffersCounters {
    /// False when the counters are unreadable.
    pub ok: bool,
    /// Twenty native counters in `BF_CNT_*` order.
    pub values: Vec<u64>,
}

/// One snapshot scan outcome.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuffersScan {
    /// False on transport failure.
    pub ok: bool,
    /// True when the scan read to end-of-stream.
    pub complete: bool,
    /// Parsed snapshot rows in stream order.
    pub rows: Vec<ScanRow>,
    /// Dropped unparseable line count (bounded evidence, not loss).
    pub dropped_lines: u64,
    /// CLOCK_MONOTONIC start stamp (0 unknown): with the
    /// completion stamp it bounds the observed interval the
    /// ledger windows its verdicts on.
    pub started_ns: u64,
    /// CLOCK_MONOTONIC completion stamp (0 unknown): the
    /// ledger orders scans against releases on this clock.
    pub completed_ns: u64,
}

/// Owned buffers tracing transport contract.
///
/// Method signatures only: prepare opens the object, attach
/// enables the hooks, control writes the admission window,
/// poll/counters read records and counters, scan enumerates
/// live buffers, detach/close release. Mirrors the dma
/// transport one channel over.
pub trait BuffersKernel {
    /// Open the buffers object and check it into a readable state.
    fn prepare(&mut self, control: &[u8]) -> OpOut;
    /// Attach the buffers hooks (iterator last).
    fn attach(&mut self) -> OpOut;
    /// Write the admission control block with readback.
    fn control(&mut self, value: &[u8]) -> OpOut;
    /// Poll one ring record, waiting at most `timeout_ms`.
    fn poll(&mut self, timeout_ms: i64) -> BuffersPoll;
    /// Read back the native counters.
    fn counters(&mut self) -> BuffersCounters;
    /// Enumerate live buffers through the snapshot iterator.
    fn scan(&mut self) -> BuffersScan;
    /// Enumerate with a CLOCK_MONOTONIC deadline: the scan
    /// truncates (complete false, partial rows kept) once the
    /// clock reaches it. The close path bounds its snapshot
    /// this way; transports without a live iterator keep the
    /// default unbounded scan.
    fn scan_bounded(&mut self, _deadline_ns: u64) -> BuffersScan {
        self.scan()
    }
    /// Detach the buffers hooks.
    fn detach(&mut self) -> OpOut;
    /// Close the buffers object.
    fn close(&mut self) -> OpOut;
}

/// One normalized buffers observation: either a buffer event
/// or an edge event.
#[derive(Debug, Clone)]
pub enum BuffersObservation {
    /// Buffer event for the object ledger.
    Buffer(BufferObservation),
    /// Edge event for the edge ledger.
    Edge(EdgeObservation),
}

/// Normalize one decoded wire record into a resolver
/// observation. Undecodable kinds and coupling violations
/// normalize to `None`: the caller counts them as transport
/// loss evidence, never as observations. The caller supplies
/// the capture-wide ingest ordinal: ring order in production,
/// scripted order in fixtures and tests.
pub fn normalize_buffers(record: &Bf, ordinal: u64) -> Option<BuffersObservation> {
    match record.kind {
        MV_BF_IOCTL_ALLOC | MV_BF_EXPORT | MV_BF_FD_INSTALL | MV_BF_MMAP | MV_BF_RELEASE
        | MV_BF_GET | MV_BF_PUT => Some(BuffersObservation::Buffer(BufferObservation {
            epoch: 0,
            token: record.token,
            generation: record.generation,
            ino: record.ino,
            heap_tag: record.heap_tag,
            pre_existing: record.flags & MV_BF_FLAG_PRE_EXISTING != 0,
            kind: record.kind,
            aux_fd: record.aux,
            entry_ns: record.entry_ns,
            exit_ns: record.exit_ns,
            result: record.result,
            seq: record.seq,
            ordinal,
        })),
        MV_BF_ATTACH | MV_BF_DETACH | MV_BF_MAP | MV_BF_UNMAP => {
            Some(BuffersObservation::Edge(EdgeObservation {
                epoch: 0,
                edge_token: record.token,
                token: record.token,
                generation: record.generation,
                ino: record.ino,
                heap_tag: record.heap_tag,
                dynamic: record.flags & MV_BF_FLAG_ATTACH_DYNAMIC != 0,
                pre_existing: record.flags & MV_BF_FLAG_PRE_EXISTING != 0,
                kind: record.kind,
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
pub fn decode_buffer_observation(raw: &[u8], ordinal: u64) -> Option<BuffersObservation> {
    normalize_buffers(&decode_bf(raw).ok()?, ordinal)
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
enum BuffersLink {
    /// Entry program with its link id.
    Enter { program: String, id: FEntryLinkId },
    /// Exit program with its link id.
    Exit { program: String, id: FExitLinkId },
    /// Tracepoint program with its link id.
    Tracepoint {
        program: String,
        id: TracePointLinkId,
    },
}

/// One owned native buffers session.
struct NativeSession {
    /// Loaded object; dropped on close.
    bpf: Ebpf,
    /// Pinned ring consumer for the session's life.
    consumer: RingBuf<MapData>,
    /// Live attach links in attach order.
    links: Vec<BuffersLink>,
}

/// The member legs, in `mv_bf_offs` slot order.
const MEMBER_NEEDS: [MemberNeed; MV_BF_OFFSETS] = [
    MemberNeed {
        aggregate: "task_struct",
        member: "start_boottime",
        bits: 64,
    },
    MemberNeed {
        aggregate: "dma_buf",
        member: "file",
        bits: 64,
    },
    MemberNeed {
        aggregate: "dma_buf",
        member: "exp_name",
        bits: 64,
    },
    MemberNeed {
        aggregate: "file",
        member: "f_inode",
        bits: 64,
    },
    MemberNeed {
        aggregate: "inode",
        member: "i_ino",
        bits: 64,
    },
    // Release identity: `d_inode` is already NULL at release fexit.
    MemberNeed {
        aggregate: "dentry",
        member: "d_fsdata",
        bits: 64,
    },
    MemberNeed {
        aggregate: "dma_buf_attachment",
        member: "dmabuf",
        bits: 64,
    },
    MemberNeed {
        aggregate: "dma_heap_allocation_data",
        member: "fd",
        bits: 32,
    },
    MemberNeed {
        aggregate: "dma_buf",
        member: "size",
        bits: 64,
    },
];

/// Resolve the probe offsets from BTF data, or name what is missing.
/// Each offset passes the rule that the probe enforces for its slot.
pub fn resolve_buffers_offsets(data: &[u8]) -> Result<[u64; MV_BF_OFFSETS], OffsetRefusal> {
    let mut out = [0u64; MV_BF_OFFSETS];
    for (slot, (out, need)) in (0..).zip(out.iter_mut().zip(&MEMBER_NEEDS)) {
        *out = resolve_member(data, "buffers", need, |off| mv_bf_offset_usable(slot, off))?;
    }
    Ok(out)
}

/// One preflight verdict: the offsets or a typed refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuffersPreflightVerdict {
    /// True when the offsets resolved and bind.
    pub ok: bool,
    /// True when the failure is environmental (partial grading).
    pub unknown: bool,
    /// Resolved offsets in slot order.
    pub offsets: [u64; MV_BF_OFFSETS],
    /// True when the `bpf_iter_dmabuf` target exists in BTF.
    pub iter_target: bool,
    /// Refusal reason when not ok.
    pub reason: String,
}

/// True when the embedded-style object bytes parse with the
/// fourteen buffers programs and the ten frozen maps.
pub fn check_buffers_object_geometry(elf: &[u8]) -> bool {
    let object = match aya_obj::Object::parse(elf) {
        Ok(object) => object,
        Err(_) => return false,
    };
    let specs = buffers_attach_specs();
    if object.programs.len() != specs.len() + 1 {
        return false;
    }
    for spec in &specs {
        if !object.programs.contains_key(spec.program.as_str()) {
            return false;
        }
    }
    if !object.programs.contains_key(BUFFERS_ITER_PROGRAM) {
        return false;
    }
    if object.maps.len() != EXPECTED_BF_MAPS.len() {
        return false;
    }
    for (name, want_type, want_key, want_value, want_max) in EXPECTED_BF_MAPS {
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

/// Tracepoint events the buffers channel needs: the five
/// program events plus the oracle-only detach.
pub const BUFFERS_TRACEPOINT_EVENTS: [&str; 6] = [
    "dma_buf_export",
    "dma_buf_fd",
    "dma_buf_get",
    "dma_buf_put",
    "dma_buf_dynamic_attach",
    "dma_buf_detach",
];

/// Join one evidence-root-relative path: the live root ("")
/// yields an absolute host path.
fn root_join(root: &str, path: &str) -> String {
    if root.is_empty() {
        path.to_string()
    } else {
        format!("{root}{path}")
    }
}

/// True when a heap allocator is present: `<root>/dev/dma_heap/*`
/// intersects `system`. The heap directory missing or
/// unreadable reads absent (never an error).
pub fn buffers_heap_present(root: &str) -> bool {
    let dir = root_join(root, "/dev/dma_heap");
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(_) => return false,
    };
    for entry in entries.flatten() {
        if entry.file_name().to_str() == Some("system") {
            return true;
        }
    }
    false
}

/// True when the `bpf_iter_dmabuf` iterator target exists in
/// raw BTF (a FUNC by that name with a prototype).
pub fn buffers_iter_target_present(data: &[u8]) -> bool {
    crate::platform::btf::read_btf_func_proto(data, "bpf_iter_dmabuf").ok
}

/// Parse one tracepoint format body into (field, offset) rows.
/// Total: malformed lines are skipped, never fatal.
fn parse_tracepoint_fields(body: &str) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    for line in body.lines() {
        let line = line.trim();
        if !line.starts_with("field:") {
            continue;
        }
        // Shape: `field:<type> <name>; offset:<n>; ...`.
        let after = match line.strip_prefix("field:") {
            Some(after) => after,
            None => continue,
        };
        let name = match after.split(';').next() {
            Some(head) => head.rsplit(' ').next().unwrap_or(""),
            None => continue,
        };
        if name.is_empty() || name.starts_with("__pad") {
            continue;
        }
        let mut offset = None;
        for part in line.split(';') {
            let part = part.trim();
            if let Some(value) = part.strip_prefix("offset:") {
                offset = value.trim().parse::<u64>().ok();
                break;
            }
        }
        if let Some(offset) = offset {
            out.push((name.to_string(), offset));
        }
    }
    out
}

/// Expected fixed-field offsets per program event (the BPF
/// read sites; 7.2.13 formats, verified live before attach).
fn expected_tp_fields(event: &str) -> &'static [(&'static str, u64)] {
    match event {
        "dma_buf_export" | "dma_buf_put" => &[("exp_name", 8), ("size", 16), ("ino", 24)],
        "dma_buf_fd" | "dma_buf_get" => &[("exp_name", 8), ("size", 16), ("ino", 24), ("fd", 32)],
        "dma_buf_dynamic_attach" => &[
            ("dev_name", 8),
            ("exp_name", 12),
            ("size", 16),
            ("ino", 24),
            ("attach", 32),
            ("is_dynamic", 40),
        ],
        // Oracle-only: presence gates, contents don't.
        _ => &[],
    }
}

/// Check that all six tracepoint formats are present under
/// either tracefs mount and the five program events carry
/// the fixed fields at the BPF read offsets, or name the
/// event or field that is not.
pub fn check_buffers_tracepoints(root: &str) -> Result<(), String> {
    for event in BUFFERS_TRACEPOINT_EVENTS {
        let mut body = None;
        let mut why = "not found";
        for mount in ["/sys/kernel/tracing", "/sys/kernel/debug/tracing"] {
            let path = root_join(root, &format!("{mount}/events/dma_buf/{event}/format"));
            match std::fs::read_to_string(&path) {
                Ok(text) => {
                    body = Some(text);
                    break;
                }
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => why = "not readable",
                Err(_) => {}
            }
        }
        let Some(body) = body else {
            return Err(format!("event {event} {why}"));
        };
        let fields = parse_tracepoint_fields(&body);
        for (name, offset) in expected_tp_fields(event) {
            match fields.iter().find(|(n, _)| n == name) {
                None => return Err(format!("event {event} has no field {name}")),
                Some((_, live)) if live != offset => {
                    return Err(format!(
                        "event {event} has field {name} at byte {live}, not {offset}"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    Ok(())
}

/// Passive preflight under one evidence root: the embedded
/// object must be present and parse at the frozen
/// geometry, and the members that the probe reads must
/// resolve from the root BTF. Admission refuses case (i)
/// on any failure; the resolved offsets carry into the loader.
pub fn buffers_preflight(root: &str) -> BuffersPreflightVerdict {
    let refused_verdict = |reason: String| BuffersPreflightVerdict {
        ok: false,
        unknown: false,
        offsets: [0; MV_BF_OFFSETS],
        iter_target: false,
        reason,
    };
    let unknown_verdict = |reason: String| BuffersPreflightVerdict {
        ok: false,
        unknown: true,
        offsets: [0; MV_BF_OFFSETS],
        iter_target: false,
        reason,
    };
    let Some(elf) = embedded_object("buffers") else {
        return refused_verdict("no object: no buffers object available".to_string());
    };
    if !check_buffers_object_geometry(elf) {
        return refused_verdict("buffers map geometry".to_string());
    }
    let reader = match open_evidence_reader(root) {
        Ok(reader) => reader,
        Err(e) => return unknown_verdict(format!("buffers offsets unavailable: {e}")),
    };
    let mut btf = Vec::new();
    let bread = read_live_btf(&reader, &mut btf);
    if !bread.ok {
        if bread.unknown {
            return unknown_verdict(format!("buffers offsets unavailable: {}", bread.reason));
        }
        return refused_verdict(format!("buffers offsets unavailable: {}", bread.reason));
    }
    match resolve_buffers_offsets(&btf) {
        Ok(offsets) => BuffersPreflightVerdict {
            ok: true,
            unknown: false,
            offsets,
            iter_target: buffers_iter_target_present(&btf),
            reason: String::new(),
        },
        Err(refusal) if refusal.unknown => unknown_verdict(refusal.reason),
        Err(refusal) => refused_verdict(refusal.reason),
    }
}

/// Intentional event-only selection does not request the snapshot iterator.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum BuffersScope {
    #[default]
    WithSnapshots,
    EventsOnly,
}

impl BuffersScope {
    pub(crate) fn for_profile(profile_id: &str) -> Self {
        if profile_id == BUFFERS_EVENTS_ONLY_PROFILE {
            Self::EventsOnly
        } else {
            Self::WithSnapshots
        }
    }

    pub(crate) fn scans(self) -> bool {
        self == Self::WithSnapshots
    }
}

/// Scope-specific preflight refusal, shared by passive and recording paths.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BuffersGateFailure {
    pub reason: String,
    pub unknown: bool,
}

fn judge_buffers_preflight(
    preflight: BuffersPreflightVerdict,
    scope: BuffersScope,
    heap_present: impl FnOnce() -> bool,
    tracepoints: impl FnOnce() -> Result<(), String>,
) -> Result<[u64; MV_BF_OFFSETS], BuffersGateFailure> {
    let refused = |reason: &str| BuffersGateFailure {
        reason: reason.to_string(),
        unknown: false,
    };
    if !preflight.ok {
        return Err(BuffersGateFailure {
            reason: preflight.reason,
            unknown: preflight.unknown,
        });
    }
    if !heap_present() {
        return Err(refused("buffers heap unavailable: no system heap"));
    }
    if scope.scans() && !preflight.iter_target {
        return Err(refused("buffers iterator unavailable: no bpf_iter_dmabuf"));
    }
    if let Err(missing) = tracepoints() {
        return Err(refused(&format!(
            "buffers tracepoints unavailable: {missing}"
        )));
    }
    Ok(preflight.offsets)
}

/// Preserve the live event gates for both explicit scopes. Only a
/// requested iterator needs its independent target in the running BTF.
pub(crate) fn buffers_gate(
    root: &str,
    scope: BuffersScope,
) -> Result<[u64; MV_BF_OFFSETS], BuffersGateFailure> {
    judge_buffers_preflight(
        buffers_preflight(root),
        scope,
        || buffers_heap_present(root),
        || check_buffers_tracepoints(root),
    )
}

#[cfg(test)]
fn checked_buffers_gate() -> BuffersPreflightVerdict {
    BuffersPreflightVerdict {
        ok: true,
        unknown: false,
        offsets: [1, 2, 3, 4, 5, 6, 7, 8, 9],
        iter_target: false,
        reason: String::new(),
    }
}

#[cfg(test)]
#[test]
fn events_only_still_requires_all_the_event_legs() {
    let scope = BuffersScope::EventsOnly;
    assert_eq!(
        judge_buffers_preflight(checked_buffers_gate(), scope, || true, || Ok(())),
        Ok([1, 2, 3, 4, 5, 6, 7, 8, 9])
    );
    let full = judge_buffers_preflight(
        checked_buffers_gate(),
        BuffersScope::WithSnapshots,
        || true,
        || panic!("existing iterator refusal comes before reading formats"),
    )
    .unwrap_err();
    assert!(full.reason.contains("iterator unavailable"));
    assert!(
        judge_buffers_preflight(
            checked_buffers_gate(),
            scope,
            || false,
            || panic!("no tracepoint read after absent system heap")
        )
        .unwrap_err()
        .reason
        .contains("heap unavailable")
    );
    let missing = || Err("event dma_buf_put not found".to_string());
    assert_eq!(
        judge_buffers_preflight(checked_buffers_gate(), scope, || true, missing)
            .unwrap_err()
            .reason,
        "buffers tracepoints unavailable: event dma_buf_put not found"
    );
    let unreadable = BuffersPreflightVerdict {
        ok: false,
        unknown: true,
        reason: "live BTF unavailable".into(),
        ..checked_buffers_gate()
    };
    assert!(
        judge_buffers_preflight(
            unreadable,
            scope,
            || panic!("no heap read after live BTF refusal"),
            || panic!("no tracepoint read after live BTF refusal")
        )
        .unwrap_err()
        .unknown
    );
}

/// Native buffers source: explicit ELF bytes plus one owned session.
///
/// Native diagnostics never export verifier contents: every failure
/// below reports a fixed buffers message, never loader, BTF, or
/// verifier text. Geometry is verified live after load and any gate
/// failure unloads again, so a refused session is never left
/// half-loaded.
pub struct NativeBuffers {
    /// Object bytes to load at prepare.
    elf: Vec<u8>,
    /// Checked offsets carried from admission preflight.
    preflighted_offsets: Option<[u64; MV_BF_OFFSETS]>,
    /// Owned session while open.
    session: Option<NativeSession>,
}

impl NativeBuffers {
    /// A closed source; call [`NativeBuffers::setup`] next.
    pub fn new() -> Self {
        Self {
            elf: Vec::new(),
            preflighted_offsets: None,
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
    pub fn set_preflighted_offsets(&mut self, offsets: [u64; MV_BF_OFFSETS]) {
        self.preflighted_offsets = Some(offsets);
    }

    /// Stage the embedded buffers object bytes, when present.
    pub fn setup_embedded(&mut self) -> bool {
        match embedded_object("buffers") {
            Some(bytes) => {
                self.setup(bytes.to_vec());
                true
            }
            None => false,
        }
    }

    /// Resolve the buffer-identity byte offsets from live
    /// BTF: the carried preflight values when admission
    /// set them, else a live re-resolution.
    fn member_offsets(&self) -> Result<[u64; MV_BF_OFFSETS], String> {
        if let Some(offsets) = self.preflighted_offsets {
            return Ok(offsets);
        }
        let data = read_host_file(VMLINUX_BTF, "btf", MAX_NARROW_BTF_BYTES)
            .map_err(|_| "buffers offsets unavailable".to_string())?;
        resolve_buffers_offsets(&data).map_err(|refusal| refusal.reason)
    }

    /// Detach every live link in reverse order.
    fn detach_links(session: &mut NativeSession) -> bool {
        let links = std::mem::take(&mut session.links);
        let mut ok = true;
        for link in links.into_iter().rev() {
            let detached = match link {
                BuffersLink::Enter { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FEntry, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
                BuffersLink::Exit { program, id } => session
                    .bpf
                    .program_mut(&program)
                    .and_then(|raw| {
                        let typed: Result<&mut FExit, _> = raw.try_into();
                        typed.ok()
                    })
                    .is_some_and(|typed| typed.detach(id).is_ok()),
                BuffersLink::Tracepoint { program, id } => session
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

    /// Attach one iterator link, run one bounded scan, and
    /// release the link: iterators enumerate while attached
    /// and vanish on detach, so each scan owns its link. A
    /// deadline truncates the walk (complete false) instead
    /// of letting a wedged iterator outlive the close drain.
    fn scan_live(session: &mut NativeSession, deadline_ns: Option<u64>) -> BuffersScan {
        let failed = BuffersScan {
            ok: false,
            complete: false,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        };
        let live_btf = match Btf::from_sys_fs() {
            Ok(btf) => btf,
            Err(_) => return failed,
        };
        let file = match session.bpf.program_mut(BUFFERS_ITER_PROGRAM) {
            Some(raw) => {
                let typed: Result<&mut Iter, _> = raw.try_into();
                let typed = match typed {
                    Ok(typed) => typed,
                    Err(_) => return failed,
                };
                // The iterator program loads once per
                // session: Aya refuses a second load
                // (AlreadyLoaded), so a later scan reuses
                // the live fd and lets attach gate it (a
                // dead fd fails attach, staying failed).
                if typed.fd().is_err() && typed.load(BUFFERS_ITER_TARGET, &live_btf).is_err() {
                    return failed;
                }
                let link_id = match typed.attach() {
                    Ok(id) => id,
                    Err(_) => return failed,
                };
                let link = match typed.take_link(link_id) {
                    Ok(link) => link,
                    Err(_) => return failed,
                };
                match link.into_file() {
                    Ok(file) => file,
                    Err(_) => return failed,
                }
            }
            None => return failed,
        };
        use std::os::fd::AsRawFd;
        let raw = file.as_raw_fd();
        // Duplicate the fd for the bounded reader: the link
        // file stays alive for the scan, then closes with it.
        let duped = unsafe { libc::dup(raw) };
        if duped < 0 {
            return failed;
        }
        let mut reader = FdIterator::from_fd(duped);
        reader.set_max_visit_bytes(BUFFERS_SCAN_MAX_VISIT_BYTES);
        reader.set_deadline_ns(deadline_ns);
        let mut mono = crate::platform::clock::MonoClock::new();
        let started_ns = mono.now();
        let mut bytes = Vec::new();
        // The walk clock is monotonic, the same domain as
        // the collector deadline: a wall clock would compare
        // nonsense against it.
        let mut clock = || mono.now();
        let mut complete = false;
        loop {
            match reader.read_into(&mut bytes, 65536, &mut clock) {
                Ok(read) => match read.outcome {
                    IterOutcome::Eof => {
                        complete = true;
                        break;
                    }
                    IterOutcome::More => {
                        if read.bytes == 0 {
                            break;
                        }
                    }
                    IterOutcome::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    IterOutcome::VisitBound | IterOutcome::Deadline => break,
                },
                Err(_) => return failed,
            }
            if bytes.len() as u64 >= BUFFERS_SCAN_MAX_VISIT_BYTES {
                break;
            }
        }
        drop(file);
        let mut rows = Vec::new();
        let mut dropped_lines = 0u64;
        for line in bytes.split(|b| *b == b'\n') {
            if line.is_empty() {
                continue;
            }
            if rows.len() >= BUFFERS_SCAN_MAX_LINES {
                dropped_lines += 1;
                continue;
            }
            match parse_scan_line(line) {
                Some(row) => rows.push(row),
                None => dropped_lines += 1,
            }
        }
        // The scan counters are userspace-owned: exactly one
        // of them advances per scan, so a failed snapshot
        // read degrades (partial grading) instead of
        // silently agreeing.
        let slot = if complete {
            BF_CNT_ITER_RUNS as u32
        } else {
            BF_CNT_ITER_TRUNCATED as u32
        };
        let current = read_array_u64(&session.bpf, "mv_bf_counts", slot).unwrap_or(0);
        write_array_u64(
            &mut session.bpf,
            "mv_bf_counts",
            slot,
            current.saturating_add(1),
        );
        BuffersScan {
            ok: true,
            complete,
            rows,
            dropped_lines,
            started_ns,
            completed_ns: crate::platform::clock::MonoClock::new().now(),
        }
    }
}

impl Default for NativeBuffers {
    fn default() -> Self {
        Self::new()
    }
}

impl BuffersKernel for NativeBuffers {
    fn prepare(&mut self, control: &[u8]) -> OpOut {
        if self.session.is_some() {
            return refused("buffers already open");
        }
        if self.elf.len() < 64 || self.elf[0..4] != [0x7f, b'E', b'L', b'F'] {
            return refused("buffers open/load unavailable");
        }
        let mut loader = EbpfLoader::new();
        let live_btf = Btf::from_sys_fs().ok();
        loader.btf(live_btf.as_ref());
        let mut bpf = match loader.load(&self.elf) {
            Ok(bpf) => bpf,
            Err(_) => return refused("buffers open/load unavailable"),
        };
        for (name, want_type, want_key, want_value, want_max) in EXPECTED_BF_MAPS {
            let geometry = live_geometry(&bpf, name);
            if geometry != Some((want_type, want_key, want_value, want_max)) {
                return refused("buffers map geometry");
            }
        }
        let offsets = match self.member_offsets() {
            Ok(offsets) => offsets,
            Err(reason) => return refused(&reason),
        };
        for (slot, offset) in offsets.iter().enumerate() {
            if !write_array_u64(&mut bpf, "mv_bf_offs", slot as u32, *offset)
                || read_array_u64(&bpf, "mv_bf_offs", slot as u32) != Some(*offset)
            {
                return refused("buffers offsets unavailable");
            }
        }
        let consumer = match bpf.map("mv_buffers") {
            Some(map) => match open_consumer(map, "mv_buffers") {
                Ok(consumer) => consumer,
                Err(_) => return refused("buffers open/load unavailable"),
            },
            None => return refused("buffers open/load unavailable"),
        };
        let session = NativeSession {
            bpf,
            consumer,
            links: Vec::new(),
        };
        for index in 0..BUFFERS_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_bf_counts", index as u32) {
                Some(0) => {}
                _ => return refused("buffers initial counters unavailable"),
            }
        }
        self.session = Some(session);
        self.control(control)
    }

    fn attach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("buffers not open");
        };
        if !session.links.is_empty() {
            return refused("buffers attach failed");
        }
        let live_btf = match Btf::from_sys_fs() {
            Ok(btf) => btf,
            Err(_) => return refused("buffers attach failed"),
        };
        for spec in buffers_attach_specs() {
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
                    .is_some_and(|typed| typed.load().is_ok()),
            };
            if !loaded {
                Self::detach_links(session);
                return refused("buffers attach failed");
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
                    .map(|id| BuffersLink::Enter {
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
                    .map(|id| BuffersLink::Exit {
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
                    .map(|id| BuffersLink::Tracepoint {
                        program: spec.program.clone(),
                        id,
                    }),
            };
            match link {
                Some(link) => session.links.push(link),
                None => {
                    Self::detach_links(session);
                    return refused("buffers attach failed");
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
            return refused("buffers control unavailable");
        };
        if value.len() != BUFFERS_CONTROL_LEN {
            return refused("buffers control unavailable");
        }
        let mut block = [0u8; BUFFERS_CONTROL_LEN];
        block.copy_from_slice(value);
        if !write_array_bytes(&mut session.bpf, "mv_bf_control", 0, block) {
            return refused("buffers control write/readback failed");
        }
        match read_array_bytes::<BUFFERS_CONTROL_LEN>(&session.bpf, "mv_bf_control", 0) {
            Some(actual) if actual == block => OpOut {
                ok: true,
                message: String::new(),
            },
            _ => refused("buffers control write/readback failed"),
        }
    }

    fn poll(&mut self, timeout_ms: i64) -> BuffersPoll {
        let Some(session) = self.session.as_mut() else {
            return BuffersPoll {
                ok: false,
                data: Vec::new(),
            };
        };
        let wait = u64::from(timeout_ms.clamp(0, u32::MAX as i64) as u32);
        let deadline = Instant::now() + Duration::from_millis(wait);
        loop {
            if let Some(item) = session.consumer.next() {
                return BuffersPoll {
                    ok: true,
                    data: item.to_vec(),
                };
            }
            if Instant::now() >= deadline {
                return BuffersPoll {
                    ok: true,
                    data: Vec::new(),
                };
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn counters(&mut self) -> BuffersCounters {
        let Some(session) = self.session.as_mut() else {
            return BuffersCounters {
                ok: false,
                values: Vec::new(),
            };
        };
        let mut values = Vec::with_capacity(BUFFERS_NATIVE_COUNTERS);
        for index in 0..BUFFERS_NATIVE_COUNTERS {
            match read_array_u64(&session.bpf, "mv_bf_counts", index as u32) {
                Some(value) => values.push(value),
                None => {
                    return BuffersCounters {
                        ok: false,
                        values: Vec::new(),
                    };
                }
            }
        }
        BuffersCounters { ok: true, values }
    }

    fn scan(&mut self) -> BuffersScan {
        let Some(session) = self.session.as_mut() else {
            return BuffersScan {
                ok: false,
                complete: false,
                rows: Vec::new(),
                dropped_lines: 0,
                started_ns: 0,
                completed_ns: 0,
            };
        };
        Self::scan_live(session, None)
    }

    fn scan_bounded(&mut self, deadline_ns: u64) -> BuffersScan {
        let Some(session) = self.session.as_mut() else {
            return BuffersScan {
                ok: false,
                complete: false,
                rows: Vec::new(),
                dropped_lines: 0,
                started_ns: 0,
                completed_ns: 0,
            };
        };
        Self::scan_live(session, Some(deadline_ns))
    }

    fn detach(&mut self) -> OpOut {
        let Some(session) = self.session.as_mut() else {
            return refused("buffers not open");
        };
        if Self::detach_links(session) {
            OpOut {
                ok: true,
                message: String::new(),
            }
        } else {
            refused("buffers detach failed")
        }
    }

    fn close(&mut self) -> OpOut {
        if self.session.take().is_none() {
            return refused("buffers not open");
        }
        self.elf.clear();
        OpOut {
            ok: true,
            message: String::new(),
        }
    }
}

/// Fixture buffers source: scripted records, counters, and scans.
///
/// `poll` serves each scripted record once (in order) as wire
/// bytes, then idles; `counters` serves the scripted vector;
/// `scan` serves one scripted scan per call, then an empty
/// complete scan. Control writes validate the length only.
/// Relative fixtures rebase scripted timestamps onto the
/// installed control block, so scripted joins stay exact under
/// any scripted clock. Mirrors the dma fixture one channel over.
pub struct FixtureBuffers {
    /// Scripted records in serve order.
    records: Vec<Bf>,
    /// Scripted counters.
    counters: Vec<u64>,
    /// Scripted scans in serve order.
    scans: Vec<BuffersScan>,
    /// True once prepared.
    open: bool,
    /// True when records carry control-relative times.
    relative: bool,
    /// Installed control start.
    base_ns: u64,
}

impl FixtureBuffers {
    /// Script one record/counter/scan outcome.
    pub fn new(records: Vec<Bf>, counters: Vec<u64>, scans: Vec<BuffersScan>) -> Self {
        Self {
            records,
            counters,
            scans,
            open: false,
            relative: false,
            base_ns: 0,
        }
    }

    /// Scripted snapshots left unconsumed.
    #[cfg(test)]
    pub(crate) fn unconsumed_snapshot_count(&self) -> usize {
        self.scans.len()
    }

    /// Script records with entry/exit as offsets from the
    /// admission-open control start.
    pub fn new_relative(records: Vec<Bf>, counters: Vec<u64>, scans: Vec<BuffersScan>) -> Self {
        Self {
            records,
            counters,
            scans,
            open: false,
            relative: true,
            base_ns: 0,
        }
    }

    /// Rebase one scripted record onto the installed control.
    /// A scripted entry of zero is the unknown-entry marker,
    /// not offset zero: it survives rebasing as unknown.
    fn rebase(&self, record: &Bf) -> Bf {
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

impl BuffersKernel for FixtureBuffers {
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
        if self.open && value.len() == BUFFERS_CONTROL_LEN {
            let mut open = [0u8; 8];
            open.copy_from_slice(&value[24..32]);
            if u64::from_le_bytes(open) != 0 {
                let mut base = [0u8; 8];
                base.copy_from_slice(&value[8..16]);
                self.base_ns = u64::from_le_bytes(base);
            }
        }
        OpOut {
            ok: self.open && value.len() == BUFFERS_CONTROL_LEN,
            message: String::new(),
        }
    }

    fn poll(&mut self, _timeout_ms: i64) -> BuffersPoll {
        if !self.open {
            return BuffersPoll {
                ok: false,
                data: Vec::new(),
            };
        }
        match self.records.first().copied() {
            Some(record) => {
                self.records.remove(0);
                let record = self.rebase(&record);
                BuffersPoll {
                    ok: true,
                    data: memveil_ebpf_common::encode_bf(&record).to_vec(),
                }
            }
            None => BuffersPoll {
                ok: true,
                data: Vec::new(),
            },
        }
    }

    fn counters(&mut self) -> BuffersCounters {
        BuffersCounters {
            ok: self.open,
            values: self.counters.clone(),
        }
    }

    fn scan(&mut self) -> BuffersScan {
        if !self.open {
            return BuffersScan {
                ok: false,
                complete: false,
                rows: Vec::new(),
                dropped_lines: 0,
                started_ns: 0,
                completed_ns: 0,
            };
        }
        if self.scans.is_empty() {
            return BuffersScan {
                ok: true,
                complete: true,
                rows: Vec::new(),
                dropped_lines: 0,
                started_ns: 0,
                completed_ns: 0,
            };
        }
        self.scans.remove(0)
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

/// One parsed snapshot row: `BUF ino size tag gen tok`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ScanRow {
    /// Dmabuf file identity.
    pub ino: u64,
    /// Live size in bytes.
    pub size: u64,
    /// Heap tag: 1 system, 0 other.
    pub tag: u16,
    /// Minted generation (0 when the birth was never observed).
    pub generation: u64,
    /// Minted object token (0 when the birth was never observed).
    pub token: u64,
}

/// Parse one snapshot line under the frozen text grammar v1.
/// Total: any malformed line (wrong field count, non-decimal
/// numbers, unknown tag, overflow) yields `None`, never a panic.
pub fn parse_scan_line(line: &[u8]) -> Option<ScanRow> {
    let mut fields = line.split(|b| *b == b' ');
    let head = fields.next()?;
    if head != b"BUF" {
        return None;
    }
    let ino = parse_dec(fields.next()?)?;
    let size = parse_dec(fields.next()?)?;
    let tag = match fields.next()? {
        b"system" => 1,
        b"other" => 0,
        _ => return None,
    };
    let generation = parse_dec(fields.next()?)?;
    let token = parse_dec(fields.next()?)?;
    if fields.next().is_some() {
        return None;
    }
    if ino == 0 {
        return None;
    }
    Some(ScanRow {
        ino,
        size,
        tag,
        generation,
        token,
    })
}

/// Parse one decimal u64: nonempty ASCII digits, no sign,
/// no whitespace, checked against overflow.
fn parse_dec(field: &[u8]) -> Option<u64> {
    if field.is_empty() || field.len() > 20 {
        return None;
    }
    let mut value = 0u64;
    for b in field {
        if !b.is_ascii_digit() {
            return None;
        }
        value = value.checked_mul(10)?.checked_add(u64::from(*b - b'0'))?;
    }
    Some(value)
}

/// One retained buffers capture: buffer events plus edge
/// events plus snapshot scans with loss evidence.
#[derive(Debug, Clone, Default)]
pub struct BuffersCapture {
    /// Retained buffer events in ring order.
    pub buffers: Vec<BufferObservation>,
    /// Retained edge events in ring order.
    pub edges: Vec<EdgeObservation>,
    /// Retained successful scans in run order.
    pub scans: Vec<BuffersScan>,
    /// Ingest ordinals consumed so far.
    pub drained: u64,
    /// Undecodable or over-retention records counted, never silent.
    pub invalid_records: u64,
    /// True once any loss is evidenced.
    pub transport_loss: bool,
    /// True when a buffer-row update took the
    /// generation-overlap fallback (sticky overlap bit).
    pub overlap_fallback: bool,
}

impl BuffersCapture {
    /// An empty capture.
    pub fn new() -> Self {
        Self::default()
    }

    /// Ingest one raw ring record: decode, stamp the
    /// capture epoch, and retain, or count the loss.
    pub fn consume(&mut self, raw: &[u8], epoch: u64) -> Consumed {
        let ordinal = self.drained;
        let Some(observation) = decode_buffer_observation(raw, ordinal) else {
            self.invalid_records += 1;
            self.transport_loss = true;
            return Consumed::Invalid;
        };
        self.drained += 1;
        if self.buffers.len() + self.edges.len() >= BUFFERS_MAX_RETAINED {
            self.invalid_records += 1;
            self.transport_loss = true;
            return Consumed::Capped;
        }
        match observation {
            BuffersObservation::Buffer(mut obs) => {
                obs.epoch = epoch;
                self.buffers.push(obs);
            }
            BuffersObservation::Edge(mut obs) => {
                obs.epoch = epoch;
                self.edges.push(obs);
            }
        }
        Consumed::Observation
    }

    /// Retain one snapshot scan: failed scans evidence
    /// transport loss (partial grading) and are never
    /// retained; scans with dropped lines are retained but
    /// resolve whole-scan UNKNOWN at the ledger (C29),
    /// never window loss.
    pub fn push_scan(&mut self, scan: BuffersScan) {
        if !scan.ok {
            self.transport_loss = true;
            return;
        }
        self.scans.push(scan);
    }

    /// Fold one counter snapshot into loss evidence: any
    /// drop, exhaustion, identity failure, or overflow bit
    /// (including the overlap bit) is transport loss.
    /// Quarantined emissions, filtered NULL completions,
    /// unlinked uses, edge exhaustion, and scan
    /// completions/truncations are accounted outcomes the
    /// ledger grades, not loss: edge exhaustion feeds the
    /// ledger's downgrade rule through its own flag, so
    /// folding it here would void the window the rule is
    /// supposed to grade.
    pub fn fold_counters(&mut self, counters: &BuffersCounters) {
        if !counters.ok || counters.values.len() != BUFFERS_NATIVE_COUNTERS {
            self.transport_loss = true;
            return;
        }
        let v = &counters.values;
        if v[BF_CNT_RING_DROPS] != 0
            || v[BF_CNT_OPERATION_EXHAUSTION] != 0
            || v[BF_CNT_BUFFER_EXHAUSTION] != 0
            || v[BF_CNT_TOKEN_EXHAUSTION] != 0
            || v[BF_CNT_IDENTITY_FAILURE] != 0
            || v[BF_CNT_NESTING_EXHAUSTION] != 0
            || v[BF_CNT_OVERFLOW] != 0
        {
            self.transport_loss = true;
        }
        if v[BF_CNT_OVERFLOW] & (1u64 << BF_OVERFLOW_OVERLAP_BIT) != 0 {
            self.overlap_fallback = true;
        }
    }
}

/// One buffers close health grade.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BuffersCloseHealth {
    /// Both control writes verified.
    pub control_ok: bool,
    /// Drain settled with reconciled counts.
    pub drain_ok: bool,
    /// Detach and close verified.
    pub detach_ok: bool,
}

impl BuffersCloseHealth {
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

/// Build one `heap-dmabuf-objects` coverage row over the buffers
/// observation window.
pub fn build_buffers_coverage(
    profile_id: &str,
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
    capture: &BuffersCapture,
    close: &BuffersCloseHealth,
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
    let (status, reason) = if lossy {
        ("partial", "quarantined")
    } else {
        ("available", "none")
    };
    let detail = if lossy {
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
        source_id: BUFFERS_SOURCE_ID.to_string(),
        capability: BUFFERS_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: BUFFERS_SUBJECT_ID.to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: BUFFERS_NAMESPACE.to_string(),
        phase: BUFFERS_PHASE.to_string(),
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
                status: settled.to_string(),
                loss: settled_loss,
            },
            ChannelQuality {
                status: "complete_for_scope".to_string(),
                loss: Some(0),
            },
            ChannelQuality {
                status: "complete_for_scope".to_string(),
                loss: Some(0),
            },
            ChannelQuality {
                status: settled.to_string(),
                loss: settled_loss,
            },
        ],
    }
}

/// Build an unavailable `heap-dmabuf-objects` coverage row: unwritten
/// facts stay visible as quarantined, never a silent skip.
pub fn build_unavailable_buffers_coverage(
    profile_id: &str,
    platform_cell: &str,
    window_start_ns: u64,
    window_end_ns: u64,
) -> CoverageSource {
    CoverageSource {
        source_id: BUFFERS_SOURCE_ID.to_string(),
        capability: BUFFERS_CAPABILITY.to_string(),
        profile_id: profile_id.to_string(),
        subject_id: BUFFERS_SUBJECT_ID.to_string(),
        platform_cell: platform_cell.to_string(),
        address_namespace: BUFFERS_NAMESPACE.to_string(),
        phase: BUFFERS_PHASE.to_string(),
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
    use memveil_ebpf_common::encode_bf;
    use memveil_ebpf_common::{
        MV_BF_SLOT_ATTACH_DMABUF, MV_BF_SLOT_FSDATA, MV_BF_SLOT_HEAP_FD, MV_BF_SLOT_SIZE,
    };

    fn sample_buffer() -> Bf {
        Bf {
            kind: MV_BF_EXPORT,
            heap_tag: 1,
            flags: 0,
            seq: 3,
            entry_ns: 100,
            exit_ns: 100,
            token: 7,
            ino: 12345,
            generation: 1,
            aux: 0,
            result: 0,
        }
    }

    fn sample_edge() -> Bf {
        Bf {
            kind: MV_BF_MAP,
            heap_tag: 1,
            flags: 0,
            seq: 4,
            entry_ns: 200,
            exit_ns: 200,
            token: 11,
            ino: 12345,
            generation: 1,
            aux: 0,
            result: 0,
        }
    }

    /// Member with its bit size and byte offset on the common kernels.
    type Member = (&'static str, &'static str, u32, u32);
    const MEMBERS: [Member; MV_BF_OFFSETS] = [
        ("task_struct", "start_boottime", 64, 1592),
        ("dma_buf", "file", 64, 8),
        ("dma_buf", "exp_name", 64, 64),
        ("file", "f_inode", 64, 32),
        ("inode", "i_ino", 64, 64),
        ("dentry", "d_fsdata", 64, 120),
        ("dma_buf_attachment", "dmabuf", 64, 0),
        ("dma_heap_allocation_data", "fd", 32, 8),
        ("dma_buf", "size", 64, 0),
    ];

    /// Minimal BTF with these members, one or more per struct.
    fn members_btf(members: &[Member]) -> Vec<u8> {
        let mut strings = vec![0u8];
        let mut name = |text: &str| {
            let at = strings.len() as u32;
            strings.extend_from_slice(text.as_bytes());
            strings.push(0);
            at
        };
        let mut types: Vec<u32> = Vec::new();
        types.extend([name("unsigned int"), 1 << 24, 4, 32]);
        types.extend([name("long unsigned int"), 1 << 24, 8, 64]);
        let mut owners: Vec<&str> = members.iter().map(|m| m.0).collect();
        owners.sort_unstable();
        owners.dedup();
        for owner in owners {
            let own: Vec<_> = members.iter().filter(|m| m.0 == owner).collect();
            types.extend([name(owner), (4 << 24) | own.len() as u32, 4096]);
            for (_, member, bits, byte) in own {
                types.extend([name(member), bits / 32, byte * 8]);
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
    fn every_member_is_read_where_the_running_kernel_has_it() {
        let common = [1592, 8, 64, 32, 64, 120, 0, 8, 0];
        assert_eq!(resolve_buffers_offsets(&members_btf(&MEMBERS)), Ok(common));
        // Each member moves alone, to a place that is no other member's.
        for (slot, to) in (0..MV_BF_OFFSETS).zip([1600, 16, 72, 40, 72, 136, 24, 12, 56]) {
            let mut members = MEMBERS;
            members[slot].3 = to;
            let mut want = common;
            want[slot] = u64::from(to);
            assert_eq!(
                resolve_buffers_offsets(&members_btf(&members)),
                Ok(want),
                "{}",
                MEMBERS[slot].1
            );
        }
        // The slots that the probe reads by name.
        for (slot, member) in [
            (MV_BF_SLOT_FSDATA, "d_fsdata"),
            (MV_BF_SLOT_ATTACH_DMABUF, "dmabuf"),
            (MV_BF_SLOT_HEAP_FD, "fd"),
            (MV_BF_SLOT_SIZE, "size"),
        ] {
            assert_eq!(MEMBER_NEEDS[slot as usize].member, member);
        }
    }

    #[test]
    fn live_type_data_has_every_member() {
        let Ok(data) = std::fs::read(VMLINUX_BTF) else {
            eprintln!("SKIP live_type_data_has_every_member: host BTF missing");
            return;
        };
        resolve_buffers_offsets(&data).expect("live members resolve");
    }

    #[test]
    fn a_refused_member_is_named() {
        for (slot, (owner, member, bits, _)) in MEMBERS.into_iter().enumerate() {
            let mut gone = MEMBERS;
            gone[slot].1 = "other";
            let mut resized = MEMBERS;
            resized[slot].2 = 96 - bits;
            let mut odd = MEMBERS;
            odd[slot].3 += 2;
            for (members, what) in [
                (gone, "not found".to_string()),
                (resized, format!("size {}", 96 - bits)),
                (odd, "offset unusable".to_string()),
            ] {
                let refusal = resolve_buffers_offsets(&members_btf(&members)).unwrap_err();
                assert_eq!(
                    (refusal.unknown, refusal.reason),
                    (
                        false,
                        format!("buffers offsets unavailable: {owner}.{member} {what}")
                    )
                );
            }
        }
        // Unreadable type data is no verdict about the kernel.
        for data in [&[][..], &[0u8; 64]] {
            assert!(resolve_buffers_offsets(data).unwrap_err().unknown);
        }
    }

    #[test]
    fn declared_charge_matches_frozen_formula() {
        // The map-set aggregate accounting rule applied to the
        // buffers map set: the per-CPU sequence contributes its
        // key bytes to the shared charge and its value bytes
        // per CPU; every other entry charges key+value, and
        // the ring charges its capacity.
        let mut nonpercpu: u64 = 0;
        let mut percpu_per_cpu: u64 = 0;
        for (name, map_type, key, value, max) in EXPECTED_BF_MAPS {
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
        assert_eq!(EXPECTED_BF_MAPS.len(), 10);
        assert_eq!(nonpercpu, BUFFERS_MAPS_NONPERCPU);
        assert_eq!(nonpercpu, 9339284);
        assert_eq!(percpu_per_cpu, BUFFERS_PERCPU_BYTES_PER_CPU);
        assert_eq!(percpu_per_cpu, 8);
    }

    #[test]
    fn all_loader_fit_totals_eight_channels() {
        // The §9 budget anchor: the all-loader fit total is the
        // frozen whole, and the buffers share recomputes from
        // the expected geometry above (never a restated literal).
        let mut nonpercpu: u64 = 0;
        let mut percpu_per_cpu: u64 = 0;
        for (_, map_type, key, value, max) in EXPECTED_BF_MAPS {
            let (key, value, max) = (u64::from(key), u64::from(value), u64::from(max));
            if map_type == BPF_MAP_TYPE_RINGBUF {
                nonpercpu += max;
            } else if map_type == BPF_MAP_TYPE_PERCPU_ARRAY {
                nonpercpu += max * key;
                percpu_per_cpu += max * value;
            } else {
                nonpercpu += max * (key + value);
            }
        }
        assert_eq!(nonpercpu, BUFFERS_MAPS_NONPERCPU);
        assert_eq!(percpu_per_cpu, BUFFERS_PERCPU_BYTES_PER_CPU);
        use crate::capture::budget::BudgetLoader as B;
        let guest = [
            B::Ordinary,
            B::Journal,
            B::Lifetimes,
            B::Dma,
            B::Buffers,
            B::DirectMap,
        ];
        let sum = |of: fn(&B) -> u64| guest.iter().map(of).sum::<u64>();
        assert_eq!(ALL_LOADERS_MAPS_NONPERCPU, sum(|b| b.declared_nonpercpu()));
        assert_eq!(
            ALL_LOADERS_PERCPU_BYTES_PER_CPU,
            sum(|b| b.declared_percpu())
        );
        // At two CPUs the whole fits under the ceiling with margin.
        let at_two = ALL_LOADERS_MAPS_NONPERCPU + 2 * ALL_LOADERS_PERCPU_BYTES_PER_CPU;
        assert_eq!(at_two, 114866872);
    }

    #[test]
    fn probe_source_agrees_with_geometry() {
        // The producer's expected maps, programs, and counter
        // indices name the probe's own tables: drift fails here.
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let probe = std::fs::read_to_string(root.join("crates/ebpf/src/bin/shared_buffers.rs"))
            .expect("probe source reads");
        for (name, _, _, _, _) in EXPECTED_BF_MAPS {
            assert!(probe.contains(&format!("\"{name}\"")), "probe names {name}");
        }
        for spec in buffers_attach_specs() {
            assert!(
                probe.contains(&format!("pub fn {}", spec.program)),
                "probe defines {}",
                spec.program
            );
        }
        assert!(
            probe.contains(&format!(
                "pub unsafe extern \"C\" fn {BUFFERS_ITER_PROGRAM}"
            )),
            "probe defines the raw iterator"
        );
    }

    #[test]
    fn embedded_object_parses_with_frozen_inventory() {
        // Offline loadable-shape proof (no kernel needed):
        // the embedded object parses, carries the fourteen
        // frozen programs and ten frozen maps, and keeps
        // BTF for the verifier.
        let bytes =
            crate::platform::runtime::embedded_object("buffers").expect("buffers object embedded");
        assert!(
            check_buffers_object_geometry(bytes),
            "buffers geometry gates"
        );
        let object = aya_obj::Object::parse(bytes).expect("object parses");
        assert_eq!(object.programs.len(), 14);
        assert_eq!(object.maps.len(), EXPECTED_BF_MAPS.len());
        assert!(object.btf.is_some(), "object keeps BTF");
    }

    #[test]
    fn attach_order_exits_first_iterator_last() {
        // Exits attach before entries globally: no entry
        // can strand an operation its exit never sees.
        // Tracepoints follow fentry/fexit; the iterator is
        // not a spec (it loads through its own loader last).
        let specs = buffers_attach_specs();
        assert_eq!(specs.len(), 13);
        let programs: Vec<&str> = specs.iter().map(|spec| spec.program.as_str()).collect();
        assert_eq!(
            programs,
            vec![
                "mv_bf_ioctl_exit",
                "mv_bf_mmap_exit",
                "mv_bf_release_exit",
                "mv_bf_map_exit",
                "mv_bf_unmap_exit",
                "mv_bf_attach_exit",
                "mv_bf_ioctl_enter",
                "mv_bf_detach_enter",
                "mv_tp_export",
                "mv_tp_fd",
                "mv_tp_get",
                "mv_tp_put",
                "mv_tp_dyn_attach",
            ]
        );
        let kinds: Vec<AttachKind> = specs.iter().map(|spec| spec.kind).collect();
        assert!(kinds.iter().take(6).all(|kind| *kind == AttachKind::FExit));
        assert!(
            kinds
                .iter()
                .skip(6)
                .take(2)
                .all(|kind| *kind == AttachKind::FEntry)
        );
        assert!(
            kinds
                .iter()
                .skip(8)
                .all(|kind| *kind == AttachKind::Tracepoint)
        );
        assert_eq!(BUFFERS_ITER_PROGRAM, "mv_bf_iter");
        assert_eq!(BUFFERS_ITER_TARGET, "dmabuf");
    }

    #[test]
    fn probe_source_pins() {
        // The loader contract pins probe source markers:
        // the channel marker, the counter order, the
        // quarantined-on-bound rule, and the ACTIVE hold rule.
        let root = env!("CARGO_MANIFEST_DIR");
        let path = format!("{root}/crates/ebpf/src/bin/shared_buffers.rs");
        let probe = std::fs::read_to_string(&path).expect("probe source reads");
        assert!(probe.contains("memveil-channel:buffers"));
        for (name, index) in [
            ("MV_BF_ENTRIES", 0),
            ("MV_BF_EXITS", 1),
            ("MV_BF_MATCHED", 2),
            ("MV_BF_UNMATCHED", 3),
            ("MV_BF_EMITTED", 4),
            ("MV_BF_RING_DROPS", 5),
            ("MV_BF_OP_EXHAUSTION", 6),
            ("MV_BF_BUF_EXHAUSTION", 7),
            ("MV_BF_TOKEN_EXHAUSTION", 8),
            ("MV_BF_IDENTITY_FAILURE", 9),
            ("MV_BF_NESTING_EXHAUSTION", 10),
            ("MV_BF_OVERFLOW", 11),
            ("MV_BF_ACTIVE", 12),
            ("MV_BF_NEXT_TOKEN", 13),
            ("MV_BF_QUARANTINED", 14),
            ("MV_BF_NULL_COMPLETION", 15),
            ("MV_BF_UNLINKED_USE", 16),
            ("MV_BF_EDGE_EXHAUSTION", 17),
            ("MV_BF_ITER_RUNS", 18),
            ("MV_BF_ITER_TRUNCATED", 19),
        ] {
            assert!(
                probe.contains(&format!("{name}: u32 = {index}")),
                "probe pins {name} at {index}"
            );
        }
        // The pending key is (tid, ino): 16 bytes, tid first.
        assert!(probe.contains("struct BfPendingKey"));
        // Single-timestamp sites emit with entry == exit at
        // the call site, never through the pairing frame.
        assert!(probe.contains("entry_ns: now"));
        assert!(probe.contains("exit_ns: now"));
        // Buffer identity reads through the shared usability
        // predicates on every build.
        assert!(probe.contains("mv_lt_birth_offset_usable"));
        assert!(probe.contains("mv_bf_offset_usable"));
        // Each slot past the identity five is read in the one
        // function that needs that member, and nowhere else.
        for (function, slot) in [
            ("mv_dentry_ino", "MV_BF_SLOT_FSDATA"),
            ("mv_attach_db", "MV_BF_SLOT_ATTACH_DMABUF"),
            ("mv_ioctl_exit", "MV_BF_SLOT_HEAP_FD"),
            ("mv_bf_iter", "MV_BF_SLOT_SIZE"),
        ] {
            let (_, rest) = probe
                .split_once(&format!("fn {function}("))
                .expect("probe function");
            let (body, _) = rest.split_once("\n}\n").expect("function end");
            let read = format!("mv_off({slot}, ");
            assert!(body.contains(&read), "{function} reads {slot}");
            assert_eq!(probe.matches(&read).count(), 1, "{slot} has one reader");
        }
        // The iterator stamps identity from the buffer
        // table through the frozen text grammar.
        assert!(probe.contains("iter/dmabuf"));
        assert!(probe.contains("bpf_seq_write"));
    }

    #[test]
    fn decode_splits_buffers_and_edges() {
        let buffer =
            decode_buffer_observation(&encode_bf(&sample_buffer()), 0).expect("buffer decodes");
        match buffer {
            BuffersObservation::Buffer(obs) => {
                assert_eq!((obs.token, obs.generation), (7, 1));
                assert_eq!(obs.ino, 12345);
                assert_eq!(obs.heap_tag, 1);
            }
            BuffersObservation::Edge(_) => panic!("buffer kind decodes as edge"),
        }
        let edge = decode_buffer_observation(&encode_bf(&sample_edge()), 1).expect("edge decodes");
        match edge {
            BuffersObservation::Edge(obs) => {
                assert_eq!(obs.token, 11);
                assert_eq!(obs.ino, 12345);
            }
            BuffersObservation::Buffer(_) => panic!("edge kind decodes as buffer"),
        }
        // Short bytes normalize to None: the caller counts
        // them as loss.
        assert!(decode_buffer_observation(&[0u8; 10], 2).is_none());
    }

    #[test]
    fn capture_consumes_and_folds() {
        let mut capture = BuffersCapture::new();
        assert_eq!(
            capture.consume(&encode_bf(&sample_buffer()), 7),
            Consumed::Observation
        );
        assert_eq!(
            capture.consume(&encode_bf(&sample_edge()), 7),
            Consumed::Observation
        );
        assert_eq!(capture.buffers.len(), 1);
        assert_eq!(capture.edges.len(), 1);
        assert_eq!(capture.drained, 2);
        assert_eq!(capture.buffers[0].epoch, 7);
        assert!(!capture.transport_loss);
        assert_eq!(capture.consume(&[0u8; 10], 7), Consumed::Invalid);
        assert!(capture.transport_loss);
        // Counter folds: drops, exhaustion, identity
        // failure, and overflow (including the overlap
        // bit) are all transport loss.
        let mut clean = BuffersCapture::new();
        clean.fold_counters(&BuffersCounters {
            ok: true,
            values: vec![0u64; BUFFERS_NATIVE_COUNTERS],
        });
        assert!(!clean.transport_loss);
        for index in [
            BF_CNT_RING_DROPS,
            BF_CNT_OPERATION_EXHAUSTION,
            BF_CNT_BUFFER_EXHAUSTION,
            BF_CNT_TOKEN_EXHAUSTION,
            BF_CNT_IDENTITY_FAILURE,
            BF_CNT_NESTING_EXHAUSTION,
            BF_CNT_OVERFLOW,
        ] {
            let mut lossy = BuffersCapture::new();
            let mut values = vec![0u64; BUFFERS_NATIVE_COUNTERS];
            values[index] = 1;
            lossy.fold_counters(&BuffersCounters { ok: true, values });
            assert!(lossy.transport_loss, "counter {index} folds to loss");
        }
        // Quarantined emissions, filtered NULL completions,
        // unlinked uses, edge exhaustion, and scan
        // completions/truncations are accounted outcomes,
        // not loss.
        for index in [
            BF_CNT_QUARANTINED,
            BF_CNT_NULL_COMPLETION,
            BF_CNT_UNLINKED_USE,
            BF_CNT_EDGE_EXHAUSTION,
            BF_CNT_ITER_RUNS,
            BF_CNT_ITER_TRUNCATED,
        ] {
            let mut accounted = BuffersCapture::new();
            let mut values = vec![0u64; BUFFERS_NATIVE_COUNTERS];
            values[index] = 1;
            accounted.fold_counters(&BuffersCounters { ok: true, values });
            assert!(!accounted.transport_loss, "counter {index} is not loss");
        }
        // Edge exhaustion alone is producible without loss:
        // the ledger's downgrade rule grades it through its
        // own flag. Any other loss bit beside it still voids.
        let mut values = vec![0u64; BUFFERS_NATIVE_COUNTERS];
        values[BF_CNT_EDGE_EXHAUSTION] = 3;
        let mut exhausted = BuffersCapture::new();
        exhausted.fold_counters(&BuffersCounters {
            ok: true,
            values: values.clone(),
        });
        assert!(!exhausted.transport_loss);
        values[BF_CNT_RING_DROPS] = 1;
        let mut voided = BuffersCapture::new();
        voided.fold_counters(&BuffersCounters { ok: true, values });
        assert!(voided.transport_loss);
        // The sticky overlap bit latches the fallback flag
        // beside the loss it folds into.
        let mut values = vec![0u64; BUFFERS_NATIVE_COUNTERS];
        values[BF_CNT_OVERFLOW] = 1u64 << BF_OVERFLOW_OVERLAP_BIT;
        let mut overlapped = BuffersCapture::new();
        overlapped.fold_counters(&BuffersCounters { ok: true, values });
        assert!(overlapped.transport_loss);
        assert!(overlapped.overlap_fallback);
        // Failed scans evidence loss and are never retained.
        let mut scans = BuffersCapture::new();
        scans.push_scan(BuffersScan {
            ok: false,
            complete: false,
            rows: Vec::new(),
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        });
        assert!(scans.transport_loss);
        assert!(scans.scans.is_empty());
        // Dropped lines resolve whole-scan UNKNOWN at the
        // ledger (C29), never window loss.
        let mut dropped = BuffersCapture::new();
        dropped.push_scan(BuffersScan {
            ok: true,
            complete: true,
            rows: Vec::new(),
            dropped_lines: 2,
            started_ns: 0,
            completed_ns: 0,
        });
        assert!(!dropped.transport_loss);
        assert_eq!(dropped.scans.len(), 1);
    }

    #[test]
    fn coverage_grades_close_and_loss() {
        let capture = BuffersCapture::new();
        let clean =
            build_buffers_coverage("p", "cell", 1, 2, &capture, &BuffersCloseHealth::clean());
        assert_eq!(clean.status, "available");
        assert_eq!(clean.reason, "none");
        assert_eq!(clean.source_id, "heap-dmabuf-objects");
        assert_eq!(clean.capability, "shared-buffers");
        assert_eq!(clean.subject_id, "guest-kernel-allocator");
        let mut lossy_capture = BuffersCapture::new();
        lossy_capture.transport_loss = true;
        let partial = build_buffers_coverage(
            "p",
            "cell",
            1,
            2,
            &lossy_capture,
            &BuffersCloseHealth::clean(),
        );
        assert_eq!(partial.status, "partial");
        assert_eq!(partial.reason, "quarantined");
        let failed = BuffersCloseHealth {
            control_ok: true,
            drain_ok: false,
            detach_ok: true,
        };
        let unsettled = build_buffers_coverage("p", "cell", 1, 2, &capture, &failed);
        assert_eq!(unsettled.status, "partial");
        let unavailable = build_unavailable_buffers_coverage("p", "cell", 1, 2);
        assert_eq!(unavailable.status, "unavailable");
    }

    #[test]
    fn tracepoint_fields_parse_and_gate_offsets() {
        let export = "name: dma_buf_export\nID: 1667\nformat:\n\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\tfield:__data_loc char[] exp_name;\toffset:8;\tsize:4;\tsigned:0;\n\tfield:size_t size;\toffset:16;\tsize:8;\tsigned:0;\n\tfield:ino_t ino;\toffset:24;\tsize:8;\tsigned:0;\n";
        let fields = parse_tracepoint_fields(export);
        for (name, offset) in expected_tp_fields("dma_buf_export") {
            assert!(
                fields.iter().any(|(n, o)| n == name && o == offset),
                "export carries {name}@{offset}"
            );
        }
        // Drifted offsets refuse.
        let drifted = export.replace("offset:24;", "offset:32;");
        let fields = parse_tracepoint_fields(&drifted);
        assert!(
            !expected_tp_fields("dma_buf_export")
                .iter()
                .all(|(name, offset)| fields.iter().any(|(n, o)| n == name && o == offset)),
            "drifted ino refuses"
        );
        // Malformed bodies parse total (skip, never panic).
        assert!(parse_tracepoint_fields("").is_empty());
        assert!(parse_tracepoint_fields("field:;\nfield: x;\n").is_empty());
        // Oracle-only detach gates presence, not contents.
        assert!(expected_tp_fields("dma_buf_detach").is_empty());
        // Absent roots read absent, never error.
        assert!(!buffers_heap_present("/nonexistent-root-xyz"));
        assert_eq!(
            check_buffers_tracepoints("/nonexistent-root-xyz"),
            Err("event dma_buf_export not found".to_string())
        );
        assert!(!buffers_iter_target_present(b""));
        assert!(!buffers_iter_target_present(b"short"));
    }

    #[test]
    fn a_missing_or_moved_event_field_is_named() {
        let tmp =
            crate::platform::test_support::TestDir::create("memveil-events").expect("mkdtemp");
        let root = tmp.path().to_str().expect("utf-8 path").to_string();
        let write = |event: &str, fields: &[(&str, u64)]| {
            let dir = format!("{root}/sys/kernel/tracing/events/dma_buf/{event}");
            std::fs::create_dir_all(&dir).expect("event directory");
            let body: String = fields
                .iter()
                .map(|(name, at)| format!("\tfield:u64 {name};\toffset:{at};\tsize:8;\n"))
                .collect();
            std::fs::write(format!("{dir}/format"), body).expect("event format");
        };
        for event in BUFFERS_TRACEPOINT_EVENTS {
            let before = check_buffers_tracepoints(&root);
            assert_eq!(before, Err(format!("event {event} not found")));
            write(event, expected_tp_fields(event));
        }
        assert_eq!(check_buffers_tracepoints(&root), Ok(()));
        write("dma_buf_put", &[("exp_name", 8), ("size", 16), ("ino", 32)]);
        assert_eq!(
            check_buffers_tracepoints(&root),
            Err("event dma_buf_put has field ino at byte 32, not 24".to_string())
        );
        write("dma_buf_put", &[("exp_name", 8), ("ino", 24)]);
        assert_eq!(
            check_buffers_tracepoints(&root),
            Err("event dma_buf_put has no field size".to_string())
        );
    }

    #[test]
    fn scan_lines_parse_totally() {
        let row = parse_scan_line(b"BUF 12345 8192 system 1 7").expect("valid line parses");
        assert_eq!(row.ino, 12345);
        assert_eq!(row.size, 8192);
        assert_eq!(row.tag, 1);
        assert_eq!((row.generation, row.token), (1, 7));
        let other = parse_scan_line(b"BUF 9 4096 other 0 0").expect("other parses");
        assert_eq!(other.tag, 0);
        // The iterator emits fixed-width 20-digit fields;
        // leading zeros parse to the same values.
        let wide = parse_scan_line(b"BUF 00000000000000001234 00000000000000008192 system 00000000000000000001 00000000000000000007")
            .expect("fixed-width line parses");
        assert_eq!(
            (wide.ino, wide.size, wide.generation, wide.token),
            (1234, 8192, 1, 7)
        );
        for bad in [
            b"".as_slice(),
            b"BUF",
            b"BUF 1 2 system 3",
            b"BUF 1 2 system 3 4 5",
            b"buf 1 2 system 3 4",
            b"BUF 0 2 system 3 4",
            b"BUF 1 2 heap 3 4",
            b"BUF 1 2 System 3 4",
            b"BUF x 2 system 3 4",
            b"BUF 1 2 system -1 4",
            b"BUF 1 2 system 3 4 ",
            b" BUF 1 2 system 3 4",
            b"BUF 18446744073709551616 2 system 3 4",
        ] {
            assert!(parse_scan_line(bad).is_none(), "malformed line refuses");
        }
    }
}
