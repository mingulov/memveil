//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil shared-buffers BPF object: the dma_buf event producer plus the
//! dmabuf snapshot iterator and their maps, built for bpfel-unknown-none.
//!
//! Fourteen programs over thirteen sites. The event family observes
//! shared-origin heap buffers over `dma_heap_ioctl` (fentry/fexit pair, the
//! only paired site), `dma_buf_mmap_internal`, `dma_buf_release`,
//! `dma_buf_map_attachment`, `dma_buf_unmap_attachment`,
//! `dma_buf_dynamic_attach` (fexit-only; the inner attach all paths
//! funnel through, static and dynamic alike), `dma_buf_detach`
//! (fentry-only), and the `dma_buf_export`,
//! `dma_buf_fd`, `dma_buf_get`, `dma_buf_put`, `dma_buf_dynamic_attach`
//! tracepoints. The snapshot family is the `iter/dmabuf` program walking
//! the kernel dmabuf list. Exits emit MVBF v1 records on `mv_buffers`.
//!
//! Pairing keys stay in kernel maps. Buffer identity reads through the
//! host-resolved `mv_bf_offs` table (birth, `dma_buf.file`,
//! `dma_buf.exp_name`, `file.f_inode`, `inode.i_ino`, `dentry.d_fsdata`,
//! `dma_buf_attachment.dmabuf`, `dma_heap_allocation_data.fd`,
//! `dma_buf.size`); the probe refuses
//! pairing when the table is missing or unreasonable. The bin carries its
//! own birth leg (slot 0) and shares nothing with any other probe's
//! pairing key. Pending dynamic-attach enrichment is probe-internal and
//! never crosses the ring.
//!
//! Emission bans: NO_ADDRESSES (no pointer, address, or offset crosses the
//! ring — the ring carries tokens, generations, ino identities, counts,
//! timestamps, sizes, and boolean results only), NO_FRAMES (no stack reads
//! at all), NO_TASK_NAMES (task identity stays a transient map key),
//! NO_DEVICE_NAMES (devices are opaque in-probe state that never crosses
//! the ring).
//!
//! Verifier shape: the hooks are thin stubs over BPF subprograms
//! (`#[inline(never)]`), mirroring the dma object: counting, key build,
//! poisoning, entry retain, and each exit transition verify once under
//! their own budget. Subprogram boundaries carry scalars and borrowed
//! pointers only.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::{
        bpf_get_current_pid_tgid, bpf_ktime_get_ns, bpf_probe_read_kernel,
        bpf_probe_read_kernel_buf, bpf_probe_read_user, generated::bpf_get_current_task,
    },
    macros::{fentry, fexit, map, tracepoint},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext, TracePointContext},
    EbpfContext as _,
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;

use crate::common::{
    count_cas, count_fetch_add, count_or, func_arg_cnt, slot_load, slot_store,
};
use memveil_ebpf_common::{
    BfOp, MV_BF_ATTACH, MV_BF_DETACH, MV_BF_EXPORT, MV_BF_FD_INSTALL,
    MV_BF_FLAG_ATTACH_DYNAMIC, MV_BF_FLAG_PRE_EXISTING, MV_BF_GET, MV_BF_IOCTL_ALLOC, MV_BF_MAP,
    MV_BF_MMAP, MV_BF_PUT, MV_BF_RELEASE, MV_BF_TAG_SYSTEM, MV_BF_UNMAP,
    mv_bf_offset_usable, mv_lt_birth_offset_usable, MV_BF_OFFSETS, MV_BF_OFF_MAX,
    MV_BF_SLOT_ATTACH_DMABUF, MV_BF_SLOT_FSDATA, MV_BF_SLOT_HEAP_FD, MV_BF_SLOT_SIZE,
};

/// MVBF wire magic (`MVBF` in ASCII, little-endian bytes).
const MV_BF_MAGIC: u32 = 0x4642_564D;
/// Fixed MVBF wire record length in bytes.
const MV_BF_LEN: usize = 72;
/// Wire field offsets, matching the ebpf-common table.
const MV_BF_OFF_MAGIC: usize = 0;
/// Wire version field offset.
const MV_BF_OFF_VERSION: usize = 4;
/// Wire kind field offset.
const MV_BF_OFF_KIND: usize = 6;
/// Wire heap-tag field offset.
const MV_BF_OFF_HEAP_TAG: usize = 8;
/// Wire flags field offset.
const MV_BF_OFF_FLAGS: usize = 10;
/// Wire sequence field offset.
const MV_BF_OFF_SEQ: usize = 12;
/// Wire entry timestamp field offset.
const MV_BF_OFF_ENTRY_NS: usize = 20;
/// Wire exit timestamp field offset.
const MV_BF_OFF_EXIT_NS: usize = 28;
/// Wire token field offset.
const MV_BF_OFF_TOKEN: usize = 36;
/// Wire ino field offset.
const MV_BF_OFF_INO: usize = 44;
/// Wire generation field offset.
const MV_BF_OFF_GENERATION: usize = 52;
/// Wire aux (fd) field offset.
const MV_BF_OFF_AUX: usize = 60;
/// Wire result field offset.
const MV_BF_OFF_RESULT: usize = 64;
/// Layout check: the trailing reserved word ends the record.
const _: () = assert!(MV_BF_OFF_RESULT + 4 + 4 == MV_BF_LEN);

/// Buffer row states: live, released, pre-existing.
const MV_BF_STATE_LIVE: u16 = 1;
/// Released row state.
const MV_BF_STATE_RELEASED: u16 = 2;
/// Pre-existing row state.
const MV_BF_STATE_PRE_EXISTING: u16 = 3;
/// Edge row states: attached, detached.
const MV_BF_EDGE_ATTACHED: u8 = 1;
/// Detached edge state.
const MV_BF_EDGE_DETACHED: u8 = 2;

/// Outstanding operations retained across task stacks.
const MV_BF_OPERATION_CAPACITY: u64 = 4096;
/// Tracked nesting depths per task.
const MV_BF_NESTING_CAPACITY: u64 = 8;
/// Buffers ring capacity in bytes.
const MV_BF_RING_BYTES: u32 = 8388608;
/// Highest assignable token; the final u64 is exhaustion.
const MV_BF_TOKEN_MAX: u64 = u64::MAX - 1;
/// Export-name compare bound in bytes (`system` plus NUL plus slack).
const MV_BF_EXP_CMP_MAX: usize = 16;
/// Tracepoint `__data_loc` read cap in bytes.
const MV_BF_TP_READ_CAP: u32 = 512;
/// `system` exporter name with NUL terminator.
const MV_BF_SYSTEM_NAME: [u8; 7] = *b"system\0";

/// Counter indices: entries.
const MV_BF_ENTRIES: u32 = 0;
/// Exit observations.
const MV_BF_EXITS: u32 = 1;
/// Matched exits.
const MV_BF_MATCHED: u32 = 2;
/// Unmatched exits.
const MV_BF_UNMATCHED: u32 = 3;
/// Emitted records.
const MV_BF_EMITTED: u32 = 4;
/// Ring reserve failures.
const MV_BF_RING_DROPS: u32 = 5;
/// Operation budget exhaustion.
const MV_BF_OP_EXHAUSTION: u32 = 6;
/// Buffer-table budget exhaustion.
const MV_BF_BUF_EXHAUSTION: u32 = 7;
/// Token space exhaustion.
const MV_BF_TOKEN_EXHAUSTION: u32 = 8;
/// Task identity read failures.
const MV_BF_IDENTITY_FAILURE: u32 = 9;
/// Nesting budget exhaustion.
const MV_BF_NESTING_EXHAUSTION: u32 = 10;
/// Sticky overflow bits.
const MV_BF_OVERFLOW: u32 = 11;
/// Currently retained operations.
const MV_BF_ACTIVE: u32 = 12;
/// Last assigned token.
const MV_BF_NEXT_TOKEN: u32 = 13;
/// Quarantined records emitted.
const MV_BF_QUARANTINED: u32 = 14;
/// Filtered NULL completions.
const MV_BF_NULL_COMPLETION: u32 = 15;
/// Unattributable edge-use observations.
const MV_BF_UNLINKED_USE: u32 = 16;
/// Edge/pending-table budget exhaustion.
const MV_BF_EDGE_EXHAUSTION: u32 = 17;
/// Completed snapshot scans (userspace-owned: the producer
/// increments after each scan; the probe never touches it).
const MV_BF_ITER_RUNS: u32 = 18;
/// Truncated snapshot scans (userspace-owned, likewise).
const MV_BF_ITER_TRUNCATED: u32 = 19;
/// Layout check: the counter table carries the frozen twenty.
const _: () = assert!(MV_BF_ITER_TRUNCATED + 1 == 20);
/// Scan counters are adjacent (userspace writes both).
const _: () = assert!(MV_BF_ITER_RUNS + 1 == MV_BF_ITER_TRUNCATED);
/// Sticky overflow bit: a buffer-row update took the
/// generation-overlap fallback (bounded lock acquire
/// failed, row untouched). Bits 0-14 keep their
/// counter-wrap meaning.
const MV_BF_OVERLAP_BIT: u32 = 15;
/// Bounded spin-bit acquire tries (same shape as the
/// checked-increment CAS loop).
const MV_BF_LOCK_RETRIES: u32 = 16;
/// Expected traced-function argument counts, verified live
/// per firing.
const MV_BF_ARGC_IOCTL: i64 = 3;
/// Mmap/detach/map argc.
const MV_BF_ARGC_TWO: i64 = 2;
/// Release argc (one dentry argument).
const MV_BF_ARGC_ONE: i64 = 1;
/// Unmap argc.
const MV_BF_ARGC_THREE: i64 = 3;
/// Dynamic-attach argc (`db`, `dev`, `ops`, `priv`).
const MV_BF_ARGC_FOUR: i64 = 4;

/// Tracepoint fixed-field offsets (7.2.13 formats, verified
/// by admission against live tracefs before attach).
/// No `common_pid` offset: the kernel leaves it unpopulated
/// on the BPF tracepoint path, so the pending key reads the
/// calling task from the helper on both legs.
/// Export-name `__data_loc` on export/fd/get/put.
const MV_BF_TP_EXP: usize = 8;
/// Size field on every dma_buf tracepoint.
const MV_BF_TP_SIZE: usize = 16;
/// Ino field on every dma_buf tracepoint.
const MV_BF_TP_INO: usize = 24;
/// Fd field on fd/get tracepoints.
const MV_BF_TP_FD: usize = 32;
/// Dynamic flag on dynamic-attach.
const MV_BF_TP_IS_DYNAMIC: usize = 40;

/// UAPI `dma_heap_allocation_data` layout: `len` at 0 (u64),
/// `fd` at 8 (u32), `fd_flags` at 12 (u32). `len` is the head
/// of the userspace ABI; `fd` comes from `mv_bf_offs`.
const MV_BF_ALLOC_LEN_OFF: u64 = 0;

/// Pairing key: transient task identity plus epoch and depth.
/// Internal map key only; never enters the wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct BfKey {
    /// Current task pointer (transient).
    task: u64,
    /// Task birth timestamp (transient, slot 0).
    birth: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Nesting depth; zero for the task row.
    depth: u32,
    /// Reserved, always zero.
    reserved: u32,
}

/// Per-task pairing state.
#[repr(C)]
#[derive(Clone, Copy)]
struct BfTask {
    /// Current nesting depth.
    depth: u64,
    /// Nonzero once pairing is unavailable.
    poisoned: u64,
}

/// Per-buffer identity and lifecycle state (40 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
struct BfBuf {
    /// Opaque object token.
    token: u64,
    /// Reuse generation (exports-after-release mint anew).
    generation: u64,
    /// Authoritative size from export args.
    size_bytes: u64,
    /// Heap tag: 0 unknown/other, 1 system.
    heap_tag: u16,
    /// Status: 1 live, 2 released, 3 pre-existing.
    state: u16,
    /// Diagnostic attachment count (never a verdict input).
    attach_count: u32,
    /// Cross-CPU spin bit: 0 free, 1 held.
    spin: u8,
    /// Tail alignment, always zero.
    pad: [u8; 7],
}

/// Per-attachment edge state (32 bytes). In-kernel only;
/// the attachment pointer key never crosses the ring.
#[repr(C)]
#[derive(Clone, Copy)]
struct BfEdge {
    /// Opaque edge token minted at attach.
    edge_token: u64,
    /// Bound object token.
    obj_token: u64,
    /// Bound object generation.
    obj_gen: u64,
    /// Pending-consumed dynamic flag.
    is_dynamic: u8,
    /// Status: 1 attached, 2 detached.
    state: u8,
    /// Tail alignment, always zero.
    pad: [u8; 6],
}

/// Pending dynamic-attach enrichment key: the calling task
/// plus the dmabuf identity. In-kernel only.
#[repr(C)]
#[derive(Clone, Copy)]
struct BfPendingKey {
    /// Calling task id (low 32 of pid_tgid on both legs).
    tid: u64,
    /// Dmabuf file identity.
    ino: u64,
}

/// Pending dynamic-attach enrichment value.
#[repr(C)]
#[derive(Clone, Copy)]
struct BfPending {
    /// Dynamic flag carried from the tracepoint.
    is_dynamic: u8,
    /// Tail alignment, always zero.
    pad: [u8; 7],
}

/// Admission control block, written by the host with readback.
#[repr(C)]
#[derive(Clone, Copy)]
struct BfControl {
    /// Capture admission epoch; zero disables.
    epoch: u64,
    /// Admission start; entries before it stay unretained.
    start_ns: u64,
    /// Admission end (informational; close is explicit).
    end_ns: u64,
    /// Nonzero while entry admission is open.
    open: u64,
    /// Nonzero while observation runs.
    observe: u64,
    /// Reserved, always zero.
    reserved: u64,
}

#[map(name = "mv_bf_tasks")]
static MV_BF_TASKS: HashMap<BfKey, BfTask> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_bf_ops")]
static MV_BF_OPS: HashMap<BfKey, BfOp> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_bf_control")]
static MV_BF_CONTROL: Array<BfControl> = Array::with_max_entries(1, 0);

#[map(name = "mv_bf_counts")]
static MV_BF_COUNTS: Array<u64> = Array::with_max_entries(20, 0);

#[map(name = "mv_bf_sequence")]
static MV_BF_SEQUENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "mv_bf_bufs")]
static MV_BF_BUFS: HashMap<u64, BfBuf> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_bf_edges")]
static MV_BF_EDGES: HashMap<u64, BfEdge> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_bf_pending")]
static MV_BF_PENDING: HashMap<BfPendingKey, BfPending> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_buffers")]
static MV_BUFFERS: RingBuf = RingBuf::with_byte_size(MV_BF_RING_BYTES, 0);

/// Host-resolved member byte offsets: `task_struct.start_boottime`,
/// `dma_buf.file`, `dma_buf.exp_name`, `file.f_inode`, `inode.i_ino`,
/// `dentry.d_fsdata`, `dma_buf_attachment.dmabuf`,
/// `dma_heap_allocation_data.fd`, `dma_buf.size`.
#[map(name = "mv_bf_offs")]
static MV_BF_OFFS: Array<u64> = Array::with_max_entries(MV_BF_OFFSETS as u32, 0);

/// Set the sticky overflow bit for one counter.
#[inline(never)]
fn mv_overflow(index: u32) {
    if let Some(bits) = MV_BF_COUNTS.get_ptr_mut(MV_BF_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << index) };
    }
}

/// Checked saturating increment: 1 with the new value in `out` on
/// success, 0 at the ceiling, on contention, or when the slot is
/// missing. Same 16-retry CAS shape as the dma object.
#[inline(never)]
fn mv_increment(index: u32, ceiling: u64, out: &mut u64) -> u64 {
    let slot = match MV_BF_COUNTS.get_ptr_mut(index) {
        Some(slot) => slot,
        None => return 0,
    };
    let mut old = unsafe { *slot };
    for _ in 0..16 {
        if old >= ceiling {
            return 0;
        }
        let seen = unsafe { count_cas(slot, old, old + 1) };
        if seen == old {
            *out = old + 1;
            return 1;
        }
        old = seen;
    }
    0
}

/// Unbounded increment with sticky overflow on wrap.
#[inline(never)]
fn mv_count(index: u32) {
    let mut next = 0u64;
    if mv_increment(index, u64::MAX, &mut next) == 0 {
        mv_overflow(index);
    }
}

/// Release one retained operation.
#[inline(never)]
fn mv_release() {
    if let Some(slot) = MV_BF_COUNTS.get_ptr_mut(MV_BF_ACTIVE) {
        unsafe { count_fetch_add(slot, u64::MAX) };
    }
}

/// Persist generation-overlap uncertainty: the bounded
/// lock acquire failed, so the update did not apply. The
/// sticky bit folds into transport loss on the host.
/// Contention fires only when two exports race on one
/// `ino` inside the retry window; no staged workload
/// contends a row, so this arm carries its evidence
/// (sticky bit plus the bounded userspace provenance
/// item) without a live firing.
#[inline(never)]
fn mv_overlap() {
    if let Some(bits) = MV_BF_COUNTS.get_ptr_mut(MV_BF_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << MV_BF_OVERLAP_BIT) };
    }
}

/// Acquire one buffer row's spin bit with a bounded
/// compare-and-swap: 1 on success, 0 when the bit stays
/// held past the bound. The (spin, pad) tail reads and
/// swaps as one u64, so the acquire observes a consistent
/// word (free is exactly 0, held is exactly 1).
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`.
#[inline(never)]
unsafe fn mv_buf_lock(row: *mut BfBuf) -> u64 {
    let word = unsafe { core::ptr::addr_of_mut!((*row).spin) as *mut u64 };
    for _ in 0..MV_BF_LOCK_RETRIES {
        let seen = unsafe { slot_load(word) };
        if seen != 0 {
            continue;
        }
        if unsafe { count_cas(word, seen, 1) } == seen {
            return 1;
        }
    }
    0
}

/// Release one buffer row's spin bit. The caller holds the
/// bit, so no contender can fail the swap.
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`, with the spin bit held by this firing.
#[inline(never)]
unsafe fn mv_buf_unlock(row: *mut BfBuf) {
    let word = unsafe { core::ptr::addr_of_mut!((*row).spin) as *mut u64 };
    unsafe { slot_store(word, 0) };
}

/// Build the pairing key for the current task into `out` (1), or
/// refuse pairing (0).
#[inline(never)]
fn mv_key(epoch: u64, out: &mut BfKey) -> u64 {
    // The task address as a plain number: adding a run-time
    // offset to the typed task pointer is refused by older
    // verifiers (6.12), so the birth read goes through the helper.
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let off = match MV_BF_OFFS.get_ptr(0) {
        Some(slot) => unsafe { *slot },
        None => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return 0;
        }
    };
    if !mv_lt_birth_offset_usable(off) {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let birth = unsafe { bpf_probe_read_kernel(task.wrapping_add(off) as *const u64) };
    match birth {
        Ok(birth) => {
            *out = BfKey {
                task,
                birth,
                epoch,
                depth: 0,
                reserved: 0,
            };
            1
        }
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            0
        }
    }
}

/// True while no identity read has failed on this object lifetime.
#[inline(never)]
fn mv_identity_healthy() -> bool {
    match MV_BF_COUNTS.get_ptr(MV_BF_IDENTITY_FAILURE) {
        Some(slot) => unsafe { *slot == 0 },
        None => false,
    }
}

/// Load one resolved offset into `out` (1), or refuse (0) when
/// the slot is missing or unusable under its shared rule.
#[inline(never)]
fn mv_off(slot: u32, out: &mut u64) -> u64 {
    let off = match MV_BF_OFFS.get_ptr(slot) {
        Some(off) => unsafe { *off },
        None => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return 0;
        }
    };
    if !mv_bf_offset_usable(slot, off) {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    *out = off;
    1
}

/// Load the five identity offsets into `out` (1), or refuse (0).
#[inline(never)]
fn mv_offs(out: &mut [u64; 5]) -> u64 {
    for i in 0..5u32 {
        if mv_off(i, &mut out[i as usize]) == 0 {
            return 0;
        }
    }
    1
}

/// True when the 7-byte buffer spells `system` with NUL.
#[inline(always)]
fn mv_is_system(name: &[u8; MV_BF_EXP_CMP_MAX]) -> bool {
    name[0] == MV_BF_SYSTEM_NAME[0]
        && name[1] == MV_BF_SYSTEM_NAME[1]
        && name[2] == MV_BF_SYSTEM_NAME[2]
        && name[3] == MV_BF_SYSTEM_NAME[3]
        && name[4] == MV_BF_SYSTEM_NAME[4]
        && name[5] == MV_BF_SYSTEM_NAME[5]
        && name[6] == 0
}

/// Read the exporter name through a kernel `exp_name` pointer
/// and map it to a heap tag: 1 for `system`, else 0. Any read
/// failure maps to 0 (unknown), never a drop.
#[inline(never)]
fn mv_tag_from_ptr(exp_name: u64) -> u16 {
    if exp_name == 0 {
        return 0;
    }
    let mut name = [0u8; MV_BF_EXP_CMP_MAX];
    let dst = &mut name[..];
    if unsafe { bpf_probe_read_kernel_buf(exp_name as *const u8, dst) }.is_err() {
        return 0;
    }
    if mv_is_system(&name) { 1 } else { 0 }
}

/// Read (`ino`, `tag`) through the `db -> file -> inode -> ino`
/// chain plus the `exp_name` compare: 1 with both outputs set,
/// 0 when any link fails. `offs` carries the five resolved slots.
#[inline(never)]
fn mv_db_ino_tag(db: u64, offs: &[u64; 5], ino_out: &mut u64, tag_out: &mut u16) -> u64 {
    if db == 0 {
        return 0;
    }
    // The range bound sits inline beside each use: the
    // verifier cannot carry mv_offs' cross-call usability
    // proof to BTF-base pointer math, and one fused check
    // over both slots does not bound either register.
    let o1 = offs[1];
    if o1 >= MV_BF_OFF_MAX {
        return 0;
    }
    let file = match unsafe {
        bpf_probe_read_kernel((db as *const u8).add(o1 as usize) as *const u64)
    } {
        Ok(file) if file != 0 => file,
        _ => return 0,
    };
    let o2 = offs[2];
    if o2 >= MV_BF_OFF_MAX {
        return 0;
    }
    let exp_name = match unsafe {
        bpf_probe_read_kernel((db as *const u8).add(o2 as usize) as *const u64)
    } {
        Ok(exp_name) => exp_name,
        Err(_) => return 0,
    };
    let inode = match unsafe {
        bpf_probe_read_kernel((file as *const u8).add(offs[3] as usize) as *const u64)
    } {
        Ok(inode) if inode != 0 => inode,
        _ => return 0,
    };
    let ino = match unsafe {
        bpf_probe_read_kernel((inode as *const u8).add(offs[4] as usize) as *const u64)
    } {
        Ok(ino) if ino != 0 => ino,
        _ => return 0,
    };
    *ino_out = ino;
    *tag_out = mv_tag_from_ptr(exp_name);
    1
}

/// Read `ino` through a `file -> inode -> ino` chain (the mmap
/// file argument): 1 with the output set, 0 on any failure.
#[inline(never)]
fn mv_file_ino(file: u64, offs: &[u64; 5], ino_out: &mut u64) -> u64 {
    if file == 0 {
        return 0;
    }
    // Inline range bound (see mv_db_ino_tag): the BTF-base
    // add needs a same-frame proof.
    let o3 = offs[3];
    if o3 >= MV_BF_OFF_MAX {
        return 0;
    }
    let inode = match unsafe {
        bpf_probe_read_kernel((file as *const u8).add(o3 as usize) as *const u64)
    } {
        Ok(inode) if inode != 0 => inode,
        _ => return 0,
    };
    match unsafe {
        bpf_probe_read_kernel((inode as *const u8).add(offs[4] as usize) as *const u64)
    } {
        Ok(ino) if ino != 0 => {
            *ino_out = ino;
            1
        }
        _ => 0,
    }
}

/// Read `ino` through the `dentry -> d_fsdata -> file -> inode
/// -> ino` chain (the release dentry argument): 1 with the output
/// set, 0 on any failure. At release fexit `d_inode` is already
/// NULL, so `d_fsdata` (the dma_buf) is the only live first hop.
#[inline(never)]
fn mv_dentry_ino(dentry: u64, offs: &[u64; 5], ino_out: &mut u64) -> u64 {
    if dentry == 0 {
        return 0;
    }
    // Inline range bound (see mv_db_ino_tag).
    let mut off = 0u64;
    if mv_off(MV_BF_SLOT_FSDATA, &mut off) == 0 || off >= MV_BF_OFF_MAX {
        return 0;
    }
    let db = match unsafe {
        bpf_probe_read_kernel((dentry as *const u8).add(off as usize) as *const u64)
    } {
        Ok(db) if db != 0 => db,
        _ => return 0,
    };
    let mut tag = 0u16;
    mv_db_ino_tag(db, offs, ino_out, &mut tag)
}

/// Read the `dmabuf` field of one attachment: 1 with the output
/// set, 0 on failure.
#[inline(never)]
fn mv_attach_db(attach: u64, db_out: &mut u64) -> u64 {
    if attach == 0 {
        return 0;
    }
    // Inline range bound (see mv_db_ino_tag).
    let mut off = 0u64;
    if mv_off(MV_BF_SLOT_ATTACH_DMABUF, &mut off) == 0 || off >= MV_BF_OFF_MAX {
        return 0;
    }
    match unsafe { bpf_probe_read_kernel((attach as *const u8).add(off as usize) as *const u64) } {
        Ok(db) if db != 0 => {
            *db_out = db;
            1
        }
        _ => 0,
    }
}

/// Poison one task: pairing stays unavailable and every retained
/// operation for it is released without emission (the triggering
/// exhaustion counter is the visible record).
///
/// # Safety
///
/// `task` must be a live map-value pointer from `get_ptr_mut`, as
/// returned for `key` with depth zero.
#[inline(never)]
unsafe fn mv_poison(key: &mut BfKey, task: *mut BfTask) {
    unsafe { (*task).poisoned = 1 };
    for depth in 1..=MV_BF_NESTING_CAPACITY {
        key.depth = depth as u32;
        if MV_BF_OPS.get_ptr_mut(&*key).is_some() && MV_BF_OPS.remove(&*key).is_ok() {
            mv_release();
        }
    }
    key.depth = 0;
}

/// Joined export identity, threaded by pointer: BPF
/// subprograms take at most five arguments.
struct BfJoinOut {
    /// Joined or minted object token.
    token: u64,
    /// Joined or minted generation.
    generation: u64,
    /// Nonzero when the caller must mint a fresh token
    /// (cross-tag recycle).
    fresh: u64,
}

/// Join one present buffer row for an export: a re-export of a
/// released line mints `(token, gen+1)` on the same tag only; a
/// recycled `ino` with a different tag asks the caller for a
/// fresh token at gen 1; a live re-export joins unchanged.
/// 1 joined with the identity in `out`, 0 on lock contention
/// or exhaustion (overlap path: row untouched).
///
/// # Safety
///
/// `row` must be a live map-value pointer from `get_ptr_mut`,
/// and `out` must be a writable join struct.
#[inline(never)]
unsafe fn mv_buf_join_export(
    row: *mut BfBuf,
    size: u64,
    tag: u16,
    out: *mut BfJoinOut,
) -> u64 {
    if unsafe { mv_buf_lock(row) } == 0 {
        mv_overlap();
        return 0;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    let state = unsafe { (*row).state };
    let row_tag = unsafe { (*row).heap_tag };
    if state == MV_BF_STATE_RELEASED && row_tag == tag {
        if generation == u64::MAX {
            unsafe { mv_buf_unlock(row) };
            mv_count(MV_BF_BUF_EXHAUSTION);
            return 0;
        }
        unsafe {
            slot_store(
                core::ptr::addr_of_mut!((*row).generation),
                generation + 1,
            )
        };
        unsafe { (*row).size_bytes = size };
        unsafe { (*row).state = MV_BF_STATE_LIVE };
        unsafe { (*out).token = token };
        unsafe { (*out).generation = generation + 1 };
        unsafe { (*out).fresh = 0 };
        unsafe { mv_buf_unlock(row) };
        return 1;
    }
    if state == MV_BF_STATE_RELEASED {
        // Cross-tag recycle: the caller mints a fresh token
        // and overwrites this row under a second acquire.
        unsafe { (*out).fresh = 1 };
        unsafe { mv_buf_unlock(row) };
        return 1;
    }
    // Live or pre-existing re-export: join unchanged.
    unsafe { (*out).token = token };
    unsafe { (*out).generation = generation };
    unsafe { (*out).fresh = 0 };
    unsafe { mv_buf_unlock(row) };
    1
}

/// Mint one fresh buffer row under `ino` (insert or overwrite):
/// 1 with the identity in the outputs, 0 on token exhaustion.
/// `tag_state` packs the u16 tag (low) and u16 state (high) so
/// the subprogram stays within the five-argument budget.
#[inline(never)]
fn mv_buf_mint(
    ino: u64,
    size: u64,
    tag_state: u32,
    token_out: *mut u64,
    gen_out: *mut u64,
) -> u64 {
    let mut token = 0u64;
    if mv_increment(MV_BF_NEXT_TOKEN, MV_BF_TOKEN_MAX, &mut token) == 0 {
        mv_count(MV_BF_TOKEN_EXHAUSTION);
        return 0;
    }
    let row = BfBuf {
        token,
        generation: 1,
        size_bytes: size,
        heap_tag: tag_state as u16,
        state: (tag_state >> 16) as u16,
        attach_count: 0,
        spin: 0,
        pad: [0; 7],
    };
    // Insert-or-overwrite: fresh `ino` inserts, cross-tag
    // recycle overwrites the terminal row. A full map with
    // an absent key is the counted exhaustion case.
    if MV_BF_BUFS.insert(&ino, &row, 0).is_err() {
        mv_count(MV_BF_BUF_EXHAUSTION);
        return 0;
    }
    unsafe { *token_out = token };
    unsafe { *gen_out = 1 };
    1
}

/// Pack a (`tag`, `state`) pair for [`mv_buf_mint`].
#[inline(always)]
fn mv_tag_state(tag: u16, state: u16) -> u32 {
    (tag as u32) | ((state as u32) << 16)
}

/// Little-endian field writers over the wire record.
#[inline(always)]
fn put_u16(wire: &mut [u8; MV_BF_LEN], off: usize, value: u16) {
    wire[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u32 field writer.
#[inline(always)]
fn put_u32(wire: &mut [u8; MV_BF_LEN], off: usize, value: u32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u64 field writer.
#[inline(always)]
fn put_u64(wire: &mut [u8; MV_BF_LEN], off: usize, value: u64) {
    wire[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian i32 field writer (boolean results stay signed).
#[inline(always)]
fn put_i32(wire: &mut [u8; MV_BF_LEN], off: usize, value: i32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// One resolved emission, threaded by pointer: BPF
/// subprograms take at most five arguments, so every emit
/// path carries one stack struct instead of a scalar fan-out.
struct BfEmit {
    /// Wire kind.
    kind: u16,
    /// Wire heap tag.
    heap_tag: u16,
    /// Wire flags.
    flags: u16,
    /// Retained entry nanoseconds (0 when unmatched).
    entry_ns: u64,
    /// Exit nanoseconds.
    exit_ns: u64,
    /// Object token, edge token on kind 8, 0 unminted.
    token: u64,
    /// Dmabuf file identity (0 on kind 1 only).
    ino: u64,
    /// Reuse generation (0 exactly when token is 0).
    generation: u64,
    /// Fd on kinds 1 and 3, else 0.
    aux: u32,
    /// Boolean result: 0 success, -1 failed.
    result: i32,
    /// Nonzero when the emission counts quarantined.
    quarantine: u16,
}

/// Submit one resolved record; 1 on emission, 0 on ring
/// drop or sequence exhaustion.
#[inline(never)]
fn mv_submit(emit: *const BfEmit) -> u64 {
    let slot = match MV_BF_SEQUENCE.get_ptr_mut(0) {
        Some(slot) => slot,
        None => {
            mv_overflow(MV_BF_EXITS);
            return 0;
        }
    };
    let sequence = unsafe { *slot };
    if sequence == u64::MAX {
        mv_overflow(MV_BF_EXITS);
        return 0;
    }
    unsafe { *slot = sequence + 1 };
    let mut payload = [0u8; MV_BF_LEN];
    put_u32(&mut payload, MV_BF_OFF_MAGIC, MV_BF_MAGIC);
    put_u16(&mut payload, MV_BF_OFF_VERSION, 1);
    put_u16(&mut payload, MV_BF_OFF_KIND, unsafe { (*emit).kind });
    put_u16(
        &mut payload,
        MV_BF_OFF_HEAP_TAG,
        unsafe { (*emit).heap_tag },
    );
    put_u16(&mut payload, MV_BF_OFF_FLAGS, unsafe { (*emit).flags });
    put_u64(&mut payload, MV_BF_OFF_SEQ, sequence);
    put_u64(&mut payload, MV_BF_OFF_ENTRY_NS, unsafe {
        (*emit).entry_ns
    });
    put_u64(&mut payload, MV_BF_OFF_EXIT_NS, unsafe {
        (*emit).exit_ns
    });
    put_u64(&mut payload, MV_BF_OFF_TOKEN, unsafe { (*emit).token });
    put_u64(&mut payload, MV_BF_OFF_INO, unsafe { (*emit).ino });
    put_u64(&mut payload, MV_BF_OFF_GENERATION, unsafe {
        (*emit).generation
    });
    put_u32(&mut payload, MV_BF_OFF_AUX, unsafe { (*emit).aux });
    put_i32(&mut payload, MV_BF_OFF_RESULT, unsafe {
        (*emit).result
    });
    match MV_BUFFERS.reserve_bytes(MV_BF_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            wire.submit(0);
        }
        None => {
            mv_count(MV_BF_RING_DROPS);
            return 0;
        }
    }
    mv_count(MV_BF_EMITTED);
    if unsafe { (*emit).quarantine } != 0 {
        mv_count(MV_BF_QUARANTINED);
    }
    1
}

/// fentry on `dma_heap_ioctl`: bind (`cmd`, `len`) from the
/// userspace allocation struct and retain one ioctl operation.
#[inline(never)]
fn mv_ioctl_enter(cmd: u32, arg: u64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let mut active = 0u64;
    if mv_increment(MV_BF_ACTIVE, MV_BF_OPERATION_CAPACITY, &mut active) == 0 {
        mv_count(MV_BF_OP_EXHAUSTION);
        return;
    }
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        mv_release();
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let open = unsafe { (*control).open };
    let start_ns = unsafe { (*control).start_ns };
    let eligible = open != 0 && now >= start_ns;
    if eligible {
        mv_count(MV_BF_ENTRIES);
    }
    let mut key = BfKey {
        task: 0,
        birth: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
    };
    if mv_key(epoch, &mut key) == 0 {
        mv_release();
        return;
    }
    if !mv_identity_healthy() {
        mv_release();
        return;
    }
    if MV_BF_TASKS.get_ptr_mut(&key).is_none() {
        let empty = BfTask {
            depth: 0,
            poisoned: 0,
        };
        if MV_BF_TASKS
            .insert(&key, &empty, BPF_NOEXIST as u64)
            .is_err()
        {
            mv_count(MV_BF_OP_EXHAUSTION);
            mv_release();
            return;
        }
    }
    let task = match MV_BF_TASKS.get_ptr_mut(&key) {
        Some(task) => task,
        None => {
            mv_count(MV_BF_OP_EXHAUSTION);
            mv_release();
            return;
        }
    };
    if unsafe { (*task).poisoned } != 0 {
        mv_release();
        return;
    }
    let depth = unsafe { (*task).depth };
    if depth >= MV_BF_NESTING_CAPACITY {
        mv_count(MV_BF_NESTING_EXHAUSTION);
        unsafe { mv_poison(&mut key, task) };
        mv_release();
        return;
    }
    // Entry binds `len` from the userspace allocation struct
    // (UAPI-fixed layout); the ops value stores no user
    // pointer for later re-read, so this binding is the
    // sound one for the input leg.
    let len = match unsafe {
        bpf_probe_read_user((arg as *const u8).add(MV_BF_ALLOC_LEN_OFF as usize) as *const u64)
    } {
        Ok(len) => len,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            unsafe { mv_poison(&mut key, task) };
            mv_release();
            return;
        }
    };
    unsafe { (*task).depth = depth + 1 };
    key.depth = (depth + 1) as u32;
    let op = BfOp {
        kind: MV_BF_IOCTL_ALLOC as u32,
        cmd,
        len,
        entry_ns: now,
        heap_tag: 0,
        reserved: 0,
    };
    if MV_BF_OPS.insert(&key, &op, BPF_NOEXIST as u64).is_err() {
        mv_release();
        mv_count(MV_BF_OP_EXHAUSTION);
        unsafe { mv_poison(&mut key, task) };
    }
}

/// fexit on `dma_heap_ioctl`: match the retained operation and
/// emit one kind-1 row. The exit re-reads the same user struct
/// through the exit arguments to recover the `fd` result.
#[inline(never)]
fn mv_ioctl_exit(cmd: u32, arg: u64, ret: i64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    mv_count(MV_BF_EXITS);
    let mut key = BfKey {
        task: 0,
        birth: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
    };
    let mut matched = 0u64;
    let mut entry_ns = 0u64;
    let mut mismatch = 0u64;
    if mv_key(epoch, &mut key) != 0 {
        if let Some(task) = MV_BF_TASKS.get_ptr_mut(&key) {
            if unsafe { (*task).depth } != 0 {
                if !mv_identity_healthy() {
                    unsafe { mv_poison(&mut key, task) };
                }
                let poisoned = unsafe { (*task).poisoned };
                let depth = unsafe { (*task).depth };
                if poisoned == 0 && depth <= MV_BF_NESTING_CAPACITY {
                    key.depth = depth as u32;
                    if let Some(op) = MV_BF_OPS.get_ptr(&key) {
                        let op_kind = unsafe { (*op).kind };
                        let op_cmd = unsafe { (*op).cmd };
                        let op_entry = unsafe { (*op).entry_ns };
                        if op_kind == MV_BF_IOCTL_ALLOC as u32 && op_cmd == cmd && op_entry <= now
                        {
                            entry_ns = op_entry;
                            if MV_BF_OPS.remove(&key).is_ok() {
                                matched = 1;
                            } else {
                                mismatch = 1;
                                unsafe { mv_poison(&mut key, task) };
                            }
                        } else {
                            mismatch = 1;
                            unsafe { mv_poison(&mut key, task) };
                        }
                    }
                }
                key.depth = 0;
                unsafe { (*task).depth -= 1 };
                if unsafe { (*task).depth } == 0 {
                    let _ = MV_BF_TASKS.remove(&key);
                }
            }
        }
    }
    mv_count(if matched != 0 {
        MV_BF_MATCHED
    } else {
        MV_BF_UNMATCHED
    });
    // A delayed exit whose bound identity no longer matches
    // emits quarantined-on-bound and leaves the row untouched.
    let quarantine = if mismatch != 0 { 1 } else { 0 };
    let failed = ret < 0;
    // The output leg re-reads the user struct for the `fd`
    // result; an unreadable struct on a successful return
    // still emits with aux 0 (the join stays unlinked).
    let mut aux = 0u32;
    let mut fd_off = 0u64;
    if !failed && mv_off(MV_BF_SLOT_HEAP_FD, &mut fd_off) != 0 && fd_off < MV_BF_OFF_MAX {
        if let Ok(fd) =
            unsafe { bpf_probe_read_user((arg as *const u8).add(fd_off as usize) as *const u32) }
        {
            aux = fd;
        }
    }
    let emit = BfEmit {
        kind: MV_BF_IOCTL_ALLOC,
        heap_tag: 0,
        flags: 0,
        entry_ns,
        exit_ns: now,
        token: 0,
        ino: 0,
        generation: 0,
        aux,
        result: if failed { -1 } else { 0 },
        quarantine,
    };
    mv_submit(&emit);
    if matched != 0 {
        mv_release();
    }
}

/// fexit on `dma_buf_mmap_internal`: emit one kind-4 row.
/// The `file` argument yields `ino` through slots 3-4; the
/// tag joins from the buffer row (unknown when absent, and
/// the use-before-export case mints a pre-existing line).
#[inline(never)]
fn mv_mmap(file: u64, ret: i32) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return;
    }
    let mut ino = 0u64;
    if mv_file_ino(file, &offs, &mut ino) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let failed = ret != 0;
    let (token, generation, heap_tag, flags) = match MV_BF_BUFS.get_ptr(&ino) {
        Some(row) => {
            let pre = if unsafe { (*row).state } == MV_BF_STATE_PRE_EXISTING {
                MV_BF_FLAG_PRE_EXISTING
            } else {
                0
            };
            (
                unsafe { (*row).token },
                unsafe { (*row).generation },
                unsafe { (*row).heap_tag },
                pre,
            )
        }
        None => {
            // Use-before-export: mint a pre-existing line
            // with the unobserved-prior flag; size and tag
            // stay unknown, never zero or invented.
            let mut tok = 0u64;
            let mut gen = 0u64;
            if mv_buf_mint(ino, 0, mv_tag_state(0, MV_BF_STATE_PRE_EXISTING), &mut tok, &mut gen) == 0 {
                return;
            }
            (tok, gen, 0, MV_BF_FLAG_PRE_EXISTING)
        }
    };
    let emit = BfEmit {
        kind: MV_BF_MMAP,
        heap_tag,
        flags,
        entry_ns: now,
        exit_ns: now,
        token,
        ino,
        generation,
        aux: 0,
        result: if failed { -1 } else { 0 },
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// fexit on `dma_buf_release`: emit one kind-5 row. The
/// dentry argument yields `ino`; the tag joins from the
/// buffer row. Release on an unknown `ino` emits unminted
/// (userside leaves it unlinked, never a line).
#[inline(never)]
fn mv_release_buf(dentry: u64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return;
    }
    let mut ino = 0u64;
    if mv_dentry_ino(dentry, &offs, &mut ino) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let row = match MV_BF_BUFS.get_ptr_mut(&ino) {
        Some(row) => row,
        None => {
            // Release without export: unminted, never a line.
            let emit = BfEmit {
                kind: MV_BF_RELEASE,
                heap_tag: 0,
                flags: 0,
                entry_ns: now,
                exit_ns: now,
                token: 0,
                ino,
                generation: 0,
                aux: 0,
                result: 0,
                quarantine: 0,
            };
            mv_submit(&emit);
            return;
        }
    };
    if unsafe { mv_buf_lock(row) } == 0 {
        mv_overlap();
        let emit = BfEmit {
            kind: MV_BF_RELEASE,
            heap_tag: 0,
            flags: 0,
            entry_ns: 0,
            exit_ns: now,
            token: 0,
            ino,
            generation: 0,
            aux: 0,
            result: 0,
            quarantine: 1,
        };
        mv_submit(&emit);
        return;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { (*row).generation };
    let heap_tag = unsafe { (*row).heap_tag };
    let flags = if unsafe { (*row).state } == MV_BF_STATE_PRE_EXISTING {
        MV_BF_FLAG_PRE_EXISTING
    } else {
        0
    };
    unsafe { (*row).state = MV_BF_STATE_RELEASED };
    unsafe { mv_buf_unlock(row) };
    let emit = BfEmit {
        kind: MV_BF_RELEASE,
        heap_tag,
        flags,
        entry_ns: now,
        exit_ns: now,
        token,
        ino,
        generation,
        aux: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Read the exporter tag from a tracepoint `__data_loc` field:
/// 1 for `system`, else 0. Any failure maps to 0 (unknown).
#[inline(never)]
fn mv_tp_tag(ctx: &TracePointContext, loc_off: usize) -> u16 {
    let loc = match unsafe { ctx.read_at::<u32>(loc_off) } {
        Ok(loc) => loc,
        Err(_) => return 0,
    };
    let off = loc & 0xFFFF;
    let dlen = (loc >> 16) & 0xFFFF;
    // Only a 7-byte name can spell `system\0`; every other
    // length maps to unknown without a read.
    if dlen != 7 {
        return 0;
    }
    if off + 7 > MV_BF_TP_READ_CAP {
        return 0;
    }
    let mut name = [0u8; MV_BF_EXP_CMP_MAX];
    let src = unsafe { (ctx.as_ptr() as *const u8).add(off as usize) };
    let dst = &mut name[..7];
    if unsafe { bpf_probe_read_kernel_buf(src, dst) }.is_err() {
        return 0;
    }
    if mv_is_system(&name) { 1 } else { 0 }
}

/// Consume the pending dynamic-attach enrichment for (`tid`,
/// `ino`): the stored `is_dynamic` value (1 dynamic, 0
/// static), 0 when no entry is present. The tracepoint
/// fires on both the static and the dynamic path and
/// carries the flag as data, so presence alone never
/// proves dynamic. Consuming deletes the entry.
#[inline(never)]
fn mv_pending_consume(tid: u64, ino: u64) -> u64 {
    let key = BfPendingKey { tid, ino };
    let dynamic = match MV_BF_PENDING.get_ptr(&key) {
        Some(entry) => unsafe { (*entry).is_dynamic },
        None => return 0,
    };
    let _ = MV_BF_PENDING.remove(&key);
    if dynamic != 0 { 1 } else { 0 }
}

/// True when a kernel pointer return is a failure: NULL or
/// the `ERR_PTR` range (`-4095..-1`, the kernel's
/// `MAX_ERRNO` band). The two pointer-returning sites
/// (attach, map) both read through this predicate; the
/// two integer-returning sites keep their own exact
/// predicates (`dma_heap_ioctl` fails on `ret < 0` over
/// its long return, `dma_buf_mmap_internal` fails on
/// `ret != 0` over its 0-or-negative-errno int return),
/// so all four fexit return predicates in this probe
/// classify the full failure range of their site.
#[inline(always)]
fn mv_ptr_failed(ret: u64) -> bool {
    ret == 0 || ret >= (u64::MAX - 4095 + 1)
}

/// fexit on `dma_buf_dynamic_attach`: mint one edge and
/// emit one kind-8 row. The `db` argument yields (`ino`,
/// `tag`); the return value is the edge key. A failed
/// attach deletes the pending entry, counts
/// `null_completion` once, and mints nothing (no row).
#[inline(never)]
fn mv_attach(db: u64, ret: u64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return;
    }
    let mut ino = 0u64;
    let mut tag = 0u16;
    if mv_db_ino_tag(db, &offs, &mut ino, &mut tag) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let tid = bpf_get_current_pid_tgid() & 0xFFFF_FFFF;
    // A failed attach (NULL/ERR return) deletes the pending
    // entry under the call's (`tid`, `db`-`ino`) key — an
    // unconditional delete, valid whether or not the
    // tracepoint fired — counts `null_completion` once, and
    // mints nothing.
    if mv_ptr_failed(ret) {
        let key = BfPendingKey { tid, ino };
        let _ = MV_BF_PENDING.remove(&key);
        mv_count(MV_BF_NULL_COMPLETION);
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let dynamic = mv_pending_consume(tid, ino);
    let (token, generation, mut flags) = match MV_BF_BUFS.get_ptr(&ino) {
        Some(row) => {
            let pre = if unsafe { (*row).state } == MV_BF_STATE_PRE_EXISTING {
                MV_BF_FLAG_PRE_EXISTING
            } else {
                0
            };
            (unsafe { (*row).token }, unsafe { (*row).generation }, pre)
        }
        None => {
            // Use-before-export: mint a pre-existing line.
            let mut tok = 0u64;
            let mut gen = 0u64;
            if mv_buf_mint(ino, 0, mv_tag_state(tag, MV_BF_STATE_PRE_EXISTING), &mut tok, &mut gen) == 0 {
                return;
            }
            (tok, gen, MV_BF_FLAG_PRE_EXISTING)
        }
    };
    if dynamic != 0 {
        flags |= MV_BF_FLAG_ATTACH_DYNAMIC;
    }
    let mut edge_token = 0u64;
    if mv_increment(MV_BF_NEXT_TOKEN, MV_BF_TOKEN_MAX, &mut edge_token) == 0 {
        mv_count(MV_BF_TOKEN_EXHAUSTION);
        return;
    }
    let edge = BfEdge {
        edge_token,
        obj_token: token,
        obj_gen: generation,
        is_dynamic: if dynamic != 0 { 1 } else { 0 },
        state: MV_BF_EDGE_ATTACHED,
        pad: [0; 6],
    };
    // Fresh edge tokens always overwrite: a reused pointer
    // address never revives its terminal entry.
    if MV_BF_EDGES.insert(&ret, &edge, 0).is_err() {
        mv_count(MV_BF_EDGE_EXHAUSTION);
        return;
    }
    let emit = BfEmit {
        kind: MV_BF_ATTACH,
        heap_tag: tag,
        flags,
        entry_ns: now,
        exit_ns: now,
        token: edge_token,
        ino,
        generation,
        aux: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// fentry on `dma_buf_detach`: close one edge and emit one
/// kind-9 row. Unknown or closed edges emit unminted with
/// `unlinked_use` counted.
#[inline(never)]
fn mv_detach(db: u64, attach: u64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return;
    }
    let mut ino = 0u64;
    let mut tag = 0u16;
    if mv_db_ino_tag(db, &offs, &mut ino, &mut tag) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    match MV_BF_EDGES.get_ptr_mut(&attach) {
        Some(edge) => {
            let state = unsafe { (*edge).state };
            if state != MV_BF_EDGE_ATTACHED {
                mv_count(MV_BF_UNLINKED_USE);
                let emit = BfEmit {
                    kind: MV_BF_DETACH,
                    heap_tag: tag,
                    flags: 0,
                    entry_ns: now,
                    exit_ns: now,
                    token: 0,
                    ino,
                    generation: 0,
                    aux: 0,
                    result: 0,
                    quarantine: 0,
                };
                mv_submit(&emit);
                return;
            }
            let edge_token = unsafe { (*edge).edge_token };
            let obj_gen = unsafe { (*edge).obj_gen };
            unsafe { (*edge).state = MV_BF_EDGE_DETACHED };
            let emit = BfEmit {
                kind: MV_BF_DETACH,
                heap_tag: tag,
                flags: 0,
                entry_ns: now,
                exit_ns: now,
                token: edge_token,
                ino,
                generation: obj_gen,
                aux: 0,
                result: 0,
                quarantine: 0,
            };
            mv_submit(&emit);
        }
        None => {
            mv_count(MV_BF_UNLINKED_USE);
            let emit = BfEmit {
                kind: MV_BF_DETACH,
                heap_tag: tag,
                flags: 0,
                entry_ns: now,
                exit_ns: now,
                token: 0,
                ino,
                generation: 0,
                aux: 0,
                result: 0,
                quarantine: 0,
            };
            mv_submit(&emit);
        }
    }
}

/// Resolve one live edge for map/unmap: 1 with the edge
/// identity in the outputs, 0 when the edge is closed or
/// unknown (counted `unlinked_use` by the caller).
#[inline(never)]
fn mv_edge_live(attach: u64, edge_out: &mut u64, gen_out: &mut u64) -> u64 {
    match MV_BF_EDGES.get_ptr(&attach) {
        Some(edge) => {
            if unsafe { (*edge).state } != MV_BF_EDGE_ATTACHED {
                return 0;
            }
            *edge_out = unsafe { (*edge).edge_token };
            *gen_out = unsafe { (*edge).obj_gen };
            1
        }
        None => 0,
    }
}

/// fexit on `dma_buf_map_attachment`: emit one kind-10 row
/// (boolean result: NULL/ERR maps fail, never success).
#[inline(never)]
fn mv_map(attach: u64, ret: u64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return;
    }
    let mut db = 0u64;
    if mv_attach_db(attach, &mut db) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let mut ino = 0u64;
    let mut tag = 0u16;
    if mv_db_ino_tag(db, &offs, &mut ino, &mut tag) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let failed = mv_ptr_failed(ret);
    let mut edge_token = 0u64;
    let mut obj_gen = 0u64;
    if mv_edge_live(attach, &mut edge_token, &mut obj_gen) == 0 {
        mv_count(MV_BF_UNLINKED_USE);
        let emit = BfEmit {
            kind: MV_BF_MAP,
            heap_tag: tag,
            flags: 0,
            entry_ns: now,
            exit_ns: now,
            token: 0,
            ino,
            generation: 0,
            aux: 0,
            result: if failed { -1 } else { 0 },
            quarantine: 0,
        };
        mv_submit(&emit);
        return;
    }
    let emit = BfEmit {
        kind: MV_BF_MAP,
        heap_tag: tag,
        flags: 0,
        entry_ns: now,
        exit_ns: now,
        token: edge_token,
        ino,
        generation: obj_gen,
        aux: 0,
        result: if failed { -1 } else { 0 },
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// fexit on `dma_buf_unmap_attachment`: emit one kind-11 row.
#[inline(never)]
fn mv_unmap(attach: u64) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return;
    }
    let mut db = 0u64;
    if mv_attach_db(attach, &mut db) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let mut ino = 0u64;
    let mut tag = 0u16;
    if mv_db_ino_tag(db, &offs, &mut ino, &mut tag) == 0 {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let mut edge_token = 0u64;
    let mut obj_gen = 0u64;
    if mv_edge_live(attach, &mut edge_token, &mut obj_gen) == 0 {
        mv_count(MV_BF_UNLINKED_USE);
        let emit = BfEmit {
            kind: MV_BF_UNMAP,
            heap_tag: tag,
            flags: 0,
            entry_ns: now,
            exit_ns: now,
            token: 0,
            ino,
            generation: 0,
            aux: 0,
            result: 0,
            quarantine: 0,
        };
        mv_submit(&emit);
        return;
    }
    let emit = BfEmit {
        kind: MV_BF_UNMAP,
        heap_tag: tag,
        flags: 0,
        entry_ns: now,
        exit_ns: now,
        token: edge_token,
        ino,
        generation: obj_gen,
        aux: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Tracepoint `dma_buf:dma_buf_export`: join or mint the buffer
/// row and emit one kind-2 row. The tag stamps from the
/// tracepoint `exp_name` args.
#[inline(never)]
fn mv_handle_export(ctx: &TracePointContext) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let size = match unsafe { ctx.read_at::<u64>(MV_BF_TP_SIZE) } {
        Ok(size) => size,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let ino = match unsafe { ctx.read_at::<u64>(MV_BF_TP_INO) } {
        Ok(ino) if ino != 0 => ino,
        _ => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let tag = mv_tp_tag(ctx, MV_BF_TP_EXP);
    let now = unsafe { bpf_ktime_get_ns() };
    let mut token = 0u64;
    let mut generation = 0u64;
    match MV_BF_BUFS.get_ptr_mut(&ino) {
        Some(row) => {
            let mut joined = BfJoinOut {
                token: 0,
                generation: 0,
                fresh: 0,
            };
            if unsafe { mv_buf_join_export(row, size, tag, &mut joined) } == 0 {
                // Overlap: the row stays untouched; emit
                // quarantined with a best-effort identity.
                let (btok, bgen) = unsafe { ((*row).token, (*row).generation) };
                let emit = BfEmit {
                    kind: MV_BF_EXPORT,
                    heap_tag: tag,
                    flags: 0,
                    entry_ns: 0,
                    exit_ns: now,
                    token: btok,
                    ino,
                    generation: bgen,
                    aux: 0,
                    result: 0,
                    quarantine: 1,
                };
                mv_submit(&emit);
                return;
            }
            token = joined.token;
            generation = joined.generation;
            if joined.fresh != 0
                && mv_buf_mint(ino, size, mv_tag_state(tag, MV_BF_STATE_LIVE), &mut token, &mut generation) == 0
            {
                return;
            }
        }
        None => {
            if mv_buf_mint(ino, size, mv_tag_state(tag, MV_BF_STATE_LIVE), &mut token, &mut generation) == 0 {
                return;
            }
        }
    }
    let emit = BfEmit {
        kind: MV_BF_EXPORT,
        heap_tag: tag,
        flags: 0,
        entry_ns: now,
        exit_ns: now,
        token,
        ino,
        generation,
        aux: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Tracepoint `dma_buf:dma_buf_fd`: emit one kind-3 row joining
/// the buffer row (never minting: no line without birth or use).
#[inline(never)]
fn mv_handle_fd(ctx: &TracePointContext) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let ino = match unsafe { ctx.read_at::<u64>(MV_BF_TP_INO) } {
        Ok(ino) if ino != 0 => ino,
        _ => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let fd = match unsafe { ctx.read_at::<i32>(MV_BF_TP_FD) } {
        Ok(fd) => fd,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let tag = mv_tp_tag(ctx, MV_BF_TP_EXP);
    let now = unsafe { bpf_ktime_get_ns() };
    let (token, generation, flags) = match MV_BF_BUFS.get_ptr(&ino) {
        Some(row) => {
            let pre = if unsafe { (*row).state } == MV_BF_STATE_PRE_EXISTING {
                MV_BF_FLAG_PRE_EXISTING
            } else {
                0
            };
            (unsafe { (*row).token }, unsafe { (*row).generation }, pre)
        }
        None => (0, 0, 0),
    };
    let emit = BfEmit {
        kind: MV_BF_FD_INSTALL,
        heap_tag: tag,
        flags,
        entry_ns: now,
        exit_ns: now,
        token,
        ino,
        generation,
        aux: fd as u32,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Tracepoint `dma_buf:dma_buf_get`: emit one kind-6 row. Get on
/// an unknown `ino` mints a pre-existing line (use-before-export).
#[inline(never)]
fn mv_handle_get(ctx: &TracePointContext) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let ino = match unsafe { ctx.read_at::<u64>(MV_BF_TP_INO) } {
        Ok(ino) if ino != 0 => ino,
        _ => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let tag = mv_tp_tag(ctx, MV_BF_TP_EXP);
    let now = unsafe { bpf_ktime_get_ns() };
    let (token, generation, flags) = match MV_BF_BUFS.get_ptr(&ino) {
        Some(row) => {
            let pre = if unsafe { (*row).state } == MV_BF_STATE_PRE_EXISTING {
                MV_BF_FLAG_PRE_EXISTING
            } else {
                0
            };
            (unsafe { (*row).token }, unsafe { (*row).generation }, pre)
        }
        None => {
            let mut tok = 0u64;
            let mut gen = 0u64;
            if mv_buf_mint(ino, 0, mv_tag_state(tag, MV_BF_STATE_PRE_EXISTING), &mut tok, &mut gen) == 0 {
                return;
            }
            (tok, gen, MV_BF_FLAG_PRE_EXISTING)
        }
    };
    let emit = BfEmit {
        kind: MV_BF_GET,
        heap_tag: tag,
        flags,
        entry_ns: now,
        exit_ns: now,
        token,
        ino,
        generation,
        aux: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Tracepoint `dma_buf:dma_buf_put`: emit one kind-7 row. Put on
/// an unknown `ino` stays unlinked (never a line).
#[inline(never)]
fn mv_handle_put(ctx: &TracePointContext) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let ino = match unsafe { ctx.read_at::<u64>(MV_BF_TP_INO) } {
        Ok(ino) if ino != 0 => ino,
        _ => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let tag = mv_tp_tag(ctx, MV_BF_TP_EXP);
    let now = unsafe { bpf_ktime_get_ns() };
    let (token, generation, flags) = match MV_BF_BUFS.get_ptr(&ino) {
        Some(row) => {
            let pre = if unsafe { (*row).state } == MV_BF_STATE_PRE_EXISTING {
                MV_BF_FLAG_PRE_EXISTING
            } else {
                0
            };
            (unsafe { (*row).token }, unsafe { (*row).generation }, pre)
        }
        None => (0, 0, 0),
    };
    let emit = BfEmit {
        kind: MV_BF_PUT,
        heap_tag: tag,
        flags,
        entry_ns: now,
        exit_ns: now,
        token,
        ino,
        generation,
        aux: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Tracepoint `dma_buf:dma_buf_dynamic_attach`: insert the
/// pending enrichment entry only (no wire row). A pending-insert
/// exhaustion counts `edge_exhaustion`; the edge still mints
/// with a clear dynamic bit.
#[inline(never)]
fn mv_handle_dyn_attach(ctx: &TracePointContext) {
    let control = match MV_BF_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    // The pending key's task leg is the calling task's tid,
    // read from the helper exactly like the fexit leg:
    // `common_pid` is unpopulated on the BPF tracepoint path
    // (a firing read returned unpopulated bytes, so the fexit
    // consume missed and every attach read static), while the
    // helper reads the same calling task the fexit reads.
    let tid = bpf_get_current_pid_tgid() & 0xFFFF_FFFF;
    let ino = match unsafe { ctx.read_at::<u64>(MV_BF_TP_INO) } {
        Ok(ino) if ino != 0 => ino,
        _ => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let dynamic = match unsafe { ctx.read_at::<u8>(MV_BF_TP_IS_DYNAMIC) } {
        Ok(dynamic) => dynamic,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return;
        }
    };
    let key = BfPendingKey { tid, ino };
    let value = BfPending {
        is_dynamic: if dynamic != 0 { 1 } else { 0 },
        pad: [0; 7],
    };
    // BPF_ANY overwrite: at most one entry per in-flight
    // attach; a full map with an absent key is the counted
    // exhaustion case.
    if MV_BF_PENDING.insert(&key, &value, 0).is_err() {
        mv_count(MV_BF_EDGE_EXHAUSTION);
    }
}

/// Iterator context head: `struct bpf_iter__dmabuf` is
/// `(meta, dmabuf)`; `struct bpf_iter_meta` starts with
/// `(seq, seq_num)`. Kernel UAPI: `meta`/`seq` load
/// directly (direct loads preserve the BTF pointer types
/// `bpf_seq_write` requires); the dmabuf field reads via
/// the probe helper.
/// Dmabuf pointer field in the iterator context.
const MV_BF_ITER_DMABUF_OFF: usize = 8;

/// Snapshot line assembly bound in bytes: the longest
/// `BUF` line (`20`-digit fields) fits in 95 bytes.
const MV_BF_LINE_MAX: usize = 128;

/// Append one byte to the snapshot line (checked, saturating).
#[inline(always)]
fn mv_line_byte(line: &mut [u8; MV_BF_LINE_MAX], pos: usize, b: u8) -> usize {
    if pos < MV_BF_LINE_MAX {
        line[pos] = b;
        pos + 1
    } else {
        pos
    }
}

/// Append one u64 as fixed-width 20-digit decimal to the
/// snapshot line. Leading zeros keep the grammar's decimal
/// u64 (the userspace parser takes them); one fixed-trip
/// loop with no data-dependent exit keeps the verifier on a
/// single path per digit.
#[inline(always)]
fn mv_line_u64(line: &mut [u8; MV_BF_LINE_MAX], mut pos: usize, mut v: u64) -> usize {
    let mut div = 10000000000000000000u64;
    let mut i = 0usize;
    while i < 20 {
        let digit = (v / div) as u8;
        v %= div;
        div /= 10;
        pos = mv_line_byte(line, pos, b'0' + digit);
        i += 1;
    }
    pos
}

/// Append the exporter tag word (`system` or `other`) to the
/// snapshot line. Immediate bytes only: static strings would
/// materialize a `.rodata` map beyond the frozen ten.
#[inline(always)]
fn mv_line_tag(line: &mut [u8; MV_BF_LINE_MAX], mut pos: usize, tag: u16) -> usize {
    if tag == MV_BF_TAG_SYSTEM {
        pos = mv_line_byte(line, pos, b's');
        pos = mv_line_byte(line, pos, b'y');
        pos = mv_line_byte(line, pos, b's');
        pos = mv_line_byte(line, pos, b't');
        pos = mv_line_byte(line, pos, b'e');
        pos = mv_line_byte(line, pos, b'm');
    } else {
        pos = mv_line_byte(line, pos, b'o');
        pos = mv_line_byte(line, pos, b't');
        pos = mv_line_byte(line, pos, b'h');
        pos = mv_line_byte(line, pos, b'e');
        pos = mv_line_byte(line, pos, b'r');
    }
    pos
}

/// First word of `struct bpf_iter_meta`: the seq_file
/// output. Only the head is modeled; the iterator never
/// touches the session/private tail.
#[repr(C)]
struct BfIterMeta {
    seq: *mut core::ffi::c_void,
}

/// `iter/dmabuf` program: write one `BUF` line per live
/// buffer with the minted (`token`, `generation`) stamped
/// from the buffer table (0/0 when the birth was never
/// observed). Raw `link_section` route: aya-ebpf ships no
/// iterator macro, and the line is assembled on the stack
/// with `bpf_seq_write` (static format strings would add a
/// `.rodata` map beyond the frozen ten).
#[link_section = "iter/dmabuf"]
#[no_mangle]
pub unsafe extern "C" fn mv_bf_iter(ctx: *mut core::ffi::c_void) -> i32 {
    if ctx.is_null() {
        return 0;
    }
    // Direct loads preserve the BTF pointer types: a
    // probe read would scalarize them, and bpf_seq_write
    // requires a seq_file pointer, never a scalar.
    let meta = unsafe { *(ctx as *const *mut BfIterMeta) };
    if meta.is_null() {
        return 0;
    }
    let seq = unsafe { (*meta).seq };
    if seq.is_null() {
        return 0;
    }
    let db = match unsafe {
        bpf_probe_read_kernel((ctx as *const u8).add(MV_BF_ITER_DMABUF_OFF) as *const u64)
    } {
        Ok(db) => db,
        Err(_) => return 0,
    };
    if db == 0 {
        return 0;
    }
    let mut offs = [0u64; 5];
    if mv_offs(&mut offs) == 0 {
        return 0;
    }
    let mut ino = 0u64;
    let mut tag = 0u16;
    if mv_db_ino_tag(db, &offs, &mut ino, &mut tag) == 0 {
        return 0;
    }
    let mut off = 0u64;
    if mv_off(MV_BF_SLOT_SIZE, &mut off) == 0 || off >= MV_BF_OFF_MAX {
        return 0;
    }
    let size = match unsafe {
        bpf_probe_read_kernel((db as *const u8).add(off as usize) as *const u64)
    } {
        Ok(size) => size,
        Err(_) => return 0,
    };
    let (token, generation) = match MV_BF_BUFS.get_ptr(&ino) {
        Some(row) => unsafe { ((*row).token, (*row).generation) },
        None => (0, 0),
    };
    let mut line = [0u8; MV_BF_LINE_MAX];
    let mut pos = 0usize;
    pos = mv_line_byte(&mut line, pos, b'B');
    pos = mv_line_byte(&mut line, pos, b'U');
    pos = mv_line_byte(&mut line, pos, b'F');
    pos = mv_line_byte(&mut line, pos, b' ');
    pos = mv_line_u64(&mut line, pos, ino);
    pos = mv_line_byte(&mut line, pos, b' ');
    pos = mv_line_u64(&mut line, pos, size);
    pos = mv_line_byte(&mut line, pos, b' ');
    pos = mv_line_tag(&mut line, pos, tag);
    pos = mv_line_byte(&mut line, pos, b' ');
    pos = mv_line_u64(&mut line, pos, generation);
    pos = mv_line_byte(&mut line, pos, b' ');
    pos = mv_line_u64(&mut line, pos, token);
    pos = mv_line_byte(&mut line, pos, b'\n');
    let _ = unsafe {
        aya_ebpf::helpers::generated::bpf_seq_write(
            seq as *mut aya_ebpf::bindings::seq_file,
            line.as_ptr() as *const core::ffi::c_void,
            pos as u32,
        )
    };
    0
}

/// fexit on `dma_heap_ioctl`: match and emit one ioctl-alloc row.
#[fexit(function = "dma_heap_ioctl")]
pub fn mv_bf_ioctl_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_IOCTL {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let cmd: u32 = ctx.arg(1);
    let arg: u64 = ctx.arg(2);
    let ret: i64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_BF_EXITS);
            mv_count(MV_BF_IDENTITY_FAILURE);
            mv_count(MV_BF_UNMATCHED);
            return 0;
        }
    };
    mv_ioctl_exit(cmd, arg, ret);
    0
}

/// fexit on `dma_buf_mmap_internal`: emit one mmap row.
#[fexit(function = "dma_buf_mmap_internal")]
pub fn mv_bf_mmap_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_TWO {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let file: u64 = ctx.arg(0);
    let ret: i32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return 0;
        }
    };
    mv_mmap(file, ret);
    0
}

/// fexit on `dma_buf_release`: emit one release row.
#[fexit(function = "dma_buf_release")]
pub fn mv_bf_release_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_ONE {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let dentry: u64 = ctx.arg(0);
    mv_release_buf(dentry);
    0
}

/// fexit on `dma_buf_map_attachment`: emit one map row.
#[fexit(function = "dma_buf_map_attachment")]
pub fn mv_bf_map_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_TWO {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let attach: u64 = ctx.arg(0);
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            return 0;
        }
    };
    mv_map(attach, ret);
    0
}

/// fexit on `dma_buf_unmap_attachment`: emit one unmap row.
#[fexit(function = "dma_buf_unmap_attachment")]
pub fn mv_bf_unmap_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_THREE {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let attach: u64 = ctx.arg(0);
    mv_unmap(attach);
    0
}

/// fexit on `dma_buf_dynamic_attach`: mint one edge and emit one attach row.
#[fexit(function = "dma_buf_dynamic_attach")]
pub fn mv_bf_attach_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_FOUR {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let db: u64 = ctx.arg(0);
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_BF_IDENTITY_FAILURE);
            mv_count(MV_BF_NULL_COMPLETION);
            return 0;
        }
    };
    mv_attach(db, ret);
    0
}

/// fentry on `dma_heap_ioctl`: retain one ioctl operation.
#[fentry(function = "dma_heap_ioctl")]
pub fn mv_bf_ioctl_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_IOCTL {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let cmd: u32 = ctx.arg(1);
    let arg: u64 = ctx.arg(2);
    mv_ioctl_enter(cmd, arg);
    0
}

/// fentry on `dma_buf_detach`: close one edge and emit one detach row.
#[fentry(function = "dma_buf_detach")]
pub fn mv_bf_detach_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_BF_ARGC_TWO {
        mv_count(MV_BF_IDENTITY_FAILURE);
        return 0;
    }
    let db: u64 = ctx.arg(0);
    let attach: u64 = ctx.arg(1);
    mv_detach(db, attach);
    0
}

/// Tracepoint `dma_buf:dma_buf_export`: emit one export row.
#[tracepoint(name = "dma_buf_export", category = "dma_buf")]
pub fn mv_tp_export(ctx: TracePointContext) -> u32 {
    mv_handle_export(&ctx);
    0
}

/// Tracepoint `dma_buf:dma_buf_fd`: emit one fd-install row.
#[tracepoint(name = "dma_buf_fd", category = "dma_buf")]
pub fn mv_tp_fd(ctx: TracePointContext) -> u32 {
    mv_handle_fd(&ctx);
    0
}

/// Tracepoint `dma_buf:dma_buf_get`: emit one get row.
#[tracepoint(name = "dma_buf_get", category = "dma_buf")]
pub fn mv_tp_get(ctx: TracePointContext) -> u32 {
    mv_handle_get(&ctx);
    0
}

/// Tracepoint `dma_buf:dma_buf_put`: emit one put row.
#[tracepoint(name = "dma_buf_put", category = "dma_buf")]
pub fn mv_tp_put(ctx: TracePointContext) -> u32 {
    mv_handle_put(&ctx);
    0
}

/// Tracepoint `dma_buf:dma_buf_dynamic_attach`: insert the pending entry.
#[tracepoint(name = "dma_buf_dynamic_attach", category = "dma_buf")]
pub fn mv_tp_dyn_attach(ctx: TracePointContext) -> u32 {
    mv_handle_dyn_attach(&ctx);
    0
}

// The shared wire consts must resolve with the expected types;
// dependency or type drift fails the build here. Name/type
// agreement only — const-eval links no code from the
// dependency into this BPF object.
const _: u32 = memveil_ebpf_common::MV_BF_MAGIC;
const _: u16 = memveil_ebpf_common::MV_BF_VERSION;

/// BPF license declaration: the kernel gates GPL-only helpers on it.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";

/// Channel identity marker: self-describing bytes that travel with the
/// object so packaging and load checks can prove which channel's bytes
/// they stage (`memveil-channel:<name>` plus NUL). The packaging scripts
/// read this section and refuse on mismatch or absence; the name must stay
/// identical to the channel name (`buffers`, distinct from this object's
/// `shared_buffers.bpf.o` filename stem).
#[link_section = "memveil_channel"]
#[no_mangle]
static MEMVEIL_CHANNEL: [u8; 24] = *b"memveil-channel:buffers\0";

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

