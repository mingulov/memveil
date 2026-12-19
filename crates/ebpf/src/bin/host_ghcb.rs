//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil host-GHCB BPF object: the `sev_es_ghcb_hv_call`
//! fentry/fexit pair plus its maps, built for bpfel-unknown-none.
//!
//! One hook pair observes one GHCB hypervisor call per matched
//! entry/exit: the entry mints an operation token and retains
//! it under the transient (task, birth, epoch, depth) key, and
//! the exit pairs through that key plus the operation row and
//! emits one MVHT v1 `GHCB_USE` record on `mv_host`. Unmatched
//! exits emit nothing and count unmatched; the exit-only
//! request shape never occurs here.
//!
//! `#VC` context forces the frozen helper allowlist: these two
//! programs may call only `bpf_get_smp_processor_id`,
//! `bpf_ktime_get_ns`, `bpf_get_current_task_btf`, the bounded
//! birth-timestamp read at the host-resolved offset, map
//! lookup/update/delete on this bin's own maps, ringbuf
//! reserve/submit/discard, and the return-value read the
//! exit's native-result mapping requires. In particular no
//! `bpf_probe_read_*` spelling appears here, and no
//! `bpf_get_func_arg_cnt` argc check either: the entry reads
//! no arguments and the exit reads only the return value,
//! so there is nothing to drift-check. The birth read is a
//! direct volatile 8-byte load at the usability-checked
//! offset. Whether the verifier accepts that load on a
//! confidential kernel is Step-4 evidence, not a premise of
//! this object.
//!
//! The per-CPU recursion guard (`mv_ht_guard`, entry 0 names
//! this CPU's cell) drops nested entries: a nested entry
//! counts `NESTED_DROPPED` and retains nothing, so its exit
//! pairs with the outer entry's row while the outer exit then
//! counts unmatched. The counters tell that story honestly
//! (one nested drop plus one unmatched exit); no record is
//! ever fabricated for the dropped entry.
//!
//! Emission bans: NO_ADDRESSES (no pointer, address, or offset
//! crosses the ring — the ring carries the operation token,
//! timestamps, and the native result only), NO_FRAMES (no stack
//! reads at all), NO_TASK_NAMES (task identity stays a
//! transient map key). The `exit_code`/`exit_info_*` arguments
//! and the GHCB page are never read.
//!
//! Verifier shape: the two hooks are thin stubs over BPF
//! subprograms (`#[inline(never)]`), mirroring the lifetimes
//! object: counting, key build, entry retain, and the exit
//! pair-and-submit each verify once under their own budget.
//! Subprogram boundaries carry scalars and borrowed pointers
//! only.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::{
        bpf_ktime_get_ns,
        generated::{bpf_get_current_task_btf, bpf_get_smp_processor_id},
    },
    macros::{fentry, fexit, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext},
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;

use crate::common::{count_cas, count_fetch_add, count_or};
use memveil_ebpf_common::{
    MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED, MV_HT_GHCB_USE, MV_HT_ID_MAX, MV_HT_LEN,
    MV_HT_MAGIC, MV_HT_OFF_AUX, MV_HT_OFF_ENTRY_NS, MV_HT_OFF_EPOCH, MV_HT_OFF_EXIT_NS,
    MV_HT_OFF_FLAGS, MV_HT_OFF_GENERATION, MV_HT_OFF_KIND, MV_HT_OFF_MAGIC, MV_HT_OFF_PAGES,
    MV_HT_OFF_RESULT, MV_HT_OFF_SEQ, MV_HT_OFF_SOURCE, MV_HT_OFF_TOKEN, MV_HT_OFF_VERSION,
    MV_HT_SOURCE_GHCB, MV_HT_VERSION, mv_lt_birth_offset_usable,
};

/// Layout check: the trailing reserved pair ends the record.
const _: () = assert!(MV_HT_OFF_RESULT + 4 + 4 == MV_HT_LEN);
/// Layout check: the wire version this bin emits.
const _: () = assert!(MV_HT_VERSION == 1);

/// Outstanding operations retained across task stacks.
const HT_OPERATION_CAPACITY: u64 = 4096;
/// Tracked nesting depths per task (lifetimes precedent;
/// kernel-only, exhaustion counted, never silent).
const HT_NESTING_CAPACITY: u32 = 8;
/// Host ring capacity in bytes.
const HT_RING_BYTES: u32 = 8388608;
/// Operation stage carried in the ops key for this bin's
/// single hook pair (kernel-only; the wire has no stage).
const HT_STAGE_GHCB: u16 = 0;

/// Counter indices, mirroring the `HT_CNT_*` order the host
/// folds: entries.
const HT_CNT_ENTRIES: u32 = 0;
/// Exit observations.
const HT_CNT_EXITS: u32 = 1;
/// Matched exits.
const HT_CNT_MATCHED: u32 = 2;
/// Unmatched exits.
const HT_CNT_UNMATCHED: u32 = 3;
/// Emitted records.
const HT_CNT_EMITTED: u32 = 4;
/// Ring reserve failures.
const HT_CNT_RING_DROPS: u32 = 5;
/// Operation budget exhaustion.
const HT_CNT_OP_EXHAUSTION: u32 = 6;
/// Range-table budget exhaustion (never in this bin: the
/// GHCB bin never inserts into `mv_ht_ranges`).
const HT_CNT_RANGE_EXHAUSTION: u32 = 7;
/// Token space exhaustion.
const HT_CNT_TOKEN_EXHAUSTION: u32 = 8;
/// Task identity read failures.
const HT_CNT_IDENTITY_FAILURE: u32 = 9;
/// Nesting budget exhaustion.
const HT_CNT_NESTING_EXHAUSTION: u32 = 10;
/// Sticky overflow bits.
const HT_CNT_OVERFLOW: u32 = 11;
/// Currently retained operations.
const HT_CNT_ACTIVE: u32 = 12;
/// Last assigned operation token.
const HT_CNT_NEXT_TOKEN: u32 = 13;
/// Quarantined records emitted (no MVHT v1 emission path
/// quarantines, so this slot reads zero; kept for the
/// frozen counter geometry).
const HT_CNT_QUARANTINED: u32 = 14;
/// Entries dropped as nested by the recursion guard.
const HT_CNT_NESTED_DROPPED: u32 = 15;

/// Frozen counter geometry: the host folds these indices
/// positionally, so the BPF side pins its own half at
/// compile time (including the slots this bin never bumps
/// by design).
const _: () = assert!(HT_CNT_ENTRIES == 0);
const _: () = assert!(HT_CNT_EXITS == 1);
const _: () = assert!(HT_CNT_MATCHED == 2);
const _: () = assert!(HT_CNT_UNMATCHED == 3);
const _: () = assert!(HT_CNT_EMITTED == 4);
const _: () = assert!(HT_CNT_RING_DROPS == 5);
const _: () = assert!(HT_CNT_OP_EXHAUSTION == 6);
const _: () = assert!(HT_CNT_RANGE_EXHAUSTION == 7);
const _: () = assert!(HT_CNT_TOKEN_EXHAUSTION == 8);
const _: () = assert!(HT_CNT_IDENTITY_FAILURE == 9);
const _: () = assert!(HT_CNT_NESTING_EXHAUSTION == 10);
const _: () = assert!(HT_CNT_OVERFLOW == 11);
const _: () = assert!(HT_CNT_ACTIVE == 12);
const _: () = assert!(HT_CNT_NEXT_TOKEN == 13);
const _: () = assert!(HT_CNT_QUARANTINED == 14);
const _: () = assert!(HT_CNT_NESTED_DROPPED == 15);

/// Pairing key: transient task identity plus epoch and depth.
/// Internal map key only; never enters the wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtTaskKey {
    /// Current task pointer (transient).
    task: u64,
    /// Task birth timestamp (transient).
    birth: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Nesting depth, 1..=8; zero only while building.
    depth: u32,
    /// Reserved, always zero.
    reserved: u32,
}

/// One retained entry-side operation.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtTask {
    /// Operation token minted at entry.
    op: u64,
    /// Entry monotonic nanoseconds.
    entry_ns: u64,
}

/// Operation detail key: the minted token plus epoch, stage,
/// and direction. Internal map key only; never wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtOpKey {
    /// Operation token minted at entry.
    op: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Hook-pair stage (0 in this bin).
    stage: u16,
    /// Direction code (0 in this bin).
    dir: u16,
    /// Reserved, always zero.
    pad: [u8; 12],
}

/// One retained operation's entry-side details.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtOp {
    /// Entry monotonic nanoseconds.
    entry_ns: u64,
    /// Signed native page count (always 0 in this bin).
    pages: i32,
    /// Reserved, always zero.
    pad: i32,
    /// Kernel-only range low (always 0 in this bin).
    range_lo: u64,
    /// Kernel-only range high (always 0 in this bin).
    range_hi: u64,
    /// Emission sequence bound at exit (0 until emitted).
    seq: u64,
}

/// Range identity key. Internal map key only; this bin
/// never inserts into `mv_ht_ranges`.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtRangeKey {
    /// Conversion address (unused in this bin).
    vaddr: u64,
    /// Capture admission epoch (unused in this bin).
    epoch: u64,
}

/// Per-range conversion state (unused in this bin).
#[repr(C)]
#[derive(Clone, Copy)]
struct HtRange {
    /// Operation token (unused in this bin).
    op: u64,
    /// Signed native page count (unused in this bin).
    pages: i32,
    /// Direction code (unused in this bin).
    dir: u16,
    /// Reserved, always zero.
    pad: u16,
    /// Last emission sequence (unused in this bin).
    last_seq: u64,
}

/// Admission control block, written by the host with readback.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtControl {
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

/// Frozen transient geometry: the host loader checks these
/// (name, type, key, value, max) tuples at prepare time, so
/// the BPF side asserts its own half at compile time.
const _: () = assert!(core::mem::size_of::<HtTaskKey>() == 32);
const _: () = assert!(core::mem::size_of::<HtTask>() == 16);
const _: () = assert!(core::mem::size_of::<HtOpKey>() == 32);
const _: () = assert!(core::mem::size_of::<HtOp>() == 40);
const _: () = assert!(core::mem::size_of::<HtRangeKey>() == 16);
const _: () = assert!(core::mem::size_of::<HtRange>() == 24);
const _: () = assert!(core::mem::size_of::<HtControl>() == 48);

#[map(name = "mv_ht_tasks")]
static MV_HT_TASKS: HashMap<HtTaskKey, HtTask> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_ht_ops")]
static MV_HT_OPS: HashMap<HtOpKey, HtOp> = HashMap::with_max_entries(4096, 0);

/// Shared-geometry range table: present for the frozen nine-map
/// geometry, never inserted into by this bin. `#[used]` keeps
/// the definition even though no probe body references it; the
/// host loader refuses an object without it.
#[used]
#[map(name = "mv_ht_ranges")]
static MV_HT_RANGES: HashMap<HtRangeKey, HtRange> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_ht_control")]
static MV_HT_CONTROL: Array<HtControl> = Array::with_max_entries(1, 0);

#[map(name = "mv_ht_counts")]
static MV_HT_COUNTS: Array<u64> = Array::with_max_entries(16, 0);

#[map(name = "mv_ht_sequence")]
static MV_HT_SEQUENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "mv_host")]
static MV_HOST: RingBuf = RingBuf::with_byte_size(HT_RING_BYTES, 0);

/// Host-resolved `task_struct.start_boottime` byte offset, one u64.
#[map(name = "mv_ht_offs")]
static MV_HT_OFFS: Array<u64> = Array::with_max_entries(1, 0);

/// Per-CPU recursion guard: entry 0 names this CPU's cell, 0
/// clear and 1 held. The entry stub sets it, the exit stub
/// clears it on every path.
#[map(name = "mv_ht_guard")]
static MV_HT_GUARD: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

/// Set the sticky overflow bit for one counter.
#[inline(never)]
fn mv_overflow(index: u32) {
    if let Some(bits) = MV_HT_COUNTS.get_ptr_mut(HT_CNT_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << index) };
    }
}

/// Checked saturating increment: 1 with the new value in `out` on
/// success, 0 at the ceiling, on contention, or when the slot is
/// missing. Same 16-retry CAS shape as the lifetimes object.
#[inline(never)]
fn mv_increment(index: u32, ceiling: u64, out: &mut u64) -> u64 {
    let slot = match MV_HT_COUNTS.get_ptr_mut(index) {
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
    if let Some(slot) = MV_HT_COUNTS.get_ptr_mut(HT_CNT_ACTIVE) {
        unsafe { count_fetch_add(slot, u64::MAX) };
    }
}

/// Build the pairing key for the current task into `out` (1), or
/// refuse pairing (0).
///
/// The birth timestamp reads through a direct volatile 8-byte
/// load at the host-resolved offset: the frozen GHCB helper
/// allowlist bans every `bpf_probe_read_*` spelling, so the
/// bounded read at the usability-checked offset is the whole
/// identity read. The shared usability rule still gates it.
#[inline(never)]
fn mv_key(epoch: u64, out: &mut HtTaskKey) -> u64 {
    let task = unsafe { bpf_get_current_task_btf() };
    if task.is_null() {
        mv_count(HT_CNT_IDENTITY_FAILURE);
        return 0;
    }
    let off = match MV_HT_OFFS.get_ptr(0) {
        Some(slot) => unsafe { *slot },
        None => {
            mv_count(HT_CNT_IDENTITY_FAILURE);
            return 0;
        }
    };
    // The shared usability rule: zero would read
    // task_struct at offset zero and a misaligned or absurd
    // offset would fault or alias pool memory, so an
    // unusable offset refuses pairing.
    if !mv_lt_birth_offset_usable(off) {
        mv_count(HT_CNT_IDENTITY_FAILURE);
        return 0;
    }
    let birth =
        unsafe { core::ptr::read_volatile((task as *const u8).add(off as usize) as *const u64) };
    *out = HtTaskKey {
        task: task as u64,
        birth,
        epoch,
        depth: 0,
        reserved: 0,
    };
    1
}

/// True while no identity read has failed on this object lifetime.
#[inline(never)]
fn mv_identity_healthy() -> bool {
    match MV_HT_COUNTS.get_ptr(HT_CNT_IDENTITY_FAILURE) {
        Some(slot) => unsafe { *slot == 0 },
        None => false,
    }
}

/// Entry-side pairing: mint an operation token and retain one
/// operation under the first free nesting depth.
///
/// The ACTIVE ref spans admission: the increment precedes
/// the first admission read, so a close-time ACTIVE==0
/// sample after the admission write proves no entry is in
/// progress and none is retained. Every path below that
/// does not retain an operation releases the ref; the
/// retained operation keeps it until its exit releases it.
///
/// The guard stub runs first: nested entries never reach
/// here, so a second occupied depth here means a stale row
/// whose exit never arrived, never live nesting.
#[inline(never)]
fn mv_enter() {
    let control = match MV_HT_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let mut active = 0u64;
    if mv_increment(HT_CNT_ACTIVE, HT_OPERATION_CAPACITY, &mut active) == 0 {
        mv_count(HT_CNT_OP_EXHAUSTION);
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
        mv_count(HT_CNT_ENTRIES);
    }
    let mut key = HtTaskKey {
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
    if !eligible {
        mv_release();
        return;
    }
    let mut depth = 0u32;
    for candidate in 1..=HT_NESTING_CAPACITY {
        key.depth = candidate;
        if MV_HT_TASKS.get_ptr(&key).is_none() {
            depth = candidate;
            break;
        }
    }
    if depth == 0 {
        mv_count(HT_CNT_NESTING_EXHAUSTION);
        mv_release();
        return;
    }
    key.depth = depth;
    let mut op = 0u64;
    if mv_increment(HT_CNT_NEXT_TOKEN, MV_HT_ID_MAX, &mut op) == 0 {
        mv_count(HT_CNT_TOKEN_EXHAUSTION);
        mv_release();
        return;
    }
    let task = HtTask {
        op,
        entry_ns: now,
    };
    if MV_HT_TASKS.insert(&key, &task, BPF_NOEXIST as u64).is_err() {
        mv_count(HT_CNT_OP_EXHAUSTION);
        mv_release();
        return;
    }
    let op_key = HtOpKey {
        op,
        epoch,
        stage: HT_STAGE_GHCB,
        dir: 0,
        pad: [0; 12],
    };
    let op_value = HtOp {
        entry_ns: now,
        pages: 0,
        pad: 0,
        range_lo: 0,
        range_hi: 0,
        seq: 0,
    };
    if MV_HT_OPS.insert(&op_key, &op_value, BPF_NOEXIST as u64).is_err() {
        let _ = MV_HT_TASKS.remove(&key);
        mv_count(HT_CNT_OP_EXHAUSTION);
        mv_release();
    }
}

/// Little-endian field writers over the wire record.
#[inline(always)]
fn put_u16(wire: &mut [u8; MV_HT_LEN], off: usize, value: u16) {
    wire[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u32 field writer.
#[inline(always)]
fn put_u32(wire: &mut [u8; MV_HT_LEN], off: usize, value: u32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u64 field writer.
#[inline(always)]
fn put_u64(wire: &mut [u8; MV_HT_LEN], off: usize, value: u64) {
    wire[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian i32 field writer (signed native values stay signed).
#[inline(always)]
fn put_i32(wire: &mut [u8; MV_HT_LEN], off: usize, value: i32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Submit one matched `GHCB_USE` record; 1 on emission, 0 on
/// ring drop or sequence exhaustion.
#[inline(never)]
fn mv_submit(op: u64, entry_ns: u64, exit_ns: u64, epoch: u64, result: i32) -> u64 {
    let slot = match MV_HT_SEQUENCE.get_ptr_mut(0) {
        Some(slot) => slot,
        None => {
            mv_overflow(HT_CNT_EXITS);
            return 0;
        }
    };
    let sequence = unsafe { *slot };
    if sequence == u64::MAX {
        mv_overflow(HT_CNT_EXITS);
        return 0;
    }
    unsafe { *slot = sequence + 1 };
    let mut payload = [0u8; MV_HT_LEN];
    put_u32(&mut payload, MV_HT_OFF_MAGIC, MV_HT_MAGIC);
    put_u16(&mut payload, MV_HT_OFF_VERSION, MV_HT_VERSION);
    put_u16(&mut payload, MV_HT_OFF_KIND, MV_HT_GHCB_USE);
    put_u16(
        &mut payload,
        MV_HT_OFF_FLAGS,
        MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT,
    );
    put_u16(&mut payload, MV_HT_OFF_SOURCE, MV_HT_SOURCE_GHCB);
    put_u64(&mut payload, MV_HT_OFF_SEQ, sequence);
    put_u64(&mut payload, MV_HT_OFF_ENTRY_NS, entry_ns);
    put_u64(&mut payload, MV_HT_OFF_EXIT_NS, exit_ns);
    put_u64(&mut payload, MV_HT_OFF_TOKEN, op);
    put_u64(&mut payload, MV_HT_OFF_GENERATION, 0);
    put_u64(&mut payload, MV_HT_OFF_EPOCH, epoch);
    put_i32(&mut payload, MV_HT_OFF_PAGES, 0);
    put_i32(&mut payload, MV_HT_OFF_RESULT, result);
    put_u16(&mut payload, MV_HT_OFF_AUX, 0);
    match MV_HOST.reserve_bytes(MV_HT_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            wire.submit(0);
        }
        None => {
            mv_count(HT_CNT_RING_DROPS);
            return 0;
        }
    }
    mv_count(HT_CNT_EMITTED);
    1
}

/// Exit-side pairing and emission: match, submit, release.
///
/// The exit scans depths from the innermost out and the
/// first present row decides: a row whose operation detail
/// agrees (same token, same entry time, entry not after the
/// exit) pairs and is consumed; anything else is unmatched
/// and left untouched for its own exit. A matched exit
/// stays counted as active through submission: the release
/// runs only after the ring submission completes, so an
/// ACTIVE==0 sample proves no matched exit is still between
/// pairing and submission.
///
/// Unmatched exits emit no record at all.
#[inline(never)]
fn mv_exit(result: i32) {
    let control = match MV_HT_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    mv_count(HT_CNT_EXITS);
    let mut key = HtTaskKey {
        task: 0,
        birth: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
    };
    let mut op = 0u64;
    let mut entry_ns = 0u64;
    let mut matched = false;
    if mv_key(epoch, &mut key) != 0 {
        for candidate in (1..=HT_NESTING_CAPACITY).rev() {
            key.depth = candidate;
            let Some(row) = MV_HT_TASKS.get_ptr(&key) else {
                continue;
            };
            let row_op = unsafe { (*row).op };
            let row_entry = unsafe { (*row).entry_ns };
            let op_key = HtOpKey {
                op: row_op,
                epoch,
                stage: HT_STAGE_GHCB,
                dir: 0,
                pad: [0; 12],
            };
            if let Some(detail) = MV_HT_OPS.get_ptr(&op_key) {
                let detail_entry = unsafe { (*detail).entry_ns };
                if detail_entry == row_entry && row_entry <= now {
                    op = row_op;
                    entry_ns = row_entry;
                    matched = true;
                }
            }
            // The innermost row decides: scanning lower
            // would steal an outer call's entry.
            break;
        }
        if matched {
            let _ = MV_HT_TASKS.remove(&key);
            let op_key = HtOpKey {
                op,
                epoch,
                stage: HT_STAGE_GHCB,
                dir: 0,
                pad: [0; 12],
            };
            let _ = MV_HT_OPS.remove(&op_key);
        }
    }
    mv_count(if matched {
        HT_CNT_MATCHED
    } else {
        HT_CNT_UNMATCHED
    });
    if !matched {
        return;
    }
    mv_submit(op, entry_ns, now, epoch, result);
    mv_release();
}

/// fentry on `sev_es_ghcb_hv_call`: drop nested entries at
/// the recursion guard, otherwise retain one operation.
///
/// The guard read names this CPU's cell: entry 0 of the
/// per-CPU guard map is the current CPU's by construction,
/// and the `bpf_get_smp_processor_id` call pins which CPU
/// that is for the frozen procedure. No argument is read.
#[fentry(function = "sev_es_ghcb_hv_call")]
pub fn mv_ht_ghcb_enter(_ctx: FEntryContext) -> i32 {
    let _cpu = unsafe { bpf_get_smp_processor_id() };
    let guard = match MV_HT_GUARD.get_ptr_mut(0) {
        Some(guard) => guard,
        None => return 0,
    };
    if unsafe { *guard } != 0 {
        mv_count(HT_CNT_NESTED_DROPPED);
        return 0;
    }
    unsafe { *guard = 1 };
    mv_enter();
    0
}

/// fexit on `sev_es_ghcb_hv_call`: pair and emit one use.
///
/// An exit finding a clear guard counts unmatched: its
/// entry was dropped as nested or predates admission. The
/// guard clears on every taken path, including return-read
/// failure and reserve failure. Only the return value is
/// read, zero-extended into the wire result.
#[fexit(function = "sev_es_ghcb_hv_call")]
pub fn mv_ht_ghcb_exit(ctx: FExitContext) -> i32 {
    let _cpu = unsafe { bpf_get_smp_processor_id() };
    let guard = match MV_HT_GUARD.get_ptr_mut(0) {
        Some(guard) => guard,
        None => return 0,
    };
    if unsafe { *guard } == 0 {
        mv_count(HT_CNT_UNMATCHED);
        return 0;
    }
    let returned: u32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(HT_CNT_EXITS);
            mv_count(HT_CNT_IDENTITY_FAILURE);
            mv_count(HT_CNT_UNMATCHED);
            unsafe { *guard = 0 };
            return 0;
        }
    };
    mv_exit(returned as i32);
    unsafe { *guard = 0 };
    0
}

/// BPF license declaration: the kernel gates GPL-only helpers on it.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";

/// Channel identity marker: self-describing bytes that travel with the
/// object so packaging and load checks can prove which channel's bytes
/// they stage (`memveil-channel:<name>` plus NUL). The packaging scripts
/// read this section and refuse on mismatch or absence; the name must stay
/// identical to the channel filename stem.
#[link_section = "memveil_channel"]
#[no_mangle]
static MEMVEIL_CHANNEL_HOST_GHCB: [u8; 26] = *b"memveil-channel:host-ghcb\0";

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
