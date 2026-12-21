//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil host-TDX BPF object: the conversion-wrapper
//! fentry/fexit pairs plus the `#VE` handler fexit, built for
//! bpfel-unknown-none.
//!
//! One owned conversion is exactly one prepare pair plus one
//! finish pair under one operation token. The prepare entry
//! mints the token, retains it under the transient (task,
//! birth, epoch, depth) key, and publishes it in the
//! address-keyed range table; the prepare exit emits one
//! MVHT v1 `TDX_REQUEST` record and keeps the range row. The
//! finish entry joins the published token through the range
//! row (a finish without a matching prepare retains
//! nothing); the finish exit emits one `TDX_RESULT` record
//! and retires the range row. Unmatched exits emit nothing
//! and count unmatched. The inventory-only worker
//! `tdx_enc_status_changed` is never hooked: hooking it
//! would double-count conversions against the 1-count
//! oracle.
//!
//! The single `#VE` outcome hook (`fexit` on
//! `tdx_handle_virt_exception`) mints one operation token
//! per handler exit and emits one `VE_OBSERVE` record with
//! the mapped boolean result (handled 0, unhandled -1). No
//! argument of the handler is ever read; only the return is
//! observed. Exit-only records are this source's normal
//! form, never "unmatched".
//!
//! Emission bans: NO_ADDRESSES (no pointer, address, or offset
//! crosses the ring — the ring carries operation tokens,
//! timestamps, page counts, direction codes, and native
//! results only), NO_FRAMES (no stack reads at all),
//! NO_TASK_NAMES (task identity stays a transient map key).
//! The `vaddr` argument routes the range table kernel-side
//! and never reaches the wire.
//!
//! Verifier shape: the five hooks are thin stubs over BPF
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
    bindings::{BPF_NOEXIST, BPF_RB_NO_WAKEUP},
    helpers::{bpf_ktime_get_ns, bpf_probe_read_kernel, generated::bpf_get_current_task},
    macros::{fentry, fexit, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext},
    EbpfContext as _,
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;

use crate::common::{count_cas, count_fetch_add, count_or, func_arg_cnt};
use memveil_ebpf_common::{
    MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED, MV_HT_ID_MAX, MV_HT_LEN, MV_HT_MAGIC,
    MV_HT_OFF_AUX, MV_HT_OFF_ENTRY_NS, MV_HT_OFF_EPOCH, MV_HT_OFF_EXIT_NS, MV_HT_OFF_FLAGS,
    MV_HT_OFF_GENERATION, MV_HT_OFF_KIND, MV_HT_OFF_MAGIC, MV_HT_OFF_PAGES, MV_HT_OFF_RESULT,
    MV_HT_OFF_SEQ, MV_HT_OFF_SOURCE, MV_HT_OFF_TOKEN, MV_HT_OFF_VERSION, MV_HT_SOURCE_TDX_CONVERSIONS,
    MV_HT_SOURCE_TDX_VE, MV_HT_TDX_REQUEST, MV_HT_TDX_RESULT, MV_HT_VE_OBSERVE, MV_HT_VERSION,
    mv_lt_birth_offset_usable,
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
/// Operation stages carried in the ops key (kernel-only;
/// the wire separates stages by kind instead).
const HT_STAGE_PREPARE: u16 = 1;
/// Finish stage.
const HT_STAGE_FINISH: u16 = 2;
/// Direction codes: 1 share (`enc` false), 2 restore
/// (`enc` true). The wire `aux` carries the same code.
const HT_DIR_SHARE: u16 = 1;
/// Restore direction.
const HT_DIR_RESTORE: u16 = 2;
/// Expected wrapper argument counts, verified live per firing.
const HT_PREPARE_ARGC: i64 = 3;
/// Finish wrapper argument count.
const HT_FINISH_ARGC: i64 = 3;
/// `#VE` handler argument count.
const HT_VE_ARGC: i64 = 2;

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
/// Range-table budget exhaustion.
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
/// Entries dropped as nested (the GHCB bin's guard only;
/// this bin has no guard, so this slot reads zero; kept
/// for the frozen counter geometry).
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
    /// Operation token minted at (or joined by) entry.
    op: u64,
    /// Entry monotonic nanoseconds.
    entry_ns: u64,
}

/// Operation detail key: the token plus epoch, stage, and
/// direction. Internal map key only; never wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtOpKey {
    /// Operation token minted at prepare entry.
    op: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Hook-pair stage (prepare or finish).
    stage: u16,
    /// Direction code (share or restore).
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
    /// Signed native page count of the stage's call.
    pages: i32,
    /// Reserved, always zero.
    pad: i32,
    /// Kernel-only range low (the call's `vaddr`).
    range_lo: u64,
    /// Kernel-only range high (saturating end page bound).
    range_hi: u64,
    /// Emission sequence bound at exit (0 until emitted).
    seq: u64,
}

/// Range identity key: the conversion address plus epoch.
/// Internal map key only; never wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtRangeKey {
    /// Conversion address (kernel routing only).
    vaddr: u64,
    /// Capture admission epoch.
    epoch: u64,
}

/// Per-range conversion state: the operation token the
/// prepare entry published for its finish pair to join.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtRange {
    /// Published operation token.
    op: u64,
    /// Signed native page count of the prepare call.
    pages: i32,
    /// Direction code of the prepare call.
    dir: u16,
    /// Reserved, always zero.
    pad: u16,
    /// Last emission sequence for this operation.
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
#[inline(never)]
fn mv_key(epoch: u64, out: &mut HtTaskKey) -> u64 {
    // The task address as a plain number: adding a run-time
    // offset to the typed task pointer is refused by older
    // verifiers (6.12), so the birth read goes through the helper.
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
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
    // The shared usability rule (same verifier shape as the
    // lifetimes object once inlined): zero would read
    // task_struct at offset zero and a misaligned or absurd
    // offset would fault or alias pool memory, so an
    // unusable offset refuses pairing.
    if !mv_lt_birth_offset_usable(off) {
        mv_count(HT_CNT_IDENTITY_FAILURE);
        return 0;
    }
    let birth = unsafe { bpf_probe_read_kernel(task.wrapping_add(off) as *const u64) };
    match birth {
        Ok(birth) => {
            *out = HtTaskKey {
                task,
                birth,
                epoch,
                depth: 0,
                reserved: 0,
            };
            1
        }
        Err(_) => {
            mv_count(HT_CNT_IDENTITY_FAILURE);
            0
        }
    }
}

/// True while no identity read has failed on this object lifetime.
#[inline(never)]
fn mv_identity_healthy() -> bool {
    match MV_HT_COUNTS.get_ptr(HT_CNT_IDENTITY_FAILURE) {
        Some(slot) => unsafe { *slot == 0 },
        None => false,
    }
}

/// Direction code for one wrapper call: 1 share (`enc`
/// false), 2 restore (`enc` true).
#[inline(always)]
fn mv_dir(enc: bool) -> u16 {
    if enc {
        HT_DIR_RESTORE
    } else {
        HT_DIR_SHARE
    }
}

/// Entry-side pairing: mint (prepare) or join (finish) an
/// operation token and retain one operation under the first
/// free nesting depth.
///
/// The ACTIVE ref spans admission: the increment precedes
/// the first admission read, so a close-time ACTIVE==0
/// sample after the admission write proves no entry is in
/// progress and none is retained. Every path below that
/// does not retain an operation releases the ref; the
/// retained operation keeps it until its exit releases it.
///
/// A prepare entry publishes its minted token in the range
/// table for its finish pair, overwriting any stale row for
/// the same address (a previous conversion whose finish
/// never arrived). A finish entry joins the published token
/// and mints nothing: a missing range row or a direction
/// mismatch means no matching prepare, so the entry stays
/// unretained and its exit counts unmatched.
#[inline(never)]
fn mv_enter(stage: u16, vaddr: u64, pages: i32, enc: bool) {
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
    let dir = mv_dir(enc);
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
    // Resolve the operation token before occupying a depth:
    // a finish with no matching prepare retains nothing.
    let mut op = 0u64;
    if stage == HT_STAGE_PREPARE {
        if mv_increment(HT_CNT_NEXT_TOKEN, MV_HT_ID_MAX, &mut op) == 0 {
            mv_count(HT_CNT_TOKEN_EXHAUSTION);
            mv_release();
            return;
        }
    } else {
        let range_key = HtRangeKey { vaddr, epoch };
        let joined = match MV_HT_RANGES.get_ptr(&range_key) {
            Some(row) => {
                let row_op = unsafe { (*row).op };
                let row_dir = unsafe { (*row).dir };
                if row_dir == dir { Some(row_op) } else { None }
            }
            None => None,
        };
        let Some(joined) = joined else {
            mv_release();
            return;
        };
        op = joined;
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
    let task = HtTask {
        op,
        entry_ns: now,
    };
    if MV_HT_TASKS.insert(&key, &task, BPF_NOEXIST as u64).is_err() {
        mv_count(HT_CNT_OP_EXHAUSTION);
        mv_release();
        return;
    }
    let span = if pages > 0 {
        (pages as u64).saturating_mul(4096)
    } else {
        0
    };
    let op_key = HtOpKey {
        op,
        epoch,
        stage,
        dir,
        pad: [0; 12],
    };
    let op_value = HtOp {
        entry_ns: now,
        pages,
        pad: 0,
        range_lo: vaddr,
        range_hi: vaddr.saturating_add(span),
        seq: 0,
    };
    if MV_HT_OPS.insert(&op_key, &op_value, BPF_NOEXIST as u64).is_err() {
        let _ = MV_HT_TASKS.remove(&key);
        mv_count(HT_CNT_OP_EXHAUSTION);
        mv_release();
        return;
    }
    if stage == HT_STAGE_PREPARE {
        let range_key = HtRangeKey { vaddr, epoch };
        let range_value = HtRange {
            op,
            pages,
            dir,
            pad: 0,
            last_seq: 0,
        };
        // Upsert: a stale row for this address (a previous
        // conversion whose finish never arrived) yields to
        // the live conversion.
        if MV_HT_RANGES.insert(&range_key, &range_value, 0).is_err() {
            let _ = MV_HT_OPS.remove(&op_key);
            let _ = MV_HT_TASKS.remove(&key);
            mv_count(HT_CNT_RANGE_EXHAUSTION);
            mv_release();
        }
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

/// One conversion emission, threaded by pointer: BPF
/// subprograms take at most five arguments, so the submit
/// path carries one stack struct instead of a scalar fan-out.
struct TdxEmit {
    /// Wire kind (request or result).
    kind: u16,
    /// Direction code (share or restore).
    aux: u16,
    /// Operation token.
    op: u64,
    /// Retained entry nanoseconds.
    entry_ns: u64,
    /// Exit nanoseconds.
    exit_ns: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Signed native page count of the stage's call.
    pages: i32,
    /// Signed native stage result.
    result: i32,
}

/// Submit one conversion record; the sequence in `seq_out`
/// on emission, 0 on ring drop or sequence exhaustion.
#[inline(never)]
fn mv_submit(emit: &TdxEmit, seq_out: &mut u64) -> u64 {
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
    put_u16(&mut payload, MV_HT_OFF_KIND, emit.kind);
    put_u16(
        &mut payload,
        MV_HT_OFF_FLAGS,
        MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT,
    );
    put_u16(&mut payload, MV_HT_OFF_SOURCE, MV_HT_SOURCE_TDX_CONVERSIONS);
    put_u64(&mut payload, MV_HT_OFF_SEQ, sequence);
    put_u64(&mut payload, MV_HT_OFF_ENTRY_NS, emit.entry_ns);
    put_u64(&mut payload, MV_HT_OFF_EXIT_NS, emit.exit_ns);
    put_u64(&mut payload, MV_HT_OFF_TOKEN, emit.op);
    put_u64(&mut payload, MV_HT_OFF_GENERATION, 0);
    put_u64(&mut payload, MV_HT_OFF_EPOCH, emit.epoch);
    put_i32(&mut payload, MV_HT_OFF_PAGES, emit.pages);
    put_i32(&mut payload, MV_HT_OFF_RESULT, emit.result);
    put_u16(&mut payload, MV_HT_OFF_AUX, emit.aux);
    match MV_HOST.reserve_bytes(MV_HT_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            // No wakeup: the reader polls, and a wakeup IPI is itself a
            // host call that would re-enter this probe while it runs.
            wire.submit(BPF_RB_NO_WAKEUP as u64);
        }
        None => {
            mv_count(HT_CNT_RING_DROPS);
            return 0;
        }
    }
    mv_count(HT_CNT_EMITTED);
    *seq_out = sequence;
    1
}

/// Exit-side pairing and emission for one conversion stage:
/// match, submit, release.
///
/// The exit scans depths from the innermost out and the
/// first present row decides: a row whose operation detail
/// agrees (same token, same stage, same direction, same
/// entry time, entry not after the exit) pairs and is
/// consumed; anything else is unmatched and left untouched
/// for its own exit. A matched exit stays counted as active
/// through submission: the release runs only after the
/// ring submission completes, so an ACTIVE==0 sample proves
/// no matched exit is still between pairing and submission.
///
/// A matched prepare exit keeps the range row (its finish
/// pair still needs it) and stamps the emission sequence;
/// a matched finish exit retires the range row, but only
/// when it still names this operation (a nested conversion
/// on the same address may have republished it since).
/// Pages, direction, and result always come from this
/// stage's own call, verbatim. Unmatched exits emit no
/// record at all.
#[inline(never)]
fn mv_exit(stage: u16, vaddr: u64, pages: i32, enc: bool, result: i32) {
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
    let dir = mv_dir(enc);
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
                stage,
                dir,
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
                stage,
                dir,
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
    let kind = if stage == HT_STAGE_PREPARE {
        MV_HT_TDX_REQUEST
    } else {
        MV_HT_TDX_RESULT
    };
    let emit = TdxEmit {
        kind,
        aux: dir,
        op,
        entry_ns,
        exit_ns: now,
        epoch,
        pages,
        result,
    };
    let mut seq = 0u64;
    mv_submit(&emit, &mut seq);
    let range_key = HtRangeKey { vaddr, epoch };
    if stage == HT_STAGE_PREPARE {
        if let Some(row) = MV_HT_RANGES.get_ptr_mut(&range_key) {
            if unsafe { (*row).op } == op {
                unsafe { (*row).last_seq = seq };
            }
        }
    } else if let Some(row) = MV_HT_RANGES.get_ptr_mut(&range_key) {
        if unsafe { (*row).op } == op {
            let _ = MV_HT_RANGES.remove(&range_key);
        }
    }
    mv_release();
}

/// The `#VE` outcome hook: mint one operation token per
/// handler exit and emit one `VE_OBSERVE` record.
///
/// Exit-only records are this source's normal form, never
/// "unmatched": no pairing counter moves here. Nothing is
/// retained, so no ACTIVE ref is taken either.
#[inline(never)]
fn mv_ve(result: i32) {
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
    let mut op = 0u64;
    if mv_increment(HT_CNT_NEXT_TOKEN, MV_HT_ID_MAX, &mut op) == 0 {
        mv_count(HT_CNT_TOKEN_EXHAUSTION);
        return;
    }
    let slot = match MV_HT_SEQUENCE.get_ptr_mut(0) {
        Some(slot) => slot,
        None => {
            mv_overflow(HT_CNT_EXITS);
            return;
        }
    };
    let sequence = unsafe { *slot };
    if sequence == u64::MAX {
        mv_overflow(HT_CNT_EXITS);
        return;
    }
    unsafe { *slot = sequence + 1 };
    let mut payload = [0u8; MV_HT_LEN];
    put_u32(&mut payload, MV_HT_OFF_MAGIC, MV_HT_MAGIC);
    put_u16(&mut payload, MV_HT_OFF_VERSION, MV_HT_VERSION);
    put_u16(&mut payload, MV_HT_OFF_KIND, MV_HT_VE_OBSERVE);
    put_u16(&mut payload, MV_HT_OFF_FLAGS, MV_HT_FLAG_HAS_RESULT);
    put_u16(&mut payload, MV_HT_OFF_SOURCE, MV_HT_SOURCE_TDX_VE);
    put_u64(&mut payload, MV_HT_OFF_SEQ, sequence);
    put_u64(&mut payload, MV_HT_OFF_ENTRY_NS, 0);
    put_u64(&mut payload, MV_HT_OFF_EXIT_NS, now);
    put_u64(&mut payload, MV_HT_OFF_TOKEN, op);
    put_u64(&mut payload, MV_HT_OFF_GENERATION, 0);
    put_u64(&mut payload, MV_HT_OFF_EPOCH, epoch);
    put_i32(&mut payload, MV_HT_OFF_PAGES, 0);
    put_i32(&mut payload, MV_HT_OFF_RESULT, result);
    put_u16(&mut payload, MV_HT_OFF_AUX, 0);
    match MV_HOST.reserve_bytes(MV_HT_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            // No wakeup: the reader polls, and a wakeup IPI is itself a
            // host call that would re-enter this probe while it runs.
            wire.submit(BPF_RB_NO_WAKEUP as u64);
        }
        None => {
            mv_count(HT_CNT_RING_DROPS);
            return;
        }
    }
    mv_count(HT_CNT_EMITTED);
}

/// fentry on `tdx_enc_status_change_prepare`: mint and retain
/// one prepare operation.
#[fentry(function = "tdx_enc_status_change_prepare")]
pub fn mv_ht_tdx_prepare_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != HT_PREPARE_ARGC {
        mv_count(HT_CNT_IDENTITY_FAILURE);
        return 0;
    }
    let vaddr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    let enc: u8 = ctx.arg(2);
    mv_enter(HT_STAGE_PREPARE, vaddr, pages, enc != 0);
    0
}

/// fexit on `tdx_enc_status_change_prepare`: match and emit
/// one conversion request.
#[fexit(function = "tdx_enc_status_change_prepare")]
pub fn mv_ht_tdx_prepare_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != HT_PREPARE_ARGC {
        mv_count(HT_CNT_EXITS);
        mv_count(HT_CNT_IDENTITY_FAILURE);
        mv_count(HT_CNT_UNMATCHED);
        return 0;
    }
    let vaddr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    let enc: u8 = ctx.arg(2);
    let result: i32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(HT_CNT_EXITS);
            mv_count(HT_CNT_IDENTITY_FAILURE);
            mv_count(HT_CNT_UNMATCHED);
            return 0;
        }
    };
    mv_exit(HT_STAGE_PREPARE, vaddr, pages, enc != 0, result);
    0
}

/// fentry on `tdx_enc_status_change_finish`: join the
/// prepare's token and retain one finish operation.
#[fentry(function = "tdx_enc_status_change_finish")]
pub fn mv_ht_tdx_finish_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != HT_FINISH_ARGC {
        mv_count(HT_CNT_IDENTITY_FAILURE);
        return 0;
    }
    let vaddr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    let enc: u8 = ctx.arg(2);
    mv_enter(HT_STAGE_FINISH, vaddr, pages, enc != 0);
    0
}

/// fexit on `tdx_enc_status_change_finish`: match and emit
/// one conversion result.
#[fexit(function = "tdx_enc_status_change_finish")]
pub fn mv_ht_tdx_finish_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != HT_FINISH_ARGC {
        mv_count(HT_CNT_EXITS);
        mv_count(HT_CNT_IDENTITY_FAILURE);
        mv_count(HT_CNT_UNMATCHED);
        return 0;
    }
    let vaddr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    let enc: u8 = ctx.arg(2);
    let result: i32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(HT_CNT_EXITS);
            mv_count(HT_CNT_IDENTITY_FAILURE);
            mv_count(HT_CNT_UNMATCHED);
            return 0;
        }
    };
    mv_exit(HT_STAGE_FINISH, vaddr, pages, enc != 0, result);
    0
}

/// fexit on `tdx_handle_virt_exception`: observe one `#VE`
/// handler exit. No argument is read; only the boolean
/// return is observed (handled 0, unhandled -1).
#[fexit(function = "tdx_handle_virt_exception")]
pub fn mv_ht_ve_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != HT_VE_ARGC {
        mv_count(HT_CNT_EXITS);
        mv_count(HT_CNT_IDENTITY_FAILURE);
        return 0;
    }
    let handled: u8 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(HT_CNT_EXITS);
            mv_count(HT_CNT_IDENTITY_FAILURE);
            return 0;
        }
    };
    mv_ve(if handled != 0 { 0 } else { -1 });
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
static MEMVEIL_CHANNEL_HOST_TDX: [u8; 25] = *b"memveil-channel:host-tdx\0";

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
