//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil object-lifetimes BPF object: the set_memory fentry/fexit
//! producer plus its maps, built for bpfel-unknown-none.
//!
//! Four hooks, entry and exit of `set_memory_decrypted` and
//! `set_memory_encrypted`: entry/exit
//! pairing per bounded task/birth/epoch/depth operation; the
//! retained operation feeds a per-range identity table. Each requested range `(start_page, pages)`
//! owns one opaque token; the first share mints generation 1 and
//! every share-after-release (or share-after-quarantine) mints
//! the next generation on the same token. Exits emit MVLT v3
//! transition records (`created`, `live`, `released`,
//! `quarantined`) on `mv_lifetimes`.
//!
//! Pairing keys and range keys stay in kernel maps. The birth
//! timestamp reads through the host-resolved `mv_lt_offs` table
//! (aya emits no field relocations); the probe refuses pairing
//! when the table is missing or unreasonable.
//!
//! A fifth program, `mv_lt_dec_name`, prints the call stack of a
//! share as symbols into `mv_lt_stacks` and leaves its key in the
//! retained operation. It is a program of its own so that a kernel
//! that refuses it, or a run that is skipped, costs a name and never
//! a record: it counts nothing and touches no pairing state.
//!
//! `mv_lt_enc_name` does the same for the call that takes memory
//! back.
//!
//! The last one, `mv_lt_map_refused`, counts the requests for a buffer
//! in the I/O bounce pool that the kernel refused, and nothing else:
//! it keeps neither the device nor the size. It is optional as well.
//!
//! Emission bans: NO_FRAMES (stack addresses stay in the probe's
//! scratch; a symbol the kernel does not find is printed as an
//! address, and the host drops that text unseen), NO_TASK_NAMES
//! (task identity stays a transient map key). The first page of
//! each range and the direct map's base do reach the host: it
//! keeps them in memory while recording and never stores, logs
//! or shows them. No other pointer or address leaves the maps.
//!
//! Verifier shape: the four pairing hooks are thin stubs over BPF
//! subprograms (`#[inline(never)]`): counting, key build, poisoning, entry retain, and
//! the exit transition each verify once under their own
//! budget. Subprogram boundaries carry scalars and borrowed
//! pointers only.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::{
        bpf_ktime_get_ns, bpf_probe_read_kernel,
        generated::{bpf_get_current_task, bpf_get_stack},
    },
    macros::{fentry, fexit, map},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::{FEntryContext, FExitContext},
    EbpfContext as _,
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;
#[path = "../frames.rs"]
mod frames;

use crate::common::{
    count_cas, count_fetch_add, count_or, direct_caller, func_arg_cnt, slot_load, slot_store,
};
use crate::frames::{print_frame, FRAME_WORDS};
use memveil_ebpf_common::{
    mv_lt_birth_offset_usable, MV_LT_STACK_BYTES, MV_LT_STACK_FAILED,
    MV_LT_STACK_FRAMES, MV_LT_STACK_KEY, MV_LT_STACK_NONE, MV_LT_STACK_UNKEPT,
};

/// MVLT wire magic (`MVLT` in ASCII).
const MV_LT_MAGIC: u32 = 0x544C_564D;
/// Fixed MVLT wire record length in bytes.
const MV_LT_LEN: usize = 88;
/// Wire field offsets, matching the ebpf-common table.
const MV_LT_OFF_MAGIC: usize = 0;
/// Wire version field offset.
const MV_LT_OFF_VERSION: usize = 4;
/// Wire transition field offset.
const MV_LT_OFF_TRANSITION: usize = 6;
/// Wire flags field offset.
const MV_LT_OFF_FLAGS: usize = 8;
/// Wire direction field offset.
const MV_LT_OFF_DIRECTION: usize = 10;
/// Wire sequence field offset.
const MV_LT_OFF_SEQ: usize = 12;
/// Wire entry timestamp field offset.
const MV_LT_OFF_ENTRY_NS: usize = 20;
/// Wire exit timestamp field offset.
const MV_LT_OFF_EXIT_NS: usize = 28;
/// Wire token field offset.
const MV_LT_OFF_TOKEN: usize = 36;
/// Wire generation field offset.
const MV_LT_OFF_GENERATION: usize = 44;
/// Wire epoch field offset.
const MV_LT_OFF_EPOCH: usize = 52;
/// Wire pages field offset.
const MV_LT_OFF_PAGES: usize = 60;
/// Wire native result field offset.
const MV_LT_OFF_RESULT: usize = 64;
/// Wire start page field offset, after the reserved pair.
const MV_LT_OFF_START_PAGE: usize = 72;
/// Wire stack key field offset.
const MV_LT_OFF_STACK: usize = 80;
/// Layout check: the stack key ends the record.
const _: () = assert!(MV_LT_OFF_RESULT + 4 + 4 == MV_LT_OFF_START_PAGE);
const _: () = assert!(MV_LT_OFF_START_PAGE + 8 == MV_LT_OFF_STACK);
const _: () = assert!(MV_LT_OFF_STACK + 8 == MV_LT_LEN);

/// Wire transitions.
const MV_LT_CREATED: u16 = 1;
/// Live observation.
const MV_LT_LIVE: u16 = 2;
/// Released observation.
const MV_LT_RELEASED: u16 = 3;
/// Quarantined observation.
const MV_LT_QUARANTINED_OUT: u16 = 4;
/// Wire directions: 1 share (decrypt), 2 restore (encrypt).
const MV_LT_DIR_SHARE: u32 = 1;
/// Restore direction.
const MV_LT_DIR_RESTORE: u32 = 2;

/// Outstanding operations retained across task stacks.
const MV_LT_OPERATION_CAPACITY: u64 = 4096;
/// Tracked nesting depths per task.
const MV_LT_NESTING_CAPACITY: u64 = 8;
/// Lifetimes ring capacity in bytes.
const MV_LT_RING_BYTES: u32 = 8388608;
/// Highest assignable object token; the final u64 is exhaustion.
const MV_LT_TOKEN_MAX: u64 = u64::MAX - 1;
/// Expected wrapper argument count, verified live per firing.
const MV_LT_ARGC: i64 = 2;
/// Birth-offset usability (nonzero, divisible by 8, below
/// the shared ceiling) is one definition shared with
/// admission preflight: `mv_lt_birth_offset_usable` from
/// `memveil_ebpf_common`, called on every key build.

/// Counter indices: entries.
const MV_LT_ENTRIES: u32 = 0;
/// Exit observations.
const MV_LT_EXITS: u32 = 1;
/// Matched exits.
const MV_LT_MATCHED: u32 = 2;
/// Unmatched exits.
const MV_LT_UNMATCHED: u32 = 3;
/// Emitted records.
const MV_LT_EMITTED: u32 = 4;
/// Ring reserve failures.
const MV_LT_RING_DROPS: u32 = 5;
/// Operation budget exhaustion.
const MV_LT_OPERATION_EXHAUSTION: u32 = 6;
/// Range-table budget exhaustion.
const MV_LT_RANGE_EXHAUSTION: u32 = 7;
/// Token space exhaustion.
const MV_LT_TOKEN_EXHAUSTION: u32 = 8;
/// Task identity read failures.
const MV_LT_IDENTITY_FAILURE: u32 = 9;
/// Nesting budget exhaustion.
const MV_LT_NESTING_EXHAUSTION: u32 = 10;
/// Sticky overflow bits.
const MV_LT_OVERFLOW: u32 = 11;
/// Currently retained operations.
const MV_LT_ACTIVE: u32 = 12;
/// Last assigned object token.
const MV_LT_NEXT_TOKEN: u32 = 13;
/// Quarantined records emitted.
const MV_LT_QUARANTINED: u32 = 14;
/// Pages of ranges that a call shared and that were not live.
const MV_LT_SHARED_PAGES: u32 = 16;
/// Pages of such ranges that a call gave back. The host reads it first: a call
/// in between can then only look like more that is still shared.
const MV_LT_RETURNED_PAGES: u32 = 15;
/// Sticky overflow bit: a range-row update took the
/// generation-overlap fallback (bounded lock acquire
/// failed, row untouched). Bits 0-14 keep their
/// counter-wrap meaning.
const MV_LT_OVERLAP_BIT: u32 = 15;
/// Bounded spin-bit acquire tries (same shape as the
/// checked-increment CAS loop).
const MV_LT_LOCK_RETRIES: u32 = 16;

/// Pairing key: transient task identity plus epoch and depth.
/// Internal map key only; never enters the wire.
#[repr(C)]
#[derive(Clone, Copy)]
struct LtKey {
    /// Current task pointer (transient).
    task: u64,
    /// Task birth timestamp (transient).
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
struct LtTask {
    /// Current nesting depth.
    depth: u64,
    /// Nonzero once pairing is unavailable.
    poisoned: u32,
    /// First depth entered after the admission closed; zero for none.
    /// Every deeper entry came later still. Depths stay far below the limit.
    closed_from: u32,
}

/// One retained entry-side operation.
#[repr(C)]
#[derive(Clone, Copy)]
struct LtOp {
    /// Entry monotonic nanoseconds.
    entry_ns: u64,
    /// Requested range start page (`addr >> 12`).
    start_page: u64,
    /// Bound object token joined at entry.
    bound_token: u64,
    /// Bound reuse generation joined at entry: an exit
    /// whose bound generation no longer matches the range
    /// row refuses the update and quarantines the bound
    /// identity instead.
    bound_generation: u64,
    /// Signed native requested pages.
    pages: i32,
    /// Direction: 1 share, 2 restore.
    direction: u32,
    /// Key of the caller's stack, or a `MV_LT_STACK_*` reason.
    stack: u64,
}

/// Range identity key: the requested `(start_page, pages)`
/// pair. Internal map key only.
#[repr(C)]
#[derive(Clone, Copy)]
struct LtRangeKey {
    /// Requested range start page.
    start_page: u64,
    /// Requested page count.
    pages: u32,
    /// Reserved, always zero.
    reserved: u32,
}

/// Per-range identity and lifecycle state.
#[repr(C)]
#[derive(Clone, Copy)]
struct LtRange {
    /// Opaque object token.
    token: u64,
    /// Reuse generation (shares-after-release mint anew).
    generation: u64,
    /// Status: 1 created, 2 live, 3 released, 4 quarantined.
    status: u32,
    /// Cross-CPU spin bit: 0 free, 1 held. The (status,
    /// spin) pair updates as one u64, so the value size
    /// stays 24 bytes.
    reserved: u32,
}

/// One call stack as the kernel prints it, innermost frame first.
#[repr(C)]
struct LtStack {
    /// Frames the kernel gave; one above the text means that it goes on.
    count: u64,
    /// NUL-terminated text per frame, zero-filled.
    text: [[u64; FRAME_WORDS]; MV_LT_STACK_FRAMES],
    /// Text of the direct caller; empty when it is not known.
    caller: [u64; FRAME_WORDS],
}

const _: () = assert!(core::mem::size_of::<LtStack>() == MV_LT_STACK_BYTES);

/// Scratch of a naming program. None runs twice at once on a CPU, but one can
/// interrupt the other: slot 0 is for shares, slot 1 for returns.
#[repr(C)]
struct LtScratch {
    /// Return addresses; they never leave this map.
    frames: [u64; MV_LT_STACK_FRAMES + 1],
    /// The one to the direct caller; zero when it is not known.
    caller: u64,
    /// The stack being printed.
    stack: LtStack,
}

/// Admission control block, written by the host with readback.
#[repr(C)]
#[derive(Clone, Copy)]
struct LtControl {
    /// Capture admission epoch; zero disables.
    epoch: u64,
    /// Admission start; entries before it stay unretained.
    start_ns: u64,
    /// Admission end; calls that begin after it are not in the recording.
    end_ns: u64,
    /// Nonzero while entry admission is open.
    open: u64,
    /// Nonzero while observation runs.
    observe: u64,
    /// Reserved, always zero.
    reserved: u64,
}

#[map(name = "mv_lt_tasks")]
static MV_LT_TASKS: HashMap<LtKey, LtTask> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_lt_ops")]
static MV_LT_OPS: HashMap<LtKey, LtOp> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_lt_control")]
static MV_LT_CONTROL: Array<LtControl> = Array::with_max_entries(1, 0);

#[map(name = "mv_lt_counts")]
static MV_LT_COUNTS: Array<u64> = Array::with_max_entries(17, 0);

#[map(name = "mv_lt_sequence")]
static MV_LT_SEQUENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "mv_lt_ranges")]
static MV_LT_RANGES: HashMap<LtRangeKey, LtRange> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_lifetimes")]
static MV_LIFETIMES: RingBuf = RingBuf::with_byte_size(MV_LT_RING_BYTES, 0);

/// Printed stacks by the hash of their text, each kept once.
#[map(name = "mv_lt_stacks")]
static MV_LT_STACKS: HashMap<u64, LtStack> = HashMap::with_max_entries(1024, 0);

#[map(name = "mv_lt_scratch")]
static MV_LT_SCRATCH: PerCpuArray<LtScratch> = PerCpuArray::with_max_entries(2, 0);

/// Slot 0: host-resolved `task_struct.start_boottime` byte offset.
/// Slot 1: address of `page_offset_base`, zero when unknown.
/// Slot 2: its value, filled by the first admitted entry.
#[map(name = "mv_lt_offs")]
static MV_LT_OFFS: Array<u64> = Array::with_max_entries(3, 0);

/// Requests for a bounce buffer that were refused, see `mv_lt_map_refused`.
#[map(name = "mv_lt_refused")]
static MV_LT_REFUSED: Array<u64> = Array::with_max_entries(1, 0);

/// Set the sticky overflow bit for one counter.
#[inline(never)]
fn mv_overflow(index: u32) {
    if let Some(bits) = MV_LT_COUNTS.get_ptr_mut(MV_LT_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << index) };
    }
}

/// Checked saturating increment: 1 with the new value in `out` on
/// success, 0 at the ceiling, on contention, or when the slot is
/// missing. At most 16 CAS retries.
#[inline(never)]
fn mv_increment(index: u32, ceiling: u64, out: &mut u64) -> u64 {
    let slot = match MV_LT_COUNTS.get_ptr_mut(index) {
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

/// Add the pages of one range.
#[inline(never)]
fn mv_pages(index: u32, pages: i32) {
    if pages <= 0 {
        return;
    }
    if let Some(slot) = MV_LT_COUNTS.get_ptr_mut(index) {
        unsafe { count_fetch_add(slot, pages as u64) };
    }
}

/// Release one retained operation.
#[inline(never)]
fn mv_release() {
    if let Some(slot) = MV_LT_COUNTS.get_ptr_mut(MV_LT_ACTIVE) {
        unsafe { count_fetch_add(slot, u64::MAX) };
    }
}

/// Persist generation-overlap uncertainty: the bounded
/// lock acquire failed, so the update did not apply. The
/// sticky bit folds into transport loss on the host.
#[inline(never)]
fn mv_overlap() {
    if let Some(bits) = MV_LT_COUNTS.get_ptr_mut(MV_LT_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << MV_LT_OVERLAP_BIT) };
    }
}

/// Acquire one range row's spin bit with a bounded
/// compare-and-swap: 1 with the row status in `out` on
/// success, 0 when the bit stays held past the bound. The
/// (status, spin) pair reads and swaps as one u64, so the
/// acquire observes a consistent word.
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`, and `out` must be a writable u32 slot.
#[inline(never)]
unsafe fn mv_range_lock(row: *mut LtRange, out: *mut u32) -> u64 {
    let pair = unsafe { core::ptr::addr_of_mut!((*row).status) as *mut u64 };
    for _ in 0..MV_LT_LOCK_RETRIES {
        let seen = unsafe { slot_load(pair) };
        if (seen >> 32) != 0 {
            continue;
        }
        let want = seen | (1u64 << 32);
        if unsafe { count_cas(pair, seen, want) } == seen {
            unsafe { *out = seen as u32 };
            return 1;
        }
    }
    0
}

/// Publish `status` and release one range row's spin bit
/// in one compare-and-swap. The caller holds the bit, so
/// no contender can fail the swap; the LOCK form orders
/// the critical section before the release.
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`, with the spin bit held by this firing.
#[inline(never)]
unsafe fn mv_range_unlock(row: *mut LtRange, status: u32) {
    let pair = unsafe { core::ptr::addr_of_mut!((*row).status) as *mut u64 };
    let seen = unsafe { slot_load(pair) };
    let _ = unsafe { count_cas(pair, seen, u64::from(status)) };
}

/// Build the pairing key for the current task into `out` (1), or
/// refuse pairing and count it (0).
#[inline(never)]
fn mv_key(epoch: u64, out: &mut LtKey) -> u64 {
    if mv_find_key(epoch, out) == 0 {
        mv_count(MV_LT_IDENTITY_FAILURE);
        return 0;
    }
    1
}

/// Build the pairing key for the current task into `out` (1), or
/// refuse (0).
#[inline(never)]
fn mv_find_key(epoch: u64, out: &mut LtKey) -> u64 {
    // The task address as a plain number: adding a run-time
    // offset to the typed task pointer is refused by older
    // verifiers (6.12), so the birth read goes through the helper.
    let task = unsafe { bpf_get_current_task() };
    if task == 0 {
        return 0;
    }
    let off = match MV_LT_OFFS.get_ptr(0) {
        Some(slot) => unsafe { *slot },
        None => return 0,
    };
    // The shared usability rule: zero would read
    // task_struct at offset zero and a misaligned or absurd
    // offset would fault or alias pool memory, so an
    // unusable offset refuses pairing.
    if !mv_lt_birth_offset_usable(off) {
        return 0;
    }
    let birth = unsafe { bpf_probe_read_kernel(task.wrapping_add(off) as *const u64) };
    match birth {
        Ok(birth) => {
            *out = LtKey {
                task,
                birth,
                epoch,
                depth: 0,
                reserved: 0,
            };
            1
        }
        Err(_) => 0,
    }
}

/// Read the direct map's base once, for the host to tell direct-map
/// pages from other mappings. A failed read leaves it unknown.
#[inline(never)]
fn mv_direct_base() {
    let address = match MV_LT_OFFS.get_ptr(1) {
        Some(slot) => unsafe { *slot },
        None => return,
    };
    let value = match MV_LT_OFFS.get_ptr_mut(2) {
        Some(slot) => slot,
        None => return,
    };
    if address == 0 || unsafe { *value } != 0 {
        return;
    }
    if let Ok(base) = unsafe { bpf_probe_read_kernel(address as *const u64) } {
        unsafe { *value = base };
    }
}

/// True while no identity read has failed on this object lifetime.
#[inline(never)]
fn mv_identity_healthy() -> bool {
    match MV_LT_COUNTS.get_ptr(MV_LT_IDENTITY_FAILURE) {
        Some(slot) => unsafe { *slot == 0 },
        None => false,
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
unsafe fn mv_poison(key: &mut LtKey, task: *mut LtTask) {
    unsafe { (*task).poisoned = 1 };
    for depth in 1..=MV_LT_NESTING_CAPACITY {
        key.depth = depth as u32;
        if MV_LT_OPS.get_ptr_mut(&*key).is_some() && MV_LT_OPS.remove(&*key).is_ok() {
            mv_release();
        }
    }
    key.depth = 0;
}

/// Join one present range row: a share on a released or
/// quarantined line mints the next generation on the same
/// token; every other entry joins unchanged. 1 joined, 0 on
/// generation exhaustion or lock contention. The joined
/// identity lands in the bound outputs, so the exit can
/// refuse a generation that advanced after its entry. The
/// join holds the row spin bit, so the read, the mint, and
/// the status publish are atomic against exits.
///
/// # Safety
///
/// `row` must be a live map-value pointer from `get_ptr_mut`,
/// and the bound outputs must be writable u64 slots.
#[inline(never)]
unsafe fn mv_range_join(
    row: *mut LtRange,
    direction: u32,
    bound_token: *mut u64,
    bound_generation: *mut u64,
) -> u64 {
    let mut status = 0u32;
    if unsafe { mv_range_lock(row, &mut status) } == 0 {
        // Contended: refuse the retain without touching
        // the row; the exit arrives unmatched and
        // quarantines, the exhaustion shape.
        mv_overlap();
        return 0;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    let terminal = status == MV_LT_RELEASED as u32 || status == MV_LT_QUARANTINED_OUT as u32;
    if direction == MV_LT_DIR_SHARE && terminal {
        if generation == u64::MAX {
            unsafe { mv_range_unlock(row, status) };
            mv_count(MV_LT_RANGE_EXHAUSTION);
            return 0;
        }
        unsafe {
            slot_store(
                core::ptr::addr_of_mut!((*row).generation),
                generation + 1,
            )
        };
        unsafe { mv_range_unlock(row, MV_LT_CREATED as u32) };
        unsafe {
            *bound_token = token;
            *bound_generation = generation + 1;
        }
        return 1;
    }
    unsafe { mv_range_unlock(row, status) };
    unsafe {
        *bound_token = token;
        *bound_generation = generation;
    }
    1
}

/// Entry-side identity step: mint or join the range line.
///
/// Missing ranges mint `(fresh token, 1, created)`; present
/// rows join per [`mv_range_join`]. A failed insert re-reads
/// before refusing, so a lost creation race joins the
/// winner instead of refusing a healthy range. 1 leaves the
/// row ready for the exit transition with the joined
/// identity in the bound outputs; 0 refuses the retain.
/// The bound outputs must point at writable u64 slots.
#[inline(never)]
fn mv_range_enter(
    start_page: u64,
    pages: i32,
    direction: u32,
    bound_token: *mut u64,
    bound_generation: *mut u64,
) -> u64 {
    let key = LtRangeKey {
        start_page,
        pages: pages as u32,
        reserved: 0,
    };
    if let Some(row) = MV_LT_RANGES.get_ptr_mut(&key) {
        return unsafe { mv_range_join(row, direction, bound_token, bound_generation) };
    }
    let mut token = 0u64;
    if mv_increment(MV_LT_NEXT_TOKEN, MV_LT_TOKEN_MAX, &mut token) == 0 {
        mv_count(MV_LT_TOKEN_EXHAUSTION);
        return 0;
    }
    let row = LtRange {
        token,
        generation: 1,
        status: MV_LT_CREATED as u32,
        reserved: 0,
    };
    if MV_LT_RANGES.insert(&key, &row, BPF_NOEXIST as u64).is_err() {
        // Lost race or full table: a present row now means a
        // concurrent entry won the creation, so join it; a
        // still-absent row is genuine exhaustion.
        if let Some(row) = MV_LT_RANGES.get_ptr_mut(&key) {
            return unsafe { mv_range_join(row, direction, bound_token, bound_generation) };
        }
        mv_count(MV_LT_RANGE_EXHAUSTION);
        return 0;
    }
    unsafe {
        *bound_token = token;
        *bound_generation = 1;
    }
    1
}

/// Entry-side pairing: retain one operation.
///
/// The ACTIVE ref spans admission: the increment precedes
/// the first admission read, so a close-time ACTIVE==0
/// sample after the admission write proves no entry is in
/// progress and none is retained. Every path below that
/// does not retain an operation releases the ref; the
/// retained operation keeps it until release.
#[inline(never)]
fn mv_enter(direction: u32, addr: u64, pages: i32) {
    let control = match MV_LT_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let mut active = 0u64;
    if mv_increment(MV_LT_ACTIVE, MV_LT_OPERATION_CAPACITY, &mut active) == 0 {
        mv_count(MV_LT_OPERATION_EXHAUSTION);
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
        mv_count(MV_LT_ENTRIES);
        mv_direct_base();
    }
    let mut key = LtKey {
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
    if MV_LT_TASKS.get_ptr_mut(&key).is_none() {
        let empty = LtTask {
            depth: 0,
            poisoned: 0,
            closed_from: 0,
        };
        if MV_LT_TASKS
            .insert(&key, &empty, BPF_NOEXIST as u64)
            .is_err()
        {
            mv_count(MV_LT_OPERATION_EXHAUSTION);
            mv_release();
            return;
        }
    }
    let task = match MV_LT_TASKS.get_ptr_mut(&key) {
        Some(task) => task,
        None => {
            mv_count(MV_LT_OPERATION_EXHAUSTION);
            mv_release();
            return;
        }
    };
    let seen = unsafe { (*task).depth };
    if seen == u64::MAX {
        unsafe { mv_poison(&mut key, task) };
        mv_overflow(MV_LT_NESTING_EXHAUSTION);
        mv_release();
        return;
    }
    unsafe { (*task).depth = seen + 1 };
    if seen + 1 > MV_LT_NESTING_CAPACITY {
        mv_count(MV_LT_NESTING_EXHAUSTION);
        unsafe { mv_poison(&mut key, task) };
        mv_release();
        return;
    }
    // Refused only because the recording is over: its exit is no gap. One
    // that began before the close keeps an unmatched exit.
    let end_ns = unsafe { (*control).end_ns };
    if open == 0 && end_ns != 0 && now >= end_ns && unsafe { (*task).closed_from } == 0 {
        unsafe { (*task).closed_from = (seen + 1) as u32 };
    }
    if unsafe { (*task).poisoned } != 0 || !eligible {
        mv_release();
        return;
    }
    // Identity before retention: a refused range refuses the
    // operation, so no retained entry lacks its range row.
    // The joined identity binds into the retained operation,
    // so a delayed exit can never update a generation minted
    // after its entry.
    let mut bound_token = 0u64;
    let mut bound_generation = 0u64;
    if mv_range_enter(
        addr >> 12,
        pages,
        direction,
        &mut bound_token,
        &mut bound_generation,
    ) == 0
    {
        unsafe { mv_poison(&mut key, task) };
        mv_release();
        return;
    }
    key.depth = (seen + 1) as u32;
    let op = LtOp {
        entry_ns: now,
        start_page: addr >> 12,
        bound_token,
        bound_generation,
        pages,
        direction,
        stack: MV_LT_STACK_NONE,
    };
    if MV_LT_OPS.insert(&key, &op, BPF_NOEXIST as u64).is_err() {
        mv_release();
        mv_count(MV_LT_OPERATION_EXHAUSTION);
        unsafe { mv_poison(&mut key, task) };
    }
}

/// Find the operation that `mv_enter` just retained for this call.
#[inline(always)]
fn mv_retained(direction: u32, start_page: u64, pages: i32) -> Option<*mut LtOp> {
    let control = MV_LT_CONTROL.get_ptr(0)?;
    let epoch = unsafe { (*control).epoch };
    if epoch == 0 || unsafe { (*control).observe } == 0 {
        return None;
    }
    let mut key = LtKey {
        task: 0,
        birth: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
    };
    if mv_find_key(epoch, &mut key) == 0 {
        return None;
    }
    let task = MV_LT_TASKS.get_ptr(&key)?;
    let depth = unsafe { (*task).depth };
    if unsafe { (*task).poisoned } != 0 || depth == 0 || depth > MV_LT_NESTING_CAPACITY {
        return None;
    }
    key.depth = depth as u32;
    let op = MV_LT_OPS.get_ptr_mut(&key)?;
    let same = unsafe {
        (*op).direction == direction && (*op).pages == pages && (*op).start_page == start_page
    };
    same.then_some(op)
}

/// Print the current stack and keep it; its key, or why there is none.
#[inline(always)]
fn mv_stack(ctx: &FEntryContext, slot: u32) -> u64 {
    let scratch = match MV_LT_SCRATCH.get_ptr_mut(slot) {
        Some(scratch) => scratch,
        None => return MV_LT_STACK_FAILED,
    };
    let frames = unsafe { core::ptr::addr_of_mut!((*scratch).frames) as *mut u64 };
    let stack = unsafe { core::ptr::addr_of_mut!((*scratch).stack) };
    let size = (8 * (MV_LT_STACK_FRAMES + 1)) as u32;
    let got = unsafe { bpf_get_stack(ctx.as_ptr(), frames as *mut _, size, 0) } as i64;
    if got < 8 {
        return MV_LT_STACK_FAILED;
    }
    let count = got as u64 / 8;
    let caller = unsafe { core::ptr::addr_of_mut!((*scratch).caller) };
    // Before printing, which changes the addresses.
    let known = unsafe { direct_caller(ctx.as_ptr(), &(*scratch).frames) };
    unsafe { slot_store(caller, known) };
    unsafe { slot_store(core::ptr::addr_of_mut!((*stack).count), count) };
    let text = unsafe { core::ptr::addr_of_mut!((*stack).text) as *mut u64 };
    let mut hash = count;
    for at in 0..MV_LT_STACK_FRAMES {
        // Safety: `at` is below the length of both arrays.
        hash = unsafe {
            print_frame(
                frames.add(at),
                text.add(at * FRAME_WORDS),
                (at as u64) < count,
                hash,
            )
        };
    }
    let last = unsafe { core::ptr::addr_of_mut!((*stack).caller) as *mut u64 };
    hash = unsafe { print_frame(caller, last, known != 0, hash) };
    let key = hash | MV_LT_STACK_KEY;
    if MV_LT_STACKS.get_ptr(&key).is_some() {
        return key;
    }
    let _ = MV_LT_STACKS.insert(&key, unsafe { &*stack }, BPF_NOEXIST as u64);
    // Another CPU may have kept the same text.
    if MV_LT_STACKS.get_ptr(&key).is_some() {
        key
    } else {
        MV_LT_STACK_UNKEPT
    }
}

/// Little-endian field writers over the wire record.
#[inline(always)]
fn put_u16(wire: &mut [u8; MV_LT_LEN], off: usize, value: u16) {
    wire[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u32 field writer.
#[inline(always)]
fn put_u32(wire: &mut [u8; MV_LT_LEN], off: usize, value: u32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u64 field writer.
#[inline(always)]
fn put_u64(wire: &mut [u8; MV_LT_LEN], off: usize, value: u64) {
    wire[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian i32 field writer (signed native values stay signed).
#[inline(always)]
fn put_i32(wire: &mut [u8; MV_LT_LEN], off: usize, value: i32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Exit-side working set, threaded by pointer: BPF
/// subprograms take at most five arguments, so the exit path
/// carries one stack struct instead of a scalar fan-out.
struct LtExit {
    /// Requested range start page.
    start_page: u64,
    /// Retained entry nanoseconds (0 when unmatched).
    entry_ns: u64,
    /// Exit nanoseconds.
    exit_ns: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Bound object token from the retained entry.
    bound_token: u64,
    /// Bound reuse generation from the retained entry.
    bound_generation: u64,
    /// Resolved object token.
    token: u64,
    /// Resolved reuse generation.
    generation: u64,
    /// Signed native requested pages.
    pages: i32,
    /// Signed native wrapper result.
    result: i32,
    /// Direction: 1 share, 2 restore.
    direction: u32,
    /// Key of the caller's stack, or a `MV_LT_STACK_*` reason.
    stack: u64,
    /// Computed transition.
    transition: u16,
    /// Nonzero when the exit matched a retained entry.
    matched: u16,
}

/// Resolve the transition for one exit into `work`.
///
/// A matched exit applies its outcome to the range row: a
/// nonzero result quarantines the line; a clean share on a
/// created line emits `created` and opens it live; a clean
/// restore releases from any status; anything else observes.
/// An unmatched exit quarantines the range row its live
/// arguments name (or marks unattributable when none
/// exists). A matched exit whose bound identity no longer
/// matches the row (a generation minted after its entry)
/// refuses the update: the row stays untouched and the
/// exit emits `quarantined` on the bound identity. The
/// check and the status publish hold the row spin bit, so
/// no generation advance can interleave between them; a
/// failed acquire takes the overlap fallback below.
#[inline(never)]
fn mv_transition(work: *mut LtExit) {
    let start_page = unsafe { (*work).start_page };
    let pages = unsafe { (*work).pages };
    let direction = unsafe { (*work).direction };
    let result = unsafe { (*work).result };
    let matched = unsafe { (*work).matched };
    let bound_token = unsafe { (*work).bound_token };
    let bound_generation = unsafe { (*work).bound_generation };
    let key = LtRangeKey {
        start_page,
        pages: pages as u32,
        reserved: 0,
    };
    let row = match MV_LT_RANGES.get_ptr_mut(&key) {
        Some(row) => row,
        None => {
            unsafe {
                (*work).token = 0;
                (*work).generation = 0;
                (*work).transition = MV_LT_QUARANTINED_OUT;
            }
            return;
        }
    };
    let mut status = 0u32;
    if unsafe { mv_range_lock(row, &mut status) } == 0 {
        // Overlap fallback: the row stays untouched and the
        // exit quarantines its bound identity (matched) or
        // best-effort row identity (unmatched).
        mv_overlap();
        if matched != 0 {
            unsafe {
                (*work).token = bound_token;
                (*work).generation = bound_generation;
            }
        } else {
            unsafe {
                (*work).token = (*row).token;
                (*work).generation = (*row).generation;
            }
        }
        unsafe {
            (*work).transition = MV_LT_QUARANTINED_OUT;
        }
        return;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    if matched != 0 && (bound_token != token || bound_generation != generation) {
        // The bound generation advanced after this entry:
        // refuse the update and quarantine the bound
        // identity, leaving the current row untouched.
        unsafe { mv_range_unlock(row, status) };
        unsafe {
            (*work).token = bound_token;
            (*work).generation = bound_generation;
            (*work).transition = MV_LT_QUARANTINED_OUT;
        }
        return;
    }
    let (transition, publish) = if matched == 0 || result != 0 {
        (MV_LT_QUARANTINED_OUT, MV_LT_QUARANTINED_OUT as u32)
    } else if direction == MV_LT_DIR_SHARE {
        if status == MV_LT_CREATED as u32 {
            (MV_LT_CREATED, MV_LT_LIVE as u32)
        } else {
            (MV_LT_LIVE, MV_LT_LIVE as u32)
        }
    } else if status == MV_LT_RELEASED as u32 {
        (MV_LT_RELEASED, status)
    } else {
        (MV_LT_RELEASED, MV_LT_RELEASED as u32)
    };
    unsafe { mv_range_unlock(row, publish) };
    // A range that no call shared is older: its return is not counted.
    let was_live = status == MV_LT_LIVE as u32;
    if publish == MV_LT_LIVE as u32 && !was_live {
        mv_pages(MV_LT_SHARED_PAGES, pages);
    } else if publish == MV_LT_RELEASED as u32 && was_live {
        mv_pages(MV_LT_RETURNED_PAGES, pages);
    }
    unsafe {
        (*work).token = token;
        (*work).generation = generation;
        (*work).transition = transition;
    }
}

/// Submit the resolved exit record; 1 on emission, 0 on ring
/// drop or sequence exhaustion.
#[inline(never)]
fn mv_submit(work: *const LtExit) -> u64 {
    let slot = match MV_LT_SEQUENCE.get_ptr_mut(0) {
        Some(slot) => slot,
        None => {
            mv_overflow(MV_LT_EXITS);
            return 0;
        }
    };
    let sequence = unsafe { *slot };
    if sequence == u64::MAX {
        mv_overflow(MV_LT_EXITS);
        return 0;
    }
    unsafe { *slot = sequence + 1 };
    let transition = unsafe { (*work).transition };
    let direction = unsafe { (*work).direction };
    let mut payload = [0u8; MV_LT_LEN];
    put_u32(&mut payload, MV_LT_OFF_MAGIC, MV_LT_MAGIC);
    put_u16(&mut payload, MV_LT_OFF_VERSION, 3);
    put_u16(&mut payload, MV_LT_OFF_TRANSITION, transition);
    put_u16(&mut payload, MV_LT_OFF_FLAGS, 0);
    put_u16(&mut payload, MV_LT_OFF_DIRECTION, direction as u16);
    put_u64(&mut payload, MV_LT_OFF_SEQ, sequence);
    put_u64(&mut payload, MV_LT_OFF_ENTRY_NS, unsafe {
        (*work).entry_ns
    });
    put_u64(&mut payload, MV_LT_OFF_EXIT_NS, unsafe {
        (*work).exit_ns
    });
    put_u64(&mut payload, MV_LT_OFF_TOKEN, unsafe { (*work).token });
    put_u64(&mut payload, MV_LT_OFF_GENERATION, unsafe {
        (*work).generation
    });
    put_u64(&mut payload, MV_LT_OFF_EPOCH, unsafe { (*work).epoch });
    put_i32(&mut payload, MV_LT_OFF_PAGES, unsafe { (*work).pages });
    put_i32(&mut payload, MV_LT_OFF_RESULT, unsafe {
        (*work).result
    });
    put_u64(&mut payload, MV_LT_OFF_START_PAGE, unsafe {
        (*work).start_page
    });
    put_u64(&mut payload, MV_LT_OFF_STACK, unsafe { (*work).stack });
    match MV_LIFETIMES.reserve_bytes(MV_LT_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            wire.submit(0);
        }
        None => {
            mv_count(MV_LT_RING_DROPS);
            return 0;
        }
    }
    mv_count(MV_LT_EMITTED);
    if transition == MV_LT_QUARANTINED_OUT {
        mv_count(MV_LT_QUARANTINED);
    }
    1
}

/// Exit-side pairing and emission: match, transition, submit.
#[inline(never)]
fn mv_exit(direction: u32, addr: u64, pages: i32, result: i32) {
    let control = match MV_LT_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let mut work = LtExit {
        start_page: addr >> 12,
        entry_ns: 0,
        exit_ns: now,
        epoch,
        bound_token: 0,
        bound_generation: 0,
        token: 0,
        generation: 0,
        pages,
        result,
        direction,
        stack: MV_LT_STACK_NONE,
        transition: 0,
        matched: 0,
    };
    let mut key = LtKey {
        task: 0,
        birth: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
    };
    // A matched exit stays counted as active through
    // submission: the release below runs only after the
    // transition and the ring submission complete, so an
    // ACTIVE==0 sample proves no matched exit is still
    // between pairing and submission.
    let mut held = false;
    let mut after_close = false;
    if mv_key(epoch, &mut key) != 0 {
        if let Some(task) = MV_LT_TASKS.get_ptr_mut(&key) {
            if unsafe { (*task).depth } != 0 {
                if !mv_identity_healthy() {
                    unsafe { mv_poison(&mut key, task) };
                }
                let poisoned = unsafe { (*task).poisoned };
                let depth = unsafe { (*task).depth };
                let closed_from = unsafe { (*task).closed_from };
                after_close = poisoned == 0 && closed_from != 0 && depth >= closed_from as u64;
                if poisoned == 0 && depth <= MV_LT_NESTING_CAPACITY {
                    key.depth = depth as u32;
                    if let Some(op) = MV_LT_OPS.get_ptr(&key) {
                        let op_direction = unsafe { (*op).direction };
                        let op_pages = unsafe { (*op).pages };
                        let op_start = unsafe { (*op).start_page };
                        let op_entry = unsafe { (*op).entry_ns };
                        let op_token = unsafe { (*op).bound_token };
                        let op_generation = unsafe { (*op).bound_generation };
                        let op_stack = unsafe { (*op).stack };
                        if op_direction == direction
                            && op_pages == pages
                            && op_start == work.start_page
                            && op_entry <= now
                        {
                            work.entry_ns = op_entry;
                            work.bound_token = op_token;
                            work.bound_generation = op_generation;
                            work.stack = op_stack;
                            if MV_LT_OPS.remove(&key).is_ok() {
                                held = true;
                                work.matched = 1;
                            } else {
                                unsafe { mv_poison(&mut key, task) };
                            }
                        } else {
                            unsafe { mv_poison(&mut key, task) };
                        }
                    }
                }
                key.depth = 0;
                unsafe { (*task).depth -= 1 };
                if unsafe { (*task).depth } == 0 {
                    let _ = MV_LT_TASKS.remove(&key);
                }
            }
        }
    }
    if after_close {
        return;
    }
    mv_count(MV_LT_EXITS);
    mv_count(if work.matched != 0 {
        MV_LT_MATCHED
    } else {
        MV_LT_UNMATCHED
    });
    mv_transition(&mut work);
    mv_submit(&work);
    if held {
        mv_release();
    }
}

/// fentry on `set_memory_decrypted`: retain one share operation.
#[fentry(function = "set_memory_decrypted")]
pub fn mv_lt_dec_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_LT_ARGC {
        mv_count(MV_LT_IDENTITY_FAILURE);
        return 0;
    }
    let addr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    mv_enter(MV_LT_DIR_SHARE, addr, pages);
    0
}

/// fentry on `set_memory_decrypted`: name the caller of the share that
/// `mv_lt_dec_enter` retained. The kernel runs the program attached last
/// first, so this one is attached before it.
#[fentry(function = "set_memory_decrypted")]
pub fn mv_lt_dec_name(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_LT_ARGC {
        return 0;
    }
    let addr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    if let Some(op) = mv_retained(MV_LT_DIR_SHARE, addr >> 12, pages) {
        let stack = mv_stack(&ctx, 0);
        unsafe { slot_store(core::ptr::addr_of_mut!((*op).stack), stack) };
    }
    0
}

/// fentry on `set_memory_encrypted`: name the caller of the return.
#[fentry(function = "set_memory_encrypted")]
pub fn mv_lt_enc_name(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_LT_ARGC {
        return 0;
    }
    let addr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    if let Some(op) = mv_retained(MV_LT_DIR_RESTORE, addr >> 12, pages) {
        let stack = mv_stack(&ctx, 1);
        unsafe { slot_store(core::ptr::addr_of_mut!((*op).stack), stack) };
    }
    0
}

/// fexit on `set_memory_decrypted`: match and emit one share result.
#[fexit(function = "set_memory_decrypted")]
pub fn mv_lt_dec_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_LT_ARGC {
        mv_count(MV_LT_IDENTITY_FAILURE);
        return 0;
    }
    let addr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    let result: i32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_LT_EXITS);
            mv_count(MV_LT_IDENTITY_FAILURE);
            mv_count(MV_LT_UNMATCHED);
            return 0;
        }
    };
    mv_exit(MV_LT_DIR_SHARE, addr, pages, result);
    0
}

/// fentry on `set_memory_encrypted`: retain one restore operation.
#[fentry(function = "set_memory_encrypted")]
pub fn mv_lt_enc_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_LT_ARGC {
        mv_count(MV_LT_IDENTITY_FAILURE);
        return 0;
    }
    let addr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    mv_enter(MV_LT_DIR_RESTORE, addr, pages);
    0
}

/// fexit on `set_memory_encrypted`: match and emit one restore result.
#[fexit(function = "set_memory_encrypted")]
pub fn mv_lt_enc_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_LT_ARGC {
        mv_count(MV_LT_IDENTITY_FAILURE);
        return 0;
    }
    let addr: u64 = ctx.arg(0);
    let pages: i32 = ctx.arg(1);
    let result: i32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_LT_EXITS);
            mv_count(MV_LT_IDENTITY_FAILURE);
            mv_count(MV_LT_UNMATCHED);
            return 0;
        }
    };
    mv_exit(MV_LT_DIR_RESTORE, addr, pages, result);
    0
}

/// fexit on `swiotlb_tbl_map_single`: count the requests that failed. It reads
/// the result only: older kernels have one argument more.
#[fexit(function = "swiotlb_tbl_map_single")]
pub fn mv_lt_map_refused(ctx: FExitContext) -> i32 {
    // `DMA_MAPPING_ERROR`
    if ctx.ret::<u64>() == Ok(u64::MAX) {
        if let Some(count) = MV_LT_REFUSED.get_ptr_mut(0) {
            unsafe { count_fetch_add(count, 1) };
        }
    }
    0
}

// The shared wire const must resolve with the expected type; dependency or
// type drift fails the build here. Name/type agreement only — const-eval
// links no code from the dependency into this BPF object.
const _: u32 = memveil_ebpf_common::MV_MAGIC;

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
static MEMVEIL_CHANNEL: [u8; 26] = *b"memveil-channel:lifetimes\0";

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
