//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil dma BPF object: outer DMA + virtio queue-use producer plus its maps,
//! built for bpfel-unknown-none.
//!
//! Two families of hooks. The queue family observes persistent virtio
//! queue identity over `vring_create_virtqueue` (fentry/fexit pair),
//! `vring_del_virtqueue`, and every exported function that adds a buffer,
//! gets one back, kicks or notifies. `virtqueue_kick` contains a kick and
//! perhaps a notification, `virtqueue_get_buf` one `virtqueue_get_buf_ctx`: a
//! mark on the task makes each call count once, also where the compiler
//! copied the inner function into the outer one. Each `(vdev_index, queue_index)`
//! pair owns one opaque token, the first observed create mints generation 1,
//! and every create-after-retire (or create-after-suspect) mints the next
//! generation on the same token. So does a use after a retire: Linux before 6.6
//! cannot trace the create. The operation family observes outer DMA
//! completions over `dma_map_page_attrs`, `dma_map_sg_attrs`, and
//! `dma_alloc_attrs` (fentry/fexit pairs) plus the single-timestamp
//! `dma_unmap_page_attrs`, `dma_unmap_sg_attrs`, and `dma_free_attrs`.
//! Exits emit MVDM v1 records on `mv_dma`.
//!
//! Pairing keys stay in kernel maps. Queue identity reads through the
//! host-resolved `mv_dm_offs` table (`virtqueue.index`, `virtqueue.vdev`,
//! `virtio_device.index`); the probe refuses pairing when the table is
//! missing or unreasonable. The size of a scatter list is the sum of all its
//! entries, or unknown with a reason, never a part. Pairing keys carry task
//! pointer, epoch, and depth but no task birth: the offset table has no birth
//! leg, so cross-hook confusion closes on the kind leg plus strict entry
//! argument agreement instead, and the residual task-struct-reuse hazard
//! (task exit plus same-address reallocation inside one microsecond op
//! window) is documented, not claimed away. No caller capture: sync and
//! copy evidence ride the existing copy channel.
//!
//! Emission bans: NO_ADDRESSES (no pointer, address, or offset crosses the
//! ring — the ring carries tokens, generations, counts, timestamps, sizes,
//! and boolean results only), NO_FRAMES (no stack reads at all), NO_TASK_NAMES
//! (the thread number crosses the ring, so that a bounce finds its call, and
//! is never written), NO_DEVICE_NAMES (devices are
//! opaque in-probe tokens that never cross the ring).
//!
//! Verifier shape: the hooks are thin stubs over BPF subprograms
//! (`#[inline(never)]`), mirroring the lifetimes object: counting, key
//! build, poisoning, entry retain, and the exit transition each verify once
//! under their own budget. Subprogram boundaries carry scalars and borrowed
//! pointers only.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::{
        bpf_ktime_get_ns, bpf_probe_read_kernel,
        generated::{self, bpf_get_current_task_btf},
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

use crate::common::{
    count_cas, count_fetch_add, count_or, func_arg_cnt, mv_thread, slot_load, slot_store,
};
use memveil_ebpf_common::{
    mv_ptr_failed, mv_sg_size, SgLayout, MV_DMA_OFF_MAX, MV_DMA_SIZE_SHIFT, MV_SG_UNREAD,
};

/// MVDM wire magic (`MVDM` in ASCII).
const MV_DM_MAGIC: u32 = 0x4D44_564D;
/// Fixed MVDM wire record length in bytes.
const MV_DM_LEN: usize = 72;
/// Wire field offsets, matching the ebpf-common table.
const MV_DM_OFF_MAGIC: usize = 0;
/// Wire version field offset.
const MV_DM_OFF_VERSION: usize = 4;
/// Wire kind field offset.
const MV_DM_OFF_KIND: usize = 6;
/// Wire flags field offset.
const MV_DM_OFF_FLAGS: usize = 8;
/// Wire direction field offset.
const MV_DM_OFF_DIR: usize = 10;
/// Wire sequence field offset.
const MV_DM_OFF_SEQ: usize = 12;
/// Wire entry timestamp field offset.
const MV_DM_OFF_ENTRY_NS: usize = 20;
/// Wire exit timestamp field offset.
const MV_DM_OFF_EXIT_NS: usize = 28;
/// Wire token field offset.
const MV_DM_OFF_TOKEN: usize = 36;
/// Wire idem (generation or size) field offset.
const MV_DM_OFF_IDEM: usize = 44;
/// Wire vdev index field offset.
const MV_DM_OFF_VDEV: usize = 52;
/// Wire queue index field offset.
const MV_DM_OFF_QUEUE: usize = 56;
/// Wire num-or-nents field offset.
const MV_DM_OFF_NUM: usize = 58;
/// Wire result field offset.
const MV_DM_OFF_RESULT: usize = 60;
/// Wire thread field offset, 0 on queue kinds.
const MV_DM_OFF_THREAD: usize = 64;
/// Layout check: the thread and two reserved fields end the record.
const _: () = assert!(MV_DM_OFF_RESULT + 4 + 4 + 2 + 2 == MV_DM_LEN);

/// Wire kinds.
const MV_DM_QUEUE_CREATE: u16 = 1;
/// Queue-use observation.
const MV_DM_QUEUE_USE: u16 = 2;
/// Queue-retire observation.
const MV_DM_QUEUE_RETIRE: u16 = 3;
/// Operation map completion.
const MV_DM_OP_MAP: u16 = 4;
/// Operation unmap completion.
const MV_DM_OP_UNMAP: u16 = 5;
/// Operation alloc completion.
const MV_DM_OP_ALLOC: u16 = 6;
/// Operation free completion.
const MV_DM_OP_FREE: u16 = 7;
/// Queue-use site codes (kind-2 `num_or_nents`).
const MV_DM_USE_ADD: u16 = 1;
/// Get-buf completion site.
const MV_DM_USE_COMPLETE: u16 = 2;
/// Kick site.
const MV_DM_USE_KICK: u16 = 3;
/// Notify site.
const MV_DM_USE_NOTIFY: u16 = 4;
/// Wire directions: raw `dma_data_direction` on op kinds, 0 on queue kinds.
const MV_DM_DIR_NONE: u16 = 3;
/// Wire flags bit: queue num saturated.
const MV_DM_FLAG_NUM_SATURATED: u16 = 1 << 1;
/// Wire flags bit: a direct physical-range map or unmap, or an allocation on a
/// chosen memory node.
const MV_DM_FLAG_DIRECT: u16 = 1 << 2;
/// Wire flags bit: a scatter list.
const MV_DM_FLAG_LIST: u16 = 1 << 5;
/// In-probe kind bit for direct operations, so a direct frame never pairs
/// with a page frame. Stripped into the wire flag at emission.
const MV_DM_KIND_DIRECT: u16 = 1 << 15;
/// In-probe kind bits for a scatter list of unknown size: the reason, so
/// that it must agree at exit. Moved into the wire flags at emission.
const MV_DM_KIND_SIZE_SHIFT: u16 = 12;
/// Mask of the in-probe reason bits.
const MV_DM_KIND_SIZE: u16 = 3 << MV_DM_KIND_SIZE_SHIFT;
/// In-probe kind bit for a scatter list, moved into the wire flag.
const MV_DM_KIND_LIST: u16 = 1 << 14;
/// Saturated queue num spelling.
const MV_DM_NUM_SATURATED: u16 = 0xFFFF;
/// Saturation threshold: nums above this saturate.
const MV_DM_NUM_SATURATE_ABOVE: u32 = 65534;
/// A mapping is given back by its DMA address.
const MV_DM_LIVE_ADDRESS: u64 = 0;
/// A scatter list is given back by the list.
const MV_DM_LIVE_LIST: u64 = 1;
/// An allocation is given back by its address in the kernel.
const MV_DM_LIVE_ALLOC: u64 = 2;
/// Most mappings that are live at the same time and made while recording.
const MV_DM_LIVE_ENTRIES: u32 = 32768;
/// Queue row states: active, idle, retired, pre-existing.
const MV_DM_STATE_ACTIVE: u16 = 1;
/// Idle row state.
const MV_DM_STATE_IDLE: u16 = 2;
/// Retired row state.
const MV_DM_STATE_RETIRED: u16 = 3;
/// Pre-existing row state.
const MV_DM_STATE_PRE_EXISTING: u16 = 4;

/// Outstanding operations retained across task stacks.
const MV_DM_OPERATION_CAPACITY: u64 = 4096;
/// Tracked nesting depths per task.
const MV_DM_NESTING_CAPACITY: u64 = 8;
/// DMA ring capacity in bytes.
const MV_DM_RING_BYTES: u32 = 8388608;
/// Highest assignable token; the final u64 is exhaustion.
const MV_DM_TOKEN_MAX: u64 = u64::MAX - 1;
/// `dma_addr_t` all-ones: `DMA_MAPPING_ERROR` on x86-64.
const MV_DM_MAPPING_ERROR: u64 = u64::MAX;
/// Member-offset usability (below 4096, 4-aligned, byte 0
/// usable) is one definition shared with admission
/// preflight: `mv_dm_offset_usable` from
/// `memveil_ebpf_common`, called on every identity read.
///
/// Counter indices: entries.
const MV_DM_ENTRIES: u32 = 0;
/// Exit observations.
const MV_DM_EXITS: u32 = 1;
/// Matched exits.
const MV_DM_MATCHED: u32 = 2;
/// Unmatched exits.
const MV_DM_UNMATCHED: u32 = 3;
/// Emitted records.
const MV_DM_EMITTED: u32 = 4;
/// Ring reserve failures.
const MV_DM_RING_DROPS: u32 = 5;
/// Operation budget exhaustion.
const MV_DM_OPERATION_EXHAUSTION: u32 = 6;
/// Queue-table budget exhaustion.
const MV_DM_QUEUE_EXHAUSTION: u32 = 7;
/// Token space exhaustion.
const MV_DM_TOKEN_EXHAUSTION: u32 = 8;
/// Task identity read failures.
const MV_DM_IDENTITY_FAILURE: u32 = 9;
/// Nesting budget exhaustion.
const MV_DM_NESTING_EXHAUSTION: u32 = 10;
/// Sticky overflow bits.
const MV_DM_OVERFLOW: u32 = 11;
/// Currently retained operations.
const MV_DM_ACTIVE: u32 = 12;
/// Last assigned token.
const MV_DM_NEXT_TOKEN: u32 = 13;
/// Quarantined records emitted.
const MV_DM_QUARANTINED: u32 = 14;
/// Filtered NULL get_buf completions.
const MV_DM_NULL_COMPLETION: u32 = 15;
/// Unattributable queue-use observations.
const MV_DM_UNLINKED_USE: u32 = 16;
/// Device-table budget exhaustion.
const MV_DM_DEV_EXHAUSTION: u32 = 17;
/// Saturated queue nums emitted.
const MV_DM_SATURATED_NUM: u32 = 18;
/// Direct `dma_map_phys` results observed (nested ones excluded).
const MV_DM_PHYS_EXITS: u32 = 19;
/// Layout check: the counter table carries the frozen twenty.
const _: () = assert!(MV_DM_PHYS_EXITS + 1 == 20);
/// Operation-table key class: a page map in progress on this task.
const MV_DM_MARK_MAP: u32 = 0x100;
/// Operation-table key class: a page unmap in progress on this task.
const MV_DM_MARK_UNMAP: u32 = 0x200;
/// Mark class of an allocation call.
const MV_DM_MARK_ALLOC: u32 = 0x400;
/// Mark class of `virtqueue_get_buf`.
const MV_DM_MARK_GET: u32 = 0x800;
/// Mark class of `virtqueue_kick`.
const MV_DM_MARK_KICK: u32 = 0x1000;
/// Sticky overflow bit: a queue-row update took the
/// generation-overlap fallback (bounded lock acquire
/// failed, row untouched). Bits 0-14 keep their
/// counter-wrap meaning.
const MV_DM_OVERLAP_BIT: u32 = 15;
/// Bounded spin-bit acquire tries (same shape as the
/// checked-increment CAS loop).
const MV_DM_LOCK_RETRIES: u32 = 16;
/// Suspect bit inside the queue lock word: byte 29 of the
/// row (the explicit pad), bit 40 of the u64 lock word.
/// A suspect row mints the next generation on its next
/// create; failed and stale-bound create exits set it
/// under the held lock, and every overlap path sets it
/// (under the lock when obtainable, lock-free
/// otherwise).
const MV_DM_SUSPECT_BIT: u64 = 40;
/// Lock-word preserve mask for state publish: num,
/// the suspect pad (bits 40-47), and tail survive;
/// state and spin clear. Plain releases publish
/// through this mask, so a concurrent mark seen in the
/// re-read word survives the retry; the fresh unlock
/// clears the pad explicitly (its own mask arm), since
/// a new generation starts clean.
const MV_DM_LOCK_KEEP: u64 = 0xFFFF_FF00_0000_FFFF;
/// Expected traced-function argument counts, verified live
/// per firing.
const MV_DM_ARGC_CREATE: i64 = 10;
/// Del/kick/notify argc.
const MV_DM_ARGC_SINGLE: i64 = 1;
/// Add-sgs/map-page argc.
const MV_DM_ARGC_SIX: i64 = 6;
/// Get-buf argc.
const MV_DM_ARGC_TWO: i64 = 2;
/// Argument count of `virtqueue_get_buf_ctx`.
const MV_DM_ARGC_THREE: i64 = 3;
/// Unmap/alloc/free/sg argc.
const MV_DM_ARGC_FIVE: i64 = 5;

/// Pairing key: transient task identity plus epoch and depth.
/// Internal map key only; never enters the wire. No birth leg:
/// the frozen offset table carries queue identity only.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmKey {
    /// Current task pointer (transient).
    task: u64,
    /// Capture admission epoch.
    epoch: u64,
    /// Nesting depth; zero for the task row. Page marks use
    /// `MV_DM_MARK_*` plus the direction.
    depth: u32,
    /// Page marks: low size bits. Zero otherwise.
    reserved: u32,
    /// Page marks: device (map) or DMA address (unmap). Zero otherwise.
    reserved_hi: u64,
}

/// Per-task pairing state.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmTask {
    /// Current nesting depth.
    depth: u64,
    /// Nonzero once pairing is unavailable.
    poisoned: u64,
}

/// One retained entry-side operation.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmOp {
    /// Bound token: the joined queue token for creates,
    /// a fresh op token for maps and allocs.
    token: u64,
    /// Bound generation for creates (the stale-bound
    /// check needs it); device token otherwise
    /// (informational — device tokens never cross the
    /// wire, so a zero here refuses nothing).
    idem: u64,
    /// Requested size (queue num for creates).
    size: u64,
    /// Entry monotonic nanoseconds.
    entry_ns: u64,
    /// Wire kind of the retained site.
    kind: u32,
    /// Direction for maps (0 otherwise).
    dir: u32,
}

/// What a driver has mapped or allocated now, by what it gives back at the
/// end. In-probe only.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmLiveKey {
    /// Device pointer.
    dev: u64,
    /// DMA address, scatter list or allocation, as `what` says.
    at: u64,
    /// `MV_DM_LIVE_*`.
    what: u64,
}

/// The live mapping of one key.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmLive {
    /// Its token.
    token: u64,
    /// How many mappings share the key: the same memory can be mapped twice.
    /// Then no release can say which one it ends.
    shared_by: u64,
}

/// Queue identity key: the integer pair. Internal map key
/// only; never enters the wire as a pointer.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmQueueKey {
    /// Virtio device index.
    vdev: u32,
    /// Queue index.
    queue: u32,
}

/// Per-queue identity and lifecycle state.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmQueue {
    /// Opaque queue token.
    token: u64,
    /// Reuse generation (creates-after-retire mint anew).
    generation: u64,
    /// Virtio device index.
    vdev: u32,
    /// Queue index.
    queue: u32,
    /// Queue num (saturates on the wire, exact here).
    num: u16,
    /// Status: 1 active, 2 idle, 3 retired, 4 pre-existing.
    state: u16,
    /// Cross-CPU spin bit: 0 free, 1 held.
    spin: u8,
    /// Suspect flag: 0 clean, 1 suspect. The explicit pad
    /// byte doubles as the flag; the 32-byte size and the
    /// charge are unchanged.
    suspect: u8,
    /// Tail alignment, always zero.
    tail: [u8; 2],
}

/// Per-device token. In-kernel only; never emitted.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmDev {
    /// Opaque device token.
    token: u64,
    /// Flags, reserved, always zero.
    flags: u32,
    /// Reserved, always zero.
    pad: u32,
}

/// Admission control block, written by the host with readback.
#[repr(C)]
#[derive(Clone, Copy)]
struct DmControl {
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

#[map(name = "mv_dm_tasks")]
static MV_DM_TASKS: HashMap<DmKey, DmTask> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_dm_ops")]
static MV_DM_OPS: HashMap<DmKey, DmOp> = HashMap::with_max_entries(4096, 0);

#[map(name = "mv_dm_control")]
static MV_DM_CONTROL: Array<DmControl> = Array::with_max_entries(1, 0);

#[map(name = "mv_dm_counts")]
static MV_DM_COUNTS: Array<u64> = Array::with_max_entries(20, 0);

#[map(name = "mv_dm_sequence")]
static MV_DM_SEQUENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "mv_dm_queues")]
static MV_DM_QUEUES: HashMap<DmQueueKey, DmQueue> = HashMap::with_max_entries(1024, 0);

#[map(name = "mv_dm_devs")]
static MV_DM_DEVS: HashMap<u64, DmDev> = HashMap::with_max_entries(1024, 0);

#[map(name = "mv_dm_live")]
static MV_DM_LIVE: HashMap<DmLiveKey, DmLive> =
    HashMap::with_max_entries(MV_DM_LIVE_ENTRIES, 0);

#[map(name = "mv_dma")]
static MV_DMA: RingBuf = RingBuf::with_byte_size(MV_DM_RING_BYTES, 0);

/// Host-resolved byte offsets: `virtqueue.index`, `virtqueue.vdev`,
/// `virtio_device.index`, `scatterlist.page_link`, `scatterlist.length`,
/// and the size of `struct scatterlist`.
#[map(name = "mv_dm_offs")]
static MV_DM_OFFS: Array<u64> = Array::with_max_entries(6, 0);

/// Set the sticky overflow bit for one counter.
#[inline(never)]
fn mv_overflow(index: u32) {
    if let Some(bits) = MV_DM_COUNTS.get_ptr_mut(MV_DM_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << index) };
    }
}

/// Checked saturating increment: 1 with the new value in `out` on
/// success, 0 at the ceiling, on contention, or when the slot is
/// missing. Same 16-retry CAS shape as the lifetimes object.
#[inline(never)]
fn mv_increment(index: u32, ceiling: u64, out: &mut u64) -> u64 {
    let slot = match MV_DM_COUNTS.get_ptr_mut(index) {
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
    if let Some(slot) = MV_DM_COUNTS.get_ptr_mut(MV_DM_ACTIVE) {
        unsafe { count_fetch_add(slot, u64::MAX) };
    }
}

/// Persist generation-overlap uncertainty: the bounded
/// lock acquire failed, so the update did not apply. The
/// sticky bit folds into transport loss on the host.
#[inline(never)]
fn mv_overlap() {
    if let Some(bits) = MV_DM_COUNTS.get_ptr_mut(MV_DM_OVERFLOW) {
        unsafe { count_or(bits, 1u64 << MV_DM_OVERLAP_BIT) };
    }
}

/// Acquire one queue row's spin bit with a bounded
/// compare-and-swap: 1 with the lock word in `out` on
/// success, 0 when the bit stays held past the bound. The
/// (num, state, spin, suspect, tail) word reads and swaps
/// as one u64, so the acquire observes a consistent word.
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`, and `out` must be a writable u64 slot.
#[inline(never)]
unsafe fn mv_queue_lock(row: *mut DmQueue, out: *mut u64) -> u64 {
    let word = unsafe { core::ptr::addr_of_mut!((*row).num) as *mut u64 };
    for _ in 0..MV_DM_LOCK_RETRIES {
        let seen = unsafe { slot_load(word) };
        if (seen >> 32) & 0xFF != 0 {
            continue;
        }
        let want = seen | (1u64 << 32);
        if unsafe { count_cas(word, seen, want) } == seen {
            unsafe { *out = seen };
            return 1;
        }
    }
    0
}

/// Publish `state` and release one queue row's spin bit
/// in one compare-and-swap, preserving the num, the
/// suspect flag, and the tail. The caller holds the bit,
/// so lock acquirers can never fail the swap; a
/// concurrent lock-free suspect mark can fail it once
/// (its bit lands between the read and the swap), so the
/// release re-reads and retries, bounded like the
/// acquire. The retry converges: each mark succeeds at
/// most once per set bit (later marks read the set bit
/// and stop), so the release fails at most once per
/// held span.
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`, with the spin bit held by this firing.
#[inline(never)]
unsafe fn mv_queue_unlock(row: *mut DmQueue, state: u16) {
    let word = unsafe { core::ptr::addr_of_mut!((*row).num) as *mut u64 };
    for _ in 0..MV_DM_LOCK_RETRIES {
        let seen = unsafe { slot_load(word) };
        let want = (seen & MV_DM_LOCK_KEEP) | ((state as u64) << 16);
        if unsafe { count_cas(word, seen, want) } == seen {
            return;
        }
    }
}

/// Publish `state` on a freshly minted generation and
/// release the spin bit, clearing the suspect flag: a new
/// generation starts clean. The release retries like
/// [`mv_queue_unlock`]: a concurrent lock-free mark can
/// fail one swap. A mark that lands during this held
/// span is cleared with the release (the overlap
/// emission stays the visible record); a mark that lands
/// after this release flags the fresh generation, which
/// only mints one further generation — conservative,
/// never merged.
///
/// # Safety
///
/// Same contract as [`mv_queue_unlock`].
#[inline(never)]
unsafe fn mv_queue_unlock_fresh(row: *mut DmQueue, state: u16) {
    let word = unsafe { core::ptr::addr_of_mut!((*row).num) as *mut u64 };
    for _ in 0..MV_DM_LOCK_RETRIES {
        let seen = unsafe { slot_load(word) };
        let want = (seen & MV_DM_LOCK_KEEP & !(0xFFu64 << MV_DM_SUSPECT_BIT))
            | ((state as u64) << 16);
        if unsafe { count_cas(word, seen, want) } == seen {
            return;
        }
    }
}

/// Publish `state` and release the spin bit, setting the
/// suspect flag: the row's current generation is
/// unproved, so its next create mints anew. The release
/// retries like [`mv_queue_unlock`].
///
/// # Safety
///
/// Same contract as [`mv_queue_unlock`].
#[inline(never)]
unsafe fn mv_queue_unlock_suspect(row: *mut DmQueue, state: u16) {
    let word = unsafe { core::ptr::addr_of_mut!((*row).num) as *mut u64 };
    for _ in 0..MV_DM_LOCK_RETRIES {
        let seen = unsafe { slot_load(word) };
        let want =
            (seen & MV_DM_LOCK_KEEP) | ((state as u64) << 16) | (1u64 << MV_DM_SUSPECT_BIT);
        if unsafe { count_cas(word, seen, want) } == seen {
            return;
        }
    }
}

/// Set one queue row's suspect flag without holding the
/// spin bit, in a bounded compare-and-swap loop: 1 when
/// the flag reads set afterwards, 0 when contention
/// outlasts the bound. The flag is idempotent and every
/// plain release preserves it, so a landed mark survives
/// the holder's plain release (a fresh-mint release
/// clears it instead: the new generation starts clean);
/// the releases retry, so the mark can never wedge the
/// row. State, num, and tail stay
/// untouched: the mark only forces the next create to
/// mint anew. A 0 return keeps the overlap emission as
/// the visible record (the fallback already counted it).
///
/// # Safety
///
/// `row` must be a live map-value pointer from
/// `get_ptr_mut`.
#[inline(never)]
unsafe fn mv_queue_mark_suspect(row: *mut DmQueue) -> u64 {
    let word = unsafe { core::ptr::addr_of_mut!((*row).num) as *mut u64 };
    for _ in 0..MV_DM_LOCK_RETRIES {
        let seen = unsafe { slot_load(word) };
        if (seen >> MV_DM_SUSPECT_BIT) & 1 != 0 {
            return 1;
        }
        let want = seen | (1u64 << MV_DM_SUSPECT_BIT);
        if unsafe { count_cas(word, seen, want) } == seen {
            return 1;
        }
    }
    0
}

/// Build the pairing key for the current task into `out` (1), or
/// refuse pairing (0). Birthless by frozen geometry: the key is
/// (task, epoch, depth), and cross-hook confusion closes on the
/// kind leg plus strict argument agreement at the exit.
#[inline(never)]
fn mv_key(epoch: u64, out: &mut DmKey) -> u64 {
    let task = unsafe { bpf_get_current_task_btf() };
    if task.is_null() {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    *out = DmKey {
        task: task as u64,
        epoch,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    1
}

/// True while no identity read has failed on this object lifetime.
#[inline(never)]
fn mv_identity_healthy() -> bool {
    match MV_DM_COUNTS.get_ptr(MV_DM_IDENTITY_FAILURE) {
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
unsafe fn mv_poison(key: &mut DmKey, task: *mut DmTask) {
    unsafe { (*task).poisoned = 1 };
    for depth in 1..=MV_DM_NESTING_CAPACITY {
        key.depth = depth as u32;
        if MV_DM_OPS.get_ptr_mut(&*key).is_some() && MV_DM_OPS.remove(&*key).is_ok() {
            mv_release();
        }
    }
    key.depth = 0;
}

/// Resolve one host-resolved member offset, enforcing the shared
/// usability rule on every read: 1 with the offset in `out`, 0 on
/// a missing slot or an unusable offset.
#[inline(never)]
fn mv_member_off(index: u32, out: &mut u64) -> u64 {
    let off = match MV_DM_OFFS.get_ptr(index) {
        Some(slot) => unsafe { *slot },
        None => {
            mv_count(MV_DM_IDENTITY_FAILURE);
            return 0;
        }
    };
    *out = off;
    1
}

/// Four-alignment for one member offset (1) or not (0).
///
/// Never inlined: the call boundary keeps the alignment
/// test from fusing with the range test at the use site
/// (a fused bit-test would hide the range bound from the
/// verifier).
#[inline(never)]
fn mv_off_aligned(off: u64) -> u64 {
    ((off & 3) == 0) as u64
}

/// Read the `(vdev_index, queue_index)` pair for one virtqueue
/// pointer into the outputs (1), or refuse (0). Any failed read
/// refuses: queue identity is never guessed.
#[inline(never)]
fn mv_queue_identity(vq: u64, vdev: *mut u32, queue: *mut u32) -> u64 {
    if vq == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let mut off_index = 0u64;
    let mut off_vdev = 0u64;
    let mut off_vdev_index = 0u64;
    if mv_member_off(0, &mut off_index) == 0
        || mv_member_off(1, &mut off_vdev) == 0
        || mv_member_off(2, &mut off_vdev_index) == 0
    {
        return 0;
    }
    // Usability bounds checks inline, one direct
    // comparison per offset: the verifier only bounds the
    // pointer arithmetic below from same-function
    // `off >= MAX` refuses (bounds do not cross the fetch
    // call). The alignment legs run through a call each so
    // the compiler cannot fuse them with the range legs
    // into one bit-test the verifier cannot invert. Same
    // predicate as `mv_dm_offset_usable`, spelled so each
    // bound survives to the arithmetic.
    if off_index >= MV_DMA_OFF_MAX
        || off_vdev >= MV_DMA_OFF_MAX
        || off_vdev_index >= MV_DMA_OFF_MAX
        || mv_off_aligned(off_index) == 0
        || mv_off_aligned(off_vdev) == 0
        || mv_off_aligned(off_vdev_index) == 0
    {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let index = unsafe { bpf_probe_read_kernel((vq as *const u8).add(off_index as usize) as *const u32) };
    let vdev_ptr = unsafe { bpf_probe_read_kernel((vq as *const u8).add(off_vdev as usize) as *const u64) };
    let (index, vdev_ptr) = match (index, vdev_ptr) {
        (Ok(index), Ok(vdev_ptr)) => (index, vdev_ptr),
        _ => {
            mv_count(MV_DM_IDENTITY_FAILURE);
            return 0;
        }
    };
    if vdev_ptr == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let vdev_index =
        unsafe { bpf_probe_read_kernel((vdev_ptr as *const u8).add(off_vdev_index as usize) as *const u32) };
    match vdev_index {
        Ok(vdev_index) => unsafe {
            *vdev = vdev_index;
            *queue = index;
            1
        },
        Err(_) => {
            mv_count(MV_DM_IDENTITY_FAILURE);
            0
        }
    }
}

/// Read one virtio device index from a device pointer into `out`
/// (1), or refuse (0).
#[inline(never)]
fn mv_vdev_index(vdev_ptr: u64, out: *mut u32) -> u64 {
    if vdev_ptr == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let mut off = 0u64;
    if mv_member_off(2, &mut off) == 0 {
        return 0;
    }
    // Inline range bound plus a called alignment leg
    // (see mv_queue_identity): the arithmetic below needs
    // a same-function `off >= MAX` refuse, and the call
    // keeps the legs from fusing.
    if off >= MV_DMA_OFF_MAX || mv_off_aligned(off) == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    match unsafe { bpf_probe_read_kernel((vdev_ptr as *const u8).add(off as usize) as *const u32) } {
        Ok(index) => unsafe {
            *out = index;
            1
        },
        Err(_) => {
            mv_count(MV_DM_IDENTITY_FAILURE);
            0
        }
    }
}

/// Join one device pointer to its opaque token: present devices
/// join, missing devices mint from the shared token counter.
/// Device tokens never cross the wire; a zero return refuses
/// nothing (the op retains with a zero device leg).
#[inline(never)]
fn mv_dev_token(dev: u64) -> u64 {
    if dev == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let key = dev;
    if let Some(row) = MV_DM_DEVS.get_ptr(&key) {
        return unsafe { (*row).token };
    }
    let mut token = 0u64;
    if mv_increment(MV_DM_NEXT_TOKEN, MV_DM_TOKEN_MAX, &mut token) == 0 {
        mv_count(MV_DM_TOKEN_EXHAUSTION);
        return 0;
    }
    let row = DmDev { token, flags: 0, pad: 0 };
    if MV_DM_DEVS.insert(&key, &row, BPF_NOEXIST as u64).is_err() {
        // Lost race or full table: a present row now means a
        // concurrent firing won the mint, so join it; a
        // still-absent row is genuine exhaustion.
        if let Some(row) = MV_DM_DEVS.get_ptr(&key) {
            return unsafe { (*row).token };
        }
        mv_count(MV_DM_DEV_EXHAUSTION);
        return 0;
    }
    token
}

/// Join one present queue row for a create: a create on a
/// retired or suspect row mints the next generation on the
/// same token (the retired queue ended; the suspect row's
/// true state is unproved); every other create joins
/// unchanged. 1 joined, 0 on generation exhaustion or lock
/// contention. The joined identity lands in the bound
/// outputs, so the exit can refuse a generation that
/// advanced after its entry. The join holds the row spin
/// bit, so the read, the mint, and the status publish are
/// atomic against exits.
///
/// # Safety
///
/// `row` must be a live map-value pointer from `get_ptr_mut`,
/// and the bound outputs must be writable u64 slots.
#[inline(never)]
unsafe fn mv_queue_join(
    row: *mut DmQueue,
    bound_token: *mut u64,
    bound_generation: *mut u64,
) -> u64 {
    let mut word = 0u64;
    if unsafe { mv_queue_lock(row, &mut word) } == 0 {
        // Contended: refuse the retain and mark the row
        // suspect lock-free (its state stays untouched
        // but its next create mints anew); the exit
        // arrives unmatched, the exhaustion shape.
        mv_overlap();
        unsafe { mv_queue_mark_suspect(row) };
        return 0;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    let state = ((word >> 16) & 0xFFFF) as u16;
    let suspect = (word >> MV_DM_SUSPECT_BIT) & 1;
    if state == MV_DM_STATE_RETIRED || suspect != 0 {
        if generation == u64::MAX {
            unsafe { mv_queue_unlock(row, state) };
            mv_count(MV_DM_QUEUE_EXHAUSTION);
            return 0;
        }
        unsafe {
            slot_store(
                core::ptr::addr_of_mut!((*row).generation),
                generation + 1,
            )
        };
        unsafe { mv_queue_unlock_fresh(row, MV_DM_STATE_IDLE) };
        unsafe {
            *bound_token = token;
            *bound_generation = generation + 1;
        }
        return 1;
    }
    unsafe { mv_queue_unlock(row, state) };
    unsafe {
        *bound_token = token;
        *bound_generation = generation;
    }
    1
}

/// Entry-side identity step for creates: mint or join the queue row.
///
/// Missing pairs mint `(fresh token, 1, idle)`; present rows join
/// per [`mv_queue_join`]. A failed insert re-reads before refusing,
/// so a lost creation race joins the winner instead of refusing a
/// healthy pair. 1 leaves the row ready for the exit transition with
/// the joined identity in the bound outputs; 0 refuses the retain.
/// The bound outputs must point at writable u64 slots.
#[inline(never)]
fn mv_queue_enter(
    vdev: u32,
    queue: u32,
    bound_token: *mut u64,
    bound_generation: *mut u64,
) -> u64 {
    let key = DmQueueKey { vdev, queue };
    if let Some(row) = MV_DM_QUEUES.get_ptr_mut(&key) {
        return unsafe { mv_queue_join(row, bound_token, bound_generation) };
    }
    let mut token = 0u64;
    if mv_increment(MV_DM_NEXT_TOKEN, MV_DM_TOKEN_MAX, &mut token) == 0 {
        mv_count(MV_DM_TOKEN_EXHAUSTION);
        return 0;
    }
    let row = DmQueue {
        token,
        generation: 1,
        vdev,
        queue,
        num: 0,
        state: MV_DM_STATE_IDLE,
        spin: 0,
        suspect: 0,
        tail: [0; 2],
    };
    if MV_DM_QUEUES.insert(&key, &row, BPF_NOEXIST as u64).is_err() {
        // Lost race or full table: a present row now means a
        // concurrent entry won the creation, so join it; a
        // still-absent row is genuine exhaustion.
        if let Some(row) = MV_DM_QUEUES.get_ptr_mut(&key) {
            return unsafe { mv_queue_join(row, bound_token, bound_generation) };
        }
        mv_count(MV_DM_QUEUE_EXHAUSTION);
        return 0;
    }
    unsafe {
        *bound_token = token;
        *bound_generation = 1;
    }
    1
}

/// One read for the scatter-list walk: the value and the helper's result.
#[inline(always)]
fn mv_sg_read(at: u64, bytes: usize) -> (u64, i64) {
    let mut value = 0u64;
    let failed = unsafe {
        generated::bpf_probe_read_kernel(
            &mut value as *mut u64 as *mut core::ffi::c_void,
            bytes as u32,
            at as *const core::ffi::c_void,
        )
    };
    (value, failed as i64)
}

/// Size of a scatter list with `nents` data entries into `size`, and `kind`
/// with the reason when the list was not read whole.
#[inline(never)]
fn mv_sg_op(kind: u16, sg: u64, nents: i32, size: &mut u64) -> u16 {
    *size = 0;
    if mv_observing() == 0 {
        return kind | MV_DM_KIND_LIST | (MV_SG_UNREAD << MV_DM_KIND_SIZE_SHIFT);
    }
    let mut at = SgLayout {
        link: 0,
        length: 0,
        entry: 0,
    };
    if mv_member_off(3, &mut at.link) == 0
        || mv_member_off(4, &mut at.length) == 0
        || mv_member_off(5, &mut at.entry) == 0
    {
        return kind | MV_DM_KIND_LIST | (MV_SG_UNREAD << MV_DM_KIND_SIZE_SHIFT);
    }
    // The verifier knows `sg` as a typed kernel pointer and refuses the walk's
    // arithmetic on it. The same value read back from the stack is a number.
    let (sg, failed) = mv_sg_read(&sg as *const u64 as u64, 8);
    if failed != 0 {
        return kind | MV_DM_KIND_LIST | (MV_SG_UNREAD << MV_DM_KIND_SIZE_SHIFT);
    }
    let (total, why) = mv_sg_size(sg, nents, &at, mv_sg_read);
    *size = total;
    kind | MV_DM_KIND_LIST | (why << MV_DM_KIND_SIZE_SHIFT)
}

/// Shared entry-side pairing frame: hold ACTIVE across admission,
/// build the key, and descend one nesting depth. Returns the
/// admitted epoch in `epoch_out` with the task pointer in
/// `task_out` and the depth key in `key_out`, or 0 refusing (the
/// ACTIVE ref already released). The caller runs its identity
/// step, then retains or poisons.
///
/// # Safety
///
/// All outputs must point at writable slots of their type.
#[inline(never)]
fn mv_enter_frame(
    key_out: *mut DmKey,
    task_out: *mut *mut DmTask,
    epoch_out: *mut u64,
) -> u64 {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return 0,
    };
    let mut active = 0u64;
    if mv_increment(MV_DM_ACTIVE, MV_DM_OPERATION_CAPACITY, &mut active) == 0 {
        mv_count(MV_DM_OPERATION_EXHAUSTION);
        return 0;
    }
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        mv_release();
        return 0;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let open = unsafe { (*control).open };
    let start_ns = unsafe { (*control).start_ns };
    let eligible = open != 0 && now >= start_ns;
    if eligible {
        mv_count(MV_DM_ENTRIES);
    }
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    if mv_key(epoch, &mut key) == 0 {
        mv_release();
        return 0;
    }
    if !mv_identity_healthy() {
        mv_release();
        return 0;
    }
    if MV_DM_TASKS.get_ptr_mut(&key).is_none() {
        let empty = DmTask {
            depth: 0,
            poisoned: 0,
        };
        if MV_DM_TASKS
            .insert(&key, &empty, BPF_NOEXIST as u64)
            .is_err()
        {
            mv_count(MV_DM_OPERATION_EXHAUSTION);
            mv_release();
            return 0;
        }
    }
    let task = match MV_DM_TASKS.get_ptr_mut(&key) {
        Some(task) => task,
        None => {
            mv_count(MV_DM_OPERATION_EXHAUSTION);
            mv_release();
            return 0;
        }
    };
    let seen = unsafe { (*task).depth };
    if seen == u64::MAX {
        unsafe { mv_poison(&mut key, task) };
        mv_overflow(MV_DM_NESTING_EXHAUSTION);
        mv_release();
        return 0;
    }
    unsafe { (*task).depth = seen + 1 };
    if seen + 1 > MV_DM_NESTING_CAPACITY {
        mv_count(MV_DM_NESTING_EXHAUSTION);
        unsafe { mv_poison(&mut key, task) };
        mv_release();
        return 0;
    }
    if unsafe { (*task).poisoned } != 0 || !eligible {
        mv_release();
        return 0;
    }
    unsafe {
        *key_out = key;
        *task_out = task;
        *epoch_out = epoch;
    }
    1
}

/// Entry-side pairing for creates: retain one create operation.
///
/// Identity before retention: a refused pair refuses the
/// operation, so no retained entry lacks its queue row.
/// The joined identity binds into the retained operation,
/// so a delayed exit can never update a generation minted
/// after its entry.
#[inline(never)]
fn mv_enter_create(index: u32, num: u32, vdev_ptr: u64) {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    let mut task: *mut DmTask = core::ptr::null_mut();
    let mut epoch = 0u64;
    if mv_enter_frame(&mut key, &mut task, &mut epoch) == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let mut vdev = 0u32;
    if mv_vdev_index(vdev_ptr, &mut vdev) == 0 {
        unsafe { mv_poison(&mut key, &mut *task) };
        mv_release();
        return;
    }
    let mut bound_token = 0u64;
    let mut bound_generation = 0u64;
    if mv_queue_enter(vdev, index, &mut bound_token, &mut bound_generation) == 0 {
        unsafe { mv_poison(&mut key, &mut *task) };
        mv_release();
        return;
    }
    let depth = unsafe { (*task).depth };
    key.depth = depth as u32;
    let op = DmOp {
        token: bound_token,
        idem: bound_generation,
        size: num as u64,
        entry_ns: now,
        kind: MV_DM_QUEUE_CREATE as u32,
        dir: 0,
    };
    if MV_DM_OPS.insert(&key, &op, BPF_NOEXIST as u64).is_err() {
        mv_release();
        mv_count(MV_DM_OPERATION_EXHAUSTION);
        unsafe { mv_poison(&mut key, &mut *task) };
    }
}

/// Entry-side pairing for maps and allocs: retain one outer operation.
///
/// The op token is fresh from the shared counter; the device leg
/// joins its opaque token (informational only). A zero device leg
/// refuses nothing: device tokens never cross the wire.
#[inline(never)]
fn mv_enter_op(kind: u16, dev: u64, size: u64, dir: u16) {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    let mut task: *mut DmTask = core::ptr::null_mut();
    let mut epoch = 0u64;
    if mv_enter_frame(&mut key, &mut task, &mut epoch) == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    if dev == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        unsafe { mv_poison(&mut key, &mut *task) };
        mv_release();
        return;
    }
    let mut token = 0u64;
    if mv_increment(MV_DM_NEXT_TOKEN, MV_DM_TOKEN_MAX, &mut token) == 0 {
        mv_count(MV_DM_TOKEN_EXHAUSTION);
        unsafe { mv_poison(&mut key, &mut *task) };
        mv_release();
        return;
    }
    let depth = unsafe { (*task).depth };
    key.depth = depth as u32;
    let op = DmOp {
        token,
        idem: mv_dev_token(dev),
        size,
        entry_ns: now,
        kind: kind as u32,
        dir: dir as u32,
    };
    if MV_DM_OPS.insert(&key, &op, BPF_NOEXIST as u64).is_err() {
        mv_release();
        mv_count(MV_DM_OPERATION_EXHAUSTION);
        unsafe { mv_poison(&mut key, &mut *task) };
    }
}

/// Little-endian field writers over the wire record.
#[inline(always)]
fn put_u16(wire: &mut [u8; MV_DM_LEN], off: usize, value: u16) {
    wire[off..off + 2].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u32 field writer.
#[inline(always)]
fn put_u32(wire: &mut [u8; MV_DM_LEN], off: usize, value: u32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian u64 field writer.
#[inline(always)]
fn put_u64(wire: &mut [u8; MV_DM_LEN], off: usize, value: u64) {
    wire[off..off + 8].copy_from_slice(&value.to_le_bytes());
}

/// Little-endian i32 field writer (boolean results stay signed).
#[inline(always)]
fn put_i32(wire: &mut [u8; MV_DM_LEN], off: usize, value: i32) {
    wire[off..off + 4].copy_from_slice(&value.to_le_bytes());
}

/// One resolved emission, threaded by pointer: BPF
/// subprograms take at most five arguments, so every emit
/// path carries one stack struct instead of a scalar fan-out.
struct DmEmit {
    /// Wire kind.
    kind: u16,
    /// Wire flags.
    flags: u16,
    /// Wire direction.
    dir: u16,
    /// Queue index (0 on op kinds).
    queue: u16,
    /// Retained entry nanoseconds (0 when unmatched).
    entry_ns: u64,
    /// Exit nanoseconds.
    exit_ns: u64,
    /// Queue/op token.
    token: u64,
    /// Generation on queue kinds, size bytes on op kinds.
    idem: u64,
    /// Queue vdev index (0 on op kinds).
    vdev: u32,
    /// Queue num, use-site code, or mapped nents.
    num: u16,
    /// Boolean result: 0 success, -1 failed.
    result: i32,
    /// Nonzero when the emission counts quarantined (a
    /// stale-bound or mismatched exit, never a normal
    /// outer failure).
    quarantine: u16,
}

/// Submit one resolved record; 1 on emission, 0 on ring
/// drop or sequence exhaustion.
#[inline(never)]
fn mv_submit(emit: *const DmEmit) -> u64 {
    let kind = unsafe { (*emit).kind };
    let mut flags = unsafe { (*emit).flags };
    if kind & MV_DM_KIND_DIRECT != 0 {
        flags |= MV_DM_FLAG_DIRECT;
    }
    if kind & MV_DM_KIND_LIST != 0 {
        flags |= MV_DM_FLAG_LIST;
    }
    let why = (kind & MV_DM_KIND_SIZE) >> MV_DM_KIND_SIZE_SHIFT;
    flags |= why << MV_DMA_SIZE_SHIFT;
    let slot = match MV_DM_SEQUENCE.get_ptr_mut(0) {
        Some(slot) => slot,
        None => {
            mv_overflow(MV_DM_EXITS);
            return 0;
        }
    };
    let sequence = unsafe { *slot };
    if sequence == u64::MAX {
        mv_overflow(MV_DM_EXITS);
        return 0;
    }
    unsafe { *slot = sequence + 1 };
    let mut payload = [0u8; MV_DM_LEN];
    put_u32(&mut payload, MV_DM_OFF_MAGIC, MV_DM_MAGIC);
    put_u16(&mut payload, MV_DM_OFF_VERSION, 1);
    let plain = kind & !(MV_DM_KIND_DIRECT | MV_DM_KIND_SIZE | MV_DM_KIND_LIST);
    put_u16(&mut payload, MV_DM_OFF_KIND, plain);
    if plain >= MV_DM_OP_MAP {
        put_u32(&mut payload, MV_DM_OFF_THREAD, mv_thread());
    }
    put_u16(&mut payload, MV_DM_OFF_FLAGS, flags);
    put_u16(&mut payload, MV_DM_OFF_DIR, unsafe { (*emit).dir });
    put_u64(&mut payload, MV_DM_OFF_SEQ, sequence);
    put_u64(&mut payload, MV_DM_OFF_ENTRY_NS, unsafe {
        (*emit).entry_ns
    });
    put_u64(&mut payload, MV_DM_OFF_EXIT_NS, unsafe {
        (*emit).exit_ns
    });
    put_u64(&mut payload, MV_DM_OFF_TOKEN, unsafe { (*emit).token });
    put_u64(&mut payload, MV_DM_OFF_IDEM, unsafe { (*emit).idem });
    put_u32(&mut payload, MV_DM_OFF_VDEV, unsafe { (*emit).vdev });
    put_u16(&mut payload, MV_DM_OFF_QUEUE, unsafe { (*emit).queue });
    put_u16(&mut payload, MV_DM_OFF_NUM, unsafe { (*emit).num });
    put_i32(&mut payload, MV_DM_OFF_RESULT, unsafe {
        (*emit).result
    });
    match MV_DMA.reserve_bytes(MV_DM_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            wire.submit(0);
        }
        None => {
            mv_count(MV_DM_RING_DROPS);
            return 0;
        }
    }
    mv_count(MV_DM_EMITTED);
    if unsafe { (*emit).quarantine } != 0 {
        mv_count(MV_DM_QUARANTINED);
    }
    1
}

/// Exit-side pairing work, threaded by pointer: BPF
/// subprograms take at most five arguments, so the exit
/// frame carries one stack struct.
struct DmExitMatch {
    /// Capture admission epoch.
    epoch: u64,
    /// Retained size to agree (queue num for creates).
    size: u64,
    /// Retained entry nanoseconds (0 when unmatched).
    entry_ns: u64,
    /// Bound token (fresh for unmatched op exits).
    token: u64,
    /// Bound generation for creates.
    idem: u64,
    /// Wire kind of the exiting site.
    kind: u32,
    /// Direction to agree (0 for creates).
    dir: u32,
    /// Nonzero when the exit mismatched a retained op
    /// (poisoned): the bound identity quarantines.
    mismatch: u64,
}

/// Shared exit-side pairing frame: match one retained op by kind
/// plus strict argument agreement. On a match the op is removed
/// (the caller holds its ACTIVE ref until after submission) and
/// the retained fields land in the work struct; on a mismatch
/// the bound identity lands in the work struct for a
/// quarantined-on-bound emission, the task poisons (releasing
/// the op), and the exit continues unmatched. Returns 1
/// matched, 0 unmatched.
#[inline(never)]
fn mv_exit_frame(work: *mut DmExitMatch) -> u64 {
    let epoch = unsafe { (*work).epoch };
    let kind = unsafe { (*work).kind };
    let size = unsafe { (*work).size };
    let dir = unsafe { (*work).dir };
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    let mut matched = 0u64;
    if mv_key(epoch, &mut key) != 0 {
        if let Some(task) = MV_DM_TASKS.get_ptr_mut(&key) {
            if unsafe { (*task).depth } != 0 {
                if !mv_identity_healthy() {
                    unsafe { mv_poison(&mut key, task) };
                }
                let poisoned = unsafe { (*task).poisoned };
                let depth = unsafe { (*task).depth };
                if poisoned == 0 && depth <= MV_DM_NESTING_CAPACITY {
                    key.depth = depth as u32;
                    if let Some(op) = MV_DM_OPS.get_ptr(&key) {
                        let op_kind = unsafe { (*op).kind };
                        let op_size = unsafe { (*op).size };
                        let op_dir = unsafe { (*op).dir };
                        let op_entry = unsafe { (*op).entry_ns };
                        let op_token = unsafe { (*op).token };
                        let op_idem = unsafe { (*op).idem };
                        let now = unsafe { bpf_ktime_get_ns() };
                        if op_kind == kind && op_size == size && op_dir == dir && op_entry <= now
                        {
                            unsafe {
                                (*work).entry_ns = op_entry;
                                (*work).token = op_token;
                                (*work).idem = op_idem;
                            }
                            if MV_DM_OPS.remove(&key).is_ok() {
                                matched = 1;
                            } else {
                                unsafe {
                                    (*work).token = op_token;
                                    (*work).idem = op_idem;
                                    (*work).mismatch = 1;
                                }
                                unsafe { mv_poison(&mut key, task) };
                            }
                        } else {
                            unsafe {
                                (*work).token = op_token;
                                (*work).idem = op_idem;
                                (*work).mismatch = 1;
                            }
                            unsafe { mv_poison(&mut key, task) };
                        }
                    }
                }
                key.depth = 0;
                unsafe { (*task).depth -= 1 };
                if unsafe { (*task).depth } == 0 {
                    let _ = MV_DM_TASKS.remove(&key);
                }
            }
        }
    }
    matched
}

/// Exit-side pairing and emission for creates: match, transition, submit.
///
/// A matched exit applies its outcome to the queue row: a NULL
/// or error-pointer return marks the row suspect (the failed generation is
/// unproved, so the next create mints anew) and emits the
/// failure on the bound identity; a live return emits success.
/// A matched exit whose bound identity no longer matches the
/// row refuses the update: the row stays untouched (marked
/// suspect) and the exit emits quarantined-on-bound. An
/// unmatched exit emits on the row its live arguments name
/// with an unknown entry, or drops when no row names it.
#[inline(never)]
fn mv_exit_create(index: u32, num: u32, vdev_ptr: u64, ret: u64) {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let mut pair = DmExitMatch {
        epoch,
        size: num as u64,
        entry_ns: 0,
        token: 0,
        idem: 0,
        kind: MV_DM_QUEUE_CREATE as u32,
        dir: 0,
        mismatch: 0,
    };
    mv_count(MV_DM_EXITS);
    // A matched exit stays counted as active through
    // submission: the release below runs only after the
    // transition and the ring submission complete, so an
    // ACTIVE==0 sample proves no matched exit is still
    // between pairing and submission.
    let mut held = false;
    if mv_exit_frame(&mut pair) != 0 {
        held = true;
    }
    mv_count(if held { MV_DM_MATCHED } else { MV_DM_UNMATCHED });
    let entry_ns = pair.entry_ns;
    let bound_token = pair.token;
    let bound_generation = pair.idem;
    let mismatched = pair.mismatch;
    let mut vdev = 0u32;
    if mv_vdev_index(vdev_ptr, &mut vdev) == 0 {
        if held {
            mv_release();
        }
        return;
    }
    let key = DmQueueKey {
        vdev,
        queue: index,
    };
    let failed = mv_ptr_failed(ret);
    let (wire_num, wire_flags) = if num > MV_DM_NUM_SATURATE_ABOVE {
        mv_count(MV_DM_SATURATED_NUM);
        (MV_DM_NUM_SATURATED, MV_DM_FLAG_NUM_SATURATED)
    } else {
        (num as u16, 0)
    };
    if mismatched != 0 {
        // Arguments disagreed with the retained entry: the
        // task already poisoned (releasing the op), so the
        // exit quarantines the bound identity. The live
        // arguments still name the queue the kernel acted
        // on: mark that row suspect where present (under
        // the lock when obtainable, lock-free otherwise),
        // so its next create mints anew; its state stays
        // untouched either way.
        if let Some(row) = MV_DM_QUEUES.get_ptr_mut(&key) {
            let mut mark = 0u64;
            if unsafe { mv_queue_lock(row, &mut mark) } != 0 {
                let marked = ((mark >> 16) & 0xFFFF) as u16;
                unsafe { mv_queue_unlock_suspect(row, marked) };
            } else {
                unsafe { mv_queue_mark_suspect(row) };
            }
        }
        let emit = DmEmit {
            kind: MV_DM_QUEUE_CREATE,
            flags: wire_flags,
            dir: 0,
            queue: index as u16,
            entry_ns: 0,
            exit_ns: now,
            token: bound_token,
            idem: bound_generation,
            vdev,
            num: wire_num,
            result: -1,
            quarantine: 1,
        };
        mv_submit(&emit);
        return;
    }
    let row = match MV_DM_QUEUES.get_ptr_mut(&key) {
        Some(row) => row,
        None => {
            // No row names this exit: the observation is
            // unattributable (queue kinds need a nonzero
            // token), so it drops counted.
            if held {
                mv_release();
            }
            return;
        }
    };
    let mut word = 0u64;
    if unsafe { mv_queue_lock(row, &mut word) } == 0 {
        // Overlap fallback: the row keeps its state but
        // marks suspect lock-free (its next create mints
        // anew), and the exit quarantines its bound
        // identity (matched) or best-effort row identity
        // (unmatched).
        mv_overlap();
        unsafe { mv_queue_mark_suspect(row) };
        let (token, generation) = if held {
            (bound_token, bound_generation)
        } else {
            unsafe { ((*row).token, (*row).generation) }
        };
        let emit = DmEmit {
            kind: MV_DM_QUEUE_CREATE,
            flags: wire_flags,
            dir: 0,
            queue: index as u16,
            entry_ns,
            exit_ns: now,
            token,
            idem: generation,
            vdev,
            num: wire_num,
            result: -1,
            quarantine: 1,
        };
        mv_submit(&emit);
        if held {
            mv_release();
        }
        return;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    let state = ((word >> 16) & 0xFFFF) as u16;
    if held && (bound_token != token || bound_generation != generation) {
        // The bound generation advanced after this entry:
        // refuse the update and quarantine the bound
        // identity, leaving the current row untouched but
        // suspect (its next create mints anew).
        unsafe { mv_queue_unlock_suspect(row, state) };
        let emit = DmEmit {
            kind: MV_DM_QUEUE_CREATE,
            flags: wire_flags,
            dir: 0,
            queue: index as u16,
            entry_ns,
            exit_ns: now,
            token: bound_token,
            idem: bound_generation,
            vdev,
            num: wire_num,
            result: -1,
            quarantine: 1,
        };
        mv_submit(&emit);
        mv_release();
        return;
    }
    if failed {
        // A failed create proves no queue: the row stays for
        // the bound identity but suspect, so a retry mints
        // the next generation instead of joining a failed
        // line. A normal outer failure, not a quarantine
        // act.
        unsafe { mv_queue_unlock_suspect(row, state) };
    } else {
        unsafe { mv_queue_unlock(row, state) };
    }
    let (token, generation) = if held {
        (bound_token, bound_generation)
    } else {
        (token, generation)
    };
    let emit = DmEmit {
        kind: MV_DM_QUEUE_CREATE,
        flags: wire_flags,
        dir: 0,
        queue: index as u16,
        entry_ns,
        exit_ns: now,
        token,
        idem: generation,
        vdev,
        num: wire_num,
        result: if failed { -1 } else { 0 },
        quarantine: 0,
    };
    mv_submit(&emit);
    if held {
        mv_release();
    }
}

/// Remember one new mapping, so that its release can name it. When the table is
/// full the release says that it knows none.
#[inline(never)]
fn mv_live_add(dev: u64, what: u64, at: u64, token: u64) {
    if token == 0 {
        return;
    }
    let key = DmLiveKey { dev, at, what };
    let live = DmLive {
        token,
        shared_by: 1,
    };
    if MV_DM_LIVE.insert(&key, &live, BPF_NOEXIST as u64).is_err() {
        if let Some(live) = MV_DM_LIVE.get_ptr_mut(&key) {
            unsafe { count_fetch_add(core::ptr::addr_of_mut!((*live).shared_by), 1) };
            unsafe { (*live).token = 0 };
        }
    }
}

/// Forget one mapping at its release: its token, or 0 when that is not known.
#[inline(never)]
fn mv_live_take(dev: u64, what: u64, at: u64) -> u64 {
    if mv_observing() == 0 {
        return 0;
    }
    let key = DmLiveKey { dev, at, what };
    let Some(live) = MV_DM_LIVE.get_ptr_mut(&key) else {
        return 0;
    };
    let token = unsafe { (*live).token };
    let shared_by = unsafe { count_fetch_add(core::ptr::addr_of_mut!((*live).shared_by), u64::MAX) };
    if shared_by <= 1 {
        let _ = MV_DM_LIVE.remove(&key);
    }
    token
}

/// Exit-side pairing and emission for maps and allocs: match, submit. The
/// token of a successful one, else 0.
///
/// A matched exit emits its outer completion on the bound op
/// token: outer failure is a normal outcome (result -1, no
/// mapping minted userside), never a quarantine act. A
/// mismatched exit (arguments disagree) poisons and emits
/// quarantined-on-bound with an unknown entry. An unmatched
/// exit mints a fresh op token and emits with an unknown
/// entry, so the completion is never silently lost.
#[inline(never)]
fn mv_exit_op(kind: u16, size: u64, dir: u16, failed: bool, nents: u16) -> u64 {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return 0,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return 0;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let mut pair = DmExitMatch {
        epoch,
        size,
        entry_ns: 0,
        token: 0,
        idem: 0,
        kind: kind as u32,
        dir: dir as u32,
        mismatch: 0,
    };
    mv_count(MV_DM_EXITS);
    // A matched exit stays counted as active through
    // submission: the release below runs only after the
    // ring submission completes.
    let mut held = false;
    if mv_exit_frame(&mut pair) != 0 {
        held = true;
    }
    mv_count(if held { MV_DM_MATCHED } else { MV_DM_UNMATCHED });
    let mut token = pair.token;
    if !held && pair.mismatch == 0 {
        // Genuinely unmatched: mint a fresh token so the
        // completion emits instead of vanishing.
        if mv_increment(MV_DM_NEXT_TOKEN, MV_DM_TOKEN_MAX, &mut token) == 0 {
            mv_count(MV_DM_TOKEN_EXHAUSTION);
            return 0;
        }
    }
    let mismatched = pair.mismatch != 0;
    let emit = DmEmit {
        kind,
        flags: 0,
        dir,
        queue: 0,
        entry_ns: pair.entry_ns,
        exit_ns: now,
        token,
        idem: size,
        vdev: 0,
        num: nents,
        result: if failed || mismatched { -1 } else { 0 },
        quarantine: if mismatched { 1 } else { 0 },
    };
    mv_submit(&emit);
    if held {
        mv_release();
    }
    if emit.result == 0 {
        token
    } else {
        0
    }
}

/// Single-timestamp queue-use observation: attribute one use of
/// `vq` at `site` (add, completion, kick, notify).
///
/// Use-before-create mints a pre-existing row; known pairs join
/// (idle and pre-existing rows mark active — a use proves
/// liveness — while retired rows stay retired: a use never
/// unretires, so post-del traffic stays visible as an anomaly).
/// Unattributable uses (failed identity reads, exhausted tables)
/// drop counted, never emitted: queue kinds need a nonzero token.
#[inline(never)]
fn mv_use(site: u16, vq: u64) {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let open = unsafe { (*control).open };
    let start_ns = unsafe { (*control).start_ns };
    if open == 0 || now < start_ns {
        return;
    }
    let mut vdev = 0u32;
    let mut queue = 0u32;
    if mv_queue_identity(vq, &mut vdev, &mut queue) == 0 {
        mv_count(MV_DM_UNLINKED_USE);
        return;
    }
    let key = DmQueueKey { vdev, queue };
    let row = match MV_DM_QUEUES.get_ptr_mut(&key) {
        Some(row) => row,
        None => {
            // Use-before-create: mint the pre-existing row.
            // The create is never invented; the row state
            // carries the unobserved prior.
            let mut token = 0u64;
            if mv_increment(MV_DM_NEXT_TOKEN, MV_DM_TOKEN_MAX, &mut token) == 0 {
                mv_count(MV_DM_TOKEN_EXHAUSTION);
                mv_count(MV_DM_UNLINKED_USE);
                return;
            }
            let fresh = DmQueue {
                token,
                generation: 1,
                vdev,
                queue,
                num: 0,
                state: MV_DM_STATE_PRE_EXISTING,
                spin: 0,
                suspect: 0,
                tail: [0; 2],
            };
            if MV_DM_QUEUES.insert(&key, &fresh, BPF_NOEXIST as u64).is_err() {
                if MV_DM_QUEUES.get_ptr_mut(&key).is_none() {
                    mv_count(MV_DM_QUEUE_EXHAUSTION);
                    mv_count(MV_DM_UNLINKED_USE);
                    return;
                }
            } else {
                let emit = DmEmit {
                    kind: MV_DM_QUEUE_USE,
                    flags: 0,
                    dir: 0,
                    queue: queue as u16,
                    entry_ns: now,
                    exit_ns: now,
                    token,
                    idem: 1,
                    vdev,
                    num: site,
                    result: 0,
                    quarantine: 0,
                };
                mv_submit(&emit);
                return;
            }
            match MV_DM_QUEUES.get_ptr_mut(&key) {
                Some(row) => row,
                None => {
                    mv_count(MV_DM_QUEUE_EXHAUSTION);
                    mv_count(MV_DM_UNLINKED_USE);
                    return;
                }
            }
        }
    };
    let mut word = 0u64;
    if unsafe { mv_queue_lock(row, &mut word) } == 0 {
        // Overlap fallback: the row keeps its state but
        // marks suspect lock-free (its next create mints
        // anew), and the use emits on the best-effort row
        // identity.
        mv_overlap();
        unsafe { mv_queue_mark_suspect(row) };
        let (token, generation) = unsafe { ((*row).token, (*row).generation) };
        let emit = DmEmit {
            kind: MV_DM_QUEUE_USE,
            flags: 0,
            dir: 0,
            queue: queue as u16,
            entry_ns: now,
            exit_ns: now,
            token,
            idem: generation,
            vdev,
            num: site,
            result: 0,
            quarantine: 1,
        };
        mv_submit(&emit);
        return;
    }
    let token = unsafe { (*row).token };
    let mut generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    let state = ((word >> 16) & 0xFFFF) as u16;
    if state == MV_DM_STATE_RETIRED && generation != u64::MAX {
        // The deleted queue is gone, so this is a new one whose creation no
        // probe saw: it counts as one that was there before.
        generation += 1;
        unsafe {
            slot_store(core::ptr::addr_of_mut!((*row).generation), generation);
            mv_queue_unlock_fresh(row, MV_DM_STATE_PRE_EXISTING);
        }
    } else {
        unsafe { mv_queue_unlock(row, MV_DM_STATE_ACTIVE) };
    }
    let emit = DmEmit {
        kind: MV_DM_QUEUE_USE,
        flags: 0,
        dir: 0,
        queue: queue as u16,
        entry_ns: now,
        exit_ns: now,
        token,
        idem: generation,
        vdev,
        num: site,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Single-timestamp queue-retire observation: mark one queue retired.
///
/// Del of an unknown pair drops counted (a retire without any
/// observed queue proves nothing to join); every other del
/// retires its row and emits.
#[inline(never)]
fn mv_del(vq: u64) {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let open = unsafe { (*control).open };
    let start_ns = unsafe { (*control).start_ns };
    if open == 0 || now < start_ns {
        return;
    }
    let mut vdev = 0u32;
    let mut queue = 0u32;
    if mv_queue_identity(vq, &mut vdev, &mut queue) == 0 {
        mv_count(MV_DM_UNMATCHED);
        return;
    }
    let key = DmQueueKey { vdev, queue };
    let row = match MV_DM_QUEUES.get_ptr_mut(&key) {
        Some(row) => row,
        None => {
            mv_count(MV_DM_UNMATCHED);
            return;
        }
    };
    let mut word = 0u64;
    if unsafe { mv_queue_lock(row, &mut word) } == 0 {
        // Overlap fallback: the row keeps its state but
        // marks suspect lock-free (its next create mints
        // anew), and the del emits on the best-effort row
        // identity.
        mv_overlap();
        unsafe { mv_queue_mark_suspect(row) };
        let (token, generation) = unsafe { ((*row).token, (*row).generation) };
        let emit = DmEmit {
            kind: MV_DM_QUEUE_RETIRE,
            flags: 0,
            dir: 0,
            queue: queue as u16,
            entry_ns: now,
            exit_ns: now,
            token,
            idem: generation,
            vdev,
            num: 0,
            result: 0,
            quarantine: 1,
        };
        mv_submit(&emit);
        return;
    }
    let token = unsafe { (*row).token };
    let generation = unsafe { slot_load(core::ptr::addr_of!((*row).generation)) };
    unsafe { mv_queue_unlock(row, MV_DM_STATE_RETIRED) };
    let emit = DmEmit {
        kind: MV_DM_QUEUE_RETIRE,
        flags: 0,
        dir: 0,
        queue: queue as u16,
        entry_ns: now,
        exit_ns: now,
        token,
        idem: generation,
        vdev,
        num: 0,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// Single-timestamp release observation: emit one unmap or free
/// with token 0 (userspace pairs it to a live mapping).
/// Releases cannot fail (void sites); the device leg joins its
/// opaque token to keep the device table populated. Sg unmaps
/// carry their nents so userspace pairs page and sg releases
/// to the right mapping kind; page and free releases carry 0.
#[inline(never)]
fn mv_release_op(kind: u16, dev: u64, size: u64, shape: u32, token: u64) {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    let open = unsafe { (*control).open };
    let start_ns = unsafe { (*control).start_ns };
    if open == 0 || now < start_ns {
        return;
    }
    if dev == 0 {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return;
    }
    let _ = mv_dev_token(dev);
    let emit = DmEmit {
        kind,
        flags: 0,
        dir: shape as u16,
        queue: 0,
        entry_ns: now,
        exit_ns: now,
        token,
        idem: size,
        vdev: 0,
        num: (shape >> 16) as u16,
        result: 0,
        quarantine: 0,
    };
    mv_submit(&emit);
}

/// 1 while the host has observation on.
#[inline(never)]
fn mv_observing() -> u64 {
    match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(control) => unsafe { ((*control).epoch != 0 && (*control).observe != 0) as u64 },
        None => 0,
    }
}

/// Build the mark key for one page operation on the current task: 1 with the
/// key in `out`, 0 while observation is off or without a task.
///
/// `dma_map_page_attrs` and `dma_unmap_page_attrs` call the `phys` functions
/// on some kernels. A mark lets the inner hook tell such a call from a direct
/// one, so each operation counts once.
#[inline(never)]
fn mv_mark_key(class: u32, hi: u64, size: u64, dir: u16, out: &mut DmKey) -> u64 {
    let control = match MV_DM_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return 0,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 || mv_key(epoch, out) == 0 {
        return 0;
    }
    out.depth = class | dir as u32;
    out.reserved = size as u32;
    out.reserved_hi = hi;
    1
}

/// Mark one page operation as in progress. `token` counts inner calls still
/// expected, `idem` inner calls running, `size` the page calls sharing the key.
#[inline(never)]
fn mv_mark_enter(class: u32, hi: u64, size: u64, dir: u16) {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    if mv_mark_key(class, hi, size, dir, &mut key) == 0 {
        return;
    }
    if let Some(mark) = MV_DM_OPS.get_ptr_mut(&key) {
        // An interrupt repeated the same request on this task.
        unsafe {
            (*mark).token += 1;
            (*mark).size += 1;
        }
        return;
    }
    let mark = DmOp {
        token: 1,
        idem: 0,
        size: 1,
        entry_ns: 0,
        kind: 0,
        dir: 0,
    };
    if MV_DM_OPS.insert(&key, &mark, BPF_NOEXIST as u64).is_err() {
        // The inner call will count again: visible as loss, never silent.
        mv_count(MV_DM_OPERATION_EXHAUSTION);
    }
}

/// Clear one page mark. A page call that never reached the inner function
/// (refused, or inlined by the compiler) leaves nothing behind.
#[inline(never)]
fn mv_mark_exit(class: u32, hi: u64, size: u64, dir: u16) {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    if mv_mark_key(class, hi, size, dir, &mut key) == 0 {
        return;
    }
    if let Some(mark) = MV_DM_OPS.get_ptr_mut(&key) {
        let calls = unsafe { (*mark).size };
        if calls > 1 {
            unsafe {
                (*mark).size = calls - 1;
                if (*mark).token > calls - 1 {
                    (*mark).token = calls - 1;
                }
            }
            return;
        }
        let _ = MV_DM_OPS.remove(&key);
    }
}

/// 1 when this inner map entry belongs to a marked page map.
#[inline(never)]
fn mv_nested_enter(class: u32, dev: u64, size: u64, dir: u16) -> u64 {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    if mv_mark_key(class, dev, size, dir, &mut key) == 0 {
        return 0;
    }
    if let Some(mark) = MV_DM_OPS.get_ptr_mut(&key) {
        if unsafe { (*mark).token } != 0 {
            unsafe {
                (*mark).token -= 1;
                (*mark).idem += 1;
            }
            return 1;
        }
    }
    0
}

/// 1 when this inner map exit belongs to a marked page map.
#[inline(never)]
fn mv_nested_exit(class: u32, dev: u64, size: u64, dir: u16) -> u64 {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    if mv_mark_key(class, dev, size, dir, &mut key) == 0 {
        return 0;
    }
    if let Some(mark) = MV_DM_OPS.get_ptr_mut(&key) {
        if unsafe { (*mark).idem } != 0 {
            unsafe { (*mark).idem -= 1 };
            return 1;
        }
    }
    0
}

/// 1 when this inner call belongs to a marked outer one. A live DMA address is
/// unique per device, so the address alone identifies a page unmap; one driver
/// thread at a time works on a queue.
#[inline(never)]
fn mv_marked(class: u32, hi: u64, size: u64, dir: u16) -> u64 {
    let mut key = DmKey {
        task: 0,
        epoch: 0,
        depth: 0,
        reserved: 0,
        reserved_hi: 0,
    };
    if mv_mark_key(class, hi, size, dir, &mut key) == 0 {
        return 0;
    }
    MV_DM_OPS.get_ptr_mut(&key).is_some() as u64
}

/// fentry on `vring_create_virtqueue`: retain one queue-create operation.
#[fentry(function = "vring_create_virtqueue")]
pub fn mv_dm_create_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_CREATE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let index: u32 = ctx.arg(0);
    let num: u32 = ctx.arg(1);
    let vdev: u64 = ctx.arg(3);
    mv_enter_create(index, num, vdev);
    0
}

/// fexit on `vring_create_virtqueue`: match and emit one queue-create result.
#[fexit(function = "vring_create_virtqueue")]
pub fn mv_dm_create_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_CREATE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let index: u32 = ctx.arg(0);
    let num: u32 = ctx.arg(1);
    let vdev: u64 = ctx.arg(3);
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_DM_EXITS);
            mv_count(MV_DM_IDENTITY_FAILURE);
            mv_count(MV_DM_UNMATCHED);
            return 0;
        }
    };
    mv_exit_create(index, num, vdev, ret);
    0
}

/// fentry on `vring_del_virtqueue`: retire one queue.
#[fentry(function = "vring_del_virtqueue")]
pub fn mv_dm_del(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SINGLE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let vq: u64 = ctx.arg(0);
    mv_del(vq);
    0
}

/// One queue add of a function with `argc` arguments, the queue first.
#[inline(always)]
fn mv_add(ctx: &FEntryContext, argc: i64) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != argc {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_use(MV_DM_USE_ADD, ctx.arg(0));
    0
}

/// fentry on `virtqueue_add_sgs`: observe one queue add.
#[fentry(function = "virtqueue_add_sgs")]
pub fn mv_dm_add(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_SIX)
}

/// fentry on `virtqueue_add_outbuf`: observe one queue add.
#[fentry(function = "virtqueue_add_outbuf")]
pub fn mv_dm_add_out(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_FIVE)
}

/// fentry on `virtqueue_add_inbuf`: observe one queue add.
#[fentry(function = "virtqueue_add_inbuf")]
pub fn mv_dm_add_in(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_FIVE)
}

/// fentry on `virtqueue_add_inbuf_ctx`: observe one queue add.
#[fentry(function = "virtqueue_add_inbuf_ctx")]
pub fn mv_dm_add_in_ctx(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_SIX)
}

/// fentry on `virtqueue_add_outbuf_premapped`: observe one queue add.
#[fentry(function = "virtqueue_add_outbuf_premapped")]
pub fn mv_dm_add_out_mapped(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_FIVE)
}

/// fentry on `virtqueue_add_inbuf_premapped`: observe one queue add.
#[fentry(function = "virtqueue_add_inbuf_premapped")]
pub fn mv_dm_add_in_mapped(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_SIX)
}

/// fentry on `virtqueue_add_inbuf_cache_clean`: observe one queue add.
#[fentry(function = "virtqueue_add_inbuf_cache_clean")]
pub fn mv_dm_add_in_clean(ctx: FEntryContext) -> i32 {
    mv_add(&ctx, MV_DM_ARGC_FIVE)
}

/// One finished get of the queue in the first argument. NULL returns are
/// filtered and counted, never emitted.
#[inline(always)]
fn mv_got(ctx: &FExitContext) -> i32 {
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_DM_IDENTITY_FAILURE);
            mv_count(MV_DM_UNLINKED_USE);
            return 0;
        }
    };
    if ret == 0 {
        mv_count(MV_DM_NULL_COMPLETION);
        return 0;
    }
    mv_use(MV_DM_USE_COMPLETE, ctx.arg(0));
    0
}

/// fentry on `virtqueue_get_buf`: mark the call for the inner hook.
#[fentry(function = "virtqueue_get_buf")]
pub fn mv_dm_get_buf_mark(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_TWO {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_mark_enter(MV_DM_MARK_GET, ctx.arg(0), 0, 0);
    0
}

/// fexit on `virtqueue_get_buf`: clear the mark, observe one queue completion.
#[fexit(function = "virtqueue_get_buf")]
pub fn mv_dm_get_buf(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_TWO {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_mark_exit(MV_DM_MARK_GET, ctx.arg(0), 0, 0);
    mv_got(&ctx)
}

/// fexit on `virtqueue_get_buf_ctx`: observe one queue completion of a driver
/// that calls it itself.
#[fexit(function = "virtqueue_get_buf_ctx")]
pub fn mv_dm_get_buf_ctx(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_THREE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    if mv_marked(MV_DM_MARK_GET, ctx.arg(0), 0, 0) != 0 {
        return 0;
    }
    mv_got(&ctx)
}

/// fentry on `virtqueue_kick`: observe one queue kick and mark the call. The
/// notification that it may send belongs to it.
#[fentry(function = "virtqueue_kick")]
pub fn mv_dm_kick(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SINGLE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let vq: u64 = ctx.arg(0);
    mv_mark_enter(MV_DM_MARK_KICK, vq, 0, 0);
    mv_use(MV_DM_USE_KICK, vq);
    0
}

/// fexit on `virtqueue_kick`: clear the mark.
#[fexit(function = "virtqueue_kick")]
pub fn mv_dm_kick_clear(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SINGLE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_mark_exit(MV_DM_MARK_KICK, ctx.arg(0), 0, 0);
    0
}

/// One call that a driver made itself, not `virtqueue_kick` for it.
#[inline(always)]
fn mv_own_kick(ctx: &FEntryContext, site: u16) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SINGLE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let vq: u64 = ctx.arg(0);
    if mv_marked(MV_DM_MARK_KICK, vq, 0, 0) == 0 {
        mv_use(site, vq);
    }
    0
}

/// fentry on `virtqueue_kick_prepare`: observe one queue kick of a driver that
/// notifies in a second step.
#[fentry(function = "virtqueue_kick_prepare")]
pub fn mv_dm_kick_prepare(ctx: FEntryContext) -> i32 {
    mv_own_kick(&ctx, MV_DM_USE_KICK)
}

/// fentry on `virtqueue_notify`: observe that second step.
#[fentry(function = "virtqueue_notify")]
pub fn mv_dm_notify(ctx: FEntryContext) -> i32 {
    mv_own_kick(&ctx, MV_DM_USE_NOTIFY)
}

/// fentry on `dma_map_page_attrs`: retain one outer page-map operation.
#[fentry(function = "dma_map_page_attrs")]
pub fn mv_dm_map_page_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SIX {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(3);
    let dir: u16 = ctx.arg(4);
    mv_enter_op(MV_DM_OP_MAP, dev, size, dir);
    0
}

/// fexit on `dma_map_page_attrs`: match and emit one page-map result.
#[fexit(function = "dma_map_page_attrs")]
pub fn mv_dm_map_page_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SIX {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(3);
    let dir: u16 = ctx.arg(4);
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_DM_EXITS);
            mv_count(MV_DM_IDENTITY_FAILURE);
            mv_count(MV_DM_UNMATCHED);
            return 0;
        }
    };
    let token = mv_exit_op(MV_DM_OP_MAP, size, dir, ret == MV_DM_MAPPING_ERROR, 0);
    mv_live_add(dev, MV_DM_LIVE_ADDRESS, ret, token);
    0
}

/// fentry on `dma_unmap_page_attrs`: emit one page-unmap release.
#[fentry(function = "dma_unmap_page_attrs")]
pub fn mv_dm_unmap_page(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    let token = mv_live_take(dev, MV_DM_LIVE_ADDRESS, ctx.arg(1));
    mv_release_op(MV_DM_OP_UNMAP, dev, size, dir as u32, token);
    0
}

/// fentry on `dma_map_page_attrs`: mark the page map for the inner hooks.
#[fentry(function = "dma_map_page_attrs")]
pub fn mv_dm_page_mark(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SIX {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(3);
    let dir: u16 = ctx.arg(4);
    mv_mark_enter(MV_DM_MARK_MAP, dev, size, dir);
    0
}

/// fexit on `dma_map_page_attrs`: clear the page-map mark.
#[fexit(function = "dma_map_page_attrs")]
pub fn mv_dm_page_clear(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SIX {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(3);
    let dir: u16 = ctx.arg(4);
    mv_mark_exit(MV_DM_MARK_MAP, dev, size, dir);
    0
}

/// fentry on `dma_unmap_page_attrs`: mark the page unmap for the inner hook.
#[fentry(function = "dma_unmap_page_attrs")]
pub fn mv_dm_unpage_mark(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let addr: u64 = ctx.arg(1);
    let size: u64 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    mv_mark_enter(MV_DM_MARK_UNMAP, addr, size, dir);
    0
}

/// fexit on `dma_unmap_page_attrs`: clear the page-unmap mark.
#[fexit(function = "dma_unmap_page_attrs")]
pub fn mv_dm_unpage_clear(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let addr: u64 = ctx.arg(1);
    let size: u64 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    mv_mark_exit(MV_DM_MARK_UNMAP, addr, size, dir);
    0
}

/// fentry on `dma_map_phys`: retain one direct physical-range map.
#[fentry(function = "dma_map_phys")]
pub fn mv_dm_map_phys_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    if mv_nested_enter(MV_DM_MARK_MAP, dev, size, dir) == 0 {
        mv_enter_op(MV_DM_OP_MAP | MV_DM_KIND_DIRECT, dev, size, dir);
    }
    0
}

/// fexit on `dma_map_phys`: match and emit one direct physical-range map.
#[fexit(function = "dma_map_phys")]
pub fn mv_dm_map_phys_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    if mv_nested_exit(MV_DM_MARK_MAP, dev, size, dir) != 0 {
        return 0;
    }
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_DM_EXITS);
            mv_count(MV_DM_IDENTITY_FAILURE);
            mv_count(MV_DM_UNMATCHED);
            return 0;
        }
    };
    if mv_observing() != 0 {
        mv_count(MV_DM_PHYS_EXITS);
    }
    let kind = MV_DM_OP_MAP | MV_DM_KIND_DIRECT;
    let token = mv_exit_op(kind, size, dir, ret == MV_DM_MAPPING_ERROR, 0);
    mv_live_add(dev, MV_DM_LIVE_ADDRESS, ret, token);
    0
}

/// fentry on `dma_unmap_phys`: emit one direct physical-range release.
#[fentry(function = "dma_unmap_phys")]
pub fn mv_dm_unmap_phys(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let addr: u64 = ctx.arg(1);
    let size: u64 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    if mv_marked(MV_DM_MARK_UNMAP, addr, size, dir) == 0 {
        let token = mv_live_take(dev, MV_DM_LIVE_ADDRESS, addr);
        mv_release_op(MV_DM_OP_UNMAP | MV_DM_KIND_DIRECT, dev, size, dir as u32, token);
    }
    0
}

/// fentry on `dma_map_sg_attrs`: retain one outer sg-map operation.
#[fentry(function = "dma_map_sg_attrs")]
pub fn mv_dm_map_sg_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let sg: u64 = ctx.arg(1);
    let nents: i32 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    let mut size = 0u64;
    let kind = mv_sg_op(MV_DM_OP_MAP, sg, nents, &mut size);
    mv_enter_op(kind, dev, size, dir);
    0
}

/// fexit on `dma_map_sg_attrs`: match and emit one sg-map result.
#[fexit(function = "dma_map_sg_attrs")]
pub fn mv_dm_map_sg_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let sg: u64 = ctx.arg(1);
    let nents: i32 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    let ret: i32 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_DM_EXITS);
            mv_count(MV_DM_IDENTITY_FAILURE);
            mv_count(MV_DM_UNMATCHED);
            return 0;
        }
    };
    let mapped = ret.clamp(0, u16::MAX as i32) as u16;
    let mut size = 0u64;
    let kind = mv_sg_op(MV_DM_OP_MAP, sg, nents, &mut size);
    let token = mv_exit_op(kind, size, dir, ret <= 0, mapped);
    mv_live_add(dev, MV_DM_LIVE_LIST, sg, token);
    0
}

/// fentry on `dma_unmap_sg_attrs`: emit one sg-unmap release.
#[fentry(function = "dma_unmap_sg_attrs")]
pub fn mv_dm_unmap_sg(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let sg: u64 = ctx.arg(1);
    let nents: i32 = ctx.arg(2);
    let dir: u16 = ctx.arg(3);
    let mut size = 0u64;
    let kind = mv_sg_op(MV_DM_OP_UNMAP, sg, nents, &mut size);
    let shape = (nents.clamp(0, u16::MAX as i32) as u32) << 16 | dir as u32;
    let token = mv_live_take(dev, MV_DM_LIVE_LIST, sg);
    mv_release_op(kind, dev, size, shape, token);
    0
}

/// fentry on `dma_alloc_attrs`: retain one outer coherent-alloc operation.
#[fentry(function = "dma_alloc_attrs")]
pub fn mv_dm_alloc_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(1);
    mv_enter_op(MV_DM_OP_ALLOC, dev, size, MV_DM_DIR_NONE);
    0
}

/// fexit on `dma_alloc_attrs`: match and emit one coherent-alloc result.
#[fexit(function = "dma_alloc_attrs")]
pub fn mv_dm_alloc_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_allocated(&ctx, MV_DM_OP_ALLOC, ctx.arg(1))
}

/// Match and emit one finished allocation.
#[inline(always)]
fn mv_allocated(ctx: &FExitContext, kind: u16, size: u64) -> i32 {
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_count(MV_DM_EXITS);
            mv_count(MV_DM_IDENTITY_FAILURE);
            mv_count(MV_DM_UNMATCHED);
            return 0;
        }
    };
    let token = mv_exit_op(kind, size, MV_DM_DIR_NONE, ret == 0, 0);
    mv_live_add(ctx.arg(0), MV_DM_LIVE_ALLOC, ret, token);
    0
}

/// fentry on `dma_alloc_attrs`: mark the allocation for the inner hooks.
#[fentry(function = "dma_alloc_attrs")]
pub fn mv_dm_alloc_mark(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_mark_enter(MV_DM_MARK_ALLOC, ctx.arg(0), ctx.arg(1), MV_DM_DIR_NONE);
    0
}

/// fexit on `dma_alloc_attrs`: clear the allocation mark.
#[fexit(function = "dma_alloc_attrs")]
pub fn mv_dm_alloc_clear(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    mv_mark_exit(MV_DM_MARK_ALLOC, ctx.arg(0), ctx.arg(1), MV_DM_DIR_NONE);
    0
}

/// fentry on `dma_alloc_attrs_node`: retain one allocation of a driver that
/// chooses the memory node. `dma_alloc_attrs` calls this function too.
#[fentry(function = "dma_alloc_attrs_node")]
pub fn mv_dm_alloc_node_enter(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SIX {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(1);
    if mv_nested_enter(MV_DM_MARK_ALLOC, dev, size, MV_DM_DIR_NONE) == 0 {
        mv_enter_op(MV_DM_OP_ALLOC | MV_DM_KIND_DIRECT, dev, size, MV_DM_DIR_NONE);
    }
    0
}

/// fexit on `dma_alloc_attrs_node`: match and emit one such allocation.
#[fexit(function = "dma_alloc_attrs_node")]
pub fn mv_dm_alloc_node_exit(ctx: FExitContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_SIX {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(1);
    if mv_nested_exit(MV_DM_MARK_ALLOC, dev, size, MV_DM_DIR_NONE) != 0 {
        return 0;
    }
    mv_allocated(&ctx, MV_DM_OP_ALLOC | MV_DM_KIND_DIRECT, size)
}

/// fentry on `dma_free_attrs`: emit one coherent-free release.
#[fentry(function = "dma_free_attrs")]
pub fn mv_dm_free(ctx: FEntryContext) -> i32 {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_DM_ARGC_FIVE {
        mv_count(MV_DM_IDENTITY_FAILURE);
        return 0;
    }
    let dev: u64 = ctx.arg(0);
    let size: u64 = ctx.arg(1);
    let token = mv_live_take(dev, MV_DM_LIVE_ALLOC, ctx.arg(2));
    mv_release_op(MV_DM_OP_FREE, dev, size, MV_DM_DIR_NONE as u32, token);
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
static MEMVEIL_CHANNEL: [u8; 20] = *b"memveil-channel:dma\0";

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
