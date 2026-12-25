// SPDX-License-Identifier: GPL-2.0-only
//! SWIOTLB lifecycle-channel probes.
//!
//! `mv_map_result` (fexit on `swiotlb_tbl_map_single`) reports whether the
//! inner allocator found slots, with the requested size and direction;
//! `mv_unmap` (fentry on `__swiotlb_tbl_unmap_single`) reports size,
//! direction, and the skip-sync bit; `mv_map_enter` (fentry on
//! `swiotlb_map`) arms the outer-map correlation and `mv_map_outer`
//! (fexit on `swiotlb_map`) synthesizes the cleanup unmap for an
//! assigned generation the kernel released without calling the
//! hooked unmap (newer kernels inline that call away on the map
//! fail path); `mv_release` (fentry on `swiotlb_release_slots`)
//! silently retires the generation for any released slot before
//! the allocator can hand it to a reuse. Record emitters write
//! 44-byte MVLC v2 records on `mv_lifecycle`; all accounting lives
//! in `mv_counts` under the same conservation rule as the attempt
//! channel (observed == emitted + submit_fail while no wrap bit
//! is set).
//!
//! Mapping identity is `(device, tlb address) -> opaque generation` in
//! `mv_gen_table`; only the generation crosses the ring. 0 is never assigned
//! (unknown); tombstones (value 0) read as misses. No addresses are read or
//! emitted.
//!
//! Unassigned maps synthesize nothing: an earlier revision emitted a
//! GEN_MISS cleanup here via an owner-CAS marker spend, but a same-task
//! IRQ reusing the slot shares pid_tgid and can take the mark,
//! emitting a phantom duplicate with no kernel event behind it.
//! Hidden unassigned cleanups on bypassing kernels go unobserved
//! instead; the matrix covers them through the release oracle.
//!
//! Atomic counter access goes through `crate::common`; see that module for
//! the backend constraints (in particular the BPF CPU v3 requirement behind
//! the consumed fetch-add).

use aya_ebpf::{
    bindings::{BPF_ANY, BPF_EXIST, BPF_NOEXIST},
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns},
    macros::{fentry, fexit, map},
    maps::{Array, HashMap, LruHashMap, RingBuf},
    programs::{FEntryContext, FExitContext},
    EbpfContext as _,
};
use memveil_ebpf_common::{
    MV_CNT_EMITTED, MV_CNT_EMITTED_BYTES, MV_CNT_FLAGS, MV_CNT_LEN, MV_CNT_OBSERVED,
    MV_CNT_OBSERVED_BYTES, MV_CNT_SUBMIT_FAIL, MV_FLAG_ARGCNT, MV_FLAG_BYTE_COVERAGE,
    MV_FLAG_EMITTED_BYTES_WRAP, MV_FLAG_EMITTED_WRAP, MV_FLAG_OBSERVED_BYTES_WRAP,
    MV_FLAG_OBSERVED_WRAP, MV_FLAG_SUBMIT_WRAP, MV_INVALID_PHYS, MV_LC_FLAG_GEN_MISS,
    MV_LC_FLAG_GEN_UNASSIGNED, MV_LC_FLAG_OK, MV_LC_FLAG_SKIP_SYNC, MV_LC_GEN_MAX, MV_LC_KIND_MAP,
    MV_LC_KIND_UNMAP, MV_LC_LEN, MV_LC_MAGIC, MV_LC_OFF_DIR, MV_LC_OFF_FLAGS, MV_LC_OFF_GEN,
    MV_LC_OFF_KIND, MV_LC_OFF_KTIME, MV_LC_OFF_MAGIC, MV_LC_OFF_SEQ, MV_LC_OFF_SIZE,
    MV_LC_OFF_VERSION, MV_LC_VERSION, MV_SAMPLE_LEN, MV_SAMPLE_MAPS, MV_SAMPLE_MAP_BYTES,
    MV_SAMPLE_UNMAPS,
};

use crate::common::{
    count_cas, count_fetch_add, count_or, func_arg_cnt, kept, left_out, GenKey, PremapVal,
    MV_GEN_TABLE_ENTRIES, MV_PREMAP_ENTRIES, MV_UNMAPPING_ENTRIES,
};
use crate::fallback::{
    self, by_second, call_id, trampoline_frame, MvClaim, CLAIM_SLOTS, FB_FLAG_FRAME_LOST,
    FB_FLAG_WRAP, FB_LEN,
};
use crate::gate::gate_open;

/// Expected `swiotlb_tbl_map_single` argument count (verified live, not assumed).
const MV_ARGS_MAP_SINGLE: i64 = 6;
/// Expected `swiotlb_map` argument count (verified live, not assumed).
const MV_ARGS_MAP_OUTER: i64 = 5;
/// Expected `__swiotlb_tbl_unmap_single` argument count (verified live, not assumed).
const MV_ARGS_UNMAP: i64 = 6;
/// Expected `swiotlb_release_slots` argument count (verified live, not assumed).
const MV_ARGS_RELEASE: i64 = 3;
/// `DMA_ATTR_SKIP_CPU_SYNC` is bit 5 (`dma-mapping.h`).
const MV_DMA_ATTR_SKIP_CPU_SYNC: u64 = 1 << 5;
/// Lifecycle ring capacity in bytes (32 MiB holds the measured `dd` burst).
#[cfg(not(feature = "test-ring"))]
const MV_RING_BYTES: u32 = 33_554_432;
/// Saturation-test ring capacity in bytes (4 KiB exhausts under STOP).
/// Test-only: selected by the `test-ring` feature for the flood-leg
/// fixtures, never shipped; every other map and program is identical.
#[cfg(feature = "test-ring")]
const MV_RING_BYTES: u32 = 4096;
/// Compare-and-swap retries for one generation allocation.
const MV_CAS_RETRIES: u32 = 8;

/// `enum dma_data_direction` encodings (`dma-direction.h` values 0/1/2).
/// Hardcoding is an approved deviation: aya offers
/// no CO-RE enum relocation, userspace checks the values in BTF, and any
/// renumbering fails closed — unknown values map to `wdir=3`, which the
/// emit gate below rejects with `BYTE_COVERAGE` (never silently emitted).
const DMA_BIDIRECTIONAL: i32 = 0;
/// Stable `enum dma_data_direction` encoding for device-bound transfers.
const DMA_TO_DEVICE: i32 = 1;
/// Stable `enum dma_data_direction` encoding for CPU-bound transfers.
const DMA_FROM_DEVICE: i32 = 2;

#[map(name = "mv_counts")]
static MV_COUNTS: Array<u64> = Array::with_max_entries(MV_CNT_LEN as u32, 0);

#[map(name = "mv_lifecycle")]
static MV_LIFECYCLE: RingBuf = RingBuf::with_byte_size(MV_RING_BYTES, 0);

/// The limit of `--one-of`, then what it left out, see `MV_SAMPLE_LIMIT`.
#[map(name = "mv_sample")]
static MV_SAMPLE: Array<u64> = Array::with_max_entries(MV_SAMPLE_LEN, 0);

// Mapping identity key: see `crate::common::GenKey`.

#[map(name = "mv_gen_table")]
static MV_GEN_TABLE: HashMap<GenKey, u64> = HashMap::with_max_entries(MV_GEN_TABLE_ENTRIES, 0);

/// Claims of the two programs that record a mapping.
#[map(name = "mv_map_claims")]
static MV_MAP_CLAIMS: Array<MvClaim> = Array::with_max_entries(CLAIM_SLOTS, 0);

/// The counters of `crate::fallback`, then [`TABLE_FULL`].
#[map(name = "mv_map_fb")]
static MV_MAP_FB: Array<u64> = Array::with_max_entries(FB_LEN + 1, 0);

/// Index in `mv_map_fb`: mappings without an id because the table was full.
const TABLE_FULL: u32 = FB_LEN;
/// A map helper's answer when a table is full.
const E2BIG: i32 = -7;

/// Flag in `mv_map_fb`: a mapping failed after its slots were allocated, and
/// nothing shows whether their release is among the records.
const FLAG_RELEASE_UNSEEN: u64 = 1 << 3;

#[map(name = "mv_gen_next")]
static MV_GEN_NEXT: Array<u64> = Array::with_max_entries(1, 0);

/// Generations the copy probe reserved inside a map call (shared with the
/// copy object). The map exit adopts its own task's entry; unmap and
/// release drop the slot's entry, so a stale one never reaches a later map.
#[map(name = "mv_premap")]
static MV_PREMAP: LruHashMap<GenKey, PremapVal> = LruHashMap::with_max_entries(MV_PREMAP_ENTRIES, 0);

/// Generations being unmapped (shared with the copy object): written at
/// unmap entry before the generation leaves the table, dropped at release,
/// so the copy inside the unmap call still finds its mapping.
#[map(name = "mv_unmapping")]
static MV_UNMAPPING: LruHashMap<GenKey, u64> = LruHashMap::with_max_entries(MV_UNMAPPING_ENTRIES, 0);

/// Outer-map correlation key: the caller-visible arguments shared by the
/// outer `swiotlb_map` entry, the inner allocator exit, and the outer
/// exit. All fields are 64-bit so the key carries no padding bytes
/// (the kernel hashes and compares every byte).
#[repr(C)]
#[derive(Clone, Copy)]
struct PendKey {
    dev: u64,
    paddr: u64,
    size: u64,
    dir: u64,
}

const _: () = assert!(size_of::<PendKey>() == 32);

/// Outer-map correlation value: the arming task, then the inner
/// result once the inner exit fills it. The pid rejects entries
/// armed by another task; `filled` separates armed from filled so
/// an outer exit never synthesizes for an inner that diverted.
#[repr(C)]
#[derive(Clone, Copy)]
struct PendVal {
    tlb: u64,
    gen: u64,
    pid: u64,
    filled: u64,
}

const _: () = assert!(size_of::<PendVal>() == 32);

/// `filled` of an outer map whose inner one found no slots.
const INNER_FAILED: u64 = 2;

/// In-flight outer maps, armed at outer entry and spent at outer
/// exit. Only `swiotlb_map` callers arm, so other inner-map callers
/// (IOMMU, Xen) leave no stragglers. The arming insert overwrites
/// unconditionally: a stuck predecessor is garbage by definition
/// (every live owner spends its entry at outer exit, and a missed
/// exit strands at most one entry per key until the next same-key
/// arming overwrites it), and the displaced owner falls back to
/// today's behavior instead of synthesizing. The pid check and
/// the spend are not atomic, so a foreign arming landing
/// between them is lost; that only ever falls back, never
/// synthesizes wrongly. A full table refuses the arming and
/// the outer likewise falls back.
#[map(name = "mv_lc_pending")]
static MV_LC_PENDING: HashMap<PendKey, PendVal> = HashMap::with_max_entries(1024, 0);

/// No cleanup-observed marker table: unassigned maps synthesize
/// nothing (see the module header), so no mark is ever written.
/// A previous revision kept `mv_unmap_seen` for outer-exit
/// synthesis; it is gone with the phantom it enabled.
///
/// Retired-by-release proof, keyed like the generation table.
/// The release hook writes the retired generation only when its
/// CAS wins live->0; the outer fexit emits a fail-path cleanup
/// iff its pending assigned gen matches. Both are
/// kernel-observed facts about the same inner, so the record is
/// tied to the invocation that released the generation: no
/// phantoms, no blind spend. Tombstones and absent keys write
/// nothing, so a hooked unmap's prior take suppresses any later
/// synth for the same inner. Stale entries (overwritten
/// pendings, missed fexits) carry old gens that never match a
/// live pending. LRU_HASH so stranded proofs (a bypassing
/// release whose fexit runs idle-context or is missed) are
/// reclaimed by later writes instead of pinning the table
/// forever; an evicted live proof only ever silences one
/// synth, never a wrong record.
#[map(name = "mv_lc_retired")]
static MV_LC_RETIRED: LruHashMap<GenKey, u64> = LruHashMap::with_max_entries(1024, 0);

/// Resolve one kernel direction to the wire encoding (TO 1, FROM 2, BIDI 0);
/// `None` when the value matches nothing (including negatives). Callers
/// default to `wdir=3`, which the emit gate rejects with `BYTE_COVERAGE`,
/// so a renumbered kernel enum fails closed instead of emitting a wrong
/// direction (the argc guard only checks arity, not enum values).
#[inline(always)]
fn wire_dir(kdir: i32) -> Option<u16> {
    if kdir < 0 {
        return None;
    }
    match kdir {
        DMA_TO_DEVICE => Some(1),
        DMA_FROM_DEVICE => Some(2),
        DMA_BIDIRECTIONAL => Some(0),
        _ => None,
    }
}

/// Atomically OR one sticky flag bit.
#[inline(always)]
fn mv_raise(bit: u64) {
    if let Some(slot) = MV_COUNTS.get_ptr_mut(MV_CNT_FLAGS as u32) {
        unsafe { count_or(slot, bit) };
    }
}

#[inline(always)]
fn release_unseen() {
    fallback::raise(&MV_MAP_FB, FLAG_RELEASE_UNSEEN);
}

/// Checked submit_fail increment; the wrapped value is never trusted.
#[inline(always)]
fn mv_submit_fail() {
    let Some(slot) = MV_COUNTS.get_ptr_mut(MV_CNT_SUBMIT_FAIL as u32) else {
        return;
    };
    if unsafe { count_fetch_add(slot, 1) } == u64::MAX {
        mv_raise(MV_FLAG_SUBMIT_WRAP);
    }
}

/// Shared emit path: counts the firing, validates, submits; `true` once the
/// record is in the ring, `false` when it was not emitted. A record that
/// `--one-of` leaves out is `true` too: its mapping keeps its number, so that
/// its release is left out like it.
#[inline(always)]
#[allow(clippy::too_many_lines)]
fn mv_emit_lc(kind: u16, flags: u16, dir: u64, size: u64, gen: u64) -> bool {
    if dir <= 2 && !kept(&MV_SAMPLE, gen) {
        if kind == MV_LC_KIND_MAP {
            left_out(&MV_SAMPLE, MV_SAMPLE_MAPS, 1);
            left_out(&MV_SAMPLE, MV_SAMPLE_MAP_BYTES, size);
        } else {
            left_out(&MV_SAMPLE, MV_SAMPLE_UNMAPS, 1);
        }
        return true;
    }
    let Some(observed) = MV_COUNTS.get_ptr_mut(MV_CNT_OBSERVED as u32) else {
        return false;
    };
    // Step 1: every firing advances observed first.
    let seq = unsafe { count_fetch_add(observed, 1) };
    if seq == u64::MAX {
        mv_raise(MV_FLAG_OBSERVED_WRAP);
        mv_submit_fail();
        return false;
    }
    // Step 2: an invalid epoch is counted, never emitted.
    let Some(flag_slot) = MV_COUNTS.get_ptr(MV_CNT_FLAGS as u32) else {
        return false;
    };
    if unsafe { *flag_slot } != 0 {
        mv_submit_fail();
        return false;
    }
    // Step 3: dir is the resolved wire encoding; outside 0..2 is rejected, never emitted.
    if dir > 2 {
        mv_raise(MV_FLAG_BYTE_COVERAGE);
        mv_submit_fail();
        return false;
    }
    // Step 4: the byte aggregate advances before any fallible step (aggregate independence).
    let Some(observed_bytes) = MV_COUNTS.get_ptr_mut(MV_CNT_OBSERVED_BYTES as u32) else {
        return false;
    };
    let before = unsafe { count_fetch_add(observed_bytes, size) };
    if before > u64::MAX - size {
        mv_raise(MV_FLAG_OBSERVED_BYTES_WRAP);
        mv_submit_fail();
        return false;
    }
    // Step 5: fill the header and submit. One ktime read: per-byte reads could tear.
    let ktime = unsafe { bpf_ktime_get_ns() };
    let mut payload = [0u8; MV_LC_LEN];
    payload[MV_LC_OFF_MAGIC..MV_LC_OFF_MAGIC + 4].copy_from_slice(&MV_LC_MAGIC.to_le_bytes());
    payload[MV_LC_OFF_VERSION..MV_LC_OFF_VERSION + 2].copy_from_slice(&MV_LC_VERSION.to_le_bytes());
    payload[MV_LC_OFF_KIND..MV_LC_OFF_KIND + 2].copy_from_slice(&kind.to_le_bytes());
    payload[MV_LC_OFF_FLAGS..MV_LC_OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    payload[MV_LC_OFF_DIR..MV_LC_OFF_DIR + 2].copy_from_slice(&(dir as u16).to_le_bytes());
    payload[MV_LC_OFF_SEQ..MV_LC_OFF_SEQ + 8].copy_from_slice(&seq.to_le_bytes());
    payload[MV_LC_OFF_KTIME..MV_LC_OFF_KTIME + 8].copy_from_slice(&ktime.to_le_bytes());
    payload[MV_LC_OFF_SIZE..MV_LC_OFF_SIZE + 8].copy_from_slice(&size.to_le_bytes());
    payload[MV_LC_OFF_GEN..MV_LC_OFF_GEN + 8].copy_from_slice(&gen.to_le_bytes());
    if MV_LIFECYCLE.output::<[u8; MV_LC_LEN]>(&payload, 0).is_err() {
        mv_submit_fail();
        return false;
    }
    // Step 6: once in the ring the event counts as emitted.
    let (Some(emitted), Some(emitted_bytes)) = (
        MV_COUNTS.get_ptr_mut(MV_CNT_EMITTED as u32),
        MV_COUNTS.get_ptr_mut(MV_CNT_EMITTED_BYTES as u32),
    ) else {
        return true;
    };
    if unsafe { count_fetch_add(emitted, 1) } == u64::MAX {
        mv_raise(MV_FLAG_EMITTED_WRAP);
    }
    if unsafe { count_fetch_add(emitted_bytes, size) } > u64::MAX - size {
        mv_raise(MV_FLAG_EMITTED_BYTES_WRAP);
    }
    true
}

/// Exist-only claim with tombstone reclaim: `true` with the key holding `gen`.
/// A live entry means a concurrent owner, so the caller diverts honest; on
/// EEXIST a zero tombstone is ours to take back with an exist-only update
/// (reclaim keeps failed deletes from stranding keys). A key deleted between
/// the calls retries once; anything else diverts.
#[inline(always)]
fn mv_claim_gen(key: &GenKey, gen: u64) -> bool {
    for _ in 0..2 {
        match MV_GEN_TABLE.insert(key, &gen, BPF_NOEXIST as u64) {
            Ok(()) => return true,
            Err(E2BIG) => {
                fallback::count(&MV_MAP_FB, TABLE_FULL, FB_FLAG_WRAP);
                return false;
            }
            Err(_) => {}
        }
        let Some(slot) = MV_GEN_TABLE.get_ptr_mut(key) else {
            continue;
        };
        if unsafe { *slot } != 0 {
            return false;
        }
        if MV_GEN_TABLE.insert(key, &gen, BPF_EXIST as u64).is_ok() {
            return true;
        }
    }
    false
}

/// Allocate one generation without wrapping: `Some(gen)` with the value set,
/// or `None` to divert (terminal, contention, or missing counter). The
/// counter never advances past `MV_LC_GEN_MAX`, so no value is ever assigned
/// twice.
#[inline(always)]
fn mv_alloc_gen() -> Option<u64> {
    let counter = MV_GEN_NEXT.get_ptr_mut(0)?;
    let mut current = unsafe { *counter };
    for _ in 0..MV_CAS_RETRIES {
        if current >= MV_LC_GEN_MAX {
            return None;
        }
        let previous = unsafe { count_cas(counter, current, current + 1) };
        if previous == current {
            return Some(current + 1);
        }
        current = previous;
    }
    None
}

/// fexit on `swiotlb_tbl_map_single`: slots found or not, with the requested
/// size and direction. An ok record means the inner allocator found slots;
/// the outer `dma_map_*` call may still fail afterwards (outer-failure
/// cleanup then runs a real unmap where the kernel calls one, or
/// `mv_map_outer` synthesizes it where the kernel releases the slots
/// directly; either way it is observed as its own event).
#[fexit(function = "swiotlb_tbl_map_single")]
pub fn mv_map_result(ctx: FExitContext) -> i32 {
    let open = gate_open();
    let Some((frame, id, ret)) = map_call(&ctx, open) else {
        return 0;
    };
    // Here the other program ran first, or it left its claim of an earlier
    // call: then it records this one too.
    let left = fallback::release(&MV_MAP_CLAIMS, frame, by_second(id));
    // Claimed also while the gate is closed: the other program must not record
    // a call from before the gate.
    let claimed = !left && fallback::claim(&MV_MAP_CLAIMS, frame, id);
    if !open {
        return 0;
    }
    if claimed {
        record_map(&ctx, ret);
    } else {
        fallback::deferred(&MV_MAP_FB);
    }
    0
}

/// Records the mapping when the kernel skipped `mv_map_result` for this call.
/// Any order of the two programs is right while the gate is open: calls that
/// both missed are those that the kernel skipped, plus the deferred, minus the
/// recovered. A sum below 0 can only come from the last moment, and then the
/// loss is not known.
#[fexit(function = "swiotlb_tbl_map_single")]
pub fn mv_map_again(ctx: FExitContext) -> i32 {
    if !fallback::armed(&MV_MAP_FB) {
        return 0;
    }
    let Some((frame, id, ret)) = map_call(&ctx, true) else {
        return 0;
    };
    if fallback::release(&MV_MAP_CLAIMS, frame, id)
        || !fallback::claim(&MV_MAP_CLAIMS, frame, by_second(id))
    {
        return 0;
    }
    fallback::recovered(&MV_MAP_FB);
    record_map(&ctx, ret);
    0
}

/// Frame, id and result of this call.
#[inline(always)]
fn map_call(ctx: &FExitContext, open: bool) -> Option<(u64, u64, u64)> {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_ARGS_MAP_SINGLE {
        if open {
            mv_raise(MV_FLAG_ARGCNT);
        }
        return None;
    }
    let Ok(ret) = ctx.ret::<u64>() else {
        if open {
            mv_raise(MV_FLAG_ARGCNT);
        }
        return None;
    };
    let frame = trampoline_frame(ctx.as_ptr());
    if frame == 0 {
        if open {
            fallback::raise(&MV_MAP_FB, FB_FLAG_FRAME_LOST);
        }
        return None;
    }
    Some((frame, call_id(ret, ctx.arg(2), ctx.arg(4)), ret))
}

#[inline(always)]
fn record_map(ctx: &FExitContext, ret: u64) {
    let dev: u64 = ctx.arg(0);
    let paddr: u64 = ctx.arg(1);
    let mapping_size: u64 = ctx.arg(2);
    let dir: i32 = ctx.arg(4);
    let mut wdir: u16 = 3;
    if let Some(resolved) = wire_dir(dir) {
        wdir = resolved;
    }
    // Full pid_tgid: threads of one process map distinctly.
    let me = bpf_get_current_pid_tgid();
    let pkey = PendKey {
        dev,
        paddr,
        size: mapping_size,
        dir: dir as u64,
    };
    if ret == MV_INVALID_PHYS {
        // Nothing was allocated, so the outer map has nothing to release: say
        // so in our own arming. A foreign entry belongs to its owner.
        if let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) {
            if unsafe { *slot }.pid == me {
                let failed = PendVal {
                    tlb: 0,
                    gen: 0,
                    pid: me,
                    filled: INNER_FAILED,
                };
                let _ = MV_LC_PENDING.insert(&pkey, &failed, BPF_EXIST as u64);
            }
        }
        mv_emit_lc(MV_LC_KIND_MAP, 0, u64::from(wdir), mapping_size, 0);
        return;
    }
    let key = GenKey { dev, tlb: ret };
    // A copy inside this call reserved the generation: adopt our own task's
    // reservation. Any entry for this slot is spent either way, and the slot
    // is ours now, so an unmapping entry for it is stale too.
    let reserved = match MV_PREMAP.get_ptr(&key) {
        Some(slot) if unsafe { (*slot).pid } == me => unsafe { (*slot).gen },
        _ => 0,
    };
    let _ = MV_PREMAP.remove(&key);
    let _ = MV_UNMAPPING.remove(&key);
    let candidate = if reserved != 0 {
        Some(reserved)
    } else {
        mv_alloc_gen()
    };
    // Divert without claiming when allocation or insert fails.
    let (gen, flags) = match candidate {
        Some(assigned) if mv_claim_gen(&key, assigned) => (assigned, MV_LC_FLAG_OK),
        _ => (0, MV_LC_FLAG_OK | MV_LC_FLAG_GEN_UNASSIGNED),
    };
    // Fill our own arming, if it is still ours and unfilled: a
    // missing entry (outer entry missed or diverted), a foreign
    // entry, or an already-filled one all mean this inner runs
    // outside its outer's window, so it leaves the correlation
    // alone and the outer falls back to today's behavior.
    if let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) {
        let armed = unsafe { *slot };
        if armed.pid == me && armed.filled == 0 {
            let filled = PendVal {
                tlb: ret,
                gen,
                pid: me,
                filled: 1,
            };
            let _ = MV_LC_PENDING.insert(&pkey, &filled, BPF_EXIST as u64);
        }
    }
    // A lost map record cleans only its own generation: a key another owner
    // holds is none of this record's business, and a tombstone left by a
    // failed delete stays reclaimable. The pending correlation goes too,
    // but only when it is identifiably ours: without a map record no
    // outer may synthesize for this inner.
    if !mv_emit_lc(MV_LC_KIND_MAP, flags, u64::from(wdir), mapping_size, gen) {
        if gen != 0 {
            if let Some(slot) = MV_GEN_TABLE.get_ptr_mut(&key) {
                if unsafe { count_cas(slot, gen, 0) } == gen {
                    let _ = MV_GEN_TABLE.remove(&key);
                }
            }
        }
        if let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) {
            let pending = unsafe { *slot };
            if pending.pid == me && pending.tlb == ret && pending.gen == gen {
                let _ = MV_LC_PENDING.remove(&pkey);
            }
        }
    }
}

/// fentry on `__swiotlb_tbl_unmap_single`: size, direction, and the skip-sync
/// bit, with the generation taken back out of `mv_gen_table`.
#[fentry(function = "__swiotlb_tbl_unmap_single")]
pub fn mv_unmap(ctx: FEntryContext) -> i32 {
    try_mv_unmap(&ctx);
    0
}

fn try_mv_unmap(ctx: &FEntryContext) {
    if !gate_open() {
        return;
    }
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_ARGS_UNMAP {
        mv_raise(MV_FLAG_ARGCNT);
        return;
    }
    let dev: u64 = ctx.arg(0);
    let tlb_addr: u64 = ctx.arg(1);
    let mapping_size: u64 = ctx.arg(2);
    let dir: i32 = ctx.arg(3);
    let attrs: u64 = ctx.arg(4);
    let mut flags = MV_LC_FLAG_OK;
    if attrs & MV_DMA_ATTR_SKIP_CPU_SYNC != 0 {
        flags |= MV_LC_FLAG_SKIP_SYNC;
    }
    let mut wdir: u16 = 3;
    if let Some(resolved) = wire_dir(dir) {
        wdir = resolved;
    }
    let key = GenKey { dev, tlb: tlb_addr };
    let mut gen = 0;
    if let Some(slot) = MV_GEN_TABLE.get_ptr_mut(&key) {
        let current = unsafe { *slot };
        if current != 0 {
            gen = current;
            if unsafe { count_cas(slot, gen, 0) } != gen {
                // Lost to a concurrent owner: miss without escalation, the key stays live-owned.
                gen = 0;
                flags |= MV_LC_FLAG_GEN_MISS;
            } else {
                // Owned: the copy inside this call finds the generation here until release.
                let _ = MV_UNMAPPING.insert(&key, &gen, BPF_ANY as u64);
                // A failed delete leaves a functional tombstone the next map reclaims.
                let _ = MV_GEN_TABLE.remove(&key);
            }
        } else {
            flags |= MV_LC_FLAG_GEN_MISS;
        }
    } else {
        flags |= MV_LC_FLAG_GEN_MISS;
    }
    mv_emit_lc(MV_LC_KIND_UNMAP, flags, u64::from(wdir), mapping_size, gen);
}

/// fentry on `swiotlb_release_slots`: silently retire the generation
/// for the released slot before the allocator can hand the slot to a
/// reuse, and record the proof for the outer fexit. Never emits: on
/// hooked paths the unmap entry runs first (it is the emitter) and
/// takes first, so this CAS no-ops there by ordering and writes no
/// proof; on bypassing paths (the map fail path on kernels that
/// inline the hooked call away, the free path) this is the only
/// cleanup signal, and retiring keeps a later reuse from consuming
/// a stranded generation. Retirement is ownership-free: a release
/// means the slot is free, so any live generation for it is stale
/// by definition. No delete follows the CAS win (a concurrent
/// reuser may reclaim the zero tombstone between the CAS and any
/// remove).
#[fentry(function = "swiotlb_release_slots")]
pub fn mv_release(ctx: FEntryContext) -> i32 {
    try_mv_release(&ctx);
    0
}

fn try_mv_release(ctx: &FEntryContext) {
    if !gate_open() {
        return;
    }
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_ARGS_RELEASE {
        mv_raise(MV_FLAG_ARGCNT);
        return;
    }
    let dev: u64 = ctx.arg(0);
    let tlb_addr: u64 = ctx.arg(1);
    let key = GenKey { dev, tlb: tlb_addr };
    // The slot is free: its unmap copy is done and no map is in flight on it.
    let _ = MV_UNMAPPING.remove(&key);
    let _ = MV_PREMAP.remove(&key);
    if let Some(slot) = MV_GEN_TABLE.get_ptr_mut(&key) {
        let current = unsafe { *slot };
        if current != 0 && unsafe { count_cas(slot, current, 0) } == current {
            // Won the retire: record the proof the outer fexit
            // spends. BPF_ANY: a stale predecessor is garbage
            // (gens never repeat, so it can never match a live
            // pending); under pressure LRU evicts a proof and
            // the fexit stays silent for one synth.
            let _ = MV_LC_RETIRED.insert(&key, &current, BPF_ANY as u64);
        }
    }
}

/// fentry on `swiotlb_map`: arm the outer-map correlation. Only
/// `swiotlb_map` callers arm, so other inner-map callers (IOMMU,
/// Xen) never occupy the table. The insert overwrites
/// unconditionally: a stuck predecessor is garbage by
/// definition (every live owner spends its entry at outer
/// exit), and the displaced owner falls back to today's
/// behavior instead of synthesizing. A full table refuses
/// the arming and the outer likewise falls back.
///
/// Fallback accounting: a skipped synthesis is never a wrong
/// record, only pre-synth behavior. On bypassing kernels the
/// map record stands while an unassigned cleanup unmap is
/// missing (gen-0 never synthesizes); assigned cleanups emit
/// only with retired proof from the release hook, so a
/// missed release (or an LRU-evicted proof under extreme
/// pressure) also falls back silently. A stranded generation no longer diverts later
/// claims into wrong pairings: the release hook retires it at
/// the kernel's own release, so a later reuse claims fresh or
/// reports an honest GEN_MISS. On hooked kernels the real
/// unmap still fires and the fallback loses nothing. Every
/// such fallback of a failed map raises
/// `FLAG_RELEASE_UNSEEN`, so without it none happened.
/// Triggers are a missed inner or enter (recursion guard;
/// counted in the program misses), 1024 simultaneously
/// in-flight outers (table full), two tasks mapping the
/// identical buffer with overlapping outers (overwrite), a
/// snapshot/remove race, or pid_tgid 0 (idle context,
/// including softirq/NAPI mapping on an idle CPU, never
/// synthesizes).
#[fentry(function = "swiotlb_map")]
pub fn mv_map_enter(ctx: FEntryContext) -> i32 {
    try_mv_map_enter(&ctx);
    0
}

fn try_mv_map_enter(ctx: &FEntryContext) {
    if !gate_open() {
        return;
    }
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_ARGS_MAP_OUTER {
        mv_raise(MV_FLAG_ARGCNT);
        return;
    }
    let pkey = PendKey {
        dev: ctx.arg(0),
        paddr: ctx.arg(1),
        size: ctx.arg(2),
        dir: ctx.arg::<i32>(3) as u64,
    };
    let armed = PendVal {
        tlb: 0,
        gen: 0,
        pid: bpf_get_current_pid_tgid(),
        filled: 0,
    };
    // BPF_ANY: arming overwrites whatever a dead or displaced
    // predecessor left; the live owner always spends its own
    // entry, so an overwrite never orphans a live correlation.
    // (No flag exists for insert failure that would not void the
    // capture, and a missed arming only costs synthesis under
    // pathological concurrency — never a wrong record.)
    let _ = MV_LC_PENDING.insert(&pkey, &armed, BPF_ANY as u64);
}

/// fexit on `swiotlb_map`: synthesize the cleanup unmap the fail path
/// hides, for assigned generations with retired proof only. Newer
/// kernels release the failed outer map with a direct
/// `swiotlb_release_slots` call, bypassing
/// `__swiotlb_tbl_unmap_single`, so `mv_unmap` never fires. When
/// the outer call fails after a tracked inner success and the
/// release hook retired exactly this pending generation, emit the
/// unmap record the old kernels produce. The record is
/// wire-identical to a hooked cleanup (skip-sync forced, as the
/// fail path always skips the CPU sync), so consumers need no
/// change. Without the proof (hooked unmap already emitted, or
/// the release never ran) the exit stays silent. Diverted
/// (gen-0) inners never synthesize (see the module header).
///
/// Residual: spending a live correlation needs a missed nested
/// exit. Strict LIFO same-task nesting always falls back cleanly
/// (each outer spends exactly its own arming); only when a
/// nested `mv_map_outer` is lost to the recursion guard does a
/// stuck filled same-pid entry survive for a later same-key
/// outer to spend, and that loss is covered by
/// `mapping-lifecycle.mv_map_outer_misses`. Stuck entries persist until
/// the next same-key arming overwrites them.
#[fexit(function = "swiotlb_map")]
pub fn mv_map_outer(ctx: FExitContext) -> i32 {
    try_mv_map_outer(&ctx);
    0
}

fn try_mv_map_outer(ctx: &FExitContext) {
    if !gate_open() {
        return;
    }
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_ARGS_MAP_OUTER {
        mv_raise(MV_FLAG_ARGCNT);
        return;
    }
    let ret: u64 = match ctx.ret() {
        Ok(value) => value,
        Err(_) => {
            mv_raise(MV_FLAG_ARGCNT);
            return;
        }
    };
    let dev: u64 = ctx.arg(0);
    let paddr: u64 = ctx.arg(1);
    let mapping_size: u64 = ctx.arg(2);
    let dir: i32 = ctx.arg(3);
    let me = bpf_get_current_pid_tgid();
    let pkey = PendKey {
        dev,
        paddr,
        size: mapping_size,
        dir: dir as u64,
    };
    // A map that fails here had its slots released. Unless we write that
    // record ourselves, or nothing was allocated, it may be missing.
    let failed = ret == MV_INVALID_PHYS;
    let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) else {
        if failed {
            release_unseen();
        }
        return;
    };
    let pending = unsafe { *slot };
    // A foreign entry belongs to its owner: this snapshot leaves
    // it alone and falls back. Only the owning task's own filled
    // inner result may synthesize, and only once. Unfilled own
    // entries are left in place deliberately: nothing can spend
    // them (spending requires filled), the next same-key arming
    // overwrites them, and removing here could kill a foreign
    // task's entry armed between the snapshot and the delete.
    // The spend-removes below take only verified-own entries;
    // their snapshot/remove window keeps the same benign
    // fallback (a lost entry falls back to today's behavior,
    // never a wrong record).
    if pending.pid != me {
        if failed {
            release_unseen();
        }
        return;
    }
    if pending.filled == 0 {
        if failed {
            release_unseen();
        }
        return;
    }
    if !failed || pending.filled == INNER_FAILED {
        // Outer success: the mapping is live, the generation stays
        // claimed, and only the correlation is spent. Every pid
        // spends here, including pid_tgid 0: the gate below
        // covers synthesis only, so successful idle-context maps
        // never strand entries.
        let _ = MV_LC_PENDING.remove(&pkey);
        return;
    }
    // pid_tgid 0 (interrupt context on an idle CPU) never
    // synthesizes: the pid gate cannot separate two idle CPUs
    // arming the same key, and the failing one could otherwise
    // spend the live one's correlation. It still spends its own
    // entry, so nothing strands.
    if me == 0 {
        release_unseen();
        let _ = MV_LC_PENDING.remove(&pkey);
        return;
    }
    let mut wdir: u16 = 3;
    if let Some(resolved) = wire_dir(dir) {
        wdir = resolved;
    }
    let key = GenKey {
        dev,
        tlb: pending.tlb,
    };
    if pending.gen == 0 {
        // The inner diverted unassigned: no generation was ever
        // claimed, and no cleanup is synthesized. A same-task
        // IRQ reusing the slot shares pid_tgid and could take
        // any mark, emitting a phantom duplicate with no kernel
        // event behind it — so the outer exit spends its entry
        // and stays silent. Hidden unassigned cleanups on
        // bypassing kernels go unobserved; the matrix covers
        // them through the release oracle. An absent proof
        // reads as 0, so this branch never falls through to
        // the proof match below (a zero gen would equal the
        // missing-proof default and emit a phantom).
        release_unseen();
        let _ = MV_LC_PENDING.remove(&pkey);
        return;
    }
    // Retired-proof synth: emit iff the release hook retired
    // exactly this pending generation. The pending entry proves
    // this outer failed its tracked inner; the retired entry
    // proves the kernel released that generation. Both are
    // kernel-observed facts, so the record is tied to the
    // invocation that released it: no phantoms, no blind spend
    // against a nested live map. A hooked unmap's prior take
    // leaves no retired entry, so the fexit stays silent there
    // (exactly one record, the real unmap). The spend deletes
    // the proof, so concurrent same-key fexits emit at most
    // once between them. The table itself is untouched: the
    // release already retired it, and any live generation there
    // now belongs to a reuser.
    let retired = match MV_LC_RETIRED.get_ptr_mut(&key) {
        Some(slot) => unsafe { *slot },
        None => 0,
    };
    if retired == pending.gen {
        let _ = MV_LC_RETIRED.remove(&key);
        // The fail path forces skip-sync; the record matches
        // what the hooked cleanup emits on kernels that
        // call it.
        mv_emit_lc(
            MV_LC_KIND_UNMAP,
            MV_LC_FLAG_OK | MV_LC_FLAG_SKIP_SYNC,
            u64::from(wdir),
            mapping_size,
            pending.gen,
        );
    } else if MV_GEN_TABLE.get_ptr(&key).is_some_and(|slot| unsafe { *slot } == pending.gen) {
        // Neither the unmap nor the release was seen.
        release_unseen();
    }
    let _ = MV_LC_PENDING.remove(&pkey);
}
