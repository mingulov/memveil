// SPDX-License-Identifier: GPL-2.0-only
//! SWIOTLB lifecycle-channel probes.
//!
//! `mv_map_result` (fexit on `swiotlb_tbl_map_single`) reports whether the
//! inner allocator found slots, with the requested size and direction;
//! `mv_unmap` (fentry on `__swiotlb_tbl_unmap_single`) reports size,
//! direction, and the skip-sync bit; `mv_map_enter` (fentry on
//! `swiotlb_map`) arms the outer-map correlation and `mv_map_outer`
//! (fexit on `swiotlb_map`) synthesizes the cleanup unmap newer
//! kernels hide by releasing failed outer maps without calling the
//! hooked unmap. Record emitters write 44-byte MVLC v2 records on
//! `mv_lifecycle`; all accounting lives in `mv_counts` under the same
//! conservation rule as the attempt channel (observed == emitted +
//! submit_fail while no wrap bit is set).
//!
//! Mapping identity is `(device, tlb address) -> opaque generation` in
//! `mv_gen_table`; only the generation crosses the ring. 0 is never assigned
//! (unknown); tombstones (value 0) read as misses. No addresses are read or
//! emitted.
//!
//! Atomic counter access goes through `crate::common`; see that module for
//! the backend constraints (in particular the BPF CPU v3 requirement behind
//! the consumed fetch-add).

use aya_ebpf::{
    bindings::{BPF_ANY, BPF_EXIST, BPF_NOEXIST},
    helpers::{bpf_get_current_pid_tgid, bpf_ktime_get_ns},
    macros::{fentry, fexit, map},
    maps::{Array, HashMap, RingBuf},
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
    MV_LC_OFF_VERSION, MV_LC_VERSION,
};

use crate::common::{count_cas, count_fetch_add, count_or, func_arg_cnt};

/// Expected `swiotlb_tbl_map_single` argument count (verified live, not assumed).
const MV_ARGS_MAP_SINGLE: i64 = 6;
/// Expected `swiotlb_map` argument count (verified live, not assumed).
const MV_ARGS_MAP_OUTER: i64 = 5;
/// Expected `__swiotlb_tbl_unmap_single` argument count (verified live, not assumed).
const MV_ARGS_UNMAP: i64 = 6;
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
/// no CO-RE enum relocation, the values are stable across 6.0-7.3, and any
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

/// Mapping identity key: device pointer plus mapped TLB address. The key
/// stays in the kernel; only the generation crosses the ring.
#[repr(C)]
#[derive(Clone, Copy)]
struct GenKey {
    dev: u64,
    tlb: u64,
}

#[map(name = "mv_gen_table")]
static MV_GEN_TABLE: HashMap<GenKey, u64> = HashMap::with_max_entries(32768, 0);

#[map(name = "mv_gen_next")]
static MV_GEN_NEXT: Array<u64> = Array::with_max_entries(1, 0);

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

/// Cleanup-observed marker, keyed like the generation table. The
/// inner exit marks the key when it diverts unassigned (no
/// generation exists to show a later real unmap ran); the unmap
/// entry point spends the marker whether or not it finds a
/// generation; the outer exit synthesizes a `GEN_MISS` cleanup
/// only for an unspent marker. A slot address is exclusive
/// while held, so any unmap for a marked key is definitionally
/// the cleanup's own: exact on kernels that call the hook
/// (the real record always wins), and one synthesized record
/// per key on kernels that bypass it (pid_tgid 0 excepted:
/// idle-context cleanups are never synthesized, including
/// softirq/NAPI mapping on an idle CPU — undercount only).
/// Outer-exit spends are
/// owner CAS (a blind remove could take a reuser's fresh mark
/// and duplicate on hooked kernels); the best-effort delete
/// after a won CAS can still take a reuser's mark, which
/// undercounts (same direction as below), never duplicates.
/// Unlike generation-table zeroes, marker zeroes are dead
/// weight (no reclaim path reads a marker tombstone as free),
/// so the delete-after-CAS is required here while the
/// generation table deliberately keeps its tombstones.
/// pid_tgid 0 never marks, and the outer exit spends its
/// pending entry and returns before synthesis (a zero mark
/// would be indistinguishable from a tombstone, and the pid
/// gate cannot separate two idle CPUs); the lost-map cleanup
/// still removes tombstones it finds, which only frees dead
/// weight. Concurrent duplicate
/// marks for one key overwrite (last wins); the pathological
/// remainder may undercount duplicate unassigned cleanups on
/// bypassing kernels, which stays strictly better than the
/// base behavior of recording none.
#[map(name = "mv_unmap_seen")]
static MV_LC_UNMAP_SEEN: HashMap<GenKey, u64> = HashMap::with_max_entries(1024, 0);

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
/// record is in the ring, `false` when it was not emitted.
#[inline(always)]
#[allow(clippy::too_many_lines)]
fn mv_emit_lc(kind: u16, flags: u16, dir: u64, size: u64, gen: u64) -> bool {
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
        if MV_GEN_TABLE.insert(key, gen, BPF_NOEXIST as u64).is_ok() {
            return true;
        }
        let Some(slot) = MV_GEN_TABLE.get_ptr_mut(key) else {
            continue;
        };
        if unsafe { *slot } != 0 {
            return false;
        }
        if MV_GEN_TABLE.insert(key, gen, BPF_EXIST as u64).is_ok() {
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
    try_mv_map_result(&ctx);
    0
}

fn try_mv_map_result(ctx: &FExitContext) {
    if unsafe { func_arg_cnt(ctx.as_ptr()) } != MV_ARGS_MAP_SINGLE {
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
    let dir: i32 = ctx.arg(4);
    let mut wdir: u16 = 3;
    if let Some(resolved) = wire_dir(dir) {
        wdir = resolved;
    }
    // Full pid_tgid: threads of one process map distinctly.
    let me = unsafe { bpf_get_current_pid_tgid() };
    let pkey = PendKey {
        dev,
        paddr,
        size: mapping_size,
        dir: dir as u64,
    };
    if ret == MV_INVALID_PHYS {
        // No outer map can use inner slots that were never
        // found; drop only our own arming so a later outer
        // error cannot synthesize against a dead inner
        // result. A foreign entry belongs to its owner.
        if let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) {
            if unsafe { *slot }.pid == me {
                let _ = MV_LC_PENDING.remove(&pkey);
            }
        }
        mv_emit_lc(MV_LC_KIND_MAP, 0, u64::from(wdir), mapping_size, 0);
        return;
    }
    let key = GenKey { dev, tlb: ret };
    // Divert without claiming when allocation or insert fails.
    let (gen, flags) = match mv_alloc_gen() {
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
            let _ = MV_LC_PENDING.insert(&pkey, filled, BPF_EXIST as u64);
            if gen == 0 && me != 0 {
                // Unassigned: no generation will ever show a real
                // unmap ran, so mark the key for the outer exit;
                // the unmap entry point spends the marker. No
                // mark for pid_tgid 0 (interrupt context on an
                // idle CPU): a zero mark is indistinguishable
                // from a spent tombstone, and the owner CAS
                // below would spend tombstones.
                let _ = MV_LC_UNMAP_SEEN.insert(&key, me, BPF_ANY as u64);
            }
        }
    }
    // A lost map record cleans only its own generation: a key another owner
    // holds is none of this record's business, and a tombstone left by a
    // failed delete stays reclaimable. The pending correlation goes too,
    // but only when it is identifiably ours: without a map record no
    // outer may synthesize for this inner.
    if !mv_emit_lc(MV_LC_KIND_MAP, flags, u64::from(wdir), mapping_size, gen) {
        if gen != 0 {
            if let Some(slot) = MV_GEN_TABLE.get_ptr_mut(key) {
                if unsafe { count_cas(slot, gen, 0) } == gen {
                    let _ = MV_GEN_TABLE.remove(key);
                }
            }
        }
        if let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) {
            let pending = unsafe { *slot };
            if pending.pid == me && pending.tlb == ret && pending.gen == gen {
                let _ = MV_LC_PENDING.remove(&pkey);
            }
        }
        // The marker goes with it when identifiably ours; anything
        // else belongs to a live correlation.
        if gen == 0 {
            if let Some(mslot) = MV_LC_UNMAP_SEEN.get_ptr_mut(key) {
                if unsafe { *mslot } == me {
                    let _ = MV_LC_UNMAP_SEEN.remove(key);
                }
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
    // Spend any cleanup marker: a real unmap ran for this key, so
    // the outer exit must not synthesize for it.
    let _ = MV_LC_UNMAP_SEEN.remove(key);
    let mut gen = 0;
    if let Some(slot) = MV_GEN_TABLE.get_ptr_mut(key) {
        let current = unsafe { *slot };
        if current != 0 {
            gen = current;
            if unsafe { count_cas(slot, gen, 0) } != gen {
                // Lost to a concurrent owner: miss without escalation, the key stays live-owned.
                gen = 0;
                flags |= MV_LC_FLAG_GEN_MISS;
            } else {
                // Owned: a failed delete leaves a functional tombstone the next map reclaims.
                let _ = MV_GEN_TABLE.remove(key);
            }
        } else {
            flags |= MV_LC_FLAG_GEN_MISS;
        }
    } else {
        flags |= MV_LC_FLAG_GEN_MISS;
    }
    mv_emit_lc(MV_LC_KIND_UNMAP, flags, u64::from(wdir), mapping_size, gen);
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
/// map record stands while the cleanup unmap is missing, and
/// the unpaired generation sits open at the horizon,
/// indistinguishable from a live mapping: with no same-key
/// reuse in the window the skip is silent in quality (detail
/// counters count record delivery only, and correlation sees
/// an open map, not a gap). Reuse surfaces it: the stuck
/// generation diverts the next same-key claim (unassigned),
/// which reports partial; if that cycle ends in a hooked
/// unmap, the unmap takes the stuck generation back (paired
/// once with the wrong map, then the key is clean) and the
/// heal itself looks clean. If the next cycle also fails on
/// a bypassing kernel, its gen-0 path never touches the
/// generation table and the stuck generation survives, so
/// every later map on that key diverts until a hooked unmap
/// lands. On hooked kernels the real unmap still fires and
/// the fallback loses nothing. No counter channel exists for
/// never-attempted emits: the six counts slots are frozen
/// and the flags word voids the epoch. Triggers are a missed
/// inner or enter (recursion guard; counted in the program
/// misses), 1024 simultaneously in-flight outers (table
/// full), two tasks mapping the identical buffer with
/// overlapping outers (overwrite), a snapshot/remove race,
/// or pid_tgid 0 (idle context, including softirq/NAPI
/// mapping on an idle CPU, never synthesizes). Without the
/// synth, every bypassed cleanup leaks the same way; the lane
/// reduces this to fallback-only cases.
#[fentry(function = "swiotlb_map")]
pub fn mv_map_enter(ctx: FEntryContext) -> i32 {
    try_mv_map_enter(&ctx);
    0
}

fn try_mv_map_enter(ctx: &FEntryContext) {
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
        pid: unsafe { bpf_get_current_pid_tgid() },
        filled: 0,
    };
    // BPF_ANY: arming overwrites whatever a dead or displaced
    // predecessor left; the live owner always spends its own
    // entry, so an overwrite never orphans a live correlation.
    // (No flag exists for insert failure that would not void the
    // capture, and a missed arming only costs synthesis under
    // pathological concurrency — never a wrong record.)
    let _ = MV_LC_PENDING.insert(&pkey, armed, BPF_ANY as u64);
}

/// fexit on `swiotlb_map`: synthesize the cleanup unmap the fail path
/// hides. Newer kernels release the failed outer map with a direct
/// `swiotlb_release_slots` call, bypassing `__swiotlb_tbl_unmap_single`,
/// so `mv_unmap` never fires and the claimed generation leaks. When the
/// outer call fails after a tracked inner success and the generation is
/// still claimed (no real unmap ran), emit the unmap record the old
/// kernels produce and take the generation back. The record is
/// wire-identical to a hooked cleanup (skip-sync forced, as the fail
/// path always skips the CPU sync), so consumers need no change.
///
/// Residual: spending a live correlation needs a missed nested
/// exit. Strict LIFO same-task nesting always falls back cleanly
/// (each outer spends exactly its own arming); only when a
/// nested `mv_map_outer` is lost to the recursion guard does a
/// stuck filled same-pid entry survive for a later same-key
/// outer to spend, and that loss is covered by
/// `lifecycle.mv_map_outer_misses`. Stuck entries persist until
/// the next same-key arming overwrites them.
#[fexit(function = "swiotlb_map")]
pub fn mv_map_outer(ctx: FExitContext) -> i32 {
    try_mv_map_outer(&ctx);
    0
}

fn try_mv_map_outer(ctx: &FExitContext) {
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
    let me = unsafe { bpf_get_current_pid_tgid() };
    let pkey = PendKey {
        dev,
        paddr,
        size: mapping_size,
        dir: dir as u64,
    };
    let Some(slot) = MV_LC_PENDING.get_ptr_mut(&pkey) else {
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
    if pending.pid != me || pending.filled == 0 {
        return;
    }
    if ret != MV_INVALID_PHYS {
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
        // The inner diverted unassigned and no generation was
        // ever claimed: synthesize the miss the hooked cleanup
        // reports on kernels that call it, but only for an
        // unspent marker — a spent one means the real unmap
        // already emitted it. The spend is an owner CAS, not a
        // blind remove: by outer-exit time the kernel has
        // released the slot, so a concurrent reuser may have
        // re-marked the key, and removing its marker would emit
        // a second GEN_MISS on hooked kernels. A won CAS spends
        // exactly our own mark; anything else (absent, foreign,
        // tombstone) stays silent. pid_tgid 0 never reaches
        // here (the gate above returns first): a CAS(0, 0)
        // would win on tombstones. Residual: an IRQ nested in
        // the owning task shares its pid_tgid and can still
        // take its mark; that needs the same unassigned
        // fail-path plus same-slot reuse inside the
        // release-to-exit window.
        if let Some(mslot) = MV_LC_UNMAP_SEEN.get_ptr_mut(key) {
            if unsafe { count_cas(mslot, me, 0) } == me {
                mv_emit_lc(
                    MV_LC_KIND_UNMAP,
                    MV_LC_FLAG_OK | MV_LC_FLAG_SKIP_SYNC | MV_LC_FLAG_GEN_MISS,
                    u64::from(wdir),
                    mapping_size,
                    0,
                );
                // Best-effort delete: a zero tombstone left here
                // would fill the plain-hash table over time (no
                // eviction). A reuser re-marking between the CAS
                // and the delete loses its marker and undercounts
                // (the documented direction); it can never gain
                // a duplicate, because only a won CAS emits.
                let _ = MV_LC_UNMAP_SEEN.remove(key);
            }
        }
        let _ = MV_LC_PENDING.remove(&pkey);
        return;
    }
    // CAS first, emit only on a won CAS: a concurrent unmap for
    // the same generation must win exactly one record between
    // the two emitters. A won CAS with a lost record still
    // frees the generation; a lost CAS stays silent because
    // the concurrent unmap emitted.
    if let Some(gslot) = MV_GEN_TABLE.get_ptr_mut(key) {
        if unsafe { count_cas(gslot, pending.gen, 0) } == pending.gen {
            // The fail path forces skip-sync; the record matches
            // what the hooked cleanup emits on kernels that
            // call it. No delete follows: the kernel has released
            // the slot, so a concurrent reuser may reclaim the
            // zero tombstone between the CAS and any remove, and
            // deleting then would take its live generation. The
            // tombstone is functional (claim reclaims it; gen-path
            // exits stay silent on it; unmap flags it GEN_MISS),
            // exactly like a failed delete anywhere else. Every
            // synth now leaves one (previously deleted): tombstones
            // are reused (not freed) by same-key claims, and slots
            // return to absent only through a same-key unmap's
            // delete after it takes a live generation, or the
            // lost-map cleanup's CAS-and-delete (an unmap landing
            // directly on a tombstone flags GEN_MISS without
            // deleting). Past 32768 distinct keys all new keys
            // divert honest GEN_UNASSIGNED until reuse relieves
            // the pressure. No worse than the base (which leaked
            // live generations that also block reclaim); the
            // alternative (delete after CAS) would take reusers'
            // live generations.
            mv_emit_lc(
                MV_LC_KIND_UNMAP,
                MV_LC_FLAG_OK | MV_LC_FLAG_SKIP_SYNC,
                u64::from(wdir),
                mapping_size,
                pending.gen,
            );
        }
    }
    let _ = MV_LC_PENDING.remove(&pkey);
}
