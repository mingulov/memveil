//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil host-VMBus BPF object: seventeen `hyperv:`
//! tracepoint programs plus channel/GPADL state, built for
//! bpfel-unknown-none.
//!
//! Each hooked tracepoint event reads its frozen field set
//! at the host-probed `mv_ht_offs` slot offsets and emits
//! one MVHT v1 record on `mv_host` as a point observation
//! (entry and exit timestamps equal). Channel-keyed events
//! join `mv_ht_channels` by zero-extended `child_relid` and
//! GPADL-keyed events join `mv_ht_gpadls` by zero-extended
//! handle; the first sighting mints a (token, generation 1)
//! row, and a sighting after the prior lineage retired
//! mints the next generation on the same token. The four
//! tokenless observe events mint a per-record operation
//! token instead and carry generation zero.
//!
//! Teardown events (rescind, close, release for channels;
//! teardown and torndown for GPADLs) retire the joined row;
//! only a later offer (channels) or establish-header
//! (GPADLs) unretires with a new generation. A teardown of
//! an unknown id mints its row already retired, so no
//! phantom live lineage survives it. Native id zero never
//! joins: it emits the unattributable marker instead, never
//! a fabricated lineage.
//!
//! Exhaustion and identity failures emit the unattributable
//! marker (token and generation zero) on the event's own
//! kind and count their own counter; tokenless events,
//! where token zero is invalid wire, emit nothing on those
//! paths. The marker decodes, normalizes to a counted drop,
//! and counts emitted, so close accounting still balances.
//!
//! Emission bans: NO_ADDRESSES (no relid, handle, GUID,
//! address, or offset crosses the ring — the ring carries
//! tokens, generations, timestamps, event codes, and native
//! results only), NO_FRAMES (no stack reads at all),
//! NO_TASK_NAMES. The read set of each program is exactly
//! its frozen fields; every other tracepoint field,
//! including versions, vcpus, offsets, ids, and flags, is
//! never read.
//!
//! Verifier shape: the seventeen hooks are thin stubs over
//! BPF subprograms (`#[inline(never)]`): counting, slot
//! reads, lineage join/retire, and submit each verify once
//! under their own budget. Subprogram boundaries carry
//! scalars and borrowed pointers only.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::{BPF_NOEXIST, BPF_RB_NO_WAKEUP},
    helpers::bpf_ktime_get_ns,
    macros::{map, tracepoint},
    maps::{Array, HashMap, PerCpuArray, RingBuf},
    programs::TracePointContext,
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;

use crate::common::{count_cas, count_fetch_add, count_or};
use memveil_ebpf_common::{
    MV_HT_FLAG_HAS_RESULT, MV_HT_ID_MAX, MV_HT_LEN, MV_HT_MAGIC, MV_HT_OFF_AUX,
    MV_HT_OFF_ENTRY_NS, MV_HT_OFF_EPOCH, MV_HT_OFF_EXIT_NS, MV_HT_OFF_FLAGS,
    MV_HT_OFF_GENERATION, MV_HT_OFF_KIND, MV_HT_OFF_MAGIC, MV_HT_OFF_PAGES, MV_HT_OFF_RESULT,
    MV_HT_OFF_SEQ, MV_HT_OFF_SOURCE, MV_HT_OFF_TOKEN, MV_HT_OFF_VERSION, MV_HT_SOURCE_VMBUS,
    MV_HT_VB_FIELD_OFF_MAX, MV_HT_VERSION, MV_HT_VMBUS_CLOSE, MV_HT_VMBUS_GPADL_BODY,
    MV_HT_VMBUS_GPADL_CREATED, MV_HT_VMBUS_GPADL_HEADER, MV_HT_VMBUS_GPADL_TEARDOWN,
    MV_HT_VMBUS_GPADL_TORNDOWN, MV_HT_VMBUS_OBSERVE, MV_HT_VMBUS_OFFER, MV_HT_VMBUS_OPEN,
    MV_HT_VMBUS_OPEN_RESULT, MV_HT_VMBUS_RELEASE, MV_HT_VMBUS_RESCIND,
    mv_ht_vb_field_offset_usable,
};

/// Layout check: the trailing reserved pair ends the record.
const _: () = assert!(MV_HT_OFF_RESULT + 4 + 4 == MV_HT_LEN);
/// Layout check: the wire version this bin emits.
const _: () = assert!(MV_HT_VERSION == 1);

/// Host ring capacity in bytes.
const HT_RING_BYTES: u32 = 8388608;
/// Retired-lineage mark in the `last_seq` word: no real
/// per-CPU sequence can reach it.
const VB_RETIRED: u64 = u64::MAX;

/// Counter indices, mirroring the `HT_VB_*` order the host
/// folds: events seen.
const HT_VB_SEEN: u32 = 0;
/// Emitted records.
const HT_VB_EMITTED: u32 = 1;
/// Ring reserve failures.
const HT_VB_RING_DROPS: u32 = 2;
/// Channel-table exhaustion.
const HT_VB_CHANNEL_EXHAUSTION: u32 = 3;
/// GPADL-table exhaustion.
const HT_VB_GPADL_EXHAUSTION: u32 = 4;
/// Token space exhaustion.
const HT_VB_TOKEN_EXHAUSTION: u32 = 5;
/// Probed-offset read failures.
const HT_VB_IDENTITY_FAILURE: u32 = 6;
/// Optional event present but unprobed (impossible after
/// the hook-inventory gate, so this slot reads zero; kept
/// for the frozen counter geometry).
const HT_VB_FORMAT_DROPS: u32 = 7;
/// Sticky overflow bits.
const HT_VB_OVERFLOW: u32 = 8;
/// Active (live, unretired) lineages.
const HT_VB_ACTIVE: u32 = 9;
/// Last assigned token.
const HT_VB_NEXT_TOKEN: u32 = 10;
/// Quarantined records emitted (no MVHT v1 emission path
/// quarantines, so this slot reads zero; kept for the
/// frozen counter geometry).
const HT_VB_QUARANTINED: u32 = 11;

/// Frozen counter geometry: the host folds these indices
/// positionally, so the BPF side pins its own half at
/// compile time (including the two slots this bin never
/// bumps by design).
const _: () = assert!(HT_VB_SEEN == 0);
const _: () = assert!(HT_VB_EMITTED == 1);
const _: () = assert!(HT_VB_RING_DROPS == 2);
const _: () = assert!(HT_VB_CHANNEL_EXHAUSTION == 3);
const _: () = assert!(HT_VB_GPADL_EXHAUSTION == 4);
const _: () = assert!(HT_VB_TOKEN_EXHAUSTION == 5);
const _: () = assert!(HT_VB_IDENTITY_FAILURE == 6);
const _: () = assert!(HT_VB_FORMAT_DROPS == 7);
const _: () = assert!(HT_VB_OVERFLOW == 8);
const _: () = assert!(HT_VB_ACTIVE == 9);
const _: () = assert!(HT_VB_NEXT_TOKEN == 10);
const _: () = assert!(HT_VB_QUARANTINED == 11);

/// One lineage row: the session identity for one native
/// channel or GPADL id, plus kernel-only bookkeeping.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtLine {
    /// Opaque session token.
    token: u64,
    /// Reuse generation (re-sight after retire mints anew).
    generation: u64,
    /// First emission sequence of the current generation.
    first_seq: u64,
    /// Last emission sequence, or `VB_RETIRED` while retired.
    last_seq: u64,
}

/// Admission control block, written by the host with readback.
#[repr(C)]
#[derive(Clone, Copy)]
struct HtControl {
    /// Capture admission epoch; zero disables.
    epoch: u64,
    /// Admission start (informational for point observations).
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

/// Frozen geometry: the host loader checks these (name,
/// type, key, value, max) tuples at prepare time, so the
/// BPF side asserts its own half at compile time.
const _: () = assert!(core::mem::size_of::<HtLine>() == 32);
const _: () = assert!(core::mem::size_of::<HtControl>() == 48);

/// `mv_ht_offs` slot table: (event, read field) pairs in
/// event order, read fields in table order. Mirrors the
/// host `vmbus_slots()` table slot for slot; thirty used
/// slots of 64.
const SLOT_ONOFFER_RELID: u32 = 0;
/// Rescind channel id.
const SLOT_RESCIND_RELID: u32 = 1;
/// Open channel id.
const SLOT_OPEN_RELID: u32 = 2;
/// Open GPADL handle.
const SLOT_OPEN_GPADL: u32 = 3;
/// Open send result.
const SLOT_OPEN_RET: u32 = 4;
/// Open-result channel id.
const SLOT_OPEN_RESULT_RELID: u32 = 5;
/// Open-result peer status.
const SLOT_OPEN_RESULT_STATUS: u32 = 6;
/// Close channel id.
const SLOT_CLOSE_RELID: u32 = 7;
/// Close send result.
const SLOT_CLOSE_RET: u32 = 8;
/// Release channel id.
const SLOT_RELEASE_RELID: u32 = 9;
/// Release send result.
const SLOT_RELEASE_RET: u32 = 10;
/// GPADL-header channel id.
const SLOT_HEADER_RELID: u32 = 11;
/// GPADL-header handle.
const SLOT_HEADER_GPADL: u32 = 12;
/// GPADL-header send result.
const SLOT_HEADER_RET: u32 = 13;
/// GPADL-body handle.
const SLOT_BODY_GPADL: u32 = 14;
/// GPADL-body send result.
const SLOT_BODY_RET: u32 = 15;
/// GPADL-created channel id.
const SLOT_CREATED_RELID: u32 = 16;
/// GPADL-created handle.
const SLOT_CREATED_GPADL: u32 = 17;
/// GPADL-created peer status.
const SLOT_CREATED_STATUS: u32 = 18;
/// GPADL-teardown channel id.
const SLOT_TEARDOWN_RELID: u32 = 19;
/// GPADL-teardown handle.
const SLOT_TEARDOWN_GPADL: u32 = 20;
/// GPADL-teardown send result.
const SLOT_TEARDOWN_RET: u32 = 21;
/// GPADL-torndown handle.
const SLOT_TORNDOWN_GPADL: u32 = 22;
/// Negotiate-version send result.
const SLOT_NEGOTIATE_RET: u32 = 23;
/// Request-offers send result.
const SLOT_REQUEST_RET: u32 = 24;
/// Modify-channel channel id.
const SLOT_MODIFY_RELID: u32 = 25;
/// Modify-channel send result.
const SLOT_MODIFY_RET: u32 = 26;
/// Modify-response channel id.
const SLOT_MODIFY_RESP_RELID: u32 = 27;
/// Modify-response peer status.
const SLOT_MODIFY_RESP_STATUS: u32 = 28;
/// TL-connect send result.
const SLOT_TL_CONNECT_RET: u32 = 29;

/// Wire event codes, in hook order.
const VB_AUX_ONOFFER: u16 = 1;
/// Rescind event code.
const VB_AUX_RESCIND: u16 = 2;
/// Open event code.
const VB_AUX_OPEN: u16 = 3;
/// Open-result event code.
const VB_AUX_OPEN_RESULT: u16 = 4;
/// Close event code.
const VB_AUX_CLOSE: u16 = 5;
/// Release event code.
const VB_AUX_RELEASE: u16 = 6;
/// GPADL-header event code.
const VB_AUX_HEADER: u16 = 7;
/// GPADL-body event code.
const VB_AUX_BODY: u16 = 8;
/// GPADL-created event code.
const VB_AUX_CREATED: u16 = 9;
/// GPADL-teardown event code.
const VB_AUX_TEARDOWN: u16 = 10;
/// GPADL-torndown event code.
const VB_AUX_TORNDOWN: u16 = 11;
/// Negotiate-version event code.
const VB_AUX_NEGOTIATE: u16 = 12;
/// Version-response event code.
const VB_AUX_VERSION_RESP: u16 = 13;
/// Request-offers event code.
const VB_AUX_REQUEST: u16 = 14;
/// Modify-channel event code.
const VB_AUX_MODIFY: u16 = 15;
/// Modify-response event code.
const VB_AUX_MODIFY_RESP: u16 = 16;
/// TL-connect event code.
const VB_AUX_TL_CONNECT: u16 = 17;

#[map(name = "mv_ht_control")]
static MV_HT_CONTROL: Array<HtControl> = Array::with_max_entries(1, 0);

#[map(name = "mv_ht_counts")]
static MV_HT_COUNTS: Array<u64> = Array::with_max_entries(12, 0);

#[map(name = "mv_ht_sequence")]
static MV_HT_SEQUENCE: PerCpuArray<u64> = PerCpuArray::with_max_entries(1, 0);

#[map(name = "mv_ht_channels")]
static MV_HT_CHANNELS: HashMap<u64, HtLine> = HashMap::with_max_entries(1024, 0);

#[map(name = "mv_ht_gpadls")]
static MV_HT_GPADLS: HashMap<u64, HtLine> = HashMap::with_max_entries(1024, 0);

#[map(name = "mv_host")]
static MV_HOST: RingBuf = RingBuf::with_byte_size(HT_RING_BYTES, 0);

/// Host-probed tracefs field byte offsets in slot order.
#[map(name = "mv_ht_offs")]
static MV_HT_OFFS: Array<u64> = Array::with_max_entries(64, 0);

/// Set the sticky overflow bit for one counter.
#[inline(never)]
fn mv_overflow(index: u32) {
    if let Some(bits) = MV_HT_COUNTS.get_ptr_mut(HT_VB_OVERFLOW) {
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

/// Release one live lineage.
#[inline(never)]
fn mv_release() {
    if let Some(slot) = MV_HT_COUNTS.get_ptr_mut(HT_VB_ACTIVE) {
        unsafe { count_fetch_add(slot, u64::MAX) };
    }
}

/// Mint one session token; 0 on token-space exhaustion.
#[inline(never)]
fn mv_mint() -> u64 {
    let mut token = 0u64;
    if mv_increment(HT_VB_NEXT_TOKEN, MV_HT_ID_MAX, &mut token) == 0 {
        mv_count(HT_VB_TOKEN_EXHAUSTION);
        return 0;
    }
    token
}

/// One firing's transport frame: the capture epoch, the
/// point-observation timestamp, and the per-CPU sequence.
struct VbCtl {
    /// Capture admission epoch.
    epoch: u64,
    /// Point-observation timestamp (entry and exit alike).
    now: u64,
    /// Per-CPU transport sequence for this emission.
    seq: u64,
}

/// Open one firing: gate on the control block, count the
/// event seen, stamp time, and take the transport sequence.
/// 0 on a closed capture or sequence exhaustion (the
/// overflow bit tells); no lineage state moves on 0.
#[inline(never)]
fn mv_begin_into(out: &mut VbCtl) -> u64 {
    let control = match MV_HT_CONTROL.get_ptr_mut(0) {
        Some(slot) => slot,
        None => return 0,
    };
    let epoch = unsafe { (*control).epoch };
    let observe = unsafe { (*control).observe };
    if epoch == 0 || observe == 0 {
        return 0;
    }
    mv_count(HT_VB_SEEN);
    let now = unsafe { bpf_ktime_get_ns() };
    let slot = match MV_HT_SEQUENCE.get_ptr_mut(0) {
        Some(slot) => slot,
        None => {
            mv_overflow(HT_VB_SEEN);
            return 0;
        }
    };
    let seq = unsafe { *slot };
    if seq == u64::MAX {
        mv_overflow(HT_VB_SEEN);
        return 0;
    }
    unsafe { *slot = seq + 1 };
    *out = VbCtl { epoch, now, seq };
    1
}

/// [`mv_begin_into`] as an `Option`.
#[inline(always)]
fn mv_begin() -> Option<VbCtl> {
    let mut ctl = VbCtl {
        epoch: 0,
        now: 0,
        seq: 0,
    };
    if mv_begin_into(&mut ctl) == 0 {
        return None;
    }
    Some(ctl)
}

/// Read one probed field offset out of its slot; `u64::MAX`
/// when the slot is missing or the offset is unusable.
#[inline(never)]
fn mv_slot(slot: u32) -> u64 {
    match MV_HT_OFFS.get_ptr(slot) {
        Some(entry) => {
            let off = unsafe { *entry };
            if !mv_ht_vb_field_offset_usable(off) {
                return u64::MAX;
            }
            off
        }
        None => u64::MAX,
    }
}

/// Read one field at a probed offset. The bound is checked again
/// here, behind an optimizer barrier, on the register added to the
/// context pointer: the verifier refuses an unbounded offset there.
#[inline(always)]
fn mv_read_raw<T>(ctx: &TracePointContext, slot: u32) -> Option<T> {
    let off = core::hint::black_box(mv_slot(slot));
    if off > MV_HT_VB_FIELD_OFF_MAX {
        return None;
    }
    unsafe { ctx.read_at::<T>(off as usize) }.ok()
}

/// Read one unsigned 32-bit tracepoint field at its slot's
/// probed offset; `None` on a missing slot or a failed read.
#[inline(never)]
fn mv_read_u32(ctx: &TracePointContext, slot: u32) -> Option<u32> {
    mv_read_raw::<u32>(ctx, slot)
}

/// Read one signed 32-bit tracepoint field at its slot's
/// probed offset; `None` on a missing slot or a failed read.
#[inline(never)]
fn mv_read_i32(ctx: &TracePointContext, slot: u32) -> Option<i32> {
    mv_read_raw::<i32>(ctx, slot)
}

/// One joined lineage identity to emit.
struct VbJoin {
    /// Session token.
    token: u64,
    /// Reuse generation (never zero on a join).
    generation: u64,
}

/// Join one channel lineage: mint on first sight, mint the
/// next generation on a re-sight after retire when `offer`,
/// otherwise emit the retired identity as is. 0 on
/// table or token exhaustion (counted inside).
#[inline(never)]
fn mv_channel_join_into(relid: u32, ctl: &VbCtl, offer: bool, out: &mut VbJoin) -> u64 {
    let key = u64::from(relid);
    if let Some(row) = MV_HT_CHANNELS.get_ptr_mut(&key) {
        let token = unsafe { (*row).token };
        let generation = unsafe { (*row).generation };
        let last = unsafe { (*row).last_seq };
        if last != VB_RETIRED {
            unsafe { (*row).last_seq = ctl.seq };
            *out = VbJoin { token, generation };
            return 1;
        }
        if !offer {
            *out = VbJoin { token, generation };
            return 1;
        }
        if generation == u64::MAX {
            mv_count(HT_VB_CHANNEL_EXHAUSTION);
            return 0;
        }
        unsafe {
            (*row).generation = generation + 1;
            (*row).first_seq = ctl.seq;
            (*row).last_seq = ctl.seq;
        }
        mv_count(HT_VB_ACTIVE);
        *out = VbJoin {
            token,
            generation: generation + 1,
        };
        return 1;
    }
    let token = mv_mint();
    if token == 0 {
        return 0;
    }
    let fresh = HtLine {
        token,
        generation: 1,
        first_seq: ctl.seq,
        last_seq: ctl.seq,
    };
    if MV_HT_CHANNELS.insert(&key, &fresh, BPF_NOEXIST as u64).is_err() {
        // Lost race or full table: a present row now means
        // a concurrent firing won the creation, so join it;
        // a still-absent row is genuine exhaustion.
        if let Some(row) = MV_HT_CHANNELS.get_ptr_mut(&key) {
            let token = unsafe { (*row).token };
            let generation = unsafe { (*row).generation };
            *out = VbJoin { token, generation };
            return 1;
        }
        mv_count(HT_VB_CHANNEL_EXHAUSTION);
        return 0;
    }
    mv_count(HT_VB_ACTIVE);
    *out = VbJoin {
        token,
        generation: 1,
    };
    1
}

/// [`mv_channel_join_into`] as an `Option`.
#[inline(always)]
fn mv_channel_join(relid: u32, ctl: &VbCtl, offer: bool) -> Option<VbJoin> {
    let mut join = VbJoin {
        token: 0,
        generation: 0,
    };
    if mv_channel_join_into(relid, ctl, offer, &mut join) == 0 {
        return None;
    }
    Some(join)
}

/// Retire one channel lineage: a live row retires, a
/// retired row emits as is, and an unknown id mints its
/// row already retired (no phantom live lineage survives
/// a teardown its birth never preceded). 0 on table
/// or token exhaustion (counted inside).
#[inline(never)]
fn mv_channel_retire_into(relid: u32, ctl: &VbCtl, out: &mut VbJoin) -> u64 {
    let key = u64::from(relid);
    if let Some(row) = MV_HT_CHANNELS.get_ptr_mut(&key) {
        let token = unsafe { (*row).token };
        let generation = unsafe { (*row).generation };
        if unsafe { (*row).last_seq } != VB_RETIRED {
            unsafe { (*row).last_seq = VB_RETIRED };
            mv_release();
        }
        *out = VbJoin { token, generation };
        return 1;
    }
    let token = mv_mint();
    if token == 0 {
        return 0;
    }
    let fresh = HtLine {
        token,
        generation: 1,
        first_seq: ctl.seq,
        last_seq: VB_RETIRED,
    };
    if MV_HT_CHANNELS.insert(&key, &fresh, BPF_NOEXIST as u64).is_err() {
        if let Some(row) = MV_HT_CHANNELS.get_ptr_mut(&key) {
            let token = unsafe { (*row).token };
            let generation = unsafe { (*row).generation };
            *out = VbJoin { token, generation };
            return 1;
        }
        mv_count(HT_VB_CHANNEL_EXHAUSTION);
        return 0;
    }
    *out = VbJoin {
        token,
        generation: 1,
    };
    1
}

/// [`mv_channel_retire_into`] as an `Option`.
#[inline(always)]
fn mv_channel_retire(relid: u32, ctl: &VbCtl) -> Option<VbJoin> {
    let mut join = VbJoin {
        token: 0,
        generation: 0,
    };
    if mv_channel_retire_into(relid, ctl, &mut join) == 0 {
        return None;
    }
    Some(join)
}

/// Join one GPADL lineage: mint on first sight, mint the
/// next generation on a re-sight after retire when
/// `establish`, otherwise emit the retired identity as is.
/// 0 on table or token exhaustion (counted inside).
#[inline(never)]
fn mv_gpadl_join_into(handle: u32, ctl: &VbCtl, establish: bool, out: &mut VbJoin) -> u64 {
    let key = u64::from(handle);
    if let Some(row) = MV_HT_GPADLS.get_ptr_mut(&key) {
        let token = unsafe { (*row).token };
        let generation = unsafe { (*row).generation };
        let last = unsafe { (*row).last_seq };
        if last != VB_RETIRED {
            unsafe { (*row).last_seq = ctl.seq };
            *out = VbJoin { token, generation };
            return 1;
        }
        if !establish {
            *out = VbJoin { token, generation };
            return 1;
        }
        if generation == u64::MAX {
            mv_count(HT_VB_GPADL_EXHAUSTION);
            return 0;
        }
        unsafe {
            (*row).generation = generation + 1;
            (*row).first_seq = ctl.seq;
            (*row).last_seq = ctl.seq;
        }
        mv_count(HT_VB_ACTIVE);
        *out = VbJoin {
            token,
            generation: generation + 1,
        };
        return 1;
    }
    let token = mv_mint();
    if token == 0 {
        return 0;
    }
    let fresh = HtLine {
        token,
        generation: 1,
        first_seq: ctl.seq,
        last_seq: ctl.seq,
    };
    if MV_HT_GPADLS.insert(&key, &fresh, BPF_NOEXIST as u64).is_err() {
        // Lost race or full table: a present row now means
        // a concurrent firing won the creation, so join it;
        // a still-absent row is genuine exhaustion.
        if let Some(row) = MV_HT_GPADLS.get_ptr_mut(&key) {
            let token = unsafe { (*row).token };
            let generation = unsafe { (*row).generation };
            *out = VbJoin { token, generation };
            return 1;
        }
        mv_count(HT_VB_GPADL_EXHAUSTION);
        return 0;
    }
    mv_count(HT_VB_ACTIVE);
    *out = VbJoin {
        token,
        generation: 1,
    };
    1
}

/// [`mv_gpadl_join_into`] as an `Option`.
#[inline(always)]
fn mv_gpadl_join(handle: u32, ctl: &VbCtl, establish: bool) -> Option<VbJoin> {
    let mut join = VbJoin {
        token: 0,
        generation: 0,
    };
    if mv_gpadl_join_into(handle, ctl, establish, &mut join) == 0 {
        return None;
    }
    Some(join)
}

/// Retire one GPADL lineage: a live row retires, a retired
/// row emits as is, and an unknown id mints its row
/// already retired. 0 on table or token exhaustion
/// (counted inside).
#[inline(never)]
fn mv_gpadl_retire_into(handle: u32, ctl: &VbCtl, out: &mut VbJoin) -> u64 {
    let key = u64::from(handle);
    if let Some(row) = MV_HT_GPADLS.get_ptr_mut(&key) {
        let token = unsafe { (*row).token };
        let generation = unsafe { (*row).generation };
        if unsafe { (*row).last_seq } != VB_RETIRED {
            unsafe { (*row).last_seq = VB_RETIRED };
            mv_release();
        }
        *out = VbJoin { token, generation };
        return 1;
    }
    let token = mv_mint();
    if token == 0 {
        return 0;
    }
    let fresh = HtLine {
        token,
        generation: 1,
        first_seq: ctl.seq,
        last_seq: VB_RETIRED,
    };
    if MV_HT_GPADLS.insert(&key, &fresh, BPF_NOEXIST as u64).is_err() {
        if let Some(row) = MV_HT_GPADLS.get_ptr_mut(&key) {
            let token = unsafe { (*row).token };
            let generation = unsafe { (*row).generation };
            *out = VbJoin { token, generation };
            return 1;
        }
        mv_count(HT_VB_GPADL_EXHAUSTION);
        return 0;
    }
    *out = VbJoin {
        token,
        generation: 1,
    };
    1
}

/// [`mv_gpadl_retire_into`] as an `Option`.
#[inline(always)]
fn mv_gpadl_retire(handle: u32, ctl: &VbCtl) -> Option<VbJoin> {
    let mut join = VbJoin {
        token: 0,
        generation: 0,
    };
    if mv_gpadl_retire_into(handle, ctl, &mut join) == 0 {
        return None;
    }
    Some(join)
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

/// One point-observation emission, threaded by pointer: BPF
/// subprograms take at most five arguments, so the submit
/// path carries one stack struct instead of a scalar fan-out.
struct VbEmit {
    /// Wire kind.
    kind: u16,
    /// Wire event code.
    aux: u16,
    /// Session (or operation) token.
    token: u64,
    /// Reuse generation (0 on tokenless and marker records).
    generation: u64,
    /// Signed native result (0 unless carried).
    result: i32,
    /// True when the record carries its result.
    has_result: bool,
}

/// Submit one VMBus record as a point observation (entry
/// and exit timestamps equal, no match flag, pages zero).
#[inline(never)]
fn mv_submit(ctl: &VbCtl, emit: &VbEmit) {
    let mut payload = [0u8; MV_HT_LEN];
    put_u32(&mut payload, MV_HT_OFF_MAGIC, MV_HT_MAGIC);
    put_u16(&mut payload, MV_HT_OFF_VERSION, MV_HT_VERSION);
    put_u16(&mut payload, MV_HT_OFF_KIND, emit.kind);
    put_u16(
        &mut payload,
        MV_HT_OFF_FLAGS,
        if emit.has_result {
            MV_HT_FLAG_HAS_RESULT
        } else {
            0
        },
    );
    put_u16(&mut payload, MV_HT_OFF_SOURCE, MV_HT_SOURCE_VMBUS);
    put_u64(&mut payload, MV_HT_OFF_SEQ, ctl.seq);
    put_u64(&mut payload, MV_HT_OFF_ENTRY_NS, ctl.now);
    put_u64(&mut payload, MV_HT_OFF_EXIT_NS, ctl.now);
    put_u64(&mut payload, MV_HT_OFF_TOKEN, emit.token);
    put_u64(&mut payload, MV_HT_OFF_GENERATION, emit.generation);
    put_u64(&mut payload, MV_HT_OFF_EPOCH, ctl.epoch);
    put_i32(&mut payload, MV_HT_OFF_PAGES, 0);
    put_i32(
        &mut payload,
        MV_HT_OFF_RESULT,
        if emit.has_result { emit.result } else { 0 },
    );
    put_u16(&mut payload, MV_HT_OFF_AUX, emit.aux);
    match MV_HOST.reserve_bytes(MV_HT_LEN, 0) {
        Some(mut wire) => {
            wire.copy_from_slice(&payload);
            // No wakeup: the reader polls, and a wakeup IPI is itself a
            // host call that would re-enter this probe while it runs.
            wire.submit(BPF_RB_NO_WAKEUP as u64);
        }
        None => {
            mv_count(HT_VB_RING_DROPS);
            return;
        }
    }
    mv_count(HT_VB_EMITTED);
}

/// Submit the unattributable marker for one keyed event:
/// token and generation zero on the event's own kind. The
/// marker decodes, normalizes to a counted drop, and counts
/// emitted, so close accounting still balances.
#[inline(never)]
fn mv_marker(ctl: &VbCtl, kind: u16, aux: u16, has_result: bool) {
    let emit = VbEmit {
        kind,
        aux,
        token: 0,
        generation: 0,
        result: 0,
        has_result,
    };
    mv_submit(ctl, &emit);
}

/// Count one probed-offset read failure.
#[inline(never)]
fn mv_identity() {
    mv_count(HT_VB_IDENTITY_FAILURE);
}

/// Offer: join the channel lineage, unretiring with a new
/// generation when the prior lineage retired.
#[inline(never)]
fn mv_onoffer(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_ONOFFER_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OFFER, VB_AUX_ONOFFER, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OFFER, VB_AUX_ONOFFER, true);
        return;
    }
    let Some(joined) = mv_channel_join(relid, &ctl, true) else {
        mv_marker(&ctl, MV_HT_VMBUS_OFFER, VB_AUX_ONOFFER, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OFFER,
        aux: VB_AUX_ONOFFER,
        token: joined.token,
        generation: joined.generation,
        result: 0,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Rescind: retire the channel lineage. The event carries
/// no result field; the wire still carries the result bit
/// with a zero result.
#[inline(never)]
fn mv_rescind(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_RESCIND_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_RESCIND, VB_AUX_RESCIND, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_RESCIND, VB_AUX_RESCIND, true);
        return;
    }
    let Some(joined) = mv_channel_retire(relid, &ctl) else {
        mv_marker(&ctl, MV_HT_VMBUS_RESCIND, VB_AUX_RESCIND, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_RESCIND,
        aux: VB_AUX_RESCIND,
        token: joined.token,
        generation: joined.generation,
        result: 0,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Open: join the channel lineage and link the GPADL
/// handle kernel-side (its row is created at first sight
/// here; a zero handle links nothing). A failed GPADL
/// link still emits the channel record: the open fact
/// needs only the channel identity, and the counted
/// exhaustion names the lost link.
#[inline(never)]
fn mv_open(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_OPEN_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN, VB_AUX_OPEN, true);
        return;
    };
    let Some(handle) = mv_read_u32(ctx, SLOT_OPEN_GPADL) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN, VB_AUX_OPEN, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_OPEN_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN, VB_AUX_OPEN, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN, VB_AUX_OPEN, true);
        return;
    }
    let Some(joined) = mv_channel_join(relid, &ctl, false) else {
        mv_marker(&ctl, MV_HT_VMBUS_OPEN, VB_AUX_OPEN, true);
        return;
    };
    if handle != 0 {
        let _ = mv_gpadl_join(handle, &ctl, false);
    }
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OPEN,
        aux: VB_AUX_OPEN,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Open-result: join the channel lineage and carry the
/// peer status.
#[inline(never)]
fn mv_open_result(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_OPEN_RESULT_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN_RESULT, VB_AUX_OPEN_RESULT, true);
        return;
    };
    let Some(status) = mv_read_u32(ctx, SLOT_OPEN_RESULT_STATUS) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN_RESULT, VB_AUX_OPEN_RESULT, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OPEN_RESULT, VB_AUX_OPEN_RESULT, true);
        return;
    }
    let Some(joined) = mv_channel_join(relid, &ctl, false) else {
        mv_marker(&ctl, MV_HT_VMBUS_OPEN_RESULT, VB_AUX_OPEN_RESULT, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OPEN_RESULT,
        aux: VB_AUX_OPEN_RESULT,
        token: joined.token,
        generation: joined.generation,
        result: status as i32,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Close: retire the channel lineage and carry the send result.
#[inline(never)]
fn mv_close(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_CLOSE_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_CLOSE, VB_AUX_CLOSE, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_CLOSE_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_CLOSE, VB_AUX_CLOSE, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_CLOSE, VB_AUX_CLOSE, true);
        return;
    }
    let Some(joined) = mv_channel_retire(relid, &ctl) else {
        mv_marker(&ctl, MV_HT_VMBUS_CLOSE, VB_AUX_CLOSE, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_CLOSE,
        aux: VB_AUX_CLOSE,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Release: retire the channel lineage and carry the send result.
#[inline(never)]
fn mv_release_relid(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_RELEASE_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_RELEASE, VB_AUX_RELEASE, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_RELEASE_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_RELEASE, VB_AUX_RELEASE, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_RELEASE, VB_AUX_RELEASE, true);
        return;
    }
    let Some(joined) = mv_channel_retire(relid, &ctl) else {
        mv_marker(&ctl, MV_HT_VMBUS_RELEASE, VB_AUX_RELEASE, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_RELEASE,
        aux: VB_AUX_RELEASE,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// GPADL-header: join the GPADL lineage, unretiring with a
/// new generation when the prior lineage retired. The
/// channel id binds the event format; a zero id refuses.
#[inline(never)]
fn mv_header(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_HEADER_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_HEADER, VB_AUX_HEADER, true);
        return;
    };
    let Some(handle) = mv_read_u32(ctx, SLOT_HEADER_GPADL) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_HEADER, VB_AUX_HEADER, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_HEADER_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_HEADER, VB_AUX_HEADER, true);
        return;
    };
    if relid == 0 || handle == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_HEADER, VB_AUX_HEADER, true);
        return;
    }
    let Some(joined) = mv_gpadl_join(handle, &ctl, true) else {
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_HEADER, VB_AUX_HEADER, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_GPADL_HEADER,
        aux: VB_AUX_HEADER,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// GPADL-body: join the GPADL lineage and carry the send
/// result verbatim (a nonzero body result is the peer's
/// answer, rendered host-side).
#[inline(never)]
fn mv_body(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(handle) = mv_read_u32(ctx, SLOT_BODY_GPADL) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_BODY, VB_AUX_BODY, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_BODY_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_BODY, VB_AUX_BODY, true);
        return;
    };
    if handle == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_BODY, VB_AUX_BODY, true);
        return;
    }
    let Some(joined) = mv_gpadl_join(handle, &ctl, false) else {
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_BODY, VB_AUX_BODY, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_GPADL_BODY,
        aux: VB_AUX_BODY,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// GPADL-created: join the GPADL lineage and carry the peer status.
#[inline(never)]
fn mv_created(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_CREATED_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_CREATED, VB_AUX_CREATED, true);
        return;
    };
    let Some(handle) = mv_read_u32(ctx, SLOT_CREATED_GPADL) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_CREATED, VB_AUX_CREATED, true);
        return;
    };
    let Some(status) = mv_read_u32(ctx, SLOT_CREATED_STATUS) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_CREATED, VB_AUX_CREATED, true);
        return;
    };
    if relid == 0 || handle == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_CREATED, VB_AUX_CREATED, true);
        return;
    }
    let Some(joined) = mv_gpadl_join(handle, &ctl, false) else {
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_CREATED, VB_AUX_CREATED, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_GPADL_CREATED,
        aux: VB_AUX_CREATED,
        token: joined.token,
        generation: joined.generation,
        result: status as i32,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// GPADL-teardown: retire the GPADL lineage and carry the
/// send result.
#[inline(never)]
fn mv_teardown(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_TEARDOWN_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TEARDOWN, VB_AUX_TEARDOWN, true);
        return;
    };
    let Some(handle) = mv_read_u32(ctx, SLOT_TEARDOWN_GPADL) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TEARDOWN, VB_AUX_TEARDOWN, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_TEARDOWN_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TEARDOWN, VB_AUX_TEARDOWN, true);
        return;
    };
    if relid == 0 || handle == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TEARDOWN, VB_AUX_TEARDOWN, true);
        return;
    }
    let Some(joined) = mv_gpadl_retire(handle, &ctl) else {
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TEARDOWN, VB_AUX_TEARDOWN, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_GPADL_TEARDOWN,
        aux: VB_AUX_TEARDOWN,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// GPADL-torndown: retire the GPADL lineage. The event
/// carries no result, so the wire carries no result bit.
#[inline(never)]
fn mv_torndown(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(handle) = mv_read_u32(ctx, SLOT_TORNDOWN_GPADL) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TORNDOWN, VB_AUX_TORNDOWN, false);
        return;
    };
    if handle == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TORNDOWN, VB_AUX_TORNDOWN, false);
        return;
    }
    let Some(joined) = mv_gpadl_retire(handle, &ctl) else {
        mv_marker(&ctl, MV_HT_VMBUS_GPADL_TORNDOWN, VB_AUX_TORNDOWN, false);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_GPADL_TORNDOWN,
        aux: VB_AUX_TORNDOWN,
        token: joined.token,
        generation: joined.generation,
        result: 0,
        has_result: false,
    };
    mv_submit(&ctl, &emit);
}

/// Negotiate-version: tokenless observe carrying the send
/// result. Read or mint failures emit nothing: token zero
/// is invalid wire on tokenless kinds.
#[inline(never)]
fn mv_negotiate(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_NEGOTIATE_RET) else {
        mv_identity();
        return;
    };
    let token = mv_mint();
    if token == 0 {
        return;
    }
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OBSERVE,
        aux: VB_AUX_NEGOTIATE,
        token,
        generation: 0,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Version-response: tokenless observe carrying no result.
/// The event reads no fields at all.
#[inline(never)]
fn mv_version_resp() {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let token = mv_mint();
    if token == 0 {
        return;
    }
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OBSERVE,
        aux: VB_AUX_VERSION_RESP,
        token,
        generation: 0,
        result: 0,
        has_result: false,
    };
    mv_submit(&ctl, &emit);
}

/// Request-offers: tokenless observe carrying the send result.
#[inline(never)]
fn mv_request(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_REQUEST_RET) else {
        mv_identity();
        return;
    };
    let token = mv_mint();
    if token == 0 {
        return;
    }
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OBSERVE,
        aux: VB_AUX_REQUEST,
        token,
        generation: 0,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Modify-channel: channel-keyed observe carrying the send result.
#[inline(never)]
fn mv_modify(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_MODIFY_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY, true);
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_MODIFY_RET) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY, true);
        return;
    }
    let Some(joined) = mv_channel_join(relid, &ctl, false) else {
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OBSERVE,
        aux: VB_AUX_MODIFY,
        token: joined.token,
        generation: joined.generation,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Modify-response: channel-keyed observe carrying the peer status.
#[inline(never)]
fn mv_modify_resp(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(relid) = mv_read_u32(ctx, SLOT_MODIFY_RESP_RELID) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY_RESP, true);
        return;
    };
    let Some(status) = mv_read_u32(ctx, SLOT_MODIFY_RESP_STATUS) else {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY_RESP, true);
        return;
    };
    if relid == 0 {
        mv_identity();
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY_RESP, true);
        return;
    }
    let Some(joined) = mv_channel_join(relid, &ctl, false) else {
        mv_marker(&ctl, MV_HT_VMBUS_OBSERVE, VB_AUX_MODIFY_RESP, true);
        return;
    };
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OBSERVE,
        aux: VB_AUX_MODIFY_RESP,
        token: joined.token,
        generation: joined.generation,
        result: status as i32,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// TL-connect: tokenless observe carrying the send result.
#[inline(never)]
fn mv_tl_connect(ctx: &TracePointContext) {
    let Some(ctl) = mv_begin() else {
        return;
    };
    let Some(ret) = mv_read_i32(ctx, SLOT_TL_CONNECT_RET) else {
        mv_identity();
        return;
    };
    let token = mv_mint();
    if token == 0 {
        return;
    }
    let emit = VbEmit {
        kind: MV_HT_VMBUS_OBSERVE,
        aux: VB_AUX_TL_CONNECT,
        token,
        generation: 0,
        result: ret,
        has_result: true,
    };
    mv_submit(&ctl, &emit);
}

/// Tracepoint `hyperv:vmbus_onoffer`: observe one channel offer.
#[tracepoint(name = "vmbus_onoffer", category = "hyperv")]
pub fn mv_ht_vmbus_onoffer(ctx: TracePointContext) -> u32 {
    mv_onoffer(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_onoffer_rescind`: observe one rescind.
#[tracepoint(name = "vmbus_onoffer_rescind", category = "hyperv")]
pub fn mv_ht_vmbus_onoffer_rescind(ctx: TracePointContext) -> u32 {
    mv_rescind(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_open`: observe one channel open.
#[tracepoint(name = "vmbus_open", category = "hyperv")]
pub fn mv_ht_vmbus_open(ctx: TracePointContext) -> u32 {
    mv_open(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_onopen_result`: observe one open result.
#[tracepoint(name = "vmbus_onopen_result", category = "hyperv")]
pub fn mv_ht_vmbus_onopen_result(ctx: TracePointContext) -> u32 {
    mv_open_result(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_close_internal`: observe one close.
#[tracepoint(name = "vmbus_close_internal", category = "hyperv")]
pub fn mv_ht_vmbus_close_internal(ctx: TracePointContext) -> u32 {
    mv_close(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_release_relid`: observe one release.
#[tracepoint(name = "vmbus_release_relid", category = "hyperv")]
pub fn mv_ht_vmbus_release_relid(ctx: TracePointContext) -> u32 {
    mv_release_relid(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_establish_gpadl_header`: observe one
/// GPADL establish header.
#[tracepoint(name = "vmbus_establish_gpadl_header", category = "hyperv")]
pub fn mv_ht_vmbus_establish_gpadl_header(ctx: TracePointContext) -> u32 {
    mv_header(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_establish_gpadl_body`: observe one
/// GPADL transfer body.
#[tracepoint(name = "vmbus_establish_gpadl_body", category = "hyperv")]
pub fn mv_ht_vmbus_establish_gpadl_body(ctx: TracePointContext) -> u32 {
    mv_body(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_ongpadl_created`: observe one GPADL ack.
#[tracepoint(name = "vmbus_ongpadl_created", category = "hyperv")]
pub fn mv_ht_vmbus_ongpadl_created(ctx: TracePointContext) -> u32 {
    mv_created(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_teardown_gpadl`: observe one GPADL teardown.
#[tracepoint(name = "vmbus_teardown_gpadl", category = "hyperv")]
pub fn mv_ht_vmbus_teardown_gpadl(ctx: TracePointContext) -> u32 {
    mv_teardown(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_ongpadl_torndown`: observe one GPADL torndown.
#[tracepoint(name = "vmbus_ongpadl_torndown", category = "hyperv")]
pub fn mv_ht_vmbus_ongpadl_torndown(ctx: TracePointContext) -> u32 {
    mv_torndown(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_negotiate_version`: observe one negotiation.
#[tracepoint(name = "vmbus_negotiate_version", category = "hyperv")]
pub fn mv_ht_vmbus_negotiate_version(ctx: TracePointContext) -> u32 {
    mv_negotiate(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_onversion_response`: observe one
/// version response.
#[tracepoint(name = "vmbus_onversion_response", category = "hyperv")]
pub fn mv_ht_vmbus_onversion_response(_ctx: TracePointContext) -> u32 {
    mv_version_resp();
    0
}

/// Tracepoint `hyperv:vmbus_request_offers`: observe one offer request.
#[tracepoint(name = "vmbus_request_offers", category = "hyperv")]
pub fn mv_ht_vmbus_request_offers(ctx: TracePointContext) -> u32 {
    mv_request(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_send_modifychannel`: observe one modify send.
#[tracepoint(name = "vmbus_send_modifychannel", category = "hyperv")]
pub fn mv_ht_vmbus_send_modifychannel(ctx: TracePointContext) -> u32 {
    mv_modify(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_onmodifychannel_response`: observe one
/// modify response.
#[tracepoint(name = "vmbus_onmodifychannel_response", category = "hyperv")]
pub fn mv_ht_vmbus_onmodifychannel_response(ctx: TracePointContext) -> u32 {
    mv_modify_resp(&ctx);
    0
}

/// Tracepoint `hyperv:vmbus_send_tl_connect_request`: observe one
/// transport connect request.
#[tracepoint(name = "vmbus_send_tl_connect_request", category = "hyperv")]
pub fn mv_ht_vmbus_send_tl_connect_request(ctx: TracePointContext) -> u32 {
    mv_tl_connect(&ctx);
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
static MEMVEIL_CHANNEL_HOST_VMBUS: [u8; 27] = *b"memveil-channel:host-vmbus\0";

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
