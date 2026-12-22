//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil direct-map traversal probe: bounded guest-view page-table walk.
//!
//! A `socket_filter` program driven call by call over `BPF_PROG_RUN`
//! (test-run path): no stock direct-map-slot iterator exists, so the
//! traversal program plus the stock run path is the instrument. Each
//! call takes up to 4096 steps through `bpf_loop`; one step reads the
//! entry that decides about the next page and moves past every page
//! that entry covers. Neither function contains a loop.
//!
//! Userspace installs symbol addresses plus the range in `mv_dm_config`
//! before the first call; the probe dereferences the base/mask
//! variables at sweep start (the root is a table symbol address,
//! used directly), advances `cursor`, accumulates the five class
//! totals plus the call count in `mv_dm_counts`, and reports faults
//! via `status`/`fail_slot`. Entry returns 0 (call complete, more
//! remain), 1 (sweep complete), -1 (call faulted; cursor unadvanced,
//! userspace gaps the range and restores its counter snapshot), or
//! -2 (config refused, including unreadable base/mask values).
//! Frame contents are never read; only table-entry words.
//! Every class counts base pages; the walk rules are `dm_advance`.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    helpers::{bpf_probe_read_kernel, generated::bpf_loop},
    macros::{map, socket_filter},
    maps::Array,
    programs::SkBuffContext,
};
use core::ffi::c_void;
use memveil_ebpf_common::{
    dm_advance, dm_levels_known, DmConfig, DmWalk, MV_DM_CHUNK_SLOTS, MV_DM_CNT_CALLS,
    MV_DM_CNT_ENC, MV_DM_CNT_LEN, MV_DM_CONFIG_LEN, MV_DM_ENTRY_TRIES, MV_DM_MAGIC, MV_DM_VERSION,
};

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
static MEMVEIL_CHANNEL: [u8; 27] = *b"memveil-channel:direct-map\0";

/// Traversal config block (single entry).
#[map(name = "mv_dm_config")]
static MV_DM_CONFIG: Array<DmConfig> = Array::with_max_entries(1, 0);

/// Traversal counters (six u64 totals).
#[map(name = "mv_dm_counts")]
static MV_DM_COUNTS: Array<u64> = Array::with_max_entries(MV_DM_CNT_LEN as u32, 0);

/// Assert the config value width the loader geometry check pins.
const _: usize = MV_DM_CONFIG_LEN;

/// Per-call walk context on the entry stack; the callback moves `slot`.
struct WalkCtx {
    /// Next slot to classify.
    slot: u64,
    /// Sweep end slot, exclusive.
    end: u64,
    /// Table values of this call.
    walk: DmWalk,
    /// Set when the entry for `slot` was given up.
    failed: bool,
}

/// Read one table-entry word; `None` on a probe fault.
#[inline(always)]
fn read_word(addr: u64) -> Option<u64> {
    unsafe { bpf_probe_read_kernel(addr as *const u64).ok() }
}

/// Add `n` to one total. Keys are below the map length, so a missing
/// slot is verifier appeasement. Wrapping needs 2^64 pages.
#[inline(always)]
fn add(idx: u32, n: u64) {
    let Some(slot) = MV_DM_COUNTS.get_ptr_mut(idx) else {
        return;
    };
    unsafe {
        *slot = (*slot).wrapping_add(n);
    }
}

/// Note an entry that settled nothing; true when it is time to give up. The
/// count is in the map: on the stack the verifier would follow each value.
#[inline(always)]
fn in_doubt(slot: u64) -> bool {
    let Some(cfg) = MV_DM_CONFIG.get_ptr_mut(0) else {
        return true;
    };
    let cfg = unsafe { &mut *cfg };
    if cfg.fail_slot != slot {
        cfg.fail_slot = slot;
        cfg.tries = 0;
    }
    cfg.tries += 1;
    cfg.tries >= MV_DM_ENTRY_TRIES
}

/// Take one entry. Returns 0 to continue the loop, 1 to stop at the end or
/// at an entry that settled nothing `MV_DM_ENTRY_TRIES` times.
#[inline(never)]
unsafe extern "C" fn walk_one(_index: u32, ctx: *mut c_void) -> u64 {
    let at = unsafe { &mut *(ctx as *mut WalkCtx) };
    if at.slot >= at.end {
        return 1;
    }
    let Some(step) = dm_advance(&at.walk, at.slot, at.end, read_word) else {
        at.failed = in_doubt(at.slot);
        return at.failed as u64;
    };
    add(step.class as u32, step.pages);
    if step.marked {
        add(MV_DM_CNT_ENC as u32, step.pages);
    }
    at.slot += step.pages;
    0
}

/// Sweep one call: validate the config, run up to 4096 steps through
/// `bpf_loop`, advance the cursor. The skb context carries nothing;
/// every input arrives through the config map.
#[socket_filter]
pub fn mv_dm_traverse(_ctx: SkBuffContext) -> i64 {
    let Some(cfg_ptr) = MV_DM_CONFIG.get_ptr_mut(0) else {
        return -2;
    };
    let cfg = unsafe { &mut *cfg_ptr };
    if cfg.magic != MV_DM_MAGIC || cfg.version != MV_DM_VERSION || !dm_levels_known(cfg.levels) {
        cfg.status = 2;
        return -2;
    }
    if cfg.root == 0 || cfg.base_addr == 0 || cfg.mask_addr == 0 || cfg.start >= cfg.end {
        cfg.status = 2;
        return -2;
    }
    if cfg.cursor < cfg.start {
        cfg.status = 2;
        return -2;
    }
    if cfg.cursor >= cfg.end {
        return 1;
    }
    cfg.status = 0;
    cfg.fail_slot = u64::MAX;
    cfg.tries = 0;
    // Dereference the live base/mask values through the probe:
    // userspace cannot read kernel memory, so the config
    // carries variable addresses, never values.
    let base = match read_word(cfg.base_addr) {
        Some(value) if value != 0 && value & 0xfff == 0 => value,
        _ => {
            cfg.status = 2;
            return -2;
        }
    };
    let mask = match read_word(cfg.mask_addr) {
        Some(value) => value,
        None => {
            cfg.status = 2;
            return -2;
        }
    };
    let mut at = WalkCtx {
        slot: cfg.cursor,
        end: cfg.end,
        walk: DmWalk {
            root: cfg.root,
            base,
            mask,
            levels: cfg.levels,
        },
        failed: false,
    };
    let cb: unsafe extern "C" fn(u32, *mut c_void) -> u64 = walk_one;
    let rc = unsafe {
        bpf_loop(
            MV_DM_CHUNK_SLOTS as u32,
            cb as *mut c_void,
            &mut at as *mut WalkCtx as *mut c_void,
            0,
        )
    };
    // An entry still in doubt when the steps ran out is not a fault yet.
    if rc < 0 || at.failed {
        cfg.status = 1;
        cfg.fail_slot = at.slot;
        return -1;
    }
    cfg.cursor = at.slot;
    add(MV_DM_CNT_CALLS as u32, 1);
    if at.slot >= cfg.end {
        1
    } else {
        0
    }
}

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
