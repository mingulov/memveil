//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil direct-map traversal probe: bounded guest-view page-table walk.
//!
//! A `socket_filter` program driven chunk-per-call over `BPF_PROG_RUN`
//! (test-run path): no stock direct-map-slot iterator exists, so the
//! traversal program plus the stock run path is the instrument. Each
//! call sweeps up to 4096 slots through `bpf_loop`, whose callback
//! classifies exactly one slot; neither function contains a loop
//! (open-coded loops failed the verifier during prototype
//! bring-up and are not re-attempted).
//!
//! Userspace installs symbol addresses plus the range in `mv_dm_config`
//! before the first call; the probe dereferences the base/mask
//! variables at sweep start (the root is a table symbol address,
//! used directly), advances `cursor`, accumulates the five class
//! totals plus the call count in `mv_dm_counts`, and reports faults
//! via `status`/`fail_slot`. Entry returns 0 (chunk complete, more
//! remain), 1 (sweep complete), -1 (chunk faulted; cursor unadvanced,
//! userspace gaps the chunk and restores its counter snapshot), or
//! -2 (config refused, including unreadable base/mask values).
//! Frame contents are never read; only table-entry words.
//! Enc-marking counts mapped leaves only, in base-page slots: a
//! non-present entry (holes, MMIO gaps, swap-shaped words)
//! carries no mapping and never marks. 2M/1G leaves count on the
//! aligned sighting only (slot % 512 == 0,
//! slot % 262144 == 0); the planner PUD-aligns ranges so no leaf
//! straddles a call boundary and none is missed.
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
    DM_ENC_SLOTS_1G, DM_ENC_SLOTS_2M, DM_ENC_SLOTS_4K, DmConfig, MV_DM_CHUNK_SLOTS,
    MV_DM_CNT_1G, MV_DM_CNT_2M, MV_DM_CNT_4K, MV_DM_CNT_CALLS, MV_DM_CNT_ENC, MV_DM_CNT_LEN,
    MV_DM_CNT_UNMAPPED, MV_DM_CONFIG_LEN, MV_DM_LEVELS, MV_DM_MAGIC, MV_DM_PGD_SHIFT,
    MV_DM_PMD_SHIFT, MV_DM_PTE_SHIFT, MV_DM_PUD_SHIFT, MV_DM_PUD_SPAN_SLOTS, MV_DM_SLOTS_PER_TABLE,
    MV_DM_VERSION, dm_enc_marked, dm_index, dm_present, dm_ps, dm_table_addr, dm_vaddr,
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

/// Per-call walk context: the chunk base slot plus the live table
/// values. Lives on the entry stack; the callback reads it through
/// the loop ctx pointer.
struct WalkCtx {
    /// First slot of this call's chunk.
    slot_base: u64,
    /// Page-table root value.
    root: u64,
    /// Direct-map base value.
    base: u64,
    /// Encryption mask value.
    mask: u64,
}

/// Read one table-entry word; `None` on a probe fault.
#[inline(always)]
fn read_word(addr: u64) -> Option<u64> {
    unsafe { bpf_probe_read_kernel(addr as *const u64).ok() }
}

/// Bump one class total. Keys are compile-time consts below the map
/// length, so a missing slot is verifier appeasement, never a runtime
/// case; the counters are exact by construction.
#[inline(always)]
fn bump(idx: u32) {
    add(idx, 1);
}

/// Add `n` to one class total (encryption marks arrive in
/// base-page slots, so huge leaves add their whole span).
#[inline(always)]
fn add(idx: u32, n: u64) {
    let Some(slot) = MV_DM_COUNTS.get_ptr_mut(idx) else {
        return;
    };
    unsafe {
        *slot = (*slot).wrapping_add(n);
    }
}

/// Record one faulted slot (first fault wins) and stop the loop.
/// Counter increments use wrapping adds: wrapping needs 2^64 slots
/// (physically impossible), while a checked add could abort the sweep.
#[inline(always)]
fn fault(slot: u64) -> u64 {
    if let Some(cfg) = MV_DM_CONFIG.get_ptr_mut(0) {
        unsafe {
            (*cfg).status = 1;
            if (*cfg).fail_slot == u64::MAX {
                (*cfg).fail_slot = slot;
            }
        }
    }
    1
}

/// Classify exactly one slot: walk PGD/PUD/PMD/PTE from the root,
/// re-entering each next-table frame through the live direct-map
/// base. Returns 0 to continue the loop, 1 to stop after a fault.
#[inline(never)]
unsafe extern "C" fn walk_one(index: u32, ctx: *mut c_void) -> u64 {
    let walk = unsafe { &*(ctx as *const WalkCtx) };
    let slot = walk.slot_base.wrapping_add(index as u64);
    let root = walk.root;
    let base = walk.base;
    let mask = walk.mask;
    // Indices derive from the slot's virtual address: the
    // KASLR-slid base moves the upper indices.
    let vaddr = dm_vaddr(base, slot);
    let pgd_addr = root.wrapping_add(dm_index(vaddr, MV_DM_PGD_SHIFT).wrapping_mul(8));
    let Some(pgd) = read_word(pgd_addr) else {
        return fault(slot);
    };
    if !dm_present(pgd) {
        bump(MV_DM_CNT_UNMAPPED as u32);
        return 0;
    }
    let pud_addr = dm_table_addr(base, pgd, mask)
        .wrapping_add(dm_index(vaddr, MV_DM_PUD_SHIFT).wrapping_mul(8));
    let Some(pud) = read_word(pud_addr) else {
        return fault(slot);
    };
    if !dm_present(pud) {
        bump(MV_DM_CNT_UNMAPPED as u32);
        return 0;
    }
    if dm_ps(pud) {
        // 1G leaf: count on the PUD-aligned sighting only, so the
        // 262144 slots under one leaf yield exactly one count;
        // the enc mark covers the same span in base-page slots.
        if slot % MV_DM_PUD_SPAN_SLOTS == 0 {
            bump(MV_DM_CNT_1G as u32);
            if dm_enc_marked(pud, mask) {
                add(MV_DM_CNT_ENC as u32, DM_ENC_SLOTS_1G);
            }
        }
        return 0;
    }
    let pmd_addr = dm_table_addr(base, pud, mask)
        .wrapping_add(dm_index(vaddr, MV_DM_PMD_SHIFT).wrapping_mul(8));
    let Some(pmd) = read_word(pmd_addr) else {
        return fault(slot);
    };
    if !dm_present(pmd) {
        bump(MV_DM_CNT_UNMAPPED as u32);
        return 0;
    }
    if dm_ps(pmd) {
        // 2M leaf: count on the 512-aligned sighting only; the
        // enc mark covers the same span in base-page slots.
        if slot % MV_DM_SLOTS_PER_TABLE == 0 {
            bump(MV_DM_CNT_2M as u32);
            if dm_enc_marked(pmd, mask) {
                add(MV_DM_CNT_ENC as u32, DM_ENC_SLOTS_2M);
            }
        }
        return 0;
    }
    let pte_addr = dm_table_addr(base, pmd, mask)
        .wrapping_add(dm_index(vaddr, MV_DM_PTE_SHIFT).wrapping_mul(8));
    let Some(pte) = read_word(pte_addr) else {
        return fault(slot);
    };
    if !dm_present(pte) {
        bump(MV_DM_CNT_UNMAPPED as u32);
        return 0;
    }
    bump(MV_DM_CNT_4K as u32);
    if dm_enc_marked(pte, mask) {
        add(MV_DM_CNT_ENC as u32, DM_ENC_SLOTS_4K);
    }
    0
}

/// Sweep one chunk: validate the config, run up to 4096 slots through
/// `bpf_loop`, advance the cursor. The skb context carries nothing;
/// every input arrives through the config map.
#[socket_filter]
pub fn mv_dm_traverse(_ctx: SkBuffContext) -> i64 {
    let Some(cfg_ptr) = MV_DM_CONFIG.get_ptr_mut(0) else {
        return -2;
    };
    let cfg = unsafe { &mut *cfg_ptr };
    if cfg.magic != MV_DM_MAGIC || cfg.version != MV_DM_VERSION || cfg.levels != MV_DM_LEVELS {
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
    // Dereference the live base/mask values through the probe:
    // userspace cannot read kernel memory, so the config
    // carries variable addresses, never values.
    let base = match read_word(cfg.base_addr) {
        Some(value) if value != 0 => value,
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
    let remaining = cfg.end - cfg.cursor;
    let n = if remaining > MV_DM_CHUNK_SLOTS {
        MV_DM_CHUNK_SLOTS as u32
    } else {
        remaining as u32
    };
    let mut walk = WalkCtx {
        slot_base: cfg.cursor,
        root: cfg.root,
        base,
        mask,
    };
    let cb: unsafe extern "C" fn(u32, *mut c_void) -> u64 = walk_one;
    let rc = unsafe {
        bpf_loop(
            n,
            cb as *mut c_void,
            &mut walk as *mut WalkCtx as *mut c_void,
            0,
        )
    };
    if rc < 0 || cfg.status == 1 {
        return -1;
    }
    cfg.cursor += n as u64;
    bump(MV_DM_CNT_CALLS as u32);
    if cfg.cursor >= cfg.end { 1 } else { 0 }
}

/// Required panic handler for the freestanding binary. Probe code must never
/// panic; a bug that does stalls the invocation instead of emitting garbage.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
