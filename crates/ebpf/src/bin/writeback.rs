//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil writeback object: how long written data waits in memory.
//!
//! `mv_writeback` runs at `writeback:writeback_single_inode` and counts each
//! write of a file with at least one page, in classes of the time since the
//! kernel's mark of its first change. One row for each backing device, whose name is a
//! disk's number. No record leaves the kernel, and nothing of the file is read.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::generated::{bpf_jiffies64, bpf_probe_read_kernel_str},
    macros::{map, tracepoint},
    maps::{Array, HashMap},
    programs::TracePointContext,
    EbpfContext as _,
};
use memveil_ebpf_common::{
    bound_ctx_off, mv_wb_class, mv_wb_waited, MV_FIXED_MAX, MV_WB_CLASSES, MV_WB_DISKS,
    MV_WB_NAME_BYTES, MV_WB_OFFSETS, MV_WB_ROW_BYTES,
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;
#[path = "../gate.rs"]
mod gate;

use crate::common::{count_cas, count_fetch_add, slot_load};
use crate::gate::gate_open;

type Name = [u64; MV_WB_NAME_BYTES / 8];

/// The writes to one backing device.
#[repr(C)]
struct Row {
    /// The longest wait, in ticks.
    longest: u64,
    classes: [u64; MV_WB_CLASSES],
}

const _: () = assert!(core::mem::size_of::<Row>() == MV_WB_ROW_BYTES);

/// Where the name, the mark of the first change and the written part are in the record.
#[map(name = "mv_wb_offsets")]
static MV_WB_AT: Array<[u64; MV_WB_OFFSETS]> = Array::with_max_entries(1, 0);

#[map(name = "mv_wb_disks")]
static MV_WB_ROWS: HashMap<Name, Row> = HashMap::with_max_entries(MV_WB_DISKS, 0);

/// Slot 0: the writes that found no room for their device. Slot 1 stays zero:
/// a new row starts as its copy.
#[map(name = "mv_wb_rest")]
static MV_WB_REST: Array<Row> = Array::with_max_entries(2, 0);

/// Writes whose record could not be read.
#[map(name = "mv_wb_unread")]
static MV_WB_UNREAD: Array<u64> = Array::with_max_entries(1, 0);

/// Other processors that may raise the longest wait during one try.
const TRIES: usize = 16;

/// Count one write; false when others changed the row all the time.
#[inline(always)]
fn count(row: *mut Row, waited: u64) -> bool {
    let class = mv_wb_class(waited) as u64;
    // Safety: `row` is a value of a map, and `at` is checked against its length.
    unsafe {
        let longest = &raw mut (*row).longest;
        let mut kept = false;
        for _ in 0..TRIES {
            let old = slot_load(longest);
            if old >= waited || count_cas(longest, old, waited) == old {
                kept = true;
                break;
            }
        }
        if !kept {
            return false;
        }
        // Checked here in bytes, as it is used: older verifiers forget a limit
        // from before the loop and the shift.
        let at = core::hint::black_box(class * 8);
        if at > (MV_WB_CLASSES as u64 - 1) * 8 {
            return false;
        }
        let classes = &raw mut (*row).classes as *mut u8;
        count_fetch_add(classes.add(at as usize) as *mut u64, 1);
    }
    true
}

/// The row of this device; the shared one when there is no room.
#[inline(always)]
fn row_of(name: &Name) -> Option<*mut Row> {
    if let Some(row) = MV_WB_ROWS.get_ptr_mut(name) {
        return Some(row);
    }
    let new = MV_WB_REST.get_ptr(1)?;
    // Another processor may have made the same row.
    let _ = MV_WB_ROWS.insert(name, unsafe { &*new }, BPF_NOEXIST as u64);
    match MV_WB_ROWS.get_ptr_mut(name) {
        Some(row) => Some(row),
        None => MV_WB_REST.get_ptr_mut(0),
    }
}

/// `None` when a part of the record cannot be read.
#[inline(always)]
fn counted(ctx: &TracePointContext) -> Option<()> {
    let at = MV_WB_AT.get(0)?;
    // Not a size: some kernels count a large folio as one page.
    let wrote = bound_ctx_off(at[2] as u32, MV_FIXED_MAX - 8)?;
    if unsafe { ctx.read_at::<u64>(wrote) }.ok()? == 0 {
        return Some(());
    }
    let since = bound_ctx_off(at[1] as u32, MV_FIXED_MAX - 8)?;
    let since = unsafe { ctx.read_at::<u64>(since) }.ok()?;
    let waited = mv_wb_waited(unsafe { bpf_jiffies64() }, since)?;
    let from = bound_ctx_off(at[0] as u32, MV_FIXED_MAX - MV_WB_NAME_BYTES as u32)?;
    let from = unsafe { (ctx.as_ptr() as *const u8).add(from) };
    let mut name: Name = [0; MV_WB_NAME_BYTES / 8];
    let room = MV_WB_NAME_BYTES as u32;
    let got = unsafe {
        bpf_probe_read_kernel_str(&raw mut name as *mut _, room, from as *const _)
    };
    if got <= 0 {
        return None;
    }
    count(row_of(&name)?, waited).then_some(())
}

#[tracepoint(name = "writeback_single_inode", category = "writeback")]
pub fn mv_writeback(ctx: TracePointContext) -> u32 {
    if gate_open() && counted(&ctx).is_none() {
        if let Some(unread) = MV_WB_UNREAD.get_ptr_mut(0) {
            unsafe { count_fetch_add(unread, 1) };
        }
    }
    0
}

/// BPF license declaration: the kernel gates GPL-only helpers on it.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";

/// Channel identity marker, as in the other objects.
#[link_section = "memveil_channel"]
#[no_mangle]
static MEMVEIL_CHANNEL: [u8; 26] = *b"memveil-channel:writeback\0";

/// Required panic handler for the freestanding binary.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
