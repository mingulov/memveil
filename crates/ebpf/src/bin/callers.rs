//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil bounce callers object: which code asks for bounce buffers.
//!
//! `mv_bounce_caller` runs at `swiotlb:swiotlb_bounced` beside the attempt
//! program and counts attempts and bytes for each device and call stack. The
//! stack is printed as names once, when it is new. A program of its own: when a kernel
//! refuses it, the recording has all the rest.
#![no_std]
#![no_main]
#![feature(core_intrinsics)]
#![allow(internal_features)]

use aya_ebpf::{
    bindings::BPF_NOEXIST,
    helpers::generated::{bpf_get_stack, bpf_probe_read_kernel_str},
    macros::{map, tracepoint},
    maps::{Array, HashMap, PerCpuArray},
    programs::TracePointContext,
    EbpfContext as _,
};
use memveil_ebpf_common::{
    bound_ctx_off, decode_offsets_table, OffsetsTable, MV_BC_CALLERS, MV_BC_DEVICE_BYTES,
    MV_BC_FRAMES, MV_BC_ROW_BYTES, MV_CTX_READ_CAP, MV_FIXED_MAX,
};

#[path = "../common.rs"]
// Helpers used only by other channels are dead in this bin by design.
#[allow(dead_code)]
mod common;
#[path = "../frames.rs"]
mod frames;
#[path = "../gate.rs"]
mod gate;

use crate::common::{count_fetch_add, mv_loc_ok, slot_load, slot_store};
use crate::frames::{mix, print_frame, FRAME_WORDS};
use crate::gate::gate_open;

const DEVICE_WORDS: usize = MV_BC_DEVICE_BYTES / 8;

/// One device and call stack, innermost frame first.
#[repr(C)]
struct Row {
    attempts: u64,
    bytes: u64,
    /// NUL-terminated name, zero-filled.
    device: [u64; DEVICE_WORDS],
    /// Frames that the kernel gave.
    count: u64,
    /// NUL-terminated text per frame, zero-filled.
    text: [[u64; FRAME_WORDS]; MV_BC_FRAMES],
}

const _: () = assert!(core::mem::size_of::<Row>() == MV_BC_ROW_BYTES);

/// The program never runs twice at once on a CPU.
#[repr(C)]
struct Scratch {
    /// Return addresses; they never leave this map.
    frames: [u64; MV_BC_FRAMES],
    row: Row,
}

#[map(name = "mv_offsets")]
static MV_OFFSETS: Array<OffsetsTable> = Array::with_max_entries(1, 0);

#[map(name = "mv_callers")]
static MV_CALLERS: HashMap<u64, Row> = HashMap::with_max_entries(MV_BC_CALLERS, 0);

/// Attempts and bytes without a row: the table was full, or the kernel gave
/// no stack. Then the calls whose record could not be read.
#[map(name = "mv_callers_rest")]
static MV_CALLERS_REST: Array<u64> = Array::with_max_entries(3, 0);

#[map(name = "mv_callers_new")]
static MV_CALLERS_NEW: PerCpuArray<Scratch> = PerCpuArray::with_max_entries(1, 0);

/// Count the call without a row.
#[inline(always)]
fn rest(size: u64) {
    if let Some(attempts) = MV_CALLERS_REST.get_ptr_mut(0) {
        unsafe { count_fetch_add(attempts, 1) };
    }
    if let Some(bytes) = MV_CALLERS_REST.get_ptr_mut(1) {
        unsafe { count_fetch_add(bytes, size) };
    }
}

/// Count the call in the row of its stack; false when there is none.
#[inline(always)]
fn known(key: &u64, size: u64) -> bool {
    let Some(row) = MV_CALLERS.get_ptr_mut(key) else {
        return false;
    };
    unsafe {
        count_fetch_add(&raw mut (*row).attempts, 1);
        count_fetch_add(&raw mut (*row).bytes, size);
    }
    true
}

/// The size of the request, and the device in `name`; `None` where the
/// attempt program refuses too.
#[inline(always)]
fn requested(ctx: &TracePointContext, name: *mut u64) -> Option<u64> {
    let table = MV_OFFSETS.get_ptr(0)?;
    let table = unsafe { core::slice::from_raw_parts(table.cast::<u8>(), OffsetsTable::LEN) };
    let offsets = decode_offsets_table(table).ok()?;
    let at = bound_ctx_off(offsets.size_off, MV_FIXED_MAX - 8)?;
    let size = unsafe { ctx.read_at::<u64>(at) }.ok()?;
    let at = bound_ctx_off(offsets.loc_off, MV_FIXED_MAX - 4)?;
    let loc = unsafe { ctx.read_at::<u32>(at) }.ok()?;
    let (at, len) = (loc & 0xffff, loc >> 16);
    if !mv_loc_ok(at, len, MV_CTX_READ_CAP as u32, offsets.fixed_end) {
        return None;
    }
    let at = bound_ctx_off(at, MV_CTX_READ_CAP as u32 - 1)?;
    for word in 0..DEVICE_WORDS {
        unsafe { slot_store(name.add(word), 0) };
    }
    let from = unsafe { (ctx.as_ptr() as *const u8).add(at) };
    let room = MV_BC_DEVICE_BYTES as u32;
    let got = unsafe { bpf_probe_read_kernel_str(name as *mut _, room, from as *const _) };
    (got > 0).then_some(size)
}

#[tracepoint(name = "swiotlb_bounced", category = "swiotlb")]
pub fn mv_bounce_caller(ctx: TracePointContext) -> u32 {
    if !gate_open() {
        return 0;
    }
    let Some(scratch) = MV_CALLERS_NEW.get_ptr_mut(0) else {
        return 0;
    };
    let row = unsafe { &raw mut (*scratch).row };
    let device = unsafe { &raw mut (*row).device as *mut u64 };
    let Some(size) = requested(&ctx, device) else {
        if let Some(unread) = MV_CALLERS_REST.get_ptr_mut(2) {
            unsafe { count_fetch_add(unread, 1) };
        }
        return 0;
    };
    let frames = unsafe { &raw mut (*scratch).frames as *mut u64 };
    let room = (8 * MV_BC_FRAMES) as u32;
    let got = unsafe { bpf_get_stack(ctx.as_ptr(), frames as *mut _, room, 0) } as i64;
    if got < 8 {
        rest(size);
        return 0;
    }
    let count = got as u64 / 8;
    let mut key = count;
    for at in 0..MV_BC_FRAMES {
        if at as u64 >= count {
            break;
        }
        key = mix(key, unsafe { slot_load(frames.add(at)) });
    }
    for word in 0..DEVICE_WORDS {
        key = mix(key, unsafe { slot_load(device.add(word)) });
    }
    if known(&key, size) {
        return 0;
    }
    unsafe {
        slot_store(&raw mut (*row).attempts, 0);
        slot_store(&raw mut (*row).bytes, 0);
        slot_store(&raw mut (*row).count, count);
    }
    let text = unsafe { &raw mut (*row).text as *mut u64 };
    for at in 0..MV_BC_FRAMES {
        // Safety: `at` is below the length of both arrays.
        unsafe {
            print_frame(
                frames.add(at),
                text.add(at * FRAME_WORDS),
                (at as u64) < count,
                0,
            )
        };
    }
    // Another CPU may have made the same row.
    let _ = MV_CALLERS.insert(&key, unsafe { &*row }, BPF_NOEXIST as u64);
    if !known(&key, size) {
        rest(size);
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
static MEMVEIL_CHANNEL: [u8; 24] = *b"memveil-channel:callers\0";

/// Required panic handler for the freestanding binary.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
