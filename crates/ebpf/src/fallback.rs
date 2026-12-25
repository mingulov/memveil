//! SPDX-License-Identifier: GPL-2.0-only
//! A second program for calls whose first one the kernel skipped.
//!
//! The kernel skips a program on a CPU where a preempted task is still inside
//! it. Two programs on the same function share a claim table: the one that
//! records a call leaves a claim, so the other one stays out. The key is the
//! frame of the trampoline, which is one for each running call.

use aya_ebpf::{helpers::bpf_probe_read_kernel, maps::Array};
use core::ffi::c_void;

use crate::common::{count_cas, count_fetch_add, count_or, slot_load, slot_store};

/// Claim-table slot count (one entry per slot).
pub const CLAIM_SLOTS: u32 = 4096;
/// Linear probes per frame when claiming or releasing a slot.
const CLAIM_PROBES: u32 = 8;

/// Counter index: calls the first program left to the second.
const FB_DEFERRED: u32 = 0;
/// Counter index: calls the second program recorded.
const FB_RECOVERED: u32 = 1;
/// Counter index: sticky flag word.
const FB_FLAGS: u32 = 2;
/// Counter index: gate of the second program (open only at exactly 1).
const FB_ARMED: u32 = 3;
/// Counter map length.
pub const FB_LEN: u32 = 4;
/// Sticky bit: a counter wrapped.
pub const FB_FLAG_WRAP: u64 = 1 << 0;
/// Sticky bit: a call was lost to a missing trampoline frame.
pub const FB_FLAG_FRAME_LOST: u64 = 1 << 2;

/// Marks a claim of the second program; it may be taken over.
const SECOND: u64 = 1;

/// One claim-table entry: the owning trampoline frame plus the call id.
#[repr(C)]
pub struct MvClaim {
    frame: u64,
    id: u64,
}

/// Sticky flag bit.
#[inline(always)]
pub fn raise(counters: &Array<u64>, bit: u64) {
    if let Some(slot) = counters.get_ptr_mut(FB_FLAGS) {
        unsafe { count_or(slot, bit) };
    }
}

/// Counts one call; the wrapped value is never trusted.
#[inline(always)]
pub fn count(counters: &Array<u64>, index: u32, wrapped: u64) {
    let Some(slot) = counters.get_ptr_mut(index) else {
        return;
    };
    if unsafe { count_fetch_add(slot, 1) } == u64::MAX {
        raise(counters, wrapped);
    }
}

#[inline(always)]
pub fn deferred(counters: &Array<u64>) {
    count(counters, FB_DEFERRED, FB_FLAG_WRAP);
}

#[inline(always)]
pub fn recovered(counters: &Array<u64>) {
    count(counters, FB_RECOVERED, FB_FLAG_WRAP);
}

/// Armed only while userspace holds the gate at exactly 1.
#[inline(always)]
pub fn armed(counters: &Array<u64>) -> bool {
    counters.get(FB_ARMED).is_some_and(|slot| *slot == 1)
}

/// Trampoline frame address as a scalar (the verifier forbids hashing ctx):
/// the context pointer spills to the stack and is read back as raw bytes.
/// It never leaves the kernel.
#[inline(always)]
pub fn trampoline_frame(ctx: *mut c_void) -> u64 {
    let ptr = ctx;
    unsafe { bpf_probe_read_kernel(&raw const ptr as *const u64).unwrap_or(0) }
}

/// Call id: arguments distinguish successive calls in one frame. A plain XOR
/// collides systematically (addresses and sizes share structure); the
/// splitmix64 finalizer avalanches all three inputs so only birthday
/// collisions remain. The lowest bit is free for [`SECOND`].
#[inline(always)]
pub fn call_id(tlb_addr: u64, size: u64, kdir: i32) -> u64 {
    let dir = kdir as u64;
    let mut x = tlb_addr
        .wrapping_add(size.wrapping_mul(0x9E37_79B9_7F4A_7C15))
        .wrapping_add(dir.wrapping_mul(0xBF58_476D_1CE4_E5B9))
        .wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    (x ^ (x >> 31)) & !SECOND
}

/// The id under which the second program claims a call.
#[inline(always)]
pub fn by_second(id: u64) -> u64 {
    id | SECOND
}

#[inline(always)]
fn claim_index(frame: u64, i: u32) -> u32 {
    (((frame >> 4) as u32) ^ ((frame >> 16) as u32)).wrapping_add(i) & (CLAIM_SLOTS - 1)
}

/// Claims frame's slot for id; false when every probed slot is busy.
#[inline(always)]
pub fn claim(table: &Array<MvClaim>, frame: u64, id: u64) -> bool {
    // A slot holding this frame is stale: live frames are unique.
    for i in 0..CLAIM_PROBES {
        let Some(slot) = table.get_ptr_mut(claim_index(frame, i)) else {
            return false;
        };
        if unsafe { (*slot).frame } == frame {
            unsafe {
                (*slot).id = id;
            }
            return true;
        }
    }
    for i in 0..CLAIM_PROBES {
        let Some(slot) = table.get_ptr_mut(claim_index(frame, i)) else {
            return false;
        };
        let held = unsafe { slot_load(&raw const (*slot).frame) };
        // Claims of the second program stay behind: they are free to take.
        if (held == 0 || unsafe { slot_load(&raw const (*slot).id) } & SECOND != 0)
            && unsafe { count_cas(&raw mut (*slot).frame, held, frame) } == held
        {
            unsafe {
                (*slot).id = id;
            }
            return true;
        }
    }
    false
}

/// Releases frame's slot; true when it held id.
///
/// The id read stays strictly before the frame clear (ordered volatile
/// accesses, not plain ones): the clear-then-read emission order the compiler chose
/// for plain accesses lets a concurrent claim on another CPU win the freed
/// slot mid-release, so the release would read the replacement id, count a
/// false recovery, and emit a duplicate record.
#[inline(always)]
pub fn release(table: &Array<MvClaim>, frame: u64, id: u64) -> bool {
    for i in 0..CLAIM_PROBES {
        // Unreadable table: never record twice.
        let Some(slot) = table.get_ptr_mut(claim_index(frame, i)) else {
            return true;
        };
        if unsafe { slot_load(&raw const (*slot).frame) } == frame {
            let mine = unsafe { slot_load(&raw const (*slot).id) } == id;
            unsafe {
                slot_store(&raw mut (*slot).frame, 0);
            }
            return mine;
        }
    }
    false
}
