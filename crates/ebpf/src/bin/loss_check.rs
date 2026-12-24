//! SPDX-License-Identifier: GPL-2.0-only
//! MemVeil attempt-loss check object: does this kernel count a skipped probe
//! program? Loaded and closed before a capture window.
//!
//! `mv_loss_trigger` (on `signal:signal_generate`) fires once for the
//! thread userspace names and copies one byte of its own map with
//! `bpf_probe_read_kernel`. The copy calls `copy_from_kernel_nofault` while
//! the trigger still runs, so the kernel skips `mv_loss_victim`, a kprobe
//! there: both run through `trace_call_bpf`, which lets one program run per
//! CPU. Kernels that count such skips raise the victim's
//! `recursion_misses`; others leave it at zero. The victim notes if it ran
//! during the trigger (not skipped). Nothing outside the map is read.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{bpf_get_current_pid_tgid, bpf_probe_read_kernel_buf},
    macros::{kprobe, map, tracepoint},
    maps::Array,
    programs::{ProbeContext, TracePointContext},
};

// Slots: tid (userspace); fired, read result and the in-trigger flag
// (trigger); ran nested (victim). Slot 1 is unused.
const TID: u32 = 0;
const FIRED: u32 = 2;
const READ: u32 = 3;
const ACTIVE: u32 = 4;
const NESTED: u32 = 5;

#[map]
static MV_LOSS_STATE: Array<u64> = Array::with_max_entries(6, 0);

#[inline(always)]
fn slot(index: u32) -> Option<*mut u64> {
    MV_LOSS_STATE.get_ptr_mut(index)
}

fn current_tid() -> u64 {
    bpf_get_current_pid_tgid() & 0xffff_ffff
}

/// Copy one byte of the map, once, on the target thread.
#[tracepoint]
pub fn mv_loss_trigger(_ctx: TracePointContext) -> u32 {
    let (Some(tid), Some(fired), Some(read), Some(active)) =
        (slot(TID), slot(FIRED), slot(READ), slot(ACTIVE))
    else {
        return 0;
    };
    // SAFETY: map value pointers from successful lookups.
    unsafe {
        if *tid == 0 || *tid != current_tid() || *fired != 0 {
            return 0;
        }
        *fired = 1;
        let mut byte = [0u8; 1];
        *active = 1;
        let result = bpf_probe_read_kernel_buf(tid as *const u8, &mut byte);
        *active = 0;
        *read = match result {
            Ok(()) => 0,
            Err(code) => code as i64 as u64,
        };
    }
    0
}

/// Notes if it ran inside the trigger; its skip counter is the answer.
#[kprobe]
pub fn mv_loss_victim(_ctx: ProbeContext) -> u32 {
    let (Some(tid), Some(active), Some(nested)) = (slot(TID), slot(ACTIVE), slot(NESTED)) else {
        return 0;
    };
    // SAFETY: map value pointers from successful lookups.
    unsafe {
        if *tid != 0 && *tid == current_tid() && *active != 0 {
            *nested = 1;
        }
    }
    0
}

/// BPF license declaration: the kernel gates GPL-only helpers on it.
#[link_section = "license"]
#[no_mangle]
static LICENSE: [u8; 4] = *b"GPL\0";

/// Channel identity marker read by packaging (`memveil-channel:<name>`).
#[link_section = "memveil_channel"]
#[no_mangle]
static MEMVEIL_CHANNEL: [u8; 27] = *b"memveil-channel:loss-check\0";

/// Required panic handler for the freestanding binary.
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
