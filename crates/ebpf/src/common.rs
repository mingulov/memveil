//! SPDX-License-Identifier: GPL-2.0-only
//! Shared BPF-side counter primitives over `core::intrinsics`.
//!
//! The pinned BPF backend exposes only `target_has_atomic_load_store`, so
//! the `AtomicU64` read-modify-write methods do not exist for this target
//! and every counter op goes through these helpers. Ordering follows the
//! established probe pattern: compare-exchange pairs AcqRel success with
//! Acquire failure, and every op whose result is discarded lowers to the
//! non-fetch BPF ATOMIC form. The one exception is `count_fetch_add`,
//! whose consumed result needs BPF CPU v3 (the host build passes
//! `-C target-cpu=v3`). Each channel bin includes this file as
//! `crate::common` next to its own channel module.
//!
//! Every helper is `unsafe fn`: each dereferences a caller-provided raw
//! pointer (map-value slots from `get_ptr_mut`, or the probe context for
//! [`func_arg_cnt`]), and only the caller can vouch for the pointer. All
//! current call sites pass `get_ptr_mut` results, field projections of
//! them, or `ctx.as_ptr()` — but that audit lives at the call sites, not
//! in these signatures, so the unsafety is marked, not assumed.
//!
//! Two rules for every program here, or a newer compiler makes code that
//! the kernels refuse:
//! - a loop has a constant limit; a shorter count is a `break` inside it.
//!   Else the verifier says "invalid read from stack".
//! - a function without `#[inline(always)]` returns at most 8 bytes; more
//!   goes through a pointer argument. Else it says "R2 !read_ok".

use aya_ebpf::maps::Array;
use core::ffi::c_void;

/// Fetching atomic add of `v` to the counter at `ptr`; returns the
/// previous value so callers can detect a wrapping increment.
///
/// Every add site needs wrap detection, so every add goes through this
/// helper; there is deliberately no non-fetch add.
///
/// Needs BPF CPU v3 (see the `target-cpu` flag in the host build): the
/// consumed result cannot lower to the non-fetch `BPF_ADD` form.
///
/// # Safety
///
/// `ptr` must be a live, 8-byte-aligned map-value pointer for the whole
/// program run, as returned by `get_ptr_mut`. Concurrent firings on other
/// CPUs are the reason this is atomic rather than a plain read-add-write.
#[inline(always)]
pub unsafe fn count_fetch_add(ptr: *mut u64, v: u64) -> u64 {
    unsafe {
        core::intrinsics::atomic_xadd::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(
            ptr, v,
        )
    }
}

/// Non-fetch atomic OR of `bits` into the flags word at `ptr`.
///
/// # Safety
///
/// Same contract as [`count_fetch_add`]: a live, aligned map-value pointer.
#[inline(always)]
pub unsafe fn count_or(ptr: *mut u64, bits: u64) {
    // As above, the discarded result selects the non-fetch BPF ATOMIC OR.
    let _ = unsafe {
        core::intrinsics::atomic_or::<u64, u64, { core::intrinsics::AtomicOrdering::AcqRel }>(
            ptr, bits,
        )
    };
}

/// Ordered load of the contended word at `ptr` (claim-slot frame/id).
///
/// The release path must read the slot id BEFORE it clears the frame, and
/// the two touch different words with no data dependence between them, so
/// plain accesses let the compiler emit the clear first — observed in the
/// shipped copy object, where the clear retired one instruction before the
/// id load. That order opens a window: a concurrent claim on another CPU
/// can win the freed slot and store its own id before the release reads,
/// so the release misreads a mismatch, counts a false recovery, and emits
/// a duplicate copy. Volatile pins the compiler order (the BPF backend
/// cannot select atomic load/store, so intrinsics are not an option
/// here); on x86-64, the only supported runtime, TSO closes the hardware
/// window too (the losing outcome is the load-buffering shape TSO
/// forbids). No portable hardware claim is made: like the probe's other
/// plain map sharing, this relies on x86-TSO.
///
/// # Safety
///
/// Same contract as [`count_fetch_add`]: a live, aligned map-value pointer.
#[inline(always)]
pub unsafe fn slot_load(ptr: *const u64) -> u64 {
    unsafe { core::ptr::read_volatile(ptr) }
}

/// Ordered store of `val` to the contended word at `ptr`.
///
/// Pairs with [`slot_load`] (see its ordering rationale): the release
/// frame clear must stay after the slot id read.
///
/// # Safety
///
/// Same contract as [`count_fetch_add`]: a live, aligned map-value pointer.
#[inline(always)]
pub unsafe fn slot_store(ptr: *mut u64, val: u64) {
    unsafe { core::ptr::write_volatile(ptr, val) }
}

/// Old-value compare-and-swap: stores `new` at `ptr` when it currently
/// holds `old`, and returns the previous value in either case.
///
/// # Safety
///
/// Same contract as [`count_fetch_add`]: a live, aligned map-value pointer.
#[inline(always)]
pub unsafe fn count_cas(ptr: *mut u64, old: u64, new: u64) -> u64 {
    unsafe {
        core::intrinsics::atomic_cxchg::<
            u64,
            { core::intrinsics::AtomicOrdering::AcqRel },
            { core::intrinsics::AtomicOrdering::Acquire },
        >(ptr, old, new)
        .0
    }
}

/// The current thread, so that userspace finds the DMA call around a bounce:
/// its number, or the processor for the idle threads, which all have 0.
/// Never recorded.
#[inline(always)]
pub fn mv_thread() -> u32 {
    let thread = aya_ebpf::helpers::bpf_get_current_pid_tgid() as u32;
    if thread != 0 {
        thread
    } else {
        1 << 31 | unsafe { aya_ebpf::helpers::generated::bpf_get_smp_processor_id() }
    }
}

/// Validate a `__data_loc` pair against a dynamic-data floor, the name cap,
/// the read cap, and the available context length. Check order is part of the
/// contract: length faults precede extent faults.
#[inline(always)]
pub fn mv_loc_ok(off: u32, dlen: u32, ctx_len: u32, floor: u32) -> bool {
    if dlen == 0 {
        return false;
    }
    if dlen > memveil_ebpf_common::MV_NAME_MAX as u32 + 1 {
        return false;
    }
    if off < floor {
        return false;
    }
    if off + dlen > memveil_ebpf_common::MV_CTX_READ_CAP as u32 {
        return false;
    }
    if off + dlen > ctx_len {
        return false;
    }
    true
}

/// Live argument count of the traced kernel function for fentry/fexit
/// signature-drift checks. Returns the helper value verbatim; callers
/// compare it against the expected argc and take the unknown-with-reason
/// path on mismatch instead of reading registers.
///
/// # Safety
///
/// `ctx` must be the program's own fentry/fexit context pointer. A wrong
/// pointer fails the probe invocation; it cannot corrupt host memory.
#[inline(always)]
pub unsafe fn func_arg_cnt(ctx: *mut c_void) -> i64 {
    // The generated binding returns `c_long`: 64 bits on every BPF target,
    // so `as i64` is a lossless identity there (and sign-extending, never
    // truncating, on any platform where `c_long` is 32 bits).
    unsafe { aya_ebpf::helpers::generated::bpf_get_func_arg_cnt(ctx) as i64 }
}

/// Return address into the direct caller of the traced function, for a
/// function with two arguments; zero when it cannot be proved. `frames` is
/// what `bpf_get_stack` gave this program. An exit program of the same function
/// has to be attached before this one, see `mv_direct_caller`.
///
/// # Safety
///
/// `ctx` must be the program's own fentry/fexit context pointer.
#[inline(always)]
pub unsafe fn direct_caller<const N: usize>(ctx: *mut c_void, frames: &[u64; N]) -> u64 {
    let func = unsafe { aya_ebpf::helpers::generated::bpf_get_func_ip(ctx) };
    // Behind the two arguments and the slot for the return value.
    let above = unsafe { (ctx as *const u64).add(3) } as *const [u64; 3];
    let above = match unsafe { aya_ebpf::helpers::bpf_probe_read_kernel(above) } {
        Ok(above) => above,
        Err(_) => return 0,
    };
    let (caller, listed) = memveil_ebpf_common::mv_direct_caller(&above, frames, func);
    if caller == 0 || listed != 0 {
        return caller;
    }
    // Nobody else vouches for it: the code before it must call the function.
    let code = caller.wrapping_sub(5) as *const [u8; 5];
    match unsafe { aya_ebpf::helpers::bpf_probe_read_kernel(code) } {
        Ok(code) if memveil_ebpf_common::mv_calls(code, caller, func) => caller,
        _ => 0,
    }
}

/// Mapping identity key the lifecycle and copy objects share: device
/// pointer plus TLB address. It stays in the kernel; only generations
/// cross a ring. All fields are 64-bit, so the key has no padding.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GenKey {
    pub dev: u64,
    pub tlb: u64,
}

const _: () = assert!(core::mem::size_of::<GenKey>() == 16);

/// A generation the copy probe reserved inside a map call, for that
/// map's exit to adopt. `pid` is the reserving task's pid_tgid.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PremapVal {
    pub gen: u64,
    pub pid: u64,
}

const _: () = assert!(core::mem::size_of::<PremapVal>() == 16);

/// Shared map geometry: both objects declare these maps identically, and
/// the loader pins one instance into both.
pub const MV_GEN_TABLE_ENTRIES: u32 = 32768;
/// In-map reservations: live only between a copy and its map's exit.
pub const MV_PREMAP_ENTRIES: u32 = 4096;
/// Generations being unmapped: live only between unmap entry and release.
pub const MV_UNMAPPING_ENTRIES: u32 = 4096;

/// Whether `--one-of` keeps the records of this mapping.
#[inline(always)]
pub fn kept(sample: &Array<u64>, gen: u64) -> bool {
    match sample.get(memveil_ebpf_common::MV_SAMPLE_LIMIT) {
        Some(limit) => memveil_ebpf_common::mv_keep(gen, *limit),
        None => true,
    }
}

/// Count what it left out: the totals are the records and these.
#[inline(always)]
pub fn left_out(sample: &Array<u64>, slot: u32, n: u64) {
    if let Some(count) = sample.get_ptr_mut(slot) {
        unsafe { count_fetch_add(count, n) };
    }
}
