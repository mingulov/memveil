//! SPDX-License-Identifier: GPL-2.0-only
//! Prints the frames of a call stack as names. Addresses stay in the probe.

use aya_ebpf::helpers::generated::bpf_snprintf;
use memveil_ebpf_common::MV_LT_FRAME_BYTES;

use crate::common::{slot_load, slot_store};

/// Words of the text of one frame.
pub const FRAME_WORDS: usize = MV_LT_FRAME_BYTES / 8;

/// Prints one address as a symbol and its module, without offset.
#[link_section = ".rodata"]
#[no_mangle]
static MV_SYMBOL: [u8; 4] = *b"%ps\0";

/// Mix one word into a hash.
#[inline(always)]
pub fn mix(hash: u64, word: u64) -> u64 {
    let hash = (hash ^ word).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    hash ^ (hash >> 32)
}

/// Print one frame, or leave it empty, and mix its text into `hash`.
///
/// # Safety
///
/// `frame` and `text` must point into a map value: one address, and
/// `FRAME_WORDS` words.
#[inline(always)]
pub unsafe fn print_frame(frame: *mut u64, text: *mut u64, given: bool, mut hash: u64) -> u64 {
    for word in 0..FRAME_WORDS {
        unsafe { slot_store(text.add(word), 0) };
    }
    if given {
        // A return address can be the start of the next function.
        let address = unsafe { slot_load(frame) };
        unsafe { slot_store(frame, address.wrapping_sub(1)) };
        let _ = unsafe {
            bpf_snprintf(
                text as *mut _,
                MV_LT_FRAME_BYTES as u32,
                MV_SYMBOL.as_ptr() as *const _,
                frame,
                8,
            )
        };
    }
    for word in 0..FRAME_WORDS {
        hash = mix(hash, unsafe { slot_load(text.add(word)) });
    }
    hash
}
