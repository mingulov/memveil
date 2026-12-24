//! SPDX-License-Identifier: GPL-2.0-only
//! Start gate of one channel object. The loader opens it once every link of
//! the recording exists; until then no program records or counts anything, so
//! all channels of a recording cover the same time.

use aya_ebpf::{macros::map, maps::Array};

/// Slot 0: exactly 1 once the recording started.
#[map(name = "mv_gate")]
static MV_GATE: Array<u64> = Array::with_max_entries(1, 0);

/// True once the loader opened the gate.
#[inline(always)]
pub fn gate_open() -> bool {
    MV_GATE.get(0).is_some_and(|slot| *slot == 1)
}
