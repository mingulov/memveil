// SPDX-License-Identifier: GPL-3.0-or-later
//! Capture pipeline: collector state machine over a kernel source.

pub mod block_facts;
pub mod budget;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod buffer_ledger;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod buffers;
pub(crate) mod child;
pub mod collector;
pub mod correlation;
pub mod direct_map;
pub mod dma;
pub mod dma_ledger;
pub mod exposure_census;
pub mod exposure_context_scan;
pub mod exposure_records;
pub(crate) mod guest_facts;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod host;
pub mod journal_admission;
pub mod journal_callers;
pub mod journal_capture;
pub mod journal_exercise;
pub mod journal_kernel;
pub mod kernel;
pub mod lifecycle;
pub mod lifetime_resolver;
pub mod lifetimes;
pub mod live;
pub mod liveness;
pub mod loadcheck;
pub mod loss_check;
pub mod mapping_scan;
pub mod normalize;
pub(crate) mod page_ledger;
pub mod pools;
pub mod reader;
pub mod run;
pub mod shared_places;
pub(crate) mod sharer;
pub mod stop;
pub mod swap_activity;
pub mod tee;
pub(crate) mod workload;
pub mod writer;

/// Test-only little-endian u32 reader shared by the wire
/// corpus differentials (normalize, lifecycle).
#[cfg(test)]
pub(crate) fn read_u32_le(blob: &[u8], pos: usize) -> u32 {
    u32::from_le_bytes(blob[pos..pos + 4].try_into().unwrap())
}
