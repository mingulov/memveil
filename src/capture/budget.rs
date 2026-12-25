// SPDX-License-Identifier: GPL-3.0-or-later
//! Aggregate-budget guard: collector startup sums the map sizes the
//! selected loaders declare and refuses over 1 GiB before any loader runs.
//!
//! Charges are the frozen map geometry: ring buffers at byte size, arrays
//! and hashes at entries times key plus value, per-CPU values times the
//! possible CPU count.

use crate::bpf::Channel;
use crate::bpf::maps::{MAPPING_ROOM, expected_maps, map_bytes, shared_identity_maps};
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_CENSUS, CAP_COPY_ACTUAL, CAP_DMA_PATHS,
    CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES, CAP_WRITEBACK_DELAY,
};

/// 1 GiB aggregate ceiling in bytes.
pub const BUDGET_CEILING_BYTES: u64 = 1073741824;
/// Refusal code for an over-budget selection.
pub const AGGREGATE_OVER_BUDGET: &str = "aggregate-over-budget";

/// One entry of a kernel hash table with a key of 16 and a value of 8 bytes.
const MAPPING_ENTRY_BYTES: i64 = 80;
/// Room that the recorder needs besides its maps (measured: 30 to 40 MiB).
const PROCESS_BYTES: u64 = 40 << 20;

/// Bytes that a recording of these sources needs in its memory group, with
/// room for this many open mappings.
pub fn memory_needed(caps: &[String], mappings: u32) -> u64 {
    let wants = |id: &str| caps.iter().any(|cap| cap == id);
    let mut maps: i64 = [
        (CAP_ATTEMPT_TRACE, Channel::Attempt),
        (CAP_MAPPING_LIFECYCLE, Channel::Lifecycle),
        (CAP_COPY_ACTUAL, Channel::Copy),
    ]
    .into_iter()
    .filter(|(id, _)| wants(id))
    .map(|(_, channel)| map_bytes(&expected_maps(channel)))
    .sum();
    // Lifecycle and copy share one instance of the identity maps.
    if wants(CAP_MAPPING_LIFECYCLE) && wants(CAP_COPY_ACTUAL) {
        maps -= map_bytes(&shared_identity_maps());
    }
    if wants(CAP_MAPPING_LIFECYCLE) || wants(CAP_COPY_ACTUAL) {
        maps += i64::from(mappings - MAPPING_ROOM.start()) * MAPPING_ENTRY_BYTES;
    }
    let others = [
        (CAP_BOUNCE_CALLERS, BudgetLoader::Callers),
        (CAP_OBJECT_LIFETIMES, BudgetLoader::Lifetimes),
        (CAP_DMA_PATHS, BudgetLoader::Dma),
        (CAP_WRITEBACK_DELAY, BudgetLoader::Writeback),
        (CAP_CENSUS, BudgetLoader::DirectMap),
    ];
    let others = others.into_iter().filter(|(id, _)| wants(id));
    PROCESS_BYTES
        + maps.unsigned_abs()
        + others
            .map(|(_, loader)| loader.declared_nonpercpu())
            .sum::<u64>()
}

/// Loaders the guard accounts, in canonical order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetLoader {
    /// Attempt/lifecycle/copy session maps.
    Ordinary,
    /// The table of the bounce callers.
    Callers,
    /// Object-lifetimes maps.
    Lifetimes,
    /// Dma-paths maps.
    Dma,
    /// The classes of the time before written data goes to a disk.
    Writeback,
    /// Direct-map transient sweep maps.
    DirectMap,
}

impl BudgetLoader {
    /// Canonical loader id.
    pub fn id(self) -> &'static str {
        match self {
            BudgetLoader::Ordinary => "ordinary",
            BudgetLoader::Callers => "callers",
            BudgetLoader::Lifetimes => "lifetimes",
            BudgetLoader::Dma => "dma",
            BudgetLoader::Writeback => "writeback",
            BudgetLoader::DirectMap => "direct-map",
        }
    }

    /// Declared non-per-CPU bytes for one loader.
    pub fn declared_nonpercpu(self) -> u64 {
        match self {
            BudgetLoader::Ordinary => 76505736,
            BudgetLoader::Callers => 2195536,
            BudgetLoader::Lifetimes => 11321668,
            BudgetLoader::Dma => 10256752,
            BudgetLoader::Writeback => 505676,
            BudgetLoader::DirectMap => 82176,
        }
    }

    /// Declared per-CPU bytes for one loader.
    pub fn declared_percpu(self) -> u64 {
        match self {
            BudgetLoader::Ordinary => 0,
            BudgetLoader::Callers => 2264,
            BudgetLoader::Lifetimes => 4664,
            BudgetLoader::Dma => 8,
            BudgetLoader::Writeback => 0,
            BudgetLoader::DirectMap => 0,
        }
    }

    /// Parse one loader id; unknown ids refuse.
    pub fn parse(id: &str) -> Option<BudgetLoader> {
        match id {
            "ordinary" => Some(BudgetLoader::Ordinary),
            "callers" => Some(BudgetLoader::Callers),
            "lifetimes" => Some(BudgetLoader::Lifetimes),
            "dma" => Some(BudgetLoader::Dma),
            "writeback" => Some(BudgetLoader::Writeback),
            "direct-map" => Some(BudgetLoader::DirectMap),
            _ => None,
        }
    }
}

/// Canonical loader order.
pub const LOADER_ORDER: [BudgetLoader; 6] = [
    BudgetLoader::Ordinary,
    BudgetLoader::Callers,
    BudgetLoader::Lifetimes,
    BudgetLoader::Dma,
    BudgetLoader::Writeback,
    BudgetLoader::DirectMap,
];

/// One evaluated budget verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetVerdict {
    /// Summed declared bytes for the selected set.
    pub total: u64,
    /// Ceiling the total was judged against.
    pub ceiling: u64,
    /// Selected loaders in canonical order.
    pub loaders: Vec<BudgetLoader>,
    /// Possible-CPU count the per-CPU charges scaled by.
    pub cpus: u64,
    /// True when the total fits the ceiling.
    pub fit: bool,
}

/// Evaluate the aggregate formula for one selection.
///
/// Charges sum saturating (overflow can only refuse); an empty
/// selection totals zero and fits.
pub fn evaluate_budget(selected: &[BudgetLoader], cpus: u64) -> BudgetVerdict {
    let mut loaders: Vec<BudgetLoader> = selected.to_vec();
    loaders.sort_by_key(|loader| LOADER_ORDER.iter().position(|slot| slot == loader));
    loaders.dedup();
    let mut total = 0u64;
    for loader in &loaders {
        total = total.saturating_add(loader.declared_nonpercpu());
        total = total.saturating_add(loader.declared_percpu().saturating_mul(cpus));
    }
    BudgetVerdict {
        fit: total <= BUDGET_CEILING_BYTES,
        total,
        ceiling: BUDGET_CEILING_BYTES,
        loaders,
        cpus,
    }
}

/// Parse one `possible`/`online` CPU list (`0-3,8-11`) into a count.
fn parse_cpu_list(text: &str) -> Option<u64> {
    let mut count = 0u64;
    let mut any = false;
    for part in text.trim().split(',') {
        let part = part.trim();
        if part.is_empty() {
            return None;
        }
        any = true;
        if let Some((lo, hi)) = part.split_once('-') {
            let lo: u64 = lo.trim().parse().ok()?;
            let hi: u64 = hi.trim().parse().ok()?;
            if hi < lo {
                return None;
            }
            count = count.saturating_add(hi - lo + 1);
        } else {
            let _: u64 = part.parse().ok()?;
            count = count.saturating_add(1);
        }
    }
    if !any {
        return None;
    }
    Some(count)
}

/// Live possible-CPU count: sysfs `possible`, else
/// `kernel_max + 1`, else 1. Every value is printed on the
/// diagnostic line, so independent recomputation always
/// agrees with the judged bound.
pub fn possible_cpus() -> u64 {
    if let Ok(text) = std::fs::read_to_string("/sys/devices/system/cpu/possible")
        && let Some(count) = parse_cpu_list(&text)
        && count > 0
    {
        return count;
    }
    if let Ok(text) = std::fs::read_to_string("/sys/devices/system/cpu/kernel_max")
        && let Ok(max) = text.trim().parse::<u64>()
    {
        return max.saturating_add(1).max(1);
    }
    1
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORDINARY: u64 = 76505736;

    #[test]
    fn a_large_pool_needs_a_larger_table() {
        use crate::bpf::maps::mapping_room;
        assert_eq!(mapping_room(None), 32768);
        assert_eq!(mapping_room(Some(16384)), 32768);
        assert_eq!(mapping_room(Some(524_288)), 524_288);
        assert_eq!(mapping_room(Some(u64::MAX)), 1 << 20);
        let caps = |cap: &str| vec![cap.to_string()];
        let needs = |cap: &str, room| memory_needed(&caps(cap), room);
        let more = needs(CAP_MAPPING_LIFECYCLE, 1 << 20) - needs(CAP_MAPPING_LIFECYCLE, 32768);
        assert_eq!(more, ((1 << 20) - 32768) * 80);
        assert_eq!(
            needs(CAP_ATTEMPT_TRACE, 1 << 20),
            needs(CAP_ATTEMPT_TRACE, 32768)
        );
    }

    #[test]
    fn declared_table_matches_frozen_charges() {
        assert_eq!(BudgetLoader::Ordinary.declared_nonpercpu(), ORDINARY);
        assert_eq!(BudgetLoader::Lifetimes.declared_nonpercpu(), 11321668);
        assert_eq!(BudgetLoader::Dma.declared_nonpercpu(), 10256752);
        assert_eq!(BudgetLoader::DirectMap.declared_nonpercpu(), 82176);
        assert_eq!(BudgetLoader::Lifetimes.declared_percpu(), 4664);
        // Offsets, gate, rows and the calls without one; then the row being made.
        let row = memveil_ebpf_common::MV_BC_ROW_BYTES as u64;
        let rows = memveil_ebpf_common::MV_BC_CALLERS as u64 * (8 + row);
        let callers = BudgetLoader::Callers;
        assert_eq!(callers.declared_nonpercpu(), 28 + 12 + rows + 36 + 4);
        assert_eq!(callers.declared_percpu(), 16 * 8 + row);
        assert_eq!(BudgetLoader::Dma.declared_percpu(), 8);
        // Offsets, gate, rows, the two rows of no device and the unread writes.
        let row = memveil_ebpf_common::MV_WB_ROW_BYTES as u64;
        let rows = u64::from(memveil_ebpf_common::MV_WB_DISKS) * (32 + row);
        let writeback = BudgetLoader::Writeback;
        let whole = 28 + 12 + rows + 2 * (4 + row) + 12;
        assert_eq!(writeback.declared_nonpercpu(), whole);
        assert_eq!(BUDGET_CEILING_BYTES, 1073741824);
    }

    #[test]
    fn all_loaders_fit_with_headroom() {
        let verdict = evaluate_budget(&LOADER_ORDER, 4096);
        assert!(verdict.fit);
        assert_eq!(
            verdict.total,
            ORDINARY + 2195536 + 11321668 + 10256752 + 505676 + 82176 + (8 + 4664 + 2264) * 4096
        );
        assert_eq!(verdict.loaders, LOADER_ORDER);
    }

    #[test]
    fn selection_orders_canonically_and_dedups() {
        let verdict = evaluate_budget(
            &[
                BudgetLoader::Lifetimes,
                BudgetLoader::Ordinary,
                BudgetLoader::Lifetimes,
            ],
            2,
        );
        assert_eq!(
            verdict.loaders,
            vec![BudgetLoader::Ordinary, BudgetLoader::Lifetimes]
        );
        assert_eq!(verdict.total, ORDINARY + 11321668 + 4664 * 2);
        assert!(verdict.fit);
    }

    #[test]
    fn empty_selection_totals_zero_and_fits() {
        let verdict = evaluate_budget(&[], 8);
        assert!(verdict.fit);
        assert_eq!(verdict.total, 0);
    }

    #[test]
    fn cpu_lists_parse_ranges() {
        assert_eq!(parse_cpu_list("0-7\n"), Some(8));
        assert_eq!(parse_cpu_list("0-3,8-11"), Some(8));
        assert_eq!(parse_cpu_list("0"), Some(1));
        assert_eq!(parse_cpu_list(""), None);
        assert_eq!(parse_cpu_list("7-0"), None);
        assert_eq!(parse_cpu_list("bogus"), None);
    }

    #[test]
    fn unknown_loader_ids_refuse() {
        assert_eq!(
            BudgetLoader::parse("ordinary"),
            Some(BudgetLoader::Ordinary)
        );
        assert_eq!(
            BudgetLoader::parse("direct-map"),
            Some(BudgetLoader::DirectMap)
        );
        assert_eq!(BudgetLoader::parse("bogus"), None);
        assert_eq!(BudgetLoader::parse(""), None);
    }
}
