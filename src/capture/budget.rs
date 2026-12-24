// SPDX-License-Identifier: GPL-3.0-or-later
//! Aggregate-budget guard: collector startup sums the map sizes the
//! selected loaders declare and refuses over 1 GiB before any loader runs.
//!
//! Charges are the frozen map geometry: ring buffers at byte size, arrays
//! and hashes at entries times key plus value, per-CPU values times the
//! possible CPU count.

/// 1 GiB aggregate ceiling in bytes.
pub const BUDGET_CEILING_BYTES: u64 = 1073741824;
/// Refusal code for an over-budget selection.
pub const AGGREGATE_OVER_BUDGET: &str = "aggregate-over-budget";

/// Loaders the guard accounts, in canonical order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetLoader {
    /// Attempt/lifecycle/copy session maps.
    Ordinary,
    /// Conversion-journal maps.
    Journal,
    /// Object-lifetimes maps.
    Lifetimes,
    /// Dma-paths maps.
    Dma,
    /// Shared-buffers maps.
    Buffers,
    /// Direct-map transient sweep maps.
    DirectMap,
    /// Host-GHCB pairing maps.
    HostGhcb,
    /// Host-TDX pairing maps.
    HostTdx,
    /// Host-VMBus tracepoint maps.
    HostVmbus,
}

impl BudgetLoader {
    /// Canonical loader id.
    pub fn id(self) -> &'static str {
        match self {
            BudgetLoader::Ordinary => "ordinary",
            BudgetLoader::Journal => "journal",
            BudgetLoader::Lifetimes => "lifetimes",
            BudgetLoader::Dma => "dma",
            BudgetLoader::Buffers => "buffers",
            BudgetLoader::DirectMap => "direct-map",
            BudgetLoader::HostGhcb => "host-ghcb",
            BudgetLoader::HostTdx => "host-tdx",
            BudgetLoader::HostVmbus => "host-vmbus",
        }
    }

    /// Declared non-per-CPU bytes for one loader.
    pub fn declared_nonpercpu(self) -> u64 {
        match self {
            BudgetLoader::Ordinary => 76439872,
            BudgetLoader::Journal => 8815120,
            BudgetLoader::Lifetimes => 11321628,
            BudgetLoader::Dma => 8946032,
            BudgetLoader::Buffers => 9339284,
            BudgetLoader::DirectMap => 216,
            BudgetLoader::HostGhcb => 9044232,
            BudgetLoader::HostTdx => 9044228,
            BudgetLoader::HostVmbus => 8471496,
        }
    }

    /// Declared per-CPU bytes for one loader.
    pub fn declared_percpu(self) -> u64 {
        match self {
            BudgetLoader::Ordinary => 0,
            BudgetLoader::Journal => 8,
            BudgetLoader::Lifetimes => 2336,
            BudgetLoader::Dma => 8,
            BudgetLoader::Buffers => 8,
            BudgetLoader::DirectMap => 0,
            BudgetLoader::HostGhcb => 16,
            BudgetLoader::HostTdx => 8,
            BudgetLoader::HostVmbus => 8,
        }
    }

    /// Parse one loader id; unknown ids refuse.
    pub fn parse(id: &str) -> Option<BudgetLoader> {
        match id {
            "ordinary" => Some(BudgetLoader::Ordinary),
            "journal" => Some(BudgetLoader::Journal),
            "lifetimes" => Some(BudgetLoader::Lifetimes),
            "dma" => Some(BudgetLoader::Dma),
            "buffers" => Some(BudgetLoader::Buffers),
            "direct-map" => Some(BudgetLoader::DirectMap),
            "host-ghcb" => Some(BudgetLoader::HostGhcb),
            "host-tdx" => Some(BudgetLoader::HostTdx),
            "host-vmbus" => Some(BudgetLoader::HostVmbus),
            _ => None,
        }
    }
}

/// Canonical loader order.
pub const LOADER_ORDER: [BudgetLoader; 9] = [
    BudgetLoader::Ordinary,
    BudgetLoader::Journal,
    BudgetLoader::Lifetimes,
    BudgetLoader::Dma,
    BudgetLoader::Buffers,
    BudgetLoader::DirectMap,
    BudgetLoader::HostGhcb,
    BudgetLoader::HostTdx,
    BudgetLoader::HostVmbus,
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

    #[test]
    fn declared_table_matches_frozen_charges() {
        assert_eq!(BudgetLoader::Ordinary.declared_nonpercpu(), 76439872);
        assert_eq!(BudgetLoader::Journal.declared_nonpercpu(), 8815120);
        assert_eq!(BudgetLoader::Lifetimes.declared_nonpercpu(), 11321628);
        assert_eq!(BudgetLoader::Dma.declared_nonpercpu(), 8946032);
        assert_eq!(BudgetLoader::Buffers.declared_nonpercpu(), 9339284);
        assert_eq!(BudgetLoader::DirectMap.declared_nonpercpu(), 216);
        assert_eq!(BudgetLoader::HostGhcb.declared_nonpercpu(), 9044232);
        assert_eq!(BudgetLoader::HostTdx.declared_nonpercpu(), 9044228);
        assert_eq!(BudgetLoader::HostVmbus.declared_nonpercpu(), 8471496);
        assert_eq!(BudgetLoader::Journal.declared_percpu(), 8);
        assert_eq!(BudgetLoader::Lifetimes.declared_percpu(), 2336);
        assert_eq!(BudgetLoader::Dma.declared_percpu(), 8);
        assert_eq!(BudgetLoader::Buffers.declared_percpu(), 8);
        assert_eq!(BudgetLoader::HostGhcb.declared_percpu(), 16);
        assert_eq!(BudgetLoader::HostTdx.declared_percpu(), 8);
        assert_eq!(BudgetLoader::HostVmbus.declared_percpu(), 8);
        assert_eq!(BUDGET_CEILING_BYTES, 1073741824);
    }

    #[test]
    fn all_loaders_fit_with_headroom() {
        let verdict = evaluate_budget(&LOADER_ORDER, 4096);
        assert!(verdict.fit);
        assert_eq!(
            verdict.total,
            76439872
                + 8815120
                + 11321628
                + 8946032
                + 9339284
                + 216
                + 9044232
                + 9044228
                + 8471496
                + (64 - 8 + 2336) * 4096
        );
        assert_eq!(
            verdict.loaders,
            vec![
                BudgetLoader::Ordinary,
                BudgetLoader::Journal,
                BudgetLoader::Lifetimes,
                BudgetLoader::Dma,
                BudgetLoader::Buffers,
                BudgetLoader::DirectMap,
                BudgetLoader::HostGhcb,
                BudgetLoader::HostTdx,
                BudgetLoader::HostVmbus
            ]
        );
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
        assert_eq!(verdict.total, 76439872 + 11321628 + 2336 * 2);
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
