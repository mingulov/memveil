// SPDX-License-Identifier: GPL-3.0-or-later
//! Aggregate-budget guard: shared collector startup evaluates the
//! map-set aggregate formula from declared geometry before any
//! loader call, and refuses over budget with zero loader runs.
//!
//! Declared charges come from the frozen per-channel geometry
//! (ringbuf at byte size; array and hash at max entries times
//! key plus value; per-CPU values times the live possible-CPU
//! count) against the 1 GiB ceiling. The guard emits one
//! bounded structured diagnostic line on stderr, synchronously
//! pre-load, only under the explicit diagnostic mode
//! (`MEMVEIL_BUDGET_DIAG=1`); the mode controls only the added
//! diagnostic. Each selected loader emits its own bounded entry
//! marker on the same channel at first allocation through the
//! shared [`enter_loader`] wrapper, so fit timelines order the
//! guard line before one marker per selected loader, and
//! over-budget timelines carry the guard-refusal record with
//! zero markers. Unit tests drive the same calls over a
//! recording sink (the counting seam).

use std::io::Write;

/// 1 GiB aggregate ceiling in bytes.
pub const BUDGET_CEILING_BYTES: u64 = 1073741824;
/// Diagnostic mode variable: exactly `1` enables.
pub const BUDGET_DIAG_ENV: &str = "MEMVEIL_BUDGET_DIAG";
/// Diagnostic mode value.
pub const BUDGET_DIAG_ON: &str = "1";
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
    /// Canonical loader id for the diagnostic line and markers.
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
            BudgetLoader::Dma => 8945996,
            BudgetLoader::Buffers => 9339236,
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

/// Canonical loader order for diagnostics.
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

/// Render one guard diagnostic line (no trailing newline).
pub fn guard_line(verdict: &BudgetVerdict) -> String {
    let loaders = verdict
        .loaders
        .iter()
        .map(|loader| loader.id())
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "budget verdict={} total={} ceiling={} loaders={} cpus={}",
        if verdict.fit { "fit" } else { "over-budget" },
        verdict.total,
        verdict.ceiling,
        loaders,
        verdict.cpus,
    )
}

/// Render one loader entry marker (no trailing newline).
pub fn loader_marker(loader: BudgetLoader) -> String {
    format!("loader-enter id={}", loader.id())
}

/// Emit the guard line to one sink, with a trailing newline.
pub fn emit_guard(sink: &mut dyn Write, verdict: &BudgetVerdict) {
    let _ = writeln!(sink, "{}", guard_line(verdict));
}

/// Emit one loader entry marker to one sink, with a trailing newline.
pub fn emit_marker(sink: &mut dyn Write, loader: BudgetLoader) {
    let _ = writeln!(sink, "{}", loader_marker(loader));
}

/// Enter one loader through the shared wrapper: the entry
/// marker first (diagnostic mode only), then the body. The
/// shipped binary passes the real loader bodies; the
/// test-only harness passes stubs; unit tests pass a
/// recording sink with stub bodies (the counting seam).
pub fn enter_loader<T>(
    loader: BudgetLoader,
    sink: &mut dyn Write,
    diagnostic: bool,
    body: impl FnOnce() -> T,
) -> T {
    if diagnostic {
        emit_marker(sink, loader);
    }
    body()
}

/// True when the diagnostic mode is armed: the variable set to
/// exactly `1`. Any other value, including empty and unset,
/// is off.
pub fn diagnostic_mode() -> bool {
    std::env::var(BUDGET_DIAG_ENV).as_deref() == Ok(BUDGET_DIAG_ON)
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
        assert_eq!(BudgetLoader::Dma.declared_nonpercpu(), 8945996);
        assert_eq!(BudgetLoader::Buffers.declared_nonpercpu(), 9339236);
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
                + 8945996
                + 9339236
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
        assert_eq!(
            guard_line(&verdict),
            "budget verdict=fit total=0 ceiling=1073741824 loaders= cpus=8"
        );
    }

    #[test]
    fn guard_line_renders_exact_fields() {
        let verdict = evaluate_budget(
            &[
                BudgetLoader::Ordinary,
                BudgetLoader::Journal,
                BudgetLoader::Lifetimes,
            ],
            2,
        );
        assert_eq!(
            guard_line(&verdict),
            "budget verdict=fit total=96581308 ceiling=1073741824 \
             loaders=ordinary,journal,lifetimes cpus=2"
        );
        assert_eq!(
            loader_marker(BudgetLoader::Journal),
            "loader-enter id=journal"
        );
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
    fn seam_orders_guard_before_markers() {
        // The counting seam on the same calls the binary
        // uses: guard line first, then one marker per
        // selected loader in canonical order.
        let verdict = evaluate_budget(
            &[
                BudgetLoader::Lifetimes,
                BudgetLoader::Ordinary,
                BudgetLoader::Journal,
            ],
            2,
        );
        let mut sink: Vec<u8> = Vec::new();
        emit_guard(&mut sink, &verdict);
        let mut entered = Vec::new();
        for loader in verdict.loaders.clone() {
            enter_loader(loader, &mut sink, true, || {
                entered.push(loader);
            });
        }
        assert_eq!(
            entered,
            vec![
                BudgetLoader::Ordinary,
                BudgetLoader::Journal,
                BudgetLoader::Lifetimes
            ]
        );
        let text = String::from_utf8(sink).expect("utf-8 timeline");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        assert!(lines[0].starts_with("budget verdict=fit"));
        assert_eq!(lines[1], "loader-enter id=ordinary");
        assert_eq!(lines[2], "loader-enter id=journal");
        assert_eq!(lines[3], "loader-enter id=lifetimes");
    }

    #[test]
    fn diagnostic_off_emits_nothing() {
        let verdict = evaluate_budget(&[BudgetLoader::Ordinary], 2);
        let mut sink: Vec<u8> = Vec::new();
        let mut entered = false;
        enter_loader(BudgetLoader::Ordinary, &mut sink, false, || {
            entered = true;
        });
        assert!(entered);
        assert!(sink.is_empty(), "mode off writes no bytes");
        assert!(verdict.fit);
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
