// SPDX-License-Identifier: GPL-3.0-or-later
//! Where the shared memory is: the I/O bounce pool, the DMA pools and the
//! kernel image's decrypted section, next to the total of one sweep.
//!
//! The probe finds the pool's range itself and counts the shared pages
//! inside it; only addresses of kernel variables go in, only page counts
//! come out. Each part that could not be measured is absent, never zero.

use super::opened::BusMemory;
use super::page_kinds::{KIND_CLASSES, KINDS_NOT_RECORDED, PageKinds};
use crate::bpf::offsets::resolve_pool_offsets_from_btf;
use crate::platform::btf::{KERNEL_BTF, MAX_KERNEL_BTF_BYTES, known_btf};
use crate::platform::reader::{EvidenceReader, read_evidence};

/// Kernel BTF and its read cap; the live file is about 7 MiB.
/// Bytes of each DMA pool, in debugfs.
const P_DMA_POOLS: [&str; 3] = [
    "/sys/kernel/debug/dma_pools/pool_size_dma",
    "/sys/kernel/debug/dma_pools/pool_size_dma32",
    "/sys/kernel/debug/dma_pools/pool_size_kernel",
];
const PAGE: u64 = 4096;

/// Sample class: shared pages of the bounce pool.
pub const POOL_SHARED_CLASS: &str = "shared-pool-slots";
/// Sample class: all pages of the bounce pool.
pub const POOL_CLASS: &str = "pool-slots";
/// Sample class: pages of the DMA pools, all of them shared.
pub const DMA_POOL_CLASS: &str = "dma-pool-slots";
/// Sample class: shared pages of the kernel image's decrypted section.
pub const IMAGE_CLASS: &str = "image-shared-slots";

/// No split: the kernel uses more than one bounce pool.
pub const MORE_THAN_ONE_POOL: &str = "more-than-one-pool";
/// No split: the kernel's list and its page tables give the pool other pages.
pub const POOL_DIFFERS: &str = "pool-differs";
/// No split: the pool or its range could not be read.
pub const POOL_RANGE_NOT_FOUND: &str = "pool-range-not-found";

/// Not found: the kernel's symbol list has no default pool.
pub(super) const NO_POOL_SYMBOL: &str = "no readable symbol";
/// Not found: kernel BTF is unreadable or has an unknown layout.
pub(super) const NO_POOL_LAYOUT: &str = "its layout in kernel BTF is not usable";
/// Not found: the probe did not accept the range.
pub(super) const NO_POOL_RANGE: &str = "there is none or its range does not hold";

/// Pages of the bounce pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolPages {
    /// Pages without the encryption mark, counted by the sweep.
    pub shared: u64,
    /// All pages.
    pub slots: u64,
}

/// Known places of the shared pages of one sweep.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedPlaces {
    /// The bounce pool, or why it was not counted.
    pub pool: Result<PoolPages, &'static str>,
    /// Pages of the DMA pools, when they were read.
    pub dma_pool_slots: Option<u64>,
    /// Shared pages of the kernel image's decrypted section, when they were read.
    pub image_slots: Option<u64>,
    /// What the VMBus devices of Hyper-V use.
    pub bus: Option<BusMemory>,
    /// Kinds of the shared pages outside the bounce pool.
    pub kinds: PageKinds,
    /// The kernel's own list page by page against the marks in the page tables,
    /// where a guest has both.
    pub against: Option<Against>,
}

/// Shared pages by who says so.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Against {
    /// The kernel's list and the page tables.
    pub both: u64,
    pub only_list: u64,
    pub only_tables: u64,
}

/// Sample classes: shared pages in the kernel's list and marked in the page
/// tables, and those that only one of them has.
pub const AGAINST_CLASSES: [&str; 3] = [
    "listed-and-marked-slots",
    "only-listed-slots",
    "only-marked-slots",
];

impl Against {
    fn classes(&self) -> [(&'static str, Option<u64>); 3] {
        let [both, list, tables] = AGAINST_CLASSES;
        [
            (both, Some(self.both)),
            (list, Some(self.only_list)),
            (tables, Some(self.only_tables)),
        ]
    }
}

impl Default for SharedPlaces {
    /// Nothing measured.
    fn default() -> Self {
        Self {
            pool: Err(POOL_RANGE_NOT_FOUND),
            dma_pool_slots: None,
            image_slots: None,
            bus: None,
            kinds: Err(KINDS_NOT_RECORDED),
            against: None,
        }
    }
}

impl SharedPlaces {
    /// The measured parts as sample classes.
    pub fn classes(&self) -> Vec<(String, u64)> {
        let pool = self.pool.ok();
        let kinds = KIND_CLASSES.iter().zip(self.kinds.unwrap_or_default());
        // A kind that is missing beside the others has no page.
        let kinds = kinds.filter(|(_, slots)| *slots > 0);
        let kinds = kinds.map(|(name, slots)| (name.to_string(), slots));
        let bus = self.bus.iter().flat_map(BusMemory::classes);
        let bus = bus.map(|(name, n)| (name.to_string(), n));
        [
            (POOL_SHARED_CLASS, pool.map(|pool| pool.shared)),
            (POOL_CLASS, pool.map(|pool| pool.slots)),
            (DMA_POOL_CLASS, self.dma_pool_slots),
            (IMAGE_CLASS, self.image_slots),
        ]
        .into_iter()
        .chain(self.against.iter().flat_map(Against::classes))
        .filter_map(|(name, slots)| Some((name.to_string(), slots?)))
        .chain(bus)
        .chain(kinds)
        .collect()
    }
}

/// Kernel addresses of the values that describe the default bounce pool.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolAddresses {
    /// First byte of the pool, a physical address in the kernel.
    pub start: u64,
    /// End of the pool.
    pub end: u64,
    /// Slots of the pool.
    pub slabs: u64,
    /// Head of the pool list, 0 when the kernel has none.
    pub list: u64,
    /// The default pool's place in the list.
    pub node: u64,
}

impl PoolAddresses {
    /// The head of the list as if it were a pool: the one before the first.
    pub(super) fn before_first(self) -> Option<Self> {
        let by = self.list.wrapping_sub(self.node);
        (self.list != 0).then(|| Self {
            start: self.start.wrapping_add(by),
            end: self.end.wrapping_add(by),
            slabs: self.slabs.wrapping_add(by),
            list: self.list,
            node: self.list,
        })
    }
}

/// Shows no address.
impl std::fmt::Debug for PoolAddresses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PoolAddresses")
    }
}

/// What does not change while the kernel runs.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct FixedPlaces {
    /// Where the pool is described, or why that is not known.
    pub pool: Result<PoolAddresses, &'static str>,
    /// Pages of the kernel image's decrypted section, counted from the start
    /// of the image's mapping: first and end.
    pub image: Option<(u64, u64)>,
}

/// Shows no page number: the place of the section is a secret of the kernel.
impl std::fmt::Debug for FixedPlaces {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FixedPlaces")
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// Find the pool's variables and the image section.
pub(super) fn fixed_places(reader: &EvidenceReader, symbols: &PlaceSymbols) -> FixedPlaces {
    let [pool, start, end] = symbols.found;
    FixedPlaces {
        pool: match pool {
            None | Some(0) => Err(NO_POOL_SYMBOL),
            Some(at) => pool_addresses(reader, at).ok_or(NO_POOL_LAYOUT),
        },
        image: image_section(start, end),
    }
}

/// Symbols of the default pool and of the image section.
const PLACE_SYMBOLS: [&str; 3] = [
    "io_tlb_default_mem",
    "__start_bss_decrypted",
    "__end_bss_decrypted",
];

/// The kernel's own symbols found so far; an address of 0 is a hidden one.
#[derive(Clone, Default, PartialEq, Eq)]
pub(super) struct PlaceSymbols {
    found: [Option<u64>; PLACE_SYMBOLS.len()],
    done: bool,
}

/// Shows no address.
impl std::fmt::Debug for PlaceSymbols {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PlaceSymbols")
    }
}

impl PlaceSymbols {
    /// Look at one line of the symbol list; true when no more is needed.
    pub(super) fn see(&mut self, line: &[u8]) -> bool {
        if self.done {
            return true;
        }
        let mut fields = line
            .split(|b| b.is_ascii_whitespace())
            .filter(|field| !field.is_empty());
        let (addr, _kind, name) = (fields.next(), fields.next(), fields.next());
        // Modules come after the kernel and may reuse its names.
        if fields.next().is_some() {
            self.done = true;
            return true;
        }
        if let (Some(addr), Some(name)) = (addr, name)
            && let Some(i) = PLACE_SYMBOLS
                .iter()
                .position(|want| want.as_bytes() == name)
            && self.found[i].is_none()
        {
            let addr = std::str::from_utf8(addr).ok();
            let addr = addr.and_then(|text| u64::from_str_radix(text, 16).ok());
            self.found[i] = Some(addr.unwrap_or(0));
        }
        self.done = !self.found.contains(&None);
        self.done
    }
}

/// Addresses inside the pool's description at `at`.
fn pool_addresses(reader: &EvidenceReader, at: u64) -> Option<PoolAddresses> {
    let btf = known_btf(read_evidence(reader, KERNEL_BTF, MAX_KERNEL_BTF_BYTES).ok()?);
    let offsets = resolve_pool_offsets_from_btf(&btf).ok()?;
    let field = |offset: u32| at.checked_add(u64::from(offset));
    let (list, node) = match offsets.list {
        Some((list, node)) => (field(list)?, field(node)?),
        None => (0, 0),
    };
    Some(PoolAddresses {
        start: field(offsets.start)?,
        end: field(offsets.end)?,
        slabs: field(offsets.nslabs)?,
        list,
        node,
    })
}

/// The section in pages of the image's mapping. The kernel makes the part that
/// it does not use private again at boot; the walk sees which.
fn image_section(start: Option<u64>, end: Option<u64>) -> Option<(u64, u64)> {
    let from = |at: u64| at.checked_sub(memveil_ebpf_common::MV_DM_IMAGE_BASE);
    let (start, end) = (from(start?)?, from(end?)?);
    let whole = start.is_multiple_of(PAGE) && end.is_multiple_of(PAGE);
    (whole && start < end).then_some((start / PAGE, end / PAGE))
}

/// Pages of the three DMA pools together; `None` unless all were read.
pub fn dma_pool_slots(reader: &EvidenceReader) -> Option<u64> {
    let mut slots = 0u64;
    for path in P_DMA_POOLS {
        let text = String::from_utf8(read_evidence(reader, path, 64).ok()?).ok()?;
        let digits = text.trim_end();
        if !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let bytes: u64 = digits.parse().ok()?;
        if !bytes.is_multiple_of(PAGE) {
            return None;
        }
        slots = slots.checked_add(bytes / PAGE)?;
    }
    Some(slots)
}

#[cfg(test)]
#[path = "shared_places_tests.rs"]
mod tests;
