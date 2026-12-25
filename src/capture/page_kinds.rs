// SPDX-License-Identifier: GPL-3.0-or-later
//! What the shared pages outside the bounce pool are, by the marks that the
//! kernel shows in `/proc/kpageflags`.
//!
//! The probe lists the pages, the marks are read, the probe lists them again,
//! the marks are read again. A page counts for a kind when both readings say
//! the same and it was shared in between. Page numbers stay in memory for
//! this time only; counts come out.

use std::fs::File;
use std::os::unix::fs::FileExt;

use memveil_ebpf_common::DmRun;

const P_PAGE_FLAGS: &str = "/proc/kpageflags";
/// Pages that are looked up at most: 1 GiB, 2 MiB of marks.
const MAX_PAGES: u64 = 1 << 18;
/// Marks read in one call.
const BLOCK: u64 = 512;
/// The largest page that a mark of its first page is looked up for.
const MAX_ORDER: u32 = 18;

// Bits of `include/uapi/linux/kernel-page-flags.h`, and the reserved one.
const UPTODATE: u64 = 1 << 3;
const LRU: u64 = 1 << 5;
const SLAB: u64 = 1 << 7;
const BUDDY: u64 = 1 << 10;
const MAPPED: u64 = 1 << 11;
const ANON: u64 = 1 << 12;
const COMPOUND_HEAD: u64 = 1 << 15;
const COMPOUND_TAIL: u64 = 1 << 16;
const HUGE: u64 = 1 << 17;
const HWPOISON: u64 = 1 << 19;
const NOPAGE: u64 = 1 << 20;
const KSM: u64 = 1 << 21;
const OFFLINE: u64 = 1 << 23;
const ZERO_PAGE: u64 = 1 << 24;
const TABLE: u64 = 1 << 26;
const RESERVED: u64 = 1 << 32;

/// Sample classes, one for each kind of page.
pub const KIND_CLASSES: [&str; 9] = [
    "shared-free-slots",
    "shared-process-slots",
    "shared-cache-slots",
    "shared-slab-slots",
    "shared-table-slots",
    "shared-reserved-slots",
    // No mark: in use by the kernel, or given back a moment ago.
    "shared-unmarked-slots",
    // Another mark in the second reading, or not shared any more.
    "shared-changed-slots",
    // Too many pieces or pages to look at.
    "shared-unread-slots",
];
const UNMARKED: u8 = 6;
const CHANGED: usize = 7;
const UNREAD: usize = 8;

/// Pages by kind in the order of [`KIND_CLASSES`], or why nobody can say.
pub type PageKinds = Result<[u64; KIND_CLASSES.len()], &'static str>;
/// Nobody asked.
pub const KINDS_NOT_RECORDED: &str = "page-kinds-not-recorded";
/// No kinds: `/proc/kpageflags` is missing or cannot be read.
pub const KINDS_NO_MARKS: &str = "no-page-marks";
/// No kinds: no time for the second look, or it had a gap.
pub const KINDS_NOT_TWICE: &str = "pages-not-seen-twice";
/// No kinds: the listed pages are not the counted ones.
pub const KINDS_DIFFER: &str = "page-kinds-do-not-add-up";
/// Before the reason in the evidence, after the name of the reading.
pub(crate) const NO_KINDS: &str = ": no kinds of pages: ";

/// Shared pages in pieces, in order, and whether there were more.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SharedRuns {
    /// The pieces that were kept.
    pub runs: Vec<DmRun>,
    /// There were more pieces than the list takes.
    pub more: bool,
}

impl SharedRuns {
    /// The same without the pages of these ranges.
    pub(super) fn without(mut self, ranges: &[DmRun]) -> Self {
        for range in ranges {
            let cut = |run: DmRun| {
                let before = DmRun {
                    to: run.to.min(range.from),
                    ..run
                };
                let after = DmRun {
                    from: run.from.max(range.to),
                    ..run
                };
                [before, after].into_iter().filter(|run| run.from < run.to)
            };
            self.runs = self.runs.into_iter().flat_map(cut).collect();
        }
        self
    }
}

/// Shows no page number.
impl std::fmt::Debug for SharedRuns {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SharedRuns")
            .field("more", &self.more)
            .finish_non_exhaustive()
    }
}

/// The kind of a page by its marks.
fn kind_of(marks: u64) -> u8 {
    let any = |bits: u64| marks & bits != 0;
    if any(BUDDY) {
        0
    } else if any(SLAB) {
        // Before ANON: Linux 6.12 can show both, from a count in the slab.
        3
    } else if any(ANON | HUGE | KSM) {
        1
    } else if any(LRU | UPTODATE) {
        // A page that was just read in is on no list yet.
        2
    } else if any(TABLE) {
        4
    } else if any(RESERVED | OFFLINE | HWPOISON | NOPAGE | ZERO_PAGE) {
        5
    } else if any(MAPPED) {
        // A driver's buffer that a program has mapped.
        1
    } else {
        UNMARKED
    }
}

/// What is asked about pages.
pub(super) trait PageSource {
    /// The marks of the pages from `first` on; false when they cannot be read.
    fn marks(&mut self, first: u64, out: &mut [u64]) -> bool;
    /// The shared pages, listed once more.
    fn again(&mut self) -> Option<SharedRuns>;
}

/// The kinds of these pages, at most [`MAX_PAGES`]; `None` when the marks
/// cannot be read.
fn kinds(runs: &[DmRun], source: &mut impl PageSource) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut block = [0u64; BLOCK as usize];
    for run in runs {
        let mut page = run.from;
        // The first page of the large page that the last one was in.
        let mut head = None;
        while page < run.to {
            let left = MAX_PAGES - out.len() as u64;
            let count = (run.to - page).min(BLOCK).min(left);
            if count == 0 {
                return Some(out);
            }
            let marks = &mut block[..count as usize];
            if !source.marks(page, marks) {
                return None;
            }
            for (i, mark) in marks.iter().enumerate() {
                let mut kind = kind_of(*mark);
                if mark & COMPOUND_TAIL == 0 {
                    head = Some(*mark);
                } else if kind_of(mark & !MAPPED) == UNMARKED {
                    // Older kernels mark only the first page of a large one.
                    let first = match head {
                        Some(first) => first,
                        None => first_of(page + i as u64, source)?,
                    };
                    head = Some(first);
                    if kind_of(first) != UNMARKED {
                        kind = kind_of(first);
                    }
                }
                out.push(kind);
            }
            page += count;
        }
    }
    Some(out)
}

/// The marks of the first page of the large page that this one is in.
fn first_of(page: u64, source: &mut impl PageSource) -> Option<u64> {
    let mut mark = [0u64];
    for order in 1..=MAX_ORDER {
        let first = page >> order << order;
        if first != page {
            if !source.marks(first, &mut mark) {
                return None;
            }
            if mark[0] & COMPOUND_HEAD != 0 {
                return Some(mark[0]);
            }
        }
    }
    Some(0)
}

/// Pages of each kind among `total` shared pages, in the order of
/// [`KIND_CLASSES`], or why that is in doubt.
pub(super) fn page_kinds(
    total: u64,
    first: &SharedRuns,
    source: &mut impl PageSource,
) -> PageKinds {
    let before = kinds(&first.runs, source).ok_or(KINDS_NO_MARKS)?;
    let still = source.again().ok_or(KINDS_NOT_TWICE)?;
    let after = kinds(&first.runs, source).ok_or(KINDS_NO_MARKS)?;
    let mut out = [0u64; KIND_CLASSES.len()];
    let pages = first.runs.iter().flat_map(|run| run.from..run.to);
    let mut second = still.runs.iter().peekable();
    for (page, (old, new)) in pages.zip(before.iter().zip(&after)) {
        while second.next_if(|run| run.to <= page).is_some() {}
        let shared = second.peek().is_some_and(|run| run.from <= page);
        let kind = if shared && old == new {
            usize::from(*old)
        } else {
            CHANGED
        };
        out[kind] += 1;
    }
    let listed: u64 = first.runs.iter().map(|run| run.to - run.from).sum();
    // Every listed page is one of the total, and a whole list has all.
    let rest = total.checked_sub(listed).ok_or(KINDS_DIFFER)?;
    if rest != 0 && !first.more {
        return Err(KINDS_DIFFER);
    }
    out[UNREAD] = total - before.len() as u64;
    Ok(out)
}

/// The running kernel's marks. The file is there with the right to read it, and
/// on a kernel that has it.
#[derive(Default)]
pub(super) struct LiveMarks(Option<File>);

impl LiveMarks {
    pub(super) fn read(&mut self, first: u64, out: &mut [u64]) -> bool {
        if self.0.is_none() {
            self.0 = File::open(P_PAGE_FLAGS).ok();
        }
        let mut bytes = vec![0u8; out.len() * 8];
        let (Some(file), Some(at)) = (&self.0, first.checked_mul(8)) else {
            return false;
        };
        if file.read_exact_at(&mut bytes, at).is_err() {
            return false;
        }
        for (mark, bytes) in out.iter_mut().zip(bytes.as_chunks().0) {
            *mark = u64::from_le_bytes(*bytes);
        }
        true
    }
}

#[cfg(test)]
#[path = "page_kinds_tests.rs"]
mod tests;
