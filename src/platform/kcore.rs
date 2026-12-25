// SPDX-License-Identifier: GPL-3.0-or-later
//! `/proc/kcore`: kernel memory as a file made for crash tools.
//!
//! Its note names the page-table root and the mark of encrypted pages. Only
//! words that the caller asks for are read, 8 bytes at a time.

use std::fs::File;
use std::io::BufRead;
use std::os::unix::fs::FileExt;

const P_KCORE: &str = "/proc/kcore";
/// Limits of what is read before the walk.
const MAX_SEGMENTS: usize = 4096;
const MAX_NOTES: u64 = 1 << 20;
const PT_LOAD: u32 = 1;
const PT_NOTE: u32 = 4;

/// One piece of kernel memory in the file.
struct Segment {
    vaddr: u64,
    paddr: u64,
    size: u64,
    offset: u64,
}

/// The open file and what its headers say. No `Debug`: it holds addresses.
pub(crate) struct Kcore {
    file: File,
    segments: Vec<Segment>,
    /// The page-table root and the mark, 0 when the note has them not.
    pub(crate) root: u64,
    pub(crate) mark: u64,
}

fn word(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}

fn half(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// The text of the note `VMCOREINFO`.
fn crash_note(notes: &[u8]) -> Option<String> {
    let mut at = 0usize;
    loop {
        let name_len = half(notes, at)? as usize;
        let len = half(notes, at + 4)? as usize;
        let name = at + 12;
        let body = name.checked_add(name_len.checked_next_multiple_of(4)?)?;
        let end = body.checked_add(len)?;
        if notes.get(name..name.checked_add(name_len)?)? == b"VMCOREINFO\0" {
            return Some(String::from_utf8_lossy(notes.get(body..end)?).into_owned());
        }
        at = body.checked_add(len.checked_next_multiple_of(4)?)?;
    }
}

impl Kcore {
    /// The file of the running kernel; `None` without the right to read it,
    /// under lockdown, and on a kernel without it.
    pub(crate) fn open() -> Option<Self> {
        Self::from_file(File::open(P_KCORE).ok()?)
    }

    pub(crate) fn from_file(file: File) -> Option<Self> {
        let mut head = [0u8; 64];
        file.read_exact_at(&mut head, 0).ok()?;
        let size = usize::from(u16::from_le_bytes([head[54], head[55]]));
        let count = usize::from(u16::from_le_bytes([head[56], head[57]]));
        // ELF64, little-endian.
        if head[..6] != *b"\x7fELF\x02\x01" || size != 56 || count > MAX_SEGMENTS {
            return None;
        }
        let mut table = vec![0u8; size * count];
        file.read_exact_at(&mut table, word(&head, 32)?).ok()?;
        let mut core = Self {
            file,
            segments: Vec::new(),
            root: 0,
            mark: 0,
        };
        for entry in table.chunks_exact(size) {
            let (kind, offset, bytes) = (half(entry, 0)?, word(entry, 8)?, word(entry, 32)?);
            if kind == PT_LOAD {
                core.segments.push(Segment {
                    vaddr: word(entry, 16)?,
                    paddr: word(entry, 24)?,
                    size: word(entry, 40)?,
                    offset,
                });
            } else if kind == PT_NOTE && bytes <= MAX_NOTES {
                let mut notes = vec![0u8; bytes as usize];
                core.file.read_exact_at(&mut notes, offset).ok()?;
                core.read_note(&crash_note(&notes).unwrap_or_default());
            }
        }
        Some(core)
    }

    fn read_note(&mut self, text: &str) {
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("SYMBOL(init_top_pgt)=") {
                self.root = u64::from_str_radix(value, 16).unwrap_or(0);
            } else if let Some(value) = line.strip_prefix("NUMBER(sme_mask)=") {
                // Printed as a signed number.
                self.mark = value.parse::<i64>().map_or(0, i64::cast_unsigned);
            }
        }
    }

    /// The 8 bytes at a kernel address. The kernel gives zeros for memory that
    /// it may not touch, such as a broken page; no page table is in one.
    pub(crate) fn read_word(&self, addr: u64) -> Option<u64> {
        let end = addr.checked_add(8)?;
        let part = self
            .segments
            .iter()
            .find(|s| s.vaddr <= addr && end <= s.vaddr.saturating_add(s.size))?;
        let mut bytes = [0u8; 8];
        let at = part.offset.checked_add(addr - part.vaddr)?;
        self.file.read_exact_at(&mut bytes, at).ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    /// Start of the direct map. `ram` are the page ranges of the machine's
    /// memory: each of them lies as far from its place in the direct map as
    /// the others.
    pub(crate) fn direct_map(&self, ram: &[(u64, u64)]) -> Option<u64> {
        let bases = self.segments.iter().filter_map(|s| {
            let page = s.paddr >> 12;
            let inside = ram.iter().any(|(from, to)| (*from..*to).contains(&page));
            inside.then(|| s.vaddr.wrapping_sub(s.paddr))
        });
        // The kernel image is RAM too, but its mapping is the topmost one.
        bases.min()
    }
}

/// The value of a variable of the running kernel; `None` without root.
pub(crate) fn live_variable(name: &str) -> Option<u64> {
    let list = File::open("/proc/kallsyms").ok()?;
    let at = address_of(name, std::io::BufReader::new(list))?;
    Kcore::open()?.read_word(at)
}

/// Address of a variable of the kernel itself in its list of symbols.
fn address_of(name: &str, list: impl BufRead) -> Option<u64> {
    for line in list.split(b'\n') {
        let line = line.ok()?;
        // Modules come after the kernel and may reuse its names.
        if line.ends_with(b"]") {
            return None;
        }
        let Some(rest) = line.strip_suffix(name.as_bytes()) else {
            continue;
        };
        if let Some(address) = rest.get(..16).filter(|_| rest.len() == 19) {
            let address = u64::from_str_radix(std::str::from_utf8(address).ok()?, 16);
            return address.ok().filter(|at| *at != 0);
        }
    }
    None
}

#[cfg(test)]
#[path = "kcore_tests.rs"]
pub(crate) mod tests;
