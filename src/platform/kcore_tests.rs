// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::platform::test_support::TestDir;

pub(crate) const BASE: u64 = 0xffff_8880_0000_0000;
const IMAGE: u64 = 0xffff_ffff_8000_0000;
const PHYS_BASE: u64 = 0x20_0000;
pub(crate) const MARK: u64 = 1 << 51;
pub(crate) const TABLE: u64 = 0x63;
/// The file begins with the headers; memory from physical page 0 on follows.
const HEADERS: usize = 4096;
/// Tables, as physical pages.
pub(crate) const ROOT: usize = 16;

/// A guest with 512 pages of memory, all mapped, every 8th of them shared.
pub(crate) struct Guest {
    memory: Vec<u8>,
    pub(crate) note: String,
}

impl Guest {
    pub(crate) fn new() -> Self {
        let mut guest = Self {
            memory: vec![0; 512 * 4096],
            note: format!(
                "OSRELEASE=7.4.0\nSYMBOL(init_top_pgt)={:x}\nNUMBER(sme_mask)={MARK}\n",
                BASE + ROOT as u64 * 4096
            ),
        };
        let at = |shift: u32| (BASE >> shift & 511) as usize;
        for (table, shift) in [(ROOT, 39), (ROOT + 1, 30), (ROOT + 2, 21)] {
            guest.put(
                table * 512 + at(shift),
                (table as u64 + 1) << 12 | TABLE | MARK,
            );
        }
        for page in 0..512 {
            let mark = if page % 8 == 0 { 0 } else { MARK };
            guest.put((ROOT + 3) * 512 + page, (page as u64) << 12 | TABLE | mark);
        }
        guest
    }

    pub(crate) fn put(&mut self, word: usize, value: u64) {
        self.memory[word * 8..word * 8 + 8].copy_from_slice(&value.to_le_bytes());
    }

    /// The file: a note, the image's mapping and the direct map.
    pub(crate) fn file(&self) -> Vec<u8> {
        let mut note = Vec::new();
        for (name, text) in [("CORE", "abcde"), ("VMCOREINFO", self.note.as_str())] {
            let name = [name.as_bytes(), b"\0"].concat();
            for word in [name.len() as u32, text.len() as u32, 0] {
                note.extend(word.to_le_bytes());
            }
            for part in [&name[..], text.as_bytes()] {
                note.extend(part);
                note.resize(note.len().next_multiple_of(4), 0);
            }
        }
        let size = self.memory.len() as u64;
        let mut file = b"\x7fELF\x02\x01".to_vec();
        file.resize(64, 0);
        file[32] = 64;
        file[54] = 56;
        file[56] = 3;
        for (kind, offset, vaddr, paddr, size) in [
            (PT_NOTE, 512, 0, 0, note.len() as u64),
            (PT_LOAD, HEADERS as u64, IMAGE, PHYS_BASE, 4096),
            (PT_LOAD, HEADERS as u64, BASE, 0, size),
        ] {
            file.extend(kind.to_le_bytes());
            file.extend([0; 4]);
            for word in [offset, vaddr, paddr, size, size, 0] {
                file.extend(u64::to_le_bytes(word));
            }
        }
        file.resize(512, 0);
        file.extend(note);
        assert!(file.len() < HEADERS);
        file.resize(HEADERS, 0);
        file.extend(&self.memory);
        file
    }
}

/// The reader over these bytes.
pub(crate) fn open(file: &[u8]) -> Option<Kcore> {
    let dir = TestDir::create("memveil-kcore").expect("mkdtemp");
    let path = format!("{}/kcore", dir.as_str());
    std::fs::write(&path, file).expect("file");
    Kcore::from_file(File::open(&path).expect("opens"))
}

#[test]
fn words_come_only_from_inside_a_segment() {
    let mut guest = Guest::new();
    guest.put(0, 0x1122_3344_5566_7788);
    let core = open(&guest.file()).expect("opens");
    let end = BASE + 512 * 4096;
    assert_eq!(core.read_word(BASE), Some(0x1122_3344_5566_7788));
    assert_eq!(core.read_word(IMAGE), Some(0x1122_3344_5566_7788));
    assert_eq!(core.read_word(end - 8), Some(0));
    for outside in [0, BASE - 8, end - 4, end, IMAGE + 4096, u64::MAX] {
        assert_eq!(core.read_word(outside), None, "{outside:x}");
    }
}

#[test]
fn a_broken_file_is_refused() {
    let good = Guest::new().file();
    for (at, bad) in [(0, 0), (4, 1), (54, 64), (57, 0xff)] {
        let mut file = good.clone();
        file[at] = bad;
        assert!(open(&file).is_none(), "byte {at}");
    }
    assert!(open(&good[..100]).is_none(), "cut in the headers");
    assert!(open(b"").is_none());
    // A note that lies about its length is no note.
    let mut file = good;
    file[512..516].copy_from_slice(&u32::MAX.to_le_bytes());
    assert_eq!(open(&file).expect("opens").root, 0);
}

#[test]
fn a_mark_in_the_sign_bit_is_read() {
    let mut guest = Guest::new();
    guest.note = "NUMBER(sme_mask)=-9223372036854775808\n".to_string();
    assert_eq!(open(&guest.file()).expect("opens").mark, 1 << 63);
}

#[test]
fn a_variable_is_the_kernels_own() {
    let find = |list: &str| address_of("sev_status", list.as_bytes());
    let line = "ffffffff9d300000 D sev_status\n";
    assert_eq!(find(line), Some(0xffff_ffff_9d30_0000));
    let other = "ffffffff9d300000 D other_sev_status\nffffffff9d300000 D sev_status_x\n";
    assert_eq!(find(&format!("{other}{line}")), Some(0xffff_ffff_9d30_0000));
    assert_eq!(find(other), None);
    assert_eq!(find("0000000000000000 D sev_status\n"), None, "hidden");
    assert_eq!(
        find("ffffffffc0000000 d x\t[mod]\nffffffffc0000010 d sev_status\t[mod]\n"),
        None
    );
}
