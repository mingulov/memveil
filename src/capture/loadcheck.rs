// SPDX-License-Identifier: GPL-3.0-or-later
//! Load the objects as `record` does, without a hook, and say what the kernel
//! did not take.

use crate::bpf::{AttachSpec, KernelNo, Session, SessionError};
use crate::platform::hooks::{ATTEMPT, COPY, LIFECYCLE, specs};

/// One object: loaded, or why not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadResult {
    /// Object kind label.
    pub object: String,
    /// `loaded`, `failed`, or `skipped`.
    pub state: String,
    /// Errno name; empty unless the kernel refused.
    pub errno: String,
    /// The code of a failure.
    pub code: &'static str,
    /// One line about the failure.
    pub detail: String,
    /// The end of the verifier log.
    pub lines: Vec<String>,
}

impl Default for LoadResult {
    fn default() -> Self {
        Self {
            object: String::new(),
            state: "skipped".to_string(),
            errno: String::new(),
            code: KernelNo::default().code(),
            detail: String::new(),
            lines: Vec::new(),
        }
    }
}

impl LoadResult {
    fn failed(&mut self, error: SessionError) {
        self.state = "failed".to_string();
        self.detail = error.to_string();
        if let SessionError::Kernel(no) = error {
            self.errno = no.errno_name();
            self.code = no.code();
            self.lines = no.log;
        }
    }
}

/// One object to load: its channel kind and its bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LoadTarget {
    /// Channel kind: `attempt`, `lifecycle`, or `copy`.
    pub kind: String,
    /// Object bytes.
    pub elf: Vec<u8>,
    /// Where the check of the kernel found the hooks; empty: as in the table.
    pub sites: Vec<AttachSpec>,
}

/// The programs of one object and their places.
fn specs_for(target: &LoadTarget) -> Vec<AttachSpec> {
    if !target.sites.is_empty() {
        return target.sites.clone();
    }
    specs(match target.kind.as_str() {
        "lifecycle" => LIFECYCLE.hooks,
        "copy" => COPY.hooks,
        _ => ATTEMPT.hooks,
    })
}

/// Ring name for a load kind; an unknown kind is refused as an unknown ring.
fn ring_for_kind(kind: &str) -> &str {
    match kind {
        "attempt" => "mv_attempts",
        "lifecycle" => "mv_lifecycle",
        "copy" => "mv_copies",
        _ => kind,
    }
}

/// Load the maps and the programs of every object. All stay loaded until the
/// last one is, for `record` needs their memory at the same time.
pub fn load_check(objects: &[LoadTarget]) -> Vec<LoadResult> {
    let mut held = Vec::new();
    let mut out = Vec::new();
    for target in objects {
        let mut result = LoadResult {
            object: target.kind.clone(),
            state: "loaded".to_string(),
            ..LoadResult::default()
        };
        let loaded =
            Session::open(&target.elf, ring_for_kind(&target.kind)).and_then(|mut open| {
                let done = open
                    .load()
                    .and_then(|()| open.load_programs(&specs_for(target)));
                held.push(open);
                done
            });
        if let Err(error) = loaded {
            result.failed(error);
        }
        out.push(result);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{LoadTarget, load_check};
    use crate::platform::runtime::object;
    use crate::platform::test_support::repo_root;

    fn attempt_target() -> LoadTarget {
        let elf = object::ATTEMPT.to_vec();
        LoadTarget {
            kind: "attempt".to_string(),
            elf,
            sites: Vec::new(),
        }
    }

    #[test]
    fn check_eperm_unprivileged() {
        assert_ne!(unsafe { libc::geteuid() }, 0, "run this as a normal user");
        let results = load_check(&[attempt_target()]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert_eq!(results[0].errno, "EPERM");
    }

    #[test]
    fn check_garbage_elf_fails_open() {
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf: vec![0x7F, b'E', b'L', b'F', 9, 9, 9, 9],
            sites: Vec::new(),
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert!(results[0].detail.contains("not a 64-bit object"));
        assert!(results[0].lines.is_empty());
    }

    /// File range of the named section, via the ELF section table.
    fn section_range(elf: &[u8], want: &str) -> (usize, usize) {
        let shoff = u64::from_le_bytes(elf[0x28..0x30].try_into().expect("shoff")) as usize;
        let shentsize = u16::from_le_bytes(elf[0x3a..0x3c].try_into().expect("shentsize")) as usize;
        let shnum = u16::from_le_bytes(elf[0x3c..0x3e].try_into().expect("shnum")) as usize;
        let shstrndx = u16::from_le_bytes(elf[0x3e..0x40].try_into().expect("shstrndx")) as usize;
        let shstr = shoff + shstrndx * shentsize;
        let str_off =
            u64::from_le_bytes(elf[shstr + 24..shstr + 32].try_into().expect("str")) as usize;
        let str_len =
            u64::from_le_bytes(elf[shstr + 32..shstr + 40].try_into().expect("len")) as usize;
        let strtab = &elf[str_off..str_off + str_len];
        for index in 0..shnum {
            let header = shoff + index * shentsize;
            let name_off =
                u32::from_le_bytes(elf[header..header + 4].try_into().expect("name")) as usize;
            let tail = &strtab[name_off..];
            let end = tail.iter().position(|byte| *byte == 0).unwrap_or(0);
            if &tail[..end] == want.as_bytes() {
                let off = u64::from_le_bytes(elf[header + 24..header + 32].try_into().expect("off"))
                    as usize;
                let len = u64::from_le_bytes(elf[header + 32..header + 40].try_into().expect("len"))
                    as usize;
                return (off, len);
            }
        }
        panic!("no {want} section");
    }

    /// Size of one BTF type record at `at`: 12 header bytes plus the
    /// kind's trailing array.
    fn btf_type_len(elf: &[u8], at: usize) -> usize {
        let info = u32::from_le_bytes(elf[at + 4..at + 8].try_into().expect("info"));
        let kind = (info >> 24) & 31;
        let vlen = (info & 0xFFFF) as usize;
        12 + match kind {
            1 | 14 | 17 => 4,
            3 => 12,
            4 | 6 | 15 | 16 => vlen * 12,
            5 => vlen * 8,
            13 => vlen * 8,
            19 => vlen * 16,
            _ => 0,
        }
    }

    /// `ok.o` with every 8 MiB BTF array length widened to 2 GiB:
    /// sections and programs untouched, the ring declaration
    /// oversized. Returns the patched bytes plus the patched count.
    fn oversize_ring_elf() -> (Vec<u8>, usize) {
        let path = repo_root().join("tests/fixtures/elf/ok.o");
        let mut elf = std::fs::read(&path).expect("read ok.o fixture");
        let (off, _) = section_range(&elf, ".BTF");
        let magic = u16::from_le_bytes(elf[off..off + 2].try_into().expect("magic"));
        assert_eq!(magic, 0xEB9F, "BTF magic");
        let hdr = u32::from_le_bytes(elf[off + 4..off + 8].try_into().expect("hdr")) as usize;
        let type_off =
            u32::from_le_bytes(elf[off + 8..off + 12].try_into().expect("toff")) as usize;
        let type_len =
            u32::from_le_bytes(elf[off + 12..off + 16].try_into().expect("tlen")) as usize;
        let mut patched = 0;
        let mut at = off + hdr + type_off;
        let end = at + type_len;
        while at + 12 <= end {
            let info = u32::from_le_bytes(elf[at + 4..at + 8].try_into().expect("info"));
            if (info >> 24) & 31 == 3 {
                let len_at = at + 20;
                let len = u32::from_le_bytes(elf[len_at..len_at + 4].try_into().expect("nelems"));
                if len == 8_388_608 {
                    elf[len_at..len_at + 4].copy_from_slice(&2_147_483_648u32.to_le_bytes());
                    patched += 1;
                }
            }
            at += btf_type_len(&elf, at);
        }
        (elf, patched)
    }

    #[test]
    fn check_oversize_ring_refused_before_load() {
        // A real object whose only sin is a 2 GiB ring declaration:
        // it is refused by name before any system call.
        let (elf, patched) = oversize_ring_elf();
        assert!(patched >= 1, "must widen at least the ring array");
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf,
            sites: Vec::new(),
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert!(
            results[0].detail.contains("mv_attempts"),
            "refusal must name the ring, got: {}",
            results[0].detail
        );
        assert_eq!(results[0].errno, "");
        assert!(results[0].lines.is_empty());
    }

    #[test]
    fn check_drifted_table_refused_before_load() {
        // badmap.o opens (right sections) but declares mv_counts
        // with 7 entries: refused by name on every privilege.
        let elf = crate::platform::test_support::elf_fixture("badmap.o");
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf,
            sites: Vec::new(),
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert!(
            results[0].detail.contains("mv_counts"),
            "refusal must name the table, got: {}",
            results[0].detail
        );
        assert_eq!(results[0].errno, "");
        assert!(results[0].lines.is_empty());
    }

    /// File range of the first section whose name starts with the
    /// prefix.
    fn section_range_prefix(elf: &[u8], prefix: &str) -> (usize, usize) {
        let shoff = u64::from_le_bytes(elf[0x28..0x30].try_into().expect("shoff")) as usize;
        let shentsize = u16::from_le_bytes(elf[0x3a..0x3c].try_into().expect("shentsize")) as usize;
        let shnum = u16::from_le_bytes(elf[0x3c..0x3e].try_into().expect("shnum")) as usize;
        let shstrndx = u16::from_le_bytes(elf[0x3e..0x40].try_into().expect("shstrndx")) as usize;
        let shstr = shoff + shstrndx * shentsize;
        let str_off =
            u64::from_le_bytes(elf[shstr + 24..shstr + 32].try_into().expect("str")) as usize;
        let str_len =
            u64::from_le_bytes(elf[shstr + 32..shstr + 40].try_into().expect("len")) as usize;
        let strtab = &elf[str_off..str_off + str_len];
        for index in 0..shnum {
            let header = shoff + index * shentsize;
            let name_off =
                u32::from_le_bytes(elf[header..header + 4].try_into().expect("name")) as usize;
            let tail = &strtab[name_off..];
            let end = tail.iter().position(|byte| *byte == 0).unwrap_or(0);
            if tail[..end].starts_with(prefix.as_bytes()) {
                let off = u64::from_le_bytes(elf[header + 24..header + 32].try_into().expect("off"))
                    as usize;
                let len = u64::from_le_bytes(elf[header + 32..header + 40].try_into().expect("len"))
                    as usize;
                return (off, len);
            }
        }
        panic!("no {prefix} section");
    }

    /// Embedded attempt object with its first instruction replaced
    /// by `ja +32767` (a jump out of range): sections, maps, and
    /// programs untouched, so every geometry gate passes and only
    /// the verifier refuses.
    fn verifier_rejected_attempt_elf() -> Vec<u8> {
        let path = env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH");
        let mut elf = std::fs::read(path).expect("read attempt ELF");
        let (off, len) = section_range_prefix(&elf, "tracepoint/");
        assert!(len >= 8, "program section must hold one instruction");
        elf[off..off + 8].copy_from_slice(&[0x05, 0x00, 0xFF, 0x7F, 0x00, 0x00, 0x00, 0x00]);
        elf
    }

    #[test]
    #[ignore = "needs root: tools/vm-root-tests runs it"]
    fn check_verifier_rejected_control() {
        // The load-check runs the verifier: a geometry-clean object
        // whose program jumps out of range fails with the verifier
        // errno plus a bounded tail — never `loaded`, never a bare
        // geometry refusal. Needs root: only privilege reaches the
        // verifier.
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf: verifier_rejected_attempt_elf(),
            sites: Vec::new(),
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert_eq!(
            (results[0].errno.as_str(), results[0].code),
            ("EINVAL", "verifier-rejected")
        );
        assert!(
            !results[0].lines.is_empty() && results[0].lines.len() <= 4,
            "the end of the log: {:?}",
            results[0].lines
        );
        assert_eq!(
            results[0].detail,
            "the kernel refused to load the program for swiotlb:swiotlb_bounced: \
             Invalid argument (os error 22)"
        );
    }

    #[test]
    fn check_smaller_ring_reaches_past_precheck() {
        // The shipped object with a 4 MiB ring: smaller than the
        // frozen 8 MiB, so the pre-check admits it. Unprivileged runs
        // then fail at the map syscall (EPERM); root
        // loads it outright.
        let mut target = attempt_target();
        let (off, len) = section_range(&target.elf, "maps");
        let ring = 8_388_608u32.to_le_bytes();
        let at = target.elf[off..off + len]
            .windows(4)
            .position(|word| word == ring)
            .expect("ring size");
        target.elf[off + at..off + at + 4].copy_from_slice(&4_194_304u32.to_le_bytes());
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        if unsafe { libc::geteuid() } == 0 {
            assert_eq!(results[0].state, "loaded");
        } else {
            assert_eq!(results[0].state, "failed");
            assert_eq!(results[0].errno, "EPERM");
        }
    }

    /// Minimal attempt-channel ELF that passes the open-time
    /// section check but fails the loader's parse: the
    /// tracepoint section's data range lies beyond EOF, which
    /// the open check never reads but Aya's eager section walk
    /// rejects. Fails like a relocation error: no errno, no
    /// verifier text.
    fn unparseable_attempt_elf() -> Vec<u8> {
        let mut elf = vec![0u8; 280];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little-endian
        elf[6] = 1; // version
        elf[18..20].copy_from_slice(&247u16.to_le_bytes()); // BPF
        elf[0x28..0x30].copy_from_slice(&64u64.to_le_bytes()); // shoff
        elf[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes()); // shentsize
        elf[0x3c..0x3e].copy_from_slice(&3u16.to_le_bytes()); // shnum
        elf[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes()); // shstrndx
        // Section 1: the name table at offset 256.
        elf[128..132].copy_from_slice(&1u32.to_le_bytes()); // sh_name
        elf[132..136].copy_from_slice(&3u32.to_le_bytes()); // STRTAB
        elf[152..160].copy_from_slice(&256u64.to_le_bytes()); // sh_offset
        elf[160..168].copy_from_slice(&24u64.to_le_bytes()); // sh_size
        // Section 2: the tracepoint program, data beyond EOF.
        elf[192..196].copy_from_slice(&11u32.to_le_bytes()); // sh_name
        elf[196..200].copy_from_slice(&1u32.to_le_bytes()); // PROGBITS
        elf[216..224].copy_from_slice(&0x1_0000u64.to_le_bytes()); // sh_offset
        elf[224..232].copy_from_slice(&64u64.to_le_bytes()); // sh_size
        // Name table: "" / ".shstrtab" / "tracepoint/x".
        elf[256..280].copy_from_slice(b"\0.shstrtab\0tracepoint/x\0");
        elf
    }

    #[test]
    fn check_unparseable_object_keeps_the_cause() {
        // The loader cannot parse it: its own words, no error of the kernel.
        let elf = unparseable_attempt_elf();
        let target = LoadTarget {
            kind: "attempt".to_string(),
            elf,
            sites: Vec::new(),
        };
        let results = load_check(&[target]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].state, "failed");
        assert_eq!(results[0].errno, "");
        assert!(results[0].lines.is_empty());
        assert!(
            results[0].detail.contains("error parsing"),
            "the verdict must keep the structural cause, got: {}",
            results[0].detail
        );
    }
}
