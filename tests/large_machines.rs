// SPDX-License-Identifier: GPL-3.0-or-later
//! A machine with 4096 CPUs and thousands of address ranges is read in full,
//! and a file past a bound is refused, never cut. The files are made up.

use std::fmt::Write;
use std::path::PathBuf;

use memveil::capture::direct_map::resolve_inputs;
use memveil::capture::mapping_scan::{read_inputs, scan};
use memveil::platform::evidence::detect_environment;
use memveil::platform::reader::{EvidenceReader, open_evidence_reader};

/// A scratch evidence tree, removed on drop.
struct Tree(PathBuf);

impl Tree {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("memveil-large-{name}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("proc")).expect("scratch");
        let tree = Self(root);
        tree.write("meta.txt", "arch=x86_64\nrelease=7.0.0\neuid=0\n");
        tree.write(
            "proc/kallsyms",
            "ffffffff82000000 D init_top_pgt\nffffffff82001000 D page_offset_base\n\
             ffffffff82002000 D sme_me_mask\n",
        );
        tree
    }

    fn write(&self, path: &str, text: &str) {
        std::fs::write(self.0.join(path), text).expect("write");
    }

    fn reader(&self) -> EvidenceReader {
        open_evidence_reader(self.0.to_str().expect("utf-8")).expect("tree opens")
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const CPUS: usize = 4096;

/// One block of `/proc/cpuinfo`; `filler` stands for the long lines.
fn cpu(n: usize, filler: usize) -> String {
    let more = "avx512_vbmi2 ".repeat(filler);
    format!(
        "processor\t: {n}\nvendor_id\t: AuthenticAMD\ncpu family\t: 25\n\
         flags\t\t: fpu pse sev sev_snp {more}\npower management:\n\n"
    )
}

fn cpuinfo() -> String {
    (0..CPUS).map(|n| cpu(n, 250)).collect()
}

const RAM_RANGES: u64 = 4096;
const DEVICE_LINES: u64 = 60_000;

/// RAM ranges of one page each, then PCI ranges.
fn iomem() -> String {
    let mut text = String::new();
    for n in 0..RAM_RANGES {
        let start = 0x10_0000 + n * 0x2000;
        writeln!(text, "{start:012x}-{:012x} : System RAM", start + 0xfff).expect("line");
    }
    for n in 0..DEVICE_LINES {
        let start = 0x80_0000_0000 + n * 0x1000;
        writeln!(
            text,
            "  {start:012x}-{:012x} : PCI Bus 0000:00",
            start + 0xfff
        )
        .expect("line");
    }
    text
}

fn cpu_signal(tree: &Tree) -> String {
    let env = detect_environment(&tree.reader());
    env.guest
        .signals
        .into_iter()
        .find(|s| s.starts_with("cpu-flags:"))
        .expect("a cpu-flags signal")
}

#[test]
fn a_cpuinfo_of_4096_cpus_is_read() {
    let tree = Tree::new("cpuinfo");
    let text = cpuinfo();
    assert!(text.len() > 12 << 20, "{}", text.len());
    tree.write("proc/cpuinfo", &text);
    tree.write("proc/iomem", "00100000-3fffffff : System RAM\n");
    assert_eq!(cpu_signal(&tree), "cpu-flags:ok:sev+sev_snp");
    let inputs = resolve_inputs(&tree.reader()).expect("inputs resolve");
    assert_eq!(inputs.levels, 4);
}

#[test]
fn an_iomem_of_a_large_machine_is_read_whole() {
    let tree = Tree::new("iomem");
    let text = iomem();
    assert!(text.len() > 2 << 20, "{}", text.len());
    tree.write("proc/iomem", &text);
    tree.write("proc/cpuinfo", "flags\t\t: fpu pse\n");

    let inputs = resolve_inputs(&tree.reader()).expect("inputs resolve");
    assert_eq!(inputs.ram.len() as u64, RAM_RANGES);
    let last = 0x10_0000 + (RAM_RANGES - 1) * 0x2000;
    assert_eq!(inputs.ram_min_slot, 0x10_0000 / 4096);
    assert_eq!(inputs.ram_max_slot, last / 4096 + 1);

    let found = scan(&read_inputs(&tree.reader()), "cap-1").expect("scan");
    assert!(found.iomem_read);
    assert_eq!(found.visited, RAM_RANGES + DEVICE_LINES);
    // The inventory keeps 4096 entries and counts the rest as left out.
    assert_eq!((found.counts.0, found.bounded), (4096, true));
    assert_eq!(found.refused, DEVICE_LINES - 4096);
}

#[test]
fn a_file_past_its_bound_is_refused_and_not_cut() {
    let tree = Tree::new("over");
    // The first CPU alone is past the bound, so it never ends.
    tree.write("proc/cpuinfo", &cpu(0, 100_000));
    tree.write("proc/iomem", "00100000-3fffffff : System RAM\n");
    assert_eq!(cpu_signal(&tree), "cpu-flags:read-error");
    let refused = resolve_inputs(&tree.reader()).expect_err("cpuinfo over the bound");
    assert_eq!(refused.detail, "direct-map-census: cpuinfo unreadable");

    tree.write("proc/cpuinfo", "flags\t\t: fpu pse\n");
    let line = "00100000-001fffff : System RAM\n";
    tree.write("proc/iomem", &line.repeat((16 << 20) / line.len() + 1));
    let refused = resolve_inputs(&tree.reader()).expect_err("iomem over the bound");
    assert_eq!(refused.detail, "direct-map-census: iomem unreadable");
    let found = scan(&read_inputs(&tree.reader()), "cap-1").expect("scan");
    assert!(!found.iomem_read);
    assert_eq!(found.residual, "quarantined");
    assert_eq!((found.visited, found.returned), (0, 0));
}
