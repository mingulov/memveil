// SPDX-License-Identifier: GPL-3.0-or-later
//! The scale of the waits, the kinds of disk, and the probe on a real kernel.

use super::*;
use crate::platform::dm_table::{Layer, tables};
use crate::platform::reader::open_evidence_reader;
use crate::platform::test_support::TestDir;
use crate::platform::trace_offsets::probe_writeback_offsets;
use memveil_ebpf_common::mv_wb_class;

const WINDOW: (u64, u64) = (1_000, 9_000);

fn waits(ticks: &[u64]) -> Waits {
    let mut out = Waits::default();
    for wait in ticks {
        out.pages += 2;
        out.longest = out.longest.max(*wait);
        out.classes[mv_wb_class(*wait)] += 1;
    }
    out
}

#[test]
fn a_share_of_the_writes_waited_at_most_to_the_end_of_its_class() {
    let of = |ticks: &[u64]| (waits(ticks).at_most(5), waits(ticks).at_most(9));
    assert_eq!(of(&[]), (None, None));
    assert_eq!(of(&[0]), (Some(0), Some(0)));
    assert_eq!(of(&[1, 2, 3, 4]), (Some(2), Some(4)));
    // 1000 is in the class from 960 to 1023; the longest wait ends the last one.
    assert_eq!(of(&[1000, 1000, 5000]), (Some(1023), Some(5000)));
    let ten: Vec<u64> = (1..=10).collect();
    assert_eq!(of(&ten), (Some(5), Some(9)));
    // The last class has no end of its own.
    let ages = 1 << 40;
    assert_eq!(of(&[3, ages]), (Some(3), Some(ages)));
}

#[test]
fn a_tick_has_the_length_that_the_kernel_states() {
    for (ns, hz) in [
        (10_000_000, Some(100)),
        (4_000_000, Some(250)),
        (3_333_333, Some(300)),
        (1_000_000, Some(1000)),
        (999_848, Some(1000)),
        (976_563, None),
        (1, None),
        (0, None),
    ] {
        assert_eq!(ticks_per_second(ns), hz, "{ns}");
    }
    assert_eq!(at_most_ms(0, 250), 4);
    assert_eq!(at_most_ms(1023, 250), 4096);
    assert_eq!(at_most_ms(299, 300), 1000);
    assert_eq!(at_most_ms(u64::MAX, 1), u64::MAX);
}

#[test]
fn a_row_of_the_kernel_is_read_as_it_was_written() {
    let mut raw = [0u8; MV_WB_ROW_BYTES];
    raw[0..8].copy_from_slice(&512u64.to_le_bytes());
    raw[8..16].copy_from_slice(&750u64.to_le_bytes());
    let at = 16 + 8 * mv_wb_class(750);
    raw[at..at + 8].copy_from_slice(&1u64.to_le_bytes());
    let got = Waits::decode(&raw);
    assert_eq!((got.pages, got.longest, got.writes()), (512, 750, 1));
    assert_eq!(got.at_most(5), Some(750));
    assert_eq!(got.classes.len(), MV_WB_CLASSES);
}

/// Tables of made-up mappings.
struct Crypt;

impl TableSource for Crypt {
    fn layer(&self, number: &str) -> Layer {
        match number {
            "253:0" => Layer::Encrypts,
            "253:1" => Layer::NullCipher,
            _ => Layer::Unread,
        }
    }
}

fn guest() -> TestDir {
    let dir = TestDir::create("memveil-writeback").expect("mkdtemp");
    let put = |path: String, text: &str| {
        let path = dir.path().join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("write");
    };
    put(
        "meta.txt".to_string(),
        "arch=x86_64\nrelease=7.0.0\neuid=0\n",
    );
    for (number, name) in [
        ("8:0", "sda"),
        ("7:0", "loop0"),
        ("1:0", "ram0"),
        ("253:0", "dm-0"),
        ("253:1", "dm-1"),
        ("253:2", "dm-2"),
    ] {
        put(
            format!("sys/dev/block/{number}/uevent"),
            &format!("DEVNAME={name}\n"),
        );
        put(format!("sys/block/{name}/dev"), &format!("{number}\n"));
        std::fs::create_dir_all(dir.path().join(format!("sys/block/{name}/slaves")))
            .expect("slaves");
        if name.starts_with("dm-") {
            put(
                format!("sys/block/{name}/dm/uuid"),
                &format!("CRYPT-LUKS2-0-{name}\n"),
            );
            put(format!("sys/block/{name}/slaves/sda"), "");
        }
    }
    dir
}

#[test]
fn a_name_is_the_disk_that_has_this_number_now() {
    let dir = guest();
    let reader = open_evidence_reader(dir.as_str()).expect("opens");
    let of = |name: &[u8]| kind_of(&reader, &Crypt, name);
    assert_eq!(of(b"8:0"), NOT_ENCRYPTED);
    assert_eq!(of(b"253:0"), ENCRYPTED);
    // It writes plain text.
    assert_eq!(of(b"253:1"), NOT_ENCRYPTED);
    // Its cipher could not be read.
    assert_eq!(of(b"253:2"), NOT_KNOWN);
    // The file behind it has a row of its own.
    assert_eq!(of(b"7:0"), NOT_ENCRYPTED);
    for other in [
        &b"1:0"[..],
        b"8:16",
        b"0:45",
        b"btrfs-1",
        b"0:50-fuseblk",
        b"(unknown)",
        b"",
        b"8:0/../8:0",
        b"../sda",
        b"8:0\n",
        b"\xff\xfe8:0",
        b"8:",
    ] {
        assert_eq!(of(other), NOT_KNOWN, "{other:?}");
    }
}

fn kinds(name: &[u8]) -> &'static str {
    match name {
        b"253:0" | b"253:1" => ENCRYPTED,
        b"8:0" => NOT_ENCRYPTED,
        _ => NOT_KNOWN,
    }
}

fn shown(sample: &BaselineSample, kind: &str) -> [Option<u64>; 5] {
    [WRITES, PAGES, HALF, NINE_TENTHS, LONGEST].map(|what| count(sample, kind, what))
}

#[test]
fn only_the_sums_of_each_kind_leave_the_probe() {
    let table = WaitTable {
        rows: vec![
            (b"253:0".to_vec(), waits(&[1])),
            (b"253:1".to_vec(), waits(&[3])),
            (b"\xffsecret".to_vec(), waits(&[5])),
        ],
        rest: Waits::default(),
        missed: 0,
        hz: Some(1000),
    };
    let got = sample(&table, kinds, Some(0), WINDOW);
    got.validate().expect("a sample");
    assert_eq!(shown(&got, ENCRYPTED), [2, 4, 2, 4, 4].map(Some));
    // No write has no time, not one of zero.
    let none = [Some(0), Some(0), None, None, None];
    assert_eq!(shown(&got, NOT_ENCRYPTED), none);
    assert_eq!(shown(&got, NOT_KNOWN), [1, 2, 6, 6, 6].map(Some));
    assert_eq!((got.visited, got.returned, got.bounded), (3, 2, false));
    assert_eq!((got.start_ns, got.end_ns), (1_000, 8_999));
    assert!(got.counts.iter().all(|(name, _)| names(name)), "{got:?}");
    assert!(!format!("{got:?}").contains("secret"));
}

#[test]
fn a_full_table_and_an_unknown_tick_are_said() {
    let mut table = WaitTable {
        rows: vec![(b"8:0".to_vec(), waits(&[7]))],
        rest: waits(&[1, 2]),
        missed: 3,
        hz: None,
    };
    let got = sample(&table, kinds, Some(3), WINDOW);
    assert_eq!(
        shown(&got, NOT_ENCRYPTED),
        [Some(1), Some(2), None, None, None]
    );
    assert_eq!(count(&got, NOT_KNOWN, WRITES), Some(2));
    let of = |name: &str| got.counts.iter().find(|(key, _)| key == name).map(|c| c.1);
    assert_eq!((of(PAST_TABLE), of(NOT_COUNTED)), (Some(2), Some(3)));
    assert!(got.bounded);
    // A kernel that does not say what it hid.
    table.missed = 0;
    let got = sample(&table, kinds, None, WINDOW);
    assert!(!got.counts.iter().any(|(name, _)| name == NOT_COUNTED));
    assert_eq!(got.quality[0].loss, None);
}

/// Run one command of the guest.
fn run(args: &[&str]) {
    let done = std::process::Command::new(args[0])
        .args(&args[1..])
        .output()
        .unwrap_or_else(|error| panic!("{args:?}: {error}"));
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(done.status.success(), "{args:?}: {said}");
}

#[test]
#[ignore = "needs root: tools/vm-root-tests runs it"]
fn live_writes_of_a_file_wait_until_sync() {
    use std::io::Write as _;
    use std::os::unix::fs::MetadataExt as _;
    let dir = TestDir::create("memveil-writeback-live").expect("mkdtemp");
    let (memory, disk) = (dir.path().join("memory"), dir.path().join("disk"));
    for at in [&memory, &disk] {
        std::fs::create_dir(at).expect("a folder");
    }
    let (memory, disk) = (memory.to_str().unwrap(), disk.to_str().unwrap());
    run(&["mount", "-t", "tmpfs", "tmpfs", memory]);
    let image = format!("{memory}/image");
    let file = std::fs::File::create(&image).expect("an image");
    file.set_len(64 << 20).expect("its size");
    // No table is written later, on its own.
    let eager = "lazy_itable_init=0,lazy_journal_init=0";
    run(&["mkfs.ext4", "-q", "-F", "-E", eager, &image]);
    run(&["mount", "-o", "loop", &image, disk]);
    let on = std::fs::metadata(disk).expect("the disk").dev();
    let number = format!("{}:{}", libc::major(on), libc::minor(on));
    run(&["sync"]);

    let format =
        std::fs::read("/sys/kernel/tracing/events/writeback/writeback_single_inode/format");
    let offsets = probe_writeback_offsets(&format.expect("its format")).expect("its fields");
    let mut probe = NativeWriteback::default();
    probe.start(offsets).expect("counts");
    let write = |name: &str, durable: bool| {
        let mut file = std::fs::File::create(format!("{disk}/{name}")).expect("a file");
        file.write_all(&vec![7u8; 2 << 20]).expect("written");
        if durable {
            file.sync_all().expect("fsync");
        }
    };
    let own = |probe: &mut NativeWriteback| {
        let table = probe.read().expect("a table");
        assert_eq!((table.missed, table.rest.writes()), (0, 0));
        let row = table
            .rows
            .into_iter()
            .find(|(name, _)| *name == number.as_bytes());
        (row.map(|(_, waits)| waits).unwrap_or_default(), table.hz)
    };
    // Behind a closed gate nothing counts.
    write("before", false);
    run(&["sync"]);
    assert_eq!(own(&mut probe).0.writes(), 0);

    probe.set_gate(true).expect("opens");
    write("durable", true);
    assert_eq!(own(&mut probe).0.writes(), 0, "fsync is not seen here");
    // Its journal is done with, so that only the next file is left.
    run(&["sync"]);
    let (before, _) = own(&mut probe);
    write("waits", false);
    std::thread::sleep(std::time::Duration::from_secs(3));
    run(&["sync"]);
    probe.set_gate(false).expect("closes");
    let (after, hz) = own(&mut probe);
    let hz = hz.expect("the length of a tick");
    assert_eq!(after.writes() - before.writes(), 1, "{before:?} {after:?}");
    assert_eq!(after.pages - before.pages, 512);
    let waited = at_most_ms(after.longest, hz);
    assert!((2000..8000).contains(&waited), "{waited} ms");

    let reader = open_evidence_reader("").expect("the guest");
    let now = tables(&reader);
    assert_eq!(kind_of(&reader, &*now, number.as_bytes()), NOT_ENCRYPTED);
    run(&["umount", disk]);
    run(&["umount", memory]);
}
