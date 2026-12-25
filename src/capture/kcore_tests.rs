// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::capture::direct_map::{TraversalOutcome, drive_sweep, plan_traversal};
use crate::platform::kcore::tests as file;
use file::{BASE, Guest, MARK, ROOT, TABLE};

fn open(guest: &Guest, ram: &[(u64, u64)]) -> CoreWalk {
    CoreWalk::over(file::open(&guest.file()).expect("a core file"), ram)
}

fn sweep(guest: &Guest) -> TraversalOutcome {
    let core = open(guest, &[(0, 1024)]);
    let mut plan = plan_traversal(0, 512).expect("plan");
    plan.at = core.addresses().expect("addresses");
    let mut go_on = || false;
    drive_sweep(&plan, &mut KcoreProbe::new(&core, &mut go_on), &mut |_| {}).expect("sweep runs")
}

#[test]
fn the_same_walk_counts_the_same_through_the_file() {
    let got = sweep(&Guest::new());
    assert!(got.complete, "{:?}", got.gaps);
    assert_eq!((got.counts.slots_4k, got.counts.marked), (512, 448));
    assert_eq!(got.shared_pages(), Some(64));
}

#[test]
fn a_table_outside_the_file_is_a_gap() {
    let mut guest = Guest::new();
    let at = (BASE >> 21 & 511) as usize;
    guest.put((ROOT + 2) * 512 + at, 600 << 12 | TABLE | MARK);
    let got = sweep(&guest);
    assert!(!got.complete);
    assert_eq!(got.gaps[0].reason, "chunk-read-failed");
}

#[test]
fn a_file_without_the_facts_gives_no_start() {
    let mut guest = Guest::new();
    assert_eq!(open(&guest, &[(4096, 8192)]).addresses(), None);
    guest.note = "OSRELEASE=7.4.0\n".to_string();
    assert_eq!(open(&guest, &[(0, 1024)]).addresses(), None);
}
