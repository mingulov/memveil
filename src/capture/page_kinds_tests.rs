// SPDX-License-Identifier: GPL-3.0-or-later
use std::collections::BTreeMap;

use super::*;

fn runs(pieces: &[(u64, u64)]) -> SharedRuns {
    let runs = pieces.iter().map(|&(from, to)| DmRun { from, to });
    SharedRuns {
        runs: runs.collect(),
        more: false,
    }
}

/// The marks at the first and at the second reading, and the second list.
struct Fake {
    marks: [BTreeMap<u64, u64>; 2],
    again: Option<SharedRuns>,
    second: bool,
    closed: bool,
}

impl PageSource for Fake {
    fn marks(&mut self, first: u64, out: &mut [u64]) -> bool {
        let marks = &self.marks[usize::from(self.second)];
        for (i, mark) in out.iter_mut().enumerate() {
            *mark = marks.get(&(first + i as u64)).copied().unwrap_or(0);
        }
        !self.closed
    }
    fn again(&mut self) -> Option<SharedRuns> {
        self.second = true;
        self.again.clone()
    }
}

/// Nothing changes between the two readings.
fn quiet(marks: BTreeMap<u64, u64>, list: &SharedRuns) -> Fake {
    Fake {
        marks: [marks.clone(), marks],
        again: Some(list.clone()),
        second: false,
        closed: false,
    }
}

#[test]
fn each_mark_has_its_kind() {
    let marks = [
        (0, UNMARKED),
        (BUDDY, 0),
        (ANON | LRU, 1),
        (HUGE, 1),
        (KSM, 1),
        (LRU, 2),
        (UPTODATE, 2),
        (UPTODATE | ANON, 1),
        (SLAB, 3),
        (TABLE, 4),
        (RESERVED, 5),
        (OFFLINE, 5),
        (NOPAGE, 5),
        (COMPOUND_HEAD, UNMARKED),
        // A driver's buffer that a process has mapped.
        (1 << 11, UNMARKED),
    ];
    for (mark, kind) in marks {
        assert_eq!(kind_of(mark), kind, "{mark:#x}");
    }
}

#[test]
fn a_page_counts_when_both_readings_agree_and_it_stayed_shared() {
    let list = runs(&[(10, 14), (20, 21), (30, 31)]);
    let old = BTreeMap::from([(10, BUDDY), (11, ANON), (20, SLAB), (30, TABLE)]);
    // Page 12 was given back meanwhile, and page 20 is not in the second list.
    let mut new = old.clone();
    new.insert(12, BUDDY);
    let mut fake = quiet(old, &runs(&[(8, 15), (30, 40)]));
    fake.marks[1] = new;
    let got = page_kinds(6, &list, &mut fake).expect("read");
    assert_eq!(got, [1, 1, 0, 0, 1, 0, 1, 2, 0]);
}

#[test]
fn a_later_page_has_the_kind_of_its_large_page() {
    let mut marks = BTreeMap::from([(512, COMPOUND_HEAD | LRU | ANON), (1032, COMPOUND_HEAD)]);
    marks.extend((513..1024).map(|page| (page, COMPOUND_TAIL)));
    marks.extend((1033..1040).map(|page| (page, COMPOUND_TAIL)));
    let list = runs(&[(1000, 1040)]);
    let got = page_kinds(40, &list, &mut quiet(marks, &list)).expect("read");
    assert_eq!(got, [0, 24, 0, 0, 0, 0, 16, 0, 0]);
}

#[test]
fn what_was_not_looked_at_is_said() {
    // More pieces than the list takes.
    let mut list = runs(&[(1, 3)]);
    list.more = true;
    let got = page_kinds(9, &list, &mut quiet(BTreeMap::new(), &list)).expect("read");
    assert_eq!((got[usize::from(UNMARKED)], got[UNREAD]), (2, 7));
    // A piece of more than 1 GiB.
    let list = runs(&[(0, MAX_PAGES + 5)]);
    let got = page_kinds(MAX_PAGES + 5, &list, &mut quiet(BTreeMap::new(), &list)).expect("read");
    assert_eq!((got[usize::from(UNMARKED)], got[UNREAD]), (MAX_PAGES, 5));
}

#[test]
fn a_doubt_gives_no_kinds() {
    let list = runs(&[(1, 3)]);
    let kinds = |total, change: fn(&mut Fake)| {
        let mut fake = quiet(BTreeMap::new(), &list);
        change(&mut fake);
        page_kinds(total, &list, &mut fake)
    };
    assert!(kinds(2, |_| {}).is_some());
    // The list does not fit the total, cannot be had again, or has no marks.
    assert_eq!(kinds(3, |_| {}), None);
    assert_eq!(kinds(1, |_| {}), None);
    assert_eq!(kinds(2, |fake| fake.again = None), None);
    assert_eq!(kinds(2, |fake| fake.closed = true), None);
}

#[test]
fn no_page_number_is_shown() {
    assert_eq!(
        format!("{:?}", runs(&[(71, 72)])),
        "SharedRuns { more: false, .. }"
    );
}
