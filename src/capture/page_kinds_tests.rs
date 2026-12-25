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
        // Linux 6.12 counts slabs where the marks of a process are.
        (SLAB | ANON, 3),
        (SLAB | ANON | KSM, 3),
        (TABLE, 4),
        (RESERVED, 5),
        (OFFLINE, 5),
        (NOPAGE, 5),
        (COMPOUND_HEAD, UNMARKED),
        // A driver's buffer that a process has mapped.
        (MAPPED, 1),
        (MAPPED | UPTODATE, 2),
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
fn a_mapped_later_page_has_the_kind_of_the_first_one() {
    let mapped = COMPOUND_TAIL | MAPPED;
    let mut marks = BTreeMap::from([(512, COMPOUND_HEAD | LRU), (1024, COMPOUND_HEAD)]);
    marks.extend((513..1024).map(|page| (page, mapped)));
    marks.extend([(1025, mapped), (1026, COMPOUND_TAIL)]);
    let list = runs(&[(1000, 1027)]);
    let got = page_kinds(27, &list, &mut quiet(marks, &list)).expect("read");
    // A large buffer of a driver, one page of it mapped.
    assert_eq!(got, [0, 1, 24, 0, 0, 0, 2, 0, 0]);
}

#[test]
fn a_large_page_is_looked_up_once() {
    struct Count(Fake, u32);
    impl PageSource for Count {
        fn marks(&mut self, first: u64, out: &mut [u64]) -> bool {
            self.1 += u32::from(out.len() == 1);
            self.0.marks(first, out)
        }
        fn again(&mut self) -> Option<SharedRuns> {
            self.0.again()
        }
    }
    let mut marks = BTreeMap::from([(1024, COMPOUND_HEAD | ANON), (2048, COMPOUND_HEAD)]);
    marks.extend((1025..2048).map(|page| (page, COMPOUND_TAIL)));
    marks.extend((2049..2060).map(|page| (page, COMPOUND_TAIL)));
    let list = runs(&[(1500, 2060)]);
    let mut source = Count(quiet(marks, &list), 0);
    let got = page_kinds(560, &list, &mut source).expect("read");
    assert_eq!((got[1], got[usize::from(UNMARKED)]), (548, 12));
    // Ten steps down to page 1024, in both readings.
    assert!(source.1 <= 2 * 10, "{}", source.1);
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
    assert!(kinds(2, |_| {}).is_ok());
    // The list does not fit the total, cannot be had again, or has no marks.
    assert_eq!(kinds(3, |_| {}), Err(KINDS_DIFFER));
    assert_eq!(kinds(1, |_| {}), Err(KINDS_DIFFER));
    assert_eq!(kinds(2, |fake| fake.again = None), Err(KINDS_NOT_TWICE));
    assert_eq!(kinds(2, |fake| fake.closed = true), Err(KINDS_NO_MARKS));
}

#[test]
fn no_page_number_is_shown() {
    assert_eq!(
        format!("{:?}", runs(&[(71, 72)])),
        "SharedRuns { more: false, .. }"
    );
}
