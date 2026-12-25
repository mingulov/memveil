// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::capture::direct_map::{ClassCounts, TraversalRecord};
use crate::capture::lifetime_resolver::{LT_CREATED, LT_DIR_RESTORE};
use crate::capture::lifetimes::FixtureLifetimes;
use memveil_ebpf_common::MV_LT_STACK_KEY;

/// Synthetic direct-map base, and pages of a mapping outside it.
const BASE: u64 = 0xffff_8880_0000_0000;
const VMALLOC_PAGE: u64 = 0xffff_c900_0000_0000 >> 12;
const WINDOW: (u64, u64) = (100, 10_000);
const SLOTS: (u64, u64) = (0, 1 << 20);

fn call(share: bool, first: u64, pages: i32, entry: u64, exit: u64) -> LifetimeObservation {
    LifetimeObservation {
        epoch: 7,
        direction: if share { LT_DIR_SHARE } else { LT_DIR_RESTORE },
        pages,
        entry_ns: entry,
        exit_ns: exit,
        native_result: 0,
        token: 1,
        generation: 1,
        transition: LT_CREATED,
        seq: 0,
        ordinal: 0,
        start_page: first,
        stack: 0,
    }
}

/// Direct-map page.
fn dm(slot: u64) -> u64 {
    (BASE >> 12) + slot
}

fn share(slot: u64, pages: i32, at: u64) -> LifetimeObservation {
    call(true, dm(slot), pages, at, at + 5)
}

fn give(slot: u64, pages: i32, at: u64) -> LifetimeObservation {
    call(false, dm(slot), pages, at, at + 5)
}

fn by(mut obs: LifetimeObservation, stack: u64) -> LifetimeObservation {
    obs.stack = stack;
    obs
}

fn failed(mut obs: LifetimeObservation) -> LifetimeObservation {
    obs.native_result = -5;
    obs
}

fn ledger(calls: &[LifetimeObservation]) -> PageLedger {
    let mut out = PageLedger::new().with_direct_map(DirectMap::new(BASE, (0, 1 << 20)));
    for (i, obs) in calls.iter().enumerate() {
        let mut obs = obs.clone();
        obs.ordinal = i as u64;
        out.apply(&obs);
    }
    out
}

fn settle(ledger: PageLedger) -> Sharing {
    let out = ledger.finish(WINDOW, None);
    out.validate().expect("coherent");
    out
}

fn run(calls: &[LifetimeObservation]) -> Sharing {
    settle(ledger(calls))
}

/// Sweeps at 200..300 and 5000..5100 that gained `gained` shared pages.
fn swept(calls: &[LifetimeObservation], gained: i64) -> Sharing {
    settle(ledger(calls).with_sweeps(Ok(Sweeps {
        opening: (200, 300),
        closing: (5000, 5100),
        slots: SLOTS,
        gained,
    })))
}

/// Pages of each range: shared, returned, tried and failed.
fn rows(out: &Sharing) -> Vec<(u64, u64, u64)> {
    out.ranges
        .iter()
        .map(|r| (r.pages, r.returned_pages, r.failed_pages))
        .collect()
}

fn verdict(out: &Sharing) -> (&str, &str, Option<i64>) {
    (
        &out.crosscheck,
        &out.crosscheck_reason,
        out.crosscheck_pages,
    )
}

#[test]
fn split_restore_is_given_back() {
    let out = run(&[share(8, 4, 400), give(8, 2, 500), give(10, 2, 600)]);
    assert!(out.complete);
    assert_eq!(out.reason, "complete");
    assert_eq!(rows(&out), [(4, 4, 0)]);
    assert_eq!(out.ranges[0].opened, (400, 405));
    assert_eq!(out.ranges[0].last_return, Some((600, 605)));
    assert_eq!((out.shared_pages, out.returned_pages), (4, 4));
    assert_eq!(out.returned_unseen_pages, 0);
}

#[test]
fn one_restore_covers_two_shares() {
    let out = run(&[share(8, 1, 400), share(9, 3, 450), give(8, 4, 500)]);
    assert!(out.complete);
    assert_eq!(rows(&out), [(1, 1, 0), (3, 3, 0)]);
    assert_eq!(out.ranges[0].last_return, out.ranges[1].last_return);
    assert_eq!(out.ranges[1].range_id, "r-2");
}

#[test]
fn partial_return_leaves_the_rest_open() {
    // From the front, the middle and the end.
    for at in [8, 9, 11] {
        let out = run(&[share(8, 4, 400), give(at, 1, 500)]);
        assert!(out.complete);
        assert_eq!(rows(&out), [(4, 1, 0)]);
    }
}

#[test]
fn reshare_and_unseen_return_do_not_invent_ranges() {
    // A share of open pages opens only the rest.
    let out = run(&[share(8, 4, 400), share(8, 4, 450), share(6, 8, 480)]);
    assert!(out.complete);
    assert_eq!(rows(&out), [(4, 0, 0), (4, 0, 0)]);
    assert_eq!(out.shared_pages, 8);
    // A return without a seen share counts once, and never below zero.
    let out = run(&[give(20, 3, 400), give(20, 3, 450)]);
    assert!(out.complete);
    assert!(out.ranges.is_empty());
    assert_eq!((out.shared_pages, out.returned_pages), (0, 0));
    assert_eq!(out.returned_unseen_pages, 3);
    // A return over both kinds.
    let out = run(&[share(8, 2, 400), give(6, 6, 450), share(6, 6, 500)]);
    assert_eq!(rows(&out), [(2, 2, 0), (6, 0, 0)]);
    assert_eq!(out.returned_unseen_pages, 4);
    // After a return the same pages can be shared again.
    let out = run(&[share(8, 2, 400), give(8, 2, 450), share(8, 2, 500)]);
    assert_eq!(rows(&out), [(2, 2, 0), (2, 0, 0)]);
}

#[test]
fn failed_return_is_counted_apart() {
    let out = run(&[share(8, 4, 400), failed(give(8, 2, 500))]);
    assert!(out.complete);
    assert_eq!(rows(&out), [(4, 0, 2)]);
    assert_eq!(out.ranges[0].last_return, None);
    // The same pages failing again count once; a later success clears them.
    let mut calls = vec![share(8, 4, 400), failed(give(8, 2, 500))];
    calls.push(failed(give(8, 3, 550)));
    assert_eq!(rows(&run(&calls)), [(4, 0, 3)]);
    calls.push(give(8, 2, 600));
    assert_eq!(rows(&run(&calls)), [(4, 2, 1)]);
}

#[test]
fn failed_return_without_a_share_seen_is_counted() {
    let failed_unseen = |calls: &[LifetimeObservation]| {
        let out = run(calls);
        assert!(out.complete);
        out.failed_unseen_pages
    };
    let mut calls = vec![failed(give(30, 4, 400))];
    let out = run(&calls);
    assert_eq!((out.returned_unseen_pages, out.ranges.len()), (0, 0));
    assert_eq!(failed_unseen(&calls), 4);
    // The same pages failing again count once.
    calls.push(failed(give(32, 4, 500)));
    assert_eq!(failed_unseen(&calls), 6);
    // What came back later was undone.
    calls.push(give(31, 2, 600));
    assert_eq!(failed_unseen(&calls), 4);
    assert_eq!(run(&calls).returned_unseen_pages, 2);
    // A share does not undo a failure, and a later return does.
    calls.push(share(33, 3, 700));
    assert_eq!(failed_unseen(&calls), 4);
    calls.push(give(33, 3, 800));
    assert_eq!(failed_unseen(&calls), 1);
    // No page counts in both places.
    let out = run(&[share(8, 2, 400), failed(give(6, 6, 500))]);
    assert_eq!((rows(&out), out.failed_unseen_pages), (vec![(2, 0, 2)], 4));
    let calls = [
        failed(give(8, 2, 400)),
        share(8, 2, 500),
        failed(give(8, 2, 600)),
    ];
    let out = run(&calls);
    assert_eq!((rows(&out), out.failed_unseen_pages), (vec![(2, 0, 2)], 0));
    // Also after it was returned once.
    let out = run(&[give(8, 1, 400), failed(give(8, 1, 500))]);
    assert_eq!((out.returned_unseen_pages, out.failed_unseen_pages), (1, 1));
}

/// Function, calls, pages, failed pages, first and last call of each group.
type Group = (
    String,
    u64,
    u64,
    u64,
    Option<(u64, u64)>,
    Option<(u64, u64)>,
);

/// Who gave back, when the stack `a` is of `f_a [m]` and `b` of `f_b`.
fn returners(calls: &[LifetimeObservation]) -> (Sharing, Vec<Group>) {
    let mut kernel = FixtureLifetimes::new(Vec::new(), Vec::new()).with_stacks(Some(vec![
        (A, vec!["f_a [m]".to_string()]),
        (B, vec!["f_b".to_string()]),
    ]));
    let sharers = Sharers::read(&mut kernel, calls, || None);
    let out = settle(ledger(calls).with_sharers(sharers));
    let groups = out.returned_before.iter().map(|g| {
        let name = g.caller.function.clone();
        (name, g.calls, g.pages, g.failed_pages, g.first, g.last)
    });
    let groups = groups.collect();
    (out, groups)
}

const A: u64 = MV_LT_STACK_KEY | 1;
const B: u64 = MV_LT_STACK_KEY | 2;

#[test]
fn old_pages_are_grouped_by_who_gave_them_back() {
    let back =
        |slot, pages, entry, exit, stack| by(call(false, dm(slot), pages, entry, exit), stack);
    // The records of two CPUs can arrive out of order.
    let (out, groups) = returners(&[
        back(20, 4, 120, 130, A),
        back(0, 8, 100, 110, A),
        back(30, 2, 140, 150, B),
    ]);
    assert_eq!(out.returned_unseen_pages, 14);
    let (first, last, only) = (Some((100, 110)), Some((120, 130)), Some((140, 150)));
    let want: [Group; 2] = [
        ("f_a".into(), 2, 12, 0, first, last),
        ("f_b".into(), 1, 2, 0, only, only),
    ];
    assert_eq!(groups, want);
    assert_eq!(out.returned_before[0].caller.module.as_deref(), Some("m"));
    // The call that began first can end after others.
    let (_, groups) = returners(&[
        back(0, 8, 90, 200, A),
        back(20, 4, 110, 120, A),
        back(30, 2, 210, 220, A),
    ]);
    let ends = (Some((90, 200)), Some((210, 220)));
    assert_eq!(groups, [("f_a".to_string(), 3, 14, 0, ends.0, ends.1)]);
    // Pages of a range that was seen are not old, and pages count once.
    let (out, groups) = returners(&[
        by(share(8, 2, 400), B),
        by(give(6, 6, 450), A),
        by(give(6, 6, 500), B),
    ]);
    assert_eq!(
        (rows(&out), out.returned_unseen_pages),
        (vec![(2, 2, 0)], 4)
    );
    let at = Some((450, 455));
    assert_eq!(groups, [("f_a".to_string(), 1, 4, 0, at, at)]);
}

#[test]
fn a_failed_return_of_old_pages_keeps_its_caller_until_they_come_back() {
    let failing = by(failed(give(20, 8, 400)), A);
    let (out, groups) = returners(&[failing.clone(), by(give(22, 4, 500), B)]);
    assert_eq!((out.returned_unseen_pages, out.failed_unseen_pages), (4, 4));
    let at = Some((500, 505));
    let want: [Group; 2] = [
        ("f_a".into(), 0, 0, 4, None, None),
        ("f_b".into(), 1, 4, 0, at, at),
    ];
    assert_eq!(groups, want);
    // All of it came back: nothing failed in the end.
    let (_, groups) = returners(&[failing, by(give(20, 8, 500), B)]);
    assert_eq!(groups, [("f_b".to_string(), 1, 8, 0, at, at)]);
}

#[test]
fn failed_share_opens_nothing() {
    let out = run(&[failed(share(8, 4, 400))]);
    assert!(out.ranges.is_empty());
    assert_eq!(out.shared_pages, 0);
    // The kernel may have shared some of them: nobody can say all came back.
    assert!(!out.complete);
    assert_eq!(out.reason, "share-failed");
    // Another gap does not hide it.
    let edge = call(true, dm(8), 4, 9_999, 10_000);
    let out = run(&[edge, failed(share(20, 4, 400))]);
    assert_eq!(out.reason, "share-failed");
}

#[test]
fn overlapping_calls_in_time_are_unknown() {
    let at = |first, entry, exit| call(true, dm(first), 4, entry, exit);
    let back = |first, entry, exit| call(false, dm(first), 4, entry, exit);
    // Same pages: overlapping, nested, and touching in one nanosecond.
    for (a, b) in [
        (at(8, 400, 500), back(8, 450, 550)),
        (at(8, 400, 500), back(11, 420, 430)),
        (at(8, 400, 500), back(8, 500, 550)),
        (at(8, 400, 500), back(8, 400, 500)),
    ] {
        let out = run(&[a.clone(), b.clone()]);
        assert_eq!(
            (out.complete, &*out.reason),
            (false, "overlapping-operations")
        );
        assert_eq!(run(&[b, a]).reason, "overlapping-operations");
    }
    // Other pages at the same time, or the same pages later, are fine.
    for (a, b) in [
        (at(8, 400, 500), at(12, 400, 500)),
        (at(8, 400, 500), back(8, 501, 550)),
    ] {
        assert!(run(&[a, b]).complete);
    }
    // A long call stays running past a short one that ended.
    let calls = [
        at(8, 400, 900),
        at(20, 410, 420),
        at(40, 500, 510),
        back(9, 700, 710),
    ];
    assert_eq!(run(&calls).reason, "overlapping-operations");
}

#[test]
fn any_loss_or_full_table_is_unknown() {
    for why in ["records-lost", "table-full", "call-start-unknown"] {
        let sweeps = Sweeps {
            opening: (200, 300),
            closing: (5000, 5100),
            slots: SLOTS,
            gained: 4,
        };
        let out = ledger(&[share(8, 4, 400)])
            .with_sweeps(Ok(sweeps))
            .finish(WINDOW, Some(why));
        out.validate().expect("coherent");
        assert_eq!((out.complete, &*out.reason), (false, why));
        assert_eq!(verdict(&out), ("unknown", why, None));
    }
}

#[test]
fn more_than_4096_ranges_is_incomplete_with_reason() {
    let calls: Vec<_> = (0..4097).map(|i| share(8 * i, 2, 400 + i)).collect();
    let out = run(&calls[..4096]);
    assert!(out.complete);
    assert_eq!(out.ranges.len(), 4096);
    let out = run(&calls);
    assert_eq!((out.complete, &*out.reason), (false, "too-many-ranges"));
    assert_eq!(out.ranges.len(), 4096);
    assert_eq!(out.shared_pages, 2 * 4097);
}

#[test]
fn records_apply_in_exit_order_not_arrival_order() {
    let calls = [give(8, 4, 500), share(8, 4, 400), share(8, 4, 600)];
    assert_eq!(rows(&run(&calls)), [(4, 4, 0), (4, 0, 0)]);
}

#[test]
fn odd_page_counts_neither_wrap_nor_hide() {
    // Zero pages change nothing.
    let out = run(&[share(8, 0, 400), give(8, 0, 500)]);
    assert!(out.complete && out.ranges.is_empty());
    // A negative count, or an end past the last page, has no known pages.
    for bad in [
        share(8, -1, 400),
        give(8, i32::MIN, 400),
        call(true, u64::MAX - 1, 4, 400, 405),
    ] {
        let out = swept(&[bad], 0);
        assert_eq!((out.complete, &*out.reason), (false, "page-count-invalid"));
        assert_eq!(verdict(&out), ("unknown", "page-count-invalid", None));
        assert!(out.ranges.is_empty());
    }
    // The largest count is exact.
    let max = i32::MAX as u64;
    let out = run(&[
        call(true, VMALLOC_PAGE, i32::MAX, 400, 405),
        call(false, VMALLOC_PAGE + 1, 1, 500, 505),
    ]);
    assert_eq!(rows(&out), [(max, 1, 0)]);
}

#[test]
fn calls_at_the_window_edge_are_unknown() {
    // Outside the window: not in the recording.
    for obs in [
        call(true, dm(8), 4, 50, 99),
        call(true, dm(8), 4, 10_000, 10_005),
    ] {
        let out = run(&[obs]);
        assert!(out.complete && out.ranges.is_empty());
    }
    for obs in [
        call(true, dm(8), 4, 99, 105),
        call(true, dm(8), 4, 9_999, 10_000),
    ] {
        assert_eq!(run(&[obs]).reason, "call-at-the-window-edge");
    }
    // An exit whose entry was not seen.
    let out = swept(&[call(false, dm(8), 4, 0, 400)], -4);
    assert_eq!(out.reason, "call-start-unknown");
    assert_eq!(verdict(&out), ("unknown", "call-start-unknown", None));
}

#[test]
fn pages_of_other_mappings_stay_apart() {
    let at = |give: bool, page: u64, pages, at| call(!give, VMALLOC_PAGE + page, pages, at, at + 5);
    // Shared and returned at the same address: exact.
    let out = run(&[at(false, 0, 4, 400), at(true, 0, 2, 500)]);
    assert!(out.complete);
    assert_eq!(rows(&out), [(4, 2, 0)]);
    // A return at another address may be the open share's.
    for calls in [
        [at(false, 0, 4, 400), give(8, 4, 500)],
        [share(8, 4, 400), at(true, 0, 4, 500)],
    ] {
        let out = run(&calls);
        assert_eq!((out.complete, &*out.reason), (false, "other-mapping"));
    }
    // The address can name other memory the second time.
    let out = run(&[
        at(false, 0, 4, 400),
        at(false, 0, 4, 500),
        at(true, 0, 4, 600),
    ]);
    assert_eq!((out.complete, &*out.reason), (false, "other-mapping"));
    // The first range may still be shared, or the second one returned: an
    // address outside the direct map can name other memory after its first
    // use, and a return there can belong to any other open range.
    for calls in [
        vec![
            at(false, 0, 4, 400),
            at(true, 0, 4, 500),
            share(8, 4, 600),
            at(true, 0, 4, 700),
        ],
        vec![
            at(false, 0, 4, 400),
            at(true, 0, 4, 500),
            at(false, 3, 1, 600),
        ],
        vec![at(false, 0, 4, 400), share(8, 4, 500), at(true, 0, 4, 600)],
        vec![
            at(false, 0, 4, 400),
            at(false, 90, 4, 500),
            at(true, 0, 4, 600),
        ],
        vec![
            at(false, 0, 4, 400),
            share(8, 4, 500),
            give(8, 4, 600),
            at(true, 0, 4, 700),
        ],
        vec![share(8, 4, 400), failed(at(true, 0, 4, 500))],
    ] {
        let out = run(&calls);
        assert_eq!((out.complete, &*out.reason), (false, "other-mapping"));
    }
    // Two open ranges can be the same memory, counted twice.
    for calls in [
        [at(false, 0, 4, 400), share(8, 4, 500)],
        [share(8, 4, 400), at(false, 0, 4, 500)],
        [at(false, 0, 4, 400), at(false, 90, 4, 500)],
    ] {
        let out = run(&calls);
        assert_eq!((out.complete, &*out.reason), (false, "other-mapping"));
    }
    assert!(run(&[share(8, 4, 400), share(90, 4, 500)]).complete);
    // Parts of one share come back by themselves.
    let out = run(&[
        at(false, 0, 4, 400),
        at(true, 0, 2, 500),
        at(true, 2, 2, 600),
        share(8, 4, 700),
        give(8, 4, 800),
        share(8, 4, 900),
        give(8, 4, 950),
    ]);
    assert!(out.complete, "{}", out.reason);
    assert_eq!(rows(&out), [(4, 4, 0); 3]);
    // Without the direct map's base nobody can tell the two apart.
    let mut blind = PageLedger::new();
    for obs in [share(8, 4, 400), give(20, 4, 500)] {
        blind.apply(&obs);
    }
    assert_eq!(settle(blind).reason, "direct-map-unknown");
}

#[test]
fn direct_map_holds_only_swept_slots() {
    assert!(DirectMap::new(0, (0, 8)).is_none());
    assert!(DirectMap::new(BASE + 8, (0, 8)).is_none());
    assert!(DirectMap::new(BASE, (8, 8)).is_none());
    let map = DirectMap::new(BASE, (4, 8)).unwrap();
    assert!(map.holds(dm(4), dm(8)));
    for (first, end) in [(dm(3), dm(8)), (dm(4), dm(9)), (0, 4), (8, 12)] {
        assert!(!map.holds(first, end));
    }
}

#[test]
fn one_page_share_four_page_restore_is_not_diverged() {
    // One call each way, but three pages fewer are shared at the end.
    let calls = [share(8, 1, 400), give(8, 4, 500)];
    assert_eq!(verdict(&swept(&calls, -3)), ("agrees", "compared", Some(0)));
    // Two returns undo one share.
    let calls = [share(8, 4, 400), give(8, 2, 500), give(10, 2, 600)];
    assert_eq!(verdict(&swept(&calls, 0)), ("agrees", "compared", Some(0)));
}

#[test]
fn failed_calls_do_not_count() {
    let calls = [
        share(8, 2, 400),
        failed(give(8, 2, 500)),
        failed(share(20, 9, 600)),
    ];
    assert_eq!(verdict(&swept(&calls, 2)), ("agrees", "compared", Some(0)));
    // They may have changed pages all the same: never a difference.
    assert_eq!(verdict(&swept(&calls, 5)), ("unknown", "failed-call", None));
    let calls = [share(8, 4, 400), failed(give(8, 4, 500))];
    let out = swept(&calls, 0);
    assert!(out.complete);
    assert_eq!(verdict(&out), ("unknown", "failed-call", None));
    // Nor for a share after them; one before them is in both.
    for (at, want) in [
        (110, ("agrees", "compared", Some(0))),
        (5200, ("unknown", "failed-call", None)),
    ] {
        assert_eq!(verdict(&swept(&[failed(share(8, 4, at))], 0)), want);
    }
    // The sweeps cannot vouch for a return outside them.
    for (opened, back, gained) in [(110, 150, 0), (400, 5200, 4)] {
        let calls = [share(8, 4, opened), failed(give(8, 4, back))];
        assert_eq!(
            verdict(&swept(&calls, gained)),
            ("unknown", "failed-call", None)
        );
    }
}

#[test]
fn operation_during_a_sweep_is_unknown() {
    let at = |entry, exit| [call(true, dm(8), 4, entry, exit)];
    for (entry, exit) in [
        (150, 200),
        (250, 260),
        (190, 310),
        (300, 310),
        (4990, 5000),
        (5050, 5060),
        (5100, 5110),
        (190, 5110),
    ] {
        let out = swept(&at(entry, exit), 4);
        assert_eq!(verdict(&out), ("unknown", "operation-during-a-sweep", None));
        assert!(out.complete, "the ledger does not need the sweeps");
    }
    // Before the opening sweep it is in both sweeps.
    assert_eq!(verdict(&swept(&at(150, 199), 0)).0, "agrees");
    assert_eq!(verdict(&swept(&at(301, 4999), 4)).0, "agrees");
}

#[test]
fn a_change_after_the_last_sweep_is_not_agreed_on() {
    let why = "changed-after-the-last-sweep";
    for calls in [vec![share(8, 4, 5200)], vec![give(8, 4, 5200)]] {
        let out = swept(&calls, 0);
        assert_eq!(verdict(&out), ("unknown", why, None));
        assert!(out.complete);
    }
    // As many pages back: the total is still right.
    let calls = [share(8, 4, 5200), give(8, 4, 5300)];
    assert_eq!(verdict(&swept(&calls, 0)).0, "agrees");
    // A page already shared changes nothing.
    let calls = [share(8, 4, 400), share(8, 4, 5200)];
    assert_eq!(verdict(&swept(&calls, 4)).0, "agrees");
    // A difference stays one.
    assert_eq!(verdict(&swept(&[share(8, 4, 5200)], 2)).2, Some(2));
}

/// What a limit counts for certain and at most: the numbers of an independent
/// model that ran random histories.
#[test]
fn bounds_of_small_histories() {
    use crate::analysis::bounds::{Bounds, grown, kept};
    const K: u64 = MV_LT_STACK_KEY | 3;
    let frames = |name: &str| vec![name.to_string()];
    // Calls: shared or given back, worked, first page, pages, caller.
    type Step = (bool, bool, u64, i32, u64);
    let bounds = |tables: bool, steps: &[Step]| {
        let calls: Vec<_> = (steps.iter().zip(10..))
            .map(|(&(shared, worked, slot, pages, stack), at)| {
                let obs = by(call(shared, dm(slot), pages, at * 100, at * 100 + 5), stack);
                if worked { obs } else { failed(obs) }
            })
            .collect();
        let mut kernel = FixtureLifetimes::new(Vec::new(), Vec::new()).with_stacks(Some(vec![
            (A, frames("f_a [a]")),
            (B, frames("f_b [b]")),
            (K, frames("f_k")),
        ]));
        let sharers = Sharers::read(&mut kernel, &calls, || Some(Vec::new()));
        let gained = |(shared, worked, _, pages, _): &Step| match (shared, worked) {
            (_, false) => 0,
            (true, _) => i64::from(*pages),
            _ => -i64::from(*pages),
        };
        let mut ledger = ledger(&calls).with_sharers(sharers);
        if tables {
            ledger = ledger.with_sweeps(Ok(Sweeps {
                opening: (200, 300),
                closing: (5000, 5100),
                slots: SLOTS,
                gained: steps.iter().map(gained).sum(),
            }));
        }
        let out = settle(ledger);
        let pair = |b: Result<Bounds, _>| b.map(|b| (b.sure, b.possible)).unwrap();
        let names = [None, Some("a"), Some("b"), Some("vmlinux")];
        (
            names.map(|name| pair(kept(&out, name))),
            ["a", "b", "vmlinux"].map(|name| pair(grown(&out, name, Some((200, 5100))))),
        )
    };
    let new = |slot, pages, by| (true, true, slot, pages, by);
    let back = |slot, pages, by| (false, true, slot, pages, by);
    let refused = |slot, pages, by| (false, false, slot, pages, by);
    let zero = (0, 0);
    let (all, both) = ((8, 8), (2, 4));
    #[rustfmt::skip]
    let cases = [
        ("there and back", true, vec![new(0, 8, A), back(100, 8, A)],
            [all, all, zero, zero], [zero; 3]),
        ("leak", true, vec![new(0, 8, A)], [all, all, zero, zero], [all, zero, zero]),
        ("hidden by another driver", true, vec![new(0, 8, A), back(100, 8, B)],
            [all, all, zero, zero], [all, (-8, -8), zero]),
        ("a failed return and old pages", true,
            vec![new(0, 4, A), refused(0, 2, A), back(100, 2, B)],
            [both, both, zero, zero], [both, (-2, 0), zero]),
        ("failed, tables agree", true, vec![new(0, 4, A), refused(0, 2, A)],
            [(4, 4), (4, 4), zero, zero], [(4, 4), zero, zero]),
        ("failed, no tables", false, vec![new(0, 4, A), refused(0, 2, A)],
            [both, both, zero, zero], [both, zero, zero]),
        ("old pages failed", true, vec![refused(100, 2, A)],
            [(0, 2), (0, 2), zero, zero], [zero; 3]),
        ("built-in shared", true, vec![new(0, 4, K), new(10, 2, A)],
            [(6, 6), (2, 6), (0, 4), (4, 4)], [(2, 6), (0, 4), (4, 4)]),
        ("built-in gave back", true, vec![new(0, 8, A), back(100, 8, K)],
            [all, all, zero, zero], [(0, 8), (-8, 0), (-8, -8)]),
        ("caller not known", true, vec![new(0, 4, 0), back(100, 2, A)],
            [(4, 4), (0, 4), (0, 4), (0, 4)], [(-2, 2), (0, 4), (0, 4)]),
    ];
    for (name, tables, steps, kept, grown) in cases {
        assert_eq!(bounds(tables, &steps), (kept, grown), "{name}");
    }
    // Before the first reading only the driver says that the old pages were shared.
    let early = settle(
        ledger(&[give(100, 4, 150), share(0, 4, 400)]).with_sweeps(Ok(Sweeps {
            opening: (200, 300),
            closing: (5000, 5100),
            slots: SLOTS,
            gained: 4,
        })),
    );
    let mut early = early;
    for caller in [
        &mut early.returned_before[0].caller,
        &mut early.ranges[0].sharer,
    ] {
        caller.module = Some("a".into());
    }
    let of = |readings| {
        let of = grown(&early, "a", readings).unwrap();
        (of.sure, of.possible, of.untested)
    };
    assert_eq!(of(Some((200, 5100))), (0, 0, 4));
    assert_eq!(of(Some((100, 5100))), (0, 0, 0));
}

/// The page tables agree each time, but they test only what lies between them.
#[test]
fn a_return_outside_the_readings_is_not_proven_by_them() {
    use crate::analysis::sharing::{NOT_SEEN_SHARED, by_driver};
    let doubt = |out: &Sharing, readings| {
        assert_eq!(verdict(out).0, "agrees");
        let drivers = by_driver(out, readings).unwrap();
        assert!(drivers.iter().all(|(_, of)| of.change() == -4));
        drivers[0].1.doubt
    };
    let readings = Some((200, 5100));
    let before = swept(&[give(8, 4, 150)], 0);
    assert_eq!(doubt(&before, readings), Some(NOT_SEEN_SHARED));
    let between = swept(&[give(8, 4, 400)], -4);
    assert_eq!(doubt(&between, readings), None);
    assert_eq!(doubt(&between, None), Some(NOT_SEEN_SHARED));
    // As much was shared and given back again after it.
    let calls = [share(20, 4, 5200), give(8, 4, 5300)];
    let after = swept(&calls, 0);
    assert_eq!(verdict(&after).0, "agrees");
    let of = by_driver(&after, readings).unwrap()[0].1;
    assert_eq!((of.old, of.doubt), (4, Some(NOT_SEEN_SHARED)));
}

#[test]
fn unhooked_change_is_reported_in_pages() {
    let calls = [share(8, 4, 400), give(8, 1, 500)];
    assert_eq!(
        verdict(&swept(&calls, 10)),
        ("differs", "compared", Some(7))
    );
    assert_eq!(
        verdict(&swept(&calls, -2)),
        ("differs", "compared", Some(-5))
    );
    assert_eq!(verdict(&swept(&[], 1)), ("differs", "compared", Some(1)));
    // A page shared before the opening sweep and again after it is no change.
    let calls = [share(8, 4, 150), share(8, 4, 400)];
    assert_eq!(verdict(&swept(&calls, 0)), ("agrees", "compared", Some(0)));
}

#[test]
fn other_mapping_changed_between_the_sweeps_is_unknown() {
    let elsewhere = |at| call(true, VMALLOC_PAGE, 4, at, at + 5);
    assert_eq!(
        verdict(&swept(&[elsewhere(400)], 4)),
        ("unknown", "other-mapping", None)
    );
    assert_eq!(
        verdict(&swept(&[failed(elsewhere(400))], 0)),
        ("unknown", "other-mapping", None)
    );
    // Also when the calls name pages that are already in that state.
    let again = [elsewhere(150), elsewhere(400)];
    assert_eq!(
        verdict(&swept(&again, 0)),
        ("unknown", "other-mapping", None)
    );
    // Before the opening sweep it is in both.
    assert_eq!(verdict(&swept(&[elsewhere(150)], 0)).0, "agrees");
    // Direct-map pages the sweeps did not read, or read in part.
    for slot in [1 << 20, (1 << 20) - 2] {
        assert_eq!(
            verdict(&swept(&[share(slot, 4, 400)], 4)).1,
            "other-mapping"
        );
    }
    let mut blind = PageLedger::new().with_sweeps(Ok(Sweeps {
        opening: (200, 300),
        closing: (5000, 5100),
        slots: SLOTS,
        gained: 4,
    }));
    blind.apply(&share(8, 4, 400));
    assert_eq!(verdict(&settle(blind)).1, "direct-map-unknown");
}

#[test]
fn sweeps_outside_the_window_are_unknown() {
    for (opening, closing) in [
        ((99, 300), (5000, 5100)),
        ((200, 300), (5000, 10_000)),
        ((200, 300), (300, 400)),
    ] {
        let sweeps = Sweeps {
            opening,
            closing,
            slots: SLOTS,
            gained: 0,
        };
        let out = settle(ledger(&[]).with_sweeps(Ok(sweeps)));
        assert_eq!(verdict(&out).1, "sweep-outside-the-window");
    }
    assert_eq!(verdict(&run(&[])), ("unknown", "sweep-missing", None));
}

#[test]
fn recorded_driver_sequence_agrees() {
    // Order of a real SEV-SNP recording, with synthetic pages: a module shares
    // 4, returns 2 and 2, shares 1 and 3, returns 1; a driver is unloaded and
    // loaded again.
    let out = swept(
        &[
            share(0x100, 4, 1000),
            give(0x100, 2, 1100),
            give(0x102, 2, 1200),
            share(0x200, 1, 1300),
            share(0x300, 3, 1400),
            give(0x301, 1, 1500),
            give(0x40, 1, 1600),
            give(0x50, 1, 1610),
            give(0x60, 1, 1620),
            share(0x40, 1, 2000),
            share(0x70, 1, 2010),
            share(0x80, 1, 2020),
        ],
        3,
    );
    assert!(out.complete);
    assert_eq!(rows(&out)[..3], [(4, 4, 0), (1, 0, 0), (3, 1, 0)]);
    assert_eq!(rows(&out)[3..], [(1, 0, 0); 3]);
    let kept: u64 = out.ranges[..3]
        .iter()
        .map(|r| r.pages - r.returned_pages)
        .sum();
    assert_eq!(kept, 3);
    assert_eq!(out.returned_unseen_pages, 3);
    assert_eq!(verdict(&out), ("agrees", "compared", Some(0)));
}

#[test]
fn stored_sweeps_compare_only_when_exact() {
    let record = |slots_4k, marked, at| TraversalRecord {
        outcome: TraversalOutcome {
            counts: ClassCounts {
                slots_4k,
                leaves_2m: 2,
                leaves_1g: 1,
                unmapped: 10,
                marked,
            },
            visited_slots: 300_000,
            range_slots: 300_000,
            gaps: Vec::new(),
            wall_ms: 1,
            complete: true,
            start_ns: at,
            end_ns: at + 10,
            ..TraversalOutcome::default()
        },
        platform_cell: String::new(),
        evidence_id: String::new(),
        gap_evidence: Vec::new(),
    };
    let mut stored = DirectMapStored {
        baseline: Some(record(100, 200_000, 200)),
        close: Some(record(101, 199_998, 5000)),
    };
    let spans = [Some(SLOTS); 2];
    let why = |s: &DirectMapStored| Sweeps::from_stored(Some(s), spans).err();
    let sweeps = Sweeps::from_stored(Some(&stored), spans).ok().unwrap();
    assert_eq!(sweeps.slots, SLOTS);
    assert_eq!((sweeps.opening, sweeps.closing), ((200, 210), (5000, 5010)));
    // One more mapped page, two marks fewer: three more shared.
    assert_eq!(sweeps.gained, 3);
    // As many slots, but not the same ones.
    for (last, why) in [
        (Some((1, (1 << 20) + 1)), "sweeps-differ-in-extent"),
        (None, "sweep-incomplete"),
    ] {
        let got = Sweeps::from_stored(Some(&stored), [Some(SLOTS), last]);
        assert_eq!(got.err(), Some(why));
    }
    let edit = |stored: &mut DirectMapStored, f: fn(&mut TraversalOutcome)| {
        f(&mut stored.close.as_mut().unwrap().outcome)
    };
    edit(&mut stored, |o| o.visited_slots -= 1);
    assert_eq!(why(&stored), Some("sweeps-differ-in-extent"));
    edit(&mut stored, |o| o.counts.marked = 0);
    assert_eq!(why(&stored), Some("no-encrypted-pages-seen"));
    edit(&mut stored, |o| o.counts.marked = u64::MAX);
    assert_eq!(why(&stored), Some("sweep-incomplete"));
    edit(&mut stored, |o| o.complete = false);
    assert_eq!(why(&stored), Some("sweep-incomplete"));
    stored.close = None;
    assert_eq!(why(&stored), Some("sweep-missing"));
    assert_eq!(
        Sweeps::from_stored(None, spans).err(),
        Some("sweep-missing")
    );
}

#[test]
fn random_calls_match_a_page_by_page_model() {
    #[derive(Clone, Copy, PartialEq)]
    enum Page {
        Open(usize, bool),
        Private,
    }
    let mut seed = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for _ in 0..500 {
        let mut pages = [None; 24];
        let mut tried = [false; 24];
        let mut want: Vec<(u64, u64, u64)> = Vec::new();
        let (mut unseen, mut net) = (0u64, 0i64);
        let mut calls = Vec::new();
        for i in 0..next(30) {
            let first = next(20);
            let count = 1 + next(24 - first).min(6);
            // A failed share is a gap of its own.
            let kind = next(5);
            let (opens, fails) = (kind < 2, kind == 4);
            let mut obs = call(opens, dm(first), count as i32, 400 + 10 * i, 405 + 10 * i);
            obs.native_result = -i32::from(fails);
            calls.push(obs);
            let (range, mut new) = (want.len(), 0);
            for at in first as usize..(first + count) as usize {
                let page = &mut pages[at];
                if !opens {
                    tried[at] = fails && !matches!(page, Some(Page::Open(..)));
                }
                match (*page, opens, fails) {
                    (Some(Page::Open(..)), true, _) => {}
                    (_, true, _) => {
                        *page = Some(Page::Open(range, false));
                        new += 1;
                    }
                    (Some(Page::Open(r, false)), _, true) => {
                        *page = Some(Page::Open(r, true));
                        want[r].2 += 1;
                    }
                    (_, _, true) => {}
                    (old, _, _) => {
                        match old {
                            Some(Page::Open(r, failed)) => {
                                want[r].1 += 1;
                                want[r].2 -= u64::from(failed);
                                net -= 1;
                            }
                            None => {
                                unseen += 1;
                                net -= 1;
                            }
                            Some(Page::Private) => {}
                        }
                        *page = Some(Page::Private);
                    }
                }
            }
            if new > 0 {
                want.push((new, 0, 0));
                net += new as i64;
            }
        }
        let out = swept(&calls, net);
        assert_eq!(rows(&out), want);
        assert_eq!(out.returned_unseen_pages, unseen);
        let tried = tried.iter().filter(|tried| **tried).count() as u64;
        assert_eq!(out.failed_unseen_pages, tried);
        assert_eq!(verdict(&out), ("agrees", "compared", Some(0)));
    }
}

#[test]
fn any_records_give_a_section_that_can_be_stored() {
    let mut seed = 0x1234_5678_9abc_def1u64;
    let mut next = |n: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % n
    };
    for _ in 0..3000 {
        let mut ledger = PageLedger::new();
        if next(3) > 0 {
            ledger = ledger.with_direct_map(DirectMap::new(BASE, (4, 20)));
        }
        if next(3) > 0 {
            ledger = ledger.with_sweeps(Ok(Sweeps {
                opening: (120 + next(100), 150 + next(100)),
                closing: (300 + next(100), 330 + next(100)),
                slots: SLOTS,
                gained: next(9) as i64 - 4,
            }));
        }
        for ordinal in 0..next(25) {
            let first = [0, dm(0), VMALLOC_PAGE, u64::MAX - 12][next(4) as usize] + next(12);
            let pages = [1, 2, 7, 0, -3, i32::MAX, i32::MIN][next(7) as usize];
            let entry = [0, 80 + next(400)][usize::from(next(6) > 0)];
            let mut obs = call(next(2) == 0, first, pages, entry, 90 + next(400));
            obs.native_result = [0, 0, 0, -5][next(4) as usize];
            obs.ordinal = ordinal;
            ledger.apply(&obs);
        }
        let out = ledger.finish((100, 450), (next(5) == 0).then_some("records-lost"));
        out.validate().expect("coherent");
        // Nothing is complete or compared past a gap.
        assert_eq!(out.complete, out.reason == COMPLETE);
        assert_eq!(out.crosscheck == "unknown", out.crosscheck_pages.is_none());
    }
}

#[test]
fn each_range_keeps_the_sharer_of_its_own_call() {
    // The second share names two pages of the first and two new ones.
    let calls = [
        by(share(8, 4, 1000), A),
        by(share(10, 4, 1100), B),
        by(give(8, 1, 1200), 0),
        by(share(100, 1, 1300), 0),
    ];
    let frames = |name: &str| vec![name.to_string()];
    let mut kernel = FixtureLifetimes::new(Vec::new(), Vec::new())
        .with_stacks(Some(vec![(A, frames("f_a [m]")), (B, frames("f_b"))]));
    let sharers = Sharers::read(&mut kernel, &calls, || Some(Vec::new()));
    let out = settle(ledger(&calls).with_sharers(sharers));
    let named: Vec<_> = out
        .ranges
        .iter()
        .map(|r| {
            let s = &r.sharer;
            (r.pages, s.function.as_str(), s.module.as_deref())
        })
        .collect();
    assert_eq!(
        named,
        [
            (4, "f_a", Some("m")),
            (2, "f_b", None),
            (1, "unknown", None)
        ]
    );
}
