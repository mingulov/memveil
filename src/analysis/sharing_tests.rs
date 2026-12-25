// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::model::exposure::CoverageSource;
use crate::model::session::SessionExposure;
use crate::model::sharing::COMPLETE;
use crate::model::workload::WorkloadReceipt;

/// One range of `pages`, shared at `opened`, with `returned` pages back.
fn range(pages: u64, returned: u64, opened: (u64, u64), last: Option<(u64, u64)>) -> SharedRange {
    SharedRange {
        range_id: String::new(),
        pages,
        returned_pages: returned,
        failed_pages: 0,
        opened,
        last_return: last,
        sharer: Sharer::unnamed("stack-not-read"),
    }
}

/// Old pages that `function` gave back, from its first to its last call.
fn before(function: &str, pages: u64, first: (u64, u64), last: (u64, u64)) -> ReturnedBefore {
    ReturnedBefore {
        caller: Sharer {
            function: function.into(),
            module: Some("m".into()),
            module_loaded_at_end: None,
            reason: "named".into(),
        },
        calls: 2,
        pages,
        failed_pages: 0,
        first: Some(first),
        last: Some(last),
    }
}

/// `s` with these old pages.
fn with_old(mut s: Sharing, groups: Vec<ReturnedBefore>) -> Sharing {
    s.returned_unseen_pages = groups.iter().map(|g| g.pages).sum();
    s.returned_before = groups;
    s.validate().expect("coherent");
    s
}

/// These ranges, and three old pages that came back before the end.
fn sharing(mut ranges: Vec<SharedRange>) -> Sharing {
    for (i, range) in ranges.iter_mut().enumerate() {
        range.range_id = format!("r-{}", i + 1);
    }
    let out = Sharing {
        complete: true,
        reason: COMPLETE.into(),
        shared_pages: ranges.iter().map(|r| r.pages).sum(),
        returned_pages: ranges.iter().map(|r| r.returned_pages).sum(),
        returned_unseen_pages: 3,
        failed_unseen_pages: 0,
        returned_before: vec![before("f", 3, (100, 110), (300, 499))],
        ranges,
        crosscheck: "agrees".into(),
        crosscheck_reason: COMPARED.into(),
        crosscheck_pages: Some(0),
    };
    out.validate().expect("coherent");
    out
}

/// A workload that ended somewhere in 500..=520.
fn ended() -> WorkloadBoundary {
    WorkloadBoundary {
        readiness_ns: 10,
        active_end_ns: 900,
        requested_follow_up_ns: 100,
        rejected: false,
        receipt: Some(WorkloadReceipt {
            completion_earliest_ns: 500,
            completion_latest_ns: 520,
            received_ns: 530,
            ended: None,
        }),
    }
}

#[test]
fn late_has_lower_and_upper_bound() {
    let s = sharing(vec![
        range(4, 4, (100, 110), Some((600, 640))),
        range(2, 1, (120, 130), Some((560, 700))),
    ]);
    // Entry minus the latest end, exit minus the earliest; longest of both.
    assert_eq!(
        late(&s, &ended()),
        Ok(Late {
            ranges: 2,
            pages: 5,
            lower_ns: 80,
            upper_ns: 200,
            ..Late::default()
        })
    );
}

#[test]
fn returned_before_the_end_is_not_late() {
    let s = sharing(vec![
        range(4, 4, (100, 110), Some((400, 499))),
        range(4, 0, (120, 130), None),
    ]);
    assert_eq!(late(&s, &ended()), Ok(Late::default()));
}

fn at_end(at_end: u64, at_end_pages: u64, at_end_upper_ns: u64) -> Late {
    Late {
        at_end,
        at_end_pages,
        at_end_upper_ns,
        ..Late::default()
    }
}

#[test]
fn a_return_that_touches_the_end_has_a_longest_delay() {
    // Both borders of 500..=520 belong to the end.
    for (last, delay) in [((400, 500), 0), ((510, 515), 15), ((520, 600), 100)] {
        let s = sharing(vec![range(4, 4, (100, 110), Some(last))]);
        assert_eq!(late(&s, &ended()), Ok(at_end(1, 4, delay)), "{last:?}");
    }
    let s = sharing(vec![
        range(4, 4, (100, 110), Some((510, 515))),
        // Only a part of it came back.
        range(4, 1, (100, 499), Some((505, 512))),
        range(4, 4, (100, 110), Some((400, 499))),
    ]);
    assert_eq!(late(&s, &ended()), Ok(at_end(2, 5, 15)));
    // One tick after the end is late.
    let s = sharing(vec![range(4, 4, (100, 110), Some((521, 521)))]);
    let one = Late {
        ranges: 1,
        pages: 4,
        lower_ns: 1,
        upper_ns: 21,
        ..Late::default()
    };
    assert_eq!(late(&s, &ended()), Ok(one));
}

#[test]
fn a_return_at_the_end_hides_no_late_one() {
    // As seen on a guest: four pages came back in the 10 ms in which the
    // command ended, one page two seconds later.
    let boundary = WorkloadBoundary {
        active_end_ns: 188_000_000_000,
        receipt: Some(WorkloadReceipt {
            completion_earliest_ns: 177_659_879_275,
            completion_latest_ns: 177_670_294_308,
            received_ns: 177_670_300_000,
            ended: None,
        }),
        ..ended()
    };
    let opened = (177_600_000_000, 177_600_100_000);
    let s = sharing(vec![
        range(4, 4, opened, Some((177_666_667_457, 177_666_992_523))),
        range(1, 1, opened, Some((179_670_000_000, 179_670_100_000))),
    ]);
    let want = Late {
        ranges: 1,
        pages: 1,
        lower_ns: 1_999_705_692,
        upper_ns: 2_010_220_725,
        at_end: 1,
        at_end_pages: 4,
        at_end_upper_ns: 7_113_248,
        ..Late::default()
    };
    assert_eq!(late(&s, &boundary), Ok(want));
}

#[test]
fn old_pages_are_sorted_by_the_last_return_of_each_caller() {
    let old = |groups: Vec<ReturnedBefore>| {
        let s = with_old(sharing(Vec::new()), groups);
        late(&s, &ended()).expect("known").old
    };
    let is = |pages, certain_pages, lower_ns, upper_ns| OldLate {
        pages,
        certain_pages,
        lower_ns,
        upper_ns,
    };
    // The workload ended somewhere in 500..=520.
    let ended = || before("ended", 8, (100, 110), (400, 499));
    let across = || before("across", 4, (100, 110), (510, 530));
    let partly = || before("partly", 16, (100, 110), (600, 640));
    let after = || before("after", 32, (521, 522), (560, 700));
    assert_eq!(old(vec![ended()]), OldLate::default());
    assert_eq!(old(vec![across()]), is(4, 0, 0, 30));
    assert_eq!(old(vec![partly()]), is(16, 1, 80, 140));
    assert_eq!(old(vec![after()]), is(32, 32, 40, 200));
    let all = old(vec![ended(), across(), partly(), after()]);
    assert_eq!(all, is(52, 33, 80, 200));
}

#[test]
fn the_row_tells_old_pages_from_ranges() {
    let row = |ranges, group| {
        let s = with_old(sharing(ranges), vec![group]);
        answers(&pair(Some(s))).swap_remove(2)
    };
    let late = "last-return-after-the-workload-ended";
    let numbers = |sure, from, to| {
        vec![
            ("ranges", 0),
            ("old-pages-at-least", sure),
            ("old-pages-at-most", 4),
            ("old-longest-delay-at-least-ns", from),
            ("old-longest-delay-at-most-ns", to),
        ]
    };
    let got = row(Vec::new(), before("f", 4, (100, 110), (600, 640)));
    assert_eq!(got, ("observed", late, numbers(1, 80, 140)));
    let got = row(Vec::new(), before("f", 4, (100, 110), (510, 530)));
    let at_end = "last-return-as-the-workload-ended";
    assert_eq!(got, ("observed", at_end, numbers(0, 0, 30)));
    // A range at the end does not hide that they were late.
    let [_, back, _] = kinds();
    let got = row(vec![back], before("f", 4, (521, 522), (600, 640)));
    assert_eq!(got.1, late);
}

/// One range of each kind: late, back at the end, shared at the end.
fn kinds() -> [SharedRange; 3] {
    [
        range(4, 4, (100, 110), Some((600, 640))),
        range(2, 2, (100, 110), Some((510, 515))),
        range(3, 3, (510, 515), Some((700, 710))),
    ]
}

#[test]
fn the_row_says_what_is_certain_in_every_combination() {
    let [late, at_end, unclear] = kinds();
    let answer = |ranges: Vec<SharedRange>| {
        let mut s = sharing(ranges);
        s = with_old(s, Vec::new());
        answers(&pair(Some(s))).swap_remove(2)
    };
    let certain = [
        ("late-ranges-at-least", 1),
        ("late-pages-at-least", 1),
        ("returned-pages-in-late-ranges", 4),
        ("longest-certain-delay-lower-ns", 80),
        ("longest-certain-delay-upper-ns", 140),
    ];
    let back = [
        ("ranges-returned-as-the-workload-ended", 1),
        ("pages-returned-as-the-workload-ended-at-most", 2),
        ("longest-delay-as-the-workload-ended-upper-ns", 15),
    ];
    let shared = [
        ("ranges-shared-as-the-workload-ended", 1),
        ("returned-pages-in-ranges-shared-as-the-workload-ended", 3),
    ];
    let why = "last-return-after-the-workload-ended";
    assert_eq!(
        answer(vec![late.clone(), at_end.clone()]),
        ("observed", why, [&certain[..], &back].concat())
    );
    assert_eq!(
        answer(vec![unclear.clone(), late.clone()]),
        ("observed", why, [&certain[..], &shared].concat())
    );
    assert_eq!(
        answer(vec![unclear.clone(), at_end.clone(), late]),
        ("observed", why, [&certain[..], &back, &shared].concat())
    );
    // No later one: known, with its limit.
    assert_eq!(
        answer(vec![at_end.clone()]),
        (
            "observed",
            "last-return-as-the-workload-ended",
            [&[("late-ranges-at-least", 0)][..], &back].concat()
        )
    );
    // Nothing certain about the end.
    let unknown = ("unknown", "shared-while-the-workload-ended", vec![]);
    assert_eq!(answer(vec![unclear.clone()]), unknown);
    assert_eq!(answer(vec![at_end, unclear]), unknown);
}

#[test]
fn no_boundary_is_not_measured() {
    let s = sharing(vec![range(4, 4, (100, 110), Some((600, 640)))]);
    let mut boundary = ended();
    boundary.receipt = None;
    assert_eq!(late(&s, &boundary), Err("workload-end-not-recorded"));
    boundary.rejected = true;
    assert_eq!(late(&s, &boundary), Err("workload-end-rejected"));
}

#[test]
fn opened_after_the_end_is_not_late() {
    let s = sharing(vec![range(4, 4, (521, 530), Some((600, 640)))]);
    assert_eq!(late(&s, &ended()), Ok(Late::default()));
    // Shared while the workload ended: before or after is not known.
    for opened in [(490, 500), (510, 515), (520, 530)] {
        let s = sharing(vec![range(4, 4, opened, Some((600, 640)))]);
        assert_eq!(late(&s, &ended()), Err("shared-while-the-workload-ended"));
    }
    // It does not matter for one that never came back.
    let s = sharing(vec![range(4, 0, (510, 515), None)]);
    assert_eq!(late(&s, &ended()), Ok(Late::default()));
}

#[test]
fn gaps_and_differences_withhold_every_range() {
    let good = sharing(vec![
        range(4, 1, (100, 110), Some((600, 640))),
        range(2, 2, (120, 130), Some((600, 640))),
    ]);
    let kept = not_given_back(&good).expect("complete");
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].range_id, "r-1");
    for reason in INCOMPLETE_REASONS {
        let mut s = good.clone();
        s.complete = false;
        s.reason = reason.into();
        assert_eq!(not_given_back(&s), Err(reason));
        assert_eq!(late(&s, &ended()), Err(reason));
    }
    let mut s = good.clone();
    s.crosscheck = "differs".into();
    s.crosscheck_pages = Some(-1);
    assert_eq!(not_given_back(&s), Err("page-tables-differ"));
    // Not compared is no contradiction: the calls stand alone.
    s.crosscheck = "unknown".into();
    s.crosscheck_reason = "sweep-missing".into();
    s.crosscheck_pages = None;
    assert_eq!(not_given_back(&s).map(|r| r.len()), Ok(1));
}

fn pair(sharing: Option<Sharing>) -> (Report, Session) {
    let exposure = SessionExposure {
        sources: vec![CoverageSource {
            source_id: SOURCE.into(),
            platform_cell: "sev-snp".into(),
            status: "available".into(),
            window_start_ns: 5,
            window_end_ns: 950,
            ..CoverageSource::example()
        }],
        sharing,
        ..Default::default()
    };
    let session = Session {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: 1,
        window_end_ns: 1000,
        env_mode: "sev-snp".into(),
        env_detection: "kernel_reported".into(),
        has_exposure: true,
        exposure: exposure.clone(),
        workload_boundary: Some(ended()),
        ..Session::default()
    };
    let report = Report {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: 1,
        window_end_ns: 1000,
        integrity_status: "verified".into(),
        exposure,
        has_exposure: true,
        ..Report::default()
    };
    (report, session)
}

/// Outcome, reason and numbers of each row.
type Answer = (&'static str, &'static str, Vec<(&'static str, u128)>);

fn answers((rep, session): &(Report, Session)) -> Vec<Answer> {
    let rows = rows(rep, session);
    assert_eq!(
        rows.each_ref().map(|r| r.question),
        [
            "not-given-back",
            "given-back",
            "given-back-late",
            "page-table-check"
        ]
    );
    rows.into_iter()
        .map(|r| (r.outcome, r.reason, r.observations))
        .collect()
}

#[test]
fn rows_state_pages_and_never_a_fault() {
    let mut first = range(4, 1, (100, 110), Some((600, 640)));
    first.failed_pages = 2;
    let all = vec![first, range(2, 2, (120, 130), Some((300, 310)))];
    // Old pages that came back can hide what the failed return did.
    let hidden = answers(&pair(Some(sharing(all.clone()))));
    assert_eq!(
        hidden[0].2,
        [
            ("ranges-at-least", 1),
            ("pages-at-least", 1),
            ("pages-with-a-failed-return-state-not-known", 2)
        ]
    );
    let got = answers(&pair(Some(with_old(sharing(all), Vec::new()))));
    assert_eq!(
        got[0],
        (
            "observed",
            "shared-while-recording-and-not-returned",
            vec![
                ("ranges", 1),
                ("pages", 3),
                ("pages-with-a-failed-return", 2)
            ]
        )
    );
    assert_eq!(got[1].0, "observed");
    assert_eq!(
        got[1].2,
        [
            ("shared-pages", 6),
            ("returned-pages", 3),
            ("returned-pages-without-a-share-seen", 0)
        ]
    );
    assert_eq!(
        got[2].2,
        [
            ("ranges", 1),
            ("returned-pages-in-these-ranges", 1),
            ("longest-delay-lower-ns", 80),
            ("longest-delay-upper-ns", 140),
        ]
    );
    assert_eq!(got[3].1, "page-tables-agree-with-the-calls");
    assert_eq!(got[3].2, [("pages-more-shared-than-the-calls-say", 0)]);
}

#[test]
fn nothing_kept_is_a_measured_zero_only_when_complete() {
    let whole = sharing(vec![range(4, 4, (100, 110), Some((300, 310)))]);
    let got = answers(&pair(Some(whole.clone())));
    assert_eq!(got[0].0, "measured-zero");
    assert_eq!(
        (got[2].0, &got[2].2[..]),
        ("measured-zero", &[("ranges", 0)][..])
    );
    assert_eq!(got[0].1, "every-page-shared-while-recording-was-returned");
    assert_eq!(
        got[2].1,
        "no-page-shared-while-recording-and-before-the-end-was-returned-after-it"
    );
    // Nothing shared is not everything returned.
    let none = with_old(sharing(Vec::new()), Vec::new());
    let got = answers(&pair(Some(none)));
    assert_eq!(
        (got[0].0, got[0].1),
        ("measured-zero", "nothing-shared-while-recording")
    );
    assert_eq!(got[2].2, [("ranges", 0)]);
    let mut gap = whole;
    gap.complete = false;
    gap.reason = "records-lost".into();
    gap.crosscheck = "unknown".into();
    gap.crosscheck_reason = "records-lost".into();
    gap.crosscheck_pages = None;
    for answer in answers(&pair(Some(gap))) {
        assert_eq!(answer, ("unknown", "records-lost", vec![]));
    }
}

/// `sharing` without a comparison, for `why`.
fn uncompared(ranges: Vec<SharedRange>, why: &str) -> Sharing {
    let mut s = sharing(ranges);
    s.crosscheck = "unknown".into();
    s.crosscheck_reason = why.into();
    s.crosscheck_pages = None;
    s.validate().expect("coherent");
    s
}

#[test]
fn a_failed_return_is_not_called_kept() {
    let mut tried = range(4, 0, (100, 110), None);
    tried.failed_pages = 4;
    // The page tables gained something else than the calls say.
    let s = uncompared(vec![tried.clone()], "failed-call");
    for answer in answers(&pair(Some(s))) {
        assert_eq!(answer, ("unknown", "failed-call", vec![]));
    }
    // Nothing to compare with: those pages are in no sum.
    let mut part = range(5, 1, (120, 130), Some((300, 310)));
    part.failed_pages = 1;
    let s = uncompared(vec![tried.clone(), part], "sweep-missing");
    let got = answers(&pair(Some(s)));
    assert_eq!(
        got[0].2,
        [
            ("ranges-at-least", 1),
            ("pages-at-least", 3),
            ("pages-with-a-failed-return-state-not-known", 5)
        ]
    );
    assert_eq!(got[1].2[1], ("returned-pages-at-least", 1));
    assert_eq!(
        got[1].2.last(),
        Some(&("pages-with-a-failed-return-state-not-known", 5))
    );
    // The failed call may have been the last return.
    assert_eq!((got[2].0, got[2].1), ("unknown", "failed-call"));
    // No other page is open: that is no zero, and no return either.
    let s = uncompared(vec![tried.clone()], "sweep-missing");
    let got = answers(&pair(Some(s)));
    assert_eq!(got[0], ("unknown", "failed-call", vec![]));
    assert_eq!(got[1].0, "observed");
    // Both sides agree: the return changed nothing.
    let got = answers(&pair(Some(with_old(sharing(vec![tried]), Vec::new()))));
    assert_eq!(
        got[0].2,
        [
            ("ranges", 1),
            ("pages", 4),
            ("pages-with-a-failed-return", 4)
        ]
    );
    assert_eq!(got[2].0, "measured-zero");
}

#[test]
fn a_failed_return_without_a_share_seen_is_in_the_row() {
    let mut failed = before("f", 0, (1, 2), (1, 2));
    (failed.calls, failed.failed_pages) = (0, 6);
    (failed.first, failed.last) = (None, None);
    let mut s = sharing(Vec::new());
    (s.returned_unseen_pages, s.failed_unseen_pages) = (0, 6);
    s.returned_before = vec![failed];
    let got = answers(&pair(Some(s.clone())));
    assert_eq!(got[0].1, "nothing-shared-while-recording");
    let key = "pages-with-a-failed-return-and-no-share-seen";
    assert_eq!(got[0].2.last(), Some(&(key, 6)));
    assert_eq!((got[1].0, got[2].0), ("measured-zero", "measured-zero"));
    // Nothing to compare with: some may have come back.
    (s.crosscheck, s.crosscheck_reason) = ("unknown".into(), "sweep-missing".into());
    s.crosscheck_pages = None;
    let got = answers(&pair(Some(s)));
    let key = "pages-with-a-failed-return-and-no-share-seen-state-not-known";
    assert_eq!(got[0].2.last(), Some(&(key, 6)));
    assert_eq!(got[1].0, "observed");
    assert_eq!(got[2], ("unknown", "failed-call", vec![]));
}

#[test]
fn a_difference_withholds_the_ranges_and_shows_the_pages() {
    let mut s = sharing(vec![range(4, 0, (100, 110), None)]);
    s.crosscheck = "differs".into();
    s.crosscheck_pages = Some(-3);
    let got = answers(&pair(Some(s)));
    for answer in &got[..3] {
        assert_eq!(answer, &("unknown", "page-tables-differ", vec![]));
    }
    assert_eq!(got[3].1, "page-tables-differ-from-the-calls");
    assert_eq!(got[3].2, [("pages-fewer-shared-than-the-calls-say", 3)]);
}

#[test]
fn unproved_captures_and_other_guests_withhold_everything() {
    type Edit = fn(&mut Report, &mut Session);
    let edits: [(&str, Edit); 7] = [
        ("capture-or-metadata-unverified", |r, _| {
            r.integrity_status = "unverified".into()
        }),
        ("capture-or-metadata-unverified", |_, s| {
            s.end_reason = "in_progress".into()
        }),
        ("capture-or-metadata-unverified", |_, s| {
            s.exposure.sharing.as_mut().unwrap().returned_unseen_pages = 4
        }),
        ("platform-not-supported", |_, s| s.env_mode = "tdx".into()),
        ("platform-not-supported", |r, s| {
            s.exposure.sources[0].platform_cell = "hyper-v".into();
            r.exposure = s.exposure.clone();
        }),
        ("sharing-not-recorded", |r, s| {
            s.exposure.sharing = None;
            r.exposure = s.exposure.clone();
        }),
        ("quarantined", |r, s| {
            s.exposure.sources[0].status = "unavailable".into();
            s.exposure.sources[0].reason = "quarantined".into();
            r.exposure = s.exposure.clone();
        }),
    ];
    for (why, edit) in edits {
        let (mut rep, mut session) = pair(Some(sharing(vec![range(4, 0, (100, 110), None)])));
        edit(&mut rep, &mut session);
        for answer in answers(&(rep, session)) {
            assert_eq!(answer, ("unknown", why, vec![]));
        }
    }
    // Without a workload only the late row has nothing to compare with.
    let (rep, mut session) = pair(Some(sharing(vec![range(4, 0, (100, 110), None)])));
    session.workload_boundary = None;
    let got = answers(&(rep, session));
    assert_eq!(got[2].1, "workload-end-not-recorded");
    assert_eq!(got[0].0, "observed");
}

/// `range`, shared by `function` in `module`.
fn shared_by(
    mut range: SharedRange,
    function: &str,
    module: Option<&str>,
    reason: &str,
) -> SharedRange {
    range.sharer = Sharer {
        function: function.into(),
        module: module.map(str::to_string),
        module_loaded_at_end: module.map(|name| name != "gone_module"),
        reason: reason.into(),
    };
    range
}

fn open(pages: u64) -> SharedRange {
    range(pages, 0, (100, 110), None)
}

/// Two sharers of the same size, one with two ranges, one not named, one
/// that took everything back.
fn several() -> Vec<SharedRange> {
    vec![
        shared_by(open(2), "vring_alloc_queue", None, "named"),
        shared_by(open(3), "gve_alloc", Some("gone_module"), "named"),
        shared_by(
            range(4, 1, (120, 130), Some((300, 310))),
            "snp_msg_alloc",
            Some("sev_guest"),
            "named",
        ),
        shared_by(open(1), "gve_alloc", Some("gone_module"), "named"),
        shared_by(open(2), "vring_alloc_queue", None, "stack-too-deep"),
        shared_by(
            range(9, 9, (120, 130), Some((300, 310))),
            "returned_all",
            None,
            "named",
        ),
        open(1),
    ]
}

#[test]
fn open_ranges_are_grouped_by_who_shared_them() {
    let of = |ranges: Vec<SharedRange>| {
        let groups = by_sharer(&sharing(ranges)).expect("complete");
        groups
            .into_iter()
            .map(|g| {
                let s = g.sharer;
                (s.function, s.module, s.reason, g.ranges, g.pages)
            })
            .collect::<Vec<_>>()
    };
    let row = |f: &str, m: Option<&str>, r: &str, n, p| {
        (f.to_string(), m.map(str::to_string), r.to_string(), n, p)
    };
    let want = [
        row("gve_alloc", Some("gone_module"), "named", 2, 4),
        row("snp_msg_alloc", Some("sev_guest"), "named", 1, 3),
        // A module that is not known is not "no module".
        row("vring_alloc_queue", None, "named", 1, 2),
        row("vring_alloc_queue", None, "stack-too-deep", 1, 2),
        row("unknown", None, "stack-not-read", 1, 1),
    ];
    assert_eq!(of(several()), want);
    let mut other_way = several();
    other_way.reverse();
    assert_eq!(of(other_way), want);
    // What withholds the ranges withholds who shared them.
    let mut s = sharing(several());
    s.crosscheck = "differs".into();
    assert_eq!(by_sharer(&s), Err("page-tables-differ"));
}

#[test]
fn calls_that_were_not_recorded_name_the_check() {
    let (mut rep, mut session) = pair(Some(sharing(Vec::new())));
    for sources in [&mut rep.exposure.sources, &mut session.exposure.sources] {
        sources.retain(|s| s.capability() != "object-lifetimes");
    }
    for row in rows(&rep, &session) {
        assert_eq!(row.reason, "source-not-recorded");
        assert!(
            row.next_check
                .contains("memveil doctor --capability object-lifetimes"),
            "{}",
            row.next_check
        );
    }
}

#[test]
fn a_failed_return_still_withholds_what_is_late() {
    let [late_one, mut at_end, _] = kinds();
    at_end.pages = 3;
    at_end.failed_pages = 1;
    let s = uncompared(vec![late_one, at_end], "sweep-missing");
    assert_eq!(late(&s, &ended()), Err(FAILED_CALL));
}
