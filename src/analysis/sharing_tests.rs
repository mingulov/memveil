// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::model::exposure::CoverageSource;
use crate::model::integrity::Commitment;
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
        sharer: None,
    }
}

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
            upper_ns: 200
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
    // One that touches the end can be either.
    for last in [(400, 500), (510, 515), (520, 600)] {
        let s = sharing(vec![range(4, 4, (100, 110), Some(last))]);
        assert_eq!(late(&s, &ended()), Err("returned-while-the-workload-ended"));
    }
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
            capability: "object-lifetimes".into(),
            platform_cell: "sev-snp".into(),
            status: "available".into(),
            profile_id: "fixture-1".into(),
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
        finalized: true,
        window_start_ns: 1,
        window_end_ns: 1000,
        env_mode: "sev_snp".into(),
        env_detection: "kernel_reported".into(),
        has_integrity: true,
        has_commitment: true,
        commitment: Commitment {
            version: "4".into(),
            ..Commitment::default()
        },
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
        commitment_status: "verified".into(),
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
    let s = sharing(vec![first, range(2, 2, (120, 130), Some((300, 310)))]);
    let got = answers(&pair(Some(s)));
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
            ("returned-pages-without-a-share-seen", 3)
        ]
    );
    assert_eq!(
        got[2].2,
        [
            ("ranges", 1),
            ("returned-pages-in-these-ranges", 1),
            ("longest-delay-lower-ns", 80),
            ("longest-delay-upper-ns", 140),
            ("returned-pages-without-a-share-seen-time-not-known", 3)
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
        (
            "measured-zero",
            &[
                ("ranges", 0),
                ("returned-pages-without-a-share-seen-time-not-known", 3)
            ][..]
        )
    );
    assert_eq!(got[0].1, "every-page-shared-while-recording-was-returned");
    assert_eq!(
        got[2].1,
        "no-page-shared-while-recording-and-before-the-end-was-returned-after-it"
    );
    // Nothing shared is not everything returned.
    let mut none = sharing(Vec::new());
    none.returned_unseen_pages = 0;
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
            ("ranges", 1),
            ("pages", 3),
            ("pages-with-a-failed-return-state-not-known", 5)
        ]
    );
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
    let got = answers(&pair(Some(sharing(vec![tried]))));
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
            r.commitment_status = "mismatch".into()
        }),
        ("capture-or-metadata-unverified", |_, s| s.finalized = false),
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
