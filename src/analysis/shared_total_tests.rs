// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::first_run::project;
use crate::capture::direct_map::{
    ClassCounts, SweepControl, SweepPlan, TRAVERSAL_BUDGET, TraversalBackend, TraversalOutcome,
    build_traversal_coverage, build_traversal_sample, capture_traversal,
};
use crate::model::{
    exposure::{BaselineSample, CoverageSource},
    session::SessionExposure,
};
use crate::platform::{reader::open_evidence_reader, test_support::TestDir};
use crate::render::shared::{Fact, Screen, has_unknown, screen, text};
use std::fmt::Write as _;

type Pair = (Report, Session);
type Edit = fn(&mut SessionExposure);

/// One finished sweep: its coverage row and its sample.
fn sweep(id: &str, from: u64, to: u64) -> (CoverageSource, BaselineSample) {
    let mut row = CoverageSource {
        source_id: "census.direct-map".into(),
        platform_cell: "sev-snp".into(),
        status: "available".into(),
        reason: "none".into(),
        window_start_ns: from,
        window_end_ns: to,
        ..CoverageSource::example()
    };
    for channel in &mut row.quality {
        channel.status = "complete_for_scope".into();
        channel.loss = None;
    }
    let sample = BaselineSample {
        sample_id: id.into(),
        source_id: "census.direct-map".into(),
        start_ns: from,
        end_ns: to,
        counts: [
            ("direct-1g-leaves", 0),
            ("direct-2m-leaves", 1929),
            ("direct-4k-slots", 21_603),
            ("direct-enc-marked-slots", 943_289),
            ("direct-unmapped-slots", 301_469),
        ]
        .map(|(key, n)| (key.to_string(), n))
        .to_vec(),
        units: "count".into(),
        visited: 1_310_720,
        returned: 1_310_720,
        bounded: false,
        quality: row.quality.clone(),
    };
    (row, sample)
}

fn guest() -> Pair {
    let (first_row, first) = sweep("direct-map-baseline", 2, 10);
    let (last_row, last) = sweep("direct-map-close", 90, 98);
    let exposure = SessionExposure {
        sources: vec![first_row, last_row],
        samples: vec![first, last],
        ..Default::default()
    };
    let session = Session {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: 1,
        window_end_ns: 100,
        env_mode: "sev-snp".into(),
        env_detection: "kernel_reported".into(),
        has_exposure: true,
        exposure: exposure.clone(),
        ..Session::default()
    };
    let report = Report {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: 1,
        window_end_ns: 100,
        integrity_status: "verified".into(),
        exposure,
        has_exposure: true,
        ..Report::default()
    };
    (report, session)
}

/// The same edit on both copies, as a recording would carry it.
fn edited(edit: impl Fn(&mut SessionExposure)) -> Pair {
    let (mut rep, mut session) = guest();
    edit(&mut session.exposure);
    rep.exposure = session.exposure.clone();
    (rep, session)
}

fn set(sample: &mut BaselineSample, key: &str, n: u64) {
    sample.counts.iter_mut().find(|(k, _)| k == key).unwrap().1 = n;
}

fn why((rep, session): &Pair) -> &'static str {
    shared_total(rep, session).unwrap_err()
}

#[test]
fn census_pair_yields_shared_total() {
    // The two sweeps differ, so using the earlier one would show.
    let (rep, session) = edited(|e| set(&mut e.samples[0], "direct-enc-marked-slots", 900_000));
    let total = shared_total(&rep, &session).unwrap();
    assert_eq!(total.mapped_pages, 1_009_251);
    assert_eq!(total.shared_pages, 65_962);
    assert_eq!(total.sample, (90, 98));
}

#[test]
fn one_gigabyte_leaves_count_in_full() {
    let (rep, session) = edited(|e| {
        let close = &mut e.samples[1];
        set(close, "direct-1g-leaves", 1);
        set(close, "direct-unmapped-slots", 301_469 - 262_144);
    });
    let total = shared_total(&rep, &session).unwrap();
    assert_eq!(total.mapped_pages, 1_271_395);
    assert_eq!(total.shared_pages, 328_106);
}

#[test]
fn zero_marked_is_unknown_not_all_shared() {
    let pair = edited(|e| set(&mut e.samples[1], "direct-enc-marked-slots", 0));
    assert_eq!(why(&pair), "no-encrypted-pages-seen");
}

#[test]
fn a_guest_without_known_marks_withholds_the_total() {
    for (mode, detection, cell) in [
        // The cell of another type.
        ("tdx", "kernel_reported", "sev-snp"),
        ("sev", "kernel_reported", "sev-es"),
        // SNP under a Hyper-V paravisor: the mark has another meaning (vTOM).
        ("sev-snp", "kernel_reported", "hyper-v"),
        ("tdx", "kernel_reported", "hyper-v"),
        ("none", "kernel_reported", "none"),
        ("sev", "kernel_reported", "none"),
        ("unknown", "unverified", "unknown"),
        // Isolation only the hypervisor states.
        ("unknown", "unverified", "hyper-v"),
        ("sev-snp", "conflicting", "sev-snp"),
        ("none", "kernel_reported", "sev-snp"),
    ] {
        for marked in [943_289, 0, u64::MAX] {
            let (mut rep, mut session) = edited(|e| {
                for row in &mut e.sources {
                    row.platform_cell = cell.into();
                }
                set(&mut e.samples[1], "direct-enc-marked-slots", marked);
            });
            session.env_mode = mode.into();
            session.env_detection = detection.into();
            rep.env.mode = mode.into();
            let pair = (rep, session);
            assert_eq!(why(&pair), "platform-not-supported", "{mode} {cell}");
        }
    }
    // Without a census the platform still answers first.
    let (rep, mut session) = edited(|e| *e = SessionExposure::default());
    session.env_mode = "unknown".into();
    session.env_detection = "unverified".into();
    assert_eq!(why(&(rep, session)), "platform-not-supported");
}

/// The same recording from a guest of another type.
fn guest_of(mode: &str, cell: &str, edit: impl Fn(&mut SessionExposure)) -> Pair {
    let (mut rep, mut session) = edited(|e| {
        for row in &mut e.sources {
            row.platform_cell = cell.into();
        }
        edit(e);
    });
    session.env_mode = mode.into();
    rep.env.mode = mode.into();
    (rep, session)
}

#[test]
fn plain_sev_guests_have_the_same_total() {
    let (rep, session) = guest();
    let snp = shared_total(&rep, &session).expect("a total");
    for (mode, cell) in [("sev", "sev"), ("sev-es", "sev-es")] {
        let (rep, session) = guest_of(mode, cell, |_| {});
        assert_eq!(shared_total(&rep, &session).expect(mode), snp);
    }
}

/// A TDX guest: 65,962 pages have the mark, and the kernel counts this many.
fn tdx(kernel: Option<u64>) -> Pair {
    guest_of("tdx", "tdx", |e| {
        for sample in &mut e.samples {
            sample
                .counts
                .retain(|(key, _)| key != "direct-enc-marked-slots");
            let mark = ("direct-shared-marked-slots".to_string(), 65_962);
            sample.counts.push(mark);
            let count = kernel.map(|n| ("kernel-shared-slots".to_string(), n));
            sample.counts.extend(count);
            sample.counts.sort();
        }
    })
}

#[test]
fn on_tdx_the_total_is_what_the_kernel_counts_too() {
    let (rep, session) = tdx(Some(65_962));
    let total = shared_total(&rep, &session).expect("a total");
    assert_eq!((total.shared_pages, total.mark_shared), (65_962, true));
    assert_eq!(total.mapped_pages, 1_009_251);
    assert_eq!(why(&tdx(Some(65_961))), "kernel-count-differs");
    assert_eq!(why(&tdx(None)), "no-kernel-count");
}

/// The VBS guest of a real Hyper-V, with what its kernel lists.
const VBS: [(&str, u64); 10] = [
    ("kernel-shared-slots", 70_619),
    ("shared-pool-slots", 65_536),
    ("pool-slots", 65_536),
    ("dma-pool-slots", 384),
    ("vmbus-ring-slots", 344),
    ("vmbus-network-slots", 4351),
    ("vmbus-channels", 5),
    ("vmbus-hidden-rings", 0),
    ("vmbus-hidden-buffers", 0),
    ("shared-unmarked-slots", 5083),
];

/// An isolated guest of Hyper-V with these counts; `marked` pages have the mark
/// of shared pages, if there is one.
fn on_hyperv_with(kind: &str, marked: Option<u64>, classes: &[(&str, u64)]) -> Pair {
    let mark = match marked {
        Some(marked) => ("direct-shared-marked-slots", marked),
        None => ("direct-enc-marked-slots", 0),
    };
    let (mut rep, mut session) = guest_of("unknown", "hyper-v", |e| {
        for sample in &mut e.samples {
            let counts = &mut sample.counts;
            counts.retain(|(key, _)| key != "direct-enc-marked-slots");
            let more = classes.iter().chain([&mark]);
            counts.extend(more.map(|(key, n)| (key.to_string(), *n)));
            counts.sort();
        }
    });
    session.env_detection = "unverified".into();
    rep.env.detection = "unverified".into();
    session.evidence.push(crate::model::session::EvidenceItem {
        item_type: "provenance".into(),
        source: "guest.hypervisor_isolation".into(),
        interpretation: format!("{kind} paravisor=absent (stated by the hypervisor)"),
    });
    (rep, session)
}

fn vbs_but(name: &str, n: Option<u64>) -> Pair {
    let mut classes = VBS.to_vec();
    classes.retain(|(key, _)| *key != name);
    classes.extend(n.map(|n| (name, n)));
    on_hyperv_with("vbs", None, &classes)
}

#[test]
fn on_hyperv_the_total_is_the_kernels_own_list() {
    let pair = on_hyperv_with("vbs", None, &VBS);
    let total = shared_total(&pair.0, &pair.1).expect("a total");
    assert_eq!(total.shared_pages, 70_619);
    assert_eq!(total.mapped_pages, 1_009_251);
    assert!(total.listed && !total.mark_shared);
    let split = Split {
        pool: 65_536,
        dma_pools: Some(384),
        rings: Some(344),
        network: Some(4351),
        other: 4,
        kinds: Ok(vec![("other-unmarked-bytes", 4)]),
    };
    assert_eq!(total.split, Ok(split));
    assert_eq!(
        part_lines(&pair),
        [
            "I/O bounce pool: 256.0 MiB",
            "DMA pools: 1.5 MiB, kernel reserve for device buffers",
            "network buffers: 17.0 MiB, receive and send buffers of the Hyper-V network device",
            "device messages: 1.3 MiB, 5 device channels, readable by the host",
            "other: 16 KiB, owner not identified",
            "kernel: 16 KiB, in use by it or given back a moment ago",
        ]
    );
    let row = &project(&pair.0, &pair.1)[0];
    assert_eq!(row.reason, "pages-in-the-kernels-list-of-shared-pages");
    assert!(row.next_check.contains("kernel's own list"), "{row:?}");

    // What the devices use could not be read: it stays in the rest.
    let pair = vbs_but("vmbus-ring-slots", None);
    let total = shared_total(&pair.0, &pair.1).expect("a total");
    assert_eq!(total.split.expect("a split").other, 4 + 344 + 4351);
    let lines = part_lines(&pair);
    let line = "device messages: unknown: it could not be read and is part of other";
    assert!(lines.iter().any(|l| l == line), "{lines:?}");
    // Another driver has the network device.
    let lines = part_lines(&vbs_but("vmbus-network-slots", None));
    let line = "network buffers: unknown: it could not be read and is part of other";
    assert!(lines.iter().any(|l| l == line), "{lines:?}");
    // Parts that do not fit.
    let pair = vbs_but("vmbus-ring-slots", Some(5000));
    let total = shared_total(&pair.0, &pair.1).expect("a total");
    assert_eq!(total.split, Err("parts-exceed-total"));
}

#[test]
fn on_hyperv_a_mark_must_say_the_same_as_the_list() {
    for kind in ["sev-snp", "tdx", "unknown"] {
        let of = |marked| on_hyperv_with(kind, Some(marked), &VBS);
        let (rep, session) = of(70_619);
        let total = shared_total(&rep, &session).expect(kind);
        assert_eq!((total.shared_pages, total.mark_shared), (70_619, true));
        assert_eq!(why(&of(70_618)), "kernel-count-differs");
        assert_eq!(why(&of(0)), "kernel-count-differs");
        assert_eq!(both_counts(&of(70_618).1), Some((70_619, 70_618)));
    }
    // The same where the mark says private.
    let private = |marked| {
        let (mut rep, mut session) = on_hyperv_with("sev-snp", None, &VBS);
        for exposure in [&mut rep.exposure, &mut session.exposure] {
            for sample in &mut exposure.samples {
                set(sample, "direct-enc-marked-slots", marked);
            }
        }
        (rep, session)
    };
    let (rep, session) = private(1_009_251 - 70_619);
    let total = shared_total(&rep, &session).expect("a total");
    assert_eq!(total.shared_pages, 70_619);
    assert_eq!(why(&private(1_009_251)), "kernel-count-differs");
}

/// The recorder's line about a list that it did not use.
fn without_list((rep, mut session): Pair, why: &str) -> Pair {
    session.evidence.push(crate::model::session::EvidenceItem {
        item_type: "provenance".into(),
        source: "census.direct-map".into(),
        interpretation: format!("direct-map-close: no list of shared pages: {why}"),
    });
    (rep, session)
}

#[test]
fn a_count_that_is_no_list_is_not_called_one() {
    use crate::capture::opened::LIST_NOT_READ;
    let gone = "no readable symbol";
    // TDX without a paravisor counts for itself, and must agree with the mark.
    let tdx = |kernel, why| {
        let (rep, mut session) = on_hyperv_with("tdx", Some(65_962), &[]);
        let mut pair = (rep, session.clone());
        for exposure in [&mut pair.0.exposure, &mut session.exposure] {
            for sample in &mut exposure.samples {
                sample.counts.push(("kernel-shared-slots".into(), kernel));
            }
        }
        (session.env_mode, session.env_detection) = ("tdx".into(), "kernel_reported".into());
        without_list((pair.0, session), why)
    };
    for line in [gone, LIST_NOT_READ] {
        let (rep, session) = tdx(65_962, line);
        let total = shared_total(&rep, &session).expect("a total");
        assert_eq!((total.shared_pages, total.listed), (65_962, false));
        assert_eq!(why(&tdx(65_961, line)), "kernel-count-differs");
        // Nobody else has such a count.
        let pair = without_list(on_hyperv_with("vbs", None, &VBS), line);
        assert_ne!(why(&pair), "kernel-count-differs");
    }
    let pair = without_list(vbs_but("kernel-shared-slots", None), LIST_NOT_READ);
    assert_eq!(why(&pair), "kernel-list-not-read");
    let next = next_step("kernel-list-not-read", &pair.1);
    assert!(next.contains("Record again"), "{next}");
    let pair = without_list(vbs_but("kernel-shared-slots", None), gone);
    assert_eq!(why(&pair), "no-kernel-list");
}

#[test]
fn on_hyperv_without_the_list_there_is_no_total() {
    let pair = vbs_but("kernel-shared-slots", None);
    assert_eq!(why(&pair), "no-kernel-list");
    let next = next_step("no-kernel-list", &pair.1);
    assert!(next.contains("This kernel has none"), "{next}");
    // Signs that contradict each other are no isolation.
    let (rep, mut session) = on_hyperv_with("vbs", None, &VBS);
    session.env_detection = "conflicting".into();
    assert_eq!(why(&(rep, session)), "platform-not-supported");
}

#[test]
fn the_rule_of_the_other_mark_gives_no_total() {
    // Read by the wrong rule, private pages would be called shared.
    assert_eq!(why(&guest_of("tdx", "tdx", |_| {})), "sweep-incomplete");
    let (mut rep, mut session) = tdx(Some(65_962));
    for exposure in [&mut rep.exposure, &mut session.exposure] {
        for row in &mut exposure.sources {
            row.platform_cell = "sev-snp".into();
        }
    }
    session.env_mode = "sev-snp".into();
    assert_eq!(why(&(rep, session)), "sweep-incomplete");
}

#[test]
fn missing_census_is_named() {
    let pair = edited(|e| *e = SessionExposure::default());
    assert_eq!(why(&pair), "census-not-recorded");
}

#[test]
fn partial_close_sweep_withholds() {
    let edits: [(&str, Edit); 18] = [
        ("row partial", |e| {
            e.sources[1].status = "partial".into();
            e.sources[1].reason = "quarantined".into();
        }),
        ("row quality", |e| {
            e.sources[1].quality[0].status = "partial".into()
        }),
        ("row loss", |e| e.sources[1].quality[1].loss = Some(1)),
        ("sample quality", |e| {
            e.samples[1].quality[1].status = "partial".into()
        }),
        ("bounded", |e| e.samples[1].bounded = true),
        ("slots not visited", |e| e.samples[1].returned -= 1),
        ("classes do not add up", |e| {
            set(&mut e.samples[1], "direct-unmapped-slots", 301_468)
        }),
        ("missing class", |e| {
            e.samples[1].counts.retain(|(k, _)| k != "direct-1g-leaves");
        }),
        ("refused sweep", |e| e.samples[1].counts.clear()),
        ("no closing sample", |e| {
            e.samples.pop();
        }),
        ("no closing sweep", |e| {
            e.samples.pop();
            e.sources.pop();
        }),
        ("no row for the window", |e| e.sources[1].window_end_ns = 97),
        ("two rows for one window", |e| {
            let row = e.sources[1].clone();
            e.sources.push(row);
        }),
        ("two closing samples", |e| {
            let sample = e.samples[1].clone();
            e.samples.push(sample);
        }),
        ("missing mark count", |e| {
            e.samples[1]
                .counts
                .retain(|(k, _)| k != "direct-enc-marked-slots");
        }),
        ("other units", |e| e.samples[1].units = "bytes".into()),
        ("closing sweep is not the last", |e| {
            e.samples[0].start_ns = 95;
            e.samples[0].end_ns = 99;
        }),
        ("outside the recording", |e| {
            e.samples[1].end_ns = 101;
            e.sources[1].window_end_ns = 101;
        }),
    ];
    for (name, edit) in edits {
        assert_eq!(why(&edited(edit)), "sweep-incomplete", "{name}");
    }
}

#[test]
fn incomplete_first_sweep_does_not_matter() {
    let (rep, session) = edited(|e| {
        e.sources[0].status = "unavailable".into();
        e.sources[0].reason = "quarantined".into();
        e.samples[0].counts.clear();
    });
    assert_eq!(shared_total(&rep, &session).unwrap().shared_pages, 65_962);
}

#[test]
fn unsealed_capture_withholds() {
    let edits: [fn(&mut Report, &mut Session); 4] = [
        |r, _| r.integrity_status = "unverified".into(),
        |_, s| s.end_reason = "in_progress".into(),
        |r, _| r.session_id = "other".into(),
        |r, _| set(&mut r.exposure.samples[1], "direct-enc-marked-slots", 1),
    ];
    for (i, edit) in edits.into_iter().enumerate() {
        let (mut rep, mut session) = guest();
        edit(&mut rep, &mut session);
        let pair = (rep, session);
        assert_eq!(why(&pair), "capture-or-metadata-unverified", "{i}");
    }
}

#[test]
fn marked_above_mapped_withholds() {
    let over = edited(|e| set(&mut e.samples[1], "direct-enc-marked-slots", 1_009_252));
    assert_eq!(why(&over), "sweep-incomplete");
    for key in ["direct-4k-slots", "direct-2m-leaves", "direct-1g-leaves"] {
        let huge = edited(|e| set(&mut e.samples[1], key, u64::MAX));
        assert_eq!(why(&huge), "sweep-incomplete", "{key}");
    }
}

/// The line below the total, after these edits of the opening sweep.
fn since((mut rep, mut session): Pair, edit: impl Fn(&mut SessionExposure)) -> Option<String> {
    edit(&mut session.exposure);
    rep.exposure = session.exposure.clone();
    let page = text(&screen(&rep, &session));
    let label = "  since the start     ";
    let at = page.find(label)? + label.len();
    // A line that goes on begins below the text.
    let lines = page[at..].split("\n                      ");
    let line = lines.collect::<Vec<_>>().join(" ");
    Some(line.lines().next().unwrap().to_string())
}

fn since_vbs(edits: &'static [(&str, u64)]) -> Option<String> {
    since(on_hyperv_with("vbs", None, &VBS), |e| {
        for (key, n) in edits {
            set(&mut e.samples[0], key, *n);
        }
    })
}

#[test]
fn the_line_below_the_total_says_what_changed_since_the_start() {
    let line = |text: &str| Some(text.to_string());
    assert_eq!(since_vbs(&[]), line("no change"));
    // The network device had no buffers yet.
    assert_eq!(
        since_vbs(&[
            ("kernel-shared-slots", 70_619 - 4608),
            ("vmbus-network-slots", 0),
            ("vmbus-ring-slots", 344 - 257),
            ("shared-unmarked-slots", 5083 - 4608),
        ]),
        line(
            "+18.0 MiB (257.9 MiB -> 275.9 MiB): network buffers +17.0 MiB, device messages +1.0 MiB"
        )
    );
    // Equal in total, and elsewhere.
    assert_eq!(
        since_vbs(&[
            ("shared-pool-slots", 65_536),
            ("dma-pool-slots", 385),
            ("vmbus-ring-slots", 343)
        ]),
        line("no change in total: DMA pools -4 KiB, device messages +4 KiB")
    );
    // Read only at the end: they could have changed.
    let unread = |keys: &'static [&str]| {
        since(on_hyperv_with("vbs", None, &VBS), |e| {
            e.samples[0]
                .counts
                .retain(|(key, _)| !keys.contains(&key.as_str()));
        })
    };
    assert_eq!(
        unread(&["dma-pool-slots"]),
        line("no change in total; places not compared: the DMA pools could not be read")
    );
    assert_eq!(
        unread(&["shared-pool-slots"]),
        line("no change in total; places not compared: the I/O bounce pool could not be located")
    );
    let (rep, session) = edited(|e| {
        for (sample, pool) in e.samples.iter_mut().zip([65_536, 65_535]) {
            let counts = REAL.iter().map(|(key, n)| match *key {
                "shared-pool-slots" => (key.to_string(), pool),
                _ => (key.to_string(), *n),
            });
            sample.counts.extend(counts);
        }
    });
    assert_eq!(
        since((rep, session), |_| {}),
        line("no change in total: I/O bounce pool -4 KiB, other +4 KiB")
    );
}

#[test]
fn a_start_that_was_not_read_in_full_is_unknown_and_the_total_stays() {
    let cases: [(Edit, &str); 3] = [
        (
            |e| e.samples[0].bounded = true,
            "unknown: the page tables could not be read in full",
        ),
        (
            |e| {
                e.samples.remove(0);
            },
            "unknown: the page tables were not read twice",
        ),
        (
            |e| set(&mut e.samples[0], "direct-enc-marked-slots", 0),
            "unknown: no page is marked as encrypted, so the mark says nothing",
        ),
    ];
    for (edit, want) in cases {
        assert_eq!(since(guest(), edit).as_deref(), Some(want));
        let (rep, session) = edited(edit);
        assert!(shared_total(&rep, &session).is_ok(), "{want}");
        // `--strict` counts it.
        assert!(has_unknown(&screen(&rep, &session)), "{want}");
    }
    // The numbers of the end are not those of the start.
    let line = since(tdx(Some(65_962)), |e| {
        set(&mut e.samples[0], "kernel-shared-slots", 65_961);
    });
    assert_eq!(
        line.as_deref(),
        Some("unknown: the kernel counts another number of shared pages than the page tables show")
    );
    // Without a total there is nothing to compare.
    assert_eq!(since(guest(), |e| e.samples[1].bounded = true), None);
}

#[test]
fn an_image_that_one_sweep_read_is_left_out_of_the_change() {
    // The opening sweep counts five pages of the image more, the closing none.
    let with_image = |at: usize| {
        edited(|e| {
            let image = ("image-shared-slots".to_string(), 5);
            e.samples[at].counts.push(image);
        })
    };
    for at in [0, 1] {
        let (rep, session) = with_image(at);
        let screen = screen(&rep, &session);
        let start = fact(&screen, "shared-at-start");
        assert_eq!(start.reason, "compared-without-the-kernel-image");
        assert_eq!(start.get("change-pages"), Some("0"));
        assert_eq!(start.get("kernel-image-bytes").is_some(), at == 0);
        assert_eq!(
            since((rep, session), |_| {}).as_deref(),
            // This guest has no pool in its sweeps.
            Some(concat!(
                "no change in total, without the kernel image; ",
                "places not compared: the I/O bounce pool could not be located"
            ))
        );
    }
}

#[test]
fn a_line_of_the_recorder_counts_for_its_own_sweep() {
    let both = || {
        edited(|e| {
            for sample in &mut e.samples {
                let counts = REAL.iter().map(|(key, n)| (key.to_string(), *n));
                sample.counts.extend(counts);
            }
        })
    };
    let pool_known = |handle: &str| {
        let line = format!("{handle}: no split: pool-differs");
        let (rep, session) = with_evidence(both(), &line);
        let screen = screen(&rep, &session);
        let start = fact(&screen, "shared-at-start");
        assert_eq!(start.get("change-pages"), Some("0"));
        let end = screen.lines.iter().any(|f| f.id == "bounce-pool");
        (start.get("bounce-pool-bytes").is_some(), end)
    };
    assert_eq!(pool_known("direct-map-baseline"), (false, true));
    assert_eq!(pool_known("direct-map-close"), (true, false));
}

#[test]
fn the_screen_opens_with_the_total() {
    let (rep, session) = guest();
    let rows = project(&rep, &session);
    let row = &rows[0];
    assert_eq!(row.question, "shared-with-host");
    assert_eq!(row.outcome, "observed");
    assert_eq!(
        row.observations,
        vec![
            ("shared-bytes", 270_180_352),
            ("mapped-bytes", 4_133_892_096)
        ]
    );
    assert_eq!(row.time_ns, Some((90, 98)));

    let screen = screen(&rep, &session);
    let page = text(&screen);
    let total = "SHARED AT THE END     257.7 MiB of 3.85 GiB mapped RAM (6.5%)\n";
    assert!(page.contains(total), "{page}");
    assert_eq!(row.next_check, NOT_COUNTED);
    assert!(NOT_COUNTED.contains("not the host's page state"));
    assert!(NOT_COUNTED.contains("the kernel image's decrypted section"));
    let fact = fact(&screen, "shared-at-end");
    assert_eq!(fact.get("note"), Some(NOT_COUNTED));
    let exact = ["shared-bytes", "mapped-bytes"].map(|key| fact.number(key));
    assert_eq!(exact, [Some(270_180_352), Some(4_133_892_096)]);
}

#[test]
fn refused_total_has_a_reason_and_no_number() {
    let (rep, session) = edited(|e| e.samples[1].bounded = true);
    let rows = project(&rep, &session);
    assert_eq!(rows[0].outcome, "unknown");
    assert_eq!(rows[0].reason, "sweep-incomplete");
    assert!(rows[0].observations.is_empty());
    let screen = screen(&rep, &session);
    assert_eq!(fact(&screen, "shared-at-end").reason, "sweep-incomplete");
    assert!(!text(&screen).contains("mapped RAM"));
}

fn next((rep, session): &Pair) -> &'static str {
    project(rep, session)[0].next_check
}

#[test]
fn next_step_fits_the_recorded_evidence() {
    let close = |status: &'static str, reason: &'static str| {
        edited(move |e| {
            e.sources[1].status = status.into();
            e.sources[1].reason = reason.into();
            e.samples[1].returned = 0;
            e.samples[1].counts.clear();
        })
    };
    let capped = next(&edited(|e| {
        e.sources[1].status = "partial".into();
        e.sources[1].reason = "quarantined".into();
        e.samples[1].bounded = true;
    }));
    assert!(capped.contains("limit"), "{capped}");
    let layout = next(&close("unavailable", "no-safe-source"));
    assert!(layout.contains("page-table layout"), "{layout}");
    for permanent in [capped, layout] {
        assert!(permanent.contains("will not help"), "{permanent}");
    }
    let hidden = next(&close("unavailable", "access-denied"));
    assert!(hidden.contains("CAP_SYS_ADMIN"), "{hidden}");
    assert!(hidden.contains("kptr_restrict"), "{hidden}");
    // A sweep that never started names its cause, not the limit.
    let never = next(&edited(|e| {
        e.sources[1].status = "unavailable".into();
        e.sources[1].reason = "access-denied".into();
        e.samples[1].bounded = true;
    }));
    assert_eq!(never, hidden);
    let refused = next(&close("unavailable", "quarantined"));
    assert!(refused.contains("doctor --capability census"), "{refused}");
    for other in [
        close("partial", "quarantined"),
        edited(|e| e.samples[1].returned -= 1),
        edited(|e| {
            e.samples.pop();
            e.sources.pop();
        }),
    ] {
        assert!(next(&other).contains("Record again"), "{}", next(&other));
    }
}

#[test]
fn next_step_names_the_fault_of_the_closing_sweep() {
    let with = |line: &str, bounded: bool| {
        let (rep, mut session) = edited(|e| {
            e.sources[1].status = "partial".into();
            e.sources[1].reason = "quarantined".into();
            e.samples[1].bounded = bounded;
        });
        session.evidence.push(crate::model::session::EvidenceItem {
            item_type: "provenance".into(),
            source: "census.direct-map".into(),
            interpretation: line.into(),
        });
        next(&(rep, session))
    };
    for (line, want) in [
        (
            "direct-map-close: sweep retries: 2 (chunk-read-failed, coverage-mismatch)",
            "page tables",
        ),
        (
            "direct-map-close: sweep retries: 1 (coverage-mismatch)",
            "did not add up",
        ),
        (
            "direct-map-close: gaps: 1 (memory-changed), up to 4 GiB",
            "added to or removed",
        ),
        (
            "direct-map-close: gaps: 1 (stopped), up to 4 GiB",
            "stop signal",
        ),
    ] {
        assert!(with(line, false).contains(want), "{line}");
        assert!(!with(line, false).contains("limit"), "{line}");
        assert!(with(line, true).contains(want), "{line}");
        assert!(with(line, true).contains("limit"), "{line}");
    }
    // How the last sweep ended comes before why an earlier one was repeated.
    let (rep, mut session) = edited(|e| e.sources[1].status = "partial".into());
    for line in [
        "direct-map-close: sweep retries: 1 (chunk-read-failed)",
        "direct-map-close: gaps: 1 (stopped), up to 4 GiB",
    ] {
        session.evidence.push(crate::model::session::EvidenceItem {
            item_type: "provenance".into(),
            source: "census.direct-map".into(),
            interpretation: line.into(),
        });
    }
    let stopped = next(&(rep, session));
    assert!(stopped.contains("stop signal"), "{stopped}");
    // The opening sweep and a plain limit change nothing.
    for line in [
        "direct-map-baseline: sweep retries: 1 (chunk-read-failed)",
        "direct-map-close: gaps: 1 (over-budget), up to 4 GiB",
    ] {
        assert!(with(line, true).starts_with("The sweep reached its limit"));
    }
}

#[test]
fn next_step_of_every_other_refusal() {
    let platform = |mode: &str, detection: &str| {
        let (rep, mut session) = guest();
        session.env_mode = mode.into();
        session.env_detection = detection.into();
        next(&(rep, session))
    };
    let known = platform("tdx", "kernel_reported");
    assert!(known.contains("is supported on"), "{known}");
    assert!(!known.contains("sudo"), "{known}");
    // Marked pages were read as root already.
    let marked = platform("unknown", "unverified");
    assert!(marked.contains("is supported on"), "{marked}");
    let unknown = |(rep, mut session): Pair| {
        session.env_mode = "unknown".into();
        session.env_detection = "unverified".into();
        next(&(rep, session))
    };
    let hidden = unknown(edited(|e| e.samples.clear()));
    assert!(hidden.contains("sudo"), "{hidden}");
    // Only root reads the page tables, and they were read.
    let unmarked = unknown(edited(|e| {
        for sample in &mut e.samples {
            set(sample, "direct-enc-marked-slots", 0);
        }
    }));
    assert!(unmarked.contains("is supported on"), "{unmarked}");
    assert!(!unmarked.contains("sudo"), "{unmarked}");
    let stated = |text: &str| {
        let (rep, mut session) = guest();
        session.env_mode = "unknown".into();
        session.env_detection = "unverified".into();
        session.evidence.push(crate::model::session::EvidenceItem {
            item_type: "provenance".into(),
            source: "guest.hypervisor_isolation".into(),
            interpretation: text.into(),
        });
        next(&(rep, session))
    };
    let isolated = "snp paravisor=present (stated by the hypervisor, not attested)";
    // The marks alone say nothing on Hyper-V.
    let hypervisor = stated(isolated);
    assert!(hypervisor.contains("the kernel's own list"), "{hypervisor}");
    let census = next(&edited(|e| *e = SessionExposure::default()));
    assert!(census.contains("--capability census"), "{census}");
    assert!(census.contains("isolated guest of Hyper-V"), "{census}");
    let marks = next(&edited(|e| {
        set(&mut e.samples[1], "direct-enc-marked-slots", 0)
    }));
    assert!(marks.contains("cannot tell shared from private"), "{marks}");
    let (mut rep, session) = guest();
    rep.integrity_status = "unverified".into();
    assert!(next(&(rep, session)).contains("let the recording finish"));
}

/// A sweep that would grade itself complete over whatever it is given.
struct Eager;

impl TraversalBackend for Eager {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        let span = plan.end_slot - plan.start_slot;
        TraversalOutcome {
            counts: ClassCounts {
                slots_4k: span,
                marked: span - 1,
                ..ClassCounts::default()
            },
            visited_slots: span,
            range_slots: span,
            gaps: Vec::new(),
            wall_ms: 0,
            complete: true,
            start_ns: 0,
            end_ns: 0,
            ..TraversalOutcome::default()
        }
    }
}

fn recorded_with_iomem(iomem: &str) -> Pair {
    let tmp = TestDir::create("memveil-shared-total").unwrap();
    let root = tmp.as_str();
    std::fs::create_dir_all(format!("{root}/proc")).unwrap();
    for (name, text) in [
        ("meta.txt", "arch=x86_64\nrelease=7.2.13\neuid=0\n"),
        ("proc/iomem", iomem),
        (
            "proc/cpuinfo",
            "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
        ),
        (
            "proc/kallsyms",
            "ffffffff9a01b000 t init_top_pgt\nffffffff9c234000 d page_offset_base\nffffffff9d345000 d sme_me_mask\n",
        ),
    ] {
        std::fs::write(format!("{root}/{name}"), text).unwrap();
    }
    let reader = open_evidence_reader(root).unwrap();
    let mut clock = crate::capture::collector::script::ScriptClock::new();
    clock.add(90);
    clock.step = 4;
    let (record, _) = capture_traversal(
        &reader,
        &mut Eager,
        "sev-snp",
        "direct-map-close",
        &mut clock,
        &mut SweepControl {
            budget: TRAVERSAL_BUDGET,
            stopped: &mut || false,
            kinds: true,
        },
    );
    edited(|e| {
        e.sources[1] =
            build_traversal_coverage(&record.outcome, &record.platform_cell, &record.evidence_id);
        e.samples[1] = build_traversal_sample(&record.outcome, &record.evidence_id);
    })
}

#[test]
fn masked_iomem_recording_has_no_total() {
    let (rep, session) = recorded_with_iomem("00100000-3fffffff : System RAM\n");
    assert_eq!(shared_total(&rep, &session).unwrap().mapped_pages, 261_888);
    for masked in [
        "00000000-00000000 : System RAM\n",
        "00100000-3fffffff : System RAM\n00000000-00000000 : System RAM\n",
    ] {
        let pair = recorded_with_iomem(masked);
        assert_eq!(why(&pair), "sweep-incomplete");
        assert_eq!(pair.1.exposure.sources[1].reason, "access-denied");
        assert!(next(&pair).contains("CAP_SYS_ADMIN"));
    }
}

#[test]
fn unit_is_chosen_after_rounding() {
    // 262,136 pages are 1023.97 MiB.
    let (rep, session) = edited(|e| {
        set(
            &mut e.samples[1],
            "direct-enc-marked-slots",
            1_009_251 - 262_136,
        )
    });
    let page = text(&screen(&rep, &session));
    assert!(page.contains("1.00 GiB of 3.85 GiB"), "{page}");
}

#[test]
fn rounding_never_turns_a_share_into_none_or_all() {
    let page = |marked| {
        let (rep, session) = edited(|e| set(&mut e.samples[1], "direct-enc-marked-slots", marked));
        text(&screen(&rep, &session))
    };
    assert!(page(1_009_251).contains("0 KiB of 3.85 GiB mapped RAM (0.0%)"));
    assert!(page(1_009_250).contains("4 KiB of 3.85 GiB mapped RAM (<0.1%)"));
    assert!(page(1).contains("3.85 GiB of 3.85 GiB mapped RAM (>99.9%)"));
}

/// The guest with these optional classes in its closing sweep.
fn placed(classes: &[(&str, u64)]) -> Pair {
    edited(|e| {
        let counts = &mut e.samples[1].counts;
        counts.extend(classes.iter().map(|(key, n)| (key.to_string(), *n)));
    })
}

/// 65,962 shared pages as measured on a real guest.
const REAL: [(&str, u64); 3] = [
    ("shared-pool-slots", 65_536),
    ("pool-slots", 65_536),
    ("dma-pool-slots", 384),
];

fn fact<'a>(screen: &'a Screen, id: &str) -> &'a Fact {
    let mut found = screen.lines.iter().filter(|fact| fact.id == id);
    found.next().expect("a fact")
}

/// The lines of the screen about the places, each as `label: text`. The use of
/// the pool is not in these recordings.
fn part_lines((rep, session): &Pair) -> Vec<String> {
    let page = text(&screen(rep, session));
    let below = page.split_once("SHARED AT THE END").unwrap().1;
    let mut out: Vec<String> = Vec::new();
    for line in below.lines().skip(1).take_while(|line| !line.is_empty()) {
        let (label, text) = line.split_at(22);
        match label.trim() {
            "" => write!(out.last_mut().unwrap(), " {text}").unwrap(),
            label => out.push(format!("{label}: {text}")),
        }
    }
    let others = ["in use: ", "since the start: "];
    out.retain(|line| !others.iter().any(|other| line.starts_with(other)));
    out
}

#[test]
fn real_guest_split() {
    let (rep, session) = placed(&REAL);
    let total = shared_total(&rep, &session).unwrap();
    assert_eq!(total.shared_pages, 65_962);
    assert_eq!(total.image_pages, None);
    let split = Split {
        pool: 65_536,
        dma_pools: Some(384),
        rings: None,
        network: None,
        other: 42,
        kinds: Err(KINDS_NOT_RECORDED),
    };
    assert_eq!(total.split, Ok(split.clone()));

    // The image section adds to the total and is no part of the rest.
    let mut classes = REAL.to_vec();
    classes.push(("image-shared-slots", 5));
    let pair = placed(&classes);
    let total = shared_total(&pair.0, &pair.1).unwrap();
    assert_eq!(total.shared_pages, 65_967);
    assert_eq!(total.image_pages, Some(5));
    assert_eq!(total.split, Ok(split));
    assert_eq!(
        part_lines(&pair),
        [
            "I/O bounce pool: 256.0 MiB",
            "DMA pools: 1.5 MiB, kernel reserve for device buffers",
            "kernel image: 20 KiB",
            "other: 168 KiB, owner not identified",
            "what it is: unknown: this recording does not say",
        ]
    );
    let row = &project(&pair.0, &pair.1)[0];
    assert_eq!(
        row.observations,
        [
            ("shared-bytes", 65_967 * 4096),
            ("mapped-bytes", 1_009_251 * 4096),
            ("bounce-pool-bytes", 65_536 * 4096),
            ("dma-pool-bytes", 384 * 4096),
            ("kernel-image-bytes", 5 * 4096),
            ("other-bytes", 42 * 4096),
        ]
    );
    assert_eq!(
        row.reason,
        "mapped-pages-without-encryption-mark-and-kernel-image-section"
    );
    let plain = &project(&rep, &session)[0];
    assert_eq!(plain.reason, "mapped-pages-without-encryption-mark");
    // The total no longer leaves the section out, so the text must not say so.
    assert!(!row.next_check.contains("such as the kernel image"));
    assert!(row.next_check.contains("not the host's page state"));
}

/// The lines of the real guest with these kinds of pages.
fn kinds(more: &[(&str, u64)]) -> Vec<String> {
    let mut classes = REAL.to_vec();
    classes.extend(more);
    let lines = part_lines(&placed(&classes));
    lines[4..].to_vec()
}

#[test]
fn the_rest_is_named_by_kind_without_the_dma_pools() {
    // 426 pages outside the bounce pool, 384 of them in the DMA pools.
    assert_eq!(
        kinds(&[("shared-unmarked-slots", 426)]),
        ["kernel: 168 KiB, in use by it or given back a moment ago"]
    );
    assert_eq!(
        kinds(&[
            ("shared-free-slots", 1),
            ("shared-process-slots", 2),
            ("shared-unmarked-slots", 420),
            ("shared-changed-slots", 3),
        ]),
        [
            "free memory: 4 KiB, the host can read what is left in it",
            "process memory: 8 KiB, the host can read it",
            "kernel: 144 KiB, in use by it or given back a moment ago",
            "changed: 12 KiB while it was looked at",
        ]
    );
    // Not all was looked at: the DMA pools can be on either side.
    assert_eq!(
        kinds(&[
            ("shared-slab-slots", 1),
            ("shared-unmarked-slots", 25),
            ("shared-unread-slots", 400),
        ]),
        [
            "kernel objects: 4 KiB, the host can read them",
            "not known: 164 KiB, more than MemVeil looks at",
        ]
    );
    // Kinds that do not add up are not shown, and the total stands.
    let differ = ["what it is: unknown: the pages do not add up, perhaps they changed meanwhile"];
    assert_eq!(kinds(&[("shared-unmarked-slots", 425)]), differ);
    assert_eq!(kinds(&[("shared-free-slots", 426)]), differ);
}

#[test]
fn the_recorder_says_why_there_are_no_kinds() {
    let words = |why: &str| {
        let line = format!("direct-map-close: no kinds of pages: {why}");
        let pair = with_evidence(placed(&REAL), &line);
        let row = project(&pair.0, &pair.1).remove(0);
        let code = row.no_kinds.expect("a reason");
        let screen = screen(&pair.0, &pair.1);
        assert_eq!(fact(&screen, "other-kind").reason, code);
        (part_lines(&pair)[4].clone(), code)
    };
    for (why, text) in [
        (
            KINDS_NO_MARKS,
            "the kernel's marks of its pages (/proc/kpageflags) could not be read",
        ),
        (KINDS_NOT_TWICE, "the pages could not be looked at twice"),
        (
            KINDS_DIFFER,
            "the pages do not add up, perhaps they changed meanwhile",
        ),
    ] {
        let line = format!("what it is: unknown: {text}");
        assert_eq!(words(why), (line, why));
    }
    // Words that no recorder writes are not repeated.
    assert_eq!(words("anything").1, KINDS_NOT_RECORDED);
}

#[test]
fn a_partly_private_pool_counts_with_its_shared_part() {
    let pair = placed(&[("shared-pool-slots", 40_000), ("pool-slots", 65_536)]);
    let split = shared_total(&pair.0, &pair.1).unwrap().split.unwrap();
    assert_eq!((split.pool, split.other), (40_000, 25_962));
    assert_eq!(part_lines(&pair)[0], "I/O bounce pool: 156.3 MiB");
}

fn no_split(pair: &Pair) -> &'static str {
    let total = shared_total(&pair.0, &pair.1).unwrap();
    assert_eq!(total.shared_pages, 65_962, "the total stands");
    let row = &project(&pair.0, &pair.1)[0];
    let why = total.split.unwrap_err();
    assert_eq!(row.no_split, Some(why));
    let screen = screen(&pair.0, &pair.1);
    assert_eq!(fact(&screen, "places").reason, why);
    let parts = ["bounce-pool", "dma-pools", "other", "other-kind"];
    let named = screen.lines.iter().find(|fact| parts.contains(&fact.id));
    assert_eq!(named, None);
    let lines = part_lines(pair);
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with("where it is: unknown: ")),
        "{lines:?}"
    );
    why
}

fn with_evidence(mut pair: Pair, line: &str) -> Pair {
    pair.1.evidence.push(crate::model::session::EvidenceItem {
        item_type: "provenance".into(),
        source: "census.direct-map".into(),
        interpretation: line.into(),
    });
    pair
}

#[test]
fn second_pool_withholds_the_split() {
    let dma = [("dma-pool-slots", 384)];
    for why in ["more-than-one-pool", "pool-differs"] {
        let line = format!("direct-map-close: no split: {why}");
        assert_eq!(no_split(&with_evidence(placed(&dma), &line)), why);
    }
    // The opening sweep's pools say nothing about the closing one.
    let line = "direct-map-baseline: no split: more-than-one-pool";
    assert_eq!(
        no_split(&with_evidence(placed(&dma), line)),
        "pool-range-not-found"
    );
}

#[test]
fn a_repeated_sweep_keeps_its_split() {
    let line = "direct-map-close: sweep retries: 1 (chunk-read-failed)";
    let (rep, session) = with_evidence(placed(&REAL), line);
    let split = shared_total(&rep, &session).unwrap().split;
    assert_eq!(split.unwrap().other, 42);
}

#[test]
fn unknown_pool_range_withholds_the_split() {
    assert_eq!(no_split(&placed(&[])), "pool-range-not-found");
    for half in ["shared-pool-slots", "pool-slots"] {
        assert_eq!(no_split(&placed(&[(half, 1)])), "pool-range-not-found");
    }
}

#[test]
fn negative_rest_withholds_the_split() {
    let exact = [
        ("shared-pool-slots", 65_578),
        ("pool-slots", 65_578),
        ("dma-pool-slots", 384),
    ];
    let pair = placed(&exact);
    let split = shared_total(&pair.0, &pair.1).unwrap().split;
    assert_eq!(
        split.unwrap().other,
        0,
        "nothing is left, and that is known"
    );
    for classes in [
        [
            ("shared-pool-slots", 65_579),
            ("pool-slots", 65_579),
            ("dma-pool-slots", 384),
        ],
        [
            ("shared-pool-slots", 65_536),
            ("pool-slots", 65_536),
            ("dma-pool-slots", 427),
        ],
        [
            ("shared-pool-slots", 65_963),
            ("pool-slots", 65_963),
            ("dma-pool-slots", 0),
        ],
        [
            ("shared-pool-slots", 1),
            ("pool-slots", 1),
            ("dma-pool-slots", u64::MAX),
        ],
        // More shared pages than the pool has.
        [
            ("shared-pool-slots", 11),
            ("pool-slots", 10),
            ("dma-pool-slots", 0),
        ],
    ] {
        assert_eq!(
            no_split(&placed(&classes)),
            "parts-exceed-total",
            "{classes:?}"
        );
    }
}

#[test]
fn missing_image_symbols_say_not_counted() {
    let pair = placed(&REAL);
    assert_eq!(
        part_lines(&pair)[2],
        "kernel image: unknown: its size could not be read, so it is not in the total"
    );
    let row = &project(&pair.0, &pair.1)[0];
    assert!(
        row.observations
            .iter()
            .all(|(key, _)| *key != "kernel-image-bytes")
    );
    assert_eq!(row.next_check, NOT_COUNTED);
    // It is counted, and said, without a split too.
    let known = placed(&[("image-shared-slots", 5)]);
    assert_eq!(
        shared_total(&known.0, &known.1).unwrap().shared_pages,
        65_967
    );
    assert!(part_lines(&known).contains(&"kernel image: 20 KiB".to_string()));
    // A section larger than the private memory is not a measurement.
    assert_eq!(
        why(&placed(&[("image-shared-slots", 943_290)])),
        "sweep-incomplete"
    );
}

#[test]
fn dma_pools_absent_is_not_zero() {
    let pair = placed(&REAL[..2]);
    let split = shared_total(&pair.0, &pair.1).unwrap().split.unwrap();
    assert_eq!((split.dma_pools, split.other), (None, 426));
    let parts = part_lines(&pair);
    assert_eq!(
        parts[1],
        "DMA pools: unknown: they could not be read and are part of other"
    );
    assert_eq!(parts[3], "other: 1.7 MiB, owner not identified");
    let row = &project(&pair.0, &pair.1)[0];
    assert!(
        row.observations
            .iter()
            .all(|(key, _)| *key != "dma-pool-bytes")
    );
}

#[test]
fn a_refused_total_has_no_parts() {
    let mut pair = placed(&REAL);
    pair.1.exposure.samples[1].bounded = true;
    pair.0.exposure = pair.1.exposure.clone();
    assert_eq!(why(&pair), "sweep-incomplete");
    let screen = screen(&pair.0, &pair.1);
    let parts = [
        "places",
        "bounce-pool",
        "dma-pools",
        "kernel-image",
        "other",
    ];
    assert!(!screen.lines.iter().any(|fact| parts.contains(&fact.id)));
    assert_eq!(project(&pair.0, &pair.1)[0].no_split, None);
}

#[test]
fn a_private_pool_needs_memory_encryption() {
    use crate::model::fingerprint::GuestFacts;
    let of = |mode: &str, detection: &str, cpu: Option<&str>, cell: &str| {
        let (_, mut session) = edited(|e| {
            e.samples.clear();
            for row in &mut e.sources {
                row.platform_cell = cell.into();
            }
        });
        session.env_mode = mode.into();
        session.env_detection = detection.into();
        session.exposure.guest_facts = cpu.map(|cpu| GuestFacts {
            cpu_family: cpu.into(),
            ..GuestFacts::default()
        });
        private_pools(&session)
    };
    let (reported, plain) = ("kernel_reported", "none");
    for (got, want) in [
        (
            of("sev-snp", reported, None, "sev-snp"),
            PrivatePools::Possible,
        ),
        (of("tdx", reported, None, "tdx"), PrivatePools::Possible),
        (
            of("none", reported, Some("GenuineIntel-6"), "hyper-v"),
            PrivatePools::Possible,
        ),
        (
            of("none", reported, Some("GenuineIntel-6"), plain),
            PrivatePools::Impossible,
        ),
        (
            of("none", reported, Some("AuthenticAMD-25"), plain),
            PrivatePools::NotKnown,
        ),
        (of("none", reported, None, plain), PrivatePools::NotKnown),
        (
            of("unknown", "unverified", None, "unknown"),
            PrivatePools::NotKnown,
        ),
    ] {
        assert_eq!(got, want);
    }
}
