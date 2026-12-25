// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::first_run::project;
use crate::capture::direct_map::{
    ClassCounts, SweepControl, SweepPlan, TRAVERSAL_BUDGET, TraversalBackend, TraversalOutcome,
    build_traversal_coverage, build_traversal_sample, capture_traversal,
};
use crate::model::{
    exposure::{BaselineSample, CoverageSource},
    integrity::Commitment,
    session::SessionExposure,
};
use crate::platform::{reader::open_evidence_reader, test_support::TestDir};
use crate::render::assessment::render;

type Pair = (Report, Session);
type Edit = fn(&mut SessionExposure);

/// One finished sweep: its coverage row and its sample.
fn sweep(id: &str, from: u64, to: u64) -> (CoverageSource, BaselineSample) {
    let mut row = CoverageSource {
        source_id: "direct-map-census".into(),
        capability: "census".into(),
        subject_id: "guest-direct-map".into(),
        platform_cell: "sev-snp".into(),
        address_namespace: "guest_physical".into(),
        phase: "observed".into(),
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
        source_id: "direct-map-census".into(),
        start_time: from,
        end_time: to,
        scope: "guest-view".into(),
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
        atomicity: "interval".into(),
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
        finalized: true,
        window_start_ns: 1,
        window_end_ns: 100,
        env_mode: "sev_snp".into(),
        env_detection: "kernel_reported".into(),
        has_commitment: true,
        commitment: Commitment {
            version: "3".into(),
            ..Commitment::default()
        },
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
        commitment_status: "verified".into(),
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
        ("sev_snp", "kernel_reported", "hyper-v"),
        ("tdx", "kernel_reported", "hyper-v"),
        ("none", "kernel_reported", "ordinary-linux"),
        ("sev", "kernel_reported", "ordinary-linux"),
        ("unknown", "unverified", "unverified"),
        // Isolation only the hypervisor states.
        ("unknown", "unverified", "hyper-v"),
        ("sev_snp", "conflicting", "sev-snp"),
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
    for (mode, cell) in [("sev", "sev"), ("sev_es", "sev-es")] {
        let (rep, session) = guest_of(mode, cell, |_| {});
        assert_eq!(shared_total(&rep, &session).expect(mode), snp);
    }
}

/// A TDX guest: 65,962 pages have the mark, and the kernel counts this many.
fn tdx(kernel: Option<u64>) -> Pair {
    guest_of("tdx", "tdx-standalone", |e| {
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

#[test]
fn the_rule_of_the_other_mark_gives_no_total() {
    // Read by the wrong rule, private pages would be called shared.
    assert_eq!(
        why(&guest_of("tdx", "tdx-standalone", |_| {})),
        "sweep-incomplete"
    );
    let (mut rep, mut session) = tdx(Some(65_962));
    for exposure in [&mut rep.exposure, &mut session.exposure] {
        for row in &mut exposure.sources {
            row.platform_cell = "sev-snp".into();
        }
    }
    session.env_mode = "sev_snp".into();
    assert_eq!(why(&(rep, session)), "sweep-incomplete");
}

#[test]
fn missing_census_is_named() {
    let pair = edited(|e| *e = SessionExposure::default());
    assert_eq!(why(&pair), "census-not-recorded");
}

#[test]
fn partial_close_sweep_withholds() {
    let edits: [(&str, Edit); 21] = [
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
        ("other subject", |e| {
            e.sources[1].subject_id = "guest-kernel-memory-management".into()
        }),
        ("other namespace", |e| {
            e.sources[1].address_namespace = "not_applicable".into()
        }),
        ("other scope", |e| e.samples[1].scope = "direct-map".into()),
        ("other units", |e| e.samples[1].units = "bytes".into()),
        ("closing sweep is not the last", |e| {
            e.samples[0].start_time = 95;
            e.samples[0].end_time = 99;
        }),
        ("outside the recording", |e| {
            e.samples[1].end_time = 101;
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
    let edits: [fn(&mut Report, &mut Session); 5] = [
        |r, _| r.integrity_status = "unverified".into(),
        |r, _| r.commitment_status = "absent".into(),
        |_, s| s.finalized = false,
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

#[test]
fn assessment_opens_with_the_total() {
    let (rep, session) = guest();
    let rows = project(&rep, &session);
    let row = &rows[0];
    assert_eq!(row.question, "shared-with-host");
    assert_eq!(row.outcome, "observed");
    assert_eq!(row.scope, "guest-page-tables.end-of-recording");
    assert_eq!(row.evidence, "direct-map-census/close");
    assert_eq!(
        row.observations,
        vec![
            ("shared-bytes", 270_180_352),
            ("mapped-bytes", 4_133_892_096)
        ]
    );
    assert_eq!(row.time_ns, Some((90, 98)));

    let text = render(&rep, &session, &rows, false);
    assert!(
        text.contains("257.7 MiB of 3.85 GiB mapped RAM (6.5%) at the end of the recording"),
        "{text}"
    );
    assert_eq!(row.next_check, NOT_COUNTED);
    assert!(NOT_COUNTED.contains("not the host's page state"));
    assert!(NOT_COUNTED.contains("the kernel image's decrypted section"));
    assert!(text.contains(NOT_COUNTED), "{text}");
    let json = render(&rep, &session, &rows, true);
    assert!(json.contains(NOT_COUNTED), "{json}");
    assert!(json.contains("\"shared-bytes\":\"270180352\",\"mapped-bytes\":\"4133892096\""));
}

#[test]
fn refused_total_has_a_reason_and_no_number() {
    let (rep, session) = edited(|e| e.samples[1].bounded = true);
    let rows = project(&rep, &session);
    assert_eq!(rows[0].outcome, "unknown");
    assert_eq!(rows[0].reason, "sweep-incomplete");
    assert!(rows[0].observations.is_empty());
    let text = render(&rep, &session, &rows, false);
    assert!(text.contains("reason: sweep-incomplete"), "{text}");
    assert!(!text.contains("mapped RAM"), "{text}");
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
            source: "direct-map-census".into(),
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
            source: "direct-map-census".into(),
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
    assert!(known.contains("only on"), "{known}");
    assert!(!known.contains("sudo"), "{known}");
    // Marked pages were read as root already.
    let marked = platform("unknown", "unverified");
    assert!(marked.contains("only on"), "{marked}");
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
    assert!(unmarked.contains("only on"), "{unmarked}");
    assert!(!unmarked.contains("sudo"), "{unmarked}");
    // Root cannot make the kernel show what a paravisor hides.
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
    let hypervisor = stated(isolated);
    assert!(
        hypervisor.contains("hypervisor states isolation"),
        "{hypervisor}"
    );
    assert!(hypervisor.contains("not attested"), "{hypervisor}");
    assert!(hypervisor.contains("not supported"), "{hypervisor}");
    assert!(!hypervisor.contains("sudo"), "{hypervisor}");
    // Reading more as root may identify the guest, but gives no total.
    let unread = stated(&format!("{isolated}; some guest evidence unreadable"));
    assert_eq!(unread, hypervisor);
    // Without a census nothing says whether SNP runs under Hyper-V.
    let census = next(&edited(|e| *e = SessionExposure::default()));
    assert!(census.contains("--capability census"), "{census}");
    assert!(census.contains("not on Hyper-V"), "{census}");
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
    clock.step = 8;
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
fn census_declaration_is_the_closing_sweep() {
    let declared = |edit: Edit| {
        let (rep, session) = edited(edit);
        let rows = project(&rep, &session);
        let text = render(&rep, &session, &rows, false);
        let json = render(&rep, &session, &rows, true);
        let from = |all: &str, key: &str, end: char| {
            let rest = all.split_once(key).unwrap().1;
            rest.split(end).next().unwrap().trim().to_string()
        };
        let text = from(&text, " direct-map-census=", ' ');
        let json = from(
            &json,
            "\"id\":\"direct-map-census\",\"capability\":\"census\",\"declared_status\":\"",
            '"',
        );
        assert_eq!(text, json);
        text
    };
    let first_failed: Edit = |e| e.sources[0].status = "unavailable".into();
    let last_partial: Edit = |e| {
        e.sources[1].status = "partial".into();
        e.sources[1].reason = "quarantined".into();
    };
    let no_close: Edit = |e| {
        e.samples.pop();
    };
    let twice: Edit = |e| {
        let row = e.sources[1].clone();
        e.sources.push(row);
    };
    assert_eq!(declared(first_failed), "available");
    assert_eq!(declared(last_partial), "partial");
    assert_eq!(declared(no_close), "ambiguous-source");
    assert_eq!(declared(twice), "ambiguous-source");
    assert_eq!(
        declared(|e| *e = SessionExposure::default()),
        "not-recorded"
    );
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
    let text = render(&rep, &session, &project(&rep, &session), false);
    assert!(text.contains("1.00 GiB of 3.85 GiB"), "{text}");
}

#[test]
fn rounding_never_turns_a_share_into_none_or_all() {
    let text = |marked| {
        let (rep, session) = edited(|e| set(&mut e.samples[1], "direct-enc-marked-slots", marked));
        render(&rep, &session, &project(&rep, &session), false)
    };
    assert!(text(1_009_251).contains("0 KiB of 3.85 GiB mapped RAM (0.0%)"));
    assert!(text(1_009_250).contains("4 KiB of 3.85 GiB mapped RAM (<0.1%)"));
    assert!(text(1).contains("3.85 GiB of 3.85 GiB mapped RAM (>99.9%)"));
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

/// The lines under the first row that name a part.
fn part_lines((rep, session): &Pair) -> Vec<String> {
    let text = render(rep, session, &project(rep, session), false);
    let row = text.split_once("shared-with-host: ").unwrap().1;
    row.lines()
        .skip(1)
        .take_while(|line| !line.starts_with("  Evidence:"))
        .map(|line| line.trim().to_string())
        .collect()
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
            "DMA pools: 1.5 MiB",
            "kernel image: 20 KiB",
            "other: 168 KiB, owner not identified",
            "other, what it is: not known, this recording does not say",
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
        ["other, kernel: 168 KiB, in use by it or given back a moment ago"]
    );
    assert_eq!(
        kinds(&[
            ("shared-free-slots", 1),
            ("shared-process-slots", 2),
            ("shared-unmarked-slots", 420),
            ("shared-changed-slots", 3),
        ]),
        [
            "other, free memory: 4 KiB, the host can read what is left in it",
            "other, process memory: 8 KiB, the host can read it",
            "other, kernel: 144 KiB, in use by it or given back a moment ago",
            "other, changed: 12 KiB while it was looked at",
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
            "other, kernel objects: 4 KiB, the host can read them",
            "other, not known: 164 KiB, more than MemVeil looks at",
        ]
    );
    // Kinds that do not add up are not shown, and the total stands.
    let differ =
        ["other, what it is: not known, the pages do not add up, perhaps they changed meanwhile"];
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
        let json = render(&pair.0, &pair.1, &[row], true);
        assert!(json.contains(&format!("\"no_kinds\":\"{code}\"")), "{json}");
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
        let line = format!("other, what it is: not known, {text}");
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
    let parts = part_lines(pair);
    assert!(
        parts[0].starts_with(&format!("no split: {why}")),
        "{parts:?}"
    );
    let named = |name: &str| parts.iter().any(|line| line.starts_with(name));
    assert!(
        !named("I/O") && !named("DMA") && !named("other"),
        "{parts:?}"
    );
    let json = render(&pair.0, &pair.1, &project(&pair.0, &pair.1), true);
    assert!(json.contains(&format!("\"no_split\":\"{why}\"")), "{json}");
    assert!(!json.contains("bounce-pool-bytes") && !json.contains("other-bytes"));
    why
}

fn with_evidence(mut pair: Pair, line: &str) -> Pair {
    pair.1.evidence.push(crate::model::session::EvidenceItem {
        item_type: "provenance".into(),
        source: "direct-map-census".into(),
        interpretation: line.into(),
    });
    pair
}

#[test]
fn second_pool_withholds_the_split() {
    let dma = [("dma-pool-slots", 384)];
    let line = "direct-map-close: no split: more-than-one-pool";
    assert_eq!(
        no_split(&with_evidence(placed(&dma), line)),
        "more-than-one-pool"
    );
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
        "kernel image: not counted, its size could not be read"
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
    assert_eq!(part_lines(&known)[1], "kernel image: 20 KiB");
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
    assert_eq!(parts[1], "DMA pools: not measured, part of other");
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
    assert!(part_lines(&pair).is_empty());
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
    let (reported, plain) = ("kernel_reported", "ordinary-linux");
    for (got, want) in [
        (
            of("sev_snp", reported, None, "sev-snp"),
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
            of("unknown", "unverified", None, "unverified"),
            PrivatePools::NotKnown,
        ),
    ] {
        assert_eq!(got, want);
    }
}
