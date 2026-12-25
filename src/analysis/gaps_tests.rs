// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::engine::Analyzer;
use crate::capture::reader::{default_limits, read_capture};
use crate::model::event::Event;
use crate::model::session::EvidenceItem;
use crate::render::json::render_json;
use crate::render::markdown::render_markdown;
use crate::render::text::{render_compact, render_text};

const BOUNCE: &str = "tests/fixtures/lifecycle/mapping-levels";
const DMA_ONLY: &str = "tests/fixtures/ordinary-dma-synthetic";

/// The report of a fixture whose session was changed first.
fn report(fixture: &str, change: impl Fn(&mut Session)) -> Report {
    report_of(fixture, change, |_| 1)
}

/// The same, with every event `times` over.
fn report_of(
    fixture: &str,
    change: impl Fn(&mut Session),
    times: impl Fn(&Event) -> usize,
) -> Report {
    let path = format!("{}/{fixture}", env!("CARGO_MANIFEST_DIR"));
    let mut capture = read_capture(&path, false, default_limits()).unwrap();
    let mut events = Vec::new();
    while capture.has_more().unwrap() {
        events.push(capture.next_event().unwrap());
    }
    // Changed after its seal was checked.
    change(&mut capture.session);
    let mut analyzer = Analyzer::new(capture.session.clone());
    for event in &events {
        for _ in 0..times(event) {
            analyzer.consume(event).unwrap();
        }
    }
    analyzer
        .finish(capture.session.window_end_ns, false)
        .unwrap()
}

fn note(session: &mut Session, source: &str, value: &str) {
    session.evidence.push(EvidenceItem {
        item_type: "provenance".to_string(),
        source: source.to_string(),
        interpretation: value.to_string(),
    });
}

/// A live recording whose counters all say that nothing was skipped.
fn live(session: &mut Session) {
    session.synthetic = false;
    for name in ["map_result", "map_enter", "map_outer", "unmap", "release"] {
        note(session, &format!("mapping-lifecycle.mv_{name}_misses"), "0");
    }
    for name in [
        "mv_bounce_misses",
        "mv_sync_device_misses",
        "mv_sync_cpu_misses",
        "deferred",
        "recovered",
    ] {
        note(session, &format!("copy-actual.{name}"), "0");
    }
    for name in ["deferred", "recovered", "without_id"] {
        note(session, &format!("mapping-lifecycle.{name}"), "0");
    }
}

fn set(session: &mut Session, source: &str, value: &str) {
    let row = session.evidence.iter_mut().find(|row| row.source == source);
    row.unwrap().interpretation = value.to_string();
}

fn row<'a>(rep: &'a Report, name: &str) -> &'a Metric {
    let mut rows = rep.metrics.iter();
    rows.find(|m| m.name == name && !m.has_device_id).unwrap()
}

#[test]
fn a_recording_without_gaps_keeps_its_rows() {
    let as_is = report(BOUNCE, |_| {});
    let counted = report(BOUNCE, live);
    let valued = |rep: &Report| -> Vec<Metric> {
        let rows = rep.metrics.iter().filter(|m| m.has_value);
        rows.cloned().collect()
    };
    assert_eq!(valued(&as_is), valued(&counted));
    assert!(counted.metrics.iter().all(|m| !m.at_least));
}

#[test]
fn skipped_map_probes_make_the_maps_a_lower_bound() {
    for (skipped, why) in [
        ("3887", "missed 3887 map calls"),
        ("broken", "not known how many map"),
    ] {
        let rep = report(BOUNCE, |s| {
            live(s);
            set(s, "mapping-lifecycle.mv_map_result_misses", skipped);
        });
        for name in ["successful_allocations", "mapped_bytes_total"] {
            let m = row(&rep, name);
            assert!(m.has_value && m.at_least && m.notes.contains(why), "{m:?}");
            assert_eq!(m.confidence, "medium");
            let text = render_text(&rep, "");
            assert!(
                text.contains(&format!("{name} = at least {} ", m.value)),
                "{text}"
            );
            let json = render_json(&rep, "");
            assert!(json.contains(why), "{json}");
            let markdown = render_markdown(&rep, "");
            assert!(markdown.contains(&format!("| at least {} |", m.value)));
        }
        let failed = row(&rep, "failed_allocations");
        assert!(
            !failed.has_value && failed.notes.contains(why),
            "{failed:?}"
        );
        assert!(!row(&rep, "bounce_attempts").at_least);
        assert!(!row(&rep, "copy_original_to_bounce_bytes").at_least);
    }
}

/// The counters that a live recording must have can be missing.
#[test]
fn a_live_recording_without_its_counters_is_a_lower_bound() {
    let rep = report(BOUNCE, |s| {
        live(s);
        s.evidence.clear();
    });
    for name in [
        "successful_allocations",
        "copy_original_to_bounce_bytes",
        "sync_requests",
    ] {
        assert!(row(&rep, name).at_least, "{name}");
    }
}

#[test]
fn each_probe_marks_its_own_rows() {
    let rows = |source: &str, value: &str| {
        let rep = report(BOUNCE, |s| {
            live(s);
            set(s, source, value);
        });
        let low = |name| row(&rep, name).at_least;
        [
            low("bounce_attempts"),
            low("successful_allocations"),
            low("copy_original_to_bounce_bytes"),
            low("sync_requests"),
            !row(&rep, "failed_allocations").has_value,
            !row(&rep, "open_mappings").has_value,
        ]
    };
    let none = rows("copy-actual.deferred", "0");
    let with = |at: usize| {
        let mut want = none;
        want[at] = true;
        want
    };
    assert_eq!(rows("copy-actual.mv_bounce_misses", "5"), with(2));
    assert_eq!(
        rows("copy-actual.recovered", "5"),
        with(2),
        "the counters disagree"
    );
    assert_eq!(rows("copy-actual.mv_sync_cpu_misses", "5"), with(3));
    assert_eq!(rows("mapping-lifecycle.mv_map_outer_misses", "5"), with(4));
    let maps = rows("mapping-lifecycle.mv_map_result_misses", "5");
    assert_eq!(rows("mapping-lifecycle.deferred", "5"), maps);
    assert_eq!(
        rows("mapping-lifecycle.recovered", "5"),
        maps,
        "they disagree"
    );
    assert_eq!(rows("mapping-lifecycle.mv_unmap_misses", "5"), with(5));
}

/// The numbers for a comparison are as doubtful as the rows beside them.
#[test]
fn the_numbers_of_a_comparison_are_marked_too() {
    let low = |source: &str| {
        let rep = report(BOUNCE, |s| {
            live(s);
            set(s, source, "5");
        });
        let mut rows = rep.record_counts.into_iter();
        // A number of none becomes unknown.
        let doubtful = |row: &Metric| row.at_least || !row.has_value;
        [(); 3].map(|()| doubtful(&rows.next().unwrap()))
    };
    let release = "mapping-lifecycle.mv_unmap_misses";
    assert_eq!(low(release), [true, false, false]);
    assert_eq!(low("copy-actual.mv_bounce_misses"), [false, true, true]);
}

/// The rows about open mappings name the table that was full.
#[test]
fn a_full_table_in_the_kernel_is_named() {
    let mut rows = report(BOUNCE, live).metrics;
    let at = rows.iter().position(|m| m.name == "open_mappings").unwrap();
    rows[at].has_value = false;
    let mut session = Session::default();
    live(&mut session);
    set(&mut session, "mapping-lifecycle.without_id", "7232");
    let lost = Lost {
        known: 0,
        exact: true,
    };
    Gaps::of(&session, lost, 0, true).mark(&mut rows);
    let notes = &rows[at].notes;
    assert!(notes.starts_with("7232 mappings found no room"), "{notes}");
    assert!(notes.contains("mv_gen_table"), "{notes}");
    // Their ends are not in the recording either.
    for (name, words) in [
        ("completed_lifetime_count", "At least; 7232 mappings"),
        (
            "lifetime_max_ns",
            "Of the recorded mappings only; 7232 mappings",
        ),
    ] {
        let row = rows.iter().find(|m| m.name == name).expect(name);
        assert!(row.notes.starts_with(words), "{row:?}");
    }
}

/// 5 skipped calls that the second program recorded: nothing is missing.
#[test]
fn what_the_second_program_recorded_is_not_missing() {
    let rep = report(BOUNCE, |s| {
        live(s);
        set(s, "copy-actual.mv_bounce_misses", "5");
        set(s, "copy-actual.recovered", "5");
        set(s, "mapping-lifecycle.mv_map_result_misses", "7");
        set(s, "mapping-lifecycle.recovered", "7");
    });
    for name in ["copy_original_to_bounce_bytes", "successful_allocations"] {
        assert!(!row(&rep, name).at_least, "{name}");
    }
    assert!(row(&rep, "failed_allocations").has_value);
}

#[test]
fn records_lost_for_another_reason_touch_every_count() {
    let rep = report(BOUNCE, |s| {
        live(s);
        set(s, "mapping-lifecycle.mv_map_result_misses", "10");
        s.q_detail.status = "partial".to_string();
        s.q_detail.has_loss_count = true;
        s.q_detail.loss_count = 14;
        s.q_detail.reason = crate::model::report::LIFECYCLE_LOWER_BOUND_LABEL.to_string();
    });
    let attempts = row(&rep, "bounce_attempts");
    assert!(
        attempts.at_least && attempts.notes.contains("4 records were lost"),
        "{attempts:?}"
    );
    let text = render_text(&rep, "");
    assert!(text.starts_with("summary: attempts at least "), "{text}");
    assert!(text.contains("(loss at least "), "{text}");
    assert!(!text.contains("0.00%"), "{text}");
}

#[test]
fn the_report_says_when_and_by_what_it_was_recorded() {
    let rep = report(BOUNCE, |s| {
        s.recorded_at = "2026-12-25T04:10:00Z".into();
        s.product_version = "0.7.0".into();
    });
    let line = "recorded  2026-12-25 04:10:00 UTC by memveil 0.7.0\n";
    assert!(render_text(&rep, "").contains(&format!("\n{line}")));
    assert!(render_markdown(&rep, "").contains(&format!("\n- {line}")));
    let json = render_json(&rep, "");
    assert!(json.contains("\"recorded_at\": \"2026-12-25T04:10:00Z\",\n"));
    assert!(json.contains("\"recorded_by\": \"memveil 0.7.0\",\n"));
}

#[test]
fn the_report_says_why_the_recording_ended_early() {
    for (reason, words) in [
        (
            "size_limit",
            "stopped early: the size limit was reached with 981 bytes, after ",
        ),
        ("signal", "stopped by a signal after "),
        ("error", "stopped early by an error after "),
        ("duration", ""),
    ] {
        let rep = report(BOUNCE, |s| {
            s.end_reason = reason.to_string();
            s.integrity.events_bytes = 981;
        });
        for page in [render_text(&rep, ""), render_compact(&rep)] {
            assert_eq!(page.starts_with("stopped"), !words.is_empty(), "{page}");
            assert!(page.starts_with(words), "{page}");
        }
        assert_eq!(
            render_markdown(&rep, "").contains("\n- stopped"),
            !words.is_empty()
        );
        let json = render_json(&rep, "");
        assert!(
            json.contains(&format!("\"end_reason\": \"{reason}\"")),
            "{json}"
        );
    }
}

#[test]
fn the_end_is_compared_with_the_duration_that_was_set() {
    let line = |asked| {
        let mut session = Session {
            end_reason: "signal".into(),
            window_start_ns: 5_000_000_000,
            window_end_ns: 53_000_000_000,
            requested_duration_ns: asked,
            ..Session::default()
        };
        session.window_end_ns += 20_000_000;
        stopped_early(&session).unwrap()
    };
    let after = "stopped by a signal after 48.02 s";
    assert_eq!(line(Some(60_000_000_000)), format!("{after} of 60.00 s"));
    assert_eq!(line(Some(1)), after);
    assert_eq!(line(None), after);
}

/// How much of the traffic is stored, in words, when it is not all.
#[test]
fn a_recording_with_a_part_of_the_traffic_says_which_part() {
    let line = |stored: u64, all: u64| {
        let mut rep = report(BOUNCE, live);
        for (name, value) in [
            ("bounce_attempts", stored),
            ("counter_bounce_attempts", all),
        ] {
            let row = rep.metrics.iter_mut();
            let row = row.filter(|m| m.name == name && !m.has_device_id);
            row.for_each(|m| (m.has_value, m.value) = (true, value));
        }
        let pages = [
            render_text(&rep, ""),
            render_compact(&rep),
            render_markdown(&rep, ""),
        ];
        let said = pages.map(|page| {
            let line = page.lines().find(|l| l.contains("bounces are in"));
            line.map(|l| l.trim_start_matches("- ").to_string())
        });
        assert!(said[0] == said[1] && said[1] == said[2], "{said:?}");
        said[0].clone()
    };
    assert_eq!(line(100, 100), None);
    assert_eq!(line(9_901, 10_000), None);
    let said = |n, all| line(n, all).unwrap();
    assert_eq!(said(99, 100), "99 of 100 bounces are in this recording");
    assert_eq!(
        said(62_759, 1_398_127),
        "4 of 100 bounces are in this recording"
    );
    assert_eq!(
        said(9, 1_000),
        "fewer than 1 of 100 bounces are in this recording"
    );
}

#[test]
fn a_filter_is_not_a_gap() {
    let mut rep = crate::render::analyze_fixture("tests/fixtures/reader/literal-filter");
    let rows = rep.metrics.iter_mut();
    let all = rows.filter(|m| m.name == "counter_bounce_attempts" && !m.has_device_id);
    all.for_each(|m| (m.has_value, m.value) = (true, 1_000_000));
    let page = render_text(&rep, "");
    assert!(!page.contains("bounces are in"), "{page}");
}

#[test]
fn a_sample_of_the_dma_records_is_named() {
    let sampled = |change: &dyn Fn(&mut Session)| {
        let rep = report(DMA_ONLY, |s| change(s));
        let maps = row(&rep, "successful_allocations").clone();
        (rep, maps)
    };
    let totals =
        "results=70000 direct_phys_results=0 emitted=147574 ring_drops=0 not_retained=82038";
    let (rep, maps) = sampled(&|s| set(s, DMA_TOTALS, totals));
    let words = "sample: 65536 of 147574 records";
    assert!(maps.at_least && maps.notes.contains(words), "{maps:?}");
    assert!(row(&rep, "failed_allocations").at_least, "one is on record");
    let text = render_text(&rep, "");
    assert!(text.contains(&format!("DMA records: {words}\n")), "{text}");
    let all = "DMA calls: 70000 map/alloc results in the whole recording, counted in the kernel\n";
    assert!(text.contains(all), "{text}");
    // What the sample leaves out is lost to this report.
    assert_eq!(rep.verdict.known_lost, 82038);
    assert!(!text.contains("loss not known"), "{text}");

    let (_, maps) = sampled(&|s| {
        s.evidence.retain(|row| row.source != DMA_TOTALS);
        note(s, DMA, "invalid=7");
    });
    assert!(
        maps.notes.contains("7 DMA records were not kept"),
        "{maps:?}"
    );
    let whole = "results=1 direct_phys_results=0 emitted=1 ring_drops=0 not_retained=0";
    let (_, maps) = sampled(&|s| set(s, DMA_TOTALS, whole));
    assert!(!maps.at_least, "{maps:?}");
    let hung = whole.replace("emitted", "open_calls=4 emitted");
    let (_, maps) = sampled(&|s| set(s, DMA_TOTALS, &hung));
    let words = "At least; 4 DMA calls have no result on record. ";
    assert!(maps.at_least && maps.notes.starts_with(words), "{maps:?}");
    let unread = whole.replace("emitted=1", "emitted=6 unread=5");
    let (_, maps) = sampled(&|s| set(s, DMA_TOTALS, &unread));
    let words = "At least; 5 DMA records were lost. ";
    assert!(maps.at_least && maps.notes.starts_with(words), "{maps:?}");
}

/// A busy guest leaves no totals: then the numbers of the recording decide.
#[test]
fn a_sample_is_known_without_the_totals() {
    let session = |invalid: &str| {
        let mut s = Session::default();
        note(&mut s, DMA, invalid);
        note(&mut s, DMA, "dropped_out_of_window=3526");
        s
    };
    let sample = |s: &Session, operations| {
        let none = Lost {
            known: 0,
            exact: true,
        };
        Gaps::of(s, none, operations, true).dma_sample()
    };
    let full = session("invalid=82038");
    let words = Some("sample: 65536 of 147574 records".to_string());
    assert_eq!(sample(&full, 62010), words);
    assert_eq!(sample(&full, 62009), None);
    assert_eq!(sample(&session("invalid=0"), 62010), None);
}

/// Loss that only the gap records of the stream state counts too.
#[test]
fn a_gap_in_the_stream_touches_the_attempts() {
    let rep = report("tests/fixtures/reader/detail-gap", |_| {});
    let m = row(&rep, "bounce_attempts");
    assert!(
        m.at_least && m.notes.contains("2 records were lost"),
        "{m:?}"
    );
}

/// A gap without a count, in a recording whose recorder counted nothing.
#[test]
fn a_gap_without_a_count_is_not_no_loss() {
    let rep = report("tests/fixtures/reader/detail-gap-unknown", |_| {});
    for name in ["bounce_attempts", "requested_bounce_bytes"] {
        let m = row(&rep, name);
        let why = "At least; it is not known how many records were lost. ";
        assert!(m.at_least && m.notes.starts_with(why), "{m:?}");
        assert_eq!(m.confidence, "medium");
    }
}

/// The recorder could not count its loss: no number is exact.
#[test]
fn a_loss_that_nobody_counted_touches_every_row() {
    let uncounted = |copies: &'static str| {
        report(BOUNCE, move |s| {
            live(s);
            set(s, "copy-actual.mv_bounce_misses", copies);
            s.q_detail.status = "partial".to_string();
            s.q_detail.has_loss_count = false;
            s.q_detail.loss_count = 0;
            s.q_detail.reason = "loss not countable: drain budget exhausted".to_string();
        })
    };
    let rep = uncounted("0");
    for m in rep.metrics.iter().filter(|m| m.has_value) {
        // Counted by the kernel, not from records.
        let own = m.name.starts_with("counter_") || m.name.starts_with("pool_");
        assert!(own || m.confidence == "medium", "{m:?}");
    }
    for name in [
        "bounce_attempts",
        "successful_allocations",
        "mapped_bytes_total",
        "copy_original_to_bounce_bytes",
        "sync_requests",
    ] {
        assert!(row(&rep, name).at_least, "{name}");
    }
    for name in ["failed_allocations", "open_mappings"] {
        assert!(!row(&rep, name).has_value, "{name}");
    }
    assert!(render_text(&rep, "").contains("(loss not known, "));
    // The counter of the probe is still a lower bound.
    let rep = uncounted("60");
    assert_eq!(rep.verdict.known_lost, 60);
    assert!(render_text(&rep, "").contains("(loss at least "));
}

#[test]
fn a_zero_that_proves_nothing_has_no_value() {
    for (value, shown) in [(0, false), (3, true)] {
        let mut m = Metric {
            name: "completed_lifetime_count".to_string(),
            has_value: true,
            value,
            ..Default::default()
        };
        mark_low(&mut m, Some("5 records were lost".to_string()));
        assert_eq!((m.has_value, m.at_least), (shown, shown), "{m:?}");
    }
}

#[test]
fn gaps_over_the_same_time_are_not_added() {
    let gap = |start, end, lost: Option<u64>| Gap {
        window_start_ns: start,
        window_end_ns: end,
        has_lost_count: lost.is_some(),
        lost_count: lost.unwrap_or(0),
        ..Default::default()
    };
    let after = |gaps: &[Gap]| {
        let mut all = StreamGaps::default();
        gaps.iter().for_each(|g| all.add(g));
        (all.lost, all.unknown)
    };
    let (a, b) = (gap(0, 10, Some(5)), gap(10, 20, Some(3)));
    assert_eq!(after(&[a.clone(), b.clone()]), (8, false));
    assert_eq!(after(&[a, b, gap(5, 15, Some(4))]), (8, true));
    assert_eq!(after(&[gap(0, 10, None)]), (0, true));
}

/// The share is of all DMA records, also of those that made no event.
#[test]
fn the_loss_of_a_sample_is_what_it_leaves_out() {
    let ratio = |totals: &'static str, attempts: usize, lost: u64| {
        let change = |s: &mut Session| {
            set(s, DMA_TOTALS, totals);
            if lost > 0 {
                s.q_detail.status = "partial".to_string();
                s.q_detail.has_loss_count = true;
                s.q_detail.loss_count = lost;
            }
        };
        let rep = report_of(DMA_ONLY, change, |event| match event.kind.as_str() {
            "bounce_attempt" => attempts,
            _ => 1,
        });
        rep.verdict.loss_ratio_bps
    };
    let share = |missing: i64, all: i64| missing * 10_000 / all;
    let sample =
        "results=70000 direct_phys_results=0 emitted=147574 ring_drops=0 not_retained=82038";
    assert_eq!(ratio(sample, 0, 0), share(82_038, 147_574));
    // Other sources add what they delivered and what they lost.
    assert_eq!(ratio(sample, 10_000, 0), share(82_038, 157_574));
    assert_eq!(ratio(sample, 10_000, 500), share(82_538, 158_074));
    // `emitted` has no dropped records.
    let dropped = "results=900 direct_phys_results=0 emitted=900 ring_drops=100 not_retained=0";
    assert_eq!(ratio(dropped, 0, 0), share(100, 1000));
}

/// A part without its hooks, or a function that the compiler copied, leaves
/// the numbers of its own source too low and no other.
#[test]
fn calls_without_a_hook_make_a_lower_bound() {
    let noted = |fixture, source, text: &str| report(fixture, |s| note(s, source, text));
    let of_dma = |text: &str| noted(DMA_ONLY, NOT_COUNTED, text);
    let maps = |rep: &Report| row(rep, "successful_allocations").at_least;
    let queues = of_dma("dma-paths: virtio queues are not counted: why");
    assert!(!maps(&queues));
    for part in ["scatter-gather maps", "direct maps"] {
        let rep = of_dma(&format!("dma-paths: {part} are not counted: why"));
        assert!(maps(&rep), "{part}");
        assert!(row(&rep, "successful_allocations").notes.contains(part));
        // The reason can name a function that releases.
        let why = "fentry:dma_unmap_phys: function dma_unmap_phys not listed";
        let rep = of_dma(&format!("dma-paths: {part} are not counted: {why}"));
        assert!(maps(&rep), "{part}");
    }
    // This counter is no part of any of these numbers.
    let other = "object-lifetimes: refused requests for a buffer in the I/O bounce pool \
                 are not counted: why";
    assert!(!maps(&noted(BOUNCE, NOT_COUNTED, other)));
    let copy = |cap: &str, function: &str| {
        let text = format!("{cap}: the compiler made a copy of {function} ({function}.isra.0)");
        noted(BOUNCE, SECOND_COPY, &text)
    };
    let copies = |rep: &Report| row(rep, "copy_original_to_bounce_bytes").at_least;
    let open = |rep: &Report| row(rep, "open_mappings").has_value;
    for (function, low, known) in [
        ("dma_map_page_attrs", true, true),
        ("dma_alloc_attrs", true, true),
        ("dma_unmap_page_attrs", false, false),
        ("dma_free_attrs", false, false),
        ("virtqueue_kick", false, true),
    ] {
        // Without the release that has no map in this recording.
        let rep = report_of(
            DMA_ONLY,
            |s| {
                let text = format!("dma-paths: the compiler made a copy of {function} (x)");
                note(s, SECOND_COPY, &text);
            },
            |event| usize::from(event.kind != "unmap"),
        );
        assert_eq!((maps(&rep), open(&rep)), (low, known), "{function}");
        let page = crate::render::text::render_text(&rep, "");
        assert_eq!(page.contains("DMA paths: at least"), low, "{page}");
    }
    let rep = copy("copy-actual", "swiotlb_bounce");
    assert_eq!((maps(&rep), copies(&rep), open(&rep)), (false, true, true));
    let rep = copy("mapping-lifecycle", "swiotlb_tbl_map_single");
    assert_eq!((maps(&rep), copies(&rep)), (true, false));
    let rep = copy("mapping-lifecycle", "swiotlb_release_slots");
    assert_eq!(
        (maps(&rep), copies(&rep), open(&rep)),
        (false, false, false)
    );
}
