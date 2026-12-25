// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::analysis::engine::Analyzer;
use crate::capture::reader::{default_limits, read_capture};
use crate::model::event::Event;
use crate::model::report::Report;
use crate::model::sample::LeftOut;
use crate::render::text::render_text;

const WHOLE: &str = "tests/fixtures/lifecycle/mapping-levels";

/// The report of a recording that kept these mappings, with the exact count of
/// the rest, as the probes make it. `None`: the option was not given.
fn report(
    keep: Option<&dyn Fn(&str) -> bool>,
    count: impl Fn(LeftOut) -> Option<LeftOut>,
) -> Report {
    let path = format!("{}/{WHOLE}", env!("CARGO_MANIFEST_DIR"));
    let mut capture = read_capture(&path, false, default_limits()).unwrap();
    let mut left = LeftOut::default();
    let mut kept: Vec<Event> = Vec::new();
    while capture.has_more().unwrap() {
        let event = capture.next_event().unwrap();
        let stays = |id: &str| keep.is_none_or(|keep| keep(id));
        // Records of DMA calls come from other probes, which keep all.
        let bounce = event.source_hook.contains("swiotlb");
        match event.kind.as_str() {
            "map_result" if bounce && !stays(&event.map_result.mapping_id) => {
                left.maps += 1;
                left.map_bytes += event.map_result.mapped_bytes;
            }
            "unmap" if bounce && !stays(&event.unmap.mapping_id) => left.unmaps += 1,
            "sync_request" if !stays(&event.sync.mapping_id) => left.syncs += 1,
            "copy" if !stays(&event.copy.mapping_id) => {
                if event.copy.direction == "original_to_bounce" {
                    left.copies_to_device += 1;
                    left.copies_to_device_bytes += event.copy.bytes;
                } else {
                    left.copies_from_device += 1;
                    left.copies_from_device_bytes += event.copy.bytes;
                }
            }
            _ => kept.push(event),
        }
    }
    capture.session.sample = keep.map(|_| Sample {
        one_of: 10,
        left_out: count(left),
    });
    let mut analyzer = Analyzer::new(capture.session.clone());
    for event in &kept {
        analyzer.consume(event).unwrap();
    }
    let end = capture.session.window_end_ns;
    analyzer.finish(end, false).unwrap()
}

fn row<'a>(rep: &'a Report, name: &str) -> &'a Metric {
    let mut rows = rep.metrics.iter();
    rows.find(|m| m.name == name && !m.has_device_id)
        .unwrap_or_else(|| panic!("no {name}"))
}

/// The names of the totals that this recording can have.
fn totals() -> impl Iterator<Item = &'static str> {
    let absent = [
        "copy_private_pool_bytes",
        "copy_offset_past_allocation_count",
    ];
    TOTALS
        .into_iter()
        .filter(move |name| !absent.contains(name))
}

fn some(id: &str) -> bool {
    ["gen-2", "gen-66"].contains(&id)
}

#[test]
fn the_totals_are_those_of_the_whole_recording() {
    let whole = report(None, Some);
    assert_eq!(whole.sample, None);
    for keep in [some as fn(&str) -> bool, |_| false, |_| true] {
        let rep = report(Some(&keep), Some);
        for name in totals() {
            let (all, one) = (row(&whole, name), row(&rep, name));
            assert!(all.has_value && all.value > 0, "{name}");
            let of = |row: &Metric| (row.has_value, row.value, row.at_least);
            assert_eq!(of(one), of(all), "{name}: {}", one.notes);
            assert_eq!(one.coverage, all.coverage, "{name}");
        }
        assert_eq!(row(&rep, "failed_allocations").value, 0);
        let counts = |rep: &Report| {
            let rows = rep.record_counts.iter();
            rows.map(|row| (row.name.clone(), row.value))
                .collect::<Vec<_>>()
        };
        assert_eq!(counts(&rep), counts(&whole));
        // Each row is there once, also when no mapping was kept.
        for want in &rep.metrics {
            let same = |row: &&Metric| {
                (&row.name, &row.device_id, &row.scope)
                    == (&want.name, &want.device_id, &want.scope)
            };
            assert_eq!(rep.metrics.iter().filter(same).count(), 1, "{}", want.name);
        }
    }
}

#[test]
fn what_is_open_at_one_moment_is_not_known() {
    for keep in [some as fn(&str) -> bool, |_| false] {
        let rep = report(Some(&keep), Some);
        for name in STATE {
            let row = row(&rep, name);
            assert!(!row.has_value && row.coverage == "unavailable", "{name}");
            let want = "Not known: only 1 of 10 mappings is in the recording.";
            assert_eq!(row.notes, want, "{name}");
        }
    }
}

#[test]
fn no_device_gets_a_part_as_its_total() {
    let rep = report(Some(&some), Some);
    let rows = rep.metrics.iter().filter(|row| row.has_device_id);
    let (mut attempts, mut others) = (0, 0);
    for row in rows {
        if TOTALS.contains(&row.name.as_str()) {
            others += 1;
            assert!(!row.has_value, "{} of {}", row.name, row.device_id);
        } else if row.name == "bounce_attempts" {
            attempts += 1;
            assert!(row.has_value && !row.at_least);
        }
    }
    assert!(attempts > 0 && others > 0);
    let bytes = |rep: &Report| {
        let mut said = rep.limitations.iter();
        let line = said.find(|line| line.contains("lack device attribution"));
        line.cloned()
    };
    // The whole one says it of 3 of its 8 copies.
    let rep = report(Some(&|_| false), Some);
    let left = row(&rep, "copy_original_to_bounce_bytes").value
        + row(&rep, "copy_bounce_to_original_bytes").value;
    let want = format!("{left} copy bytes lack device");
    assert!(bytes(&rep).is_some_and(|line| line.starts_with(&want)));
    let rep = report(Some(&some), |_| None);
    assert!(bytes(&rep).is_none_or(|line| line.starts_with("At least ")));
}

#[test]
fn the_head_says_which_copies_are_there() {
    let text = |change: &dyn Fn(&mut Session)| {
        let path = format!(
            "{}/tests/fixtures/lifecycle/sampled",
            env!("CARGO_MANIFEST_DIR")
        );
        let capture = read_capture(&path, false, default_limits()).unwrap();
        let mut session = capture.session.clone();
        change(&mut session);
        line(&session, false).expect("a line")
    };
    let said = text(&|_| {});
    assert!(
        said.starts_with("sample: 1 of 3 mappings with their copies; "),
        "{said}"
    );
    let note = |state: &str| crate::model::session::EvidenceItem {
        item_type: "provenance".to_string(),
        source: "copy-actual.attribution".to_string(),
        interpretation: state.to_string(),
    };
    let said = text(&|s| s.evidence.push(note("shared")));
    assert!(said.contains(" with their copies; "), "{said}");
    let said = text(&|s| s.evidence.push(note("no bpffs")));
    assert!(
        said.starts_with("sample: 1 of 3 mappings and all copies; "),
        "{said}"
    );
    let said = text(&|s| s.sources.retain(|source| source.name != "copy-actual"));
    assert!(said.starts_with("sample: 1 of 3 mappings; "), "{said}");
}

#[test]
fn the_lifetimes_are_of_the_kept_mappings() {
    let rep = report(Some(&some), Some);
    let of = "Of 1 of 10 mappings, chosen by their number.";
    let row_of = |name| row(&rep, name);
    assert_eq!(row_of("completed_lifetime_count").value, 2);
    for name in [
        "completed_lifetime_count",
        "lifetime_mean_ns",
        "lifetime_p50_ns",
        "lifetime_p95_ns",
        "lifetime_p99_ns",
    ] {
        let row = row_of(name);
        assert!(row.has_value && row.notes.starts_with(of), "{}", row.notes);
        assert!(!row.notes.contains("left-out"), "{}", row.notes);
        assert!(!row.notes.contains("are exact"), "{}", row.notes);
    }
    for name in ["lifetime_min_ns", "lifetime_max_ns"] {
        let start = format!("{of} A left-out one can be shorter or longer.");
        assert!(row_of(name).notes.starts_with(&start), "{name}");
    }
}

#[test]
fn the_head_says_what_is_missing() {
    let text = |maps| {
        let count = move |left| Some(LeftOut { maps, ..left });
        render_text(&report(Some(&some), count))
    };
    assert!(text(48_211).contains(
        "sample: 1 of 10 mappings with their copies; 48,211 mappings were left out on purpose, the totals include them\n"
    ));
    assert!(text(1).contains("; 1 mapping was left out on purpose, the totals include it\n"));
}

#[test]
fn calls_that_nobody_counted_make_a_lower_bound() {
    let rep = report(Some(&some), |_| None);
    for name in totals() {
        let row = row(&rep, name);
        assert!(row.has_value && row.at_least, "{name}");
        let want = "At least; the calls left out were not counted.";
        assert!(row.notes.starts_with(want), "{name}: {}", row.notes);
    }
    // A failed map is always recorded.
    assert!(!row(&rep, "failed_allocations").at_least);
    assert!(!row(&rep, "completed_lifetime_count").at_least);
    assert!(rep.record_counts.iter().all(|row| row.at_least));
    let line = rep.sample.as_deref().unwrap();
    assert!(line.ends_with("the totals are too low"), "{line}");
    assert_ne!(rep.verdict.name, "complete");
    // Without one record a 0 would be a guess.
    let rep = report(Some(&|_| false), |_| None);
    for name in totals() {
        let row = row(&rep, name);
        assert!(!row.has_value, "{name}");
        let want = "Not known: the calls left out were not counted.";
        assert!(row.notes.starts_with(want), "{name}: {}", row.notes);
    }
}

#[test]
fn copies_of_unknown_length_make_the_bytes_a_lower_bound() {
    let count = |left| {
        Some(LeftOut {
            copies_of_unknown_length: 3,
            ..left
        })
    };
    let rep = report(Some(&some), count);
    for name in [
        "copy_original_to_bounce_bytes",
        "copy_bounce_to_original_bytes",
    ] {
        let row = row(&rep, name);
        let want = "At least; the length of 3 copies is not known.";
        assert!(row.at_least && row.notes.starts_with(want), "{}", row.notes);
    }
    assert!(!row(&rep, "successful_allocations").at_least);
    assert!(!row(&rep, "sync_requests").at_least);
}

#[test]
fn parts_of_the_copies_are_added_too() {
    let count = |left| {
        Some(LeftOut {
            copies_private_pool_bytes: 512,
            copies_past_allocation: 2,
            ..left
        })
    };
    let rep = report(Some(&some), count);
    let past = row(&rep, "copy_offset_past_allocation_count");
    assert_eq!((past.has_value, past.value), (true, 2));
    let private = row(&rep, "copy_private_pool_bytes");
    assert!(!private.has_value || private.value == 512);
}

#[test]
fn a_sum_that_does_not_fit_has_no_value() {
    let count = |left| {
        Some(LeftOut {
            map_bytes: u64::MAX,
            copies_to_device_bytes: u64::MAX,
            ..left
        })
    };
    let rep = report(Some(&some), count);
    for name in ["mapped_bytes_total", "copy_original_to_bounce_bytes"] {
        let row = row(&rep, name);
        assert!(!row.has_value && row.notes.contains("u64 range"), "{name}");
    }
    assert!(row(&rep, "successful_allocations").has_value);
}

#[test]
fn a_recording_that_lost_records_gets_one_hint() {
    let hint = |change: &dyn Fn(&mut Session), lost| {
        let mut session = Session {
            sources: vec![crate::model::session::RecordedSource {
                name: "mapping-lifecycle".to_string(),
                requested: true,
                ran: true,
            }],
            ..Session::default()
        };
        change(&mut session);
        line(&session, lost)
    };
    let said = hint(&|_| {}, true).expect("a hint");
    assert!(said.ends_with("record again with --one-of 10"), "{said}");
    assert_eq!(hint(&|_| {}, false), None, "nothing was lost");
    assert_eq!(hint(&|s| s.synthetic = true, true), None);
    assert_eq!(hint(&|s| s.sources.clear(), true), None, "no mappings");
    let sampled = |s: &mut Session| {
        s.sample = Some(Sample {
            one_of: 8,
            left_out: None,
        });
    };
    assert!(hint(&sampled, true).unwrap().starts_with("sample: 1 of 8 "));
}
