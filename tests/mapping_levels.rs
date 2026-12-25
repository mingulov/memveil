// SPDX-License-Identifier: GPL-3.0-or-later
//! Rows of recordings that hold both levels of the same mappings.
//!
//! Expected numbers are counted by hand from the events of the fixtures:
//! `swiotlb_tbl_map_single` results are bounce allocations, `dma_map_*`
//! results are the DMA API calls around them.
use memveil::analysis::engine::Analyzer;
use memveil::capture::reader::{default_limits, read_capture_os};
use memveil::model::report::Report;
use std::path::Path;
use std::process::Command;

const KNOWN: &str = "tests/fixtures/lifecycle/mapping-levels";
const UNKNOWN: &str = "tests/fixtures/lifecycle/mapping-levels-unknown-size";
const DMA_ONLY: &str = "tests/fixtures/ordinary-dma-synthetic";

/// Command output in its present form, for text and JSON checks.
fn run(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_memveil"))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        matches!(out.status.code(), Some(0 | 4)),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn report(capture: &str) -> Report {
    analyze(capture, false)
}

/// Report of a fixture; `dma_alone` drops the bounce records and their claim.
fn analyze(capture: &str, dma_alone: bool) -> Report {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(capture);
    let mut c = read_capture_os(path.as_os_str(), false, default_limits()).unwrap();
    let mut session = c.session.clone();
    if dma_alone {
        session.cap_mapping_lifecycle.status = "unavailable".to_string();
    }
    let mut a = Analyzer::new(session);
    while c.has_more().unwrap() {
        let event = c.next_event().unwrap();
        let bounce = matches!(event.kind.as_str(), "map_result" | "unmap" | "copy")
            && !event.source_hook.contains(":dma_");
        if !(dma_alone && bounce) {
            a.consume(&event).unwrap();
        }
    }
    a.finish(c.session.window_end_ns, false).unwrap()
}

/// Value and notes of the one row with this name and device.
fn row(rep: &Report, name: &str, device: Option<&str>) -> (Option<u64>, String) {
    let found: Vec<_> = rep
        .metrics
        .iter()
        .filter(|m| m.name == name && m.has_device_id.then_some(m.device_id.as_str()) == device)
        .collect();
    assert_eq!(found.len(), 1, "{name} {device:?}");
    let m = found[0];
    (m.has_value.then_some(m.value), m.notes.clone())
}

fn value(rep: &Report, name: &str) -> Option<u64> {
    row(rep, name, None).0
}

#[test]
fn bounce_allocations_are_counted_without_the_dma_calls() {
    // 512 + 1024 for two single mappings, 512 + 1024 + 1536 + 2048
    // for one list of four; the long list adds two more of 512 + 1024.
    for (capture, maps, bytes, out) in [(KNOWN, 6, 6656, 7168), (UNKNOWN, 8, 8192, 8704)] {
        let rep = report(capture);
        assert_eq!(value(&rep, "successful_allocations"), Some(maps));
        assert_eq!(value(&rep, "failed_allocations"), Some(0));
        assert_eq!(value(&rep, "mapped_bytes_total"), Some(bytes));
        assert_eq!(value(&rep, "completed_lifetime_count"), Some(maps));
        assert_eq!(value(&rep, "open_mappings"), Some(0));
        assert_eq!(value(&rep, "live_observed_allocation_bytes"), Some(0));
        assert_eq!(
            value(&rep, "peak_live_observed_allocation_bytes"),
            Some(5120)
        );
        assert_eq!(value(&rep, "copy_original_to_bounce_bytes"), Some(out));
        assert_eq!(value(&rep, "copy_bounce_to_original_bytes"), Some(1024));
        assert!(
            !rep.metrics
                .iter()
                .any(|m| m.name == "unpaired_lifecycle_events"),
            "releases of DMA calls are not in the bounce rows"
        );
        // The DMA calls: three or four, with as many unpaired releases.
        let left = if capture == KNOWN { 6 } else { 8 };
        assert!(rep.limitations.contains(&format!(
            "Mapping rows count bounce allocations only; {left} DMA API map and unmap records are not added."
        )));
        assert_eq!(rep.q_corr_mapping.loss_count, left / 2);
        assert_eq!(rep.q_correlation.loss_count, left / 2);
    }
}

#[test]
fn a_device_without_linked_copies_has_no_number() {
    for capture in [KNOWN, UNKNOWN] {
        let rep = report(capture);
        for (name, what) in [
            ("copy_original_to_bounce_bytes", "copies"),
            ("copy_bounce_to_original_bytes", "copies"),
            ("successful_allocations", "mappings"),
            ("mapped_bytes_total", "mappings"),
        ] {
            let why = format!("Some {what} are not linked to a device in this recording.");
            // Every device with attempts has the row.
            for device in ["d000001", "d000002"] {
                let got = row(&rep, name, Some(device));
                assert_eq!(got, (None, why.clone()), "{name} {device}");
            }
        }
        assert_eq!(
            rep.q_corr_copy.reason,
            "all copy attribution relationships paired with a mapping; their device is not in this recording"
        );
    }
}

#[test]
fn dma_calls_alone_keep_their_rows_and_say_what_they_are() {
    let rep = report(DMA_ONLY);
    for (name, want) in [
        ("successful_allocations", 1),
        ("failed_allocations", 1),
        ("mapped_bytes_total", 4096),
    ] {
        let (got, notes) = row(&rep, name, None);
        assert_eq!(got, Some(want), "{name}");
        assert!(
            notes.starts_with("DMA API mappings, not bounce allocations. "),
            "{name}: {notes}"
        );
    }
    assert!(
        !rep.limitations
            .iter()
            .any(|n| n.starts_with("Mapping rows"))
    );
    // Every DMA success has its device here, so the device has a number.
    assert_eq!(
        row(&rep, "successful_allocations", Some("d000001")).0,
        Some(1)
    );
    // The bounce attempts do not point to rows of another level.
    let requested = row(&rep, "requested_bounce_bytes", None).1;
    assert!(!requested.contains("successful_allocations"), "{requested}");
    let requested = row(&report(KNOWN), "requested_bounce_bytes", None).1;
    assert!(
        requested.contains("see successful_allocations"),
        "{requested}"
    );
    let text = run(&["report", "--long-lived-after", "1ms", DMA_ONLY]);
    let rows: Vec<_> = text.split("\n  ").collect();
    let long: Vec<_> = rows
        .iter()
        .enumerate()
        .filter(|(_, line)| line.starts_with("mapping_lifetime_") && line.contains(" = "))
        .map(|(i, _)| rows[i + 1..i + 3].join(" "))
        .collect();
    assert!(long.len() >= 5, "{text}");
    for notes in long {
        assert!(
            notes.contains("notes: DMA API mappings, not bounce allocations. "),
            "{notes}"
        );
    }
}

#[test]
fn a_dma_call_without_a_device_withholds_the_device_rows() {
    // Two page calls of d000001 and one list call without a device.
    let rep = analyze(KNOWN, true);
    assert_eq!(value(&rep, "successful_allocations"), Some(3));
    assert_eq!(value(&rep, "mapped_bytes_total"), Some(6656));
    for name in ["successful_allocations", "mapped_bytes_total"] {
        let (got, notes) = row(&rep, name, Some("d000001"));
        assert_eq!(got, None, "{name}");
        assert_eq!(
            notes,
            "DMA API mappings, not bounce allocations. Some mappings are not linked to a device in this recording."
        );
    }
}

#[test]
fn every_view_prints_the_same_level() {
    for args in [
        &["report", KNOWN][..],
        &["report", "--format", "markdown", KNOWN],
        &["report", "--format", "json", KNOWN],
        &["top", "--interval", "1s", KNOWN],
    ] {
        let text = run(args);
        assert!(
            text.contains("Some copies are not linked to a device in this recording."),
            "{args:?}: {text}"
        );
        assert!(!text.contains("13312"), "{args:?}: {text}");
    }
    let text = run(&["activity", KNOWN, "--bins", "1"]);
    assert!(text.contains("  7168  1024  6/0  "), "{text}");
    assert!(!text.contains("DMA API"), "{text}");
    let json = run(&["activity", KNOWN, "--bins", "1", "--format", "json"]);
    assert!(
        json.contains(r#""map_successes":"6","map_failures":"0""#),
        "{json}"
    );
    let text = run(&["activity", DMA_ONLY, "--bins", "1"]);
    assert!(text.contains("  1/1  "), "{text}");
    assert!(
        text.contains("Maps are DMA API mappings, not bounce allocations."),
        "{text}"
    );
    // The JSON names the level, and does not guess it without a result.
    for (capture, level) in [
        (KNOWN, r#""bounce""#),
        (DMA_ONLY, r#""dma-api""#),
        ("examples/real-capture", "null"),
    ] {
        let json = run(&["activity", capture, "--format", "json"]);
        assert!(json.contains(&format!(r#""map_level":{level},"#)), "{json}");
    }
}

/// The report has no number for bounce maps here either.
#[test]
fn activity_shows_no_zero_where_only_other_maps_were_recorded() {
    use memveil::analysis::activity::Activity;
    use memveil::analysis::mappings::MappingLevel;
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(DMA_ONLY);
    let mut c = read_capture_os(path.as_os_str(), false, default_limits()).unwrap();
    let mut other = Activity::new(c.session.window_start_ns, c.session.window_end_ns, 1).unwrap();
    other.level = Some(MappingLevel::Bounce);
    let mut same = Activity::new(c.session.window_start_ns, c.session.window_end_ns, 1).unwrap();
    while c.has_more().unwrap() {
        let event = c.next_event().unwrap();
        other.observe(&event);
        same.observe(&event);
    }
    assert!(other.only_other_maps() && !same.only_other_maps());
    assert_eq!(other.map_level(), None);
    assert_eq!(same.map_level(), Some(MappingLevel::DmaApi));
}
