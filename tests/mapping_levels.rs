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
const DMA_ONLY: &str = "examples/ordinary-dma-synthetic";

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
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(capture);
    let mut c = read_capture_os(path.as_os_str(), false, default_limits()).unwrap();
    let mut a = Analyzer::new(c.session.clone());
    while c.has_more().unwrap() {
        a.consume(&c.next_event().unwrap()).unwrap();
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
            assert_eq!(row(&rep, name, Some("d000001")), (None, why), "{name}");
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
        json.contains(r#""map_successes":6,"map_failures":0"#),
        "{json}"
    );
    let text = run(&["activity", DMA_ONLY, "--bins", "1"]);
    assert!(text.contains("  1/1  "), "{text}");
    assert!(
        text.contains("Maps are DMA API mappings, not bounce allocations."),
        "{text}"
    );
}
