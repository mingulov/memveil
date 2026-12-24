// SPDX-License-Identifier: GPL-3.0-or-later
//! Egress-context producer: read outcomes to control facts.
//!
//! Pure classification over read outcomes plus the resample
//! schedule: configured swap/dump/hibernation/module inputs
//! become exact samples, denied inputs become
//! unknown-carrying samples, failed reads skip their tick
//! behind explicit interval gaps, and sourceless controls
//! (channel, nic, device) emit nothing. Snapshots
//! round-trip through the reviewed reader; facts project
//! with per-tick monotonic stamps.

use memveil::analysis::exposure_context::{ContextFact, MAX_SAMPLES};
use memveil::capture::exposure_context_scan::{
    ContextInputs, INTERVAL_TICKS, MAX_CONTEXT_SAMPLES, MAX_SWAP_ENTRIES, MAX_TICK_SAMPLES,
    SwapRow, TickRecord, build_coverage, build_unavailable_coverage, classify_tick, project_facts,
    read_inputs, scan_ticks,
};
use memveil::capture::mapping_scan::{CoverageCtx, SourceRead};
use memveil::model::encode::encode_session;
use memveil::model::session::{Session, SessionExposure, parse_session};
use memveil::platform::reader::open_evidence_reader;

fn context_fixture(name: &str) -> String {
    format!(
        "{}/tests/fixtures/context/{name}",
        env!("CARGO_MANIFEST_DIR")
    )
}

fn row(source: &str, exists: bool) -> SwapRow {
    SwapRow {
        source: source.to_string(),
        exists,
        deleted: false,
    }
}

fn deleted_row(source: &str) -> SwapRow {
    SwapRow {
        source: source.to_string(),
        exists: true,
        deleted: true,
    }
}

fn word(text: &str) -> SourceRead<String> {
    SourceRead::Present(text.to_string())
}

/// Clean configured inputs: one scratch swapfile, dump idle,
/// hibernation disabled, module loading open and unsigned.
fn clean_inputs() -> ContextInputs {
    ContextInputs {
        swaps: SourceRead::Present(vec![row("/scratch/swapfile", true)]),
        crash_loaded: word("0\n"),
        crash_size: word("0\n"),
        kexec_disabled: word("0\n"),
        power_state: word("freeze mem\n"),
        power_disk: word("[disabled]\n"),
        modules_disabled: word("0\n"),
        sig_enforce: word("N\n"),
    }
}

fn denied_inputs() -> ContextInputs {
    ContextInputs {
        swaps: SourceRead::Denied,
        crash_loaded: SourceRead::Denied,
        crash_size: SourceRead::Denied,
        kexec_disabled: SourceRead::Denied,
        power_state: SourceRead::Denied,
        power_disk: SourceRead::Denied,
        modules_disabled: SourceRead::Denied,
        sig_enforce: SourceRead::Denied,
    }
}

fn absent_inputs() -> ContextInputs {
    ContextInputs {
        swaps: SourceRead::Absent,
        crash_loaded: SourceRead::Absent,
        crash_size: SourceRead::Absent,
        kexec_disabled: SourceRead::Absent,
        power_state: SourceRead::Absent,
        power_disk: SourceRead::Absent,
        modules_disabled: SourceRead::Absent,
        sig_enforce: SourceRead::Absent,
    }
}

fn failed_inputs() -> ContextInputs {
    ContextInputs {
        swaps: SourceRead::Failed,
        crash_loaded: SourceRead::Failed,
        crash_size: SourceRead::Failed,
        kexec_disabled: SourceRead::Failed,
        power_state: SourceRead::Failed,
        power_disk: SourceRead::Failed,
        modules_disabled: SourceRead::Failed,
        sig_enforce: SourceRead::Failed,
    }
}

fn tick_record(inputs: &ContextInputs, tick: u64, ts_ns: u64) -> TickRecord {
    let out = classify_tick(inputs, tick);
    TickRecord {
        tick,
        ts_ns,
        swap_pages: None,
        samples: out.samples,
        skipped: out.skipped,
        skipped_controls: out.skipped_controls,
        missing_controls: out.missing_controls,
        dropped: out.dropped,
        bounded: out.bounded,
    }
}

fn detail_of(sample: &memveil::capture::exposure_context_scan::BuiltSample) -> Vec<(&str, &str)> {
    sample
        .detail
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect()
}

#[test]
fn classify_clean_inputs_yields_exact_samples() {
    let out = classify_tick(&clean_inputs(), 7);
    assert_eq!(out.skipped, 0);
    assert_eq!(out.dropped, 0);
    assert!(!out.bounded);
    assert_eq!(out.samples.len(), 4);
    let swap = &out.samples[0];
    assert_eq!(swap.sample_id, "swap-7-0");
    assert_eq!(swap.tick, 7);
    assert_eq!(swap.control, "swap");
    assert_eq!(swap.native, 0);
    assert_eq!(
        detail_of(swap),
        vec![
            ("backing", "file"),
            ("path_state", "resolved"),
            ("name", "swapfile"),
        ]
    );
    let dump = &out.samples[1];
    assert_eq!(dump.sample_id, "dump-7-1");
    assert_eq!(dump.control, "dump");
    assert_eq!(dump.native, 0);
    assert_eq!(detail_of(dump), vec![("mode", "strict")]);
    let hibernation = &out.samples[2];
    assert_eq!(hibernation.sample_id, "hibernation-7-2");
    assert_eq!(hibernation.control, "hibernation");
    assert_eq!(hibernation.native, 0);
    assert_eq!(detail_of(hibernation), vec![("mode", "strict")]);
    let module = &out.samples[3];
    assert_eq!(module.sample_id, "module-7-3");
    assert_eq!(module.control, "module");
    assert_eq!(module.native, 0);
    assert_eq!(detail_of(module), vec![("mode", "permissive")]);
}

#[test]
fn classify_swap_backing_shapes() {
    // Backing follows the source shape, path state follows
    // existence, and only grammatical basenames become
    // names: hostile labels drop the name, never the sample.
    let inputs = ContextInputs {
        swaps: SourceRead::Present(vec![
            row("/dev/sda2", true),
            row("/srv/swapfile", false),
            row("/dev/zram0", true),
            row("/dev/dm-0", true),
            row("/mnt/SWAPFILE", true),
            row("/dev/disk (deleted)", false),
        ]),
        ..clean_inputs()
    };
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 0);
    assert_eq!(out.dropped, 0);
    let swaps: Vec<&memveil::capture::exposure_context_scan::BuiltSample> = out
        .samples
        .iter()
        .filter(|sample| sample.control == "swap")
        .collect();
    assert_eq!(swaps.len(), 6);
    assert_eq!(
        detail_of(swaps[0]),
        vec![
            ("backing", "partition"),
            ("path_state", "resolved"),
            ("name", "sda2"),
        ]
    );
    assert_eq!(
        detail_of(swaps[1]),
        vec![
            ("backing", "file"),
            ("path_state", "unresolved"),
            ("name", "swapfile"),
        ]
    );
    assert_eq!(
        detail_of(swaps[2]),
        vec![
            ("backing", "zram"),
            ("path_state", "resolved"),
            ("name", "zram0"),
        ]
    );
    assert_eq!(
        detail_of(swaps[3]),
        vec![
            ("backing", "partition"),
            ("path_state", "resolved"),
            ("name", "dm-0"),
        ]
    );
    assert_eq!(
        detail_of(swaps[4]),
        vec![("backing", "file"), ("path_state", "resolved"),],
        "uppercase basename drops the name only"
    );
    assert_eq!(
        detail_of(swaps[5]),
        vec![("backing", "partition"), ("path_state", "unresolved"),],
        "deleted-device label drops the name only"
    );
}

#[test]
fn classify_deleted_swap_row_never_resolves() {
    // A stale listing never reports resolved, even when
    // the constructed row claims a live node (a
    // same-path replacement is a different object), and
    // the stale label drops its name.
    let inputs = ContextInputs {
        swaps: SourceRead::Present(vec![deleted_row("/srv/swapfile")]),
        ..clean_inputs()
    };
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 0);
    let swaps: Vec<&memveil::capture::exposure_context_scan::BuiltSample> = out
        .samples
        .iter()
        .filter(|sample| sample.control == "swap")
        .collect();
    assert_eq!(swaps.len(), 1);
    assert_eq!(
        detail_of(swaps[0]),
        vec![("backing", "file"), ("path_state", "unresolved"),]
    );
}

#[test]
fn classify_zero_swap_rows_persists_positive_empty_inventory_only_on_success() {
    let inputs = ContextInputs {
        swaps: SourceRead::Present(Vec::new()),
        ..clean_inputs()
    };
    let record = tick_record(&inputs, 3, 3_000_001_000);
    let records = [
        record,
        tick_record(
            &ContextInputs {
                swaps: SourceRead::Absent,
                ..clean_inputs()
            },
            4,
            4_000_001_000,
        ),
        tick_record(
            &ContextInputs {
                swaps: SourceRead::Denied,
                ..clean_inputs()
            },
            5,
            5_000_001_000,
        ),
        tick_record(
            &ContextInputs {
                swaps: SourceRead::Failed,
                ..clean_inputs()
            },
            6,
            6_000_001_000,
        ),
        tick_record(&clean_inputs(), 7, 7_000_001_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    let facts = project_facts(&scan).expect("projects");
    let empty: Vec<_> = facts
        .iter()
        .filter(|f| f.kind == "swap-inventory-empty")
        .collect();
    assert_eq!(
        empty.len(),
        1,
        "only the successful zero-row read is positive evidence"
    );
    assert_eq!(empty[0].semantics, "inventory");
    assert_eq!(empty[0].native_result, Some(0));
    assert_eq!(empty[0].operation_id, "egress-sample-3");
    assert_eq!(empty[0].observed_start, 3_000_001_000);
    let (_, sample) = build_coverage(&scan, &coverage_ctx());
    assert!(sample.counts.contains(&("swap-empty-ticks".into(), 1)));
    assert!(sample.counts.contains(&("missing-swap-ticks".into(), 1)));
    let absent_only = scan_ticks(&records[1..], "cap-2", false).expect("scans");
    let (_, sample) = build_coverage(&absent_only, &coverage_ctx());
    assert!(
        sample
            .counts
            .iter()
            .all(|(key, _)| key != "swap-empty-ticks")
    );
}

#[test]
fn page_activity_persists_only_comparable_kernel_view_intervals() {
    use memveil::capture::swap_activity::Pages;
    let clean = clean_inputs();
    let readings = [
        Some((0, 0)),
        Some((2, 1)),
        None,
        Some((15, 20)),
        Some((19, 25)),
        Some((1, 1)),
    ];
    let records = readings
        .into_iter()
        .enumerate()
        .map(|(tick, pages)| {
            let tick = tick as u64;
            let mut record = tick_record(&clean, tick, 100 + 1_000_000_000 * tick);
            record.swap_pages = pages.map(|(into_swap, out_of_swap)| Pages {
                into_swap,
                out_of_swap,
            });
            record
        })
        .collect::<Vec<_>>();
    let scan = scan_ticks(&records, "cap-1", false).expect("bounded scan");
    let mut ctx = coverage_ctx();
    ctx.end_ns = 5_000_000_101;
    let (coverage, sample) = build_coverage(&scan, &ctx);
    let mut session = base_session();
    session.has_integrity = true;
    session.has_commitment = true;
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![coverage],
        objects: vec![],
        samples: vec![sample],
        sharing: None,
        guest_facts: None,
    };
    let wire = encode_session(&session).expect("encode");
    let back = parse_session(wire.as_bytes()).expect("replay");
    let counts = &back.exposure.samples[0].counts;
    for (name, value) in [
        ("swap-counter-reads", 5),
        ("swap-counter-pairs", 2),
        ("swap-counter-reset-pairs", 1),
        ("swap-counter-censored-pairs", 2),
        ("swap-pages-in", 6),
        ("swap-pages-out", 6),
    ] {
        assert!(
            counts.contains(&(name.into(), value)),
            "{name} missing or wrong in {counts:?}"
        );
    }
}

#[test]
fn classify_denied_inputs_yield_denied_samples() {
    // Every control reads denied: each emits one denied
    // sample with no detail, staying unknown without loss.
    let out = classify_tick(&denied_inputs(), 0);
    assert_eq!(out.skipped, 0);
    assert_eq!(out.dropped, 0);
    assert_eq!(out.samples.len(), 4);
    let ids: Vec<&str> = out
        .samples
        .iter()
        .map(|sample| sample.sample_id.as_str())
        .collect();
    assert_eq!(
        ids,
        vec!["swap-0-0", "dump-0-1", "hibernation-0-2", "module-0-3"]
    );
    for sample in &out.samples {
        assert_eq!(sample.native, -13, "{}", sample.control);
        assert!(sample.detail.is_empty(), "{}", sample.control);
    }
}

#[test]
fn absent_paths_are_not_proof_of_unsupported_controls() {
    // An absent path can reflect a restricted/unmounted view.
    // Name each missing source, never fabricate an unsupported fact.
    let out = classify_tick(&absent_inputs(), 0);
    assert_eq!(out.skipped, 0);
    assert!(out.samples.is_empty());
    assert_eq!(
        out.missing_controls,
        vec!["swap", "dump", "hibernation", "module"]
    );
    assert_eq!(out.skipped_controls, out.missing_controls);
}

#[test]
fn missing_source_provenance_survives_coverage_counts() {
    let records = vec![tick_record(&absent_inputs(), 0, 1000)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.residual, "no-safe-source");
    assert_eq!(scan.refused, 0, "missing path is not a lost record");
    assert_eq!(scan.returned, 0);
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    for control in ["swap", "dump", "hibernation", "module"] {
        assert!(
            sample
                .counts
                .contains(&(format!("missing-{control}-ticks"), 1))
        );
    }
    let mut session = base_session();
    session.has_integrity = true;
    session.has_commitment = true;
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![coverage],
        objects: vec![],
        samples: vec![sample],
        sharing: None,
        guest_facts: None,
    };
    let text = encode_session(&session).expect("encodes");
    let back = parse_session(text.as_bytes()).expect("replays");
    for control in ["swap", "dump", "hibernation", "module"] {
        assert!(
            back.exposure.samples[0]
                .counts
                .contains(&(format!("missing-{control}-ticks"), 1))
        );
    }
}

#[test]
fn missing_failed_and_denied_controls_stay_distinct() {
    let inputs = ContextInputs {
        swaps: SourceRead::Absent,
        crash_loaded: SourceRead::Failed,
        power_state: SourceRead::Denied,
        ..clean_inputs()
    };
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.missing_controls, vec!["swap"]);
    assert_eq!(out.skipped, 1);
    assert!(
        out.samples
            .iter()
            .any(|sample| sample.control == "hibernation" && sample.native == -13)
    );
    let scan = scan_ticks(&[tick_record(&inputs, 0, 1000)], "cap-1", false).expect("scans");
    assert_eq!(scan.residual, "quarantined");
    assert_eq!(scan.refused, 1);
    let (_, sample) = build_coverage(&scan, &coverage_ctx());
    assert!(
        sample
            .counts
            .contains(&("missing-swap-ticks".to_string(), 1))
    );
    assert!(
        !sample
            .counts
            .iter()
            .any(|(name, _)| name == "missing-dump-ticks")
    );
}

#[test]
fn absent_middle_tick_records_gaps_without_claiming_lost_records() {
    let records = vec![
        tick_record(&clean_inputs(), 0, 1000),
        tick_record(&absent_inputs(), 1, 1_000_001_000),
        tick_record(&clean_inputs(), 2, 2_000_001_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.residual, "no-safe-source");
    assert_eq!(scan.refused, 0);
    assert_eq!(scan.gap_intervals, 4);
    assert_eq!(scan.gap_ticks, 4);
    let (_, sample) = build_coverage(&scan, &coverage_ctx());
    assert!(
        sample
            .counts
            .contains(&("missing-swap-ticks".to_string(), 1))
    );
    assert!(sample.counts.contains(&("gap-swap-0-from".to_string(), 0)));
    assert!(sample.counts.contains(&("gap-swap-0-to".to_string(), 2)));
}

#[test]
fn classify_failed_inputs_skip_their_tick() {
    // Failed reads skip their control for the tick: the
    // tick series breaks there and the reader records an
    // explicit interval gap, never a fabricated sample.
    let out = classify_tick(&failed_inputs(), 1);
    assert_eq!(out.skipped, 4);
    assert!(out.samples.is_empty());
    let partial = ContextInputs {
        swaps: SourceRead::Failed,
        crash_size: SourceRead::Failed,
        ..clean_inputs()
    };
    let out = classify_tick(&partial, 1);
    assert_eq!(out.skipped, 2);
    let controls: Vec<&str> = out.samples.iter().map(|sample| sample.control).collect();
    assert_eq!(controls, vec!["hibernation", "module"]);
}

fn dump_inputs(
    loaded: SourceRead<String>,
    disabled: SourceRead<String>,
    size: SourceRead<String>,
) -> ContextInputs {
    ContextInputs {
        crash_loaded: loaded,
        kexec_disabled: disabled,
        crash_size: size,
        ..clean_inputs()
    }
}

fn dump_mode(inputs: &ContextInputs) -> Option<String> {
    let out = classify_tick(inputs, 0);
    out.samples
        .iter()
        .find(|sample| sample.control == "dump")
        .and_then(|sample| {
            sample
                .detail
                .iter()
                .find(|(key, _)| key == "mode")
                .map(|(_, value)| value.clone())
        })
}

#[test]
fn classify_dump_mode_table() {
    // Idle or locked-down dump reads strict; an armed and
    // unlocked image reads permissive; contradictions and
    // malformed words skip the tick.
    assert_eq!(
        dump_mode(&dump_inputs(word("0\n"), word("0\n"), word("0\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        dump_mode(&dump_inputs(word("1\n"), word("0\n"), word("4096\n"))).as_deref(),
        Some("permissive")
    );
    assert_eq!(
        dump_mode(&dump_inputs(word("1\n"), word("1\n"), word("4096\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        dump_mode(&dump_inputs(word("2\n"), word("0\n"), word("100\n"))).as_deref(),
        Some("permissive"),
        "any nonzero loaded word arms the image"
    );
    assert_eq!(
        dump_mode(&dump_inputs(
            word("1\n"),
            SourceRead::Absent,
            word("4096\n")
        ))
        .as_deref(),
        Some("unknown"),
        "armed image with unobserved lock stays unknown"
    );
    assert_eq!(
        dump_mode(&dump_inputs(word("0\n"), SourceRead::Absent, word("0\n"))).as_deref(),
        Some("strict"),
        "idle image needs no lock state"
    );
    assert_eq!(
        dump_mode(&dump_inputs(word("1\n"), word("0\n"), SourceRead::Absent)).as_deref(),
        Some("permissive"),
        "absent size skips corroboration only"
    );
    let contradict = dump_inputs(word("1\n"), word("0\n"), word("0\n"));
    assert_eq!(classify_tick(&contradict, 0).skipped, 1);
    assert!(dump_mode(&contradict).is_none());
    let malformed = dump_inputs(word("yes\n"), word("0\n"), word("0\n"));
    assert_eq!(classify_tick(&malformed, 0).skipped, 1);
    assert!(dump_mode(&malformed).is_none());
    let denied = dump_inputs(SourceRead::Denied, word("0\n"), word("0\n"));
    let out = classify_tick(&denied, 0);
    let dump = out
        .samples
        .iter()
        .find(|sample| sample.control == "dump")
        .expect("denied dump sample");
    assert_eq!(dump.native, -13);
    assert!(dump.detail.is_empty());
}

fn hibernation_inputs(state: SourceRead<String>, disk: SourceRead<String>) -> ContextInputs {
    ContextInputs {
        power_state: state,
        power_disk: disk,
        ..clean_inputs()
    }
}

fn hibernation_mode(inputs: &ContextInputs) -> Option<String> {
    let out = classify_tick(inputs, 0);
    out.samples
        .iter()
        .find(|sample| sample.control == "hibernation")
        .and_then(|sample| {
            sample
                .detail
                .iter()
                .find(|(key, _)| key == "mode")
                .map(|(_, value)| value.clone())
        })
}

#[test]
fn classify_hibernation_mode_table() {
    // Hibernation reads permissive only when the state
    // names disk and the selected method can sleep;
    // unknown future methods stay unknown, malformed
    // files skip the tick.
    assert_eq!(
        hibernation_mode(&hibernation_inputs(
            word("freeze mem disk\n"),
            word("[platform]\n")
        ))
        .as_deref(),
        Some("permissive")
    );
    assert_eq!(
        hibernation_mode(&hibernation_inputs(
            word("freeze mem disk\n"),
            word("[suspend]\n")
        ))
        .as_deref(),
        Some("permissive")
    );
    assert_eq!(
        hibernation_mode(&hibernation_inputs(
            word("freeze mem\n"),
            word("[platform]\n")
        ))
        .as_deref(),
        Some("strict"),
        "state without the disk word cannot hibernate"
    );
    assert_eq!(
        hibernation_mode(&hibernation_inputs(
            word("freeze mem disk\n"),
            word("[disabled]\n")
        ))
        .as_deref(),
        Some("strict")
    );
    assert_eq!(
        hibernation_mode(&hibernation_inputs(
            word("diskette standby\n"),
            word("[platform]\n")
        ))
        .as_deref(),
        Some("strict"),
        "the disk word matches exactly, never by substring"
    );
    assert_eq!(
        hibernation_mode(&hibernation_inputs(
            word("freeze mem disk\n"),
            word("[cryo-sleep]\n")
        ))
        .as_deref(),
        Some("unknown"),
        "future methods stay unknown, never refused"
    );
    let brackets = hibernation_inputs(word("freeze mem disk\n"), word("platform\n"));
    assert_eq!(classify_tick(&brackets, 0).skipped, 1);
    assert!(hibernation_mode(&brackets).is_none());
    let empty = hibernation_inputs(word(""), word("[platform]\n"));
    assert_eq!(classify_tick(&empty, 0).skipped, 1);
    let denied = hibernation_inputs(SourceRead::Denied, word("[platform]\n"));
    let out = classify_tick(&denied, 0);
    let sample = out
        .samples
        .iter()
        .find(|sample| sample.control == "hibernation")
        .expect("denied hibernation sample");
    assert_eq!(sample.native, -13);
    assert!(sample.detail.is_empty());
}

fn module_inputs(disabled: SourceRead<String>, sig: SourceRead<String>) -> ContextInputs {
    ContextInputs {
        modules_disabled: disabled,
        sig_enforce: sig,
        ..clean_inputs()
    }
}

fn module_mode(inputs: &ContextInputs) -> Option<String> {
    let out = classify_tick(inputs, 0);
    out.samples
        .iter()
        .find(|sample| sample.control == "module")
        .and_then(|sample| {
            sample
                .detail
                .iter()
                .find(|(key, _)| key == "mode")
                .map(|(_, value)| value.clone())
        })
}

#[test]
fn classify_module_mode_table() {
    // Loading locked or signatures enforced reads
    // strict; open loading without enforcement reads
    // permissive; half-observed controls stay unknown.
    assert_eq!(
        module_mode(&module_inputs(word("0\n"), word("N\n"))).as_deref(),
        Some("permissive")
    );
    assert_eq!(
        module_mode(&module_inputs(word("1\n"), word("N\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        module_mode(&module_inputs(word("2\n"), word("N\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        module_mode(&module_inputs(word("0\n"), word("Y\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        module_mode(&module_inputs(word("0\n"), word("y\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        module_mode(&module_inputs(word("0\n"), word("n\n"))).as_deref(),
        Some("permissive")
    );
    assert_eq!(
        module_mode(&module_inputs(SourceRead::Absent, word("Y\n"))).as_deref(),
        Some("strict")
    );
    assert_eq!(
        module_mode(&module_inputs(SourceRead::Absent, word("N\n"))).as_deref(),
        Some("unknown"),
        "loading unobserved, enforcement off"
    );
    assert_eq!(
        module_mode(&module_inputs(word("1\n"), SourceRead::Absent)).as_deref(),
        Some("strict")
    );
    assert_eq!(
        module_mode(&module_inputs(word("0\n"), SourceRead::Absent)).as_deref(),
        Some("unknown"),
        "loading open, enforcement unobserved"
    );
    let malformed = module_inputs(word("yes\n"), word("N\n"));
    assert_eq!(classify_tick(&malformed, 0).skipped, 1);
    assert!(module_mode(&malformed).is_none());
    let sig_malformed = module_inputs(word("0\n"), word("maybe\n"));
    assert_eq!(classify_tick(&sig_malformed, 0).skipped, 1);
}

#[test]
fn classify_producer_never_sets_encryption() {
    // Encryption arrives only from an explicit sample
    // field, and the producer mints none: topology below
    // a swap source stays unobserved, never guessed.
    let inputs = ContextInputs {
        swaps: SourceRead::Present(vec![
            row("/dev/mapper/cryptswap0", true),
            row("/dev/zram0", true),
        ]),
        ..clean_inputs()
    };
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.samples.len(), 5);
    for sample in &out.samples {
        assert!(
            sample.detail.iter().all(|(key, _)| key != "encryption"),
            "{}",
            sample.sample_id
        );
    }
    let named = out
        .samples
        .iter()
        .find(|sample| {
            sample
                .detail
                .iter()
                .any(|(key, value)| key == "name" && value == "cryptswap0")
        })
        .expect("suggestive name survives as a name only");
    assert_eq!(named.control, "swap");
}

#[test]
fn scan_clean_ticks_build_exact_facts() {
    // Two consecutive ticks: every control reports both,
    // no span exceeds the unit interval, nothing is lost.
    assert_eq!(INTERVAL_TICKS, 1);
    let clean = clean_inputs();
    let records = vec![
        tick_record(&clean, 0, 5000),
        tick_record(&clean, 1, 1_000_005_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("clean ticks scan");
    assert_eq!(scan.status, "partial");
    assert_eq!(scan.residual, "no-safe-source");
    assert_eq!(scan.visited, 8);
    assert_eq!(scan.returned, 8);
    assert_eq!(scan.refused, 0);
    assert!(!scan.bounded);
    assert_eq!(scan.counts, (2, 2, 2, 2));
    assert_eq!(scan.context.refused_samples, 0);
    assert!(scan.context.gaps.is_empty());
    assert_eq!(
        scan.tick_ts,
        vec![(0, 5000), (1, 1_000_005_000)],
        "tick order follows record order"
    );
    let facts = project_facts(&scan).expect("projects");
    assert_eq!(facts.len(), 8);
    for fact in &facts {
        fact.validate().expect("fact validates");
    }
    assert_eq!(facts[0].evidence_id, "swap-0-0");
    assert_eq!(facts[0].kind, "swap-file-unknown-resolved-swapfile");
    assert_eq!(
        (facts[0].observed_start, facts[0].observed_end),
        (5000, 5000)
    );
    assert_eq!(facts[0].operation_id, "egress-sample-0");
    assert_eq!(facts[4].evidence_id, "swap-1-0");
    assert_eq!(
        (facts[4].observed_start, facts[4].observed_end),
        (1_000_005_000, 1_000_005_000)
    );
    assert_eq!(facts[4].operation_id, "egress-sample-1");
}

#[test]
fn scan_between_samples_change_proves_gap_handling() {
    // Swap is active at tick 0 and idle at tick 2: the
    // resample at tick 1 never fired, so the span reads
    // as one explicit interval gap with no fact covering
    // the missed tick, while positive swap inventory evidence
    // shows nonempty at tick 0 and empty at tick 2.
    let active = clean_inputs();
    let idle = ContextInputs {
        swaps: SourceRead::Present(Vec::new()),
        ..clean_inputs()
    };
    assert_eq!(classify_tick(&failed_inputs(), 1).skipped, 4);
    let records = vec![
        tick_record(&active, 0, 1000),
        tick_record(&idle, 2, 2_000_001_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.visited, 8);
    assert_eq!(scan.returned, 8);
    assert_eq!(scan.refused, 0);
    assert_eq!(scan.counts, (1, 2, 2, 2));
    assert_eq!(scan.swap_empty_ticks, 1);
    let swaps: Vec<&ContextFact> = scan
        .context
        .facts
        .iter()
        .filter(|fact| fact.control == "swap")
        .collect();
    assert_eq!(swaps.len(), 2);
    assert_eq!(swaps[0].tick, 0);
    assert!(!swaps[0].swap_inventory_empty);
    assert_eq!(swaps[1].tick, 2);
    assert!(swaps[1].swap_inventory_empty);
    assert!(
        scan.context.facts.iter().all(|fact| fact.tick != 1),
        "no fact is fabricated for the missed tick"
    );
    assert_eq!(scan.context.gaps.len(), 1);
    assert_eq!(scan.context.gaps[0].from_tick, 0);
    assert_eq!(scan.context.gaps[0].to_tick, 2);
    assert_eq!(scan.context.gaps[0].ticks, 2);
}

#[test]
fn scan_denied_tick_stays_unknown_without_loss() {
    // Denied reads observe unknowns: denied facts carry
    // unknown slots beside the denied result, and the
    // row keeps its design-gap residual instead of
    // claiming a failure it never suffered.
    let records = vec![tick_record(&denied_inputs(), 0, 9000)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.status, "partial");
    assert_eq!(scan.residual, "no-safe-source");
    assert_eq!(scan.counts, (1, 1, 1, 1));
    let facts = project_facts(&scan).expect("projects");
    assert_eq!(facts.len(), 4);
    let kinds: Vec<&str> = facts.iter().map(|fact| fact.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            "swap-unknown-unknown-unknown-unknown",
            "dump-unknown",
            "hibernation-unknown",
            "module-unknown",
        ]
    );
    for fact in &facts {
        fact.validate().expect("denied fact validates");
        assert_eq!(fact.native_result, Some(-13));
        assert_eq!((fact.observed_start, fact.observed_end), (9000, 9000));
    }
}

#[test]
fn scan_skipped_tick_leaves_explicit_gap() {
    // A fully skipped tick breaks every control series:
    // the reader spans the break as an explicit gap and
    // the scan quarantines on the skipped records.
    let clean = clean_inputs();
    let first = tick_record(&clean, 0, 1000);
    let second = tick_record(&clean, 2, 2_000_001_000);
    let skipped = tick_record(&failed_inputs(), 1, 1_000_001_000);
    assert_eq!(skipped.skipped, 4);
    assert!(skipped.samples.is_empty());
    let scan = scan_ticks(&[first, second], "cap-1", false).expect("scans");
    assert_eq!(scan.context.gaps.len(), 1);
    assert_eq!(
        (scan.context.gaps[0].from_tick, scan.context.gaps[0].to_tick),
        (0, 2)
    );
    let scan = scan_ticks(&[tick_record(&clean, 0, 1000), skipped], "cap-1", false)
        .expect("scans with a skipped tail");
    assert_eq!(scan.refused, 4);
    assert_eq!(scan.residual, "quarantined");
}

#[test]
fn scan_hostile_capture_id_refuses() {
    let clean = clean_inputs();
    let records = vec![tick_record(&clean, 0, 1000)];
    assert!(scan_ticks(&records, "CAPS OR SPACES", false).is_err());
}

#[test]
fn scan_sample_cap_pins_reader_bound() {
    // The collection cap equals the reader's whole-read
    // bound, so a capped collection can never build a
    // snapshot the reader refuses; a tick holds three
    // singleton samples plus the swap row cap.
    assert_eq!(MAX_CONTEXT_SAMPLES, MAX_SAMPLES);
    assert_eq!(MAX_TICK_SAMPLES, 3 + MAX_SWAP_ENTRIES);
    assert_eq!(MAX_SWAP_ENTRIES, 64);
    let clean = clean_inputs();
    let records = vec![tick_record(&clean, 0, 1000)];
    let scan = scan_ticks(&records, "cap-1", true).expect("scans");
    assert!(scan.bounded);
    assert_eq!(scan.residual, "no-safe-source");
}

#[test]
fn scan_swap_extras_hold_out_bounded() {
    // Swap rows past the per-tick cap hold out, never
    // silently dropped: bounded marks it and the scan
    // quarantines on the dropped rows.
    let mut rows = Vec::new();
    for ordinal in 0..70 {
        rows.push(row(&format!("/srv/swap-{ordinal}"), true));
    }
    let inputs = ContextInputs {
        swaps: SourceRead::Present(rows),
        ..clean_inputs()
    };
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.dropped, 6);
    assert!(out.bounded);
    assert_eq!(out.samples.len(), MAX_TICK_SAMPLES);
    let records = vec![tick_record(&inputs, 0, 1000)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert!(scan.bounded);
    assert_eq!(scan.refused, 6);
    assert_eq!(scan.residual, "quarantined");
    assert_eq!(scan.counts.0, 64);
}

#[test]
fn project_facts_rejects_unknown_tick() {
    // A fact whose tick has no recorded stamp fails the
    // whole projection closed rather than shipping with
    // a guessed interval.
    let clean = clean_inputs();
    let records = vec![tick_record(&clean, 5, 555)];
    let mut scan = scan_ticks(&records, "cap-1", false).expect("scans");
    let facts = project_facts(&scan).expect("known ticks project");
    assert_eq!(facts.len(), 4);
    for fact in &facts {
        assert_eq!((fact.observed_start, fact.observed_end), (555, 555));
        assert_eq!(fact.operation_id, "egress-sample-5");
    }
    let stray = ContextFact {
        evidence_id: "cap-1:swap-9-0".to_string(),
        tick: 9,
        control: "swap".to_string(),
        status: "observed".to_string(),
        backing: Some("file".to_string()),
        encryption: Some("unknown".to_string()),
        path_state: Some("resolved".to_string()),
        mode: None,
        channel: None,
        name: None,
        writeback: None,
        swap_inventory_empty: false,
    };
    scan.context.facts.push(stray);
    assert!(project_facts(&scan).is_err());
}

#[test]
fn project_facts_refuses_an_ambiguous_repeat_of_a_tick() {
    let records = [tick_record(&clean_inputs(), 5, 550)];
    let mut scan = scan_ticks(&records, "cap-1", false).expect("bounded scan");
    scan.tick_ts.push((5, 565));
    let err = project_facts(&scan).expect_err("must not select one of two stamps");
    assert!(err.contains("ambiguous tick stamp"), "{err}");
}

fn coverage_ctx() -> CoverageCtx {
    CoverageCtx {
        profile_id: "prof-1".to_string(),
        cell: "ordinary-linux".to_string(),
        start_ns: 100,
        end_ns: 200,
        terminal_status: "partial".to_string(),
        terminal_loss: None,
    }
}

#[test]
fn build_coverage_pins_row_and_sample() {
    // The row names the egress source with its catalog
    // subject and namespace; three controls have no
    // live source, so even a clean scan grades partial
    // with the design-gap residual, never available.
    let clean = clean_inputs();
    let records = vec![tick_record(&clean, 0, 100)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    coverage.validate().expect("coverage validates");
    sample.validate().expect("sample validates");
    assert_eq!(coverage.source_id, "egress-controls");
    assert_eq!(coverage.capability, "exposure-context");
    assert_eq!(coverage.profile_id, "prof-1");
    assert_eq!(coverage.subject_id, "guest-configuration");
    assert_eq!(coverage.platform_cell, "ordinary-linux");
    assert_eq!(coverage.address_namespace, "not_applicable");
    assert_eq!(coverage.phase, "observed");
    assert_eq!(coverage.status, "partial");
    assert_eq!(coverage.reason, "no-safe-source");
    assert_eq!(
        (coverage.window_start_ns, coverage.window_end_ns),
        (100, 200)
    );
    assert_eq!(coverage.quality[0].status, "partial");
    assert_eq!(coverage.quality[0].loss, Some(0));
    assert_eq!(coverage.quality[1].status, "partial");
    assert_eq!(coverage.quality[1].loss, Some(0));
    assert_eq!(coverage.quality[2].status, "complete_for_scope");
    assert_eq!(coverage.quality[3].status, "complete_for_scope");
    assert_eq!(coverage.quality[4].status, "partial");
    assert_eq!(sample.sample_id, "context-resample-count");
    assert_eq!(sample.source_id, "egress-controls");
    assert_eq!(sample.scope, "guest-view");
    assert_eq!(sample.units, "count");
    assert_eq!(sample.atomicity, "interval");
    let counts: Vec<(&str, u64)> = sample
        .counts
        .iter()
        .map(|(name, value)| (name.as_str(), *value))
        .collect();
    assert_eq!(
        counts,
        vec![
            ("swap-facts", 1),
            ("dump-facts", 1),
            ("hibernation-facts", 1),
            ("module-facts", 1),
            ("usable-facts", 4),
            ("gap-intervals", 0),
            ("gap-ticks", 0),
        ]
    );
    assert_eq!(sample.visited, 4);
    assert_eq!(sample.returned, 4);
    assert!(!sample.bounded);
}

#[test]
fn build_coverage_quarantined_on_refused() {
    let clean = clean_inputs();
    let records = vec![
        tick_record(&failed_inputs(), 0, 100),
        tick_record(&clean, 1, 1_000_000_100),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.refused, 4);
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    coverage.validate().expect("coverage validates");
    sample.validate().expect("sample validates");
    assert_eq!(coverage.status, "partial");
    assert_eq!(coverage.reason, "quarantined");
    assert_eq!(coverage.quality[0].loss, Some(4));
    assert_eq!(sample.visited, 8);
    assert_eq!(sample.returned, 4);
}

#[test]
fn build_unavailable_coverage_omits_unknown_counts() {
    // A failed resample claims no classes: counts stay
    // empty (never zeroed), detail grades partial with
    // unmeasured loss, and the terminal still copies
    // the session terminal.
    let mut ctx = coverage_ctx();
    ctx.terminal_loss = Some(2);
    let (coverage, sample) = build_unavailable_coverage("quarantined", &ctx);
    coverage.validate().expect("coverage validates");
    sample.validate().expect("sample validates");
    assert_eq!(coverage.source_id, "egress-controls");
    assert_eq!(coverage.capability, "exposure-context");
    assert_eq!(coverage.status, "unavailable");
    assert_eq!(coverage.reason, "quarantined");
    assert!(sample.counts.is_empty());
    assert_eq!(sample.visited, 7);
    assert_eq!(sample.returned, 0);
    assert_eq!(coverage.quality[0].status, "partial");
    assert_eq!(coverage.quality[0].loss, None);
    assert_eq!(coverage.quality[4].status, "partial");
    assert_eq!(coverage.quality[4].loss, Some(2));
}

#[test]
fn read_inputs_full_fixture() {
    let reader = open_evidence_reader(&context_fixture("full")).expect("open");
    let inputs = read_inputs(&reader);
    match &inputs.swaps {
        SourceRead::Present(rows) => {
            assert_eq!(rows.len(), 2);
            assert_eq!(rows[0].source, "/dev/sda2");
            assert!(rows[0].exists);
            assert_eq!(rows[1].source, "/srv/swapfile");
            assert!(!rows[1].exists);
        }
        other => panic!("swaps: {other:?}"),
    }
    match &inputs.crash_loaded {
        SourceRead::Present(text) => assert_eq!(text, "0\n"),
        other => panic!("crash_loaded: {other:?}"),
    }
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 0);
    assert_eq!(out.samples.len(), 5);
    let records = vec![tick_record(&inputs, 0, 1000)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.status, "partial");
    assert_eq!(scan.residual, "no-safe-source");
    assert_eq!(scan.counts, (2, 1, 1, 1));
}

#[test]
fn read_inputs_absent_and_denied() {
    let reader = open_evidence_reader(&context_fixture("no-kexec")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.crash_loaded, SourceRead::Absent);
    assert_eq!(inputs.crash_size, SourceRead::Absent);
    assert_eq!(inputs.power_state, SourceRead::Absent);
    assert!(matches!(inputs.swaps, SourceRead::Present(_)));
    let reader = open_evidence_reader(&context_fixture("denied-swaps")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.swaps, SourceRead::Denied);
}

/// Minimal valid session for exposure round-trips: the
/// same required claims the encoder's own base session
/// carries (identity, window, capability rows, quality
/// channels, stop evidence).
fn base_session() -> Session {
    let mut s = Session {
        session_id: "s1".to_string(),
        product_version: "0.0.0".to_string(),
        env_mode: "unknown".to_string(),
        env_detection: "unverified".to_string(),
        env_attestation: "not_performed".to_string(),
        capture_mode: "live".to_string(),
        window_start_ns: 10,
        window_end_ns: 20,
        finalized: true,
        ..Session::default()
    };
    s.cap_bounce_attempts.status = "partial".to_string();
    s.cap_bounce_attempts.reason = "r".to_string();
    for cap in [
        &mut s.cap_mapping_lifecycle,
        &mut s.cap_copy_bytes,
        &mut s.cap_sync_requests,
        &mut s.cap_conversion_results,
        &mut s.cap_region_state,
        &mut s.cap_pool_stats,
        &mut s.cap_task_context,
    ] {
        cap.status = "unavailable".to_string();
        cap.reason = "r".to_string();
    }
    s.q_detail.status = "complete_for_scope".to_string();
    s.q_detail.has_loss_count = true;
    s.q_detail.loss_count = 0;
    s.q_detail.scope = "sc".to_string();
    s.q_detail.reason = "rs".to_string();
    s.q_aggregate.status = "unavailable".to_string();
    s.q_aggregate.scope = "sc".to_string();
    s.q_aggregate.reason = "rs".to_string();
    s.q_correlation.status = "not_applicable".to_string();
    s.q_correlation.scope = "sc".to_string();
    s.q_correlation.reason = "rs".to_string();
    s.q_baseline.status = "not_applicable".to_string();
    s.q_baseline.scope = "sc".to_string();
    s.q_baseline.reason = "rs".to_string();
    s.q_terminal.status = "partial".to_string();
    s.q_terminal.scope = "sc".to_string();
    s.q_terminal.reason = "rs".to_string();
    s.stop.outcome = "partial".to_string();
    s.stop.reason = "quiescence unproven".to_string();
    s.stop.budget_ms = 5000;
    s.stop.elapsed_ms = 120;
    s.stop.admission_closed = true;
    s.stop.drained_records = 7;
    s.stop.counters_valid = true;
    s
}

#[test]
fn coverage_sample_persists_gap_accounting() {
    // A missed tick persists as explicit per-control gap
    // counters on the count sample (never just the
    // intermediate vector): the interval count, the
    // missed-tick total, and every gap's control plus
    // its from/to boundary ticks survive the session
    // round-trip. Tick 1 never fired here, so all four
    // live controls span it.
    let active = clean_inputs();
    let idle = ContextInputs {
        swaps: SourceRead::Present(Vec::new()),
        ..clean_inputs()
    };
    let records = vec![
        tick_record(&active, 0, 1000),
        tick_record(&idle, 2, 2_000_001_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.context.gaps.len(), 1);
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    sample.validate().expect("sample validates");
    let counts: Vec<(&str, u64)> = sample
        .counts
        .iter()
        .map(|(name, value)| (name.as_str(), *value))
        .collect();
    assert!(
        counts.contains(&("gap-intervals", 4)),
        "gap intervals: {counts:?}"
    );
    assert!(counts.contains(&("gap-ticks", 4)), "gap ticks: {counts:?}");
    for control in ["swap", "dump", "hibernation", "module"] {
        let from = format!("gap-{control}-0-from");
        let to = format!("gap-{control}-0-to");
        assert!(
            counts.contains(&(from.as_str(), 0)),
            "gap from boundary: {counts:?}"
        );
        assert!(
            counts.contains(&(to.as_str(), 2)),
            "gap to boundary: {counts:?}"
        );
    }
    let mut session = base_session();
    session.has_integrity = true;
    session.has_commitment = true;
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![coverage],
        objects: vec![],
        samples: vec![sample],
        sharing: None,
        guest_facts: None,
    };
    let text = encode_session(&session).expect("encodes");
    assert!(text.contains("\"gap-intervals\""), "{text}");
    assert!(text.contains("\"gap-swap-0-from\""), "{text}");
    let back = parse_session(text.as_bytes()).expect("parses");
    assert_eq!(back.exposure.samples.len(), 1);
    let back_counts = &back.exposure.samples[0].counts;
    assert!(
        back_counts
            .iter()
            .any(|(name, value)| name == "gap-intervals" && *value == 4),
        "persisted intervals: {back_counts:?}"
    );
    assert!(
        back_counts
            .iter()
            .any(|(name, value)| name == "gap-ticks" && *value == 4),
        "persisted ticks: {back_counts:?}"
    );
    assert!(
        back_counts
            .iter()
            .any(|(name, value)| name == "gap-swap-0-from" && *value == 0),
        "persisted from boundary: {back_counts:?}"
    );
    assert!(
        back_counts
            .iter()
            .any(|(name, value)| name == "gap-swap-0-to" && *value == 2),
        "persisted to boundary: {back_counts:?}"
    );
}

#[test]
fn read_inputs_deleted_swap_row_stays_unresolved_without_name() {
    // A `(deleted)` row names a stale listing: even with
    // a same-path replacement node present, the row
    // classifies unresolved with no carried name, never
    // as a resolved live source.
    let reader = open_evidence_reader(&context_fixture("deleted-swaps")).expect("open");
    let inputs = read_inputs(&reader);
    let rows = match &inputs.swaps {
        SourceRead::Present(rows) => rows,
        other => panic!("swaps: {other:?}"),
    };
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].source, "/dev/sda2");
    assert!(rows[0].exists);
    assert_eq!(rows[1].source, "/srv/swapfile");
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 0);
    let swaps: Vec<&memveil::capture::exposure_context_scan::BuiltSample> = out
        .samples
        .iter()
        .filter(|sample| sample.control == "swap")
        .collect();
    assert_eq!(swaps.len(), 2);
    assert_eq!(
        detail_of(swaps[0]),
        vec![
            ("backing", "partition"),
            ("path_state", "resolved"),
            ("name", "sda2"),
        ]
    );
    assert_eq!(
        detail_of(swaps[1]),
        vec![("backing", "file"), ("path_state", "unresolved"),],
        "deleted source drops the name and never resolves"
    );
}

#[test]
fn read_inputs_malformed_swap_row_fails_closed() {
    // A garbled swaps table is unknown, never partially
    // judged: one malformed row fails the whole read, so
    // the tick skips its swap control behind an explicit
    // gap instead of minting a fact from garbage.
    let reader = open_evidence_reader(&context_fixture("malformed-swaps")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.swaps, SourceRead::Failed);
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 1);
    assert!(
        out.samples.iter().all(|sample| sample.control != "swap"),
        "no swap sample from a garbled table"
    );
}

#[test]
fn read_inputs_short_header_fails_closed() {
    // The header must name the full column set, not just
    // lead with `Filename`: a short header fails the
    // whole read even when the rows below parse, so a
    // foreign table can never mint swap facts.
    let reader = open_evidence_reader(&context_fixture("bad-header-swaps")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.swaps, SourceRead::Failed);
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 1);
    assert!(
        out.samples.iter().all(|sample| sample.control != "swap"),
        "no swap sample from a short header"
    );
}

#[test]
fn read_inputs_used_above_size_fails_closed() {
    // A row whose used count exceeds its size is
    // contradictory: the whole read fails closed instead
    // of minting an observed fact from impossible
    // accounting.
    let reader = open_evidence_reader(&context_fixture("used-gt-size-swaps")).expect("open");
    let inputs = read_inputs(&reader);
    assert_eq!(inputs.swaps, SourceRead::Failed);
    let out = classify_tick(&inputs, 0);
    assert_eq!(out.skipped, 1);
    assert!(
        out.samples.iter().all(|sample| sample.control != "swap"),
        "no swap sample from contradictory accounting"
    );
}

#[test]
fn scan_idle_swap_between_active_ticks_leaves_no_gap() {
    // Swap active at ticks 0 and 2 with a successfully
    // read idle tick 1 between them is fully observed:
    // the idle read covers its tick, so no control spans
    // a gap. Gaps derive from scheduled ticks plus
    // per-control read outcomes, never from spans
    // between facts alone.
    let active = clean_inputs();
    let idle = ContextInputs {
        swaps: SourceRead::Present(Vec::new()),
        ..clean_inputs()
    };
    let records = vec![
        tick_record(&active, 0, 1000),
        tick_record(&idle, 1, 1_000_001_000),
        tick_record(&active, 2, 2_000_001_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.refused, 0);
    let (_, sample) = build_coverage(&scan, &coverage_ctx());
    sample.validate().expect("sample validates");
    let counts: Vec<(&str, u64)> = sample
        .counts
        .iter()
        .map(|(name, value)| (name.as_str(), *value))
        .collect();
    assert!(
        counts.contains(&("gap-intervals", 0)),
        "observed idle is not a gap: {counts:?}"
    );
    assert!(
        counts.contains(&("gap-ticks", 0)),
        "observed idle is not a gap: {counts:?}"
    );
    assert!(
        counts
            .iter()
            .all(|(name, _)| !name.starts_with("gap-swap-")),
        "no swap gap boundaries for observed ticks: {counts:?}"
    );
}

#[test]
fn scan_skipped_swap_tick_persists_boundaries_for_that_control() {
    // A failed swap read at tick 1 between clean ticks
    // gaps only the swap series: the count sample names
    // the affected control plus its from/to boundary
    // ticks, and no other control carries gap
    // boundaries. The boundaries survive the session
    // round-trip, so replay locates the exact interval.
    let clean = clean_inputs();
    let swap_failed = ContextInputs {
        swaps: SourceRead::Failed,
        ..clean_inputs()
    };
    let records = vec![
        tick_record(&clean, 0, 1000),
        tick_record(&swap_failed, 1, 1_000_001_000),
        tick_record(&clean, 2, 2_000_001_000),
    ];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.refused, 1);
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    sample.validate().expect("sample validates");
    let counts: Vec<(&str, u64)> = sample
        .counts
        .iter()
        .map(|(name, value)| (name.as_str(), *value))
        .collect();
    assert!(
        counts.contains(&("gap-intervals", 1)),
        "one control spans one gap: {counts:?}"
    );
    assert!(
        counts.contains(&("gap-ticks", 1)),
        "one missed tick: {counts:?}"
    );
    assert!(
        counts.contains(&("gap-swap-0-from", 0)),
        "swap gap lower boundary: {counts:?}"
    );
    assert!(
        counts.contains(&("gap-swap-0-to", 2)),
        "swap gap upper boundary: {counts:?}"
    );
    for control in ["dump", "hibernation", "module"] {
        let prefix = format!("gap-{control}-");
        assert!(
            counts
                .iter()
                .all(|(name, _)| !name.starts_with(prefix.as_str())),
            "observed {control} carries no gap boundaries: {counts:?}"
        );
    }
    let mut session = base_session();
    session.has_integrity = true;
    session.has_commitment = true;
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![coverage],
        objects: vec![],
        samples: vec![sample],
        sharing: None,
        guest_facts: None,
    };
    let text = encode_session(&session).expect("encodes");
    let back = parse_session(text.as_bytes()).expect("parses");
    let back_counts = &back.exposure.samples[0].counts;
    assert!(
        back_counts
            .iter()
            .any(|(name, value)| name == "gap-swap-0-from" && *value == 0),
        "replay locates the lower boundary: {back_counts:?}"
    );
    assert!(
        back_counts
            .iter()
            .any(|(name, value)| name == "gap-swap-0-to" && *value == 2),
        "replay locates the upper boundary: {back_counts:?}"
    );
}

#[test]
fn unknown_mode_singletons_are_not_usable() {
    // An observed fact with an unknown control value
    // observes nothing usable: an armed dump image with
    // no lock read, a hibernation method outside the
    // known set, and a half-observed module control all
    // classify observed-unknown, and none of them may
    // feed the mint tally.
    let inputs = ContextInputs {
        swaps: SourceRead::Present(Vec::new()),
        crash_loaded: word("1\n"),
        crash_size: word("4096\n"),
        kexec_disabled: SourceRead::Absent,
        power_state: word("freeze mem disk\n"),
        power_disk: word("[future]\n"),
        modules_disabled: word("0\n"),
        sig_enforce: SourceRead::Absent,
    };
    let records = vec![tick_record(&inputs, 0, 100)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.returned, 4);
    assert_eq!(scan.refused, 0);
    assert_eq!(
        scan.usable, 0,
        "unknown-mode facts observe nothing usable: {:?}",
        scan.context.facts
    );
}

#[test]
fn all_unknown_resample_mints_nothing_usable() {
    // The all-unknown shape end to end through the
    // producer and the mint gate: measured empty swap inventory
    // plus three observed-unknown singletons return facts but
    // persist zero usable facts, and the encoded session
    // refuses to mint.
    let inputs = ContextInputs {
        swaps: SourceRead::Present(Vec::new()),
        crash_loaded: word("1\n"),
        crash_size: word("4096\n"),
        kexec_disabled: SourceRead::Absent,
        power_state: word("freeze mem disk\n"),
        power_disk: word("[future]\n"),
        modules_disabled: word("0\n"),
        sig_enforce: SourceRead::Absent,
    };
    let records = vec![tick_record(&inputs, 0, 100)];
    let scan = scan_ticks(&records, "cap-1", false).expect("scans");
    assert_eq!(scan.returned, 4);
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    let mut session = base_session();
    session.has_integrity = true;
    session.has_commitment = true;
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![coverage],
        objects: vec![],
        samples: vec![sample],
        sharing: None,
        guest_facts: None,
    };
    let text = encode_session(&session).expect("encodes");
    let back = parse_session(text.as_bytes()).expect("parses");
    assert_eq!(back.exposure.samples.len(), 1);
    let persisted = &back.exposure.samples[0];
    assert_eq!(persisted.returned, 4);
    assert!(persisted.counts.contains(&("swap-empty-ticks".into(), 1)));
    assert!(
        persisted
            .counts
            .iter()
            .any(|(name, value)| name == "usable-facts" && *value == 0),
        "the producer persists zero usable facts: {:?}",
        persisted.counts
    );
}

#[test]
fn gap_boundaries_round_trip_at_the_replay_limit() {
    // 512 covered ticks separated by 511 missed ticks per
    // control (1024 scheduled ticks) persist 2044 gap
    // spans as 4088 boundary counters plus the 7 fixed
    // counters: 4095 counters replay exactly at the
    // 4096-counter session bound, every boundary intact.
    let clean = clean_inputs();
    let failed = failed_inputs();
    let mut records = Vec::new();
    for tick in 0..1024u64 {
        let inputs = if tick % 2 == 0 { &clean } else { &failed };
        records.push(tick_record(inputs, tick, 100 + tick * 1_000_000_000));
    }
    let scan = scan_ticks(&records, "cap-1", false).expect("scans at the limit");
    assert_eq!(scan.gaps.len(), 2044);
    let (coverage, sample) = build_coverage(&scan, &coverage_ctx());
    assert_eq!(sample.counts.len(), 4095);
    let mut session = base_session();
    session.has_integrity = true;
    session.has_commitment = true;
    session.has_exposure = true;
    session.exposure = SessionExposure {
        sources: vec![coverage],
        objects: vec![],
        samples: vec![sample],
        sharing: None,
        guest_facts: None,
    };
    let text = encode_session(&session).expect("encodes");
    let back = parse_session(text.as_bytes()).expect("replays at the limit");
    let back_counts = &back.exposure.samples[0].counts;
    assert_eq!(back_counts.len(), 4095);
    for control in ["swap", "dump", "hibernation", "module"] {
        let from = format!("gap-{control}-0-from");
        let to = format!("gap-{control}-510-to");
        assert!(
            back_counts
                .iter()
                .any(|(name, value)| name == &from && *value == 0),
            "replay keeps the first {control} boundary: {back_counts:?}"
        );
        assert!(
            back_counts
                .iter()
                .any(|(name, value)| name == &to && *value == 1022),
            "replay keeps the last {control} boundary: {back_counts:?}"
        );
    }
}

#[test]
fn gap_boundaries_beyond_the_replay_limit_refuse_closed() {
    // The review shape: 513 covered ticks separated by
    // 512 missed ticks across four controls would persist
    // 2048 spans (4103 counters) no replay can read. The
    // scan refuses it closed instead of finalizing
    // unreadable bytes.
    let clean = clean_inputs();
    let failed = failed_inputs();
    let mut records = Vec::new();
    for tick in 0..1026u64 {
        let inputs = if tick % 2 == 0 { &clean } else { &failed };
        records.push(tick_record(inputs, tick, 100 + tick * 1_000_000_000));
    }
    let err = scan_ticks(&records, "cap-1", false).expect_err("over-limit scan must refuse");
    assert!(
        err.contains("replay bound"),
        "the refusal names the replay bound: {err}"
    );
}
