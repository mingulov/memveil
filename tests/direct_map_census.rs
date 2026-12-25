// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct-map census contracts: owned deltas, late-attach baseline,
//! denied/partial unknowns. Initial failing tests: the producer
//! module does not exist yet, so this suite fails to build (a
//! missing module fails the build, by design).

use memveil::capture::direct_map::{
    ClassCounts, SweepPlan, TRAVERSAL_CLASSES, TRAVERSAL_MAX_SLOTS, TRAVERSAL_NAMESPACE,
    TRAVERSAL_PHASE, TRAVERSAL_SCOPE, TRAVERSAL_SOURCE_ID, TRAVERSAL_SUBJECT_ID, TRAVERSAL_UNIT,
    TraversalBackend, TraversalGap, TraversalOutcome, build_traversal_coverage,
    build_traversal_sample, plan_traversal, reconcile_traversals,
};

fn counts(v4k: u64, v2m: u64, v1g: u64, unmapped: u64, enc: u64) -> ClassCounts {
    ClassCounts {
        slots_4k: v4k,
        leaves_2m: v2m,
        leaves_1g: v1g,
        unmapped,
        marked: enc,
    }
}

fn outcome_at(counts: ClassCounts, start: u64, end: u64) -> TraversalOutcome {
    TraversalOutcome {
        counts,
        visited_slots: 1_310_720,
        range_slots: 1_310_720,
        gaps: Vec::new(),
        wall_ms: 9,
        complete: true,
        start_ns: start,
        end_ns: end,
        ..TraversalOutcome::default()
    }
}

#[test]
fn wire_ids_match_catalog_reservation() {
    // The exposure catalog reserves exactly these wire ids for the
    // direct-map traversal producer; the implementer does not
    // re-choose them. Distinct from the pool sweep source.
    assert_eq!(TRAVERSAL_SOURCE_ID, "direct-map-census");
    assert_eq!(TRAVERSAL_PHASE, "observed");
    assert_eq!(TRAVERSAL_SUBJECT_ID, "guest-direct-map");
    assert_eq!(TRAVERSAL_NAMESPACE, "guest_physical");
    assert_eq!(TRAVERSAL_SCOPE, "guest-view");
    assert_eq!(TRAVERSAL_UNIT, "count");
    assert_eq!(
        TRAVERSAL_CLASSES,
        [
            "direct-4k-slots",
            "direct-2m-leaves",
            "direct-1g-leaves",
            "direct-unmapped-slots",
            "direct-enc-marked-slots",
        ]
    );
}

#[test]
fn owned_share_then_restore_yields_exact_deltas() {
    // Owned +N then -N direct-map changes produce exact deltas
    // vs foreign truth: share 18 pages (queue 2 + owned 16),
    // then restore the 16 owned pages. Sharing decrypts, so
    // enc-marked (encrypted) moves inversely: -18, then +16
    // with the queue pair still shared. Holes never move.
    // Zero-fact idle output fails these nonzero assertions.
    let baseline = outcome_at(counts(18_906, 2_011, 0, 262_182, 1_000_000), 1_000, 2_000);
    let shared = outcome_at(counts(18_906, 2_011, 0, 262_182, 999_982), 3_000, 4_000);
    let deltas = reconcile_traversals(&baseline, &shared, "ev-base", "ev-shared");
    assert_eq!(deltas.len(), 5);
    let enc = deltas
        .iter()
        .find(|d| d.class_id == "direct-enc-marked-slots")
        .expect("enc");
    assert_eq!(enc.compatibility, "compatible");
    assert_eq!(enc.delta, Some(-18));
    assert_eq!(enc.delta_reason, None);
    for class in [
        "direct-4k-slots",
        "direct-2m-leaves",
        "direct-1g-leaves",
        "direct-unmapped-slots",
    ] {
        let row = deltas.iter().find(|d| d.class_id == class).expect(class);
        assert_eq!(row.compatibility, "compatible", "{class}");
        assert_eq!(row.delta, Some(0), "{class}");
    }
    let restored = outcome_at(counts(18_906, 2_011, 0, 262_182, 999_998), 5_000, 6_000);
    let back = reconcile_traversals(&shared, &restored, "ev-shared", "ev-restored");
    let enc_back = back
        .iter()
        .find(|d| d.class_id == "direct-enc-marked-slots")
        .expect("enc");
    assert_eq!(enc_back.compatibility, "compatible");
    assert_eq!(enc_back.delta, Some(16));
}

#[test]
fn reconcile_never_nets_partial_sides() {
    // A gapped close beside a complete baseline refuses every
    // class with a reason: unfinished detail is never netted
    // into snapshot state.
    let baseline = outcome_at(counts(18_906, 2_011, 0, 262_182, 0), 1_000, 2_000);
    let mut gapped = outcome_at(counts(18_906, 2_011, 0, 262_182, 0), 3_000, 4_000);
    gapped.complete = false;
    gapped.gaps.push(TraversalGap {
        start_slot: 0,
        end_slot: 4096,
        reason: "over-budget".to_string(),
    });
    let deltas = reconcile_traversals(&baseline, &gapped, "ev-base", "ev-gap");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "compatible", "{}", delta.class_id);
        assert_eq!(delta.delta, None, "{}", delta.class_id);
        assert_eq!(
            delta.delta_reason.as_deref(),
            Some("over-budget"),
            "{}",
            delta.class_id
        );
    }
}

#[test]
fn late_attach_baseline_covers_interval_with_gaps() {
    // Late attach yields an interval baseline with gaps, never
    // a complete graph: the sample covers the attach window
    // only, visited/returned record the gap, and nothing claims
    // pre-attach history.
    // 18,000 + 1,000 * 512 + 470,000 = 1,000,000 walked slots.
    let mut partial = outcome_at(counts(18_000, 1_000, 0, 470_000, 0), 1_000, 2_000);
    partial.complete = false;
    partial.visited_slots = 1_000_000;
    partial.range_slots = 1_310_720;
    partial.gaps.push(TraversalGap {
        start_slot: 1_000_000,
        end_slot: 1_310_720,
        reason: "over-budget".to_string(),
    });
    let coverage = build_traversal_coverage(&partial, "ordinary-linux", "ev-1");
    assert_eq!(coverage.source_id, "direct-map-census");
    assert_eq!(coverage.phase, "observed");
    assert_eq!(coverage.status, "partial");
    assert_eq!(coverage.reason, "quarantined");
    assert_eq!(coverage.window_start_ns, 1_000);
    assert_eq!(coverage.window_end_ns, 2_000);
    let sample = build_traversal_sample(&partial, "ev-1");
    assert_eq!(sample.source_id, "direct-map-census");
    // What is missing would tell where the sweep stopped: no counts at all.
    assert!(sample.counts.is_empty());
    assert_eq!((sample.visited, sample.returned), (1_310_720, 0));
}

#[test]
fn denied_traversal_omits_unknowns_never_zeroes() {
    // A denied traversal (kallsyms unreadable here) yields an
    // unavailable row with the denial reason and no valued
    // classes: unknown is never zero.
    let coverage = build_traversal_coverage(
        &TraversalOutcome::refused("access-denied", 1_000, 2_000),
        "ordinary-linux",
        "ev-1",
    );
    assert_eq!(coverage.status, "unavailable");
    assert_eq!(coverage.reason, "access-denied");
    let sample = build_traversal_sample(
        &TraversalOutcome::refused("access-denied", 1_000, 2_000),
        "ev-1",
    );
    assert!(sample.counts.is_empty());
    assert_eq!(sample.returned, 0);
}

#[test]
fn over_budget_span_gaps_honestly() {
    // Ranges past the cap sweep up to the cap; the remainder is
    // an explicit gap and counts stay exact over visited slots.
    assert_eq!(TRAVERSAL_MAX_SLOTS * 4096, 16 << 40);
    let plan = plan_traversal(1, TRAVERSAL_MAX_SLOTS + 1).expect("plan");
    assert!(!plan.capped);
    let plan = plan_traversal(1, TRAVERSAL_MAX_SLOTS + 2).expect("plan");
    assert_eq!(plan.end_slot, TRAVERSAL_MAX_SLOTS + 2);
    assert!(plan.capped);
}

#[test]
fn plan_keeps_the_exact_range() {
    let plan = plan_traversal(1, 1_272_321).expect("plan");
    assert_eq!((plan.start_slot, plan.end_slot), (1, 1_272_321));
    assert!(plan_traversal(5, 5).is_err());
    assert!(plan_traversal(0, u64::MAX).is_err());
}

struct FixtureBackend {
    outcome: TraversalOutcome,
}

impl TraversalBackend for FixtureBackend {
    fn sweep(&mut self, _: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        self.outcome.clone()
    }
}

#[test]
fn traversal_persists_no_addresses() {
    // Symbol addresses resolve transiently for the probe config
    // only: stored outcomes, coverages, and samples carry
    // counts, never addresses.
    let resolved = outcome_at(counts(18_906, 2_011, 0, 262_182, 0), 1_000, 2_000);
    let rendered = format!(
        "{resolved:?} {:?} {:?}",
        build_traversal_coverage(&resolved, "ordinary-linux", "ev-1"),
        build_traversal_sample(&resolved, "ev-1"),
    );
    for token in [
        "0xffff",
        "0xFFFF",
        "ffff8880",
        "init_top_pgt",
        "page_offset_base",
    ] {
        assert!(!rendered.contains(token), "leaked {token}");
    }
}

#[test]
fn synthetic_directmap_pair_reconciles_exact() {
    // Two newly generated complete traversal observations use equal
    // class counts, so reconciliation must yield five measured zeros.
    use memveil::model::session::parse_session;
    let bytes = std::fs::read("tests/fixtures/reader/census-directmap-synthetic/session.json")
        .expect("fixture reads");
    let session = parse_session(&bytes).expect("synthetic session parses");
    assert!(session.synthetic && session.has_exposure);
    let rows: Vec<_> = session
        .exposure
        .sources
        .iter()
        .filter(|source| source.source_id == "direct-map-census")
        .collect();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.status == "available"));
    let sample = |id: &str| {
        session
            .exposure
            .samples
            .iter()
            .find(|sample| sample.sample_id == id)
            .unwrap_or_else(|| panic!("sample {id} recorded"))
    };
    let baseline = sample("direct-map-baseline");
    let close = sample("direct-map-close");
    for (name, value) in &baseline.counts {
        let shut = close
            .counts
            .iter()
            .find(|(other, _)| other == name)
            .unwrap_or_else(|| panic!("class {name} recorded both sides"));
        assert_eq!(*value, shut.1, "class {name}");
    }
    // Reconciliation over the two observations nets nothing.
    let outcome = |sample: &memveil::model::exposure::BaselineSample| {
        let mut counts = ClassCounts {
            slots_4k: 0,
            leaves_2m: 0,
            leaves_1g: 0,
            unmapped: 0,
            marked: 0,
        };
        for (name, value) in &sample.counts {
            match name.as_str() {
                "direct-4k-slots" => counts.slots_4k = *value,
                "direct-2m-leaves" => counts.leaves_2m = *value,
                "direct-1g-leaves" => counts.leaves_1g = *value,
                "direct-unmapped-slots" => counts.unmapped = *value,
                "direct-enc-marked-slots" => counts.marked = *value,
                _ => panic!("unexpected class {name}"),
            }
        }
        TraversalOutcome {
            counts,
            visited_slots: sample.visited,
            range_slots: sample.visited,
            gaps: Vec::new(),
            wall_ms: 0,
            complete: true,
            start_ns: sample.start_time,
            end_ns: sample.end_time,
            ..TraversalOutcome::default()
        }
    };
    let deltas = reconcile_traversals(&outcome(baseline), &outcome(close), "ev-a", "ev-b");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "compatible", "{}", delta.class_id);
        assert_eq!(delta.delta, Some(0), "{}", delta.class_id);
    }
}

fn synthetic_denied_session() -> memveil::model::session::Session {
    let session = memveil::model::session::parse_session(include_bytes!(
        "fixtures/reader/census-denied-040-synthetic/session.json"
    ))
    .expect("synthetic denied session parses");
    assert!(session.synthetic && !session.has_boot_id);
    session
}

#[test]
fn synthetic_denied_rows_stay_unavailable() {
    // The test-side session round trip leaves both denied
    // rows unavailable and their counts empty beside a usable sweep.
    let session = synthetic_denied_session();
    let rows: Vec<_> = session
        .exposure
        .sources
        .iter()
        .filter(|source| source.source_id == "direct-map-census")
        .collect();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(row.status, "unavailable");
        assert_eq!(row.reason, "access-denied");
    }
    for id in ["direct-map-baseline", "direct-map-close"] {
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|sample| sample.sample_id == id)
            .unwrap_or_else(|| panic!("sample {id} recorded"));
        assert!(sample.counts.is_empty(), "{id}");
    }
    assert!(
        session
            .exposure
            .sources
            .iter()
            .any(|source| source.source_id == "sharing-census"
                && (source.status == "available" || source.status == "partial")),
        "sweep beside denial stays usable"
    );
}

#[test]
fn report_reconcile_binds_comparable_scan_scope() {
    // Production entry point: the report path reconciles a synthetic
    // baseline/close pair bound to one comparable scan scope. Fails
    // while no report-level reconcile exists (the replay test above
    // calls the kernel directly instead).
    use memveil::capture::direct_map::reconcile_report_samples;
    use memveil::model::session::parse_session;
    let bytes = std::fs::read("tests/fixtures/reader/census-directmap-synthetic/session.json")
        .expect("fixture reads");
    let session = parse_session(&bytes).expect("recorded session parses");
    let deltas = reconcile_report_samples(&session.session_id, &session.exposure)
        .expect("synthetic pair reconciles through the report entry point");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "compatible", "{}", delta.class_id);
        assert_eq!(delta.delta, Some(0), "{}", delta.class_id);
        assert_eq!(delta.delta_reason, None, "{}", delta.class_id);
        assert_eq!(
            delta.left_evidence,
            format!("{}:direct-map-baseline", session.session_id),
            "{}",
            delta.class_id
        );
        assert_eq!(
            delta.right_evidence,
            format!("{}:direct-map-close", session.session_id),
            "{}",
            delta.class_id
        );
    }
}

#[test]
fn report_reconcile_denied_pair_yields_unknowns() {
    // Unknowns through the report entry point: a denied pair yields
    // null deltas with the coverage reason, never zeroes. Fails
    // while no report-level reconcile exists.
    use memveil::capture::direct_map::reconcile_report_samples;
    let session = synthetic_denied_session();
    let deltas = reconcile_report_samples(&session.session_id, &session.exposure)
        .expect("denied pair reconciles to unknowns");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "compatible", "{}", delta.class_id);
        assert_eq!(delta.delta, None, "{}", delta.class_id);
        assert_eq!(
            delta.delta_reason.as_deref(),
            Some("access-denied"),
            "{}",
            delta.class_id
        );
    }
}

fn report_pair_exposure() -> memveil::model::session::SessionExposure {
    // Synthetic comparable pair: both sides available over the same
    // scan scope and span, differing only in window.
    use memveil::model::exposure::{BaselineSample, CoverageSource};
    let mut baseline_cov = CoverageSource::example();
    baseline_cov.source_id = "direct-map-census".to_string();
    baseline_cov.capability = "census".to_string();
    baseline_cov.subject_id = "guest-direct-map".to_string();
    baseline_cov.platform_cell = "ordinary-linux".to_string();
    baseline_cov.address_namespace = "guest_physical".to_string();
    baseline_cov.phase = "observed".to_string();
    baseline_cov.status = "available".to_string();
    baseline_cov.reason = "none".to_string();
    baseline_cov.window_start_ns = 1_000;
    baseline_cov.window_end_ns = 2_000;
    let mut close_cov = baseline_cov.clone();
    close_cov.window_start_ns = 3_000;
    close_cov.window_end_ns = 4_000;
    let mut baseline_sample = BaselineSample::example();
    baseline_sample.sample_id = "direct-map-baseline".to_string();
    baseline_sample.source_id = "direct-map-census".to_string();
    baseline_sample.start_time = 1_000;
    baseline_sample.end_time = 2_000;
    baseline_sample.scope = "guest-view".to_string();
    baseline_sample.counts = vec![
        ("direct-4k-slots".to_string(), 100),
        ("direct-2m-leaves".to_string(), 10),
        ("direct-1g-leaves".to_string(), 1),
        ("direct-unmapped-slots".to_string(), 50),
        ("direct-enc-marked-slots".to_string(), 7),
    ];
    baseline_sample.units = "count".to_string();
    baseline_sample.visited = 1_000;
    baseline_sample.returned = 1_000;
    let mut close_sample = baseline_sample.clone();
    close_sample.sample_id = "direct-map-close".to_string();
    close_sample.start_time = 3_000;
    close_sample.end_time = 4_000;
    memveil::model::session::SessionExposure {
        sources: vec![baseline_cov, close_cov],
        objects: Vec::new(),
        samples: vec![baseline_sample, close_sample],
        sharing: None,
        guest_facts: None,
    }
}

#[test]
fn report_reconcile_refuses_scope_mismatch() {
    // Scopes that differ are never netted: every class refuses
    // scope-mismatch through the report entry point. Fails while
    // no report-level reconcile exists.
    use memveil::capture::direct_map::reconcile_report_samples;
    let mut exposure = report_pair_exposure();
    exposure.samples[1].scope = "other-scope".to_string();
    let deltas =
        reconcile_report_samples("session-1", &exposure).expect("mismatch still rows every class");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "incompatible", "{}", delta.class_id);
        assert_eq!(delta.reason, "scope-mismatch", "{}", delta.class_id);
        assert_eq!(delta.delta, None, "{}", delta.class_id);
    }
}

#[test]
fn report_reconcile_refuses_span_mismatch() {
    // Swept spans that differ are never netted: every class refuses
    // coverage-mismatch through the report entry point. Fails while
    // no report-level reconcile exists.
    use memveil::capture::direct_map::reconcile_report_samples;
    let mut exposure = report_pair_exposure();
    exposure.samples[1].visited = 2_000;
    exposure.samples[1].returned = 2_000;
    let deltas =
        reconcile_report_samples("session-1", &exposure).expect("mismatch still rows every class");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "incompatible", "{}", delta.class_id);
        assert_eq!(delta.reason, "coverage-mismatch", "{}", delta.class_id);
        assert_eq!(delta.delta, None, "{}", delta.class_id);
    }
}

#[test]
fn report_reconcile_refuses_unit_mismatch() {
    // Units that differ are never netted: every class refuses
    // unit-mismatch through the report entry point. Fails while
    // no report-level reconcile exists.
    use memveil::capture::direct_map::reconcile_report_samples;
    let mut exposure = report_pair_exposure();
    exposure.samples[1].units = "bytes".to_string();
    let deltas =
        reconcile_report_samples("session-1", &exposure).expect("mismatch still rows every class");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "incompatible", "{}", delta.class_id);
        assert_eq!(delta.reason, "unit-mismatch", "{}", delta.class_id);
        assert_eq!(delta.delta, None, "{}", delta.class_id);
    }
}

#[test]
fn report_reconcile_refuses_cell_mismatch() {
    // Platform cells that differ are never netted: every class
    // refuses device-binding-mismatch through the report entry
    // point. Fails while no report-level reconcile exists.
    use memveil::capture::direct_map::reconcile_report_samples;
    let mut exposure = report_pair_exposure();
    exposure.sources[1].platform_cell = "sev-snp".to_string();
    let deltas =
        reconcile_report_samples("session-1", &exposure).expect("mismatch still rows every class");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "incompatible", "{}", delta.class_id);
        assert_eq!(
            delta.reason, "device-binding-mismatch",
            "{}",
            delta.class_id
        );
        assert_eq!(delta.delta, None, "{}", delta.class_id);
    }
}

#[test]
fn synthetic_pair_reconcile_renders_in_text_report() {
    // Production report path end to end: the synthetic pair's exact
    // deltas render in the text report. Fails while the renderer
    // emits samples only.
    use memveil::model::report::Report;
    use memveil::model::session::parse_session;
    use memveil::render::text::render_text;
    let bytes = std::fs::read("tests/fixtures/reader/census-directmap-synthetic/session.json")
        .expect("fixture reads");
    let session = parse_session(&bytes).expect("recorded session parses");
    let rep = Report {
        has_exposure: session.has_exposure,
        exposure: session.exposure.clone(),
        session_id: session.session_id.clone(),
        ..Default::default()
    };
    let out = render_text(&rep, "");
    assert!(
        out.contains("exposure direct-map reconcile (5):\n"),
        "reconcile block renders"
    );
    assert!(
        out.contains("direct-enc-marked-slots: delta +0 [compatible]\n"),
        "enc delta renders exact"
    );
}

#[test]
fn denied_pair_reconcile_renders_unknowns_in_text_report() {
    // Unknowns render through the production report path: a denied
    // pair shows unknown rows with the coverage reason, never
    // zeroes. Fails while the renderer emits samples only.
    use memveil::model::report::Report;
    use memveil::render::text::render_text;
    let session = synthetic_denied_session();
    let rep = Report {
        has_exposure: session.has_exposure,
        exposure: session.exposure.clone(),
        session_id: session.session_id.clone(),
        ..Default::default()
    };
    let out = render_text(&rep, "");
    assert!(
        out.contains("exposure direct-map reconcile (5):\n"),
        "reconcile block renders"
    );
    assert!(
        out.contains("direct-4k-slots: unknown (access-denied) [compatible]\n"),
        "unknown rows name the coverage reason"
    );
}

#[test]
fn split_walk_coverage_mismatch_grades_incomplete() {
    // A huge-page split during a walk double-counts: the aligned
    // leaf sighting plus the post-split 4K slots exceed the swept
    // span. The walk grader refuses completeness instead of
    // publishing the inconsistent totals. Fails while no walk
    // grader exists.
    use memveil::capture::direct_map::{TraversalGap, grade_walk_coverage};
    let gaps: Vec<TraversalGap> = Vec::new();
    assert_eq!(
        grade_walk_coverage(0, 8192, 8192 + 512, &gaps, 8192),
        Err("coverage-mismatch")
    );
    assert_eq!(grade_walk_coverage(0, 8192, 8192, &gaps, 8192), Ok(()));
    assert_eq!(
        grade_walk_coverage(
            0,
            8192,
            4096,
            &[TraversalGap {
                start_slot: 4096,
                end_slot: 8192,
                reason: "chunk-read-failed".to_string(),
            }],
            8192,
        ),
        Ok(())
    );
    assert_eq!(
        grade_walk_coverage(0, 8192, 8192, &gaps, 4096),
        Err("coverage-mismatch")
    );
}

#[test]
fn failed_counter_restore_refuses_rollback() {
    // A faulted chunk restores its counter snapshot; when the
    // restore itself fails, the rollback decision refuses so the
    // sweep refuses instead of retaining polluted totals. The
    // doubles drive the product rollback-or-refuse decision
    // (never their own trait methods directly). Fails while no
    // fallible rollback decision exists.
    use memveil::capture::direct_map::{CounterRestore, rollback_traversal_counters};
    struct FailingStore {
        writes: u64,
    }
    impl CounterRestore for FailingStore {
        fn restore(&mut self, _snapshot: &[u64; 7]) -> bool {
            self.writes += 1;
            false
        }
    }
    struct ExactStore {
        held: [u64; 7],
    }
    impl CounterRestore for ExactStore {
        fn restore(&mut self, snapshot: &[u64; 7]) -> bool {
            self.held = *snapshot;
            true
        }
    }
    let mut failing = FailingStore { writes: 0 };
    assert_eq!(
        rollback_traversal_counters(&mut failing, &[1, 2, 3, 4, 5, 6, 7]),
        Err("counter-restore-refused")
    );
    assert_eq!(failing.writes, 1);
    let mut exact = ExactStore { held: [0; 7] };
    assert_eq!(
        rollback_traversal_counters(&mut exact, &[1, 2, 3, 4, 5, 6, 7]),
        Ok(())
    );
    assert_eq!(exact.held, [1, 2, 3, 4, 5, 6, 7]);
}

#[test]
fn traversal_window_stamps_both_capture_clock_endpoints() {
    // The persisted window spans exactly the capture-clock
    // endpoints around the whole capture, never start plus the
    // rounded backend-internal duration. Fails while capture
    // takes only the start stamp.
    use memveil::capture::collector::ClockSource;
    use memveil::capture::direct_map::capture_traversal;
    use memveil::platform::reader::open_evidence_reader;
    struct ScriptedClock {
        next: Vec<u64>,
    }
    impl ClockSource for ScriptedClock {
        fn utc_seconds(&mut self) -> u64 {
            1_798_171_800
        }

        fn now(&mut self) -> u64 {
            self.next.remove(0)
        }
        fn sleep_ms(&mut self, _ms: i64) {}
    }
    let root =
        std::env::temp_dir().join(format!("memveil-traversal-window-{}", std::process::id()));
    std::fs::create_dir_all(root.join("proc")).expect("proc dir");
    std::fs::write(
        root.join("meta.txt"),
        "arch=x86_64\nrelease=7.2.13\neuid=0\n",
    )
    .expect("meta");
    std::fs::write(
        root.join("proc/iomem"),
        "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n",
    )
    .expect("iomem");
    std::fs::write(
        root.join("proc/cpuinfo"),
        "processor\t: 0\nflags\t\t: fpu pse hypervisor\n\n",
    )
    .expect("cpuinfo");
    std::fs::write(
        root.join("proc/kallsyms"),
        "ffffffff9a01b000 t init_top_pgt\n\
        ffffffff9c234000 d page_offset_base\n\
        ffffffff9d345000 d sme_me_mask\n",
    )
    .expect("kallsyms");
    let reader = open_evidence_reader(root.to_str().expect("utf8")).expect("reader opens");
    let mut backend = FixtureBackend {
        outcome: outcome_at(counts(18_906, 2_011, 0, 262_182, 0), 0, 0),
    };
    let mut clock = ScriptedClock {
        next: vec![1_000, 9_000],
    };
    let (record, _) = capture_traversal(
        &reader,
        &mut backend,
        "ordinary-linux",
        "direct-map-baseline",
        &mut clock,
        &mut SweepControl {
            budget: TRAVERSAL_BUDGET,
            stopped: &mut || false,
            kinds: true,
        },
    );
    assert_eq!(record.outcome.start_ns, 1_000);
    assert_eq!(record.outcome.end_ns, 9_000);
    assert!(clock.next.is_empty());
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn join_keys_present_on_rows() {
    // Consumers join census baselines on source, subject, namespace,
    // window, class, and evidence identity: every row carries
    // the full join surface.
    let at = outcome_at(counts(18_906, 2_011, 0, 262_182, 0), 1_000, 2_000);
    let coverage = build_traversal_coverage(&at, "ordinary-linux", "ev-9");
    assert_eq!(coverage.source_id, "direct-map-census");
    assert_eq!(coverage.subject_id, "guest-direct-map");
    assert_eq!(coverage.address_namespace, "guest_physical");
    assert_eq!(coverage.platform_cell, "ordinary-linux");
    assert_eq!(coverage.window_start_ns, 1_000);
    assert_eq!(coverage.window_end_ns, 2_000);
    let sample = build_traversal_sample(&at, "ev-9");
    assert_eq!(sample.source_id, "direct-map-census");
    assert_eq!(sample.start_time, 1_000);
    assert_eq!(sample.end_time, 2_000);
    let mut classes: Vec<&str> = sample
        .counts
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    classes.sort_unstable();
    assert_eq!(
        classes,
        [
            "direct-1g-leaves",
            "direct-2m-leaves",
            "direct-4k-slots",
            "direct-enc-marked-slots",
            "direct-unmapped-slots",
        ]
    );
}

/// Evidence tree of one synthetic guest; removed on drop.
struct Guest(std::path::PathBuf);

impl Guest {
    fn new(name: &str, iomem: &str, flags: &str) -> Self {
        let root = std::env::temp_dir().join(format!("memveil-{name}-{}", std::process::id()));
        std::fs::create_dir_all(root.join("proc")).expect("proc dir");
        let guest = Self(root);
        guest.write("meta.txt", "arch=x86_64\nrelease=7.2.13\neuid=0\n");
        guest.write("proc/iomem", iomem);
        guest.write(
            "proc/cpuinfo",
            &format!("processor\t: 0\nflags\t\t: fpu {flags}\n\n"),
        );
        guest.write("proc/kallsyms", SYMBOLS);
        guest
    }

    fn write(&self, name: &str, text: &str) {
        std::fs::write(self.0.join(name), text).expect(name);
    }

    fn reader(&self) -> memveil::platform::reader::EvidenceReader {
        memveil::platform::reader::open_evidence_reader(self.0.to_str().expect("utf8"))
            .expect("reader opens")
    }

    fn capture(&self, backend: &mut impl TraversalBackend) -> TraversalRecord {
        self.capture_within(TRAVERSAL_BUDGET, &mut || false, backend)
    }

    /// The closing point, which looks at the kinds of the pages too.
    fn close(&self, backend: &mut impl TraversalBackend) -> TraversalRecord {
        self.capture_on("sev-snp", TRAVERSAL_BUDGET, &mut || false, backend, true)
    }

    fn capture_within(
        &self,
        budget: Duration,
        stopped: &mut dyn FnMut() -> bool,
        backend: &mut impl TraversalBackend,
    ) -> TraversalRecord {
        self.capture_on("sev-snp", budget, stopped, backend, false)
    }

    fn capture_on(
        &self,
        cell: &str,
        budget: Duration,
        stopped: &mut dyn FnMut() -> bool,
        backend: &mut impl TraversalBackend,
        kinds: bool,
    ) -> TraversalRecord {
        memveil::capture::direct_map::capture_traversal(
            &self.reader(),
            backend,
            cell,
            "direct-map-close",
            &mut Ticks(0),
            &mut SweepControl {
                budget,
                stopped,
                kinds,
            },
        )
        .0
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Ticks(u64);

impl memveil::capture::collector::ClockSource for Ticks {
    fn utc_seconds(&mut self) -> u64 {
        1_798_171_800
    }

    fn now(&mut self) -> u64 {
        self.0 += 1_000;
        self.0
    }
    fn sleep_ms(&mut self, _ms: i64) {}
}

const SYMBOLS: &str = "ffffffff9a01b000 t init_top_pgt\n\
    ffffffff9c234000 d page_offset_base\n\
    ffffffff9d345000 d sme_me_mask\n";
const SMALL_RAM: &str = "00001000-0009fbff : System RAM\n00100000-13fffffff : System RAM\n";

/// Answers each sweep of the planned span from a script, then in full.
struct Scripted<F: FnMut(u64, &mut TraversalOutcome)> {
    sweeps: u64,
    edit: F,
}

impl<F: FnMut(u64, &mut TraversalOutcome)> TraversalBackend for Scripted<F> {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        let span = plan.end_slot - plan.start_slot;
        let mut outcome = outcome_at(counts(span, 0, 0, 0, 0), 0, 0);
        outcome.visited_slots = span;
        outcome.range_slots = span;
        if plan.at.image != 0 {
            // The kernel made the rest of the section private again.
            outcome.counts.marked = span - 5;
            return outcome;
        }
        self.sweeps += 1;
        (self.edit)(self.sweeps, &mut outcome);
        outcome
    }
}

fn whole_span() -> Scripted<impl FnMut(u64, &mut TraversalOutcome)> {
    Scripted {
        sweeps: 0,
        edit: |_, _| {},
    }
}

fn fail_with(outcome: &mut TraversalOutcome, reason: &str) {
    outcome.complete = false;
    outcome.gaps.push(TraversalGap {
        start_slot: 0,
        end_slot: 512,
        reason: reason.to_string(),
    });
}

#[test]
fn span_is_exactly_the_ram_span() {
    let guest = Guest::new("exact-span", SMALL_RAM, "pse");
    let record = guest.capture(&mut whole_span());
    assert!(record.outcome.complete);
    assert_eq!(record.outcome.range_slots, 0x14_0000 - 1);
}

#[test]
fn span_above_32_gib_is_complete() {
    // 16 TiB from the first RAM page, the largest span of one sweep.
    let guest = Guest::new(
        "large-span",
        "00001000-0009fbff : System RAM\n00100000-100000000fff : System RAM\n",
        "pse",
    );
    let record = guest.capture(&mut whole_span());
    assert!(record.outcome.complete, "{:?}", record.outcome.gaps);
    assert_eq!(record.outcome.range_slots, 1 << 32);
    let sample = build_traversal_sample(&record.outcome, "ev-1");
    sample.validate().expect("sample validates");
    assert!(!sample.bounded);
}

#[test]
fn kallsyms_stops_after_the_last_needed_symbol() {
    // The symbols come first; what follows is longer than any read cap.
    let guest = placed_guest("long-kallsyms");
    let list = std::fs::read_to_string(guest.0.join("proc/kallsyms")).expect("list");
    let pool = "ffffffff9d300000 D sev_status\nffffffff9e000000 d io_tlb_default_mem\n";
    guest.write("proc/kallsyms", &format!("{list}{pool}"));
    std::fs::OpenOptions::new()
        .write(true)
        .open(guest.0.join("proc/kallsyms"))
        .and_then(|file| file.set_len(1 << 30))
        .expect("sparse tail");
    let inputs = memveil::capture::direct_map::resolve_inputs(&guest.reader()).expect("resolves");
    assert_eq!(inputs.at.root, 0xffff_ffff_9a01_b000);
    assert_eq!(inputs.at.base, 0xffff_ffff_9c23_4000);
    assert_eq!(inputs.at.mask, 0xffff_ffff_9d34_5000);
    // A list that was read to the cap would cost the places.
    let record = guest.capture(&mut whole_span());
    assert_eq!(record.outcome.places.image_slots, Some(5));
}

#[test]
fn sweep_is_retried_at_most_twice() {
    let guest = Guest::new("retry", SMALL_RAM, "pse");
    for reason in ["coverage-mismatch", "chunk-read-failed"] {
        let mut never = Scripted {
            sweeps: 0,
            edit: |_, outcome: &mut TraversalOutcome| fail_with(outcome, reason),
        };
        let record = guest.capture(&mut never);
        assert_eq!(never.sweeps, 3, "{reason}");
        assert!(!record.outcome.complete);
        let retries = format!("direct-map-close: sweep retries: 2 ({reason}, {reason})");
        assert_eq!(record.gap_evidence[0], retries);
        let mut third = Scripted {
            sweeps: 0,
            edit: |n, outcome: &mut TraversalOutcome| {
                if n < 3 {
                    fail_with(outcome, reason)
                }
            },
        };
        let record = guest.capture(&mut third);
        assert!(record.outcome.complete, "{reason}");
        assert_eq!(record.gap_evidence, [retries]);
    }
    // Neither a clean sweep nor one that ran out of time is repeated.
    let mut clean = whole_span();
    assert!(guest.capture(&mut clean).gap_evidence.is_empty());
    assert_eq!(clean.sweeps, 1);
    let mut late = Scripted {
        sweeps: 0,
        edit: |_, outcome: &mut TraversalOutcome| fail_with(outcome, "over-budget"),
    };
    guest.capture(&mut late);
    assert_eq!(late.sweeps, 1);
}

#[test]
fn memory_added_during_the_sweep_is_not_missed() {
    // A sweep of the old span is not the state of the grown guest.
    let guest = Guest::new("hotplug", SMALL_RAM, "pse");
    let grow = |to: u64| {
        guest.write(
            "proc/iomem",
            &format!("00001000-0009fbff : System RAM\n00100000-{to:x} : System RAM\n"),
        )
    };
    let mut once = Scripted {
        sweeps: 0,
        edit: |n, _: &mut TraversalOutcome| {
            if n == 1 {
                grow(0x1_7fff_ffff)
            }
        },
    };
    let record = guest.capture(&mut once);
    assert_eq!(once.sweeps, 2);
    assert!(record.outcome.complete);
    assert_eq!(record.outcome.range_slots, 0x18_0000 - 1);
    let mut always = Scripted {
        sweeps: 0,
        edit: |n, _: &mut TraversalOutcome| grow(0x1_ffff_ffff + (n << 30)),
    };
    let record = guest.capture(&mut always);
    assert_eq!(always.sweeps, 3);
    assert!(!record.outcome.complete);
    let sample = build_traversal_sample(&record.outcome, "ev-1");
    assert!(sample.counts.is_empty(), "no number for a moving guest");
}

use memveil::capture::direct_map::{
    CounterRestore, PoolStep, SweepControl, SweepProbe, TRAVERSAL_BUDGET,
    TRAVERSAL_COMBINED_BUDGET, TraversalRecord, WalkAddresses, drive_sweep, step_pool,
};
use memveil_ebpf_common::{
    DmConfig, DmEnv, DmLevel, DmRun, DmStep, DmWalk, MV_DM_CHUNK_SLOTS, MV_DM_CNT_1G, MV_DM_CNT_2M,
    MV_DM_CNT_4K, MV_DM_CNT_CALLS, MV_DM_CNT_ENC, MV_DM_CNT_LEN, MV_DM_CNT_UNMAPPED,
    MV_DM_ENTRY_TRIES, MV_DM_RUNS_LEN, dm_advance, dm_call_end, dm_call_open, dm_call_step,
    dm_step,
};
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

const MARK: u64 = 1 << 51;
/// Where the tables' kernel keeps its base and its mark.
const BASE_AT: u64 = 0xffff_ffff_9c23_4000;
const MASK_AT: u64 = 0xffff_ffff_9c23_4008;
const PHYS_AT: u64 = 0xffff_ffff_9c23_4010;
/// The kernel's own count of shared pages, on a page of the tables.
const COUNT: u64 = 8 * 511;
const TABLE: u64 = 0x63;
const LARGE: u64 = 0x80;
const PAGES_2M: u64 = 512;
const PAGES_1G: u64 = 512 * 512;
const PAGES_512G: u64 = 512 * PAGES_1G;
const LEVELS: [(DmLevel, u32); 5] = [
    (DmLevel::Pgd, 48),
    (DmLevel::P4d, 39),
    (DmLevel::Pud, 30),
    (DmLevel::Pmd, 21),
    (DmLevel::Pte, 12),
];

/// Page tables of one synthetic guest, in plain memory.
struct Tables {
    walk: DmWalk,
    pages: HashSet<u64>,
    words: HashMap<u64, u64>,
    next: u64,
}

impl Tables {
    /// `slide` moves the direct map by whole GiB, as KASLR does.
    fn new(levels: u16, slide: u64) -> Self {
        let base = if levels == 5 {
            0xff11_0000_0000_0000
        } else {
            0xffff_8880_0000_0000
        } + (slide << 30);
        let root = 0xffff_ffff_9a01_b000;
        Self {
            walk: DmWalk::direct(root, base, MARK, levels),
            pages: HashSet::from([root]),
            words: HashMap::new(),
            next: 0x2000_0000_0000,
        }
    }

    /// Address of the entry for `slot` at `level`; tables above are made.
    fn at(&mut self, slot: u64, level: DmLevel) -> u64 {
        let vaddr = self.walk.place + slot * 4096;
        let mut table = self.walk.root;
        for (here, shift) in LEVELS {
            if here == DmLevel::Pgd && self.walk.levels == 4 {
                continue;
            }
            let at = table + (vaddr >> shift & 511) * 8;
            if here == level {
                return at;
            }
            let entry = self.words.get(&at).copied().unwrap_or(0);
            table = if entry == 0 {
                self.next += 4096;
                self.words.insert(at, self.next | TABLE | MARK);
                self.pages.insert(self.walk.base + self.next);
                self.walk.base + self.next
            } else {
                self.walk.base + (entry & !MARK & !0xfff)
            };
        }
        unreachable!("no such level");
    }

    fn map(&mut self, slot: u64, level: DmLevel, marked: bool) {
        let at = self.at(slot, level);
        let large = if level == DmLevel::Pte { 0 } else { LARGE };
        let mark = if marked { MARK } else { 0 };
        let address = slot * 4096 + self.walk.offset;
        self.words.insert(at, address | TABLE | large | mark);
    }

    fn read(&self, addr: u64) -> Option<u64> {
        self.pages
            .contains(&(addr & !0xfff))
            .then(|| self.words.get(&addr).copied().unwrap_or(0))
    }

    fn step(&self, slot: u64, end: u64) -> Option<DmStep> {
        dm_advance(&self.walk, slot, end, |addr| self.read(addr))
    }

    /// Class totals of `[start, end)`, `stride` pages at a time at most.
    fn count(&self, start: u64, end: u64, stride: u64) -> [u64; MV_DM_CNT_LEN] {
        let mut totals = [0; MV_DM_CNT_LEN];
        let mut slot = start;
        while slot < end {
            let step = self
                .step(slot, end.min(slot.saturating_add(stride)))
                .expect("readable");
            totals[step.class] += step.pages;
            if step.marked {
                totals[MV_DM_CNT_ENC] += step.pages;
            }
            totals[MV_DM_CNT_CALLS] += 1;
            slot += step.pages;
        }
        assert_eq!(slot, end);
        totals
    }
}

/// 2 GiB: a hole, 4K pages, 2M leaves, a missing table and a 1G leaf.
fn mixed(levels: u16, slide: u64) -> Tables {
    let mut tables = Tables::new(levels, slide);
    for slot in 0..PAGES_2M {
        if slot % 7 != 0 {
            tables.map(slot, DmLevel::Pte, slot % 3 != 0);
        }
    }
    for leaf in 1..400 {
        if leaf % 5 != 0 {
            tables.map(leaf * PAGES_2M, DmLevel::Pmd, leaf % 4 != 0);
        }
    }
    tables.map(PAGES_1G, DmLevel::Pud, true);
    tables
}

#[test]
fn leaf_step_matches_slot_step() {
    for (levels, slide) in [(4, 0), (4, 3), (5, 0), (5, 700)] {
        let tables = mixed(levels, slide);
        for (start, end) in [
            (0, 3 * PAGES_2M),
            (700, 21 * PAGES_2M + 1),
            (399 * PAGES_2M + 9, 401 * PAGES_2M + 9),
            (511 * PAGES_2M + 3, PAGES_1G + 700),
            (2 * PAGES_1G - 5, 2 * PAGES_1G + 700),
        ] {
            let (fast, slow) = (
                tables.count(start, end, u64::MAX),
                tables.count(start, end, 1),
            );
            let mapped = |t: &[u64]| t[MV_DM_CNT_4K] + t[MV_DM_CNT_2M] + t[MV_DM_CNT_1G];
            assert_eq!(mapped(&fast), mapped(&slow));
            assert_eq!(fast[MV_DM_CNT_UNMAPPED], slow[MV_DM_CNT_UNMAPPED]);
            assert_eq!(fast[MV_DM_CNT_ENC], slow[MV_DM_CNT_ENC]);
            assert_eq!(mapped(&fast) + fast[MV_DM_CNT_UNMAPPED], end - start);
            assert_eq!(slow[MV_DM_CNT_CALLS], end - start);
            assert!(fast[MV_DM_CNT_CALLS] < 1200, "{}", fast[MV_DM_CNT_CALLS]);
        }
        // Counted by hand from the layout above.
        let all = tables.count(0, 2 * PAGES_1G, u64::MAX);
        assert_eq!(all[MV_DM_CNT_4K], 512 - 74);
        assert_eq!(all[MV_DM_CNT_2M], (399 - 79) * PAGES_2M);
        assert_eq!(all[MV_DM_CNT_1G], PAGES_1G);
        assert_eq!(all[MV_DM_CNT_UNMAPPED], 74 + (79 + 112) * PAGES_2M);
    }
}

#[test]
fn step_from_the_middle_of_a_leaf_counts_only_the_rest() {
    assert_eq!(dm_step(0, DmLevel::Pte), 1);
    assert_eq!(dm_step(511, DmLevel::Pte), 1);
    assert_eq!(dm_step(0, DmLevel::Pmd), 512);
    assert_eq!(dm_step(100, DmLevel::Pmd), 412);
    assert_eq!(dm_step(0, DmLevel::Pud), 262_144);
    assert_eq!(dm_step(262_143, DmLevel::Pud), 1);
    for level in [DmLevel::P4d, DmLevel::Pgd] {
        assert_eq!(dm_step(0, level), 134_217_728);
        assert_eq!(dm_step(134_217_728 * 3 + 5, level), 134_217_723);
    }
    let mut tables = Tables::new(4, 1);
    tables.map(0, DmLevel::Pmd, true);
    tables.map(PAGES_1G, DmLevel::Pud, true);
    // A leaf cut by either end is not a whole leaf: its pages count one by one.
    let cut = |slot, end, pages| {
        let step = tables.step(slot, end).expect("mapped");
        assert_eq!(
            (step.class, step.pages, step.marked),
            (MV_DM_CNT_4K, pages, true)
        );
    };
    cut(100, PAGES_1G, 412);
    cut(0, 511, 511);
    cut(100, 101, 1);
    cut(PAGES_1G + 1, 2 * PAGES_1G, PAGES_1G - 1);
    cut(PAGES_1G, 2 * PAGES_1G - 1, PAGES_1G - 1);
    let whole = tables.step(PAGES_1G, 2 * PAGES_1G).expect("mapped");
    assert_eq!((whole.class, whole.pages), (MV_DM_CNT_1G, PAGES_1G));
}

#[test]
fn a_hole_ends_where_its_entry_ends() {
    // The direct map slides by whole GiB, so a 512 GiB entry does not end at a
    // multiple of 512 GiB of memory. The page after the hole must be seen.
    for (levels, slide) in [(4, 0), (4, 3), (4, 511), (5, 3)] {
        let mut tables = Tables::new(levels, slide);
        tables.map(0, DmLevel::Pud, true);
        let after = PAGES_512G - slide * PAGES_1G;
        tables.map(after, DmLevel::Pte, false);
        if after > PAGES_1G {
            tables.map(after - PAGES_1G, DmLevel::Pud, true);
        }
        // Leave one whole upper entry empty, then map again.
        let far = after + 2 * PAGES_512G;
        tables.map(far, DmLevel::Pmd, false);
        let totals = tables.count(0, far + PAGES_2M, u64::MAX);
        assert_eq!(totals[MV_DM_CNT_4K], 1, "slide {slide}");
        assert_eq!(totals[MV_DM_CNT_2M], PAGES_2M, "slide {slide}");
    }
}

#[test]
fn five_level_index_uses_the_extra_table() {
    let five = mixed(5, 3);
    assert_eq!(
        five.count(0, 2 * PAGES_1G, u64::MAX),
        mixed(4, 3).count(0, 2 * PAGES_1G, u64::MAX)
    );
    // The same tables read with one level too few never give a page.
    let mut wrong = mixed(5, 3);
    wrong.walk.levels = 4;
    for slot in [0, 1, PAGES_2M, PAGES_1G] {
        let step = wrong.step(slot, 2 * PAGES_1G);
        assert!(step.is_none_or(|s| s.class == MV_DM_CNT_UNMAPPED));
    }
}

#[test]
fn a_table_freed_while_it_is_read_is_not_counted() {
    // Whichever read the change comes before, the answer is the old state, the
    // new state or none. An emptied table must not read as memory not mapped.
    for levels in [4, 5] {
        for change_at in 0..12 {
            let mut old = Tables::new(levels, 3);
            old.map(5, DmLevel::Pte, true);
            let pte = old.at(5, DmLevel::Pte);
            let pmd = old.at(5, DmLevel::Pmd);
            let reads = Cell::new(0);
            let read = |addr: u64| {
                let n = reads.replace(reads.get() + 1);
                if n < change_at {
                    return old.read(addr);
                }
                match addr {
                    // The range became one large leaf; its old table is zeroed.
                    at if at == pmd => Some(TABLE | LARGE | MARK),
                    at if at == pte => Some(0),
                    at => old.read(at),
                }
            };
            if let Some(step) = dm_advance(&old.walk, 5, PAGES_2M, read) {
                assert_ne!(step.class, MV_DM_CNT_UNMAPPED, "change at {change_at}");
                assert!(step.marked);
            }
        }
    }
}

#[test]
fn an_entry_for_another_page_is_not_counted() {
    // A reused table holds entries of someone else.
    let mut tables = Tables::new(4, 0);
    tables.map(5, DmLevel::Pte, true);
    let at = tables.at(5, DmLevel::Pte);
    tables.words.insert(at, (6 * 4096) | TABLE | MARK);
    assert!(tables.step(5, 6).is_none());
    // The attribute bit of a large leaf is not part of its address.
    tables.map(PAGES_2M, DmLevel::Pmd, true);
    let at = tables.at(PAGES_2M, DmLevel::Pmd);
    *tables.words.get_mut(&at).unwrap() |= 1 << 12;
    assert!(tables.step(PAGES_2M, 2 * PAGES_2M).is_some());
    // The upper levels have no large leaves.
    for (levels, level) in [(4, DmLevel::P4d), (5, DmLevel::P4d), (5, DmLevel::Pgd)] {
        let mut tables = Tables::new(levels, 0);
        tables.map(5, DmLevel::Pte, true);
        assert!(tables.step(5, 6).is_some());
        let at = tables.at(0, level);
        *tables.words.get_mut(&at).unwrap() |= LARGE;
        assert!(tables.step(5, 6).is_none(), "{levels} {level:?}");
    }
}

/// Runs the probe's step over synthetic tables behind the driver.
struct FakeProbe {
    tables: Tables,
    cfg: Option<DmConfig>,
    totals: [u64; MV_DM_CNT_LEN],
    tick: Duration,
    now: Duration,
    /// Steps of one call.
    steps: u64,
    /// The recording is stopped once this time is reached.
    stop_at: Duration,
    /// Reads that fault first: page of the walk and how often.
    faults: Cell<(u64, u32)>,
    /// Kernel words that change during the call that starts at this time.
    later: (Duration, Vec<(u64, u64)>),
    /// The list of shared pages.
    runs: Vec<DmRun>,
}

impl FakeProbe {
    fn new(tables: Tables) -> Self {
        Self {
            tables,
            cfg: None,
            totals: [0; MV_DM_CNT_LEN],
            tick: Duration::ZERO,
            now: Duration::ZERO,
            steps: MV_DM_CHUNK_SLOTS,
            stop_at: Duration::MAX,
            faults: Cell::new((0, 0)),
            later: (Duration::MAX, Vec::new()),
            runs: vec![DmRun::default(); MV_DM_RUNS_LEN],
        }
    }

    /// A plan over these tables, as the inputs of a capture make it.
    fn plan(&self, start: u64, end: u64) -> SweepPlan {
        let mut plan = plan_traversal(start, end).expect("plan");
        plan.levels = self.tables.walk.levels;
        plan.at = self.addresses();
        plan
    }

    fn addresses(&self) -> WalkAddresses {
        WalkAddresses {
            root: self.tables.walk.root,
            base: BASE_AT,
            mask: MASK_AT,
            ..WalkAddresses::default()
        }
    }

    fn sweep(&mut self, start: u64, end: u64) -> TraversalOutcome {
        let plan = self.plan(start, end);
        drive_sweep(&plan, self, &mut |_| {}).expect("sweep runs")
    }
}

impl CounterRestore for FakeProbe {
    fn restore(&mut self, snapshot: &[u64; MV_DM_CNT_LEN]) -> bool {
        self.totals = *snapshot;
        true
    }
}

impl SweepProbe for FakeProbe {
    fn totals(&mut self) -> Option<[u64; MV_DM_CNT_LEN]> {
        Some(self.totals)
    }
    fn config(&mut self) -> Option<DmConfig> {
        self.cfg
    }
    fn install(&mut self, cfg: &DmConfig) -> bool {
        self.cfg = Some(*cfg);
        true
    }
    fn run(&mut self) -> Option<u32> {
        self.now += self.tick;
        let mut call = match dm_call_open(self) {
            Ok(call) => call,
            Err(code) => return Some(code as u32),
        };
        for _ in 0..self.steps {
            if dm_call_step(&mut call, self) {
                break;
            }
        }
        if self.now >= self.later.0 {
            self.tables.words.extend(self.later.1.drain(..));
        }
        Some(dm_call_end(&call, true, self) as u32)
    }
    fn runs(&mut self) -> Option<SharedRuns> {
        let listed = self.cfg?.listed as usize;
        Some(SharedRuns {
            runs: self.runs[..listed.min(MV_DM_RUNS_LEN)].to_vec(),
            more: listed > MV_DM_RUNS_LEN,
        })
    }
    fn elapsed(&mut self) -> Duration {
        self.now
    }
    fn stopped(&mut self) -> bool {
        self.now >= self.stop_at
    }
}

/// The probe's own loop body runs over this.
impl DmEnv for FakeProbe {
    fn read(&self, addr: u64) -> Option<u64> {
        let (at, left) = self.faults.get();
        if at == addr && left > 0 {
            self.faults.set((at, left - 1));
            return None;
        }
        match addr {
            BASE_AT => Some(self.tables.walk.base),
            MASK_AT => Some(self.tables.walk.mask),
            PHYS_AT => Some(self.tables.walk.offset),
            _ => self.tables.read(addr),
        }
    }
    fn add(&mut self, idx: usize, n: u64) {
        self.totals[idx] += n;
    }
    fn config(&mut self) -> Option<&mut DmConfig> {
        self.cfg.as_mut()
    }
    fn piece(&mut self, at: u32) -> Option<&mut DmRun> {
        self.runs.get_mut(at as usize)
    }
}

#[test]
fn a_16_tib_guest_adds_up() {
    let mut tables = Tables::new(4, 5);
    for leaf in 0..16_384 {
        tables.map(leaf * PAGES_1G, DmLevel::Pud, leaf % 2 == 0);
    }
    let end = 1 << 32;
    let got = FakeProbe::new(tables).sweep(0, end);
    assert!(got.complete);
    assert_eq!((got.visited_slots, got.range_slots), (end, end));
    assert_eq!(got.counts, counts(0, 0, 16_384, 0, 1 << 31));
    // One page more is one page not swept.
    let plan = plan_traversal(1, end + 2).expect("plan");
    assert!(plan.capped);
}

/// A TDX guest: pages with the mark are shared, and the kernel counts them.
fn tdx_guest(levels: u16) -> (FakeProbe, SweepPlan) {
    let mut tables = Tables::new(levels, 3);
    for slot in 0..PAGES_2M {
        tables.map(slot, DmLevel::Pte, slot % 100 == 0);
    }
    tables.map(PAGES_2M, DmLevel::Pmd, true);
    tables.map(2 * PAGES_2M, DmLevel::Pmd, false);
    let count = tables.walk.root + COUNT;
    tables.words.insert(count, 6 + PAGES_2M);
    let probe = FakeProbe::new(tables);
    let mut plan = probe.plan(0, 3 * PAGES_2M);
    plan.at.mark_shared = true;
    plan.at.count = count;
    (probe, plan)
}

#[test]
fn on_tdx_the_mark_says_shared_and_the_kernel_counts_too() {
    for levels in [4, 5] {
        let (mut probe, plan) = tdx_guest(levels);
        let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
        assert!(got.complete);
        assert_eq!(got.counts, counts(PAGES_2M, 2, 0, 0, 6 + PAGES_2M));
        assert_eq!(got.shared_pages(), Some(6 + PAGES_2M));
        assert_eq!(got.kernel_count, Some(6 + PAGES_2M));
        let sample = build_traversal_sample(&got, "x");
        let has = |name: &str| sample.counts.iter().find(|(key, _)| key == name);
        assert_eq!(has("direct-shared-marked-slots").unwrap().1, 518);
        assert_eq!(has("kernel-shared-slots").unwrap().1, 518);
        // The name of the other rule would turn the answer round.
        assert_eq!(has("direct-enc-marked-slots"), None);
        sample.validate().expect("sample validates");
    }
}

#[test]
fn a_count_that_moves_or_a_strange_mark_gives_no_answer() {
    // Another page was shared while the sweep ran.
    let (mut probe, plan) = tdx_guest(4);
    probe.steps = 100;
    probe.tick = Duration::from_millis(1);
    probe.later = (Duration::from_millis(2), vec![(plan.at.count, 519)]);
    let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    assert!(!got.complete);
    assert_eq!(got.gaps[0].reason, "sharing-changed");
    assert_eq!(got.kernel_count, None);
    // A count that cannot be read is no count.
    let (mut probe, mut plan) = tdx_guest(4);
    plan.at.count = 0x1000;
    let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    assert!(got.complete);
    assert_eq!(got.kernel_count, None);
    // The mark is one bit, above every address.
    for mask in [0, MARK | 1 << 50, 1 << 44] {
        let (mut probe, plan) = tdx_guest(4);
        probe.tables.walk.mask = mask;
        let got = drive_sweep(&plan, &mut probe, &mut |_| {});
        assert!(got.map_or(true, |got| !got.complete), "{mask:x}");
    }
}

#[test]
fn the_kernel_image_is_walked_in_its_own_mapping() {
    // Its first 5 pages are shared; the rest was made private again.
    let mut tables = Tables::new(4, 7);
    tables.walk.place = 0xffff_ffff_8000_0000;
    tables.walk.offset = 0x1_2a00_0000;
    let from = 0x1f200;
    for slot in from..from + PAGES_2M {
        tables.map(slot, DmLevel::Pte, slot >= from + 5);
    }
    let mut probe = FakeProbe::new(tables);
    let mut plan = probe.plan(from, from + PAGES_2M);
    plan.at.image = PHYS_AT;
    let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    assert!(got.complete, "{:?}", got.gaps);
    assert_eq!(got.shared_pages(), Some(5));
    // Entries that lie elsewhere are not this mapping.
    probe.tables.walk.offset += PAGES_2M * 4096;
    let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    assert!(!got.complete);
}

#[test]
fn unreadable_table_is_a_gap_and_the_rest_is_counted() {
    // Block 0 fails on its first page, block 450 after a call counted others.
    for block in [0, 450] {
        let mut tables = mixed(4, 0);
        tables.map(block * PAGES_2M, DmLevel::Pte, true);
        let pte = tables.at(block * PAGES_2M, DmLevel::Pte);
        tables.pages.remove(&(pte & !0xfff));
        let got = FakeProbe::new(tables).sweep(1, 2 * PAGES_1G);
        assert!(!got.complete);
        assert_eq!(got.gaps.len(), 1);
        assert_eq!(got.gaps[0].reason, "chunk-read-failed");
        let gap_end = (block + 1) * PAGES_2M;
        assert_eq!((got.gaps[0].start_slot, got.gaps[0].end_slot), (1, gap_end));
        assert_eq!(got.visited_slots, 2 * PAGES_1G - gap_end);
        assert_eq!(got.range_slots, 2 * PAGES_1G - 1);
        assert_eq!(got.counts.leaves_1g, 1);
    }
}

#[test]
fn sweep_out_of_time_reports_the_rest() {
    let mut tables = Tables::new(4, 0);
    for slot in 0..5 * PAGES_2M * 8 {
        tables.map(slot, DmLevel::Pte, true);
    }
    let end = 5 * PAGES_2M * 8;
    let mut probe = FakeProbe::new(tables);
    probe.tick = Duration::from_secs(11);
    let got = probe.sweep(0, end);
    assert!(!got.complete);
    // Three calls start within 30 s.
    assert_eq!(got.visited_slots, 3 * 4096);
    assert_eq!(got.range_slots, end);
    assert_eq!(got.gaps.len(), 1);
    assert_eq!(got.gaps[0].reason, "over-budget");
    assert_eq!(
        (got.gaps[0].start_slot, got.gaps[0].end_slot),
        (3 * 4096, end)
    );
    assert!(build_traversal_sample(&got, "ev-1").bounded);
    let coverage = build_traversal_coverage(&got, "sev-snp", "ev-1");
    assert_eq!(coverage.status, "partial");
}

#[test]
fn hopeless_sweep_stops_early() {
    // Every table is unreadable: do not try each 2 MiB of a large guest.
    let mut tables = Tables::new(4, 0);
    tables.pages.clear();
    let mut probe = FakeProbe::new(tables);
    probe.tick = Duration::from_millis(1);
    let got = probe.sweep(0, 1 << 32);
    assert!(!got.complete);
    assert_eq!(got.visited_slots, 0);
    assert!(probe.now < Duration::from_millis(100), "{:?}", probe.now);
    let rest = got.gaps.last().expect("rest");
    assert_eq!(
        (rest.reason.as_str(), rest.end_slot),
        ("too-many-gaps", 1 << 32)
    );
}

#[test]
fn nothing_mapped_is_not_a_result() {
    let got = FakeProbe::new(Tables::new(4, 0)).sweep(0, PAGES_1G);
    assert!(!got.complete);
    assert_eq!(got.visited_slots, 0);
    assert_eq!(got.gaps[0].reason, "coverage-mismatch");
}

#[test]
fn whole_and_cut_leaves_add_up_in_the_recorded_classes() {
    let got = FakeProbe::new(mixed(5, 9)).sweep(PAGES_2M + 12, 2 * PAGES_1G - 7);
    assert!(got.complete);
    let c = &got.counts;
    assert_eq!(c.leaves_2m, 399 - 79 - 1);
    assert_eq!(c.leaves_1g, 0);
    assert_eq!(c.slots_4k, 500 + PAGES_1G - 7);
    assert_eq!(c.slots_4k + c.leaves_2m * 512 + c.unmapped, got.range_slots);
}

#[test]
fn an_entry_of_a_reused_table_is_never_followed() {
    // A freed table can be reused at any moment. What it then says must not be
    // used as an address: that page may be one the guest has not accepted yet.
    const POISON: u64 = 0x3000_0000_0000;
    for levels in [4, 5] {
        let chain = if levels == 5 {
            &LEVELS[..]
        } else {
            &LEVELS[1..]
        };
        for reused in 1..chain.len() - 1 {
            for change_at in 0..14 {
                let mut old = Tables::new(levels, 3);
                old.map(5, DmLevel::Pte, true);
                let parent = old.at(5, chain[reused - 1].0);
                let table = old.at(5, chain[reused].0) & !0xfff;
                let poison = old.walk.base + POISON;
                let reads = Cell::new(0);
                let read = |addr: u64| {
                    assert_ne!(
                        addr & !0xfff,
                        poison,
                        "{levels} levels, table {reused}, change at {change_at}"
                    );
                    let n = reads.replace(reads.get() + 1);
                    if n < change_at {
                        old.read(addr)
                    } else if addr == parent {
                        Some(0)
                    } else if addr & !0xfff == table {
                        Some(POISON | TABLE)
                    } else {
                        old.read(addr)
                    }
                };
                dm_advance(&old.walk, 5, PAGES_2M, read);
            }
        }
    }
}

#[test]
fn a_change_inside_the_ram_map_is_noticed() {
    // The lowest and highest page stay, a block in the middle goes away.
    let guest = Guest::new("inner-hotplug", SMALL_RAM, "pse");
    let mut once = Scripted {
        sweeps: 0,
        edit: |n, _: &mut TraversalOutcome| {
            if n == 1 {
                guest.write(
                    "proc/iomem",
                    "00001000-0009fbff : System RAM\n00100000-7fffffff : System RAM\n\
                     100000000-13fffffff : System RAM\n",
                )
            }
        },
    };
    let record = guest.capture(&mut once);
    assert_eq!(once.sweeps, 2);
    assert!(record.outcome.complete);
}

#[test]
fn every_repeated_sweep_leaves_its_reason() {
    let guest = Guest::new("retry-reasons", SMALL_RAM, "pse");
    let mut backend = Scripted {
        sweeps: 0,
        edit: |n, outcome: &mut TraversalOutcome| match n {
            1 => fail_with(outcome, "chunk-read-failed"),
            2 => fail_with(outcome, "coverage-mismatch"),
            _ => fail_with(outcome, "over-budget"),
        },
    };
    let record = guest.capture(&mut backend);
    assert_eq!(
        record.gap_evidence[0],
        "direct-map-close: sweep retries: 2 (chunk-read-failed, coverage-mismatch)"
    );
}

/// Two sparse 4K blocks and one leaf, and the address of the entry of page 600.
fn small_guest() -> (FakeProbe, u64) {
    let mut tables = Tables::new(4, 2);
    for slot in 0..2 * PAGES_2M {
        tables.map(slot, DmLevel::Pte, true);
    }
    tables.map(2 * PAGES_2M, DmLevel::Pmd, true);
    let at = tables.at(600, DmLevel::Pte);
    (FakeProbe::new(tables), at)
}

#[test]
fn an_entry_is_tried_sixteen_times() {
    let (mut probe, at) = small_guest();
    probe.faults.set((at, MV_DM_ENTRY_TRIES - 1));
    let got = probe.sweep(0, 3 * PAGES_2M);
    assert!(got.complete, "{:?}", got.gaps);
    assert_eq!(got.counts, counts(2 * PAGES_2M, 1, 0, 0, 3 * PAGES_2M));
    assert_eq!(probe.faults.get().1, 0);

    let (mut probe, at) = small_guest();
    probe.faults.set((at, MV_DM_ENTRY_TRIES));
    let got = probe.sweep(0, 3 * PAGES_2M);
    assert!(!got.complete);
    assert_eq!(got.gaps[0].reason, "chunk-read-failed");
}

#[test]
fn tries_start_again_at_every_page() {
    // Each page faults 15 times: far more than 16 in one call.
    let (mut probe, _) = small_guest();
    let plan = probe.plan(0, 3 * PAGES_2M);
    probe.stop_at = Duration::ZERO;
    let stopped = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    assert_eq!(stopped.visited_slots, 0);
    let mut call = dm_call_open(&mut probe).unwrap_or_else(|code| panic!("no call: {code}"));
    for slot in 0..20 {
        let at = probe.tables.at(slot, DmLevel::Pte);
        probe.faults.set((at, MV_DM_ENTRY_TRIES - 1));
        for _ in 0..MV_DM_ENTRY_TRIES {
            assert_eq!(probe.cfg.map(|cfg| cfg.cursor), Some(slot));
            assert!(!dm_call_step(&mut call, &mut probe), "page {slot}");
        }
    }
    assert_eq!(probe.cfg.map(|cfg| cfg.cursor), Some(20));
}

#[test]
fn a_call_that_ends_in_doubt_is_not_a_fault() {
    // The steps run out while page 600 is in doubt; the next call takes it.
    let (mut probe, at) = small_guest();
    probe.steps = 605;
    probe.faults.set((at, MV_DM_ENTRY_TRIES + 4));
    let got = probe.sweep(0, 3 * PAGES_2M);
    assert!(got.complete, "{:?}", got.gaps);
    assert_eq!(got.visited_slots, 3 * PAGES_2M);
}

#[test]
fn a_stop_ends_the_sweep_as_not_complete() {
    let mut tables = Tables::new(4, 0);
    for slot in 0..5 * MV_DM_CHUNK_SLOTS {
        tables.map(slot, DmLevel::Pte, true);
    }
    let mut probe = FakeProbe::new(tables);
    probe.tick = Duration::from_millis(1);
    // Before the first call, and between calls.
    for (stop_at, visited) in [(0, 0), (2, 2 * MV_DM_CHUNK_SLOTS)] {
        probe.now = Duration::ZERO;
        probe.totals = [0; MV_DM_CNT_LEN];
        probe.stop_at = Duration::from_millis(stop_at);
        let got = probe.sweep(0, 5 * MV_DM_CHUNK_SLOTS);
        assert!(!got.complete);
        assert_eq!(got.visited_slots, visited);
        assert_eq!(got.gaps.len(), 1);
        assert_eq!(got.gaps[0].reason, "stopped");
        assert!(build_traversal_sample(&got, "ev-1").counts.is_empty());
    }
}

#[test]
fn a_stopped_sweep_is_not_repeated() {
    let guest = Guest::new("stop-retry", SMALL_RAM, "pse");
    let stop = Cell::new(false);
    let mut backend = Scripted {
        sweeps: 0,
        edit: |_, outcome: &mut TraversalOutcome| {
            stop.set(true);
            fail_with(outcome, "chunk-read-failed");
        },
    };
    let record = guest.capture_within(TRAVERSAL_BUDGET, &mut || stop.get(), &mut backend);
    assert_eq!(backend.sweeps, 1);
    assert!(!record.outcome.complete);
    assert_eq!(record.outcome.gaps[0].reason, "stopped");
    // Asked before the first sweep, nothing runs at all.
    let mut backend = whole_span();
    let record = guest.capture_within(TRAVERSAL_BUDGET, &mut || true, &mut backend);
    assert_eq!(backend.sweeps, 0);
    assert!(!record.outcome.complete);
    assert_eq!(record.outcome.gaps[0].reason, "stopped");
}

#[test]
fn a_short_opening_sweep_says_why() {
    let guest = Guest::new("short-budget", SMALL_RAM, "pse");
    let mut late = Scripted {
        sweeps: 0,
        edit: |_, outcome: &mut TraversalOutcome| fail_with(outcome, "over-budget"),
    };
    let record = guest.capture_within(TRAVERSAL_COMBINED_BUDGET, &mut || false, &mut late);
    let why = "direct-map-close: limited to 2 seconds, because events were already being recorded";
    assert!(record.gap_evidence.iter().any(|line| line == why));
    let record = guest.capture(&mut late);
    assert!(
        !record
            .gap_evidence
            .iter()
            .any(|line| line.contains("limited"))
    );
}

/// Sweeps synthetic tables with one unreadable 2 MiB block.
struct Broken {
    block: u64,
    out_of_time: bool,
    notes: Vec<String>,
}

impl TraversalBackend for Broken {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        let mut tables = Tables::new(4, 0);
        for block in 0..512 {
            tables.map(block * PAGES_2M, DmLevel::Pmd, true);
        }
        let pmd = tables.at(self.block * PAGES_2M, DmLevel::Pmd);
        tables.words.remove(&pmd);
        for slot in 0..PAGES_2M {
            tables.map(self.block * PAGES_2M + slot, DmLevel::Pte, true);
        }
        let mut probe = FakeProbe::new(tables);
        if self.out_of_time {
            // Ends inside the block of small pages.
            probe.steps = self.block + 10;
            probe.tick = TRAVERSAL_BUDGET;
        } else {
            let pte = probe.tables.at(self.block * PAGES_2M, DmLevel::Pte);
            probe.tables.pages.remove(&(pte & !0xfff));
        }
        let notes = &mut self.notes;
        let mut plan = plan.clone();
        plan.at = probe.addresses();
        drive_sweep(&plan, &mut probe, &mut |note| notes.push(note)).expect("sweep runs")
    }
    fn drain_evidence(&mut self) -> Vec<String> {
        std::mem::take(&mut self.notes)
    }
}

#[test]
fn nothing_recorded_tells_where_a_sweep_failed() {
    // Whichever block fails, or the time runs out in: the same record.
    let guest = Guest::new("no-place", "00001000-3fffffff : System RAM\n", "pse");
    for out_of_time in [false, true] {
        let recorded = |block: u64| {
            let record = guest.capture(&mut Broken {
                block,
                out_of_time,
                notes: Vec::new(),
            });
            assert!(!record.outcome.complete);
            assert!(record.outcome.visited_slots > 0, "block {block}");
            let row = build_traversal_coverage(&record.outcome, "sev-snp", "ev-1");
            assert_eq!(row.status, "partial");
            let sample = build_traversal_sample(&record.outcome, "ev-1");
            sample.validate().expect("valid");
            (record.gap_evidence, row, sample)
        };
        let first = recorded(3);
        assert!(first.2.counts.is_empty());
        for block in [4, 77, 300, 509] {
            assert_eq!(recorded(block), first, "block {block}");
        }
    }
}

use memveil::capture::page_kinds::SharedRuns;
use memveil::capture::shared_places::{PoolAddresses, PoolPages, SharedPlaces};

const POOL_AT: u64 = 0xffff_ffff_9e00_0000;
const OTHER_NODE: u64 = POOL_AT + 0x800;
/// Where the synthetic kernel keeps its one pool.
const POOL: PoolAddresses = PoolAddresses {
    start: POOL_AT,
    end: POOL_AT + 8,
    slabs: POOL_AT + 24,
    list: POOL_AT + 64,
    node: POOL_AT + 80,
};

/// 1 GiB of 2M leaves without the mark, the second block in 4K pages of
/// which 100 have none, and a pool of `[from, to)` alone in its list.
fn pooled(from: u64, to: u64) -> FakeProbe {
    let mut tables = Tables::new(4, 3);
    for block in 0..PAGES_2M {
        tables.map(block * PAGES_2M, DmLevel::Pmd, block == 3);
    }
    let pmd = tables.at(PAGES_2M, DmLevel::Pmd);
    tables.words.remove(&pmd);
    for slot in 0..PAGES_2M {
        tables.map(PAGES_2M + slot, DmLevel::Pte, slot >= 100);
    }
    tables.pages.insert(POOL_AT);
    tables.words.extend([
        (POOL.start, from * 4096),
        (POOL.end, to * 4096),
        (POOL.slabs, to.saturating_sub(from) * 2),
        (POOL.list, POOL.node),
        (POOL.list + 8, POOL.node),
        (POOL.node, POOL.list),
    ]);
    FakeProbe::new(tables)
}

fn sweep_with_pool(probe: &mut FakeProbe, pool: Option<PoolAddresses>) -> TraversalOutcome {
    let mut plan = probe.plan(1, PAGES_1G);
    plan.pool = pool;
    let got = drive_sweep(&plan, probe, &mut |_| {}).expect("sweep runs");
    // Whatever the pool is, the total stands.
    assert!(got.complete);
    assert_eq!(got.counts.marked, 412 + PAGES_2M);
    got
}

#[test]
fn pool_is_counted_inside_its_own_range() {
    let unlisted = PoolAddresses {
        list: 0,
        node: 0,
        ..POOL
    };
    for (from, to, shared) in [
        // Both ends cut a leaf; the pages between are partly private.
        (256, 1280, 256 + 100 + 256),
        (1, 2, 1),
        (512, 1024, 100),
        (612, 1024, 0),
        (1024, 2048, 512),
        (1, PAGES_1G, PAGES_1G - 1 - 412 - 512),
    ] {
        for steps in [1, 3, MV_DM_CHUNK_SLOTS] {
            for pool in [POOL, unlisted] {
                let mut probe = pooled(from, to);
                probe.steps = steps;
                let want = PoolPages {
                    shared,
                    slots: to - from,
                };
                let got = sweep_with_pool(&mut probe, Some(pool)).places.pool;
                assert_eq!(got, Ok(want), "{from} {to} {steps}");
            }
        }
    }
}

#[test]
fn a_pool_inside_a_1g_leaf_is_cut_at_both_ends() {
    let mut probe = pooled(1000, 70_000);
    probe.tables.map(0, DmLevel::Pud, false);
    let mut plan = probe.plan(1, PAGES_1G);
    plan.pool = Some(POOL);
    let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    let want = PoolPages {
        shared: 69_000,
        slots: 69_000,
    };
    assert_eq!(got.places.pool, Ok(want));
}

/// The shared pages outside the pool, as the sweep lists them.
fn listed(probe: &mut FakeProbe, plan: &SweepPlan) -> Vec<(u64, u64)> {
    let got = drive_sweep(plan, probe, &mut |_| {}).expect("sweep runs");
    let list = probe.runs().expect("listed");
    assert!(!list.more);
    let pages: u64 = list.runs.iter().map(|run| run.to - run.from).sum();
    let pool = got.places.pool.map_or(0, |pool| pool.shared);
    assert_eq!(Some(pages + pool), got.shared_pages());
    list.runs.iter().map(|run| (run.from, run.to)).collect()
}

#[test]
fn shared_pages_outside_the_pool_are_listed_in_pieces() {
    // Leaves of 2 MiB without the mark, all of them for one piece.
    let mut probe = pooled(1000, 70_000);
    let mut plan = probe.plan(0, PAGES_1G);
    plan.pool = Some(POOL);
    drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    assert_eq!(probe.cfg.map(|cfg| cfg.listed), Some(0), "nobody asked");
    plan.list = true;
    for steps in [MV_DM_CHUNK_SLOTS, 100_000] {
        probe.steps = steps;
        let pieces = [(0, 612), (70_000, PAGES_1G)];
        assert_eq!(listed(&mut probe, &plan), pieces);
    }
    plan.pool = None;
    let pieces = [(0, 612), (1024, 1536), (2048, PAGES_1G)];
    assert_eq!(listed(&mut probe, &plan), pieces);
    // One leaf over the whole pool is cut at both ends of it.
    probe.tables.map(0, DmLevel::Pud, false);
    plan.pool = Some(POOL);
    let pieces = [(0, 1000), (70_000, PAGES_1G)];
    assert_eq!(listed(&mut probe, &plan), pieces);
}

#[test]
fn single_shared_pages_are_listed_until_the_list_is_full() {
    // Two shared pages, five private ones, and so on.
    let shared = |slot: u64| slot % 7 < 2;
    let blocks = MV_DM_RUNS_LEN as u64 * 7 / PAGES_2M + 1;
    let mut tables = Tables::new(4, 3);
    for slot in 0..blocks * PAGES_2M {
        tables.map(slot, DmLevel::Pte, !shared(slot));
    }
    let mut probe = FakeProbe::new(tables);
    let mut plan = probe.plan(0, 700);
    plan.list = true;
    let want: Vec<_> = (0..100).map(|n| (n * 7, n * 7 + 2)).collect();
    // A call can end in the middle of a piece, and an entry can be in doubt.
    for steps in [20, 64, MV_DM_CHUNK_SLOTS] {
        for (slot, faults) in [(0, 0), (71, 1), (71, MV_DM_ENTRY_TRIES - 1), (72, 2)] {
            probe.steps = steps;
            let at = probe.tables.at(slot, DmLevel::Pte);
            probe.faults.set((at, faults));
            assert_eq!(listed(&mut probe, &plan), want, "{steps} {slot} {faults}");
            assert_eq!(probe.faults.get().1, 0);
        }
    }
    // Where the mark says shared, the other pages are listed.
    plan.at.mark_shared = true;
    let pieces = listed(&mut probe, &plan);
    assert_eq!(pieces.first(), Some(&(2, 7)));
    // More pieces than places.
    let mut plan = probe.plan(0, blocks * PAGES_2M);
    plan.list = true;
    drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
    let list = probe.runs().expect("listed");
    assert_eq!((list.runs.len(), list.more), (MV_DM_RUNS_LEN, true));
}

#[test]
fn a_listed_second_pool_is_reported_not_counted() {
    let second = vec![(POOL.list, OTHER_NODE), (OTHER_NODE, POOL.node)];
    let mut probe = pooled(256, 1280);
    probe.tables.words.extend(second.clone());
    let got = sweep_with_pool(&mut probe, Some(POOL));
    assert_eq!(got.places.pool, Err("more-than-one-pool"));
    // Added during the first, a middle or the last call.
    for call in [1, 200, 1023] {
        let mut probe = pooled(256, 1280);
        probe.steps = 1;
        probe.tick = Duration::from_millis(1);
        probe.later = (Duration::from_millis(call), second.clone());
        let got = sweep_with_pool(&mut probe, Some(POOL));
        assert!(probe.later.1.is_empty(), "{call}");
        assert_eq!(got.places.pool, Err("more-than-one-pool"), "{call}");
    }
}

#[test]
fn a_pool_range_that_does_not_hold_is_not_found() {
    let not_found = Err("pool-range-not-found");
    assert_eq!(
        sweep_with_pool(&mut pooled(256, 1280), None).places.pool,
        not_found
    );
    for (why, words) in [
        (
            "no pool",
            vec![(POOL.start, 0), (POOL.end, 0), (POOL.slabs, 0)],
        ),
        (
            "start inside a page",
            vec![(POOL.start, 256 * 4096 + 2048), (POOL.slabs, 2047)],
        ),
        ("end before start", vec![(POOL.end, 4096)]),
        ("slots do not fit", vec![(POOL.slabs, 2047)]),
        (
            "outside RAM",
            vec![(POOL.end, 4096 << 20), (POOL.slabs, ((1 << 20) - 256) * 2)],
        ),
        ("before RAM", vec![(POOL.start, 0), (POOL.slabs, 2560)]),
        (
            "empty list",
            vec![(POOL.list, POOL.list), (POOL.list + 8, POOL.list)],
        ),
    ] {
        let mut probe = pooled(256, 1280);
        probe.tables.words.extend(words.clone());
        let got = sweep_with_pool(&mut probe, Some(POOL)).places.pool;
        assert_eq!(got, not_found, "{why}");
        // The same while the sweep runs.
        let mut probe = pooled(256, 1280);
        probe.steps = 7;
        probe.tick = Duration::from_millis(1);
        probe.later = (Duration::from_millis(9), words);
        let got = sweep_with_pool(&mut probe, Some(POOL)).places.pool;
        assert_eq!(got, not_found, "{why}, later");
    }
    let mut probe = pooled(256, 1280);
    probe.tables.pages.remove(&POOL_AT);
    let got = sweep_with_pool(&mut probe, Some(POOL)).places.pool;
    assert_eq!(got, not_found, "unreadable");
    // Another pool of the same size is another pool.
    let mut probe = pooled(256, 1280);
    probe.steps = 7;
    probe.later = (
        Duration::ZERO,
        vec![(POOL.start, 512 * 4096), (POOL.end, 1536 * 4096)],
    );
    let got = sweep_with_pool(&mut probe, Some(POOL)).places.pool;
    assert_eq!(got, not_found, "moved");
}

#[test]
fn no_debug_output_shows_an_address() {
    let mut plan = plan_traversal(0x1234, 0x5678).expect("plan");
    (plan.at.root, plan.at.base, plan.at.mask) =
        (0xffff_ffff_9a01_b000, 0xffff_ffff_9c23_4000, 7_777_777);
    plan.pool = Some(POOL);
    let text = format!("{plan:?} {POOL:?} {:?}", SharedPlaces::default());
    for hidden in [
        plan.start_slot,
        plan.end_slot,
        plan.at.root,
        plan.at.base,
        plan.at.mask,
        POOL.start,
    ] {
        assert!(!text.contains(&hidden.to_string()), "{text}");
        assert!(!text.contains(&format!("{hidden:x}")), "{text}");
    }
}

/// A guest whose DMA pools and image section are known.
fn placed_guest(name: &str) -> Guest {
    let guest = Guest::new(name, SMALL_RAM, "pse");
    std::fs::create_dir_all(guest.0.join("sys/kernel/debug/dma_pools")).expect("debugfs");
    for zone in ["dma", "dma32", "kernel"] {
        guest.write(
            &format!("sys/kernel/debug/dma_pools/pool_size_{zone}"),
            "524288\n",
        );
    }
    let image = "ffffffff9d234000 D phys_base\n\
        ffffffff9f200000 B __start_bss_decrypted\n\
        ffffffff9f400000 B __end_bss_decrypted\n";
    guest.write("proc/kallsyms", &format!("{SYMBOLS}{image}"));
    guest
}

const ONE_POOL: PoolPages = PoolPages {
    shared: 1000,
    slots: 2000,
};

fn classes(record: &TraversalRecord) -> Vec<(String, u64)> {
    let sample = build_traversal_sample(&record.outcome, "ev-1");
    sample.validate().expect("valid");
    sample.counts.get(5..).unwrap_or_default().to_vec()
}

/// One sweep that saw `marked` pages with the mark and this pool.
fn capture_pool(
    guest: &Guest,
    marked: u64,
    pool: Result<PoolPages, &'static str>,
) -> TraversalRecord {
    guest.capture(&mut Scripted {
        sweeps: 0,
        edit: |_, outcome: &mut TraversalOutcome| {
            outcome.counts.marked = marked;
            outcome.places.pool = pool;
        },
    })
}

#[test]
fn without_the_mark_no_place_is_recorded_as_shared() {
    // Not SNP: every page lacks the mark, shared or not.
    let guest = placed_guest("places-no-mark");
    let record = capture_pool(&guest, 0, Ok(ONE_POOL));
    assert_eq!(record.outcome.places.pool, Ok(ONE_POOL));
    assert!(classes(&record).is_empty());
    for why in ["more-than-one-pool", "pool-range-not-found"] {
        let record = capture_pool(&guest, 0, Err(why));
        assert!(record.gap_evidence.is_empty(), "{why}");
    }
}

#[test]
fn a_bare_metal_host_shares_no_place_with_a_host() {
    // It marks its pages when memory encryption is on. A guest with plain
    // SEV is called ordinary too, and does share.
    let guest = placed_guest("places-host");
    let mut scripted = Scripted {
        sweeps: 0,
        edit: |_, outcome: &mut TraversalOutcome| {
            outcome.counts.marked = 1;
            outcome.places.pool = Ok(ONE_POOL);
        },
    };
    let mut capture = |flags: &str| {
        guest.write(
            "proc/cpuinfo",
            &format!("processor\t: 0\nflags\t\t: fpu pse {flags}\n\n"),
        );
        guest.capture_on(
            "ordinary-linux",
            TRAVERSAL_BUDGET,
            &mut || false,
            &mut scripted,
            false,
        )
    };
    let host = capture("sme sev sev_es");
    assert!(classes(&host).is_empty());
    assert_eq!(
        host.gap_evidence,
        ["direct-map-close: no shared memory by place: no hypervisor is reported"]
    );
    let sev = capture("hypervisor sev sev_es");
    assert_eq!(classes(&sev)[0].1, ONE_POOL.shared);
    assert!(sev.gap_evidence.is_empty());
}

#[test]
fn a_pool_that_is_not_found_says_why() {
    let guest = placed_guest("places-why");
    let line = |guest: &Guest| {
        let record = capture_pool(guest, 1, Err("pool-range-not-found"));
        assert_eq!(record.gap_evidence.len(), 1);
        record.gap_evidence[0].clone()
    };
    let not_found = "direct-map-close: bounce pool not found:";
    assert_eq!(line(&guest), format!("{not_found} no readable symbol"));
    let symbols = format!("{SYMBOLS}ffffffff9e000000 d io_tlb_default_mem\n");
    guest.write("proc/kallsyms", &symbols);
    assert_eq!(
        line(&guest),
        format!("{not_found} its layout in kernel BTF is not usable")
    );
    std::fs::create_dir_all(guest.0.join("sys/kernel/btf")).expect("btf dir");
    std::fs::write(guest.0.join("sys/kernel/btf/vmlinux"), pool_btf()).expect("btf");
    assert_eq!(
        line(&guest),
        format!("{not_found} there is none or its range does not hold")
    );
}

/// Kernel BTF with `io_tlb_mem` as in 6.1.
fn pool_btf() -> Vec<u8> {
    pool_btf_of(false)
}

/// The same, or one whose pool is in a list, as [`POOL`] has it.
fn pool_btf_of(listed: bool) -> Vec<u8> {
    let strings =
        b"\0u64\0io_tlb_slot\0io_tlb_mem\0start\0end\0nslabs\0slots\0list_head\0pools\0node\0";
    let name = |text: &str| {
        let whole = format!("\0{text}\0");
        let at = strings
            .windows(whole.len())
            .position(|w| w == whole.as_bytes());
        at.expect("name") as u32 + 1
    };
    let mut members = vec![
        [name("start"), 1, 0],
        [name("end"), 1, 64],
        [name("nslabs"), 1, 192],
        [name("slots"), 3, 768],
    ];
    if listed {
        members.extend([[name("pools"), 5, 512], [name("node"), 5, 640]]);
    }
    let types: Vec<u8> = [
        [name("u64"), 1 << 24, 8, 1].as_slice(),
        &[name("io_tlb_slot"), 4 << 24, 24],
        &[0, 2 << 24, 2],
        &[name("io_tlb_mem"), 4 << 24 | members.len() as u32, 104],
        members.as_flattened(),
        &[name("list_head"), 4 << 24, 16],
    ]
    .concat()
    .iter()
    .flat_map(|word| word.to_le_bytes())
    .collect();
    let len = types.len() as u32;
    let mut out = vec![0x9f, 0xeb, 1, 0];
    for word in [24, 0, len, len, strings.len() as u32] {
        out.extend_from_slice(&word.to_le_bytes());
    }
    out.extend(types);
    out.extend_from_slice(strings);
    out
}

#[test]
fn a_symbol_list_cut_short_costs_only_the_places() {
    let guest = Guest::new("cut-kallsyms", SMALL_RAM, "pse");
    let image = "ffffffff9d234000 D phys_base\n\
        ffffffff9f200000 B __start_bss_decrypted\n\
        ffffffff9f400000 B __end_bss_decrypted\n";
    guest.write("proc/kallsyms", &format!("{SYMBOLS}{image}"));
    let image_slots = || guest.capture(&mut whole_span()).outcome.places.image_slots;
    assert_eq!(image_slots(), Some(5));
    std::fs::OpenOptions::new()
        .write(true)
        .open(guest.0.join("proc/kallsyms"))
        .and_then(|file| file.set_len(1 << 30))
        .expect("longer than the read cap");
    assert_eq!(image_slots(), None);
    assert!(guest.capture(&mut whole_span()).outcome.complete);
}

#[test]
fn a_complete_sweep_records_every_place() {
    let guest = placed_guest("places");
    let record = capture_pool(&guest, 1, Ok(ONE_POOL));
    let want = [
        ("shared-pool-slots", 1000),
        ("pool-slots", 2000),
        ("dma-pool-slots", 384),
        ("image-shared-slots", 5),
    ];
    assert_eq!(
        classes(&record),
        want.map(|(name, n)| (name.to_string(), n))
    );
    assert!(record.gap_evidence.is_empty());
}

#[test]
fn an_incomplete_sweep_records_no_place() {
    let guest = placed_guest("places-incomplete");
    let record = guest.capture(&mut Scripted {
        sweeps: 0,
        edit: |_, outcome: &mut TraversalOutcome| {
            outcome.counts.marked = 1;
            outcome.places.pool = Ok(ONE_POOL);
            fail_with(outcome, "over-budget");
        },
    });
    assert_eq!(record.outcome.places, SharedPlaces::default());
    assert!(classes(&record).is_empty());
}

/// The guest of [`pooled`], whose kernel says what its pages are.
#[derive(Default)]
struct Marked {
    /// Sweeps so far, and which of them is cut short.
    sweeps: u32,
    cut: u32,
    runs: Option<SharedRuns>,
}

impl TraversalBackend for Marked {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        if plan.at.image != 0 {
            return TraversalOutcome::default();
        }
        self.sweeps += 1;
        let mut probe = pooled(1024, PAGES_1G - 512);
        probe.tick = Duration::from_millis(1);
        if self.sweeps == self.cut {
            probe.steps = 1;
            probe.stop_at = Duration::from_millis(1);
        }
        let mut own = probe.plan(plan.start_slot, plan.end_slot.min(PAGES_1G));
        own.pool = Some(POOL);
        own.list = plan.list;
        let got = drive_sweep(&own, &mut probe, &mut |_| {}).expect("sweep runs");
        self.runs = probe.runs().filter(|_| plan.list);
        got
    }
    fn shared_runs(&mut self) -> Option<SharedRuns> {
        self.runs.take()
    }
    fn page_marks(&mut self, first: u64, out: &mut [u64]) -> bool {
        for (page, mark) in (first..).zip(out) {
            // One free page, one of a process.
            *mark = match page {
                40 => 1 << 10,
                41 => 1 << 12,
                _ => 0,
            };
        }
        true
    }
}

#[test]
fn the_shared_pages_outside_the_pool_have_a_kind() {
    let guest = placed_guest("kinds");
    let kinds = |backend: &mut Marked| {
        let all = classes(&guest.close(backend));
        assert_eq!(all[0].0, "shared-pool-slots");
        let name = |(name, _): &(String, u64)| name.starts_with("shared-") && name != &all[0].0;
        all.iter()
            .filter(|class| name(class))
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut backend = Marked::default();
    let got = kinds(&mut backend);
    let got: Vec<_> = got.iter().map(|(name, n)| (name.as_str(), *n)).collect();
    let want = [
        ("shared-free-slots", 1),
        ("shared-process-slots", 1),
        ("shared-unmarked-slots", 1121),
    ];
    assert_eq!(got, want);
    assert_eq!(backend.sweeps, 2);
    // Without the second list nobody knows, and the pool still stands.
    let mut backend = Marked {
        cut: 2,
        ..Marked::default()
    };
    assert_eq!(kinds(&mut backend), []);
    let mut backend = Marked {
        cut: 2,
        ..Marked::default()
    };
    let why = "direct-map-close: no kinds of pages: pages-not-seen-twice";
    assert_eq!(guest.close(&mut backend).gap_evidence, [why]);
}

#[test]
fn the_opening_point_does_not_look_at_the_kinds() {
    let guest = placed_guest("no-kinds");
    let mut backend = Marked::default();
    let record = guest.capture(&mut backend);
    assert_eq!(backend.sweeps, 1);
    let all = classes(&record);
    let shared = all.iter().filter(|(name, _)| name.starts_with("shared-"));
    assert_eq!(shared.count(), 1, "{all:?}");
    assert_eq!(record.gap_evidence, Vec::<String>::new());
}

/// Its first sweep counts a fully shared pool, then meets an unreadable
/// table; the next ones see the pool of [`pooled`].
#[derive(Default)]
struct FaultsOnce(Vec<TraversalOutcome>);

impl TraversalBackend for FaultsOnce {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        if plan.at.image != 0 {
            return TraversalOutcome::default();
        }
        let mut probe = pooled(256, 1280);
        probe.steps = 200;
        if self.0.is_empty() {
            for slot in PAGES_2M..2 * PAGES_2M {
                probe.tables.map(slot, DmLevel::Pte, false);
            }
            let pmd = probe.tables.at(300 * PAGES_2M, DmLevel::Pmd);
            probe.tables.words.insert(pmd, 0x3000_0000_0000 | TABLE);
        }
        let mut plan = plan.clone();
        plan.at = probe.addresses();
        plan.pool = Some(POOL);
        let got = drive_sweep(&plan, &mut probe, &mut |_| {}).expect("sweep runs");
        self.0.push(got.clone());
        got
    }
}

#[test]
fn a_repeated_sweep_holds_only_the_pool_pages_of_its_last_try() {
    let guest = placed_guest("places-retry");
    guest.write("proc/iomem", "00001000-3fffffff : System RAM\n");
    let mut backend = FaultsOnce::default();
    let record = guest.capture(&mut backend);
    let counted = |shared| {
        Ok(PoolPages {
            shared,
            slots: 1024,
        })
    };
    assert_eq!(backend.0.len(), 2);
    assert!(!backend.0[0].complete);
    assert_eq!(backend.0[0].places.pool, counted(1024));
    assert!(record.outcome.complete);
    assert_eq!(record.outcome.places.pool, counted(612));
    assert_eq!(classes(&record)[0], ("shared-pool-slots".to_string(), 612));
    assert_eq!(
        record.gap_evidence,
        ["direct-map-close: sweep retries: 1 (chunk-read-failed)"]
    );
}

/// The guest of [`pooled`] whose kernel made a second pool, and makes a third
/// one after so many sweeps.
#[derive(Default)]
struct TwoPools {
    ranges: Vec<(u64, u64)>,
    grows_after: Option<usize>,
    runs: Option<SharedRuns>,
}

impl TwoPools {
    fn probe(&self) -> FakeProbe {
        let mut probe = pooled(256, 1280);
        let mut last = POOL.node;
        let mut add = |node: u64, from: u64, to: u64| {
            let at = |word: u64| node - POOL.node + word;
            probe.tables.words.extend([
                (last, node),
                (node, POOL.list),
                (POOL.list + 8, node),
                (at(POOL.start), from * 4096),
                (at(POOL.end), to * 4096),
                (at(POOL.slabs), (to - from) * 2),
            ]);
            last = node;
        };
        add(OTHER_NODE, 2048, 3072);
        if self.grows_after.is_some_and(|n| self.ranges.len() >= n) {
            add(OTHER_NODE + 0x100, 4096, 5120);
        }
        probe
    }
}

impl TraversalBackend for TwoPools {
    fn sweep(&mut self, plan: &SweepPlan, _: &mut dyn FnMut() -> bool) -> TraversalOutcome {
        if plan.at.image != 0 {
            return TraversalOutcome::default();
        }
        let mut probe = self.probe();
        let mut own = probe.plan(plan.start_slot, plan.end_slot.min(PAGES_1G));
        self.ranges.push((own.start_slot, own.end_slot));
        (own.pool, own.list) = (plan.pool, plan.list);
        let got = drive_sweep(&own, &mut probe, &mut |_| {}).expect("sweep runs");
        self.runs = probe.runs().filter(|_| plan.list);
        got
    }
    fn next_pool(&mut self, plan: &SweepPlan, at: PoolAddresses) -> PoolStep {
        step_pool(plan, at, &mut self.probe())
    }
    fn shared_runs(&mut self) -> Option<SharedRuns> {
        self.runs.take()
    }
    fn page_marks(&mut self, _: u64, out: &mut [u64]) -> bool {
        out.fill(1 << 10);
        true
    }
}

#[test]
fn every_pool_of_the_list_is_counted() {
    let guest = placed_guest("places-list");
    let symbols = format!("{SYMBOLS}ffffffff9e000000 d io_tlb_default_mem\n");
    guest.write("proc/kallsyms", &symbols);
    std::fs::create_dir_all(guest.0.join("sys/kernel/btf")).expect("btf dir");
    std::fs::write(guest.0.join("sys/kernel/btf/vmlinux"), pool_btf_of(true)).expect("btf");
    let mut backend = TwoPools::default();
    let record = guest.close(&mut backend);
    let (first, second, all) = ((256, 1280), (2048, 3072), backend.ranges[0]);
    // The kinds take one more sweep.
    let sweeps = [all, first, second, all, first, second, all];
    assert_eq!(backend.ranges, sweeps);
    let pools = PoolPages {
        shared: 612 + 1024,
        slots: 1024 + 1024,
    };
    assert_eq!(record.outcome.places.pool, Ok(pools));
    let outside = all.1 - all.0 - 412 - 512 - pools.shared;
    let free = ("shared-free-slots".to_string(), outside);
    assert!(classes(&record).contains(&free), "{:?}", classes(&record));
    assert_eq!(record.gap_evidence, Vec::<String>::new());
    // A pool that is made before the first count ends is one more; a later one
    // was not there all the time.
    for sweeps in 1..=6 {
        let mut backend = TwoPools {
            grows_after: Some(sweeps),
            ..TwoPools::default()
        };
        let record = guest.close(&mut backend);
        let got = record.outcome.places.pool;
        if sweeps <= 3 {
            let three = PoolPages {
                shared: pools.shared + 1024,
                slots: pools.slots + 1024,
            };
            assert_eq!(got, Ok(three), "{sweeps}");
            continue;
        }
        assert_eq!(got, Err("more-than-one-pool"), "{sweeps}");
        assert_eq!(
            record.gap_evidence,
            ["direct-map-close: no split: more-than-one-pool"]
        );
    }
}

#[test]
fn a_second_pool_is_named_in_the_evidence() {
    let guest = placed_guest("places-two");
    let record = capture_pool(&guest, 1, Err("more-than-one-pool"));
    assert_eq!(
        record.gap_evidence,
        ["direct-map-close: no split: more-than-one-pool"]
    );
}

#[test]
fn dma_pools_that_grow_during_the_sweep_are_not_counted() {
    let guest = placed_guest("places-grow");
    let path = guest.0.join("sys/kernel/debug/dma_pools/pool_size_kernel");
    let record = guest.capture(&mut Scripted {
        sweeps: 0,
        edit: |_, _: &mut TraversalOutcome| std::fs::write(&path, "1048576\n").expect("grows"),
    });
    assert_eq!(record.outcome.places.dma_pool_slots, None);
    assert_eq!(record.outcome.places.image_slots, Some(5));
}
