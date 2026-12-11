// SPDX-License-Identifier: GPL-3.0-or-later
//! Direct-map census contracts: owned deltas, late-attach baseline,
//! denied/partial unknowns. Initial failing tests: the producer
//! module does not exist yet, so this suite fails to build (a
//! missing module fails the build, by design).

use memveil::capture::direct_map::{
    ClassCounts, SweepPlan, TRAVERSAL_CHUNK_SLOTS, TRAVERSAL_CLASSES, TRAVERSAL_MAX_CALLS,
    TRAVERSAL_MAX_SLOTS, TRAVERSAL_NAMESPACE, TRAVERSAL_PHASE, TRAVERSAL_SCOPE,
    TRAVERSAL_SOURCE_ID, TRAVERSAL_SUBJECT_ID, TRAVERSAL_UNIT, TraversalBackend, TraversalGap,
    TraversalOutcome, build_traversal_coverage, build_traversal_sample, plan_traversal,
    reconcile_traversals,
};

fn counts(v4k: u64, v2m: u64, v1g: u64, unmapped: u64, enc: u64) -> ClassCounts {
    ClassCounts {
        slots_4k: v4k,
        leaves_2m: v2m,
        leaves_1g: v1g,
        unmapped,
        enc_marked: enc,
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
    let coverage = build_traversal_coverage(&partial, "prof-1", "ordinary-linux", "ev-1");
    assert_eq!(coverage.source_id, "direct-map-census");
    assert_eq!(coverage.phase, "observed");
    assert_eq!(coverage.status, "partial");
    assert_eq!(coverage.reason, "quarantined");
    assert_eq!(coverage.window_start_ns, 1_000);
    assert_eq!(coverage.window_end_ns, 2_000);
    let sample = build_traversal_sample(&partial, "ev-1");
    assert_eq!(sample.source_id, "direct-map-census");
    // Exact over visited slots: 4k + 2m * 512 + 1g * 262144 + unmapped.
    let slots = sample
        .counts
        .iter()
        .find(|(n, _)| n == "direct-4k-slots")
        .expect("4k")
        .1
        + sample
            .counts
            .iter()
            .find(|(n, _)| n == "direct-2m-leaves")
            .expect("2m")
            .1
            * 512
        + sample
            .counts
            .iter()
            .find(|(n, _)| n == "direct-1g-leaves")
            .expect("1g")
            .1
            * 262_144
        + sample
            .counts
            .iter()
            .find(|(n, _)| n == "direct-unmapped-slots")
            .expect("unmapped")
            .1;
    assert_eq!(slots, 1_000_000);
    assert_eq!(sample.visited, 1_310_720);
    assert_eq!(sample.returned, 1_000_000);
}

#[test]
fn denied_traversal_omits_unknowns_never_zeroes() {
    // A denied traversal (kallsyms unreadable here) yields an
    // unavailable row with the denial reason and no valued
    // classes: unknown is never zero.
    let coverage = build_traversal_coverage(
        &TraversalOutcome::refused("access-denied", 1_000, 2_000),
        "prof-1",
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
    // Ranges past the visited cap sweep up to the cap and record
    // the remainder as an explicit quarantined gap: counts stay
    // exact over visited slots.
    assert_eq!(TRAVERSAL_CHUNK_SLOTS, 4096);
    assert_eq!(TRAVERSAL_MAX_CALLS, 2048);
    assert_eq!(TRAVERSAL_MAX_SLOTS, 8_388_608);
    assert_eq!(
        TRAVERSAL_MAX_SLOTS,
        TRAVERSAL_MAX_CALLS * TRAVERSAL_CHUNK_SLOTS
    );
    let plan = plan_traversal(0, TRAVERSAL_MAX_SLOTS + 4096).expect("plan");
    assert_eq!(plan.end_slot, TRAVERSAL_MAX_SLOTS + 262_144);
    assert_eq!(plan.end_slot % 262_144, 0);
    assert!(plan.capped);
}

#[test]
fn plan_aligns_range_to_pud_and_chunks() {
    // Range ends round up to PUD alignment and chunks divide the
    // span, so 2M leaves never straddle a call boundary and 1G
    // leaves count on the PUD-aligned sighting only.
    let plan = plan_traversal(0, 1_310_720).expect("plan");
    assert_eq!(plan.start_slot, 0);
    assert!(plan.end_slot >= 1_310_720);
    assert_eq!(plan.end_slot % 262_144, 0);
    assert_eq!((plan.end_slot - plan.start_slot) % TRAVERSAL_CHUNK_SLOTS, 0);
    assert_eq!(
        plan.calls,
        (plan.end_slot - plan.start_slot) / TRAVERSAL_CHUNK_SLOTS
    );
}

struct FixtureBackend {
    outcome: TraversalOutcome,
    calls: u64,
}

impl TraversalBackend for FixtureBackend {
    fn sweep(&mut self, plan: &SweepPlan) -> TraversalOutcome {
        self.calls += plan.calls;
        self.outcome.clone()
    }
}

#[test]
fn backend_drives_planned_chunks() {
    let plan = plan_traversal(0, 1_310_720).expect("plan");
    let mut backend = FixtureBackend {
        outcome: outcome_at(counts(1, 2, 3, 4, 5), 1_000, 2_000),
        calls: 0,
    };
    let got = backend.sweep(&plan);
    assert_eq!(backend.calls, plan.calls);
    assert_eq!(got.counts.slots_4k, 1);
}

#[test]
fn traversal_persists_no_addresses() {
    // Symbol addresses resolve transiently for the probe config
    // only: stored outcomes, coverages, and samples carry
    // counts, never addresses.
    let resolved = outcome_at(counts(18_906, 2_011, 0, 262_182, 0), 1_000, 2_000);
    let rendered = format!(
        "{resolved:?} {:?} {:?}",
        build_traversal_coverage(&resolved, "prof-1", "ordinary-linux", "ev-1"),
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
fn recorded_owned_cycle_reconciles_exact() {
    // Independent replay check: the recorded owned-cycle capture replays
    // through the reader, and its baseline/close samples
    // reconcile to exact per-class zeros (the ordinary
    // set_memory cycle moves nothing; KFENCE was isolated
    // for this row).
    use memveil::model::session::parse_session;
    let bytes = std::fs::read("tests/fixtures/reader/census-directmap-040-a/session.json")
        .expect("fixture reads");
    let session = parse_session(&bytes).expect("recorded session parses");
    assert!(session.has_exposure);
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
    // The reconcile over the recorded numbers nets nothing.
    let outcome = |sample: &memveil::model::exposure::BaselineSample| {
        let mut counts = ClassCounts {
            slots_4k: 0,
            leaves_2m: 0,
            leaves_1g: 0,
            unmapped: 0,
            enc_marked: 0,
        };
        for (name, value) in &sample.counts {
            match name.as_str() {
                "direct-4k-slots" => counts.slots_4k = *value,
                "direct-2m-leaves" => counts.leaves_2m = *value,
                "direct-1g-leaves" => counts.leaves_1g = *value,
                "direct-unmapped-slots" => counts.unmapped = *value,
                "direct-enc-marked-slots" => counts.enc_marked = *value,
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
        }
    };
    let deltas = reconcile_traversals(&outcome(baseline), &outcome(close), "ev-a", "ev-b");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "compatible", "{}", delta.class_id);
        assert_eq!(delta.delta, Some(0), "{}", delta.class_id);
    }
}

#[test]
fn recorded_denied_rows_stay_unavailable() {
    // Independent replay check: the recorded kptr-denied capture replays
    // with both traversal rows unavailable for access-denied
    // and empty samples (unknown, never zero) beside a
    // usable sweep row.
    use memveil::model::session::parse_session;
    let bytes =
        std::fs::read("tests/fixtures/reader/census-denied-040-a/session.json").expect("reads");
    let session = parse_session(&bytes).expect("recorded session parses");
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
    // Production entry point: the report path reconciles the recorded
    // baseline/close pair bound to one comparable scan scope. Fails
    // while no report-level reconcile exists (the replay test above
    // calls the kernel directly instead).
    use memveil::capture::direct_map::reconcile_report_samples;
    use memveil::model::session::parse_session;
    let bytes = std::fs::read("tests/fixtures/reader/census-directmap-040-a/session.json")
        .expect("fixture reads");
    let session = parse_session(&bytes).expect("recorded session parses");
    let deltas = reconcile_report_samples(&session.session_id, &session.exposure)
        .expect("recorded pair reconciles through the report entry point");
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
    use memveil::model::session::parse_session;
    let bytes =
        std::fs::read("tests/fixtures/reader/census-denied-040-a/session.json").expect("reads");
    let session = parse_session(&bytes).expect("recorded session parses");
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
    baseline_cov.profile_id = "prof-1".to_string();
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
fn report_reconcile_refuses_profile_mismatch() {
    // Profiles that differ are never netted: every class refuses
    // profile-mismatch through the report entry point. Fails while
    // no report-level reconcile exists.
    use memveil::capture::direct_map::reconcile_report_samples;
    let mut exposure = report_pair_exposure();
    exposure.sources[1].profile_id = "prof-2".to_string();
    let deltas =
        reconcile_report_samples("session-1", &exposure).expect("mismatch still rows every class");
    assert_eq!(deltas.len(), 5);
    for delta in &deltas {
        assert_eq!(delta.compatibility, "incompatible", "{}", delta.class_id);
        assert_eq!(delta.reason, "profile-mismatch", "{}", delta.class_id);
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
fn recorded_pair_reconcile_renders_in_text_report() {
    // Production report path end to end: the recorded pair's exact
    // deltas render in the text report. Fails while the renderer
    // emits samples only.
    use memveil::model::report::Report;
    use memveil::model::session::parse_session;
    use memveil::render::render_text;
    let bytes = std::fs::read("tests/fixtures/reader/census-directmap-040-a/session.json")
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
    use memveil::model::session::parse_session;
    use memveil::render::render_text;
    let bytes =
        std::fs::read("tests/fixtures/reader/census-denied-040-a/session.json").expect("reads");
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
        fn restore(&mut self, _snapshot: &[u64; 6]) -> bool {
            self.writes += 1;
            false
        }
    }
    struct ExactStore {
        held: [u64; 6],
    }
    impl CounterRestore for ExactStore {
        fn restore(&mut self, snapshot: &[u64; 6]) -> bool {
            self.held = *snapshot;
            true
        }
    }
    let mut failing = FailingStore { writes: 0 };
    assert_eq!(
        rollback_traversal_counters(&mut failing, &[1, 2, 3, 4, 5, 6]),
        Err("counter-restore-refused")
    );
    assert_eq!(failing.writes, 1);
    let mut exact = ExactStore { held: [0; 6] };
    assert_eq!(
        rollback_traversal_counters(&mut exact, &[1, 2, 3, 4, 5, 6]),
        Ok(())
    );
    assert_eq!(exact.held, [1, 2, 3, 4, 5, 6]);
}

#[test]
fn gap_evidence_lines_carry_sizes_without_slot_endpoints() {
    // Gap diagnostics persist sizes and reasons only: absolute slot
    // endpoints (guest frame numbers) never persist. Fails while
    // no size-only gap line exists.
    use memveil::capture::direct_map::{chunk_fault_note, gap_evidence_line};
    assert_eq!(
        gap_evidence_line(4096, "over-budget"),
        "direct-map-census: gap 4096 slots (over-budget)"
    );
    assert_eq!(
        chunk_fault_note(4096, 0xFFFF_FFFF),
        "direct-map-census: chunk 4096 slots faulted (return 0xffffffff)"
    );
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
        calls: 0,
    };
    let mut clock = ScriptedClock {
        next: vec![1_000, 9_000],
    };
    let (record, _) = capture_traversal(
        &reader,
        &mut backend,
        "prof-1",
        "ordinary-linux",
        "direct-map-baseline",
        &mut clock,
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
    let coverage = build_traversal_coverage(&at, "prof-1", "ordinary-linux", "ev-9");
    assert_eq!(coverage.source_id, "direct-map-census");
    assert_eq!(coverage.subject_id, "guest-direct-map");
    assert_eq!(coverage.address_namespace, "guest_physical");
    assert_eq!(coverage.profile_id, "prof-1");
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
