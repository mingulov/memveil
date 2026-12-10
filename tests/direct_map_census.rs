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
