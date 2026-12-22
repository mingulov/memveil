// SPDX-License-Identifier: GPL-3.0-or-later
//! Object-lifetimes resolver tests: identity-contract pins.
//!
//! Each test drives the real resolver over synthetic observations:
//! reused address ⇒ new generation, aliased
//! re-store ⇒ one chain, capture-end ≠ teardown, failed restore
//! ⇒ quarantined/unknown, journal-only ⇒ no private/shared state,
//! plus the exact-join controls (singleton link, contradiction
//! quarantine, ambiguous unlink, window drop, validity).

use memveil::capture::lifetime_resolver::{
    CensusWindow, JournalCorroboration, LifetimeObservation, ResolverInput, resolve_lifetimes,
};

#[allow(clippy::too_many_arguments)]
fn obs(
    token: u64,
    generation: u64,
    seq: u64,
    transition: u16,
    direction: u16,
    entry_ns: u64,
    exit_ns: u64,
    native_result: i32,
) -> LifetimeObservation {
    LifetimeObservation {
        epoch: 7,
        direction,
        pages: 4,
        entry_ns,
        exit_ns,
        native_result,
        token,
        generation,
        transition,
        seq,
        // The default ordinal mirrors the wire sequence;
        // cross-CPU cases override it explicitly.
        ordinal: seq,
        start_page: 0x47000,
    }
}

fn jr(
    direction: u16,
    entry_ns: u64,
    exit_ns: u64,
    native_result: i32,
    n: u64,
) -> JournalCorroboration {
    JournalCorroboration {
        epoch: 7,
        direction,
        pages: 4,
        entry_ns,
        exit_ns,
        native_result,
        evidence_id: format!("jr-{n}-0-{n}"),
    }
}

fn input(
    observations: Vec<LifetimeObservation>,
    journal: Vec<JournalCorroboration>,
) -> ResolverInput {
    ResolverInput {
        observations,
        journal,
        window_start_ns: 50,
        window_end_ns: 1000,
        transport_loss: false,
        census_windows: Vec::new(),
        enc_delta: None,
    }
}

fn window(start_ns: u64, end_ns: u64, evidence_id: &str) -> CensusWindow {
    CensusWindow {
        start_ns,
        end_ns,
        evidence_id: evidence_id.to_string(),
    }
}

fn line<'a>(
    out: &'a memveil::capture::lifetime_resolver::ResolvedLifetimes,
    token: &str,
    generation: u64,
) -> &'a memveil::model::exposure::ExposureObject {
    out.objects
        .iter()
        .find(|o| o.object_token == token && o.generation == generation)
        .unwrap_or_else(|| panic!("missing line {token}#{generation}"))
}

#[test]
fn reuse_mints_new_generation() {
    let out = resolve_lifetimes(&input(
        vec![
            obs(7, 1, 0, 1, 1, 100, 150, 0),
            obs(7, 1, 1, 3, 2, 200, 260, 0),
            obs(7, 2, 2, 1, 1, 300, 350, 0),
        ],
        vec![
            jr(1, 105, 145, 0, 1),
            jr(2, 205, 255, 0, 2),
            jr(1, 305, 345, 0, 3),
        ],
    ));
    assert_eq!(out.objects.len(), 2);
    let old = line(&out, "lt-7", 1);
    assert_eq!(old.lifecycle_status, "released");
    assert_eq!(old.state, "steady");
    assert!(old.expected_boundary.is_none());
    let new = line(&out, "lt-7", 2);
    assert_eq!(new.lifecycle_status, "created");
    assert_eq!(new.state, "restore-pending");
    assert_eq!(out.facts.len(), 3);
    assert_eq!(out.dropped_out_of_window, 0);
}

#[test]
fn alias_restore_stays_one_chain() {
    let out = resolve_lifetimes(&input(
        vec![
            obs(9, 1, 0, 2, 1, 100, 150, 0),
            obs(9, 1, 1, 2, 1, 200, 250, 0),
        ],
        vec![jr(1, 105, 145, 0, 5), jr(1, 205, 245, 0, 6)],
    ));
    assert_eq!(out.objects.len(), 1);
    let only = line(&out, "lt-9", 1);
    assert_eq!(only.lifecycle_status, "live");
    assert_eq!(only.state_evidence.len(), 4);
    assert_eq!(out.facts.len(), 2);
}

#[test]
fn capture_end_keeps_open_lines() {
    let out = resolve_lifetimes(&input(vec![obs(3, 1, 0, 1, 1, 100, 150, 0)], vec![]));
    assert_eq!(out.objects.len(), 1);
    let only = line(&out, "lt-3", 1);
    assert_ne!(only.lifecycle_status, "released");
    assert_eq!(only.lifecycle_status, "created");
    assert_eq!(only.state, "restore-pending");
    assert!(only.expected_boundary.is_some());
}

#[test]
fn failed_restore_quarantines() {
    let out = resolve_lifetimes(&input(
        vec![
            obs(5, 1, 0, 1, 1, 100, 150, 0),
            obs(5, 1, 1, 4, 2, 200, 260, -5),
        ],
        vec![jr(1, 105, 145, 0, 8), jr(2, 205, 255, -5, 9)],
    ));
    let only = line(&out, "lt-5", 1);
    assert_eq!(only.lifecycle_status, "quarantined");
    assert_eq!(only.state, "restore-failed");
    assert!(only.uncertainty.loss_unknown);
    assert!(!only.uncertainty.events_missed);
}

#[test]
fn journal_only_yields_no_objects() {
    let out = resolve_lifetimes(&input(vec![], vec![jr(1, 105, 145, 0, 11)]));
    assert!(out.objects.is_empty());
    assert!(out.facts.is_empty());
}

#[test]
fn singleton_join_links_journal_evidence() {
    let out = resolve_lifetimes(&input(
        vec![obs(7, 1, 0, 1, 1, 100, 150, 0)],
        vec![jr(1, 105, 145, 0, 1)],
    ));
    let only = line(&out, "lt-7", 1);
    assert!(only.state_evidence.contains(&"lt-7-1-0".to_string()));
    assert!(only.state_evidence.contains(&"jr-1-0-1".to_string()));
}

#[test]
fn contradicting_result_quarantines() {
    // Unique key but disagreeing native results: failure evidence,
    // never a proved transition.
    let out = resolve_lifetimes(&input(
        vec![obs(7, 1, 0, 2, 1, 100, 150, 0)],
        vec![jr(1, 105, 145, -5, 1)],
    ));
    let only = line(&out, "lt-7", 1);
    assert_eq!(only.lifecycle_status, "quarantined");
    assert!(!only.state_evidence.iter().any(|e| e.starts_with("jr-")));
}

#[test]
fn ambiguous_keys_stay_unlinked() {
    // Two identical journal rows overlap one observation: no link,
    // wire-derived status kept, no invented attribution.
    let out = resolve_lifetimes(&input(
        vec![obs(7, 1, 0, 2, 1, 100, 150, 0)],
        vec![jr(1, 105, 145, 0, 1), jr(1, 110, 140, 0, 2)],
    ));
    let only = line(&out, "lt-7", 1);
    assert_eq!(only.lifecycle_status, "live");
    assert!(!only.state_evidence.iter().any(|e| e.starts_with("jr-")));
}

#[test]
fn out_of_window_observations_drop_counted() {
    let out = resolve_lifetimes(&input(vec![obs(7, 1, 0, 1, 1, 10, 20, 0)], vec![]));
    assert!(out.objects.is_empty());
    assert_eq!(out.dropped_out_of_window, 1);
}

#[test]
fn emitted_records_validate() {
    let out = resolve_lifetimes(&input(
        vec![
            obs(7, 1, 0, 1, 1, 100, 150, 0),
            obs(7, 1, 1, 3, 2, 200, 260, 0),
        ],
        vec![jr(1, 105, 145, 0, 1), jr(2, 205, 255, 0, 2)],
    ));
    for object in &out.objects {
        object.validate().expect("object validates");
    }
    for fact in &out.facts {
        fact.validate().expect("fact validates");
    }
}

#[test]
fn census_containment_cites_sample_windows() {
    // Interval fallback: an object span inside a census sample
    // window cites that sample; a span no sample contains cites
    // nothing. Containment is temporal co-location only, never
    // observation proof.
    let mut with_census = input(
        vec![
            obs(7, 1, 0, 1, 1, 100, 150, 0),
            obs(7, 1, 1, 2, 1, 200, 250, 0),
            obs(8, 1, 2, 2, 1, 112, 115, 0),
        ],
        vec![],
    );
    with_census.census_windows = vec![
        window(50, 1000, "census-sweep-bytes"),
        window(110, 120, "direct-map-baseline"),
    ];
    let out = resolve_lifetimes(&with_census);
    let wide = line(&out, "lt-7", 1);
    assert!(
        wide.state_evidence
            .contains(&"census-sweep-bytes".to_string()),
        "wide span cites the covering sweep: {:?}",
        wide.state_evidence
    );
    assert!(
        !wide
            .state_evidence
            .contains(&"direct-map-baseline".to_string()),
        "wide span escapes the narrow sweep: {:?}",
        wide.state_evidence
    );
    let narrow = line(&out, "lt-8", 1);
    assert!(
        narrow
            .state_evidence
            .contains(&"direct-map-baseline".to_string()),
        "narrow span cites the containing sweep: {:?}",
        narrow.state_evidence
    );
    for object in &out.objects {
        object.validate().expect("cited object validates");
    }
}

#[test]
fn crosscheck_consistent_when_signs_oppose() {
    // Shares clear enc markings, restores set them: net shares
    // and the enc delta carry opposite signs when both sides
    // agree, and a quiet window agrees on zero.
    let mut shares = input(
        vec![
            obs(7, 1, 0, 1, 1, 100, 150, 0),
            obs(7, 1, 1, 2, 1, 200, 250, 0),
        ],
        vec![],
    );
    shares.enc_delta = Some(-50);
    assert_eq!(resolve_lifetimes(&shares).crosscheck, "consistent");
    let mut quiet = input(vec![], vec![]);
    quiet.enc_delta = Some(0);
    assert_eq!(resolve_lifetimes(&quiet).crosscheck, "consistent");
}

#[test]
fn crosscheck_diverged_when_signs_agree() {
    // Same nonzero sign on both sides is failure evidence,
    // never a proved transition; census motion with no
    // lifetimes evidence diverges too.
    let mut shares = input(vec![obs(7, 1, 0, 1, 1, 100, 150, 0)], vec![]);
    shares.enc_delta = Some(50);
    assert_eq!(resolve_lifetimes(&shares).crosscheck, "diverged");
    let mut silent = input(vec![], vec![]);
    silent.enc_delta = Some(5);
    assert_eq!(resolve_lifetimes(&silent).crosscheck, "diverged");
}

#[test]
fn crosscheck_unknown_without_delta() {
    // No enc delta (incomplete census sides): unknown, never a
    // forced verdict in either direction.
    let mut shares = input(vec![obs(7, 1, 0, 1, 1, 100, 150, 0)], vec![]);
    shares.enc_delta = None;
    assert_eq!(resolve_lifetimes(&shares).crosscheck, "unknown");
}

#[test]
fn reresolve_preserves_facts_and_objects_modulo_refs() {
    // Census inputs only add containment references: facts stay
    // byte-identical and objects differ solely by cited samples,
    // so close-time facts survive assembly-time reconciliation.
    let base = input(
        vec![
            obs(7, 1, 0, 1, 1, 100, 150, 0),
            obs(7, 1, 1, 3, 2, 200, 260, 0),
        ],
        vec![jr(1, 105, 145, 0, 1), jr(2, 205, 255, 0, 2)],
    );
    let plain = resolve_lifetimes(&base);
    let mut enriched = base.clone();
    enriched.census_windows = vec![window(50, 1000, "census-sweep-bytes")];
    enriched.enc_delta = Some(0);
    let with_census = resolve_lifetimes(&enriched);
    assert_eq!(with_census.facts, plain.facts);
    assert_eq!(with_census.objects.len(), plain.objects.len());
    for (fresh, old) in with_census.objects.iter().zip(plain.objects.iter()) {
        assert_eq!(fresh.object_token, old.object_token);
        assert_eq!(fresh.generation, old.generation);
        assert_eq!(fresh.lifecycle_status, old.lifecycle_status);
        assert_eq!(fresh.state, old.state);
        for handle in &old.state_evidence {
            assert!(
                fresh.state_evidence.contains(handle),
                "census keeps prior evidence: {handle}"
            );
        }
        assert!(
            fresh
                .state_evidence
                .contains(&"census-sweep-bytes".to_string()),
            "census adds its reference: {:?}",
            fresh.state_evidence
        );
    }
}
