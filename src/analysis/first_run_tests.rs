// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::model::{
    exposure::{BaselineSample, CoverageSource},
    integrity::Commitment,
    session::SessionExposure,
};

fn site() -> (Report, Session) {
    let source = |name: &str, from, to| CoverageSource {
        source_id: name.into(),
        profile_id: "fixture-1".into(),
        subject_id: if name == "egress-controls" {
            "guest-configuration"
        } else {
            "guest-kernel-memory-management"
        }
        .into(),
        address_namespace: if name == "egress-controls" {
            "not_applicable"
        } else {
            "guest_physical"
        }
        .into(),
        phase: "observed".into(),
        status: "partial".into(),
        reason: "no-safe-source".into(),
        window_start_ns: from,
        window_end_ns: to,
        ..CoverageSource::example()
    };
    let sample = |source: &str, id: &str, from, to, fields: &[(&str, u64)]| BaselineSample {
        source_id: source.into(),
        sample_id: id.into(),
        start_time: from,
        end_time: to,
        scope: "guest-view".into(),
        units: "count".into(),
        atomicity: "interval".into(),
        counts: fields
            .iter()
            .map(|(key, value)| ((*key).into(), *value))
            .collect(),
        ..BaselineSample::example()
    };
    let mut exposure = SessionExposure {
        sources: vec![
            source("egress-controls", 4, 95),
            source("mapping-inventory-scan", 92, 96),
        ],
        samples: vec![
            sample(
                "egress-controls",
                "context-resample-count",
                4,
                94,
                &[
                    ("swap-empty-ticks", 4),
                    ("swap-counter-reads", 4),
                    ("swap-counter-pairs", 3),
                    ("swap-pages-in", 0),
                    ("swap-pages-out", 0),
                    ("missing-dump-ticks", 4),
                    ("missing-hibernation-ticks", 4),
                    ("gap-ticks", 0),
                ],
            ),
            sample(
                "mapping-inventory-scan",
                "mapping-sweep-count",
                92,
                95,
                &[
                    ("mmio-entries", 24),
                    ("mmio-extents-measured", 0),
                    ("mmio-extents-redacted", 24),
                    ("mmio-extents-unqualified", 0),
                    ("dax-entries", 0),
                    ("dax-extents-measured", 0),
                    ("dax-extents-redacted", 0),
                    ("dax-extents-unqualified", 0),
                ],
            ),
        ],
        ..Default::default()
    };
    exposure.sources[0].quality[AGGREGATE].loss = Some(0);
    exposure.samples[0].quality[AGGREGATE].loss = Some(0);
    let mut session = Session {
        session_id: "fixture".into(),
        synthetic: true,
        finalized: true,
        window_start_ns: 1,
        window_end_ns: 100,
        has_integrity: true,
        has_commitment: true,
        commitment: Commitment {
            version: "3".into(),
            ..Commitment::default()
        },
        has_exposure: true,
        exposure: exposure.clone(),
        ..Session::default()
    };
    session.cap_copy_bytes.status = "unavailable".into();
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

fn row<'a>(rows: &'a [AssessmentRow], question: &str) -> &'a AssessmentRow {
    rows.iter().find(|row| row.question == question).unwrap()
}

#[test]
fn quiet_retained_counter_pairs_do_not_enable_dump_or_hibernation() {
    let (rep, session) = site();
    let rows = project(&rep, &session);
    let delta = row(&rows, "swap-counter-delta");
    assert_eq!(delta.outcome, "measured-zero");
    assert_eq!(delta.time_ns, Some((4, 94)));
    assert!(delta.observations.contains(&("swap-counter-pairs", 3)));
    assert!(delta.observations.contains(&("swap-pages-in", 0)));
    assert!(delta.observations.contains(&("swap-pages-out", 0)));
    assert_eq!(row(&rows, "swap-inventory").outcome, "observed");
    for id in ["dump-control", "hibernation-control"] {
        let control = row(&rows, id);
        assert_eq!(control.outcome, "unknown");
        assert_eq!(control.reason, "scheduled-reads-unusable");
        assert_eq!(control.observations, vec![("missing-ticks", 4)]);
    }
}

#[test]
fn remove_one_counter_or_move_the_pair_out_of_window_never_creates_zero() {
    let (rep, session) = site();
    let mut missing = rep.clone();
    missing.exposure.samples[0]
        .counts
        .retain(|(n, _)| n != "swap-pages-out");
    let mut out_of_window = rep.clone();
    out_of_window.exposure.samples[0].end_time = 98;
    let mut ambiguous = rep.clone();
    ambiguous
        .exposure
        .samples
        .push(rep.exposure.samples[0].clone());
    for candidate in [missing, out_of_window, ambiguous] {
        let mut s = session.clone();
        s.exposure = candidate.exposure.clone();
        let rows = project(&candidate, &s);
        let delta = row(&rows, "swap-counter-delta");
        assert_eq!(delta.outcome, "unknown");
        assert!(
            delta
                .observations
                .iter()
                .all(|(key, _)| !matches!(*key, "swap-pages-in" | "swap-pages-out"))
        );
    }
}

#[test]
fn redacted_mmio_retains_labels_but_not_extent_or_access_claim() {
    let (rep, session) = site();
    let rows = project(&rep, &session);
    let mmio = row(&rows, "mmio-extents");
    assert_eq!(mmio.outcome, "unknown");
    assert_eq!(mmio.reason, "extents-redacted");
    assert_eq!(mmio.time_ns, Some((92, 95)));
    assert!(mmio.observations.contains(&("labels", 24)));
    assert!(mmio.observations.contains(&("redacted-extents", 24)));
    assert_eq!(row(&rows, "dax-extents").outcome, "unknown");
}

#[test]
fn existing_policy_and_attestation_do_not_drive_observation_outcomes() {
    let (mut rep, session) = site();
    let observed = project(&rep, &session);
    rep.env.attestation = "independently-asserted-not-projected".into();
    rep.has_policy_results = true;
    rep.policy_overall = "violates".into();
    assert_eq!(project(&rep, &session), observed);
    rep.integrity_status = "legacy_unverified".into();
    assert!(
        project(&rep, &session)
            .iter()
            .all(|r| r.outcome == "unknown")
    );
    assert_eq!(rep.policy_overall, "violates");
}

#[test]
fn unchanged_guest_history_cannot_distinguish_an_unobservable_host_action() {
    let (rep, session) = site();
    let model_action_not_observed_by_guest = [false, true];
    let projected: Vec<_> = model_action_not_observed_by_guest
        .iter()
        .map(|_| project(&rep, &session))
        .collect();
    assert_eq!(projected[0], projected[1]);
    let row = row(&projected[0], "host-access");
    assert_eq!(row.outcome, "unknown");
    assert!(row.observations.is_empty());
}

#[test]
fn aggregate_loss_is_not_a_measured_quiet_pair() {
    let (mut rep, mut session) = site();
    rep.exposure.samples[0].quality[AGGREGATE].loss = Some(2);
    session.exposure = rep.exposure.clone();
    assert_eq!(
        row(&project(&rep, &session), "swap-counter-delta").outcome,
        "unknown"
    );
}
