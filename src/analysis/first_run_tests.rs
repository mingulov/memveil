// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;
use crate::model::{
    exposure::{BaselineSample, CoverageSource},
    metric::Metric,
    session::SessionExposure,
};

fn site() -> (Report, Session) {
    let source = |name: &str, from, to| CoverageSource {
        source_id: name.into(),
        status: "partial".into(),
        reason: "no-safe-source".into(),
        window_start_ns: from,
        window_end_ns: to,
        ..CoverageSource::example()
    };
    let sample = |source: &str, id: &str, from, to, fields: &[(&str, u64)]| BaselineSample {
        source_id: source.into(),
        sample_id: id.into(),
        start_ns: from,
        end_ns: to,
        units: "count".into(),
        counts: fields
            .iter()
            .map(|(key, value)| ((*key).into(), *value))
            .collect(),
        ..BaselineSample::example()
    };
    let mut exposure = SessionExposure {
        sources: vec![
            source("exposure-context", 4, 95),
            source("mapping-inventory", 92, 96),
        ],
        samples: vec![
            sample(
                "exposure-context",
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
                "mapping-inventory",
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
        window_start_ns: 1,
        window_end_ns: 100,
        has_exposure: true,
        exposure: exposure.clone(),
        ..Session::default()
    };
    session.cap_copy_actual.status = "unavailable".into();
    let report = Report {
        session_id: "fixture".into(),
        synthetic: true,
        window_start_ns: 1,
        window_end_ns: 100,
        integrity_status: "verified".into(),
        exposure,
        has_exposure: true,
        ..Report::default()
    };
    (report, session)
}

fn row<'a>(rows: &'a [Row], question: &str) -> &'a Row {
    rows.iter().find(|row| row.question == question).unwrap()
}

/// The swap row after the same edit of both copies.
fn swap_after(edit: impl FnOnce(&mut SessionExposure)) -> Row {
    let (mut rep, mut session) = site();
    edit(&mut session.exposure);
    rep.exposure = session.exposure.clone();
    row(&project(&rep, &session), "swap").clone()
}

fn without(exposure: &mut SessionExposure, keys: &[&str]) {
    let counts = &mut exposure.samples[0].counts;
    counts.retain(|(key, _)| !keys.iter().any(|gone| key.starts_with(gone)));
}

#[test]
fn a_quiet_pair_of_counters_is_a_counted_zero() {
    let swap = swap_after(|_| ());
    assert_eq!(
        (swap.outcome, swap.reason),
        ("observed", "counted-by-the-kernel")
    );
    assert_eq!(
        swap.observations,
        [(SWAP_LISTED, 0), (WRITTEN_PAGES, 0), (READ_PAGES, 0)]
    );
}

#[test]
fn counters_that_do_not_count_never_create_a_zero() {
    type Edit = fn(&mut SessionExposure);
    let cases: [(Edit, &str); 9] = [
        (
            |e| without(e, &["swap-pages-out", "swap-empty"]),
            "no-comparable-counter-pairs",
        ),
        (
            // Each pair was a reset: the recorder writes no pages then.
            |e| {
                without(e, &["swap-pages", "swap-counter-pairs", "swap-empty"]);
                e.samples[0].counts.push(("swap-counter-pairs".into(), 0));
            },
            "no-comparable-counter-pairs",
        ),
        (
            |e| {
                without(e, &["swap-counter-reads", "swap-empty"]);
                e.samples[0].counts.push(("swap-counter-reads".into(), 3));
            },
            "no-comparable-counter-pairs",
        ),
        (|e| without(e, &["swap-"]), "swap-counters-not-read"),
        (
            |e| {
                without(e, &["swap-"]);
                e.sources[0].platform_cell = "sev-snp".into();
            },
            NOT_COUNTED_HERE,
        ),
        (
            |e| e.samples[0].quality[AGGREGATE].loss = Some(2),
            "swap-readings-lost",
        ),
        (
            |e| e.sources[0].quality[AGGREGATE].loss = None,
            "swap-readings-lost",
        ),
        (|e| e.samples[0].end_ns = 98, "sample-unverified"),
        (|e| e.samples.push(e.samples[0].clone()), "ambiguous-sample"),
    ];
    for (edit, why) in cases {
        let swap = swap_after(edit);
        assert_eq!((swap.outcome, swap.reason), ("unknown", why));
        assert_eq!(swap.observations, [], "{why}");
    }
}

#[test]
fn an_empty_list_of_swap_areas_needs_no_counters() {
    let swap = swap_after(|e| without(e, &["swap-counter", "swap-pages"]));
    assert_eq!((swap.outcome, swap.reason), ("observed", NO_SWAP_AREA));
    assert_eq!(swap.observations, [(SWAP_LISTED, 0)]);
    // Not when a reading of the list is missing, or an area was there.
    for (key, listed) in [("missing-swap-ticks", None), ("swap-facts", Some(1))] {
        let swap = swap_after(|e| {
            without(e, &["swap-counter", "swap-pages"]);
            e.samples[0].counts.push((key.into(), 1));
        });
        assert_eq!(swap.reason, "swap-counters-not-read");
        let seen = swap.observations.first().map(|(_, n)| *n);
        assert_eq!(seen, listed, "{key}");
    }
}

#[test]
fn device_memory_that_the_kernel_hides_needs_root() {
    let (mut rep, mut session) = site();
    let source = &mut session.exposure.sources[1];
    source.reason = "access-denied".into();
    let sample = session.exposure.samples.iter_mut();
    let sample = sample.filter(|s| s.source_id == "mapping-inventory");
    for sample in sample {
        sample.counts.retain(|(key, _)| !key.contains("-extents-"));
    }
    rep.exposure = session.exposure.clone();
    let mmio = row(&project(&rep, &session), "mmio-extents").clone();
    assert_eq!((mmio.outcome, mmio.reason), ("unknown", "needs-root"));
    // Another failure is not a matter of rights.
    session.exposure.sources[1].reason = "source-error".into();
    rep.exposure = session.exposure.clone();
    let rows = project(&rep, &session);
    assert_eq!(
        row(&rows, "mmio-extents").reason,
        "extent-breakdown-unavailable"
    );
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
}

#[test]
fn no_mmio_label_is_zero_only_after_a_whole_sweep() {
    let mmio = |whole: bool| {
        let (mut rep, mut session) = site();
        for sample in &mut rep.exposure.samples {
            for (key, n) in &mut sample.counts {
                if key.starts_with("mmio-") {
                    *n = 0;
                }
            }
            if !whole && sample.sample_id == "mapping-sweep-count" {
                sample.quality[DETAIL].loss = Some(1);
            }
        }
        session.exposure = rep.exposure.clone();
        row(&project(&rep, &session), "mmio-extents").clone()
    };
    let got = mmio(true);
    assert_eq!(
        (got.outcome, got.reason),
        ("measured-zero", "no-range-with-a-known-label")
    );
    assert_eq!(got.observations, [("labels", 0)]);
    let got = mmio(false);
    assert_eq!(
        (got.outcome, got.reason),
        ("unknown", "no-retained-labels-not-absence")
    );
}

#[test]
fn unverified_events_leave_every_outcome_unknown() {
    let (mut rep, session) = site();
    rep.integrity_status = "unverified".into();
    assert!(
        project(&rep, &session)
            .iter()
            .all(|r| r.outcome == "unknown")
    );
}

fn with_block(facts: &[&str], counts: &[(&str, u64)]) -> Row {
    with_block_of(facts, counts, true)
}

fn with_block_of(facts: &[&str], counts: &[(&str, u64)], cipher_read: bool) -> Row {
    let (mut rep, mut session) = site();
    let mut sample = session.exposure.samples[0].clone();
    sample.sample_id = "block-stack-count".into();
    sample.end_ns = sample.start_ns;
    sample.counts = counts.iter().map(|(k, n)| ((*k).into(), *n)).collect();
    for key in ["block-null-cipher", "block-cipher-unread"] {
        if cipher_read && !counts.iter().any(|(k, _)| *k == key) {
            sample.counts.push((key.into(), 0));
        }
    }
    session.exposure.samples.push(sample);
    rep.exposure = session.exposure.clone();
    for kind in facts {
        let mut fact =
            crate::model::exposure::ExposureFact::example("block-stack-0", "exposure-context", 0);
        fact.caller_class = "block-scanner".into();
        fact.kind = (*kind).into();
        rep.exposure_facts.push(fact);
    }
    row(&project(&rep, &session), "block-io-protection").clone()
}

#[test]
fn block_row_names_every_open_and_unknown_path() {
    let r = with_block(
        &[
            "block-root-plain-ext4-nvme0n1p1",
            "block-data-crypt-xfs-dm-0",
            "block-data-nullcipher-xfs-dm-1",
            "block-data-cipherunread-xfs-dm-2",
            "block-data-unknown_backing_unresolved-zfs-none",
            "served-data-host-virtiofs",
            "served-data-network-nfs4",
        ],
        &[
            ("block-plain", 1),
            ("block-crypt", 1),
            ("block-null-cipher", 1),
            ("block-cipher-unread", 1),
            ("block-unknown", 1),
            ("served-host", 1),
            ("served-network", 1),
            ("served-program", 1),
        ],
    );
    assert_eq!(
        (r.outcome, r.reason),
        ("observed", "block-path-without-dm-crypt")
    );
    let devices = r.devices.expect("devices");
    let shown: Vec<_> = devices
        .iter()
        .map(|d| (d.device.as_str(), d.protection, d.reason.as_deref()))
        .collect();
    assert_eq!(
        shown,
        [
            ("nvme0n1p1", "no-dm-crypt", None),
            ("dm-0", "dm-crypt", None),
            ("dm-1", "null-cipher", None),
            ("dm-2", "cipher-not-read", None),
            ("none", "unknown", Some("backing-unresolved")),
        ]
    );
    let served: Vec<_> = r.served.iter().map(|s| (s.by, &s.fstype[..])).collect();
    assert_eq!(
        served,
        [
            ("served-by-the-host", "virtiofs"),
            ("over-the-network", "nfs4")
        ]
    );
    // Every one is counted and named.
    assert!(
        r.observations
            .iter()
            .all(|(k, n)| *k != "not-named" && *n == 1)
    );
}

/// MemVeil 0.6.0 wrote these six counts and did not look at the cipher.
#[test]
fn block_row_of_an_older_recording_claims_no_cipher() {
    let old = |plain, crypt| {
        with_block_of(
            &["block-root-crypt-ext4-dm-0", "block-swap-crypt-swap-dm-1"],
            &[
                ("block-plain", plain),
                ("block-crypt", crypt),
                ("block-unknown", 0),
                ("block-file-backed", 0),
                ("block-not-listed", 0),
                ("block-tables-unread", 0),
            ],
            false,
        )
    };
    let r = old(0, 2);
    assert_eq!(r.reason, "dm-crypt-with-a-cipher-not-read");
    assert_eq!(
        r.observations,
        [("no-dm-crypt", 0), (CIPHER_NOT_READ, 2), ("unknown", 0)]
    );
    let devices = r.devices.expect("named");
    assert_eq!(devices.len(), 2);
    assert!(devices.iter().all(|d| d.protection == CIPHER_NOT_READ));
    assert_eq!(old(1, 2).reason, "block-path-without-dm-crypt");
}

#[test]
fn block_row_never_turns_a_gap_into_encrypted() {
    let reason = |counts: &[(&str, u64)]| {
        let r = with_block(&[], counts);
        (r.outcome, r.reason)
    };
    assert_eq!(
        reason(&[("block-crypt", 1)]),
        ("observed", "dm-crypt-on-every-listed-path")
    );
    assert_eq!(
        reason(&[("block-crypt", 1), ("block-null-cipher", 1)]),
        ("observed", "dm-crypt-with-a-null-cipher")
    );
    assert_eq!(
        reason(&[("block-crypt", 1), ("block-cipher-unread", 1)]),
        ("observed", "dm-crypt-on-some-paths-others-unresolved")
    );
    assert_eq!(
        reason(&[("block-cipher-unread", 1)]),
        ("observed", "dm-crypt-with-a-cipher-not-read")
    );
    for (gap, alone) in [
        ("block-unknown", "block-path-not-followed"),
        ("block-not-listed", "block-stack-unreadable"),
        ("block-tables-unread", "block-stack-unreadable"),
    ] {
        assert_eq!(
            reason(&[("block-crypt", 1), (gap, 1)]),
            ("observed", "dm-crypt-on-some-paths-others-unresolved")
        );
        assert_eq!(reason(&[(gap, 1)]), ("unknown", alone));
    }
    assert_eq!(
        reason(&[("block-plain", 0)]),
        ("unknown", "no-block-device-mounted-in-this-view")
    );
    // A capture without the reading says so.
    let (rep, session) = site();
    let rows = project(&rep, &session);
    assert_eq!(
        row(&rows, "block-io-protection").reason,
        "sample-not-recorded"
    );
    let network = row(&rows, "network-io-protection");
    assert_eq!(network.outcome, "unknown");
    assert_eq!(network.observations, []);
    // Facts missing from the report are counted, not hidden.
    let r = with_block(&[], &[("block-plain", 2)]);
    assert!(r.observations.contains(&("not-named", 2)));
}

#[test]
fn pool_row_says_in_use_next_to_total() {
    let (mut rep, session) = site();
    let gauge = |name: &str, value| Metric {
        name: name.into(),
        has_pool_id: true,
        pool_id: "swiotlb-default".into(),
        has_value: true,
        value,
        unit: "bytes".into(),
        measurement: "observed".into(),
        has_aggregation: true,
        aggregation: "gauge".into(),
        ..Metric::default()
    };
    rep.metrics = vec![
        gauge("pool_used_bytes", 8 << 20),
        gauge("pool_capacity_bytes", 256 << 20),
    ];
    let rows = project(&rep, &session);
    assert_eq!(
        row(&rows, "pool-occupancy").observations,
        vec![("in-use-bytes", 8 << 20), ("pool-total-bytes", 256 << 20)]
    );
    // A missing total is absent, not zero.
    for total in [None, Some("swiotlb-other")] {
        let mut other = rep.clone();
        match total {
            None => other.metrics[1].has_value = false,
            Some(pool) => other.metrics[1].pool_id = pool.into(),
        }
        let rows = project(&other, &session);
        assert_eq!(
            row(&rows, "pool-occupancy").observations,
            vec![("in-use-bytes", 8 << 20)]
        );
    }
}
