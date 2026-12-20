// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline exposure comparison: per-metric compatibility plus exact deltas.
//!
//! The comparator resolves through the wired library. Each test mirrors one
//! golden fixture under tests/exposure/fixtures/compare/ and
//! names its case id; the Python golden suite checks that
//! coupling so the two sides cannot drift apart.

use memveil::analysis::exposure_compare::{Capture, Comparison, Metric, Quality, compare_captures};

fn metric(
    id: &str,
    value: Option<u64>,
    reason: Option<&str>,
    unit: &str,
    scope: &str,
    source: &str,
    census_derived: bool,
) -> Metric {
    Metric {
        metric_id: id.to_string(),
        value,
        value_reason: reason.map(str::to_string),
        unit: unit.to_string(),
        scope: scope.to_string(),
        source_id: source.to_string(),
        census_derived,
    }
}

#[allow(clippy::too_many_arguments)]
fn capture(
    evidence: &str,
    workload: &str,
    epoch: u64,
    cell: &str,
    meanings: Vec<(&str, &str)>,
    start: u64,
    end: u64,
    clock: &str,
    bounded: bool,
    legacy: bool,
    metrics: Vec<Metric>,
) -> Capture {
    Capture {
        evidence_id: evidence.to_string(),
        profile_id: "linux-x86_64-7.0-reference".to_string(),
        workload: workload.to_string(),
        epoch,
        platform_cell: cell.to_string(),
        source_meanings: meanings
            .into_iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect(),
        window_start: start,
        window_end: end,
        clock_domain: clock.to_string(),
        census_bounded: bounded,
        legacy,
        metrics,
    }
}

fn standard_meanings() -> Vec<(&'static str, &'static str)> {
    vec![
        ("census-direct-map", "meaning-1"),
        ("queue-ledger", "meaning-1"),
    ]
}

fn channel(value: &str) -> String {
    value.to_string()
}

fn compatible_row(
    metric: &str,
    left: &str,
    right: &str,
    delta: Option<i64>,
    delta_reason: Option<&str>,
    unit: &str,
    scope: &str,
) -> Comparison {
    // Only an exact delta claims complete quality; a null
    // delta reports unknown on every channel.
    let level = if delta.is_some() {
        "complete"
    } else {
        "unknown"
    };
    Comparison {
        metric_id: metric.to_string(),
        compatibility: "compatible".to_string(),
        reason: "compatible".to_string(),
        left_evidence: left.to_string(),
        right_evidence: right.to_string(),
        delta,
        delta_reason: delta_reason.map(str::to_string),
        unit: unit.to_string(),
        scope: scope.to_string(),
        quality: Quality {
            detail: channel(level),
            aggregate: channel(level),
            identity: channel(level),
            baseline: channel(level),
            terminal: channel(level),
        },
    }
}

fn refused_row(
    metric: &str,
    compatibility: &str,
    reason: &str,
    left: &str,
    right: &str,
    unit: &str,
    scope: &str,
) -> Comparison {
    // Refused rows never claim complete quality. A missing
    // metric additionally reports unknown identity.
    let identity = if compatibility == "unavailable" {
        "unknown"
    } else {
        "refused"
    };
    Comparison {
        metric_id: metric.to_string(),
        compatibility: compatibility.to_string(),
        reason: reason.to_string(),
        left_evidence: left.to_string(),
        right_evidence: right.to_string(),
        delta: None,
        delta_reason: None,
        unit: unit.to_string(),
        scope: scope.to_string(),
        quality: Quality {
            detail: channel("refused"),
            aggregate: channel("refused"),
            identity: channel(identity),
            baseline: channel("refused"),
            terminal: channel("refused"),
        },
    }
}

// case: equal-profile-different-workload
#[test]
fn workload_change_refuses_all_metrics() {
    let left = capture(
        "cap-left-001",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(8192),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-001".to_string();
    right.workload = "io-batch".to_string();
    right.metrics[0].value = Some(12288);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "workload-mismatch",
                "cap-left-001",
                "cap-right-001",
                "bytes",
                "guest-direct-map",
            ),
            refused_row(
                "queue-count",
                "incompatible",
                "workload-mismatch",
                "cap-left-001",
                "cap-right-001",
                "bytes",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: unknown-workload
#[test]
fn blank_workload_refuses_workload_unknown() {
    // A blank workload on one side refuses each metric,
    // and two blanks never agree: blank records no
    // workload to compare.
    let left = capture(
        "cap-left-035",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let refused = refused_row(
        "shared-bytes",
        "incompatible",
        "workload-unknown",
        "cap-left-035",
        "cap-right-035",
        "bytes",
        "guest-direct-map",
    );
    // Blank on the right.
    let mut right = left.clone();
    right.evidence_id = "cap-right-035".to_string();
    right.workload.clear();
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(rows, vec![refused.clone()]);
    // Blank on the left.
    let mut blank_left = left.clone();
    blank_left.workload = "   ".to_string();
    let mut named_right = left.clone();
    named_right.evidence_id = "cap-right-035".to_string();
    let rows = compare_captures(&blank_left, &named_right).expect("valid comparison inputs");
    assert_eq!(rows, vec![refused.clone()]);
    // Blank on both sides still refuses.
    let mut blank_right = named_right.clone();
    blank_right.workload = "\t".to_string();
    let rows = compare_captures(&blank_left, &blank_right).expect("valid comparison inputs");
    assert_eq!(rows, vec![refused]);
}

// case: different-epoch
#[test]
fn epoch_reset_refuses_all_metrics() {
    let left = capture(
        "cap-left-002",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-002".to_string();
    right.epoch = 42;
    right.metrics[0].value = Some(8192);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "epoch-mismatch",
            "cap-left-002",
            "cap-right-002",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: device-binding
#[test]
fn device_binding_change_refuses_all_metrics() {
    let left = capture(
        "cap-left-003",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-003".to_string();
    right.platform_cell = "tdx-guest-02".to_string();
    right.metrics[0].value = Some(8192);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "device-binding-mismatch",
            "cap-left-003",
            "cap-right-003",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: unverified-platform
#[test]
fn two_unverified_platforms_never_compare_as_the_same_one() {
    let left = capture(
        "cap-left-013",
        "idle-snapshot",
        41,
        "unverified",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-013".to_string();
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "device-binding-mismatch",
            "cap-left-013",
            "cap-right-013",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: source-meaning-change
#[test]
fn meaning_change_refuses_only_its_source() {
    let left = capture(
        "cap-left-004",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(8192),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-004".to_string();
    right
        .source_meanings
        .insert("census-direct-map".to_string(), "meaning-2".to_string());
    right.metrics[0].value = Some(8192);
    right.metrics[1].value = Some(6);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "source-meaning-change",
                "cap-left-004",
                "cap-right-004",
                "bytes",
                "guest-direct-map",
            ),
            compatible_row(
                "queue-count",
                "cap-left-004",
                "cap-right-004",
                Some(2),
                None,
                "bytes",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: unequal-window
#[test]
fn unequal_windows_delta_under_named_workload() {
    // Disjoint windows under one shared workload, epoch,
    // profile, clock, and meaning yield exact deltas:
    // endpoints no longer gate comparability.
    let left = capture(
        "cap-left-005",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-005".to_string();
    right.window_end = 3000;
    right.metrics[0].value = Some(12288);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![compatible_row(
            "shared-bytes",
            "cap-left-005",
            "cap-right-005",
            Some(4096),
            None,
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: empty-window
#[test]
fn empty_window_refuses_window_mismatch() {
    // An empty window on either side refuses each metric;
    // a reversed window still refuses whole-input at
    // validation, so only start-equal-to-end reaches here.
    let left = capture(
        "cap-left-034",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-034".to_string();
    right.window_start = 2000;
    right.window_end = 2000;
    right.metrics[0].value = Some(12288);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "window-mismatch",
            "cap-left-034",
            "cap-right-034",
            "bytes",
            "guest-direct-map",
        )]
    );
    // The empty side need not be the right one.
    let mut empty_left = right.clone();
    empty_left.evidence_id = "cap-left-034".to_string();
    empty_left.window_start = 1000;
    empty_left.window_end = 1000;
    empty_left.metrics[0].value = Some(8192);
    let mut full_right = left.clone();
    full_right.evidence_id = "cap-right-034".to_string();
    let rows = compare_captures(&empty_left, &full_right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "window-mismatch",
            "cap-left-034",
            "cap-right-034",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: clock-mismatch
#[test]
fn clock_change_refuses_all_metrics() {
    let left = capture(
        "cap-left-006",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-006".to_string();
    right.clock_domain = "guest_boottime_elapsed".to_string();
    right.metrics[0].value = Some(8192);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "clock-mismatch",
            "cap-left-006",
            "cap-right-006",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: clock-unknown
#[test]
fn blank_clocks_refuse_as_unknown() {
    let left = capture(
        "cap-left-027",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-027".to_string();
    right.metrics[0].value = Some(9);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "clock-unknown",
            "cap-left-027",
            "cap-right-027",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: partial-census
#[test]
fn partial_census_keeps_unaffected_metrics() {
    let left = capture(
        "cap-left-007",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(8192),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-007".to_string();
    right.census_bounded = true;
    right.metrics[0].census_derived = true;
    right.metrics[0].value = Some(12288);
    right.metrics[1].value = Some(5);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "partial-census",
                "cap-left-007",
                "cap-right-007",
                "bytes",
                "guest-direct-map",
            ),
            compatible_row(
                "queue-count",
                "cap-left-007",
                "cap-right-007",
                Some(1),
                None,
                "bytes",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: legacy-input
#[test]
fn legacy_side_refuses_all_metrics() {
    let left = capture(
        "cap-left-008",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        true,
        vec![metric(
            "shared-bytes",
            Some(8192),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-008".to_string();
    right.legacy = false;
    right.metrics[0].value = Some(8192);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "legacy-input",
            "cap-left-008",
            "cap-right-008",
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: compatible-golden
#[test]
fn equal_captures_yield_exact_deltas() {
    let left = capture(
        "cap-left-009",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(18446744073709551000),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(7),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
            metric(
                "heap-retained",
                None,
                Some("source-unavailable"),
                "bytes",
                "guest-kernel-allocator",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-009".to_string();
    right.metrics[0].value = Some(18446744073709551100);
    right.metrics[1].value = Some(5);
    right.metrics[2].value_reason = Some("source-unavailable".to_string());
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            compatible_row(
                "shared-bytes",
                "cap-left-009",
                "cap-right-009",
                Some(100),
                None,
                "bytes",
                "guest-direct-map",
            ),
            compatible_row(
                "queue-count",
                "cap-left-009",
                "cap-right-009",
                Some(-2),
                None,
                "bytes",
                "guest-driver-virtio",
            ),
            compatible_row(
                "heap-retained",
                "cap-left-009",
                "cap-right-009",
                None,
                Some("value-unknown"),
                "bytes",
                "guest-kernel-allocator",
            ),
        ]
    );
}

// case: metric-shape
#[test]
fn missing_unit_and_scope_shapes_refuse() {
    let left = capture(
        "cap-left-010",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "left-only",
                Some(3),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "unit-split",
                Some(9),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "scope-split",
                Some(9),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-010".to_string();
    right.metrics.retain(|m| m.metric_id != "left-only");
    right.metrics.push(metric(
        "right-only",
        Some(3),
        None,
        "bytes",
        "guest-direct-map",
        "census-direct-map",
        true,
    ));
    for m in right.metrics.iter_mut() {
        if m.metric_id == "unit-split" {
            m.unit = "unknown".to_string();
        }
        if m.metric_id == "scope-split" {
            m.scope = "guest-driver-virtio".to_string();
        }
    }
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "left-only",
                "unavailable",
                "metric-missing",
                "cap-left-010",
                "cap-right-010",
                "bytes",
                "guest-direct-map",
            ),
            refused_row(
                "unit-split",
                "incompatible",
                "unit-mismatch",
                "cap-left-010",
                "cap-right-010",
                "bytes",
                "guest-direct-map",
            ),
            refused_row(
                "scope-split",
                "incompatible",
                "scope-mismatch",
                "cap-left-010",
                "cap-right-010",
                "bytes",
                "guest-direct-map",
            ),
            refused_row(
                "right-only",
                "unavailable",
                "metric-missing",
                "cap-left-010",
                "cap-right-010",
                "bytes",
                "guest-direct-map",
            ),
        ]
    );
}

// case: metric-missing-unknown-unit
#[test]
fn one_sided_metrics_with_invalid_units_record_unknown() {
    let left = capture(
        "cap-left-033",
        "idle-snapshot",
        41,
        "snp-guest-01",
        vec![
            ("census-direct-map", "meaning-1"),
            ("queue-ledger", "meaning-1"),
            ("tally-ledger", "meaning-1"),
        ],
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "left-blank",
                Some(3),
                None,
                "",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
            metric(
                "heap-retained",
                Some(7),
                None,
                "bytes",
                "guest-kernel-allocator",
                "tally-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-033".to_string();
    right.metrics.retain(|m| m.metric_id != "left-blank");
    right.metrics[0].value = Some(9);
    right.metrics.push(metric(
        "right-counts",
        Some(5),
        None,
        "counts",
        "guest-driver-virtio",
        "queue-ledger",
        false,
    ));
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "left-blank",
                "unavailable",
                "metric-missing",
                "cap-left-033",
                "cap-right-033",
                "unknown",
                "guest-direct-map",
            ),
            compatible_row(
                "heap-retained",
                "cap-left-033",
                "cap-right-033",
                Some(2),
                None,
                "bytes",
                "guest-kernel-allocator",
            ),
            refused_row(
                "right-counts",
                "unavailable",
                "metric-missing",
                "cap-left-033",
                "cap-right-033",
                "unknown",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: unit-unknown
#[test]
fn blank_and_unlisted_units_refuse_their_metrics() {
    let left = capture(
        "cap-left-030",
        "idle-snapshot",
        41,
        "snp-guest-01",
        vec![
            ("census-direct-map", "meaning-1"),
            ("queue-ledger", "meaning-1"),
            ("tally-ledger", "meaning-1"),
        ],
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(1),
                None,
                "",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
            metric(
                "tally-events",
                Some(4),
                None,
                "counts",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
            metric(
                "heap-retained",
                Some(7),
                None,
                "bytes",
                "guest-kernel-allocator",
                "tally-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-030".to_string();
    right.metrics[0].value = Some(9);
    right.metrics[1].value = Some(6);
    right.metrics[1].unit = "   ".to_string();
    right.metrics[2].value = Some(6);
    right.metrics[3].value = Some(9);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "unit-unknown",
                "cap-left-030",
                "cap-right-030",
                "unknown",
                "guest-direct-map",
            ),
            refused_row(
                "queue-count",
                "incompatible",
                "unit-unknown",
                "cap-left-030",
                "cap-right-030",
                "unknown",
                "guest-driver-virtio",
            ),
            refused_row(
                "tally-events",
                "incompatible",
                "unit-unknown",
                "cap-left-030",
                "cap-right-030",
                "unknown",
                "guest-driver-virtio",
            ),
            compatible_row(
                "heap-retained",
                "cap-left-030",
                "cap-right-030",
                Some(2),
                None,
                "bytes",
                "guest-kernel-allocator",
            ),
        ]
    );
}

#[test]
fn unlisted_units_refuse_without_input_refusal() {
    // A unit outside the frozen vocabulary refuses its
    // metric as unknown even when both sides agree on
    // the label; a control character in a unit never
    // refuses the whole input here.
    let pair = |left_unit: &str, right_unit: &str| {
        let left = capture(
            "cap-left-031",
            "idle-snapshot",
            41,
            "snp-guest-01",
            standard_meanings(),
            1000,
            2000,
            "guest_monotonic_active",
            false,
            false,
            vec![metric(
                "shared-bytes",
                Some(1),
                None,
                left_unit,
                "guest-direct-map",
                "census-direct-map",
                false,
            )],
        );
        let mut right = left.clone();
        right.evidence_id = "cap-right-031".to_string();
        right.metrics[0].unit = right_unit.to_string();
        right.metrics[0].value = Some(9);
        (left, right)
    };
    for (left_unit, right_unit) in [
        ("counts", "counts"),
        ("counts", "bytes"),
        ("bytes", "counts"),
        ("\u{1c}", "\u{1c}"),
        ("bytes", "a\x00b"),
    ] {
        let (left, right) = pair(left_unit, right_unit);
        let rows = compare_captures(&left, &right).expect("valid comparison inputs");
        assert_eq!(
            rows,
            vec![refused_row(
                "shared-bytes",
                "incompatible",
                "unit-unknown",
                "cap-left-031",
                "cap-right-031",
                "unknown",
                "guest-direct-map",
            )],
            "units {left_unit:?} vs {right_unit:?}"
        );
    }
}

#[test]
fn unit_unknown_rows_record_unknown_unit() {
    // A unit-unknown refusal never copies the invalid
    // input label into the result: the row records the
    // catalog unknown unit, so every emitted unit stays
    // inside the frozen bytes/unknown vocabulary.
    let pair = |left_unit: &str, right_unit: &str| {
        let left = capture(
            "cap-left-031",
            "idle-snapshot",
            41,
            "snp-guest-01",
            standard_meanings(),
            1000,
            2000,
            "guest_monotonic_active",
            false,
            false,
            vec![metric(
                "shared-bytes",
                Some(1),
                None,
                left_unit,
                "guest-direct-map",
                "census-direct-map",
                false,
            )],
        );
        let mut right = left.clone();
        right.evidence_id = "cap-right-031".to_string();
        right.metrics[0].unit = right_unit.to_string();
        right.metrics[0].value = Some(9);
        (left, right)
    };
    for (left_unit, right_unit) in [
        ("", ""),
        ("", "bytes"),
        ("bytes", "   "),
        ("counts", "counts"),
        ("counts", "bytes"),
        ("bytes", "counts"),
        ("\u{1c}", "\u{1c}"),
        ("bytes", "a\x00b"),
    ] {
        let (left, right) = pair(left_unit, right_unit);
        let rows = compare_captures(&left, &right).expect("valid comparison inputs");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].reason, "unit-unknown");
        assert_eq!(
            rows[0].unit, "unknown",
            "units {left_unit:?} vs {right_unit:?}"
        );
    }
}

#[test]
fn overflowing_delta_stays_compatible_without_value() {
    let left = capture(
        "cap-left-011",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(0),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-011".to_string();
    right.metrics[0].value = Some(u64::MAX);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![compatible_row(
            "shared-bytes",
            "cap-left-011",
            "cap-right-011",
            None,
            Some("delta-overflow"),
            "bytes",
            "guest-direct-map",
        )]
    );
}

// case: profile-mismatch
#[test]
fn profile_change_refuses_all_metrics() {
    let left = capture(
        "cap-left-013",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(8192),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-013".to_string();
    right.profile_id = "linux-x86_64-7.0-hardened".to_string();
    right.metrics[0].value = Some(12288);
    right.metrics[1].value = Some(5);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "profile-mismatch",
                "cap-left-013",
                "cap-right-013",
                "bytes",
                "guest-direct-map",
            ),
            refused_row(
                "queue-count",
                "incompatible",
                "profile-mismatch",
                "cap-left-013",
                "cap-right-013",
                "bytes",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: source-mismatch
#[test]
fn source_divergence_refuses_only_its_metric() {
    let left = capture(
        "cap-left-014",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(8192),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-014".to_string();
    right.metrics[0].source_id = "queue-ledger".to_string();
    right.metrics[1].value = Some(6);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "source-mismatch",
                "cap-left-014",
                "cap-right-014",
                "bytes",
                "guest-direct-map",
            ),
            compatible_row(
                "queue-count",
                "cap-left-014",
                "cap-right-014",
                Some(2),
                None,
                "bytes",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: source-meaning-unknown
#[test]
fn unknown_meaning_on_both_sides_refuses() {
    let left = capture(
        "cap-left-015",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(8192),
                None,
                "bytes",
                "guest-direct-map",
                "unmapped-source",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-015".to_string();
    right.metrics[1].value = Some(6);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "source-meaning-unknown",
                "cap-left-015",
                "cap-right-015",
                "bytes",
                "guest-direct-map",
            ),
            compatible_row(
                "queue-count",
                "cap-left-015",
                "cap-right-015",
                Some(2),
                None,
                "bytes",
                "guest-driver-virtio",
            ),
        ]
    );
}

// case: source-meaning-blank
#[test]
fn blank_meanings_refuse_their_metrics() {
    let left = capture(
        "cap-left-025",
        "idle-snapshot",
        41,
        "snp-guest-01",
        vec![
            ("census-direct-map", ""),
            ("queue-ledger", "meaning-1"),
            ("tally-ledger", "meaning-1"),
        ],
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(1),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                true,
            ),
            metric(
                "queue-count",
                Some(4),
                None,
                "bytes",
                "guest-driver-virtio",
                "queue-ledger",
                false,
            ),
            metric(
                "heap-retained",
                Some(7),
                None,
                "bytes",
                "guest-kernel-allocator",
                "tally-ledger",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-025".to_string();
    right
        .source_meanings
        .insert("queue-ledger".to_string(), "   ".to_string());
    right.metrics[0].value = Some(9);
    right.metrics[1].value = Some(6);
    right.metrics[2].value = Some(9);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            refused_row(
                "shared-bytes",
                "incompatible",
                "source-meaning-unknown",
                "cap-left-025",
                "cap-right-025",
                "bytes",
                "guest-direct-map",
            ),
            refused_row(
                "queue-count",
                "incompatible",
                "source-meaning-unknown",
                "cap-left-025",
                "cap-right-025",
                "bytes",
                "guest-driver-virtio",
            ),
            compatible_row(
                "heap-retained",
                "cap-left-025",
                "cap-right-025",
                Some(2),
                None,
                "bytes",
                "guest-kernel-allocator",
            ),
        ]
    );
}

// case: duplicate-metric
#[test]
fn repeated_metric_id_refuses_input() {
    let left = capture(
        "cap-left-017",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(1),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
            metric(
                "shared-bytes",
                Some(1000),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
        ],
    );
    let right = capture(
        "cap-right-017",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(9),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "duplicate-metric");
}

// case: invalid-window
#[test]
fn backward_window_refuses_input() {
    let left = capture(
        "cap-left-018",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        3000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let right = capture(
        "cap-right-018",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(9),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-window");
}

// case: invalid-value
#[test]
fn unknown_value_without_reason_refuses_input() {
    let left = capture(
        "cap-left-019",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            None,
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let right = capture(
        "cap-right-019",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(9),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-value");
}

#[test]
fn known_value_with_reason_refuses_input() {
    let left = capture(
        "cap-left-020",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            Some("source-unavailable"),
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-020".to_string();
    right.metrics[0].value_reason = None;
    right.metrics[0].value = Some(9);
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-value");
}

// case: invalid-value-blank-reason
#[test]
fn blank_reason_with_unknown_value_refuses_input() {
    for blank in ["", "   "] {
        let left = capture(
            "cap-left-026",
            "idle-snapshot",
            41,
            "snp-guest-01",
            standard_meanings(),
            1000,
            2000,
            "guest_monotonic_active",
            false,
            false,
            vec![metric(
                "shared-bytes",
                None,
                Some(blank),
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            )],
        );
        let right = capture(
            "cap-right-026",
            "idle-snapshot",
            41,
            "snp-guest-01",
            standard_meanings(),
            1000,
            2000,
            "guest_monotonic_active",
            false,
            false,
            vec![metric(
                "shared-bytes",
                Some(9),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            )],
        );
        let refusal = compare_captures(&left, &right).unwrap_err();
        assert_eq!(refusal.reason, "invalid-value", "blank {blank:?}");
    }
}

// case: invalid-meaning
#[test]
fn control_meaning_refuses_input() {
    let mut left = capture(
        "cap-left-028",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    left.source_meanings
        .insert("census-direct-map".to_string(), "\u{1c}".to_string());
    let right = capture(
        "cap-right-028",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(9),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-meaning");
}

// case: invalid-clock
#[test]
fn control_clock_refuses_input() {
    let left = capture(
        "cap-left-029",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "\u{1c}",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let right = capture(
        "cap-right-029",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(9),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-clock");
}

#[test]
fn input_validation_order_is_documented() {
    // A repeated id beats a backward window on the same
    // capture, and the left capture validates first.
    let both_bad = capture(
        "cap-left-021",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        3000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(1),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
            metric(
                "shared-bytes",
                Some(2),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
        ],
    );
    let clean = capture(
        "cap-right-021",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(9),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let refusal = compare_captures(&both_bad, &clean).unwrap_err();
    assert_eq!(refusal.reason, "duplicate-metric");
    // The left capture validates first even when the right
    // side fails an earlier within-capture check.
    let left_value_bad = capture(
        "cap-left-022",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            None,
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let right_dup = capture(
        "cap-right-022",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "shared-bytes",
                Some(9),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
            metric(
                "shared-bytes",
                Some(10),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
        ],
    );
    let refusal = compare_captures(&left_value_bad, &right_dup).unwrap_err();
    assert_eq!(refusal.reason, "invalid-value");
    // A bad value beats a bad meaning, which beats a bad
    // clock, and the left capture still goes first.
    let mut value_and_meaning_bad = left_value_bad.clone();
    value_and_meaning_bad
        .source_meanings
        .insert("census-direct-map".to_string(), "\u{1c}".to_string());
    let refusal = compare_captures(&value_and_meaning_bad, &clean).unwrap_err();
    assert_eq!(refusal.reason, "invalid-value");
    let mut meaning_and_clock_bad = clean.clone();
    meaning_and_clock_bad
        .source_meanings
        .insert("census-direct-map".to_string(), "\u{1c}".to_string());
    meaning_and_clock_bad.clock_domain = "\u{1c}".to_string();
    let refusal = compare_captures(&meaning_and_clock_bad, &clean).unwrap_err();
    assert_eq!(refusal.reason, "invalid-meaning");
    let mut left_clock_bad = clean.clone();
    left_clock_bad.evidence_id = "cap-left-022".to_string();
    left_clock_bad.clock_domain = "\u{1c}".to_string();
    let mut right_meaning_bad = clean.clone();
    right_meaning_bad.evidence_id = "cap-right-022".to_string();
    right_meaning_bad
        .source_meanings
        .insert("census-direct-map".to_string(), "\u{1c}".to_string());
    let refusal = compare_captures(&left_clock_bad, &right_meaning_bad).unwrap_err();
    assert_eq!(refusal.reason, "invalid-clock");
}

// case: delta-overflow
#[test]
fn overflow_in_both_directions_stays_compatible_without_value() {
    let left = capture(
        "cap-left-023",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![
            metric(
                "counter-up",
                Some(0),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
            metric(
                "counter-down",
                Some(u64::MAX),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            ),
        ],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-023".to_string();
    right.metrics[0].value = Some(u64::MAX);
    right.metrics[1].value = Some(0);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![
            compatible_row(
                "counter-up",
                "cap-left-023",
                "cap-right-023",
                None,
                Some("delta-overflow"),
                "bytes",
                "guest-direct-map",
            ),
            compatible_row(
                "counter-down",
                "cap-left-023",
                "cap-right-023",
                None,
                Some("delta-overflow"),
                "bytes",
                "guest-direct-map",
            ),
        ]
    );
}

#[test]
fn predicate_order_is_deterministic() {
    // Epoch and workload both differ: the earlier epoch
    // check names the reason.
    let left = capture(
        "cap-left-012",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            true,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-012".to_string();
    right.epoch = 42;
    right.workload = "io-batch".to_string();
    right.metrics[0].value = Some(2);
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "epoch-mismatch");
    assert_eq!(rows[0].delta, None);
}

#[test]
fn workload_unknown_beats_window() {
    // Workload availability (order 9) precedes the window
    // check (order 16): a blank workload with an empty
    // window names workload-unknown.
    let left = capture(
        "cap-left-036",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-036".to_string();
    right.workload.clear();
    right.window_start = 2000;
    right.window_end = 2000;
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "workload-unknown");
    assert_eq!(rows[0].delta, None);
}

#[test]
fn clock_still_beats_window() {
    // Clock domain (order 15) still precedes the window
    // check (order 16) under its new empty-only meaning:
    // a clock change with an empty window names
    // clock-mismatch.
    let left = capture(
        "cap-left-037",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let mut right = left.clone();
    right.evidence_id = "cap-right-037".to_string();
    right.clock_domain = "guest_boottime_elapsed".to_string();
    right.window_start = 2000;
    right.window_end = 2000;
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "clock-mismatch");
    assert_eq!(rows[0].delta, None);
}

#[test]
fn predicate_order_holds_across_new_checks() {
    // Each pair fails two checks; the earlier check in the
    // documented order names the reason.
    let left = capture(
        "cap-left-024",
        "idle-snapshot",
        41,
        "snp-guest-01",
        standard_meanings(),
        1000,
        2000,
        "guest_monotonic_active",
        false,
        false,
        vec![metric(
            "shared-bytes",
            Some(1),
            None,
            "bytes",
            "guest-direct-map",
            "census-direct-map",
            false,
        )],
    );
    let reason_of = |right: &Capture| {
        let rows = compare_captures(&left, right).expect("valid comparison inputs");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].compatibility, "incompatible");
        assert_eq!(rows[0].delta, None);
        rows[0].reason.clone()
    };
    // Profile beats workload.
    let mut right = left.clone();
    right.profile_id = "linux-x86_64-7.0-hardened".to_string();
    right.workload = "io-batch".to_string();
    assert_eq!(reason_of(&right), "profile-mismatch");
    // Per-side source beats a meaning change.
    let mut right = left.clone();
    right.metrics[0].source_id = "queue-ledger".to_string();
    right
        .source_meanings
        .insert("census-direct-map".to_string(), "meaning-2".to_string());
    assert_eq!(reason_of(&right), "source-mismatch");
    // Device binding beats profile.
    let mut right = left.clone();
    right.platform_cell = "tdx-guest-02".to_string();
    right.profile_id = "linux-x86_64-7.0-hardened".to_string();
    assert_eq!(reason_of(&right), "device-binding-mismatch");
    // Clock beats window.
    let mut right = left.clone();
    right.clock_domain = "guest_boottime_elapsed".to_string();
    right.window_end = 3000;
    assert_eq!(reason_of(&right), "clock-mismatch");
    // An empty window beats census.
    let mut right = left.clone();
    right.window_start = 2000;
    right.window_end = 2000;
    right.census_bounded = true;
    right.metrics[0].census_derived = true;
    assert_eq!(reason_of(&right), "window-mismatch");
    // A missing meaning beats a changed meaning: the
    // one-sided omission reports unknown, never change.
    let mut unknown_left = left.clone();
    unknown_left.source_meanings.remove("census-direct-map");
    let mut changed_right = left.clone();
    changed_right
        .source_meanings
        .insert("census-direct-map".to_string(), "meaning-2".to_string());
    let rows = compare_captures(&unknown_left, &changed_right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "source-meaning-unknown");
    assert_eq!(rows[0].delta, None);
    // A blank meaning beats a changed meaning for the
    // same reason: blank records no meaning.
    let mut blank_left = left.clone();
    blank_left
        .source_meanings
        .insert("census-direct-map".to_string(), String::new());
    let rows = compare_captures(&blank_left, &changed_right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "source-meaning-unknown");
    assert_eq!(rows[0].delta, None);
    // A changed meaning beats an unknown clock: content
    // compares before clock availability runs.
    let mut changed_blank_clock = changed_right.clone();
    changed_blank_clock.clock_domain.clear();
    let rows = compare_captures(&left, &changed_blank_clock).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "source-meaning-change");
    assert_eq!(rows[0].delta, None);
    // An unknown clock beats a clock mismatch: a blank
    // clock names no clock to compare.
    let mut unknown_clock = left.clone();
    unknown_clock.clock_domain.clear();
    let mut mismatch_right = left.clone();
    mismatch_right.clock_domain = "guest_boottime_elapsed".to_string();
    let rows = compare_captures(&unknown_clock, &mismatch_right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "clock-unknown");
    assert_eq!(rows[0].delta, None);
    // An unknown unit beats a unit mismatch: a blank
    // unit names no unit to compare.
    let mut unknown_unit = left.clone();
    unknown_unit.metrics[0].unit.clear();
    let mut mismatch_right = left.clone();
    mismatch_right.metrics[0].unit = "unknown".to_string();
    let rows = compare_captures(&unknown_unit, &mismatch_right).expect("valid comparison inputs");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].compatibility, "incompatible");
    assert_eq!(rows[0].reason, "unit-unknown");
    assert_eq!(rows[0].delta, None);
}

#[test]
fn tricky_string_battery_matches_oracle() {
    // Tricky-string battery in the same order as
    // TRICKY_STRINGS in tests/exposure/test_exposure_compare.py:
    // blank is empty or ASCII-whitespace-only, malformed
    // is non-blank with a control character, content is
    // anything else. Both suites must agree on every row.
    let battery: Vec<(&str, &str)> = vec![
        ("", "blank"),
        ("   ", "blank"),
        ("\t", "blank"),
        ("\n", "blank"),
        ("\r", "blank"),
        ("\x0b", "blank"),
        ("\x0c", "blank"),
        ("\u{0}", "malformed"),
        ("\u{1c}", "malformed"),
        ("\u{1f}", "malformed"),
        ("\u{7f}", "malformed"),
        ("\u{9f}", "malformed"),
        ("a\x00b", "malformed"),
        (" \u{1c} ", "malformed"),
        ("\u{a0}", "content"),
        (" \u{a0}", "content"),
        ("a\u{a0}b", "content"),
        ("\u{200b}", "content"),
        ("\u{feff}", "content"),
        ("\u{200b}\u{200b}", "content"),
        ("a\u{200b}b", "content"),
        ("meaning-1", "content"),
    ];
    let pair = || {
        let left = capture(
            "cap-left-tricky",
            "idle-snapshot",
            41,
            "snp-guest-01",
            standard_meanings(),
            1000,
            2000,
            "guest_monotonic_active",
            false,
            false,
            vec![metric(
                "shared-bytes",
                Some(1),
                None,
                "bytes",
                "guest-direct-map",
                "census-direct-map",
                false,
            )],
        );
        let mut right = left.clone();
        right.evidence_id = "cap-right-tricky".to_string();
        right.metrics[0].value = Some(9);
        (left, right)
    };
    for (value, kind) in battery {
        // Meaning position: blank is unknown per row,
        // malformed refuses the whole input, content
        // compares by equality (equal pairs keep delta 8).
        let (mut left, mut right) = pair();
        left.source_meanings
            .insert("census-direct-map".to_string(), value.to_string());
        right
            .source_meanings
            .insert("census-direct-map".to_string(), value.to_string());
        match kind {
            "blank" => {
                let rows = compare_captures(&left, &right).expect("valid comparison inputs");
                assert_eq!(
                    rows,
                    vec![refused_row(
                        "shared-bytes",
                        "incompatible",
                        "source-meaning-unknown",
                        "cap-left-tricky",
                        "cap-right-tricky",
                        "bytes",
                        "guest-direct-map",
                    )],
                    "meaning {value:?}"
                );
            }
            "malformed" => {
                let refusal = compare_captures(&left, &right).unwrap_err();
                assert_eq!(refusal.reason, "invalid-meaning", "meaning {value:?}");
            }
            _ => {
                let rows = compare_captures(&left, &right).expect("valid comparison inputs");
                assert_eq!(
                    rows,
                    vec![compatible_row(
                        "shared-bytes",
                        "cap-left-tricky",
                        "cap-right-tricky",
                        Some(8),
                        None,
                        "bytes",
                        "guest-direct-map",
                    )],
                    "meaning {value:?}"
                );
            }
        }
        // Clock position mirrors the meaning position.
        let (mut left, mut right) = pair();
        left.clock_domain = value.to_string();
        right.clock_domain = value.to_string();
        match kind {
            "blank" => {
                let rows = compare_captures(&left, &right).expect("valid comparison inputs");
                assert_eq!(
                    rows,
                    vec![refused_row(
                        "shared-bytes",
                        "incompatible",
                        "clock-unknown",
                        "cap-left-tricky",
                        "cap-right-tricky",
                        "bytes",
                        "guest-direct-map",
                    )],
                    "clock {value:?}"
                );
            }
            "malformed" => {
                let refusal = compare_captures(&left, &right).unwrap_err();
                assert_eq!(refusal.reason, "invalid-clock", "clock {value:?}");
            }
            _ => {
                let rows = compare_captures(&left, &right).expect("valid comparison inputs");
                assert_eq!(
                    rows,
                    vec![compatible_row(
                        "shared-bytes",
                        "cap-left-tricky",
                        "cap-right-tricky",
                        Some(8),
                        None,
                        "bytes",
                        "guest-direct-map",
                    )],
                    "clock {value:?}"
                );
            }
        }
        // Reason position with a null value: blank and
        // malformed both refuse as invalid-value, while
        // content is a usable reason and yields a
        // value-unknown row.
        let (mut left, right) = pair();
        left.metrics[0].value = None;
        left.metrics[0].value_reason = Some(value.to_string());
        if kind == "content" {
            let rows = compare_captures(&left, &right).expect("valid comparison inputs");
            assert_eq!(
                rows,
                vec![compatible_row(
                    "shared-bytes",
                    "cap-left-tricky",
                    "cap-right-tricky",
                    None,
                    Some("value-unknown"),
                    "bytes",
                    "guest-direct-map",
                )],
                "reason {value:?}"
            );
        } else {
            let refusal = compare_captures(&left, &right).unwrap_err();
            assert_eq!(refusal.reason, "invalid-value", "reason {value:?}");
        }
    }
    // One-sided malformed input refuses whichever side
    // carries it; one-sided blank clocks stay unknown;
    // invisible content still compares by equality.
    let (left, mut right) = pair();
    right
        .source_meanings
        .insert("census-direct-map".to_string(), "\u{1c}".to_string());
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-meaning");
    let (mut left, right) = pair();
    left.clock_domain = "\u{1c}".to_string();
    let refusal = compare_captures(&left, &right).unwrap_err();
    assert_eq!(refusal.reason, "invalid-clock");
    let (left, mut right) = pair();
    right.clock_domain.clear();
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "clock-unknown",
            "cap-left-tricky",
            "cap-right-tricky",
            "bytes",
            "guest-direct-map",
        )]
    );
    let (mut left, right) = pair();
    left.source_meanings
        .insert("census-direct-map".to_string(), "\u{200b}".to_string());
    let rows = compare_captures(&left, &right).expect("valid comparison inputs");
    assert_eq!(
        rows,
        vec![refused_row(
            "shared-bytes",
            "incompatible",
            "source-meaning-change",
            "cap-left-tricky",
            "cap-right-tricky",
            "bytes",
            "guest-direct-map",
        )]
    );
}

#[test]
fn metric_missing_with_invalid_unit_records_unknown() {
    // A one-sided metric with a unit outside the frozen
    // vocabulary records the catalog unknown unit, never
    // the invalid present-side label. The row stays
    // unavailable with reason metric-missing: absence
    // still preempts the unit-unknown check.
    let pair = |present_unit: &str, on_left: bool| {
        let mut left = capture(
            "cap-left-032",
            "idle-snapshot",
            41,
            "snp-guest-01",
            standard_meanings(),
            1000,
            2000,
            "guest_monotonic_active",
            false,
            false,
            vec![metric(
                "one-sided",
                Some(1),
                None,
                present_unit,
                "guest-direct-map",
                "census-direct-map",
                false,
            )],
        );
        let mut right = left.clone();
        right.evidence_id = "cap-right-032".to_string();
        if on_left {
            right.metrics.clear();
        } else {
            left.metrics.clear();
        }
        (left, right)
    };
    for present_unit in ["", "   ", "counts"] {
        for on_left in [true, false] {
            let (left, right) = pair(present_unit, on_left);
            let rows = compare_captures(&left, &right).expect("valid comparison inputs");
            assert_eq!(
                rows,
                vec![refused_row(
                    "one-sided",
                    "unavailable",
                    "metric-missing",
                    "cap-left-032",
                    "cap-right-032",
                    "unknown",
                    "guest-direct-map",
                )],
                "present unit {present_unit:?} on_left={on_left}"
            );
        }
    }
}
