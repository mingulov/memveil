// SPDX-License-Identifier: GPL-3.0-or-later
use super::*;

const MS: u64 = 1_000_000;
const PAGE: u64 = 4096;

fn span(offset: u64, length: u64) -> Span<'static> {
    Span {
        identity: "test-region",
        generation: 1,
        offset,
        length,
    }
}

fn time(earliest_ms: u64, latest_ms: u64) -> TimeRange {
    TimeRange {
        earliest_ns: earliest_ms * MS,
        latest_ns: latest_ms * MS,
    }
}

fn window() -> Window {
    Window {
        baseline_ns: 0,
        completion: time(10, 10),
        observe_until_ns: 80 * MS,
        continuous_through_ns: 80 * MS,
        granularity_bytes: PAGE,
    }
}

fn observation(span: Span<'static>, at_ms: u64, change: Change) -> Observation<'static> {
    Observation {
        span,
        time: time(at_ms, at_ms),
        change,
    }
}

fn baseline() -> [(Span<'static>, State); 2] {
    [
        (span(0, PAGE), State::Shared),
        (span(PAGE, 2 * PAGE), State::Private),
    ]
}

fn first_observations() -> [Observation<'static>; 2] {
    [
        observation(span(PAGE, 2 * PAGE), 2, Change::Shared),
        observation(span(PAGE, PAGE), 8, Change::Private),
    ]
}

#[test]
fn equal_final_counters_can_prove_different_cleanup_decisions() {
    let [share, middle_restore] = first_observations();
    for (last_restore, expected_delay, expected_byte_ns, decision) in [
        (12, time(2, 2), 8_192_000_000, Decision::WithinLimit),
        (60, time(50, 50), 204_800_000_000, Decision::BeyondLimit),
    ] {
        let observations = [
            share,
            middle_restore,
            observation(span(2 * PAGE, PAGE), last_restore, Change::Private),
        ];
        let result = reduce(window(), &baseline(), &observations, 10 * MS).unwrap();
        assert_eq!(result.decision, decision);
        assert_eq!(result.preexisting_shared_bytes, 4096);
        assert_eq!(result.cohort_bytes, 4096);
        assert_eq!(result.restored_bytes, 4096);
        assert_eq!(result.completed_delay_ns, Some(expected_delay));
        assert_eq!(
            result.retained_byte_ns,
            Some((expected_byte_ns, expected_byte_ns))
        );
        assert_eq!(result.shared_at_horizon_bytes, 4096);
        assert_eq!(result.private_at_horizon_bytes, 8192);
    }
}

#[test]
fn gap_cannot_convert_an_unknown_restoration_into_a_pass() {
    let [share, middle_restore] = first_observations();
    let w = Window {
        continuous_through_ns: 11 * MS,
        ..window()
    };
    let last_restore = observation(span(2 * PAGE, PAGE), 12, Change::Private);
    let r = reduce(
        w,
        &baseline(),
        &[share, middle_restore, last_restore],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.evidence_through_ns, 11 * MS);
    assert_eq!(r.preexisting_shared_bytes, PAGE);
    assert_eq!(r.cohort_bytes, PAGE);
    assert_eq!(r.completed_delay_ns, None);
    assert_eq!(r.retained_byte_ns, None);
    assert_eq!(r.pending_delay_lower_ns, Some(MS));
    assert_eq!(r.shared_at_horizon_bytes, 8192);
}

#[test]
fn continuous_evidence_can_prove_a_breach_without_completing_a_sample() {
    let r = reduce(window(), &baseline(), &first_observations(), 10 * MS).unwrap();
    assert_eq!(r.decision, Decision::BeyondLimit);
    assert_eq!(r.completed_delay_ns, None);
    assert_eq!(r.pending_delay_lower_ns, Some(70 * MS));
    assert_eq!(r.pending_bytes, PAGE);
    assert_eq!(r.beyond_limit_bytes, PAGE);
    assert_eq!(r.retained_byte_ns, Some((286_720_000_000, 286_720_000_000)));
}

#[test]
fn a_failure_does_not_restore_state_or_prove_continuous_sharing() {
    let [share, middle_restore] = first_observations();
    let failed = observation(span(2 * PAGE, PAGE), 12, Change::Failed(Some(-5)));
    let r = reduce(
        window(),
        &baseline(),
        &[share, middle_restore, failed],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.uncertain_restoration_bytes, PAGE);
    assert_eq!(r.unknown_at_horizon_bytes, PAGE);
    assert_eq!(r.shared_at_horizon_bytes, PAGE);
    assert_eq!(r.pending_delay_lower_ns, None);
    assert_eq!(r.completed_delay_ns, None);
    assert_eq!(r.retained_byte_ns, None);
}

#[test]
fn uncertainty_straddling_the_deadline_cannot_pass_or_fail() {
    let [share, middle_restore] = first_observations();
    let mut restore = observation(span(2 * PAGE, PAGE), 19, Change::Private);
    restore.time = time(19, 21);
    let r = reduce(
        window(),
        &baseline(),
        &[share, middle_restore, restore],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.completed_delay_ns, Some(time(9, 11)));
    assert_eq!(r.within_limit_bytes, 0);
    assert_eq!(r.beyond_limit_bytes, 0);
    assert_eq!(r.retained_byte_ns, Some((36_864_000_000, 45_056_000_000)));
}

#[test]
fn delay_is_bounded_against_both_ends_of_completion() {
    let [share, middle_restore] = first_observations();
    let mut restore = observation(span(2 * PAGE, PAGE), 19, Change::Private);
    restore.time = time(19, 21);
    let w = Window {
        completion: time(9, 11),
        ..window()
    };
    let r = reduce(w, &baseline(), &[share, middle_restore, restore], 12 * MS).unwrap();
    assert_eq!(r.completed_delay_ns, Some(time(8, 12)));
    assert_eq!(r.decision, Decision::WithinLimit);
    assert_eq!(r.within_limit_bytes, PAGE);
}

#[test]
fn reshare_changes_current_occupancy_but_not_first_restoration() {
    let [share, middle_restore] = first_observations();
    let first = observation(span(2 * PAGE, PAGE), 12, Change::Private);
    let reshare = observation(span(2 * PAGE, PAGE), 14, Change::Shared);
    let r = reduce(
        window(),
        &baseline(),
        &[reshare, share, first, middle_restore],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::WithinLimit);
    assert_eq!(r.completed_delay_ns, Some(time(2, 2)));
    assert_eq!(r.shared_at_horizon_bytes, 2 * PAGE);
    assert_eq!(r.retained_byte_ns, Some((8_192_000_000, 8_192_000_000)));
}

#[test]
fn overlapping_competing_transitions_withhold_first_restoration() {
    let [share, middle_restore] = first_observations();
    let a = observation(span(2 * PAGE, PAGE), 12, Change::Private);
    let b = observation(span(2 * PAGE, PAGE), 12, Change::Shared);
    let r = reduce(
        window(),
        &baseline(),
        &[share, a, b, middle_restore],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.uncertain_restoration_bytes, PAGE);
    assert_eq!(r.unknown_at_horizon_bytes, PAGE);
    assert_eq!(r.completed_delay_ns, None);
}

#[test]
fn event_touching_uncertain_completion_withholds_membership() {
    let [share, middle_restore] = first_observations();
    let mut restore = observation(span(2 * PAGE, PAGE), 10, Change::Private);
    restore.time = time(10, 11);
    let r = reduce(
        window(),
        &baseline(),
        &[share, middle_restore, restore],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.cohort_bytes, 0);
    assert_eq!(r.uncertain_membership_bytes, PAGE);
    assert_eq!(r.private_at_horizon_bytes, 8192);
}

#[test]
fn missing_baseline_does_not_make_a_late_share_a_temporary_cohort() {
    let [share, middle_restore] = first_observations();
    let restore = observation(span(2 * PAGE, PAGE), 12, Change::Private);
    let r = reduce(
        window(),
        &baseline()[..1],
        &[share, middle_restore, restore],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.decision, Decision::Inconclusive);
    assert_eq!(r.cohort_bytes, 0);
    assert_eq!(r.uncertain_membership_bytes, PAGE);
    assert_eq!(r.private_at_horizon_bytes, 8192);
}

#[test]
fn unchanged_preexisting_pool_is_not_a_cleanup_pass() {
    let r = reduce(window(), &baseline(), &[], 10 * MS).unwrap();
    assert_eq!(r.decision, Decision::NoEligibleCohort);
    assert_eq!(r.preexisting_shared_bytes, PAGE);
    assert_eq!(r.retained_byte_ns, None);
}

#[test]
fn no_late_proof_from_a_horizon_equal_to_the_inclusive_deadline() {
    let w = Window {
        observe_until_ns: 20 * MS,
        continuous_through_ns: 20 * MS,
        ..window()
    };
    let r = reduce(w, &baseline(), &first_observations(), 10 * MS).unwrap();
    assert_eq!(r.pending_delay_lower_ns, Some(10 * MS));
    assert_eq!(r.decision, Decision::Inconclusive);
}

#[test]
fn potentially_aliasing_generations_are_not_summed() {
    let mut recycled = span(0, PAGE);
    recycled.generation = 2;
    let initials = [(span(0, PAGE), State::Shared), (recycled, State::Private)];
    assert_eq!(
        reduce(window(), &initials, &[], 10 * MS),
        Err(Refusal::AmbiguousGeneration)
    );
}

#[test]
fn invalid_window_and_span_do_not_return_a_selected_result() {
    let w = Window {
        continuous_through_ns: 81 * MS,
        ..window()
    };
    assert_eq!(
        reduce(w, &baseline(), &[], 10 * MS),
        Err(Refusal::InvalidWindow)
    );
    let invalid = [(span(1, PAGE), State::Shared)];
    assert_eq!(
        reduce(window(), &invalid, &[], 10 * MS),
        Err(Refusal::InvalidObservation)
    );
}

#[test]
fn overlaps_are_unioned_without_inventing_another_episode() {
    let baseline = [(span(0, 3 * PAGE), State::Private)];
    let observations = [
        observation(span(0, 2 * PAGE), 2, Change::Shared),
        observation(span(PAGE, 2 * PAGE), 3, Change::Shared),
        observation(span(0, 3 * PAGE), 12, Change::Private),
    ];
    let r = reduce(window(), &baseline, &observations, 10 * MS).unwrap();
    assert_eq!(r.cohort_bytes, 3 * PAGE);
    assert_eq!(r.restored_bytes, 3 * PAGE);
    assert_eq!(r.retained_byte_ns, Some((24_576_000_000, 24_576_000_000)));
}

#[test]
fn later_private_observation_does_not_backdate_a_restore_across_failed_state() {
    let [share, middle_restore] = first_observations();
    let failure = observation(span(2 * PAGE, PAGE), 12, Change::Failed(Some(-5)));
    let late = observation(span(2 * PAGE, PAGE), 20, Change::Private);
    let r = reduce(
        window(),
        &baseline(),
        &[share, middle_restore, failure, late],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.failure_results.get(&Some(-5)), Some(&1));
    assert_eq!(r.private_at_horizon_bytes, 8192);
    assert_eq!(r.uncertain_restoration_bytes, PAGE);
    assert_eq!(r.completed_delay_ns, None);
    assert_eq!(r.decision, Decision::Inconclusive);
}

#[test]
fn rejects_malformed_retained_observation_even_after_continuity_ceiling() {
    let w = Window {
        continuous_through_ns: 11 * MS,
        ..window()
    };
    let invalid = observation(span(1, PAGE), 12, Change::Private);
    assert_eq!(
        reduce(w, &baseline(), &[invalid], 10 * MS),
        Err(Refusal::InvalidObservation)
    );
}

#[test]
fn broad_overlaps_cannot_exhaust_work_in_an_unbounded_reducer() {
    let mut baseline: Vec<_> = (0..4096)
        .map(|page| (span(page * PAGE, PAGE), State::Private))
        .collect();
    baseline.extend(std::iter::repeat_n(
        (span(0, 4096 * PAGE), State::Private),
        513,
    ));
    assert_eq!(
        reduce(window(), &baseline, &[], 10 * MS),
        Err(Refusal::Budget)
    );
}

#[test]
fn arithmetic_keeps_exact_values_beyond_a_json_float() {
    let footprint = 9_007_199_254_745_088; // 2^53 plus one page
    let range = span(0, footprint);
    let r = reduce(
        window(),
        &[(range, State::Private)],
        &[
            observation(range, 2, Change::Shared),
            observation(range, 12, Change::Private),
        ],
        10 * MS,
    )
    .unwrap();
    assert_eq!(r.cohort_bytes, 9_007_199_254_745_088);
    assert_eq!(
        r.retained_byte_ns,
        Some((
            18_014_398_509_490_176_000_000,
            18_014_398_509_490_176_000_000
        ))
    );
}
