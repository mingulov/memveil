// SPDX-License-Identifier: GPL-3.0-or-later
//! Workload-relative cleanup over admitted guest-physical state observations.
//!
//! The caller is responsible for matching one verified source and epoch,
//! baseline provenance, identity and disjointness. A qualified report or
//! committed callback alone does not admit a physical region state.

/// An interval of possible times in the admitted source clock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TimeRange {
    /// Earliest possible time, in nanoseconds.
    pub earliest_ns: u64,
    /// Latest possible time, in nanoseconds.
    pub latest_ns: u64,
}

/// One opaque lineage and a span in its half-open offset namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span<'a> {
    /// Session-local region token. Never rendered by this reducer.
    pub identity: &'a str,
    /// Positive generation in the admitted source epoch.
    pub generation: u64,
    /// Offset relative to the opaque lineage.
    pub offset: u64,
    /// Nonzero length of the span.
    pub length: u64,
}

/// A producer-attested initial state in the admitted baseline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No state assertion.
    Unknown,
    /// Guest reports a private state.
    Private,
    /// Guest reports a shared state.
    Shared,
}

/// A supported physical-state observation, not an API or mapping callback.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// Independently admitted observation of a transition to private.
    Private,
    /// Independently admitted observation of a transition to shared.
    Shared,
    /// Observed native failure without rollback or final-state proof.
    Failed(Option<i64>),
}

/// A time-bounded observation in one admitted scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observation<'a> {
    /// Physical region span affected.
    pub span: Span<'a>,
    /// Source clock uncertainty interval.
    pub time: TimeRange,
    /// Admitted event semantics.
    pub change: Change,
}

/// One verified, clock-aligned workload and replay window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// Initial baseline time.
    pub baseline_ns: u64,
    /// Trusted completion interval, or an explicitly labelled replay cut.
    pub completion: TimeRange,
    /// Last observation time requested.
    pub observe_until_ns: u64,
    /// Last instant of independently justified continuous state evidence.
    ///
    /// An exact gap may support a bounded prefix. If the earliest missing
    /// endpoint is unknown, the adapter must refuse continuity, not use
    /// the timestamp of a marker that merely reports a gap.
    pub continuous_through_ns: u64,
    /// Required alignment of admitted offsets and lengths.
    pub granularity_bytes: u64,
}

/// Result of the named temporary-cohort cleanup obligation.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Decision {
    /// No eligible temporary sharing was established.
    NoEligibleCohort,
    /// Every eligible byte was proved restored by the deadline.
    WithinLimit,
    /// At least one eligible span was proved late or stayed shared past the deadline.
    BeyondLimit,
    /// Admission, a deadline, or affected state cannot be proved.
    #[default]
    Inconclusive,
}

#[path = "region_episodes.rs"]
mod episodes;
pub use episodes::EpisodeSummary;

/// Results over the admitted region scope, not whole-guest occupancy.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Deadline-independent history of exact, continuously admitted disjoint spans.
    pub episodes: EpisodeSummary,
    /// State evidence horizon used by the reducer.
    pub evidence_through_ns: u64,
    /// Pre-existing baseline shared bytes.
    pub preexisting_shared_bytes: u64,
    /// Bytes proved newly shared before and still shared at completion.
    pub cohort_bytes: u64,
    /// Bytes whose membership could not be decided.
    pub uncertain_membership_bytes: u64,
    /// Cohort bytes with a proved first restoration.
    pub restored_bytes: u64,
    /// Cohort bytes still continuously shared at the evidence horizon.
    pub pending_bytes: u64,
    /// Cohort bytes with uncertain first restoration.
    pub uncertain_restoration_bytes: u64,
    /// Cohort bytes proved restored by the inclusive deadline.
    pub within_limit_bytes: u64,
    /// Cohort bytes proved to have exceeded the deadline.
    pub beyond_limit_bytes: u64,
    /// Extremal delay bounds over completed first-restoration observations.
    pub completed_delay_ns: Option<TimeRange>,
    /// Lower delay bound for still-open episodes, never a completed sample.
    pub pending_delay_lower_ns: Option<u64>,
    /// Bounds on cohort byte-nanoseconds through the requested horizon, when supported.
    pub retained_byte_ns: Option<(u128, u128)>,
    /// Current shared bytes at the evidence horizon.
    pub shared_at_horizon_bytes: u64,
    /// Current private bytes at the evidence horizon.
    pub private_at_horizon_bytes: u64,
    /// Unknown bytes at the evidence horizon.
    pub unknown_at_horizon_bytes: u64,
    /// Observed failed results, grouped by the retained native error or unknown.
    pub failure_results: BTreeMap<Option<i64>, u64>,
    /// Verdict over this scope and the caller's explicit deadline.
    pub decision: Decision,
}

/// Reasons to withhold reduction rather than report a selected prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The window does not support a meaningful workload-relative observation.
    InvalidWindow,
    /// A purported admitted span or observation is malformed.
    InvalidObservation,
    /// Two generations of one identity cannot be unioned without distinct lineage proof.
    AmbiguousGeneration,
    /// One analysis budget was exhausted.
    Budget,
    /// A scoped total exceeds the representable range.
    Overflow,
}

use std::collections::{BTreeMap, btree_map::Entry};

const MAX_LINEAGES: usize = 4096;
pub(super) const MAX_ROWS: usize = 65_536;
const MAX_ATOMS: usize = 65_536;
const MAX_CELL_VISITS: usize = 2_097_152;

// Partition each lineage by both ends of all admitted spans. The atoms
// are disjoint, and offsets and identities never escape the reducer.
// Replaying a broad interval over many previously split atoms is work
// bounded as well as storage bounded.
#[derive(Default)]
struct Lineage {
    generation: u64,
    endpoints: Vec<u64>,
    initial: Vec<(u64, u64, State)>,
    observations: Vec<(u64, u64, TimeRange, Change)>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    Preexisting,
    Acquired,
    Unknown,
}

#[derive(Clone, Copy, Default)]
enum Current {
    #[default]
    Unknown,
    Private,
    Shared(Origin),
}

#[derive(Clone, Copy)]
enum Cohort {
    Absent,
    UnknownMembership,
    Pending,
    Restored(TimeRange),
    UnknownRestoration,
}

#[derive(Clone, Copy, Default)]
struct Cell {
    baseline: Option<State>,
    covered: bool,
    state: Current,
    touches_completion: bool,
    cohort: Option<Cohort>,
    previous_latest_ns: Option<u64>,
}

impl Cell {
    fn seed(&mut self, state: State) {
        self.covered = true;
        self.baseline = Some(match self.baseline {
            Some(previous) if previous != state => State::Unknown,
            _ => state,
        });
        self.state = match self.baseline {
            Some(State::Shared) => Current::Shared(Origin::Preexisting),
            Some(State::Private) => Current::Private,
            _ => Current::Unknown,
        };
    }

    fn snapshot(&mut self) {
        if self.cohort.is_some() {
            return;
        }
        let cohort = if self.touches_completion {
            Cohort::UnknownMembership
        } else {
            match self.state {
                Current::Shared(Origin::Acquired) => Cohort::Pending,
                Current::Unknown | Current::Shared(Origin::Unknown) => Cohort::UnknownMembership,
                Current::Private | Current::Shared(Origin::Preexisting) => Cohort::Absent,
            }
        };
        self.cohort = Some(cohort);
    }

    fn observe(&mut self, time: TimeRange, change: Change, w: Window) {
        self.covered = true;
        let definitely_after = time.earliest_ns > w.completion.latest_ns;
        if definitely_after {
            self.snapshot();
        } else if time.latest_ns >= w.completion.earliest_ns {
            // Neither record order nor sequence order resolves an
            // observation interval touching the completion interval.
            self.touches_completion = true;
        }

        let overlaps_prior = self
            .previous_latest_ns
            .is_some_and(|latest| latest >= time.earliest_ns);
        self.previous_latest_ns = Some(
            self.previous_latest_ns
                .map_or(time.latest_ns, |previous| previous.max(time.latest_ns)),
        );
        let crosses_horizon = time.latest_ns > w.continuous_through_ns;
        if overlaps_prior || crosses_horizon {
            self.state = Current::Unknown;
            match self.cohort {
                Some(Cohort::Pending) => self.cohort = Some(Cohort::UnknownRestoration),
                Some(Cohort::Restored(first)) if first.latest_ns >= time.earliest_ns => {
                    self.cohort = Some(Cohort::UnknownRestoration);
                }
                _ => {}
            }
            return;
        }

        match change {
            Change::Private => {
                self.state = Current::Private;
                if matches!(self.cohort, Some(Cohort::Pending)) {
                    self.cohort = Some(Cohort::Restored(time));
                }
            }
            Change::Shared => {
                self.state = Current::Shared(match self.state {
                    Current::Private => Origin::Acquired,
                    Current::Shared(origin) => origin,
                    Current::Unknown => Origin::Unknown,
                });
            }
            Change::Failed(_) => {
                self.state = Current::Unknown;
                if matches!(self.cohort, Some(Cohort::Pending)) {
                    self.cohort = Some(Cohort::UnknownRestoration);
                }
            }
        }
    }
}

fn add(total: &mut u64, bytes: u64) -> Result<(), Refusal> {
    *total = total.checked_add(bytes).ok_or(Refusal::Overflow)?;
    Ok(())
}

#[derive(Default)]
struct Fold {
    result: Summary,
    tracked: u64,
    retained_low: u128,
    retained_high: u128,
}

impl Fold {
    fn integral(&mut self, bytes: u64, delay: TimeRange) -> Result<(), Refusal> {
        // u64 * u64 always fits in u128. Checked scope sums prevent
        // incomplete arithmetic from becoming a saturated measurement.
        self.retained_low = self
            .retained_low
            .checked_add(u128::from(bytes) * u128::from(delay.earliest_ns))
            .ok_or(Refusal::Overflow)?;
        self.retained_high = self
            .retained_high
            .checked_add(u128::from(bytes) * u128::from(delay.latest_ns))
            .ok_or(Refusal::Overflow)?;
        Ok(())
    }

    fn accumulate(
        &mut self,
        mut cell: Cell,
        bytes: u64,
        w: Window,
        deadline_ns: u64,
    ) -> Result<(), Refusal> {
        if !cell.covered {
            return Ok(());
        }
        add(&mut self.tracked, bytes)?;
        if cell.baseline == Some(State::Shared) {
            add(&mut self.result.preexisting_shared_bytes, bytes)?;
        }
        let current_bytes = match cell.state {
            Current::Shared(_) => &mut self.result.shared_at_horizon_bytes,
            Current::Private => &mut self.result.private_at_horizon_bytes,
            Current::Unknown => &mut self.result.unknown_at_horizon_bytes,
        };
        add(current_bytes, bytes)?;

        if w.continuous_through_ns < w.completion.latest_ns {
            return add(&mut self.result.uncertain_membership_bytes, bytes);
        }
        cell.snapshot();
        match cell.cohort.unwrap_or(Cohort::UnknownMembership) {
            Cohort::Absent => return Ok(()),
            Cohort::UnknownMembership => {
                return add(&mut self.result.uncertain_membership_bytes, bytes);
            }
            _ => add(&mut self.result.cohort_bytes, bytes)?,
        }

        let delay = match cell.cohort {
            Some(Cohort::Restored(time)) => {
                // Both endpoints are strictly after the completion
                // interval; the signed interval difference is positive.
                let difference = TimeRange {
                    earliest_ns: time.earliest_ns - w.completion.latest_ns,
                    latest_ns: time.latest_ns - w.completion.earliest_ns,
                };
                add(&mut self.result.restored_bytes, bytes)?;
                self.result.completed_delay_ns = Some(match self.result.completed_delay_ns {
                    None => difference,
                    Some(previous) => TimeRange {
                        earliest_ns: previous.earliest_ns.min(difference.earliest_ns),
                        latest_ns: previous.latest_ns.max(difference.latest_ns),
                    },
                });
                if difference.latest_ns <= deadline_ns {
                    add(&mut self.result.within_limit_bytes, bytes)?;
                }
                difference
            }
            Some(Cohort::Pending) => {
                let observed = TimeRange {
                    earliest_ns: w.continuous_through_ns - w.completion.latest_ns,
                    latest_ns: w.continuous_through_ns - w.completion.earliest_ns,
                };
                add(&mut self.result.pending_bytes, bytes)?;
                self.result.pending_delay_lower_ns = Some(observed.earliest_ns);
                observed
            }
            _ => return add(&mut self.result.uncertain_restoration_bytes, bytes),
        };
        if delay.earliest_ns > deadline_ns {
            add(&mut self.result.beyond_limit_bytes, bytes)?;
        }
        self.integral(bytes, delay)
    }

    fn finish(mut self, w: Window) -> Summary {
        let r = &mut self.result;
        r.evidence_through_ns = w.continuous_through_ns;
        r.decision = if r.beyond_limit_bytes > 0 {
            Decision::BeyondLimit
        } else if r.uncertain_membership_bytes > 0
            || w.continuous_through_ns < w.completion.latest_ns
        {
            Decision::Inconclusive
        } else if r.cohort_bytes == 0 {
            Decision::NoEligibleCohort
        } else if r.within_limit_bytes == r.cohort_bytes {
            Decision::WithinLimit
        } else {
            Decision::Inconclusive
        };
        if r.cohort_bytes > 0
            && r.uncertain_membership_bytes == 0
            && r.uncertain_restoration_bytes == 0
            && w.continuous_through_ns == w.observe_until_ns
        {
            r.retained_byte_ns = Some((self.retained_low, self.retained_high));
        }
        self.result
    }
}

fn checked_end(span: Span<'_>, granularity: u64) -> Result<u64, Refusal> {
    if span.identity.is_empty()
        || span.identity.len() > 128
        || span.generation == 0
        || span.length == 0
        || !span.offset.is_multiple_of(granularity)
        || !span.length.is_multiple_of(granularity)
    {
        return Err(Refusal::InvalidObservation);
    }
    span.offset
        .checked_add(span.length)
        .ok_or(Refusal::InvalidObservation)
}

fn locate<'map, 'id>(
    table: &'map mut BTreeMap<&'id str, Lineage>,
    span: Span<'id>,
    end: u64,
) -> Result<&'map mut Lineage, Refusal> {
    let table_full = table.len() == MAX_LINEAGES;
    let lineage = match table.entry(span.identity) {
        Entry::Occupied(entry) => entry.into_mut(),
        Entry::Vacant(entry) if !table_full => entry.insert(Lineage {
            generation: span.generation,
            ..Lineage::default()
        }),
        Entry::Vacant(_) => return Err(Refusal::Budget),
    };
    if lineage.generation != span.generation {
        return Err(Refusal::AmbiguousGeneration);
    }
    lineage.endpoints.extend([span.offset, end]);
    Ok(lineage)
}

fn affected_cells<'a, T>(
    cells: &'a mut [T],
    endpoints: &[u64],
    start: u64,
    end: u64,
    remaining_visits: &mut usize,
) -> Result<&'a mut [T], Refusal> {
    let a = endpoints
        .binary_search(&start)
        .map_err(|_| Refusal::InvalidObservation)?;
    let b = endpoints
        .binary_search(&end)
        .map_err(|_| Refusal::InvalidObservation)?;
    *remaining_visits = remaining_visits.checked_sub(b - a).ok_or(Refusal::Budget)?;
    Ok(&mut cells[a..b])
}

/// Compare continuous temporary-state retention and current occupancy.
///
/// Inputs may arrive in file order. They are sorted by guest clock for
/// this analysis only, after the reader has independently verified the
/// original bytes and record order. Ambiguous overlapping timestamps
/// for the same atom remain ambiguous, regardless of sorting tie-breaks.
pub fn reduce<'id>(
    window: Window,
    baseline: &[(Span<'id>, State)],
    observations: &[Observation<'id>],
    deadline_ns: u64,
) -> Result<Summary, Refusal> {
    let w = window;
    if w.baseline_ns > w.completion.earliest_ns
        || w.completion.earliest_ns > w.completion.latest_ns
        || w.completion.latest_ns > w.observe_until_ns
        || w.continuous_through_ns < w.baseline_ns
        || w.continuous_through_ns > w.observe_until_ns
        || !w.granularity_bytes.is_power_of_two()
    {
        return Err(Refusal::InvalidWindow);
    }
    if baseline.len().saturating_add(observations.len()) > MAX_ROWS {
        return Err(Refusal::Budget);
    }

    let mut table = BTreeMap::new();
    for &(span, state) in baseline {
        let end = checked_end(span, w.granularity_bytes)?;
        let lineage = locate(&mut table, span, end)?;
        lineage.initial.push((span.offset, end, state));
    }
    let mut fold = Fold::default();
    for Observation { span, time, change } in observations.iter().copied() {
        if time.earliest_ns < w.baseline_ns
            || time.earliest_ns > time.latest_ns
            || time.latest_ns > w.observe_until_ns
        {
            return Err(Refusal::InvalidObservation);
        }
        let end = checked_end(span, w.granularity_bytes)?;
        if let Change::Failed(native_result) = change {
            add(
                fold.result
                    .failure_results
                    .entry(native_result)
                    .or_default(),
                1,
            )?;
        }
        if time.earliest_ns > w.continuous_through_ns {
            continue;
        }
        let lineage = locate(&mut table, span, end)?;
        lineage.observations.push((span.offset, end, time, change));
    }

    let mut life = episodes::Ledger::default();
    let mut remaining_atoms = MAX_ATOMS;
    let mut remaining_visits = MAX_CELL_VISITS;
    for Lineage {
        mut endpoints,
        initial,
        mut observations,
        ..
    } in table.into_values()
    {
        endpoints.sort_unstable();
        endpoints.dedup();
        let count = endpoints.len() - 1;
        remaining_atoms = remaining_atoms.checked_sub(count).ok_or(Refusal::Budget)?;
        let mut cells = vec![Cell::default(); count];
        for (start, end, state) in initial {
            for cell in affected_cells(&mut cells, &endpoints, start, end, &mut remaining_visits)? {
                cell.seed(state);
            }
        }
        observations.sort_unstable_by_key(|(_, _, t, _)| (t.earliest_ns, t.latest_ns));
        life.observe_lineage(&cells, &endpoints, &observations, w)?;
        for (start, end, time, change) in observations {
            for cell in affected_cells(&mut cells, &endpoints, start, end, &mut remaining_visits)? {
                cell.observe(time, change, w);
            }
        }
        for (cell, pair) in cells.into_iter().zip(endpoints.windows(2)) {
            fold.accumulate(cell, pair[1] - pair[0], w, deadline_ns)?;
        }
    }
    fold.result.episodes = life.finish(w);
    Ok(fold.finish(w))
}

#[cfg(test)]
#[path = "region_cleanup_tests.rs"]
mod tests;
