// SPDX-License-Identifier: GPL-3.0-or-later
//! Deadline-independent state history for the same admitted disjoint atoms.
//! Statistics describe bytes in eligible episodes, not objects or secrets.
use super::{
    Cell, Change, MAX_CELL_VISITS, Refusal, State, TimeRange, Window, add, affected_cells,
};
use std::collections::BTreeMap;

/// Descriptive measurements for exact, ordered state histories only.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct EpisodeSummary {
    /// Bytes with a known baseline and exact, continuous source history.
    pub qualified_bytes: u64,
    /// Touched bytes excluded for missing/uncertain baseline, ambiguity or failure.
    pub excluded_bytes: u64,
    /// Time covered from baseline to last justified observation (not workload time).
    pub window_ns: u64,
    /// Whether continuous evidence reached the requested analysis horizon.
    pub reached_requested_end: bool,
    /// Integral of baseline-shared atoms until first restoration or cutoff.
    pub inherited_byte_ns: u128,
    /// Integral of all newly started shared episodes, including open ones to cutoff.
    pub acquired_byte_ns: u128,
    /// Byte-weighted number of completed acquisitions (repeats count again).
    pub completed_byte_episodes: u128,
    /// Bytes with two or more witnessed private-to-shared transitions.
    pub repeated_acquired_bytes: u64,
    /// Bytes shared from the left boundary through cutoff; onset is not known.
    pub open_inherited_bytes: u64,
    /// Acquired bytes still shared at cutoff; not completed duration samples.
    pub open_acquired_bytes: u64,
    /// Largest elapsed lower bound among open acquisitions.
    pub open_max_elapsed_ns: Option<u64>,
    /// Nearest-rank byte-weighted median of completed acquisitions only.
    pub completed_p50_ns: Option<u64>,
    /// Nearest-rank byte-weighted p95 of completed acquisitions only.
    pub completed_p95_ns: Option<u64>,
    /// Exact maximum among completed acquisitions, not an anomaly verdict.
    pub completed_max_ns: Option<u64>,
    /// Distribution omitted if the distinct-duration budget was exceeded.
    pub quantile_budget_exceeded: bool,
}

const MAX_DURATIONS: usize = 4096;

#[derive(Default)]
pub(super) struct Ledger {
    summary: EpisodeSummary,
    weights: BTreeMap<u64, u128>,
    validation_visits: usize,
    replay_visits: usize,
}

#[derive(Clone, Copy, Default)]
struct Atom {
    bytes: u64,
    touched: bool,
    excluded: bool,
    previous: Option<u64>,
    start: Option<u64>,
    // 0 includes an open baseline episode; cap at 2 (all we report).
    acquired: u8,
}

impl Ledger {
    pub(super) fn observe_lineage(
        &mut self,
        cells: &[Cell],
        edges: &[u64],
        events: &[(u64, u64, TimeRange, Change)],
        w: Window,
    ) -> Result<(), Refusal> {
        let mut atoms: Vec<_> = cells
            .iter()
            .zip(edges.windows(2))
            .map(|(c, e)| Atom {
                bytes: e[1] - e[0],
                touched: c.covered,
                excluded: !matches!(c.baseline, Some(State::Private | State::Shared)),
                start: (c.baseline == Some(State::Shared)).then_some(w.baseline_ns),
                ..Atom::default()
            })
            .collect();

        // Preflight each affected atom so that a later tie cannot retroactively
        // invalidate a duration already added to the distribution. Cap both
        // extra passes by the same budget as the existing disjoint reducer.
        let mut available = MAX_CELL_VISITS - self.validation_visits;
        for &(start, end, t, c) in events {
            for a in affected_cells(&mut atoms, edges, start, end, &mut available)? {
                a.touched = true;
                a.excluded |= matches!(c, Change::Failed(_))
                    || t.earliest_ns != t.latest_ns
                    || t.earliest_ns <= w.baseline_ns
                    || t.latest_ns > w.continuous_through_ns
                    || a.previous.is_some_and(|p| p >= t.earliest_ns);
                a.previous = Some(t.latest_ns);
            }
        }
        self.validation_visits = MAX_CELL_VISITS - available;
        let mut available = MAX_CELL_VISITS - self.replay_visits;
        for &(start, end, t, c) in events {
            for a in affected_cells(&mut atoms, edges, start, end, &mut available)? {
                if a.excluded {
                    continue;
                }
                match c {
                    Change::Shared if a.start.is_none() => {
                        a.start = Some(t.earliest_ns);
                        a.acquired = (a.acquired + 1).min(2);
                    }
                    Change::Private => {
                        if let Some(at) = a.start.take() {
                            self.record(a.bytes, t.earliest_ns - at, a.acquired != 0, true)?;
                        }
                    }
                    _ => {}
                }
            }
        }
        self.replay_visits = MAX_CELL_VISITS - available;
        for a in atoms {
            if !a.touched {
                continue;
            }
            if a.excluded {
                add(&mut self.summary.excluded_bytes, a.bytes)?;
                continue;
            }
            add(&mut self.summary.qualified_bytes, a.bytes)?;
            if a.acquired >= 2 {
                add(&mut self.summary.repeated_acquired_bytes, a.bytes)?;
            }
            if let Some(at) = a.start {
                self.record(
                    a.bytes,
                    w.continuous_through_ns - at,
                    a.acquired != 0,
                    false,
                )?;
            }
        }
        Ok(())
    }

    fn record(&mut self, bytes: u64, dt: u64, acquired: bool, closed: bool) -> Result<(), Refusal> {
        let s = &mut self.summary;
        let total = if acquired {
            &mut s.acquired_byte_ns
        } else {
            &mut s.inherited_byte_ns
        };
        *total = total
            .checked_add(u128::from(bytes) * u128::from(dt))
            .ok_or(Refusal::Overflow)?;
        if !acquired {
            if !closed {
                add(&mut s.open_inherited_bytes, bytes)?;
            }
            return Ok(());
        }
        if !closed {
            add(&mut s.open_acquired_bytes, bytes)?;
            s.open_max_elapsed_ns = Some(s.open_max_elapsed_ns.map_or(dt, |x| x.max(dt)));
            return Ok(());
        }
        s.completed_byte_episodes += u128::from(bytes); // <= u64::MAX * visit budget
        s.completed_max_ns = Some(s.completed_max_ns.map_or(dt, |x| x.max(dt)));
        if !s.quantile_budget_exceeded {
            if self.weights.len() >= MAX_DURATIONS && !self.weights.contains_key(&dt) {
                s.quantile_budget_exceeded = true;
                self.weights.clear();
            } else {
                *self.weights.entry(dt).or_default() += u128::from(bytes);
            }
        }
        Ok(())
    }

    pub(super) fn finish(mut self, w: Window) -> EpisodeSummary {
        let s = &mut self.summary;
        s.window_ns = w.continuous_through_ns - w.baseline_ns;
        s.reached_requested_end = w.continuous_through_ns == w.observe_until_ns;
        if s.completed_byte_episodes > 0 && !s.quantile_budget_exceeded {
            let rank50 = s.completed_byte_episodes.div_ceil(2);
            let rank95 = (s.completed_byte_episodes * 95).div_ceil(100);
            let mut weight = 0;
            for (dt, n) in self.weights {
                weight += n;
                if weight >= rank50 && s.completed_p50_ns.is_none() {
                    s.completed_p50_ns = Some(dt);
                }
                if weight >= rank95 {
                    s.completed_p95_ns = Some(dt);
                    break;
                }
            }
        }
        self.summary
    }
}
