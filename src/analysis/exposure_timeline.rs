// SPDX-License-Identifier: GPL-3.0-or-later
//! Summarize sampled control modes without inferring continuous state.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Mode {
    Strict,
    Permissive,
}

/// One usable point, at a capture-relative monotonic timestamp.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Observation {
    pub(crate) mode: Mode,
    pub(crate) time_ns: u64,
}

/// `None` represents an unusable observation at a known logical tick.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Tick {
    pub(crate) epoch: u64,
    pub(crate) ordinal: u64,
    pub(crate) observed: Option<Observation>,
}

/// Two useful point observations bounding at least one mode change.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Transition {
    pub(crate) before: Observation,
    pub(crate) after: Observation,
}

/// Counts of points and links, not a reconstruction of continuous state.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Timeline {
    pub(crate) strict: usize,
    pub(crate) permissive: usize,
    pub(crate) unusable_ticks: usize,
    pub(crate) repeated: usize,
    pub(crate) changes: usize,
    pub(crate) censored_links: usize,
    pub(crate) brackets: Vec<Transition>,
}

pub(crate) fn summarize(ticks: &[Tick], complete_roster: bool) -> Timeline {
    // There is at most one observation per singleton and tick, even
    // when two input points agree. Do not select one under ambiguity.
    let mut by_tick = BTreeMap::new();
    for tick in ticks {
        by_tick
            .entry((tick.epoch, tick.ordinal))
            .and_modify(|point| *point = None)
            .or_insert(tick.observed);
    }
    let mut out = Timeline::default();
    let mut previous: Option<(u64, u64, Observation)> = None;
    for ((epoch, ordinal), observed) in by_tick {
        let Some(after) = observed else {
            out.unusable_ticks += 1;
            continue;
        };
        match after.mode {
            Mode::Strict => out.strict += 1,
            Mode::Permissive => out.permissive += 1,
        }
        if let Some((before_epoch, before_ordinal, before)) = previous {
            if !complete_roster
                || before_epoch != epoch
                || before_ordinal.checked_add(1) != Some(ordinal)
                || before.time_ns >= after.time_ns
            {
                out.censored_links += 1;
            } else if before.mode == after.mode {
                out.repeated += 1;
            } else {
                out.changes += 1;
                if out.brackets.len() < 8 {
                    out.brackets.push(Transition { before, after });
                }
            }
        }
        previous = Some((epoch, ordinal, after));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{Mode::*, Observation, Tick, Transition, summarize};

    fn point(ordinal: u64, time_ns: u64, mode: super::Mode) -> Tick {
        Tick {
            epoch: 0,
            ordinal,
            observed: Some(Observation { mode, time_ns }),
        }
    }

    #[test]
    fn sampled_changes_and_repeated_values_are_distinct() {
        let open = point(0, 0, Strict);
        let repeated = point(1, 1_000_000_012, Strict);
        let changed = point(2, 2_000_000_024, Permissive);
        let close = point(3, 2_040_000_000, Strict);
        let result = summarize(&[changed, open, close, repeated], true);
        assert_eq!((result.strict, result.permissive), (3, 1));
        assert_eq!(
            (result.repeated, result.changes, result.censored_links),
            (1, 2, 0)
        );
        assert_eq!(
            result.brackets,
            [
                Transition {
                    before: repeated.observed.unwrap(),
                    after: changed.observed.unwrap()
                },
                Transition {
                    before: changed.observed.unwrap(),
                    after: close.observed.unwrap()
                },
            ]
        );
    }

    #[test]
    fn skips_unknowns_duplicates_reversed_clock_and_new_epochs_censor_links() {
        let ticks = [
            point(0, 0, Strict),
            // Tick 1 skipped.
            point(2, 20, Permissive),
            Tick {
                observed: None,
                ..point(3, 30, Strict)
            },
            point(4, 40, Strict),
            point(4, 40, Strict), // Same value is still a duplicate.
            point(5, 50, Permissive),
            point(6, 40, Strict), // Reversed timestamp.
            Tick {
                epoch: 1,
                ..point(7, 70, Permissive)
            },
            Tick {
                epoch: 1,
                ..point(8, 80, Strict)
            },
        ];
        let result = summarize(&ticks, true);
        assert_eq!(
            (result.strict, result.permissive, result.unusable_ticks),
            (3, 3, 2)
        );
        assert_eq!(
            (result.repeated, result.changes, result.censored_links),
            (0, 1, 4)
        );
        assert_eq!(result.brackets.len(), 1);
    }

    #[test]
    fn incomplete_roster_reports_points_but_does_not_infer_adjacency() {
        let result = summarize(&[point(0, 0, Permissive), point(1, 10, Strict)], false);
        assert_eq!((result.strict, result.permissive), (1, 1));
        assert_eq!(
            (result.repeated, result.changes, result.censored_links),
            (0, 0, 1)
        );
        assert!(result.brackets.is_empty());
    }

    #[test]
    fn detail_bound_never_truncates_counts() {
        let ticks = (0..100)
            .map(|tick| point(tick, tick, if tick % 2 == 0 { Strict } else { Permissive }))
            .collect::<Vec<_>>();
        let result = summarize(&ticks, true);
        assert_eq!(result.changes, 99);
        assert_eq!(result.brackets.len(), 8);
    }
}
