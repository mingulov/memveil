// SPDX-License-Identifier: GPL-3.0-or-later
//! Timing of retained conversion-wrapper entry/return pairs only.
//! No absolute timestamps, tokens or lengths leave this reducer.

use crate::model::event::Event;

pub(crate) const GROUP_LABELS: [(&str, &str); 4] = [
    ("decrypt", "success"),
    ("decrypt", "failure"),
    ("encrypt", "success"),
    ("encrypt", "failure"),
];

// Exact 0..7 ns, then four equal-width buckets per power-of-two range.
// A percentile is reported as an inclusive interval, not a bucket midpoint.
const EXACT: usize = 8;
const BUCKETS: usize = EXACT + 4 * (64 - 3);

#[derive(Debug, Clone)]
pub(crate) struct Distribution {
    buckets: [u64; BUCKETS],
    pub(crate) samples: u64,
    min: u64,
    max: u64,
}

impl Default for Distribution {
    fn default() -> Self {
        Self {
            buckets: [0; BUCKETS],
            samples: 0,
            min: u64::MAX,
            max: 0,
        }
    }
}

fn bucket(ns: u64) -> usize {
    if ns < EXACT as u64 {
        return ns as usize;
    }
    let power = ns.ilog2();
    let step = 1u64 << (power - 2);
    EXACT + 4 * (power as usize - 3) + ((ns - (1u64 << power)) / step) as usize
}

fn bounds(index: usize) -> (u64, u64) {
    if index < EXACT {
        return (index as u64, index as u64);
    }
    let ordinal = index - EXACT;
    let power = ordinal / 4 + 3;
    let step = 1u64 << (power - 2);
    let lo = (1u64 << power) + (ordinal as u64 % 4) * step;
    (lo, lo + (step - 1))
}

impl Distribution {
    pub(crate) fn observe(&mut self, ns: u64) {
        self.buckets[bucket(ns)] += 1;
        self.samples += 1;
        self.min = self.min.min(ns);
        self.max = self.max.max(ns);
    }

    pub(crate) fn extrema(&self) -> Option<(u64, u64)> {
        (self.samples != 0).then_some((self.min, self.max))
    }

    pub(crate) fn percentile(&self, rank_pct: u32) -> Option<(u64, u64)> {
        self.extrema()?;
        let rank = (u128::from(self.samples) * u128::from(rank_pct)).div_ceil(100) as u64;
        let mut seen = 0;
        for (i, &n) in self.buckets.iter().enumerate() {
            seen += n;
            if n != 0 && seen >= rank {
                let (lo, hi) = bounds(i);
                return Some((lo.max(self.min), hi.min(self.max)));
            }
        }
        None
    }
}

#[derive(Debug, Clone, Default)]
pub(crate) struct JournalTiming {
    pub(crate) outcomes: [Distribution; 4],
    pub(crate) unmatched_by_direction: [u64; 2],
    pub(crate) untimed_matched: u64,
}

fn direction(ev: &Event) -> Option<usize> {
    match ev.journal.direction.as_str() {
        "decrypt" => Some(0),
        "encrypt" => Some(1),
        _ => None,
    }
}

impl JournalTiming {
    pub(crate) fn unmatched(&mut self, ev: &Event) {
        if let Some(dir) = direction(ev) {
            self.unmatched_by_direction[dir] += 1;
        }
    }

    /// Called only after the journal analyzer claims an admitted token.
    pub(crate) fn matched(&mut self, ev: &Event) {
        let result = direction(ev).zip(
            ev.journal
                .entry_ns
                .has
                .then(|| ev.ts_ns.checked_sub(ev.journal.entry_ns.value))
                .flatten(),
        );
        if let Some((dir, ns)) = result {
            let outcome = usize::from(ev.journal.native_result != 0);
            self.outcomes[dir * 2 + outcome].observe(ns);
        } else {
            self.untimed_matched += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_histogram_edges_round_trip_without_overflow() {
        let mut prior = None;
        for index in 0..BUCKETS {
            let (lo, hi) = bounds(index);
            assert_eq!(bucket(lo), index);
            assert_eq!(bucket(hi), index);
            if let Some(upper) = prior {
                assert_eq!(lo, upper + 1);
            }
            prior = Some(hi);
        }
        assert_eq!(prior, Some(u64::MAX));
    }

    #[test]
    fn percentile_bounds_contain_exact_sorted_ranks_and_empty_is_unknown() {
        let mut dist = Distribution::default();
        assert_eq!(dist.percentile(95), None);
        let samples = [90, 0, 900, 12, 7, 600, u64::MAX, 81, 1024, 17, 8, 1025];
        for ns in samples {
            dist.observe(ns);
        }
        let mut exact = samples;
        exact.sort_unstable();
        for percentile in 1..=100 {
            let rank = (samples.len() * percentile as usize).div_ceil(100);
            let (lo, hi) = dist.percentile(percentile).unwrap();
            assert!((lo..=hi).contains(&exact[rank - 1]));
        }
        assert_eq!(dist.extrema(), Some((0, u64::MAX)));
    }

    #[test]
    fn a_missing_or_inverted_pair_is_never_zero_latency() {
        let mut timing = JournalTiming::default();
        let mut ev = Event::default();
        ev.journal.direction = "decrypt".to_string();
        timing.unmatched(&ev);
        timing.matched(&ev);
        ev.journal.entry_ns.has = true;
        ev.journal.entry_ns.value = 2;
        ev.ts_ns = 1;
        timing.matched(&ev);
        assert_eq!(timing.untimed_matched, 2);
        assert_eq!(timing.unmatched_by_direction, [1, 0]);
        assert_eq!(timing.outcomes[0].samples, 0);
        ev.ts_ns = 2;
        timing.matched(&ev);
        assert_eq!(timing.outcomes[0].extrema(), Some((0, 0)));
    }
}
