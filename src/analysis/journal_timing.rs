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

const REQUEST_PAGE_BANDS: [&str; 6] = ["0", "1", "2-16", "17-512", "513+", "unknown"];

fn request_page_band(pages: Option<u64>) -> usize {
    match pages {
        Some(0) => 0,
        Some(1) => 1,
        Some(2..=16) => 2,
        Some(17..=512) => 3,
        Some(_) => 4,
        None => 5,
    }
}

// Exact 0..31 ns, then sixteen equal-width buckets per power-of-two range.
// A percentile is reported as an inclusive interval, not a bucket midpoint.
const BITS: u32 = 4;
const PARTS: usize = 1 << BITS;
const FLOOR_POWER: u32 = BITS + 1;
const EXACT: usize = 1 << FLOOR_POWER;
const BUCKETS: usize = EXACT + PARTS * (64 - FLOOR_POWER as usize);
// Small observed groups can report their precise empirical ranks
// without keeping an unbounded list of durations.
const EXACT_COHORT: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct Distribution {
    buckets: [u64; BUCKETS],
    exact: [u64; EXACT_COHORT],
    pub(crate) samples: u64,
    min: u64,
    max: u64,
}

impl Default for Distribution {
    fn default() -> Self {
        Self {
            buckets: [0; BUCKETS],
            exact: [0; EXACT_COHORT],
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
    let step = 1u64 << (power - BITS);
    EXACT + PARTS * (power - FLOOR_POWER) as usize + ((ns - (1u64 << power)) / step) as usize
}

fn bounds(index: usize) -> (u64, u64) {
    if index < EXACT {
        return (index as u64, index as u64);
    }
    let ordinal = index - EXACT;
    let power = ordinal as u32 / PARTS as u32 + FLOOR_POWER;
    let step = 1u64 << (power - BITS);
    let lo = (1u64 << power) + (ordinal as u64 % PARTS as u64) * step;
    (lo, lo + (step - 1))
}

impl Distribution {
    pub(crate) fn observe(&mut self, ns: u64) {
        self.buckets[bucket(ns)] += 1;
        if self.samples < EXACT_COHORT as u64 {
            self.exact[self.samples as usize] = ns;
        }
        self.samples += 1;
        self.min = self.min.min(ns);
        self.max = self.max.max(ns);
    }

    pub(crate) fn extrema(&self) -> Option<(u64, u64)> {
        (self.samples != 0).then_some((self.min, self.max))
    }

    pub(crate) fn percentile(&self, rank_pct: u32) -> Option<(u64, u64)> {
        self.extrema()?;
        if !(1..=100).contains(&rank_pct) {
            return None;
        }
        let rank = (u128::from(self.samples) * u128::from(rank_pct)).div_ceil(100) as u64;
        if self.samples <= EXACT_COHORT as u64 {
            let mut rows = self.exact;
            let (_, value, _) =
                rows[..self.samples as usize].select_nth_unstable(rank as usize - 1);
            return Some((*value, *value));
        }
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
    // Sparse and bounded: no allocation per event, only the first
    // retained sample in each direction/outcome/request-size cohort.
    size_bands: [Option<Box<Distribution>>; 4 * REQUEST_PAGE_BANDS.len()],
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
    pub(crate) fn requested_size_bands(
        &self,
    ) -> impl Iterator<Item = (&'static str, &'static str, &'static str, &Distribution)> {
        self.size_bands.iter().enumerate().filter_map(|(i, stats)| {
            let (direction, outcome) = GROUP_LABELS[i / REQUEST_PAGE_BANDS.len()];
            let band = REQUEST_PAGE_BANDS[i % REQUEST_PAGE_BANDS.len()];
            Some((direction, outcome, band, stats.as_deref()?))
        })
    }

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
            let group = dir * 2 + outcome;
            self.outcomes[group].observe(ns);
            let request = &ev.journal.requested_pages;
            let band = request_page_band(request.has.then_some(request.value));
            self.size_bands[group * REQUEST_PAGE_BANDS.len() + band]
                .get_or_insert_with(Box::default)
                .observe(ns);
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
    fn small_cohorts_report_exact_ecdf_ranks_even_in_coarse_buckets() {
        let mut d = Distribution::default();
        for i in (0..24).rev() {
            d.observe(90_000 + 13 * i);
        }
        assert_eq!(d.percentile(50), Some((90_143, 90_143)));
        assert_eq!(d.percentile(95), Some((90_286, 90_286)));
    }

    #[test]
    fn exact_prefix_and_dense_fallback_preserve_bounds_and_multiplicity() {
        let mut d = Distribution::default();
        let mut data = Vec::new();
        let edge_values = [u64::MAX, 0, 0, 24, 2, u64::MAX, 89];
        for i in 0..(EXACT_COHORT * 3 + 1) {
            let sample = if i < edge_values.len() {
                edge_values[i]
            } else {
                (73 * i as u64 % 822) + 52_500
            };
            data.push(sample);
            d.observe(sample);
            let mut reference = data.clone();
            reference.sort_unstable();
            assert_eq!(d.samples as usize, reference.len());
            assert_eq!(d.extrema(), Some((reference[0], reference[i])));
            for pct in 1..=100u32 {
                let rank = (reference.len() * pct as usize).div_ceil(100) - 1;
                let bound = d.percentile(pct).unwrap();
                if reference.len() <= EXACT_COHORT {
                    assert_eq!(bound, (reference[rank], reference[rank]));
                } else {
                    assert!((bound.0..=bound.1).contains(&reference[rank]));
                }
            }
        }
        assert_eq!(d.percentile(0), None);
        assert_eq!(d.percentile(101), None);
    }

    #[test]
    fn finer_resolution_separates_median_and_tail_on_close_timings() {
        let mut dist = Distribution::default();
        for ns in 5200..=6100 {
            dist.observe(ns);
        }
        assert_eq!(dist.percentile(50), Some((5632, 5887)));
        assert_eq!(dist.percentile(95), Some((5888, 6100)));
    }

    #[test]
    fn coarse_request_page_bands_do_not_round_unknown_to_zero() {
        for (size, band) in [
            (None, "unknown"),
            (Some(0), "0"),
            (Some(1), "1"),
            (Some(2), "2-16"),
            (Some(16), "2-16"),
            (Some(17), "17-512"),
            (Some(512), "17-512"),
            (Some(513), "513+"),
            (Some(u64::MAX), "513+"),
        ] {
            assert_eq!(REQUEST_PAGE_BANDS[request_page_band(size)], band);
        }
    }

    #[test]
    fn size_bands_keep_close_and_slow_ranks_separate_without_changing_pooled_counts() {
        let mut timing = JournalTiming::default();
        let mut event = Event {
            ts_ns: 130_000,
            ..Event::default()
        };
        event.journal.direction = "decrypt".to_string();
        event.journal.entry_ns.has = true;
        event.journal.requested_pages.has = true;
        for (pages, duration) in [(1, 80), (512, 90_000)] {
            event.journal.entry_ns.value = event.ts_ns - duration;
            event.journal.requested_pages.value = pages;
            timing.matched(&event);
        }
        let rows: Vec<_> = timing.requested_size_bands().collect();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].2, "1");
        assert_eq!(rows[0].3.percentile(95), Some((80, 80)));
        assert_eq!(rows[1].2, "17-512");
        assert_eq!(rows[1].3.percentile(95), Some((90_000, 90_000)));
        assert_eq!(timing.outcomes[0].samples, 2);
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
