// SPDX-License-Identifier: GPL-3.0-or-later
//! Bounded distribution of durations.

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
}
