// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared analysis math: checked sums, floor means, estimated quantiles.
//!
//! Lifetime quantiles use a histogram of whole nanoseconds with 8 steps
//! for each power of two; values below 16 have a step of their own. The
//! estimate for a percentile fraction is the upper edge of the step that
//! holds nearest rank ceil(p*n), computed without overflowing p*n: never
//! too low, and less than 13 % too high. Estimates always render with
//! measurement=estimated plus interval and sample-count metadata;
//! exact mean/count/min/max stay separate rows.

use crate::model::validate::checked_add;

/// One math precondition failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsError {
    /// Human-readable failure.
    pub message: String,
}

impl MetricsError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for MetricsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for MetricsError {}

/// Floor-division mean; a zero sample count raises.
pub fn floor_mean(total: u64, count: u64) -> Result<u64, MetricsError> {
    if count == 0 {
        return Err(MetricsError::new("mean of zero samples"));
    }
    Ok(total / count)
}

/// Steps for each power of two, as a power of two.
const STEP_BITS: u32 = 3;
const STEPS: usize = 1 << STEP_BITS;
const BUCKETS: usize = STEPS * (64 - STEP_BITS as usize + 1);

/// Histogram bucket for one nanosecond duration.
fn bucket_of(v: u64) -> usize {
    let shift = (u64::BITS - v.leading_zeros()).saturating_sub(STEP_BITS + 1);
    // The top 4 bits of a large value: 8 to 15.
    shift as usize * STEPS + (v >> shift) as usize
}

/// Inclusive upper edge of one histogram bucket.
fn bucket_upper_edge(bucket: usize) -> u64 {
    let shift = (bucket / STEPS).saturating_sub(1);
    let top = (bucket - shift * STEPS) as u64;
    (top << shift) | ((1 << shift) - 1)
}

/// Nearest rank ceil(num*n/den) without overflowing num*n.
///
/// Requires 0 < num <= den <= 1000000 and n > 0. The quotient
/// splits as q*num + ceil(r*num/den), where each term fits
/// because the rank never exceeds n.
pub fn estimate_rank(num: i64, den: i64, n: u64) -> Result<u64, MetricsError> {
    if den <= 0 || num <= 0 || num > den || den > 1000000 {
        return Err(MetricsError::new("bad percentile fraction"));
    }
    if n == 0 {
        return Err(MetricsError::new("rank of zero samples"));
    }
    let den64 = den as u64;
    let num64 = num as u64;
    let q = n / den64;
    let r = n % den64;
    let head = q * num64;
    let tail = (r * num64).div_ceil(den64);
    Ok(head + tail)
}

/// Integer histogram for estimated quantiles.
#[derive(Debug, Clone)]
pub struct QuantileBuckets {
    buckets: Vec<u64>,
    total: u64,
}

impl QuantileBuckets {
    /// Empty histogram.
    pub fn new() -> Self {
        Self {
            buckets: vec![0; BUCKETS],
            total: 0,
        }
    }

    /// Record one duration.
    pub fn add(&mut self, v: u64) -> Result<(), MetricsError> {
        let b = bucket_of(v);
        self.buckets[b] =
            checked_add(self.buckets[b], 1).map_err(|e| MetricsError::new(e.message))?;
        self.total = checked_add(self.total, 1).map_err(|e| MetricsError::new(e.message))?;
        Ok(())
    }

    /// Upper edge of the bucket holding rank ceil(num*n/den).
    pub fn estimate(&self, num: i64, den: i64) -> Result<u64, MetricsError> {
        let rank = estimate_rank(num, den, self.total)?;
        let mut cum = 0u64;
        for (b, count) in self.buckets.iter().enumerate() {
            cum += *count;
            if cum >= rank {
                return Ok(bucket_upper_edge(b));
            }
        }
        Err(MetricsError::new("empty histogram"))
    }
}

impl Default for QuantileBuckets {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floor_mean_basic() {
        assert_eq!(floor_mean(9, 4).unwrap(), 2);
        assert_eq!(floor_mean(0, 3).unwrap(), 0);
        assert!(floor_mean(1, 0).is_err());
    }

    #[test]
    fn a_step_is_exact_below_16_and_at_most_an_eighth_wide_above() {
        for v in 0..16 {
            assert_eq!(bucket_upper_edge(bucket_of(v)), v);
        }
        assert_eq!(bucket_of(u64::MAX), BUCKETS - 1);
        assert_eq!(bucket_upper_edge(BUCKETS - 1), u64::MAX);
        let mut last = 0;
        for shift in 0..60 {
            for low in 16..32u64 {
                let v = (low << shift) + (low & ((1 << shift) - 1));
                let (bucket, edge) = (bucket_of(v), bucket_upper_edge(bucket_of(v)));
                assert!(edge >= v && edge - v < v / 8, "{v} {edge}");
                assert!(bucket >= last, "{v}");
                assert_eq!(bucket_of(edge), bucket);
                if let Some(next) = edge.checked_add(1) {
                    assert_eq!(bucket_of(next), bucket + 1);
                }
                last = bucket;
            }
        }
    }

    #[test]
    fn estimate_rank_values() {
        // ceil(50*4/100) = 2, ceil(99*4/100) = 4.
        assert_eq!(estimate_rank(50, 100, 4).unwrap(), 2);
        assert_eq!(estimate_rank(99, 100, 4).unwrap(), 4);
        assert_eq!(estimate_rank(50, 100, 1).unwrap(), 1);
        // No overflow for p*n near the u64 ceiling: ceil(99*n/100)
        // equals n - floor(n/100).
        assert_eq!(
            estimate_rank(99, 100, u64::MAX).unwrap(),
            18262276632972456099
        );
        assert!(estimate_rank(50, 100, 0).is_err());
        assert!(estimate_rank(0, 100, 4).is_err());
        assert!(estimate_rank(101, 100, 4).is_err());
        assert!(estimate_rank(50, 0, 4).is_err());
    }

    #[test]
    fn histogram_lifetime_vector() {
        let mut h = QuantileBuckets::new();
        h.add(1).unwrap();
        h.add(2).unwrap();
        h.add(3).unwrap();
        h.add(4).unwrap();
        assert_eq!(h.estimate(50, 100).unwrap(), 2);
        assert_eq!(h.estimate(99, 100).unwrap(), 4);
    }

    #[test]
    fn histogram_single_zero() {
        let mut h = QuantileBuckets::new();
        h.add(0).unwrap();
        assert_eq!(h.estimate(50, 100).unwrap(), 0);
    }
}
