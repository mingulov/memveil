// SPDX-License-Identifier: GPL-3.0-or-later
//! Pool sample tracker and pressure-rule inputs.
//!
//! Each pool id names one pool generation, so streaks never span a
//! re-creation. A sample qualifies only with byte units, a known
//! positive capacity, known usage, and usage at or above 90% of
//! that sample's contemporaneous capacity. Pressure needs three
//! consecutive qualifying samples; a missing half, a zero or
//! unknown capacity, a foreign unit, or a below-threshold reading
//! resets the streak. Each available gauge still lands
//! independently: a missing half resets only the streak, never
//! the known gauge. Pool metrics stay scoped to observed pools:
//! missing pool support never erases allocation evidence and never
//! implies an empty pool. Detail-channel loss (an observed gap or a
//! loss the engine propagates) degrades every gauge to partial:
//! a hidden sample may be the latest one.

use std::collections::BTreeMap;

use crate::model::event::Event;
use crate::model::identity::POOL_MAX;
use crate::model::metric::Metric;
use crate::model::validate::format_u64;

const MAX_POOL_DETAIL: usize = 256;

#[derive(Debug, Clone, Default)]
struct PoolState {
    streak: usize,
    has_used: bool,
    used: u64,
    /// The highest of all samples.
    most_used: u64,
    has_cap: bool,
    cap: u64,
    has_hiwater: bool,
    hiwater: u64,
    failed: Option<u64>,
    /// A sample came without a usable peak.
    untracked: bool,
    samples: usize,
    invalid: usize,
}

/// 90% of capacity without overflow: cap - floor(cap/10).
fn pressure_threshold(capacity: u64) -> u64 {
    capacity - capacity / 10
}

/// Bounded per-generation pool sampling state.
#[derive(Debug, Clone)]
pub struct PoolTracker<const POOL_N: usize = POOL_MAX> {
    pools: BTreeMap<String, PoolState>,
    samples: usize,
    refused: usize,
    detail_loss: bool,
    notes: Vec<String>,
}

impl<const POOL_N: usize> PoolTracker<POOL_N> {
    /// Empty tracker.
    pub fn new() -> Self {
        Self {
            pools: BTreeMap::new(),
            samples: 0,
            refused: 0,
            detail_loss: false,
            notes: Vec::new(),
        }
    }

    /// True once any pool sample was consumed.
    pub fn sees_pools(&self) -> bool {
        self.samples > 0
    }

    /// Break the proved streak: a hidden sample may be below threshold.
    pub fn note_detail_loss(&mut self) {
        self.detail_loss = true;
        for st in self.pools.values_mut() {
            st.streak = 0;
        }
    }

    fn coverage(&self, overlay_detail_loss: bool) -> String {
        if self.detail_loss || overlay_detail_loss {
            return "partial".to_string();
        }
        "complete_for_scope".to_string()
    }

    /// Pools beyond the per-pool detail budget: their gauges
    /// never entered per-pool rows, so the prose headline
    /// qualifies its total against this count. Prose-only: no
    /// metric row carries it, keeping JSON byte-identical.
    pub fn withheld_from_detail(&self) -> u64 {
        self.pools.len().saturating_sub(MAX_POOL_DETAIL) as u64
    }

    /// Pool samples refused after the table filled: each one
    /// named an untracked pool id, so the true pool total is
    /// unknown past the tracked count. Prose-only, like the
    /// withheld count.
    pub fn refused_samples(&self) -> u64 {
        self.refused as u64
    }

    /// Human-readable bounds/anomaly notes for the report.
    pub fn limitations(&self) -> Vec<String> {
        let mut out = self.notes.clone();
        if self.refused > 0 {
            out.push(format!(
                "{} pool samples refused (pool table exhausted).",
                self.refused
            ));
        }
        let pools = self.pools.len();
        if pools > MAX_POOL_DETAIL {
            out.push(format!(
                "{} pools withheld from per-pool rows ({}-pool detail budget).",
                pools - MAX_POOL_DETAIL,
                MAX_POOL_DETAIL
            ));
        }
        out
    }

    /// Fold one event; samples change state, detail gaps degrade.
    pub fn consume(&mut self, ev: &Event) {
        if ev.kind == "gap" {
            if ev.gap.channel == "detail" {
                self.note_detail_loss();
            }
            return;
        }
        if ev.kind != "pool_sample" {
            return;
        }
        self.samples += 1;
        let pool = ev.pool.pool_id.clone();
        if pool.is_empty() {
            self.note_once("pool sample without identity ignored");
            return;
        }
        if !self.pools.contains_key(&pool) {
            if self.pools.len() >= POOL_N {
                self.refused += 1;
                return;
            }
            self.pools.insert(pool.clone(), PoolState::default());
        }
        if ev.pool.unit != "bytes" {
            if let Some(st) = self.pools.get_mut(&pool) {
                st.samples += 1;
                st.invalid += 1;
                st.streak = 0;
            }
            self.note_once(&format!("non-byte pool sample ignored for {pool}"));
            return;
        }
        let zero_cap = ev.pool.has_capacity && ev.pool.capacity_bytes == 0;
        if zero_cap {
            self.note_once("zero pool capacity cannot form a ratio");
        }
        if let Some(st) = self.pools.get_mut(&pool) {
            st.samples += 1;
            // Each available gauge lands independently; only the
            // pressure streak needs both halves of one sample.
            // Hiwater lands independently too: it is a lifetime
            // mark, not a streak input.
            if ev.pool.has_used {
                st.has_used = true;
                st.used = ev.pool.used_bytes;
                st.most_used = st.most_used.max(st.used);
            }
            if let Some(peak) = ev.pool.usable_hiwater() {
                st.has_hiwater = true;
                st.hiwater = peak;
                st.untracked = false;
            } else if ev.pool.has_hiwater || ev.pool.reason == "untracked" {
                st.untracked = true;
            }
            st.failed = ev.pool.refused_requests.or(st.failed);
            let mut usable_cap = false;
            let mut cap = 0u64;
            if ev.pool.has_capacity && !zero_cap {
                st.has_cap = true;
                st.cap = ev.pool.capacity_bytes;
                cap = ev.pool.capacity_bytes;
                usable_cap = true;
            }
            if !ev.pool.has_used || !usable_cap {
                st.invalid += 1;
                st.streak = 0;
                return;
            }
            if ev.pool.used_bytes >= pressure_threshold(cap) {
                st.streak += 1;
            } else {
                st.streak = 0;
            }
        }
    }

    fn note_once(&mut self, text: &str) {
        if !self.notes.iter().any(|n| n == text) {
            self.notes.push(text.to_string());
        }
    }

    /// Per-pool rows in sorted pool order.
    ///
    /// The overlay renders call-local detail uncertainty (a
    /// dropped tail) without latching tracker state: gauge
    /// coverage degrades and the proved streak reads zero in
    /// this view only, so a partial snapshot cannot alter
    /// later facts. Past the detail budget the per-pool rows
    /// stop; the withheld count travels prose-only through
    /// [`PoolTracker::withheld_from_detail`], never as a row.
    pub fn metrics(&self, window: &str, overlay_detail_loss: bool) -> Vec<Metric> {
        let mut out = Vec::new();
        let kept = self.pools.len().min(MAX_POOL_DETAIL);
        for (pool, st) in self.pools.iter().take(kept) {
            let scope = format!("{window}; pool {pool}");
            let cov = self.coverage(overlay_detail_loss);
            let (u_measurement, u_coverage, u_agg, u_notes) = if st.has_used {
                (
                    "observed".to_string(),
                    cov.clone(),
                    "gauge".to_string(),
                    "Latest available usage sample.",
                )
            } else {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "No available usage sample for this pool.",
                )
            };
            let used = Metric {
                name: "pool_used_bytes".to_string(),
                has_value: st.has_used,
                value: st.used,
                unit: "bytes".to_string(),
                confidence: "high".to_string(),
                measurement: u_measurement,
                coverage: u_coverage,
                has_aggregation: !u_agg.is_empty(),
                aggregation: u_agg,
                notes: u_notes.to_string(),
                has_pool_id: true,
                pool_id: pool.clone(),
                scope: scope.clone(),
                ..Default::default()
            };
            out.push(used.clone());
            out.push(Metric {
                name: "pool_most_used_bytes".to_string(),
                value: st.most_used,
                notes: if st.has_used {
                    "Highest usage sample of this recording; use between samples is not seen."
                } else {
                    u_notes
                }
                .to_string(),
                ..used
            });
            let (c_measurement, c_coverage, c_agg, c_notes) = if st.has_cap {
                (
                    "observed".to_string(),
                    cov.clone(),
                    "gauge".to_string(),
                    "Latest available capacity sample.".to_string(),
                )
            } else {
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    "No available capacity sample for this pool.".to_string(),
                )
            };
            out.push(Metric {
                name: "pool_capacity_bytes".to_string(),
                has_value: st.has_cap,
                value: st.cap,
                unit: "bytes".to_string(),
                confidence: "high".to_string(),
                measurement: c_measurement,
                coverage: c_coverage,
                has_aggregation: !c_agg.is_empty(),
                aggregation: c_agg,
                notes: c_notes,
                has_pool_id: true,
                pool_id: pool.clone(),
                scope: scope.clone(),
                ..Default::default()
            });
            let mut shown_streak = st.streak;
            if overlay_detail_loss {
                shown_streak = 0;
            }
            out.push(Metric {
                name: "pool_pressure_samples".to_string(),
                has_value: true,
                value: shown_streak as u64,
                unit: "count".to_string(),
                confidence: "high".to_string(),
                measurement: "observed".to_string(),
                coverage: cov.clone(),
                has_aggregation: true,
                aggregation: "gauge".to_string(),
                has_pool_id: true,
                pool_id: pool.clone(),
                scope: scope.clone(),
                notes: format!(
                    "Consecutive qualifying samples ({} total, {} invalid); pressure needs 3.",
                    format_u64(st.samples as u64),
                    format_u64(st.invalid as u64)
                ),
                ..Default::default()
            });
            let (h_measurement, h_coverage, h_agg, h_notes) = if st.has_hiwater {
                let which = if st.untracked {
                    "Earlier allocator high-water mark: the kernel then gave no usable peak."
                } else {
                    "Latest allocator high-water mark."
                };
                (
                    "observed".to_string(),
                    cov.clone(),
                    "gauge".to_string(),
                    format!(
                        "{which} Lifetime scope: the sampler never resets it, so the reset epoch is unproved."
                    ),
                )
            } else {
                let why = if st.untracked {
                    "Not measured: the kernel gives no usable peak."
                } else {
                    "No high-water sample for this pool."
                };
                (
                    "unavailable".to_string(),
                    "unavailable".to_string(),
                    String::new(),
                    why.to_string(),
                )
            };
            out.push(Metric {
                name: "pool_hiwater_bytes".to_string(),
                has_value: st.has_hiwater,
                value: st.hiwater,
                unit: "bytes".to_string(),
                confidence: "high".to_string(),
                measurement: h_measurement,
                coverage: h_coverage,
                has_aggregation: !h_agg.is_empty(),
                aggregation: h_agg,
                notes: h_notes,
                has_pool_id: true,
                pool_id: pool.clone(),
                scope: format!("{scope}; allocator lifetime, reset epoch unproved"),
                ..Default::default()
            });
            if let Some(failed) = st.failed {
                out.push(Metric {
                    name: "pool_refused_requests".to_string(),
                    has_value: true,
                    value: failed,
                    unit: "count".to_string(),
                    confidence: "high".to_string(),
                    measurement: "observed".to_string(),
                    coverage: cov,
                    has_aggregation: true,
                    aggregation: "sum".to_string(),
                    notes: "Requests for a bounce buffer that failed while recording.".to_string(),
                    has_pool_id: true,
                    pool_id: pool.clone(),
                    scope,
                    ..Default::default()
                });
            }
        }
        out
    }
}

impl<const POOL_N: usize> Default for PoolTracker<POOL_N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
impl<const POOL_N: usize> PoolTracker<POOL_N> {
    /// Current proved streak for one pool generation.
    fn streak_of(&self, pool: &str) -> Option<usize> {
        self.pools.get(pool).map(|st| st.streak)
    }

    /// Pool ids with a proved pressure streak, in sorted order.
    fn pressured_pools(&self) -> Vec<String> {
        self.pools
            .iter()
            .filter(|(_, st)| st.streak >= 3)
            .map(|(name, _)| name.clone())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::{Event, Gap, PoolSample};
    use crate::model::metric::Metric;

    fn sample(
        pool: &str,
        has_used: bool,
        used: u64,
        has_cap: bool,
        cap: u64,
        unit: &str,
        seq: u64,
    ) -> Event {
        Event {
            session_id: "s1".to_string(),
            seq,
            ts_ns: 1000 + seq,
            kind: "pool_sample".to_string(),
            source_hook: "pool_sampler".to_string(),
            source_backend: "test".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            pool: PoolSample {
                pool_id: pool.to_string(),
                has_used,
                used_bytes: used,
                has_capacity: has_cap,
                capacity_bytes: cap,
                unit: unit.to_string(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    fn gap(channel: &str, seq: u64) -> Event {
        Event {
            session_id: "s1".to_string(),
            seq,
            ts_ns: 3000 + seq,
            kind: "gap".to_string(),
            source_hook: "h".to_string(),
            source_backend: "test".to_string(),
            source_measurement: "observed".to_string(),
            source_correlation: "direct".to_string(),
            gap: Gap {
                channel: channel.to_string(),
                has_lost_count: true,
                lost_count: 2,
                reason: "test gap".to_string(),
                window_start_ns: 0,
                window_end_ns: 3000,
            },
            ..Default::default()
        }
    }

    fn find<'a>(metrics: &'a [Metric], name: &str, pool: &str) -> &'a Metric {
        metrics
            .iter()
            .find(|m| m.name == name && m.has_pool_id && m.pool_id == pool)
            .unwrap_or_else(|| panic!("metric not found: {name}"))
    }

    #[test]
    fn pressure_vector() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 2));
        assert_eq!(t.pressured_pools().len(), 0);
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 3));
        let hot = t.pressured_pools();
        assert_eq!(hot.len(), 1);
        assert_eq!(hot[0], "p1");
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(find(&rows, "pool_pressure_samples", "p1").value, 3);
        assert_eq!(find(&rows, "pool_used_bytes", "p1").confidence, "high");
    }

    #[test]
    fn below_threshold_no_pressure() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 899, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 2));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 3));
        assert_eq!(t.pressured_pools().len(), 0);
    }

    #[test]
    fn missing_sample_resets() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 2));
        t.consume(&sample("p1", false, 0, true, 1000, "bytes", 3));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 4));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 5));
        assert_eq!(t.pressured_pools().len(), 0);
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 6));
        assert_eq!(t.pressured_pools().len(), 1);
    }

    #[test]
    fn contemporaneous_capacity() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 1800, true, 2000, "bytes", 2));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 3));
        assert_eq!(t.pressured_pools().len(), 1);
    }

    #[test]
    fn generation_scoped_ids() {
        // Two pool ids for successive generations of one source name
        // keep independent streaks.
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1g1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1g1", true, 900, true, 1000, "bytes", 2));
        t.consume(&sample("p1g2", true, 900, true, 1000, "bytes", 3));
        assert_eq!(t.pressured_pools().len(), 0);
        assert_eq!(t.streak_of("p1g1").unwrap(), 2);
        assert_eq!(t.streak_of("p1g2").unwrap(), 1);
    }

    #[test]
    fn zero_capacity_invalid() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 0, true, 0, "bytes", 1));
        let rows = t.metrics("window [0,2000)", false);
        let cap = find(&rows, "pool_capacity_bytes", "p1");
        assert!(!cap.has_value);
        assert_eq!(t.streak_of("p1").unwrap(), 0);
    }

    #[test]
    fn unknown_unit_invalid() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "slots", 1));
        assert_eq!(t.streak_of("p1").unwrap(), 0);
        assert!(!t.limitations().is_empty());
    }

    #[test]
    fn pool_budget() {
        let mut t = PoolTracker::<1>::new();
        t.consume(&sample("p1", true, 1, true, 100, "bytes", 1));
        t.consume(&sample("p2", true, 1, true, 100, "bytes", 2));
        assert_eq!(t.streak_of("p1").unwrap(), 0);
        assert!(t.streak_of("p2").is_none());
        assert!(!t.limitations().is_empty());
    }

    #[test]
    fn pool_table_refusal_visible() {
        let mut t = PoolTracker::<2>::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p2", true, 900, true, 1000, "bytes", 2));
        t.consume(&sample("p3", true, 900, true, 1000, "bytes", 3));
        assert!(!t.limitations().is_empty());
        assert!(t.sees_pools());
    }

    #[test]
    fn latest_values() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 100, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 200, true, 1000, "bytes", 2));
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(find(&rows, "pool_used_bytes", "p1").value, 200);
        assert_eq!(find(&rows, "pool_capacity_bytes", "p1").value, 1000);
    }

    #[test]
    fn hiwater_gauge() {
        let mut t: PoolTracker = PoolTracker::new();
        let mut first = sample("p1", true, 100, true, 1000, "bytes", 1);
        first.pool.has_hiwater = true;
        first.pool.hiwater_bytes = 400;
        t.consume(&first);
        let rows = t.metrics("window [0,2000)", false);
        let h = find(&rows, "pool_hiwater_bytes", "p1");
        assert!(h.has_value);
        assert_eq!(h.value, 400);
        assert_eq!(h.unit, "bytes");
        assert_eq!(h.confidence, "high");
        // Latest wins; a sample without hiwater keeps the old mark.
        t.consume(&sample("p1", true, 100, true, 1000, "bytes", 2));
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(find(&rows, "pool_hiwater_bytes", "p1").value, 400);
        // It is not the latest one when the kernel then gave none.
        assert!(
            !find(&rows, "pool_hiwater_bytes", "p1")
                .notes
                .contains("Earlier")
        );
        let mut none = sample("p1", true, 600, true, 1000, "bytes", 2);
        none.pool.reason = "untracked".into();
        t.consume(&none);
        let rows = t.metrics("window [0,2000)", false);
        let h = find(&rows, "pool_hiwater_bytes", "p1");
        assert_eq!(h.value, 400);
        assert!(h.notes.starts_with("Earlier allocator high-water mark: "));
        let mut second = sample("p1", true, 100, true, 1000, "bytes", 3);
        second.pool.has_hiwater = true;
        second.pool.hiwater_bytes = 500;
        t.consume(&second);
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(find(&rows, "pool_hiwater_bytes", "p1").value, 500);
        assert!(
            find(&rows, "pool_hiwater_bytes", "p1")
                .notes
                .starts_with("Latest")
        );
    }

    #[test]
    fn a_peak_that_was_not_tracked_says_not_measured() {
        let mut t: PoolTracker = PoolTracker::new();
        let mut ev = sample("p1", true, 100, true, 1000, "bytes", 1);
        ev.pool.reason = "untracked".into();
        t.consume(&ev);
        let rows = t.metrics("window [0,2000)", false);
        let h = find(&rows, "pool_hiwater_bytes", "p1");
        assert!(!h.has_value);
        assert_eq!(h.measurement, "unavailable");
        assert_eq!(h.notes, "Not measured: the kernel gives no usable peak.");
        // The use and the size do not suffer.
        assert_eq!(find(&rows, "pool_used_bytes", "p1").value, 100);
        let streak = find(&rows, "pool_pressure_samples", "p1");
        assert_eq!(streak.coverage, "complete_for_scope");
    }

    /// 0.6.0 recorded the 0 of a kernel that does not track the peak.
    #[test]
    fn a_recorded_peak_that_cannot_be_one_is_not_measured() {
        for (used, peak, want) in [
            (8192, 0, None),
            (0, 0, None),
            (8192, 4096, None),
            (8192, 8192, Some(8192)),
        ] {
            let mut t: PoolTracker = PoolTracker::new();
            let mut ev = sample("p1", true, used, true, 65536, "bytes", 1);
            ev.pool.has_hiwater = true;
            ev.pool.hiwater_bytes = peak;
            t.consume(&ev);
            let rows = t.metrics("window [0,2000)", false);
            let h = find(&rows, "pool_hiwater_bytes", "p1");
            assert_eq!(h.has_value.then_some(h.value), want, "{used} {peak}");
            if want.is_none() {
                assert_eq!(h.notes, "Not measured: the kernel gives no usable peak.");
            }
        }
    }

    #[test]
    fn detail_gap_degrades_gauges() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&gap("detail", 2));
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(find(&rows, "pool_used_bytes", "p1").coverage, "partial");
        assert_eq!(find(&rows, "pool_capacity_bytes", "p1").coverage, "partial");
        assert_eq!(
            find(&rows, "pool_pressure_samples", "p1").coverage,
            "partial"
        );
    }

    #[test]
    fn partial_sample_keeps_known_half() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, false, 0, "bytes", 1));
        t.consume(&sample("p2", false, 0, true, 1000, "bytes", 2));
        let rows = t.metrics("window [0,2000)", false);
        let used = find(&rows, "pool_used_bytes", "p1");
        assert!(used.has_value);
        assert_eq!(used.value, 900);
        assert!(!find(&rows, "pool_capacity_bytes", "p1").has_value);
        let cap = find(&rows, "pool_capacity_bytes", "p2");
        assert!(cap.has_value);
        assert_eq!(cap.value, 1000);
        assert!(!find(&rows, "pool_used_bytes", "p2").has_value);
    }

    #[test]
    fn partial_sample_resets_streak() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 2));
        assert_eq!(t.streak_of("p1").unwrap(), 2);
        // The known half still lands, but pressure needs both halves.
        t.consume(&sample("p1", true, 950, false, 0, "bytes", 3));
        assert_eq!(t.streak_of("p1").unwrap(), 0);
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(find(&rows, "pool_used_bytes", "p1").value, 950);
    }

    #[test]
    fn unrelated_gap_keeps_gauges_complete() {
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&gap("aggregate", 2));
        let rows = t.metrics("window [0,2000)", false);
        assert_eq!(
            find(&rows, "pool_used_bytes", "p1").coverage,
            "complete_for_scope"
        );
    }

    #[test]
    fn detail_gap_resets_streak() {
        // Streaks never cross a detail gap: a hidden sample may
        // sit below the threshold.
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 2));
        assert_eq!(t.streak_of("p1").unwrap(), 2);
        t.consume(&gap("detail", 3));
        assert_eq!(t.streak_of("p1").unwrap(), 0);
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 4));
        assert_eq!(t.streak_of("p1").unwrap(), 1);
        assert_eq!(t.pressured_pools().len(), 0);
    }

    #[test]
    fn threshold_floor_division() {
        // 90% of 1001 is 900.9: the floor-division threshold is
        // 901, so 900 does not qualify but 901 does.
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1001, "bytes", 1));
        assert_eq!(t.streak_of("p1").unwrap(), 0);
        t.consume(&sample("p1", true, 901, true, 1001, "bytes", 2));
        assert_eq!(t.streak_of("p1").unwrap(), 1);
    }

    #[test]
    fn over_capacity_counts() {
        // Usage at or above the threshold qualifies, even past
        // nominal capacity: over-capacity is pressure, not a reset.
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 1100, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 1100, true, 1000, "bytes", 2));
        t.consume(&sample("p1", true, 1100, true, 1000, "bytes", 3));
        assert_eq!(t.pressured_pools().len(), 1);
    }

    #[test]
    fn aggregate_gap_keeps_streak() {
        // Only the sample stream's own channel breaks streaks:
        // an aggregate gap leaves the streak and gauges alone.
        let mut t: PoolTracker = PoolTracker::new();
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 1));
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 2));
        t.consume(&gap("aggregate", 3));
        assert_eq!(t.streak_of("p1").unwrap(), 2);
        t.consume(&sample("p1", true, 900, true, 1000, "bytes", 4));
        assert_eq!(t.pressured_pools().len(), 1);
    }

    #[test]
    fn detail_budget_withholds_and_counts() {
        // Past 256 pools the per-pool rows stop and the
        // withheld count travels prose-only through the
        // accessor, never as a metric row, so JSON renders
        // byte-identically with or without the budget.
        let mut t: PoolTracker = PoolTracker::new();
        for i in 0..257 {
            let id = format!("pool-{i:03}");
            t.consume(&sample(&id, true, 900, true, 1000, "bytes", i as u64 + 1));
        }
        assert_eq!(t.withheld_from_detail(), 1);
        let rows = t.metrics("window [0,2000)", false);
        assert!(rows.iter().all(|m| m.has_pool_id));
        assert!(find(&rows, "pool_used_bytes", "pool-000").has_value);
        assert!(
            rows.iter()
                .all(|m| !m.has_pool_id || m.pool_id != "pool-256")
        );
        assert!(
            t.limitations()
                .iter()
                .any(|n| n.contains("1 pools withheld from per-pool rows"))
        );
        // Full coverage withholds nothing.
        let mut full: PoolTracker = PoolTracker::new();
        for i in 0..256 {
            let id = format!("pool-{i:03}");
            full.consume(&sample(&id, true, 900, true, 1000, "bytes", i as u64 + 1));
        }
        assert_eq!(full.withheld_from_detail(), 0);
        let rows = full.metrics("window [0,2000)", false);
        assert!(rows.iter().all(|m| m.has_pool_id));
    }

    #[test]
    fn exhausted_table_refuses_and_counts() {
        // Past 1024 tracked pools new ids refuse: each refused
        // sample named an untracked pool, so the true total is
        // unknown past the tracked count.
        let mut t: PoolTracker = PoolTracker::new();
        for i in 0..1025 {
            let id = format!("pool-{i:04}");
            t.consume(&sample(&id, true, 900, true, 1000, "bytes", i as u64 + 1));
        }
        assert_eq!(t.refused_samples(), 1);
        assert_eq!(t.withheld_from_detail(), 768);
        assert!(
            t.limitations()
                .iter()
                .any(|n| n.contains("1 pool samples refused"))
        );
        let rows = t.metrics("window [0,2000)", false);
        assert!(rows.iter().all(|m| m.has_pool_id));
    }
}
