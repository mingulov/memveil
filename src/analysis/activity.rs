// SPDX-License-Identifier: GPL-3.0-or-later
//! Event-time concentration of retained SWIOTLB observations.
//!
//! Split the recorded capture window, not the span between first and last
//! events: idle-looking edges stay visible. No wall clock, correlation by
//! timestamp, addresses, payloads, per-device identity or event retention.
use crate::model::event::Event;

pub const MAX_BINS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Attempts,
    ExecutedCopy,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Concentration {
    pub lower_ns: u64,
    pub upper_ns: u64,
    pub from_ns: u64,
    pub through_ns: u64,
    pub retained_weight: u128,
}

fn extend(span: &mut Option<(u64, u64)>, time: u64) {
    *span = Some(span.map_or((time, time), |(low, high)| (low.min(time), high.max(time))));
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bin {
    pub attempts: u64,
    pub requested: u128,
    pub outbound: u128,
    pub inbound: u128,
    pub copies: u64,
    pub maps_ok: u64,
    pub maps_failed: u64,
    pub gap_markers: u64,
    attempt_extent: Option<(u64, u64)>,
    copy_extent: Option<(u64, u64)>,
}

impl Bin {
    fn weight(&self, family: Family) -> u128 {
        match family {
            Family::Attempts => u128::from(self.attempts),
            Family::ExecutedCopy => self.outbound + self.inbound,
        }
    }
    fn extent(&self, family: Family) -> Option<(u64, u64)> {
        match family {
            Family::Attempts => self.attempt_extent,
            Family::ExecutedCopy => self.copy_extent,
        }
    }
    fn add(&mut self, e: &Event, t: u64) {
        match e.kind.as_str() {
            "bounce_attempt" => {
                extend(&mut self.attempt_extent, t);
                self.attempts += 1;
                self.requested += u128::from(e.bounce.requested_bytes);
            }
            "copy" => {
                if e.copy.bytes > 0 {
                    extend(&mut self.copy_extent, t);
                }
                self.copies += 1;
                // The native reader validates this enum before calling us.
                match e.copy.direction.as_str() {
                    "original_to_bounce" => self.outbound += u128::from(e.copy.bytes),
                    "bounce_to_original" => self.inbound += u128::from(e.copy.bytes),
                    _ => {}
                }
            }
            "map_result" => {
                if e.map_result.success {
                    self.maps_ok += 1
                } else {
                    self.maps_failed += 1
                }
            }
            "gap" => self.gap_markers += 1,
            _ => {}
        }
    }
}

pub struct Activity {
    start: u64,
    duration: u64,
    pub bins: Vec<Bin>,
    pub total: Bin,
    detail_gap_edges: Vec<i64>,
    pub unlocated_detail_gaps: u64,
}

impl Activity {
    pub fn new(start: u64, end: u64, bins: usize) -> Option<Self> {
        let duration = end.checked_sub(start)?;
        if duration == 0 || !(1..=MAX_BINS).contains(&bins) {
            return None;
        }
        let n = (bins as u64).min(duration) as usize;
        Some(Self {
            start,
            duration,
            bins: vec![Bin::default(); n],
            total: Bin::default(),
            detail_gap_edges: vec![0; n + 1],
            unlocated_detail_gaps: 0,
        })
    }
    /// Relative nanosecond boundary, consistent with the half-open bin
    /// assignment even when the duration does not divide evenly.
    pub fn edge(&self, index: usize) -> u64 {
        (u128::from(self.duration) * index as u128).div_ceil(self.bins.len() as u128) as u64
    }
    pub fn observe(&mut self, event: &Event) {
        let Some(t) = event.ts_ns.checked_sub(self.start) else {
            return;
        };
        if t >= self.duration {
            return;
        }
        let i = (u128::from(t) * self.bins.len() as u128 / u128::from(self.duration)) as usize;
        self.bins[i].add(event, t);
        self.total.add(event, t);
        if event.kind == "gap" && event.gap.channel == "detail" {
            let from = event.gap.window_start_ns.max(self.start);
            let until = event.gap.window_end_ns.min(self.start + self.duration);
            if event.gap.window_start_ns >= event.gap.window_end_ns {
                self.unlocated_detail_gaps += 1;
            } else if from < until {
                let idx = |ns: u64| {
                    (u128::from(ns - self.start) * self.bins.len() as u128
                        / u128::from(self.duration)) as usize
                };
                self.detail_gap_edges[idx(from)] += 1;
                self.detail_gap_edges[idx(until - 1) + 1] -= 1;
            }
        }
    }
    /// Number of producer-declared detail loss intervals touching each bin.
    /// No missing records or bytes are assigned to a bin by this overlap.
    pub fn detail_gap_overlap(&self) -> Vec<i64> {
        let mut active = 0;
        self.detail_gap_edges[..self.bins.len()]
            .iter()
            .map(|delta| {
                active += delta;
                active
            })
            .collect()
    }
    /// Bounds on the shortest time span containing at least 90% of the
    /// retained weight. A coarse bin can cut through reality: its first
    /// and last positive observations give a witnessed upper bound, not an
    /// exact event duration. For each ending bin the latest possible starting
    /// bin with sufficient mass gives a conservative lower bound via the
    /// gap between the last candidate starting observation and the first
    /// ending observation. Minimize the two bounds independently. This
    /// requires O(bin count) time even for out-of-order input.
    pub fn concentration(&self, family: Family) -> Option<Concentration> {
        let total = self.total.weight(family);
        if total == 0 {
            return None;
        }
        let threshold = (total / 10) * 9 + ((total % 10) * 9).div_ceil(10);
        let mut left = 0;
        let mut running = 0;
        let mut lower = u64::MAX;
        let mut best: Option<Concentration> = None;
        for (right, end) in self.bins.iter().enumerate() {
            let Some((rmin, rmax)) = end.extent(family) else {
                continue;
            };
            running += end.weight(family);
            while left < right && running - self.bins[left].weight(family) >= threshold {
                running -= self.bins[left].weight(family);
                left += 1;
            }
            if running < threshold {
                continue;
            }
            let (lmin, lmax) = self.bins[left]
                .extent(family)
                .expect("positive left edge of mass window");
            lower = lower.min(rmin.saturating_sub(lmax));
            let upper = rmax - lmin;
            if best
                .as_ref()
                .is_none_or(|b| (upper, lmin) < (b.upper_ns, b.from_ns))
            {
                best = Some(Concentration {
                    lower_ns: 0,
                    upper_ns: upper,
                    from_ns: lmin,
                    through_ns: rmax,
                    retained_weight: running,
                });
            }
        }
        best.map(|mut b| {
            b.lower_ns = lower;
            b
        })
    }
    /// Earliest retained maximum. With no positive mass there is no peak.
    pub fn peak(&self, metric: impl Fn(&Bin) -> u128) -> Option<usize> {
        let mut best = 0;
        let mut index = None;
        for (i, b) in self.bins.iter().enumerate() {
            let v = metric(b);
            if v > best {
                best = v;
                index = Some(i);
            }
        }
        index
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn concentration_bounds_contain_exact_sorted_weighted_span() {
        // Independent, exhaustive exact search on short ordinary event streams.
        for seed in 0..96u64 {
            let count = 3 + (seed % 7) as usize;
            let mut rows: Vec<_> = (0..count)
                .map(|i| {
                    (
                        (i as u64 * 17 + seed * 3) % 29,
                        1 + ((i as u64 * 7 + seed) % 11),
                    )
                })
                .collect();
            for n in [1, 2, 5, 11, 29] {
                let mut a = Activity::new(0, 29, n).unwrap();
                for &(t, w) in rows.iter().rev() {
                    let mut e = Event {
                        kind: "copy".into(),
                        ts_ns: t,
                        ..Default::default()
                    };
                    e.copy.direction = "original_to_bounce".into();
                    e.copy.bytes = w;
                    a.observe(&e);
                }
                let span = a.concentration(Family::ExecutedCopy).unwrap();
                rows.sort_unstable();
                let target = (rows.iter().map(|(_, w)| w).sum::<u64>() * 9).div_ceil(10);
                let mut exact = u64::MAX;
                for l in 0..rows.len() {
                    let mut mass = 0u64;
                    for &(t, w) in &rows[l..] {
                        mass += w;
                        if mass >= target {
                            exact = exact.min(t - rows[l].0);
                            break;
                        }
                    }
                }
                assert!(
                    span.lower_ns <= exact && exact <= span.upper_ns,
                    "seed={seed} n={n}: {:?}, exact={exact}",
                    span
                );
                assert!(
                    rows.iter()
                        .filter(|(t, _)| *t >= span.from_ns && *t <= span.through_ns)
                        .map(|(_, w)| w)
                        .sum::<u64>()
                        >= target
                );
                if n == 29 {
                    assert_eq!(span.lower_ns, exact);
                    assert_eq!(span.upper_ns, exact);
                }
            }
        }
        let empty = Activity::new(0, 10, 2).unwrap();
        assert!(empty.concentration(Family::Attempts).is_none());
    }

    #[test]
    fn scoped_gap_window_can_precede_marker_and_span_two_bins() {
        let mut a = Activity::new(100, 140, 4).unwrap();
        let mut e = Event {
            kind: "gap".into(),
            ts_ns: 139,
            ..Default::default()
        };
        e.gap.channel = "detail".into();
        e.gap.window_start_ns = 106;
        e.gap.window_end_ns = 120;
        a.observe(&e);
        e.gap.channel = "aggregate".into();
        e.gap.window_start_ns = 120;
        e.gap.window_end_ns = 133;
        a.observe(&e);
        // Detail gap [106,120) overlaps bins 0 and 1, but not bin 2.
        assert_eq!(a.detail_gap_overlap(), vec![1, 1, 0, 0]);
        assert_eq!(a.bins[3].gap_markers, 2);
        // Do not apportion a lost count, or invent an unknown-width interval.
        e.gap.channel = "detail".into();
        e.gap.window_start_ns = 123;
        e.gap.window_end_ns = 123;
        a.observe(&e);
        assert_eq!(a.unlocated_detail_gaps, 1);
        assert_eq!(a.detail_gap_overlap(), vec![1, 1, 0, 0]);
    }

    #[test]
    fn exact_edges_out_of_order_records_and_empty_tail() {
        let mut a = Activity::new(100, 110, 3).unwrap();
        assert_eq!(
            (0..=3).map(|i| a.edge(i)).collect::<Vec<_>>(),
            [0, 4, 7, 10]
        );
        for t in [109, 104, 100, 103, 107, 99, 110] {
            let e = Event {
                kind: "bounce_attempt".into(),
                ts_ns: t,
                ..Default::default()
            };
            a.observe(&e);
        }
        assert_eq!(
            a.bins.iter().map(|b| b.attempts).collect::<Vec<_>>(),
            [2, 1, 2]
        );
        assert_eq!(a.peak(|b| u128::from(b.attempts)), Some(0));
        assert_eq!(a.peak(|b| b.inbound + b.outbound), None);
        let short = Activity::new(u64::MAX - 2, u64::MAX, 128).unwrap();
        assert_eq!(short.bins.len(), 2);
        let max = Activity::new(0, u64::MAX, 128).unwrap();
        assert_eq!(max.edge(128), u64::MAX);
    }
}
