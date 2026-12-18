// SPDX-License-Identifier: GPL-3.0-or-later
//! Event-time concentration of retained SWIOTLB observations.
//!
//! Split the recorded capture window, not the span between first and last
//! events: idle-looking edges stay visible. No wall clock, correlation by
//! timestamp, addresses, payloads, per-device identity or event retention.
use crate::model::event::Event;

pub const MAX_BINS: usize = 128;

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
}

impl Bin {
    fn add(&mut self, e: &Event) {
        match e.kind.as_str() {
            "bounce_attempt" => {
                self.attempts += 1;
                self.requested += u128::from(e.bounce.requested_bytes);
            }
            "copy" => {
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
        self.bins[i].add(event);
        self.total.add(event);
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
