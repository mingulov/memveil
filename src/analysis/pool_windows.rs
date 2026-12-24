// SPDX-License-Identifier: GPL-3.0-or-later
//! Capture-wide retained copy observations within actual SWIOTLB gauge brackets.
//!
//! A pool sample closes a time bracket, not ingestion of the copy channel.
//! The streaming reducer handles both receipt orders without a second source
//! read. It never uses temporal coincidence as pool or device attribution.
use crate::capture::pools::{POOL_SWIOTLB_ALLOCATOR, POOL_SWIOTLB_POOL_ID};
use crate::model::event::Event;
use std::collections::BTreeMap;

const MAX_SAMPLES: usize = 16_384;
const MAX_PENDING_TIMESTAMPS: usize = 65_536;
const MAX_LOCATED_GAPS: usize = 4_096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct CopyCounts {
    pub records: u64,
    pub outbound: u128,
    pub inbound: u128,
}

impl CopyCounts {
    fn merge(&mut self, other: Self) {
        // A native event file is byte-limited; even if all its records
        // encoded maximum u64 lengths, the exact u128 sums would fit.
        self.records += other.records;
        self.outbound += other.outbound;
        self.inbound += other.inbound;
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Sample {
    pub timestamp: u64,
    pub gauges: Option<(u64, u64)>,
    pub hiwater: Option<u64>,
}

#[derive(Debug)]
struct Window {
    sample: Sample,
    copy: CopyCounts,
    late_records: u64,
    detail_gap: bool,
}

impl Window {
    fn new(sample: Sample) -> Self {
        Self {
            sample,
            copy: CopyCounts::default(),
            late_records: 0,
            detail_gap: false,
        }
    }
}

pub(crate) struct WindowRow<'a> {
    pub left: &'a Sample,
    pub right: Option<&'a Sample>,
    pub copy: CopyCounts,
    pub late_records: u64,
    pub detail_gap: bool,
}

impl WindowRow<'_> {
    pub fn endpoints_status(&self) -> &'static str {
        match (self.left.gauges, self.right) {
            (_, None) => "right-sample-not-observed",
            (Some(l), Some(r)) if r.gauges == Some(l) => "equal-used-and-capacity",
            (Some(_), Some(r)) if r.gauges.is_some() => "changed-used-or-capacity",
            _ => "endpoint-value-unavailable",
        }
    }

    pub fn hiwater_status(&self) -> &'static str {
        match (self.left.hiwater, self.right.and_then(|s| s.hiwater)) {
            (Some(l), Some(r)) if l == r => "equal",
            (Some(_), Some(_)) => "changed",
            _ => "not-comparable",
        }
    }
}

pub(crate) struct WindowReport {
    windows: Vec<Window>,
    pub before_first: u64,
    pub at_boundaries: u64,
    pub unlocated_gaps: u64,
}

impl WindowReport {
    pub fn rows(&self) -> impl Iterator<Item = WindowRow<'_>> {
        self.windows.iter().enumerate().map(|(i, w)| WindowRow {
            left: &w.sample,
            right: self.windows.get(i + 1).map(|w| &w.sample),
            copy: w.copy,
            late_records: w.late_records,
            detail_gap: w.detail_gap,
        })
    }
}

/// Single default sampler series. Exact, retained-only results, or an explicit
/// reason this optional index cannot cover the archived stream.
pub(crate) struct PoolWindows {
    windows: Vec<Window>,
    pending: BTreeMap<u64, CopyCounts>,
    detail_gaps: Vec<(u64, u64)>,
    profile: String,
    before_first: u64,
    at_boundaries: u64,
    unlocated_gaps: u64,
    pending_limit: usize,
    unavailable: Option<&'static str>,
}

impl Default for PoolWindows {
    fn default() -> Self {
        Self {
            windows: Vec::new(),
            pending: BTreeMap::new(),
            detail_gaps: Vec::new(),
            profile: String::new(),
            before_first: 0,
            at_boundaries: 0,
            unlocated_gaps: 0,
            pending_limit: MAX_PENDING_TIMESTAMPS,
            unavailable: None,
        }
    }
}

impl PoolWindows {
    pub fn observe(&mut self, ev: &Event) {
        if self.unavailable.is_some() {
            return;
        }
        let outcome = match ev.kind.as_str() {
            "pool_sample" => self.sample(ev),
            "copy" if ev.source_measurement == "observed" => self.copy(ev),
            "gap" if ev.gap.channel == "detail" => self.gap(ev),
            _ => Ok(()),
        };
        if let Err(reason) = outcome {
            self.unavailable = Some(reason);
            self.windows.clear();
            self.pending.clear();
            self.detail_gaps.clear();
        }
    }

    fn sample(&mut self, ev: &Event) -> Result<(), &'static str> {
        let p = &ev.pool;
        if p.pool_id != POOL_SWIOTLB_POOL_ID
            || ev.source_hook != "swiotlb:debugfs"
            || ev.source_measurement != "observed"
            || ev.source_profile_id.is_empty()
            || (!self.profile.is_empty() && self.profile != ev.source_profile_id)
        {
            return Err("unsupported-pool-sample-series");
        }
        if self.windows.len() == MAX_SAMPLES {
            return Err("sample-index-budget-exhausted");
        }
        if self
            .windows
            .last()
            .is_some_and(|w| w.sample.timestamp >= ev.ts_ns)
        {
            return Err("sample-timestamps-not-increasing");
        }
        if self.profile.is_empty() {
            self.profile.clone_from(&ev.source_profile_id);
        }
        let supported_bytes = p.allocator == POOL_SWIOTLB_ALLOCATOR && p.unit == "bytes";
        let gauges = (supported_bytes
            && p.has_used
            && p.has_capacity
            && p.capacity_bytes > 0
            && p.used_bytes <= p.capacity_bytes)
            .then_some((p.used_bytes, p.capacity_bytes));
        let sample = Sample {
            timestamp: ev.ts_ns,
            gauges,
            hiwater: (supported_bytes && p.has_hiwater).then_some(p.hiwater_bytes),
        };

        // This is the first opportunity to assign copies newer than the
        // previous reading. Keep later timestamps pending and do not invent
        // an ordering between equal-timestamp samples and copy records.
        let mut future = self.pending.split_off(&ev.ts_ns);
        if let Some(tied) = future.remove(&ev.ts_ns) {
            self.at_boundaries += tied.records;
        }
        for earlier in std::mem::replace(&mut self.pending, future).into_values() {
            if let Some(w) = self.windows.last_mut() {
                w.copy.merge(earlier);
            } else {
                self.before_first += earlier.records;
            }
        }
        self.windows.push(Window::new(sample));
        Ok(())
    }

    fn copy(&mut self, ev: &Event) -> Result<(), &'static str> {
        let mut copy = CopyCounts {
            records: 1,
            ..CopyCounts::default()
        };
        match ev.copy.direction.as_str() {
            "original_to_bounce" => copy.outbound = ev.copy.bytes.into(),
            "bounce_to_original" => copy.inbound = ev.copy.bytes.into(),
            _ => return Ok(()), // impossible after native direction validation
        }
        if self
            .windows
            .last()
            .is_none_or(|w| ev.ts_ns > w.sample.timestamp)
        {
            let at_limit = self.pending.len() == self.pending_limit;
            match self.pending.entry(ev.ts_ns) {
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    entry.get_mut().merge(copy)
                }
                std::collections::btree_map::Entry::Vacant(entry) if !at_limit => {
                    entry.insert(copy);
                }
                std::collections::btree_map::Entry::Vacant(_) => {
                    return Err("pending-copy-index-budget-exhausted");
                }
            }
            return Ok(());
        }
        match self
            .windows
            .binary_search_by_key(&ev.ts_ns, |w| w.sample.timestamp)
        {
            Ok(_) => self.at_boundaries += 1,
            Err(0) => self.before_first += 1,
            Err(i) => {
                let w = &mut self.windows[i - 1];
                w.copy.merge(copy);
                w.late_records += 1;
            }
        }
        Ok(())
    }

    fn gap(&mut self, ev: &Event) -> Result<(), &'static str> {
        let g = &ev.gap;
        if g.has_lost_count && g.lost_count == 0 {
            return Ok(());
        }
        if g.window_start_ns >= g.window_end_ns {
            self.unlocated_gaps += 1;
        } else {
            if self.detail_gaps.len() == MAX_LOCATED_GAPS {
                return Err("detail-gap-index-budget-exhausted");
            }
            self.detail_gaps.push((g.window_start_ns, g.window_end_ns));
        }
        Ok(())
    }

    pub fn finish(mut self, capture_end_ns: u64) -> Result<WindowReport, &'static str> {
        if let Some(reason) = self.unavailable {
            return Err(reason);
        }
        let last = self.windows.last_mut().ok_or("no-supported-pool-samples")?;
        for copy in self.pending.into_values() {
            last.copy.merge(copy);
        }
        self.detail_gaps.sort_unstable();
        let mut gaps = self.detail_gaps.into_iter().peekable();
        let mut longest_end = None;
        for i in 0..self.windows.len() {
            let right = self
                .windows
                .get(i + 1)
                .map_or(capture_end_ns, |w| w.sample.timestamp);
            while gaps.peek().is_some_and(|(start, _)| *start < right) {
                let (_, end) = gaps.next().expect("peeked detail gap");
                longest_end = Some(longest_end.unwrap_or(0).max(end));
            }
            let w = &mut self.windows[i];
            w.detail_gap =
                right > w.sample.timestamp && longest_end.is_some_and(|to| to > w.sample.timestamp);
        }
        Ok(WindowReport {
            windows: self.windows,
            before_first: self.before_first,
            at_boundaries: self.at_boundaries,
            unlocated_gaps: self.unlocated_gaps,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::{CopyPayload, Gap, PoolSample};

    fn sample(t: u64) -> Event {
        Event {
            kind: "pool_sample".into(),
            source_hook: "swiotlb:debugfs".into(),
            source_measurement: "observed".into(),
            source_profile_id: "ordinary".into(),
            ts_ns: t,
            pool: PoolSample {
                pool_id: "swiotlb-default".into(),
                allocator: "swiotlb".into(),
                unit: "bytes".into(),
                has_used: true,
                used_bytes: 4096,
                has_capacity: true,
                capacity_bytes: 65536,
                has_hiwater: true,
                hiwater_bytes: 8192,
                ..PoolSample::default()
            },
            ..Event::default()
        }
    }

    fn copy(t: u64, bytes: u64, from_bounce: bool) -> Event {
        Event {
            kind: "copy".into(),
            source_measurement: "observed".into(),
            ts_ns: t,
            copy: CopyPayload {
                direction: if from_bounce {
                    "bounce_to_original"
                } else {
                    "original_to_bounce"
                }
                .into(),
                bytes,
                ..CopyPayload::default()
            },
            ..Event::default()
        }
    }

    fn gap(start: u64, end: u64, lost: Option<u64>) -> Event {
        Event {
            ts_ns: 50,
            kind: "gap".into(),
            gap: Gap {
                channel: "detail".into(),
                has_lost_count: lost.is_some(),
                lost_count: lost.unwrap_or_default(),
                window_start_ns: start,
                window_end_ns: end,
                ..Gap::default()
            },
            ..Event::default()
        }
    }

    fn fold(events: Vec<Event>) -> PoolWindows {
        let mut view = PoolWindows::default();
        for event in events {
            view.observe(&event);
        }
        view
    }

    #[test]
    fn late_copy_revises_preceding_bracket_and_early_future_waits() {
        let view = fold(vec![
            copy(8, 1, false),
            sample(10),
            copy(15, 6, false),
            copy(23, 8, true),
            sample(20),
            copy(12, 9, true),
            sample(30),
            copy(33, 2, false),
        ]);
        let r = view.finish(60).unwrap();
        let rows: Vec<_> = r.rows().collect();
        assert_eq!(r.before_first, 1);
        assert_eq!(
            rows[0].copy,
            CopyCounts {
                records: 2,
                outbound: 6,
                inbound: 9
            }
        );
        assert_eq!(rows[0].late_records, 1);
        assert_eq!(rows[0].right.unwrap().timestamp, 20);
        assert_eq!(rows[0].endpoints_status(), "equal-used-and-capacity");
        assert_eq!(rows[0].hiwater_status(), "equal");
        assert_eq!(rows[1].copy.inbound, 8);
        assert_eq!(rows[1].late_records, 0);
        assert_eq!(rows[2].copy.outbound, 2);
        assert_eq!(rows[2].endpoints_status(), "right-sample-not-observed");
    }

    #[test]
    fn timestamp_ties_unassigned_on_arrival_both_before_and_after_sample() {
        let r = fold(vec![
            copy(10, 4, true),
            sample(10),
            copy(10, 3, true),
            copy(20, 1, false),
            sample(20),
            copy(20, 2, true),
            sample(30),
        ])
        .finish(60)
        .unwrap();
        assert_eq!(r.at_boundaries, 4);
        assert!(r.rows().all(|row| row.copy.records == 0));
    }

    #[test]
    fn missing_endpoint_is_not_equality_and_hiwater_is_independent() {
        let mut missing = sample(10);
        missing.pool.has_used = false;
        let mut changed_hiwater = sample(30);
        changed_hiwater.pool.hiwater_bytes += 2048;
        let mut changed_capacity = sample(40);
        changed_capacity.pool.capacity_bytes *= 2;
        let r = fold(vec![
            sample(0),
            missing,
            sample(20),
            changed_hiwater,
            changed_capacity,
        ])
        .finish(60)
        .unwrap();
        let rows: Vec<_> = r.rows().collect();
        assert_eq!(rows[0].endpoints_status(), "endpoint-value-unavailable");
        assert_eq!(rows[1].endpoints_status(), "endpoint-value-unavailable");
        assert_eq!(rows[2].endpoints_status(), "equal-used-and-capacity");
        assert_eq!(rows[2].hiwater_status(), "changed");
        assert_eq!(rows[3].endpoints_status(), "changed-used-or-capacity");
    }

    #[test]
    fn reported_gaps_are_local_caveats_and_never_erase_a_positive() {
        let r = fold(vec![
            sample(10),
            sample(20),
            sample(30),
            gap(3, 10, Some(1)),
            gap(12, 15, None),
            copy(16, 5, false),
            gap(20, 30, Some(0)),
            gap(35, 40, Some(7)),
            gap(0, 0, None),
        ])
        .finish(60)
        .unwrap();
        let rows: Vec<_> = r.rows().collect();
        assert!(rows[0].detail_gap);
        assert_eq!(rows[0].copy.outbound, 5);
        assert!(!rows[1].detail_gap);
        assert!(rows[2].detail_gap);
        assert_eq!(r.unlocated_gaps, 1);
    }

    #[test]
    fn streaming_matches_an_independent_offline_oracle_despite_cross_channel_reordering() {
        let times = [10, 20, 32, 54, 100, 200];
        let cuts = [0, 3, 7, 85, 100, 199];
        let mut view = PoolWindows::default();
        for (i, ts) in times.into_iter().enumerate() {
            for j in cuts[i]..cuts.get(i + 1).copied().unwrap_or(257) {
                view.observe(&copy((j * 73 + 3) % 221, j + 1, j % 3 == 0));
            }
            view.observe(&sample(ts));
        }
        let r = view.finish(230).unwrap();
        let counting = |select: &dyn Fn(u64) -> bool| {
            (0..257).fold(CopyCounts::default(), |mut acc, j| {
                if select((j * 73 + 3) % 221) {
                    acc.records += 1;
                    if j % 3 == 0 {
                        acc.inbound += u128::from(j + 1);
                    } else {
                        acc.outbound += u128::from(j + 1);
                    }
                }
                acc
            })
        };
        assert_eq!(r.before_first, counting(&|ts| ts < times[0]).records);
        assert_eq!(r.at_boundaries, counting(&|ts| times.contains(&ts)).records);
        for (i, row) in r.rows().enumerate() {
            let from = times[i];
            let to = times.get(i + 1).copied().unwrap_or(230);
            assert_eq!(row.copy, counting(&|ts| from < ts && ts < to));
        }
    }

    #[test]
    fn unsupported_series_unordered_samples_and_exhaustion_withhold_the_view() {
        let mut other = sample(11);
        other.pool.pool_id = "other".into();
        assert_eq!(
            fold(vec![sample(10), other]).finish(60).err(),
            Some("unsupported-pool-sample-series")
        );
        for bad in [sample(10), sample(9)] {
            assert_eq!(
                fold(vec![sample(10), bad]).finish(60).err(),
                Some("sample-timestamps-not-increasing")
            );
        }
        assert_eq!(
            fold(vec![copy(10, 1, false)]).finish(60).err(),
            Some("no-supported-pool-samples")
        );
        let mut view = PoolWindows {
            pending_limit: 1,
            ..PoolWindows::default()
        };
        view.observe(&sample(10));
        view.observe(&copy(11, 1, false));
        view.observe(&copy(11, 1, true)); // same timestamp doesn't spend another entry
        view.observe(&copy(12, 3, false));
        assert_eq!(
            view.finish(60).err(),
            Some("pending-copy-index-budget-exhausted")
        );
    }
}
