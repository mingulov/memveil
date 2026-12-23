// SPDX-License-Identifier: GPL-3.0-or-later
//! Native ordinary context sampler coverage. Counts describe retained point
//! measurements, never state duration, swap activity, or per-bin I/O totals.
use crate::analysis::activity::Activity;
use crate::analysis::exposure_context::{MAX_SAMPLES, SOURCE_ID};
use crate::model::{
    event::Event,
    exposure::{BLOCK_SCANNER, CoverageSource, DETAIL, WINDOW_CLOCK_DOMAIN},
};
use std::{collections::BTreeMap, fmt::Write};

#[derive(Default)]
struct Tick {
    stamp: Option<u64>,
    records: u64,
}

pub(super) struct Sampling {
    row: CoverageSource,
    reason: Option<&'static str>,
    seen: BTreeMap<(u64, u64), Tick>,
    unplaced: u64,
}

impl Sampling {
    pub fn new(rows: &[CoverageSource]) -> Option<Self> {
        let mut rows = rows.iter().filter(|s| s.source_id == SOURCE_ID);
        let row = rows.next()?.clone();
        let reason = if rows.next().is_some() {
            Some("ambiguous-source-window")
        } else if row.capability != "exposure-context"
            || row.subject_id != "guest-configuration"
            || row.platform_cell != "ordinary-linux"
            || row.phase != "observed"
            || row.address_namespace != "not_applicable"
            || !matches!(row.status.as_str(), "available" | "partial")
            || row.window_start_ns >= row.window_end_ns
        {
            Some("no-usable-source-window")
        } else {
            None
        };
        Some(Self {
            row,
            reason,
            seen: BTreeMap::new(),
            unplaced: 0,
        })
    }
    pub fn observe(&mut self, ev: &Event) {
        let f = &ev.fact;
        if self.reason.is_some() || !ev.has_fact || f.source_id != SOURCE_ID {
            return;
        }
        // Read once at open, so it has no place on the sampling cadence.
        if f.caller_class == BLOCK_SCANNER {
            return;
        }
        let tick = f
            .operation_id
            .strip_prefix("egress-sample-")
            .filter(|s| {
                !s.is_empty()
                    && s.bytes().all(|b| b.is_ascii_digit())
                    && (!s.starts_with('0') || *s == "0")
            })
            .and_then(|s| s.parse::<u64>().ok());
        let valid = ev.kind == "exposure_fact"
            && ev.source_hook == "context:snapshot"
            && ev.source_backend == "snapshot"
            && ev.source_measurement == "observed"
            && ev.source_correlation == "direct"
            && ev.source_profile_id == self.row.profile_id
            && f.caller_class == "egress-scanner"
            && f.peer_class == "none-observed"
            && f.direction == "none"
            && f.clock_domain == WINDOW_CLOCK_DOMAIN
            && f.native_result == Some(0)
            && f.observed_start == f.observed_end
            && f.observed_uncertainty == 0
            && (self.row.window_start_ns..self.row.window_end_ns).contains(&f.observed_start)
            && f.quality[DETAIL].status == "complete_for_scope"
            && f.quality[DETAIL].loss == Some(0)
            && match f.semantics.as_str() {
                "inventory" => f.kind == "swap-inventory-empty",
                "state" => f.kind.split_once('-').is_some_and(|(control, _)| {
                    matches!(
                        control,
                        "swap" | "dump" | "hibernation" | "module" | "channel" | "nic" | "device"
                    )
                }),
                _ => false,
            };
        let Some(id) = tick.filter(|_| valid) else {
            self.unplaced += 1;
            return;
        };
        let at_limit = self.seen.len() >= MAX_SAMPLES;
        match self.seen.entry((f.epoch, id)) {
            std::collections::btree_map::Entry::Vacant(slot) if !at_limit => {
                slot.insert(Tick {
                    stamp: Some(f.observed_start),
                    records: 1,
                });
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let t = slot.get_mut();
                t.records += 1;
                if t.stamp != Some(f.observed_start) {
                    t.stamp = None;
                }
            }
            _ => {
                self.reason = Some("sampling-index-budget");
                self.seen.clear();
            }
        }
    }
    pub fn finish(self, a: &Activity) -> Summary {
        let mut s = Summary {
            source_status: self.row.status,
            reason: self.reason,
            bins: vec![(0, 0); a.bins.len()],
            ticks: 0,
            records: 0,
            unplaced: self.unplaced,
            timing: None,
        };
        if s.reason.is_some() {
            return s;
        }
        // A retained tick has one qualified *observed* stamp. The record's
        // envelope can be far later when the context group is written at close.
        let mut offsets = Vec::with_capacity(self.seen.len());
        for t in self.seen.into_values() {
            if let Some((ts, i)) = t.stamp.and_then(|ts| a.bin_at_ns(ts).map(|i| (ts, i))) {
                offsets.push(ts - a.start_ns());
                s.bins[i].0 += 1;
                s.bins[i].1 += t.records;
                s.ticks += 1;
                s.records += t.records;
            } else {
                s.unplaced += t.records;
            }
        }
        s.timing = PointTiming::from_offsets(offsets, a.edge(a.bins.len()));
        s
    }
}

/// Geometry of retained points only: no estimate for a censored scheduler
/// interval, a particular control, or time between samples in any state.
#[derive(Debug, PartialEq, Eq)]
struct PointTiming {
    distinct: usize,
    first: u64,
    last: u64,
    after_last: u64,
    longest: Option<(u64, u64)>,
}

impl PointTiming {
    fn from_offsets(mut offsets: Vec<u64>, duration: u64) -> Option<Self> {
        offsets.sort_unstable();
        offsets.dedup();
        let first = *offsets.first()?;
        let last = *offsets.last()?;
        // Equal lengths select the earliest observed interval; no candidate
        // crosses a file-order cursor or depends on the display bin count.
        let mut longest = None::<(u64, u64)>;
        for pair in offsets.windows(2) {
            let (left, right) = (pair[0], pair[1]);
            if longest.is_none_or(|(a, b)| right - left > b - a) {
                longest = Some((left, right));
            }
        }
        Some(Self {
            distinct: offsets.len(),
            first,
            last,
            after_last: duration - last,
            longest,
        })
    }

    fn json(&self, out: &mut String) {
        write!(out, concat!(
            "{{\"distinct_timestamps\":{},\"first_offset_ns\":\"{}\",\"last_offset_ns\":\"{}\",",
            "\"after_last_to_capture_end_ns\":\"{}\",\"longest_between_points\":"),
            self.distinct, self.first, self.last, self.after_last).unwrap();
        if let Some((from, to)) = self.longest {
            write!(
                out,
                "{{\"from_offset_ns\":\"{from}\",\"to_offset_ns\":\"{to}\",\"elapsed_ns\":\"{}\"}}",
                to - from
            )
            .unwrap();
        } else {
            out.push_str("null");
        }
        out.push('}');
    }

    fn text(&self, out: &mut String) {
        write!(out, "Retained control sample times: {} distinct timestamps; first +{} ns, last +{} ns ({} ns before capture end)",
            self.distinct, self.first, self.last, self.after_last).unwrap();
        if let Some((from, to)) = self.longest {
            write!(
                out,
                "; longest spacing between retained points {} ns (+{from} to +{to} ns)",
                to - from
            )
            .unwrap();
        } else {
            out.push_str("; no between-point spacing measured");
        }
        out.push_str(". These are retained observations, not evidence of collector downtime or per-control availability.\n");
    }
}

pub(super) struct Summary {
    source_status: String,
    reason: Option<&'static str>,
    bins: Vec<(u64, u64)>,
    ticks: u64,
    records: u64,
    unplaced: u64,
    timing: Option<PointTiming>,
}
impl Summary {
    pub fn has_points(&self) -> bool {
        self.reason.is_none() && self.ticks > 0
    }
    pub fn json(&self, out: &mut String) {
        if let Some(reason) = self.reason {
            write!(
                out,
                ",\"context_sampling\":{{\"status\":\"unavailable\",\"reason\":\"{reason}\"}}"
            )
            .unwrap();
            return;
        }
        write!(out,",\"context_sampling\":{{\"basis\":\"retained-native-control-reads\",\"source_status\":\"{}\",\"sampling_ticks\":{},\"positive_fact_records\":{},\"unplaced_fact_records\":{},\"bins\":[",self.source_status,self.ticks,self.records,self.unplaced).unwrap();
        for (i, (ticks, records)) in self.bins.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            write!(
                out,
                "{{\"bin\":{},\"ticks\":{ticks},\"fact_records\":{records}}}",
                i + 1
            )
            .unwrap();
        }
        out.push_str("],\"retained_point_timing\":");
        if let Some(timing) = &self.timing {
            timing.json(out);
        } else {
            out.push_str("null");
        }
        out.push('}');
    }
    pub fn text(&self, out: &mut String) {
        if let Some(reason) = self.reason {
            writeln!(out, "Ordinary control sampling unavailable: {reason}.").unwrap();
            return;
        }
        writeln!(out,"Ordinary control sampling ({} source): {} sampler ticks; {} positive fact records; {} unplaced.",self.source_status,self.ticks,self.records,self.unplaced).unwrap();
        out.push_str("Ticks / retained successful control facts by time bin:");
        for (i, (t, n)) in self.bins.iter().enumerate() {
            write!(out, " {}={t}/{n}", i + 1).unwrap();
        }
        out.push_str(". These are sample points, not I/O events or continuous state. An empty bin has no retained qualified point.\n");
        if let Some(timing) = &self.timing {
            timing.text(out);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{ExposureFact, example_quality};
    fn row() -> CoverageSource {
        CoverageSource {
            source_id: SOURCE_ID.into(),
            capability: "exposure-context".into(),
            subject_id: "guest-configuration".into(),
            phase: "observed".into(),
            address_namespace: "not_applicable".into(),
            status: "partial".into(),
            window_start_ns: 100,
            window_end_ns: 140,
            ..CoverageSource::example()
        }
    }
    fn ev(tick: u64, time: u64) -> Event {
        Event {
            kind: "exposure_fact".into(),
            has_fact: true,
            source_profile_id: row().profile_id,
            source_hook: "context:snapshot".into(),
            source_backend: "snapshot".into(),
            source_measurement: "observed".into(),
            source_correlation: "direct".into(),
            fact: ExposureFact {
                source_id: SOURCE_ID.into(),
                operation_id: format!("egress-sample-{tick}"),
                kind: "swap-inventory-empty".into(),
                semantics: "inventory".into(),
                caller_class: "egress-scanner".into(),
                peer_class: "none-observed".into(),
                direction: "none".into(),
                clock_domain: WINDOW_CLOCK_DOMAIN.into(),
                length_bytes: Some(0),
                native_result: Some(0),
                observed_start: time,
                observed_end: time,
                quality: example_quality(),
                ..Default::default()
            },
            ..Default::default()
        }
    }
    #[test]
    fn one_timestamp_per_epoch_and_tick_no_interpolation() {
        let a = Activity::new(100, 140, 4).unwrap();
        let mut s = Sampling::new(&[row()]).unwrap();
        for (tick, t) in [(0, 100), (1, 113), (0, 100), (2, 125), (2, 124), (3, 140)] {
            s.observe(&ev(tick, t));
        }
        let mut next = ev(0, 134);
        next.fact.epoch = 2;
        s.observe(&next);
        let s = s.finish(&a);
        assert_eq!((s.ticks, s.records, s.unplaced), (3, 4, 3));
        assert_eq!(s.bins, vec![(1, 2), (1, 1), (0, 0), (1, 1)]);
    }
    #[test]
    fn timing_deduplicates_distinct_tick_aliases_by_stamp_and_ignores_file_order() {
        let a = Activity::new(100, 140, 4).unwrap();
        let mut s = Sampling::new(&[row()]).unwrap();
        for (tick, time) in [
            (7, 136),
            (9, 110),
            (4, 123),
            (5, 110),
            (6, 125),
            (6, 126),
            (1, 140),
        ] {
            let mut e = ev(tick, time);
            e.ts_ns = 139;
            s.observe(&e);
        }
        let s = s.finish(&a);
        assert_eq!((s.ticks, s.records, s.unplaced), (4, 4, 3));
        assert_eq!(
            s.timing,
            Some(PointTiming {
                distinct: 3,
                first: 10,
                last: 36,
                after_last: 4,
                longest: Some((10, 23)),
            })
        );
    }
    #[test]
    fn one_point_does_not_invent_spacing_and_absent_is_not_a_zero() {
        let a = Activity::new(100, 140, 2).unwrap();
        let mut s = Sampling::new(&[row()]).unwrap();
        s.observe(&ev(0, 100));
        s.observe(&ev(1, 100));
        let s = s.finish(&a);
        assert_eq!(s.ticks, 2);
        assert_eq!(
            s.timing,
            Some(PointTiming {
                distinct: 1,
                first: 0,
                last: 0,
                after_last: 40,
                longest: None,
            })
        );
        let s = Sampling::new(&[row()]).unwrap().finish(&a);
        let mut out = String::new();
        s.json(&mut out);
        assert!(out.contains(r#""retained_point_timing":null"#));
    }
    #[test]
    fn missing_provenance_negative_result_and_counters_are_not_timed_points() {
        let a = Activity::new(100, 140, 4).unwrap();
        let mut s = Sampling::new(&[row()]).unwrap();
        for flag in 0..10 {
            let mut e = ev(flag, 105);
            match flag {
                0 => e.source_measurement = "derived".into(),
                1 => e.source_correlation = "heuristic".into(),
                2 => e.fact.native_result = Some(-1),
                3 => e.fact.observed_uncertainty = 1,
                4 => e.fact.kind = "other-unknown".into(),
                5 => e.source_profile_id = "other".into(),
                6 => e.fact.operation_id = "egress-sample-01".into(),
                7 => e.fact.quality[DETAIL].loss = None,
                8 => e.fact.peer_class = "other".into(),
                _ => e.fact.direction = "to-device".into(),
            };
            s.observe(&e);
        }
        let s = s.finish(&a);
        assert!(!s.has_points());
        assert_eq!(s.unplaced, 10);
        assert_eq!(s.records, 0);
    }
    #[test]
    fn ambiguous_window_and_capacity_refuse_instead_of_truncating_silently() {
        let a = Activity::new(100, 140, 4).unwrap();
        let other_cell = CoverageSource {
            platform_cell: "tdx-guest".into(),
            ..row()
        };
        let foreign = Sampling::new(&[other_cell]).unwrap().finish(&a);
        assert_eq!(foreign.reason, Some("no-usable-source-window"));
        let mut dup = Sampling::new(&[row(), row()]).unwrap();
        dup.observe(&ev(0, 105));
        assert_eq!(dup.finish(&a).reason, Some("ambiguous-source-window"));
        let mut s = Sampling::new(&[row()]).unwrap();
        for i in 0..=MAX_SAMPLES {
            s.observe(&ev(i as u64, 100));
        }
        let s = s.finish(&a);
        assert!(!s.has_points());
        assert_eq!(s.reason, Some("sampling-index-budget"));
    }
}
