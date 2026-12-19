// SPDX-License-Identifier: GPL-3.0-or-later
//! Independent, additive comparisons at one or more ordinary replay cuts.
//!
//! No event sorting, state replay, or reweighting. In ascending cut order,
//! a retained event contributes to the suffix after its own timestamp.
//! Its file-prefix contribution goes to the suffix after the greatest
//! timestamp already seen (including the current event).
use super::{EXIT_INTERNAL, EXIT_OK, top_failed, top_read_failed, write_stdout};
use crate::capture::reader::CaptureReader;
use crate::cli::report::EXIT_INCOMPLETE;
use crate::model::event::{Event, Gap};
use std::fmt::Write as _;

pub(super) const MAX_CUTS: usize = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Tallies {
    attempts: u128,
    requested: u128,
    copies: u128,
    outbound: u128,
    inbound: u128,
}

impl Tallies {
    fn from_event(ev: &Event) -> Option<Self> {
        Some(match (ev.kind.as_str(), ev.copy.direction.as_str()) {
            ("bounce_attempt", _) => Self {
                attempts: 1,
                requested: u128::from(ev.bounce.requested_bytes),
                ..Self::default()
            },
            ("copy", "original_to_bounce") => Self {
                copies: 1,
                outbound: u128::from(ev.copy.bytes),
                ..Self::default()
            },
            ("copy", "bounce_to_original") => Self {
                copies: 1,
                inbound: u128::from(ev.copy.bytes),
                ..Self::default()
            },
            _ => return None,
        })
    }

    fn add(&mut self, value: Self) {
        // The native reader caps event-file bytes; even u64::MAX event
        // sizes can be summed in u128 without truncating retained facts.
        self.attempts += value.attempts;
        self.requested += value.requested;
        self.copies += value.copies;
        self.outbound += value.outbound;
        self.inbound += value.inbound;
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Increments {
    prefix: Tallies,
    by_time: Tallies,
    overlap: u64,
    overlap_in_prefix: u64,
    overlap_unspecified_loss: u64,
}

impl Increments {
    fn add(&mut self, v: Self) {
        self.prefix.add(v.prefix);
        self.by_time.add(v.by_time);
        self.overlap += v.overlap;
        self.overlap_in_prefix += v.overlap_in_prefix;
        self.overlap_unspecified_loss += v.overlap_unspecified_loss;
    }

    fn render(self, out: &mut String, attempts: bool, copies: bool, located: u64, unlocated: u64) {
        out.push_str("Metric: file prefix / retained before cut / arrived after cursor\n");
        let p = self.prefix;
        let t = self.by_time;
        for (name, have, prefix, by_time) in [
            ("bounce attempts", attempts, p.attempts, t.attempts),
            ("requested bounce bytes", attempts, p.requested, t.requested),
            ("executed copy records", copies, p.copies, t.copies),
            ("original-to-bounce bytes", copies, p.outbound, t.outbound),
            ("bounce-to-original bytes", copies, p.inbound, t.inbound),
        ] {
            if have {
                writeln!(out, "{name}: {prefix} / {by_time} / {}", by_time - prefix).unwrap();
            } else {
                writeln!(out, "{name}: not measured").unwrap();
            }
        }
        writeln!(
            out,
            "Observed detail-gap markers: {} overlapping ({} outside file prefix, {} with unspecified loss); {} outside cut; {} unlocated. These are marker counts, not counts of lost records. Zero overlapping markers is not proof of completeness.",
            self.overlap, self.overlap - self.overlap_in_prefix, self.overlap_unspecified_loss,
            located - self.overlap, unlocated,
        ).unwrap();
    }
}

struct Batch {
    start_ns: u64,
    cuts: Vec<u64>,
    increments: Vec<Increments>,
    highest_seen: u64,
    saw_attempts: bool,
    saw_copies: bool,
    located_gaps: u64,
    unlocated_gaps: u64,
}

impl Batch {
    fn new(start_ns: u64, cuts: Vec<u64>) -> Self {
        debug_assert!(cuts.windows(2).all(|p| p[0] < p[1]));
        Self {
            increments: vec![Increments::default(); cuts.len()],
            start_ns,
            cuts,
            highest_seen: 0,
            saw_attempts: false,
            saw_copies: false,
            located_gaps: 0,
            unlocated_gaps: 0,
        }
    }

    fn first_cut_strictly_after(&self, ns: u64) -> usize {
        self.cuts.partition_point(|&cut| cut <= ns)
    }

    fn observe(&mut self, ev: &Event) {
        // Any accepted row, even an unrelated or non-observed row, can
        // close the file-order prefix. Only usable observations add weight.
        self.highest_seen = self.highest_seen.max(ev.ts_ns);
        if ev.source_measurement != "observed" {
            return;
        }
        if ev.kind == "gap" {
            self.observe_gap(&ev.gap);
        } else if let Some(value) = Tallies::from_event(ev) {
            self.saw_attempts |= value.attempts != 0;
            self.saw_copies |= value.copies != 0;
            let by_time = self.first_cut_strictly_after(ev.ts_ns);
            let by_order = self.first_cut_strictly_after(self.highest_seen);
            if let Some(change) = self.increments.get_mut(by_time) {
                change.by_time.add(value);
            }
            if let Some(change) = self.increments.get_mut(by_order) {
                change.prefix.add(value);
            }
        }
    }

    fn observe_gap(&mut self, gap: &Gap) {
        if gap.channel != "detail" || (gap.has_lost_count && gap.lost_count == 0) {
            return;
        }
        if gap.window_start_ns >= gap.window_end_ns {
            self.unlocated_gaps += 1;
            return;
        }
        self.located_gaps += 1;
        let clipped_start = gap.window_start_ns.max(self.start_ns);
        if clipped_start >= gap.window_end_ns {
            return;
        }
        // A marker's payload interval, not its receipt timestamp, decides
        // overlap. Overlap *inside* the prefix additionally needs the cut
        // to exceed the running max. The complementary subset is late.
        let overlapping = self.first_cut_strictly_after(clipped_start);
        let in_prefix = self.first_cut_strictly_after(clipped_start.max(self.highest_seen));
        if let Some(change) = self.increments.get_mut(overlapping) {
            change.overlap += 1;
            change.overlap_unspecified_loss += u64::from(!gap.has_lost_count);
        }
        if let Some(change) = self.increments.get_mut(in_prefix) {
            change.overlap_in_prefix += 1;
        }
    }

    fn rows(&self) -> impl Iterator<Item = (u64, Increments)> + '_ {
        self.cuts
            .iter()
            .copied()
            .zip(
                self.increments
                    .iter()
                    .copied()
                    .scan(Increments::default(), |running, next| {
                        running.add(next);
                        Some(*running)
                    }),
            )
    }
}

pub(super) fn run(reader: &mut CaptureReader, offsets_ns: &[u64]) -> i64 {
    let start = reader.session.window_start_ns;
    let Some(cuts) = offsets_ns
        .iter()
        .map(|&offset| {
            start
                .checked_add(offset)
                .filter(|&ns| ns <= reader.session.window_end_ns)
        })
        .collect::<Option<Vec<_>>>()
    else {
        return top_failed("memveil top: ", "--compare-at cut outside recorded window");
    };
    let mut batch = Batch::new(start, cuts);
    loop {
        match reader.has_more() {
            Ok(true) => {}
            Ok(false) => break,
            Err(e) => return top_read_failed(&e.message),
        }
        match reader.next_event() {
            Ok(event) => batch.observe(&event),
            Err(e) => return top_read_failed(&e.message),
        }
    }
    let source_ran = |status: &str| matches!(status, "verified" | "partial");
    let attempts = batch.saw_attempts || source_ran(&reader.session.cap_bounce_attempts.status);
    let copies = batch.saw_copies || source_ran(&reader.session.cap_copy_bytes.status);
    let integrity = match (reader.integrity_verified, reader.checkpoint_prefix) {
        (true, true) => "verified checkpoint prefix",
        (true, false) => "verified",
        _ => "legacy-unverified",
    };
    let recovered = reader.partial || reader.checkpoint_prefix;
    let suffix = if recovered {
        "; recovered records only"
    } else {
        ""
    };
    let mut out = String::new();
    for (horizon, sums) in batch.rows() {
        let relative_ns = horizon - start;
        writeln!(
            out,
            "Replay comparison at +{relative_ns} ns from capture start (timestamps strictly before the cut).\nArchive: {integrity}{suffix}; declared detail {}; declared terminal {}.",
            reader.session.q_detail.status, reader.session.q_terminal.status,
        ).unwrap();
        sums.render(
            &mut out,
            attempts,
            copies,
            batch.located_gaps,
            batch.unlocated_gaps,
        );
        out.push_str("File prefix stops before the first record at or after the cut. Equal timestamps are outside both counts. Differences are retained file-order lag, not evidence of producer loss, idle hardware or device scope.\n");
    }
    if write_stdout(&out).is_err() {
        EXIT_INTERNAL
    } else if recovered {
        EXIT_INCOMPLETE
    } else {
        EXIT_OK
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::event::CopyPayload;

    fn copied(t: u64, n: u64) -> Event {
        Event {
            kind: "copy".into(),
            source_measurement: "observed".into(),
            ts_ns: t,
            copy: CopyPayload {
                direction: "original_to_bounce".into(),
                bytes: n,
                ..CopyPayload::default()
            },
            ..Event::default()
        }
    }

    fn gap(ts: u64, from: u64, until: u64, lost: Option<u64>) -> Event {
        Event {
            kind: "gap".into(),
            source_measurement: "observed".into(),
            ts_ns: ts,
            gap: Gap {
                channel: "detail".into(),
                window_start_ns: from,
                window_end_ns: until,
                has_lost_count: lost.is_some(),
                lost_count: lost.unwrap_or_default(),
                ..Gap::default()
            },
            ..Event::default()
        }
    }

    #[test]
    fn compare_at_equal_timestamp_closes_prefix_only_late_record_is_retained() {
        let mut batch = Batch::new(0, vec![100]);
        for e in [
            copied(95, 10),
            copied(100, 11),
            copied(99, 12),
            copied(110, 13),
        ] {
            batch.observe(&e);
        }
        let (_, row) = batch.rows().next().unwrap();
        assert_eq!((row.prefix.outbound, row.by_time.outbound), (10, 22));
        assert_eq!((row.prefix.copies, row.by_time.copies), (1, 2));
    }

    #[test]
    fn compare_at_repeated_cut_suffix_math_matches_independent_quadratic_oracle() {
        let mut meta = gap(225, 160, 180, Some(99));
        meta.source_measurement = "derived".into();
        let mut rows = vec![
            gap(120, 80, 110, Some(3)),
            copied(150, 100),
            copied(200, 999),
            gap(185, 160, 180, None),
            gap(215, 200, 240, Some(4)),
            gap(215, 65, 100, Some(2)),
            gap(220, 0, 0, Some(2)),
            gap(220, 160, 180, Some(0)),
            meta,
            copied(190, 75),
        ];
        for i in 0..191 {
            let time = 100 + (i * 73 + 3) % 181;
            let from = 100 + (i * 13 + 19) % 157;
            if i % 4 == 0 {
                rows.push(gap(time, from, from + i % 37, Some(i % 9)));
            } else {
                rows.push(copied(time, i + 1));
            }
        }
        let mut batch = Batch::new(
            100,
            vec![
                100, 101, 109, 110, 130, 149, 150, 180, 185, 190, 200, 215, 246, 281,
            ],
        );
        for ev in &rows {
            batch.observe(ev);
        }
        let eligible_gap = |ev: &Event| {
            ev.kind == "gap"
                && ev.source_measurement == "observed"
                && ev.gap.channel == "detail"
                && (!ev.gap.has_lost_count || ev.gap.lost_count > 0)
        };
        let located =
            |ev: &Event| eligible_gap(ev) && ev.gap.window_start_ns < ev.gap.window_end_ns;
        assert_eq!(
            batch.unlocated_gaps as usize,
            rows.iter()
                .filter(|e| eligible_gap(e) && !located(e))
                .count()
        );
        assert_eq!(
            batch.located_gaps as usize,
            rows.iter().filter(|e| located(e)).count()
        );
        for (cut, sums) in batch.rows() {
            let prefix = rows
                .iter()
                .position(|e| e.ts_ns >= cut)
                .unwrap_or(rows.len());
            let bytes = |e: &Event| {
                if e.kind == "copy" {
                    u128::from(e.copy.bytes)
                } else {
                    0
                }
            };
            let overlap = |e: &Event| {
                located(e) && cut > 100 && e.gap.window_start_ns < cut && e.gap.window_end_ns > 100
            };
            assert_eq!(
                sums.by_time.outbound,
                rows.iter()
                    .filter(|e| e.ts_ns < cut)
                    .map(bytes)
                    .sum::<u128>()
            );
            assert_eq!(
                sums.prefix.outbound,
                rows[..prefix].iter().map(bytes).sum::<u128>()
            );
            assert_eq!(
                sums.overlap as usize,
                rows.iter().filter(|e| overlap(e)).count()
            );
            assert_eq!(
                sums.overlap_in_prefix as usize,
                rows[..prefix].iter().filter(|e| overlap(e)).count()
            );
            assert_eq!(
                sums.overlap_unspecified_loss as usize,
                rows.iter()
                    .filter(|e| overlap(e) && !e.gap.has_lost_count)
                    .count()
            );
        }
    }
}
