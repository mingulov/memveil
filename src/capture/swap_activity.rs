// SPDX-License-Identifier: GPL-3.0-or-later
//! Compare the kernel-view swap-page counters over bounded sample pairs.
//!
//! Counts are pages as reported by the kernel view, not bytes, per-process
//! attribution, or reads/writes against a specific device. Skipped and reset
//! intervals contribute no delta, and a quiet observed pair is not missing.

use std::collections::BTreeMap;

pub(crate) const MAX_VMSTAT_BYTES: usize = 65_536;

/// Kernel-view swap page counters (cumulative before reduction).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Pages {
    /// Pages reported swapped out, from pswpout.
    pub into_swap: u64,
    /// Pages reported swapped in, from pswpin.
    pub out_of_swap: u64,
}

/// Parse only pswpout and pswpin from bounded vmstat bytes.
pub(crate) fn parse_swap_pages(raw: &[u8]) -> Option<Pages> {
    if raw.len() > MAX_VMSTAT_BYTES {
        return None;
    }
    let mut into_swap = None;
    let mut out_of_swap = None;
    for line in std::str::from_utf8(raw).ok()?.lines() {
        let mut words = line.split_ascii_whitespace();
        let target = match words.next() {
            Some("pswpout") => &mut into_swap,
            Some("pswpin") => &mut out_of_swap,
            _ => continue,
        };
        let decimal = words.next()?;
        if target.is_some()
            || words.next().is_some()
            || !decimal.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        *target = Some(decimal.parse().ok()?);
    }
    Some(Pages {
        into_swap: into_swap?,
        out_of_swap: out_of_swap?,
    })
}

#[derive(Clone, Copy)]
pub(crate) struct Read {
    pub(crate) tick: u64,
    pub(crate) time_ns: u64,
    pub(crate) pages: Option<Pages>,
}

/// Aggregate of eligible sample intervals in one capture.
#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct Activity {
    /// Unique ticks with a valid counter pair.
    pub(crate) observations: usize,
    /// None means no comparable pair, or an arithmetic overflow.
    pub(crate) pages: Option<Pages>,
    pub(crate) pairs: usize,
    pub(crate) reset_pairs: usize,
    pub(crate) censored_pairs: usize,
}

pub(crate) fn summarize(reads: &[Read]) -> Activity {
    let mut by_tick = BTreeMap::new();
    for read in reads {
        by_tick
            .entry(read.tick)
            .and_modify(|point| *point = None)
            .or_insert(read.pages.map(|pages| (read.time_ns, pages)));
    }
    let mut out = Activity::default();
    let mut total = Some(Pages::default());
    let mut before: Option<(u64, Option<(u64, Pages)>)> = None;
    for (tick, next) in by_tick {
        out.observations += usize::from(next.is_some());
        if let Some((prev_tick, prev)) = before {
            match (prev, next) {
                (Some((t0, p0)), Some((t1, p1)))
                    if prev_tick.checked_add(1) == Some(tick) && t0 < t1 =>
                {
                    if let (Some(into), Some(out_of)) = (
                        p1.into_swap.checked_sub(p0.into_swap),
                        p1.out_of_swap.checked_sub(p0.out_of_swap),
                    ) {
                        out.pairs += 1;
                        total = total.and_then(|total| {
                            Some(Pages {
                                into_swap: total.into_swap.checked_add(into)?,
                                out_of_swap: total.out_of_swap.checked_add(out_of)?,
                            })
                        });
                    } else {
                        out.reset_pairs += 1;
                    }
                }
                _ => out.censored_pairs += 1,
            }
        }
        before = Some((tick, next));
    }
    if out.pairs > 0 {
        out.pages = total;
    }
    out
}

/// Worst-case number of counters added to the existing session sample.
pub(crate) const MAX_SAMPLE_COUNTS: usize = 6;

impl Activity {
    pub(crate) fn counters(&self) -> impl Iterator<Item = (&'static str, u64)> {
        let observed = self.observations > 0;
        [
            observed.then_some(("swap-counter-reads", self.observations as u64)),
            observed.then_some(("swap-counter-pairs", self.pairs as u64)),
            observed.then_some(("swap-counter-reset-pairs", self.reset_pairs as u64)),
            observed.then_some(("swap-counter-censored-pairs", self.censored_pairs as u64)),
            self.pages.map(|pages| ("swap-pages-in", pages.out_of_swap)),
            self.pages.map(|pages| ("swap-pages-out", pages.into_swap)),
        ]
        .into_iter()
        .flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(into: u64, out: u64) -> Pages {
        Pages {
            into_swap: into,
            out_of_swap: out,
        }
    }

    fn r(tick: u64, pages: Pages) -> Read {
        Read {
            tick,
            time_ns: tick.saturating_mul(1_000_000_000),
            pages: Some(pages),
        }
    }

    #[test]
    fn parse_exact_keys_preserves_zero_and_makes_no_other_counter_claim() {
        assert_eq!(
            parse_swap_pages(b"numa_pages_migrated 19\npswpin 7\nnuma_miss 17\npswpout 0\n"),
            Some(p(0, 7))
        );
        assert!(parse_swap_pages(b"pswpin 0\n").is_none());
        assert!(parse_swap_pages(b"pswpin 0\npswpin 0\npswpout 0\n").is_none());
        assert!(parse_swap_pages(b"pswpin +0\npswpout 0\n").is_none());
        assert!(parse_swap_pages(b"pswpin 0 trailing\npswpout 0\n").is_none());
        assert!(parse_swap_pages(b"pswpin 18446744073709551616\npswpout 0\n").is_none());
    }

    #[test]
    fn reports_nonzero_activity_and_true_quiet_distinctly() {
        let quiet = summarize(&[r(0, p(17, 19)), r(1, p(17, 19))]);
        assert_eq!(quiet.pages, Some(p(0, 0)));
        assert_eq!(quiet.pairs, 1);
        let busy = summarize(&[r(0, p(3, 5)), r(1, p(4, 5)), r(2, p(5, 9))]);
        assert_eq!(busy.pages, Some(p(2, 4)));
        assert_eq!(busy.pairs, 2);
    }

    #[test]
    fn refuses_edges_across_resets_missing_reads_and_gaps() {
        let reset = summarize(&[r(0, p(3, 5)), r(1, p(4, 3))]);
        assert_eq!(reset.pages, None);
        assert_eq!(reset.reset_pairs, 1);
        let missing = Read {
            pages: None,
            ..r(1, p(0, 0))
        };
        let gap = summarize(&[r(0, p(3, 5)), missing, r(2, p(10, 12)), r(4, p(30, 40))]);
        assert_eq!(gap.pages, None);
        assert_eq!(gap.censored_pairs, 3);
    }

    #[test]
    fn duplicate_or_nonmonotonic_timestamps_do_not_sneak_in_an_interval() {
        let ambiguous = summarize(&[r(1, p(3, 5)), r(0, p(3, 4)), r(1, p(3, 5)), r(2, p(4, 5))]);
        assert_eq!(ambiguous.pages, None);
        assert_eq!(ambiguous.censored_pairs, 2);
        let reversed = summarize(&[
            r(0, p(3, 5)),
            Read {
                time_ns: 0,
                ..r(1, p(4, 5))
            },
        ]);
        assert_eq!(reversed.pages, None);
        assert_eq!(reversed.censored_pairs, 1);
    }

    #[test]
    fn overflow_cannot_turn_into_a_measured_total() {
        let reads = [
            r(0, p(0, 0)),
            r(1, p(u64::MAX, 0)),
            r(2, p(0, 0)),
            r(3, p(1, 1)),
        ];
        let out = summarize(&reads);
        assert_eq!(out.pages, None);
        assert_eq!(out.pairs, 2);
        assert_eq!(out.reset_pairs, 1);
    }
}
