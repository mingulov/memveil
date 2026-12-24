// SPDX-License-Identifier: GPL-3.0-or-later
//! What a recording knows about its own gaps, and which numbers they touch.
//!
//! A probe that the kernel skipped, a record that was lost and a sample all
//! leave a number too low. Such a row says "at least", and a row that could
//! be wrong in both directions, or a 0 that proves nothing, has no value.

use crate::analysis::mappings::DMA_API_NOTE;
use crate::capture::dma::DMA_MAX_RETAINED;
use crate::model::metric::Metric;
use crate::model::report::Report;
use crate::model::session::Session;
use crate::render::text::human_seconds;

const DMA: &str = "dma-virtio-paths";
const DMA_TOTALS: &str = "dma-virtio-paths.totals";

/// Rows of mapping state: a missed release makes them too high.
const STATE: [&str; 5] = [
    "live_observed_allocation_bytes",
    "open_mappings",
    "peak_live_observed_allocation_bytes",
    "oldest_open_mapping_age_ns",
    "allocation_byte_microseconds",
];

/// Calls that one group of probe programs missed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Missed {
    Calls(u64),
    NotKnown,
}

impl Missed {
    fn plus(self, other: Self) -> Self {
        match (self, other) {
            (Self::Calls(a), Self::Calls(b)) => Self::Calls(a.saturating_add(b)),
            _ => Self::NotKnown,
        }
    }

    fn known(self) -> u64 {
        match self {
            Self::Calls(n) => n,
            Self::NotKnown => 0,
        }
    }

    fn words(self, what: &str) -> Option<String> {
        match self {
            Self::Calls(0) => None,
            Self::Calls(1) => Some(format!("the probes missed 1 {what} call")),
            Self::Calls(n) => Some(format!("the probes missed {n} {what} calls")),
            Self::NotKnown => Some(format!(
                "it is not known how many {what} calls the probes missed"
            )),
        }
    }
}

/// The DMA records that a recording kept, against those that it saw.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Dma {
    Whole,
    Sample { kept: u64, seen: u64 },
    Part(String),
}

/// The gaps that a recording knows of.
#[derive(Clone, Debug)]
pub(crate) struct Gaps {
    maps: Missed,
    outer: Missed,
    releases: Missed,
    copies: Missed,
    syncs: Missed,
    /// Lost records that belong to no group above.
    lost: u64,
    dma: Dma,
}

fn noted<'a>(session: &'a Session, source: &'a str) -> impl Iterator<Item = &'a str> {
    let rows = session.evidence.iter();
    rows.filter(move |row| row.source == source)
        .map(|row| row.interpretation.as_str())
}

/// `key=N` in the words of a source.
fn counted(session: &Session, source: &str, key: &str) -> Option<u64> {
    noted(session, source)
        .flat_map(str::split_whitespace)
        .filter_map(|word| word.split_once('='))
        .find(|(name, _)| *name == key)
        .and_then(|(_, n)| n.parse().ok())
}

/// All DMA map and allocation results, counted in the kernel.
pub(crate) fn dma_results(session: &Session) -> Option<u64> {
    counted(session, DMA_TOTALS, "results")
}

impl Gaps {
    /// `known_lost` counts the records that are known to be lost, for any
    /// reason, and `dma_operations` the DMA calls among the events. An open
    /// recording has no final counters, so `ended` says whether to ask.
    pub fn of(session: &Session, known_lost: u64, dma_operations: u64, ended: bool) -> Self {
        let live = ended && !session.synthetic && session.capture_mode == "live";
        let read = |source: &str| match noted(session, source).next().map(str::parse) {
            Some(Ok(n)) => Missed::Calls(n),
            None if !live => Missed::Calls(0),
            _ => Missed::NotKnown,
        };
        let maps = read("lifecycle.mv_map_result_misses");
        let outer =
            read("lifecycle.mv_map_enter_misses").plus(read("lifecycle.mv_map_outer_misses"));
        let releases = read("lifecycle.mv_unmap_misses").plus(read("lifecycle.mv_release_misses"));
        let copies = match (
            read("copy.mv_bounce_misses").plus(read("copy.deferred")),
            read("copy.recovered"),
        ) {
            (Missed::Calls(missed), Missed::Calls(recovered)) => missed
                .checked_sub(recovered)
                .map_or(Missed::NotKnown, Missed::Calls),
            _ => Missed::NotKnown,
        };
        let syncs = read("copy.mv_sync_device_misses").plus(read("copy.mv_sync_cpu_misses"));
        let placed = maps
            .known()
            .saturating_add(copies.known())
            .saturating_add(syncs.known());
        Self {
            maps,
            outer,
            releases,
            copies,
            syncs,
            lost: known_lost.saturating_sub(placed),
            dma: Self::dma(session, dma_operations, live),
        }
    }

    fn dma(session: &Session, operations: u64, live: bool) -> Dma {
        let bound = DMA_MAX_RETAINED as u64;
        if noted(session, DMA_TOTALS).next().is_some() {
            let count = |key| counted(session, DMA_TOTALS, key).unwrap_or(0);
            return match (count("not_retained"), count("ring_drops")) {
                (0, 0) => Dma::Whole,
                (0, drops) => Dma::Part(format!("{drops} DMA records were lost")),
                (more, drops) => Dma::Sample {
                    kept: bound,
                    seen: bound.saturating_add(more).saturating_add(drops),
                },
            };
        }
        let invalid = counted(session, DMA, "invalid").unwrap_or(0);
        let queue_uses: u64 = session
            .exposure
            .samples
            .iter()
            .filter(|s| s.source_id == DMA)
            .map(|s| s.visited)
            .sum();
        let outside = counted(session, DMA, "dropped_out_of_window").unwrap_or(0);
        if invalid > 0 && operations + queue_uses + outside == bound {
            return Dma::Sample {
                kept: bound,
                seen: bound.saturating_add(invalid),
            };
        }
        if invalid > 0 {
            return Dma::Part(format!("{invalid} DMA records were not kept"));
        }
        if live {
            return Dma::Part("the recording has no exact total of the DMA calls".to_string());
        }
        Dma::Whole
    }

    /// `sample: 65536 of 147574 records`, when the DMA records are one.
    pub fn dma_sample(&self) -> Option<String> {
        match &self.dma {
            Dma::Sample { kept, seen } => Some(format!("sample: {kept} of {seen} records")),
            _ => None,
        }
    }

    fn lost_words(&self) -> Option<String> {
        match self.lost {
            0 => None,
            1 => Some("1 record was lost".to_string()),
            n => Some(format!("{n} records were lost")),
        }
    }

    /// Why the number of successful bounce maps, or of DMA maps, is too low.
    pub fn of_maps(&self, dma: bool) -> Option<String> {
        if dma {
            return self.of_dma();
        }
        join([self.maps.words("map"), self.lost_words()])
    }

    fn of_dma(&self) -> Option<String> {
        match &self.dma {
            Dma::Whole => None,
            Dma::Sample { .. } => self.dma_sample(),
            Dma::Part(why) => Some(why.clone()),
        }
    }

    /// Why a 0 for failed maps would prove nothing.
    pub fn of_failures(&self, dma: bool) -> Option<String> {
        let outer = if dma {
            None
        } else {
            self.outer.words("outer map")
        };
        join([self.of_maps(dma), outer])
    }

    /// Why the number of copies is too low.
    pub fn of_copies(&self) -> Option<String> {
        join([self.copies.words("copy"), self.lost_words()])
    }

    /// Why the number of attempts is too low.
    pub fn of_attempts(&self) -> Option<String> {
        self.lost_words()
    }

    /// Mark or withhold every row that a gap touches.
    pub fn mark(&self, rows: &mut [Metric]) {
        for row in rows.iter_mut().filter(|row| row.has_value) {
            let dma = row.notes.starts_with(DMA_API_NOTE);
            let name = row.name.as_str();
            let maps = self.of_maps(dma);
            // A release that was not seen leaves its mapping open.
            let releases = if dma {
                self.of_dma()
            } else {
                join([self.releases.words("release"), self.lost_words()])
            };
            if STATE.contains(&name) {
                if let Some(why) = releases {
                    withhold(row, &why);
                } else if let Some(why) = maps {
                    at_least(row, &why);
                }
                continue;
            }
            match name {
                "bounce_attempts" | "requested_bounce_bytes" => {
                    mark_low(row, self.of_attempts());
                }
                "successful_allocations" | "mapped_bytes_total" => mark_low(row, maps),
                "failed_allocations" => match self.of_failures(dma) {
                    // No failure on record is not "no failure" here.
                    Some(why) if row.value == 0 => withhold(row, &why),
                    why => mark_low(row, why),
                },
                _ if name.starts_with("copy_") => mark_low(row, self.of_copies()),
                "sync_requests" => {
                    mark_low(row, join([self.syncs.words("sync"), self.lost_words()]));
                }
                "completed_lifetime_count" => {
                    let why = if dma {
                        maps
                    } else {
                        join([maps, self.releases.words("release")])
                    };
                    mark_low(row, why);
                }
                _ if name.starts_with("lifetime_") => {
                    if let Some(why) = maps.or(releases) {
                        row.confidence = "medium".to_string();
                        row.notes = format!("Of the recorded mappings only; {why}. {}", row.notes);
                    }
                }
                _ => {}
            }
        }
    }
}

fn join<const N: usize>(reasons: [Option<String>; N]) -> Option<String> {
    let reasons: Vec<String> = reasons.into_iter().flatten().collect();
    (!reasons.is_empty()).then(|| reasons.join("; "))
}

fn mark_low(row: &mut Metric, why: Option<String>) {
    if let Some(why) = why {
        at_least(row, &why);
    }
}

fn at_least(row: &mut Metric, why: &str) {
    row.at_least = true;
    row.confidence = "medium".to_string();
    row.coverage = "partial".to_string();
    row.notes = format!("At least; {why}. {}", row.notes);
}

fn withhold(row: &mut Metric, why: &str) {
    row.has_value = false;
    row.value = 0;
    row.measurement = "unavailable".to_string();
    row.coverage = "unavailable".to_string();
    row.has_aggregation = false;
    row.aggregation.clear();
    row.has_sample_count = false;
    row.sample_count = 0;
    row.notes = format!("Not known: {why}. {}", row.notes);
}

/// Why a recording did not run to its planned end, in words.
pub(crate) fn stopped_early(session: &Session) -> Option<String> {
    let after = session
        .window_end_ns
        .saturating_sub(session.window_start_ns);
    let after = human_seconds(after);
    Some(match session.end_reason.as_str() {
        "size_limit" => {
            format!("stopped early: the size limit of the recording was reached after {after}")
        }
        "signal" => format!("stopped by a signal after {after}"),
        "error" => format!("stopped early by an error after {after}"),
        "checkpoint" => format!("not finished: this is its last checkpoint, after {after}"),
        _ => return None,
    })
}

/// Put the end of the recording into its report.
pub(crate) fn note_end(session: &Session, rep: &mut Report) {
    rep.end_reason = session.end_reason.clone();
    rep.stopped_early = stopped_early(session).unwrap_or_default();
}

#[cfg(test)]
#[path = "gaps_tests.rs"]
mod tests;
