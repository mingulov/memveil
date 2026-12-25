// SPDX-License-Identifier: GPL-3.0-or-later
//! What a recording knows about its own gaps, and which numbers they touch.
//!
//! A probe that the kernel skipped, a record that was lost and a sample all
//! leave a number too low. Such a row says "at least", and a row that could
//! be wrong in both directions, or a 0 that proves nothing, has no value.

use crate::analysis::attempts::windows_overlap;
use crate::analysis::mappings::{DMA_API_NOTE, RELEASE_COUNT};
use crate::analysis::sampled::UNCOUNTED;
use crate::capture::dma::DMA_MAX_RETAINED;
use crate::model::event::Gap;
use crate::model::exposure::{CAP_COPY_ACTUAL, CAP_DMA_PATHS};
use crate::model::metric::Metric;
use crate::model::report::Report;
use crate::model::session::{
    Channel, END_CUT_OFF, END_IN_PROGRESS, EvidenceItem, NOT_COUNTED, SECOND_COPY, Session,
    not_counted,
};
use crate::platform::hooks::{self, DMA_QUEUES};
use crate::render::text::{human_bytes, human_seconds};

const DMA: &str = "dma-paths";
const DMA_TOTALS: &str = "dma-paths.totals";

/// Rows of mapping state: a missed release makes them too high.
pub(super) const STATE: [&str; 5] = [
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
    Sample {
        kept: u64,
        seen: u64,
    },
    /// So many records did not reach the recorder, or were not kept.
    Part(u64, String),
}

/// Detail records that are lost: `known` of them, and more if not `exact`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Lost {
    pub known: u64,
    pub exact: bool,
}

/// What the gap records of the event stream say about lost detail.
#[derive(Clone, Debug, Default)]
pub(crate) struct StreamGaps {
    pub count: usize,
    /// More can be lost than `lost`, or some of it was counted twice.
    pub unknown: bool,
    pub lost: u64,
    starts: Vec<u64>,
    ends: Vec<u64>,
}

impl StreamGaps {
    pub fn add(&mut self, gap: &Gap) {
        self.count += 1;
        let (start, end) = (gap.window_start_ns, gap.window_end_ns);
        let overlap = windows_overlap(&self.starts, &self.ends, start, end);
        self.starts.push(start);
        self.ends.push(end);
        let lost = if gap.has_lost_count {
            gap.lost_count
        } else {
            0
        };
        let sum = self.lost.checked_add(lost);
        self.unknown |= overlap || !gap.has_lost_count || sum.is_none();
        // Two gaps over the same time can count the same records.
        self.lost = if overlap {
            self.lost.max(lost)
        } else {
            sum.unwrap_or(u64::MAX)
        };
    }

    /// The exact loss, if the recorder or these gaps, but not both, have one.
    pub fn exact_loss(&self, recorder: &Channel, partial: bool) -> Option<u64> {
        if partial || self.unknown || !recorder.has_loss_count {
            None
        } else if self.count == 0 {
            Some(recorder.loss_count)
        } else {
            says_no_loss(recorder).then_some(self.lost)
        }
    }

    /// The loss of a whole recording. `partial` when its end was not read.
    pub fn loss(&self, session: &Session, partial: bool) -> Lost {
        match self.exact_loss(&session.q_detail, partial) {
            Some(known) => Lost { known, exact: true },
            None => Lost {
                // The end was not read, so the count of the recorder can be old.
                known: if partial {
                    self.lost
                } else {
                    known_loss(session).max(self.lost)
                },
                exact: false,
            },
        }
    }
}

pub(crate) fn says_no_loss(recorder: &Channel) -> bool {
    recorder.status == "complete_for_scope" && recorder.has_loss_count && recorder.loss_count == 0
}

/// Lost records that a recording has a number for: the count of the recorder,
/// or without one the counters of the skipped probes.
pub(crate) fn known_loss(session: &Session) -> u64 {
    if session.q_detail.has_loss_count {
        return session.q_detail.loss_count;
    }
    Skipped::of(session, false).records()
}

/// All DMA records that a recording kept and that it missed, whatever they
/// were. Both 0 when one of them is not known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct DmaShare {
    pub kept: u64,
    pub missing: u64,
}

pub(crate) fn dma_share(session: &Session, operations: u64) -> DmaShare {
    match Gaps::dma(session, operations, false) {
        Dma::Sample { kept, seen } => DmaShare {
            kept,
            missing: seen.saturating_sub(kept),
        },
        Dma::Part(missing, _) => match counted(session, DMA_TOTALS, "emitted") {
            Some(kept) => DmaShare { kept, missing },
            None => DmaShare::default(),
        },
        Dma::Whole => DmaShare::default(),
    }
}

/// Calls that the probes missed, by kind.
#[derive(Clone, Copy, Debug)]
struct Skipped {
    maps: Missed,
    outer: Missed,
    releases: Missed,
    copies: Missed,
    syncs: Missed,
}

/// The gaps that a recording knows of.
#[derive(Clone, Debug)]
pub(crate) struct Gaps {
    skipped: Skipped,
    /// Mappings that found no room in the kernel's table of open mappings.
    without_id: u64,
    /// Lost records that belong to no group above.
    lost: Lost,
    dma: Dma,
    /// Calls that no hook of this kernel counts.
    unhooked: Unhooked,
    /// Set when `--one-of` left out calls, and how many is not known.
    uncounted: Option<String>,
    /// Set when it left out copies whose bytes are not known.
    unmeasured: Option<String>,
}

/// Why the calls of each kind can be more than what was recorded.
#[derive(Clone, Debug, Default)]
struct Unhooked {
    maps: Option<String>,
    releases: Option<String>,
    copies: Option<String>,
    dma_maps: Option<String>,
    dma_releases: Option<String>,
}

impl Unhooked {
    fn of(evidence: &[EvidenceItem]) -> Self {
        let mut out = Self::default();
        let noted = |source| rows_of(evidence, source);
        // A part of the DMA calls misses its maps and their releases; the
        // queues do not count towards the numbers of the calls.
        let queues: Vec<String> = hooks::DMA
            .parts
            .iter()
            .filter(|part| **part == DMA_QUEUES || part.adds_to == Some(DMA_QUEUES.name))
            .map(|part| not_counted(CAP_DMA_PATHS, part.name, ""))
            .collect();
        let mut parts = noted(NOT_COUNTED)
            .filter(|text| !queues.iter().any(|start| text.starts_with(start)))
            .filter_map(|text| text.split_once(": "))
            .filter(|(cap, _)| *cap == CAP_DMA_PATHS);
        out.dma_maps = parts.next().map(|(_, why)| why.to_string());
        for text in noted(SECOND_COPY) {
            let Some((cap, why)) = text.split_once(": ") else {
                continue;
            };
            // A name of `--hooks` says nothing: the function of the table does.
            let of = why.split_once(", in place of ");
            let of = of.map_or(why, |(_, rest)| rest.split(',').next().unwrap_or(rest));
            let kind = match cap {
                CAP_DMA_PATHS if of.contains("virtqueue") => continue,
                CAP_DMA_PATHS if of.contains("dma_unmap") || of.contains("dma_free") => {
                    &mut out.dma_releases
                }
                CAP_DMA_PATHS => &mut out.dma_maps,
                CAP_COPY_ACTUAL => &mut out.copies,
                // A release that no probe saw leaves its mapping open.
                _ if of.contains("unmap") || of.contains("release") => &mut out.releases,
                _ => &mut out.maps,
            };
            kind.get_or_insert_with(|| why.to_string());
        }
        out
    }
}

/// Whether DMA maps or allocations were made that no probe saw.
pub(crate) fn dma_maps_unseen(evidence: &[EvidenceItem]) -> bool {
    Unhooked::of(evidence).dma_maps.is_some()
}

pub(crate) fn noted<'a>(session: &'a Session, source: &'a str) -> impl Iterator<Item = &'a str> {
    rows_of(&session.evidence, source)
}

fn rows_of<'a>(rows: &'a [EvidenceItem], source: &'a str) -> impl Iterator<Item = &'a str> {
    rows.iter()
        .filter(move |row| row.source == source)
        .map(|row| row.interpretation.as_str())
}

/// `key=N` in the words of a source.
pub(crate) fn counted(session: &Session, source: &str, key: &str) -> Option<u64> {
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

impl Skipped {
    /// `live`: a counter that is not there is not known, instead of 0.
    fn of(session: &Session, live: bool) -> Self {
        let read = |source: &str| match noted(session, source).next().map(str::parse) {
            Some(Ok(n)) => Missed::Calls(n),
            None if !live => Missed::Calls(0),
            _ => Missed::NotKnown,
        };
        // Two programs record each map and each copy: missing is what the
        // kernel skipped, plus the deferred, minus the recovered.
        let missed = |first: &str, source: &str| {
            let left = read(first).plus(read(&format!("{source}.deferred")));
            match (left, read(&format!("{source}.recovered"))) {
                (Missed::Calls(left), Missed::Calls(recovered)) => left
                    .checked_sub(recovered)
                    .map_or(Missed::NotKnown, Missed::Calls),
                _ => Missed::NotKnown,
            }
        };
        let maps = missed(
            "mapping-lifecycle.mv_map_result_misses",
            "mapping-lifecycle",
        );
        let outer = read("mapping-lifecycle.mv_map_enter_misses")
            .plus(read("mapping-lifecycle.mv_map_outer_misses"));
        let releases = read("mapping-lifecycle.mv_unmap_misses")
            .plus(read("mapping-lifecycle.mv_release_misses"));
        let copies = missed("copy-actual.mv_bounce_misses", "copy-actual");
        let syncs =
            read("copy-actual.mv_sync_device_misses").plus(read("copy-actual.mv_sync_cpu_misses"));
        Self {
            maps,
            outer,
            releases,
            copies,
            syncs,
        }
    }

    /// The records that are missing for it. The other two hide none, or at
    /// most one that would say the same.
    fn records(self) -> u64 {
        let maps_copies = self.maps.known().saturating_add(self.copies.known());
        maps_copies.saturating_add(self.syncs.known())
    }
}

impl Gaps {
    /// `loss` is the loss of detail records for any reason, and
    /// `dma_operations` the number of DMA calls among the events.
    pub fn of(session: &Session, loss: Lost, dma_operations: u64) -> Self {
        let live = !session.synthetic;
        let skipped = Skipped::of(session, live);
        Self {
            skipped,
            without_id: noted(session, "mapping-lifecycle.without_id")
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0),
            lost: Lost {
                known: loss.known.saturating_sub(skipped.records()),
                exact: loss.exact,
            },
            dma: Self::dma(session, dma_operations, live),
            unhooked: Unhooked::of(&session.evidence),
            uncounted: (session.sample)
                .filter(|sample| sample.left_out.is_none())
                .map(|_| UNCOUNTED.to_string()),
            unmeasured: match session.sample.and_then(|sample| sample.left_out) {
                Some(left) if left.copies_of_unknown_length == 1 => {
                    Some("the length of 1 copy is not known".to_string())
                }
                Some(left) if left.copies_of_unknown_length > 0 => Some(format!(
                    "the length of {} copies is not known",
                    left.copies_of_unknown_length
                )),
                _ => None,
            },
        }
    }

    /// Records are missing that no probe skipped and nobody left out.
    pub fn records_lost(&self) -> bool {
        self.lost.known > 0
    }

    fn dma(session: &Session, operations: u64, live: bool) -> Dma {
        let bound = DMA_MAX_RETAINED as u64;
        if noted(session, DMA_TOTALS).next().is_some() {
            let count = |key| counted(session, DMA_TOTALS, key).unwrap_or(0);
            // Records in the buffer that nobody read are lost like the others.
            let drops = count("ring_drops").saturating_add(count("unread"));
            return match (count("not_retained"), drops) {
                (0, 0) => match count("open_calls") {
                    0 => Dma::Whole,
                    open => Dma::Part(open, format!("{open} DMA calls have no result on record")),
                },
                (0, drops) => Dma::Part(drops, format!("{drops} DMA records were lost")),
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
            return Dma::Part(invalid, format!("{invalid} DMA records were not kept"));
        }
        if live {
            return Dma::Part(
                0,
                "the recording has no exact total of the DMA calls".to_string(),
            );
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

    /// Lost records that belong to no kind of call.
    pub fn lost_words(&self) -> Option<String> {
        match (self.lost.known, self.lost.exact) {
            (0, true) => None,
            (0, false) => Some("it is not known how many records were lost".to_string()),
            (1, true) => Some("1 record was lost".to_string()),
            (n, true) => Some(format!("{n} records were lost")),
            (n, false) => Some(format!("at least {n} of the records were lost")),
        }
    }

    /// Why the number of successful bounce maps, or of DMA maps, is too low.
    pub fn of_maps(&self, dma: bool) -> Option<String> {
        join([
            self.of_kept_maps(dma),
            self.uncounted.clone().filter(|_| !dma),
        ])
    }

    /// The same for the maps that `--one-of` kept, and for all that failed.
    fn of_kept_maps(&self, dma: bool) -> Option<String> {
        if dma {
            return join([self.of_dma(), self.unhooked.dma_maps.clone()]);
        }
        join([
            self.skipped.maps.words("map"),
            self.lost_words(),
            self.unhooked.maps.clone(),
        ])
    }

    fn without_id_words(&self) -> Option<String> {
        (self.without_id > 0).then(|| {
            format!(
                "{} mappings found no room in the probes' table of open mappings (mv_gen_table)",
                self.without_id
            )
        })
    }

    /// Calls that the probes of the mappings missed.
    pub fn of_lifecycle(&self) -> Option<String> {
        join([
            self.skipped.maps.words("map"),
            self.skipped.outer.words("outer map"),
            self.skipped.releases.words("release"),
            self.without_id_words(),
            self.uncounted.clone(),
        ])
    }

    /// Calls that the probes of the copies missed or could not measure.
    pub fn of_copy_source(&self) -> Option<String> {
        join([
            self.skipped.copies.words("copy"),
            self.skipped.syncs.words("sync"),
            self.uncounted.clone(),
            self.unmeasured.clone(),
        ])
    }

    pub fn of_dma(&self) -> Option<String> {
        match &self.dma {
            Dma::Whole => None,
            Dma::Sample { .. } => self.dma_sample(),
            Dma::Part(_, why) => Some(why.clone()),
        }
    }

    /// Why a 0 for failed maps would prove nothing.
    pub fn of_failures(&self, dma: bool) -> Option<String> {
        let outer = if dma {
            None
        } else {
            self.skipped.outer.words("outer map")
        };
        join([self.of_kept_maps(dma), outer])
    }

    /// Why the number of copies is too low.
    pub fn of_copies(&self) -> Option<String> {
        join([
            self.skipped.copies.words("copy"),
            self.lost_words(),
            self.unhooked.copies.clone(),
            self.uncounted.clone(),
            self.unmeasured.clone(),
        ])
    }

    /// Why the number of attempts is too low.
    pub fn of_attempts(&self) -> Option<String> {
        self.lost_words()
    }

    /// Mark or withhold every row that a gap touches.
    pub fn mark(&self, rows: &mut [Metric]) {
        let without_id = self.without_id_words();
        if let Some(why) = &without_id {
            let open = |row: &&mut Metric| !row.has_value && STATE.contains(&row.name.as_str());
            for row in rows.iter_mut().filter(open) {
                row.notes = why.clone();
            }
        }
        for row in rows.iter_mut().filter(|row| row.has_value) {
            let dma = row.notes.starts_with(DMA_API_NOTE);
            let name = row.name.as_str();
            let maps = self.of_maps(dma);
            let kept = self.of_kept_maps(dma);
            // Nobody knows when a mapping without an id ended.
            let unnamed = without_id.clone().filter(|_| !dma);
            // A release that was not seen leaves its mapping open.
            let releases = if dma {
                join([self.of_dma(), self.unhooked.dma_releases.clone()])
            } else {
                join([
                    self.skipped.releases.words("release"),
                    self.lost_words(),
                    self.unhooked.releases.clone(),
                ])
            };
            if STATE.contains(&name) {
                if let Some(why) = releases {
                    withhold(row, &why);
                } else if let Some(why) = maps {
                    mark_low(row, Some(why));
                }
                continue;
            }
            match name {
                "bounce_attempts" | "requested_bounce_bytes" => {
                    mark_low(row, self.of_attempts());
                }
                "successful_allocations" | "mapped_bytes_total" => mark_low(row, maps),
                "failed_allocations" => mark_low(row, self.of_failures(dma)),
                RELEASE_COUNT => mark_low(row, join([releases, self.uncounted.clone()])),
                _ if name.starts_with("copy_") => mark_low(row, self.of_copies()),
                "sync_requests" => {
                    mark_low(
                        row,
                        join([
                            self.skipped.syncs.words("sync"),
                            self.lost_words(),
                            self.unhooked.copies.clone(),
                            self.uncounted.clone(),
                        ]),
                    );
                }
                "completed_lifetime_count" => {
                    let why = if dma {
                        join([kept, self.unhooked.dma_releases.clone()])
                    } else {
                        join([
                            kept,
                            unnamed,
                            self.skipped.releases.words("release"),
                            self.unhooked.releases.clone(),
                        ])
                    };
                    mark_low(row, why);
                }
                _ if name.starts_with("lifetime_") => {
                    if let Some(why) = kept.or(unnamed).or(releases) {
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
    match why {
        // None on record is not "none" here.
        Some(why) if row.value == 0 => withhold(row, &why),
        Some(why) => at_least(row, &why),
        None => {}
    }
}

fn at_least(row: &mut Metric, why: &str) {
    row.at_least = true;
    row.confidence = "medium".to_string();
    row.coverage = "partial".to_string();
    row.notes = format!("At least; {why}. {}", row.notes);
}

fn withhold(row: &mut Metric, why: &str) {
    let notes = format!("Not known: {why}. {}", row.notes);
    withhold_all(row, notes);
}

/// Take the value of a row away; `notes` says why.
pub(super) fn withhold_all(row: &mut Metric, notes: String) {
    row.has_value = false;
    row.value = 0;
    row.measurement = "unavailable".to_string();
    row.coverage = "unavailable".to_string();
    row.has_aggregation = false;
    row.aggregation.clear();
    row.has_sample_count = false;
    row.sample_count = 0;
    row.at_least = false;
    row.notes = notes;
}

/// Why a recording did not run to its planned end, in words.
pub(crate) fn stopped_early(session: &Session) -> Option<String> {
    let ran = session
        .window_end_ns
        .saturating_sub(session.window_start_ns);
    let mut after = human_seconds(ran);
    if let Some(asked) = session.requested_duration_ns.filter(|asked| *asked > ran) {
        after = format!("{after} of {}", human_seconds(asked));
    }
    Some(match session.end_reason.as_str() {
        "size_limit" => {
            let size = human_bytes(session.integrity.events_bytes);
            format!("stopped early: the size limit was reached with {size}, after {after}")
        }
        "signal" => format!("stopped by a signal after {after}"),
        "error" => format!("stopped early by an error after {after}"),
        END_IN_PROGRESS | END_CUT_OFF => {
            format!("not finished: this is its last checkpoint, after {after}")
        }
        _ => return None,
    })
}

/// Put into a report when, by what and until when its recording was made.
pub(crate) fn note_recording(session: &Session, rep: &mut Report) {
    rep.recorded_at = session.recorded_at.clone();
    rep.recorded_by = session.recorded_by();
    rep.end_reason = session.end_reason.clone();
    rep.stopped_early = stopped_early(session).unwrap_or_default();
}

#[cfg(test)]
#[path = "gaps_tests.rs"]
mod tests;
