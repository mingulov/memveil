// SPDX-License-Identifier: GPL-3.0-or-later
//! What keeps a recording from being complete: which source, and why.
//!
//! Only the sources that were asked for are judged. The recorder and the
//! report both ask here, so their verdicts agree.

use super::first_run::{count, swap};
use super::gaps::{Gaps, StreamGaps, counted};
use crate::capture::{
    block_facts,
    exposure_context_scan::{DENIED_FACTS, SETTINGS},
    network, writeback,
};
use crate::model::exposure::{
    AGGREGATE, BaselineSample, CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_CENSUS, CAP_COPY_ACTUAL,
    CAP_DMA_PATHS, CAP_EXPOSURE_CONTEXT, CAP_MAPPING_INVENTORY, CAP_MAPPING_LIFECYCLE,
    CAP_OBJECT_LIFETIMES, CAP_WRITEBACK_DELAY, CoverageSource, DETAIL, SOURCE_CENSUS_DIRECT_MAP,
    SOURCE_CENSUS_SHARING, source_capability,
};
use crate::model::report::{LIFECYCLE_LOWER_BOUND_LABEL, terminal_loss_leg};
use crate::model::session::{NOT_COUNTED, OBJECTS_LEFT_OUT, SECOND_COPY, Session, not_counted};
use crate::platform::hooks::{self, DMA_QUEUES, LIFETIMES_REFUSED, LIFETIMES_RETURNERS};
use crate::render::shared::words;

/// The sources that write a record for each event.
const EVENT_SOURCES: [&str; 3] = [CAP_ATTEMPT_TRACE, CAP_MAPPING_LIFECYCLE, CAP_COPY_ACTUAL];

/// Reasons of a row that has gaps by design, while nothing was lost.
const BY_DESIGN: [(&str, &str); 5] = [
    // The kernel has no such counter, or no source that was asked for counts it.
    (SOURCE_CENSUS_SHARING, "no-safe-source"),
    (SOURCE_CENSUS_SHARING, "channel-not-recorded"),
    // Some controls have no source in any kernel, so the row always says it. A
    // setting that this kernel does not have cannot be refused or lost.
    (CAP_EXPOSURE_CONTEXT, "no-safe-source"),
    // A guest without a PCI bus has no list of its devices. Without the list of
    // device memory its sample has no number for it.
    (CAP_MAPPING_INVENTORY, "no-safe-source"),
    // The kernel has DMA functions that no hook is for; the recording names them.
    (CAP_DMA_PATHS, "channel-not-recorded"),
];

/// One source that is not complete, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Shortfall {
    pub source: String,
    pub why: String,
}

/// What is missing in the records of events, and in all else.
#[derive(Clone, Debug, Default)]
pub(crate) struct Shortfalls {
    /// The loss of these can have a number.
    pub events: Vec<Shortfall>,
    pub others: Vec<Shortfall>,
}

fn short(source: &str, why: impl Into<String>) -> Shortfall {
    Shortfall {
        source: source.to_string(),
        why: why.into(),
    }
}

/// Whether a source that writes events was asked for. A session that names no
/// source at all is judged as if one was.
pub(crate) fn asks_for_events(session: &Session) -> bool {
    let named = |name: &str| session.sources.iter().any(|source| source.name == name);
    session.sources.is_empty() || EVENT_SOURCES.into_iter().any(named)
}

/// All that keeps this recording from being complete.
pub(crate) fn shortfalls(session: &Session) -> Shortfalls {
    let mut out = Shortfalls::default();
    let ran: Vec<&str> = session.ran().collect();
    if !session.finalized() {
        let why = "it was cut off, and this is its last checkpoint";
        out.events.push(short("the recording", why));
    } else if session.end_reason == "error" {
        let why = "an error ended it early";
        out.events.push(short("the recording", why));
    } else if session.end_reason == "size_limit" {
        let why = "the size limit ended it early";
        out.events.push(short("the recording", why));
    }
    for source in session.sources.iter().filter(|source| !source.ran) {
        out.events.push(short(&source.name, "it was not recorded"));
    }
    if session.has_filter_device && !session.filter_matched {
        let of = [CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS];
        let source = of.into_iter().find(|name| ran.contains(name));
        out.events.push(short(
            source.unwrap_or(CAP_ATTEMPT_TRACE),
            "no device matched the filter, so no attempt was counted",
        ));
    }
    for item in &session.evidence {
        let (cap, _) = item.interpretation.split_once(": ").unwrap_or_default();
        let list = if EVENT_SOURCES.contains(&cap) {
            &mut out.events
        } else {
            &mut out.others
        };
        if item.source == SECOND_COPY {
            let why = "the compiler copied a function, and no probe sees the calls of the copy";
            list.push(short(cap, why));
        } else if item.source == NOT_COUNTED && !leaves_no_number(&item.interpretation) {
            let why = item.interpretation.split_once(": ").unwrap_or_default().1;
            list.push(short(cap, why));
        } else if item.source == OBJECTS_LEFT_OUT && ended(session) {
            let why = "the list of shared objects did not fit into the recording";
            out.others.push(short(CAP_OBJECT_LIFETIMES, why));
        }
    }
    let gaps = Gaps::of(session, StreamGaps::default().loss(session, false), 0);
    if asks_for_events(session) {
        events(session, &ran, &gaps, &mut out.events);
    }
    for name in ran {
        exposure(session, name, &gaps, &mut out.others);
    }
    out
}

/// The recording was not cut off: what is written at the end is there.
fn ended(session: &Session) -> bool {
    session.finalized()
}

/// A part that the kernel does not let us record, and that has a line or a
/// list of its own: that has no number then, and no other is too low. Without
/// the names of returns every number is there.
fn leaves_no_number(text: &str) -> bool {
    let of = |cap, part: &hooks::Part| text.starts_with(&not_counted(cap, part.name, ""));
    let queues =
        |part: &&hooks::Part| **part == DMA_QUEUES || part.adds_to == Some(DMA_QUEUES.name);
    let mut parts = hooks::DMA.parts.iter().filter(queues);
    [&LIFETIMES_REFUSED, &LIFETIMES_RETURNERS]
        .into_iter()
        .any(|part| of(CAP_OBJECT_LIFETIMES, part))
        || parts.any(|part| of(CAP_DMA_PATHS, part))
}

/// What the channels of the event records say.
fn events(session: &Session, ran: &[&str], gaps: &Gaps, out: &mut Vec<Shortfall>) {
    let before = out.len();
    if ran.contains(&CAP_MAPPING_LIFECYCLE)
        && let Some(why) = gaps.of_lifecycle()
    {
        out.push(short(CAP_MAPPING_LIFECYCLE, why));
    }
    if ran.contains(&CAP_COPY_ACTUAL)
        && let Some(why) = gaps.of_copy_source()
    {
        out.push(short(CAP_COPY_ACTUAL, why));
    }
    let all = |of: &[&str]| {
        let names: Vec<&str> = of
            .iter()
            .copied()
            .filter(|name| ran.contains(name))
            .collect();
        match names.is_empty() {
            true => CAP_ATTEMPT_TRACE.to_string(),
            false => names.join(", "),
        }
    };
    let detail = &session.q_detail;
    if detail.reason.contains("copy liveness unverified") {
        let why = "without mapping-lifecycle nothing shows that every copy was seen";
        out.push(short(CAP_COPY_ACTUAL, why));
        return;
    }
    if detail.reason.contains("hooks silent") || detail.reason.contains("liveness unverified") {
        let why = "the counts of its probes do not fit together, so some may have seen nothing";
        out.push(short(&all(&EVENT_SOURCES[1..]), why));
    }
    if let Some(why) = gaps.lost_words() {
        out.push(short(&all(&EVENT_SOURCES), why));
    }
    if out.len() == before && detail.status != "complete_for_scope" {
        let why = if detail.reason.contains(LIFECYCLE_LOWER_BOUND_LABEL) {
            "more records can be missing than were counted"
        } else {
            "it is not known whether records were lost"
        };
        out.push(short(&all(&EVENT_SOURCES), why));
    }
    let (partial, known, lost) = terminal_loss_leg(&session.q_terminal.status, &session.stop);
    if partial || !known || lost > 0 {
        let why = "it is not proven that the last records before the end were read";
        out.push(short(&all(&EVENT_SOURCES), why));
    }
}

/// What the rows of one other source say.
fn exposure(session: &Session, name: &str, gaps: &Gaps, out: &mut Vec<Shortfall>) {
    if EVENT_SOURCES.contains(&name) {
        return;
    }
    if name == CAP_BOUNCE_CALLERS {
        return callers(session, out);
    }
    if name == CAP_WRITEBACK_DELAY {
        return writes(session, out);
    }
    let of = |row: &&CoverageSource| source_capability(&row.source_id) == Some(name);
    let rows: Vec<&CoverageSource> = session.exposure.sources.iter().filter(of).collect();
    if rows.is_empty() {
        out.push(short(name, "nothing of it is in the recording"));
    }
    let mut add = |why: String| {
        let new = short(name, why);
        if !out.contains(&new) {
            out.push(new);
        }
    };
    if name == CAP_DMA_PATHS
        && let Some(why) = gaps.of_dma()
    {
        add(why);
    }
    for row in &rows {
        if let Some(why) = row_words(row) {
            add(why.to_string());
        }
    }
    let mut samples = session.exposure.samples.iter();
    match name {
        // One sweep at each end.
        CAP_CENSUS if ended(session) => {
            let sweeps = rows.iter();
            let sweeps = sweeps.filter(|row| row.source_id == SOURCE_CENSUS_DIRECT_MAP);
            if !rows.is_empty() && sweeps.count() < 2 {
                add("a sweep of the page tables is missing".to_string());
            }
        }
        CAP_DMA_PATHS => {
            if counted(session, CAP_DMA_PATHS, "queue_events_past_limit").unwrap_or(0) > 0 {
                add("its table of queues was full".to_string());
            }
        }
        CAP_OBJECT_LIFETIMES => {
            let sharing = session.exposure.sharing.as_ref();
            if let Some(sharing) = sharing.filter(|sharing| !sharing.complete) {
                add(words(&sharing.reason, session));
            }
        }
        CAP_MAPPING_INVENTORY if ended(session) => {
            let absent = |row: &&CoverageSource| (&*row.status, &*row.reason) == PARTLY_ABSENT;
            let listed = samples.any(|row| count(row, "mmio-entries").is_some());
            if rows.iter().any(absent) && !listed {
                add("the list of device memory could not be read".to_string());
            }
        }
        CAP_EXPOSURE_CONTEXT if ended(session) && !rows.is_empty() => {
            context(session, rows[0], &mut add)
        }
        _ => {}
    }
}

/// What the readings of the settings, the disks and the network devices lack.
/// A setting that was refused is a row without loss, so it is asked for here.
fn context(session: &Session, row: &CoverageSource, add: &mut dyn FnMut(String)) {
    let sample = |id: &str| -> Option<&BaselineSample> {
        let mut all = session.exposure.samples.iter();
        all.find(|sample| sample.source_id == CAP_EXPOSURE_CONTEXT && sample.sample_id == id)
    };
    let mut say = |why: &str| add(why.to_string());
    let some = |sample: &BaselineSample, key| count(sample, key).unwrap_or(0) > 0;
    match sample(SETTINGS) {
        None => say("the settings of the kernel were not read"),
        Some(read) => {
            if read.bounded {
                say("its table was full, so it stopped looking before the end");
            }
            if has_long_gap(&read.counts) {
                say("for more than two seconds it did not look");
            }
            if some(read, DENIED_FACTS) {
                say("the kernel refused to show a setting");
            }
            if swap(Ok((row, read))).outcome == "unknown" {
                say("it is not known how much went to swap");
            }
        }
    }
    match sample(block_facts::SAMPLE_ID) {
        None => say("the disks were not read"),
        Some(read) => {
            if some(read, "block-tables-unread") || some(read, "block-not-listed") {
                say("a list of disks could not be read to its end");
            }
            if some(read, "block-cipher-unread") {
                say("the cipher of a disk could not be read");
            }
            if some(read, "block-unknown") {
                say("it is not known what is below a disk");
            }
            if some(read, block_facts::READ_AT_START) {
                say("the disks could not be read again at the end");
            }
            if some(read, block_facts::START_UNREAD) {
                say("the disks could not be read in full at the start");
            }
        }
    }
    match sample(network::SAMPLE_ID) {
        None => say("the network devices were not read"),
        Some(read) => {
            if some(read, network::NOT_COMPARED) {
                say("a network device came, went or could not be read");
            }
            if some(read, network::STARTED_AGAIN) {
                say("the counters of a network device started again");
            }
        }
    }
}

/// How a row says that this kernel lacks a part of what it lists.
const PARTLY_ABSENT: (&str, &str) = ("partial", "no-safe-source");

/// Ticks that were missed. A single one is no gap: each look comes a little
/// later than a second after the last one, so now and then a second has none.
fn has_long_gap(counts: &[(String, u64)]) -> bool {
    let long = |(name, from): &(String, u64)| {
        let Some(span) = name
            .strip_suffix("-from")
            .filter(|_| name.starts_with("gap-"))
        else {
            return false;
        };
        let to = counts
            .iter()
            .find(|(name, _)| *name == format!("{span}-to"));
        to.is_none_or(|(_, to)| to.saturating_sub(*from) > 2)
    };
    counts.iter().any(long)
}

fn row_words(row: &CoverageSource) -> Option<&'static str> {
    let source = row.source_id.as_str();
    // The loss that the census repeats is that of the event records.
    let lost = [DETAIL, AGGREGATE].map(|channel| row.quality[channel].loss.unwrap_or(0));
    if source != SOURCE_CENSUS_SHARING && lost != [0, 0] {
        return Some("some records were lost");
    }
    if row.status == "available" {
        return None;
    }
    let by_design = BY_DESIGN.contains(&(source, row.reason.as_str()));
    if by_design && row.status == "partial" {
        return None;
    }
    Some(match (source, row.reason.as_str()) {
        (SOURCE_CENSUS_SHARING, "access-denied") => {
            "the kernel does not let the counters of the I/O bounce pool be read"
        }
        (_, "access-denied") => "the kernel refused a read",
        (_, "no-safe-source") => "this kernel does not offer what it reads",
        (_, "channel-not-recorded") => "it had not ended yet",
        (SOURCE_CENSUS_DIRECT_MAP, _) => "a sweep of the page tables did not finish",
        (SOURCE_CENSUS_SHARING, _) => "a counter of the I/O bounce pool could not be read",
        (CAP_MAPPING_INVENTORY, _) => "a list could not be read whole",
        _ => "some records were lost",
    })
}

fn callers(session: &Session, out: &mut Vec<Shortfall>) {
    let Some(table) = &session.bounce_callers else {
        out.push(short(
            CAP_BOUNCE_CALLERS,
            "nothing of it is in the recording",
        ));
        return;
    };
    let why = match table.missed_calls {
        None => "this kernel does not say how many calls it hid".to_string(),
        Some(0) => String::new(),
        Some(1) => "1 call was not counted".to_string(),
        Some(n) => format!("{n} calls were not counted"),
    };
    if !why.is_empty() {
        out.push(short(CAP_BOUNCE_CALLERS, why));
    }
    if table.rows.iter().any(|row| row.device_id.is_none()) {
        out.push(short(CAP_BOUNCE_CALLERS, "its table was full"));
    }
}

/// What the counts of the writeback lack. That a wait has no number is no gap
/// of this recording: the kernel does not say how long its tick is.
fn writes(session: &Session, out: &mut Vec<Shortfall>) {
    let mut add = |why: String| out.push(short(CAP_WRITEBACK_DELAY, why));
    let Some(sample) = writeback::sample_of(&session.exposure) else {
        return add("nothing of it is in the recording".to_string());
    };
    match count(sample, writeback::NOT_COUNTED) {
        None => add("this kernel does not say how many writes it hid".to_string()),
        Some(0) => {}
        Some(1) => add("1 write was not counted".to_string()),
        Some(n) => add(format!("{n} writes were not counted")),
    }
    if count(sample, writeback::PAST_TABLE).unwrap_or(0) > 0 {
        add("its table of disks was full".to_string());
    }
}

/// The lines of a recording that was made just now.
pub(crate) fn recorded(session: &Session) -> Vec<String> {
    let mut all = shortfalls(session);
    all.events.append(&mut all.others);
    lines(&all.events)
}

/// Most lines that `--strict` prints.
const MOST_LINES: usize = 5;

/// One line for each source that is not complete, and why.
pub(crate) fn lines(all: &[Shortfall]) -> Vec<String> {
    let line = |one: &Shortfall| format!("not complete: {}: {}", one.source, one.why);
    let mut out: Vec<String> = Vec::new();
    for one in all.iter().map(line) {
        if !out.contains(&one) {
            out.push(one);
        }
    }
    if out.len() > MOST_LINES {
        let more = out.split_off(MOST_LINES - 1).len();
        out.push(format!("not complete: and {more} more"));
    }
    out
}

#[cfg(test)]
#[path = "complete_tests.rs"]
mod tests;
