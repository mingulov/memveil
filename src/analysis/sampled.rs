// SPDX-License-Identifier: GPL-3.0-or-later
//! What a recording of 1 of N mappings can still say.
//!
//! The totals are exact: the records and what was left out. The lifetimes are
//! of the mappings that were kept. What is open at one moment is not known.

use crate::analysis::gaps::{STATE, noted, withhold_all};
use crate::model::metric::Metric;
use crate::model::sample::Sample;
use crate::model::session::Session;
use crate::render::traffic::grouped;

/// Why a number is too low when the counters of the probes were not read.
pub(crate) const UNCOUNTED: &str = "the calls left out were not counted";
/// The advice for a recording that lost records.
const HINT: &str = "to lose fewer records of mappings and copies, record again with --one-of 10";

/// The totals that also cover what was left out.
const TOTALS: [&str; 7] = [
    "successful_allocations",
    "mapped_bytes_total",
    "copy_original_to_bounce_bytes",
    "copy_bounce_to_original_bytes",
    "copy_private_pool_bytes",
    "copy_offset_past_allocation_count",
    "sync_requests",
];

/// Those that come from `copy-actual`.
const OF_COPIES: &[&str] = TOTALS.split_at(2).1;

/// What the copies of the recording are.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Copies {
    /// Those of the kept mappings.
    Kept,
    /// All: their probe could not know the number of a mapping.
    All,
    NotRecorded,
}

impl Copies {
    pub(crate) fn of(session: &Session) -> Self {
        let alone = |state: &str| state != "shared";
        if !session.ran().any(|source| source == "copy-actual") {
            Self::NotRecorded
        } else if noted(session, "copy-actual.attribution").any(alone) {
            Self::All
        } else {
            Self::Kept
        }
    }
}

/// Say of every row what it covers.
pub(super) fn mark(sample: Sample, copies: Copies, rows: &mut [Metric]) {
    let one_of = sample.one_of;
    let only = format!("Not known: only 1 of {one_of} mappings is in the recording.");
    for row in rows {
        let name = row.name.as_str();
        let total = TOTALS.contains(&name);
        // The probes do not know the device of what they leave out.
        if STATE.contains(&name) || total && row.has_device_id {
            withhold_all(row, only.clone());
        } else if total
            && !row.has_value
            && sample.left_out.is_none()
            && !(copies == Copies::NotRecorded && OF_COPIES.contains(&name))
        {
            row.notes = format!("Not known: {UNCOUNTED}. {}", row.notes);
        } else if name == "completed_lifetime_count" || name.starts_with("lifetime_") {
            let mut of = format!("Of 1 of {one_of} mappings, chosen by their number. ");
            if matches!(name, "lifetime_min_ns" | "lifetime_max_ns") {
                of.push_str("A left-out one can be shorter or longer. ");
            }
            // The two are exact for these mappings only.
            let own = row.notes.replace(" Minimum and maximum are exact.", "");
            row.notes = of + &own;
        }
    }
}

/// The line for the head of the report, if it needs one.
pub(super) fn line(session: &Session, records_lost: bool) -> Option<String> {
    let Some(sample) = session.sample else {
        let helps = session.ran().any(|source| source == "mapping-lifecycle");
        return (records_lost && helps && !session.synthetic).then(|| HINT.to_string());
    };
    let rest = match sample.left_out.map(|left| left.maps) {
        None => "how many were left out is not known, the totals are too low".to_string(),
        Some(1) => "1 mapping was left out on purpose, the totals include it".to_string(),
        Some(n) => format!(
            "{} mappings were left out on purpose, the totals include them",
            grouped(n.into())
        ),
    };
    let one_of = sample.one_of;
    let copies = match Copies::of(session) {
        Copies::Kept => " with their copies",
        Copies::All => " and all copies",
        Copies::NotRecorded => "",
    };
    Some(format!("sample: 1 of {one_of} mappings{copies}; {rest}"))
}

#[cfg(test)]
#[path = "sampled_tests.rs"]
mod tests;
