// SPDX-License-Identifier: GPL-3.0-or-later
//! What the guest took back of the memory it shared, from a sealed capture.
use super::first_run::{Row, sealed, source};
use super::shared_total::{counts_shared, next_step, not_supported};
use crate::capture::direct_map::{
    TRAVERSAL_BASELINE_HANDLE, TRAVERSAL_CLOSE_HANDLE, TRAVERSAL_SOURCE_ID,
};
use crate::model::{
    report::Report,
    session::Session,
    sharing::{
        COMPARED, CROSSCHECK_REASONS, INCOMPLETE_REASONS, NAMED, ReturnedBefore, SharedRange,
        Sharer, Sharing, grows_a_pool,
    },
    workload::{WorkloadBoundary, WorkloadReceipt},
};
use std::collections::{BTreeMap, BTreeSet};

/// The source that records shares and returns.
pub(crate) const SOURCE: &str = "object-lifetimes";

/// Ranges shared before the workload ended and last returned after it, and
/// those that nobody can sort because a call overlaps that end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Late {
    pub ranges: u64,
    /// Returned pages of those ranges, some perhaps before the end.
    pub pages: u64,
    /// Bounds on the longest delay.
    pub lower_ns: u64,
    pub upper_ns: u64,
    /// Ranges whose last return overlaps the end of the workload.
    pub at_end: u64,
    /// Returned pages of those, some perhaps earlier.
    pub at_end_pages: u64,
    /// Longest possible delay of those.
    pub at_end_upper_ns: u64,
    /// Ranges shared just as the workload ended, back then or later.
    pub unclear: u64,
    /// Returned pages of those.
    pub unclear_pages: u64,
    pub old: OldLate,
}

/// Pages shared before the recording, or never, by code whose last return of
/// such pages was not over when the workload ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct OldLate {
    /// Some perhaps returned before the end.
    pub pages: u64,
    /// Those of them certainly returned after it.
    pub certain_pages: u64,
    /// Bounds on the longest delay; the lower one is 0 when no return
    /// certainly came after the end.
    pub lower_ns: u64,
    pub upper_ns: u64,
}

impl OldLate {
    fn add(&mut self, group: &ReturnedBefore, end: &WorkloadReceipt) -> Option<()> {
        let (Some(first), Some((entry, exit))) = (group.first, group.last) else {
            return Some(());
        };
        if exit < end.completion_earliest_ns {
            return Some(());
        }
        self.pages = self.pages.checked_add(group.pages)?;
        self.upper_ns = self.upper_ns.max(exit - end.completion_earliest_ns);
        if entry > end.completion_latest_ns {
            self.lower_ns = self.lower_ns.max(entry - end.completion_latest_ns);
            // The last call gave back a page at least.
            let after = first.0 > end.completion_latest_ns;
            self.certain_pages += if after { group.pages } else { 1 };
        }
        Some(())
    }
}

/// Ranges still shared when the recording ended, by who shared them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SharerGroup {
    pub sharer: Sharer,
    pub ranges: u64,
    /// Pages known to be still shared.
    pub pages: u64,
    /// The numbers are what is certain; a failed return leaves the rest open.
    pub at_least: bool,
}

/// The ranges when they can be relied on.
pub(crate) fn settled(s: &Sharing) -> Result<&[SharedRange], &'static str> {
    if !s.complete {
        return Err(known(&INCOMPLETE_REASONS, &s.reason));
    }
    // Memory changed outside these calls: any range may be out of date.
    if s.crosscheck == "differs" {
        return Err("page-tables-differ");
    }
    // A failed call changed pages, and nobody can say which.
    if s.crosscheck_reason == FAILED_CALL {
        return Err(FAILED_CALL);
    }
    Ok(&s.ranges)
}

/// Whether the page tables prove what the calls say. An equal sum is taken as
/// proof, but not where a failed return that took pages away and a return of
/// pages that were not shared can hide each other. A second share of shared
/// pages can hide such a return too, and nothing in the recording shows that.
pub(super) fn proven(s: &Sharing) -> bool {
    s.crosscheck == "agrees" && (s.returned_unseen_pages == 0 || failed_returns(s) == (0, 0))
}

/// Begin of the first reading of the page tables and end of the last one.
pub(crate) type Readings = Option<(u64, u64)>;

pub(crate) fn readings(session: &Session) -> Readings {
    let (first, last) = (first_reading(session)?, last_reading(session)?);
    Some((first.0, last.1))
}

/// Begin and end of one reading.
pub(crate) fn first_reading(session: &Session) -> Option<(u64, u64)> {
    reading(session, TRAVERSAL_BASELINE_HANDLE)
}

pub(crate) fn last_reading(session: &Session) -> Option<(u64, u64)> {
    reading(session, TRAVERSAL_CLOSE_HANDLE)
}

fn reading(session: &Session, id: &str) -> Option<(u64, u64)> {
    let mut all = session.exposure.samples.iter();
    let found = all.find(|s| s.source_id == TRAVERSAL_SOURCE_ID && s.sample_id == id)?;
    Some((found.start_ns, found.end_ns))
}

/// Whether the page tables were read before and after each of these returns.
/// What they do not span, they cannot confirm.
pub(super) fn tested(group: &ReturnedBefore, readings: Readings) -> bool {
    let (Some((first, _)), Some((_, last))) = (group.first, group.last) else {
        // Nothing came back.
        return true;
    };
    readings.is_some_and(|(from, to)| from <= first && last <= to)
}

/// Pages of a range whose return failed, when nothing proves that the failed
/// call changed nothing.
fn doubtful(s: &Sharing, range: &SharedRange) -> u64 {
    if proven(s) { 0 } else { range.failed_pages }
}

/// Pages of a range known to be still shared.
pub(crate) fn kept_pages(s: &Sharing, range: &SharedRange) -> u64 {
    range.pages - range.returned_pages - doubtful(s, range)
}

pub(crate) fn all_doubtful(s: &Sharing) -> u64 {
    s.ranges.iter().map(|r| doubtful(s, r)).sum()
}

/// Pages whose return failed: with a share seen, and without one.
pub(super) fn failed_returns(s: &Sharing) -> (u64, u64) {
    let seen = s.ranges.iter().map(|r| r.failed_pages).sum();
    (seen, s.failed_unseen_pages)
}

fn known(words: &[&'static str], reason: &str) -> &'static str {
    words
        .iter()
        .find(|word| **word == reason)
        .copied()
        .unwrap_or("reason-not-known")
}

/// Ranges with pages known to be still shared when the recording ended.
pub(crate) fn not_given_back(s: &Sharing) -> Result<Vec<&SharedRange>, &'static str> {
    let open = |r: &&SharedRange| kept_pages(s, r) > 0;
    let kept: Vec<_> = settled(s)?.iter().filter(open).collect();
    if kept.is_empty() && all_doubtful(s) > 0 {
        return Err(FAILED_CALL);
    }
    Ok(kept)
}

/// [`not_given_back`] grouped by function and module, most pages first. The
/// order does not depend on the order of the calls.
pub(crate) fn by_sharer(s: &Sharing) -> Result<Vec<SharerGroup>, &'static str> {
    let mut groups: BTreeMap<_, SharerGroup> = BTreeMap::new();
    for range in not_given_back(s)? {
        let sharer = range.sharer.clone();
        let key = (
            sharer.function.clone(),
            sharer.module.clone(),
            sharer.reason.clone(),
        );
        let group = groups.entry(key).or_insert(SharerGroup {
            sharer,
            ranges: 0,
            pages: 0,
            at_least: all_doubtful(s) > 0,
        });
        group.ranges += 1;
        group.pages += kept_pages(s, range);
    }
    let mut out: Vec<_> = groups.into_values().collect();
    // Stable: equal sizes stay in the order of their names.
    out.sort_by_key(|group| std::cmp::Reverse(group.pages));
    Ok(out)
}

/// Whose shared memory it is.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Driver {
    Module(String),
    /// Named code without a module.
    BuiltIn,
    /// The function that made a pool of the kernel larger.
    Pool(String),
    Unknown,
}

impl Driver {
    pub(crate) fn of(caller: &Sharer) -> Self {
        match &caller.module {
            _ if grows_a_pool(&caller.function) => Self::Pool(caller.function.clone()),
            Some(module) => Self::Module(module.clone()),
            None if caller.reason == NAMED => Self::BuiltIn,
            None => Self::Unknown,
        }
    }
}

/// What the recording changed in the shared memory of one driver, in pages.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Balance {
    pub shared: u64,
    /// Of `shared`, given back by anybody.
    pub returned: u64,
    /// Given back by this driver, and shared before the recording.
    pub old: u64,
    /// Of `shared` and of older memory: the return failed, and they never came back.
    pub failed: u64,
    pub failed_old: u64,
    /// Why the change is not certain.
    pub doubt: Option<&'static str>,
}

/// The kernel may have taken back some of the pages.
pub(crate) const RETURN_FAILED: &str = "a-return-failed";
/// Older pages that came back need not have been shared.
pub(crate) const NOT_SEEN_SHARED: &str = "not-seen-being-shared";

impl Balance {
    pub(crate) fn given_back(&self) -> u128 {
        u128::from(self.returned) + u128::from(self.old)
    }

    pub(crate) fn change(&self) -> i128 {
        i128::from(self.shared) - i128::from(self.returned) - i128::from(self.old)
    }
}

/// Every driver that shared memory or gave some back, the largest change
/// first. Memory is of the driver that shared it, whoever gives it back. Nobody
/// saw who shared older memory: there the driver that gave it back stands for it.
pub(crate) fn by_driver(
    s: &Sharing,
    readings: Readings,
) -> Result<Vec<(Driver, Balance)>, &'static str> {
    let mut drivers: BTreeMap<Driver, Balance> = BTreeMap::new();
    let mut untested = BTreeSet::new();
    for range in settled(s)? {
        let of = drivers.entry(Driver::of(&range.sharer)).or_default();
        of.shared += range.pages;
        of.returned += range.returned_pages;
        of.failed += range.failed_pages;
    }
    for group in &s.returned_before {
        let of = drivers.entry(Driver::of(&group.caller)).or_default();
        of.old += group.pages;
        of.failed_old += group.failed_pages;
        if !tested(group, readings) {
            untested.insert(Driver::of(&group.caller));
        }
    }
    let proven = proven(s);
    for (driver, of) in &mut drivers {
        of.doubt = if of.failed + of.failed_old > 0 && !proven {
            Some(RETURN_FAILED)
        } else if of.old > 0 && (!proven || untested.contains(driver)) {
            Some(NOT_SEEN_SHARED)
        } else {
            None
        };
    }
    let mut out: Vec<_> = drivers.into_iter().collect();
    // Stable: equal ones stay in the order of their names.
    out.sort_by_key(|(_, of)| std::cmp::Reverse((of.change().unsigned_abs(), of.shared)));
    Ok(out)
}

impl Late {
    /// Whether every range could be sorted.
    pub(crate) fn exact(&self) -> bool {
        self.at_end == 0 && self.unclear == 0
    }
}

/// What was shared before the workload ended and came back after it.
pub(crate) fn late(s: &Sharing, boundary: &WorkloadBoundary) -> Result<Late, &'static str> {
    if boundary.rejected {
        return Err("workload-end-rejected");
    }
    let end = boundary.receipt.ok_or("workload-end-not-recorded")?;
    let mut out = Late::default();
    let sum = |a: u64, b: u64| a.checked_add(b).ok_or("page-count-invalid");
    for range in settled(s)? {
        // The failed return may have been the last one.
        if doubtful(s, range) > 0 && range.opened.0 <= end.completion_latest_ns {
            return Err(FAILED_CALL);
        }
        let Some((entry, exit)) = range.last_return else {
            continue;
        };
        if exit < end.completion_earliest_ns || range.opened.0 > end.completion_latest_ns {
            continue;
        }
        if range.opened.1 >= end.completion_earliest_ns {
            out.unclear += 1;
            out.unclear_pages = sum(out.unclear_pages, range.returned_pages)?;
            continue;
        }
        let upper_ns = exit - end.completion_earliest_ns;
        if entry <= end.completion_latest_ns {
            out.at_end += 1;
            out.at_end_pages = sum(out.at_end_pages, range.returned_pages)?;
            out.at_end_upper_ns = out.at_end_upper_ns.max(upper_ns);
            continue;
        }
        out.ranges += 1;
        out.pages = sum(out.pages, range.returned_pages)?;
        out.lower_ns = out.lower_ns.max(entry - end.completion_latest_ns);
        out.upper_ns = out.upper_ns.max(upper_ns);
    }
    if out.ranges == 0 && out.unclear > 0 {
        return Err("shared-while-the-workload-ended");
    }
    // It may have given back some of them, and nobody knows when.
    if s.failed_unseen_pages > 0 && !proven(s) {
        return Err(FAILED_CALL);
    }
    for group in &s.returned_before {
        out.old.add(group, &end).ok_or("page-count-invalid")?;
    }
    Ok(out)
}

/// The section of a sealed capture of an identified guest.
pub(crate) fn section<'a>(rep: &Report, session: &'a Session) -> Result<&'a Sharing, &'static str> {
    if !sealed(rep, session)
        || rep.has_exposure != session.has_exposure
        || rep.exposure != session.exposure
    {
        return Err("capture-or-metadata-unverified");
    }
    if !counts_shared(session) {
        return Err(not_supported(session));
    }
    source(rep, SOURCE)?;
    let section = session.exposure.sharing.as_ref();
    section.ok_or("sharing-not-recorded")
}

pub(crate) const OLD_PAGES_SURE: &str = "old-pages-at-least";
pub(crate) const OLD_PAGES: &str = "old-pages-at-most";
pub(crate) const OLD_DELAY_FROM: &str = "old-longest-delay-at-least-ns";
pub(crate) const OLD_DELAY_TO: &str = "old-longest-delay-at-most-ns";
pub(crate) const FAILED_CALL: &str = "failed-call";
pub(crate) const DOUBTFUL: &str = "pages-with-a-failed-return-state-not-known";
pub(crate) const FAILED: &str = "pages-with-a-failed-return";
pub(crate) const FAILED_UNSEEN: &str = "pages-with-a-failed-return-and-no-share-seen";
pub(crate) const DOUBTFUL_UNSEEN: &str =
    "pages-with-a-failed-return-and-no-share-seen-state-not-known";

/// What to do about a withheld row.
fn advice(why: &str, session: &Session) -> &'static str {
    match why {
        "platform-not-supported" if session.env_detection == "unverified" => {
            next_step(why, session)
        }
        "no-memory-encryption" | "encryption-not-known" => next_step(why, session),
        "platform-not-supported" => {
            "Supported on an AMD SEV or Intel TDX guest, and on Hyper-V when it states isolation."
        }
        "page-tables-differ" => {
            "The page tables changed in a way the recorded calls do not explain; see page-table-check."
        }
        "records-lost" | "table-full" => {
            "Records were lost. Record a shorter time or a quieter guest."
        }
        "share-failed" => {
            "A share failed, and the kernel may have shared some of its pages. Check the kernel log."
        }
        FAILED_CALL => {
            "A call failed, and the kernel may have changed some of its pages. Check the kernel log."
        }
        "source-not-recorded" => {
            "The calls that share memory were not recorded. memveil doctor --capability object-lifetimes says whether they can be here."
        }
        "sweep-missing" => "Record census together with object-lifetimes to compare.",
        "sweep-incomplete" | "no-encrypted-pages-seen" => {
            "Check doctor --capability census for what the sweeps cannot read."
        }
        "too-many-ranges" => "More ranges were shared than a capture keeps. Record a shorter time.",
        "workload-end-not-recorded" | "workload-end-rejected" => {
            "Record a workload whose end is reported, to compare returns with it."
        }
        _ => "Record again; one ambiguous call is enough to withhold this.",
    }
}

/// The four questions about returned memory.
pub(crate) fn rows(rep: &Report, session: &Session) -> [Row; 4] {
    let section = section(rep, session);
    let row = |question, answer: Result<(), &'static str>, next| {
        let next = answer.map_or_else(|why| advice(why, session), |()| next);
        let mut row = Row::new(question);
        row.next_check = next;
        match answer {
            Err(why) => row.unknown(why),
            Ok(()) => {
                if let Ok(source) = source(rep, SOURCE) {
                    row.time_ns = Some((source.window_start_ns, source.window_end_ns));
                }
                row
            }
        }
    };

    let kept = section.and_then(not_given_back);
    let mut not_given_back = row(
        "not-given-back",
        kept.as_ref().map(|_| ()).map_err(|why| *why),
        "A fact, not a fault: a driver keeps shared memory while it works. Memory shared before the recording is not counted.",
    );
    if let (Ok(kept), Ok(s)) = (&kept, section) {
        let doubtful = all_doubtful(s);
        let (ranges, pages) = match doubtful {
            0 => ("ranges", "pages"),
            _ => ("ranges-at-least", "pages-at-least"),
        };
        not_given_back.add(ranges, kept.len() as u64);
        not_given_back.add(pages, kept.iter().map(|r| kept_pages(s, r)).sum());
        let (failed, unseen) = failed_returns(s);
        match doubtful {
            0 => not_given_back.add(FAILED, failed),
            pages => not_given_back.add(DOUBTFUL, pages),
        }
        if unseen > 0 {
            not_given_back.add(
                if proven(s) {
                    FAILED_UNSEEN
                } else {
                    DOUBTFUL_UNSEEN
                },
                unseen,
            );
        }
        not_given_back.observed("shared-while-recording-and-not-returned");
        if kept.is_empty() {
            not_given_back.outcome = "measured-zero";
            not_given_back.reason = if s.shared_pages == 0 {
                "nothing-shared-while-recording"
            } else {
                "every-page-shared-while-recording-was-returned"
            };
        }
    }

    let counts = section.and_then(|s| settled(s).map(|_| s));
    let mut given_back = row(
        "given-back",
        counts.map(|_| ()),
        "Pages returned without a share seen are counted apart: they were shared before the recording, or never.",
    );
    if let Ok(s) = counts {
        given_back.add("shared-pages", s.shared_pages);
        let doubtful = all_doubtful(s);
        let returned = match doubtful {
            0 => "returned-pages",
            _ => "returned-pages-at-least",
        };
        given_back.add(returned, s.returned_pages);
        given_back.add(
            "returned-pages-without-a-share-seen",
            s.returned_unseen_pages,
        );
        given_back.observed("successful-calls-counted-in-pages");
        if doubtful > 0 {
            given_back.add(DOUBTFUL, doubtful);
        } else if s.returned_pages == 0
            && s.returned_unseen_pages == 0
            // A failed return can have taken back some pages.
            && (s.failed_unseen_pages == 0 || proven(s))
        {
            given_back.outcome = "measured-zero";
        }
    }

    let delay = section.and_then(|s| {
        let boundary = session.workload_boundary.as_ref();
        late(s, boundary.ok_or("workload-end-not-recorded")?)
    });
    let mut given_back_late = row(
        "given-back-late",
        delay.map(|_| ()),
        "Any part of the guest can share memory: the range need not belong to the workload. Some of its pages can have come back earlier.",
    );
    if let Ok(late) = delay {
        let old = late.old;
        given_back_late.observed("last-return-after-the-workload-ended");
        if !late.exact() {
            given_back_late.add("late-ranges-at-least", late.ranges);
            if late.ranges > 0 {
                // Only the last return is timed, and it had a page at least.
                given_back_late.add("late-pages-at-least", late.ranges);
                given_back_late.add("returned-pages-in-late-ranges", late.pages);
                given_back_late.add("longest-certain-delay-lower-ns", late.lower_ns);
                given_back_late.add("longest-certain-delay-upper-ns", late.upper_ns);
            }
            if late.at_end > 0 {
                given_back_late.add("ranges-returned-as-the-workload-ended", late.at_end);
                given_back_late.add(
                    "pages-returned-as-the-workload-ended-at-most",
                    late.at_end_pages,
                );
                given_back_late.add(
                    "longest-delay-as-the-workload-ended-upper-ns",
                    late.at_end_upper_ns,
                );
            }
            if late.unclear > 0 {
                given_back_late.add("ranges-shared-as-the-workload-ended", late.unclear);
                given_back_late.add(
                    "returned-pages-in-ranges-shared-as-the-workload-ended",
                    late.unclear_pages,
                );
            }
        } else if late.ranges == 0 {
            given_back_late.add("ranges", 0);
            if old.pages == 0 {
                given_back_late.outcome = "measured-zero";
                given_back_late.reason =
                    "no-page-shared-while-recording-and-before-the-end-was-returned-after-it";
            }
        } else {
            given_back_late.add("ranges", late.ranges);
            given_back_late.add("returned-pages-in-these-ranges", late.pages);
            given_back_late.add("longest-delay-lower-ns", late.lower_ns);
            given_back_late.add("longest-delay-upper-ns", late.upper_ns);
        }
        if (late.ranges, old.lower_ns) == (0, 0) && late.at_end + old.pages > 0 {
            given_back_late.reason = "last-return-as-the-workload-ended";
        }
        if old.pages > 0 {
            given_back_late.add(OLD_PAGES_SURE, old.certain_pages);
            given_back_late.add(OLD_PAGES, old.pages);
            given_back_late.add(OLD_DELAY_FROM, old.lower_ns);
            given_back_late.add(OLD_DELAY_TO, old.upper_ns);
        }
    }

    let compared = section.and_then(|s| match s.crosscheck_pages {
        Some(pages) if s.crosscheck_reason == COMPARED => Ok(pages),
        _ => Err(known(&CROSSCHECK_REASONS, &s.crosscheck_reason)),
    });
    let mut check = row(
        "page-table-check",
        compared.map(|_| ()),
        match compared {
            Ok(0) => "The recorded calls explain the net change in the page tables.",
            _ => {
                "Something else changed the page tables, or a call named pages that were already in that state."
            }
        },
    );
    if let Ok(pages) = compared {
        check.observed(if pages == 0 {
            "page-tables-agree-with-the-calls"
        } else {
            "page-tables-differ-from-the-calls"
        });
        let key = if pages < 0 {
            "pages-fewer-shared-than-the-calls-say"
        } else {
            "pages-more-shared-than-the-calls-say"
        };
        check.add(key, pages.unsigned_abs());
    }
    [not_given_back, given_back, given_back_late, check]
}

#[cfg(test)]
#[path = "sharing_tests.rs"]
mod tests;
