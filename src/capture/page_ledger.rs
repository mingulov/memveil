// SPDX-License-Identifier: GPL-3.0-or-later
//! Exact page ledger over the recorded share and return calls.
//!
//! Page numbers live here only. No type in this file prints them, and what
//! [`PageLedger::finish`] returns holds counts and times.

use super::direct_map::{DirectMapStored, TraversalOutcome};
use super::lifetime_resolver::{LT_DIR_SHARE, LifetimeObservation};
use super::sharer::Sharers;
use crate::model::sharing::{
    COMPARED, COMPLETE, MAX_SHARED_RANGES, ReturnedBefore, SHARE_FAILED, SharedRange, Sharing,
};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};

/// Where the direct map starts, and which of its pages the sweeps read.
#[derive(Clone, Copy)]
pub(crate) struct DirectMap {
    first_page: u64,
    from: u64,
    to: u64,
}

impl DirectMap {
    /// `base` is the address of slot 0; `slots` is the swept `[from, to)`.
    pub(crate) fn new(base: u64, slots: (u64, u64)) -> Option<Self> {
        (base != 0 && base.is_multiple_of(4096) && slots.0 < slots.1).then_some(Self {
            first_page: base >> 12,
            from: slots.0,
            to: slots.1,
        })
    }

    fn holds(&self, first: u64, end: u64) -> bool {
        let slot = |page: u64| page.checked_sub(self.first_page);
        matches!((slot(first), slot(end)), (Some(a), Some(b)) if a >= self.from && b <= self.to)
    }
}

/// The two sweeps a capture compares its calls with.
#[derive(Clone, Copy)]
pub(crate) struct Sweeps {
    /// Start and end of the opening sweep.
    pub opening: (u64, u64),
    /// Start and end of the closing sweep.
    pub closing: (u64, u64),
    /// First and end slot that both read.
    pub slots: (u64, u64),
    /// Shared pages at the close minus those at the opening.
    pub gained: i64,
}

/// Mapped pages that the host can read.
fn shared_pages(sweep: &TraversalOutcome) -> Result<u64, &'static str> {
    const WHY: &str = "sweep-incomplete";
    if !sweep.complete || !sweep.gaps.is_empty() {
        return Err(WHY);
    }
    if !sweep.knows_shared() {
        return Err("no-encrypted-pages-seen");
    }
    sweep.shared_pages().ok_or(WHY)
}

impl Sweeps {
    /// Both sweeps of a capture, or why they cannot be compared.
    /// `spans` are the slots the opening and the closing one read.
    pub(crate) fn from_stored(
        stored: Option<&DirectMapStored>,
        spans: [Option<(u64, u64)>; 2],
    ) -> Result<Self, &'static str> {
        let (opening, closing) = stored
            .and_then(|s| s.baseline.as_ref().zip(s.close.as_ref()))
            .map(|(a, b)| (&a.outcome, &b.outcome))
            .ok_or("sweep-missing")?;
        let (before, after) = (shared_pages(opening)?, shared_pages(closing)?);
        let [Some(slots), Some(last)] = spans else {
            return Err("sweep-incomplete");
        };
        if slots != last || opening.visited_slots != closing.visited_slots {
            return Err("sweeps-differ-in-extent");
        }
        Ok(Self {
            opening: (opening.start_ns, opening.end_ns),
            closing: (closing.start_ns, closing.end_ns),
            slots,
            gained: i64::try_from(i128::from(after) - i128::from(before))
                .map_err(|_| "sweep-incomplete")?,
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In the pages the sweeps read.
    Direct,
    /// A page of another mapping, or of the direct map outside the sweeps.
    Other,
    Unknown,
}

/// One call on `[first, end)`.
#[derive(Clone, Copy)]
struct Call {
    first: u64,
    end: u64,
    share: bool,
    ok: bool,
    /// Zero when unknown.
    entry: u64,
    exit: u64,
    ordinal: u64,
    place: Place,
    /// Key of the caller's stack.
    stack: u64,
}

/// What the calls say about a run of pages. A page without a state was not
/// named by any call yet.
#[derive(Clone, Copy)]
enum State {
    /// Shared by the call that opened `range`.
    Open { range: usize, failed: bool },
    /// Returned.
    Private,
}

/// Applies calls in order.
#[derive(Default)]
struct Book {
    /// Disjoint runs, first page to end and state.
    runs: BTreeMap<u64, (u64, State)>,
    ranges: Vec<SharedRange>,
    places: Vec<Place>,
    shared: u64,
    returned: u64,
    unseen: u64,
    /// Disjoint runs whose return failed without a share seen, and whose it was.
    failed_unseen: BTreeMap<u64, (u64, usize)>,
    /// Who gave back pages without a share seen.
    before: Vec<ReturnedBefore>,
    /// A return without a seen share named pages of another mapping.
    unseen_elsewhere: bool,
    /// Pages still shared, and those of them that another mapping named.
    open: u64,
    open_elsewhere: u64,
    /// A call may have changed other pages than its address says.
    ambiguous: bool,
}

/// Take `[first, end)` out of disjoint runs.
fn cut(runs: &mut BTreeMap<u64, (u64, usize)>, first: u64, end: u64) {
    if let Some((&start, &(stop, who))) = runs.range(..first).next_back()
        && stop > first
    {
        runs.insert(start, (first, who));
        runs.insert(first, (stop, who));
    }
    while let Some((&start, &(stop, who))) = runs.range(first..end).next() {
        runs.remove(&start);
        if stop > end {
            runs.insert(end, (stop, who));
        }
    }
}

impl Book {
    /// The group of the code behind this return.
    fn returner(&mut self, call: &Call, sharers: &Sharers) -> usize {
        let caller = sharers.of_return(call.stack);
        if let Some(at) = self.before.iter().position(|group| group.caller == caller) {
            return at;
        }
        self.before.push(ReturnedBefore {
            caller,
            calls: 0,
            pages: 0,
            failed_pages: 0,
            first: None,
            last: None,
        });
        self.before.len() - 1
    }

    /// Take the runs inside `[first, end)` out, cut at both ends.
    fn take(&mut self, first: u64, end: u64) -> Vec<(u64, u64, State)> {
        if let Some((&start, &(stop, state))) = self.runs.range(..first).next_back()
            && stop > first
        {
            self.runs.insert(start, (first, state));
            self.runs.insert(first, (stop, state));
        }
        let mut out = Vec::new();
        while let Some((&start, &(stop, state))) = self.runs.range(first..end).next() {
            self.runs.remove(&start);
            if stop > end {
                self.runs.insert(end, (stop, state));
            }
            out.push((start, stop.min(end), state));
        }
        out
    }

    /// Apply one call; the pages that became shared, negative for returned.
    fn apply(&mut self, call: &Call, sharers: &Sharers) -> i128 {
        let runs = self.take(call.first, call.end);
        let len = |(start, stop, _): &(u64, u64, State)| stop - start;
        self.ambiguous |= self.may_name_others(call, &runs);
        let named: u64 = runs.iter().map(len).sum();
        let unnamed = call.end - call.first - named;
        if !call.share {
            cut(&mut self.failed_unseen, call.first, call.end);
        }
        if !call.ok {
            if !call.share {
                let who = self.returner(call, sharers);
                self.failed_unseen.insert(call.first, (call.end, who));
            }
            for (start, stop, mut state) in runs {
                if !call.share && matches!(state, State::Open { .. }) {
                    cut(&mut self.failed_unseen, start, stop);
                }
                if let State::Open { range, failed } = &mut state
                    && !call.share
                    && !std::mem::replace(failed, true)
                {
                    self.ranges[*range].failed_pages += stop - start;
                }
                self.runs.insert(start, (stop, state));
            }
            return 0;
        }
        if !call.share {
            let mut closed = 0;
            for (start, stop, state) in runs {
                let State::Open { range, failed } = state else {
                    continue;
                };
                let row = &mut self.ranges[range];
                row.returned_pages += stop - start;
                if failed {
                    row.failed_pages -= stop - start;
                }
                row.last_return = Some((call.entry, call.exit));
                closed += stop - start;
                self.open -= stop - start;
                if self.places[range] != Place::Direct {
                    self.open_elsewhere -= stop - start;
                }
            }
            self.runs.insert(call.first, (call.end, State::Private));
            self.returned += closed;
            self.unseen += unnamed;
            if unnamed > 0 {
                let who = self.returner(call, sharers);
                let group = &mut self.before[who];
                group.calls += 1;
                group.pages += unnamed;
                let at = (call.entry, call.exit);
                // Calls of several CPUs come here in the order of their ends.
                group.first = Some(group.first.map_or(at, |first| first.min(at)));
                group.last = Some(at);
            }
            self.unseen_elsewhere |= unnamed > 0 && call.place != Place::Direct;
            return -i128::from(closed + unnamed);
        }
        // Pages keep their first open share.
        let range = self.ranges.len();
        let state = State::Open {
            range,
            failed: false,
        };
        let mut at = call.first;
        let mut kept = 0;
        for (start, stop, old) in runs {
            let State::Open { .. } = old else {
                continue;
            };
            kept += stop - start;
            if at < start {
                self.runs.insert(at, (start, state));
            }
            self.runs.insert(start, (stop, old));
            at = stop;
        }
        if at < call.end {
            self.runs.insert(at, (call.end, state));
        }
        let pages = call.end - call.first - kept;
        if pages > 0 {
            self.ranges.push(SharedRange {
                range_id: format!("r-{}", range + 1),
                pages,
                returned_pages: 0,
                failed_pages: 0,
                opened: (call.entry, call.exit),
                last_return: None,
                sharer: sharers.of(call.stack),
            });
            self.places.push(call.place);
            self.shared += pages;
            self.open += pages;
            if call.place != Place::Direct {
                self.open_elsewhere += pages;
            }
        }
        i128::from(pages)
    }

    /// An address outside the direct map can name other memory after its first
    /// share and return. And a return there, or one of the direct map while a
    /// share from elsewhere is open, can belong to a range it does not name.
    fn may_name_others(&self, call: &Call, runs: &[(u64, u64, State)]) -> bool {
        let elsewhere = call.place != Place::Direct;
        let mut named = BTreeSet::new();
        let mut used = false;
        for (_, _, state) in runs {
            match state {
                State::Open { range, .. } => {
                    named.insert(*range);
                    used |= call.share;
                }
                State::Private => used = true,
            }
        }
        if elsewhere && used {
            return true;
        }
        let own: u64 = named
            .into_iter()
            .filter(|range| elsewhere || self.places[*range] != Place::Direct)
            .map(|range| self.ranges[range].pages - self.ranges[range].returned_pages)
            .sum();
        let open = if elsewhere {
            self.open
        } else {
            self.open_elsewhere
        };
        !call.share && open > own
    }

    /// A page can have two addresses. Two open ranges can then be the same
    /// memory, counted twice; and a return at the other address looks like a
    /// return of something else, and leaves the share open.
    fn open_ranges_unclear(&self) -> bool {
        let open = self.ranges.iter().filter(|r| r.returned_pages < r.pages);
        match open.count() {
            0 => false,
            1 => self.unseen > 0 && (self.unseen_elsewhere || self.open_elsewhere > 0),
            _ => self.open_elsewhere > 0 || self.unseen_elsewhere,
        }
    }
}

/// True when two calls named the same page at the same time, so that their
/// order is unknown.
fn overlapping(calls: &[Call]) -> bool {
    let mut by_entry: Vec<&Call> = calls.iter().collect();
    by_entry.sort_unstable_by_key(|call| call.entry);
    // Calls still running, first page to end; disjoint until one overlaps.
    let mut running = BTreeMap::new();
    let mut exits = BinaryHeap::new();
    for call in by_entry {
        while let Some(&Reverse((exit, first))) = exits.peek()
            && exit < call.entry
        {
            exits.pop();
            running.remove(&first);
        }
        if running
            .range(..call.end)
            .next_back()
            .is_some_and(|(_, end)| *end > call.first)
        {
            return true;
        }
        running.insert(call.first, call.end);
        exits.push(Reverse((call.exit, call.first)));
    }
    false
}

/// The recorded calls of one capture.
pub(crate) struct PageLedger {
    calls: Vec<LifetimeObservation>,
    direct: Option<DirectMap>,
    sweeps: Result<Sweeps, &'static str>,
    sharers: Sharers,
}

impl PageLedger {
    pub(crate) fn new() -> Self {
        Self {
            calls: Vec::new(),
            direct: None,
            sweeps: Err("sweep-missing"),
            sharers: Sharers::default(),
        }
    }

    /// Name the direct map; without it no page can be told from another
    /// mapping's.
    pub(crate) fn with_direct_map(mut self, direct: Option<DirectMap>) -> Self {
        self.direct = direct;
        self
    }

    /// Name the sweeps to compare with, or why there are none.
    pub(crate) fn with_sweeps(mut self, sweeps: Result<Sweeps, &'static str>) -> Self {
        self.sweeps = sweeps;
        self
    }

    /// Name the callers.
    pub(crate) fn with_sharers(mut self, sharers: Sharers) -> Self {
        self.sharers = sharers;
        self
    }

    /// Add one call. Records of several CPUs may arrive out of order.
    pub(crate) fn apply(&mut self, obs: &LifetimeObservation) {
        self.calls.push(obs.clone());
    }

    fn place(&self, first: u64, end: u64) -> Place {
        match &self.direct {
            None => Place::Unknown,
            Some(map) if map.holds(first, end) => Place::Direct,
            Some(_) => Place::Other,
        }
    }

    /// Settle the ledger over the half-open `window`; `missing` is why some
    /// calls are not in it.
    pub(crate) fn finish(self, window: (u64, u64), missing: Option<&'static str>) -> Sharing {
        // The first gap in the ranges, and in the comparison.
        let (mut gap, mut blind) = (missing, missing);
        let mut calls = Vec::new();
        for obs in &self.calls {
            let known = obs.entry_ns != 0 && obs.entry_ns <= obs.exit_ns;
            if obs.exit_ns < window.0 || (known && obs.entry_ns >= window.1) || obs.pages == 0 {
                continue;
            }
            let first = obs.start_page;
            let Some(end) = u64::try_from(obs.pages)
                .ok()
                .and_then(|pages| first.checked_add(pages))
            else {
                gap.get_or_insert("page-count-invalid");
                blind.get_or_insert("page-count-invalid");
                continue;
            };
            if !known {
                gap.get_or_insert("call-start-unknown");
                blind.get_or_insert("call-start-unknown");
            } else if obs.entry_ns < window.0 || obs.exit_ns >= window.1 {
                gap.get_or_insert("call-at-the-window-edge");
            }
            calls.push(Call {
                first,
                end,
                share: obs.direction == LT_DIR_SHARE,
                ok: obs.native_result == 0,
                entry: if known { obs.entry_ns } else { 0 },
                exit: obs.exit_ns,
                ordinal: obs.ordinal,
                place: self.place(first, end),
                stack: obs.stack,
            });
        }
        if overlapping(&calls) {
            gap.get_or_insert("overlapping-operations");
            blind.get_or_insert("overlapping-operations");
        }
        calls.sort_unstable_by_key(|call| (call.exit, call.ordinal));
        let mut book = Book::default();
        let mut comparison = Comparison::new(self.sweeps, window);
        if missing.is_none() && calls.iter().any(|call| call.share && !call.ok) {
            // The kernel may have changed some of the pages. The ranges do not
            // have it, so it goes before the gaps whose calls they do have.
            gap = Some(SHARE_FAILED);
        }
        for call in &calls {
            comparison.add(call, book.apply(call, &self.sharers));
        }
        if book.ambiguous || book.open_ranges_unclear() {
            gap.get_or_insert(elsewhere(if self.direct.is_some() {
                Place::Other
            } else {
                Place::Unknown
            }));
        }
        if book.ranges.len() > MAX_SHARED_RANGES {
            book.ranges.truncate(MAX_SHARED_RANGES);
            gap.get_or_insert("too-many-ranges");
        }
        let compared = match blind {
            Some(why) => Err(why),
            None => comparison.settle(),
        };
        let (crosscheck, crosscheck_reason) = match compared {
            Ok(0) => ("agrees", COMPARED),
            Ok(_) => ("differs", COMPARED),
            Err(why) => ("unknown", why),
        };
        for (from, (to, who)) in &book.failed_unseen {
            book.before[*who].failed_pages += to - from;
        }
        book.before
            .retain(|group| group.pages + group.failed_pages > 0);
        Sharing {
            complete: gap.is_none(),
            reason: gap.unwrap_or(COMPLETE).to_string(),
            ranges: book.ranges,
            shared_pages: book.shared,
            returned_pages: book.returned,
            returned_unseen_pages: book.unseen,
            failed_unseen_pages: book
                .failed_unseen
                .iter()
                .map(|(from, (to, _))| to - from)
                .sum(),
            returned_before: book.before,
            crosscheck: crosscheck.to_string(),
            crosscheck_reason: crosscheck_reason.to_string(),
            crosscheck_pages: compared.ok(),
        }
    }
}

fn elsewhere(place: Place) -> &'static str {
    if place == Place::Unknown {
        "direct-map-unknown"
    } else {
        "other-mapping"
    }
}

/// The calls between two sweeps against what the sweeps gained.
struct Comparison {
    sweeps: Result<Sweeps, &'static str>,
    net: i128,
    /// The same for the calls after both sweeps: in neither the sweeps nor the
    /// total.
    after: i128,
    failed: bool,
}

impl Comparison {
    fn new(sweeps: Result<Sweeps, &'static str>, window: (u64, u64)) -> Self {
        let inside = |s: &Sweeps| {
            window.0 <= s.opening.0
                && s.opening.0 <= s.opening.1
                && s.opening.1 < s.closing.0
                && s.closing.0 <= s.closing.1
                && s.closing.1 < window.1
        };
        Self {
            sweeps: sweeps.and_then(|s| {
                if inside(&s) {
                    Ok(s)
                } else {
                    Err("sweep-outside-the-window")
                }
            }),
            net: 0,
            after: 0,
            failed: false,
        }
    }

    fn add(&mut self, call: &Call, change: i128) {
        let Ok(sweeps) = self.sweeps else {
            return;
        };
        if call.entry > sweeps.closing.1 {
            self.after += change;
        }
        if call.exit < sweeps.opening.0 || call.entry > sweeps.closing.1 {
            // Before or after both sweeps: they do not show what it did. A
            // share before both is in both.
            if !call.ok && (!call.share || call.entry > sweeps.closing.1) {
                self.sweeps = Err("failed-call");
            }
            return;
        }
        if call.entry <= sweeps.opening.1 || call.exit >= sweeps.closing.0 {
            self.sweeps = Err("operation-during-a-sweep");
        } else if call.place != Place::Direct {
            self.sweeps = Err(elsewhere(call.place));
        } else {
            self.net += change;
            self.failed |= !call.ok;
        }
    }

    /// Pages gained beyond the calls.
    fn settle(self) -> Result<i64, &'static str> {
        let beyond = i128::from(self.sweeps?.gained) - self.net;
        // A failed call may have changed some of its pages.
        if beyond != 0 && self.failed {
            return Err("failed-call");
        }
        if beyond == 0 && self.after != 0 {
            return Err("changed-after-the-last-sweep");
        }
        i64::try_from(beyond).map_err(|_| "sweep-incomplete")
    }
}

#[cfg(test)]
#[path = "page_ledger_tests.rs"]
mod tests;
