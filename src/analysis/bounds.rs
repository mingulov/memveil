// SPDX-License-Identifier: GPL-3.0-or-later
//! What a limit can rely on: how much is shared for certain and at most, for
//! everybody or for one driver. Each doubt widens the range between the two.
use super::sharing::{Driver, Readings, failed_returns, kept_pages, proven, settled, tested};
use crate::model::sharing::{
    AFTER_THE_LAST_SWEEP, COMPARED, SHARE_FAILED, SharedRange, Sharer, Sharing, UNKNOWN,
};
use std::collections::BTreeMap;

/// The name of all code that is built into the kernel.
pub(crate) const BUILT_IN: &str = "vmlinux";

/// Before the name of a function, where else a module stands.
pub(crate) const FUNCTION: &str = "fn=";

/// Pages of callers that can be the driver, and the function with the most.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Others {
    pub pages: u64,
    pub function: String,
}

/// What is certain and what is possible, in pages, and what lies between.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Bounds {
    pub sure: i128,
    pub possible: i128,
    pub shared_by_others: Option<Others>,
    pub returned_by_others: Option<Others>,
    /// Pages whose return failed: of new memory, and of older memory.
    pub failed: u64,
    pub failed_old: u64,
    /// Older pages that came back when no page table was read around it: the
    /// numbers rely on the driver, as without any comparison.
    pub untested: u64,
    /// Pages that changed when a reading can have missed it.
    pub missed: u64,
    /// The kernel image is shared too, and its size is not known.
    pub no_image: bool,
    /// A share failed when no reading shows how much it shared all the same.
    pub share_failed: bool,
    /// Shared pages whose kind nobody looked at.
    pub unread: u64,
    /// A pool of the kernel grew and is not in the numbers.
    pub pool_grew: bool,
}

impl Bounds {
    pub(crate) fn exact(pages: i128) -> Self {
        Self {
            sure: pages,
            possible: pages,
            ..Self::default()
        }
    }

    /// Nobody can say how much it is at most.
    pub(crate) fn open_ended(&self) -> bool {
        self.no_image || self.share_failed
    }
}

/// The guest's total, or its change since the reading `first`. A call that ran
/// during a reading or outside of them can be missing in it. The calls that are
/// known widen it also when others are not.
pub(crate) fn whole(
    pages: i128,
    s: &Sharing,
    first: Option<(u64, u64)>,
    last: Option<(u64, u64)>,
) -> Bounds {
    let early = |call: (u64, u64)| first.is_some_and(|read| call.0 <= read.1);
    let late = |call: (u64, u64)| last.is_some_and(|read| call.1 >= read.0);
    let gone = |call: (u64, u64)| first.is_some_and(|read| call.1 < read.0);
    let after = |call: (u64, u64)| last.is_some_and(|read| call.0 > read.1);
    let (mut more, mut less) = (0, 0);
    for range in &s.ranges {
        if range.returned_pages == range.pages && range.last_return.is_some_and(gone) {
            // Shared and given back before the first reading.
        } else if early(range.opened) {
            more += range.pages;
        } else if late(range.opened) {
            more += range.pages - range.returned_pages;
        }
        if range.last_return.is_some_and(late) && !after(range.opened) {
            less += range.returned_pages;
        }
    }
    let unknown = s.crosscheck == "unknown";
    // What a cut list leaves out ran after the last range in it.
    let sum = |pages: fn(&SharedRange) -> u64| s.ranges.iter().map(pages).sum::<u64>();
    let cut = s.shared_pages.saturating_sub(sum(|range| range.pages));
    let start = s.ranges.last().is_some_and(|range| early(range.opened));
    // Only calls that agree with the page tables did not change them later.
    if cut > 0 && (s.crosscheck != "agrees" || start) {
        let back = s
            .returned_pages
            .saturating_sub(sum(|range| range.returned_pages));
        more += if start { cut } else { cut.saturating_sub(back) };
        // Nobody counted the failed returns among them. For these two reasons
        // all of them ran in between.
        let known = [COMPARED, AFTER_THE_LAST_SWEEP].contains(&s.crosscheck_reason.as_str());
        less += if known { back } else { cut };
    }
    for group in &s.returned_before {
        if group.first.is_some_and(early) || group.last.is_some_and(late) {
            less += group.pages;
        }
    }
    // When the calls could be compared, all failed returns ran in between. Else
    // one can have taken pages away after they were read.
    let (failed, failed_old) = if unknown { failed_returns(s) } else { (0, 0) };
    Bounds {
        sure: pages - i128::from(less + failed + failed_old),
        possible: pages + i128::from(more),
        missed: more + less,
        failed,
        failed_old,
        share_failed: unknown && s.reason == SHARE_FAILED,
        ..Bounds::default()
    }
}

/// Whether the memory of a caller is that of `name`, and whether it can be. A
/// caller without a module can be code of one. No name: everybody.
fn counts(name: Option<&str>, caller: &Sharer) -> (bool, bool) {
    // Who names the function that grows a pool asks for that.
    if let Some(function) = name.and_then(|name| name.strip_prefix(FUNCTION)) {
        let same = caller.function == function;
        return (same, same || caller.function == UNKNOWN);
    }
    let driver = Driver::of(caller);
    // A pool stays for its next user.
    if matches!(driver, Driver::Pool(_)) {
        return (false, false);
    }
    let Some(name) = name else {
        return (true, true);
    };
    match driver {
        Driver::Module(module) => (module == name, module == name),
        Driver::BuiltIn => (name == BUILT_IN, true),
        _ => (false, true),
    }
}

/// The same for a return of older memory. One function shares and another gives
/// back, so for a function every return by its driver can be of its memory.
fn returns(s: &Sharing, name: Option<&str>, caller: &Sharer) -> (bool, bool) {
    let (mine, maybe) = counts(name, caller);
    if maybe || !name.is_some_and(|name| name.starts_with(FUNCTION)) {
        return (mine, maybe);
    }
    let of_driver = |known: &Sharer| {
        let module = known.module.as_deref().unwrap_or(BUILT_IN);
        counts(name, known).0 && counts(Some(module), caller).1
    };
    (false, callers(s).any(of_driver))
}

fn callers(s: &Sharing) -> impl Iterator<Item = &Sharer> {
    let ranges = s.ranges.iter().map(|range| &range.sharer);
    ranges.chain(s.returned_before.iter().map(|group| &group.caller))
}

/// What each driver with a function of this name shared and still shares. Two
/// drivers can have one: what one gave back sets off nothing of the other.
fn room<'a>(s: &'a Sharing, name: &str) -> BTreeMap<Option<&'a str>, u64> {
    let mut out = BTreeMap::new();
    for range in &s.ranges {
        if counts(Some(name), &range.sharer).0 {
            let open = range.pages - range.returned_pages;
            *out.entry(range.sharer.module.as_deref()).or_default() += open;
        }
    }
    out
}

/// Whether the owner of this name shared anything.
pub(crate) fn has_shared(s: &Sharing, name: &str) -> bool {
    let mut ranges = s.ranges.iter();
    ranges.any(|range| counts(Some(name), &range.sharer).0)
}

/// Whether this driver shared anything or gave anything back.
pub(crate) fn was_active(s: &Sharing, name: &str) -> bool {
    callers(s).any(|caller| counts(Some(name), caller).0)
}

/// Pages by function.
#[derive(Default)]
struct Tally<'a>(BTreeMap<&'a str, u64>);

impl<'a> Tally<'a> {
    fn add(&mut self, caller: &'a Sharer, pages: u64) {
        if pages > 0 {
            *self.0.entry(&caller.function).or_default() += pages;
        }
    }

    fn most(self) -> Option<Others> {
        let pages = self.0.values().sum();
        let most = self.0.into_iter().max_by_key(|(_, pages)| *pages)?;
        let function = most.0.to_string();
        Some(Others { pages, function })
    }
}

/// Memory shared while recording that is still shared. A return of older
/// memory that failed is possible, never sure: nobody saw it being shared.
pub(crate) fn kept(s: &Sharing, name: Option<&str>) -> Result<Bounds, &'static str> {
    let mut out = opened(s, name)?;
    for group in &s.returned_before {
        if returns(s, name, &group.caller).1 {
            out.possible += i128::from(group.failed_pages);
            out.failed_old += group.failed_pages;
        }
    }
    Ok(out)
}

/// How much more memory of this driver is shared than when recording started.
pub(crate) fn grown(s: &Sharing, name: &str, readings: Readings) -> Result<Bounds, &'static str> {
    let mut out = opened(s, Some(name))?;
    let proven = proven(s);
    let mut others = Tally::default();
    let mut gave = 0;
    let mut room = name.starts_with(FUNCTION).then(|| room(s, name));
    for group in &s.returned_before {
        let (mut mine, mut maybe) = returns(s, Some(name), &group.caller);
        let mut pages = group.pages;
        if let Some(room) = room.as_mut().filter(|_| mine) {
            let module = group.caller.module.as_deref();
            // Code without a module can be of any.
            let any = module.is_none() || room.contains_key(&None);
            match room.get_mut(&module) {
                Some(left) => {
                    pages = pages.min(*left);
                    *left -= pages;
                }
                None => (mine, maybe) = (false, any),
            }
            if any {
                let excess = group.pages - pages;
                out.sure -= i128::from(excess);
                others.add(&group.caller, excess);
            }
        }
        if maybe {
            out.sure -= i128::from(pages);
            if !proven {
                out.sure -= i128::from(group.failed_pages);
                out.failed_old += group.failed_pages;
            }
        }
        if mine {
            gave += pages;
            if s.crosscheck == "agrees" && !tested(group, readings) {
                out.untested += pages;
            }
        } else if maybe {
            others.add(&group.caller, group.pages);
        }
    }
    out.returned_by_others = others.most();
    // Failed returns of anybody can hide that so many of its older pages were
    // not shared when they came back.
    let failed: u64 = s.ranges.iter().map(|range| range.failed_pages).sum();
    let failed = if proven {
        0
    } else {
        failed + s.failed_unseen_pages
    };
    let hidden = gave.min(failed);
    if hidden > 0 && (out.failed, out.failed_old) == (0, 0) {
        out.failed = failed;
    }
    out.possible += i128::from(hidden) - i128::from(gave);
    Ok(out)
}

/// The part that both have: the ranges that are still open.
fn opened(s: &Sharing, name: Option<&str>) -> Result<Bounds, &'static str> {
    let mut out = Bounds::default();
    let mut others = Tally::default();
    for range in settled(s)? {
        let open = range.pages - range.returned_pages;
        let (mine, maybe) = counts(name, &range.sharer);
        if mine {
            let kept = kept_pages(s, range);
            out.sure += i128::from(kept);
            out.failed += open - kept;
        } else if maybe {
            others.add(&range.sharer, open);
        }
        if maybe {
            out.possible += i128::from(open);
        }
        out.pool_grew |= open > 0 && matches!(Driver::of(&range.sharer), Driver::Pool(_));
    }
    out.shared_by_others = others.most();
    Ok(out)
}
