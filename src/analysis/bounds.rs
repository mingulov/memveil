// SPDX-License-Identifier: GPL-3.0-or-later
//! What a limit can rely on: how much is shared for certain and at most, for
//! everybody or for one driver. Each doubt widens the range between the two.
use super::sharing::{Driver, Readings, kept_pages, proven, settled, tested};
use crate::model::sharing::{Sharer, Sharing};
use std::collections::BTreeMap;

/// The name of all code that is built into the kernel.
pub(crate) const BUILT_IN: &str = "vmlinux";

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
    /// Older pages that came back when no page table was read around it.
    pub untested: u64,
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
}

/// Whether the memory of a caller is that of `name`, and whether it can be. A
/// caller without a module can be code of one. No name: everybody.
fn counts(name: Option<&str>, caller: &Sharer) -> (bool, bool) {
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

/// Whether this driver shared anything or gave anything back.
pub(crate) fn was_active(s: &Sharing, name: &str) -> bool {
    let ranges = s.ranges.iter().map(|range| &range.sharer);
    let mut callers = ranges.chain(s.returned_before.iter().map(|group| &group.caller));
    callers.any(|caller| counts(Some(name), caller).0)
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
        if counts(name, &group.caller).1 {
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
    for group in &s.returned_before {
        let (mine, maybe) = counts(Some(name), &group.caller);
        if maybe {
            out.sure -= i128::from(group.pages);
            if !proven {
                out.sure -= i128::from(group.failed_pages);
                out.failed_old += group.failed_pages;
            }
        }
        if mine {
            gave += group.pages;
            // Without any comparison the caller says so for the whole answer.
            if s.crosscheck == "agrees" && !tested(group, readings) {
                out.untested += group.pages;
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
    let hidden = gave.min(failed + out.untested);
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
