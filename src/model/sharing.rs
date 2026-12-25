// SPDX-License-Identifier: GPL-3.0-or-later
//! Memory the guest shared with the host while recording, and what it took
//! back. Counts and times only: page numbers stay in the recorder's memory.

use super::scan::{
    Scanner, array_is_empty, array_next, expect_colon, object_is_empty, object_next,
    parse_u64_field,
};
use super::validate::ValidationError;
use std::collections::BTreeSet;

/// Most ranges one capture keeps.
pub const MAX_SHARED_RANGES: usize = 4096;
/// Longest function name kept.
const MAX_FUNCTION: usize = 128;
/// Longest module name kept.
const MAX_MODULE: usize = 64;
/// `function` of a sharer that has no name; null in the file.
pub const UNKNOWN: &str = "unknown";
/// `reason` of a sharer whose function is named; without a module there is
/// none in its call stack.
pub const NAMED: &str = "named";
/// Why the function or the module of a sharer is not known.
pub const UNNAMED_REASONS: [&str; 9] = [
    "names-refused-by-the-kernel",
    "stack-not-read",
    "stack-not-kept",
    "direct-caller-not-known",
    "stack-too-deep",
    "symbol-not-found",
    "name-not-plain",
    "only-shared-layers",
    "module-function-not-known",
];
/// `reason` of a section without gaps.
pub const COMPLETE: &str = "complete";
/// A share failed, and nobody can say how much it shared all the same.
pub const SHARE_FAILED: &str = "share-failed";
/// Why a section cannot say what was not given back.
pub const INCOMPLETE_REASONS: [&str; 10] = [
    "table-full",
    "records-lost",
    "call-start-unknown",
    "call-at-the-window-edge",
    "page-count-invalid",
    "overlapping-operations",
    SHARE_FAILED,
    "other-mapping",
    "direct-map-unknown",
    "too-many-ranges",
];
/// `crosscheck_reason` when both sides were compared.
pub const COMPARED: &str = "compared";
/// Memory changed after the last reading of the page tables.
pub const AFTER_THE_LAST_SWEEP: &str = "changed-after-the-last-sweep";
/// Why the calls and the page tables were not compared.
pub const CROSSCHECK_REASONS: [&str; 15] = [
    "table-full",
    "records-lost",
    "call-start-unknown",
    "page-count-invalid",
    "overlapping-operations",
    "operation-during-a-sweep",
    "other-mapping",
    "direct-map-unknown",
    "failed-call",
    "sweep-missing",
    "sweep-incomplete",
    "sweep-outside-the-window",
    "sweeps-differ-in-extent",
    AFTER_THE_LAST_SWEEP,
    "no-encrypted-pages-seen",
];

const FIELD: &str = "exposure.sharing";

/// What was shared and what came back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sharing {
    /// False when the ranges cannot say what was not given back.
    pub complete: bool,
    /// [`COMPLETE`], or one of [`INCOMPLETE_REASONS`].
    pub reason: String,
    /// One row per share, in the order of the calls; at most
    /// [`MAX_SHARED_RANGES`].
    pub ranges: Vec<SharedRange>,
    /// Pages shared by successful calls, without those already shared.
    pub shared_pages: u64,
    /// Of those, pages returned.
    pub returned_pages: u64,
    /// Pages returned without a share seen: shared before the recording, or
    /// never shared.
    pub returned_unseen_pages: u64,
    /// Pages whose return failed while no share of them was seen, and that did
    /// not come back later.
    pub failed_unseen_pages: u64,
    /// Who gave back pages without a share seen; adds up to the two numbers above.
    pub returned_before: Vec<ReturnedBefore>,
    /// `agrees`, `differs` or `unknown`: the calls against the page tables.
    pub crosscheck: String,
    /// [`COMPARED`], or one of [`CROSSCHECK_REASONS`].
    pub crosscheck_reason: String,
    /// Pages the page tables gained in shared memory beyond the calls;
    /// negative when they lost more. `None` when unknown.
    pub crosscheck_pages: Option<i64>,
}

/// The pages one call newly shared.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedRange {
    /// Opaque name, `r-1` and up.
    pub range_id: String,
    /// Pages this call newly shared.
    pub pages: u64,
    /// Of those, pages returned.
    pub returned_pages: u64,
    /// Of those, pages not returned whose return was tried and failed.
    pub failed_pages: u64,
    /// Entry and exit of the call; entry 0 is unknown, null in the file.
    pub opened: (u64, u64),
    /// Entry and exit of the last return, of any part.
    pub last_return: Option<(u64, u64)>,
    /// Who shared it.
    pub sharer: Sharer,
}

/// Where a share was called from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sharer {
    /// Plain name, or `unknown`.
    pub function: String,
    /// First module in the stack; `None` is none only when `reason` is
    /// [`NAMED`].
    pub module: Option<String>,
    /// Whether a module of that name was loaded at the end.
    pub module_loaded_at_end: Option<bool>,
    /// [`NAMED`], or one of [`UNNAMED_REASONS`].
    pub reason: String,
}

fn bad(what: &str) -> ValidationError {
    ValidationError::new(FIELD, what)
}

/// Letters, digits and `extra`, and not the digits of an address.
fn plain(name: &str, max: usize, extra: &[u8]) -> bool {
    let hex = name.len() >= 8 && name.bytes().all(|b| b.is_ascii_hexdigit());
    (1..=max).contains(&name.len())
        && !hex
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// The name for a file: null when it is not known.
pub(crate) fn known(function: &str) -> Option<&str> {
    (function != UNKNOWN).then_some(function)
}

/// Read a function; null is [`UNKNOWN`].
pub(crate) fn parse_function(
    scan: &mut Scanner,
    field: &'static str,
) -> Result<String, ValidationError> {
    match parse_optional(scan, field, |scan| scan.parse_string(field))? {
        Some(name) if name == UNKNOWN => {
            Err(ValidationError::new(field, "unknown function is null"))
        }
        name => Ok(name.unwrap_or_else(|| UNKNOWN.to_string())),
    }
}

/// Functions that say by themselves why memory was shared, and whether the kernel
/// made a pool larger there, which it keeps for the next user. What lies above
/// them in the stack is no name: a worker that runs for nobody in particular, or
/// a system call.
const SAY_WHY: [(&str, &str, bool); 4] = [
    ("swiotlb_dyn_alloc", "the I/O bounce pool grew", true),
    ("atomic_pool_expand", "a DMA pool grew", true),
    ("atomic_pool_work_fn", "a DMA pool grew", true),
    (
        "system_heap_allocate",
        "a program asked for it through /dev/dma_heap",
        false,
    ),
];

fn reason_of(function: &str) -> Option<&'static (&'static str, &'static str, bool)> {
    SAY_WHY.iter().find(|(name, ..)| *name == function)
}

pub(crate) fn says_why(function: &str) -> Option<&'static str> {
    reason_of(function).map(|(_, why, _)| *why)
}

pub(crate) fn grows_a_pool(function: &str) -> bool {
    reason_of(function).is_some_and(|(.., grew)| *grew)
}

/// A kernel function's name, without offset or address.
pub(crate) fn plain_function(name: &str) -> bool {
    plain(name, MAX_FUNCTION, b"_.") && !name.starts_with(|c: char| c == '.' || c.is_ascii_digit())
}

/// A kernel module's name.
pub(crate) fn plain_module(name: &str) -> bool {
    plain(name, MAX_MODULE, b"_-") && !name.starts_with("0x")
}

/// Pages shared before the recording, or never, by the code that gave them back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnedBefore {
    pub caller: Sharer,
    pub calls: u64,
    pub pages: u64,
    /// Pages whose return failed and that never came back.
    pub failed_pages: u64,
    /// Entry and exit of the return that began first, and of the one that ended
    /// last.
    pub first: Option<(u64, u64)>,
    pub last: Option<(u64, u64)>,
}

impl ReturnedBefore {
    fn validate(&self) -> Result<(), ValidationError> {
        let came = self.pages > 0;
        if (!came && self.failed_pages == 0)
            || [self.calls > 0, self.first.is_some(), self.last.is_some()] != [came; 3]
        {
            return Err(bad("incoherent returns"));
        }
        // Each of the calls gave back a page at least.
        if self.calls > self.pages || (self.calls == 1 && self.first != self.last) {
            return Err(bad("the number of returns does not fit"));
        }
        if let (Some(first), Some(last)) = (self.first, self.last)
            && (first.0 > first.1 || last.0 > last.1 || first.0 > last.0 || first.1 > last.1)
        {
            return Err(bad("returns out of order"));
        }
        self.caller.validate()
    }
}

impl Sharing {
    /// Check that the section is coherent.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let known = if self.complete {
            self.reason == COMPLETE
        } else {
            INCOMPLETE_REASONS.contains(&self.reason.as_str())
        };
        if !known {
            return Err(bad("unknown reason"));
        }
        if self.ranges.len() > MAX_SHARED_RANGES {
            return Err(bad("too many ranges"));
        }
        let (mut shared, mut returned) = (0u64, 0u64);
        for (i, range) in self.ranges.iter().enumerate() {
            if range.range_id != format!("r-{}", i + 1) {
                return Err(bad("unknown range id"));
            }
            range.validate()?;
            let sum = |a: u64, b| a.checked_add(b).ok_or_else(|| bad("page overflow"));
            shared = sum(shared, range.pages)?;
            returned = sum(returned, range.returned_pages)?;
        }
        // Only a cut list may leave pages out.
        let cut = self.ranges.len() == MAX_SHARED_RANGES && !self.complete;
        let fits = |sum: u64, total: u64| sum == total || (cut && sum < total);
        if !fits(shared, self.shared_pages)
            || !fits(returned, self.returned_pages)
            || self.returned_pages > self.shared_pages
        {
            return Err(bad("ranges do not add up"));
        }
        if self.returned_before.len() > MAX_SHARED_RANGES {
            return Err(bad("too many callers"));
        }
        let (mut pages, mut failed) = (0u64, 0u64);
        let mut callers = BTreeSet::new();
        for group in &self.returned_before {
            group.validate()?;
            let who = &group.caller;
            if !callers.insert((&who.function, &who.module, &who.reason)) {
                return Err(bad("one caller twice"));
            }
            pages = pages
                .checked_add(group.pages)
                .ok_or_else(|| bad("page overflow"))?;
            failed = failed
                .checked_add(group.failed_pages)
                .ok_or_else(|| bad("page overflow"))?;
        }
        if (pages, failed) != (self.returned_unseen_pages, self.failed_unseen_pages) {
            return Err(bad("returns do not add up"));
        }
        let coherent = match (self.crosscheck.as_str(), self.crosscheck_pages) {
            ("agrees", Some(0)) => self.crosscheck_reason == COMPARED,
            ("differs", Some(pages)) => pages != 0 && self.crosscheck_reason == COMPARED,
            ("unknown", None) => CROSSCHECK_REASONS.contains(&self.crosscheck_reason.as_str()),
            _ => false,
        };
        if !coherent {
            return Err(bad("incoherent cross-check"));
        }
        Ok(())
    }
}

impl SharedRange {
    fn validate(&self) -> Result<(), ValidationError> {
        let left = self
            .pages
            .checked_sub(self.returned_pages)
            .ok_or_else(|| bad("more pages returned than shared"))?;
        if self.pages == 0 || self.failed_pages > left {
            return Err(bad("invalid page count"));
        }
        if self.opened.0 > self.opened.1 {
            return Err(bad("invalid interval"));
        }
        match self.last_return {
            Some((entry, exit)) if entry > exit || exit < self.opened.1 => {
                return Err(bad("invalid interval"));
            }
            last if last.is_some() != (self.returned_pages > 0) => {
                return Err(bad("return without pages"));
            }
            _ => {}
        }
        self.sharer.validate()
    }
}

impl Sharer {
    /// A sharer without a name, and why.
    pub(crate) fn unnamed(reason: &str) -> Self {
        Self {
            function: UNKNOWN.to_string(),
            module: None,
            module_loaded_at_end: None,
            reason: reason.to_string(),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), ValidationError> {
        let module = self.module.as_deref().is_none_or(plain_module);
        if !plain_function(&self.function) || !module {
            return Err(bad("name is not plain"));
        }
        let known = if self.reason == NAMED {
            self.function != UNKNOWN
        } else {
            UNNAMED_REASONS.contains(&self.reason.as_str())
        };
        if !known {
            return Err(bad("unknown reason for a name"));
        }
        if self.module.is_none() && self.module_loaded_at_end.is_some() {
            return Err(bad("module state without module"));
        }
        Ok(())
    }
}

/// Read one object: `each` reads the value of the key with that index.
/// Every key exactly once.
pub(crate) fn parse_object(
    scan: &mut Scanner,
    field: &'static str,
    keys: &[&str],
    mut each: impl FnMut(&mut Scanner, usize) -> Result<(), ValidationError>,
) -> Result<(), ValidationError> {
    scan.skip_ws();
    scan.begin_object(field)?;
    let mut seen = vec![false; keys.len()];
    if !object_is_empty(scan, field)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(field)?;
            expect_colon(scan, field)?;
            let index = keys
                .iter()
                .position(|k| *k == key)
                .ok_or_else(|| scan.unknown_field(field))?;
            if std::mem::replace(&mut seen[index], true) {
                return Err(ValidationError::new(field, "duplicate field"));
            }
            scan.skip_ws();
            each(scan, index)?;
            if !object_next(scan, field)? {
                break;
            }
        }
    }
    scan.end_object(field)?;
    if seen.contains(&false) {
        return Err(ValidationError::new(field, "missing field"));
    }
    Ok(())
}

/// Read null as `None`, anything else with `read`.
pub(crate) fn parse_optional<T>(
    scan: &mut Scanner,
    field: &'static str,
    read: impl FnOnce(&mut Scanner) -> Result<T, ValidationError>,
) -> Result<Option<T>, ValidationError> {
    if scan.peek(field)? == b'n' {
        scan.parse_null(field)?;
        return Ok(None);
    }
    read(scan).map(Some)
}

fn parse_interval(scan: &mut Scanner) -> Result<(u64, u64), ValidationError> {
    let mut out = (0, 0);
    parse_object(scan, FIELD, &["entry_ns", "exit_ns"], |scan, index| {
        if index == 1 {
            out.1 = parse_u64_field(scan, FIELD)?;
        } else if let Some(entry) =
            parse_optional(scan, FIELD, |scan| parse_u64_field(scan, FIELD))?
        {
            if entry == 0 {
                return Err(bad("unknown entry is null"));
            }
            out.0 = entry;
        }
        Ok(())
    })?;
    Ok(out)
}

/// A signed count is a canonical decimal string, like the unsigned ones.
fn parse_signed(scan: &mut Scanner) -> Result<i64, ValidationError> {
    let text = scan.parse_string(FIELD)?;
    text.parse::<i64>()
        .ok()
        .filter(|value| value.to_string() == text)
        .ok_or_else(|| bad("invalid signed count"))
}

fn parse_sharer(scan: &mut Scanner) -> Result<Sharer, ValidationError> {
    let mut out = Sharer::unnamed("");
    let keys = ["function", "module", "module_loaded_at_end", "reason"];
    parse_object(scan, FIELD, &keys, |scan, index| {
        match index {
            0 => out.function = parse_function(scan, FIELD)?,
            1 => out.module = parse_optional(scan, FIELD, |scan| scan.parse_string(FIELD))?,
            2 => {
                out.module_loaded_at_end =
                    parse_optional(scan, FIELD, |scan| scan.parse_bool(FIELD))?
            }
            _ => out.reason = scan.parse_string(FIELD)?,
        }
        Ok(())
    })?;
    Ok(out)
}

fn parse_range(scan: &mut Scanner) -> Result<SharedRange, ValidationError> {
    let mut out = SharedRange {
        range_id: String::new(),
        pages: 0,
        returned_pages: 0,
        failed_pages: 0,
        opened: (0, 0),
        last_return: None,
        sharer: Sharer::unnamed(""),
    };
    let keys = [
        "range_id",
        "pages",
        "returned_pages",
        "failed_pages",
        "opened",
        "last_return",
        "sharer",
    ];
    parse_object(scan, FIELD, &keys, |scan, index| {
        match index {
            0 => out.range_id = scan.parse_string(FIELD)?,
            1 => out.pages = parse_u64_field(scan, FIELD)?,
            2 => out.returned_pages = parse_u64_field(scan, FIELD)?,
            3 => out.failed_pages = parse_u64_field(scan, FIELD)?,
            4 => out.opened = parse_interval(scan)?,
            5 => out.last_return = parse_optional(scan, FIELD, parse_interval)?,
            _ => out.sharer = parse_sharer(scan)?,
        }
        Ok(())
    })?;
    Ok(out)
}

/// A list of at most [`MAX_SHARED_RANGES`] items.
fn parse_list<T>(
    scan: &mut Scanner,
    too_many: &str,
    item: impl Fn(&mut Scanner) -> Result<T, ValidationError>,
) -> Result<Vec<T>, ValidationError> {
    let mut out = Vec::new();
    scan.begin_array(FIELD)?;
    if !array_is_empty(scan, FIELD)? {
        loop {
            out.push(item(scan)?);
            if out.len() > MAX_SHARED_RANGES {
                return Err(bad(too_many));
            }
            if !array_next(scan, FIELD)? {
                break;
            }
        }
    }
    scan.end_array(FIELD)?;
    Ok(out)
}

fn parse_returned(scan: &mut Scanner) -> Result<ReturnedBefore, ValidationError> {
    let mut out = ReturnedBefore {
        caller: Sharer::unnamed(""),
        calls: 0,
        pages: 0,
        failed_pages: 0,
        first: None,
        last: None,
    };
    let keys = ["caller", "calls", "pages", "failed_pages", "first", "last"];
    parse_object(scan, FIELD, &keys, |scan, index| {
        match index {
            0 => out.caller = parse_sharer(scan)?,
            1 => out.calls = parse_u64_field(scan, FIELD)?,
            2 => out.pages = parse_u64_field(scan, FIELD)?,
            3 => out.failed_pages = parse_u64_field(scan, FIELD)?,
            4 => out.first = parse_optional(scan, FIELD, parse_interval)?,
            _ => out.last = parse_optional(scan, FIELD, parse_interval)?,
        }
        Ok(())
    })?;
    Ok(out)
}

/// Read and check one section.
pub(crate) fn parse_sharing(scan: &mut Scanner) -> Result<Sharing, ValidationError> {
    let mut out = Sharing {
        complete: false,
        reason: String::new(),
        ranges: Vec::new(),
        shared_pages: 0,
        returned_pages: 0,
        returned_unseen_pages: 0,
        failed_unseen_pages: 0,
        returned_before: Vec::new(),
        crosscheck: String::new(),
        crosscheck_reason: String::new(),
        crosscheck_pages: None,
    };
    let keys = [
        "complete",
        "reason",
        "ranges",
        "returned_before",
        "shared_pages",
        "returned_pages",
        "returned_unseen_pages",
        "failed_unseen_pages",
        "crosscheck",
        "crosscheck_reason",
        "crosscheck_pages",
    ];
    parse_object(scan, FIELD, &keys, |scan, index| {
        match index {
            0 => out.complete = scan.parse_bool(FIELD)?,
            1 => out.reason = scan.parse_string(FIELD)?,
            2 => out.ranges = parse_list(scan, "too many ranges", parse_range)?,
            3 => out.returned_before = parse_list(scan, "too many callers", parse_returned)?,
            4 => out.shared_pages = parse_u64_field(scan, FIELD)?,
            5 => out.returned_pages = parse_u64_field(scan, FIELD)?,
            6 => out.returned_unseen_pages = parse_u64_field(scan, FIELD)?,
            7 => out.failed_unseen_pages = parse_u64_field(scan, FIELD)?,
            8 => out.crosscheck = scan.parse_string(FIELD)?,
            9 => out.crosscheck_reason = scan.parse_string(FIELD)?,
            _ => out.crosscheck_pages = parse_optional(scan, FIELD, parse_signed)?,
        }
        Ok(())
    })?;
    out.validate()?;
    Ok(out)
}

#[cfg(test)]
impl Sharing {
    /// Four pages shared and two returned, then three of which one was tried.
    pub(crate) fn example() -> Self {
        Self {
            complete: true,
            reason: COMPLETE.to_string(),
            ranges: vec![
                SharedRange {
                    range_id: "r-1".to_string(),
                    pages: 4,
                    returned_pages: 2,
                    failed_pages: 0,
                    opened: (1100, 1200),
                    last_return: Some((1300, 1400)),
                    sharer: Sharer::unnamed("stack-not-read"),
                },
                SharedRange {
                    range_id: "r-2".to_string(),
                    pages: 3,
                    returned_pages: 0,
                    failed_pages: 1,
                    opened: (1500, 1600),
                    last_return: None,
                    sharer: Sharer {
                        function: "example_alloc".to_string(),
                        module: Some("example".to_string()),
                        module_loaded_at_end: Some(false),
                        reason: "named".to_string(),
                    },
                },
            ],
            shared_pages: 7,
            returned_pages: 2,
            returned_unseen_pages: 5,
            failed_unseen_pages: 2,
            returned_before: vec![ReturnedBefore {
                caller: Sharer::unnamed("stack-not-read"),
                calls: 2,
                pages: 5,
                failed_pages: 2,
                first: Some((1300, 1400)),
                last: Some((1300, 1400)),
            }],
            crosscheck: "differs".to_string(),
            crosscheck_reason: COMPARED.to_string(),
            crosscheck_pages: Some(-3),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incoherent_sections_refuse() {
        Sharing::example().validate().expect("coherent");
        type Edit = fn(&mut Sharing);
        let edits: [(&str, Edit); 43] = [
            ("complete with a reason", |s| {
                s.reason = "records-lost".into()
            }),
            ("incomplete without one", |s| s.complete = false),
            ("free reason", |s| {
                s.complete = false;
                s.reason = "page 0x47".into();
            }),
            ("sum of shares", |s| s.shared_pages = 8),
            ("sum of returns", |s| s.returned_pages = 1),
            ("range id", |s| s.ranges[1].range_id = "r-3".into()),
            ("no pages", |s| s.ranges[0].pages = 0),
            ("more returned than shared", |s| {
                s.ranges[0].returned_pages = 5
            }),
            ("more failed than left", |s| s.ranges[1].failed_pages = 4),
            ("share ends before it starts", |s| {
                s.ranges[0].opened = (2, 1)
            }),
            ("return before the share", |s| {
                s.ranges[0].last_return = Some((1, 2))
            }),
            ("return without a time", |s| s.ranges[0].last_return = None),
            ("time without a return", |s| {
                s.ranges[1].last_return = Some((1700, 1800))
            }),
            ("sum of old pages", |s| s.returned_unseen_pages = 6),
            ("sum of old pages that failed", |s| {
                s.failed_unseen_pages = 3
            }),
            ("old pages without a caller", |s| s.returned_before.clear()),
            ("a caller of nothing", |s| {
                s.returned_before.push(ReturnedBefore {
                    caller: Sharer::unnamed("stack-not-kept"),
                    calls: 0,
                    pages: 0,
                    failed_pages: 0,
                    first: None,
                    last: None,
                })
            }),
            ("old pages without a first call", |s| {
                s.returned_before[0].first = None
            }),
            ("old pages without a last call", |s| {
                s.returned_before[0].last = None
            }),
            ("old pages of no call", |s| s.returned_before[0].calls = 0),
            ("more calls than pages", |s| {
                s.returned_before[0].calls = s.returned_before[0].pages + 1
            }),
            ("one call at two times", |s| {
                s.returned_before[0].calls = 1;
                s.returned_before[0].first = Some((1, 2));
            }),
            ("a first call that began after the last", |s| {
                let last = s.returned_before[0].last.expect("last");
                s.returned_before[0].first = Some((last.0 + 1, last.1));
            }),
            ("times and calls without old pages", |s| {
                s.returned_unseen_pages = 0;
                s.returned_before[0].pages = 0;
            }),
            ("last call before the first", |s| {
                s.returned_before[0].last = Some((1200, 1399))
            }),
            ("old call ends before it starts", |s| {
                s.returned_before[0].last = Some((1500, 1450))
            }),
            ("one caller twice", |s| {
                let mut again = s.returned_before[0].clone();
                (again.calls, again.pages, again.failed_pages) = (0, 0, 1);
                (again.first, again.last) = (None, None);
                s.failed_unseen_pages += 1;
                s.returned_before.push(again);
            }),
            ("address as a caller", |s| {
                s.returned_before[0].caller = Sharer {
                    function: "ffffffff81000000".into(),
                    ..Sharer::unnamed(NAMED)
                }
            }),
            ("too many callers", |s| {
                for i in 0..MAX_SHARED_RANGES {
                    let mut more = s.returned_before[0].clone();
                    (more.calls, more.pages, more.failed_pages) = (0, 0, 1);
                    (more.first, more.last) = (None, None);
                    (more.caller.function, more.caller.reason) = (format!("f{i}"), NAMED.into());
                    s.returned_before.push(more);
                    s.failed_unseen_pages += 1;
                }
            }),
            ("agrees with a number", |s| s.crosscheck = "agrees".into()),
            ("differs by zero", |s| s.crosscheck_pages = Some(0)),
            ("unknown with a number", |s| s.crosscheck = "unknown".into()),
            ("free crosscheck reason", |s| {
                s.crosscheck_reason = "why".into()
            }),
            ("offset in a name", |s| {
                s.ranges[1].sharer.function = "f+0x10".into()
            }),
            ("address as a name", |s| {
                s.ranges[1].sharer.function = "ffffffff81000000".into()
            }),
            ("path as a module", |s| {
                s.ranges[1].sharer.module = Some("/lib/a".into())
            }),
            ("state of no module", |s| s.ranges[1].sharer.module = None),
            ("module with a dot", |s| {
                s.ranges[1].sharer.module = Some("a.b".into())
            }),
            ("function with a dash", |s| {
                s.ranges[1].sharer.function = "a-b".into()
            }),
            ("function too long", |s| {
                s.ranges[1].sharer.function = "f".repeat(129)
            }),
            ("module too long", |s| {
                s.ranges[1].sharer.module = Some("m".repeat(65))
            }),
            ("free reason for a name", |s| {
                s.ranges[1].sharer.reason = "why".into()
            }),
            ("named without a name", |s| {
                s.ranges[1].sharer.function = UNKNOWN.into()
            }),
        ];
        for (what, edit) in edits {
            let mut bad = Sharing::example();
            edit(&mut bad);
            assert!(bad.validate().is_err(), "{what}");
        }
    }

    #[test]
    fn the_schema_lists_the_same_reasons() {
        let section = |text: &'static str| {
            let start = text
                .find("\"sharing\": {\n      \"type\"")
                .expect("defined");
            &text[start..]
        };
        let new = section(include_str!("../../schemas/session-v0.7.schema.json"));
        let list = |key: &str, first: &str, rest: &[&str]| {
            let words: Vec<_> = std::iter::once(&first)
                .chain(rest)
                .map(|word| format!("            \"{word}\""))
                .collect();
            format!(
                "\"{key}\": {{\n          \"enum\": [\n{}\n          ]",
                words.join(",\n")
            )
        };
        assert!(new.contains(&list("reason", COMPLETE, &INCOMPLETE_REASONS)));
        assert!(new.contains(&list("crosscheck_reason", COMPARED, &CROSSCHECK_REASONS)));
        assert!(new.contains(&list("reason", NAMED, &UNNAMED_REASONS)));
        // As `plain_function` and `plain_module`: no digits of an address.
        for name in [
            r#""^(?![0-9A-Fa-f]{8,}$)[A-Za-z_][A-Za-z0-9_.]*$""#,
            r#""^(?!0x)(?![0-9A-Fa-f]{8,}$)[A-Za-z0-9_-]+$""#,
        ] {
            assert_eq!(new.matches(name).count(), 1, "{name}");
        }
    }

    #[test]
    fn parser_refuses_what_the_encoder_never_writes() {
        let good = r#"{"complete":false,"reason":"records-lost","ranges":[],"returned_before":[],"shared_pages":"0","returned_pages":"0","returned_unseen_pages":"0","failed_unseen_pages":"0","crosscheck":"unknown","crosscheck_reason":"records-lost","crosscheck_pages":null}"#;
        let parse = |text: &str| parse_sharing(&mut Scanner::new(text.as_bytes()));
        assert!(!parse(good).expect("parses").complete);
        for (from, to) in [
            (r#""ranges":[],"#, ""),
            (r#""ranges":[]"#, r#""ranges":[],"start_page":"7""#),
            (r#""ranges":[]"#, r#""ranges":[],"ranges":[]"#),
            (r#""returned_before":[],"#, ""),
            (r#""shared_pages":"0""#, r#""shared_pages":0"#),
            (r#""shared_pages":"0""#, r#""shared_pages":"-1""#),
            (r#""crosscheck_pages":null"#, r#""crosscheck_pages":"+0""#),
            (r#""crosscheck_pages":null"#, r#""crosscheck_pages":"-0""#),
        ] {
            let bad = good.replace(from, to);
            assert_ne!(bad, good);
            assert!(parse(&bad).is_err(), "{bad}");
        }
    }
}
