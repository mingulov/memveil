// SPDX-License-Identifier: GPL-3.0-or-later
//! Memory the guest shared with the host while recording, and what it took
//! back. Counts and times only: page numbers stay in the recorder's memory.

use super::validate::ValidationError;

/// Most ranges one capture keeps.
pub const MAX_SHARED_RANGES: usize = 4096;
/// Longest function or module name kept.
const MAX_NAME: usize = 512;
/// `reason` of a section without gaps.
pub const COMPLETE: &str = "complete";
/// Why a section cannot say what was not given back.
pub const INCOMPLETE_REASONS: [&str; 10] = [
    "table-full",
    "records-lost",
    "call-start-unknown",
    "call-at-the-window-edge",
    "page-count-invalid",
    "overlapping-operations",
    "share-failed",
    "other-mapping",
    "direct-map-unknown",
    "too-many-ranges",
];
/// `crosscheck_reason` when both sides were compared.
pub const COMPARED: &str = "compared";
/// Why the calls and the page tables were not compared.
pub const CROSSCHECK_REASONS: [&str; 14] = [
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
    /// Pages returned whose share was not seen: shared before the recording.
    pub returned_unseen_pages: u64,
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
    /// Entry and exit of the call; entry 0 is unknown.
    pub opened: (u64, u64),
    /// Entry and exit of the last return, of any part.
    pub last_return: Option<(u64, u64)>,
    /// Who shared it.
    pub sharer: Option<Sharer>,
}

/// Where a share was called from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sharer {
    /// Plain name, or `unknown`.
    pub function: String,
    /// First module in the stack.
    pub module: Option<String>,
    /// Whether that module was still loaded at the end.
    pub module_loaded_at_end: Option<bool>,
    /// `named`, or why not.
    pub reason: String,
}

fn bad(what: &str) -> ValidationError {
    ValidationError::new(FIELD, what)
}

/// A name without offset, address or path.
fn plain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.starts_with("0x")
        && (name.len() < 8 || !name.bytes().all(|b| b.is_ascii_hexdigit()))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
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
        match &self.sharer {
            Some(sharer) => sharer.validate(),
            None => Ok(()),
        }
    }
}

impl Sharer {
    fn validate(&self) -> Result<(), ValidationError> {
        let module = self.module.as_deref().is_none_or(plain);
        if !plain(&self.function) || !module || !plain(&self.reason) {
            return Err(bad("name is not plain"));
        }
        if self.module.is_none() && self.module_loaded_at_end.is_some() {
            return Err(bad("module state without module"));
        }
        Ok(())
    }
}
