// SPDX-License-Identifier: GPL-3.0-or-later
//! Live egress-controls resamples: allowlisted files to reader text.
//!
//! The producer is pure over read outcomes: it classifies
//! swap, dump, hibernation, and module state once per
//! resample tick and builds the fixture-shaped snapshot
//! the reviewed reader validates. Raw content never
//! leaves this module: swap sources reduce to backing
//! shapes plus grammatical basenames, sysfs words reduce
//! to closed modes, and dropped rows count as loss.
//! File access itself lives with the caller, which
//! passes outcomes (present/denied/absent/failed)
//! through; the mapping from outcome to residual lives
//! here, next to the expected-set rule it implements.
//!
//! Ticks count whole elapsed seconds since the open
//! sample at a one-second resample cadence. Denied
//! reads keep access-denied samples (observed unknowns,
//! never loss); failed or malformed reads skip their
//! control for the tick, and the scan derives one
//! authoritative gap per live control per break from
//! the scheduled ticks plus per-control read outcomes
//! (a successfully read idle swap tick covers its tick,
//! never a gap). Rows past the per-tick swap cap hold
//! out as bounded.
//! Channel, nic, and device controls have no approved
//! live source on ordinary Linux and emit nothing: the
//! row grades partial with the design-gap residual, and
//! their absence is documented, never a zeroed claim.

use crate::analysis::exposure_context::{
    Context, ContextFact, FIXTURE_FORMAT, SOURCE_ID, project_fact, read_context,
};
use crate::capture::mapping_scan::{CoverageCtx, SourceRead};
use crate::capture::swap_activity;
use crate::model::exposure::{
    BaselineSample, ChannelQuality, CoverageSource, ExposureFact, Quality, WINDOW_CLOCK_DOMAIN,
};
use crate::model::session::MAX_SAMPLE_COUNTS;
use crate::platform::reader::{E_ABSENT, E_DENIED, EvidenceReader, read_evidence};

/// Resample cadence in nanoseconds: one tick per second.
pub const RESAMPLE_INTERVAL_NS: u64 = 1_000_000_000;
/// Ticks per resample interval: ticks count whole elapsed
/// seconds, so the reader flags every missed second.
pub const INTERVAL_TICKS: u64 = 1;
/// Swap rows classified per tick; extras hold out bounded.
pub const MAX_SWAP_ENTRIES: usize = 64;
/// Samples per tick: three singleton controls plus the
/// swap row cap.
pub const MAX_TICK_SAMPLES: usize = 67;
/// Samples held per capture: equal to the reader's
/// whole-read bound, so a capped collection can never
/// build a snapshot the reader refuses.
pub const MAX_CONTEXT_SAMPLES: usize = 4096;
/// Fixed counters on the context resample count sample
/// beside gap boundaries: four per-control fact counts,
/// usable facts, gap intervals, gap ticks, plus up to
/// four per-control missing-source counters, empty swap reads, and swap page counters.
pub const CONTEXT_FIXED_COUNTERS: usize = 12 + swap_activity::MAX_SAMPLE_COUNTS;
/// Most gap spans the resample may persist: every span
/// needs its from/to boundary counters within the
/// session replay bound, so the collector stops bounded
/// before crossing it and the scan refuses past it.
pub const MAX_CONTEXT_GAPS: usize = (MAX_SAMPLE_COUNTS - CONTEXT_FIXED_COUNTERS) / 2;
/// Most new gap spans one tick record can add: one per
/// live control. The collector keeps this many spans of
/// reserve for the close tick.
pub const MAX_NEW_GAPS_PER_TICK: usize = LIVE_CONTROLS.len();

/// `/proc/swaps` read cap (preflight precedent).
const SWAPS_CAP: usize = 65_536;
/// Sysfs single-word read cap (preflight precedent).
const WORD_CAP: usize = 4096;
/// Longest single `/proc/swaps` line parsed (preflight
/// precedent); longer lines fail the read closed.
const MAX_SWAP_LINE: usize = 512;
/// Longest swap source path parsed (preflight
/// precedent); longer sources fail the read closed.
const MAX_SOURCE_LEN: usize = 256;
/// Carried names refused above this byte length
/// (reader token bound, duplicated like the grammar).
const MAX_LABEL_LEN: usize = 64;

/// One parsed `/proc/swaps` row: the source path plus
/// whether it resolves to a live node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SwapRow {
    /// Source path exactly as listed.
    pub source: String,
    /// True when the source resolves (existence only);
    /// always false for deleted rows.
    pub exists: bool,
    /// True when the listing marks the entry `(deleted)`.
    pub deleted: bool,
}

/// Inputs for one resample tick: the swap rows plus one
/// read outcome per sysfs word file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextInputs {
    /// Parsed `/proc/swaps` rows with existence.
    pub swaps: SourceRead<Vec<SwapRow>>,
    /// `/sys/kernel/kexec_crash_loaded` text.
    pub crash_loaded: SourceRead<String>,
    /// `/sys/kernel/kexec_crash_size` text.
    pub crash_size: SourceRead<String>,
    /// `/proc/sys/kernel/kexec_load_disabled` text.
    pub kexec_disabled: SourceRead<String>,
    /// `/sys/power/state` text.
    pub power_state: SourceRead<String>,
    /// `/sys/power/disk` text.
    pub power_disk: SourceRead<String>,
    /// `/proc/sys/kernel/modules_disabled` text.
    pub modules_disabled: SourceRead<String>,
    /// `/sys/module/module/parameters/sig_enforce` text.
    pub sig_enforce: SourceRead<String>,
}

/// One classified sample: control state for one tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltSample {
    /// Session-unique handle, `{control}-{tick}-{ordinal}`.
    pub sample_id: String,
    /// Whole elapsed seconds since the open sample.
    pub tick: u64,
    /// Control this sample reports.
    pub control: &'static str,
    /// Native result: 0 observed, -13 denied, -22
    /// unsupported.
    pub native: i64,
    /// Detail entries in catalog key order.
    pub detail: Vec<(String, String)>,
}

/// One tick classification: samples plus accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickOutcome {
    /// Samples built, in emission order.
    pub samples: Vec<BuiltSample>,
    /// Controls skipped (failed or malformed reads).
    pub skipped: u64,
    /// Skipped controls by name, in emission order.
    pub skipped_controls: Vec<&'static str>,
    /// Controls whose source path is absent in this view.
    /// Absence alone does not establish kernel support.
    pub missing_controls: Vec<&'static str>,
    /// Swap rows held out past the per-tick cap.
    pub dropped: u64,
    /// True when the per-tick cap held rows out.
    pub bounded: bool,
}

/// One recorded tick: the classification plus its
/// monotonic read stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TickRecord {
    /// Whole elapsed seconds since the open sample.
    pub tick: u64,
    /// Monotonic read time in nanoseconds.
    pub ts_ns: u64,
    /// Kernel-view vmstat swap counters, absent when unread or unparseable.
    pub swap_pages: Option<swap_activity::Pages>,
    /// Samples built, in emission order.
    pub samples: Vec<BuiltSample>,
    /// Controls skipped (failed or malformed reads).
    pub skipped: u64,
    /// Skipped controls by name, in emission order.
    pub skipped_controls: Vec<&'static str>,
    /// Controls whose source path is absent in this view.
    /// Absence alone does not establish kernel support.
    pub missing_controls: Vec<&'static str>,
    /// Swap rows held out past the per-tick cap.
    pub dropped: u64,
    /// True when the per-tick cap held rows out.
    pub bounded: bool,
}

/// Controls with a live ordinary source, in emission
/// order. Gap derivation walks exactly this set: the
/// sourceless controls never read, so they never span
/// resample gaps.
pub const LIVE_CONTROLS: &[&str] = &["swap", "dump", "hibernation", "module"];

/// One authoritative resample gap: consecutive
/// scheduled ticks with no observation for one live
/// control, bounded by covered ticks on both sides.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResampleGap {
    /// Live control this gap spans.
    pub control: &'static str,
    /// Last covered tick before the gap.
    pub from_tick: u64,
    /// First covered tick after the gap.
    pub to_tick: u64,
}

impl ResampleGap {
    /// Missed ticks inside the span (the span less one
    /// unit interval).
    pub fn missed(&self) -> u64 {
        self.to_tick
            .saturating_sub(self.from_tick)
            .saturating_sub(INTERVAL_TICKS)
    }
}

/// One resample collection: parsed context plus accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextScan {
    /// Candidate records attempted across all ticks.
    pub visited: u64,
    /// Facts emitted.
    pub returned: u64,
    /// Skipped, dropped, and refused records (loss).
    pub refused: u64,
    /// True when a cap held records out.
    pub bounded: bool,
    /// Status over the expected set.
    pub status: &'static str,
    /// First-failure residual, or the design-gap
    /// residual when clean.
    pub residual: &'static str,
    /// (swap, dump, hibernation, module) fact counts.
    pub counts: (u64, u64, u64, u64),
    /// Successful empty swap table observations, counted separately from swap rows.
    pub swap_empty_ticks: u64,
    /// Optional aggregate swap activity from adjacent, monotonic read pairs.
    pub swap_activity: swap_activity::Activity,
    /// Number of ticks with an absent source for each live control.
    pub missing_counts: [u64; 4],
    /// Facts with an observed (usable) control value;
    /// denied and unsupported facts observe unknowns,
    /// and so do observed singletons whose mode stays
    /// unknown.
    pub usable: u64,
    /// Explicit gap spans across the resample series.
    pub gap_intervals: u64,
    /// Resample ticks with no observation across those spans.
    pub gap_ticks: u64,
    /// Authoritative gaps: one span per live control
    /// per break, with boundaries.
    pub gaps: Vec<ResampleGap>,
    /// Parsed context: facts plus the reader's own
    /// fact-span view; authoritative gaps above derive from scheduled
    /// ticks and per-control read outcomes instead.
    pub context: Context,
    /// Tick to monotonic stamp, in record order.
    pub tick_ts: Vec<(u64, u64)>,
}

/// Token grammar for carried names: a leading lowercase
/// letter, then lowercase letters, digits, hyphens, and
/// underscores, bounded length. Duplicated from the
/// reader (which stays the authority and refuses anything
/// this check would miss); the producer sanitizes by
/// omission so a hostile label drops its name, never its
/// sample.
fn is_token(text: &str) -> bool {
    let mut bytes = text.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_lowercase() => {}
        _ => return false,
    }
    text.len() <= MAX_LABEL_LEN
        && bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-' || byte == b'_'
        })
}

/// Address shapes that never become names even inside a
/// grammatical token: `0x…`/`0X…` hex runs, `%p`
/// handles, and `pfn =` markers. Duplicated from the
/// reader, which stays the authority.
fn is_address_like(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.windows(3).any(|window| {
        window[0] == b'0'
            && (window[1] == b'x' || window[1] == b'X')
            && window[2].is_ascii_hexdigit()
    }) {
        return true;
    }
    if text.contains("%p") {
        return true;
    }
    let mut rest = text;
    while let Some(at) = rest.find("pfn") {
        let after = &rest[at + 3..];
        let trimmed = after.trim_start_matches([' ', '\t', '\n', '\r', '\x0C', '\x0B']);
        if trimmed.starts_with('=') {
            return true;
        }
        rest = &rest[at + 3..];
    }
    false
}

/// Sanitize one swap basename: the name when grammatical
/// and address-free, else nothing (the sample keeps its
/// backing and path state either way).
fn sanitize_name(source: &str) -> Option<String> {
    let base = source.rsplit('/').next().unwrap_or("");
    if base.is_empty() {
        return None;
    }
    if !is_token(base) || is_address_like(base) {
        return None;
    }
    Some(base.to_string())
}

/// Trimmed single word of sysfs-style text, or `None`.
///
/// ASCII whitespace trims off both ends; anything left
/// must be one short token with no interior blank or
/// NUL. Raw values never persist: callers match exact
/// words and numbers only.
fn word_of(text: &str) -> Option<String> {
    let trimmed = text.trim_matches(|mark: char| mark.is_ascii_whitespace());
    if trimmed.is_empty() || trimmed.len() > MAX_LABEL_LEN {
        return None;
    }
    if !trimmed
        .bytes()
        .all(|byte| !byte.is_ascii_whitespace() && byte != 0)
    {
        return None;
    }
    Some(trimmed.to_string())
}

/// One decimal sysfs number, or `None` when the word is
/// absent or malformed.
fn number_of(text: &str) -> Option<u64> {
    word_of(text)?.parse::<u64>().ok()
}

/// First bracketed method token (`[platform]`), or `None`
/// when no bracket pair closes. The token itself never
/// enters a sample (only the mode derived from it), so
/// unknown future methods stay usable unknowns.
fn bracketed(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'[' {
            i += 1;
            continue;
        }
        let mut j = i + 1;
        while j < bytes.len() && bytes[j] != b']' {
            j += 1;
        }
        if j < bytes.len() {
            if let Ok(token) = std::str::from_utf8(&bytes[i + 1..j])
                && !token.is_empty()
            {
                return Some(token.to_string());
            }
            i = j + 1;
        } else {
            i += 1;
        }
    }
    None
}

/// One singleton classification: observed detail,
/// denied, missing from the view, or skipped for the tick.
enum Class {
    Observed(Vec<(String, String)>),
    Denied,
    Missing,
    Skip,
}

/// Emit one singleton sample (or skip the control).
fn emit(out: &mut TickOutcome, tick: u64, ordinal: &mut u64, control: &'static str, class: Class) {
    match class {
        Class::Observed(detail) => {
            out.samples.push(BuiltSample {
                sample_id: format!("{control}-{tick}-{ordinal}"),
                tick,
                control,
                native: 0,
                detail,
            });
            *ordinal += 1;
        }
        Class::Denied => {
            out.samples.push(BuiltSample {
                sample_id: format!("{control}-{tick}-{ordinal}"),
                tick,
                control,
                native: -13,
                detail: Vec::new(),
            });
            *ordinal += 1;
        }
        Class::Missing => {
            out.skipped_controls.push(control);
            out.missing_controls.push(control);
        }
        Class::Skip => {
            out.skipped += 1;
            out.skipped_controls.push(control);
        }
    }
}

fn is_denied<T>(read: &SourceRead<T>) -> bool {
    matches!(read, SourceRead::Denied)
}

fn is_failed<T>(read: &SourceRead<T>) -> bool {
    matches!(read, SourceRead::Failed | SourceRead::Capped)
}

fn as_present(read: &SourceRead<String>) -> Option<&str> {
    match read {
        SourceRead::Present(text) => Some(text),
        _ => None,
    }
}

/// Classify the dump control: idle or locked-down reads
/// strict, an armed and unlocked image reads permissive.
/// A denied file denies the control; an absent image
/// file is missing from the view; failed or malformed
/// reads skip the tick. The reservation size corroborates
/// an armed image only (an armed image with no
/// reservation is contradictory); an absent size file
/// skips corroboration, and an absent lock file leaves
/// an armed image unknown.
fn dump_class(inputs: &ContextInputs) -> Class {
    if is_denied(&inputs.crash_loaded)
        || is_denied(&inputs.crash_size)
        || is_denied(&inputs.kexec_disabled)
    {
        return Class::Denied;
    }
    if inputs.crash_loaded == SourceRead::Absent {
        return Class::Missing;
    }
    if is_failed(&inputs.crash_loaded)
        || is_failed(&inputs.crash_size)
        || is_failed(&inputs.kexec_disabled)
    {
        return Class::Skip;
    }
    let Some(loaded_text) = as_present(&inputs.crash_loaded) else {
        return Class::Skip;
    };
    let Some(loaded) = number_of(loaded_text) else {
        return Class::Skip;
    };
    let size = match &inputs.crash_size {
        SourceRead::Present(text) => match number_of(text) {
            Some(size) => Some(size),
            None => return Class::Skip,
        },
        SourceRead::Absent => None,
        _ => return Class::Skip,
    };
    if loaded != 0 && size == Some(0) {
        return Class::Skip;
    }
    let disabled = match &inputs.kexec_disabled {
        SourceRead::Present(text) => match number_of(text) {
            Some(disabled) => Some(disabled),
            None => return Class::Skip,
        },
        SourceRead::Absent => None,
        _ => return Class::Skip,
    };
    let mode = if loaded == 0 {
        "strict"
    } else if disabled == Some(0) {
        "permissive"
    } else if disabled.is_some() {
        "strict"
    } else {
        "unknown"
    };
    Class::Observed(vec![("mode".to_string(), mode.to_string())])
}

/// Classify the hibernation control: permissive only
/// when the state names the exact `disk` word and the
/// selected bracketed method can sleep. A denied file
/// denies the control; an absent file means no such
/// source in this view; failed or malformed reads skip the tick.
/// Unknown future methods stay unknown, never refused.
fn hibernation_class(inputs: &ContextInputs) -> Class {
    if is_denied(&inputs.power_state) || is_denied(&inputs.power_disk) {
        return Class::Denied;
    }
    if inputs.power_state == SourceRead::Absent || inputs.power_disk == SourceRead::Absent {
        return Class::Missing;
    }
    if is_failed(&inputs.power_state) || is_failed(&inputs.power_disk) {
        return Class::Skip;
    }
    let (Some(state_text), Some(disk_text)) = (
        as_present(&inputs.power_state),
        as_present(&inputs.power_disk),
    ) else {
        return Class::Skip;
    };
    let words: Vec<&str> = state_text.split_whitespace().collect();
    if words.is_empty() {
        return Class::Skip;
    }
    let has_disk = words.contains(&"disk");
    let Some(method) = bracketed(disk_text) else {
        return Class::Skip;
    };
    let mode = if !has_disk || method == "disabled" {
        "strict"
    } else if ["platform", "shutdown", "reboot", "suspend", "test_resume"]
        .contains(&method.as_str())
    {
        "permissive"
    } else {
        "unknown"
    };
    Class::Observed(vec![("mode".to_string(), mode.to_string())])
}

/// Classify the module control: loading locked or
/// signatures enforced reads strict; open loading
/// without enforcement reads permissive. A denied file
/// denies the control; both files absent means no
/// module-control source in this view; failed or malformed reads
/// skip the tick. Half-observed controls stay unknown:
/// open loading with unobserved enforcement (and the
/// reverse) proves neither posture.
fn module_class(inputs: &ContextInputs) -> Class {
    if is_denied(&inputs.modules_disabled) || is_denied(&inputs.sig_enforce) {
        return Class::Denied;
    }
    if inputs.modules_disabled == SourceRead::Absent && inputs.sig_enforce == SourceRead::Absent {
        return Class::Missing;
    }
    if is_failed(&inputs.modules_disabled) || is_failed(&inputs.sig_enforce) {
        return Class::Skip;
    }
    let disabled = match &inputs.modules_disabled {
        SourceRead::Present(text) => match number_of(text) {
            Some(disabled) => Some(disabled),
            None => return Class::Skip,
        },
        SourceRead::Absent => None,
        _ => return Class::Skip,
    };
    let sig = match &inputs.sig_enforce {
        SourceRead::Present(text) => match word_of(text) {
            Some(word) => Some(word),
            None => return Class::Skip,
        },
        SourceRead::Absent => None,
        _ => return Class::Skip,
    };
    let enforced = match sig.as_deref() {
        None => None,
        Some("Y" | "y" | "1") => Some(true),
        Some("N" | "n" | "0") => Some(false),
        Some(_) => return Class::Skip,
    };
    let locked = disabled.is_some_and(|level| level != 0);
    let mode = if locked || enforced == Some(true) {
        "strict"
    } else if disabled == Some(0) && enforced == Some(false) {
        "permissive"
    } else {
        "unknown"
    };
    Class::Observed(vec![("mode".to_string(), mode.to_string())])
}

/// Backing shape for one swap source: zram devices by
/// prefix, device nodes as partitions, everything else
/// as files.
fn swap_backing(source: &str) -> &'static str {
    if source.starts_with("/dev/zram") {
        "zram"
    } else if source.starts_with("/dev/") {
        "partition"
    } else {
        "file"
    }
}

/// Classify one resample tick over read outcomes.
///
/// Swap rows become one observed sample each (backing
/// by source shape, path state by existence, name by
/// grammatical basename; encryption is never minted:
/// topology below a source stays unobserved); deleted
/// rows stay unresolved with no carried name, since the
/// listed object is stale. A successfully read zero-row swap table
/// emits an empty-inventory point; it is not an inferred no-swap state.
/// Denied controls emit denied samples, absent
/// facilities emit unsupported samples, and failed or
/// malformed reads skip their control so the reader
/// spans an explicit interval gap. Samples emit in
/// control order (swap rows, dump, hibernation,
/// module) with per-tick ordinals.
pub fn classify_tick(inputs: &ContextInputs, tick: u64) -> TickOutcome {
    let mut out = TickOutcome {
        samples: Vec::new(),
        skipped: 0,
        skipped_controls: Vec::new(),
        missing_controls: Vec::new(),
        dropped: 0,
        bounded: false,
    };
    let mut ordinal = 0u64;
    match &inputs.swaps {
        SourceRead::Present(rows) => {
            for (index, row) in rows.iter().enumerate() {
                if index >= MAX_SWAP_ENTRIES {
                    out.dropped += (rows.len() - index) as u64;
                    out.bounded = true;
                    break;
                }
                // A deleted row never resolves and carries
                // no name: the listed object is stale, and a
                // same-path replacement is a different object.
                let resolved = row.exists && !row.deleted;
                let mut detail = vec![
                    ("backing".to_string(), swap_backing(&row.source).to_string()),
                    (
                        "path_state".to_string(),
                        if resolved { "resolved" } else { "unresolved" }.to_string(),
                    ),
                ];
                if !row.deleted
                    && let Some(name) = sanitize_name(&row.source)
                {
                    detail.push(("name".to_string(), name));
                }
                out.samples.push(BuiltSample {
                    sample_id: format!("swap-{tick}-{ordinal}"),
                    tick,
                    control: "swap",
                    native: 0,
                    detail,
                });
                ordinal += 1;
            }
        }
        SourceRead::Denied => emit(&mut out, tick, &mut ordinal, "swap", Class::Denied),
        SourceRead::Absent => emit(&mut out, tick, &mut ordinal, "swap", Class::Missing),
        SourceRead::Failed | SourceRead::Capped => {
            out.skipped += 1;
            out.skipped_controls.push("swap");
        }
    }
    emit(&mut out, tick, &mut ordinal, "dump", dump_class(inputs));
    emit(
        &mut out,
        tick,
        &mut ordinal,
        "hibernation",
        hibernation_class(inputs),
    );
    emit(&mut out, tick, &mut ordinal, "module", module_class(inputs));
    // Preserve the established singleton ordinals when the swap table is
    // empty. This positive observation adds no filename or topology detail.
    if matches!(&inputs.swaps, SourceRead::Present(rows) if rows.is_empty()) {
        out.samples.push(BuiltSample {
            sample_id: format!("swap-{tick}-{ordinal}"),
            tick,
            control: "swap",
            native: 0,
            detail: vec![("inventory".to_string(), "empty".to_string())],
        });
    }
    out
}

/// Read one sysfs word file through the evidence
/// reader, mapping failures to tick outcomes.
fn read_word(reader: &EvidenceReader, path: &str) -> SourceRead<String> {
    match read_evidence(reader, path, WORD_CAP) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => SourceRead::Present(text),
            Err(_) => SourceRead::Failed,
        },
        Err(err) if err.code == E_DENIED => SourceRead::Denied,
        Err(err) if err.code == E_ABSENT => SourceRead::Absent,
        Err(_) => SourceRead::Failed,
    }
}

/// Parse `/proc/swaps` text into rows with existence.
///
/// The header must name the full column set
/// (`Filename`, `Type`, `Size`, `Used`, `Priority`: a
/// bare `Filename` lead is a foreign table); blank
/// lines are tolerated, and every other line must
/// carry a full table row (source, closed type,
/// numeric size, used, and priority) with used at most
/// size (a row claiming more used than sized is
/// contradictory). A `(deleted)` marker anywhere past
/// the source flags the stale entry and drops out
/// before shape validation. Malformed rows, overlong
/// lines, overlong sources, and NUL bytes fail the
/// whole read closed rather than parsing a hostile
/// table: a garbled table is unknown, never partially
/// judged. Existence stats each live source for node
/// presence only (no content is read); deleted sources
/// never resolve, since a same-path replacement is a
/// different object. Sources come from the kernel
/// listing, never from user input.
fn parse_swaps(reader: &EvidenceReader, text: &str) -> SourceRead<Vec<SwapRow>> {
    let mut lines = text.lines();
    match lines.next() {
        Some(header) => {
            let columns: Vec<&str> = header.split_whitespace().collect();
            if columns != ["Filename", "Type", "Size", "Used", "Priority"] {
                return SourceRead::Failed;
            }
        }
        None => return SourceRead::Failed,
    }
    let mut rows = Vec::new();
    for line in lines {
        if line.len() > MAX_SWAP_LINE {
            return SourceRead::Failed;
        }
        if line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(source) = fields.first().copied() else {
            continue;
        };
        if source.len() > MAX_SOURCE_LEN || source.contains('\0') {
            return SourceRead::Failed;
        }
        let rest = &fields[1..];
        let deleted = rest.contains(&"(deleted)");
        let shaped: Vec<&str> = rest
            .iter()
            .filter(|field| **field != "(deleted)")
            .copied()
            .collect();
        if shaped.len() != 4 {
            return SourceRead::Failed;
        }
        if shaped[0] != "partition" && shaped[0] != "file" {
            return SourceRead::Failed;
        }
        let (Some(size), Some(used)) =
            (shaped[1].parse::<u64>().ok(), shaped[2].parse::<u64>().ok())
        else {
            return SourceRead::Failed;
        };
        if used > size {
            return SourceRead::Failed;
        }
        if shaped[3].parse::<i64>().is_err() {
            return SourceRead::Failed;
        }
        let exists = !deleted && crate::platform::reader::exists_f_ok(reader, source);
        rows.push(SwapRow {
            source: source.to_string(),
            exists,
            deleted,
        });
    }
    SourceRead::Present(rows)
}

/// Sample only the two ordinary Linux page counters from the kernel view.
pub fn read_swap_pages(reader: &EvidenceReader) -> Option<swap_activity::Pages> {
    let raw = read_evidence(reader, "/proc/vmstat", swap_activity::MAX_VMSTAT_BYTES).ok()?;
    swap_activity::parse_swap_pages(&raw)
}

/// Read the eight context sources through one evidence
/// reader, mapping failures to tick outcomes. Swap text
/// parses to rows here so classification stays pure;
/// every other file reads as raw text for the word
/// parsers. Live reads follow links like the framework;
/// fixture reads stay contained.
pub fn read_inputs(reader: &EvidenceReader) -> ContextInputs {
    let swaps = match read_evidence(reader, "/proc/swaps", SWAPS_CAP) {
        Ok(bytes) => match String::from_utf8(bytes) {
            Ok(text) => parse_swaps(reader, &text),
            Err(_) => SourceRead::Failed,
        },
        Err(err) if err.code == E_DENIED => SourceRead::Denied,
        Err(err) if err.code == E_ABSENT => SourceRead::Absent,
        Err(_) => SourceRead::Failed,
    };
    ContextInputs {
        swaps,
        crash_loaded: read_word(reader, "/sys/kernel/kexec_crash_loaded"),
        crash_size: read_word(reader, "/sys/kernel/kexec_crash_size"),
        kexec_disabled: read_word(reader, "/proc/sys/kernel/kexec_load_disabled"),
        power_state: read_word(reader, "/sys/power/state"),
        power_disk: read_word(reader, "/sys/power/disk"),
        modules_disabled: read_word(reader, "/proc/sys/kernel/modules_disabled"),
        sig_enforce: read_word(reader, "/sys/module/module/parameters/sig_enforce"),
    }
}

fn escape_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Render recorded ticks as the fixture-shaped snapshot
/// the reader validates: format marker, provenance,
/// capture, source, clock domain, unit resample
/// interval, and samples in record order. Only the
/// capture id varies (escaped; session ids are
/// token-shaped); every emitted value is otherwise
/// fixed-vocabulary or an ordinal.
fn render_snapshot(records: &[TickRecord], capture_id: &str) -> String {
    let mut out = String::new();
    out.push_str("{\"format\":\"");
    out.push_str(FIXTURE_FORMAT);
    out.push_str("\",\"provenance\":\"Live egress resample; samples classified per tick, never interpolated.\",\"capture_id\":\"");
    out.push_str(&escape_json(capture_id));
    out.push_str("\",\"source_id\":\"");
    out.push_str(SOURCE_ID);
    out.push_str("\",\"clock_domain\":\"");
    out.push_str(WINDOW_CLOCK_DOMAIN);
    out.push_str("\",\"resample\":{\"interval_ticks\":");
    out.push_str(&INTERVAL_TICKS.to_string());
    out.push_str("},\"samples\":[");
    let mut first_sample = true;
    for record in records {
        for sample in &record.samples {
            if !first_sample {
                out.push(',');
            }
            first_sample = false;
            out.push_str("{\"sample_id\":\"");
            out.push_str(&escape_json(&sample.sample_id));
            out.push_str("\",\"tick\":");
            out.push_str(&sample.tick.to_string());
            out.push_str(",\"control\":\"");
            out.push_str(sample.control);
            out.push_str("\",\"native_result\":");
            out.push_str(&sample.native.to_string());
            out.push_str(",\"detail\":{");
            let mut first_detail = true;
            for (key, value) in &sample.detail {
                if !first_detail {
                    out.push(',');
                }
                first_detail = false;
                out.push('"');
                out.push_str(&escape_json(key));
                out.push_str("\":\"");
                out.push_str(&escape_json(value));
                out.push('"');
            }
            out.push_str("}}");
        }
    }
    out.push_str("]}");
    out
}

/// Derive authoritative resample gaps from scheduled
/// ticks plus per-control read outcomes.
///
/// A tick covers a control when the tick sampled it
/// (observed, denied, and unsupported samples all observe, including a
/// successful empty swap table). Skipped ticks and ticks the schedule
/// never fired cover nothing. Each live control keeps
/// its own covered series: consecutive covered ticks
/// wider than the unit interval apart span one gap.
/// Spans without both bounds (a skipped head or tail)
/// stay refused loss, never spans. Output runs in
/// live-control order, then tick order.
pub fn derive_gaps(records: &[TickRecord]) -> Vec<ResampleGap> {
    let mut gaps = Vec::new();
    for control in LIVE_CONTROLS {
        let mut covered: Vec<u64> = Vec::new();
        for record in records {
            let sampled = record
                .samples
                .iter()
                .any(|sample| sample.control == *control);
            if sampled {
                covered.push(record.tick);
            }
        }
        covered.sort();
        covered.dedup();
        for pair in covered.windows(2) {
            if pair[1].saturating_sub(pair[0]) > INTERVAL_TICKS {
                gaps.push(ResampleGap {
                    control,
                    from_tick: pair[0],
                    to_tick: pair[1],
                });
            }
        }
    }
    gaps
}

/// True when a fact observes a usable control value
/// for the mint tally: denied and unsupported facts
/// observe unknowns, and so does an observed singleton
/// whose mode stays unknown (an armed image with no
/// lock read, a future hibernation method, a
/// half-observed module control). Observed swap facts
/// always carry a decided backing and path state, so
/// they count. A positively empty inventory alone is not a pre-existing
/// usable-control witness for the mint gate. Unknown controls never count.
fn fact_is_usable(fact: &ContextFact) -> bool {
    if fact.status != "observed" {
        return false;
    }
    match fact.control.as_str() {
        "swap" => !fact.swap_inventory_empty,
        "dump" | "hibernation" | "module" | "nic" | "device" => {
            !matches!(fact.mode.as_deref(), None | Some("unknown"))
        }
        "channel" => !matches!(fact.channel.as_deref(), None | Some("unknown")),
        _ => false,
    }
}

/// Run one resample collection over recorded ticks plus
/// the capture id for the snapshot envelope.
///
/// The built snapshot always parses: every emitted
/// value is fixed-vocabulary or an ordinal, and only
/// the capture id varies (escaped; session ids are
/// token-shaped). A read error fails the collection
/// closed instead of panicking the record path.
/// Accounting is saturating: tick counts ride real
/// elapsed time and cannot overflow, but a hostile
/// caller slice still must not trap.
pub fn scan_ticks(
    records: &[TickRecord],
    capture_id: &str,
    outer_bounded: bool,
) -> Result<ContextScan, String> {
    let mut visited: u64 = 0;
    let mut refused: u64 = 0;
    let mut bounded = outer_bounded;
    let mut tick_ts = Vec::with_capacity(records.len());
    let mut missing_counts = [0u64; 4];
    for record in records {
        for (index, control) in LIVE_CONTROLS.iter().enumerate() {
            if record.missing_controls.contains(control) {
                missing_counts[index] = missing_counts[index].saturating_add(1);
            }
        }
        visited = visited
            .saturating_add(record.samples.len() as u64)
            .saturating_add(record.skipped)
            .saturating_add(record.missing_controls.len() as u64)
            .saturating_add(record.dropped);
        refused = refused
            .saturating_add(record.skipped)
            .saturating_add(record.dropped);
        bounded |= record.bounded;
        tick_ts.push((record.tick, record.ts_ns));
    }
    let text = render_snapshot(records, capture_id);
    let context = read_context(&text).map_err(|err| err.to_string())?;
    refused = refused.saturating_add(context.refused_samples as u64);
    let mut counts = (0u64, 0u64, 0u64, 0u64);
    let mut swap_empty_ticks = 0u64;
    for fact in &context.facts {
        match fact.control.as_str() {
            "swap" if fact.swap_inventory_empty => swap_empty_ticks += 1,
            "swap" => counts.0 += 1,
            "dump" => counts.1 += 1,
            "hibernation" => counts.2 += 1,
            "module" => counts.3 += 1,
            _ => {}
        }
    }
    // Three controls have no live source, so the row
    // never reads available: clean scans carry the
    // design-gap residual, and any skipped, dropped, or
    // refused record quarantines.
    let residual = if refused > 0 {
        "quarantined"
    } else {
        "no-safe-source"
    };
    // Gap accounting persists on the count sample (the
    // authoritative vector below, never the reader's
    // fact spans): per-control spans plus the missed
    // ticks inside them. Missed, skipped-interior, and
    // cap-stopped ticks all span this way; a skipped
    // tail with no following covered tick counts in
    // refused loss instead of a span.
    let gaps = derive_gaps(records);
    // Reserve only counters actually emitted by this scan.
    // The collector uses the more conservative constant to
    // leave room for missing sources on a later close tick.
    let sampled_swap = records
        .iter()
        .map(|record| swap_activity::Read {
            tick: record.tick,
            time_ns: record.ts_ns,
            pages: record.swap_pages,
        })
        .collect::<Vec<_>>();
    let swap_activity = swap_activity::summarize(&sampled_swap);
    let actual_fixed = 7
        + swap_activity.counters().count()
        + usize::from(swap_empty_ticks > 0)
        + missing_counts.iter().filter(|count| **count > 0).count();
    let replay_gaps = (MAX_SAMPLE_COUNTS - actual_fixed) / 2;
    if gaps.len() > replay_gaps {
        return Err(format!(
            "gap spans {} exceed the replay bound {}",
            gaps.len(),
            replay_gaps
        ));
    }
    let gap_intervals = gaps.len() as u64;
    let mut gap_ticks: u64 = 0;
    for gap in &gaps {
        gap_ticks = gap_ticks.saturating_add(gap.missed());
    }
    let usable = context
        .facts
        .iter()
        .filter(|fact| fact_is_usable(fact))
        .count() as u64;
    Ok(ContextScan {
        visited,
        returned: context.facts.len() as u64,
        refused,
        bounded,
        status: "partial",
        residual,
        counts,
        swap_empty_ticks,
        swap_activity,
        missing_counts,
        usable,
        gap_intervals,
        gap_ticks,
        gaps,
        context,
        tick_ts,
    })
}

/// Project context facts to exposure facts, keying
/// stamps by tick.
///
/// Each fact's tick keys exactly one monotonic read stamp. Missing and
/// ambiguous ticks refuse instead of silently attaching a different interval.
pub fn project_facts(scan: &ContextScan) -> Result<Vec<ExposureFact>, String> {
    let mut stamps = scan.tick_ts.clone();
    stamps.sort_unstable_by_key(|(tick, _)| *tick);
    if let Some(pair) = stamps.windows(2).find(|p| p[0].0 == p[1].0) {
        return Err(format!("ambiguous tick stamp at {}", pair[0].0));
    }
    let mut facts = Vec::with_capacity(scan.context.facts.len());
    for entry in &scan.context.facts {
        let i = stamps
            .binary_search_by_key(&entry.tick, |(tick, _)| *tick)
            .map_err(|_| format!("tick {} has no recorded stamp", entry.tick))?;
        facts.push(project_fact(entry, stamps[i].1));
    }
    Ok(facts)
}

fn context_channel(status: &str, loss: Option<u64>) -> ChannelQuality {
    ChannelQuality {
        status: status.to_string(),
        loss,
    }
}

/// Build the egress coverage row plus count sample.
///
/// Detail grades complete exactly on an available row;
/// the design gap keeps every resample partial, so
/// detail and aggregate grade partial with the exact
/// refused-record loss. Live-control classes always
/// list (measured zeros stay, idle and observed alike);
/// sourceless controls omit, never zeroed. Gap spans
/// and missed ticks always list beside the fact
/// classes, so a missed tick persists as explicit
/// interval accounting even with zero counted loss,
/// and every span persists its control plus its
/// from/to boundary ticks (`gap-{control}-{index}-from`
/// and `-to`, per-control indexes in tick order), so
/// replay locates each interval and its affected
/// control from the session alone. The usable count
/// carries the observed (usable) facts for the mint
/// gate; denied, unsupported, and unknown-mode facts
/// observe unknowns. The terminal still copies the
/// session terminal, never better than proved.
pub fn build_coverage(scan: &ContextScan, ctx: &CoverageCtx) -> (CoverageSource, BaselineSample) {
    let graded = if scan.status == "available" {
        "complete_for_scope"
    } else {
        "partial"
    };
    let quality: Quality = [
        context_channel(graded, Some(scan.refused)),
        context_channel(graded, Some(scan.refused)),
        context_channel("complete_for_scope", None),
        context_channel("complete_for_scope", None),
        context_channel(&ctx.terminal_status, ctx.terminal_loss),
    ];
    let coverage = CoverageSource {
        source_id: SOURCE_ID.to_string(),
        capability: "exposure-context".to_string(),
        profile_id: ctx.profile_id.clone(),
        subject_id: "guest-configuration".to_string(),
        platform_cell: ctx.cell.clone(),
        address_namespace: "not_applicable".to_string(),
        phase: "observed".to_string(),
        status: scan.status.to_string(),
        reason: scan.residual.to_string(),
        window_start_ns: ctx.start_ns,
        window_end_ns: ctx.end_ns,
        quality: quality.clone(),
    };
    let (swap, dump, hibernation, module) = scan.counts;
    let mut counts = vec![
        ("swap-facts".to_string(), swap),
        ("dump-facts".to_string(), dump),
        ("hibernation-facts".to_string(), hibernation),
        ("module-facts".to_string(), module),
        ("usable-facts".to_string(), scan.usable),
        ("gap-intervals".to_string(), scan.gap_intervals),
        ("gap-ticks".to_string(), scan.gap_ticks),
    ];
    counts.extend(
        scan.swap_activity
            .counters()
            .map(|(key, value)| (key.to_string(), value)),
    );
    if scan.swap_empty_ticks > 0 {
        counts.push(("swap-empty-ticks".to_string(), scan.swap_empty_ticks));
    }
    for (index, control) in LIVE_CONTROLS.iter().enumerate() {
        if scan.missing_counts[index] > 0 {
            counts.push((
                format!("missing-{control}-ticks"),
                scan.missing_counts[index],
            ));
        }
    }
    for control in LIVE_CONTROLS {
        for (index, gap) in scan
            .gaps
            .iter()
            .filter(|gap| gap.control == *control)
            .enumerate()
        {
            counts.push((format!("gap-{control}-{index}-from"), gap.from_tick));
            counts.push((format!("gap-{control}-{index}-to"), gap.to_tick));
        }
    }
    let sample = BaselineSample {
        sample_id: "context-resample-count".to_string(),
        source_id: SOURCE_ID.to_string(),
        start_time: ctx.start_ns,
        end_time: ctx.end_ns,
        scope: "guest-view".to_string(),
        counts,
        units: "count".to_string(),
        visited: scan.visited,
        returned: scan.returned,
        bounded: scan.bounded,
        atomicity: "interval".to_string(),
        quality,
    };
    (coverage, sample)
}

/// Build the coverage row plus count sample when the
/// resample itself failed (no parsed context).
///
/// Mirrors the mapping unavailable row: unknown classes
/// are omitted from counts (never zeroed), detail and
/// aggregate grade partial with unmeasured loss, and
/// the terminal still copies the session terminal.
/// `visited` names the seven fixed count classes the
/// resample would have filled (per-gap boundary
/// counters list dynamically beside them); `returned`
/// is zero.
pub fn build_unavailable_coverage(
    residual: &str,
    ctx: &CoverageCtx,
) -> (CoverageSource, BaselineSample) {
    let quality: Quality = [
        context_channel("partial", None),
        context_channel("partial", None),
        context_channel("complete_for_scope", None),
        context_channel("complete_for_scope", None),
        context_channel(&ctx.terminal_status, ctx.terminal_loss),
    ];
    let coverage = CoverageSource {
        source_id: SOURCE_ID.to_string(),
        capability: "exposure-context".to_string(),
        profile_id: ctx.profile_id.clone(),
        subject_id: "guest-configuration".to_string(),
        platform_cell: ctx.cell.clone(),
        address_namespace: "not_applicable".to_string(),
        phase: "observed".to_string(),
        status: "unavailable".to_string(),
        reason: residual.to_string(),
        window_start_ns: ctx.start_ns,
        window_end_ns: ctx.end_ns,
        quality: quality.clone(),
    };
    let sample = BaselineSample {
        sample_id: "context-resample-count".to_string(),
        source_id: SOURCE_ID.to_string(),
        start_time: ctx.start_ns,
        end_time: ctx.end_ns,
        scope: "guest-view".to_string(),
        counts: Vec::new(),
        units: "count".to_string(),
        // swap-facts, dump-facts, hibernation-facts,
        // module-facts, usable-facts, gap-intervals,
        // gap-ticks: the fixed taxonomy the resample
        // fills.
        visited: 7,
        returned: 0,
        bounded: false,
        atomicity: "interval".to_string(),
        quality,
    };
    (coverage, sample)
}

/// Stored close-time resample: the scan plus its read
/// span, projected facts, and emission state.
///
/// A `None` scan means the resample itself failed
/// (reader or snapshot refused, or no tick observed);
/// emission state gates assembly so failed or unwritten
/// scans never claim persisted evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextStored {
    /// Scan result; `None` when the resample failed.
    pub scan: Option<ContextScan>,
    /// Read span start.
    pub start_ns: u64,
    /// Read span end.
    pub end_ns: u64,
    /// Projected facts in emission order.
    pub facts: Vec<ExposureFact>,
    /// True once the facts persisted (vacuously when empty).
    pub emitted: bool,
    /// Failure residual when `scan` is `None`
    /// (quarantined: the self-built snapshot, the tick
    /// projection, or the tick series broke); mirrors
    /// the scan residual otherwise.
    pub residual: String,
}
