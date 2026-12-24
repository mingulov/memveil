// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline exposure comparison over two persisted captures.
//!
//! [`compare_captures`] checks one per-metric compatibility
//! predicate and only then computes an exact unit-safe delta.
//! Incompatible metrics carry a typed reason and no numeric
//! delta; compatible metrics with an unknown or overflowing
//! value stay compatible with a null delta plus a reason.
//! Comparable unaffected metrics keep their own rows, so one
//! refused metric never hides the rest.
//!
//! The input carries no journal channel by construction: the
//! comparator only sees finalized metric values, so incomplete
//! journal events can never be netted into baseline state.
//! Captures admitted under different semantic profiles
//! refuse on every metric; profile equality is a check,
//! not a caller precondition. Malformed captures refuse
//! the whole comparison with [`InputRefusal`] before any
//! row runs, so there is never a repaired or guessed row.

use super::first_run::cipher_was_read;
use super::shared_total::is_finished;
use crate::capture::direct_map::TRAVERSAL_SOURCE_ID;
use crate::model::exposure::{BaselineSample, UNITS, UNVERIFIED_CELL};
use std::collections::BTreeMap;

/// One observed metric inside a persisted capture.
///
/// `value` is `None` exactly when the metric is unknown; then
/// `value_reason` names why with a non-blank reason free of
/// control characters. Unknown is never zero, and a blank
/// reason explains nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Metric {
    pub metric_id: String,
    pub value: Option<u64>,
    pub value_reason: Option<String>,
    pub unit: String,
    pub scope: String,
    pub source_id: String,
    pub census_derived: bool,
}

/// One side of a comparison: persisted capture identity plus
/// the metric values to compare.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    pub evidence_id: String,
    pub profile_id: String,
    pub workload: String,
    pub epoch: u64,
    pub platform_cell: String,
    pub source_meanings: BTreeMap<String, String>,
    pub window_start: u64,
    pub window_end: u64,
    pub clock_domain: String,
    pub census_bounded: bool,
    pub metrics: Vec<Metric>,
}

/// Per-comparison quality across the five channels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Quality {
    pub detail: String,
    pub aggregate: String,
    pub identity: String,
    pub baseline: String,
    pub terminal: String,
}

impl Quality {
    /// Quality for a fully determined comparison row.
    pub fn complete() -> Self {
        Self::level("complete", "complete")
    }

    /// Quality for a compatible row with a null delta: no
    /// channel claims completeness for unknown data.
    fn unknown() -> Self {
        Self::level("unknown", "unknown")
    }

    /// Quality for a refused row: the comparison never ran.
    fn refused() -> Self {
        Self::level("refused", "refused")
    }

    /// Quality for a row whose metric is missing on one
    /// side: identity is unknown, the rest refused.
    fn unavailable() -> Self {
        Self::level("refused", "unknown")
    }

    fn level(other: &str, identity: &str) -> Self {
        Self {
            detail: other.to_string(),
            aggregate: other.to_string(),
            identity: identity.to_string(),
            baseline: other.to_string(),
            terminal: other.to_string(),
        }
    }
}

/// Whole-input refusal: the captures cannot be compared
/// at all, so no rows are produced. Callers map this to a
/// rejected-input exit with no repaired or guessed result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InputRefusal {
    pub reason: String,
}

/// One compared metric: compatibility verdict plus, only for
/// compatible metrics, an exact delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Comparison {
    pub metric_id: String,
    pub compatibility: String,
    pub reason: String,
    pub left_evidence: String,
    pub right_evidence: String,
    pub delta: Option<i64>,
    pub delta_reason: Option<String>,
    pub unit: String,
    pub scope: String,
    pub quality: Quality,
}

fn refused(
    metric_id: &str,
    compatibility: &str,
    reason: &str,
    left: &Capture,
    right: &Capture,
    unit: &str,
    scope: &str,
) -> Comparison {
    let quality = if compatibility == "unavailable" {
        Quality::unavailable()
    } else {
        Quality::refused()
    };
    Comparison {
        metric_id: metric_id.to_string(),
        compatibility: compatibility.to_string(),
        reason: reason.to_string(),
        left_evidence: left.evidence_id.clone(),
        right_evidence: right.evidence_id.clone(),
        delta: None,
        delta_reason: None,
        unit: unit.to_string(),
        scope: scope.to_string(),
        quality,
    }
}

fn find_metric<'m>(capture: &'m Capture, id: &str) -> Option<&'m Metric> {
    capture.metrics.iter().find(|m| m.metric_id == id)
}

/// Compare every metric unioned from both captures.
///
/// Both captures validate first: the left capture, then the
/// right, each for a repeated metric id, a backward window,
/// value/reason pairing, source meaning content, then clock
/// content. Blank means empty or ASCII-whitespace-only, and
/// a control character means U+0000-U+001F or U+007F-U+009F;
/// both definitions are shared verbatim with the Python
/// oracle. A blank string counts as missing where its content
/// is interpreted, so a blank reason refuses as
/// `invalid-value` while a blank source meaning or clock
/// refuses its row as unknown. A unit outside the frozen
/// vocabulary (`bytes`, `count`, `unknown`) — a blank unit
/// included — likewise refuses its row as `unit-unknown`
/// with no delta and records the result unit as
/// `unknown`. A one-sided metric keeps reason
/// `metric-missing` but records `unknown` when its
/// present-side unit falls outside the vocabulary.
/// A non-blank string with a control
/// character is malformed input: meanings refuse as
/// `invalid-meaning`, clocks as `invalid-clock`, reasons as
/// `invalid-value`. An invalid input refuses the whole
/// comparison with [`InputRefusal`] and no rows.
///
/// Row order is stable: left-capture order first, then metrics
/// seen only on the right. The first failing compatibility
/// check names the reason, in this order: metric presence,
/// unit availability, unit, scope, legacy input, epoch,
/// device binding, profile, workload availability, workload,
/// per-side source, source meaning availability, source
/// meaning, clock availability, clock domain, window,
/// census completeness, then value availability for the
/// delta itself. Workload availability refuses a blank
/// workload on either side (two blanks never agree), and
/// the window check fires only on an empty window on
/// either side: endpoint, duration, and overlap equality
/// are no longer required, because the explicit frame
/// (workload, epoch, profile, clock, source meaning, and
/// device binding) carries comparability instead.
pub fn compare_captures(left: &Capture, right: &Capture) -> Result<Vec<Comparison>, InputRefusal> {
    validate_capture(left)?;
    validate_capture(right)?;
    let mut ids: Vec<&str> = Vec::new();
    for metric in left.metrics.iter().chain(right.metrics.iter()) {
        if !ids.contains(&metric.metric_id.as_str()) {
            ids.push(metric.metric_id.as_str());
        }
    }
    Ok(ids
        .into_iter()
        .map(|id| compare_metric(left, right, id))
        .collect())
}

fn refuse_input(reason: &str) -> InputRefusal {
    InputRefusal {
        reason: reason.to_string(),
    }
}

/// A meaning-carrying string counts as missing when it is
/// empty or every character is ASCII whitespace: space, tab,
/// line feed, carriage return, vertical tab or form feed.
/// This definition is shared verbatim with the Python oracle
/// so both sides always agree.
fn is_blank(value: &str) -> bool {
    value.is_empty()
        || value
            .chars()
            .all(|c| matches!(c, ' ' | '\t' | '\n' | '\r' | '\x0b' | '\x0c'))
}

/// A string carries a control character when any codepoint is
/// U+0000-U+001F or U+007F-U+009F. This definition is shared
/// verbatim with the Python oracle. ASCII whitespace overlaps
/// this range, so callers check blankness first: a blank
/// string is missing, never malformed.
fn has_control(value: &str) -> bool {
    value
        .chars()
        .any(|c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}'))
}

/// True for a frozen catalog unit; anything else (a blank label
/// included) refuses as unknown.
fn is_known_unit(unit: &str) -> bool {
    UNITS.contains(&unit)
}

fn validate_capture(capture: &Capture) -> Result<(), InputRefusal> {
    let mut seen: Vec<&str> = Vec::new();
    for metric in capture.metrics.iter() {
        if seen.contains(&metric.metric_id.as_str()) {
            return Err(refuse_input("duplicate-metric"));
        }
        seen.push(metric.metric_id.as_str());
    }
    if capture.window_start > capture.window_end {
        return Err(refuse_input("invalid-window"));
    }
    for metric in capture.metrics.iter() {
        match (metric.value, metric.value_reason.as_deref()) {
            (Some(_), None) => {}
            (None, Some(reason)) if !is_blank(reason) && !has_control(reason) => {}
            _ => return Err(refuse_input("invalid-value")),
        }
    }
    for meaning in capture.source_meanings.values() {
        if !is_blank(meaning) && has_control(meaning) {
            return Err(refuse_input("invalid-meaning"));
        }
    }
    if !is_blank(&capture.clock_domain) && has_control(&capture.clock_domain) {
        return Err(refuse_input("invalid-clock"));
    }
    Ok(())
}

fn compare_metric(left: &Capture, right: &Capture, metric_id: &str) -> Comparison {
    let left_metric = find_metric(left, metric_id);
    let right_metric = find_metric(right, metric_id);
    let (Some(left_metric), Some(right_metric)) = (left_metric, right_metric) else {
        let shape = left_metric.or(right_metric).expect("union member");
        // The refusal never copies an invalid present-side
        // label: a one-sided metric with a unit outside
        // the frozen vocabulary records the catalog
        // unknown unit. Absence still preempts the
        // unit-unknown check, so the reason stays
        // metric-missing.
        let unit = if is_known_unit(&shape.unit) {
            shape.unit.as_str()
        } else {
            "unknown"
        };
        return refused(
            metric_id,
            "unavailable",
            "metric-missing",
            left,
            right,
            unit,
            &shape.scope,
        );
    };
    if !is_known_unit(&left_metric.unit) || !is_known_unit(&right_metric.unit) {
        // The refusal never copies the invalid input
        // label: the row records the catalog unknown
        // unit so it stays inside the frozen
        // ComparisonResult vocabulary.
        return refused(
            metric_id,
            "incompatible",
            "unit-unknown",
            left,
            right,
            "unknown",
            &left_metric.scope,
        );
    }
    if left_metric.unit != right_metric.unit {
        return refused(
            metric_id,
            "incompatible",
            "unit-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left_metric.scope != right_metric.scope {
        return refused(
            metric_id,
            "incompatible",
            "scope-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left.epoch != right.epoch {
        return refused(
            metric_id,
            "incompatible",
            "epoch-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    // Two unread guest types are not one known platform.
    if left.platform_cell != right.platform_cell || left.platform_cell == UNVERIFIED_CELL {
        return refused(
            metric_id,
            "incompatible",
            "device-binding-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left.profile_id != right.profile_id {
        return refused(
            metric_id,
            "incompatible",
            "profile-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if is_blank(&left.workload) || is_blank(&right.workload) {
        return refused(
            metric_id,
            "incompatible",
            "workload-unknown",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left.workload != right.workload {
        return refused(
            metric_id,
            "incompatible",
            "workload-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left_metric.source_id != right_metric.source_id {
        return refused(
            metric_id,
            "incompatible",
            "source-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    let left_meaning = left
        .source_meanings
        .get(&left_metric.source_id)
        .map(String::as_str);
    let right_meaning = right
        .source_meanings
        .get(&right_metric.source_id)
        .map(String::as_str);
    if left_meaning.is_none_or(is_blank) || right_meaning.is_none_or(is_blank) {
        return refused(
            metric_id,
            "incompatible",
            "source-meaning-unknown",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left_meaning != right_meaning {
        return refused(
            metric_id,
            "incompatible",
            "source-meaning-change",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if is_blank(&left.clock_domain) || is_blank(&right.clock_domain) {
        return refused(
            metric_id,
            "incompatible",
            "clock-unknown",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left.clock_domain != right.clock_domain {
        return refused(
            metric_id,
            "incompatible",
            "clock-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if left.window_start == left.window_end || right.window_start == right.window_end {
        return refused(
            metric_id,
            "incompatible",
            "window-mismatch",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    if (left_metric.census_derived || right_metric.census_derived)
        && (left.census_bounded || right.census_bounded)
    {
        return refused(
            metric_id,
            "incompatible",
            "partial-census",
            left,
            right,
            &left_metric.unit,
            &left_metric.scope,
        );
    }
    let (Some(left_value), Some(right_value)) = (left_metric.value, right_metric.value) else {
        return Comparison {
            metric_id: metric_id.to_string(),
            compatibility: "compatible".to_string(),
            reason: "compatible".to_string(),
            left_evidence: left.evidence_id.clone(),
            right_evidence: right.evidence_id.clone(),
            delta: None,
            delta_reason: Some("value-unknown".to_string()),
            unit: left_metric.unit.clone(),
            scope: left_metric.scope.clone(),
            quality: Quality::unknown(),
        };
    };
    let wide = (right_value as i128) - (left_value as i128);
    let delta = i64::try_from(wide).ok();
    let quality = if delta.is_some() {
        Quality::complete()
    } else {
        Quality::unknown()
    };
    Comparison {
        metric_id: metric_id.to_string(),
        compatibility: "compatible".to_string(),
        reason: "compatible".to_string(),
        left_evidence: left.evidence_id.clone(),
        right_evidence: right.evidence_id.clone(),
        delta,
        delta_reason: if delta.is_some() {
            None
        } else {
            Some("delta-overflow".to_string())
        },
        unit: left_metric.unit.clone(),
        scope: left_metric.scope.clone(),
        quality,
    }
}

/// One baseline sample discovered in a capture: its identity,
/// its known counts, and its projected capture when the side
/// can bear deltas.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSample {
    /// Sample source id.
    pub source_id: String,
    /// Producer sample handle.
    pub sample_id: String,
    /// Known (metric, unit, scope) triples in sample order.
    pub metrics: Vec<(String, String, String)>,
    /// Projected capture: `Some` exactly when the side is
    /// settled, or the sample is a finished
    /// sweep of the page tables, and one coverage row binds the
    /// sample's source.
    pub capture: Option<Capture>,
}

/// Literal counts and context from one independently bound retained sample.
/// They never participate in compatibility, arithmetic, or the exit decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetainedSample {
    pub(crate) values: BTreeMap<String, u64>,
    pub(crate) unit: String,
    pub(crate) scope: String,
    pub(crate) start_offset_ns: u64,
    pub(crate) end_offset_ns: u64,
    pub(crate) source_status: String,
    pub(crate) source_reason: String,
    pub(crate) baseline_quality: String,
    pub(crate) baseline_loss: Option<u64>,
    pub(crate) bounded: bool,
    pub(crate) terminal_settled: bool,
    pub(crate) synthetic: bool,
}

type RetainedSamples = BTreeMap<String, BTreeMap<String, Result<RetainedSample, &'static str>>>;

/// One capture side readied for comparison.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedSide {
    /// Capture session id.
    pub session_id: String,
    /// True if the capture declares synthetic provenance.
    pub(crate) synthetic: bool,
    /// Whether this declaration was bound by the v4 metadata commitment.
    pub(crate) synthetic_committed: bool,
    /// Exact bytes of the session used to derive this comparison.
    pub(crate) session_digest: String,
    /// Event digest verified against those same session bytes.
    pub(crate) event_digest: String,
    /// True when the side is settled: only then does every sample
    /// project a delta-bearing capture.
    pub usable: bool,
    /// Sample identities and any known counts. Empty samples still
    /// compete with other rows bearing the same identity.
    pub samples: Vec<ExtractedSample>,
    readouts: RetainedSamples,
}

impl ExtractedSide {
    /// Lookup never accepts bare ids or assigns the same count to a different sample.
    pub(crate) fn retained_readout(
        &self,
        id: &str,
    ) -> Result<(u64, &RetainedSample), &'static str> {
        let mut parts = id.split('/');
        let (Some(source), Some(sample), Some(metric), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("metric-missing");
        };
        let entry = self
            .readouts
            .get(source)
            .and_then(|samples| samples.get(sample))
            .ok_or("metric-missing")?;
        let readout = entry.as_ref().map_err(|reason| *reason)?;
        let value = readout
            .values
            .get(metric)
            .copied()
            .ok_or("metric-missing")?;
        Ok((value, readout))
    }
}

/// Yield physical lines with their original terminators. Limit each read before
/// allocation, including a one-byte lookahead to distinguish exact EOF from
/// excess input. These are byte budgets; LF, CR and UTF-8 bytes all count.
struct LiteralEventLines<R> {
    reader: R,
    line: Vec<u8>,
    max_line: usize,
    remaining: usize,
}

impl<R: std::io::BufRead> LiteralEventLines<R> {
    fn new(reader: R, max_line: usize, remaining: usize) -> Self {
        Self {
            reader,
            line: Vec::new(),
            max_line,
            remaining,
        }
    }
}

impl<R: std::io::BufRead> crate::capture::exposure_records::SealedLines for LiteralEventLines<R> {
    fn next_literal(
        &mut self,
    ) -> Result<Option<&str>, crate::capture::exposure_records::SealError> {
        use crate::capture::exposure_records::SealError;
        use std::io::{BufRead, Read};

        self.line.clear();
        let cap = self.remaining.min(self.max_line).saturating_add(1);
        let n = self
            .reader
            .by_ref()
            .take(cap as u64)
            .read_until(b'\n', &mut self.line)
            .map_err(|err| SealError::new("event_lines", format!("cannot read: {err}")))?;
        if n == 0 {
            return Ok(None);
        }
        if n > self.remaining {
            return Err(SealError::new("event_lines", "events.ndjson too large"));
        }
        if n > self.max_line {
            return Err(SealError::new("event_lines", "line too large"));
        }
        self.remaining -= n;
        std::str::from_utf8(&self.line)
            .map(Some)
            .map_err(|_| SealError::new("event_lines", "events.ndjson is not UTF-8"))
    }
}

/// Read one capture directory into a comparison side.
///
/// The session parses typed, the seal verifies over the
/// shipping bytes, and settlement reads the terminal channel
/// plus finalization. Unreadable files, an unparsable session,
/// a seal error, or a seal that does not verify (bytes
/// contradicting the digest, or no digest at all) refuse the
/// side as invalid: records never bind to an unverified seal,
/// mirroring the policy lane; only a verified but unsettled
/// side reads with no projected captures, so its requested
/// metrics refuse downstream instead of guessing.
/// One capture projects per sample; a sample projects only
/// under exactly one coverage row that contains its interval;
/// no match stays unbound and overlapping matches stay ambiguous. The workload and epoch are the authored
/// request bindings, never capture-proved.
pub fn extract_side(
    dir: &std::path::Path,
    workload: &str,
    epoch: u64,
) -> Result<ExtractedSide, String> {
    extract_side_with_readouts(dir, workload, epoch, false)
}

pub(crate) fn extract_side_with_readouts(
    dir: &std::path::Path,
    workload: &str,
    epoch: u64,
    show_samples: bool,
) -> Result<ExtractedSide, String> {
    use crate::capture::reader;
    let session = reader::open_regular_input(&dir.join("session.json"), "session.json")
        .map_err(|err| err.message)?;
    let events = reader::open_regular_input(&dir.join("events.ndjson"), "events.ndjson")
        .map_err(|err| err.message)?;
    extract_side_from_open_files(session, events, workload, epoch, show_samples)
}

/// MemVeil 0.6.0 counted every dm-crypt disk, whatever its cipher, and took
/// a pool peak that the kernel does not track for one.
fn as_known_today(sample: &BaselineSample) -> BaselineSample {
    let as_recorded = sample;
    let mut sample = sample.clone();
    sample
        .counts
        .retain(|(name, n)| !as_recorded.is_untracked_peak(name, *n));
    if !cipher_was_read(&sample) {
        for (name, _) in &mut sample.counts {
            if name == "block-crypt" {
                *name = "block-cipher-unread".to_string();
            }
        }
    }
    sample
}

/// Verify and extract using the exact caller-opened file descriptions.
/// This avoids reopening the files after the caller validates their identity.
pub(crate) fn extract_side_from_open_files(
    session_input: std::fs::File,
    input: std::fs::File,
    workload: &str,
    epoch: u64,
    show_samples: bool,
) -> Result<ExtractedSide, String> {
    use crate::capture::reader::{
        DEFAULT_MAX_EVENTS_BYTES, DEFAULT_MAX_LINE_BYTES, DEFAULT_MAX_SESSION_BYTES,
    };
    use std::io::Read;
    let mut session_bytes = Vec::new();
    session_input
        .take(DEFAULT_MAX_SESSION_BYTES as u64 + 1)
        .read_to_end(&mut session_bytes)
        .map_err(|_| "cannot read session".to_string())?;
    if session_bytes.len() > DEFAULT_MAX_SESSION_BYTES {
        return Err("session.json too large".to_string());
    }
    let session_text =
        String::from_utf8(session_bytes).map_err(|_| "session.json is not UTF-8".to_string())?;
    let session = crate::model::session::parse_session(session_text.as_bytes()).map_err(|err| {
        match err.plain() {
            Some(plain) => format!("session.json: {plain}"),
            None => format!("session {}: {}", err.what, err.message),
        }
    })?;
    let lines = LiteralEventLines::new(
        std::io::BufReader::with_capacity(DEFAULT_MAX_LINE_BYTES, input),
        DEFAULT_MAX_LINE_BYTES,
        DEFAULT_MAX_EVENTS_BYTES,
    );
    let seal = crate::capture::exposure_records::verify_capture_lines(&session_text, lines)
        .map_err(|err| format!("seal {}: {}", err.what, err.message))?;
    if !seal.verified() {
        return Err("snapshot unverified: records cannot bind".to_string());
    }
    let usable = session.q_terminal.status == "complete_for_scope"
        && session.q_terminal.has_loss_count
        && session.q_terminal.loss_count == 0
        && session.finalized;
    let mut rows: std::collections::HashMap<&str, Vec<&crate::model::exposure::CoverageSource>> =
        std::collections::HashMap::new();
    for row in &session.exposure.sources {
        rows.entry(row.source_id.as_str()).or_default().push(row);
    }
    let mut samples = Vec::new();
    let mut readouts = RetainedSamples::new();
    for sample in &session.exposure.samples {
        let sample = &as_known_today(sample);
        // The virtio split is a retained-stream diagnostic, not a
        // comparable baseline (even when both sides contain one).
        if sample.source_id == crate::capture::dma::DMA_SOURCE_ID
            && (sample.scope == crate::model::exposure::VIRTIO_HOOK_MIX_SCOPE
                || sample.sample_id == crate::model::exposure::VIRTIO_HOOK_MIX_SCOPE)
        {
            continue;
        }
        // A source can have distinct observation windows. Bind only when
        // exactly one row contains the whole sample (including point samples).
        // A finished sweep of the page tables is a closed sample: it needs no
        // settled session. Every other sample does.
        let sweep = sample.source_id == TRAVERSAL_SOURCE_ID && session.finalized;
        let matching = (usable || show_samples || sweep)
            .then(|| rows.get(sample.source_id.as_str()))
            .flatten()
            .and_then(|candidates| {
                let mut covers = candidates.iter().filter(|row| {
                    row.window_start_ns <= sample.start_time
                        && sample.end_time <= row.window_end_ns
                        && (sample.start_time < row.window_end_ns
                            || (row.window_start_ns == row.window_end_ns
                                && sample.start_time == row.window_start_ns))
                });
                let one = *covers.next()?;
                covers.next().is_none().then_some(one)
            });
        if show_samples {
            let readout = (|| {
                let row = matching.ok_or("source-window-unbound")?;
                if !matches!(row.status.as_str(), "available" | "partial") {
                    return Err("source-unavailable");
                }
                let start_offset_ns = sample
                    .start_time
                    .checked_sub(session.window_start_ns)
                    .filter(|_| sample.end_time <= session.window_end_ns)
                    .ok_or("outside-capture-window")?;
                let baseline = &sample.quality[3];
                Ok(RetainedSample {
                    values: sample.counts.iter().cloned().collect(),
                    unit: sample.units.clone(),
                    scope: sample.scope.clone(),
                    start_offset_ns,
                    end_offset_ns: sample.end_time - session.window_start_ns,
                    source_status: row.status.clone(),
                    source_reason: row.reason.clone(),
                    baseline_quality: baseline.status.clone(),
                    baseline_loss: baseline.loss,
                    bounded: sample.bounded,
                    terminal_settled: usable,
                    synthetic: session.synthetic,
                })
            })();
            readouts
                .entry(sample.source_id.clone())
                .or_default()
                .entry(sample.sample_id.clone())
                .and_modify(|entry| *entry = Err("sample-ambiguous"))
                .or_insert(readout);
        }
        // An empty sample has no metrics to project, but still occupies
        // its identity for the duplicate check in compare_extracted.
        let closed =
            usable || (sweep && matching.is_some_and(|row| is_finished(&session, row, sample)));
        let capture = if closed && !sample.counts.is_empty() {
            match matching {
                Some(row) => Some(Capture {
                    evidence_id: format!("{}:{}", session.session_id, sample.sample_id),
                    profile_id: row.profile_id.clone(),
                    workload: workload.to_string(),
                    epoch,
                    platform_cell: row.platform_cell.clone(),
                    source_meanings: BTreeMap::from([(
                        sample.source_id.clone(),
                        row.subject_id.clone(),
                    )]),
                    window_start: sample.start_time,
                    window_end: sample.end_time,
                    clock_domain: crate::model::exposure::WINDOW_CLOCK_DOMAIN.to_string(),
                    census_bounded: sample.bounded,
                    metrics: sample
                        .counts
                        .iter()
                        .map(|(name, value)| Metric {
                            metric_id: name.clone(),
                            value: Some(*value),
                            value_reason: None,
                            unit: sample.units.clone(),
                            scope: sample.scope.clone(),
                            source_id: sample.source_id.clone(),
                            census_derived: crate::model::exposure::source_capability(
                                &sample.source_id,
                            ) == Some(crate::model::exposure::CAP_CENSUS),
                        })
                        .collect(),
                }),
                _ => None,
            }
        } else {
            None
        };
        samples.push(ExtractedSample {
            source_id: sample.source_id.clone(),
            sample_id: sample.sample_id.clone(),
            metrics: sample
                .counts
                .iter()
                .map(|(name, _)| (name.clone(), sample.units.clone(), sample.scope.clone()))
                .collect(),
            capture,
        });
    }
    Ok(ExtractedSide {
        session_id: session.session_id.clone(),
        synthetic: session.synthetic,
        synthetic_committed: session.commitment.version
            == crate::model::integrity::WORKLOAD_COMMITMENT_VERSION,
        session_digest: crate::platform::hash::sha256_hex(session_text.as_bytes()),
        event_digest: session.integrity.events_sha256.clone(),
        usable,
        samples,
        readouts,
    })
}

/// A bare metric matches every sample that actually contains it. The exact
/// three-component form matches only the row printed with that identity.
struct MetricSelector<'a> {
    scope: Option<(&'a str, &'a str)>,
    metric: &'a str,
}

impl<'a> MetricSelector<'a> {
    fn parse(text: &'a str) -> Option<Self> {
        use crate::model::exposure::is_opaque_id;
        let mut parts = text.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(metric), None, None, None) if is_opaque_id(metric) => Some(Self {
                scope: None,
                metric,
            }),
            (Some(source), Some(sample), Some(metric), None)
                if [source, sample, metric].into_iter().all(is_opaque_id) =>
            {
                Some(Self {
                    scope: Some((source, sample)),
                    metric,
                })
            }
            _ => None,
        }
    }

    fn for_sample(&self, source: &str, sample: &str) -> Option<&'a str> {
        (self.scope.is_none() || self.scope == Some((source, sample))).then_some(self.metric)
    }
}

/// Validate a CLI metric selector; these identifiers are never file paths.
pub(crate) fn is_metric_selector(text: &str) -> bool {
    MetricSelector::parse(text).is_some()
}

/// Compare two extracted sides metric by metric.
///
/// Captures pair by (source, sample) across sides: no capture
/// row pairs across sample ids, so a metric present under
/// different samples on each side refuses on both pairs with
/// no delta. `requested` selects bare or source/sample-qualified
/// metric ids (flag order, duplicates kept); `None` compares the sorted union.
/// Rows qualify their metric as `source/sample/metric` so
/// equal metric ids under different samples stay distinct,
/// and a requested id no pair carries gets one unqualified
/// unavailable row.
/// Keep the usual single candidate inline; only repeated exact sample
/// keys need storage for alternatives. No alternative can bear a delta.
#[derive(Default)]
struct SampleSide {
    first: Option<usize>,
    duplicates: Vec<usize>,
}

impl SampleSide {
    fn push(&mut self, index: usize) {
        if self.first.is_none() {
            self.first = Some(index);
        } else {
            self.duplicates.push(index);
        }
    }

    fn is_ambiguous(&self) -> bool {
        !self.duplicates.is_empty()
    }

    fn capture<'a>(&self, side: &'a ExtractedSide) -> Option<&'a Capture> {
        if self.is_ambiguous() {
            return None;
        }
        side.samples[self.first?].capture.as_ref()
    }

    fn metric<'a>(
        &self,
        side: &'a ExtractedSide,
        id: &str,
    ) -> Option<&'a (String, String, String)> {
        // Observe presence across all alternatives, not only the first
        // row. The caller never uses ambiguous metadata for a delta.
        self.first
            .into_iter()
            .chain(self.duplicates.iter().copied())
            .find_map(|index| {
                side.samples[index]
                    .metrics
                    .iter()
                    .find(|(name, _, _)| name == id)
            })
    }
}

/// Sample-pair index keyed by (source, sample).
type SamplePairs<'a> = BTreeMap<(&'a str, &'a str), (SampleSide, SampleSide)>;

pub fn compare_extracted(
    left: &ExtractedSide,
    right: &ExtractedSide,
    requested: Option<&[String]>,
) -> Vec<Comparison> {
    let mut pairs: SamplePairs<'_> = BTreeMap::new();
    for (index, sample) in left.samples.iter().enumerate() {
        pairs
            .entry((sample.source_id.as_str(), sample.sample_id.as_str()))
            .or_default()
            .0
            .push(index);
    }
    for (index, sample) in right.samples.iter().enumerate() {
        pairs
            .entry((sample.source_id.as_str(), sample.sample_id.as_str()))
            .or_default()
            .1
            .push(index);
    }
    let union: Vec<String> = {
        let mut ids: Vec<String> = Vec::new();
        for sample in left.samples.iter().chain(right.samples.iter()) {
            for (id, _, _) in &sample.metrics {
                if !ids.contains(id) {
                    ids.push(id.clone());
                }
            }
        }
        ids.sort();
        ids
    };
    let wanted: &[String] = requested.unwrap_or(&union);
    let selectors: Vec<_> = wanted
        .iter()
        .map(|text| (text, MetricSelector::parse(text)))
        .collect();
    let mut rows = Vec::new();
    for ((source, sample), (left_side, right_side)) in &pairs {
        let left_capture = left_side.capture(left);
        let right_capture = right_side.capture(right);
        let ambiguous = left_side.is_ambiguous() || right_side.is_ambiguous();
        match (left_capture, right_capture) {
            (Some(left), Some(right)) => {
                // Projected captures validate by construction
                // (unique typed counts, ordered intervals, known
                // meanings, frozen clock), so the whole-input
                // refusal is unreachable here.
                let compared = compare_captures(left, right).expect("projected captures compare");
                match requested {
                    // Explicit requests keep flag order and
                    // duplicates (a repeated id rows twice, so
                    // the exit layer sees the duplication).
                    Some(_) => {
                        for (_, selector) in &selectors {
                            let Some(id) = selector
                                .as_ref()
                                .and_then(|sel| sel.for_sample(source, sample))
                            else {
                                continue;
                            };
                            if let Some(row) = compared.iter().find(|row| row.metric_id == id) {
                                let mut row = row.clone();
                                row.metric_id = format!("{source}/{sample}/{}", row.metric_id);
                                rows.push(row);
                            }
                        }
                    }
                    None => {
                        for mut row in compared {
                            row.metric_id = format!("{source}/{sample}/{}", row.metric_id);
                            rows.push(row);
                        }
                    }
                }
            }
            _ => {
                for (_, selector) in &selectors {
                    let Some(id) = selector
                        .as_ref()
                        .and_then(|sel| sel.for_sample(source, sample))
                    else {
                        continue;
                    };
                    let left_metric = left_side.metric(left, id);
                    let right_metric = right_side.metric(right, id);
                    let Some((_, unit, scope)) = left_metric.or(right_metric) else {
                        continue;
                    };
                    // Preserve genuine missing counts, but don't call a number
                    // absent when we retained it on both sides. A refusal never
                    // creates a delta or elevates partial coverage.
                    let reason = if left_metric.is_none() || right_metric.is_none() {
                        "metric-missing"
                    } else if !left.usable || !right.usable {
                        "terminal-unsettled"
                    } else if ambiguous {
                        "sample-ambiguous"
                    } else {
                        "source-window-unbound"
                    };
                    rows.push(Comparison {
                        metric_id: format!("{source}/{sample}/{id}"),
                        compatibility: "unavailable".to_string(),
                        reason: reason.to_string(),
                        left_evidence: left_capture
                            .map(|capture| capture.evidence_id.clone())
                            .unwrap_or_default(),
                        right_evidence: right_capture
                            .map(|capture| capture.evidence_id.clone())
                            .unwrap_or_default(),
                        delta: None,
                        delta_reason: None,
                        unit: if ambiguous {
                            "unknown".to_string()
                        } else {
                            unit.clone()
                        },
                        scope: if ambiguous {
                            String::new()
                        } else {
                            scope.clone()
                        },
                        quality: Quality {
                            detail: "refused".to_string(),
                            aggregate: "refused".to_string(),
                            identity: "unknown".to_string(),
                            baseline: "refused".to_string(),
                            terminal: "refused".to_string(),
                        },
                    });
                }
            }
        }
    }
    // No match refuses with the original requested identity. A bare name
    // present in another sample never supplies an explicitly scoped selector.
    for (id, selector) in selectors {
        let seen = left
            .samples
            .iter()
            .chain(right.samples.iter())
            .any(|sample| {
                let Some(name) = selector
                    .as_ref()
                    .and_then(|sel| sel.for_sample(&sample.source_id, &sample.sample_id))
                else {
                    return false;
                };
                sample.metrics.iter().any(|(id, _, _)| id == name)
            });
        if !seen {
            rows.push(Comparison {
                metric_id: id.clone(),
                compatibility: "unavailable".to_string(),
                reason: "metric-missing".to_string(),
                left_evidence: String::new(),
                right_evidence: String::new(),
                delta: None,
                delta_reason: None,
                unit: "unknown".to_string(),
                scope: String::new(),
                quality: Quality {
                    detail: "refused".to_string(),
                    aggregate: "refused".to_string(),
                    identity: "unknown".to_string(),
                    baseline: "refused".to_string(),
                    terminal: "refused".to_string(),
                },
            });
        }
    }
    rows
}

#[cfg(test)]
mod line_budget_tests {
    use super::LiteralEventLines;
    use crate::capture::exposure_records::SealedLines;
    use std::io::Cursor;

    #[test]
    fn an_older_dm_crypt_count_is_compared_as_not_read() {
        use super::BaselineSample;
        use super::as_known_today;
        let names = |counts: &[&str]| -> Vec<String> {
            let sample = BaselineSample {
                counts: counts.iter().map(|k| (k.to_string(), 2)).collect(),
                ..BaselineSample::example()
            };
            let sample = as_known_today(&sample);
            sample.counts.into_iter().map(|(k, _)| k).collect()
        };
        let old = ["block-plain", "block-crypt"];
        assert_eq!(names(&old), ["block-plain", "block-cipher-unread"]);
        let new = ["block-crypt", "block-null-cipher", "block-cipher-unread"];
        assert_eq!(names(&new), new);
    }

    #[test]
    fn an_untracked_peak_of_a_sample_is_not_compared() {
        use super::{BaselineSample, as_known_today};
        for (used, peak, kept) in [(4096, 0, 1), (4096, 512, 1), (4096, 4096, 2)] {
            let counts = [("pool-used-bytes", used), ("pool-hiwater-bytes", peak)];
            let sample = BaselineSample {
                counts: counts.map(|(k, n)| (k.to_string(), n)).to_vec(),
                ..BaselineSample::example()
            };
            assert_eq!(as_known_today(&sample).counts.len(), kept, "{used} {peak}");
        }
    }

    #[test]
    fn opened_capture_members_remain_pinned_after_path_replacement() {
        use super::extract_side_from_open_files;
        use crate::platform::test_support::TestDir;
        use std::{fs, path::Path};

        let temp = TestDir::create("memveil-profile-pinned").unwrap();
        let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/observations-compare");
        for name in ["session.json", "events.ndjson"] {
            fs::copy(base.join("reference").join(name), temp.path().join(name)).unwrap();
        }
        let session = fs::File::open(temp.path().join("session.json")).unwrap();
        let events = fs::File::open(temp.path().join("events.ndjson")).unwrap();
        for name in ["session.json", "events.ndjson"] {
            fs::remove_file(temp.path().join(name)).unwrap();
            fs::copy(base.join("changed").join(name), temp.path().join(name)).unwrap();
        }
        let side =
            extract_side_from_open_files(session, events, "synthetic-demo", 1, true).unwrap();
        assert_eq!(side.session_id, "example-reference");
        assert_eq!(
            side.retained_readout("sharing-census/sample-1/pool-used-bytes")
                .unwrap()
                .0,
            0
        );
    }

    #[test]
    fn exact_byte_budgets_keep_utf8_and_literal_line_endings() {
        let input = "α\r\nb\n".as_bytes();
        let mut lines = LiteralEventLines::new(input, 4, input.len());
        assert_eq!(lines.next_literal().unwrap(), Some("α\r\n"));
        assert_eq!(lines.next_literal().unwrap(), Some("b\n"));
        assert_eq!(lines.next_literal().unwrap(), None);
        assert!(
            LiteralEventLines::new(&b""[..], 0, 0)
                .next_literal()
                .unwrap()
                .is_none()
        );
        // The common seal, not the splitter, refuses unframed tails.
        assert_eq!(
            LiteralEventLines::new(&b"x"[..], 1, 1)
                .next_literal()
                .unwrap(),
            Some("x")
        );
    }

    #[test]
    fn byte_limits_refuse_after_only_one_extra_byte() {
        let mut line = Cursor::new(b"abcde\nmore\n");
        let err = LiteralEventLines::new(&mut line, 3, 10)
            .next_literal()
            .unwrap_err();
        assert_eq!(err.message, "line too large");
        assert_eq!(line.position(), 4);
        let mut total = Cursor::new(b"a\nb\nc\n");
        let mut lines = LiteralEventLines::new(&mut total, 5, 3);
        assert_eq!(lines.next_literal().unwrap(), Some("a\n"));
        assert_eq!(
            lines.next_literal().unwrap_err().message,
            "events.ndjson too large"
        );
        assert_eq!(total.position(), 4);
        let err = LiteralEventLines::new(&[0xC3, b'\n'][..], 2, 2)
            .next_literal()
            .unwrap_err();
        assert_eq!(err.message, "events.ndjson is not UTF-8");
    }
}

#[cfg(test)]
mod recorded_tests {
    //! One real comparison across recorded 0.3.0 captures.
    //!
    //! The helper projects persisted census sessions (the
    //! synthetic `exposure-030` capture plus two live
    //! `record --capability census` captures) into
    //! comparator inputs through the product session
    //! reader, then asserts the verdicts below. Derivation
    //! rules, each documented where it could surprise:
    //!
    //! * One [`Capture`](super::Capture) per baseline
    //!   sample: `bounded` is a sample property, so
    //!   samples never merge into one capture.
    //! * Identity (profile, cell, subject meaning) copies
    //!   the census coverage row verbatim; the compared
    //!   window is each sample's own interval, so samples
    //!   with disjoint intervals never net a delta even
    //!   under one shared coverage row.
    //! * 0.3.0 sessions carry no workload label and
    //!   census samples are epochless, so the epoch
    //!   projects vacuously (zero) while each compared
    //!   pair binds its workload explicitly at compare
    //!   time. Self-pairs bind one harness-authored
    //!   workload id; the binding is caller-asserted,
    //!   never capture-proved. Pairs that bind nothing
    //!   keep blank workloads and refuse as
    //!   `workload-unknown`.
    //! * The clock is the schema-defined capture-window
    //!   frame: no other frame can occur.
    //! * `census_bounded` copies the sample `bounded`
    //!   flag verbatim: a scan that hit a bound refuses
    //!   deltas by design.
    //! * Unknown classes stay omitted (never zeroed): a
    //!   sample with no known counts yields a capture
    //!   with no metrics, which compares to zero rows.
    //! * Row quality judges the compared values, not the
    //!   sample grade: a partial sample's known metrics
    //!   still compare exact, with the sample's own gaps
    //!   visible in the session, never in the delta.
    //!
    //! Pinned verdicts: a bounded synthetic capture
    //! refuses against itself (`partial-census`); a live
    //! unbounded capture compares exact-zero against
    //! itself; two live captures with blank workloads
    //! refuse (`workload-unknown`); a synthetic/live pair
    //! refuses on the first differing check
    //! (`profile-mismatch`) with the one-sided metric
    //! unavailable.

    use super::*;
    use crate::model::exposure::WINDOW_CLOCK_DOMAIN;
    use crate::model::session::parse_session;

    const SYNTHETIC: &str = include_str!("../../tests/fixtures/reader/exposure-030/session.json");
    const LIVE_A: &str =
        include_str!("../../tests/fixtures/reader/exposure-030-live-a/session.json");
    const LIVE_B: &str =
        include_str!("../../tests/fixtures/reader/exposure-030-live-b/session.json");

    fn captures_from_session(text: &str, workload: &str) -> Vec<Capture> {
        let session = parse_session(text.as_bytes()).expect("recorded session parses");
        let coverage = session
            .exposure
            .sources
            .iter()
            .find(|source| source.source_id == "sharing-census")
            .expect("recorded census coverage");
        session
            .exposure
            .samples
            .iter()
            .filter(|sample| sample.source_id == "sharing-census")
            .map(|sample| Capture {
                evidence_id: format!("{}:{}", session.session_id, sample.sample_id),
                profile_id: coverage.profile_id.clone(),
                workload: workload.to_string(),
                epoch: 0,
                platform_cell: coverage.platform_cell.clone(),
                source_meanings: BTreeMap::from([(
                    sample.source_id.clone(),
                    coverage.subject_id.clone(),
                )]),
                window_start: sample.start_time,
                window_end: sample.end_time,
                clock_domain: WINDOW_CLOCK_DOMAIN.to_string(),
                census_bounded: sample.bounded,
                metrics: sample
                    .counts
                    .iter()
                    .map(|(name, value)| Metric {
                        metric_id: name.clone(),
                        value: Some(*value),
                        value_reason: None,
                        unit: sample.units.clone(),
                        scope: sample.scope.clone(),
                        source_id: sample.source_id.clone(),
                        census_derived: true,
                    })
                    .collect(),
            })
            .collect()
    }

    fn sample(captures: &[Capture], sample_id: &str) -> Capture {
        captures
            .iter()
            .find(|capture| capture.evidence_id.ends_with(sample_id))
            .unwrap_or_else(|| panic!("sample {sample_id} recorded"))
            .clone()
    }

    #[test]
    fn recorded_census_comparisons() {
        // Self-pairs bind one harness-authored workload in
        // the projection: 0.3.0 sessions carry no workload,
        // so the binding is caller-asserted, never
        // capture-proved. Every other pair binds nothing.
        let synthetic = captures_from_session(SYNTHETIC, "");
        let synthetic_self = captures_from_session(SYNTHETIC, "harness-self-pair");
        let live_a = captures_from_session(LIVE_A, "");
        let live_a_self = captures_from_session(LIVE_A, "harness-self-pair");
        let live_b = captures_from_session(LIVE_B, "");
        assert_eq!(synthetic.len(), 1, "one synthetic census sample");
        assert_eq!(live_a.len(), 2, "two live sweep samples");
        assert_eq!(live_b.len(), 2, "two live sweep samples");

        // A bounded scan refuses against itself: the
        // fixture sample hit a bound, so no delta runs.
        // Blank would have read `workload-unknown`
        // instead of reaching the census check.
        let rows = compare_captures(&synthetic_self[0], &synthetic_self[0])
            .expect("valid comparison inputs");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].metric_id, "pool-used-bytes");
        assert_eq!(rows[0].compatibility, "incompatible");
        assert_eq!(rows[0].reason, "partial-census");
        assert_eq!(rows[0].delta, None);

        // A live unbounded capture compares exact-zero
        // against itself: the projection is valid and the
        // delta math is exact.
        let bytes_a = sample(&live_a_self, "census-sweep-bytes");
        let rows = compare_captures(&bytes_a, &bytes_a).expect("valid comparison inputs");
        assert_eq!(rows.len(), 2, "two known byte classes");
        for row in &rows {
            assert_eq!(row.compatibility, "compatible");
            assert_eq!(row.reason, "compatible");
            assert_eq!(row.delta, Some(0));
            assert_eq!(row.quality, Quality::complete());
        }

        // Unknowns stay omitted end to end: the live
        // count sample recorded no known class, so its
        // capture carries no metrics and compares to zero
        // rows rather than phantom zeroes.
        let count_a = sample(&live_a, "census-sweep-count");
        assert!(count_a.metrics.is_empty(), "no known count class");
        let rows = compare_captures(&count_a, &count_a).expect("valid comparison inputs");
        assert!(rows.is_empty(), "no metrics, no rows");

        // Two live captures with no bound workload refuse
        // before any delta: blank frames never compare.
        // The cross pair must not receive the self-pair
        // binding or it would delta instead of refusing.
        let bytes_b = sample(&live_b, "census-sweep-bytes");
        let unbound_a = sample(&live_a, "census-sweep-bytes");
        let rows = compare_captures(&unbound_a, &bytes_b).expect("valid comparison inputs");
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.compatibility, "incompatible");
            assert_eq!(row.reason, "workload-unknown");
            assert_eq!(row.delta, None);
        }

        // A synthetic/live pair refuses on the first
        // differing check (the profile, order 8, still
        // precedes the new workload-unknown check); the
        // metric only the live side knows is unavailable,
        // never guessed from the other side.
        let rows = compare_captures(&synthetic[0], &unbound_a).expect("valid comparison inputs");
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].metric_id, "pool-used-bytes");
        assert_eq!(rows[0].compatibility, "incompatible");
        assert_eq!(rows[0].reason, "profile-mismatch");
        assert_eq!(rows[0].delta, None);
        assert_eq!(rows[1].metric_id, "pool-capacity-bytes");
        assert_eq!(rows[1].compatibility, "unavailable");
        assert_eq!(rows[1].reason, "metric-missing");
        assert_eq!(rows[1].delta, None);
    }
}
