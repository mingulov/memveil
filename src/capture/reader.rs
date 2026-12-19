// SPDX-License-Identifier: GPL-3.0-or-later
//! Streaming bounded capture reader: session.json plus events.ndjson.
//!
//! A capture directory holds session.json and events.ndjson. The reader
//! enforces byte limits while parsing: the session document is read whole
//! (16 MiB bound), while events stream in 64 KiB chunks, so resident memory
//! stays O(chunk + longest line) no matter how large the file is. Line
//! splitting and both byte bounds match the schema validator's line iterator
//! exactly: a line's content plus its newline terminator must fit
//! max_line_bytes, and total consumed bytes (including terminators) must fit
//! max_events_bytes.
//!
//! Lines parse lazily in order; every event must match the session ID, carry
//! a strictly increasing sequence number, and land inside the half-open
//! session window.
//!
//! Legacy input alone permits allow_partial to recover a truncated tail, and
//! only for the final record when the file lacks a trailing newline: a tail
//! that is a clean truncation (the classifier says incomplete) is dropped,
//! reported via partial, and never silently repaired. A final record that
//! parses but lacks its trailing newline is a framing error in both modes,
//! and so is an unterminated tail that is corrupt rather than truncated.
//! Interior corruption is always an error, as is a terminated final line
//! that fails to parse.
//!
//! A bare carriage return before a newline is tolerated because it is JSON
//! whitespace; anything else strict fails.
//!
//! Integrity-bearing streams bind literal bytes, counts, kinds and
//! contiguous sequences before integrity_verified becomes true at checked
//! EOF.

use crate::model::common::parse_u64_field;
use crate::model::encode::canonical_commitment;
use crate::model::event::{
    EVENT_SCHEMA_VERSION, EVENT_SCHEMA_VERSION_PREV, Event, MAX_CPU, MAX_PID, parse_data_span,
    parse_event, parse_fact_channel, parse_fact_interval, parse_fact_quality, parse_observer,
    parse_snapshot_scope, parse_source,
};
use crate::model::exposure::{
    CLOCK_DOMAINS, EXPOSURE_EVENT_VERSION, EXPOSURE_SOURCES, PEER_CLASSES, QUALITY_STATUSES,
    SEMANTICS,
};
use crate::model::integrity::{
    INTEGRITY_KIND_COUNT, Integrity, integrity_kind, integrity_kind_index,
};
use crate::model::journal::JOURNAL_SCHEMA_VERSION;
use crate::model::journal::{OPERATION_TOKEN_MAX, caller_label_class};
use crate::model::journal_event::{
    caller_class, caller_label, caller_status, fields as journal_fields, text as journal_text,
};
use crate::model::scan::Scanner;
use crate::model::session::{Session, parse_session};
use crate::model::validate::{
    ValidationError, check_opaque_id, checked_add, is_id_rest, is_id_start,
};
use crate::platform::capturefiles::{RecoveryFiles, file_stat};
use crate::platform::hash::{Sha256, sha256_hex};
use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt;

/// I/O failure reading the capture.
pub const READ_IO: u32 = 1;
/// A byte bound refused the capture.
pub const READ_TOO_BIG: u32 = 2;
/// Session or event bytes failed to parse.
pub const READ_PARSE: u32 = 3;
/// Parsed bytes contradict the capture contract.
pub const READ_INVALID: u32 = 4;

/// Default session-document bound (16 MiB).
pub const DEFAULT_MAX_SESSION_BYTES: usize = 16777216;
/// Default event-line bound (64 KiB).
pub const DEFAULT_MAX_LINE_BYTES: usize = 65536;
/// Default event-stream bound (1 GiB).
pub const DEFAULT_MAX_EVENTS_BYTES: usize = 1073741824;

/// Tail verdict: the bytes hold exactly one JSON value.
pub const TAIL_COMPLETE: u8 = 0;
/// Tail verdict: the bytes could still grow into one value.
pub const TAIL_INCOMPLETE: u8 = 1;
/// Tail verdict: definite corruption.
pub const TAIL_INVALID: u8 = 2;
/// Nesting depth cap shared with the model scanners.
pub const MAX_TAIL_DEPTH: usize = 64;

/// One capture-read failure. Callers match on code, never text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    /// Machine-stable failure code (`READ_*`).
    pub code: u32,
    /// 1-based event line, or 0 for session/stream-level failures.
    pub line_no: usize,
    /// Human detail; matched only by [`read_remedy`] over the
    /// fixed open-failure causes below.
    pub message: String,
}

/// Remedy line for a capture-open failure cause, when one applies.
///
/// Matches the fixed open-failure causes exactly (plus the
/// member-ownership, member-symlink, and member-unreadable
/// spellings by suffix): those strings carry no caller bytes,
/// so the CLI prints both lines unscrubbed. Mid-stream and
/// parse failures may echo capture bytes and stay single-line.
pub fn read_remedy(cause: &str) -> Option<&'static str> {
    match cause {
        "capture directory does not exist" => {
            Some("check the path spelling and retry with an existing capture directory")
        }
        "capture path is not a directory" => {
            Some("pass a capture directory (a directory holding session.json and events.ndjson)")
        }
        "capture directory not owned by reader" => Some(
            "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
        ),
        "not a memveil capture: expected session.json/events.ndjson" => {
            Some("pass a capture directory (session.json and events.ndjson)")
        }
        "capture directory is inaccessible or a symlink" => {
            Some("check read access to every path component and that none is a symlink")
        }
        "cannot establish final session absence" => {
            Some("check read access to the capture path and retry")
        }
        "cannot establish absence of final session" => {
            Some("check read access to the capture path and retry")
        }
        _ => {
            if cause.ends_with(": not owned by reader") {
                Some(
                    "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
                )
            } else if cause.ends_with(": member is a symlink") {
                Some("replace the symlinked capture member with a regular file")
            } else if cause.ends_with(": unreadable (permission denied)") {
                Some("check read access to the capture member and retry")
            } else {
                None
            }
        }
    }
}

/// Byte limits for one read_capture call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReaderLimits {
    /// Session-document bound in bytes.
    pub max_session_bytes: usize,
    /// Event-line bound in bytes (content plus terminator).
    pub max_line_bytes: usize,
    /// Event-stream bound in bytes (including terminators).
    pub max_events_bytes: usize,
}

/// The default reader limits.
pub fn default_limits() -> ReaderLimits {
    ReaderLimits {
        max_session_bytes: DEFAULT_MAX_SESSION_BYTES,
        max_line_bytes: DEFAULT_MAX_LINE_BYTES,
        max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
    }
}

/// One object member with key/value byte spans and verdicts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TailMember {
    /// Key token start offset.
    pub key_start: usize,
    /// Key token end offset.
    pub key_end: usize,
    /// Key token verdict.
    pub key_verdict: u8,
    /// Value token start offset.
    pub val_start: usize,
    /// Value token end offset.
    pub val_end: usize,
    /// Value token verdict.
    pub val_verdict: u8,
}

fn tail_is_ws(b: u8) -> bool {
    b == 0x20 || b == 0x09 || b == 0x0A || b == 0x0D
}

fn tail_skip_ws(data: &[u8], pos: &mut usize) {
    while *pos < data.len() && tail_is_ws(data[*pos]) {
        *pos += 1;
    }
}

fn tail_expect(data: &[u8], pos: &mut usize, want: u8) -> u8 {
    if *pos >= data.len() {
        return TAIL_INCOMPLETE;
    }
    if data[*pos] != want {
        return TAIL_INVALID;
    }
    *pos += 1;
    TAIL_COMPLETE
}

fn tail_string(data: &[u8], pos: &mut usize) -> u8 {
    *pos += 1;
    loop {
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        let b = data[*pos];
        if b == 0x22 {
            *pos += 1;
            return TAIL_COMPLETE;
        }
        if b == 0x5C {
            let esc = tail_escape(data, pos);
            if esc != TAIL_COMPLETE {
                return esc;
            }
            continue;
        }
        if b < 0x20 {
            return TAIL_INVALID;
        }
        if b < 0x80 {
            *pos += 1;
            continue;
        }
        let uni = tail_utf8(data, pos);
        if uni != TAIL_COMPLETE {
            return uni;
        }
    }
}

fn tail_escape(data: &[u8], pos: &mut usize) -> u8 {
    *pos += 1;
    if *pos >= data.len() {
        return TAIL_INCOMPLETE;
    }
    let e = data[*pos];
    *pos += 1;
    if e == 0x22
        || e == 0x5C
        || e == 0x2F
        || e == 0x62
        || e == 0x66
        || e == 0x6E
        || e == 0x72
        || e == 0x74
    {
        return TAIL_COMPLETE;
    }
    if e != 0x75 {
        return TAIL_INVALID;
    }
    for _ in 0..4 {
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        let h = data[*pos];
        let ok =
            (0x30..=0x39).contains(&h) || (0x41..=0x46).contains(&h) || (0x61..=0x66).contains(&h);
        if !ok {
            return TAIL_INVALID;
        }
        *pos += 1;
    }
    TAIL_COMPLETE
}

fn tail_utf8(data: &[u8], pos: &mut usize) -> u8 {
    let b0 = data[*pos];
    let (want, lo, hi): (usize, u8, u8) = if (0xC2..=0xDF).contains(&b0) {
        (1, 0x80, 0xBF)
    } else if b0 == 0xE0 {
        (2, 0xA0, 0xBF)
    } else if (0xE1..=0xEC).contains(&b0) {
        (2, 0x80, 0xBF)
    } else if b0 == 0xED {
        (2, 0x80, 0x9F)
    } else if (0xEE..=0xEF).contains(&b0) {
        (2, 0x80, 0xBF)
    } else if b0 == 0xF0 {
        (3, 0x90, 0xBF)
    } else if (0xF1..=0xF3).contains(&b0) {
        (3, 0x80, 0xBF)
    } else if b0 == 0xF4 {
        (3, 0x80, 0x8F)
    } else {
        return TAIL_INVALID;
    };
    *pos += 1;
    for i in 0..want {
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        let c = data[*pos];
        let (floor, ceil) = if i == 0 { (lo, hi) } else { (0x80, 0xBF) };
        if c < floor || c > ceil {
            return TAIL_INVALID;
        }
        *pos += 1;
    }
    TAIL_COMPLETE
}

fn tail_number(data: &[u8], pos: &mut usize) -> u8 {
    if data[*pos] == 0x2D {
        *pos += 1;
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
    }
    let first = data[*pos];
    if !(0x30..=0x39).contains(&first) {
        return TAIL_INVALID;
    }
    if first == 0x30 {
        *pos += 1;
    } else {
        while *pos < data.len() && (0x30..=0x39).contains(&data[*pos]) {
            *pos += 1;
        }
    }
    if *pos < data.len() {
        let nxt = data[*pos];
        if first == 0x30 && (0x30..=0x39).contains(&nxt) {
            return TAIL_INVALID;
        }
    }
    if *pos < data.len() && data[*pos] == 0x2E {
        *pos += 1;
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if !(0x30..=0x39).contains(&data[*pos]) {
            return TAIL_INVALID;
        }
        while *pos < data.len() && (0x30..=0x39).contains(&data[*pos]) {
            *pos += 1;
        }
    }
    if *pos < data.len() && (data[*pos] == 0x65 || data[*pos] == 0x45) {
        *pos += 1;
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] == 0x2B || data[*pos] == 0x2D {
            *pos += 1;
            if *pos >= data.len() {
                return TAIL_INCOMPLETE;
            }
        }
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if !(0x30..=0x39).contains(&data[*pos]) {
            return TAIL_INVALID;
        }
        while *pos < data.len() && (0x30..=0x39).contains(&data[*pos]) {
            *pos += 1;
        }
    }
    TAIL_COMPLETE
}

fn tail_literal(data: &[u8], pos: &mut usize, word: &[u8]) -> u8 {
    for &w in word {
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] != w {
            return TAIL_INVALID;
        }
        *pos += 1;
    }
    TAIL_COMPLETE
}

fn tail_value(data: &[u8], pos: &mut usize, depth: usize, max_depth: usize) -> u8 {
    if *pos >= data.len() {
        return TAIL_INCOMPLETE;
    }
    let b = data[*pos];
    if b == 0x22 {
        return tail_string(data, pos);
    }
    if b == 0x7B {
        return tail_object(data, pos, depth, max_depth);
    }
    if b == 0x5B {
        return tail_array(data, pos, depth, max_depth);
    }
    if b == 0x74 {
        return tail_literal(data, pos, b"true");
    }
    if b == 0x66 {
        return tail_literal(data, pos, b"false");
    }
    if b == 0x6E {
        return tail_literal(data, pos, b"null");
    }
    if b == 0x2D || (0x30..=0x39).contains(&b) {
        return tail_number(data, pos);
    }
    TAIL_INVALID
}

fn tail_object(data: &[u8], pos: &mut usize, depth: usize, max_depth: usize) -> u8 {
    if depth + 1 > max_depth {
        return TAIL_INVALID;
    }
    *pos += 1;
    tail_skip_ws(data, pos);
    if *pos >= data.len() {
        return TAIL_INCOMPLETE;
    }
    if data[*pos] == 0x7D {
        *pos += 1;
        return TAIL_COMPLETE;
    }
    loop {
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] != 0x22 {
            return TAIL_INVALID;
        }
        let key = tail_string(data, pos);
        if key != TAIL_COMPLETE {
            return key;
        }
        tail_skip_ws(data, pos);
        let colon = tail_expect(data, pos, 0x3A);
        if colon != TAIL_COMPLETE {
            return colon;
        }
        tail_skip_ws(data, pos);
        let val = tail_value(data, pos, depth + 1, max_depth);
        if val != TAIL_COMPLETE {
            return val;
        }
        tail_skip_ws(data, pos);
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] == 0x2C {
            *pos += 1;
            tail_skip_ws(data, pos);
            continue;
        }
        if data[*pos] == 0x7D {
            *pos += 1;
            return TAIL_COMPLETE;
        }
        return TAIL_INVALID;
    }
}

fn tail_array(data: &[u8], pos: &mut usize, depth: usize, max_depth: usize) -> u8 {
    if depth + 1 > max_depth {
        return TAIL_INVALID;
    }
    *pos += 1;
    tail_skip_ws(data, pos);
    if *pos >= data.len() {
        return TAIL_INCOMPLETE;
    }
    if data[*pos] == 0x5D {
        *pos += 1;
        return TAIL_COMPLETE;
    }
    loop {
        let val = tail_value(data, pos, depth + 1, max_depth);
        if val != TAIL_COMPLETE {
            return val;
        }
        tail_skip_ws(data, pos);
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] == 0x2C {
            *pos += 1;
            tail_skip_ws(data, pos);
            continue;
        }
        if data[*pos] == 0x5D {
            *pos += 1;
            return TAIL_COMPLETE;
        }
        return TAIL_INVALID;
    }
}

/// Scan one object's members, recording complete-key spans.
///
/// pos must be at `{`. Members whose key token is complete append to out,
/// even when the colon or value is cut off (with an empty or partial value
/// span); the scan stops at the first incomplete key, the closing brace, or
/// a definite syntax error, and returns the object verdict. Depth
/// accounting matches tail_object exactly, so verdicts agree with
/// classify_tail on the same bytes.
pub fn tail_scan_members(
    data: &[u8],
    pos: &mut usize,
    depth: usize,
    max_depth: usize,
    out: &mut Vec<TailMember>,
) -> u8 {
    if depth + 1 > max_depth {
        return TAIL_INVALID;
    }
    *pos += 1;
    tail_skip_ws(data, pos);
    if *pos >= data.len() {
        return TAIL_INCOMPLETE;
    }
    if data[*pos] == 0x7D {
        *pos += 1;
        return TAIL_COMPLETE;
    }
    loop {
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] != 0x22 {
            return TAIL_INVALID;
        }
        let mut m = TailMember {
            key_start: *pos,
            key_end: *pos,
            key_verdict: TAIL_INVALID,
            val_start: *pos,
            val_end: *pos,
            val_verdict: TAIL_INVALID,
        };
        m.key_verdict = tail_string(data, pos);
        m.key_end = *pos;
        if m.key_verdict != TAIL_COMPLETE {
            return m.key_verdict;
        }
        tail_skip_ws(data, pos);
        let colon = tail_expect(data, pos, 0x3A);
        if colon != TAIL_COMPLETE {
            // The key is complete even though its value never starts:
            // expose it so duplicate/unknown-key checks see it, with an
            // empty value span.
            m.val_start = *pos;
            m.val_end = *pos;
            m.val_verdict = TAIL_INCOMPLETE;
            out.push(m);
            return colon;
        }
        tail_skip_ws(data, pos);
        m.val_start = *pos;
        m.val_verdict = tail_value(data, pos, depth + 1, max_depth);
        m.val_end = *pos;
        let verdict = m.val_verdict;
        out.push(m);
        if verdict != TAIL_COMPLETE {
            return verdict;
        }
        tail_skip_ws(data, pos);
        if *pos >= data.len() {
            return TAIL_INCOMPLETE;
        }
        if data[*pos] == 0x2C {
            *pos += 1;
            tail_skip_ws(data, pos);
            continue;
        }
        if data[*pos] == 0x7D {
            *pos += 1;
            return TAIL_COMPLETE;
        }
        return TAIL_INVALID;
    }
}

/// Classify final-record bytes without raising.
///
/// Returns TAIL_COMPLETE when the bytes hold exactly one JSON value,
/// TAIL_INCOMPLETE when the bytes could still grow into one (input ended
/// mid-value), and TAIL_INVALID for definite corruption. Framing only:
/// complete values may still fail schema validation downstream, and
/// surrogate pairing is not checked here.
pub fn classify_tail(data: &[u8]) -> u8 {
    classify_tail_depth(data, MAX_TAIL_DEPTH)
}

fn classify_tail_depth(data: &[u8], max_depth: usize) -> u8 {
    let mut pos = 0;
    tail_skip_ws(data, &mut pos);
    if pos >= data.len() {
        return TAIL_INVALID;
    }
    let val = tail_value(data, &mut pos, 0, max_depth);
    if val != TAIL_COMPLETE {
        return val;
    }
    tail_skip_ws(data, &mut pos);
    if pos >= data.len() {
        return TAIL_COMPLETE;
    }
    TAIL_INVALID
}

/// Mirror of parse_event's accepted top-level keys.
fn top_field_known(key: &str) -> bool {
    TOP_FULL_KEYS.contains(&key)
}

/// Mirror of the per-context accepted keys, as slices so comma
/// exhaustion can count missing members against the same lists.
const SOURCE_KEYS: &[&str] = &[
    "hook",
    "backend",
    "profile_id",
    "measurement",
    "correlation",
];

const OBSERVER_KEYS: &[&str] = &["cpu", "pid", "tgid", "comm", "cgroup_id", "relation"];

const SCOPE_KEYS: &[&str] = &["device_id", "profile_id"];

const INTERVAL_KEYS: &[&str] = &["start", "end", "uncertainty"];

const QUALITY_KEYS: &[&str] = &["detail", "aggregate", "identity", "baseline", "terminal"];

const CHANNEL_KEYS: &[&str] = &["status", "loss_count"];

const CALLER_KEYS: &[&str] = &["status", "class", "label"];

const BOUNCE_KEYS: &[&str] = &["device_id", "requested_bytes", "forced", "operation_id"];

const MAP_KEYS: &[&str] = &[
    "operation_id",
    "success",
    "mapping_id",
    "return_code",
    "mapped_bytes",
    "wire_generation",
    "wire_identity",
];

const UNMAP_KEYS: &[&str] = &["mapping_id", "wire_generation", "wire_identity"];

const COPY_KEYS: &[&str] = &[
    "operation_id",
    "mapping_id",
    "direction",
    "bytes",
    "pool_private",
    "offset_past_allocation",
];

const SYNC_KEYS: &[&str] = &[
    "operation_id",
    "mapping_id",
    "offset_known",
    "offset",
    "length",
];

const TRANSITION_KEYS: &[&str] = &[
    "region_id",
    "requested_state",
    "success",
    "return_code",
    "offset",
    "length",
    "address_space",
    "resolution",
    "generation",
    "direction",
    "requested_native_pages",
    "requested_pages",
    "requested_bytes",
    "size_reason",
    "page_size",
    "native_result",
    "operation_token",
    "entry_ns",
    "epoch",
    "membership",
    "region",
    "region_reason",
    "effect",
    "caller",
];

const POOL_KEYS: &[&str] = &[
    "pool_id",
    "used_bytes",
    "capacity_bytes",
    "unit",
    "allocator",
    "unit_bytes",
    "hiwater_bytes",
    "reason",
];

const GAP_KEYS: &[&str] = &[
    "channel",
    "lost_count",
    "reason",
    "window_start_ns",
    "window_end_ns",
];

const MARKER_KEYS: &[&str] = &["text"];

const COUNTER_KEYS: &[&str] = &["counter_id", "epoch", "scope", "value", "unit"];

const FACT_KEYS: &[&str] = &[
    "evidence_id",
    "source_id",
    "epoch",
    "operation_id",
    "kind",
    "direction",
    "generation",
    "offset",
    "length_bytes",
    "native_result",
    "caller_class",
    "peer_class",
    "clock_domain",
    "observed_interval",
    "semantics",
    "quality",
    "object_token",
    "object_token_reason",
    "parent_operation_id",
    "parent_operation_id_reason",
    "native_result_reason",
];

fn source_field_known(key: &str) -> bool {
    SOURCE_KEYS.contains(&key)
}

fn observer_field_known(key: &str) -> bool {
    OBSERVER_KEYS.contains(&key)
}

fn scope_field_known(key: &str) -> bool {
    SCOPE_KEYS.contains(&key)
}

fn interval_field_known(key: &str) -> bool {
    INTERVAL_KEYS.contains(&key)
}

fn quality_field_known(key: &str) -> bool {
    QUALITY_KEYS.contains(&key)
}

fn channel_field_known(key: &str) -> bool {
    CHANNEL_KEYS.contains(&key)
}

fn caller_field_known(key: &str) -> bool {
    CALLER_KEYS.contains(&key)
}

/// Accepted nested keys of one data kind, if it names any.
fn data_key_set(kind: &str) -> Option<&'static [&'static str]> {
    match kind {
        "bounce_attempt" => Some(BOUNCE_KEYS),
        "map_result" => Some(MAP_KEYS),
        "unmap" => Some(UNMAP_KEYS),
        "copy" => Some(COPY_KEYS),
        "sync_request" => Some(SYNC_KEYS),
        "transition_result" => Some(TRANSITION_KEYS),
        "pool_sample" => Some(POOL_KEYS),
        "gap" => Some(GAP_KEYS),
        "marker" => Some(MARKER_KEYS),
        "counter_snapshot" => Some(COUNTER_KEYS),
        "exposure_fact" => Some(FACT_KEYS),
        _ => None,
    }
}

/// Accepted keys of one nested object context, if it names any.
fn ctx_key_set(ctx: &str, kind: &str) -> Option<&'static [&'static str]> {
    match ctx {
        "source" => Some(SOURCE_KEYS),
        "observer" => Some(OBSERVER_KEYS),
        "scope" => Some(SCOPE_KEYS),
        "interval" => Some(INTERVAL_KEYS),
        "quality" => Some(QUALITY_KEYS),
        "channel" => Some(CHANNEL_KEYS),
        "caller" => Some(CALLER_KEYS),
        "data" => data_key_set(kind),
        _ => None,
    }
}

/// Mirror of the per-kind data parsers' accepted keys.
fn data_field_known(kind: &str, key: &str) -> bool {
    data_key_set(kind).is_some_and(|set| set.contains(&key))
}

/// Accepted JSON value shapes as (ctx, kind, key, lead) rows.
///
/// Mirrors the value parser each model parser applies per key: s string,
/// b boolean, n number, o object, S string-or-null, N number-or-null. A
/// truncated value whose first byte cannot grow into its shape is
/// definitively invalid.
const TYPE_ROWS: &[(&str, &str, &str, &str)] = &[
    ("top", "", "schema_version", "s"),
    ("top", "", "session_id", "s"),
    ("top", "", "seq", "s"),
    ("top", "", "ts_ns", "s"),
    ("top", "", "kind", "s"),
    ("top", "", "source", "o"),
    ("top", "", "observer_context", "o"),
    ("top", "", "data", "o"),
    ("source", "", "hook", "s"),
    ("source", "", "backend", "s"),
    ("source", "", "profile_id", "s"),
    ("source", "", "measurement", "s"),
    ("source", "", "correlation", "s"),
    ("observer", "", "cpu", "n"),
    ("observer", "", "pid", "n"),
    ("observer", "", "tgid", "n"),
    ("observer", "", "comm", "s"),
    ("observer", "", "cgroup_id", "s"),
    ("observer", "", "relation", "s"),
    ("scope", "", "device_id", "S"),
    ("scope", "", "profile_id", "s"),
    ("interval", "", "start", "s"),
    ("interval", "", "end", "s"),
    ("interval", "", "uncertainty", "s"),
    ("quality", "", "detail", "o"),
    ("quality", "", "aggregate", "o"),
    ("quality", "", "identity", "o"),
    ("quality", "", "baseline", "o"),
    ("quality", "", "terminal", "o"),
    ("channel", "", "status", "s"),
    ("channel", "", "loss_count", "S"),
    ("caller", "", "status", "s"),
    ("caller", "", "class", "S"),
    ("caller", "", "label", "S"),
    ("data", "bounce_attempt", "device_id", "s"),
    ("data", "bounce_attempt", "requested_bytes", "s"),
    ("data", "bounce_attempt", "forced", "b"),
    ("data", "bounce_attempt", "operation_id", "s"),
    ("data", "map_result", "operation_id", "s"),
    ("data", "map_result", "success", "b"),
    ("data", "map_result", "mapping_id", "S"),
    ("data", "map_result", "return_code", "N"),
    ("data", "map_result", "mapped_bytes", "S"),
    ("data", "map_result", "wire_generation", "S"),
    ("data", "map_result", "wire_identity", "S"),
    ("data", "unmap", "mapping_id", "S"),
    ("data", "unmap", "wire_generation", "S"),
    ("data", "unmap", "wire_identity", "S"),
    ("data", "copy", "operation_id", "s"),
    ("data", "copy", "mapping_id", "S"),
    ("data", "copy", "direction", "s"),
    ("data", "copy", "bytes", "s"),
    ("data", "copy", "pool_private", "b"),
    ("data", "copy", "offset_past_allocation", "b"),
    ("data", "sync_request", "operation_id", "s"),
    ("data", "sync_request", "mapping_id", "S"),
    ("data", "sync_request", "offset_known", "b"),
    ("data", "sync_request", "offset", "S"),
    ("data", "sync_request", "length", "s"),
    ("data", "transition_result", "region_id", "s"),
    ("data", "transition_result", "requested_state", "s"),
    ("data", "transition_result", "success", "b"),
    ("data", "transition_result", "return_code", "N"),
    ("data", "transition_result", "offset", "s"),
    ("data", "transition_result", "length", "s"),
    ("data", "transition_result", "address_space", "s"),
    ("data", "transition_result", "resolution", "s"),
    ("data", "transition_result", "generation", "n"),
    ("data", "transition_result", "direction", "s"),
    ("data", "transition_result", "requested_native_pages", "n"),
    ("data", "transition_result", "requested_pages", "S"),
    ("data", "transition_result", "requested_bytes", "S"),
    ("data", "transition_result", "size_reason", "S"),
    ("data", "transition_result", "page_size", "s"),
    ("data", "transition_result", "native_result", "n"),
    ("data", "transition_result", "operation_token", "S"),
    ("data", "transition_result", "entry_ns", "S"),
    ("data", "transition_result", "epoch", "s"),
    ("data", "transition_result", "membership", "s"),
    ("data", "transition_result", "region", "u"),
    ("data", "transition_result", "region_reason", "s"),
    ("data", "transition_result", "effect", "s"),
    ("data", "transition_result", "caller", "o"),
    ("data", "pool_sample", "pool_id", "s"),
    ("data", "pool_sample", "used_bytes", "S"),
    ("data", "pool_sample", "capacity_bytes", "S"),
    ("data", "pool_sample", "unit", "s"),
    ("data", "pool_sample", "allocator", "s"),
    ("data", "pool_sample", "unit_bytes", "s"),
    ("data", "pool_sample", "hiwater_bytes", "S"),
    ("data", "pool_sample", "reason", "s"),
    ("data", "gap", "channel", "s"),
    ("data", "gap", "lost_count", "S"),
    ("data", "gap", "reason", "s"),
    ("data", "gap", "window_start_ns", "s"),
    ("data", "gap", "window_end_ns", "s"),
    ("data", "marker", "text", "s"),
    ("data", "counter_snapshot", "counter_id", "s"),
    ("data", "counter_snapshot", "epoch", "s"),
    ("data", "counter_snapshot", "scope", "o"),
    ("data", "counter_snapshot", "value", "s"),
    ("data", "counter_snapshot", "unit", "s"),
    ("data", "exposure_fact", "evidence_id", "s"),
    ("data", "exposure_fact", "source_id", "s"),
    ("data", "exposure_fact", "epoch", "s"),
    ("data", "exposure_fact", "operation_id", "s"),
    ("data", "exposure_fact", "kind", "s"),
    ("data", "exposure_fact", "direction", "s"),
    ("data", "exposure_fact", "generation", "s"),
    ("data", "exposure_fact", "offset", "s"),
    ("data", "exposure_fact", "length_bytes", "s"),
    ("data", "exposure_fact", "native_result", "N"),
    ("data", "exposure_fact", "caller_class", "s"),
    ("data", "exposure_fact", "peer_class", "s"),
    ("data", "exposure_fact", "clock_domain", "s"),
    ("data", "exposure_fact", "observed_interval", "o"),
    ("data", "exposure_fact", "semantics", "s"),
    ("data", "exposure_fact", "quality", "o"),
    ("data", "exposure_fact", "object_token", "S"),
    ("data", "exposure_fact", "object_token_reason", "s"),
    ("data", "exposure_fact", "parent_operation_id", "S"),
    ("data", "exposure_fact", "parent_operation_id_reason", "s"),
    ("data", "exposure_fact", "native_result_reason", "s"),
];

/// Canonical-u64 string fields: `(ctx, kind, key, positive)`.
///
/// Values parse under `parse_u64_field`; `positive` fields additionally
/// refuse zero (pool unit size, journal epoch). Raw JSON integers are
/// never u64 fields: see [`INT_ROWS`].
const U64_ROWS: &[(&str, &str, &str, bool)] = &[
    ("top", "", "seq", false),
    ("top", "", "ts_ns", false),
    ("data", "bounce_attempt", "requested_bytes", false),
    ("data", "map_result", "mapped_bytes", false),
    ("data", "map_result", "wire_generation", false),
    ("data", "unmap", "wire_generation", false),
    ("data", "copy", "bytes", false),
    ("data", "sync_request", "offset", false),
    ("data", "sync_request", "length", false),
    ("data", "transition_result", "offset", false),
    ("data", "transition_result", "length", false),
    ("data", "transition_result", "requested_pages", false),
    ("data", "transition_result", "requested_bytes", false),
    ("data", "transition_result", "operation_token", false),
    ("data", "transition_result", "entry_ns", false),
    ("data", "transition_result", "epoch", true),
    ("data", "pool_sample", "used_bytes", false),
    ("data", "pool_sample", "capacity_bytes", false),
    ("data", "pool_sample", "unit_bytes", true),
    ("data", "pool_sample", "hiwater_bytes", false),
    ("data", "gap", "lost_count", false),
    ("data", "gap", "window_start_ns", false),
    ("data", "gap", "window_end_ns", false),
    ("data", "counter_snapshot", "epoch", false),
    ("data", "counter_snapshot", "value", false),
    ("data", "exposure_fact", "epoch", false),
    ("data", "exposure_fact", "generation", false),
    ("data", "exposure_fact", "offset", false),
    ("data", "exposure_fact", "length_bytes", false),
    ("interval", "", "start", false),
    ("interval", "", "end", false),
    ("interval", "", "uncertainty", false),
    ("channel", "", "loss_count", false),
];

/// Opaque-identifier string fields: `[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}`.
///
/// Both the event parsers and the exposure model enforce this grammar,
/// so one prefix rule covers complete and cut values alike.
const ID_ROWS: &[(&str, &str, &str)] = &[
    ("data", "bounce_attempt", "device_id"),
    ("data", "bounce_attempt", "operation_id"),
    ("data", "map_result", "operation_id"),
    ("data", "map_result", "mapping_id"),
    ("data", "unmap", "mapping_id"),
    ("data", "copy", "operation_id"),
    ("data", "copy", "mapping_id"),
    ("data", "sync_request", "operation_id"),
    ("data", "sync_request", "mapping_id"),
    ("data", "transition_result", "region_id"),
    ("data", "pool_sample", "pool_id"),
    ("data", "pool_sample", "allocator"),
    ("data", "exposure_fact", "evidence_id"),
    ("data", "exposure_fact", "operation_id"),
    ("data", "exposure_fact", "kind"),
    ("data", "exposure_fact", "direction"),
    ("data", "exposure_fact", "caller_class"),
    ("data", "exposure_fact", "object_token"),
    ("data", "exposure_fact", "parent_operation_id"),
    ("data", "exposure_fact", "object_token_reason"),
    ("data", "exposure_fact", "parent_operation_id_reason"),
    ("data", "exposure_fact", "native_result_reason"),
    ("scope", "", "device_id"),
    ("observer", "", "cgroup_id"),
];

/// Closed-vocabulary string fields with their admitted values.
///
/// Parser-enforced rows (wire identities, copy direction, pool unit and
/// reason, gap channel, legacy transition enums) duplicate what the
/// synthetic parse already refuses; they exist so cut values prefix-check
/// against the same lists. Model-enforced rows (fact source, peer, clock
/// and semantics, journal payload enums, channel and caller status) are
/// the only complete-value check their fields get.
const VOCAB_ROWS: &[(&str, &str, &str, &[&str])] = &[
    (
        "data",
        "map_result",
        "wire_identity",
        &["known", "unassigned"],
    ),
    ("data", "unmap", "wire_identity", &["known", "miss"]),
    (
        "data",
        "copy",
        "direction",
        &["original_to_bounce", "bounce_to_original"],
    ),
    (
        "data",
        "transition_result",
        "requested_state",
        &["shared", "private"],
    ),
    (
        "data",
        "transition_result",
        "address_space",
        &["guest_physical", "kernel_virtual", "iova", "identity_only"],
    ),
    (
        "data",
        "transition_result",
        "resolution",
        &["resolved", "unresolved"],
    ),
    ("data", "pool_sample", "unit", &["bytes", "unknown"]),
    (
        "data",
        "pool_sample",
        "reason",
        &["denied", "absent", "unparseable"],
    ),
    (
        "data",
        "gap",
        "channel",
        &["detail", "aggregate", "correlation", "baseline", "terminal"],
    ),
    ("data", "exposure_fact", "source_id", &EXPOSURE_SOURCES),
    ("data", "exposure_fact", "peer_class", &PEER_CLASSES),
    ("data", "exposure_fact", "clock_domain", &CLOCK_DOMAINS),
    ("data", "exposure_fact", "semantics", &SEMANTICS),
    (
        "data",
        "transition_result",
        "direction",
        &["encrypt", "decrypt"],
    ),
    (
        "data",
        "transition_result",
        "membership",
        &["admitted", "unmatched_exit"],
    ),
    ("data", "transition_result", "page_size", &["4096"]),
    ("data", "transition_result", "effect", &["request_only"]),
    (
        "data",
        "transition_result",
        "region_reason",
        &["request_only_source"],
    ),
    ("channel", "", "status", &QUALITY_STATUSES),
    (
        "source",
        "",
        "measurement",
        &["observed", "derived", "estimated"],
    ),
    ("source", "", "correlation", &["direct", "unpaired"]),
    ("observer", "", "relation", &["execution_context_only"]),
    (
        "caller",
        "",
        "status",
        &[
            "disabled",
            "resolved",
            "unresolved",
            "ambiguous",
            "truncated",
        ],
    ),
    (
        "caller",
        "",
        "label",
        &[
            "mv_command_set [memveil_region_oracle]",
            "mv_restore [memveil_region_oracle]",
            "swiotlb_init_late",
            "swiotlb_alloc_tlb",
            "swiotlb_free_tlb",
            "swiotlb_exit",
            "dma_set_decrypted",
            "dma_set_encrypted",
            "dma_direct_alloc",
            "dma_direct_free",
        ],
    ),
    ("caller", "", "class", &["owned", "swiotlb", "direct_dma"]),
];

/// Length-bounded free-text fields with their code-point cap.
///
/// Only the maximum constrains cuts (short content still extends); the
/// minimum is enforced on complete values by the parsers.
const BOUNDED_ROWS: &[(&str, &str, &str, usize)] = &[
    ("source", "", "hook", 256),
    ("source", "", "backend", 64),
    ("source", "", "profile_id", 128),
    ("scope", "", "profile_id", 128),
    ("data", "gap", "reason", 512),
    ("data", "marker", "text", 256),
    ("data", "counter_snapshot", "counter_id", 128),
    ("data", "counter_snapshot", "unit", 32),
    ("observer", "", "comm", 64),
];

/// Raw-integer fields with their admitted `[min, max]` range.
///
/// Journal natives are int32; the transition generation is positive;
/// the rest span int64. Quoted u64 strings live in [`U64_ROWS`].
const INT_ROWS: &[(&str, &str, &str, i64, i64)] = &[
    (
        "data",
        "transition_result",
        "requested_native_pages",
        i32::MIN as i64,
        i32::MAX as i64,
    ),
    (
        "data",
        "transition_result",
        "native_result",
        i32::MIN as i64,
        i32::MAX as i64,
    ),
    ("data", "transition_result", "generation", 1, i64::MAX),
    ("data", "exposure_fact", "native_result", i64::MIN, i64::MAX),
    ("data", "map_result", "return_code", i64::MIN, i64::MAX),
    (
        "data",
        "transition_result",
        "return_code",
        i64::MIN,
        i64::MAX,
    ),
    ("observer", "", "cpu", 0, MAX_CPU),
    ("observer", "", "pid", 0, MAX_PID),
    ("observer", "", "tgid", 0, MAX_PID),
];

/// Look up one field's expected JSON shape code, or "".
fn expected_lead(ctx: &str, kind: &str, key: &str) -> &'static str {
    for (c, k, f, lead) in TYPE_ROWS {
        if *c == ctx && *k == kind && *f == key {
            return lead;
        }
    }
    ""
}

/// True when a cut scalar prefix can still complete this JSON shape.
///
/// Strings only need their opening quote (the rest is content, and every
/// escape still extends); literals and integers must stay prefix-compatible
/// (`nx` never grows into `null`, `1e` never into an integer). All schema
/// numbers are integers, so float forms fail everywhere. Empty cuts
/// constrain nothing.
fn cut_scalar_ok(lead: &str, cut: &[u8]) -> bool {
    if cut.is_empty() {
        return true;
    }
    match lead {
        "s" => cut[0] == 0x22,
        "S" => cut[0] == 0x22 || b"null".starts_with(cut),
        "b" => b"true".starts_with(cut) || b"false".starts_with(cut),
        "n" => int_prefix_ok(cut),
        "N" => int_prefix_ok(cut) || b"null".starts_with(cut),
        "u" => b"null".starts_with(cut),
        "o" => cut[0] == 0x7B,
        _ => true,
    }
}

/// True when bytes can still grow into a plain JSON integer.
fn int_prefix_ok(cut: &[u8]) -> bool {
    let digits = cut.strip_prefix(b"-").unwrap_or(cut);
    if digits.is_empty() {
        return true;
    }
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    true
}

fn u64_row(ctx: &str, kind: &str, key: &str) -> Option<bool> {
    U64_ROWS
        .iter()
        .find(|(c, k, f, _)| *c == ctx && *k == kind && *f == key)
        .map(|(_, _, _, positive)| *positive)
}

fn id_row(ctx: &str, kind: &str, key: &str) -> bool {
    ID_ROWS
        .iter()
        .any(|(c, k, f)| *c == ctx && *k == kind && *f == key)
}

fn vocab_row(ctx: &str, kind: &str, key: &str) -> Option<&'static [&'static str]> {
    VOCAB_ROWS
        .iter()
        .find(|(c, k, f, _)| *c == ctx && *k == kind && *f == key)
        .map(|(_, _, _, vocab)| *vocab)
}

fn bounded_row(ctx: &str, kind: &str, key: &str) -> Option<usize> {
    BOUNDED_ROWS
        .iter()
        .find(|(c, k, f, _)| *c == ctx && *k == kind && *f == key)
        .map(|(_, _, _, max)| *max)
}

fn int_row(ctx: &str, kind: &str, key: &str) -> Option<(i64, i64)> {
    INT_ROWS
        .iter()
        .find(|(c, k, f, _, _)| *c == ctx && *k == kind && *f == key)
        .map(|(_, _, _, min, max)| (*min, *max))
}

/// Decoded cut string content.
///
/// `text` is the decoded prefix. `pending` means trailing bytes still
/// decode (an incomplete escape or split sequence adds at least one more
/// character); `pending_utf8` narrows it to a split UTF-8 sequence, whose
/// character is necessarily non-ASCII. `Malformed` mirrors the product
/// string parser exactly: bad escapes, lone surrogates, stray bytes,
/// overlong sequences, and raw controls all fail there too.
enum CutText {
    Decoded {
        text: String,
        pending: bool,
        pending_utf8: bool,
        pending_hex: Option<(u32, u32)>,
    },
    Malformed,
}

/// Decode cut string content: the bytes after the opening quote.
///
/// Complete escapes decode (simple ones, `\u` units, surrogate pairs);
/// anything truncated at the end marks `pending` instead of failing.
/// Malformed input fails exactly where `parse_string` fails it.
fn decode_cut_content(content: &[u8]) -> CutText {
    fn done(
        out: Vec<u8>,
        pending: bool,
        pending_utf8: bool,
        pending_hex: Option<(u32, u32)>,
    ) -> CutText {
        match String::from_utf8(out) {
            Ok(text) => CutText::Decoded {
                text,
                pending,
                pending_utf8,
                pending_hex,
            },
            Err(_) => CutText::Malformed,
        }
    }
    /// Code-point range forced by validated leading hex digits, if any.
    fn hex_range(digits: &[u8]) -> Option<(u32, u32)> {
        if digits.is_empty() || digits.len() > 3 {
            return None;
        }
        let mut prefix: u32 = 0;
        for b in digits {
            prefix = prefix * 16 + hex_val(*b)?;
        }
        let shift = 4 * (4 - digits.len() as u32);
        Some((prefix << shift, ((prefix + 1) << shift) - 1))
    }
    fn hex_val(b: u8) -> Option<u32> {
        match b {
            b'0'..=b'9' => Some(u32::from(b - b'0')),
            b'A'..=b'F' => Some(u32::from(b - b'A') + 10),
            b'a'..=b'f' => Some(u32::from(b - b'a') + 10),
            _ => None,
        }
    }
    fn push_utf8(out: &mut Vec<u8>, cp: u32) {
        if cp < 0x80 {
            out.push(cp as u8);
        } else if cp < 0x800 {
            out.push((0xC0 | (cp >> 6)) as u8);
            out.push((0x80 | (cp & 0x3F)) as u8);
        } else if cp < 0x10000 {
            out.push((0xE0 | (cp >> 12)) as u8);
            out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
            out.push((0x80 | (cp & 0x3F)) as u8);
        } else {
            out.push((0xF0 | (cp >> 18)) as u8);
            out.push((0x80 | ((cp >> 12) & 0x3F)) as u8);
            out.push((0x80 | ((cp >> 6) & 0x3F)) as u8);
            out.push((0x80 | (cp & 0x3F)) as u8);
        }
    }
    let mut out: Vec<u8> = Vec::new();
    let mut i = 0;
    while i < content.len() {
        let b = content[i];
        if b == b'\\' {
            if i + 1 >= content.len() {
                return done(out, true, false, None);
            }
            let e = content[i + 1];
            match e {
                b'"' => {
                    out.push(b'"');
                    i += 2;
                }
                b'\\' => {
                    out.push(b'\\');
                    i += 2;
                }
                b'/' => {
                    out.push(b'/');
                    i += 2;
                }
                b'b' => {
                    out.push(0x08);
                    i += 2;
                }
                b'f' => {
                    out.push(0x0C);
                    i += 2;
                }
                b'n' => {
                    out.push(0x0A);
                    i += 2;
                }
                b'r' => {
                    out.push(0x0D);
                    i += 2;
                }
                b't' => {
                    out.push(0x09);
                    i += 2;
                }
                b'u' => {
                    if i + 6 > content.len() {
                        let have = &content[i + 2..];
                        if !have.iter().all(|b| hex_val(*b).is_some()) {
                            return CutText::Malformed;
                        }
                        if let Some((lo, hi)) = hex_range(have) {
                            if lo >= 0xDC00 && hi < 0xE000 {
                                return CutText::Malformed;
                            }
                            if lo > 0x7F {
                                return done(out, true, true, None);
                            }
                            return done(out, true, false, Some((lo, hi)));
                        }
                        return done(out, true, false, None);
                    }
                    let mut unit: u32 = 0;
                    for k in 0..4 {
                        match hex_val(content[i + 2 + k]) {
                            Some(d) => unit = unit * 16 + d,
                            None => return CutText::Malformed,
                        }
                    }
                    i += 6;
                    if (0xD800..0xDC00).contains(&unit) {
                        // A high unit only completes paired astral text.
                        if i >= content.len() {
                            return done(out, true, true, None);
                        }
                        if content[i] != b'\\' {
                            return CutText::Malformed;
                        }
                        if i + 1 >= content.len() {
                            return done(out, true, true, None);
                        }
                        if content[i + 1] != b'u' {
                            return CutText::Malformed;
                        }
                        if i + 6 > content.len() {
                            let have = &content[i + 2..];
                            if !have.iter().all(|b| hex_val(*b).is_some()) {
                                return CutText::Malformed;
                            }
                            // The pending unit must still admit a low
                            // surrogate: partial hex already outside
                            // DC00-DFFF can never pair the high unit.
                            if let Some((lo, hi)) = hex_range(have)
                                && (hi < 0xDC00 || lo > 0xDFFF)
                            {
                                return CutText::Malformed;
                            }
                            return done(out, true, true, None);
                        }
                        let mut low: u32 = 0;
                        for k in 0..4 {
                            match hex_val(content[i + 2 + k]) {
                                Some(d) => low = low * 16 + d,
                                None => return CutText::Malformed,
                            }
                        }
                        if !(0xDC00..0xE000).contains(&low) {
                            return CutText::Malformed;
                        }
                        push_utf8(&mut out, 0x10000 + ((unit - 0xD800) << 10) + (low - 0xDC00));
                        i += 6;
                    } else if (0xD800..0xE000).contains(&unit) {
                        return CutText::Malformed;
                    } else {
                        push_utf8(&mut out, unit);
                    }
                }
                _ => return CutText::Malformed,
            }
            continue;
        }
        if b < 0x20 {
            return CutText::Malformed;
        }
        if b < 0x80 {
            out.push(b);
            i += 1;
            continue;
        }
        let width = if b < 0xC2 {
            return CutText::Malformed;
        } else if b < 0xE0 {
            2
        } else if b < 0xF0 {
            3
        } else if b < 0xF5 {
            4
        } else {
            return CutText::Malformed;
        };
        if i + width > content.len() {
            return done(out, true, true, None);
        }
        for k in 1..width {
            if !(0x80..0xC0).contains(&content[i + k]) {
                return CutText::Malformed;
            }
        }
        if width == 3 {
            if b == 0xE0 && content[i + 1] < 0xA0 {
                return CutText::Malformed;
            }
            if b == 0xED && content[i + 1] >= 0xA0 {
                return CutText::Malformed;
            }
        }
        if width == 4 {
            if b == 0xF0 && content[i + 1] < 0x90 {
                return CutText::Malformed;
            }
            if b == 0xF4 && content[i + 1] > 0x8F {
                return CutText::Malformed;
            }
        }
        out.extend_from_slice(&content[i..i + width]);
        i += width;
    }
    done(out, false, false, None)
}

/// True when a code-point range still admits an identifier character.
///
/// Start positions need alphanumerics or underscore, later ones add dot
/// and dash; astral-only ranges admit nothing.
fn id_range_admits(range: (u32, u32), start: bool) -> bool {
    let (lo, hi) = range;
    if lo > 0x7F {
        return false;
    }
    let hi = hi.min(0x7F);
    const START: &[(u32, u32)] = &[(0x30, 0x39), (0x41, 0x5A), (0x5F, 0x5F), (0x61, 0x7A)];
    const REST: &[(u32, u32)] = &[
        (0x2D, 0x2D),
        (0x2E, 0x2E),
        (0x30, 0x39),
        (0x41, 0x5A),
        (0x5F, 0x5F),
        (0x61, 0x7A),
    ];
    let classes = if start { START } else { REST };
    classes.iter().any(|(from, to)| lo <= *to && *from <= hi)
}

/// True when cut string content can still complete the id grammar.
///
/// The decoded prefix must match the start/rest classes, the decoded
/// length plus any pending character must fit 128 bytes, and pending
/// input must still admit a class member (split tails and hex ranges
/// decide here).
fn id_cut_ok(content: &[u8]) -> bool {
    let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(content) {
        CutText::Decoded {
            text,
            pending,
            pending_utf8,
            pending_hex,
        } => (text, pending, pending_utf8, pending_hex),
        CutText::Malformed => return false,
    };
    let raw = text.as_bytes();
    if !raw.is_empty() && !is_id_start(raw[0]) {
        return false;
    }
    if raw.len() > 1 && !raw[1..].iter().all(|b| is_id_rest(*b)) {
        return false;
    }
    if raw.len() + usize::from(pending) > 128 {
        return false;
    }
    if pending_utf8 {
        return false;
    }
    if let Some(range) = pending_hex
        && !id_range_admits(range, raw.is_empty())
    {
        return false;
    }
    true
}

/// Vocabulary values still compatible with cut string content.
///
/// Malformed content matches nothing. Otherwise values must prefix-match
/// the decoded text; pending input additionally requires room (exact
/// matches cannot close past it) and, for a split UTF-8 sequence, a
/// non-ASCII next character.
fn vocab_compatible<'a>(vocab: &[&'a str], content: &[u8]) -> Vec<&'a str> {
    let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(content) {
        CutText::Decoded {
            text,
            pending,
            pending_utf8,
            pending_hex,
        } => (text, pending, pending_utf8, pending_hex),
        CutText::Malformed => return Vec::new(),
    };
    vocab
        .iter()
        .copied()
        .filter(|value| {
            if !value.starts_with(text.as_str()) {
                return false;
            }
            if !pending {
                return true;
            }
            let Some(next) = value[text.len()..].chars().next() else {
                return false;
            };
            if pending_utf8 {
                return !next.is_ascii();
            }
            if let Some((lo, hi)) = pending_hex {
                let code = next as u32;
                return lo <= code && code <= hi;
            }
            true
        })
        .collect()
}

/// True when a code-point range still admits a decimal digit.
fn digit_range_admits(range: (u32, u32)) -> bool {
    let (lo, hi) = range;
    lo <= 0x39 && 0x30 <= hi
}

/// True when a cut u64 string can still complete canonically.
///
/// The decoded prefix must be digits without a leading zero past `0`,
/// within 20 digits and u64 range. Pending input adds at least one more
/// character, so a full-width or overflow-on-extend prefix, or a lone
/// `0`, already fails there, and split tails and digitless hex ranges
/// fail outright. `positive` additionally forbids zero itself.
fn u64_cut_ok(content: &[u8]) -> bool {
    let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(content) {
        CutText::Decoded {
            text,
            pending,
            pending_utf8,
            pending_hex,
        } => (text, pending, pending_utf8, pending_hex),
        CutText::Malformed => return false,
    };
    let digits = text.as_bytes();
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    if digits.len() > 20 {
        return false;
    }
    if digits.len() == 20 && (pending || digits > b"18446744073709551615".as_slice()) {
        return false;
    }
    // Pending input always adds a character: when the decoded value
    // already overflows on any extension, every completion fails (a
    // digit overflows, anything else breaks the digit grammar).
    if pending
        && !digits.is_empty()
        && let Ok(closed) = text.parse::<u64>()
        && closed.checked_mul(10).is_none()
    {
        return false;
    }
    if pending_utf8 {
        return false;
    }
    if let Some(range) = pending_hex
        && !digit_range_admits(range)
    {
        return false;
    }
    // Exact "0" with pending input cannot extend (leading zeros are
    // ungrammatical and anything else breaks the digits): positivity
    // itself is enforced by the bound rules, not here.
    !(digits == b"0" && pending)
}

/// True when cut string content can still fit `max` code points.
///
/// The decoded length plus any pending character must fit; pending input
/// always adds at least one more.
fn bounded_cut_ok(content: &[u8], max: usize) -> bool {
    let (text, pending) = match decode_cut_content(content) {
        CutText::Decoded { text, pending, .. } => (text, pending),
        CutText::Malformed => return false,
    };
    text.chars().count() + usize::from(pending) <= max
}

/// True when a cut raw integer can still land inside `[min, max]`.
///
/// The JSON shape (`int_prefix_ok`) is checked first by the caller: here
/// only the range binds. Short prefixes still close valid; overlong ones
/// and full-width ones past the bound cannot.
fn int_cut_ok(cut: &[u8], min: i64, max: i64) -> bool {
    if cut.is_empty() {
        return true;
    }
    let (negative, digits) = match cut.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, cut),
    };
    // A bare sign already decides against a strictly one-sided range:
    // every signed completion stays on its side of zero.
    if negative && min > 0 {
        return false;
    }
    if !negative && max < 0 {
        return false;
    }
    if digits.is_empty() {
        return true;
    }
    let bound = if negative { min } else { max };
    let bound_digits = bound.unsigned_abs().to_string();
    if digits.len() > bound_digits.len() {
        return false;
    }
    if digits.len() == bound_digits.len() && digits > bound_digits.as_bytes() {
        return false;
    }
    true
}

/// True when a member value still grows: cut, or a complete raw number
/// running to the end (only a terminator freezes its digits; closed
/// strings and literals stay frozen wherever they end).
fn value_still_grows(data: &[u8], m: &TailMember) -> bool {
    if m.val_verdict == TAIL_INCOMPLETE {
        return true;
    }
    if m.val_verdict != TAIL_COMPLETE || m.val_end < data.len() {
        return false;
    }
    let has_val = m.val_start < data.len();
    has_val && (data[m.val_start].is_ascii_digit() || data[m.val_start] == 0x2D)
}

/// True when a cut value can still complete its field's content rules.
///
/// The JSON shape leads; then, for quote-started cuts, the id pattern,
/// the closed vocabulary, the canonical u64 form, and the bounded-text
/// cap each reject content no completion can rescue. Raw-integer cuts
/// check their range instead. Fields without a row stay silent: the key
/// rule owns unknown keys, and free text constrains nothing.
fn nested_cut_ok(ctx: &str, kind: &str, key: &str, cut: &[u8]) -> bool {
    let lead = expected_lead(ctx, kind, key);
    if !lead.is_empty() && !cut_scalar_ok(lead, cut) {
        return false;
    }
    if cut.is_empty() {
        return true;
    }
    if cut[0] == 0x22 {
        let content = &cut[1..];
        if id_row(ctx, kind, key) && !id_cut_ok(content) {
            return false;
        }
        if let Some(vocab) = vocab_row(ctx, kind, key)
            && vocab_compatible(vocab, content).is_empty()
        {
            return false;
        }
        if u64_row(ctx, kind, key).is_some() && !u64_cut_ok(content) {
            return false;
        }
        if let Some(max) = bounded_row(ctx, kind, key)
            && !bounded_cut_ok(content, max)
        {
            return false;
        }
        return true;
    }
    if let Some((min, max)) = int_row(ctx, kind, key)
        && !int_cut_ok(cut, min, max)
    {
        return false;
    }
    true
}

/// Decode one complete string token; the span is exact.
fn decode_span(span: &[u8]) -> Result<String, ValidationError> {
    let mut scan = Scanner::new(span);
    scan.skip_ws();
    let out = scan.parse_string("span")?;
    scan.skip_ws();
    if !scan.at_end() {
        return Err(ValidationError::new("span", "trailing data"));
    }
    Ok(out)
}

/// Raw bytes of an unterminated key opening a new member, if any.
///
/// Scans past the last member (or the opening brace when empty) for a
/// comma followed by an opening quote whose string never closes. Returns
/// the bytes after the quote; complete, absent, and malformed keys stay
/// silent (members, closers, and framing own those).
fn cut_key_content<'a>(
    data: &'a [u8],
    members: &[TailMember],
    obj_start: usize,
) -> Option<&'a [u8]> {
    let mut p = match members.last() {
        Some(last) => {
            if last.val_verdict != TAIL_COMPLETE {
                return None;
            }
            last.val_end.min(data.len())
        }
        None => obj_start.min(data.len()),
    };
    while p < data.len() && tail_is_ws(data[p]) {
        p += 1;
    }
    if members.is_empty() {
        if p >= data.len() || data[p] != 0x7B {
            return None;
        }
        p += 1;
        while p < data.len() && tail_is_ws(data[p]) {
            p += 1;
        }
    } else {
        if p >= data.len() || data[p] != 0x2C {
            return None;
        }
        p += 1;
        while p < data.len() && tail_is_ws(data[p]) {
            p += 1;
        }
    }
    if p >= data.len() || data[p] != 0x22 {
        return None;
    }
    let content = &data[p + 1..];
    if cut_key_closed(content) {
        return None;
    }
    Some(content)
}

/// True when raw key bytes already hold an unescaped closing quote.
fn cut_key_closed(content: &[u8]) -> bool {
    let mut i = 0;
    while i < content.len() {
        match content[i] {
            b'"' => return true,
            b'\\' => i += 1,
            _ => {}
        }
        i += 1;
    }
    false
}

/// True when a cut object ends demanding another member.
///
/// A trailing comma past the last complete member forces one more; a cut
/// last member never qualifies, since its comma, if any, sits inside the
/// unfinished value.
fn comma_pending(data: &[u8], members: &[TailMember]) -> bool {
    let Some(last) = members.last() else {
        return false;
    };
    if last.val_verdict != TAIL_COMPLETE {
        return false;
    }
    let mut p = last.val_end.min(data.len());
    while p < data.len() && tail_is_ws(data[p]) {
        p += 1;
    }
    if p >= data.len() || data[p] != 0x2C {
        return false;
    }
    p += 1;
    while p < data.len() && tail_is_ws(data[p]) {
        p += 1;
    }
    p >= data.len()
}

/// True when every key of the set already has a member.
fn members_cover_set(data: &[u8], members: &[TailMember], set: &[&str]) -> bool {
    set.iter().all(|key| {
        members.iter().any(|m| {
            decode_span(&data[m.key_start..m.key_end])
                .map(|name| name.as_str() == *key)
                .unwrap_or(false)
        })
    })
}

/// True when a trailing comma arrives with no key left to take.
///
/// Every accepted key already present means the forced member duplicates
/// or invents. Contexts without a key set stay silent.
fn comma_exhausted(data: &[u8], members: &[TailMember], ctx: &str, kind: &str) -> bool {
    if !comma_pending(data, members) {
        return false;
    }
    let Some(set) = ctx_key_set(ctx, kind) else {
        return false;
    };
    members_cover_set(data, members, set)
}

/// Copy keys admittable under legacy versions (no gated flags).
const COPY_LEGACY_KEYS: &[&str] = &["operation_id", "mapping_id", "direction", "bytes"];

/// Transition keys admittable under journal versions.
const TRANSITION_JOURNAL_KEYS: &[&str] = &[
    "requested_state",
    "direction",
    "requested_native_pages",
    "requested_pages",
    "requested_bytes",
    "size_reason",
    "page_size",
    "native_result",
    "operation_token",
    "entry_ns",
    "epoch",
    "membership",
    "region",
    "region_reason",
    "effect",
    "caller",
];

/// Transition keys admittable under legacy versions.
const TRANSITION_LEGACY_KEYS: &[&str] = &[
    "requested_state",
    "region_id",
    "success",
    "return_code",
    "offset",
    "length",
    "address_space",
    "resolution",
    "generation",
];

/// Data keys admittable under one line version, if the kind names any.
///
/// Gated keys shrink the admittable set: copy admits four under 0.1.1,
/// and transitions admit exactly one wire shape per version.
fn version_data_set(version: &str, kind: &str) -> Option<&'static [&'static str]> {
    if kind == "copy" && version != EVENT_SCHEMA_VERSION && version != EXPOSURE_EVENT_VERSION {
        return Some(COPY_LEGACY_KEYS);
    }
    if kind == "transition_result" {
        if version == JOURNAL_SCHEMA_VERSION {
            return Some(TRANSITION_JOURNAL_KEYS);
        }
        return Some(TRANSITION_LEGACY_KEYS);
    }
    data_key_set(kind)
}

/// True when a trailing comma in cut data arrives with no admittable key
/// left to take under this line version.
fn data_comma_exhausted(data: &[u8], sub: &[TailMember], version: &str, kind: &str) -> bool {
    comma_pending(data, sub) && admittable_data_keys(data, sub, version, kind).is_empty()
}

/// Decoded keys of yielded members (all complete by construction).
fn present_keys(data: &[u8], members: &[TailMember]) -> Vec<String> {
    members.iter().filter_map(|m| nested_key(data, m)).collect()
}

/// True when a fact reason key may still complete validly: its companion
/// value is not determined non-null (null, absent, and unknown companions
/// all admit the reason).
fn fact_reason_admissible(data: &[u8], sub: &[TailMember], reason: &str) -> bool {
    let value = match reason {
        "object_token_reason" => "object_token",
        "parent_operation_id_reason" => "parent_operation_id",
        "native_result_reason" => "native_result",
        _ => return true,
    };
    nested_maybe_null(data, sub, value) != Some(true)
}

/// Data keys still admittable: version-admitted, not present, and (for
/// fact reasons) with a possibly-null companion.
fn admittable_data_keys(
    data: &[u8],
    sub: &[TailMember],
    version: &str,
    kind: &str,
) -> Vec<&'static str> {
    let Some(set) = version_data_set(version, kind) else {
        return Vec::new();
    };
    let present = present_keys(data, sub);
    set.iter()
        .copied()
        .filter(|key| {
            if present.iter().any(|name| name == key) {
                return false;
            }
            if kind == "exposure_fact" {
                return fact_reason_admissible(data, sub, key);
            }
            true
        })
        .collect()
}

const TOP_FULL_KEYS: &[&str] = &[
    "schema_version",
    "session_id",
    "seq",
    "ts_ns",
    "kind",
    "source",
    "observer_context",
    "data",
];

const TOP_EXPOSURE_KEYS: &[&str] = &[
    "schema_version",
    "session_id",
    "seq",
    "ts_ns",
    "kind",
    "source",
    "data",
];

/// Top-level keys admittable under one line version.
fn version_top_set(version: &str) -> &'static [&'static str] {
    if version == EXPOSURE_EVENT_VERSION {
        TOP_EXPOSURE_KEYS
    } else {
        TOP_FULL_KEYS
    }
}

/// True when a cut key fits no still-available member.
///
/// Decoded content must prefix-match an admitted key that is neither
/// present nor ruled out; versions gate the envelope, kinds and versions
/// gate data members.
fn cut_key_rejected(
    data: &[u8],
    members: &[TailMember],
    obj_start: usize,
    available: &[&str],
) -> bool {
    let Some(content) = cut_key_content(data, members, obj_start) else {
        return false;
    };
    vocab_compatible(available, content).is_empty()
}

/// True when key is accepted in this nested object context.
fn ctx_known(ctx: &str, kind: &str, key: &str) -> bool {
    match ctx {
        "source" => source_field_known(key),
        "observer" => observer_field_known(key),
        "scope" => scope_field_known(key),
        "interval" => interval_field_known(key),
        "quality" => quality_field_known(key),
        "channel" => channel_field_known(key),
        "caller" => caller_field_known(key),
        "data" => data_field_known(kind, key),
        _ => true,
    }
}

/// True when complete keys in one nested object prove rejection.
///
/// Checks duplicates and unknown fields for every complete key, screens
/// truncated values against their expected JSON shape, direct-parses
/// complete objects where the schema is known, and recurses into the rest.
/// Complete scalar values are left to the completed-subdocument parse; only
/// key and value shape are judged here.
fn walk_keys(
    data: &[u8],
    members: &[TailMember],
    ctx: &str,
    kind: &str,
    depth: usize,
    obj_start: usize,
) -> bool {
    let mut seen = HashSet::new();
    for m in members {
        let key = match decode_span(&data[m.key_start..m.key_end]) {
            Ok(key) => key,
            Err(_) => return true,
        };
        if !seen.insert(key.clone()) {
            return true;
        }
        if !ctx.is_empty() && !ctx_known(ctx, kind, &key) {
            return true;
        }
        if m.val_verdict == TAIL_INVALID {
            return true;
        }
        let has_val = m.val_start < data.len();
        let is_obj = has_val && data[m.val_start] == 0x7B;
        let is_arr = has_val && data[m.val_start] == 0x5B;
        if !ctx.is_empty() && value_still_grows(data, m) && has_val {
            let cut = &data[m.val_start..m.val_end.min(data.len())];
            if !nested_cut_ok(ctx, kind, &key, cut) {
                return true;
            }
        }
        if m.val_verdict == TAIL_COMPLETE {
            if !is_obj {
                continue;
            }
            if ctx == "data" && key == "scope" && kind == "counter_snapshot" {
                let mut dummy = Event::default();
                let mut scan = Scanner::new(&data[m.val_start..m.val_end]);
                if parse_snapshot_scope(&mut scan, &mut dummy).is_err() {
                    return true;
                }
                continue;
            }
            // Closed fact blocks validate by content: a valid
            // interval or quality block persists into a valid
            // completion, so only a failing block is definitive.
            if ctx == "data" && key == "observed_interval" && kind == "exposure_fact" {
                if interval_block_rejected(&data[m.val_start..m.val_end]) {
                    return true;
                }
                continue;
            }
            if ctx == "data" && key == "quality" && kind == "exposure_fact" {
                if quality_block_rejected(&data[m.val_start..m.val_end]) {
                    return true;
                }
                continue;
            }
            if ctx == "quality" {
                if channel_block_rejected(&data[m.val_start..m.val_end]) {
                    return true;
                }
                continue;
            }
            if ctx == "data" && key == "caller" && kind == "transition_result" {
                if caller_block_rejected(&data[m.val_start..m.val_end]) {
                    return true;
                }
                continue;
            }
            if ctx.is_empty() {
                let mut sub = Vec::new();
                let mut p = m.val_start;
                let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
                if v == TAIL_INVALID {
                    return true;
                }
                if walk_keys(data, &sub, "", "", depth + 1, m.val_start) {
                    return true;
                }
                continue;
            }
            return true;
        }
        if is_arr && !ctx.is_empty() {
            return true;
        }
        if !is_obj {
            continue;
        }
        if ctx == "data" && key == "scope" && kind == "counter_snapshot" {
            let mut sub = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
            if v == TAIL_INVALID {
                return true;
            }
            // Scope rows carry an empty kind: passing the data kind here
            // would miss every shape lookup below.
            if walk_keys(data, &sub, "scope", "", depth + 1, m.val_start) {
                return true;
            }
            continue;
        }
        // Cut fact blocks recurse into their own rows: without this a
        // genuine cut inside an interval or a channel reads definitive.
        if ctx == "data" && key == "observed_interval" && kind == "exposure_fact" {
            let mut sub = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
            if v == TAIL_INVALID {
                return true;
            }
            if walk_keys(data, &sub, "interval", "", depth + 1, m.val_start) {
                return true;
            }
            continue;
        }
        if ctx == "data" && key == "quality" && kind == "exposure_fact" {
            let mut sub = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
            if v == TAIL_INVALID {
                return true;
            }
            if walk_keys(data, &sub, "quality", "", depth + 1, m.val_start) {
                return true;
            }
            continue;
        }
        if ctx == "quality" {
            let mut sub = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
            if v == TAIL_INVALID {
                return true;
            }
            if walk_keys(data, &sub, "channel", "", depth + 1, m.val_start) {
                return true;
            }
            continue;
        }
        if ctx == "data" && key == "caller" && kind == "transition_result" {
            let mut sub = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
            if v == TAIL_INVALID {
                return true;
            }
            if walk_keys(data, &sub, "caller", "", depth + 1, m.val_start) {
                return true;
            }
            continue;
        }
        if ctx.is_empty() {
            let mut sub = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub);
            if v == TAIL_INVALID {
                return true;
            }
            if walk_keys(data, &sub, "", "", depth + 1, m.val_start) {
                return true;
            }
            continue;
        }
        return true;
    }
    // A trailing comma with every accepted key already present forces a
    // duplicate or an invention, whatever closes next. A cut key must
    // likewise fit a still-available member; the joint loop re-checks
    // data keys per version, so this stays version-blind.
    if ctx.is_empty() {
        return false;
    }
    if comma_exhausted(data, members, ctx, kind) {
        return true;
    }
    let Some(set) = ctx_key_set(ctx, kind) else {
        return false;
    };
    let present = present_keys(data, members);
    let available: Vec<&str> = set
        .iter()
        .copied()
        .filter(|key| !present.iter().any(|name| name == key))
        .collect();
    cut_key_rejected(data, members, obj_start, &available)
}

/// Rebuild one object from its complete members, recursively.
///
/// Frozen values copy verbatim; incomplete objects rebuild from their own
/// complete members; anything else truncated (including still-growing
/// trailing numbers) drops out. The result holds no partial token, so
/// parsing it can only fail on violations already present in the tail
/// bytes.
fn completed_bytes(
    data: &[u8],
    members: &[TailMember],
    depth: usize,
    over_depth: &mut bool,
) -> Vec<u8> {
    let mut out = vec![0x7B];
    let mut first = true;
    for m in members {
        let mut use_sub = false;
        let mut sub = Vec::new();
        if m.val_verdict == TAIL_COMPLETE {
            // Verbatim below, unless the value still grows: a
            // trailing raw number is not present yet, so freezing
            // it would refuse completions that grow into agreement
            // (cut-aware rules judge those instead).
            if nested_frozen_span(data, m).is_none() {
                continue;
            }
        } else if m.val_start < data.len() && data[m.val_start] == 0x7B {
            let mut sub_members = Vec::new();
            let mut p = m.val_start;
            let v = tail_scan_members(data, &mut p, depth + 1, MAX_TAIL_DEPTH, &mut sub_members);
            if v == TAIL_INVALID {
                *over_depth = true;
                return Vec::new();
            }
            sub = completed_bytes(data, &sub_members, depth + 1, over_depth);
            if *over_depth {
                return Vec::new();
            }
            use_sub = true;
        } else {
            continue;
        }
        if !first {
            out.push(0x2C);
        }
        first = false;
        out.extend_from_slice(&data[m.key_start..m.key_end]);
        out.push(0x3A);
        if use_sub {
            out.extend_from_slice(&sub);
        } else {
            out.extend_from_slice(&data[m.val_start..m.val_end]);
        }
    }
    out.push(0x7D);
    out
}

/// Accepted line versions for tail completion sets.
///
/// Built from the frozen consts so the classifier
/// cannot drift from the parser.
const TAIL_VERSIONS: [&str; 4] = [
    EVENT_SCHEMA_VERSION_PREV,
    EVENT_SCHEMA_VERSION,
    JOURNAL_SCHEMA_VERSION,
    EXPOSURE_EVENT_VERSION,
];

/// Accepted event kinds for tail completion sets.
///
/// Mirrors the event schema kind enum; a test pins
/// the membership against the frozen schema file.
const TAIL_KINDS: [&str; 11] = [
    "bounce_attempt",
    "map_result",
    "unmap",
    "copy",
    "sync_request",
    "transition_result",
    "pool_sample",
    "gap",
    "marker",
    "counter_snapshot",
    "exposure_fact",
];

/// Vocabulary members a cut value can still complete.
///
/// Complete values decode exactly (decode failure
/// yields nothing); cut values decode their escapes,
/// then prefix-match after one optional opening quote.
/// Empty bytes constrain nothing (full set); bytes
/// that cannot start a string member constrain to
/// nothing.
fn member_completions<'a>(data: &[u8], m: &TailMember, vocab: &[&'a str]) -> Vec<&'a str> {
    if m.val_verdict == TAIL_COMPLETE {
        return match decode_span(&data[m.val_start..m.val_end]) {
            Ok(value) => vocab
                .iter()
                .copied()
                .filter(|candidate| *candidate == value)
                .collect(),
            Err(_) => Vec::new(),
        };
    }
    let end = m.val_end.min(data.len());
    if m.val_start > end {
        return Vec::new();
    }
    let mut cut = &data[m.val_start..end];
    if cut.is_empty() {
        return vocab.to_vec();
    }
    if let Some(stripped) = cut.strip_prefix(b"\"") {
        cut = stripped;
    } else {
        return Vec::new();
    }
    vocab_compatible(vocab, cut)
}

/// True when cut bytes can still equal the session id.
///
/// Complete values compare exactly; cut values must keep the session
/// id compatible, including its pending character: an unfinished
/// escape always adds one, and partial hex bounds which.
fn prefix_compatible(cut: &[u8], session_id: &str) -> bool {
    if cut.is_empty() {
        return true;
    }
    let content = match cut.strip_prefix(b"\"") {
        Some(rest) => rest,
        None => return false,
    };
    !vocab_compatible(&[session_id], content).is_empty()
}

/// Complete measurement token from a source object, if proven.
///
/// Parses complete source objects and scans cut ones for a
/// complete measurement member. Decode or shape failures
/// yield nothing: the nested walks judge shapes while
/// this feeds only the joint kind search.
fn complete_measurement(data: &[u8], members: &[TailMember]) -> Option<String> {
    for m in members {
        let key = decode_span(&data[m.key_start..m.key_end]).ok()?;
        if key != "source" {
            continue;
        }
        let has_val = m.val_start < data.len();
        if m.val_verdict == TAIL_COMPLETE {
            if !has_val || data[m.val_start] != 0x7B {
                continue;
            }
            let mut dummy = Event::default();
            let mut scan = Scanner::new(&data[m.val_start..m.val_end]);
            if parse_source(&mut scan, &mut dummy).is_err() {
                continue;
            }
            return Some(dummy.source_measurement);
        }
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        let mut sub = Vec::new();
        let mut sp = m.val_start;
        let sv = tail_scan_members(data, &mut sp, 1, MAX_TAIL_DEPTH, &mut sub);
        if sv == TAIL_INVALID {
            continue;
        }
        for member in &sub {
            let nested = match decode_span(&data[member.key_start..member.key_end]) {
                Ok(nested) => nested,
                Err(_) => continue,
            };
            if nested != "measurement" {
                continue;
            }
            if member.val_verdict == TAIL_COMPLETE {
                if let Ok(value) = decode_span(&data[member.val_start..member.val_end]) {
                    return Some(value);
                }
                continue;
            }
            // Cut values decide only when singleton-determined; the
            // shape walk owns incompatible ones.
            let span = &data[member.val_start..member.val_end.min(data.len())];
            if span.is_empty() || span[0] != 0x22 {
                continue;
            }
            if let Some(vocab) = vocab_row("source", "", "measurement") {
                let set = vocab_compatible(vocab, &span[1..]);
                if set.len() == 1 {
                    return Some(set[0].to_string());
                }
            }
        }
    }
    None
}

/// Greatest u64 a member can still complete: its complete value, or zero
/// for a bare zero cut (any extension breaks canonicity). `None` when
/// absent, unshaped, or unboundedly extendable.
fn member_u64_max(data: &[u8], members: &[TailMember], key: &str) -> Option<u64> {
    if let Some(value) = nested_u64(data, members, key) {
        return Some(value);
    }
    let m = nested_find(data, members, key)?;
    if m.val_verdict == TAIL_COMPLETE {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if span.is_empty() || span[0] != 0x22 {
        return None;
    }
    let text = match decode_cut_content(&span[1..]) {
        CutText::Decoded { text, .. } => text,
        CutText::Malformed => return None,
    };
    cut_u64_max(&text)
}

/// Largest u64 a decoded digit cut can still complete.
///
/// The digits must be canonical (no leading zero past `0`). Every
/// length from the prefix up to twenty digits contributes its range;
/// the winner is the largest range top that fits u64 range (nines
/// alone miss smaller suffixes like the `u64::MAX` tail). Pending
/// input only removes the close-it option, so the clean-cut max
/// still bounds it.
fn cut_u64_max(text: &str) -> Option<u64> {
    let digits = text.as_bytes();
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    if digits.len() > 20 {
        return None;
    }
    if digits == b"0" {
        return Some(0);
    }
    let closed: u64 = match text.parse() {
        Ok(value) => value,
        Err(_) => return None,
    };
    let mut best = closed;
    let mut scale: u64 = 10;
    for _ in digits.len()..20 {
        let lo = match closed.checked_mul(scale) {
            Some(value) => value,
            None => break,
        };
        // Range top, saturating at u64::MAX: saturation only bites
        // when the max itself carries this prefix (lo <= MAX < lo +
        // scale forces MAX[..n] == prefix), so the cap stays exact.
        best = best.max(lo.saturating_add(scale - 1));
        scale = match scale.checked_mul(10) {
            Some(value) => value,
            None => break,
        };
    }
    Some(best)
}

/// True when a decoded u64 cut admits no completion inside
/// `[floor, ceiling)`.
///
/// `pending_hex` bounds the first extension digit when a partial
/// escape forces one. Unshaped cuts (non-digits, leading zeros,
/// empty, lone zero, digitless hex, unparseable values) return
/// false: the classifier's u64 screening owns those, and the
/// determined path owns complete values and clean zeros.
fn u64_cut_misses_window(
    text: &str,
    pending: bool,
    pending_hex: Option<(u32, u32)>,
    floor: u64,
    ceiling: u64,
) -> bool {
    if let Some(range) = pending_hex
        && !digit_range_admits(range)
    {
        return false;
    }
    let digits = text.as_bytes();
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    if digits.is_empty() || digits == b"0" {
        return false;
    }
    if floor >= ceiling {
        // Degenerate windows admit nothing (sessions validate
        // start <= end, so empty windows stay possible).
        return true;
    }
    // First-extension digit range from partial hex, if any.
    let (mut first_min, mut first_max) = (0u64, 9u64);
    if let Some((lo, hi)) = pending_hex {
        first_min = u64::from(lo.max(0x30)) - 0x30;
        first_max = u64::from(hi.min(0x39)) - 0x30;
    }
    let closed: u64 = match text.parse() {
        Ok(value) => value,
        Err(_) => return false,
    };
    if !pending && closed >= floor && closed < ceiling {
        return false;
    }
    let mut scale: u64 = 10;
    for _ in 0..19 {
        let base = match closed.checked_mul(scale) {
            Some(value) => value,
            None => return true,
        };
        // Partial hex bounds the first extension digit at every
        // length; later digits run free. Without hex the range is
        // the full 0..=9.
        let tail = scale / 10;
        let lo = match base.checked_add(first_min.saturating_mul(tail)) {
            Some(value) => value,
            None => return true,
        };
        let hi = base.saturating_add(first_max.saturating_mul(tail).saturating_add(tail - 1));
        // Ranges only rise: above the ceiling ends the search,
        // an overlap hits the window, below continues longer.
        if lo >= ceiling {
            return true;
        }
        if hi >= floor {
            return false;
        }
        scale = match scale.checked_mul(10) {
            Some(value) => value,
            None => return true,
        };
    }
    true
}

/// Value start of the cut top-level data object, if it scans as one.
///
/// Mirrors `cut_data_sub`'s lookup for cut-key anchoring.
fn cut_data_start(data: &[u8], members: &[TailMember]) -> Option<usize> {
    for m in members {
        let key = decode_span(&data[m.key_start..m.key_end]).ok()?;
        if key != "data" {
            continue;
        }
        if m.val_verdict == TAIL_COMPLETE {
            continue;
        }
        let has_val = m.val_start < data.len();
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        return Some(m.val_start);
    }
    None
}

/// Sub-members of the complete top-level data object, if it scans.
///
/// The closed-data counterpart to `cut_data_sub`, for rules that join
/// complete nested values with the envelope.
fn complete_data_sub(data: &[u8], members: &[TailMember]) -> Option<Vec<TailMember>> {
    for m in members {
        let key = decode_span(&data[m.key_start..m.key_end]).ok()?;
        if key != "data" {
            continue;
        }
        if m.val_verdict != TAIL_COMPLETE {
            continue;
        }
        let has_val = m.val_start < data.len();
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        let mut sub = Vec::new();
        let mut sp = m.val_start;
        let sv = tail_scan_members(data, &mut sp, 1, MAX_TAIL_DEPTH, &mut sub);
        if sv == TAIL_INVALID {
            continue;
        }
        return Some(sub);
    }
    None
}

/// Sub-members of the cut top-level data object, if it scans cleanly.
///
/// Shared by the synthetic rebuild and the contradiction predicates: both
/// read only complete nested bytes, which persist into every completion.
/// `None` when data is absent, complete, not an object, or internally
/// invalid (the walk reports that case separately).
fn cut_data_sub(data: &[u8], members: &[TailMember]) -> Option<Vec<TailMember>> {
    for m in members {
        let key = decode_span(&data[m.key_start..m.key_end]).ok()?;
        if key != "data" {
            continue;
        }
        if m.val_verdict == TAIL_COMPLETE {
            continue;
        }
        let has_val = m.val_start < data.len();
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        let mut sub = Vec::new();
        let mut sp = m.val_start;
        let sv = tail_scan_members(data, &mut sp, 1, MAX_TAIL_DEPTH, &mut sub);
        if sv == TAIL_INVALID {
            continue;
        }
        return Some(sub);
    }
    None
}

/// Synthetic object of complete members inside cut data.
///
/// Completions only add members and closers, so complete
/// nested bytes persist into every one of them: parsing
/// this object per (version, kind) completion proves
/// nested contradictions the envelope parse cannot see
/// (its missing members mask them). `None` when no cut
/// data object holds complete members.
fn nested_data_synthetic(data: &[u8], members: &[TailMember]) -> Option<Vec<u8>> {
    let sub = cut_data_sub(data, members)?;
    let mut out = vec![0x7B];
    let mut first = true;
    for member in &sub {
        if member.val_verdict != TAIL_COMPLETE {
            continue;
        }
        // Trailing raw numbers still grow, so their value is not
        // present: freezing them here would refuse completions that
        // grow into agreement (cut-aware rules judge them instead).
        if nested_frozen_span(data, member).is_none() {
            continue;
        }
        if !first {
            out.push(0x2C);
        }
        first = false;
        out.extend_from_slice(&data[member.key_start..member.val_end]);
    }
    if first {
        return None;
    }
    out.push(0x7D);
    Some(out)
}

/// Decoded key of one nested member, if its key bytes decode.
fn nested_key(data: &[u8], m: &TailMember) -> Option<String> {
    decode_span(&data[m.key_start..m.key_end]).ok()
}

/// First nested member with this decoded key, if any.
fn nested_find<'a>(data: &[u8], sub: &'a [TailMember], key: &str) -> Option<&'a TailMember> {
    sub.iter()
        .find(|m| nested_key(data, m).as_deref() == Some(key))
}

/// Determined bool of a nested member: complete `true`/`false`, or a cut
/// prefix of exactly one literal (`tru` can only grow `true`). `None`
/// when unknown (absent, empty cut) or malformed.
fn nested_bool(data: &[u8], sub: &[TailMember], key: &str) -> Option<bool> {
    let m = nested_find(data, sub, key)?;
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        return match span {
            b"true" => Some(true),
            b"false" => Some(false),
            _ => None,
        };
    }
    if span.is_empty() {
        return None;
    }
    if b"true".starts_with(span) {
        return Some(true);
    }
    if b"false".starts_with(span) {
        return Some(false);
    }
    None
}

/// Complete canonical-u64 string value of a nested member, parsed under
/// the product's own rule. Unparseable spans stay silent: the synthetic
/// parse refuses them with a non-missing error instead.
fn nested_u64(data: &[u8], sub: &[TailMember], key: &str) -> Option<u64> {
    let m = nested_find(data, sub, key)?;
    if m.val_verdict != TAIL_COMPLETE {
        return None;
    }
    let text = decode_span(&data[m.val_start..m.val_end]).ok()?;
    parse_u64_field(&text, "tail").ok()
}

/// Largest sequence a cut seq member can still complete, if shaped.
///
/// Unshaped cuts stay silent: the classifier's u64 screening owns
/// those. Pending input only removes the close-it option, so the
/// clean-cut maximum still bounds it.
fn cut_seq_max(data: &[u8], members: &[TailMember]) -> Option<u64> {
    let m = nested_find(data, members, "seq")?;
    if m.val_verdict == TAIL_COMPLETE {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    let content = span.strip_prefix(b"\"")?;
    let text = match decode_cut_content(content) {
        CutText::Decoded { text, .. } => text,
        CutText::Malformed => return None,
    };
    cut_u64_max(&text)
}

/// Cut string content of a nested member, quote-stripped.
///
/// Complete values stay frozen and return nothing; raw cuts are not
/// strings. `None` unless string-cut-shaped.
fn nested_cut_string<'a>(data: &'a [u8], sub: &[TailMember], key: &str) -> Option<&'a [u8]> {
    let m = nested_find(data, sub, key)?;
    if m.val_verdict == TAIL_COMPLETE {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    span.strip_prefix(b"\"")
}

/// Determined u64 of a member: its complete value, or a clean `0` cut.
///
/// Growing a lone zero breaks canonicity, so closing zero is its only
/// valid completion; admission verdicts over it stay sound (grown
/// completions fail parsing instead).
fn determined_u64(data: &[u8], sub: &[TailMember], key: &str) -> Option<u64> {
    if let Some(value) = nested_u64(data, sub, key) {
        return Some(value);
    }
    let m = nested_find(data, sub, key)?;
    if m.val_verdict == TAIL_COMPLETE {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    let content = span.strip_prefix(b"\"")?;
    match decode_cut_content(content) {
        CutText::Decoded {
            text,
            pending: false,
            ..
        } if text == "0" => Some(0),
        _ => None,
    }
}

/// Determined nullness of a nested member: complete values read
/// literally; cuts decide only when prefixed (`n` can only grow `null`,
/// a quote or digit can only grow non-null). `None` when unknown.
fn nested_maybe_null(data: &[u8], sub: &[TailMember], key: &str) -> Option<bool> {
    let m = nested_find(data, sub, key)?;
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        return Some(span != b"null");
    }
    if span.is_empty() {
        return None;
    }
    if b"null".starts_with(span) {
        return Some(false);
    }
    if span[0] == 0x22 || span[0] == 0x2D || span[0].is_ascii_digit() {
        return Some(true);
    }
    None
}

/// True when a nested value member is determined non-null.
fn nested_nonnull(data: &[u8], sub: &[TailMember], key: &str) -> bool {
    nested_maybe_null(data, sub, key) == Some(true)
}

/// Frozen value span of a member, if its value can no longer change.
///
/// Complete tokens freeze at a terminator; at the end of input only raw
/// numbers still grow, except bare zero (any extension breaks canonicity,
/// so it closes). Literals, closed strings, and closed brackets freeze
/// everywhere; cuts never freeze.
fn nested_frozen_span<'a>(data: &'a [u8], m: &TailMember) -> Option<&'a [u8]> {
    if m.val_verdict != TAIL_COMPLETE {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_end >= data.len()
        && !span.is_empty()
        && (span[0].is_ascii_digit() || span[0] == 0x2D)
        && span != b"0".as_slice()
        && span != b"-0".as_slice()
    {
        return None;
    }
    Some(span)
}

/// Complete raw-integer value of a nested member, strictly parsed.
///
/// Only frozen values decide; trailing numbers still grow, so their
/// value stays unknown (signs decide separately below). Unparseable
/// spans stay silent: the synthetic parse refuses them.
fn nested_i64(data: &[u8], sub: &[TailMember], key: &str) -> Option<i64> {
    let m = nested_find(data, sub, key)?;
    let span = nested_frozen_span(data, m)?;
    if span.is_empty() || !int_prefix_ok(span) {
        return None;
    }
    std::str::from_utf8(span).ok()?.parse().ok()
}

/// Complete decoded string of a nested member, if string-shaped.
fn nested_string(data: &[u8], sub: &[TailMember], key: &str) -> Option<String> {
    let m = nested_find(data, sub, key)?;
    if m.val_verdict != TAIL_COMPLETE {
        return None;
    }
    decode_span(&data[m.val_start..m.val_end.min(data.len())]).ok()
}

/// Determined negativity of a nested raw-integer member: frozen values
/// read literally; trailing tokens decide only by sign (`-5` stays
/// negative, `5` stays not, and a lone `-` may still close `-0`).
fn nested_negative(data: &[u8], sub: &[TailMember], key: &str) -> Option<bool> {
    if let Some(value) = nested_i64(data, sub, key) {
        return Some(value < 0);
    }
    let m = nested_find(data, sub, key)?;
    if m.val_verdict == TAIL_COMPLETE && m.val_end < data.len() {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if span.is_empty() {
        return None;
    }
    if span[0] == 0x2D {
        return if span.len() > 1 && span[1].is_ascii_digit() {
            Some(true)
        } else {
            None
        };
    }
    if span[0].is_ascii_digit() {
        return Some(false);
    }
    None
}

/// Single determined vocabulary value of a member: its complete value,
/// or its cut's lone compatible value. `None` otherwise.
fn nested_vocab_singleton(
    data: &[u8],
    members: &[TailMember],
    key: &str,
    vocab: &[&str],
) -> Option<String> {
    let m = nested_find(data, members, key)?;
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        return decode_span(span).ok();
    }
    if span.is_empty() || span[0] != 0x22 {
        return None;
    }
    let set = vocab_compatible(vocab, &span[1..]);
    if set.len() == 1 {
        return Some(set[0].to_string());
    }
    None
}

/// Smallest closable u64 of a nested member: its complete value, or its
/// cut's decoded digit prefix times room for pending input. `None` when
/// absent, null, unshaped, unparseable, or overflowing (shape and key
/// rules own those).
fn nested_u64_min(data: &[u8], sub: &[TailMember], key: &str) -> Option<u64> {
    if let Some(value) = nested_u64(data, sub, key) {
        return Some(value);
    }
    let m = nested_find(data, sub, key)?;
    if m.val_verdict == TAIL_COMPLETE {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if span.is_empty() || span[0] != 0x22 {
        return None;
    }
    let (text, pending) = match decode_cut_content(&span[1..]) {
        CutText::Decoded { text, pending, .. } => (text, pending),
        CutText::Malformed => return None,
    };
    let digits = text.as_bytes();
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    let closed: u64 = text.parse().ok()?;
    if !pending {
        return Some(closed);
    }
    closed.checked_mul(10)
}

/// True when a u64 cut can still complete exactly `value`.
///
/// The decoded prefix must prefix-match the value, and an exact match
/// additionally needs room to close (pending input forbids it).
fn u64_cut_matches_value(content: &[u8], value: u64) -> bool {
    let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(content) {
        CutText::Decoded {
            text,
            pending,
            pending_utf8,
            pending_hex,
        } => (text, pending, pending_utf8, pending_hex),
        CutText::Malformed => return false,
    };
    // A forced non-digit can never complete a canonical value.
    if pending_utf8 {
        return false;
    }
    if let Some(range) = pending_hex
        && !digit_range_admits(range)
    {
        return false;
    }
    let digits = text.as_bytes();
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    let want = value.to_string();
    if !want.starts_with(&text) {
        return false;
    }
    text != want || !pending
}

/// Cut digit content of a nested member: raw-integer cuts verbatim,
/// string cuts after the opening quote. Complete raw numbers running to
/// the end still grow, so they read as cuts too; closed strings and
/// literals stay frozen. `None` unless cut-shaped.
fn nested_cut_digits<'a>(data: &'a [u8], sub: &[TailMember], key: &str) -> Option<&'a [u8]> {
    let m = nested_find(data, sub, key)?;
    if m.val_verdict == TAIL_COMPLETE && m.val_end < data.len() {
        return None;
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if span.is_empty() {
        return None;
    }
    if span[0] == 0x22 {
        if m.val_verdict == TAIL_COMPLETE {
            return None;
        }
        return Some(&span[1..]);
    }
    if !span[0].is_ascii_digit() && span[0] != 0x2D {
        return None;
    }
    Some(span)
}

/// True when two u64 cuts admit a common completion.
///
/// Canonical digit prefixes agree exactly when one extends the other;
/// pending input only ever extends, so comparability alone decides.
fn u64_cuts_agree(first: &[u8], second: &[u8]) -> bool {
    fn digits_of(content: &[u8]) -> Option<String> {
        let (text, pending_utf8, pending_hex) = match decode_cut_content(content) {
            CutText::Decoded {
                text,
                pending_utf8,
                pending_hex,
                ..
            } => (text, pending_utf8, pending_hex),
            CutText::Malformed => return None,
        };
        if pending_utf8 {
            return None;
        }
        if let Some(range) = pending_hex
            && !digit_range_admits(range)
        {
            return None;
        }
        let digits = text.as_bytes();
        if !digits.iter().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if digits.len() > 1 && digits[0] == b'0' {
            return None;
        }
        Some(text)
    }
    let (Some(a), Some(b)) = (digits_of(first), digits_of(second)) else {
        return false;
    };
    a.starts_with(&b) || b.starts_with(&a)
}

/// True when a bytes cut can still complete a native multiple.
///
/// Closed values must be in-range multiples; otherwise some decimal
/// extension must land on one. Forced non-digits, unparseable digits,
/// and cuts past every in-range multiple admit nothing.
fn bytes_cut_admits_multiple(cut: &[u8]) -> bool {
    const MAX: u64 = i32::MAX as u64 * 4096;
    let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(cut) {
        CutText::Decoded {
            text,
            pending,
            pending_utf8,
            pending_hex,
        } => (text, pending, pending_utf8, pending_hex),
        CutText::Malformed => return false,
    };
    if pending_utf8 {
        return false;
    }
    if let Some(range) = pending_hex
        && !digit_range_admits(range)
    {
        return false;
    }
    let digits = text.as_bytes();
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    if digits.is_empty() {
        return true;
    }
    let closed: u64 = match text.parse() {
        Ok(value) => value,
        Err(_) => return false,
    };
    if !pending && closed.is_multiple_of(4096) && closed <= MAX {
        return true;
    }
    if digits == b"0" {
        // A lone zero only closes; any forced character breaks it.
        return false;
    }
    // Extensions append digits; one works exactly when some decimal
    // range ahead holds a multiple within bounds.
    let mut scale: u64 = 10;
    for _ in 0..19 {
        let lo = match closed.checked_mul(scale) {
            Some(value) => value,
            None => return false,
        };
        if lo > MAX {
            return false;
        }
        let hi = lo.saturating_add(scale - 1).min(MAX);
        if lo.div_ceil(4096) * 4096 <= hi {
            return true;
        }
        scale = match scale.checked_mul(10) {
            Some(value) => value,
            None => return false,
        };
    }
    false
}

/// Decoded digit text of a cut plus whether input must extend it.
///
/// Mirrors the u64 cut validation (canonical digits, no leading
/// zeros, digit-valued escapes only): `None` punts to unknown.
/// Malformed cuts belong to the classifier, which refuses them.
fn cut_digit_text(content: &[u8]) -> Option<(String, bool)> {
    let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(content) {
        CutText::Decoded {
            text,
            pending,
            pending_utf8,
            pending_hex,
        } => (text, pending, pending_utf8, pending_hex),
        CutText::Malformed => return None,
    };
    if pending_utf8 {
        return None;
    }
    if let Some(range) = pending_hex
        && !digit_range_admits(range)
    {
        return None;
    }
    let digits = text.as_bytes();
    if !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    Some((text, pending || pending_hex.is_some()))
}

/// Canonical-value intervals extending a digit prefix.
///
/// Lengths run from the minimum completable length (pending input
/// forces extension) through `max_len`, intersected with `cap`;
/// `"0"` completes exactly (leading zeros forbid extension) and an
/// empty prefix ranges all lengths. Empty means uncompletable.
fn prefix_intervals(text: &str, min_len: usize, max_len: usize, cap: u64) -> Vec<(u64, u64)> {
    const POW10: [u64; 15] = [
        1,
        10,
        100,
        1000,
        10000,
        100000,
        1000000,
        10000000,
        100000000,
        1000000000,
        10000000000,
        100000000000,
        1000000000000,
        10000000000000,
        100000000000000,
    ];
    if text == "0" {
        return if min_len <= 1 {
            vec![(0, 0)]
        } else {
            Vec::new()
        };
    }
    let digits = text.len();
    if digits > max_len {
        return Vec::new();
    }
    let prefix: u64 = if text.is_empty() {
        0
    } else {
        match text.parse() {
            Ok(value) => value,
            Err(_) => return Vec::new(),
        }
    };
    let mut out = Vec::new();
    for len in digits.max(min_len).max(1)..=max_len {
        let (lo, hi) = if text.is_empty() {
            if len == 1 {
                (0, 9)
            } else {
                (POW10[len - 1], POW10[len] - 1)
            }
        } else {
            let scale = POW10[len - digits];
            (prefix * scale, prefix * scale + scale - 1)
        };
        if lo > cap {
            continue;
        }
        out.push((lo, hi.min(cap)));
    }
    out
}

/// True when a native cut and a bytes cut admit a common multiple.
///
/// The native side ranges its prefix (absent natives range the whole
/// domain — negatives add nothing, since bytes 0 already meets
/// native 0), the bytes side ranges its prefix, and some multiple of
/// the page size must land in both within bounds. At most ten native
/// lengths times fourteen byte lengths, each decided by one division:
/// the joint search is bounded. Unshaped cuts punt to agreement.
fn u64_cuts_admit_multiple(native_cut: Option<&[u8]>, bytes_cut: &[u8]) -> bool {
    const NATIVE_MAX: u64 = i32::MAX as u64;
    const BYTES_MAX: u64 = NATIVE_MAX * 4096;
    const NATIVE_LEN: usize = 10;
    const BYTES_LEN: usize = 14;
    let (btext, bpending) = match cut_digit_text(bytes_cut) {
        Some(pair) => pair,
        None => return true,
    };
    let natives = match native_cut {
        None => prefix_intervals("", 1, NATIVE_LEN, NATIVE_MAX),
        Some(cut) => match cut_digit_text(cut) {
            None => return true,
            Some((text, pending)) => {
                let min_len = text.len().max(1) + usize::from(pending);
                prefix_intervals(&text, min_len, NATIVE_LEN, NATIVE_MAX)
            }
        },
    };
    let bytes = prefix_intervals(
        &btext,
        btext.len().max(1) + usize::from(bpending),
        BYTES_LEN,
        BYTES_MAX,
    );
    for (nlo, nhi) in natives {
        let (mlo, mhi) = (nlo * 4096, nhi * 4096);
        for (blo, bhi) in &bytes {
            let lo = mlo.max(*blo);
            let hi = mhi.min(*bhi);
            if lo > hi {
                continue;
            }
            if lo.div_ceil(4096) * 4096 <= hi {
                return true;
            }
        }
    }
    false
}

/// Determined non-zeroness of a nested u64-string member.
///
/// Complete values parse; cuts decide on their decoded digits (a leading
/// nonzero digit persists, a lone `0` still closes). Unshaped cuts stay
/// silent: the shape check owns them.
fn nested_u64_nonzero(data: &[u8], sub: &[TailMember], key: &str) -> Option<bool> {
    let m = nested_find(data, sub, key)?;
    if m.val_verdict == TAIL_COMPLETE {
        let span = &data[m.val_start..m.val_end.min(data.len())];
        let text = decode_span(span).ok()?;
        return parse_u64_field(&text, "tail").ok().map(|v| v != 0);
    }
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if span.is_empty() || span[0] != 0x22 {
        return None;
    }
    let text = match decode_cut_content(&span[1..]) {
        CutText::Decoded { text, .. } => text,
        CutText::Malformed => return None,
    };
    let digits = text.as_bytes();
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return None;
    }
    Some(digits[0] != b'0')
}

/// True when nested bytes inside cut data already disprove this kind.
///
/// Cross-field contradictions need only their own members present (a
/// failed map beside an id); cut values cannot outgrow their shape
/// (`nx` never becomes `null`); closed blocks validate fully. Absent
/// members constrain nothing: every rule here fires on present bytes
/// alone, so completions can only add members, never rescue these.
fn nested_contradiction(data: &[u8], sub: &[TailMember], version: &str, kind: &str) -> bool {
    let cross = match kind {
        "map_result" => map_contradiction(data, sub),
        "unmap" => unmap_contradiction(data, sub),
        "copy" => copy_contradiction(data, sub, version),
        "sync_request" => sync_contradiction(data, sub),
        "transition_result" => {
            transition_contradiction(data, sub)
                || (version == JOURNAL_SCHEMA_VERSION && journal_contradiction(data, sub))
        }
        "exposure_fact" => fact_contradiction(data, sub),
        _ => false,
    };
    cross
        || nested_value_rejected(data, sub, kind)
        || nested_cut_rejected(data, sub, kind)
        || nested_closed_rejected(data, sub, kind)
        || nested_cut_object_rejected(data, sub, kind)
        || positive_min_violated(data, sub, kind)
        || data_comma_exhausted(data, sub, version, kind)
}

/// True when a positive-minimum u64 sits at zero bound.
///
/// Positive rows require values of at least one; a zero minimum —
/// exact "0" complete or cleanly cut — disproves the kind whatever
/// screening says. Malformed or absent members stay silent (grammar
/// and presence own those).
fn positive_min_violated(data: &[u8], sub: &[TailMember], kind: &str) -> bool {
    for m in sub {
        let key = match nested_key(data, m) {
            Some(key) => key,
            None => continue,
        };
        if u64_row("data", kind, &key) != Some(true) {
            continue;
        }
        if nested_u64_min(data, sub, &key) == Some(0) {
            return true;
        }
    }
    false
}

/// Copy pool flags: both must be true where admitted.
///
/// A determined false contradicts outright; unadmitted versions are
/// refused by the key rule, so only admitted ones arrive here.
fn copy_contradiction(data: &[u8], sub: &[TailMember], version: &str) -> bool {
    if version != EVENT_SCHEMA_VERSION && version != EXPOSURE_EVENT_VERSION {
        return false;
    }
    nested_bool(data, sub, "pool_private") == Some(false)
        || nested_bool(data, sub, "offset_past_allocation") == Some(false)
}

/// Map cross-field contradictions over determined values.
///
/// Each success outcome is judged against the values it needs: failures
/// carry identity only as null, successes need byte counts and a possible
/// bypass, and an open success fails when both outcomes do. The wire pair
/// mirrors the product predicate on top.
fn map_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    let success = nested_bool(data, sub, "success");
    match success {
        Some(true) => {
            if map_success_true_impossible(data, sub) {
                return true;
            }
        }
        Some(false) => {
            if map_success_false_impossible(data, sub) {
                return true;
            }
        }
        // Success still open fails when both completions do.
        None => {
            if map_success_true_impossible(data, sub) && map_success_false_impossible(data, sub) {
                return true;
            }
        }
    }
    map_wire_contradiction(data, sub, success)
}

/// True when determined values already fail a successful map.
fn map_success_true_impossible(data: &[u8], sub: &[TailMember]) -> bool {
    if nested_maybe_null(data, sub, "mapped_bytes") == Some(false) {
        return true;
    }
    if nested_maybe_null(data, sub, "mapping_id") == Some(false)
        && (nested_maybe_null(data, sub, "wire_generation") == Some(false)
            || nested_maybe_null(data, sub, "wire_identity") == Some(false)
            || wire_identity_excludes(data, sub, "unassigned"))
    {
        return true;
    }
    let wgen = nested_maybe_null(data, sub, "wire_generation");
    let ident = nested_maybe_null(data, sub, "wire_identity");
    matches!((wgen, ident), (Some(a), Some(b)) if a != b)
}

/// True when determined values already fail a failed map.
fn map_success_false_impossible(data: &[u8], sub: &[TailMember]) -> bool {
    for key in ["mapping_id", "mapped_bytes", "wire_identity"] {
        if nested_maybe_null(data, sub, key) == Some(true) {
            return true;
        }
    }
    nested_u64_nonzero(data, sub, "wire_generation") == Some(true)
        && nested_maybe_null(data, sub, "wire_identity") != Some(true)
}

/// True when determined wire values already mismatch the product rule.
///
/// Both nullnesses decided and different, plus one live disjunct: pinned
/// success, a non-null identity, or a nonzero generation.
fn map_wire_contradiction(data: &[u8], sub: &[TailMember], success: Option<bool>) -> bool {
    let wgen = nested_maybe_null(data, sub, "wire_generation");
    let ident = nested_maybe_null(data, sub, "wire_identity");
    match (wgen, ident) {
        (Some(wgen_nonnull), Some(ident_nonnull)) if wgen_nonnull != ident_nonnull => {}
        _ => return false,
    }
    if success == Some(true) {
        return true;
    }
    if ident == Some(true) {
        return true;
    }
    nested_u64_nonzero(data, sub, "wire_generation") == Some(true)
}

/// True when a wire identity can no longer complete `wanted`.
///
/// Complete values compare literally (null stays possible: callers check
/// nullness separately); cuts compare by decoded compatibility.
fn wire_identity_excludes(data: &[u8], sub: &[TailMember], wanted: &str) -> bool {
    let Some(m) = nested_find(data, sub, "wire_identity") else {
        return false;
    };
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        return match decode_span(span).ok() {
            Some(value) => value != wanted,
            None => false,
        };
    }
    if span.is_empty() || span[0] != 0x22 {
        return false;
    }
    vocab_compatible(&[wanted], &span[1..]).is_empty()
}

/// Unmap cross-field contradictions over determined values.
///
/// The wire pair must agree on nullness, and a null mapping needs the
/// miss bypass still possible.
fn unmap_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    let wgen = nested_maybe_null(data, sub, "wire_generation");
    let ident = nested_maybe_null(data, sub, "wire_identity");
    if let (Some(wgen_nonnull), Some(ident_nonnull)) = (wgen, ident)
        && wgen_nonnull != ident_nonnull
    {
        return true;
    }
    nested_maybe_null(data, sub, "mapping_id") == Some(false)
        && (wgen == Some(false)
            || ident == Some(false)
            || wire_identity_excludes(data, sub, "miss"))
}

/// Sync offset/known pairs over determined values.
///
/// A determined flag against a determined offset must agree, and complete
/// bounds must not overflow the span. The overflow needs no flag: a
/// non-null offset forces it true, and every other flag completion
/// mismatches instead.
fn sync_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    if let Some(known) = nested_bool(data, sub, "offset_known")
        && let Some(offset_nonnull) = nested_maybe_null(data, sub, "offset")
        && known != offset_nonnull
    {
        return true;
    }
    let (Some(off), Some(len)) = (
        nested_u64_min(data, sub, "offset"),
        nested_u64_min(data, sub, "length"),
    ) else {
        return false;
    };
    checked_add(off, len).is_err()
}

/// Transition bounds: minimal closable offsets and lengths must fit.
fn transition_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    let (Some(off), Some(len)) = (
        nested_u64_min(data, sub, "offset"),
        nested_u64_min(data, sub, "length"),
    ) else {
        return false;
    };
    checked_add(off, len).is_err()
}

/// Journal payload contradictions over determined values.
///
/// Only runs for 0.2.0 transitions (the key rule pins the shape): the
/// requested-state vocabulary and its direction joint, epoch positivity,
/// native range, size agreement, token admission, region nullity, and
/// the caller block. `fields()` masks all of these behind its missing
/// check, so each present value is judged here instead.
fn journal_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    if let Some(value) = nested_string(data, sub, "requested_state")
        && value != "shared"
        && value != "private"
    {
        return true;
    }
    if let Some(m) = nested_find(data, sub, "requested_state")
        && m.val_verdict == TAIL_COMPLETE
        && nested_string(data, sub, "requested_state").is_none()
    {
        return true;
    }
    // Journal counts are quoted canonical u64s (nullable but epoch):
    // complete raw or misshaped values fail outright.
    if let Some(m) = nested_find(data, sub, "epoch")
        && m.val_verdict == TAIL_COMPLETE
        && nested_u64(data, sub, "epoch").is_none()
    {
        return true;
    }
    for key in [
        "requested_pages",
        "requested_bytes",
        "operation_token",
        "entry_ns",
    ] {
        if let Some(m) = nested_find(data, sub, key)
            && m.val_verdict == TAIL_COMPLETE
            && &data[m.val_start..m.val_end.min(data.len())] != b"null"
            && nested_u64(data, sub, key).is_none()
        {
            return true;
        }
    }
    if let (Some(direction), Some(state)) = (
        nested_vocab_singleton(data, sub, "direction", &["encrypt", "decrypt"]),
        nested_vocab_singleton(data, sub, "requested_state", &["shared", "private"]),
    ) && (direction == "decrypt") != (state == "shared")
    {
        return true;
    }
    if nested_u64(data, sub, "epoch") == Some(0) {
        return true;
    }
    for key in ["requested_native_pages", "native_result"] {
        // Frozen values decide range and shape; growing tokens stay with
        // the tolerant parse and the cut rules.
        if let Some(m) = nested_find(data, sub, key)
            && nested_frozen_span(data, m).is_some()
            && match nested_i64(data, sub, key) {
                Some(value) => value < i64::from(i32::MIN) || value > i64::from(i32::MAX),
                None => true,
            }
        {
            return true;
        }
    }
    if let Some(m) = nested_find(data, sub, "size_reason")
        && m.val_verdict == TAIL_COMPLETE
        && nested_string(data, sub, "size_reason").is_none()
        && nested_maybe_null(data, sub, "size_reason") == Some(true)
    {
        return true;
    }
    if journal_size_contradiction(data, sub) {
        return true;
    }
    if journal_token_contradiction(data, sub) {
        return true;
    }
    if nested_maybe_null(data, sub, "region") == Some(true) {
        return true;
    }
    // Byte counts are native multiples whatever the native does: negative
    // natives need null, and no native multiplies to a non-multiple.
    if let Some(bytes) = nested_u64(data, sub, "requested_bytes")
        && bytes % 4096 != 0
    {
        return true;
    }
    // One-side-cut size agreement: a complete count fixes its partner
    // exactly (bytes = pages * 4096), while a bytes cut with pages
    // absent must still admit some in-range multiple. Cut/cut pairs
    // stay unknown: that joint search is unbounded.
    if let Some(pages) = nested_u64(data, sub, "requested_pages")
        && let Some(cut) = nested_cut_digits(data, sub, "requested_bytes")
        && let Some(want) = pages.checked_mul(4096)
        && !u64_cut_matches_value(cut, want)
    {
        return true;
    }
    if let Some(bytes) = nested_u64(data, sub, "requested_bytes")
        && bytes % 4096 == 0
        && let Some(cut) = nested_cut_digits(data, sub, "requested_pages")
        && !u64_cut_matches_value(cut, bytes / 4096)
    {
        return true;
    }
    if nested_find(data, sub, "requested_pages").is_none()
        && let Some(cut) = nested_cut_digits(data, sub, "requested_bytes")
        && !bytes_cut_admits_multiple(cut)
    {
        return true;
    }
    // Zero and over-range tokens fail under every membership: admitted
    // needs nonzero in-range, and the unmatched exit needs null.
    if let Some(token) = nested_u64(data, sub, "operation_token")
        && (token == 0 || token > OPERATION_TOKEN_MAX)
    {
        return true;
    }
    caller_contradiction(data, sub)
}

/// True when a token cut admits no admissible completion.
///
/// Closing only on zero, past the range, or overlong with pending each
/// fail under every membership. Malformed and unshaped cuts stay silent:
/// the shape check owns them.
fn token_cut_impossible(cut: &[u8]) -> bool {
    let (text, pending) = match decode_cut_content(cut) {
        CutText::Decoded { text, pending, .. } => (text, pending),
        CutText::Malformed => return false,
    };
    let digits = text.as_bytes();
    if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if digits.len() > 1 && digits[0] == b'0' {
        return false;
    }
    if text == "0" {
        return true;
    }
    if pending && text.len() >= 20 {
        return true;
    }
    match text.parse::<u64>() {
        Ok(closed) => closed > OPERATION_TOKEN_MAX,
        Err(_) => false,
    }
}

/// True when determined sizes already fail a negative native.
fn journal_negative_impossible(data: &[u8], sub: &[TailMember]) -> bool {
    if nested_maybe_null(data, sub, "requested_pages") == Some(true)
        || nested_maybe_null(data, sub, "requested_bytes") == Some(true)
        || nested_maybe_null(data, sub, "size_reason") == Some(false)
    {
        return true;
    }
    if let Some(reason) = nested_string(data, sub, "size_reason")
        && reason != "invalid_native_pages"
    {
        return true;
    }
    if let Some(m) = nested_find(data, sub, "size_reason")
        && m.val_verdict != TAIL_COMPLETE
    {
        let span = &data[m.val_start..m.val_end.min(data.len())];
        if !span.is_empty()
            && span[0] == 0x22
            && vocab_compatible(&["invalid_native_pages"], &span[1..]).is_empty()
        {
            return true;
        }
    }
    false
}

/// True when determined sizes already fail a non-negative native.
fn journal_nonnegative_impossible(data: &[u8], sub: &[TailMember]) -> bool {
    if nested_maybe_null(data, sub, "requested_pages") == Some(false)
        || nested_maybe_null(data, sub, "requested_bytes") == Some(false)
        || nested_maybe_null(data, sub, "size_reason") == Some(true)
    {
        return true;
    }
    if let (Some(pages), Some(bytes)) = (
        nested_u64(data, sub, "requested_pages"),
        nested_u64(data, sub, "requested_bytes"),
    ) && bytes as u128 != pages as u128 * 4096
    {
        return true;
    }
    // Minimal counts past the native range fail on their own: the native
    // must equal pages and fit int32.
    if let Some(pages) = nested_u64_min(data, sub, "requested_pages")
        && pages > i32::MAX as u64
    {
        return true;
    }
    if let Some(bytes) = nested_u64_min(data, sub, "requested_bytes")
        && bytes > i32::MAX as u64 * 4096
    {
        return true;
    }
    // A cut `-`-prefixed native closes non-negative only as `-0`, so the
    // non-negative branch needs zero sizes; a determined nonzero size
    // kills it (the negative branch needs sizes null, so the conjunction
    // in the unknown-sign case stays sound; sibling members of a cut are
    // necessarily complete, so cuts need no branch here).
    if nested_negative(data, sub, "requested_native_pages") != Some(false)
        && let Some(native) = nested_cut_digits(data, sub, "requested_native_pages")
        && native.first() == Some(&0x2D)
    {
        if let Some(pages) = nested_u64(data, sub, "requested_pages")
            && pages != 0
        {
            return true;
        }
        if let Some(bytes) = nested_u64(data, sub, "requested_bytes")
            && bytes != 0
        {
            return true;
        }
    }
    false
}

/// Journal size agreement over determined values.
///
/// Negative natives keep sizes unavailable with the invalid marker;
/// non-negative natives need present agreeing sizes and no reason.
/// An unknown native fails when both signs do.
fn journal_size_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    let Some(negative) = nested_negative(data, sub, "requested_native_pages") else {
        return journal_negative_impossible(data, sub) && journal_nonnegative_impossible(data, sub);
    };
    if negative {
        return journal_negative_impossible(data, sub);
    }
    if journal_nonnegative_impossible(data, sub) {
        return true;
    }
    let native = nested_i64(data, sub, "requested_native_pages");
    if journal_pages_disagree(data, sub, native) {
        return true;
    }
    if journal_bytes_disagree(data, sub, native) {
        return true;
    }
    false
}

/// True when determined page counts already disagree with the native.
///
/// Complete values compare exactly; cuts compare by completion: a cut
/// must still admit the committed value, and two cuts must admit a
/// common one.
fn journal_pages_disagree(data: &[u8], sub: &[TailMember], native: Option<i64>) -> bool {
    if let Some(pages) = nested_u64(data, sub, "requested_pages") {
        if let Some(native) = native {
            return native >= 0 && pages != native as u64;
        }
        if nested_negative(data, sub, "requested_native_pages") != Some(false) {
            return false;
        }
        return match nested_cut_digits(data, sub, "requested_native_pages") {
            Some(cut) => !u64_cut_matches_value(cut, pages),
            None => false,
        };
    }
    if nested_maybe_null(data, sub, "requested_pages") != Some(true) {
        return false;
    }
    let Some(pages_cut) = nested_cut_digits(data, sub, "requested_pages") else {
        return false;
    };
    if let Some(native) = native {
        return native >= 0 && !u64_cut_matches_value(pages_cut, native as u64);
    }
    if nested_negative(data, sub, "requested_native_pages") != Some(false) {
        return false;
    }
    match nested_cut_digits(data, sub, "requested_native_pages") {
        Some(native_cut) => !u64_cuts_agree(native_cut, pages_cut),
        None => false,
    }
}

/// True when determined byte counts already disagree with the native.
///
/// Complete values compare against native times page size, with the
/// same cut completion rules as pages. Cut native with cut bytes runs
/// the bounded joint multiple search; absent natives defer to the
/// pages-absent single-sided rule, which decides that shape first.
fn journal_bytes_disagree(data: &[u8], sub: &[TailMember], native: Option<i64>) -> bool {
    if let Some(bytes) = nested_u64(data, sub, "requested_bytes") {
        if let Some(native) = native {
            return native >= 0 && bytes != native as u64 * 4096;
        }
        if bytes % 4096 != 0 {
            return true;
        }
        if nested_negative(data, sub, "requested_native_pages") != Some(false) {
            return false;
        }
        return match nested_cut_digits(data, sub, "requested_native_pages") {
            Some(cut) => !u64_cut_matches_value(cut, bytes / 4096),
            None => false,
        };
    }
    if nested_maybe_null(data, sub, "requested_bytes") != Some(true) {
        return false;
    }
    let Some(bytes_cut) = nested_cut_digits(data, sub, "requested_bytes") else {
        return false;
    };
    let Some(native) = native else {
        return match nested_cut_digits(data, sub, "requested_native_pages") {
            // Unreachable for wellformed tails (at most one member
            // grows per level): defense in depth mirroring the pages
            // agreement, pinned by direct unit tests.
            Some(native_cut) => !u64_cuts_admit_multiple(Some(native_cut), bytes_cut),
            None => false,
        };
    };
    native >= 0 && !u64_cut_matches_value(bytes_cut, native as u64 * 4096)
}

/// True when determined token values already fail an admitted member.
fn journal_admitted_impossible(data: &[u8], sub: &[TailMember]) -> bool {
    if nested_maybe_null(data, sub, "operation_token") == Some(false)
        || nested_maybe_null(data, sub, "entry_ns") == Some(false)
    {
        return true;
    }
    if let Some(token) = nested_u64(data, sub, "operation_token")
        && (token == 0 || token > OPERATION_TOKEN_MAX)
    {
        return true;
    }
    if let Some(cut) = nested_cut_digits(data, sub, "operation_token")
        && nested_maybe_null(data, sub, "operation_token") == Some(true)
        && token_cut_impossible(cut)
    {
        return true;
    }
    false
}

/// True when determined token values already fail the unmatched exit.
fn journal_unmatched_impossible(data: &[u8], sub: &[TailMember]) -> bool {
    nested_maybe_null(data, sub, "operation_token") == Some(true)
        || nested_maybe_null(data, sub, "entry_ns") == Some(true)
}

/// Journal token admission over determined values.
///
/// Admitted members carry a nonzero in-range token plus entry; the
/// unmatched exit carries neither. An unknown membership fails when
/// both outcomes do.
fn journal_token_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    let membership =
        nested_vocab_singleton(data, sub, "membership", &["admitted", "unmatched_exit"]);
    match membership.as_deref() {
        Some("admitted") => journal_admitted_impossible(data, sub),
        Some("unmatched_exit") => journal_unmatched_impossible(data, sub),
        Some(_) => false,
        None => journal_admitted_impossible(data, sub) && journal_unmatched_impossible(data, sub),
    }
}

/// True when a closed caller block fails its shape or status rules.
///
/// Shared by the walk and the joint loop: full field shape through the
/// product's own `fields()` reader, then the resolved/unresolved label
/// discipline with the product's own code tables.
fn caller_block_rejected(span: &[u8]) -> bool {
    let mut scan = Scanner::new(span);
    let c = match journal_fields(&mut scan, &["status", "class", "label"]) {
        Ok(c) => c,
        Err(_) => return true,
    };
    let status = match journal_text(c["status"], false) {
        Ok(status) => status,
        Err(_) => return true,
    };
    let class = match journal_text(c["class"], true) {
        Ok(class) => class,
        Err(_) => return true,
    };
    let label = match journal_text(c["label"], true) {
        Ok(label) => label,
        Err(_) => return true,
    };
    if !(0..5u16).any(|code| caller_status(code) == status) {
        return true;
    }
    if status != "resolved" {
        return !class.is_empty() || !label.is_empty();
    }
    for code in 1..=10u16 {
        if label == caller_label(code) && class == caller_class(caller_label_class(code)) {
            return false;
        }
    }
    true
}

/// Caller label vocabulary: the ten resolvable labels.
fn caller_labels() -> Vec<String> {
    (1..=10u16)
        .map(|code| caller_label(code).to_string())
        .collect()
}

/// Caller class vocabulary: the three resolvable classes.
fn caller_classes() -> Vec<String> {
    (1..=3u16)
        .map(|code| caller_class(code).to_string())
        .collect()
}

/// True when nested caller bytes already fail the journal caller rules.
///
/// Complete blocks validate fully; cut blocks judge determined members:
/// empty values, off-vocabulary strings, a non-resolved status beside a
/// non-null label, and a resolved status with no consistent code.
fn caller_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    const STATUSES: &[&str] = &[
        "disabled",
        "resolved",
        "unresolved",
        "ambiguous",
        "truncated",
    ];
    let Some(m) = nested_find(data, sub, "caller") else {
        return false;
    };
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        return caller_block_rejected(span);
    }
    if span.is_empty() || span[0] != 0x7B {
        return false;
    }
    let mut inner = Vec::new();
    let mut p = m.val_start;
    if tail_scan_members(data, &mut p, 2, MAX_TAIL_DEPTH, &mut inner) == TAIL_INVALID {
        return true;
    }
    for key in ["class", "label"] {
        if let Some(value) = nested_string(data, &inner, key)
            && value.is_empty()
        {
            return true;
        }
    }
    let labels = caller_labels();
    let label_vocab: Vec<&str> = labels.iter().map(String::as_str).collect();
    let classes = caller_classes();
    let class_vocab: Vec<&str> = classes.iter().map(String::as_str).collect();
    // Complete values must decode as strings in vocabulary; status is
    // additionally non-nullable, while null class and label stay valid.
    for (key, vocab, nullable) in [
        ("status", STATUSES, false),
        ("label", &label_vocab, true),
        ("class", &class_vocab, true),
    ] {
        if let Some(member) = nested_find(data, &inner, key)
            && member.val_verdict == TAIL_COMPLETE
        {
            let span = &data[member.val_start..member.val_end.min(data.len())];
            if span == b"null" {
                if !nullable {
                    return true;
                }
                continue;
            }
            match nested_string(data, &inner, key) {
                Some(value) if !vocab.contains(&value.as_str()) => return true,
                None => return true,
                _ => {}
            }
        }
    }
    // A cut status already fails when no status word fits it, or when
    // every fitting word avoids `resolved` while a side is already
    // non-null (every remaining status needs both sides null).
    if let Some(member) = nested_find(data, &inner, "status")
        && member.val_verdict != TAIL_COMPLETE
    {
        let span = &data[member.val_start..member.val_end.min(data.len())];
        let content = span.strip_prefix(b"\"").unwrap_or(span);
        let compat = vocab_compatible(STATUSES, content);
        if compat.is_empty() {
            return true;
        }
        if !compat.contains(&"resolved")
            && (nested_maybe_null(data, &inner, "label") == Some(true)
                || nested_maybe_null(data, &inner, "class") == Some(true))
        {
            return true;
        }
    }
    let status = nested_vocab_singleton(data, &inner, "status", STATUSES);
    if status.is_none() {
        // Status still open fails when the determined pair fits no
        // status: resolved needs a matching code, and every other
        // status needs both sides absent or null.
        if let (Some(label), Some(class)) = (
            caller_side_values(data, &inner, "label", &label_vocab),
            caller_side_values(data, &inner, "class", &class_vocab),
        ) {
            let mut resolved_ok = false;
            for code in 1..=10u16 {
                if label.contains(&caller_label(code).to_string())
                    && class.contains(&caller_class(caller_label_class(code)).to_string())
                {
                    resolved_ok = true;
                }
            }
            let label_null = nested_maybe_null(data, &inner, "label") == Some(false);
            let class_null = nested_maybe_null(data, &inner, "class") == Some(false);
            if !resolved_ok && !(label_null && class_null) {
                return true;
            }
        }
        return false;
    }
    if let Some(status) = status {
        if status != "resolved" {
            if nested_maybe_null(data, &inner, "label") == Some(true)
                || nested_maybe_null(data, &inner, "class") == Some(true)
            {
                return true;
            }
            return false;
        }
        if nested_maybe_null(data, &inner, "label") == Some(false)
            || nested_maybe_null(data, &inner, "class") == Some(false)
        {
            return true;
        }
        let label_set = match nested_label_set(data, &inner, "label", &label_vocab) {
            Some(set) => set,
            None => return false,
        };
        let class_set = match nested_label_set(data, &inner, "class", &class_vocab) {
            Some(set) => set,
            None => return false,
        };
        for code in 1..=10u16 {
            if label_set.contains(&caller_label(code).to_string())
                && class_set.contains(&caller_class(caller_label_class(code)).to_string())
            {
                return false;
            }
        }
        return true;
    }
    false
}

/// Determined label/class values of a present caller member.
///
/// Complete strings read literally (null reads empty: it matches no
/// code); cuts read their compatible set. Absent and unshaped members
/// stay unknown.
fn caller_side_values(
    data: &[u8],
    inner: &[TailMember],
    key: &str,
    vocab: &[&str],
) -> Option<Vec<String>> {
    let m = nested_find(data, inner, key)?;
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        if span == b"null" {
            return Some(Vec::new());
        }
        return decode_span(span).ok().map(|value| vec![value]);
    }
    if span.is_empty() || span[0] != 0x22 {
        if nested_maybe_null(data, inner, key) == Some(false) {
            return Some(Vec::new());
        }
        return None;
    }
    Some(
        vocab_compatible(vocab, &span[1..])
            .iter()
            .map(|s| s.to_string())
            .collect(),
    )
}

/// Compatible label/class values of a caller member: its complete value,
/// its cut's compatible set, or the full vocabulary when absent.
fn nested_label_set(
    data: &[u8],
    inner: &[TailMember],
    key: &str,
    vocab: &[&str],
) -> Option<Vec<String>> {
    let Some(m) = nested_find(data, inner, key) else {
        return Some(vocab.iter().map(|s| s.to_string()).collect());
    };
    let span = &data[m.val_start..m.val_end.min(data.len())];
    if m.val_verdict == TAIL_COMPLETE {
        return decode_span(span).ok().map(|value| vec![value]);
    }
    if span.is_empty() || span[0] != 0x22 {
        return None;
    }
    Some(
        vocab_compatible(vocab, &span[1..])
            .iter()
            .map(|s| s.to_string())
            .collect(),
    )
}

/// Fact value/reason pairs: a non-null value beside a reason key
/// contradicts outright (reasons only ride null values; empty reasons
/// never even parse, so a present reason key already proves one).
fn fact_contradiction(data: &[u8], sub: &[TailMember]) -> bool {
    for (value, reason) in [
        ("object_token", "object_token_reason"),
        ("parent_operation_id", "parent_operation_id_reason"),
        ("native_result", "native_result_reason"),
    ] {
        if nested_nonnull(data, sub, value) && nested_find(data, sub, reason).is_some() {
            return true;
        }
    }
    false
}

/// True when a complete nested value already violates its model rule.
///
/// The tolerant synthetic parse only enforces parser shapes, so
/// model-enforced grammars and vocabularies need this exact check:
/// fact source/peer/clock/semantics values, fact reason identifiers,
/// and journal payload constants. Parser-enforced fields stay out:
/// any complete member carrying one already fails the synthetic.
fn nested_value_rejected(data: &[u8], sub: &[TailMember], kind: &str) -> bool {
    const MODEL_VOCABS: &[&str] = &[
        "source_id",
        "peer_class",
        "clock_domain",
        "semantics",
        "direction",
        "membership",
        "page_size",
        "effect",
        "region_reason",
    ];
    const REASON_IDS: &[&str] = &[
        "object_token_reason",
        "parent_operation_id_reason",
        "native_result_reason",
    ];
    for m in sub {
        if m.val_verdict != TAIL_COMPLETE {
            continue;
        }
        let Some(key) = nested_key(data, m) else {
            continue;
        };
        let span = &data[m.val_start..m.val_end.min(data.len())];
        if (kind == "exposure_fact" || kind == "transition_result")
            && MODEL_VOCABS.contains(&key.as_str())
            && let Some(vocab) = vocab_row("data", kind, &key)
        {
            match decode_span(span).ok() {
                Some(value) if !vocab.contains(&value.as_str()) => return true,
                None => return true,
                _ => {}
            }
            continue;
        }
        if kind == "exposure_fact" && REASON_IDS.contains(&key.as_str()) {
            match decode_span(span).ok() {
                Some(value) if check_opaque_id(&value).is_err() => return true,
                None => return true,
                _ => {}
            }
        }
    }
    false
}

/// Transition keys of the legacy region shape (`requested_state` rides
/// both shapes, so it sits in neither list).
const LEGACY_TRANSITION_KEYS: &[&str] = &[
    "region_id",
    "success",
    "return_code",
    "offset",
    "length",
    "address_space",
    "resolution",
    "generation",
];

/// Transition keys of the 0.2.0 journal payload shape.
const JOURNAL_TRANSITION_KEYS: &[&str] = &[
    "direction",
    "requested_native_pages",
    "requested_pages",
    "requested_bytes",
    "size_reason",
    "page_size",
    "native_result",
    "operation_token",
    "entry_ns",
    "epoch",
    "membership",
    "region",
    "region_reason",
    "effect",
    "caller",
];

/// True when a nested key already disproves this completion.
///
/// Keys are complete bytes, so unknown ones persist into every completion;
/// version-gated keys persist under a version that never admits them. This
/// also covers cuts with no complete member at all, where no synthetic
/// object exists to carry the unknown-key refusal. Values do not matter
/// here: the synthetic parse and the cut checks own them.
fn nested_key_rejected(data: &[u8], sub: &[TailMember], version: &str, kind: &str) -> bool {
    for m in sub {
        let Some(key) = nested_key(data, m) else {
            continue;
        };
        if !data_field_known(kind, &key) {
            return true;
        }
        if (key == "pool_private" || key == "offset_past_allocation")
            && kind == "copy"
            && version != EVENT_SCHEMA_VERSION
            && version != EXPOSURE_EVENT_VERSION
        {
            return true;
        }
        // The transition table admits both wire shapes so the versioned
        // checks below can run; the key itself already pins the shape.
        if kind == "transition_result" {
            if JOURNAL_TRANSITION_KEYS.contains(&key.as_str()) && version != JOURNAL_SCHEMA_VERSION
            {
                return true;
            }
            if LEGACY_TRANSITION_KEYS.contains(&key.as_str()) && version == JOURNAL_SCHEMA_VERSION {
                return true;
            }
        }
    }
    false
}

/// True when a cut nested value cannot complete its kind's shape.
///
/// Unknown keys stay silent here: the key rule above owns them.
fn nested_cut_rejected(data: &[u8], sub: &[TailMember], kind: &str) -> bool {
    for m in sub {
        if !value_still_grows(data, m) {
            continue;
        }
        let Some(key) = nested_key(data, m) else {
            continue;
        };
        if !data_field_known(kind, &key) {
            continue;
        }
        let cut = &data[m.val_start..m.val_end.min(data.len())];
        if !nested_cut_ok("data", kind, &key, cut) {
            return true;
        }
    }
    false
}

/// True when a cut nested block already fails its kind's rows.
///
/// Cut blocks recurse like the singleton walk does, so open kind sets
/// judge block content exactly instead of waving it through. Other keys
/// stay silent: unknown-key refusal owns them.
fn nested_cut_object_rejected(data: &[u8], sub: &[TailMember], kind: &str) -> bool {
    for m in sub {
        if m.val_verdict != TAIL_INCOMPLETE {
            continue;
        }
        let has_val = m.val_start < data.len();
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        let Some(key) = nested_key(data, m) else {
            continue;
        };
        let ctx = match (kind, key.as_str()) {
            ("counter_snapshot", "scope") => "scope",
            ("exposure_fact", "observed_interval") => "interval",
            ("exposure_fact", "quality") => "quality",
            ("transition_result", "caller") => "caller",
            _ => continue,
        };
        let mut inner = Vec::new();
        let mut p = m.val_start;
        if tail_scan_members(data, &mut p, 2, MAX_TAIL_DEPTH, &mut inner) == TAIL_INVALID {
            return true;
        }
        if walk_keys(data, &inner, ctx, "", 2, m.val_start) {
            return true;
        }
        if cut_block_content_rejected(data, &inner, ctx) {
            return true;
        }
    }
    false
}

/// True when complete bytes inside a cut block already fail its rows.
///
/// The block's complete members rebuild into a synthetic parsed
/// missing-tolerantly (their bytes persist into every completion); cut
/// sub-blocks recurse for their own complete members. Cut scalars and
/// keys stay with the walk: this owns only complete-value shapes.
fn cut_block_content_rejected(data: &[u8], inner: &[TailMember], ctx: &str) -> bool {
    if block_synthetic_rejected(data, inner, ctx) {
        return true;
    }
    if ctx != "quality" {
        return false;
    }
    for m in inner {
        if m.val_verdict != TAIL_INCOMPLETE {
            continue;
        }
        let has_val = m.val_start < data.len();
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        let mut sub = Vec::new();
        let mut p = m.val_start;
        if tail_scan_members(data, &mut p, 3, MAX_TAIL_DEPTH, &mut sub) == TAIL_INVALID {
            return true;
        }
        if cut_block_content_rejected(data, &sub, "channel") {
            return true;
        }
    }
    false
}

/// True when a cut block's complete members already fail its parser.
///
/// Anything but a missing member disproves the kind; absent members may
/// still arrive. `false` when the block holds no complete member.
fn block_synthetic_rejected(data: &[u8], inner: &[TailMember], ctx: &str) -> bool {
    let mut out = vec![0x7B];
    let mut first = true;
    for member in inner {
        if member.val_verdict != TAIL_COMPLETE {
            continue;
        }
        if !first {
            out.push(0x2C);
        }
        first = false;
        out.extend_from_slice(&data[member.key_start..member.val_end]);
    }
    if first {
        return false;
    }
    out.push(0x7D);
    match ctx {
        "scope" => {
            let mut dummy = Event::default();
            let mut scan = Scanner::new(&out);
            match parse_snapshot_scope(&mut scan, &mut dummy) {
                Ok(()) => false,
                Err(e) => !e.to_string().contains("missing"),
            }
        }
        "interval" => {
            // Order decides on bounds: a minimal start past a maximal
            // end fails whatever uncertainty arrives.
            if let (Some(start), Some(end)) = (
                nested_u64_min(data, inner, "start"),
                member_u64_max(data, inner, "end"),
            ) && start > end
            {
                return true;
            }
            let mut scan = Scanner::new(&out);
            match parse_fact_interval(&mut scan) {
                Ok((start, end, _)) => start > end,
                Err(e) => !e.to_string().contains("missing"),
            }
        }
        "quality" => {
            // Complete channels validate fully on their own: missing
            // siblings cannot repair a bad status.
            for member in inner {
                if member.val_verdict != TAIL_COMPLETE {
                    continue;
                }
                let has_val = member.val_start < data.len();
                if !has_val || data[member.val_start] != 0x7B {
                    continue;
                }
                if channel_block_rejected(&data[member.val_start..member.val_end]) {
                    return true;
                }
            }
            let mut scan = Scanner::new(&out);
            match parse_fact_quality(&mut scan) {
                Ok(quality) => quality
                    .iter()
                    .any(|channel| channel.validate("tail").is_err()),
                Err(e) => !e.to_string().contains("missing"),
            }
        }
        "channel" => {
            // Status decides on its own: a missing loss count cannot
            // admit an unknown value.
            if let Some(member) = inner
                .iter()
                .find(|m| nested_key(data, m).as_deref() == Some("status"))
                && member.val_verdict == TAIL_COMPLETE
                && let Some(vocab) = vocab_row("channel", "", "status")
                && let Ok(value) =
                    decode_span(&data[member.val_start..member.val_end.min(data.len())])
                && !vocab.contains(&value.as_str())
            {
                return true;
            }
            let mut scan = Scanner::new(&out);
            match parse_fact_channel(&mut scan, "fact.quality.channel") {
                Ok(channel) => channel.validate("tail").is_err(),
                Err(e) => !e.to_string().contains("missing"),
            }
        }
        _ => false,
    }
}

/// True when a closed nested object fails its kind's shape.
///
/// The synthetic parse tolerates missing members, so a closed-but-invalid
/// block (an empty scope, a partial interval) needs this exact check.
/// Other keys stay silent: unknown-key refusal owns them.
fn nested_closed_rejected(data: &[u8], sub: &[TailMember], kind: &str) -> bool {
    for m in sub {
        if m.val_verdict != TAIL_COMPLETE {
            continue;
        }
        let has_val = m.val_start < data.len();
        if !has_val || data[m.val_start] != 0x7B {
            continue;
        }
        let Some(key) = nested_key(data, m) else {
            continue;
        };
        let span = &data[m.val_start..m.val_end];
        if kind == "counter_snapshot" && key == "scope" {
            let mut dummy = Event::default();
            let mut scan = Scanner::new(span);
            if parse_snapshot_scope(&mut scan, &mut dummy).is_err() {
                return true;
            }
        } else if kind == "exposure_fact"
            && ((key == "observed_interval" && interval_block_rejected(span))
                || (key == "quality" && quality_block_rejected(span)))
        {
            return true;
        }
    }
    false
}

/// True when a closed interval block fails shape or ordering.
///
/// Start past end is a model rule the shape parser never checks.
fn interval_block_rejected(span: &[u8]) -> bool {
    let mut scan = Scanner::new(span);
    match parse_fact_interval(&mut scan) {
        Ok((start, end, _)) => start > end,
        Err(_) => true,
    }
}

/// True when a closed quality block fails shape or channel status.
///
/// Statuses validate through the model's own channel check.
fn quality_block_rejected(span: &[u8]) -> bool {
    let mut scan = Scanner::new(span);
    match parse_fact_quality(&mut scan) {
        Ok(quality) => quality
            .iter()
            .any(|channel| channel.validate("tail").is_err()),
        Err(_) => true,
    }
}

/// True when a closed channel block fails shape or status.
fn channel_block_rejected(span: &[u8]) -> bool {
    let mut scan = Scanner::new(span);
    match parse_fact_channel(&mut scan, "fact.quality.channel") {
        Ok(channel) => channel.validate("tail").is_err(),
        Err(_) => true,
    }
}

/// Span of a complete top-level data value, if present.
fn complete_data_span<'a>(data: &'a [u8], members: &[TailMember]) -> Option<&'a [u8]> {
    for m in members {
        if m.val_verdict != TAIL_COMPLETE {
            continue;
        }
        let key = decode_span(&data[m.key_start..m.key_end]).ok()?;
        if key == "data" {
            return Some(&data[m.val_start..m.val_end]);
        }
    }
    None
}

/// True when a truncated tail proves the record is invalid.
///
/// The tail classified TAIL_INCOMPLETE: clean truncation so far as JSON
/// syntax can tell. This scan looks further: complete keys are checked for
/// duplicates, unknown fields, and session match; cut version, kind, and
/// session values constrain their closed vocabularies by prefix; complete
/// nested objects are parsed with the real schema validators; and the
/// complete members rebuild a subdocument whose parse reuses every value
/// rule. Recoverable holds exactly when some (version, kind) completion
/// validates against the session modes. Only a "missing field" failure is
/// inconclusive (members may have followed the cut); any other failure,
/// on bytes fully present, is definitive.
///
/// Boundary: cut keys constrain their object's key set, and cut values
/// decode escapes before their field rules run (pending low surrogates
/// range-check, pending hex ranges constrain the field grammar);
/// genuinely undecidable pending input stays recoverable.
///
/// Note: probe_tail refuses partial recovery whenever
/// integrity is present, and journal/exposure sessions
/// require integrity, so production calls always pass
/// both modes false. The parameters keep the verdict
/// session-relative (and unit-testable) instead of
/// hardcoding today's reachability into the rule.
pub fn partial_record_definitive(
    data: &[u8],
    session_id: &str,
    has_journal: bool,
    has_exposure: bool,
) -> bool {
    let mut p = 0;
    while p < data.len() && tail_is_ws(data[p]) {
        p += 1;
    }
    if p >= data.len() || data[p] != 0x7B {
        return true;
    }
    let top_start = p;
    let mut members = Vec::new();
    let verdict = tail_scan_members(data, &mut p, 0, MAX_TAIL_DEPTH, &mut members);
    if verdict == TAIL_INVALID {
        return true;
    }
    let mut seen = HashSet::new();
    let mut keys = Vec::new();
    let mut session = String::new();
    let mut has_session = false;
    // Cut values constrain their closed vocabularies by
    // prefix: a cut "0.3 can only complete 0.3.0, while
    // an absent member constrains nothing (full set).
    let mut versions: Vec<&str> = TAIL_VERSIONS.to_vec();
    let mut kinds: Vec<&str> = TAIL_KINDS.to_vec();
    for m in &members {
        let key = match decode_span(&data[m.key_start..m.key_end]) {
            Ok(key) => key,
            Err(_) => return true,
        };
        if !seen.insert(key.clone()) {
            return true;
        }
        keys.push(key.clone());
        if !top_field_known(&key) {
            return true;
        }
        if value_still_grows(data, m) && m.val_start < data.len() {
            let cut = &data[m.val_start..m.val_end.min(data.len())];
            if !nested_cut_ok("top", "", &key, cut) {
                return true;
            }
        }
        if key == "session_id" {
            if m.val_verdict == TAIL_COMPLETE {
                match decode_span(&data[m.val_start..m.val_end]) {
                    Ok(s) => {
                        session = s;
                        has_session = true;
                    }
                    Err(_) => return true,
                }
            } else if !prefix_compatible(&data[m.val_start..m.val_end.min(data.len())], session_id)
            {
                // No completion of these bytes equals
                // the session id.
                return true;
            }
        }
        if key == "schema_version" {
            versions = member_completions(data, m, &TAIL_VERSIONS);
        }
        if key == "kind" {
            kinds = member_completions(data, m, &TAIL_KINDS);
        }
    }
    if has_session && session != session_id {
        return true;
    }
    // Recoverable exactly when some (version, kind)
    // completion validates: session modes, the
    // observer-version rule, and the fact-kind rule
    // all join here, so no single cut can smuggle a
    // contradiction past the others. Empty sets (an
    // uncompletable cut) satisfy nothing.
    let observer_present = keys.iter().any(|key| key == "observer_context");
    let data_span = complete_data_span(data, &members);
    let nested = nested_data_synthetic(data, &members);
    let cut_sub = cut_data_sub(data, &members);
    let measurement = complete_measurement(data, &members);
    let complete_sub = complete_data_sub(data, &members);
    let data_start = cut_data_start(data, &members);
    let mut ok = false;
    'done: for version in &versions {
        // Combined sessions mix journal and legacy lines per
        // record; single-block sessions keep the strict mode.
        let combined = has_journal && has_exposure;
        if !combined && (*version == JOURNAL_SCHEMA_VERSION) != has_journal {
            continue;
        }
        if *version == EXPOSURE_EVENT_VERSION && !has_exposure {
            continue;
        }
        if observer_present && *version == EXPOSURE_EVENT_VERSION {
            continue;
        }
        for kind in &kinds {
            if *kind == "exposure_fact" && *version != EXPOSURE_EVENT_VERSION {
                continue;
            }
            // Journal payloads are forced under journal
            // transitions, so an observer block is
            // already forbidden there without seeing
            // the data.
            if observer_present
                && *version == JOURNAL_SCHEMA_VERSION
                && *kind == "transition_result"
            {
                continue;
            }
            // The envelope joins per version and kind: a trailing
            // comma with no admittable key left, or a cut key
            // fitting none, disproves it. Observer blocks are
            // forbidden on journal transitions, so the key is
            // unavailable there.
            let present = present_keys(data, &members);
            let observer_banned =
                *version == JOURNAL_SCHEMA_VERSION && *kind == "transition_result";
            let available: Vec<&str> = version_top_set(version)
                .iter()
                .copied()
                .filter(|key| {
                    (*key != "observer_context" || !observer_banned)
                        && !present.iter().any(|name| name == key)
                })
                .collect();
            if comma_pending(data, &members) && available.is_empty() {
                continue;
            }
            if cut_key_rejected(data, &members, top_start, &available) {
                continue;
            }
            // Copies observe; anything else measured
            // fails this kind under every version.
            if measurement.as_deref().is_some_and(|m| m != "observed") && *kind == "copy" {
                continue;
            }
            // Journal entry must not postdate the line timestamp,
            // cut or closed data alike.
            if *version == JOURNAL_SCHEMA_VERSION
                && *kind == "transition_result"
                && let Some(exit) = member_u64_max(data, &members, "ts_ns")
                && let Some(sub) = cut_sub.as_deref().or(complete_sub.as_deref())
                && let Some(entry) = nested_u64_min(data, sub, "entry_ns")
                && entry > exit
            {
                continue;
            }
            if let Some(span) = data_span {
                let mut dummy = Event::default();
                if parse_data_span(kind, span, version, &mut dummy).is_err() {
                    continue;
                }
            }
            // Nested complete members persist into every
            // completion: anything but a missing member, or a reason
            // shape an arriving reason still cures, disproves this one.
            if let Some(synth) = nested.as_deref() {
                let mut dummy = Event::default();
                if let Err(e) = parse_data_span(kind, synth, version, &mut dummy)
                    && !synthetic_tolerated(&e)
                {
                    continue;
                }
            }
            // Presence-proven contradictions the tolerant parse
            // above masks (its required check fires first), cut
            // values that cannot complete this kind's shape, and
            // closed blocks that fail it outright.
            if let Some(sub) = cut_sub.as_deref()
                && nested_contradiction(data, sub, version, kind)
            {
                continue;
            }
            // Nested keys persist: unknown ones, and gated ones
            // under a version that never admits them, disprove
            // this completion whatever the values grow into.
            if let Some(sub) = cut_sub.as_deref()
                && nested_key_rejected(data, sub, version, kind)
            {
                continue;
            }
            // A cut nested key must still fit an admittable member.
            if let (Some(sub), Some(start)) = (cut_sub.as_deref(), data_start)
                && cut_key_rejected(
                    data,
                    sub,
                    start,
                    &admittable_data_keys(data, sub, version, kind),
                )
            {
                continue;
            }
            ok = true;
            break 'done;
        }
    }
    if !ok {
        return true;
    }
    for (i, m) in members.iter().enumerate() {
        let key = &keys[i];
        if m.val_verdict == TAIL_INVALID {
            return true;
        }
        let has_val = m.val_start < data.len();
        let is_obj = has_val && data[m.val_start] == 0x7B;
        let is_arr = has_val && data[m.val_start] == 0x5B;
        if m.val_verdict == TAIL_COMPLETE {
            if !is_obj && !is_arr {
                continue;
            }
            let span = &data[m.val_start..m.val_end];
            if key == "source" {
                let mut dummy = Event::default();
                let mut scan = Scanner::new(span);
                if parse_source(&mut scan, &mut dummy).is_err() {
                    return true;
                }
                // Measurement-vs-kind joins the joint
                // search above (it needs the kind set,
                // not just a pinned copy).
                continue;
            }
            if key == "observer_context" {
                let mut dummy = Event::default();
                let mut scan = Scanner::new(span);
                if parse_observer(&mut scan, &mut dummy).is_err() {
                    return true;
                }
                continue;
            }
            if key == "data" {
                // Validated per completion in the joint
                // search above (version, kind, session
                // modes, and shape together); skipping
                // here only avoids double work.
                continue;
            }
            return true;
        }
        if !is_obj {
            continue;
        }
        let mut sub = Vec::new();
        let mut sp = m.val_start;
        let sv = tail_scan_members(data, &mut sp, 1, MAX_TAIL_DEPTH, &mut sub);
        if sv == TAIL_INVALID {
            return true;
        }
        let only_kind = match kinds.as_slice() {
            [only] => *only,
            _ => "",
        };
        let (child, child_kind) = if key == "source" {
            ("source", "")
        } else if key == "observer_context" {
            ("observer", "")
        } else if key == "data" && !only_kind.is_empty() {
            ("data", only_kind)
        } else {
            ("", "")
        };
        // Keys without a schema context still screen duplicates; objects
        // under a known context walk against their rows.
        if walk_keys(data, &sub, child, child_kind, 1, m.val_start) {
            return true;
        }
    }
    let mut over_depth = false;
    let sub = completed_bytes(data, &members, 0, &mut over_depth);
    if over_depth {
        return true;
    }
    match parse_event(&sub) {
        Ok(_) => false,
        Err(e) => !synthetic_tolerated(&e),
    }
}

/// True when a synthetic-parse error stays curable by completion.
///
/// Missing members may still arrive, and a reason shape with the reason
/// still absent cures the same way; the value/reason contradiction rule
/// owns the incurable shapes where both sides persist.
fn synthetic_tolerated(error: &ValidationError) -> bool {
    let text = error.to_string();
    text.contains("missing") || text.contains("reason shape")
}

/// Stream chunk size (64 KiB).
const CHUNK_BYTES: usize = 65536;

/// Tracked-identity cap shared with the writer's identity budget.
///
/// The writer stops while the next record still fits, so its finalized
/// captures always pass this admission; only hand-built captures can trip
/// it.
const MAX_TRACKED_IDS: usize = 4194304;

/// One open capture: validated session plus lazy event stream.
pub struct CaptureReader {
    /// The validated session document.
    pub session: Session,
    /// True when a truncated tail was recovered (or a checkpoint prefix).
    pub partial: bool,
    /// True when the stream is a checkpoint prefix, not a final capture.
    pub checkpoint_prefix: bool,
    /// Suffix bytes past the verified prefix.
    pub unverified_bytes: u64,
    /// True once an integrity-bearing stream binds at checked EOF.
    pub integrity_verified: bool,
    /// True once a present metadata commitment verifies.
    pub commitment_verified: bool,
    recovery: RecoveryFiles,
    integrity: Integrity,
    hash: Sha256,
    fd: i32,
    chunk: Vec<u8>,
    pos: usize,
    end: usize,
    pending: Vec<u8>,
    total: usize,
    lineno: usize,
    staged: bool,
    staged_final: bool,
    exhausted: bool,
    stream_eof: bool,
    allow_partial: bool,
    limits: ReaderLimits,
    has_prev: bool,
    prev_seq: u64,
    devices: HashSet<String>,
    ops: HashSet<String>,
    maps: HashSet<String>,
    dead: HashSet<String>,
    excused: HashSet<String>,
    ref_copy_ids: Vec<String>,
    ref_copy_lines: Vec<usize>,
    seen_copy_refs: HashSet<String>,
    ref_sync_ids: Vec<String>,
    ref_sync_lines: Vec<usize>,
    seen_sync_refs: HashSet<String>,
    req_total: u64,
    req_dev: HashMap<String, u64>,
}

/// A determined snapshot scope device for admission.
enum ScopeDevice<'a> {
    Complete(String),
    Cut(&'a [u8]),
}

/// Speculative identity state for the single-byte admitter.
///
/// Every field `check_identities` mutates: the admitter
/// snapshots before judging a candidate completion and
/// restores after, so speculation never leaks.
struct IdentitySnapshot {
    ops: HashSet<String>,
    req_total: u64,
    req_dev: HashMap<String, u64>,
    maps: HashSet<String>,
    dead: HashSet<String>,
    excused: HashSet<String>,
    ref_copy_ids: Vec<String>,
    ref_copy_lines: Vec<usize>,
    seen_copy_refs: HashSet<String>,
    ref_sync_ids: Vec<String>,
    ref_sync_lines: Vec<usize>,
    seen_sync_refs: HashSet<String>,
}

/// Missing bytes to finish a cut string's trailing escape, if any.
///
/// A lone trailing backslash needs its escaped character; `\u` with a
/// short hex run needs the missing digits (low-surrogate continuations
/// count the same way). Anything else needs nothing here: complete
/// escapes cost zero, malformed ones belong to the classifier (minima
/// stay vacuous for them), and astral-pair completions stay uncounted
/// looseness, like before.
fn escape_deficit(content: &[u8]) -> usize {
    let mut bs = 0usize;
    for b in content.iter().rev() {
        if *b == b'\\' {
            bs += 1;
        } else {
            break;
        }
    }
    if bs % 2 == 1 {
        return 1;
    }
    let mut hex = 0usize;
    for b in content.iter().rev() {
        if b.is_ascii_hexdigit() {
            hex += 1;
        } else {
            break;
        }
    }
    if hex >= 4 {
        return 0;
    }
    let rest = &content[..content.len() - hex];
    if rest.len() < 2 || rest[rest.len() - 1] != b'u' {
        return 0;
    }
    let mut ubs = 0usize;
    for b in rest[..rest.len() - 1].iter().rev() {
        if *b == b'\\' {
            ubs += 1;
        } else {
            break;
        }
    }
    if ubs % 2 == 1 { 4 - hex } else { 0 }
}

/// Missing bytes to finish a cut literal or sign, if completable.
///
/// Uniquely completable prefixes (`tru`, `nul`, `-`) count their
/// deficit; bare digits close as-is and uncompletable bytes count
/// nothing (the classifier refuses those shapes separately).
fn literal_deficit(cut: &[u8]) -> usize {
    if cut.is_empty() {
        return 0;
    }
    for word in ["true", "false", "null"] {
        if word.as_bytes().starts_with(cut) {
            return word.len() - cut.len();
        }
    }
    if cut[0] == b'-' {
        // A lone sign needs its digit; longer digit runs close.
        // Anything else is uncompletable (the classifier owns it).
        return usize::from(cut.len() == 1);
    }
    0
}

/// Minimum suffix bytes any completion of these tail bytes needs.
///
/// Free function so the exact-budget enumerator can price child
/// prefixes for pruning; the method below delegates to it.
fn min_suffix_bytes(pending: &[u8]) -> usize {
    let mut min = 2;
    let mut members = Vec::new();
    let mut p = 0;
    while p < pending.len() && tail_is_ws(pending[p]) {
        p += 1;
    }
    let brace = p;
    if tail_scan_members(pending, &mut p, 0, MAX_TAIL_DEPTH, &mut members) == TAIL_INVALID {
        return min;
    }
    let mut current = members;
    let mut depth = 0usize;
    // Brace position per level for cut-key detection: the top
    // brace sits where the member scan started.
    let mut obj_start = brace;
    loop {
        // A trailing comma needs a member (`"a":0 minimum),
        // a cut key its quote, colon, value byte, and escape
        // completion: every valid completion pays these.
        if comma_pending(pending, &current) {
            min += 5;
            break;
        }
        if let Some(key_content) = cut_key_content(pending, &current, obj_start) {
            min += 3 + escape_deficit(key_content);
            break;
        }
        let Some(last) = current.last() else {
            break;
        };
        if last.val_start >= pending.len() {
            // No value bytes yet: colon when the colon is
            // still missing, plus at least one value byte.
            min += 1;
            let gap = &pending[last.key_end.min(pending.len())..];
            if !gap.contains(&0x3A) {
                min += 1;
            }
            break;
        }
        let v = pending[last.val_start];
        if v != 0x7B && v != 0x5B {
            if last.val_verdict == TAIL_COMPLETE {
                break;
            }
            if v == 0x22 {
                min += 1;
                let cut = &pending[last.val_start..last.val_end.min(pending.len())];
                if cut.len() > 1 {
                    min += escape_deficit(&cut[1..]);
                }
            } else {
                let cut = &pending[last.val_start..last.val_end.min(pending.len())];
                min += literal_deficit(cut);
            }
            break;
        }
        if last.val_verdict == TAIL_COMPLETE {
            break;
        }
        min += 1;
        if depth >= MAX_TAIL_DEPTH {
            break;
        }
        let mut sub = Vec::new();
        let mut sp = last.val_start;
        if tail_scan_members(pending, &mut sp, depth + 1, MAX_TAIL_DEPTH, &mut sub) == TAIL_INVALID
        {
            break;
        }
        depth += 1;
        obj_start = last.val_start;
        current = sub;
    }
    min
}

impl CaptureReader {
    /// An empty reader shell (streams start via read_capture).
    pub fn new() -> Self {
        Self {
            session: Session::default(),
            partial: false,
            checkpoint_prefix: false,
            unverified_bytes: 0,
            integrity_verified: false,
            commitment_verified: false,
            recovery: RecoveryFiles::new(),
            integrity: Integrity::default(),
            hash: Sha256::new(),
            fd: -1,
            chunk: vec![0; CHUNK_BYTES],
            pos: 0,
            end: 0,
            pending: Vec::new(),
            total: 0,
            lineno: 0,
            staged: false,
            staged_final: false,
            exhausted: false,
            stream_eof: false,
            allow_partial: false,
            limits: default_limits(),
            has_prev: false,
            prev_seq: 0,
            devices: HashSet::new(),
            ops: HashSet::new(),
            maps: HashSet::new(),
            dead: HashSet::new(),
            excused: HashSet::new(),
            ref_copy_ids: Vec::new(),
            ref_copy_lines: Vec::new(),
            seen_copy_refs: HashSet::new(),
            ref_sync_ids: Vec::new(),
            ref_sync_lines: Vec::new(),
            seen_sync_refs: HashSet::new(),
            req_total: 0,
            req_dev: HashMap::new(),
        }
    }

    /// True when another event awaits.
    ///
    /// With allow_partial, a final unterminated record that is a clean
    /// truncation (the classifier says incomplete) is dropped here:
    /// partial is set and iteration ends. A final record that parses but
    /// lacks its trailing newline is a framing error in both modes, and
    /// an unterminated record that is corrupt rather than truncated
    /// always raises.
    pub fn has_more(&mut self) -> Result<bool, ReadError> {
        self.ensure_staged()?;
        if !self.staged {
            return Ok(false);
        }
        if self.staged_final {
            return self.probe_tail();
        }
        Ok(true)
    }

    /// Parse, check, and return the next event in order.
    pub fn next_event(&mut self) -> Result<Event, ReadError> {
        self.ensure_staged()?;
        if !self.staged {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "no more events".to_string(),
            });
        }
        let lineno = self.lineno;
        let was_final = self.staged_final;
        self.staged = false;
        let ev = match parse_event(&self.pending) {
            Ok(ev) => ev,
            Err(e) => {
                return Err(ReadError {
                    code: READ_PARSE,
                    line_no: lineno,
                    message: format!("line {lineno}: {e}"),
                });
            }
        };
        self.check(&ev, lineno)?;
        if was_final {
            return Err(ReadError {
                code: READ_PARSE,
                line_no: lineno,
                message: format!("line {lineno}: final record lacks trailing newline"),
            });
        }
        if self.session.has_integrity {
            if ev.seq != self.integrity.line_count {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: "capture integrity: sequence mismatch".to_string(),
                });
            }
            if let Some(kind) = integrity_kind_index(&ev.kind) {
                self.integrity.kinds[kind] += 1;
            }
            self.integrity.line_count += 1;
        }
        self.prev_seq = ev.seq;
        self.has_prev = true;
        self.pending.clear();
        Ok(ev)
    }

    /// True when the staged tail's determined members already fail
    /// session admission or the byte budgets.
    ///
    /// Complete seq/ts values persist into every completion, so a
    /// repeated sequence, a timestamp outside the session window, or a
    /// tail too long to ever fit its missing bytes plus newline proves
    /// the record invalid, as do determined data members the identity
    /// and accounting checks already refuse. Cut or absent members
    /// stay silent, except a clean `0` cut, which can only close zero:
    /// they decide nothing else here.
    fn tail_admission_failed(&mut self) -> bool {
        // Any completion appends the missing closers plus the
        // terminating newline; provably more than fits refuses.
        let min_suffix = self.tail_min_suffix();
        if self.pending.len().saturating_add(min_suffix) > self.limits.max_line_bytes {
            return true;
        }
        if self.total.saturating_add(min_suffix) > self.limits.max_events_bytes {
            return true;
        }
        // Past the maximum sequence, no greater one exists.
        if self.has_prev && self.prev_seq == u64::MAX {
            return true;
        }
        // Within three bytes under either budget, only short
        // completions fit: fire when none of them parses and
        // admits. Larger slacks stay with minima plus the
        // classifier.
        let line_slack = self
            .limits
            .max_line_bytes
            .saturating_sub(self.pending.len());
        let total_slack = self.limits.max_events_bytes.saturating_sub(self.total);
        let slack = line_slack.min(total_slack);
        if slack <= 3 && !self.exact_budget_admits(slack) {
            return true;
        }
        let mut members = Vec::new();
        let mut p = 0;
        while p < self.pending.len() && tail_is_ws(self.pending[p]) {
            p += 1;
        }
        if tail_scan_members(&self.pending, &mut p, 0, MAX_TAIL_DEPTH, &mut members) == TAIL_INVALID
        {
            return false;
        }
        if self.has_prev {
            if let Some(seq) = determined_u64(&self.pending, &members, "seq") {
                if seq <= self.prev_seq {
                    return true;
                }
            } else if let Some(max) = cut_seq_max(&self.pending, &members)
                && max <= self.prev_seq
            {
                return true;
            }
        }
        if let Some(ts) = determined_u64(&self.pending, &members, "ts_ns") {
            if ts >= self.session.window_end_ns {
                return true;
            }
            if self.ts_below_floor(&members, ts) {
                return true;
            }
        } else if self.ts_cut_outside_window(&members) {
            return true;
        }
        self.determined_data_admission_failed(&members)
    }

    /// True when a determined timestamp falls below the session floor.
    ///
    /// Snapshots read from the vouched baseline cut when the session
    /// carries one; kinds that exclude snapshots take the window
    /// floor, and the rest take the lower floor.
    fn ts_below_floor(&self, members: &[TailMember], ts: u64) -> bool {
        let floor = self.window_floor(members);
        ts < floor
    }

    /// Session floor for a tail: baseline for determined snapshots,
    /// window start when snapshots are excluded, else the lower.
    fn window_floor(&self, members: &[TailMember]) -> u64 {
        if !self.session.has_baseline_start_ns {
            return self.session.window_start_ns;
        }
        let only_snapshot = nested_vocab_singleton(&self.pending, members, "kind", &TAIL_KINDS)
            .as_deref()
            == Some("counter_snapshot");
        if only_snapshot {
            return self.session.baseline_start_ns;
        }
        let snapshot_possible = match nested_find(&self.pending, members, "kind") {
            None => true,
            Some(m) => {
                member_completions(&self.pending, m, &TAIL_KINDS).contains(&"counter_snapshot")
            }
        };
        if snapshot_possible {
            self.session
                .window_start_ns
                .min(self.session.baseline_start_ns)
        } else {
            self.session.window_start_ns
        }
    }

    /// True when a cut timestamp admits no completion inside the
    /// session window.
    ///
    /// The closed value (when reachable) plus every decimal extension
    /// length is checked for overlap with `[floor, window_end)`; a
    /// pending escape removes the close-it option and bounds the
    /// first extension digit. Malformed or unshaped cuts stay silent:
    /// the classifier's u64 screening owns those.
    fn ts_cut_outside_window(&self, members: &[TailMember]) -> bool {
        let Some(m) = nested_find(&self.pending, members, "ts_ns") else {
            return false;
        };
        if m.val_verdict == TAIL_COMPLETE {
            return false;
        }
        let span = &self.pending[m.val_start..m.val_end.min(self.pending.len())];
        let Some(content) = span.strip_prefix(b"\"") else {
            return false;
        };
        let (text, pending, pending_utf8, pending_hex) = match decode_cut_content(content) {
            CutText::Decoded {
                text,
                pending,
                pending_utf8,
                pending_hex,
            } => (text, pending, pending_utf8, pending_hex),
            CutText::Malformed => return false,
        };
        if pending_utf8 {
            return false;
        }
        let floor = self.window_floor(members);
        let ceiling = self.session.window_end_ns;
        u64_cut_misses_window(&text, pending, pending_hex, floor, ceiling)
    }

    /// Minimum suffix any completion appends, newline included.
    ///
    /// Incomplete tails always leave their top object open (one
    /// closer), plus one closer per open object or array down the
    /// last-member spine, plus a quote when the deepest value is an
    /// unclosed string. Pending commas, cut keys, escape minima, and
    /// cut literals need more but stay uncounted: this is a lower
    /// bound, so it can only miss fires, never over-fire.
    fn tail_min_suffix(&self) -> usize {
        min_suffix_bytes(&self.pending)
    }

    /// True when some completion within `slack` bytes parses and
    /// passes full admission: the pure prefix (session, order,
    /// window, schema mode, exposure envelope) plus journal
    /// binding, identities, and the identity budget, exactly as
    /// a complete record. Callers pass slack 2 or 3 only; larger
    /// slacks stay with minima plus the classifier.
    ///
    /// Identity admission mutates, so each candidate runs against
    /// a snapshot that is always restored: speculation never
    /// leaks into the reader state. Two-byte completions prune
    /// by minima: a first byte whose minimum already exceeds the
    /// rest cannot fit any completion.
    fn exact_budget_admits(&mut self, slack: usize) -> bool {
        let mut candidate = Vec::with_capacity(self.pending.len() + 2);
        candidate.extend_from_slice(&self.pending);
        candidate.push(0);
        for byte in 0..=255u8 {
            candidate[self.pending.len()] = byte;
            if self.candidate_admits(&candidate) {
                return true;
            }
        }
        if slack < 3 {
            return false;
        }
        for b1 in 0..=255u8 {
            candidate[self.pending.len()] = b1;
            if min_suffix_bytes(&candidate) > slack - 1 {
                continue;
            }
            candidate.push(0);
            for b2 in 0..=255u8 {
                candidate[self.pending.len() + 1] = b2;
                if self.candidate_admits(&candidate) {
                    return true;
                }
            }
            candidate.pop();
        }
        false
    }

    /// True when one candidate completion parses and fully admits.
    fn candidate_admits(&mut self, candidate: &[u8]) -> bool {
        let Ok(ev) = parse_event(candidate) else {
            return false;
        };
        if ev.session_id != self.session.session_id {
            return false;
        }
        if self.has_prev && ev.seq <= self.prev_seq {
            return false;
        }
        let mut floor = self.session.window_start_ns;
        if ev.kind == "counter_snapshot" && self.session.has_baseline_start_ns {
            floor = self.session.baseline_start_ns;
        }
        if ev.ts_ns < floor || ev.ts_ns >= self.session.window_end_ns {
            return false;
        }
        // Combined sessions mix journal and legacy lines per
        // record; single-block sessions keep the strict mode.
        let combined = self.session.has_journal && self.session.has_exposure;
        if !combined && ev.journal_version != self.session.has_journal {
            return false;
        }
        if ev.exposure_version && !self.session.has_exposure {
            return false;
        }
        if ev.has_journal && !Self::journal_line_admits(&self.session, &ev) {
            return false;
        }
        let snap = self.identity_snapshot();
        let admitted = self.check_identities(&ev, self.lineno).is_ok()
            && self.tracked_identity_count() <= MAX_TRACKED_IDS;
        self.identity_restore(snap);
        admitted
    }

    /// True when a journal line binds its window and profile.
    ///
    /// Pure: the read path and the single-byte admitter share it.
    fn journal_line_admits(session: &Session, ev: &Event) -> bool {
        let checked = (|| -> Result<(), ValidationError> {
            let window = session
                .journal
                .window(session.window_start_ns, session.finalized)?;
            let result = ev.journal.to_result(ev.ts_ns, 0)?;
            window.validate_result(&result)?;
            if ev.source_profile_id != session.journal.profile_id {
                return Err(ValidationError::new("journal", "profile mismatch"));
            }
            Ok(())
        })();
        checked.is_ok()
    }

    /// Counted identities drawing from the identity budget.
    fn tracked_identity_count(&self) -> usize {
        self.ops.len()
            + self.maps.len()
            + self.excused.len()
            + self.ref_copy_ids.len()
            + self.ref_sync_ids.len()
    }

    /// Snapshot of every identity state `check_identities` mutates.
    fn identity_snapshot(&self) -> IdentitySnapshot {
        IdentitySnapshot {
            ops: self.ops.clone(),
            req_total: self.req_total,
            req_dev: self.req_dev.clone(),
            maps: self.maps.clone(),
            dead: self.dead.clone(),
            excused: self.excused.clone(),
            ref_copy_ids: self.ref_copy_ids.clone(),
            ref_copy_lines: self.ref_copy_lines.clone(),
            seen_copy_refs: self.seen_copy_refs.clone(),
            ref_sync_ids: self.ref_sync_ids.clone(),
            ref_sync_lines: self.ref_sync_lines.clone(),
            seen_sync_refs: self.seen_sync_refs.clone(),
        }
    }

    /// Restore identity state after speculative admission.
    fn identity_restore(&mut self, snap: IdentitySnapshot) {
        self.ops = snap.ops;
        self.req_total = snap.req_total;
        self.req_dev = snap.req_dev;
        self.maps = snap.maps;
        self.dead = snap.dead;
        self.excused = snap.excused;
        self.ref_copy_ids = snap.ref_copy_ids;
        self.ref_copy_lines = snap.ref_copy_lines;
        self.seen_copy_refs = snap.seen_copy_refs;
        self.ref_sync_ids = snap.ref_sync_ids;
        self.ref_sync_lines = snap.ref_sync_lines;
        self.seen_sync_refs = snap.seen_sync_refs;
    }

    /// True when determined data members already fail identity,
    /// mapping, or accounting admission.
    ///
    /// Operation ids deduplicate per kind (bounce, map); bounce
    /// devices must come from the session catalog, completely or by
    /// cut prefix; bounce byte counts must fit the running total
    /// from their minimum up; map creations collide with live or
    /// excused mappings while failures forbid carried ids; unmaps
    /// of released, excused, or uncreated-and-unexcused mappings
    /// refuse; snapshot scopes name catalog devices. Undetermined
    /// kinds stay silent: other kinds skip these checks.
    fn determined_data_admission_failed(&self, members: &[TailMember]) -> bool {
        let Some(kind) = nested_vocab_singleton(&self.pending, members, "kind", &TAIL_KINDS) else {
            return false;
        };
        if kind != "bounce_attempt"
            && kind != "map_result"
            && kind != "unmap"
            && kind != "counter_snapshot"
        {
            return false;
        }
        let cut = cut_data_sub(&self.pending, members);
        let complete = complete_data_sub(&self.pending, members);
        let Some(sub) = cut.as_deref().or(complete.as_deref()) else {
            return false;
        };
        if (kind == "bounce_attempt" || kind == "map_result")
            && let Some(op) = nested_string(&self.pending, sub, "operation_id")
            && self.ops.contains(&format!("{kind}#{}#{op}", op.len()))
        {
            return true;
        }
        if kind == "bounce_attempt" {
            if let Some(device) = nested_string(&self.pending, sub, "device_id") {
                if !self.devices.contains(&device) {
                    return true;
                }
            } else if let Some(content) = nested_cut_string(&self.pending, sub, "device_id") {
                let catalog: Vec<&str> = self.devices.iter().map(String::as_str).collect();
                if vocab_compatible(&catalog, content).is_empty() {
                    return true;
                }
            }
            if let Some(min) = nested_u64_min(&self.pending, sub, "requested_bytes")
                && self.req_total.checked_add(min).is_none()
            {
                return true;
            }
            return false;
        }
        if kind == "map_result" {
            let Some(mid) = nested_string(&self.pending, sub, "mapping_id") else {
                return false;
            };
            if !self.maps.contains(&mid) && !self.excused.contains(&mid) {
                return false;
            }
            // Creation collides; unknown success also kills the
            // false branch, which forbids carried ids.
            return match nested_bool(&self.pending, sub, "success") {
                Some(true) => true,
                Some(false) => false,
                None => true,
            };
        }
        if kind == "unmap" {
            let Some(target) = nested_string(&self.pending, sub, "mapping_id") else {
                return false;
            };
            if self.dead.contains(&target) || self.excused.contains(&target) {
                return true;
            }
            if self.maps.contains(&target) {
                return false;
            }
            return !self.class_expected(&self.session.q_corr_mapping.status);
        }
        // Counter snapshots name catalog devices from their scope.
        debug_assert_eq!(kind, "counter_snapshot");
        let Some(scope) = self.snapshot_scope_device(sub) else {
            return false;
        };
        match scope {
            ScopeDevice::Complete(device) => !self.devices.contains(&device),
            ScopeDevice::Cut(content) => {
                let catalog: Vec<&str> = self.devices.iter().map(String::as_str).collect();
                vocab_compatible(&catalog, content).is_empty()
            }
        }
    }

    /// Determined snapshot scope device: complete, or cut content.
    ///
    /// Scopes read from cut or complete data alike; null or absent
    /// devices stay silent, matching the product's presence gate.
    fn snapshot_scope_device(&self, sub: &[TailMember]) -> Option<ScopeDevice<'_>> {
        let m = nested_find(&self.pending, sub, "scope")?;
        let span = &self.pending[m.val_start..m.val_end.min(self.pending.len())];
        if span.is_empty() || span[0] != 0x7B {
            return None;
        }
        let mut inner = Vec::new();
        let mut p = m.val_start;
        if tail_scan_members(&self.pending, &mut p, 2, MAX_TAIL_DEPTH, &mut inner) == TAIL_INVALID {
            return None;
        }
        if let Some(device) = nested_string(&self.pending, &inner, "device_id") {
            return Some(ScopeDevice::Complete(device));
        }
        nested_cut_string(&self.pending, &inner, "device_id").map(ScopeDevice::Cut)
    }

    /// Decide the final unterminated line: recover, or raise.
    ///
    /// Recovery is only for clean truncation: an incomplete tail whose
    /// complete bytes already prove the record invalid is a definitive
    /// error, not a cut-off write, and raises in both modes.
    fn probe_tail(&mut self) -> Result<bool, ReadError> {
        let lineno = self.lineno;
        if self.session.has_integrity {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: "capture integrity: missing trailing newline".to_string(),
            });
        }
        let verdict = classify_tail(&self.pending);
        match parse_event(&self.pending) {
            Ok(probe) => {
                self.check(&probe, lineno)?;
                Err(ReadError {
                    code: READ_PARSE,
                    line_no: lineno,
                    message: format!("line {lineno}: final record lacks trailing newline"),
                })
            }
            Err(_) => {
                if self.allow_partial && verdict == TAIL_INCOMPLETE {
                    if partial_record_definitive(
                        &self.pending,
                        &self.session.session_id,
                        self.session.has_journal,
                        self.session.has_exposure,
                    ) || self.tail_admission_failed()
                    {
                        return Err(ReadError {
                            code: READ_PARSE,
                            line_no: lineno,
                            message: format!("line {lineno}: definitive error in final record"),
                        });
                    }
                    self.partial = true;
                    self.staged = false;
                    self.exhausted = true;
                    self.close_now();
                    self.finish_checks()?;
                    return Ok(false);
                }
                Err(ReadError {
                    code: READ_PARSE,
                    line_no: lineno,
                    message: format!("line {lineno}: corrupt final record (not truncation)"),
                })
            }
        }
    }

    /// Stage the next line unless the stream already ended.
    fn ensure_staged(&mut self) -> Result<(), ReadError> {
        if self.staged || self.exhausted {
            return Ok(());
        }
        if self.fill_line()? {
            self.staged = true;
            return Ok(());
        }
        self.exhausted = true;
        self.close_now();
        self.finish_checks()
    }

    /// Accumulate one line into pending.
    ///
    /// Returns true with lineno advanced when a line (terminated or a
    /// final unterminated tail) is staged; false at clean EOF when no
    /// bytes remain. Byte bounds match the schema validator's line
    /// iterator exactly.
    fn fill_line(&mut self) -> Result<bool, ReadError> {
        self.pending.clear();
        self.staged_final = false;
        loop {
            if self.pos >= self.end {
                if self.stream_eof {
                    if self.pending.is_empty() {
                        return Ok(false);
                    }
                    self.lineno += 1;
                    self.staged_final = true;
                    return Ok(true);
                }
                self.refill()?;
                continue;
            }

            // Inspect at most the first byte past either bound. The
            // terminator consumes budget too. If both bounds fail on
            // the same byte, the total cap still takes precedence.
            let stream_room = self.limits.max_events_bytes.saturating_sub(self.total);
            let line_room = self
                .limits
                .max_line_bytes
                .saturating_sub(self.pending.len());
            let available = &self.chunk[self.pos..self.end];
            let scan = &available[..available
                .len()
                .min(stream_room.min(line_room).saturating_add(1))];
            let start = scan.as_ptr();
            // SAFETY: scan is a live readable slice of exactly scan.len()
            // bytes; memchr does not modify it and returns null or a
            // pointer within that slice.
            let lf = unsafe { libc::memchr(start.cast(), i32::from(b'\n'), scan.len()) };
            let terminated = !lf.is_null();
            let content = if terminated {
                lf.addr() - start.addr()
            } else {
                scan.len()
            };
            let consumed = content + usize::from(terminated);
            self.pos += consumed;
            self.total += consumed;
            // Do not save an over-budget stream byte. In the line-cap
            // error case the old reader retained the offending content
            // byte; keep that same framing state.
            self.pending
                .extend_from_slice(&scan[..content.min(stream_room)]);
            if consumed > stream_room {
                return Err(ReadError {
                    code: READ_TOO_BIG,
                    line_no: 0,
                    message: "events.ndjson too large".to_string(),
                });
            }
            if consumed > line_room {
                return Err(ReadError {
                    code: READ_TOO_BIG,
                    line_no: self.lineno + 1,
                    message: "line too large".to_string(),
                });
            }
            if terminated {
                self.lineno += 1;
                return Ok(true);
            }
        }
    }

    /// Read the next chunk; set stream_eof at clean EOF.
    fn refill(&mut self) -> Result<(), ReadError> {
        let mut want = CHUNK_BYTES;
        if self.checkpoint_prefix {
            let left = self
                .session
                .integrity
                .events_bytes
                .saturating_sub(self.total as u64);
            want = want.min(left as usize);
            if want == 0 {
                self.stream_eof = true;
                self.pos = 0;
                self.end = 0;
                return Ok(());
            }
        }
        let got: i64;
        if self.checkpoint_prefix {
            // SAFETY: live recovery fd with the in-range chunk; pread at
            // the absolute offset never moves the cursor.
            got = unsafe {
                libc::pread(
                    self.recovery.events_fd(),
                    self.chunk.as_mut_ptr().cast::<libc::c_void>(),
                    want,
                    self.total as libc::off_t,
                )
            } as i64;
            if got < 0 {
                return Err(ReadError {
                    code: READ_IO,
                    line_no: 0,
                    message: "cannot read checkpoint events prefix".to_string(),
                });
            }
        } else {
            // SAFETY: live pinned fd with the in-range chunk.
            let n = unsafe {
                libc::read(
                    self.fd,
                    self.chunk.as_mut_ptr().cast::<libc::c_void>(),
                    want,
                )
            };
            if n < 0 {
                // EINTR retries, like the writer loops; anything else is I/O.
                let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if no == libc::EINTR {
                    return self.refill();
                }
                return Err(ReadError {
                    code: READ_IO,
                    line_no: 0,
                    message: "cannot read events.ndjson".to_string(),
                });
            }
            got = n as i64;
        }
        if got == 0 {
            self.stream_eof = true;
            self.pos = 0;
            self.end = 0;
            return Ok(());
        }
        self.pos = 0;
        self.end = got as usize;
        if self.session.has_integrity {
            self.hash.update(&self.chunk[..got as usize]);
        }
        Ok(())
    }

    /// Close the stream exactly once; safe to repeat.
    fn close_now(&mut self) {
        if self.fd >= 0 {
            // SAFETY: owned-or-negative fd; best effort.
            unsafe {
                libc::close(self.fd);
            }
            self.fd = -1;
        }
    }

    fn check(&mut self, ev: &Event, lineno: usize) -> Result<(), ReadError> {
        if ev.session_id != self.session.session_id {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: session id"),
            });
        }
        if self.has_prev && ev.seq <= self.prev_seq {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: seq order"),
            });
        }
        // Snapshots are admissible from the vouched baseline cut (read
        // before the ring existed); every other record must lie inside
        // the readiness-anchored window.
        let mut floor = self.session.window_start_ns;
        if ev.kind == "counter_snapshot" && self.session.has_baseline_start_ns {
            floor = self.session.baseline_start_ns;
        }
        if ev.ts_ns < floor {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: ts before"),
            });
        }
        if ev.ts_ns >= self.session.window_end_ns {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: ts after"),
            });
        }
        // Combined sessions mix journal and legacy lines per
        // record; single-block sessions keep the strict mode.
        let combined = self.session.has_journal && self.session.has_exposure;
        if !combined && ev.journal_version != self.session.has_journal {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: event/session schema mode mismatch"),
            });
        }
        // Exposure-version lines need the exposure envelope;
        // the reverse is fine (exposure sessions mix
        // versions per record: census samples persist no
        // fact lines).
        if ev.exposure_version && !self.session.has_exposure {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: exposure line without exposure session"),
            });
        }
        if ev.has_journal && !Self::journal_line_admits(&self.session, ev) {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("line {lineno}: journal profile/window mismatch"),
            });
        }
        self.check_identities(ev, lineno)?;
        if self.tracked_identity_count() > MAX_TRACKED_IDS {
            return Err(ReadError {
                code: READ_TOO_BIG,
                line_no: lineno,
                message: "too many tracked identities".to_string(),
            });
        }
        Ok(())
    }

    /// Enforce cross-record identity rules for one event.
    ///
    /// Device membership, per-(kind, operation) uniqueness, mapping
    /// creation/release pairing, and deferred copy/sync references agree
    /// with the schema validator: unmap needs a prior live creation unless
    /// the mapping-release class (or the aggregate without relations) is
    /// partial or unavailable, in which case the id is remembered; a repeat
    /// release refuses as released twice and a later creation as duplicate.
    /// Copy/sync references resolve when the stream ends so forward
    /// references stay valid.
    fn check_identities(&mut self, ev: &Event, lineno: usize) -> Result<(), ReadError> {
        let tag = format!("line {lineno}: ");
        if ev.kind == "bounce_attempt" {
            if !self.devices.contains(&ev.bounce.device_id) {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: format!("{tag}unknown device"),
                });
            }
            self.note_op(&ev.kind, &ev.bounce.operation_id, &tag, lineno)?;
            match checked_add(self.req_total, ev.bounce.requested_bytes) {
                Ok(sum) => self.req_total = sum,
                Err(_) => {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}requested bytes overflow"),
                    });
                }
            }
            // The per-device arm mirrors the validator's second sum. The
            // total is checked first and always dominates it, so this arm
            // is unreachable; it stands as a parity guard.
            let prior = self.req_dev.get(&ev.bounce.device_id).copied().unwrap_or(0);
            match checked_add(prior, ev.bounce.requested_bytes) {
                Ok(sum) => {
                    self.req_dev.insert(ev.bounce.device_id.clone(), sum);
                }
                Err(_) => {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}per-device bytes overflow"),
                    });
                }
            }
        } else if ev.kind == "map_result" {
            self.note_op(&ev.kind, &ev.map_result.operation_id, &tag, lineno)?;
            if ev.map_result.success && ev.map_result.has_mapping_id {
                let mid = &ev.map_result.mapping_id;
                if self.maps.contains(mid) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}duplicate mapping"),
                    });
                }
                // An excused release admits no later creation of its id.
                if self.excused.contains(mid) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}duplicate mapping"),
                    });
                }
                self.maps.insert(mid.clone());
            }
        } else if ev.kind == "unmap" {
            if ev.unmap.has_mapping_id {
                let target = &ev.unmap.mapping_id;
                if self.dead.contains(target) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}mapping released twice"),
                    });
                }
                if self.excused.contains(target) {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}mapping released twice"),
                    });
                }
                if !self.maps.contains(target) {
                    // Session precedes events; excuse only declared loss.
                    if self.class_expected(&self.session.q_corr_mapping.status) {
                        self.excused.insert(target.clone());
                        return Ok(());
                    }
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: lineno,
                        message: format!("{tag}unknown mapping"),
                    });
                }
                self.dead.insert(target.clone());
            }
        } else if ev.kind == "copy" {
            // Copies repeat freely under one operation (nested, per-sync,
            // and completion copies share it); only attempts and map
            // results claim an operation once. Repeats record once: the
            // deferred list keeps the first line per id, and distinct ids
            // draw from the same identity budget as operations and
            // mappings.
            if ev.copy.has_mapping_id {
                self.note_copy_ref(&ev.copy.mapping_id, lineno);
            }
        } else if ev.kind == "sync_request" {
            // Syncs repeat freely under one operation for the same reason
            // as copies.
            if ev.sync.has_mapping_id {
                self.note_sync_ref(&ev.sync.mapping_id, lineno);
            }
        } else if ev.kind == "counter_snapshot"
            && ev.snapshot.has_scope_device
            && !self.devices.contains(&ev.snapshot.scope_device_id)
        {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("{tag}unknown device"),
            });
        }
        Ok(())
    }

    /// Record one (kind, operation) pair; reject repeats.
    ///
    /// The key embeds the operation byte length between separators, so
    /// splitting at the first two separators recovers the kind and
    /// operation uniquely no matter what the id contains.
    fn note_op(&mut self, kind: &str, op: &str, tag: &str, lineno: usize) -> Result<(), ReadError> {
        let key = format!("{kind}#{}#{op}", op.len());
        if self.ops.contains(&key) {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: lineno,
                message: format!("{tag}duplicate operation"),
            });
        }
        self.ops.insert(key);
        Ok(())
    }

    /// Defer one copy mapping reference, first line kept.
    ///
    /// Repeats of an already-recorded id add nothing: forward references
    /// still resolve at end of stream, and an unknown id still reports
    /// its first line. Distinct ids join the identity budget enforced
    /// after each event. Copy and sync references defer separately so
    /// each kind resolves against its own relation class.
    fn note_copy_ref(&mut self, mid: &str, lineno: usize) {
        if self.seen_copy_refs.contains(mid) {
            return;
        }
        self.seen_copy_refs.insert(mid.to_string());
        self.ref_copy_ids.push(mid.to_string());
        self.ref_copy_lines.push(lineno);
    }

    /// Defer one sync mapping reference, first line kept.
    fn note_sync_ref(&mut self, mid: &str, lineno: usize) {
        if self.seen_sync_refs.contains(mid) {
            return;
        }
        self.seen_sync_refs.insert(mid.to_string());
        self.ref_sync_ids.push(mid.to_string());
        self.ref_sync_lines.push(lineno);
    }

    /// True when one class excuses a dangling reference.
    fn class_expected(&self, cls_status: &str) -> bool {
        if !self.session.has_corr_relations {
            let corr = &self.session.q_correlation.status;
            return corr == "partial" || corr == "unavailable";
        }
        cls_status == "partial" || cls_status == "unavailable"
    }

    /// Resolve deferred copy/sync mapping references at end.
    ///
    /// References the session's correlation evidence declares unpairable
    /// (partial or unavailable) are expected: v2 syncs keep record-local
    /// ids that never match gen-N keys and copies keep operation id only.
    /// The analyzer counts them as unpaired lifecycle events. Without
    /// relations the aggregate excuses either kind; with relations each
    /// kind needs its own class, so copy uncertainty never excuses a
    /// dangling sync reference. A dangling reference while the session
    /// claims complete correlation contradicts the capture and refuses.
    fn finish_checks(&mut self) -> Result<(), ReadError> {
        if self.session.has_integrity {
            let expected = self.session.integrity.clone();
            if self.total as u64 != expected.events_bytes {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "capture integrity: events_bytes mismatch".to_string(),
                });
            }
            if self.integrity.line_count != expected.line_count {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "capture integrity: line_count mismatch".to_string(),
                });
            }
            for i in 0..INTEGRITY_KIND_COUNT {
                if self.integrity.kinds[i] != expected.kinds[i] {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: 0,
                        message: format!(
                            "capture integrity: kind count mismatch: {}",
                            integrity_kind(i)
                        ),
                    });
                }
            }
            if self.hash.copy_finish() != expected.events_sha256 {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "capture integrity: events_sha256 mismatch".to_string(),
                });
            }
        }
        if self.session.has_commitment {
            // The writer and the verifier share the canonical
            // bytes: any committed-metadata change with fixed
            // event bytes fails here, for ordinary and mixed
            // captures alike. Legacy v1-only documents skip
            // this block and keep replaying.
            let canonical = match canonical_commitment(&self.session) {
                Ok(canonical) => canonical,
                Err(e) => {
                    return Err(ReadError {
                        code: READ_INVALID,
                        line_no: 0,
                        message: format!("capture commitment: {e}"),
                    });
                }
            };
            if sha256_hex(canonical.as_bytes()) != self.session.commitment.sealed_sha256 {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "capture integrity: commitment mismatch".to_string(),
                });
            }
            self.commitment_verified = true;
        }
        let copy_ok = self.class_expected(&self.session.q_corr_copy.status.clone());
        for i in 0..self.ref_copy_ids.len() {
            if !self.maps.contains(&self.ref_copy_ids[i]) {
                if copy_ok {
                    continue;
                }
                let lineno = self.ref_copy_lines[i];
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: format!("line {lineno}: unknown mapping"),
                });
            }
        }
        let sync_ok = self.class_expected(&self.session.q_corr_sync.status.clone());
        for i in 0..self.ref_sync_ids.len() {
            if !self.maps.contains(&self.ref_sync_ids[i]) {
                if sync_ok {
                    continue;
                }
                let lineno = self.ref_sync_lines[i];
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: lineno,
                    message: format!("line {lineno}: unknown mapping"),
                });
            }
        }
        if self.checkpoint_prefix
            && let Err(e) = self.recovery.verify()
        {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: e.to_string(),
            });
        }
        self.integrity_verified = self.session.has_integrity;
        Ok(())
    }

    /// White-box: known mapping count.
    #[cfg(test)]
    fn maps_len(&self) -> usize {
        self.maps.len()
    }

    /// White-box: deferred copy reference count.
    #[cfg(test)]
    fn ref_copy_len(&self) -> usize {
        self.ref_copy_ids.len()
    }

    /// White-box: one deferred copy reference plus its first line.
    #[cfg(test)]
    fn ref_copy_at(&self, index: usize) -> (String, usize) {
        (self.ref_copy_ids[index].clone(), self.ref_copy_lines[index])
    }

    /// White-box: deferred sync reference count.
    #[cfg(test)]
    fn ref_sync_len(&self) -> usize {
        self.ref_sync_ids.len()
    }

    /// White-box: one deferred sync reference plus its first line.
    #[cfg(test)]
    fn ref_sync_at(&self, index: usize) -> (String, usize) {
        (self.ref_sync_ids[index].clone(), self.ref_sync_lines[index])
    }
}

impl Drop for CaptureReader {
    fn drop(&mut self) {
        self.close_now();
    }
}

impl std::fmt::Debug for CaptureReader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaptureReader")
            .field("session_id", &self.session.session_id)
            .field("partial", &self.partial)
            .field("checkpoint_prefix", &self.checkpoint_prefix)
            .field("unverified_bytes", &self.unverified_bytes)
            .field("integrity_verified", &self.integrity_verified)
            .field("commitment_verified", &self.commitment_verified)
            .finish_non_exhaustive()
    }
}

impl Default for CaptureReader {
    fn default() -> Self {
        Self::new()
    }
}

/// NUL-terminate raw path bytes, refusing interior NULs.
fn to_cstr_bytes(raw: &[u8]) -> Result<Vec<u8>, ReadError> {
    if raw.contains(&0) {
        return Err(ReadError {
            code: READ_IO,
            line_no: 0,
            message: "NUL byte in path".to_string(),
        });
    }
    let mut out = Vec::with_capacity(raw.len() + 1);
    out.extend_from_slice(raw);
    out.push(0);
    Ok(out)
}

/// Join a capture directory and member name at the byte level.
fn join_member(dir: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(dir.len() + 1 + name.len());
    out.extend_from_slice(dir);
    out.push(b'/');
    out.extend_from_slice(name);
    out
}

/// Pin a nonblocking descriptor before admitting a regular input stream.
fn open_regular_stream_bytes(raw: &[u8], what: &str) -> Result<i32, ReadError> {
    let cpath = to_cstr_bytes(raw)?;
    // SAFETY: NUL-terminated path on AT_FDCWD.
    let fd = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            cpath.as_ptr().cast::<libc::c_char>(),
            libc::O_NONBLOCK | libc::O_CLOEXEC,
            0 as libc::c_uint,
        )
    };
    if fd < 0 {
        // Read errno before anything can clobber it: a denied
        // member exists but refuses reads, so it must never
        // collapse into the missing-member cause downstream.
        let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if no == libc::EACCES {
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: format!("{what}: unreadable (permission denied)"),
            });
        }
        return Err(ReadError {
            code: READ_IO,
            line_no: 0,
            message: format!("{what}: cannot open"),
        });
    }
    match file_stat(fd) {
        Ok(ids) if ids[3] & 0o170000 == 0o100000 => Ok(fd),
        _ => {
            // SAFETY: owned test fd.
            unsafe {
                libc::close(fd);
            }
            Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: format!("{what}: input is not a regular file"),
            })
        }
    }
}

/// Open a finalized regular capture member for an offline consumer that
/// needs the literal bytes rather than the typed event iterator. Reuse
/// the reader's descriptor checks rather than reopening the path.
pub(crate) fn open_regular_input(
    path: &std::path::Path,
    what: &str,
) -> Result<std::fs::File, ReadError> {
    use std::os::fd::FromRawFd;
    let fd = open_regular_stream_bytes(path.as_os_str().as_bytes(), what)?;
    // SAFETY: the successful call transfers its single owned descriptor.
    Ok(unsafe { std::fs::File::from_raw_fd(fd) })
}

/// Read a small file without ever over-allocating past limit.
///
/// Chunks stream through a fixed 64 KiB buffer; the running total is
/// checked before each chunk lands, so a huge file is rejected after one
/// chunk over the bound instead of being read fully.
pub(crate) fn read_bounded_bytes(
    raw: &[u8],
    what: &str,
    limit: usize,
) -> Result<Vec<u8>, ReadError> {
    let fd = open_regular_stream_bytes(raw, what)?;
    let mut chunk = [0u8; CHUNK_BYTES];
    let mut out = Vec::new();
    loop {
        // SAFETY: live pinned fd with the in-range chunk.
        let got = unsafe { libc::read(fd, chunk.as_mut_ptr().cast::<libc::c_void>(), CHUNK_BYTES) };
        if got < 0 {
            let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if no == libc::EINTR {
                continue;
            }
            // SAFETY: as above.
            unsafe {
                libc::close(fd);
            }
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: format!("{what}: cannot read"),
            });
        }
        if got == 0 {
            // SAFETY: as above.
            unsafe {
                libc::close(fd);
            }
            return Ok(out);
        }
        let n = got as usize;
        if out.len() + n > limit {
            // SAFETY: as above.
            unsafe {
                libc::close(fd);
            }
            return Err(ReadError {
                code: READ_TOO_BIG,
                line_no: 0,
                message: format!("{what} too large"),
            });
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Open the capture in dir: validate session, stream events.
pub fn read_capture(
    dir: &str,
    allow_partial: bool,
    limits: ReaderLimits,
) -> Result<CaptureReader, ReadError> {
    read_capture_os(OsStr::new(dir), allow_partial, limits)
}

/// Open the capture in dir over raw bytes: validate session, stream events.
///
/// The byte-level open: probe, recovery, and finalized order match
/// [`read_capture`] exactly, and non-UTF-8 directories open like any
/// other bytes.
pub fn read_capture_os(
    dir: &OsStr,
    allow_partial: bool,
    limits: ReaderLimits,
) -> Result<CaptureReader, ReadError> {
    read_capture_os_inner(dir, allow_partial, limits, None)
}

/// Open an unrecovered capture and return the SHA-256 of exactly the
/// bounded session bytes parsed by the returned reader. This does not
/// verify event integrity or metadata by itself: callers must consume
/// the stream through successful checked EOF and inspect those outcomes.
/// The default reader does not compute this additional digest.
pub fn read_capture_with_digest_os(
    dir: &OsStr,
    limits: ReaderLimits,
) -> Result<(CaptureReader, String), ReadError> {
    let mut digest = String::new();
    let reader = read_capture_os_inner(dir, false, limits, Some(&mut digest))?;
    Ok((reader, digest))
}

fn read_capture_os_inner(
    dir: &OsStr,
    allow_partial: bool,
    limits: ReaderLimits,
    session_digest: Option<&mut String>,
) -> Result<CaptureReader, ReadError> {
    let raw = dir.as_bytes();
    let final_path = to_cstr_bytes(&join_member(raw, b"session.json"))?;
    // SAFETY: NUL-terminated path on AT_FDCWD.
    let probe = unsafe {
        libc::openat(
            libc::AT_FDCWD,
            final_path.as_ptr().cast::<libc::c_char>(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0 as libc::c_uint,
        )
    };
    let mut recover = false;
    if probe >= 0 {
        // SAFETY: owned probe fd.
        unsafe {
            libc::close(probe);
        }
    } else {
        let no = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        if no == libc::ENOTDIR {
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: "capture path is not a directory".to_string(),
            });
        }
        if no != libc::ENOENT {
            return Err(ReadError {
                code: READ_IO,
                line_no: 0,
                message: "cannot establish final session absence".to_string(),
            });
        }
        recover = true;
    }
    let mut files = RecoveryFiles::new();
    let session_bytes: Vec<u8>;
    if recover {
        if let Err(e) = files.open_os(dir) {
            let message = e.to_string();
            // A directory without capture members is not a
            // capture at all, whatever else it holds.
            let message = match message.as_str() {
                "checkpoint.json: cannot open regular capture file"
                | "events.ndjson: cannot open regular capture file" => {
                    "not a memveil capture: expected session.json/events.ndjson".to_string()
                }
                _ => message,
            };
            // A denied member is an I/O failure on both paths,
            // like its finalized twin: same text, same code.
            let code = if message.ends_with(": unreadable (permission denied)") {
                READ_IO
            } else {
                READ_INVALID
            };
            return Err(ReadError {
                code,
                line_no: 0,
                message,
            });
        }
        match files.read_checkpoint(limits.max_session_bytes) {
            Ok(bytes) => session_bytes = bytes,
            Err(e) => {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: e.to_string(),
                });
            }
        }
    } else {
        session_bytes = read_bounded_bytes(
            &join_member(raw, b"session.json"),
            "session.json",
            limits.max_session_bytes,
        )?;
    }
    let session = match parse_session(&session_bytes) {
        Ok(session) => session,
        Err(e) => {
            return Err(ReadError {
                code: READ_PARSE,
                line_no: 0,
                message: format!("session.json: {e}"),
            });
        }
    };
    if recover {
        if !session.has_integrity
            || session.finalized
            || !session.has_checkpoint_generation
            || session.end_reason != "checkpoint"
        {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "invalid checkpoint session".to_string(),
            });
        }
        if session.integrity.events_bytes > files.events_len() {
            return Err(ReadError {
                code: READ_INVALID,
                line_no: 0,
                message: "checkpoint prefix exceeds events file".to_string(),
            });
        }
    } else if session.has_integrity && !session.finalized {
        return Err(ReadError {
            code: READ_INVALID,
            line_no: 0,
            message: "unfinalized session requires checkpoint recovery".to_string(),
        });
    }
    let mut out = CaptureReader::new();
    out.session = session;
    if let Some(digest) = session_digest
        && !recover
    {
        *digest = sha256_hex(&session_bytes);
    }
    if recover {
        out.checkpoint_prefix = true;
        out.partial = true;
        out.unverified_bytes = files.events_len() - out.session.integrity.events_bytes;
        out.recovery = files;
    }
    out.allow_partial = allow_partial;
    out.limits = limits;
    for device in &out.session.devices {
        out.devices.insert(device.device_id.clone());
    }
    if !recover {
        // A finalized session without its event file is the
        // finalized twin of the checkpoint path's missing member:
        // map the missing open to the same actionable cause (with
        // its remedy) instead of the bare open failure. A denied
        // member keeps its own cause: it exists, so the
        // missing-capture wording would lie.
        match open_regular_stream_bytes(&join_member(raw, b"events.ndjson"), "events.ndjson") {
            Ok(fd) => out.fd = fd,
            Err(e) if e.message.as_str() == "events.ndjson: cannot open" => {
                return Err(ReadError {
                    code: READ_INVALID,
                    line_no: 0,
                    message: "not a memveil capture: expected session.json/events.ndjson"
                        .to_string(),
                });
            }
            Err(e) => return Err(e),
        }
    }
    if recover && !allow_partial {
        while out.has_more()? {
            out.next_event()?;
        }
        return Err(ReadError {
            code: READ_INVALID,
            line_no: 0,
            message: format!(
                "no final session; verified checkpoint prefix {} bytes; use --allow-partial to recover",
                out.session.integrity.events_bytes
            ),
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::cut_u64_max;
    use super::{
        BOUNDED_ROWS, CaptureReader, CutText, ID_ROWS, INT_ROWS, READ_INVALID, READ_IO, READ_PARSE,
        READ_TOO_BIG, ReaderLimits, TAIL_COMPLETE, TAIL_INCOMPLETE, TAIL_INVALID, U64_ROWS,
        VOCAB_ROWS, caller_class, caller_label, caller_status, classify_tail, ctx_known,
        decode_cut_content, default_limits, expected_lead, partial_record_definitive, read_capture,
        read_remedy, vocab_row,
    };
    use crate::model::encode::encode_session;
    use crate::model::event::{Event, parse_data_span, parse_event};
    use crate::model::session::parse_session;
    use crate::platform::hash::sha256_hex;
    use crate::platform::test_support::{TestDir, repo_root};

    #[test]
    fn cut_u64_max_matches_string_oracle() {
        // Independent oracle: string-built nines extensions compared
        // against u64::MAX textually, so no arithmetic is shared with
        // the implementation under test.
        fn oracle(prefix: &str) -> Option<u64> {
            let digits = prefix.as_bytes();
            if digits.is_empty() || !digits.iter().all(|b| b.is_ascii_digit()) {
                return None;
            }
            if digits.len() > 1 && digits[0] == b'0' {
                return None;
            }
            if digits.len() > 20 {
                return None;
            }
            if digits == b"0" {
                return Some(0);
            }
            let max = u64::MAX.to_string();
            let mut best: Option<u64> = prefix.parse().ok();
            for len in digits.len() + 1..=20 {
                let cand = format!("{prefix}{}", "9".repeat(len - digits.len()));
                if cand.len() < 20 || cand <= max {
                    best = cand.parse().ok();
                } else if max.starts_with(prefix) {
                    // Twenty nines overshoot, but the max itself
                    // still carries this prefix.
                    best = Some(u64::MAX);
                }
            }
            best
        }
        let mut checked = 0;
        let mut cases: Vec<String> = Vec::new();
        for a in b'0'..=b'9' {
            cases.push((a as char).to_string());
            for b in b'0'..=b'9' {
                cases.push(format!("{}{}", a as char, b as char));
            }
        }
        for a in *b"01289" {
            for b in *b"0189" {
                for c in *b"0189" {
                    cases.push(format!("{}{}{}", a as char, b as char, c as char));
                }
            }
        }
        let max = u64::MAX.to_string();
        for len in 1..=20 {
            cases.push(max[..len].to_string());
        }
        for extra in [
            "18446744073709551615",
            "18446744073709551616",
            "184467440737095516150",
            "99999999999999999999",
            "10000000000000000000",
            "123456789012345678901234",
            "",
            "12a",
            "00",
            "01",
        ] {
            cases.push(extra.to_string());
        }
        for case in &cases {
            checked += 1;
            assert_eq!(cut_u64_max(case), oracle(case), "prefix {case:?} agrees");
        }
        assert!(checked > 100, "oracle exercised {checked} prefixes");
    }

    #[test]
    fn u64_cut_misses_window_matches_enumeration() {
        use super::u64_cut_misses_window;
        // Independent oracle: enumerate every canonical completion
        // up to four digits (longer ones exceed any tested ceiling)
        // and check window membership directly.
        fn oracle_hit(
            digits: &str,
            pending: bool,
            first: Option<(u32, u32)>,
            floor: u64,
            ceiling: u64,
            enumerated: &mut usize,
        ) -> bool {
            if floor >= ceiling {
                return false;
            }
            if !pending {
                let v: u64 = digits.parse().unwrap();
                if v >= floor && v < ceiling {
                    return true;
                }
            }
            let (mut dmin, mut dmax) = (0u32, 9u32);
            if let Some((lo, hi)) = first {
                dmin = lo.max(0x30) - 0x30;
                dmax = hi.min(0x39) - 0x30;
            }
            let n = digits.len();
            let closed: u64 = digits.parse().unwrap();
            // Lengths past four digits exceed every tested ceiling.
            for len in n + 1..=4 {
                let k = (len - n) as u32;
                for d in dmin..=dmax {
                    for r in 0..10u64.pow(k - 1) {
                        *enumerated += 1;
                        assert!(*enumerated < 5_000_000, "oracle bounded");
                        let v = closed * 10u64.pow(k) + u64::from(d) * 10u64.pow(k - 1) + r;
                        if v >= floor && v < ceiling {
                            return true;
                        }
                    }
                }
            }
            false
        }
        let prefixes = [
            "1", "2", "4", "5", "9", "10", "19", "20", "42", "99", "100", "101", "999", "1000",
            "4096", "9999",
        ];
        let windows = [
            (0, 1),
            (0, 10),
            (5, 15),
            (9, 11),
            (99, 101),
            (100, 1000),
            (0, 9999),
            (5000, 5001),
            (9998, 9999),
            (4096, 4097),
            (1, 2),
            (5, 5),
        ];
        // Pending shapes: clean, bare escape, full-digit hex, partial
        // hex. Digitless hex is a guard case below, not enumerated.
        let pendings: [(bool, Option<(u32, u32)>); 4] = [
            (false, None),
            (true, None),
            (true, Some((0x030, 0x03F))),
            (true, Some((0x035, 0x039))),
        ];
        let mut checked = 0;
        let mut enumerated = 0;
        for prefix in prefixes {
            for (floor, ceiling) in windows {
                for (pending, hex) in pendings {
                    checked += 1;
                    let hit = oracle_hit(prefix, pending, hex, floor, ceiling, &mut enumerated);
                    assert_eq!(
                        u64_cut_misses_window(prefix, pending, hex, floor, ceiling),
                        !hit,
                        "prefix {prefix:?} pending={pending} hex={hex:?} window=[{floor},{ceiling})"
                    );
                }
            }
        }
        assert!(checked > 500, "oracle exercised {checked} cases");
        // Guard shapes stay silent for the classifier to own (except
        // degenerate windows, which admit nothing at all).
        for (text, pending, hex) in [
            ("12a", false, None),
            ("00", false, None),
            ("", true, None),
            ("0", true, None),
            ("4", true, Some((0x040, 0x04F))),
            ("99999999999999999999999", false, None),
        ] {
            assert!(
                !u64_cut_misses_window(text, pending, hex, 0, 9999),
                "guard {text:?} stays silent"
            );
        }
        assert!(u64_cut_misses_window("4", false, None, 5, 5));
        // Hand-verified boundaries past oracle range.
        assert!(!u64_cut_misses_window("1", false, None, 1 << 63, u64::MAX));
        assert!(u64_cut_misses_window("2", false, None, 1 << 63, u64::MAX));
        assert!(!u64_cut_misses_window(
            "184467440737095516",
            false,
            None,
            1 << 63,
            u64::MAX
        ));
        assert!(u64_cut_misses_window(
            "9999999999999999999",
            false,
            None,
            10_000_000_000_000_000_000,
            u64::MAX
        ));
    }

    fn fixture(name: &str) -> String {
        repo_root()
            .join("tests/fixtures/reader")
            .join(name)
            .to_str()
            .expect("utf8")
            .to_string()
    }

    fn attempts() -> String {
        repo_root()
            .join("tests/fixtures/attempts")
            .to_str()
            .expect("utf8")
            .to_string()
    }

    fn fixture_bytes(name: &str) -> Vec<u8> {
        std::fs::read(repo_root().join("tests/fixtures").join(name)).expect("fixture read")
    }

    fn fixture_text(name: &str) -> String {
        String::from_utf8(fixture_bytes(name)).expect("fixture utf8")
    }

    fn first_line(name: &str) -> String {
        fixture_text(name)
            .split('\n')
            .next()
            .unwrap_or("")
            .to_string()
    }

    fn nth_line(name: &str, want: usize) -> String {
        let mut seen = 0;
        for chunk in fixture_text(name).split('\n') {
            if !chunk.is_empty() {
                if seen == want {
                    return chunk.to_string();
                }
                seen += 1;
            }
        }
        String::new()
    }

    fn tail_chunk(name: &str) -> Vec<u8> {
        for chunk in fixture_text(name).split('\n').rev() {
            if !chunk.is_empty() {
                return chunk.as_bytes().to_vec();
            }
        }
        Vec::new()
    }

    fn cut_last(text: &str) -> Vec<u8> {
        text.as_bytes()[..text.len() - 1].to_vec()
    }

    fn prefix_before(text: &str, marker: &str) -> Vec<u8> {
        let at = text.find(marker).expect("marker present");
        assert!(at > 0);
        text.as_bytes()[..at].to_vec()
    }

    fn cat(a: &[u8], b: &[u8]) -> Vec<u8> {
        [a, b].concat()
    }

    fn replace_first(hay: &[u8], needle: &[u8], rep: &[u8]) -> Vec<u8> {
        let mut out = hay.to_vec();
        if let Some(at) = hay.windows(needle.len()).position(|w| w == needle) {
            out.splice(at..at + needle.len(), rep.iter().copied());
        }
        out
    }

    fn drain(r: &mut CaptureReader) -> Result<Vec<Event>, super::ReadError> {
        let mut out = Vec::new();
        while r.has_more()? {
            out.push(r.next_event()?);
        }
        Ok(out)
    }

    fn expect_error(dir: &str, allow: bool, limits: ReaderLimits, code: u32, line: usize) {
        let mut got_code = 0;
        let mut got_line = usize::MAX;
        match read_capture(dir, allow, limits) {
            Ok(mut r) => match drain(&mut r) {
                Ok(_) => {}
                Err(e) => {
                    got_code = e.code;
                    got_line = e.line_no;
                }
            },
            Err(e) => {
                got_code = e.code;
                got_line = e.line_no;
            }
        }
        assert_eq!(
            (got_code, got_line),
            (code, line),
            "dir={dir} allow={allow}"
        );
    }

    fn expect_message(
        dir: &str,
        allow: bool,
        limits: ReaderLimits,
        code: u32,
        line: usize,
        message: &str,
    ) {
        let mut got = (0, usize::MAX, String::new());
        match read_capture(dir, allow, limits) {
            Ok(mut r) => match drain(&mut r) {
                Ok(_) => {}
                Err(e) => got = (e.code, e.line_no, e.message),
            },
            Err(e) => got = (e.code, e.line_no, e.message),
        }
        assert_eq!(got, (code, line, message.to_string()), "dir={dir}");
    }

    #[test]
    fn read_attempts_capture() {
        let mut r = read_capture(&attempts(), false, default_limits()).expect("open");
        assert_eq!(r.session.session_id, "attempts-3-session");
        assert!(!r.partial);
        let events = drain(&mut r).expect("drain");
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[1].seq, 2);
        assert_eq!(events[2].seq, 3);
        assert_eq!(events[0].bounce.requested_bytes, 4096);
        assert_eq!(events[2].bounce.requested_bytes, 1024);
        assert!(!r.has_more().expect("eof"));
    }

    #[test]
    fn reader_cross_record() {
        let limits = default_limits();
        expect_error(&fixture("fact-no-envelope"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("foreign"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("badseq"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("ts-end"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("ts-start"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("badkind"), false, limits, READ_PARSE, 1);
    }

    #[test]
    fn reader_baseline_floor() {
        let old =
            parse_session(&fixture_bytes("reader/counters-single/session.json")).expect("parse");
        assert!(!old.has_baseline_start_ns);
        let mut r =
            read_capture(&fixture("snap-baseline-ok"), false, default_limits()).expect("open");
        assert!(r.session.has_baseline_start_ns);
        assert_eq!(r.session.baseline_start_ns, 50);
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
        let limits = default_limits();
        expect_error(
            &fixture("snap-baseline-low"),
            false,
            limits,
            READ_INVALID,
            1,
        );
        expect_error(&fixture("obs-baseline-gap"), false, limits, READ_INVALID, 1);
        expect_error(
            &fixture("baseline-after-window"),
            false,
            limits,
            READ_PARSE,
            0,
        );
    }

    #[test]
    fn reader_limits_exact() {
        let dir = attempts();
        let session_size = fixture_bytes("attempts/session.json").len();
        let events_size = fixture_bytes("attempts/events.ndjson").len();
        let first_record = fixture_text("attempts/events.ndjson")
            .split('\n')
            .next()
            .unwrap()
            .len()
            + 1;
        let mut ok = read_capture(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size,
                max_line_bytes: first_record,
                max_events_bytes: events_size,
            },
        )
        .expect("exact bounds admit");
        assert_eq!(drain(&mut ok).expect("drain").len(), 3);
        expect_error(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size - 1,
                max_line_bytes: first_record,
                max_events_bytes: events_size,
            },
            READ_TOO_BIG,
            0,
        );
        expect_error(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size,
                max_line_bytes: first_record - 1,
                max_events_bytes: events_size,
            },
            READ_TOO_BIG,
            1,
        );
        expect_error(
            &dir,
            false,
            ReaderLimits {
                max_session_bytes: session_size,
                max_line_bytes: first_record,
                max_events_bytes: events_size - 1,
            },
            READ_TOO_BIG,
            0,
        );
    }

    #[test]
    fn reader_size_fixtures() {
        let limits = default_limits();
        expect_error(&fixture("size-ok"), false, limits, READ_PARSE, 1);
        expect_error(&fixture("size-over"), false, limits, READ_TOO_BIG, 1);
    }

    #[test]
    fn reader_partial_tail() {
        let dir = fixture("partial-tail");
        let limits = default_limits();
        expect_error(&dir, false, limits, READ_PARSE, 3);
        let mut r = read_capture(&dir, true, limits).expect("open partial");
        assert_eq!(drain(&mut r).expect("drain").len(), 2);
        assert!(r.partial);
        assert!(!r.has_more().expect("eof"));
    }

    #[test]
    fn reader_partial_only_final() {
        expect_error(
            &fixture("interior-corrupt"),
            true,
            default_limits(),
            READ_PARSE,
            2,
        );
    }

    #[test]
    fn reader_scanner_errors_carry_byte_offsets() {
        // Pinned against the Mojo reader: structural failures render
        // the scanner byte offset, not just the line number.
        let dir = fixture("interior-corrupt");
        let mut r = read_capture(&dir, false, default_limits()).expect("open");
        let err = drain(&mut r).unwrap_err();
        assert_eq!(
            err.message,
            "line 2: ScanError(offset=1, message=expected byte 34)"
        );
        let dir = fixture("adv-bad-utf8");
        let mut r = read_capture(&dir, false, default_limits()).expect("open");
        let err = drain(&mut r).unwrap_err();
        assert_eq!(
            err.message,
            "line 1: ScanError(offset=309, message=invalid utf-8 in string)"
        );
    }

    #[test]
    fn reader_corrupt_tail_not_recovered() {
        let dir = fixture("corrupt-tail");
        expect_error(&dir, false, default_limits(), READ_PARSE, 3);
        expect_error(&dir, true, default_limits(), READ_PARSE, 3);
    }

    #[test]
    fn reader_valid_no_newline_rejected() {
        let dir = fixture("valid-no-newline");
        expect_error(&dir, false, default_limits(), READ_PARSE, 3);
        expect_error(&dir, true, default_limits(), READ_PARSE, 3);
    }

    #[test]
    fn reader_tail_foreign_rejected() {
        let dir = fixture("tail-foreign");
        expect_error(&dir, false, default_limits(), READ_INVALID, 3);
        expect_error(&dir, true, default_limits(), READ_INVALID, 3);
    }

    #[test]
    fn reader_f2_identities() {
        let limits = default_limits();
        expect_error(
            &fixture("f2-unknown-device"),
            false,
            limits,
            READ_INVALID,
            1,
        );
        expect_error(
            &fixture("f2-unknown-snapshot-device"),
            false,
            limits,
            READ_INVALID,
            2,
        );
        expect_error(&fixture("f2-duplicate-op"), false, limits, READ_INVALID, 2);
        expect_error(
            &fixture("f2-duplicate-mapping"),
            false,
            limits,
            READ_INVALID,
            7,
        );
        expect_error(&fixture("f2-early-unmap"), false, limits, READ_INVALID, 1);
        expect_error(&fixture("f2-unknown-copy"), false, limits, READ_INVALID, 3);
        expect_error(&fixture("f2-unknown-sync"), false, limits, READ_INVALID, 9);
        expect_error(&fixture("f2-unknown-sync"), true, limits, READ_INVALID, 9);
        expect_error(&fixture("f2-double-unmap"), false, limits, READ_INVALID, 4);
        expect_error(
            &fixture("f2-contradictory-provenance"),
            false,
            limits,
            READ_PARSE,
            0,
        );
    }

    #[test]
    fn reader_f3_overflow() {
        let limits = default_limits();
        expect_error(&fixture("f3-sum-overflow"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("f3-span-sync"), false, limits, READ_PARSE, 2);
        expect_error(&fixture("f3-span-transition"), false, limits, READ_PARSE, 2);
        expect_error(&fixture("f3-baseline"), false, limits, READ_PARSE, 0);
        expect_error(&fixture("overflow"), false, limits, READ_INVALID, 2);
    }

    #[test]
    fn reader_f2_lifecycle_ok() {
        let mut r =
            read_capture(&fixture("f2-lifecycle-ok"), false, default_limits()).expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        let mut f =
            read_capture(&fixture("f2-forward-ref-ok"), false, default_limits()).expect("open");
        assert_eq!(drain(&mut f).expect("drain").len(), 4);
        assert!(!f.partial);
        let mut g = read_capture(&fixture("f2-repeat-copy-sync-ok"), false, default_limits())
            .expect("open");
        assert_eq!(drain(&mut g).expect("drain").len(), 8);
        assert!(!g.partial);
    }

    #[test]
    fn multiple_unassigned_map_results() {
        let mut r =
            read_capture(&fixture("f2-unassigned-maps-ok"), false, default_limits()).expect("open");
        let evs = drain(&mut r).expect("drain");
        assert_eq!(evs.len(), 2);
        assert!(!evs[0].map_result.has_mapping_id);
        assert!(!evs[1].map_result.has_mapping_id);
        assert_eq!(r.maps_len(), 0);
        assert!(!r.partial);
        let mut m = read_capture(
            &fixture("f2-known-unassigned-mix-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut m).expect("drain").len(), 3);
        assert_eq!(m.maps_len(), 2);
        assert!(!m.partial);
        expect_error(
            &fixture("f2-duplicate-mapping"),
            false,
            default_limits(),
            READ_INVALID,
            7,
        );
    }

    #[test]
    fn reader_expected_dangling_ok() {
        let mut r =
            read_capture(&fixture("f2-dangling-expected"), false, default_limits()).expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
    }

    #[test]
    fn reader_denied_dangling_refused() {
        expect_error(
            &fixture("f2-dangling-denied"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_split_copy_dangling() {
        let mut r = read_capture(
            &fixture("f2-dangling-split-copy-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        expect_error(
            &fixture("f2-dangling-split-copy-deny"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_split_sync_dangling() {
        let mut r = read_capture(
            &fixture("f2-dangling-split-sync-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        expect_error(
            &fixture("f2-dangling-split-sync-deny"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_unavailable_dangling_ok() {
        let mut r = CaptureReader::new();
        r.session.q_correlation.status = "unavailable".to_string();
        r.note_copy_ref("lc-9", 8);
        r.note_sync_ref("lc-10", 9);
        r.finish_checks().expect("excused");
    }

    #[test]
    fn reader_unmap_aggregate() {
        let mut r = read_capture(
            &fixture("f2-dangling-unmap-expected"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        let mut u = read_capture(
            &fixture("f2-dangling-unmap-unavailable"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut u).expect("drain").len(), 8);
        assert!(!u.partial);
        expect_error(
            &fixture("f2-dangling-unmap-denied"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
    }

    #[test]
    fn reader_split_mapping_unmap() {
        let mut r = read_capture(
            &fixture("f2-dangling-split-mapping-ok"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 8);
        assert!(!r.partial);
        expect_error(
            &fixture("f2-dangling-split-mapping-deny"),
            false,
            default_limits(),
            READ_INVALID,
            3,
        );
        let mut u = read_capture(
            &fixture("f2-dangling-split-mapping-unavailable"),
            false,
            default_limits(),
        )
        .expect("open");
        assert_eq!(drain(&mut u).expect("drain").len(), 8);
        assert!(!u.partial);
    }

    #[test]
    fn reader_double_unmap_partial_still_refused() {
        expect_error(
            &fixture("f2-double-unmap-partial"),
            false,
            default_limits(),
            READ_INVALID,
            4,
        );
    }

    #[test]
    fn reader_excused_unmap_repeat_refused() {
        expect_message(
            &fixture("f2-excused-unmap-repeat"),
            false,
            default_limits(),
            READ_INVALID,
            4,
            "line 4: mapping released twice",
        );
    }

    #[test]
    fn reader_excused_unmap_remap_refused() {
        expect_message(
            &fixture("f2-excused-unmap-remap"),
            false,
            default_limits(),
            READ_INVALID,
            4,
            "line 4: duplicate mapping",
        );
    }

    #[test]
    fn reader_early_unmap_partial_ok() {
        let mut r = read_capture(&fixture("f2-early-unmap-partial"), false, default_limits())
            .expect("open");
        assert_eq!(drain(&mut r).expect("drain").len(), 1);
        assert!(!r.partial);
    }

    #[test]
    fn reader_ref_dedup() {
        let mut r = CaptureReader::new();
        r.note_copy_ref("m1", 5);
        r.note_copy_ref("m1", 7);
        r.note_sync_ref("m1", 9);
        r.note_copy_ref("m2", 11);
        assert_eq!(r.ref_copy_len(), 2);
        assert_eq!(r.ref_copy_at(0), ("m1".to_string(), 5));
        assert_eq!(r.ref_copy_at(1), ("m2".to_string(), 11));
        assert_eq!(r.ref_sync_len(), 1);
        assert_eq!(r.ref_sync_at(0), ("m1".to_string(), 9));
        let err = r.finish_checks().unwrap_err();
        assert_eq!((err.code, err.line_no), (READ_INVALID, 5));
    }

    #[test]
    fn reader_reuses_line_buffer_between_records() {
        let mut reader =
            read_capture(&fixture("multi-chunk"), false, default_limits()).expect("open");
        assert!(reader.has_more().expect("stage"));
        let capacity = reader.pending.capacity();
        let pointer = reader.pending.as_ptr();
        assert!(capacity > 0);
        let first = reader.next_event().expect("first event");
        assert!(reader.pending.is_empty());
        assert_eq!(reader.pending.capacity(), capacity);
        assert_eq!(reader.pending.as_ptr(), pointer);
        assert_eq!(reader.next_event().expect("next event").seq, first.seq + 1);
    }

    #[test]
    fn reader_line_staging_agrees_with_a_byte_oracle() {
        // Test the framing step, not the event parser: no JSON is needed.
        // Match earliest offending byte, including total-limit priority
        // when both limits fail on that same byte.
        let cases: &[&[u8]] = &[
            b"",
            b"\n",
            b"a\r\nb\nc",
            b"aaaaaaa\n",
            b"aaa",
            b"\n\nabc\nzz\n",
            b"\xff\x00\n\r",
        ];
        for &data in cases {
            for max_line in 0..=data.len() + 1 {
                for max_total in 0..=data.len() + 1 {
                    let mut reader = CaptureReader::new();
                    reader.chunk[..data.len()].copy_from_slice(data);
                    reader.end = data.len();
                    reader.stream_eof = true;
                    reader.limits.max_line_bytes = max_line;
                    reader.limits.max_events_bytes = max_total;
                    let mut seen = 0;
                    let mut line = 0;
                    // Continue once past each refused byte. The framing
                    // cursor position and prefix should agree even there.
                    while seen <= data.len() {
                        let mut pending = Vec::new();
                        let mut tail = false;
                        let expected = loop {
                            let Some(&byte) = data.get(seen) else {
                                tail = !pending.is_empty();
                                line += usize::from(tail);
                                break Ok(tail);
                            };
                            seen += 1;
                            if seen > max_total {
                                break Err((0, "events.ndjson too large"));
                            }
                            if byte == b'\n' {
                                if pending.len() + 1 > max_line {
                                    break Err((line + 1, "line too large"));
                                }
                                line += 1;
                                break Ok(true);
                            }
                            pending.push(byte);
                            if pending.len() > max_line {
                                break Err((line + 1, "line too large"));
                            }
                        };
                        let got = reader.fill_line();
                        let result = got.as_ref().copied().map_err(|error| {
                            assert_eq!(error.code, READ_TOO_BIG);
                            (error.line_no, error.message.as_str())
                        });
                        assert_eq!(result, expected, "{data:?} / {max_line} / {max_total}");
                        assert_eq!(reader.pending, pending);
                        assert_eq!((reader.pos, reader.total), (seen, seen));
                        assert_eq!((reader.lineno, reader.staged_final), (line, tail));
                        if tail || result == Ok(false) {
                            break;
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn reader_multi_chunk() {
        let mut r = read_capture(&fixture("multi-chunk"), false, default_limits()).expect("open");
        let events = drain(&mut r).expect("drain");
        assert_eq!(events.len(), 400);
        assert_eq!(events[0].seq, 1);
        assert_eq!(events[399].seq, 400);
        assert_eq!(events[399].ts_ns, 1400000000);
        assert!(!r.partial);
        assert!(!r.has_more().expect("eof"));
    }

    #[test]
    fn reader_missing() {
        // Contract: missing members refuse as READ_INVALID on
        // both paths: the recovery path maps its open failures,
        // and a finalized capture with a missing events file
        // maps to the same actionable cause (same text, same
        // code, since callers match on code, never text).
        let limits = default_limits();
        expect_error(&fixture("no-such-dir"), false, limits, READ_INVALID, 0);
        expect_error(&fixture("missing-events"), false, limits, READ_INVALID, 0);
        expect_error(&fixture("missing-session"), false, limits, READ_INVALID, 0);
    }

    #[test]
    fn reader_nul_in_path() {
        // A NUL byte in the capture dir refuses as READ_IO in
        // both modes: the path never reaches the kernel.
        let limits = default_limits();
        let nul_dir = format!("{}/x\0y", fixture("missing-session"));
        expect_error(&nul_dir, false, limits, READ_IO, 0);
        expect_error(&nul_dir, true, limits, READ_IO, 0);
    }

    #[test]
    fn reader_empty_and_crlf() {
        let limits = default_limits();
        let mut empty = read_capture(&fixture("empty-events"), false, limits).expect("open");
        assert_eq!(drain(&mut empty).expect("drain").len(), 0);
        assert!(!empty.partial);
        let mut crlf = read_capture(&fixture("crlf"), false, limits).expect("open");
        assert_eq!(drain(&mut crlf).expect("drain").len(), 3);
    }

    fn check_tail(text: &str, want: u8) {
        assert_eq!(classify_tail(text.as_bytes()), want, "text={text:?}");
    }

    fn check_tail_bytes(raw: &[u8], want: u8) {
        assert_eq!(classify_tail(raw), want, "raw={raw:?}");
    }

    #[test]
    fn classify_tail_cases() {
        check_tail("{}", TAIL_COMPLETE);
        check_tail("[]", TAIL_COMPLETE);
        check_tail("123", TAIL_COMPLETE);
        check_tail("-0", TAIL_COMPLETE);
        check_tail("-0.5e+3", TAIL_COMPLETE);
        check_tail("\"a\"", TAIL_COMPLETE);
        check_tail("true", TAIL_COMPLETE);
        check_tail("false", TAIL_COMPLETE);
        check_tail("null", TAIL_COMPLETE);
        check_tail("  { \"a\" : [1, {\"b\": null}] }  ", TAIL_COMPLETE);
        check_tail("\"caf\\u00e9\"", TAIL_COMPLETE);
        check_tail("\"\\ud800\"", TAIL_COMPLETE);
        check_tail("{", TAIL_INCOMPLETE);
        check_tail("{\"a\"", TAIL_INCOMPLETE);
        check_tail("{\"a\":", TAIL_INCOMPLETE);
        check_tail("{\"a\":1", TAIL_INCOMPLETE);
        check_tail("{\"a\":1,", TAIL_INCOMPLETE);
        check_tail("[1,", TAIL_INCOMPLETE);
        check_tail("\"abc", TAIL_INCOMPLETE);
        check_tail("\"a\\u12", TAIL_INCOMPLETE);
        check_tail("\"a\\", TAIL_INCOMPLETE);
        check_tail("tru", TAIL_INCOMPLETE);
        check_tail("fals", TAIL_INCOMPLETE);
        check_tail("nul", TAIL_INCOMPLETE);
        check_tail("-", TAIL_INCOMPLETE);
        check_tail("1e", TAIL_INCOMPLETE);
        check_tail("1e+", TAIL_INCOMPLETE);
        check_tail("1.", TAIL_INCOMPLETE);
        check_tail("", TAIL_INVALID);
        check_tail("   ", TAIL_INVALID);
        check_tail("}", TAIL_INVALID);
        check_tail("{,}", TAIL_INVALID);
        check_tail("{\"a\":}", TAIL_INVALID);
        check_tail("[1,]", TAIL_INVALID);
        check_tail("hello", TAIL_INVALID);
        check_tail("truX", TAIL_INVALID);
        check_tail("01", TAIL_INVALID);
        check_tail("{}}", TAIL_INVALID);
        check_tail("{} {}", TAIL_INVALID);
        check_tail("\"\\x\"", TAIL_INVALID);
        check_tail("\"\\u12Z\"", TAIL_INVALID);
        let mut cut = b"\"ab".to_vec();
        cut.extend([0xE2, 0x82]);
        check_tail_bytes(&cut, TAIL_INCOMPLETE);
        let mut bad = b"\"ab".to_vec();
        bad.extend([0xFF, 0x22]);
        check_tail_bytes(&bad, TAIL_INVALID);
        let mut overlong = b"\"".to_vec();
        overlong.extend([0xC0, 0x80, 0x22]);
        check_tail_bytes(&overlong, TAIL_INVALID);
        check_tail(&"[".repeat(65), TAIL_INVALID);
        let mut raw = b"{\"k\":\"v".to_vec();
        raw.push(0x1B);
        check_tail_bytes(&raw, TAIL_INVALID);
    }

    #[test]
    fn tail_kinds_mirror_schema_enum() {
        // The classifier's kind vocabulary cannot drift
        // from the frozen event schema enum: parse the
        // enum out of the schema file and compare as
        // sets, so either side gains attention.
        let text = fixture_text("../../schemas/event-v0.3.0.schema.json");
        let at = text.find("\"kind\"").expect("kind property");
        let arr = text[at..].find("\"enum\"").expect("kind enum");
        let base = at + arr;
        let open = text[base..].find('[').expect("enum opens");
        let close = text[base + open..].find(']').expect("enum closes");
        let mut frozen: Vec<&str> = Vec::new();
        for entry in text[base + open..base + open + close].split('"') {
            let entry = entry.trim();
            if entry.is_empty() || entry == "[" || entry == "," || entry.ends_with(':') {
                continue;
            }
            if entry
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
            {
                frozen.push(entry);
            }
        }
        assert_eq!(frozen.len(), 11, "schema holds eleven kinds");
        let mut mine = super::TAIL_KINDS.to_vec();
        mine.sort_unstable();
        frozen.sort_unstable();
        assert_eq!(mine, frozen);
    }

    fn dup_op_tail() -> Vec<u8> {
        // Complete map record minus its final byte: the one
        // completing byte parses, with operation op-2 already
        // claimed and a fresh mapping id.
        let full = "{\"schema_version\": \"0.1.1\", \"session_id\": \"adv-bad-seq-int\", \"source\": {\"hook\": \"h\", \"backend\": \"b\", \"profile_id\": \"p\", \"measurement\": \"observed\", \"correlation\": \"direct\"}, \"seq\": \"2\", \"ts_ns\": \"1300000000\", \"kind\": \"map_result\", \"data\": {\"operation_id\": \"op-2\", \"success\": true, \"mapping_id\": \"m-2\", \"return_code\": 0, \"mapped_bytes\": \"4096\", \"wire_generation\": null, \"wire_identity\": null}}";
        full.as_bytes()[..full.len() - 1].to_vec()
    }

    fn admitter_reader() -> super::CaptureReader {
        let session = parse_session(&fixture_bytes("reader/adv-bad-seq-int/session.json"))
            .expect("session parses");
        let mut reader = super::CaptureReader::default();
        reader.session = session;
        reader.has_prev = true;
        reader.prev_seq = 1;
        reader.devices.insert("dev-1".to_string());
        reader.ops.insert("map_result#4#op-2".to_string());
        reader
    }

    fn min_suffix_of(tail: &[u8]) -> usize {
        let mut reader = super::CaptureReader::default();
        reader.pending = tail.to_vec();
        reader.tail_min_suffix()
    }

    #[test]
    fn minima_count_pending_comma() {
        // A trailing comma needs a member (`"a":0 minimum), the
        // closer, and the newline: 5 + 2.
        assert_eq!(min_suffix_of(b"{\"seq\":\"1\","), 7);
    }

    #[test]
    fn minima_count_cut_key() {
        // A cut key needs its closing quote, colon, and at
        // least one value byte, plus closer and newline.
        assert_eq!(min_suffix_of(b"{\"seq\":\"1\",\"ke"), 5);
    }

    #[test]
    fn minima_count_escape_deficit() {
        // A cut `\u` escape needs its missing hex digits plus
        // the closing quote, closer, and newline.
        assert_eq!(min_suffix_of(b"{\"seq\":\"1\\u12"), 5);
    }

    #[test]
    fn minima_count_cut_literal() {
        // A cut literal needs its missing letters: `tru` plus
        // closer and newline.
        assert_eq!(min_suffix_of(b"{\"success\":tru"), 3);
    }

    #[test]
    fn minima_count_missing_value() {
        // A colon with no value yet needs at least one value
        // byte plus closer and newline.
        assert_eq!(min_suffix_of(b"{\"a\":"), 3);
    }

    #[test]
    fn minima_keep_clean_cut_costs() {
        // Regression pins: clean cuts keep their exact minima.
        assert_eq!(min_suffix_of(b"{"), 2);
        assert_eq!(min_suffix_of(b"{\"seq\":\"1"), 3);
        assert_eq!(min_suffix_of(b"{\"seq\":\"1\",\"ts_ns\":\"2"), 3);
    }

    fn exact_budget_reader(tail: &[u8], slack: usize) -> super::CaptureReader {
        let session = parse_session(&fixture_bytes("reader/adv-bad-seq-int/session.json"))
            .expect("session parses");
        let mut reader = super::CaptureReader::default();
        reader.session = session;
        reader.pending = tail.to_vec();
        reader.limits = super::ReaderLimits {
            max_session_bytes: 1 << 20,
            max_line_bytes: tail.len() + slack,
            max_events_bytes: 1 << 26,
        };
        reader
    }

    fn joint_max() -> u64 {
        i32::MAX as u64 * 4096
    }

    fn joint_shape(pages: Option<&str>, bytes_cut: &str) -> Vec<u8> {
        let head = "{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{";
        let tail = format!("\"requested_bytes\":\"{bytes_cut}");
        match pages {
            Some(pages) => format!("{head}\"requested_pages\":\"{pages}\",{tail}").into_bytes(),
            None => format!("{head}{tail}").into_bytes(),
        }
    }

    #[test]
    fn pages_absent_bytes_cut_disjoint_multiple_refuses() {
        // Guard: pages absent with a bytes cut no multiple extends
        // refuses through the single-sided multiple rule.
        let line = joint_shape(None, &(joint_max() - 1).to_string());
        assert!(
            partial_record_definitive(&line, "journal-success", true, false),
            "disjoint cut multiple must refuse"
        );
    }

    #[test]
    fn pages_absent_bytes_cut_joint_multiple_recovers() {
        // Control: pages absent with the joint maximum itself
        // extends to native max with bytes=max, so the tail stays
        // recoverable.
        let line = joint_shape(None, &joint_max().to_string());
        assert!(
            !partial_record_definitive(&line, "journal-success", true, false),
            "joint multiple must recover"
        );
    }

    #[test]
    fn pages_determined_bytes_cut_mismatch_refuses() {
        // Guard: pages 5 pins bytes to 20480, which cannot extend
        // a disjoint cut, so the one-sided rule refuses.
        let line = joint_shape(Some("5"), &(joint_max() - 1).to_string());
        assert!(
            partial_record_definitive(&line, "journal-success", true, false),
            "mismatched cut multiple must refuse"
        );
    }

    #[test]
    fn joint_multiple_disjoint_prefixes_disagree() {
        // Native cut 1 with bytes cut 1: that native family's
        // multiples start 4-8, so no common completion exists.
        assert!(!super::u64_cuts_admit_multiple(Some(b"1"), b"1"));
        // Native cut 6 with bytes cut 2048: 6-family multiples
        // start 24, never 204.
        assert!(!super::u64_cuts_admit_multiple(Some(b"6"), b"2048"));
    }

    #[test]
    fn joint_multiple_joint_prefixes_agree() {
        // Native 1 with bytes 4 meet at native=1, bytes=4096.
        assert!(super::u64_cuts_admit_multiple(Some(b"1"), b"4"));
        // Native 2 with bytes 8 meet at native=2, bytes=8192.
        assert!(super::u64_cuts_admit_multiple(Some(b"2"), b"8"));
        // Native 5 with bytes 2048 meet at native=5, bytes=20480.
        assert!(super::u64_cuts_admit_multiple(Some(b"5"), b"2048"));
    }

    #[test]
    fn joint_multiple_absent_native_ranges_full() {
        // Absent native ranges the whole native domain: the joint
        // maximum agrees (native max), one below it does not.
        let max = i32::MAX as u64 * 4096;
        assert!(super::u64_cuts_admit_multiple(
            None,
            max.to_string().as_bytes()
        ));
        assert!(!super::u64_cuts_admit_multiple(
            None,
            (max - 1).to_string().as_bytes()
        ));
    }

    #[test]
    fn joint_multiple_malformed_punts_to_unknown() {
        // Malformed cuts punt to agreement (the classifier owns
        // malformed shapes): never a false disagreement.
        assert!(super::u64_cuts_admit_multiple(Some(b"1x"), b"4"));
        assert!(super::u64_cuts_admit_multiple(Some(b"1"), b"4x"));
        assert!(super::u64_cuts_admit_multiple(Some(b"-3"), b"0"));
    }

    #[test]
    fn positive_epoch_cut_zero_refuses() {
        // Transition epoch cut "0 cannot complete: zero violates
        // the positive minimum under every version.
        let line = b"{\"kind\":\"transition_result\",\"data\":{\"epoch\":\"0";
        assert!(
            partial_record_definitive(line, "journal-success", true, false),
            "epoch zero cut must refuse"
        );
    }

    #[test]
    fn positive_epoch_complete_zero_refuses() {
        // Stability pin: complete epoch "0" refuses through the
        // exact-value and model checks, independent of cut rules.
        let line = b"{\"kind\":\"transition_result\",\"data\":{\"epoch\":\"0\"},";
        assert!(
            partial_record_definitive(line, "journal-success", true, false),
            "epoch zero complete must refuse"
        );
    }

    #[test]
    fn positive_unit_bytes_cut_zero_refuses() {
        // Pool unit_bytes cut "0 cannot complete: zero violates
        // the positive minimum.
        let line = b"{\"kind\":\"pool_sample\",\"data\":{\"unit_bytes\":\"0";
        assert!(
            partial_record_definitive(line, "attempts-3-session", false, false),
            "unit zero cut must refuse"
        );
    }

    #[test]
    fn positive_unit_bytes_complete_zero_refuses() {
        // Stability pin: complete unit_bytes "0" refuses through
        // the model shape check, independent of cut rules.
        let line = b"{\"kind\":\"pool_sample\",\"data\":{\"unit_bytes\":\"0\"},";
        assert!(
            partial_record_definitive(line, "attempts-3-session", false, false),
            "unit zero complete must refuse"
        );
    }

    #[test]
    fn positive_epoch_zero_multikind_refuses() {
        // Open kind set pinned to transition_result by a complete
        // operation token: the per-kind bound still refuses the
        // zero epoch cut.
        let line = b"{\"data\":{\"operation_token\":\"5\",\"epoch\":\"0";
        assert!(
            partial_record_definitive(line, "journal-success", true, false),
            "multikind zero epoch must refuse"
        );
    }

    #[test]
    fn nonpositive_epoch_zero_recovers() {
        // Control: counter_snapshot epoch admits zero, so the same
        // cut stays recoverable there.
        let line = b"{\"kind\":\"counter_snapshot\",\"data\":{\"epoch\":\"0";
        assert!(
            !partial_record_definitive(line, "attempts-3-session", false, false),
            "non-positive zero must recover"
        );
    }

    #[test]
    fn positive_u64_rows_are_exactly_epoch_and_unit_bytes() {
        // The bound rule covers data-sub members only: any new
        // positive row outside these two must extend it.
        let positives: Vec<(&str, &str, &str)> = super::U64_ROWS
            .iter()
            .filter(|(_, _, _, positive)| *positive)
            .map(|(ctx, kind, key, _)| (*ctx, *kind, *key))
            .collect();
        assert_eq!(
            positives,
            vec![
                ("data", "transition_result", "epoch"),
                ("data", "pool_sample", "unit_bytes")
            ]
        );
    }

    #[test]
    fn positive_epoch_nonzero_cut_recovers() {
        // Control: a nonzero epoch cut is a valid prefix.
        let line = b"{\"kind\":\"transition_result\",\"data\":{\"epoch\":\"5";
        assert!(
            !partial_record_definitive(line, "journal-success", true, false),
            "nonzero epoch cut must recover"
        );
    }

    #[test]
    fn pages_determined_bytes_cut_match_recovers() {
        // Control: pages 5 with bytes cut 2048 admits native=5
        // with bytes=20480, so the tail stays recoverable.
        let line = joint_shape(Some("5"), "2048");
        assert!(
            !partial_record_definitive(&line, "journal-success", true, false),
            "matching cut multiple must recover"
        );
    }

    #[test]
    fn exact_three_under_budget_with_no_fit_refuses() {
        // Three bytes of slack fit only `"}\n`, which parses to
        // nothing admittable: no valid completion fits, so the
        // tail is definitive. Longer exact fits must enumerate
        // like the single-byte gate does.
        let mut reader = exact_budget_reader(b"{\"seq\":\"1", 3);
        assert!(
            reader.tail_admission_failed(),
            "exact-3-under with no fit must refuse"
        );
    }

    #[test]
    fn roomy_budget_cut_still_recovers() {
        // Control: the same cut with room recovers (longer
        // completions exist), so enumeration must not
        // over-refuse.
        let mut reader = exact_budget_reader(b"{\"seq\":\"1", 100);
        assert!(
            !reader.tail_admission_failed(),
            "roomy-budget cut must recover"
        );
    }

    #[test]
    fn exact_budget_admitter_refuses_duplicate_operation() {
        // The only completing byte yields a record failing full
        // identity admission: the admitter must refuse it, not
        // optimistically assume the stateful checks.
        let mut reader = admitter_reader();
        reader.pending = dup_op_tail();
        assert!(
            !reader.exact_budget_admits(2),
            "duplicate operation must not admit"
        );
    }

    #[test]
    fn exact_budget_admitter_admits_clean_completion() {
        // Same shape with a fresh operation still admits: the
        // identity check must not over-refuse clean tails.
        let mut reader = admitter_reader();
        reader.pending = dup_op_tail();
        let tail = String::from_utf8(reader.pending.clone()).expect("utf8");
        let fresh = tail.replace("\"op-2\"", "\"op-9\"");
        reader.pending = fresh.into_bytes();
        assert!(reader.exact_budget_admits(2), "clean completion must admit");
    }

    #[test]
    fn partial_record_definitive_cases() {
        let sid = "attempts-3-session";
        let line = first_line("attempts/events.ndjson");
        // Cut versions constrain by prefix: "0.2 can only
        // complete 0.2.0, so it needs a journal session.
        let cut_020 = b"{\"schema_version\":\"0.2";
        assert!(partial_record_definitive(cut_020, sid, false, false));
        assert!(!partial_record_definitive(cut_020, sid, true, false));
        // A cut prefix admitting several labels stays
        // recoverable: "0. could still complete 0.1.1.
        let cut_0 = b"{\"schema_version\":\"0.";
        assert!(!partial_record_definitive(cut_0, sid, false, false));
        // A cut prefix admitting nothing is definitive.
        let cut_9 = b"{\"schema_version\":\"9";
        assert!(partial_record_definitive(cut_9, sid, false, false));
        // Cut kinds constrain the same way: only
        // exposure_fact completes this prefix, which a
        // legacy session forbids under every version.
        let cut_kind = b"{\"kind\":\"exposure_fac";
        assert!(partial_record_definitive(cut_kind, sid, false, false));
        assert!(!partial_record_definitive(cut_kind, sid, false, true));
        // Complete scalar data is invalid under every
        // version/kind completion.
        let scalar = b"{\"kind\":\"marker\",\"data\":false,\"schema_version\":";
        assert!(partial_record_definitive(scalar, sid, false, false));
        // Reordered tail with version-gated data: the
        // cut "0.1.1 admits only 0.1.1, which forbids
        // the complete copy markers.
        let gated = b"{\"kind\":\"copy\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"},\"data\":{\"operation_id\":\"op\",\"mapping_id\":null,\"direction\":\"original_to_bounce\",\"bytes\":\"4\",\"pool_private\":true},\"schema_version\":\"0.1.1";
        assert!(partial_record_definitive(gated, sid, false, false));
        let gated_ok = b"{\"kind\":\"copy\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"},\"data\":{\"operation_id\":\"op\",\"mapping_id\":null,\"direction\":\"original_to_bounce\",\"bytes\":\"4\",\"pool_private\":true},\"schema_version\":\"0.1.2";
        assert!(!partial_record_definitive(gated_ok, sid, false, false));
        assert!(!partial_record_definitive(
            &cut_last(&line),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cat(&prefix_before(&line, "\"kind\""), b"\"kind\": \"bou"),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &tail_chunk("reader/partial-tail/events.ndjson"),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(b"{", sid, false, false));
        let bad_version = line.replace("\"0.1.1\"", "\"9.0.0\"");
        assert!(partial_record_definitive(
            &cut_last(&bad_version),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(&cut_last(&line), b", \"seq\": \"9"),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            b"{\"zzz\": \"tru",
            sid,
            false,
            false
        ));
        let bad_kind = line.replace("\"bounce_attempt\"", "\"bogus\"");
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&bad_kind, "\"data\""),
                b"\"data\": {\"device_id\": \"dev-1\""
            ),
            sid,
            false,
            false
        ));
        let bad_measure = line.replace(
            "\"measurement\": \"observed\"",
            "\"measurement\": \"bogus\"",
        );
        assert!(partial_record_definitive(
            &prefix_before(&bad_measure, "\"data\""),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(b"tru", sid, false, false));
        assert!(partial_record_definitive(b"[1,2", sid, false, false));
        let bad_session = line.replace(sid, "someone-else-session");
        assert!(partial_record_definitive(
            &cut_last(&bad_session),
            sid,
            false,
            false
        ));
        // Cut session ids respect their pending character: an
        // unfinished escape always adds one, and partial hex bounds
        // which. A full id plus pending input, or hex that cannot
        // produce the needed character, refuses.
        let sid_pending = b"{\"session_id\":\"attempts-3-session\\";
        assert!(partial_record_definitive(sid_pending, sid, false, false));
        let sid_uesc = b"{\"session_id\":\"attempts-3-session\\u";
        assert!(partial_record_definitive(sid_uesc, sid, false, false));
        let sid_hex = b"{\"session_id\":\"attempts-3-sessio\\u007";
        assert!(partial_record_definitive(sid_hex, sid, false, false));
        let sid_hex_ok = b"{\"session_id\":\"attempts-3-sessio\\u006";
        assert!(!partial_record_definitive(sid_hex_ok, sid, false, false));
        // A truncated 0.3.0 line whose complete prefix
        // already contradicts the frozen envelope (an
        // observer block) is definitive, never
        // recoverable: no completion can un-forbid it.
        // The exposure session admits the version, so
        // only the observer key triggers.
        let fact = nth_line("reader/fact-no-envelope/events.ndjson", 1);
        let with_observer = fact.replacen(
            ", \"data\":",
            ", \"observer_context\": {\"cpu\": 3, \"relation\": \"execution_context_only\"}, \"data\":",
            1,
        );
        let cut = prefix_before(&with_observer, "\"data\"");
        assert!(partial_record_definitive(
            &cut,
            "mapping-2-session",
            false,
            true
        ));
        // The key alone proves the block even when its
        // value is cut: no completion removes the key.
        let key_only = prefix_before(&with_observer, "\"cpu\"");
        assert!(partial_record_definitive(
            &key_only,
            "mapping-2-session",
            false,
            true
        ));
        // The literal key-only cut (colon, no value at
        // all) reads the same way.
        let at = with_observer
            .find("\"observer_context\":")
            .expect("observer key present")
            + "\"observer_context\":".len();
        assert!(partial_record_definitive(
            &with_observer.as_bytes()[..at],
            "mapping-2-session",
            false,
            true
        ));
        // The same cut without the observer stays
        // recoverable: only absent members are missing.
        let clean_cut = prefix_before(&fact, "\"data\"");
        assert!(!partial_record_definitive(
            &clean_cut,
            "mapping-2-session",
            false,
            true
        ));
        // Trailing observer integers keep their range: below zero
        // or past the schema maxima refuses, while closable values
        // (including `-0` via a bare sign) recover.
        let cpu_neg = b"{\"observer_context\":{\"cpu\":-1";
        assert!(partial_record_definitive(cpu_neg, sid, false, false));
        let cpu_big = b"{\"observer_context\":{\"cpu\":1048576";
        assert!(partial_record_definitive(cpu_big, sid, false, false));
        let pid_big = b"{\"observer_context\":{\"pid\":4194305";
        assert!(partial_record_definitive(pid_big, sid, false, false));
        let cpu_ok = b"{\"observer_context\":{\"cpu\":1048575";
        assert!(!partial_record_definitive(cpu_ok, sid, false, false));
        let cpu_zero = b"{\"observer_context\":{\"cpu\":-0";
        assert!(!partial_record_definitive(cpu_zero, sid, false, false));
        let cpu_sign = b"{\"observer_context\":{\"cpu\":-";
        assert!(!partial_record_definitive(cpu_sign, sid, false, false));
        // Complete version bytes already prove
        // session-mode contradictions, like the
        // per-event gate: a 0.3.0 tail without an
        // exposure session is definitive.
        assert!(partial_record_definitive(
            &clean_cut,
            "mapping-2-session",
            false,
            false
        ));
        // Journal mirror: a 0.2.0 tail without a
        // journal session, and a legacy tail inside
        // one, are both definitive.
        let relabeled = line.replacen("\"0.1.1\"", "\"0.2.0\"", 1);
        assert!(partial_record_definitive(
            &cut_last(&relabeled),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cut_last(&relabeled),
            sid,
            true,
            false
        ));
        assert!(partial_record_definitive(
            &cut_last(&line),
            sid,
            true,
            false
        ));
        // A legacy-labeled fact kind is already refused
        // on the complete path: the cut tail reads
        // definitive, never recoverable.
        let legacy_fact = fact.replacen("\"0.3.0\"", "\"0.1.2\"", 1);
        assert!(partial_record_definitive(
            &prefix_before(&legacy_fact, "\"data\""),
            "mapping-2-session",
            false,
            false
        ));
        // Complete fact data on a 0.3.0 tail validates
        // under its own version: a valid prefix cut
        // after the data stays recoverable.
        assert!(!partial_record_definitive(
            &cut_last(&fact),
            "mapping-2-session",
            false,
            true
        ));
        // Complete kind and legacy label prove corruption
        // even when the value cut drops later members
        // from the rebuilt subdocument.
        let bare = b"{\"schema_version\":\"0.1.2\",\"kind\":\"exposure_fact\",\"source\":{";
        assert!(partial_record_definitive(
            bare,
            "mapping-2-session",
            false,
            false
        ));
        // ... while the 0.3.0-labeled twin stays
        // recoverable: only absent members are missing.
        let bare_ok = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"source\":{";
        assert!(!partial_record_definitive(
            bare_ok,
            "mapping-2-session",
            false,
            true
        ));
        // Measurement joins the kind search: derived
        // measurement plus copy-shaped data disproves
        // every kind in a cut "co set.
        let derived = b"{\"schema_version\":\"0.1.1\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"derived\",\"correlation\":\"direct\"},\"data\":{\"operation_id\":\"op\",\"mapping_id\":null,\"direction\":\"original_to_bounce\",\"bytes\":\"4\"},\"kind\":\"co";
        assert!(partial_record_definitive(derived, sid, false, false));
        let observed = b"{\"schema_version\":\"0.1.1\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"},\"data\":{\"operation_id\":\"op\",\"mapping_id\":null,\"direction\":\"original_to_bounce\",\"bytes\":\"4\"},\"kind\":\"co";
        assert!(!partial_record_definitive(observed, sid, false, false));
        // Nested complete members persist into every
        // completion: version-gated fields and jointly
        // impossible key sets read definitive.
        let gated_nested =
            b"{\"schema_version\":\"0.1.1\",\"kind\":\"copy\",\"data\":{\"pool_private\":true,";
        assert!(partial_record_definitive(gated_nested, sid, false, false));
        let joint_keys =
            b"{\"schema_version\":\"0.1.1\",\"data\":{\"text\":\"x\",\"requested_bytes\":\"1\",";
        assert!(partial_record_definitive(joint_keys, sid, false, false));
        // A trailing top-level comma demands a ninth
        // member: with all eight keys present, every
        // completion duplicates or invents.
        let eight = "{\"schema_version\":\"0.1.1\",\"session_id\":\"attempts-3-session\",\"seq\":\"0\",\"ts_ns\":\"1\",\"kind\":\"marker\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"},\"observer_context\":{\"relation\":\"execution_context_only\"},\"data\":{\"text\":\"t\"}";
        let comma = format!("{eight},");
        assert!(partial_record_definitive(
            comma.as_bytes(),
            sid,
            false,
            false
        ));
        // Seven keys plus a comma stays recoverable: the
        // eighth valid key may still follow.
        let seven = "{\"schema_version\":\"0.1.1\",\"session_id\":\"attempts-3-session\",\"seq\":\"0\",\"ts_ns\":\"1\",\"kind\":\"marker\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"},\"data\":{\"text\":\"t\"},";
        assert!(!partial_record_definitive(
            seven.as_bytes(),
            sid,
            false,
            false
        ));
        // Journal transitions force journal payloads, so
        // an observer block is already forbidden there.
        let jobserver = b"{\"kind\":\"transition_result\",\"observer_context\":";
        assert!(partial_record_definitive(jobserver, sid, true, false));
        assert!(!partial_record_definitive(jobserver, sid, false, false));
        // The ban covers cut keys and trailing commas too: a cut key
        // fitting only the observer, or a comma with nothing else
        // left, disproves the journal transition.
        let jobserver_cut = b"{\"kind\":\"transition_result\",\"obs";
        assert!(partial_record_definitive(jobserver_cut, sid, true, false));
        let jobserver_versioned =
            b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"obs";
        assert!(partial_record_definitive(
            jobserver_versioned,
            sid,
            true,
            false
        ));
        let jobserver_open = b"{\"obs";
        assert!(!partial_record_definitive(jobserver_open, sid, true, false));
        let journal_line = std::fs::read_to_string("tests/fixtures/journal/disabled/events.ndjson")
            .expect("read fixture");
        let journal_full = journal_line.lines().next().expect("journal line");
        let seven_comma = format!("{},", &journal_full[..journal_full.len() - 1]);
        assert!(partial_record_definitive(
            seven_comma.as_bytes(),
            "journal-disabled",
            true,
            false
        ));
        assert!(!partial_record_definitive(
            &journal_full.as_bytes()[..journal_full.len() - 1],
            "journal-disabled",
            true,
            false
        ));
        // Fact nested keys are known: a genuine fact
        // tail cut after evidence_id stays recoverable.
        let fact_cut = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"evidence_id\":\"iomem-0001\",";
        assert!(!partial_record_definitive(
            fact_cut,
            "mapping-2-session",
            false,
            true
        ));
        // A complete fact kind without an exposure
        // session proves corruption even when the
        // label itself is cut: the kind needs 0.3.0,
        // which the session forbids under every
        // completion.
        let bare_cut = b"{\"kind\":\"exposure_fact\",\"schema_version\":";
        assert!(partial_record_definitive(
            bare_cut,
            "mapping-2-session",
            false,
            false
        ));
        // Reordered tail: complete kind and data with
        // the version cut validate the data under the
        // most permissive label, so a 0.3.0 completion
        // stays recoverable.
        let data_start = fact.find("\"data\": {").expect("fact data present");
        let mut depth = 0usize;
        let mut data_end = data_start;
        for (i, byte) in fact.as_bytes().iter().enumerate().skip(data_start) {
            if *byte == b'{' {
                depth += 1;
            } else if *byte == b'}' {
                depth -= 1;
                if depth == 0 {
                    data_end = i + 1;
                    break;
                }
            }
        }
        assert!(data_end > data_start);
        let reordered = format!(
            "{{\"kind\":\"exposure_fact\",{},\"schema_version\":\"0.3",
            &fact[data_start..data_end]
        );
        assert!(!partial_record_definitive(
            reordered.as_bytes(),
            "mapping-2-session",
            false,
            true
        ));
        let missing_backend = line.replace(", \"backend\": \"synthetic\"", "");
        assert!(partial_record_definitive(
            &prefix_before(&missing_backend, "\"data\""),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&line, "\"data\""),
                b"\"data\": {\"device_id\": \"dev-1\", \"zzz\": \"tru"
            ),
            sid,
            false,
            false
        ));
        let sync_line = nth_line("reader/f3-span-sync/events.ndjson", 1);
        assert!(sync_line.contains("sync_request"));
        assert!(partial_record_definitive(
            &cut_last(&sync_line),
            "lifecycle-mini-session",
            false,
            false
        ));
        assert!(partial_record_definitive(
            b"{\"schema_version\": \"0.1.1\", \"schema_version\"",
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            b"{\"unknown\"",
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(&prefix_before(&line, "\"seq\""), b"\"seq\": tru"),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(&prefix_before(&line, "\"forced\""), b"\"forced\": \"tru"),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&line, "\"source\""),
                b"\"source\": {\"hook\": tru"
            ),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(&prefix_before(&line, "\"data\""), b"\"data\": tru"),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&line, "\"data\""),
                b"\"data\": {\"device_id\": \"dev-1\", \"device_id\""
            ),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(&prefix_before(&line, "\"data\""), b"\"data\": {\"zzz\""),
            sid,
            false,
            false
        ));
        let life = "lifecycle-mini-session";
        let unmap_line = nth_line("lifecycle/events-ok.ndjson", 3);
        assert!(unmap_line.contains("\"unmap\""));
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&unmap_line, "\"mapping_id\""),
                b"\"mapping_id\": tru"
            ),
            life,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cat(&prefix_before(&line, "\"seq\""), b"\"seq\": \"12"),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cat(&prefix_before(&line, "\"forced\""), b"\"forced\": tru"),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cat(
                &prefix_before(&unmap_line, "\"mapping_id\""),
                b"\"mapping_id\": nul"
            ),
            life,
            false,
            false
        ));
        assert!(!partial_record_definitive(b"{\"seq\":", sid, false, false));
        assert!(!partial_record_definitive(
            &cat(
                &prefix_before(&line, "\"data\""),
                b"\"data\": {\"device_id\": \"dev-1\", \"requested_bytes\": \"40"
            ),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cat(
                &prefix_before(&line, "\"data\""),
                b"\"observer_context\": {\"cpu\": 4"
            ),
            sid,
            false,
            false
        ));
        let map_line = nth_line("lifecycle/events-ok.ndjson", 1);
        assert!(map_line.contains("\"map_result\""));
        assert!(!partial_record_definitive(
            &cat(
                &prefix_before(&map_line, "\"return_code\""),
                b"\"return_code\": nul"
            ),
            life,
            false,
            false
        ));
        let snap_line = nth_line("reader/f9-agree/events.ndjson", 3);
        assert!(snap_line.contains("\"counter_snapshot\""));
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&snap_line, "\"scope\""),
                b"\"scope\": {\"device_id\": tru"
            ),
            sid,
            false,
            false
        ));
        assert!(partial_record_definitive(
            &cat(
                &prefix_before(&snap_line, "\"scope\""),
                b"\"scope\": {\"profile_id\": fal"
            ),
            sid,
            false,
            false
        ));
        assert!(!partial_record_definitive(
            &cat(
                &prefix_before(&snap_line, "\"scope\""),
                b"\"scope\": {\"device_id\": \"dev"
            ),
            sid,
            false,
            false
        ));
    }

    #[test]
    fn whitespace_only_tails_refuse_via_framing() {
        // A tail holding only whitespace refuses though a
        // completion exists (a brace could still arrive):
        // the framing gate owns that over-refusal pending
        // the brief-vs-framing ruling.
        let sid = "attempts-3-session";
        for tail in [b"".as_slice(), b" ", b"  \n\t ", b"\n"] {
            assert!(partial_record_definitive(tail, sid, false, false));
        }
        // Control: the brace that could arrive stays recoverable.
        assert!(!partial_record_definitive(b"{", sid, false, false));
    }

    #[test]
    fn snapshot_kind_with_text_payload_refuses_under_every_session_mode() {
        // A snapshot-pinned kind with a text payload can never
        // complete (every payload shape is an object), so the
        // tail is definitive whatever the session carries.
        let sid = "attempts-3-session";
        let cut = b"{\"ts_ns\":\"50\",\"kind\":\"counter_snapshot\",\"data\":\"text";
        let kind_cut = b"{\"ts_ns\":\"50\",\"data\":\"text\",\"kind\":\"counter_snaps";
        let complete = b"{\"ts_ns\":\"50\",\"kind\":\"counter_snapshot\",\"data\":\"text\",";
        for (journal, exposure) in [(false, false), (true, false), (false, true), (true, true)] {
            assert!(
                partial_record_definitive(cut, sid, journal, exposure),
                "cut text j={journal} x={exposure}"
            );
            assert!(
                partial_record_definitive(kind_cut, sid, journal, exposure),
                "kind-cut text j={journal} x={exposure}"
            );
            assert!(
                partial_record_definitive(complete, sid, journal, exposure),
                "complete text j={journal} x={exposure}"
            );
        }
        // Controls: neighboring shapes that can still complete
        // stay recoverable, so the pins above are not vacuous.
        let empty = b"{\"ts_ns\":\"50\",\"kind\":\"counter_snapshot\",\"data\":";
        let obj = b"{\"ts_ns\":\"50\",\"kind\":\"counter_snapshot\",\"data\":{";
        assert!(!partial_record_definitive(empty, sid, false, false));
        assert!(!partial_record_definitive(obj, sid, false, false));
    }

    #[test]
    fn every_kind_rejects_scalar_data_spans() {
        // The object-only data lead the classifier screens on is
        // sound only while no kind parses a scalar span: pin it
        // across every kind and version the joint search pairs.
        for kind in super::TAIL_KINDS {
            for version in super::TAIL_VERSIONS {
                let mut dummy = Event::default();
                assert!(
                    parse_data_span(kind, b"\"text\"", version, &mut dummy).is_err(),
                    "{kind}@{version} accepts text data"
                );
                let mut dummy = Event::default();
                assert!(
                    parse_data_span(kind, b"42", version, &mut dummy).is_err(),
                    "{kind}@{version} accepts numeric data"
                );
            }
        }
    }

    #[test]
    fn partial_record_nested_contradictions() {
        let sid = "attempts-3-session";
        // Map failures carry no identity: success pinned false beside an id,
        // mapped bytes or a wire identity contradicts outright, even cut.
        let failed_id =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapping_id\":\"m\",";
        assert!(partial_record_definitive(failed_id, sid, false, false));
        let failed_bytes =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapped_bytes\":\"4\",";
        assert!(partial_record_definitive(failed_bytes, sid, false, false));
        let failed_wid =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,\"wire_identity\":\"known\",";
        assert!(partial_record_definitive(failed_wid, sid, false, false));
        let f_id =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",\"success\":f";
        assert!(partial_record_definitive(f_id, sid, false, false));
        // Controls: the failure alone, a success beside an id, an
        // undetermined or true success, and a null success (which the
        // bool shape refuses) behave as their bytes prove.
        let failed_alone =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,";
        assert!(!partial_record_definitive(failed_alone, sid, false, false));
        let ok_id =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":true,\"mapping_id\":\"m\",";
        assert!(!partial_record_definitive(ok_id, sid, false, false));
        let tru_id =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",\"success\":tru";
        assert!(!partial_record_definitive(tru_id, sid, false, false));
        let empty_id =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",\"success\":";
        assert!(!partial_record_definitive(empty_id, sid, false, false));
        let null_success =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",\"success\":nul";
        assert!(partial_record_definitive(null_success, sid, false, false));
        // Sync offset/known pairs must agree, and complete bounds must fit.
        let mis_known =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":false,\"offset\":\"5\",";
        assert!(partial_record_definitive(mis_known, sid, false, false));
        let mis_null =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":true,\"offset\":null,";
        assert!(partial_record_definitive(mis_null, sid, false, false));
        let sync_ovf = b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":true,\"offset\":\"18446744073709551615\",\"length\":\"1\",";
        assert!(partial_record_definitive(sync_ovf, sid, false, false));
        let sync_ok =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":true,\"offset\":\"5\",\"length\":\"1\",";
        assert!(!partial_record_definitive(sync_ok, sid, false, false));
        let sync_null_ok =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"sync_request\",\"data\":{\"offset_known\":false,\"offset\":null,";
        assert!(!partial_record_definitive(sync_null_ok, sid, false, false));
        // Transition bounds must fit.
        let tr_ovf = b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"offset\":\"18446744073709551615\",\"length\":\"1\",";
        assert!(partial_record_definitive(tr_ovf, sid, false, false));
        let tr_ok =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"offset\":\"5\",\"length\":\"1\",";
        assert!(!partial_record_definitive(tr_ok, sid, false, false));
        // Fact value/reason pairs: a non-null value beside a reason key
        // contradicts; null (or null-bound) values keep the reason valid.
        let xor_token =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"object_token\":\"t\",\"object_token_reason\":\"r\",";
        assert!(partial_record_definitive(xor_token, sid, false, true));
        let xor_parent =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"parent_operation_id\":\"p\",\"parent_operation_id_reason\":\"r\",";
        assert!(partial_record_definitive(xor_parent, sid, false, true));
        let xor_native =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"native_result\":5,\"native_result_reason\":\"r\",";
        assert!(partial_record_definitive(xor_native, sid, false, true));
        let null_token =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"object_token\":null,\"object_token_reason\":\"r\",";
        assert!(!partial_record_definitive(null_token, sid, false, true));
        let ncut_token =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"object_token_reason\":\"r\",\"object_token\":n";
        assert!(!partial_record_definitive(ncut_token, sid, false, true));
        let scut_token =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"object_token_reason\":\"r\",\"object_token\":\"t";
        assert!(partial_record_definitive(scut_token, sid, false, true));
        // Cut scalars cannot outgrow their kind's shape, whatever the
        // kind set: `nul` is no string, `nx` is no null, `1e` no integer.
        // A comma inside the unfinished id breaks the identifier grammar
        // on every completion.
        let str_op = b"{\"schema_version\":\"0.1.2\",\"data\":{\"operation_id\":\"o,";
        assert!(partial_record_definitive(str_op, sid, false, false));
        // A float cut under a nullable string fails its shape while
        // staying a clean JSON truncation.
        let float_token = b"{\"schema_version\":\"0.3.0\",\"data\":{\"object_token\":1e";
        assert!(partial_record_definitive(float_token, sid, false, true));
        // Closed blocks validate by content: valid interval and quality
        // persist into valid completions, invalid ones fail outright,
        // pinned kind or open kind set alike.
        let interval_ok =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"1\",\"end\":\"2\",\"uncertainty\":\"0\"},";
        assert!(!partial_record_definitive(interval_ok, sid, false, true));
        let interval_bad =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"1\"},";
        assert!(partial_record_definitive(interval_bad, sid, false, true));
        let interval_open =
            b"{\"schema_version\":\"0.3.0\",\"data\":{\"observed_interval\":{\"start\":\"1\"},";
        assert!(partial_record_definitive(interval_open, sid, false, true));
        let channel = "{\"status\":\"complete_for_scope\",\"loss_count\":\"0\"}";
        let quality_ok = format!(
            "{{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{{\"quality\":{{\"detail\":{channel},\"aggregate\":{channel},\"identity\":{channel},\"baseline\":{channel},\"terminal\":{channel}}},"
        );
        assert!(!partial_record_definitive(
            quality_ok.as_bytes(),
            sid,
            false,
            true
        ));
        let quality_bad =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"quality\":{},";
        assert!(partial_record_definitive(quality_bad, sid, false, true));
        // Journal payload keys read under a journal transition; under a
        // legacy version they stay unknown fields.
        let journal_cut =
            b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{\"direction\":\"enc";
        assert!(!partial_record_definitive(journal_cut, sid, true, false));
        // A comma inside the unfinished direction fits neither journal
        // verb on any completion.
        let journal_dir =
            b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{\"direction\":\"enc,";
        assert!(partial_record_definitive(journal_dir, sid, true, false));
        let legacy_dir =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"direction\":\"encrypt\",";
        assert!(partial_record_definitive(legacy_dir, sid, false, false));
        // Nested keys persist even with no complete member to carry a
        // synthetic object: unknown keys fail every kind, and gated keys
        // fail the versions that never admit them.
        let nul_end = b"{\"schema_version\":\"0.1.2\",\"data\":{\"operation_id\":nul";
        assert!(partial_record_definitive(nul_end, sid, false, false));
        let zzz_open = b"{\"schema_version\":\"0.1.2\",\"data\":{\"zzz\":";
        assert!(partial_record_definitive(zzz_open, sid, false, false));
        let zzz_pinned = b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"zzz\":";
        assert!(partial_record_definitive(zzz_pinned, sid, false, false));
        let gated_cut =
            b"{\"schema_version\":\"0.1.1\",\"kind\":\"copy\",\"data\":{\"pool_private\":";
        assert!(partial_record_definitive(gated_cut, sid, false, false));
        let gated_cut_ok =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"pool_private\":";
        assert!(!partial_record_definitive(gated_cut_ok, sid, false, false));
        // Cuts inside nested blocks judge content, not the cut: genuine
        // cuts recover, misshaped bytes fail, pinned or open kind alike.
        let cut_interval =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"1\",";
        assert!(!partial_record_definitive(cut_interval, sid, false, true));
        let cut_interval_open =
            b"{\"schema_version\":\"0.3.0\",\"data\":{\"observed_interval\":{\"start\":\"1\",";
        assert!(!partial_record_definitive(
            cut_interval_open,
            sid,
            false,
            true
        ));
        let cut_quality = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"detail\":{\"status\":\"complete_for_scope\",";
        assert!(!partial_record_definitive(cut_quality, sid, false, true));
        let bad_interval =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"zzz\":1,";
        assert!(partial_record_definitive(bad_interval, sid, false, true));
        let bad_interval_open =
            b"{\"schema_version\":\"0.3.0\",\"data\":{\"observed_interval\":{\"zzz\":1,";
        assert!(partial_record_definitive(
            bad_interval_open,
            sid,
            false,
            true
        ));
        let bad_shape =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":12";
        assert!(partial_record_definitive(bad_shape, sid, false, true));
        let bad_channel =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"detail\":{\"status\":123";
        assert!(partial_record_definitive(bad_channel, sid, false, true));
        let bad_channel_open =
            b"{\"schema_version\":\"0.3.0\",\"data\":{\"quality\":{\"detail\":{\"status\":123";
        assert!(partial_record_definitive(
            bad_channel_open,
            sid,
            false,
            true
        ));
        let unknown_channel =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"bogus\":{";
        assert!(partial_record_definitive(unknown_channel, sid, false, true));
        let channel_ok_cut = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\"},";
        assert!(!partial_record_definitive(channel_ok_cut, sid, false, true));
        let channel_bad_closed = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"detail\":{\"status\":\"bogus\"}},";
        assert!(partial_record_definitive(
            channel_bad_closed,
            sid,
            false,
            true
        ));
        let scope_bad_open =
            b"{\"schema_version\":\"0.1.2\",\"data\":{\"scope\":{\"profile_id\":\"p\",\"device_id\":tru";
        assert!(partial_record_definitive(scope_bad_open, sid, false, false));
        let scope_ok_open =
            b"{\"schema_version\":\"0.1.2\",\"data\":{\"scope\":{\"profile_id\":\"p\",";
        assert!(!partial_record_definitive(scope_ok_open, sid, false, false));
    }

    #[test]
    fn partial_record_determined_values() {
        let sid = "attempts-3-session";
        let adv = "adv-bad-seq-int";
        // Failed maps carry null identity: nulls and null-bound cuts
        // recover, non-null values refuse.
        let failed_null =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapping_id\":null,";
        assert!(!partial_record_definitive(failed_null, adv, false, false));
        let failed_ncut = b"{\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapping_id\":n";
        assert!(!partial_record_definitive(failed_ncut, adv, false, false));
        let failed_scut =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":false,\"mapping_id\":\"m";
        assert!(partial_record_definitive(failed_scut, adv, false, false));
        // Successes need a mapped byte count and, with a null mapping,
        // a still-possible unassigned bypass.
        let success_bytes_null =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":true,\"mapped_bytes\":null,";
        assert!(partial_record_definitive(
            success_bytes_null,
            adv,
            false,
            false
        ));
        let success_bypass_shut =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":true,\"mapping_id\":null,\"wire_generation\":null,";
        assert!(partial_record_definitive(
            success_bypass_shut,
            adv,
            false,
            false
        ));
        let success_bypass_miss =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":true,\"mapping_id\":null,\"wire_identity\":\"known\",";
        assert!(partial_record_definitive(
            success_bypass_miss,
            adv,
            false,
            false
        ));
        let success_bypass_open =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":true,\"mapping_id\":null,\"wire_generation\":\"1\",\"wire_identity\":\"un";
        assert!(!partial_record_definitive(
            success_bypass_open,
            adv,
            false,
            false
        ));
        // Wire pairs decide on values: mismatched nullness plus a live
        // disjunct refuses, while null pairs and zero generations pass.
        let wire_mismatch =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"map_result\",\"data\":{\"wire_generation\":\"5\",\"wire_identity\":null,";
        assert!(partial_record_definitive(wire_mismatch, adv, false, false));
        let wire_zero_ok =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":false,\"wire_generation\":\"0\",\"wire_identity\":null,";
        assert!(!partial_record_definitive(wire_zero_ok, adv, false, false));
        let wire_failed_nonzero =
            b"{\"kind\":\"map_result\",\"data\":{\"success\":false,\"wire_generation\":\"1\",";
        assert!(partial_record_definitive(
            wire_failed_nonzero,
            adv,
            false,
            false
        ));
        let unmap_mismatch =
            b"{\"kind\":\"unmap\",\"data\":{\"wire_generation\":null,\"wire_identity\":\"known\",";
        assert!(partial_record_definitive(unmap_mismatch, adv, false, false));
        let unmap_bypass_shut =
            b"{\"kind\":\"unmap\",\"data\":{\"mapping_id\":null,\"wire_generation\":null,";
        assert!(partial_record_definitive(
            unmap_bypass_shut,
            adv,
            false,
            false
        ));
        let unmap_bypass_open =
            b"{\"kind\":\"unmap\",\"data\":{\"mapping_id\":null,\"wire_generation\":\"1\",\"wire_identity\":\"m";
        assert!(!partial_record_definitive(
            unmap_bypass_open,
            adv,
            false,
            false
        ));
        // Sync pairs decide on determined values; the overflow needs no
        // flag, since a non-null offset forces it true.
        let sync_ncut = b"{\"kind\":\"sync_request\",\"data\":{\"offset_known\":true,\"offset\":n";
        assert!(partial_record_definitive(sync_ncut, adv, false, false));
        let sync_qcut =
            b"{\"kind\":\"sync_request\",\"data\":{\"offset_known\":false,\"offset\":\"";
        assert!(partial_record_definitive(sync_qcut, adv, false, false));
        let sync_ovf_noflag = b"{\"kind\":\"sync_request\",\"data\":{\"offset\":\"18446744073709551615\",\"length\":\"1\",";
        assert!(partial_record_definitive(
            sync_ovf_noflag,
            adv,
            false,
            false
        ));
        // Pool flags admit only true.
        let pool_false =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"pool_private\":f";
        assert!(partial_record_definitive(pool_false, adv, false, false));
        let pool_true =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"pool_private\":t";
        assert!(!partial_record_definitive(pool_true, adv, false, false));
        // Transition keys pin their shape: journal keys refuse legacy
        // versions and legacy keys refuse journal ones.
        let legacy_journal_key =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"direction\":";
        assert!(partial_record_definitive(
            legacy_journal_key,
            adv,
            false,
            false
        ));
        let journal_legacy_key =
            b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{\"direction\":\"decrypt\",\"offset\":";
        assert!(partial_record_definitive(
            journal_legacy_key,
            sid,
            true,
            false
        ));
        // Cut u64 strings prefix-check: leading zeros, overlong spans,
        // and zero where positive refuse; clean prefixes pass.
        let bytes_lead =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"bytes\":\"01";
        assert!(partial_record_definitive(bytes_lead, adv, false, false));
        let bytes_long =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"copy\",\"data\":{\"bytes\":\"123456789012345678901234";
        assert!(partial_record_definitive(bytes_long, adv, false, false));
        let unit_zero =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"pool_sample\",\"data\":{\"unit_bytes\":\"0";
        assert!(partial_record_definitive(unit_zero, adv, false, false));
        let unit_five =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"pool_sample\",\"data\":{\"unit_bytes\":\"5";
        assert!(!partial_record_definitive(unit_five, adv, false, false));
        let seq_lead = b"{\"schema_version\":\"0.1.2\",\"seq\":\"01";
        assert!(partial_record_definitive(seq_lead, adv, false, false));
        // Pending input after nineteen digits overflows unless the
        // value still fits another digit.
        let seq_overflow = b"{\"schema_version\":\"0.1.2\",\"seq\":\"9999999999999999999\\";
        assert!(partial_record_definitive(seq_overflow, adv, false, false));
        let seq_room = b"{\"schema_version\":\"0.1.2\",\"seq\":\"999999999999999999\\";
        assert!(!partial_record_definitive(seq_room, adv, false, false));
        let seq_small = b"{\"schema_version\":\"0.1.2\",\"seq\":\"1000000000000000000\\";
        assert!(!partial_record_definitive(seq_small, adv, false, false));
        // Raw-integer cuts check their range: journal natives are int32,
        // the transition generation is positive.
        let native_wide =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":99999999999";
        assert!(partial_record_definitive(native_wide, sid, true, false));
        let native_narrow =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":999";
        assert!(!partial_record_definitive(native_narrow, sid, true, false));
        let generation_neg =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"generation\":-5";
        assert!(partial_record_definitive(generation_neg, adv, false, false));
        let generation_pos =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"generation\":5";
        assert!(!partial_record_definitive(
            generation_pos,
            adv,
            false,
            false
        ));
        let generation_sign =
            b"{\"schema_version\":\"0.1.2\",\"kind\":\"transition_result\",\"data\":{\"generation\":-";
        assert!(partial_record_definitive(
            generation_sign,
            adv,
            false,
            false
        ));
        let native_sign = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":-";
        assert!(!partial_record_definitive(native_sign, sid, true, false));
        // A bare minus closes non-negative only as `-0`: nonzero sizes
        // refuse, zero or addable sizes pass.
        let minus_pages =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"1\",\"requested_native_pages\":-";
        assert!(partial_record_definitive(minus_pages, sid, true, false));
        let minus_bytes =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"0\",\"requested_bytes\":\"5\",\"requested_native_pages\":-";
        assert!(partial_record_definitive(minus_bytes, sid, true, false));
        let minus_zero =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"0\",\"requested_native_pages\":-";
        assert!(!partial_record_definitive(minus_zero, sid, true, false));
        let minus_null =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":null,\"requested_native_pages\":-";
        assert!(!partial_record_definitive(minus_null, sid, true, false));
        // A trailing native still grows inside otherwise-complete
        // data: `1` beside agreeing sizes recovers (the synthetic
        // must not freeze it), an exact `12` recovers, and a cut that
        // cannot agree refuses via the cut rule.
        let journal_line = std::fs::read_to_string("tests/fixtures/journal/disabled/events.ndjson")
            .expect("read fixture");
        let journal_full = journal_line.lines().next().expect("journal line");
        let data_at = journal_full.find("\"data\":{").expect("data member") + 7;
        let mut inner = journal_full[data_at..journal_full.len() - 2].to_string();
        inner = inner.replacen("\"requested_native_pages\":1,", "", 1);
        inner = inner.replacen("\"requested_pages\":\"1\"", "\"requested_pages\":\"12\"", 1);
        inner = inner.replacen(
            "\"requested_bytes\":\"4096\"",
            "\"requested_bytes\":\"49152\"",
            1,
        );
        let native_grow = format!(
            "{{\"kind\":\"transition_result\",\"data\":{inner},\"requested_native_pages\":1"
        );
        assert!(!partial_record_definitive(
            native_grow.as_bytes(),
            sid,
            true,
            false
        ));
        // The whole-record fallback needs the same guard: with the
        // envelope present, only a frozen native may join it.
        let moved = journal_full
            .replacen(",\"requested_native_pages\":1", "", 1)
            .replacen("\"requested_pages\":\"1\"", "\"requested_pages\":\"12\"", 1)
            .replacen(
                "\"requested_bytes\":\"4096\"",
                "\"requested_bytes\":\"49152\"",
                1,
            );
        let full_grow = format!("{},\"requested_native_pages\":1", &moved[..moved.len() - 2]);
        assert!(!partial_record_definitive(
            full_grow.as_bytes(),
            "journal-disabled",
            true,
            false
        ));
        let native_exact = format!(
            "{{\"kind\":\"transition_result\",\"data\":{inner},\"requested_native_pages\":12"
        );
        assert!(!partial_record_definitive(
            native_exact.as_bytes(),
            sid,
            true,
            false
        ));
        let native_miss =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"12\",\"requested_bytes\":\"49152\",\"requested_native_pages\":13";
        assert!(partial_record_definitive(native_miss, sid, true, false));
        // One-side-cut sizes agree exactly: bytes must reach
        // pages * 4096, pages must reach bytes / 4096.
        let bytes_cut =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"1\",\"requested_bytes\":\"5";
        assert!(partial_record_definitive(bytes_cut, sid, true, false));
        let bytes_cut_ok =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"1\",\"requested_bytes\":\"409";
        assert!(!partial_record_definitive(bytes_cut_ok, sid, true, false));
        let pages_cut =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_bytes\":\"4096\",\"requested_pages\":\"2";
        assert!(partial_record_definitive(pages_cut, sid, true, false));
        // A bytes cut with pages absent must still admit some
        // in-range multiple: past the last one refuses.
        let bytes_late =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_bytes\":\"8796093018111";
        assert!(partial_record_definitive(bytes_late, sid, true, false));
        let bytes_early = b"{\"kind\":\"transition_result\",\"data\":{\"requested_bytes\":\"5";
        assert!(!partial_record_definitive(bytes_early, sid, true, false));
        let bytes_max =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_bytes\":\"8796093018112";
        assert!(!partial_record_definitive(bytes_max, sid, true, false));
        // Closed vocabularies prefix-check: incompatible cuts refuse,
        // compatible ones (even singletons) pass.
        let peer_bad = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"peer_class\":\"bog";
        assert!(partial_record_definitive(peer_bad, sid, false, true));
        let peer_ok = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"peer_class\":\"device-or";
        assert!(!partial_record_definitive(peer_ok, sid, false, true));
        let reason_bad =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"object_token_reason\":\"r!";
        assert!(partial_record_definitive(reason_bad, sid, false, true));
        // Overlong bounded text refuses.
        let text_long = format!(
            "{{\"schema_version\":\"0.1.2\",\"kind\":\"marker\",\"data\":{{\"text\":\"{}",
            "a".repeat(300)
        );
        assert!(partial_record_definitive(
            text_long.as_bytes(),
            adv,
            false,
            false
        ));
        // Split tails still decide when the valid prefix already fails.
        let mut split_long = format!(
            "{{\"schema_version\":\"0.1.2\",\"kind\":\"marker\",\"data\":{{\"text\":\"{}",
            "a".repeat(300)
        )
        .into_bytes();
        split_long.push(0xC3);
        assert!(partial_record_definitive(&split_long, adv, false, false));
        let mut split_vocab =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"peer_class\":\"bog"
                .to_vec();
        split_vocab.push(0xC3);
        assert!(partial_record_definitive(&split_vocab, sid, false, true));
        // A split tail forces a non-ASCII character no ASCII vocabulary
        // value can supply.
        let mut split_vocab_wide =
            b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"peer_class\":\"dev"
                .to_vec();
        split_vocab_wide.push(0xC3);
        assert!(partial_record_definitive(
            &split_vocab_wide,
            sid,
            false,
            true
        ));
    }

    #[test]
    fn partial_record_journal_payload() {
        let sid = "attempts-3-session";
        // Request-only constants refuse complete mismatches.
        let page = b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{\"page_size\":\"8192\",";
        assert!(partial_record_definitive(page, sid, true, false));
        let effect = b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{\"effect\":\"bogus\",";
        assert!(partial_record_definitive(effect, sid, true, false));
        let pair = b"{\"schema_version\":\"0.2.0\",\"kind\":\"transition_result\",\"data\":{\"direction\":\"decrypt\",\"requested_state\":\"private\",";
        assert!(partial_record_definitive(pair, sid, true, false));
        let pair_ok = b"{\"kind\":\"transition_result\",\"data\":{\"direction\":\"decrypt\",\"requested_state\":\"shared\",";
        assert!(!partial_record_definitive(pair_ok, sid, true, false));
        // Epoch is positive; natives fit int32; region stays null.
        let epoch_zero = b"{\"kind\":\"transition_result\",\"data\":{\"epoch\":\"0\",";
        assert!(partial_record_definitive(epoch_zero, sid, true, false));
        let epoch_raw = b"{\"kind\":\"transition_result\",\"data\":{\"epoch\":1,";
        assert!(partial_record_definitive(epoch_raw, sid, true, false));
        let epoch_cut = b"{\"kind\":\"transition_result\",\"data\":{\"epoch\":\"";
        assert!(!partial_record_definitive(epoch_cut, sid, true, false));
        let native_wide =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":9999999999,";
        assert!(partial_record_definitive(native_wide, sid, true, false));
        let native_unparseable =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":99999999999999999999,";
        assert!(partial_record_definitive(
            native_unparseable,
            sid,
            true,
            false
        ));
        let native_string = b"{\"kind\":\"transition_result\",\"data\":{\"native_result\":\"5\",";
        assert!(partial_record_definitive(native_string, sid, true, false));
        let reason_raw = b"{\"kind\":\"transition_result\",\"data\":{\"size_reason\":5,";
        assert!(partial_record_definitive(reason_raw, sid, true, false));
        let region_set = b"{\"kind\":\"transition_result\",\"data\":{\"region\":\"x\",";
        assert!(partial_record_definitive(region_set, sid, true, false));
        let region_null = b"{\"kind\":\"transition_result\",\"data\":{\"region\":null,";
        assert!(!partial_record_definitive(region_null, sid, true, false));
        // Sizes agree with the native count and its sign.
        let neg_sizes =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":-1,\"requested_pages\":\"5\",";
        assert!(partial_record_definitive(neg_sizes, sid, true, false));
        let neg_reason =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":-1,\"size_reason\":\"bogus\",";
        assert!(partial_record_definitive(neg_reason, sid, true, false));
        let neg_ok = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":-1,\"requested_pages\":null,\"size_reason\":\"invalid_native_pages\",";
        assert!(!partial_record_definitive(neg_ok, sid, true, false));
        let pos_null =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":1,\"requested_pages\":null,";
        assert!(partial_record_definitive(pos_null, sid, true, false));
        let pos_reason = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":1,\"size_reason\":\"x\",";
        assert!(partial_record_definitive(pos_reason, sid, true, false));
        let pos_pages = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":1,\"requested_pages\":\"2\",";
        assert!(partial_record_definitive(pos_pages, sid, true, false));
        let pos_bytes = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":1,\"requested_bytes\":\"5\",";
        assert!(partial_record_definitive(pos_bytes, sid, true, false));
        let pos_ok = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":1,\"requested_pages\":\"1\",\"requested_bytes\":\"4096\",";
        assert!(!partial_record_definitive(pos_ok, sid, true, false));
        // Tokens ride admitted members only, nonzero and in range.
        let token_null =
            b"{\"kind\":\"transition_result\",\"data\":{\"membership\":\"admitted\",\"operation_token\":null,";
        assert!(partial_record_definitive(token_null, sid, true, false));
        let token_zero =
            b"{\"kind\":\"transition_result\",\"data\":{\"membership\":\"admitted\",\"operation_token\":\"0\",\"entry_ns\":\"5\",";
        assert!(partial_record_definitive(token_zero, sid, true, false));
        let token_max =
            b"{\"kind\":\"transition_result\",\"data\":{\"membership\":\"admitted\",\"operation_token\":\"18446744073709551615\",\"entry_ns\":\"5\",";
        assert!(partial_record_definitive(token_max, sid, true, false));
        let token_edge =
            b"{\"kind\":\"transition_result\",\"data\":{\"membership\":\"admitted\",\"operation_token\":\"18446744073709551614\",\"entry_ns\":\"5\",";
        assert!(!partial_record_definitive(token_edge, sid, true, false));
        let token_exit =
            b"{\"kind\":\"transition_result\",\"data\":{\"membership\":\"unmatched_exit\",\"operation_token\":\"1\",";
        assert!(partial_record_definitive(token_exit, sid, true, false));
        let token_exit_ok =
            b"{\"kind\":\"transition_result\",\"data\":{\"membership\":\"unmatched_exit\",\"operation_token\":null,\"entry_ns\":null,";
        assert!(!partial_record_definitive(token_exit_ok, sid, true, false));
        // Caller blocks judge status against labels.
        let caller_open = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{";
        assert!(!partial_record_definitive(caller_open, sid, true, false));
        let caller_label =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"disabled\",\"label\":\"x\",";
        assert!(partial_record_definitive(caller_label, sid, true, false));
        // A trailing comma with all three caller names already used
        // forces a duplicate or an invention.
        let caller_comma = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"resolved\",\"label\":\"swiotlb_alloc_tlb\",\"class\":\"swiotlb\",";
        assert!(partial_record_definitive(caller_comma, sid, true, false));
        let caller_ok = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"resolved\",\"label\":\"swiotlb_alloc_tlb\",\"class\":\"swiotlb\"";
        assert!(!partial_record_definitive(caller_ok, sid, true, false));
        let caller_bad = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"resolved\",\"label\":\"bogus\",\"class\":\"swiotlb\",";
        assert!(partial_record_definitive(caller_bad, sid, true, false));
        let caller_null = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"resolved\",\"label\":null,";
        assert!(partial_record_definitive(caller_null, sid, true, false));
        // A cut status whose completions all avoid `resolved` fails
        // beside a non-null side; null sides, or a still-possible
        // `resolved`, recover.
        let caller_nores =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"class\":\"owned\",\"status\":\"\\u006";
        assert!(partial_record_definitive(caller_nores, sid, true, false));
        let caller_amb =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"class\":\"owned\",\"status\":\"amb";
        assert!(partial_record_definitive(caller_amb, sid, true, false));
        let caller_res =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"class\":\"owned\",\"status\":\"res";
        assert!(!partial_record_definitive(caller_res, sid, true, false));
        let caller_amb_null =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"class\":null,\"label\":null,\"status\":\"amb";
        assert!(!partial_record_definitive(
            caller_amb_null,
            sid,
            true,
            false
        ));
        let caller_closed =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"disabled\",\"class\":null,\"label\":null},";
        assert!(!partial_record_definitive(caller_closed, sid, true, false));
    }

    #[test]
    fn partial_record_model_rules() {
        let sid = "attempts-3-session";
        // Fact model rules: interval order and closed vocabularies.
        let reversed =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"5\",\"end\":\"1\",\"uncertainty\":\"0\"},";
        assert!(partial_record_definitive(reversed, sid, false, true));
        let ordered =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"1\",\"end\":\"5\",\"uncertainty\":\"0\"},";
        assert!(!partial_record_definitive(ordered, sid, false, true));
        let peer = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"peer_class\":\"bogus\",";
        assert!(partial_record_definitive(peer, sid, false, true));
        let semantics = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"semantics\":\"bogus\",";
        assert!(partial_record_definitive(semantics, sid, false, true));
        let source = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"source_id\":\"bogus\",";
        assert!(partial_record_definitive(source, sid, false, true));
        let clock = b"{\"schema_version\":\"0.3.0\",\"kind\":\"exposure_fact\",\"data\":{\"clock_domain\":\"bogus\",";
        assert!(partial_record_definitive(clock, sid, false, true));
        let status =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"detail\":{\"status\":\"bogus\",\"loss_count\":\"0\"},";
        assert!(partial_record_definitive(status, sid, false, true));
    }

    #[test]
    fn partial_record_cut_completions() {
        let sid = "attempts-3-session";
        let adv = "adv-bad-seq-int";
        // Escapes decode before content rules run: a completable escape
        // recovers, a decided one refuses.
        let seq_escape = b"{\"seq\":\"\\u003";
        assert!(!partial_record_definitive(seq_escape, adv, false, false));
        let id_escape = b"{\"kind\":\"bounce_attempt\",\"data\":{\"device_id\":\"\\u0021";
        assert!(partial_record_definitive(id_escape, adv, false, false));
        let dir_escape = b"{\"kind\":\"copy\",\"data\":{\"direction\":\"x\\u0061";
        assert!(partial_record_definitive(dir_escape, adv, false, false));
        // Scope profile ids are bounded text, not identifiers.
        let scope_slash =
            b"{\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"profile_id\":\"p/";
        assert!(!partial_record_definitive(scope_slash, adv, false, false));
        // An open map success fails when both outcomes do.
        let map_open =
            b"{\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",\"mapped_bytes\":null,";
        assert!(partial_record_definitive(map_open, adv, false, false));
        let map_open_ok = b"{\"kind\":\"map_result\",\"data\":{\"mapping_id\":\"m\",";
        assert!(!partial_record_definitive(map_open_ok, adv, false, false));
        // Trailing numbers still grow: native cuts stay open, while
        // counts that cannot meet them refuse.
        let native_cut = b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"12\",\"requested_native_pages\":1";
        assert!(!partial_record_definitive(native_cut, sid, true, false));
        let pages_cut = b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":1,\"requested_pages\":\"2";
        assert!(partial_record_definitive(pages_cut, sid, true, false));
        let pages_cut_ok =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_native_pages\":12,\"requested_pages\":\"1";
        assert!(!partial_record_definitive(pages_cut_ok, sid, true, false));
        // Overhead spans decide on closable minima, not just completes.
        let span_cut = b"{\"kind\":\"sync_request\",\"data\":{\"offset\":\"18446744073709551615\",\"length\":\"1";
        assert!(partial_record_definitive(span_cut, adv, false, false));
        let span_cut_ok = b"{\"kind\":\"sync_request\",\"data\":{\"offset\":\"5\",\"length\":\"1";
        assert!(!partial_record_definitive(span_cut_ok, adv, false, false));
        // Singleton measurements join the copy rule.
        let measured = b"{\"kind\":\"copy\",\"source\":{\"measurement\":\"d";
        assert!(partial_record_definitive(measured, adv, false, false));
        let measured_ok = b"{\"kind\":\"copy\",\"source\":{\"measurement\":\"o";
        assert!(!partial_record_definitive(measured_ok, adv, false, false));
        // Byte counts need native multiples; tokens need membership
        // room; entries must not postdate the line.
        let bytes_nonmult = b"{\"kind\":\"transition_result\",\"data\":{\"requested_bytes\":\"1\",";
        assert!(partial_record_definitive(bytes_nonmult, sid, true, false));
        let bytes_mult = b"{\"kind\":\"transition_result\",\"data\":{\"requested_bytes\":\"4096\",";
        assert!(!partial_record_definitive(bytes_mult, sid, true, false));
        let token_zero = b"{\"kind\":\"transition_result\",\"data\":{\"operation_token\":\"0\",";
        assert!(partial_record_definitive(token_zero, sid, true, false));
        let token_cut = b"{\"kind\":\"transition_result\",\"data\":{\"operation_token\":\"0";
        assert!(partial_record_definitive(token_cut, sid, true, false));
        let token_cut_ok = b"{\"kind\":\"transition_result\",\"data\":{\"operation_token\":\"1";
        assert!(!partial_record_definitive(token_cut_ok, sid, true, false));
        let entry_late =
            b"{\"kind\":\"transition_result\",\"ts_ns\":\"0\",\"data\":{\"entry_ns\":\"1\",";
        assert!(partial_record_definitive(entry_late, sid, true, false));
        let entry_ok =
            b"{\"kind\":\"transition_result\",\"ts_ns\":\"1\",\"data\":{\"entry_ns\":\"1\",";
        assert!(!partial_record_definitive(entry_ok, sid, true, false));
        // Cut ends bound above: a fixed start past every end
        // completion fails interval order.
        let end_cut =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"18446744073709551615\",\"end\":\"2";
        assert!(partial_record_definitive(end_cut, sid, false, true));
        let end_max =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"18446744073709551615\",\"end\":\"1";
        assert!(!partial_record_definitive(end_max, sid, false, true));
        let end_wide =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"1\",\"end\":\"9";
        assert!(!partial_record_definitive(end_wide, sid, false, true));
        // Cut line timestamps bound above too: a closed entry past
        // every timestamp completion postdates the result.
        let journal_line = std::fs::read_to_string("tests/fixtures/journal/disabled/events.ndjson")
            .expect("read fixture");
        let journal_full = journal_line.lines().next().expect("journal line");
        let data_at = journal_full.find("\"data\":{").expect("data member") + 7;
        let journal_data = journal_full[data_at..journal_full.len() - 1].replacen(
            "\"entry_ns\":\"1000000010\"",
            "\"entry_ns\":\"10000000000000000000\"",
            1,
        );
        let late = format!("{{\"data\":{journal_data},\"ts_ns\":\"9");
        assert!(partial_record_definitive(
            late.as_bytes(),
            "journal-disabled",
            true,
            false
        ));
        let timely = format!("{{\"data\":{journal_data},\"ts_ns\":\"10000000000000000000");
        assert!(!partial_record_definitive(
            timely.as_bytes(),
            "journal-disabled",
            true,
            false
        ));
        // Partial blocks still judge their decided members.
        let interval_partial =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"observed_interval\":{\"start\":\"2\",\"end\":\"1\",";
        assert!(partial_record_definitive(
            interval_partial,
            sid,
            false,
            true
        ));
        let channel_partial =
            b"{\"kind\":\"exposure_fact\",\"data\":{\"quality\":{\"detail\":{\"status\":\"bogus\",";
        assert!(partial_record_definitive(channel_partial, sid, false, true));
        // Trailing commas exhaust fixed key sets at every level.
        let caller_comma = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"resolved\",\"label\":\"swiotlb_alloc_tlb\",\"class\":\"swiotlb\",";
        assert!(partial_record_definitive(caller_comma, sid, true, false));
        let scope_comma =
            b"{\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"device_id\":null,\"profile_id\":\"p\",";
        assert!(partial_record_definitive(scope_comma, adv, false, false));
        let marker_comma = b"{\"kind\":\"marker\",\"data\":{\"text\":\"x\",";
        assert!(partial_record_definitive(marker_comma, adv, false, false));
        let marker_comma_ok = b"{\"kind\":\"copy\",\"data\":{\"operation_id\":\"op\",";
        assert!(!partial_record_definitive(
            marker_comma_ok,
            adv,
            false,
            false
        ));
        let full_comma = b"{\"kind\":\"map_result\",\"data\":{\"operation_id\":\"op\",\"success\":true,\"mapping_id\":\"m\",\"return_code\":0,\"mapped_bytes\":\"4\",\"wire_generation\":\"1\",\"wire_identity\":\"known\",";
        assert!(partial_record_definitive(full_comma, adv, false, false));
        let full_open = b"{\"kind\":\"map_result\",\"data\":{\"operation_id\":\"op\",\"success\":true,\"mapping_id\":\"m\",\"return_code\":0,\"mapped_bytes\":\"4\",\"wire_generation\":\"1\",\"wire_identity\":\"known\"";
        assert!(!partial_record_definitive(full_open, adv, false, false));
        // A null value with its reason still arriving recovers, even
        // when every other required member is already complete (the
        // synthetic reaches validation, and only the reason-shape
        // tolerance keeps it recoverable).
        let fixture = std::fs::read_to_string("tests/fixtures/reader/mapping-030/events.ndjson")
            .expect("read fixture");
        let full = fixture.lines().nth(1).expect("fact line");
        let nulled = full.replacen("\"native_result\": 0", "\"native_result\": null", 1);
        assert!(nulled.ends_with("}}"));
        let reason_late = format!("{},", &nulled[..nulled.len() - 2]);
        assert!(!partial_record_definitive(
            reason_late.as_bytes(),
            "mapping-2-session",
            false,
            true
        ));
        // Open map outcomes fail in every combination, not just the
        // first one found.
        let disj_ident = b"{\"kind\":\"map_result\",\"data\":{\"mapped_bytes\":null,\"wire_identity\":\"known\",";
        assert!(partial_record_definitive(disj_ident, adv, false, false));
        let disj_gen =
            b"{\"kind\":\"map_result\",\"data\":{\"mapped_bytes\":null,\"wire_generation\":\"5\",";
        assert!(partial_record_definitive(disj_gen, adv, false, false));
        let disj_bypass =
            b"{\"kind\":\"map_result\",\"data\":{\"mapping_id\":null,\"wire_identity\":\"known\",";
        assert!(partial_record_definitive(disj_bypass, adv, false, false));
        let disj_open =
            b"{\"kind\":\"map_result\",\"data\":{\"mapping_id\":null,\"mapped_bytes\":null,";
        assert!(!partial_record_definitive(disj_open, adv, false, false));
        // Scope profile ids are bounded text: dashes, dots, spaces,
        // non-ASCII, and 128 characters all pass; 129 refuses.
        let profile_dash =
            b"{\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"profile_id\":\"-";
        assert!(!partial_record_definitive(profile_dash, adv, false, false));
        let profile_wide =
            "{\"kind\":\"counter_snapshot\",\"data\":{\"scope\":{\"profile_id\":\"p\u{00e9}";
        assert!(!partial_record_definitive(
            profile_wide.as_bytes(),
            adv,
            false,
            false
        ));
        let profile_long = format!(
            "{{\"kind\":\"counter_snapshot\",\"data\":{{\"scope\":{{\"profile_id\":\"{}",
            "a".repeat(129)
        );
        assert!(partial_record_definitive(
            profile_long.as_bytes(),
            adv,
            false,
            false
        ));
        // Unknown journal deciders fail when every outcome does.
        let native_open = b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":null,\"requested_bytes\":\"4096\",";
        assert!(partial_record_definitive(native_open, sid, true, false));
        let native_ratio = b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"1\",\"requested_bytes\":\"8192\",";
        assert!(partial_record_definitive(native_ratio, sid, true, false));
        let native_open_ok =
            b"{\"kind\":\"transition_result\",\"data\":{\"requested_pages\":\"1\",\"requested_bytes\":\"4096\",";
        assert!(!partial_record_definitive(native_open_ok, sid, true, false));
        let member_open = b"{\"kind\":\"transition_result\",\"data\":{\"operation_token\":null,\"entry_ns\":\"5\",";
        assert!(partial_record_definitive(member_open, sid, true, false));
        let member_open_ok =
            b"{\"kind\":\"transition_result\",\"data\":{\"operation_token\":\"1\",\"entry_ns\":\"5\",";
        assert!(!partial_record_definitive(member_open_ok, sid, true, false));
        let caller_open = b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"class\":\"owned\",\"label\":null";
        assert!(partial_record_definitive(caller_open, sid, true, false));
        // A valid label under a non-resolved status refuses on the
        // status rule, not the vocabulary.
        let caller_disabled =
            b"{\"kind\":\"transition_result\",\"data\":{\"caller\":{\"status\":\"disabled\",\"label\":\"swiotlb_alloc_tlb\",";
        assert!(partial_record_definitive(caller_disabled, sid, true, false));
    }

    #[test]
    fn tail_prefix_sweep_stays_recoverable() {
        // Every byte prefix of a valid line keeps a valid completion
        // (the line itself), so none may read definitive. This pins the
        // fail-closed direction systematically across legacy, journal,
        // and exposure sessions.
        let files: &[(&str, &str, bool, bool)] = &[
            (
                "tests/fixtures/lifecycle/events-ok.ndjson",
                "lifecycle-mini-session",
                false,
                false,
            ),
            (
                "tests/fixtures/lifecycle/copy-before-failure/events.ndjson",
                "copy-before-failure-session",
                false,
                false,
            ),
            (
                "tests/fixtures/reader/ev012/events.ndjson",
                "ev012-session",
                false,
                false,
            ),
            (
                "tests/fixtures/journal/success/events.ndjson",
                "journal-success",
                true,
                false,
            ),
            (
                "tests/fixtures/reader/mapping-030/events.ndjson",
                "mapping-2-session",
                false,
                true,
            ),
            (
                "tests/fixtures/reader/exposure-030/events.ndjson",
                "attempts-3-session",
                false,
                true,
            ),
        ];
        for (path, sid, has_journal, has_exposure) in files {
            let text = std::fs::read_to_string(path).expect("read fixture");
            for (lineno, line) in text.lines().enumerate() {
                if line.trim().is_empty() {
                    continue;
                }
                let bytes = line.as_bytes();
                for end in 1..bytes.len() {
                    assert!(
                        !partial_record_definitive(&bytes[..end], sid, *has_journal, *has_exposure),
                        "{path}:{} prefix {end} reads definitive",
                        lineno + 1
                    );
                }
            }
        }
    }

    #[test]
    fn cut_decoder_matches_string_parser() {
        use crate::model::scan::Scanner;
        // Decodable content matches the product string parser exactly,
        // including escapes, pairs, and multibyte text.
        let valid: &[(&str, &str)] = &[
            ("abc", "abc"),
            ("a\\/b", "a/b"),
            ("a\\\"b", "a\"b"),
            ("a\\u0041b", "aAb"),
            ("\\ud83d\\ude00", "\u{1F600}"),
            ("\\u00e9", "é"),
            ("é", "é"),
            ("", ""),
        ];
        for (content, want) in valid {
            match decode_cut_content(content.as_bytes()) {
                CutText::Decoded { text, pending, .. } => {
                    assert_eq!(&text, want, "content {content:?}");
                    assert!(!pending, "content {content:?} fully decodes");
                }
                CutText::Malformed => panic!("content {content:?} decodes"),
            }
            let token = format!("\"{content}\"");
            let mut scan = Scanner::new(token.as_bytes());
            assert_eq!(
                scan.parse_string("case").expect("product parses"),
                *want,
                "content {content:?}"
            );
        }
        // Truncated escapes and split sequences pend rather than fail.
        for content in [
            "a\\",
            "a\\u00",
            "\\ud83d",
            "\\ud83d\\u",
            "\\ud83d\\ud",
            "\\ud83d\\udc",
            "\\ud800",
        ] {
            match decode_cut_content(content.as_bytes()) {
                CutText::Decoded { pending: true, .. } => {}
                other => panic!(
                    "content {content:?} pends, got {}",
                    if matches!(other, CutText::Malformed) {
                        "malformed"
                    } else {
                        "complete"
                    }
                ),
            }
        }
        match decode_cut_content(b"a\xc3") {
            CutText::Decoded {
                pending: true,
                pending_utf8: true,
                ..
            } => {}
            _ => panic!("split tail pends utf8"),
        }
        // Malformed content fails in both.
        for content in [
            "a\\x",
            "a\\u00z1",
            "\\udc00",
            "\\ud800x",
            "\\ud800\\u0041",
            "\\ud83d\\u0",
            "\\ud83d\\udb",
            "a\x00b",
        ] {
            assert!(
                matches!(decode_cut_content(content.as_bytes()), CutText::Malformed),
                "content {content:?} malformed"
            );
            let token = format!("\"{content}\"");
            let mut scan = Scanner::new(token.as_bytes());
            assert!(
                scan.parse_string("case").is_err(),
                "product refuses {content:?}"
            );
        }
        for content in [b"a\x80".as_slice(), b"\xed\xa0\x80".as_slice()] {
            assert!(
                matches!(decode_cut_content(content), CutText::Malformed),
                "content {content:?} malformed"
            );
            let mut token = vec![b'"'];
            token.extend_from_slice(content);
            token.push(b'"');
            let mut scan = Scanner::new(&token);
            assert!(
                scan.parse_string("case").is_err(),
                "product refuses {content:?}"
            );
        }
    }

    #[test]
    fn tail_content_tables_stay_consistent() {
        // Every content row names a known field, string-content tables
        // never share a field, and vocabulary rows mirror the product's
        // own checks where those are callable.
        for (ctx, kind, key, _) in U64_ROWS {
            assert!(ctx_known(ctx, kind, key), "u64 row {ctx}/{kind}/{key}");
        }
        for (ctx, kind, key) in ID_ROWS {
            assert!(ctx_known(ctx, kind, key), "id row {ctx}/{kind}/{key}");
        }
        for (ctx, kind, key, _) in VOCAB_ROWS {
            assert!(ctx_known(ctx, kind, key), "vocab row {ctx}/{kind}/{key}");
        }
        for (ctx, kind, key, _) in BOUNDED_ROWS {
            assert!(ctx_known(ctx, kind, key), "bounded row {ctx}/{kind}/{key}");
        }
        for (ctx, kind, key, _, _) in INT_ROWS {
            assert!(ctx_known(ctx, kind, key), "int row {ctx}/{kind}/{key}");
        }
        let mut seen = std::collections::HashSet::new();
        for (ctx, kind, key, _) in U64_ROWS {
            assert!(seen.insert((ctx, kind, key)), "u64 row repeats {key}");
        }
        for (ctx, kind, key) in ID_ROWS {
            assert!(seen.insert((ctx, kind, key)), "id row repeats {key}");
        }
        for (ctx, kind, key, _) in VOCAB_ROWS {
            assert!(seen.insert((ctx, kind, key)), "vocab row repeats {key}");
        }
        for (ctx, kind, key, _) in BOUNDED_ROWS {
            assert!(seen.insert((ctx, kind, key)), "bounded row repeats {key}");
        }
        for (ctx, kind, key, _, _) in INT_ROWS {
            assert!(seen.insert((ctx, kind, key)), "int row repeats {key}");
        }
        // Every content row also carries a JSON shape row, so cut checks
        // never run content rules without their shape gate.
        for (ctx, kind, key, _) in U64_ROWS {
            assert!(
                !expected_lead(ctx, kind, key).is_empty(),
                "u64 row {ctx}/{kind}/{key} lacks a lead"
            );
        }
        for (ctx, kind, key) in ID_ROWS {
            assert!(
                !expected_lead(ctx, kind, key).is_empty(),
                "id row {ctx}/{kind}/{key} lacks a lead"
            );
        }
        for (ctx, kind, key, _) in VOCAB_ROWS {
            assert!(
                !expected_lead(ctx, kind, key).is_empty(),
                "vocab row {ctx}/{kind}/{key} lacks a lead"
            );
        }
        for (ctx, kind, key, _) in BOUNDED_ROWS {
            assert!(
                !expected_lead(ctx, kind, key).is_empty(),
                "bounded row {ctx}/{kind}/{key} lacks a lead"
            );
        }
        for (ctx, kind, key, _, _) in INT_ROWS {
            assert!(
                !expected_lead(ctx, kind, key).is_empty(),
                "int row {ctx}/{kind}/{key} lacks a lead"
            );
        }
        // Caller rows reuse the product code tables exactly.
        let labels: Vec<&str> = (1..=10u16).map(caller_label).collect();
        assert_eq!(vocab_row("caller", "", "label"), Some(labels.as_slice()));
        let classes: Vec<&str> = (1..=3u16).map(caller_class).collect();
        assert_eq!(vocab_row("caller", "", "class"), Some(classes.as_slice()));
        let statuses: Vec<&str> = (0..5u16).map(caller_status).collect();
        assert_eq!(vocab_row("caller", "", "status"), Some(statuses.as_slice()));
    }

    #[test]
    fn f12_hostile_member_not_echoed() {
        let line = first_line("reader/unsanitized-error/events.ndjson");
        assert!(line.contains("dummy_pin_0000"));
        let err = parse_event(line.as_bytes()).unwrap_err();
        let msg = err.to_string();
        assert!(!msg.contains("dummy_pin_0000"));
        assert!(msg.contains("unknown event field"));
        assert!(!msg.as_bytes().contains(&0x1B));
        let mut reader =
            read_capture(&fixture("unsanitized-error"), false, default_limits()).expect("open");
        let err = drain(&mut reader).unwrap_err();
        let rmsg = format!("{err:?}");
        assert!(!rmsg.contains("dummy_pin_0000"));
        assert!(!rmsg.as_bytes().contains(&0x1B));
    }

    #[test]
    fn adversarial_exact_line_boundary() {
        let limits = default_limits();
        expect_error(&fixture("size-ok"), false, limits, READ_PARSE, 1);
        expect_error(&fixture("size-over"), false, limits, READ_TOO_BIG, 1);
    }

    #[test]
    fn adversarial_hostile_bytes() {
        expect_error(
            &fixture("adv-bad-utf8"),
            false,
            default_limits(),
            READ_PARSE,
            1,
        );
        expect_error(&fixture("adv-nul"), false, default_limits(), READ_PARSE, 1);
        expect_error(
            &fixture("adv-unknown-field"),
            false,
            default_limits(),
            READ_PARSE,
            1,
        );
        expect_error(
            &fixture("adv-bad-seq-int"),
            false,
            default_limits(),
            READ_PARSE,
            1,
        );
    }

    #[test]
    fn adversarial_sequences() {
        expect_error(&fixture("badseq"), false, default_limits(), READ_INVALID, 2);
        expect_error(
            &fixture("adv-reversed-seq"),
            false,
            default_limits(),
            READ_INVALID,
            2,
        );
        expect_error(
            &fixture("foreign"),
            false,
            default_limits(),
            READ_INVALID,
            1,
        );
        expect_error(
            &fixture("f2-duplicate-op"),
            false,
            default_limits(),
            READ_INVALID,
            2,
        );
    }

    #[test]
    fn adversarial_depth_boundaries() {
        let limits = default_limits();
        expect_error(&fixture("adv-depth-64"), false, limits, READ_PARSE, 1);
        expect_error(&fixture("adv-depth-65"), false, limits, READ_PARSE, 1);
    }

    #[test]
    fn adversarial_definitive_dupkey() {
        // Three valid lines, then an unterminated tail repeating "seq":
        // the duplicate key is definitive on line 4.
        expect_error(
            &fixture("f4-definitive-dupkey"),
            false,
            default_limits(),
            READ_PARSE,
            4,
        );
    }

    #[test]
    fn adversarial_u64_sum_overflow() {
        let limits = default_limits();
        expect_error(&fixture("overflow"), false, limits, READ_INVALID, 2);
        expect_error(&fixture("f3-sum-overflow"), false, limits, READ_INVALID, 2);
    }

    #[test]
    fn adversarial_unknown_major_and_kind() {
        expect_error(
            &fixture("compat-major"),
            false,
            default_limits(),
            READ_PARSE,
            0,
        );
        expect_error(&fixture("badkind"), false, default_limits(), READ_PARSE, 1);
    }

    #[test]
    fn sealed_capture_reads() {
        let mut r =
            read_capture(&fixture("sealed-complete"), false, default_limits()).expect("open");
        assert!(!r.integrity_verified);
        let events = drain(&mut r).expect("drain");
        assert!(r.integrity_verified);
        assert_eq!(events.len() as u64, r.session.integrity.line_count);
    }

    fn sealed_case(session: &[u8], events: &[u8]) -> TestDir {
        let tmp = TestDir::create("memveil-sealed").expect("mkdtemp");
        std::fs::write(tmp.path().join("session.json"), session).expect("session");
        std::fs::write(tmp.path().join("events.ndjson"), events).expect("events");
        tmp
    }

    fn split_lines(raw: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut start = 0;
        for (i, &b) in raw.iter().enumerate() {
            if b == b'\n' {
                out.push(raw[start..=i].to_vec());
                start = i + 1;
            }
        }
        if start < raw.len() {
            out.push(raw[start..].to_vec());
        }
        out
    }

    #[test]
    fn sealed_event_mutations_refuse_in_both_modes() {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let lines = split_lines(&raw);
        assert!(lines.len() >= 3);
        let cases: Vec<(&str, Vec<u8>, u32, usize)> = vec![
            (
                "delete-first",
                [lines[1].clone(), lines[2].clone()].concat(),
                READ_INVALID,
                1,
            ),
            (
                "delete-middle",
                [lines[0].clone(), lines[2].clone()].concat(),
                READ_INVALID,
                2,
            ),
            (
                "delete-last",
                [lines[0].clone(), lines[1].clone()].concat(),
                READ_INVALID,
                0,
            ),
            (
                "same-length",
                replace_first(&raw, b"4096", b"4097"),
                READ_INVALID,
                0,
            ),
            (
                "append",
                [raw.clone(), lines[2].clone()].concat(),
                READ_INVALID,
                4,
            ),
            (
                "swap",
                [lines[1].clone(), lines[0].clone(), lines[2].clone()].concat(),
                READ_INVALID,
                1,
            ),
            (
                "duplicate",
                [lines[0].clone(), raw.clone()].concat(),
                READ_INVALID,
                2,
            ),
            (
                "missing-newline",
                raw[..raw.len() - 1].to_vec(),
                READ_INVALID,
                3,
            ),
            (
                "truncated-tail",
                raw[..raw.len() - 10].to_vec(),
                READ_INVALID,
                3,
            ),
            (
                "whitespace",
                replace_first(&raw, b"{", b"{ "),
                READ_INVALID,
                0,
            ),
            (
                "carriage-return",
                replace_first(&raw, b"\n", b"\r\n"),
                READ_INVALID,
                0,
            ),
        ];
        assert_eq!(cases[3].1.len(), raw.len(), "same-length keeps size");
        for (name, changed, _, _) in &cases {
            assert_ne!(*changed, raw, "{name}");
        }
        for (_, changed, code, line) in cases {
            for allow in [false, true] {
                let tmp = sealed_case(&original, &changed);
                expect_error(tmp.as_str(), allow, default_limits(), code, line);
            }
        }
    }

    #[test]
    fn sealed_session_mutations_name_integrity_mismatch() {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let lines = split_lines(&raw);
        let base = parse_session(&original).expect("sealed parses");
        let mut edits: Vec<(&str, crate::model::session::Session)> = Vec::new();
        let mut e = base.clone();
        e.integrity.events_bytes = raw.len() as u64 + 1;
        edits.push(("events_bytes", e));
        let mut e = base.clone();
        e.integrity.line_count = lines.len() as u64 + 1;
        e.integrity.last_seq = lines.len() as u64;
        e.integrity.kinds[8] = 1;
        edits.push(("line_count", e));
        let mut e = base.clone();
        e.integrity.kinds[0] -= 1;
        e.integrity.kinds[8] = 1;
        edits.push(("kinds", e));
        let mut e = base.clone();
        e.integrity.events_sha256 = "0".repeat(64);
        edits.push(("events_sha256", e));
        for (name, session) in edits {
            let encoded = encode_session(&session).expect("encode edit");
            for allow in [false, true] {
                let tmp = sealed_case(encoded.as_bytes(), &raw);
                let mut got_code = 0;
                let mut got_msg = String::new();
                match read_capture(tmp.as_str(), allow, default_limits()) {
                    Ok(mut r) => match drain(&mut r) {
                        Ok(_) => {}
                        Err(e) => {
                            got_code = e.code;
                            got_msg = e.message;
                        }
                    },
                    Err(e) => {
                        got_code = e.code;
                        got_msg = e.message;
                    }
                }
                assert_eq!(got_code, READ_INVALID, "mutation={name} allow={allow}");
                assert!(got_msg.contains("integrity"), "mutation={name}: {got_msg}");
                assert!(got_msg.contains("mismatch"), "mutation={name}: {got_msg}");
            }
        }
    }

    #[test]
    fn unfinalized_session_requires_checkpoint_recovery() {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let mut session = parse_session(&original).expect("sealed parses");
        session.finalized = false;
        session.end_reason = "checkpoint".to_string();
        session.has_checkpoint_generation = true;
        session.checkpoint_generation = 7;
        let encoded = encode_session(&session).expect("encode");
        let tmp = sealed_case(encoded.as_bytes(), &raw);
        expect_message(
            tmp.as_str(),
            false,
            default_limits(),
            READ_INVALID,
            0,
            "unfinalized session requires checkpoint recovery",
        );
    }

    fn checkpoint_case(suffix: &[u8]) -> (TestDir, Vec<u8>) {
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let mut session = parse_session(&original).expect("sealed parses");
        session.finalized = false;
        session.end_reason = "checkpoint".to_string();
        session.has_checkpoint_generation = true;
        session.checkpoint_generation = 1;
        let encoded = encode_session(&session).expect("encode checkpoint");
        let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
        std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
        std::fs::write(
            tmp.path().join("events.ndjson"),
            [raw.clone(), suffix.to_vec()].concat(),
        )
        .expect("events");
        (tmp, raw)
    }

    #[test]
    fn recovery_verified_prefix_ignores_suffix() {
        let raw0 = fixture_bytes("reader/sealed-complete/events.ndjson");
        let suffixes: Vec<Vec<u8>> = vec![Vec::new(), b"not JSON\x00\xff".to_vec(), raw0.clone()];
        for suffix in suffixes {
            let (tmp, raw) = checkpoint_case(&suffix);
            // Without --allow-partial the prefix demand names the flag.
            let mut got_code = 0;
            let mut got_msg = String::new();
            match read_capture(tmp.as_str(), false, default_limits()) {
                Ok(mut r) => match drain(&mut r) {
                    Ok(_) => {}
                    Err(e) => {
                        got_code = e.code;
                        got_msg = e.message;
                    }
                },
                Err(e) => {
                    got_code = e.code;
                    got_msg = e.message;
                }
            }
            assert_eq!(got_code, READ_INVALID);
            assert!(got_msg.contains("--allow-partial"), "{got_msg}");
            let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("recover");
            assert!(r.checkpoint_prefix);
            assert!(r.partial);
            assert_eq!(r.unverified_bytes, suffix.len() as u64);
            let events = drain(&mut r).expect("drain prefix");
            assert_eq!(events.len() as u64, r.session.integrity.line_count);
            assert_eq!(r.session.integrity.events_bytes, raw.len() as u64);
            assert!(r.integrity_verified);
        }
    }

    #[test]
    fn recovery_final_precedence_and_active_writer() {
        let (tmp, _) = checkpoint_case(b"");
        // An exclusively locked directory refuses as an active writer.
        let cpath = std::ffi::CString::new(tmp.as_str()).expect("cstr");
        // SAFETY: live scratch path; the fd closes below.
        let fd = unsafe { libc::open(cpath.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
        assert!(fd >= 0);
        // SAFETY: live dir fd.
        assert_eq!(unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) }, 0);
        let err = read_capture(tmp.as_str(), true, default_limits()).unwrap_err();
        // SAFETY: owned test fd.
        unsafe { libc::close(fd) };
        assert_eq!(err.code, READ_INVALID);
        assert!(err.message.contains("active writer"), "{}", err.message);
        // A broken final session fails closed even with --allow-partial.
        std::fs::write(tmp.path().join("session.json"), b"{broken").expect("break final");
        expect_error(tmp.as_str(), true, default_limits(), READ_PARSE, 0);
        // A valid final session takes precedence over the checkpoint.
        let sealed = fixture_bytes("reader/sealed-complete/session.json");
        std::fs::write(tmp.path().join("session.json"), &sealed).expect("restore final");
        let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("final wins");
        assert!(!r.checkpoint_prefix);
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
    }

    #[test]
    fn recovery_symlinks_and_special_files_refuse() {
        for name in ["checkpoint.json", "events.ndjson"] {
            for kind in ["symlink", "fifo", "directory"] {
                let (tmp, _) = checkpoint_case(b"");
                let target = tmp.path().join(name);
                std::fs::rename(&target, tmp.path().join("owned-backup")).expect("stash");
                match kind {
                    "symlink" => std::os::unix::fs::symlink("owned-backup", &target).expect("link"),
                    "fifo" => {
                        let c = std::ffi::CString::new(target.to_str().unwrap()).expect("cstr");
                        // SAFETY: scratch path.
                        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                    }
                    _ => std::fs::create_dir(&target).expect("mkdir"),
                }
                expect_error(tmp.as_str(), true, default_limits(), READ_INVALID, 0);
            }
        }
    }

    #[test]
    fn recovery_stale_tmp_ignored_but_fifo_final_refuses() {
        let (tmp, _) = checkpoint_case(b"");
        std::fs::write(
            tmp.path().join("checkpoint.json.tmp"),
            b"foreign stale checkpoint",
        )
        .expect("stale");
        let mut r = read_capture(tmp.as_str(), true, default_limits()).expect("stale ignored");
        assert_eq!(drain(&mut r).expect("drain").len(), 3);
        assert_eq!(
            std::fs::read(tmp.path().join("checkpoint.json.tmp")).expect("read stale"),
            b"foreign stale checkpoint"
        );
        let c = std::ffi::CString::new(tmp.path().join("session.json").to_str().unwrap())
            .expect("cstr");
        // SAFETY: scratch path.
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        expect_error(tmp.as_str(), true, default_limits(), READ_INVALID, 0);
    }

    #[test]
    fn recovery_symlinked_dir_refuses() {
        let (tmp, _) = checkpoint_case(b"");
        let alias = tmp
            .path()
            .parent()
            .unwrap()
            .join(format!("memveil-alias-{}", std::process::id()));
        std::os::unix::fs::symlink(tmp.path(), &alias).expect("alias");
        let err = read_capture(alias.to_str().unwrap(), true, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_INVALID);
        std::fs::remove_file(&alias).expect("unlink alias");
    }

    #[test]
    fn recovery_corrupt_prefix_never_salvages() {
        let kinds = [
            "digest",
            "literal",
            "identity",
            "kinds",
            "torn-prefix",
            "unknown-version",
        ];
        for mutation in kinds {
            let original = fixture_bytes("reader/sealed-complete/session.json");
            let mut raw = fixture_bytes("reader/sealed-complete/events.ndjson");
            let mut session = parse_session(&original).expect("sealed parses");
            session.finalized = false;
            session.end_reason = "checkpoint".to_string();
            session.has_checkpoint_generation = true;
            session.checkpoint_generation = 1;
            if mutation == "digest" {
                session.integrity.events_sha256 = "f".repeat(64);
            } else if mutation == "identity" {
                session.session_id = "different-session".to_string();
            } else if mutation == "kinds" {
                session.integrity.kinds[0] = 2;
                session.integrity.kinds[3] = 1;
            } else if mutation == "torn-prefix" {
                session.integrity.events_bytes = raw.len() as u64 - 1;
                session.integrity.events_sha256 = sha256_hex(&raw[..raw.len() - 1]);
            }
            let mut encoded = encode_session(&session).expect("encode");
            if mutation == "unknown-version" {
                encoded = encoded.replacen("\"0.1.6\"", "\"0.1.8\"", 1);
                assert!(encoded.contains("\"0.1.8\""));
            }
            if mutation == "literal" {
                raw = replace_first(&raw, b"4096", b"4097");
            }
            let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
            std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
            std::fs::write(
                tmp.path().join("events.ndjson"),
                [raw, b"ignored suffix".to_vec()].concat(),
            )
            .expect("events");
            for allow in [false, true] {
                let mut got_code = 0;
                match read_capture(tmp.as_str(), allow, default_limits()) {
                    Ok(mut r) => {
                        if let Err(e) = drain(&mut r) {
                            got_code = e.code;
                        }
                    }
                    Err(e) => got_code = e.code,
                }
                assert!(
                    got_code == READ_INVALID || got_code == READ_PARSE,
                    "mutation={mutation} allow={allow}: code={got_code}"
                );
            }
        }
    }

    #[test]
    fn recovery_invalid_prefix_and_generation() {
        for spelling in ["0", "01"] {
            let original = fixture_bytes("reader/sealed-complete/session.json");
            let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
            let mut session = parse_session(&original).expect("sealed parses");
            session.finalized = false;
            session.end_reason = "checkpoint".to_string();
            session.has_checkpoint_generation = true;
            session.checkpoint_generation = 1;
            // Neither spelling is a valid generation; rewrite at text level.
            // Canonical encode spells `"key":"value"` with no space.
            let encoded = encode_session(&session).expect("encode").replacen(
                "\"checkpoint_generation\":\"1\"",
                &format!("\"checkpoint_generation\":\"{spelling}\""),
                1,
            );
            assert!(encoded.contains(&format!("\"checkpoint_generation\":\"{spelling}\"")));
            let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
            std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
            std::fs::write(tmp.path().join("events.ndjson"), &raw).expect("events");
            let mut got_code = 0;
            match read_capture(tmp.as_str(), true, default_limits()) {
                Ok(mut r) => {
                    if let Err(e) = drain(&mut r) {
                        got_code = e.code;
                    }
                }
                Err(e) => got_code = e.code,
            }
            assert!(
                got_code == READ_INVALID || got_code == READ_PARSE,
                "spelling={spelling}: code={got_code}"
            );
        }
        // Events shorter than the declared prefix refuse.
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let raw = fixture_bytes("reader/sealed-complete/events.ndjson");
        let mut session = parse_session(&original).expect("sealed parses");
        session.finalized = false;
        session.end_reason = "checkpoint".to_string();
        session.has_checkpoint_generation = true;
        session.checkpoint_generation = 1;
        let encoded = encode_session(&session).expect("encode");
        let tmp = TestDir::create("memveil-ckpt").expect("mkdtemp");
        std::fs::write(tmp.path().join("checkpoint.json"), encoded.as_bytes()).expect("ckpt");
        std::fs::write(tmp.path().join("events.ndjson"), &raw[..raw.len() - 1]).expect("events");
        let mut got_code = 0;
        match read_capture(tmp.as_str(), true, default_limits()) {
            Ok(mut r) => {
                if let Err(e) = drain(&mut r) {
                    got_code = e.code;
                }
            }
            Err(e) => got_code = e.code,
        }
        assert!(
            got_code == READ_INVALID || got_code == READ_PARSE,
            "short events: code={got_code}"
        );
    }

    #[test]
    fn finalized_special_files_refuse_before_reading() {
        for fixture_name in ["sealed-complete", "sealed-empty", "complete-stop"] {
            for name in ["session.json", "events.ndjson"] {
                for kind in ["fifo", "directory", "device-link"] {
                    let tmp = TestDir::create("memveil-special").expect("mkdtemp");
                    for entry in ["session.json", "events.ndjson"] {
                        let data = fixture_bytes(&format!("reader/{fixture_name}/{entry}"));
                        std::fs::write(tmp.path().join(entry), data).expect("copy");
                    }
                    let target = tmp.path().join(name);
                    std::fs::remove_file(&target).expect("unlink");
                    match kind {
                        "fifo" => {
                            let c = std::ffi::CString::new(target.to_str().unwrap()).expect("cstr");
                            // SAFETY: scratch path.
                            assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
                        }
                        "directory" => std::fs::create_dir(&target).expect("mkdir"),
                        _ => std::os::unix::fs::symlink("/dev/null", &target).expect("dev link"),
                    }
                    for allow in [false, true] {
                        let mut got_code = 0;
                        match read_capture(tmp.as_str(), allow, default_limits()) {
                            Ok(mut r) => {
                                if let Err(e) = drain(&mut r) {
                                    got_code = e.code;
                                }
                            }
                            Err(e) => got_code = e.code,
                        }
                        assert!(
                            got_code == READ_INVALID || got_code == READ_PARSE,
                            "fixture={fixture_name} name={name} kind={kind} allow={allow}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn finalized_symlinks_and_hardlinks_compatible() {
        for kind in ["symlink", "hardlink"] {
            for fixture_name in ["sealed-complete", "complete-stop"] {
                let tmp = TestDir::create("memveil-link").expect("mkdtemp");
                for name in ["session.json", "events.ndjson"] {
                    if kind == "symlink" {
                        std::os::unix::fs::symlink(
                            repo_root()
                                .join("tests/fixtures/reader")
                                .join(fixture_name)
                                .join(name),
                            tmp.path().join(name),
                        )
                        .expect("symlink");
                    } else {
                        let data = fixture_bytes(&format!("reader/{fixture_name}/{name}"));
                        let real = tmp.path().join(format!("{name}.real"));
                        std::fs::write(&real, data).expect("write real");
                        std::fs::hard_link(&real, tmp.path().join(name)).expect("hardlink");
                    }
                }
                let mut r = read_capture(tmp.as_str(), false, default_limits())
                    .expect("linked capture opens");
                drain(&mut r).expect("linked capture drains");
            }
        }
    }

    #[test]
    fn read_capture_os_matches_str_reader() {
        // Differential pin: the byte entry point returns the &str
        // reader's own verdict on every ASCII shape, so existing
        // callers and corpus verdicts do not move.
        use super::read_capture_os;
        use std::ffi::OsStr;
        let tmp = TestDir::create("memveil-os-diff").expect("mkdtemp");
        let empty = tmp.path().join("empty");
        std::fs::create_dir(&empty).expect("mkdir empty");
        let file = tmp.path().join("file");
        std::fs::write(&file, b"x").expect("write file");
        let shapes = [
            "/nonexistent-memveil-os-diff-xyz".to_string(),
            "/tmp".to_string(),
            "/etc/hostname".to_string(),
            empty.to_str().expect("utf-8").to_string(),
            file.to_str().expect("utf-8").to_string(),
            fixture("sealed-complete"),
            fixture("sealed-empty"),
            fixture("corrupt-tail"),
        ];
        for path in shapes {
            for allow in [false, true] {
                let via_str = read_capture(&path, allow, default_limits())
                    .map(|r| (r.session.session_id.clone(), r.partial))
                    .map_err(|e| (e.code, e.line_no, e.message));
                let via_os = read_capture_os(OsStr::new(&path), allow, default_limits())
                    .map(|r| (r.session.session_id.clone(), r.partial))
                    .map_err(|e| (e.code, e.line_no, e.message));
                assert_eq!(via_str, via_os, "spellings must agree for {path}");
            }
        }
        // A drained capture agrees event for event.
        let mut a =
            read_capture(&fixture("sealed-complete"), false, default_limits()).expect("str opens");
        let mut b = read_capture_os(
            OsStr::new(&fixture("sealed-complete")),
            false,
            default_limits(),
        )
        .expect("os opens");
        let ea = drain(&mut a).expect("str drains");
        let eb = drain(&mut b).expect("os drains");
        assert_eq!(ea.len(), eb.len());
        assert_eq!(ea.len(), 3);
        for (x, y) in ea.iter().zip(eb.iter()) {
            assert_eq!(x.seq, y.seq);
            assert_eq!(x.ts_ns, y.ts_ns);
        }
        assert_eq!(a.integrity_verified, b.integrity_verified);
        assert!(a.integrity_verified);
    }

    #[test]
    fn capture_session_digest_uses_the_bytes_already_parsed() {
        let tmp = TestDir::create("memveil-session-digest").expect("temporary capture");
        let session_path = tmp.path().join("session.json");
        let original = fixture_bytes("reader/sealed-complete/session.json");
        let events = fixture_bytes("reader/sealed-complete/events.ndjson");
        std::fs::write(&session_path, &original).unwrap();
        std::fs::write(tmp.path().join("events.ndjson"), events).unwrap();
        let (mut reader, bound) =
            super::read_capture_with_digest_os(tmp.path().as_os_str(), default_limits())
                .expect("exact capture read");
        assert_eq!(bound, sha256_hex(&original));

        // Another ordinary producer publishes a textually different but
        // semantically equivalent session after this reader opened it.
        // Our returned digest and the reader must still track the same
        // previously parsed buffer, not the current directory entry.
        let mut replacement = original.clone();
        replacement.extend_from_slice(b"\n  ");
        let renamed = tmp.path().join("replacement-session");
        std::fs::write(&renamed, &replacement).unwrap();
        std::fs::rename(renamed, session_path).unwrap();
        assert_eq!(drain(&mut reader).expect("reader checked EOF").len(), 3);
        assert!(reader.integrity_verified);
        let (_, new_digest) =
            super::read_capture_with_digest_os(tmp.path().as_os_str(), default_limits())
                .expect("ordinary replacement parses");
        assert_eq!(new_digest, sha256_hex(&replacement));
        assert_ne!(bound, new_digest);
    }

    #[test]
    fn read_capture_os_opens_non_utf8() {
        // Finalized and checkpoint captures at non-UTF-8 paths
        // open and drain like their ASCII twins.
        use super::read_capture_os;
        use std::os::unix::ffi::OsStringExt;
        let tmp = TestDir::create("memveil-os-ff").expect("mkdtemp");
        let ff = tmp
            .path()
            .join(std::ffi::OsString::from_vec(b"cap\xff".to_vec()));
        std::fs::create_dir(&ff).expect("mkdir ff dir");
        // Finalized twin: the sealed session and events verbatim.
        std::fs::write(
            ff.join("session.json"),
            fixture_bytes("reader/sealed-complete/session.json"),
        )
        .expect("write session");
        std::fs::write(
            ff.join("events.ndjson"),
            fixture_bytes("reader/sealed-complete/events.ndjson"),
        )
        .expect("write events");
        let mut r = read_capture_os(ff.as_os_str(), false, default_limits()).expect("ff opens");
        assert!(!r.checkpoint_prefix);
        assert_eq!(drain(&mut r).expect("ff drains").len(), 3);
        assert!(r.integrity_verified);
        // Checkpoint twin: sealed session retired to a checkpoint.
        let ck = tmp
            .path()
            .join(std::ffi::OsString::from_vec(b"ckpt\xff".to_vec()));
        std::fs::create_dir(&ck).expect("mkdir ck dir");
        let session = fixture_text("reader/sealed-complete/session.json");
        let retired = session.replacen("\"finalized\": true", "\"finalized\": false", 1);
        assert_ne!(retired, session);
        let checkpoint = retired.replacen(
            "\"end_reason\": \"duration\"",
            "\"end_reason\": \"checkpoint\",\n    \"checkpoint_generation\": \"1\"",
            1,
        );
        assert_ne!(checkpoint, retired);
        std::fs::write(ck.join("checkpoint.json"), checkpoint).expect("write checkpoint");
        std::fs::write(
            ck.join("events.ndjson"),
            fixture_bytes("reader/sealed-complete/events.ndjson"),
        )
        .expect("write events");
        let err = read_capture_os(ck.as_os_str(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_INVALID);
        assert!(err.message.contains("--allow-partial"), "{}", err.message);
        let mut r = read_capture_os(ck.as_os_str(), true, default_limits()).expect("ck recovers");
        assert!(r.checkpoint_prefix);
        assert!(r.partial);
        assert_eq!(drain(&mut r).expect("ck drains").len(), 3);
        assert!(r.integrity_verified);
        // Refusals keep their ASCII messages on raw paths.
        let missing = tmp
            .path()
            .join(std::ffi::OsString::from_vec(b"no\xff".to_vec()));
        let err = read_capture_os(missing.as_os_str(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "capture directory does not exist");
        assert!(read_remedy(&err.message).is_some());
    }

    #[test]
    fn read_remedy_pairs_and_gaps() {
        // Every fixed open cause carries a remedy; member
        // ownership shares the directory remedy; anything else
        // (caller bytes, parse detail) stays single-line.
        for (cause, fix) in [
            (
                "capture directory does not exist",
                "check the path spelling and retry with an existing capture directory",
            ),
            (
                "capture path is not a directory",
                "pass a capture directory (a directory holding session.json and events.ndjson)",
            ),
            (
                "capture directory not owned by reader",
                "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
            ),
            (
                "checkpoint.json: not owned by reader",
                "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
            ),
            (
                "events.ndjson: not owned by reader",
                "take ownership as the reading user (for example: sudo chown -R $(id -u):$(id -g) DIR)",
            ),
            (
                "checkpoint.json: member is a symlink",
                "replace the symlinked capture member with a regular file",
            ),
            (
                "events.ndjson: member is a symlink",
                "replace the symlinked capture member with a regular file",
            ),
            (
                "session.json: unreadable (permission denied)",
                "check read access to the capture member and retry",
            ),
            (
                "events.ndjson: unreadable (permission denied)",
                "check read access to the capture member and retry",
            ),
            (
                "checkpoint.json: unreadable (permission denied)",
                "check read access to the capture member and retry",
            ),
            (
                "not a memveil capture: expected session.json/events.ndjson",
                "pass a capture directory (session.json and events.ndjson)",
            ),
            (
                "capture directory is inaccessible or a symlink",
                "check read access to every path component and that none is a symlink",
            ),
            (
                "cannot establish final session absence",
                "check read access to the capture path and retry",
            ),
            (
                "cannot establish absence of final session",
                "check read access to the capture path and retry",
            ),
        ] {
            assert_eq!(read_remedy(cause), Some(fix), "{cause}");
        }
        for bare in [
            "session.json: ValidationError(what=x, message=y)",
            "line 1: ValidationError(what=x, message=y)",
            "no final session; verified checkpoint prefix 1155 bytes; use --allow-partial to recover",
            "events.ndjson: input is not a regular file",
            "events.ndjson: cannot open",
            "capture directory does not exist, friend",
        ] {
            assert_eq!(read_remedy(bare), None, "{bare}");
        }
    }

    #[test]
    fn open_failures_round_trip_with_remedies() {
        let tmp = TestDir::create("memveil-read-remedy").expect("mkdtemp");
        let missing = tmp.path().join("no-such-dir");
        let err = read_capture(missing.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "capture directory does not exist");
        assert!(read_remedy(&err.message).is_some());
        let file = tmp.path().join("plain-file");
        std::fs::write(&file, b"x").expect("write file");
        let err = read_capture(file.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "capture path is not a directory");
        assert!(read_remedy(&err.message).is_some());
        let empty = tmp.path().join("empty-dir");
        std::fs::create_dir(&empty).expect("mkdir empty");
        let err = read_capture(empty.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(
            err.message,
            "not a memveil capture: expected session.json/events.ndjson"
        );
        assert!(read_remedy(&err.message).is_some());
        // A finalized session without its event file is the
        // finalized twin of the missing member: same cause,
        // same remedy.
        let lone = tmp.path().join("lone-session");
        std::fs::create_dir(&lone).expect("mkdir lone");
        std::fs::write(
            lone.join("session.json"),
            fixture_bytes("attempts/session.json"),
        )
        .expect("write session");
        let err = read_capture(lone.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(
            err.message,
            "not a memveil capture: expected session.json/events.ndjson"
        );
        assert!(read_remedy(&err.message).is_some());
        // A symlinked checkpoint member names the link, not a
        // missing capture, and carries its own remedy.
        let linked = tmp.path().join("linked-ckpt");
        std::fs::create_dir(&linked).expect("mkdir linked");
        std::fs::write(linked.join("real-checkpoint.json"), b"{}").expect("write real");
        std::os::unix::fs::symlink(
            linked.join("real-checkpoint.json"),
            linked.join("checkpoint.json"),
        )
        .expect("symlink checkpoint");
        std::fs::write(linked.join("events.ndjson"), b"").expect("write events");
        let err = read_capture(linked.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.message, "checkpoint.json: member is a symlink");
        assert!(read_remedy(&err.message).is_some());
    }

    #[test]
    fn reader_unreadable_members_name_denial() {
        // A denied member exists, so it names the denial (with
        // its remedy), never the missing-capture cause: same
        // text and same code on the finalized and recovery
        // paths. Root reads through file modes, so the case
        // only runs unprivileged.
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("SKIP reader_unreadable_members_name_denial: requires non-root");
            return;
        }
        use std::os::unix::fs::PermissionsExt;
        let tmp = TestDir::create("memveil-unreadable").expect("mkdtemp");
        let denied = std::fs::Permissions::from_mode(0o000);
        // Finalized twin: denied events beside a valid session.
        let fin = tmp.path().join("finalized");
        std::fs::create_dir(&fin).expect("mkdir fin");
        std::fs::write(
            fin.join("session.json"),
            fixture_bytes("attempts/session.json"),
        )
        .expect("write session");
        std::fs::write(
            fin.join("events.ndjson"),
            fixture_bytes("attempts/events.ndjson"),
        )
        .expect("write events");
        std::fs::set_permissions(fin.join("events.ndjson"), denied.clone()).expect("chmod events");
        let err = read_capture(fin.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_IO);
        assert_eq!(err.message, "events.ndjson: unreadable (permission denied)");
        assert!(read_remedy(&err.message).is_some());
        // A denied session names the session member.
        let fin_session = tmp.path().join("finalized-session");
        std::fs::create_dir(&fin_session).expect("mkdir fin session");
        std::fs::write(
            fin_session.join("session.json"),
            fixture_bytes("attempts/session.json"),
        )
        .expect("write session");
        std::fs::write(
            fin_session.join("events.ndjson"),
            fixture_bytes("attempts/events.ndjson"),
        )
        .expect("write events");
        std::fs::set_permissions(fin_session.join("session.json"), denied.clone())
            .expect("chmod session");
        let err = read_capture(fin_session.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_IO);
        assert_eq!(err.message, "session.json: unreadable (permission denied)");
        assert!(read_remedy(&err.message).is_some());
        // Recovery twin: denied checkpoint, no final session.
        let rec = tmp.path().join("recovery");
        std::fs::create_dir(&rec).expect("mkdir rec");
        std::fs::write(rec.join("checkpoint.json"), b"{}").expect("write checkpoint");
        std::fs::write(rec.join("events.ndjson"), b"").expect("write events");
        std::fs::set_permissions(rec.join("checkpoint.json"), denied).expect("chmod checkpoint");
        let err = read_capture(rec.to_str().unwrap(), false, default_limits()).unwrap_err();
        assert_eq!(err.code, READ_IO);
        assert_eq!(
            err.message,
            "checkpoint.json: unreadable (permission denied)"
        );
        assert!(read_remedy(&err.message).is_some());
    }
}
