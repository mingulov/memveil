// SPDX-License-Identifier: GPL-3.0-or-later
//! Canonical exposure records over the durable capture protocol.
//!
//! Snapshot records share one capture protocol: canonical JSON lines,
//! fixed field order, duplicate-key refusal, and a committed-byte seal
//! verified against the integrity rules. The seal accepts the
//! ten ordinary event kinds plus the `exposure_fact` extension kind, so
//! an ordinary stream verifies unchanged while exposure facts seal
//! under the same digest. No unsealed sidecar can supply policy
//! evidence: replay consumes the sealed lines only.
//!
//! The module imports its siblings normally: closed vocabularies
//! from the model contract and the streaming hasher from the
//! platform hash owner. It takes no live input and performs no
//! I/O. Lexical scalar checks that need reader context stay with
//! the owning reader; the normalizer canonicalizes structure,
//! field order and string quoting. Every leaf takes exactly its
//! canonical JSON type, arrays hold strings only, and anything
//! without a canonical order is refused.

use crate::model::encode::canonical_commitment;
use crate::model::exposure::{
    CHANNELS, ChannelQuality, CoverageSource, DETAIL, ExpectedBoundary, ExposureFact,
    ExposureObject, Maybe, Quality, Uncertainty, WINDOW_CLOCK_DOMAIN, is_combined_version,
    is_correlation, is_exposure_version, is_measurement, is_opaque_id,
};
use crate::model::integrity::{
    COMMITMENT_VERSION, EMPTY_SHA256, INTEGRITY_KINDS, WORKLOAD_COMMITMENT_VERSION,
    integrity_kind_index,
};
use crate::model::session::{
    SESSION_SCHEMA_VERSION_WORKLOAD, is_sealed_snapshot_version, parse_session,
};
use crate::platform::hash::{Sha256, sha256_hex};
use std::collections::HashMap;
use std::collections::HashSet;
use std::collections::hash_map::Entry;
use std::fmt;
use std::ops::ControlFlow;

/// Exposure-fact extension kind for exposure streams.
pub const EXPOSURE_FACT_KIND: &str = "exposure_fact";

/// Event-line contract selected by a snapshot's session version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SealContract {
    /// 0.1.x sessions: the ten ordinary kinds only.
    Legacy,
    /// 0.3.2 and combined 0.3.3 sessions: ordinary kinds plus
    /// exposure facts, new checks.
    Exposure,
}

// Session versions selecting the ordinary line contract are owned by
// the session model (is_sealed_snapshot_version), not repeated here.
/// Legacy line versions admitted under the legacy contract.
const LEGACY_LINE_VERSIONS: [&str; 2] = ["0.1.1", "0.1.2"];

/// Exposure line version: the only version under the exposure contract.
const EXPOSURE_LINE_VERSION: &str = "0.3.0";

/// Schema length bounds for the three free source strings.
const SOURCE_BOUNDS: [(&str, usize); 3] = [("hook", 256), ("backend", 64), ("profile_id", 128)];

/// The event-line contract a session selects, or `None` when unknown.
///
/// A 0.3.2 session or a combined 0.3.3 session
/// selects the exposure contract; a 0.1.x session selects
/// the legacy contract. The seal validates every line under
/// the session's contract, so legacy captures verify under
/// legacy rules while 0.3.0 lines keep the new checks, and
/// neither side admits the other's version. A combined
/// session's exposure leg binds facts exactly like an
/// exposure-only capture; any journal or legacy line fails
/// the seal, so policy never evaluates over evidence it
/// cannot bind.
fn session_contract(session: &[(String, JsonValue)]) -> Option<SealContract> {
    let version = sealed_str(session, "schema_version")?;
    if version == SESSION_SCHEMA_VERSION_WORKLOAD {
        // A workload boundary versions the session and commitment, not
        // its event lines. This verifier has no journal-line contract;
        // never admit such a stream, even if it happens to contain no
        // journal rows. A separate native reader supports those captures.
        if find_field(session, "journal").is_some() {
            return None;
        }
        return match find_field(session, "exposure") {
            Some(JsonValue::Object(_)) => Some(SealContract::Exposure),
            None => Some(SealContract::Legacy),
            _ => None,
        };
    }
    if is_exposure_version(version) || is_combined_version(version) {
        Some(SealContract::Exposure)
    } else if is_sealed_snapshot_version(version) {
        Some(SealContract::Legacy)
    } else {
        None
    }
}

/// Snapshot event-line bound in bytes, content plus terminator.
///
/// Matches the capture reader's line bound exactly: one snapshot
/// entry carries exactly one physical line under the same 64 KiB
/// budget the reader enforces while staging lines.
pub const SNAPSHOT_MAX_LINE_BYTES: usize = 65536;

/// The seven integrity keys in seal order; nothing else is admitted.
const INTEGRITY_KEYS: [&str; 7] = [
    "algorithm",
    "events_bytes",
    "line_count",
    "first_seq",
    "last_seq",
    "events_sha256",
    "kinds",
];

/// Canonical event-envelope field order.
pub const ENVELOPE_FIELDS: [&str; 7] = [
    "schema_version",
    "session_id",
    "seq",
    "ts_ns",
    "kind",
    "source",
    "data",
];

/// Canonical envelope source order.
pub const SOURCE_FIELDS: [&str; 5] = [
    "hook",
    "backend",
    "profile_id",
    "measurement",
    "correlation",
];

/// Canonical coverage-source field order.
pub const COVERAGE_SOURCE_FIELDS: [&str; 11] = [
    "source_id",
    "capability",
    "profile_id",
    "subject_id",
    "platform_cell",
    "address_namespace",
    "phase",
    "status",
    "reason",
    "window",
    "quality",
];

/// Canonical exposure-fact field order, reason keys after their base key.
pub const EXPOSURE_FACT_FIELDS: [&str; 22] = [
    "evidence_id",
    "source_id",
    "epoch",
    "operation_id",
    "parent_operation_id",
    "parent_operation_id_reason",
    "kind",
    "direction",
    "object_token",
    "object_token_reason",
    "generation",
    "offset",
    "length_bytes",
    "length_bytes_reason",
    "native_result",
    "native_result_reason",
    "caller_class",
    "peer_class",
    "clock_domain",
    "observed_interval",
    "semantics",
    "quality",
];

/// Required exposure-fact keys; the rest is optional or reason-bound.
pub const EXPOSURE_FACT_REQUIRED: [&str; 16] = [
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
];

/// Canonical exposure-object field order.
pub const EXPOSURE_OBJECT_FIELDS: [&str; 10] = [
    "object_token",
    "generation",
    "object_class",
    "namespace",
    "origin_source",
    "lifecycle_status",
    "state",
    "state_evidence",
    "expected_boundary",
    "uncertainty",
];

/// Required exposure-object keys; the boundary is optional.
pub const EXPOSURE_OBJECT_REQUIRED: [&str; 9] = [
    "object_token",
    "generation",
    "object_class",
    "namespace",
    "origin_source",
    "lifecycle_status",
    "state",
    "state_evidence",
    "uncertainty",
];

/// Canonical baseline-sample field order.
pub const BASELINE_SAMPLE_FIELDS: [&str; 12] = [
    "sample_id",
    "source_id",
    "start_time",
    "end_time",
    "scope",
    "counts",
    "units",
    "visited",
    "returned",
    "bounded",
    "atomicity",
    "quality",
];

/// Canonical policy-result field order.
pub const POLICY_RESULT_FIELDS: [&str; 9] = [
    "rule_id",
    "scope_id",
    "result",
    "evidence_ids",
    "missing_sources",
    "detail_gaps",
    "exceptions_applied",
    "clock_domain",
    "reason",
];

/// Canonical comparison-result field order.
pub const COMPARISON_RESULT_FIELDS: [&str; 10] = [
    "metric_id",
    "compatibility",
    "reason",
    "left_evidence",
    "right_evidence",
    "delta",
    "delta_reason",
    "unit",
    "scope",
    "quality",
];

/// Required comparison-result keys; the delta pair is conditional.
pub const COMPARISON_RESULT_REQUIRED: [&str; 8] = [
    "metric_id",
    "compatibility",
    "reason",
    "left_evidence",
    "right_evidence",
    "unit",
    "scope",
    "quality",
];

/// Canonical observed-window field order.
pub const WINDOW_FIELDS: [&str; 2] = ["start_ns", "end_ns"];

/// Canonical observed-interval field order.
pub const OBSERVED_INTERVAL_FIELDS: [&str; 3] = ["start", "end", "uncertainty"];

/// Canonical record-quality channel order.
pub const QUALITY_FIELDS: [&str; 5] = ["detail", "aggregate", "identity", "baseline", "terminal"];

/// Canonical quality-channel field order.
pub const CHANNEL_FIELDS: [&str; 2] = ["status", "loss_count"];

/// Canonical uncertainty field order.
pub const UNCERTAINTY_FIELDS: [&str; 4] = [
    "alias_unknown",
    "reuse_unknown",
    "loss_unknown",
    "events_missed",
];

/// Canonical expected-boundary field order.
pub const BOUNDARY_FIELDS: [&str; 2] = ["boundary_type", "reference"];

/// Keys that may carry a present null; reason pairing stays with the
/// record validator.
const NULLABLE_KEYS: [&str; 6] = [
    "parent_operation_id",
    "object_token",
    "length_bytes",
    "native_result",
    "delta",
    "loss_count",
];

/// Field leaves carrying bare signed integers.
const I64_LEAVES: [&str; 2] = ["native_result", "delta"];

/// Field leaves carrying bare booleans.
const BOOL_LEAVES: [&str; 5] = [
    "bounded",
    "alias_unknown",
    "reuse_unknown",
    "loss_unknown",
    "events_missed",
];

/// Fields carrying arrays of strings; every other array is refused.
const STRING_ARRAY_KEYS: [&str; 5] = [
    "evidence_ids",
    "missing_sources",
    "detail_gaps",
    "exceptions_applied",
    "state_evidence",
];

/// Field leaves carrying canonical u64 decimal strings.
const U64_LEAVES: [&str; 16] = [
    "seq",
    "ts_ns",
    "epoch",
    "generation",
    "offset",
    "length_bytes",
    "start",
    "end",
    "uncertainty",
    "start_ns",
    "end_ns",
    "start_time",
    "end_time",
    "visited",
    "returned",
    "loss_count",
];

/// True for a canonical u64 decimal string within range.
pub fn is_canonical_u64(text: &str) -> bool {
    let raw = text.as_bytes();
    if raw.is_empty() || raw.len() > 20 {
        return false;
    }
    if raw.len() > 1 && raw[0] == b'0' {
        return false;
    }
    let mut acc: u64 = 0;
    for byte in raw {
        if !byte.is_ascii_digit() {
            return false;
        }
        let digit = u64::from(byte - b'0');
        if acc > (u64::MAX - digit) / 10 {
            return false;
        }
        acc = acc * 10 + digit;
    }
    true
}

/// One record encoding failure naming its field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordError {
    /// Field or check that failed.
    pub what: String,
    /// Machine-stable reason.
    pub message: String,
}

impl RecordError {
    /// Build an error from field name and reason.
    pub fn new(what: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "RecordError(what={}, message={})",
            self.what, self.message
        )
    }
}

impl std::error::Error for RecordError {}

/// One seal verification failure naming its field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealError {
    /// Field or check that failed.
    pub what: String,
    /// Machine-stable reason.
    pub message: String,
}

impl SealError {
    /// Build an error from field name and reason.
    pub fn new(what: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SealError(what={}, message={})", self.what, self.message)
    }
}

impl std::error::Error for SealError {}

/// A canonical field value for the generic record encoder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldValue<'a> {
    /// Quoted text with canonical escapes.
    Text(&'a str),
    /// Bare signed integer.
    Int(i64),
    /// Quoted canonical u64 decimal string.
    UInt(u64),
    /// Bare boolean.
    Bool(bool),
    /// Bare null.
    Null,
    /// Nested object in caller order; keys must be unique.
    Object(Vec<(&'a str, FieldValue<'a>)>),
    /// Array in order.
    Array(Vec<FieldValue<'a>>),
}

fn hex_lo(value: u8) -> u8 {
    if value < 10 {
        b'0' + value
    } else {
        b'a' + value - 10
    }
}

/// Append one canonically quoted string: short escapes for the seven
/// named controls, `\u00XX` for the rest, raw UTF-8 otherwise.
/// A byte sink for canonical rendering: a buffer or a discard.
///
/// Validation and rendering share one implementation: the check
/// path renders into [`Discard`], so the seal validates a line
/// without allocating bytes it drops.
trait RenderSink {
    fn push_byte(&mut self, byte: u8);
    fn extend_bytes(&mut self, bytes: &[u8]);
}

impl RenderSink for Vec<u8> {
    fn push_byte(&mut self, byte: u8) {
        self.push(byte);
    }
    fn extend_bytes(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

/// A sink that validates without keeping bytes.
struct Discard;

impl RenderSink for Discard {
    fn push_byte(&mut self, _byte: u8) {}
    fn extend_bytes(&mut self, _bytes: &[u8]) {}
}

fn quote_into(out: &mut impl RenderSink, text: &str) {
    out.push_byte(b'"');
    for byte in text.bytes() {
        if byte >= 0x20 && byte != b'"' && byte != b'\\' {
            out.push_byte(byte);
            continue;
        }
        out.push_byte(b'\\');
        match byte {
            b'"' => out.push_byte(b'"'),
            b'\\' => out.push_byte(b'\\'),
            0x08 => out.push_byte(b'b'),
            0x09 => out.push_byte(b't'),
            0x0A => out.push_byte(b'n'),
            0x0C => out.push_byte(b'f'),
            0x0D => out.push_byte(b'r'),
            _ => {
                out.extend_bytes(b"u00");
                out.push_byte(hex_lo(byte >> 4));
                out.push_byte(hex_lo(byte & 15));
            }
        }
    }
    out.push_byte(b'"');
}

fn render_fields(fields: &[(&str, FieldValue)], out: &mut Vec<u8>) -> Result<(), RecordError> {
    let mut seen: Vec<&str> = Vec::new();
    out.push(b'{');
    for (index, (key, value)) in fields.iter().enumerate() {
        if seen.contains(key) {
            return Err(RecordError::new(*key, "duplicate key"));
        }
        seen.push(key);
        if index > 0 {
            out.push(b',');
        }
        quote_into(&mut *out, key);
        out.push(b':');
        render_value(value, out)?;
    }
    out.push(b'}');
    Ok(())
}

fn render_value(value: &FieldValue, out: &mut Vec<u8>) -> Result<(), RecordError> {
    match value {
        FieldValue::Text(text) => quote_into(&mut *out, text),
        FieldValue::Int(number) => out.extend_from_slice(number.to_string().as_bytes()),
        FieldValue::UInt(number) => {
            out.push(b'"');
            out.extend_from_slice(number.to_string().as_bytes());
            out.push(b'"');
        }
        FieldValue::Bool(true) => out.extend_from_slice(b"true"),
        FieldValue::Bool(false) => out.extend_from_slice(b"false"),
        FieldValue::Null => out.extend_from_slice(b"null"),
        FieldValue::Object(fields) => render_fields(fields, out)?,
        FieldValue::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                render_value(item, out)?;
            }
            out.push(b']');
        }
    }
    Ok(())
}

/// Render one canonical record object from caller-ordered fields.
///
/// Duplicate keys are refused. Callers pass the module's field-order
/// tables; the normalizer proves the output parses back byte-equal.
pub fn render_canonical(fields: &[(&str, FieldValue)]) -> Result<String, RecordError> {
    let mut out = Vec::new();
    render_fields(fields, &mut out)?;
    String::from_utf8(out).map_err(|_| RecordError::new("record", "invalid text"))
}

/// Nesting cap shared with the durable capture bounds.
const MAX_DEPTH: usize = 64;

/// One parsed JSON value with object order preserved.
#[derive(Debug, Clone, PartialEq, Eq)]
enum JsonValue {
    /// Unescaped text.
    Str(String),
    /// Validated bare integer text.
    Num(String),
    /// Bare boolean.
    Bool(bool),
    /// Bare null.
    Null,
    /// Array items in order.
    Array(Vec<JsonValue>),
    /// Object fields in encounter order; keys are unique.
    Object(Vec<(String, JsonValue)>),
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Parser<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            bytes: text.as_bytes(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8, what: &str) -> Result<(), RecordError> {
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(RecordError::new(what, "unexpected byte"))
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, RecordError> {
        if depth > MAX_DEPTH {
            return Err(RecordError::new("record", "too deep"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth),
            Some(b'[') => self.parse_array(depth),
            Some(b'"') => Ok(JsonValue::Str(self.parse_string()?)),
            Some(byte) if byte == b'-' || byte.is_ascii_digit() => {
                Ok(JsonValue::Num(self.parse_integer()?))
            }
            Some(b't') => self.parse_literal("true", JsonValue::Bool(true)),
            Some(b'f') => self.parse_literal("false", JsonValue::Bool(false)),
            Some(b'n') => self.parse_literal("null", JsonValue::Null),
            _ => Err(RecordError::new("record", "unexpected byte")),
        }
    }

    fn parse_literal(&mut self, word: &str, value: JsonValue) -> Result<JsonValue, RecordError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(RecordError::new("record", "unexpected byte"))
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, RecordError> {
        self.expect(b'{', "record")?;
        let mut fields: Vec<(String, JsonValue)> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(fields));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(RecordError::new("record", "expected key"));
            }
            let key = self.parse_string()?;
            if fields.iter().any(|(seen, _)| *seen == key) {
                return Err(RecordError::new(key, "duplicate key"));
            }
            self.skip_ws();
            self.expect(b':', "record")?;
            let value = self.parse_value(depth + 1)?;
            fields.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonValue::Object(fields));
                }
                _ => return Err(RecordError::new("record", "unexpected byte")),
            }
        }
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, RecordError> {
        self.expect(b'[', "record")?;
        let mut items: Vec<JsonValue> = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth + 1)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => return Err(RecordError::new("record", "unexpected byte")),
            }
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, RecordError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(RecordError::new("string", "bad escape"));
        }
        let mut unit: u32 = 0;
        for offset in 0..4 {
            let digit = self.bytes[self.pos + offset];
            let value = match digit {
                b'0'..=b'9' => u32::from(digit - b'0'),
                b'a'..=b'f' => u32::from(digit - b'a') + 10,
                b'A'..=b'F' => u32::from(digit - b'A') + 10,
                _ => return Err(RecordError::new("string", "bad escape")),
            };
            unit = unit * 16 + value;
        }
        self.pos += 4;
        Ok(unit)
    }

    fn parse_string(&mut self) -> Result<String, RecordError> {
        self.expect(b'"', "string")?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self
                .peek()
                .ok_or_else(|| RecordError::new("string", "unterminated"))?;
            self.pos += 1;
            match byte {
                b'"' => {
                    return String::from_utf8(out)
                        .map_err(|_| RecordError::new("string", "invalid text"));
                }
                b'\\' => {
                    let escape = self
                        .peek()
                        .ok_or_else(|| RecordError::new("string", "unterminated"))?;
                    self.pos += 1;
                    match escape {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(0x0A),
                        b'r' => out.push(0x0D),
                        b't' => out.push(0x09),
                        b'u' => {
                            let unit = self.parse_hex4()?;
                            let point = if (0xD800..0xDC00).contains(&unit) {
                                if self.peek() == Some(b'\\')
                                    && self.bytes.get(self.pos + 1) == Some(&b'u')
                                {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if !(0xDC00..0xE000).contains(&low) {
                                        return Err(RecordError::new("string", "bad escape"));
                                    }
                                    0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00)
                                } else {
                                    return Err(RecordError::new("string", "lone surrogate"));
                                }
                            } else if (0xDC00..0xE000).contains(&unit) {
                                return Err(RecordError::new("string", "lone surrogate"));
                            } else {
                                unit
                            };
                            let glyph = char::from_u32(point)
                                .ok_or_else(|| RecordError::new("string", "bad escape"))?;
                            let mut encoded = [0u8; 4];
                            out.extend_from_slice(glyph.encode_utf8(&mut encoded).as_bytes());
                        }
                        _ => return Err(RecordError::new("string", "bad escape")),
                    }
                }
                0x00..=0x1F => return Err(RecordError::new("string", "raw control")),
                _ => out.push(byte),
            }
        }
    }

    fn parse_integer(&mut self) -> Result<String, RecordError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
        } else if matches!(self.peek(), Some(b'1'..=b'9')) {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        } else {
            return Err(RecordError::new("number", "bad integer"));
        }
        if self.pos == digits || matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err(RecordError::new("number", "non-integer number"));
        }
        let text = &self.bytes[start..self.pos];
        let rendered =
            std::str::from_utf8(text).map_err(|_| RecordError::new("number", "bad integer"))?;
        let number: i64 = rendered
            .parse()
            .map_err(|_| RecordError::new("number", "integer overflow"))?;
        Ok(number.to_string())
    }
}

/// Parse one JSON value and require end of input.
fn parse_value(text: &str) -> Result<JsonValue, RecordError> {
    let mut parser = Parser::new(text);
    let value = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err(RecordError::new("record", "trailing bytes"));
    }
    Ok(value)
}

fn find_field<'v>(fields: &'v [(String, JsonValue)], key: &str) -> Option<&'v JsonValue> {
    fields
        .iter()
        .find(|(seen, _)| seen == key)
        .map(|(_, value)| value)
}

fn check_keys(
    fields: &[(String, JsonValue)],
    order: &[&str],
    required: &[&str],
    what: &str,
) -> Result<(), RecordError> {
    for key in required {
        if find_field(fields, key).is_none() {
            return Err(RecordError::new(what, "missing field"));
        }
    }
    for (key, _) in fields {
        if !order.contains(&key.as_str()) {
            return Err(RecordError::new(key.clone(), "unknown field"));
        }
    }
    Ok(())
}

fn render_scalar(
    key: &str,
    value: &JsonValue,
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    match value {
        JsonValue::Str(text) => {
            if U64_LEAVES.contains(&key) {
                if !is_canonical_u64(text) {
                    return Err(RecordError::new(key, "non-canonical u64"));
                }
            } else if I64_LEAVES.contains(&key) || BOOL_LEAVES.contains(&key) {
                return Err(RecordError::new(key, "unexpected string"));
            }
            quote_into(&mut *out, text);
            Ok(())
        }
        JsonValue::Num(number) => {
            if U64_LEAVES.contains(&key) {
                return Err(RecordError::new(key, "non-canonical u64"));
            }
            if !I64_LEAVES.contains(&key) {
                return Err(RecordError::new(key, "unexpected number"));
            }
            out.extend_bytes(number.as_bytes());
            Ok(())
        }
        JsonValue::Bool(true) => {
            if !BOOL_LEAVES.contains(&key) {
                return Err(RecordError::new(key, "unexpected boolean"));
            }
            out.extend_bytes(b"true");
            Ok(())
        }
        JsonValue::Bool(false) => {
            if !BOOL_LEAVES.contains(&key) {
                return Err(RecordError::new(key, "unexpected boolean"));
            }
            out.extend_bytes(b"false");
            Ok(())
        }
        JsonValue::Null => {
            if NULLABLE_KEYS.contains(&key) {
                out.extend_bytes(b"null");
                Ok(())
            } else {
                Err(RecordError::new(key, "unexpected null"))
            }
        }
        JsonValue::Array(_) | JsonValue::Object(_) => {
            Err(RecordError::new(key, "unexpected composite"))
        }
    }
}

fn render_array(
    key: &str,
    items: &[JsonValue],
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    out.push_byte(b'[');
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push_byte(b',');
        }
        match item {
            JsonValue::Str(text) => quote_into(&mut *out, text),
            _ => return Err(RecordError::new(key, "unexpected array item")),
        }
    }
    out.push_byte(b']');
    Ok(())
}

fn render_shaped_object(
    key: &str,
    value: &JsonValue,
    order: &[&str],
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    let JsonValue::Object(fields) = value else {
        return Err(RecordError::new(key, "expected object"));
    };
    check_keys(fields, order, order, key)?;
    // Nested shaped objects hold scalar leaves only; routing them
    // through the top-level field dispatch would confuse same-named
    // keys such as the interval uncertainty with the object one.
    out.push_byte(b'{');
    let mut first = true;
    for leaf in order {
        let Some(value) = find_field(fields, leaf) else {
            continue;
        };
        if !first {
            out.push_byte(b',');
        }
        first = false;
        quote_into(&mut *out, leaf);
        out.push_byte(b':');
        render_scalar(leaf, value, &mut *out)?;
    }
    out.push_byte(b'}');
    Ok(())
}

/// Counter maps canonicalize by sorted counter name.
fn render_counts(
    key: &str,
    value: &JsonValue,
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    let JsonValue::Object(fields) = value else {
        return Err(RecordError::new(key, "expected object"));
    };
    let mut names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    names.sort_unstable();
    out.push_byte(b'{');
    for (index, name) in names.iter().enumerate() {
        let Some(JsonValue::Str(text)) = find_field(fields, name) else {
            return Err(RecordError::new(key, "counter must be a decimal string"));
        };
        if !is_canonical_u64(text) {
            return Err(RecordError::new(key, "non-canonical u64"));
        }
        if index > 0 {
            out.push_byte(b',');
        }
        quote_into(&mut *out, name);
        out.push_byte(b':');
        quote_into(&mut *out, text);
    }
    out.push_byte(b'}');
    Ok(())
}

fn render_quality(
    key: &str,
    value: &JsonValue,
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    let JsonValue::Object(channels) = value else {
        return Err(RecordError::new(key, "expected object"));
    };
    check_keys(channels, &QUALITY_FIELDS, &QUALITY_FIELDS, key)?;
    out.push_byte(b'{');
    for (index, channel) in QUALITY_FIELDS.iter().enumerate() {
        if index > 0 {
            out.push_byte(b',');
        }
        quote_into(&mut *out, channel);
        out.push_byte(b':');
        let Some(node) = find_field(channels, channel) else {
            return Err(RecordError::new(*channel, "missing channel"));
        };
        render_shaped_object(channel, node, &CHANNEL_FIELDS, &mut *out)?;
    }
    out.push_byte(b'}');
    Ok(())
}

fn render_field(
    key: &str,
    value: &JsonValue,
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    match key {
        "window" => render_shaped_object(key, value, &WINDOW_FIELDS, &mut *out),
        "observed_interval" => {
            render_shaped_object(key, value, &OBSERVED_INTERVAL_FIELDS, &mut *out)
        }
        "quality" => render_quality(key, value, &mut *out),
        "uncertainty" => render_shaped_object(key, value, &UNCERTAINTY_FIELDS, &mut *out),
        "expected_boundary" => render_shaped_object(key, value, &BOUNDARY_FIELDS, &mut *out),
        "source" => render_shaped_object(key, value, &SOURCE_FIELDS, &mut *out),
        "counts" => render_counts(key, value, &mut *out),
        _ => match value {
            JsonValue::Array(items) if STRING_ARRAY_KEYS.contains(&key) => {
                render_array(key, items, &mut *out)
            }
            JsonValue::Array(_) => Err(RecordError::new(key, "unexpected composite")),
            JsonValue::Object(_) => Err(RecordError::new(key, "no canonical order")),
            // Array fields never render as scalars: a bare string
            // is a mistyped record, not a one-element array.
            _ if STRING_ARRAY_KEYS.contains(&key) => Err(RecordError::new(key, "expected array")),
            _ => render_scalar(key, value, out),
        },
    }
}

fn render_ordered(
    fields: &[(String, JsonValue)],
    order: &[&str],
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    out.push_byte(b'{');
    let mut first = true;
    for key in order {
        let Some(value) = find_field(fields, key) else {
            continue;
        };
        if !first {
            out.push_byte(b',');
        }
        first = false;
        quote_into(&mut *out, key);
        out.push_byte(b':');
        render_field(key, value, &mut *out)?;
    }
    out.push_byte(b'}');
    Ok(())
}

fn render_fact_data(data: &JsonValue, out: &mut impl RenderSink) -> Result<(), RecordError> {
    let JsonValue::Object(fields) = data else {
        return Err(RecordError::new("data", "expected object"));
    };
    check_keys(
        fields,
        &EXPOSURE_FACT_FIELDS,
        &EXPOSURE_FACT_REQUIRED,
        "data",
    )?;
    render_ordered(fields, &EXPOSURE_FACT_FIELDS, out)
}

/// Normalize one record to canonical bytes.
///
/// The record shape is detected from its key set: the event envelope
/// or one of the six exposure shapes. Unknown shapes, unknown fields
/// and shapes without a canonical order are refused, never passed
/// through. Normalization is idempotent: normalizing canonical bytes
/// returns them unchanged.
pub fn normalize_record(text: &str) -> Result<String, RecordError> {
    let value = parse_value(text)?;
    let JsonValue::Object(fields) = &value else {
        return Err(RecordError::new("record", "expected object"));
    };
    let mut out = Vec::new();
    normalize_fields(fields, &mut out)?;
    String::from_utf8(out).map_err(|_| RecordError::new("record", "invalid text"))
}

/// Check one parsed record's canonical shape without rendering.
///
/// The seal validates each fact line on its loop parse through
/// this check: same dispatch and errors as
/// [`normalize_record`], no re-parse, no discarded buffer.
fn check_normalized(fields: &[(String, JsonValue)]) -> Result<(), RecordError> {
    normalize_fields(fields, &mut Discard)
}

/// Shared normalize dispatch over parsed fields.
///
/// Detecting the shape from the key set and rendering into the
/// sink keeps the check and render paths one implementation:
/// callers that need bytes pass a buffer, the seal passes a
/// discard.
fn normalize_fields(
    fields: &[(String, JsonValue)],
    out: &mut impl RenderSink,
) -> Result<(), RecordError> {
    let keys: Vec<&str> = fields.iter().map(|(key, _)| key.as_str()).collect();
    let matches = |required: &[&str], full: &[&str]| {
        required.iter().all(|key| keys.contains(key)) && keys.iter().all(|key| full.contains(key))
    };
    if matches(&ENVELOPE_FIELDS, &ENVELOPE_FIELDS) {
        let Some(JsonValue::Str(version)) = find_field(fields, "schema_version") else {
            return Err(RecordError::new("schema_version", "expected string"));
        };
        if version != "0.3.0" {
            return Err(RecordError::new("schema_version", "unsupported version"));
        }
        let Some(JsonValue::Str(kind)) = find_field(fields, "kind") else {
            return Err(RecordError::new("kind", "expected string"));
        };
        if kind != EXPOSURE_FACT_KIND {
            return Err(RecordError::new("kind", "no canonical order"));
        }
        out.push_byte(b'{');
        for (index, key) in ENVELOPE_FIELDS.iter().enumerate() {
            if index > 0 {
                out.push_byte(b',');
            }
            quote_into(&mut *out, key);
            out.push_byte(b':');
            let Some(value) = find_field(fields, key) else {
                return Err(RecordError::new(*key, "missing field"));
            };
            if *key == "data" {
                render_fact_data(value, &mut *out)?;
            } else {
                render_field(key, value, &mut *out)?;
            }
        }
        out.push_byte(b'}');
    } else if matches(&EXPOSURE_FACT_REQUIRED, &EXPOSURE_FACT_FIELDS) {
        check_keys(
            fields,
            &EXPOSURE_FACT_FIELDS,
            &EXPOSURE_FACT_REQUIRED,
            "record",
        )?;
        render_ordered(fields, &EXPOSURE_FACT_FIELDS, &mut *out)?;
    } else if matches(&COVERAGE_SOURCE_FIELDS, &COVERAGE_SOURCE_FIELDS) {
        render_ordered(fields, &COVERAGE_SOURCE_FIELDS, &mut *out)?;
    } else if matches(&EXPOSURE_OBJECT_REQUIRED, &EXPOSURE_OBJECT_FIELDS) {
        check_keys(
            fields,
            &EXPOSURE_OBJECT_FIELDS,
            &EXPOSURE_OBJECT_REQUIRED,
            "record",
        )?;
        render_ordered(fields, &EXPOSURE_OBJECT_FIELDS, &mut *out)?;
    } else if matches(&BASELINE_SAMPLE_FIELDS, &BASELINE_SAMPLE_FIELDS) {
        render_ordered(fields, &BASELINE_SAMPLE_FIELDS, &mut *out)?;
    } else if matches(&POLICY_RESULT_FIELDS, &POLICY_RESULT_FIELDS) {
        render_ordered(fields, &POLICY_RESULT_FIELDS, &mut *out)?;
    } else if matches(&COMPARISON_RESULT_REQUIRED, &COMPARISON_RESULT_FIELDS) {
        check_keys(
            fields,
            &COMPARISON_RESULT_FIELDS,
            &COMPARISON_RESULT_REQUIRED,
            "record",
        )?;
        render_ordered(fields, &COMPARISON_RESULT_FIELDS, &mut *out)?;
    } else {
        return Err(RecordError::new("record", "unknown record shape"));
    }
    Ok(())
}

/// Committed-byte seal over one sealed record stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegritySeal {
    /// Committed stream bytes.
    pub bytes: u64,
    /// Committed line count.
    pub lines: u64,
    /// Committed first sequence; `None` for the empty stream.
    pub first: Option<u64>,
    /// Committed last sequence; `None` for the empty stream.
    pub last: Option<u64>,
    /// Lowercase hex SHA-256 over the literal stream bytes.
    pub digest: String,
    /// Per-kind line counts.
    pub kinds: Vec<(String, u64)>,
}

fn seal_u64(fields: &[(String, JsonValue)], key: &str) -> Result<u64, SealError> {
    let Some(JsonValue::Str(text)) = find_field(fields, key) else {
        return Err(SealError::new(key, "expected decimal string"));
    };
    if !is_canonical_u64(text) {
        return Err(SealError::new(key, "non-canonical u64"));
    }
    text.parse::<u64>()
        .map_err(|_| SealError::new(key, "non-canonical u64"))
}

fn seal_seq(fields: &[(String, JsonValue)], key: &str) -> Result<Option<u64>, SealError> {
    match find_field(fields, key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Str(text)) => {
            if !is_canonical_u64(text) {
                return Err(SealError::new(key, "non-canonical u64"));
            }
            text.parse::<u64>()
                .map(Some)
                .map_err(|_| SealError::new(key, "non-canonical u64"))
        }
        Some(_) => Err(SealError::new(key, "expected decimal string or null")),
    }
}

/// Parse one integrity seal object following the integrity rules.
///
/// The kinds table carries the ten legacy kinds, plus the
/// `exposure_fact` extension key for 0.3.0 streams; anything else is
/// refused. Structural self-consistency is checked; callers still
/// verify the digest over the literal bytes.
pub fn parse_integrity_seal(text: &str) -> Result<IntegritySeal, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(fields) = &value else {
        return Err(SealError::new("integrity", "expected object"));
    };
    for key in INTEGRITY_KEYS {
        if find_field(fields, key).is_none() {
            return Err(SealError::new("integrity", "missing field"));
        }
    }
    for (key, _) in fields {
        if !INTEGRITY_KEYS.contains(&key.as_str()) {
            return Err(SealError::new("integrity", "unknown field"));
        }
    }
    let Some(JsonValue::Str(algorithm)) = find_field(fields, "algorithm") else {
        return Err(SealError::new("algorithm", "expected string"));
    };
    if algorithm != "sha256" {
        return Err(SealError::new("algorithm", "unsupported algorithm"));
    }
    let bytes = seal_u64(fields, "events_bytes")?;
    let lines = seal_u64(fields, "line_count")?;
    let first = seal_seq(fields, "first_seq")?;
    let last = seal_seq(fields, "last_seq")?;
    if first.is_none() != last.is_none() {
        return Err(SealError::new("integrity", "mismatched sequence bounds"));
    }
    let Some(JsonValue::Str(digest)) = find_field(fields, "events_sha256") else {
        return Err(SealError::new("events_sha256", "expected string"));
    };
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(SealError::new("events_sha256", "bad digest"));
    }
    let Some(JsonValue::Object(kinds)) = find_field(fields, "kinds") else {
        return Err(SealError::new("kinds", "expected object"));
    };
    let mut table: Vec<(String, u64)> = Vec::new();
    for name in INTEGRITY_KINDS {
        let Some(found) = find_field(kinds, name) else {
            // Only the exposure-fact extension key may be
            // absent (a fact-free stream keeps the ten-key
            // table); consumers treat a missing entry as
            // zero, like the model parser.
            if name == EXPOSURE_FACT_KIND {
                continue;
            }
            return Err(SealError::new("kinds", "missing kind"));
        };
        let JsonValue::Str(text) = found else {
            return Err(SealError::new("kinds", "expected decimal string"));
        };
        if !is_canonical_u64(text) {
            return Err(SealError::new("kinds", "non-canonical u64"));
        }
        let count = text
            .parse::<u64>()
            .map_err(|_| SealError::new("kinds", "non-canonical u64"))?;
        table.push((name.to_string(), count));
    }
    if kinds.len() != table.len() {
        return Err(SealError::new("kinds", "unknown kind"));
    }
    let mut total: u64 = 0;
    for (_, count) in &table {
        total = total
            .checked_add(*count)
            .ok_or_else(|| SealError::new("kinds", "overflow"))?;
    }
    if total != lines {
        return Err(SealError::new("kinds", "sum differs from line_count"));
    }
    if lines == 0 {
        if first.is_some() || bytes != 0 || digest != EMPTY_SHA256 {
            return Err(SealError::new("integrity", "invalid empty stream"));
        }
    } else if first != Some(0) || last != Some(lines - 1) || bytes < lines {
        return Err(SealError::new(
            "integrity",
            "invalid sequence bounds or byte count",
        ));
    }
    Ok(IntegritySeal {
        bytes,
        lines,
        first,
        last,
        digest: digest.clone(),
        kinds: table,
    })
}

/// One parsed exposure-fact line: identity, clock, interval,
/// envelope timestamp, and profile from a single parse, plus full
/// model validity.
///
/// The whole line normalizes (canonical envelope, field order,
/// scalar types and canonical numerics), its envelope source
/// carries frozen labels, and its data builds an [`ExposureFact`]
/// passing the model validator. Well-typed-but-unknown labels fail
/// exactly like a malformed field. The check runs on the seal
/// loop's own parse: each fact line parses exactly twice per
/// bundle, once here at seal verification and once at typed
/// replay, and never re-parses within either pass.
struct FactLine {
    key: SealedEvidenceKey,
    clock: String,
    interval: (u64, u64),
    ts: Option<u64>,
    profile: Option<String>,
}

fn parse_fact_line(fields: &[(String, JsonValue)]) -> Option<FactLine> {
    if check_normalized(fields).is_err() {
        return None;
    }
    let JsonValue::Str(kind) = find_field(fields, "kind")? else {
        return None;
    };
    if kind != EXPOSURE_FACT_KIND {
        return None;
    }
    if !source_labels_valid(fields) {
        return None;
    }
    let JsonValue::Object(data) = find_field(fields, "data")? else {
        return None;
    };
    let fact = fact_from_data(data)?;
    if fact.validate().is_err() {
        return None;
    }
    let ts = match find_field(fields, "ts_ns") {
        Some(JsonValue::Str(stamp)) if is_canonical_u64(stamp) => stamp.parse::<u64>().ok(),
        _ => None,
    };
    let profile = match find_field(fields, "source") {
        Some(JsonValue::Object(source)) => match find_field(source, "profile_id") {
            Some(JsonValue::Str(profile)) => Some(profile.clone()),
            _ => None,
        },
        _ => None,
    };
    Some(FactLine {
        key: SealedEvidenceKey {
            evidence_id: fact.evidence_id.clone(),
            source_id: fact.source_id.clone(),
            epoch: fact.epoch,
        },
        clock: fact.clock_domain.clone(),
        interval: (fact.observed_start, fact.observed_end),
        ts,
        profile,
    })
}

/// True when the envelope source block keeps its schema shape.
///
/// The hook, backend and profile leaves stay within their schema
/// bounds; the measurement and correlation leaves come from the
/// model's frozen tables, never a copy.
fn source_labels_valid(fields: &[(String, JsonValue)]) -> bool {
    let Some(JsonValue::Object(source)) = find_field(fields, "source") else {
        return false;
    };
    for (leaf, limit) in SOURCE_BOUNDS {
        let Some(JsonValue::Str(text)) = find_field(source, leaf) else {
            return false;
        };
        if !is_sized_text(text, limit) {
            return false;
        }
    }
    let Some(JsonValue::Str(measurement)) = find_field(source, "measurement") else {
        return false;
    };
    let Some(JsonValue::Str(correlation)) = find_field(source, "correlation") else {
        return false;
    };
    is_measurement(measurement) && is_correlation(correlation)
}

/// True for a non-empty string within its schema bound.
///
/// Length counts characters, like the schema's `maxLength`, not bytes.
fn is_sized_text(value: &str, limit: usize) -> bool {
    !value.is_empty() && value.chars().count() <= limit
}

/// True for a canonical u64 decimal string leaf.
fn is_u64_value(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Str(text) if is_canonical_u64(text))
}

/// True for a bounded opaque identifier leaf.
fn is_opaque_value(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Str(text) if is_opaque_id(text))
}

/// True for a bare JSON integer leaf.
///
/// The parser already canonicalizes bare integers to i64 text, so
/// any parsed number qualifies; anything beyond i64 never parses.
fn is_bare_int_value(value: &JsonValue) -> bool {
    matches!(value, JsonValue::Num(_))
}

/// True for a null leaf or one passing the value check.
fn is_null_or(value: &JsonValue, check: fn(&JsonValue) -> bool) -> bool {
    matches!(value, JsonValue::Null) || check(value)
}

/// True when the object carries exactly the required keys.
///
/// Object keys are unique by parse, so required presence plus the
/// length match admits nothing unknown.
fn exact_keys(data: &[(String, JsonValue)], required: &[&str]) -> bool {
    data.len() == required.len() && required.iter().all(|key| find_field(data, key).is_some())
}

/// True when the required keys are present and nothing unknown rides along.
fn shaped_keys(data: &[(String, JsonValue)], required: &[&str], allowed: &[&str]) -> bool {
    required.iter().all(|key| find_field(data, key).is_some())
        && data.iter().all(|(key, _)| allowed.contains(&key.as_str()))
}

/// True when a legacy observer context keeps its schema shape.
///
/// The relation is fixed; cpu, pid, tgid, comm and cgroup_id are
/// optional bounded leaves. Only legacy lines carry one.
fn observer_context_valid(value: &JsonValue) -> bool {
    const LEAVES: [&str; 6] = ["cpu", "pid", "tgid", "comm", "cgroup_id", "relation"];
    let JsonValue::Object(context) = value else {
        return false;
    };
    for (key, _) in context {
        if !LEAVES.contains(&key.as_str()) {
            return false;
        }
    }
    let Some(JsonValue::Str(relation)) = find_field(context, "relation") else {
        return false;
    };
    if relation != "execution_context_only" {
        return false;
    }
    for (leaf, limit) in [
        ("cpu", 1_048_575_i64),
        ("pid", 4_194_304),
        ("tgid", 4_194_304),
    ] {
        if let Some(value) = find_field(context, leaf) {
            let JsonValue::Num(text) = value else {
                return false;
            };
            let Ok(number) = text.parse::<i64>() else {
                return false;
            };
            if !(0..=limit).contains(&number) {
                return false;
            }
        }
    }
    if let Some(value) = find_field(context, "comm") {
        let JsonValue::Str(comm) = value else {
            return false;
        };
        if comm.chars().count() > 64 {
            return false;
        }
    }
    if let Some(value) = find_field(context, "cgroup_id")
        && !is_opaque_value(value)
    {
        return false;
    }
    true
}

fn sealed_str<'v>(data: &'v [(String, JsonValue)], key: &str) -> Option<&'v str> {
    match find_field(data, key) {
        Some(JsonValue::Str(text)) => Some(text.as_str()),
        _ => None,
    }
}

fn sealed_u64(data: &[(String, JsonValue)], key: &str) -> Option<u64> {
    let text = sealed_str(data, key)?;
    if !is_canonical_u64(text) {
        return None;
    }
    text.parse::<u64>().ok()
}

/// One maybe/absent leaf with its typed reason, or `None` when mistyped.
///
/// An absent reason key and an explicit empty reason differ: only
/// the absent key decodes to no reason. An explicit empty string is
/// neither absent nor a typed reason, so it fails the seal rather
/// than decoding as if the key were omitted.
fn sealed_maybe(data: &[(String, JsonValue)], base: &str) -> Option<Maybe<String>> {
    let reason_key = format!("{base}_reason");
    let reason = match find_field(data, reason_key.as_str()) {
        None => String::new(),
        Some(JsonValue::Str(text)) if text.is_empty() => return None,
        Some(JsonValue::Str(text)) => text.clone(),
        Some(_) => return None,
    };
    match find_field(data, base) {
        None => Some(Maybe {
            present: false,
            value: None,
            reason,
        }),
        Some(JsonValue::Str(text)) => Some(Maybe {
            present: true,
            value: Some(text.clone()),
            reason,
        }),
        Some(JsonValue::Null) => Some(Maybe {
            present: true,
            value: None,
            reason,
        }),
        Some(_) => None,
    }
}

fn sealed_interval(data: &[(String, JsonValue)]) -> Option<(u64, u64, u64)> {
    let Some(JsonValue::Object(leaves)) = find_field(data, "observed_interval") else {
        return None;
    };
    Some((
        sealed_u64(leaves, "start")?,
        sealed_u64(leaves, "end")?,
        sealed_u64(leaves, "uncertainty")?,
    ))
}

/// One native result with its typed reason, or `None` when mistyped.
///
/// As with [`sealed_maybe`], an explicit empty reason is neither
/// absent nor typed, so it fails the seal.
fn sealed_native(data: &[(String, JsonValue)]) -> Option<(Option<i64>, String)> {
    let reason = match find_field(data, "native_result_reason") {
        None => String::new(),
        Some(JsonValue::Str(text)) if text.is_empty() => return None,
        Some(JsonValue::Str(text)) => text.clone(),
        Some(_) => return None,
    };
    let value = match find_field(data, "native_result") {
        // Bare integers parsed as i64 already; the re-parse only
        // converts the validated text and fails closed on drift.
        Some(JsonValue::Num(text)) => Some(text.parse::<i64>().ok()?),
        Some(JsonValue::Null) => None,
        _ => return None,
    };
    Some((value, reason))
}

/// One length with the reason for an unknown one, or `None` when mistyped.
fn sealed_length(data: &[(String, JsonValue)]) -> Option<(Option<u64>, String)> {
    let reason = match find_field(data, "length_bytes_reason") {
        None => String::new(),
        Some(JsonValue::Str(text)) if !text.is_empty() => text.clone(),
        Some(_) => return None,
    };
    let value = match find_field(data, "length_bytes") {
        Some(JsonValue::Null) => None,
        _ => Some(sealed_u64(data, "length_bytes")?),
    };
    Some((value, reason))
}

fn sealed_quality(data: &[(String, JsonValue)]) -> Option<Quality> {
    let Some(JsonValue::Object(channels)) = find_field(data, "quality") else {
        return None;
    };
    let mut built: Vec<ChannelQuality> = Vec::with_capacity(5);
    for channel in CHANNELS {
        let node = find_field(channels, channel)?;
        let JsonValue::Object(leaves) = node else {
            return None;
        };
        let Some(JsonValue::Str(status)) = find_field(leaves, "status") else {
            return None;
        };
        let loss = match find_field(leaves, "loss_count") {
            Some(JsonValue::Null) => None,
            Some(JsonValue::Str(text)) if is_canonical_u64(text) => Some(text.parse::<u64>().ok()?),
            _ => return None,
        };
        built.push(ChannelQuality {
            status: status.clone(),
            loss,
        });
    }
    built.try_into().ok()
}

/// Build one [`ExposureFact`] from sealed line data.
///
/// Returns `None` for any shape the normalizer passed but the model
/// cannot take; callers fail closed rather than guessing a value.
fn fact_from_data(data: &[(String, JsonValue)]) -> Option<ExposureFact> {
    let (observed_start, observed_end, observed_uncertainty) = sealed_interval(data)?;
    let (native_result, native_result_reason) = sealed_native(data)?;
    let (length_bytes, length_bytes_reason) = sealed_length(data)?;
    Some(ExposureFact {
        evidence_id: sealed_str(data, "evidence_id")?.to_string(),
        source_id: sealed_str(data, "source_id")?.to_string(),
        epoch: sealed_u64(data, "epoch")?,
        operation_id: sealed_str(data, "operation_id")?.to_string(),
        parent_operation_id: sealed_maybe(data, "parent_operation_id")?,
        kind: sealed_str(data, "kind")?.to_string(),
        direction: sealed_str(data, "direction")?.to_string(),
        object_token: sealed_maybe(data, "object_token")?,
        generation: sealed_u64(data, "generation")?,
        offset: sealed_u64(data, "offset")?,
        length_bytes,
        length_bytes_reason,
        native_result,
        native_result_reason,
        caller_class: sealed_str(data, "caller_class")?.to_string(),
        peer_class: sealed_str(data, "peer_class")?.to_string(),
        clock_domain: sealed_str(data, "clock_domain")?.to_string(),
        observed_start,
        observed_end,
        observed_uncertainty,
        semantics: sealed_str(data, "semantics")?.to_string(),
        quality: sealed_quality(data)?,
    })
}

/// True when one event envelope keeps its canonical shape.
///
/// The seven envelope keys are present with nothing unknown, except
/// that a legacy line may carry a validated observer context; the
/// version is the session's contract, the timestamp is a canonical
/// u64, and the source carries its five string leaves within their
/// bounds with frozen labels. Sequence and session checks stay with
/// the seal loop, as with facts; the caller owns kind membership.
fn event_envelope_valid(fields: &[(String, JsonValue)], contract: SealContract) -> bool {
    match contract {
        SealContract::Exposure => {
            if fields.len() != ENVELOPE_FIELDS.len() {
                return false;
            }
            for key in ENVELOPE_FIELDS {
                if find_field(fields, key).is_none() {
                    return false;
                }
            }
            let Some(JsonValue::Str(version)) = find_field(fields, "schema_version") else {
                return false;
            };
            if version != EXPOSURE_LINE_VERSION {
                return false;
            }
        }
        SealContract::Legacy => {
            let Some(JsonValue::Str(version)) = find_field(fields, "schema_version") else {
                return false;
            };
            if !LEGACY_LINE_VERSIONS.contains(&version.as_str()) {
                return false;
            }
            for key in ENVELOPE_FIELDS {
                if find_field(fields, key).is_none() {
                    return false;
                }
            }
            for (key, _) in fields {
                if key != "observer_context" && !ENVELOPE_FIELDS.contains(&key.as_str()) {
                    return false;
                }
            }
            if let Some(context) = find_field(fields, "observer_context")
                && !observer_context_valid(context)
            {
                return false;
            }
        }
    }
    if !matches!(find_field(fields, "session_id"), Some(JsonValue::Str(_))) {
        return false;
    }
    let Some(JsonValue::Str(ts_ns)) = find_field(fields, "ts_ns") else {
        return false;
    };
    if !is_canonical_u64(ts_ns) {
        return false;
    }
    if !matches!(find_field(fields, "kind"), Some(JsonValue::Str(_))) {
        return false;
    }
    let Some(JsonValue::Object(source)) = find_field(fields, "source") else {
        return false;
    };
    if source.len() != SOURCE_FIELDS.len() {
        return false;
    }
    for key in SOURCE_FIELDS {
        if !matches!(find_field(source, key), Some(JsonValue::Str(_))) {
            return false;
        }
    }
    source_labels_valid(fields)
}

/// True when a bounce-attempt payload keeps its schema shape.
///
/// The payload carries exactly the four schema leaves: two opaque
/// identifiers, a canonical byte count, and a bare flag. The device
/// must also belong to the session catalog, mirroring the capture
/// reader's membership refusal: shape alone never vouches a device.
fn bounce_payload_valid(data: &[(String, JsonValue)], devices: &HashSet<String>) -> bool {
    if data.len() != 4 {
        return false;
    }
    let Some(JsonValue::Str(device)) = find_field(data, "device_id") else {
        return false;
    };
    let Some(JsonValue::Str(bytes)) = find_field(data, "requested_bytes") else {
        return false;
    };
    if !matches!(find_field(data, "forced"), Some(JsonValue::Bool(_))) {
        return false;
    }
    let Some(JsonValue::Str(operation)) = find_field(data, "operation_id") else {
        return false;
    };
    is_opaque_id(device)
        && devices.contains(device)
        && is_canonical_u64(bytes)
        && is_opaque_id(operation)
}

/// True when a map-result payload keeps its schema shape.
fn map_result_valid(data: &[(String, JsonValue)], line_version: &str) -> bool {
    const REQUIRED: [&str; 7] = [
        "operation_id",
        "success",
        "mapping_id",
        "return_code",
        "mapped_bytes",
        "wire_generation",
        "wire_identity",
    ];
    let reason = find_field(data, "mapped_bytes_reason");
    let shaped = match reason {
        None => exact_keys(data, &REQUIRED),
        // Only an exposure line may leave the size of a success unknown.
        Some(_) => {
            line_version == EXPOSURE_LINE_VERSION
                && data.len() == REQUIRED.len() + 1
                && REQUIRED.iter().all(|key| find_field(data, key).is_some())
        }
    };
    if !shaped || !reason.is_none_or(is_opaque_value) {
        return false;
    }
    let Some(operation) = find_field(data, "operation_id") else {
        return false;
    };
    if !is_opaque_value(operation) {
        return false;
    }
    let success = match find_field(data, "success") {
        Some(JsonValue::Bool(flag)) => *flag,
        _ => return false,
    };
    let Some(mapping) = find_field(data, "mapping_id") else {
        return false;
    };
    if !is_null_or(mapping, is_opaque_value) {
        return false;
    }
    let Some(native) = find_field(data, "return_code") else {
        return false;
    };
    if !is_null_or(native, is_bare_int_value) {
        return false;
    }
    let Some(mapped) = find_field(data, "mapped_bytes") else {
        return false;
    };
    if !is_null_or(mapped, is_u64_value) {
        return false;
    }
    let Some(generation) = find_field(data, "wire_generation") else {
        return false;
    };
    if !is_null_or(generation, is_u64_value) {
        return false;
    }
    let Some(identity) = find_field(data, "wire_identity") else {
        return false;
    };
    if !matches!(identity, JsonValue::Null)
        && !matches!(identity, JsonValue::Str(text) if text == "known" || text == "unassigned")
    {
        return false;
    }
    let unassigned = matches!(identity, JsonValue::Str(text) if text == "unassigned");
    // A success carries its size, or a reason in its place.
    let sized = is_u64_value(mapped) == reason.is_none();
    if success && !unassigned && (!is_opaque_value(mapping) || !sized) {
        return false;
    }
    if success && unassigned && (!matches!(mapping, JsonValue::Null) || !sized) {
        return false;
    }
    if !success
        && (!matches!(mapping, JsonValue::Null)
            || reason.is_some()
            || !matches!(mapped, JsonValue::Null)
            || !matches!(identity, JsonValue::Null))
    {
        return false;
    }
    if matches!(generation, JsonValue::Null) && !matches!(identity, JsonValue::Null) {
        return false;
    }
    if matches!(identity, JsonValue::Null)
        && !matches!(generation, JsonValue::Null)
        && (success || !matches!(generation, JsonValue::Str(text) if text == "0"))
    {
        return false;
    }
    true
}

/// True when an unmap payload keeps its schema shape.
fn unmap_valid(data: &[(String, JsonValue)]) -> bool {
    const REQUIRED: [&str; 3] = ["mapping_id", "wire_generation", "wire_identity"];
    if !exact_keys(data, &REQUIRED) {
        return false;
    }
    let Some(mapping) = find_field(data, "mapping_id") else {
        return false;
    };
    if !is_null_or(mapping, is_opaque_value) {
        return false;
    }
    let Some(generation) = find_field(data, "wire_generation") else {
        return false;
    };
    if !is_null_or(generation, is_u64_value) {
        return false;
    }
    let Some(identity) = find_field(data, "wire_identity") else {
        return false;
    };
    if !matches!(identity, JsonValue::Null)
        && !matches!(identity, JsonValue::Str(text) if text == "known" || text == "miss")
    {
        return false;
    }
    if matches!(generation, JsonValue::Null) && !matches!(identity, JsonValue::Null) {
        return false;
    }
    if matches!(identity, JsonValue::Null) && !matches!(generation, JsonValue::Null) {
        return false;
    }
    if matches!(mapping, JsonValue::Null)
        && !matches!(identity, JsonValue::Str(text) if text == "miss")
    {
        return false;
    }
    true
}

/// True when a copy payload keeps its schema shape.
///
/// Copies require observed measurement. The pool-private and
/// offset flags exist from line version 0.1.2 on; a 0.1.1 copy
/// carrying them refuses.
fn copy_valid(
    data: &[(String, JsonValue)],
    source: &[(String, JsonValue)],
    line_version: &str,
) -> bool {
    const BASE: [&str; 4] = ["operation_id", "mapping_id", "direction", "bytes"];
    const EXTENDED: [&str; 6] = [
        "operation_id",
        "mapping_id",
        "direction",
        "bytes",
        "pool_private",
        "offset_past_allocation",
    ];
    let allowed: &[&str] = if line_version == "0.1.1" {
        &BASE
    } else {
        &EXTENDED
    };
    if !shaped_keys(data, &BASE, allowed) {
        return false;
    }
    if !matches!(find_field(source, "measurement"), Some(JsonValue::Str(text)) if text == "observed")
    {
        return false;
    }
    let Some(operation) = find_field(data, "operation_id") else {
        return false;
    };
    if !is_opaque_value(operation) {
        return false;
    }
    let Some(mapping) = find_field(data, "mapping_id") else {
        return false;
    };
    if !is_null_or(mapping, is_opaque_value) {
        return false;
    }
    let Some(direction) = find_field(data, "direction") else {
        return false;
    };
    if !matches!(direction, JsonValue::Str(text) if text == "original_to_bounce" || text == "bounce_to_original")
    {
        return false;
    }
    let Some(bytes) = find_field(data, "bytes") else {
        return false;
    };
    if !is_u64_value(bytes) {
        return false;
    }
    for flag in ["pool_private", "offset_past_allocation"] {
        if let Some(value) = find_field(data, flag)
            && !matches!(value, JsonValue::Bool(true))
        {
            return false;
        }
    }
    true
}

/// True when a sync-request payload keeps its schema shape.
fn sync_request_valid(data: &[(String, JsonValue)]) -> bool {
    const REQUIRED: [&str; 5] = [
        "operation_id",
        "mapping_id",
        "offset_known",
        "offset",
        "length",
    ];
    if !exact_keys(data, &REQUIRED) {
        return false;
    }
    let Some(operation) = find_field(data, "operation_id") else {
        return false;
    };
    if !is_opaque_value(operation) {
        return false;
    }
    let Some(mapping) = find_field(data, "mapping_id") else {
        return false;
    };
    if !is_null_or(mapping, is_opaque_value) {
        return false;
    }
    let known = match find_field(data, "offset_known") {
        Some(JsonValue::Bool(flag)) => *flag,
        _ => return false,
    };
    let Some(offset) = find_field(data, "offset") else {
        return false;
    };
    if !is_null_or(offset, is_u64_value) {
        return false;
    }
    let Some(length) = find_field(data, "length") else {
        return false;
    };
    if !is_u64_value(length) {
        return false;
    }
    if known && !is_u64_value(offset) {
        return false;
    }
    if !known && !matches!(offset, JsonValue::Null) {
        return false;
    }
    true
}

/// True when a transition-result payload keeps its schema shape.
fn transition_result_valid(data: &[(String, JsonValue)]) -> bool {
    const REQUIRED: [&str; 6] = [
        "region_id",
        "requested_state",
        "success",
        "return_code",
        "offset",
        "length",
    ];
    const ALLOWED: [&str; 9] = [
        "region_id",
        "requested_state",
        "success",
        "return_code",
        "offset",
        "length",
        "address_space",
        "resolution",
        "generation",
    ];
    if !shaped_keys(data, &REQUIRED, &ALLOWED) {
        return false;
    }
    let Some(region) = find_field(data, "region_id") else {
        return false;
    };
    if !is_opaque_value(region) {
        return false;
    }
    let Some(state) = find_field(data, "requested_state") else {
        return false;
    };
    if !matches!(state, JsonValue::Str(text) if text == "shared" || text == "private") {
        return false;
    }
    if !matches!(find_field(data, "success"), Some(JsonValue::Bool(_))) {
        return false;
    }
    let Some(native) = find_field(data, "return_code") else {
        return false;
    };
    if !is_null_or(native, is_bare_int_value) {
        return false;
    }
    let Some(offset) = find_field(data, "offset") else {
        return false;
    };
    if !is_u64_value(offset) {
        return false;
    }
    let Some(length) = find_field(data, "length") else {
        return false;
    };
    if !is_u64_value(length) {
        return false;
    }
    if let Some(space) = find_field(data, "address_space")
        && !matches!(space, JsonValue::Str(text)
            if text == "guest_physical"
                || text == "kernel_virtual"
                || text == "iova"
                || text == "identity_only")
    {
        return false;
    }
    if let Some(resolution) = find_field(data, "resolution")
        && !matches!(resolution, JsonValue::Str(text) if text == "resolved" || text == "unresolved")
    {
        return false;
    }
    if let Some(value) = find_field(data, "generation") {
        let JsonValue::Num(text) = value else {
            return false;
        };
        let Ok(number) = text.parse::<i64>() else {
            return false;
        };
        if number < 1 {
            return false;
        }
    }
    true
}

/// True when a pool-sample payload keeps its schema shape.
fn pool_sample_valid(data: &[(String, JsonValue)]) -> bool {
    const REQUIRED: [&str; 4] = ["pool_id", "used_bytes", "capacity_bytes", "unit"];
    const ALLOWED: [&str; 8] = [
        "pool_id",
        "used_bytes",
        "capacity_bytes",
        "unit",
        "allocator",
        "unit_bytes",
        "hiwater_bytes",
        "reason",
    ];
    if !shaped_keys(data, &REQUIRED, &ALLOWED) {
        return false;
    }
    let Some(pool) = find_field(data, "pool_id") else {
        return false;
    };
    if !is_opaque_value(pool) {
        return false;
    }
    for leaf in ["used_bytes", "capacity_bytes"] {
        let Some(value) = find_field(data, leaf) else {
            return false;
        };
        if !is_null_or(value, is_u64_value) {
            return false;
        }
    }
    let Some(unit) = find_field(data, "unit") else {
        return false;
    };
    if !matches!(unit, JsonValue::Str(text) if text == "bytes" || text == "unknown") {
        return false;
    }
    if let Some(allocator) = find_field(data, "allocator")
        && !is_opaque_value(allocator)
    {
        return false;
    }
    if let Some(unit_bytes) = find_field(data, "unit_bytes")
        && !is_u64_value(unit_bytes)
    {
        return false;
    }
    if let Some(hiwater) = find_field(data, "hiwater_bytes")
        && !is_null_or(hiwater, is_u64_value)
    {
        return false;
    }
    if let Some(reason) = find_field(data, "reason")
        && !matches!(reason, JsonValue::Str(text)
            if text == "denied" || text == "absent" || text == "unparseable")
    {
        return false;
    }
    true
}

/// True when a gap payload keeps its schema shape.
fn gap_valid(data: &[(String, JsonValue)]) -> bool {
    const REQUIRED: [&str; 5] = [
        "channel",
        "lost_count",
        "reason",
        "window_start_ns",
        "window_end_ns",
    ];
    if !exact_keys(data, &REQUIRED) {
        return false;
    }
    let Some(channel) = find_field(data, "channel") else {
        return false;
    };
    if !matches!(channel, JsonValue::Str(text)
        if text == "detail"
            || text == "aggregate"
            || text == "correlation"
            || text == "baseline"
            || text == "terminal")
    {
        return false;
    }
    let Some(lost) = find_field(data, "lost_count") else {
        return false;
    };
    if !is_null_or(lost, is_u64_value) {
        return false;
    }
    let Some(reason) = find_field(data, "reason") else {
        return false;
    };
    if !matches!(reason, JsonValue::Str(text) if is_sized_text(text, 512)) {
        return false;
    }
    let Some(start) = find_field(data, "window_start_ns") else {
        return false;
    };
    if !is_u64_value(start) {
        return false;
    }
    let Some(end) = find_field(data, "window_end_ns") else {
        return false;
    };
    is_u64_value(end)
}

/// True when a counter-snapshot payload keeps its schema shape.
///
/// A scoped device must also belong to the session catalog,
/// mirroring the capture reader; an unscoped (absent or null)
/// device needs no membership.
fn counter_snapshot_valid(data: &[(String, JsonValue)], devices: &HashSet<String>) -> bool {
    const REQUIRED: [&str; 5] = ["counter_id", "epoch", "scope", "value", "unit"];
    if !exact_keys(data, &REQUIRED) {
        return false;
    }
    let Some(counter) = find_field(data, "counter_id") else {
        return false;
    };
    if !matches!(counter, JsonValue::Str(text) if is_sized_text(text, 128)) {
        return false;
    }
    let Some(epoch) = find_field(data, "epoch") else {
        return false;
    };
    if !is_u64_value(epoch) {
        return false;
    }
    let Some(scope_value) = find_field(data, "scope") else {
        return false;
    };
    let JsonValue::Object(scope) = scope_value else {
        return false;
    };
    if !shaped_keys(scope, &["profile_id"], &["device_id", "profile_id"]) {
        return false;
    }
    if let Some(device) = find_field(scope, "device_id")
        && !is_null_or(device, is_opaque_value)
    {
        return false;
    }
    if let Some(JsonValue::Str(device)) = find_field(scope, "device_id")
        && !devices.contains(device)
    {
        return false;
    }
    let Some(profile) = find_field(scope, "profile_id") else {
        return false;
    };
    if !matches!(profile, JsonValue::Str(text) if is_sized_text(text, 128)) {
        return false;
    }
    let Some(value) = find_field(data, "value") else {
        return false;
    };
    if !is_u64_value(value) {
        return false;
    }
    let Some(unit) = find_field(data, "unit") else {
        return false;
    };
    matches!(unit, JsonValue::Str(text) if is_sized_text(text, 32))
}

/// True when a legacy payload keeps its per-kind schema shape.
///
/// Every legacy kind carries exactly its schema leaves; a copy
/// additionally requires observed measurement, and its two toggle
/// flags exist from line version 0.1.2 on. Mirrors the event
/// schemas and the oracle.
fn legacy_payload_valid(
    kind: &str,
    data: &[(String, JsonValue)],
    source: &[(String, JsonValue)],
    line_version: &str,
    devices: &HashSet<String>,
) -> bool {
    match kind {
        "marker" => {
            if !exact_keys(data, &["text"]) {
                return false;
            }
            let Some(JsonValue::Str(annotation)) = find_field(data, "text") else {
                return false;
            };
            is_sized_text(annotation, 256)
        }
        "bounce_attempt" => bounce_payload_valid(data, devices),
        "map_result" => map_result_valid(data, line_version),
        "unmap" => unmap_valid(data),
        "copy" => copy_valid(data, source, line_version),
        "sync_request" => sync_request_valid(data),
        "transition_result" => transition_result_valid(data),
        "pool_sample" => pool_sample_valid(data),
        "gap" => gap_valid(data),
        "counter_snapshot" => counter_snapshot_valid(data, devices),
        _ => false,
    }
}

/// True when a non-fact line keeps its envelope payload shape.
///
/// Every event line carries the canonical envelope under the
/// session's contract, so a dropped timestamp, a foreign version,
/// or an unfrozen source label fails the seal rather than
/// verifying. Every line carries an object `data` payload keeping
/// its per-kind schema shape, mirroring the event schemas; a copy
/// additionally requires observed measurement. Device-carrying
/// payloads (bounce attempts, scoped counters) must name catalog
/// devices.
fn non_fact_shape_valid(
    kind: &str,
    fields: &[(String, JsonValue)],
    contract: SealContract,
    devices: &HashSet<String>,
) -> bool {
    if !event_envelope_valid(fields, contract) {
        return false;
    }
    let Some(JsonValue::Object(data)) = find_field(fields, "data") else {
        return false;
    };
    let Some(JsonValue::Object(source)) = find_field(fields, "source") else {
        return false;
    };
    let Some(JsonValue::Str(version)) = find_field(fields, "schema_version") else {
        return false;
    };
    legacy_payload_valid(kind, data, source, version, devices)
}

/// Seal verification outcome over a snapshot's literal bytes.
///
/// Reports arise only from shared seal verification: fields are
/// private with read-only getters, so no caller can forge a
/// verified report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealReport {
    /// True only when the committed seal matches the literal bytes
    /// and the sealed evidence holds containment.
    verified: bool,
    /// True only when a version-3 metadata commitment recomputes
    /// over the parsed session. Event-sealed-only snapshots
    /// (journal-only, or without a commitment)
    /// replay for reading and presence but never prove
    /// window-wide absence.
    commitment_verified: bool,
    /// Committed stream bytes; zero when unsealed.
    bytes: u64,
    /// Committed line count; zero when unsealed.
    lines: u64,
}

impl SealReport {
    /// True only when the committed seal matches the literal bytes.
    pub fn verified(&self) -> bool {
        self.verified
    }

    /// True only when a version-3 metadata commitment recomputes
    /// over the parsed session.
    pub fn commitment_verified(&self) -> bool {
        self.commitment_verified
    }

    /// Committed stream bytes; zero when unsealed.
    pub fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Committed line count; zero when unsealed.
    pub fn lines(&self) -> u64 {
        self.lines
    }
}

/// Identity of one parsed snapshot line: the seal loop parses
/// each line once and derives identity, session, timestamp, and
/// payload views from that single parse.
fn line_identity(fields: &[(String, JsonValue)]) -> Option<(String, Option<u64>)> {
    let JsonValue::Str(kind) = find_field(fields, "kind")? else {
        return None;
    };
    if !(integrity_kind_index(kind.as_str()).is_some() || kind == EXPOSURE_FACT_KIND) {
        return None;
    }
    let seq = match find_field(fields, "seq") {
        Some(JsonValue::Str(text)) if is_canonical_u64(text) => text.parse::<u64>().ok(),
        _ => None,
    };
    Some((kind.clone(), seq))
}

/// Session handle carried by one parsed snapshot line, when well-formed.
fn line_session(fields: &[(String, JsonValue)]) -> Option<String> {
    match find_field(fields, "session_id") {
        Some(JsonValue::Str(id)) => Some(id.clone()),
        _ => None,
    }
}

/// One source's coverage claims, indexed for binding: every
/// claimed profile for profile-only fallback, plus merged
/// disjoint spans per profile for timed binding.
///
/// Rows with a missing, malformed, or reversed window claim
/// their profile but bind no timestamp. Row validity itself
/// stays with the usability reader; the seal only binds lines
/// to claims. Spans merge once per snapshot so per-fact
/// binding binary-searches instead of rescanning rows.
struct SourceClaims {
    profiles: HashSet<String>,
    spans: HashMap<String, Vec<(u64, u64)>>,
}

/// True when sorted disjoint spans cover one instant.
fn span_hits(spans: &[(u64, u64)], ts: u64) -> bool {
    let idx = spans.partition_point(|(from, _)| *from <= ts);
    idx > 0 && ts < spans[idx - 1].1
}

/// Coverage claims indexed once per snapshot: each source maps to
/// its pre-split claims.
///
/// Only rows with a string profile index; sources with no rows
/// at all stay unindexed and their lines skip binding.
fn coverage_index(session: &[(String, JsonValue)]) -> HashMap<String, SourceClaims> {
    let mut index: HashMap<String, SourceClaims> = HashMap::new();
    let Some(JsonValue::Object(exposure)) = find_field(session, "exposure") else {
        return index;
    };
    let Some(JsonValue::Array(entries)) = find_field(exposure, "sources") else {
        return index;
    };
    for entry in entries {
        let JsonValue::Object(fields) = entry else {
            continue;
        };
        let (Some(JsonValue::Str(source)), Some(JsonValue::Str(profile))) = (
            find_field(fields, "source_id"),
            find_field(fields, "profile_id"),
        ) else {
            continue;
        };
        let window = match find_field(fields, "window") {
            Some(JsonValue::Object(window)) => {
                match (find_field(window, "start_ns"), find_field(window, "end_ns")) {
                    (Some(JsonValue::Str(start)), Some(JsonValue::Str(end)))
                        if is_canonical_u64(start) && is_canonical_u64(end) =>
                    {
                        match (start.parse::<u64>(), end.parse::<u64>()) {
                            (Ok(from), Ok(to)) if from <= to => Some((from, to)),
                            _ => None,
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        let claims = index.entry(source.clone()).or_insert_with(|| SourceClaims {
            profiles: HashSet::new(),
            spans: HashMap::new(),
        });
        claims.profiles.insert(profile.clone());
        if let Some((from, to)) = window {
            claims
                .spans
                .entry(profile.clone())
                .or_default()
                .push((from, to));
        }
    }
    for claims in index.values_mut() {
        for spans in claims.spans.values_mut() {
            spans.sort();
            let mut merged: Vec<(u64, u64)> = Vec::with_capacity(spans.len());
            for (from, to) in spans.drain(..) {
                match merged.last_mut() {
                    Some(last) if from <= last.1 => {
                        last.1 = last.1.max(to);
                    }
                    _ => merged.push((from, to)),
                }
            }
            *spans = merged;
        }
    }
    index
}

/// Device ids the session catalog vouches, mirroring the capture
/// reader's membership set: bounce attempts and scoped counters
/// naming anything else refuse.
fn session_devices(session: &[(String, JsonValue)]) -> HashSet<String> {
    let mut devices = HashSet::new();
    let Some(JsonValue::Object(catalog)) = find_field(session, "device_catalog") else {
        return devices;
    };
    let Some(JsonValue::Array(entries)) = find_field(catalog, "devices") else {
        return devices;
    };
    for entry in entries {
        let JsonValue::Object(fields) = entry else {
            continue;
        };
        if let Some(JsonValue::Str(id)) = find_field(fields, "device_id") {
            devices.insert(id.clone());
        }
    }
    devices
}

/// Event timestamp carried by one parsed snapshot line, when well-formed.
fn line_ts(fields: &[(String, JsonValue)]) -> Option<u64> {
    match find_field(fields, "ts_ns") {
        Some(JsonValue::Str(text)) if is_canonical_u64(text) => text.parse::<u64>().ok(),
        _ => None,
    }
}

/// Capture window bounds from the snapshot session, when well-formed.
fn session_window(session: &[(String, JsonValue)]) -> Option<(u64, u64, Option<u64>)> {
    let JsonValue::Object(capture) = find_field(session, "capture")? else {
        return None;
    };
    let JsonValue::Object(window) = find_field(capture, "window")? else {
        return None;
    };
    let (Some(JsonValue::Str(start)), Some(JsonValue::Str(end))) =
        (find_field(window, "start_ns"), find_field(window, "end_ns"))
    else {
        return None;
    };
    if !is_canonical_u64(start) || !is_canonical_u64(end) {
        return None;
    }
    let (Ok(start), Ok(end)) = (start.parse::<u64>(), end.parse::<u64>()) else {
        return None;
    };
    // An empty window is model-valid; without a baseline cut it
    // matches no event, with one it still admits counters from
    // the cut. Only a reversed window is incoherent.
    if start > end {
        return None;
    }
    let baseline = match find_field(window, "baseline_start_ns") {
        None => None,
        Some(JsonValue::Str(text)) if is_canonical_u64(text) => Some(text.parse::<u64>().ok()?),
        _ => return None,
    };
    // The baseline cut never postdates window start (model
    // coherence rule); a spliced later cut fails closed.
    if baseline.is_some_and(|cut| cut > start) {
        return None;
    }
    Some((start, end, baseline))
}

/// One coverage identity for the duplicate-source gate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CoverageKey {
    /// Catalog source entry.
    source: Option<String>,
    /// Observed subject.
    subject: Option<String>,
    /// Collection phase.
    phase: Option<String>,
    /// Window start in nanoseconds.
    window_start: Option<String>,
    /// Window end in nanoseconds.
    window_end: Option<String>,
}

/// Read one coverage entry's (source, subject, phase, window) identity.
///
/// Missing or mistyped leaves decode as `None`, so two entries that
/// both omit a leaf still collide: an unkeyed entry never slips
/// past the gate by being malformed.
fn coverage_key(entry: &JsonValue) -> Option<CoverageKey> {
    let JsonValue::Object(fields) = entry else {
        return None;
    };
    let leaf = |key: &str| match find_field(fields, key) {
        Some(JsonValue::Str(text)) => Some(text.clone()),
        _ => None,
    };
    let (window_start, window_end) = match find_field(fields, "window") {
        Some(JsonValue::Object(window)) => (
            match find_field(window, "start_ns") {
                Some(JsonValue::Str(text)) => Some(text.clone()),
                _ => None,
            },
            match find_field(window, "end_ns") {
                Some(JsonValue::Str(text)) => Some(text.clone()),
                _ => None,
            },
        ),
        _ => (None, None),
    };
    Some(CoverageKey {
        source: leaf("source_id"),
        subject: leaf("subject_id"),
        phase: leaf("phase"),
        window_start,
        window_end,
    })
}

/// True when the session repeats one coverage identity.
///
/// Sessions without an exposure sources array carry no coverage
/// and keep verifying; only a repeated (source, subject, phase,
/// window) refuses, deterministically on every ordering, so
/// conflicting availability never resolves by position.
fn duplicate_coverage(session: &[(String, JsonValue)]) -> bool {
    let Some(JsonValue::Object(exposure)) = find_field(session, "exposure") else {
        return false;
    };
    let Some(JsonValue::Array(sources)) = find_field(exposure, "sources") else {
        return false;
    };
    let mut seen: HashSet<CoverageKey> = HashSet::with_capacity(sources.len());
    for entry in sources {
        let Some(key) = coverage_key(entry) else {
            continue;
        };
        if !seen.insert(key) {
            return true;
        }
    }
    false
}

/// Splice a capture's shipping files into snapshot bytes.
///
/// The session text embeds verbatim; each event line embeds as
/// a JSON string carrying its literal line bytes, terminator
/// included, with no line-ending normalization, so the joined
/// strings reproduce the literal stream the seal digests. A
/// trailing fragment without a terminator rides as-is for the
/// seal to refuse as malformed framing. The seal judges every
/// shape; this constructor judges none.
pub fn snapshot_json(session_text: &str, events_text: &str) -> String {
    fn escape(line: &str, out: &mut String) {
        for ch in line.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                c if (c as u32) < 0x20 => {
                    out.push_str(&format!("\\u{:04x}", c as u32));
                }
                c => out.push(c),
            }
        }
    }
    let mut lines = String::new();
    let mut first = true;
    for chunk in events_text.split_inclusive('\n') {
        if !first {
            lines.push(',');
        }
        first = false;
        lines.push('"');
        escape(chunk, &mut lines);
        lines.push('"');
    }
    format!("{{\"session\": {session_text}, \"event_lines\": [{lines}]}}")
}

/// Verify one sealed snapshot: a session object plus its literal lines.
///
/// The snapshot carries `session` with `capture.integrity` and
/// `event_lines` holding the literal line bytes as JSON strings.
/// The session version selects the exposure or legacy line
/// contract; an unknown contract verifies false. Coverage entries
/// repeat no (source, subject, phase, window) identity: a repeated
/// identity verifies false on every ordering, so conflicting
/// availability never resolves by position. Every line ends
/// in a newline, carries its position as its sequence number, and
/// belongs to the snapshot's own session; one entry holds exactly
/// one physical line under the reader's 64 KiB bound. Malformed
/// snapshot framing is an error; a well-formed snapshot whose
/// bytes, counts or kind census differ from the commitment, whose
/// lines stray from the session or their contract, whose fact data
/// fails model validation, whose non-fact payloads lose their
/// shape or name unlisted devices, or whose fact identities break
/// containment, verifies false. Containment binds window-frame
/// fact intervals inside the half-open capture window and each
/// fact line to a coverage row with its source and profile over
/// its timestamp; facts on other clock domains skip the window
/// comparison as incommensurable. Stream relations beyond these
/// bindings (mapping pairing, operation uniqueness, copy/sync
/// references) stay with the capture reader, not the seal. An
/// absent integrity object verifies false, while a present
/// non-object or an unknown integrity field is an error: no
/// unsealed sidecar can supply policy evidence.
pub fn verify_sealed_snapshot(text: &str) -> Result<SealReport, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    let Some(JsonValue::Object(session)) = find_field(top, "session") else {
        return Err(SealError::new("session", "expected object"));
    };
    let expected_session = snapshot_session_id(session)?;
    let Some(JsonValue::Array(lines)) = find_field(top, "event_lines") else {
        return Err(SealError::new("event_lines", "expected array"));
    };
    let lines = lines.iter().map(|line| match line {
        JsonValue::Str(text) => Ok(text.as_str()),
        _ => Err(SealError::new("event_lines", "expected string lines")),
    });
    verify_session_lines(
        session,
        expected_session,
        SnapshotLines(lines, std::marker::PhantomData),
    )
}

/// A literal event source can lend the current line until the next call.
/// This lets both JSON snapshot strings and an offline file's reusable
/// line buffer use the same seal without allocating one String per row.
pub(crate) trait SealedLines {
    fn next_literal(&mut self) -> Result<Option<&str>, SealError>;
}

struct SnapshotLines<'a, I>(I, std::marker::PhantomData<&'a str>);

impl<'a, I: Iterator<Item = Result<&'a str, SealError>>> SealedLines for SnapshotLines<'a, I> {
    fn next_literal(&mut self) -> Result<Option<&str>, SealError> {
        self.0.next().transpose()
    }
}

/// Verify a capture directly from its session and literal event lines. Compare
/// needs neither a JSON transport wrapper nor the whole events file in memory.
/// Preserve the wrapper's session nesting budget and pass the event bytes,
/// including their original terminators, through the same proof checks.
pub(crate) fn verify_capture_lines(
    session_text: &str,
    lines: impl SealedLines,
) -> Result<SealReport, SealError> {
    let mut parser = Parser::new(session_text);
    let value = parser
        .parse_value(1)
        .map_err(|err| SealError::new(err.what, err.message))?;
    parser.skip_ws();
    if parser.peek().is_some() {
        return Err(SealError::new("record", "trailing bytes"));
    }
    let JsonValue::Object(session) = &value else {
        return Err(SealError::new("session", "expected object"));
    };
    let expected_session = snapshot_session_id(session)?;
    verify_session_lines(session, expected_session, lines)
}

fn snapshot_session_id(session: &[(String, JsonValue)]) -> Result<&str, SealError> {
    match find_field(session, "session_id") {
        Some(JsonValue::Str(id)) => Ok(id.as_str()),
        _ => Err(SealError::new("session_id", "expected string")),
    }
}

fn verify_session_lines(
    session: &[(String, JsonValue)],
    expected_session: &str,
    mut lines: impl SealedLines,
) -> Result<SealReport, SealError> {
    let unsealed = SealReport {
        verified: false,
        commitment_verified: false,
        bytes: 0,
        lines: 0,
    };
    let contract = session_contract(session);
    // The seal digests the literal stream without a second copy:
    // the shared streaming hasher folds each line once, and a byte
    // counter stands in for the buffer length at the length check.
    let mut seal_hash = Sha256::new();
    let mut literal_len: u64 = 0;
    let mut kinds = [0_u64; INTEGRITY_KINDS.len()];
    let mut counted_kinds = 0_u64;
    let mut line_count = 0_u64;
    let mut fact_keys: Vec<SealedEvidenceKey> = Vec::new();
    let window = session_window(session);
    // Coverage and device bindings index once per snapshot,
    // never per fact line.
    let coverage = coverage_index(session);
    let devices = session_devices(session);
    let mut lines_ok = contract.is_some() && window.is_some() && !duplicate_coverage(session);
    let mut contained_ok = true;
    while let Some(text) = lines.next_literal()? {
        let position = line_count;
        line_count += 1;
        if !text.ends_with('\n') {
            return Err(SealError::new("event_lines", "missing trailing newline"));
        }
        // One entry is one physical line: split on the terminator
        // exactly like the capture reader and refuse stragglers.
        if text.split('\n').count() != 2 {
            return Err(SealError::new("event_lines", "extra newline"));
        }
        if text.len() > SNAPSHOT_MAX_LINE_BYTES {
            return Err(SealError::new("event_lines", "line too large"));
        }
        seal_hash.update(text.as_bytes());
        literal_len += text.len() as u64;
        // Each line parses once; identity, session, timestamp,
        // and payload views all derive from that single parse.
        let parsed = parse_value(text).ok();
        let fields: Option<&[(String, JsonValue)]> = match parsed.as_ref() {
            Some(JsonValue::Object(fields)) => Some(fields),
            _ => None,
        };
        let identity = fields.and_then(line_identity);
        match identity {
            Some((kind, Some(seq))) if seq == position => {
                let fields = fields.expect("identity parsed");
                // Every line belongs to the snapshot's own session,
                // mirroring the capture reader's per-event check; a
                // foreign-session line verifies false, never errors.
                if line_session(fields).as_deref() != Some(expected_session) {
                    lines_ok = false;
                }
                // Timestamps prove window membership, not just
                // spelling, mirroring the capture reader exactly:
                // counter snapshots are admissible from the
                // vouched baseline cut, every other record from
                // window start, all below window end.
                let in_window = window.is_some_and(|(start, end, baseline)| {
                    let floor = match (kind.as_str(), baseline) {
                        ("counter_snapshot", Some(cut)) => cut,
                        _ => start,
                    };
                    line_ts(fields).is_some_and(|ts| ts >= floor && ts < end)
                });
                if !in_window {
                    lines_ok = false;
                }
                match contract {
                    Some(SealContract::Exposure) => {
                        if kind == EXPOSURE_FACT_KIND {
                            // The view reuses the loop's single
                            // parse: identity, model validity,
                            // clock, interval, timestamp, and
                            // profile without re-reading the line.
                            match parse_fact_line(fields) {
                                Some(view) => {
                                    // Payload intervals stay inside
                                    // the half-open capture window,
                                    // exactly like the envelope: an
                                    // observation at or past capture
                                    // end is incoherent. The frame
                                    // must match too: only facts on
                                    // the window clock compare
                                    // against it, while facts on
                                    // other closed domains skip the
                                    // comparison as
                                    // incommensurable.
                                    let bounded = match window {
                                        Some((start, end, _))
                                            if view.clock == WINDOW_CLOCK_DOMAIN =>
                                        {
                                            let (from, to) = view.interval;
                                            from >= start && to < end
                                        }
                                        Some(_) => true,
                                        None => false,
                                    };
                                    // A covered source binds profile
                                    // and window: the line's envelope
                                    // timestamp must fall in a
                                    // coverage row with the same
                                    // source and profile. A source
                                    // with no rows at all binds
                                    // nothing: an unlisted source
                                    // must not smuggle a second
                                    // profile past run-context
                                    // derivation. When no row
                                    // states an ordered window,
                                    // binding degrades to the
                                    // claimed profile alone, so
                                    // malformed rows stay the
                                    // usability reader's verdict
                                    // instead of failing the seal.
                                    let bound = match coverage.get(view.key.source_id.as_str()) {
                                        None => false,
                                        Some(claims) => match (view.ts, view.profile) {
                                            (Some(ts), Some(profile))
                                                if !claims.spans.is_empty() =>
                                            {
                                                match claims.spans.get(&profile) {
                                                    Some(spans) => span_hits(spans, ts),
                                                    None => false,
                                                }
                                            }
                                            (_, Some(profile)) if claims.spans.is_empty() => {
                                                claims.profiles.contains(&profile)
                                            }
                                            _ => false,
                                        },
                                    };
                                    if bounded && bound {
                                        fact_keys.push(view.key);
                                    } else {
                                        contained_ok = false;
                                    }
                                }
                                _ => contained_ok = false,
                            }
                        } else if !non_fact_shape_valid(
                            &kind,
                            fields,
                            SealContract::Exposure,
                            &devices,
                        ) {
                            lines_ok = false;
                        }
                    }
                    Some(SealContract::Legacy) => {
                        // Exposure facts exist only under the exposure
                        // contract; legacy lines keep legacy rules.
                        if kind == EXPOSURE_FACT_KIND
                            || !non_fact_shape_valid(&kind, fields, SealContract::Legacy, &devices)
                        {
                            lines_ok = false;
                        }
                    }
                    None => {
                        lines_ok = false;
                    }
                }
                if let Some(index) = integrity_kind_index(&kind) {
                    kinds[index] += 1;
                    counted_kinds += 1;
                } else {
                    lines_ok = false;
                }
            }
            Some(_) => {
                return Err(SealError::new("event_lines", "sequence mismatch"));
            }
            None => lines_ok = false,
        }
    }
    let Some(JsonValue::Object(capture)) = find_field(session, "capture") else {
        return Err(SealError::new("capture", "expected object"));
    };
    let Some(integrity) = find_field(capture, "integrity") else {
        return Ok(unsealed);
    };
    let JsonValue::Object(fields) = integrity else {
        return Err(SealError::new("integrity", "expected object"));
    };
    for (key, _) in fields {
        if !INTEGRITY_KEYS.contains(&key.as_str()) {
            return Err(SealError::new("integrity", "unknown field"));
        }
    }
    let mut rendered = Vec::new();
    render_ordered_for_seal(fields, &mut rendered)?;
    let seal_text =
        String::from_utf8(rendered).map_err(|_| SealError::new("integrity", "invalid text"))?;
    let seal = parse_integrity_seal(&seal_text)?;
    // The metadata commitment seam: a present commitment
    // recomputes through the one canonical function over the
    // typed-parsed session. A present commitment that does
    // not recompute, or whose version or algorithm is
    // unsupported, is invalid input, never a fallback to v1
    // trust; only a recomputed v3 or opted-in v4 commitment
    // verifies. Captures without a commitment keep
    // event-sealed-only replay. A workload capture never does.
    let workload = sealed_str(session, "schema_version") == Some(SESSION_SCHEMA_VERSION_WORKLOAD);
    let commitment_verified = match find_field(capture, "commitment") {
        None if workload => return Err(SealError::new("commitment", "workload capture needs v4")),
        None => false,
        Some(_) => {
            let mut rendered = Vec::new();
            render_json_object(session, &mut rendered);
            let typed =
                parse_session(&rendered).map_err(|err| SealError::new(err.what, err.message))?;
            if !typed.has_commitment {
                return Err(SealError::new("commitment", "commitment unparsed"));
            }
            let canonical = canonical_commitment(&typed)
                .map_err(|err| SealError::new(err.what, err.message))?;
            if sha256_hex(canonical.as_bytes()) != typed.commitment.sealed_sha256 {
                return Err(SealError::new("commitment", "commitment mismatch"));
            }
            matches!(
                typed.commitment.version.as_str(),
                COMMITMENT_VERSION | WORKLOAD_COMMITMENT_VERSION
            )
        }
    };
    // The model integrity parser admits the ten legacy kinds
    // plus the optional exposure-fact extension key; a
    // non-exposure seal census naming exposure_fact matches
    // no contract and fails closed, like any census gap.
    let stray_fact_key = contract != Some(SealContract::Exposure)
        && seal
            .kinds
            .iter()
            .any(|(name, _)| name == EXPOSURE_FACT_KIND);
    if !lines_ok || stray_fact_key {
        return Ok(SealReport {
            verified: false,
            commitment_verified: false,
            bytes: seal.bytes,
            lines: seal.lines,
        });
    }
    let borrowed: Vec<EvidenceKey<'_>> = fact_keys
        .iter()
        .map(|key| EvidenceKey {
            evidence_id: key.evidence_id.as_str(),
            source_id: key.source_id.as_str(),
            epoch: key.epoch,
        })
        .collect();
    if !contained_ok || check_evidence_keys(&borrowed).is_err() {
        return Ok(SealReport {
            verified: false,
            commitment_verified: false,
            bytes: seal.bytes,
            lines: seal.lines,
        });
    }
    let mut census_ok = counted_kinds == seal.lines;
    for (name, count) in &seal.kinds {
        let seen = integrity_kind_index(name).map(|index| kinds[index]);
        if seen != Some(*count) {
            census_ok = false;
        }
    }
    let verified = census_ok
        && seal.bytes == literal_len
        && seal.lines == line_count
        && seal_hash.copy_finish() == seal.digest;
    Ok(SealReport {
        verified,
        commitment_verified: verified && commitment_verified,
        bytes: seal.bytes,
        lines: seal.lines,
    })
}

/// One evidence identity replayed from sealed snapshot lines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedEvidenceKey {
    /// Session-unique evidence handle.
    pub evidence_id: String,
    /// Catalog source entry.
    pub source_id: String,
    /// Measurement epoch.
    pub epoch: u64,
}

/// Replay exposure-fact identities from the sealed lines only.
///
/// Lines of other kinds carry no evidence identities and are
/// skipped. Callers check [`verify_sealed_snapshot`] first; replay
/// itself refuses unparseable lines and fact lines without a
/// well-formed identity rather than dropping evidence silently.
pub fn sealed_evidence_keys(text: &str) -> Result<Vec<SealedEvidenceKey>, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    let Some(JsonValue::Array(lines)) = find_field(top, "event_lines") else {
        return Err(SealError::new("event_lines", "expected array"));
    };
    let mut keys = Vec::new();
    for line in lines {
        let JsonValue::Str(text) = line else {
            return Err(SealError::new("event_lines", "expected string lines"));
        };
        let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
        let JsonValue::Object(fields) = &value else {
            return Err(SealError::new("event_lines", "expected object lines"));
        };
        let Some(JsonValue::Str(kind)) = find_field(fields, "kind") else {
            return Err(SealError::new("kind", "expected string"));
        };
        if kind != EXPOSURE_FACT_KIND {
            continue;
        }
        let Some(JsonValue::Object(data)) = find_field(fields, "data") else {
            return Err(SealError::new("data", "expected object"));
        };
        let Some(JsonValue::Str(evidence_id)) = find_field(data, "evidence_id") else {
            return Err(SealError::new("evidence_id", "expected string"));
        };
        let Some(JsonValue::Str(source_id)) = find_field(data, "source_id") else {
            return Err(SealError::new("source_id", "expected string"));
        };
        let Some(JsonValue::Str(epoch)) = find_field(data, "epoch") else {
            return Err(SealError::new("epoch", "expected string"));
        };
        if !is_canonical_u64(epoch) {
            return Err(SealError::new("epoch", "non-canonical u64"));
        }
        let epoch = epoch
            .parse::<u64>()
            .map_err(|_| SealError::new("epoch", "non-canonical u64"))?;
        keys.push(SealedEvidenceKey {
            evidence_id: evidence_id.clone(),
            source_id: source_id.clone(),
            epoch,
        });
    }
    Ok(keys)
}

/// Read the session terminal-channel status from a snapshot.
///
/// The status names the snapshot's own settlement; callers compare
/// it against the settled label rather than assuming it. Status
/// alone never settles (settlement also needs known-zero loss
/// plus finalization): callers deciding settlement use
/// [`snapshot_scope_inputs`], which reads the bundle once.
pub fn snapshot_terminal_status(text: &str) -> Result<String, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    let Some(JsonValue::Object(session)) = find_field(top, "session") else {
        return Err(SealError::new("session", "expected object"));
    };
    let Some(JsonValue::Object(quality)) = find_field(session, "quality") else {
        return Err(SealError::new("quality", "expected object"));
    };
    let Some(JsonValue::Object(terminal)) = find_field(quality, "terminal") else {
        return Err(SealError::new("terminal", "expected object"));
    };
    terminal_read_in(terminal).map(|(status, _)| status)
}

/// Read and validate a session quality channel block: a string
/// status plus a canonical-or-null loss count.
///
/// Shared by the single-shot and batch readers; a malformed
/// block refuses rather than settling on a guess. Canonical
/// loss text always parses (the shape check is range-checked),
/// so the count rides along parsed.
fn channel_read_in(
    channel: &[(String, JsonValue)],
    what: &'static str,
) -> Result<(String, Option<u64>), SealError> {
    let Some(JsonValue::Str(status)) = find_field(channel, "status") else {
        return Err(SealError::new(what, "expected status"));
    };
    let loss = match find_field(channel, "loss_count") {
        Some(JsonValue::Str(count)) if is_canonical_u64(count) => count
            .parse::<u64>()
            .map(Some)
            .map_err(|_| SealError::new(what, "expected loss count"))?,
        Some(JsonValue::Null) => None,
        _ => return Err(SealError::new(what, "expected loss count")),
    };
    Ok((status.clone(), loss))
}

/// Read and validate the terminal channel block.
fn terminal_read_in(terminal: &[(String, JsonValue)]) -> Result<(String, Option<u64>), SealError> {
    channel_read_in(terminal, "terminal")
}

/// True when the session detail channel is complete with
/// known-zero loss.
///
/// Session-level detail loss (or an unreadable session detail
/// block) fails detail for every source: absence cannot be
/// proved while the capture itself records lost detail.
fn session_detail_clear(session: &[(String, JsonValue)]) -> bool {
    let Some(JsonValue::Object(quality)) = find_field(session, "quality") else {
        return false;
    };
    let Some(JsonValue::Object(detail)) = find_field(quality, "detail") else {
        return false;
    };
    matches!(
        channel_read_in(detail, "detail"),
        Ok((status, Some(0))) if status == "complete_for_scope"
    )
}

/// True when one gap line's data blocks detail absence.
///
/// A sealed gap line on the detail channel with positive or
/// unknown loss overlapping the capture window fails detail
/// for every source; gaps are session-level, not per-source.
/// Malformed gap lines are the seal's verdict and never block
/// here.
fn gap_line_blocks(data: &[(String, JsonValue)], start: u64, end: u64) -> bool {
    if !gap_valid(data) {
        return false;
    }
    let Some(JsonValue::Str(channel)) = find_field(data, "channel") else {
        return false;
    };
    if channel != "detail" {
        return false;
    }
    let lost_blocks = match find_field(data, "lost_count") {
        Some(JsonValue::Null) => true,
        Some(JsonValue::Str(count)) if is_canonical_u64(count) => count != "0",
        _ => return false,
    };
    if !lost_blocks {
        return false;
    }
    let (Some(JsonValue::Str(from)), Some(JsonValue::Str(to))) = (
        find_field(data, "window_start_ns"),
        find_field(data, "window_end_ns"),
    ) else {
        return false;
    };
    if !(is_canonical_u64(from) && is_canonical_u64(to)) {
        return false;
    }
    let (from, to): (u64, u64) = match (from.parse(), to.parse()) {
        (Ok(from), Ok(to)) => (from, to),
        _ => return false,
    };
    // Unordered windows block too: a gap that cannot state
    // a span fails closed rather than reading as empty.
    from >= to || (from < end && start < to)
}

/// Build and validate one exposure fact from parsed line data.
fn build_fact(data: &[(String, JsonValue)]) -> Result<ExposureFact, SealError> {
    let Some(fact) = fact_from_data(data) else {
        return Err(SealError::new("fact", "unbuildable fact"));
    };
    fact.validate()
        .map_err(|err| SealError::new("fact", err.to_string()))?;
    Ok(fact)
}

/// Collect one fact line into `into`, failing on the first
/// malformed fact exactly as a dedicated replay would.
fn collect_fact(
    into: &mut Vec<ExposureFact>,
    data: Option<&[(String, JsonValue)]>,
) -> Result<(), SealError> {
    let Some(data) = data else {
        return Err(SealError::new("fact", "expected object"));
    };
    into.push(build_fact(data)?);
    Ok(())
}

/// Parse each sealed event line once, dispatching fact and
/// gap lines to their visitors: the shared traversal behind
/// fact replay and the gap verdict, so the bundle reads
/// every line once. Malformed lines skip (the seal's
/// verdict); fact failures stop the traversal with the
/// first error, while gap visitors decide themselves
/// whether a block ends their scan.
fn each_event_line(
    lines: &[JsonValue],
    mut on_fact: impl FnMut(Option<&[(String, JsonValue)]>) -> Result<(), SealError>,
    mut on_gap: impl FnMut(Option<&[(String, JsonValue)]>) -> ControlFlow<()>,
) -> Result<(), SealError> {
    for line in lines {
        let JsonValue::Str(text) = line else {
            continue;
        };
        let Ok(value) = parse_value(text) else {
            continue;
        };
        let JsonValue::Object(fields) = &value else {
            continue;
        };
        let Some(JsonValue::Str(kind)) = find_field(fields, "kind") else {
            continue;
        };
        let data = match find_field(fields, "data") {
            Some(JsonValue::Object(data)) => Some(data.as_slice()),
            _ => None,
        };
        if kind == EXPOSURE_FACT_KIND {
            on_fact(data)?;
        } else if kind == "gap" && on_gap(data).is_break() {
            break;
        }
    }
    Ok(())
}

/// True when no in-window gap blocks absence.
///
/// Scope-only readers share the traversal but build no
/// facts and stop at the first blocking gap.
fn detail_gaps_clear(lines: &[JsonValue], start: u64, end: u64) -> bool {
    let mut clear = true;
    let _ = each_event_line(
        lines,
        |_| Ok(()),
        |data| match data {
            Some(data) if gap_line_blocks(data, start, end) => {
                clear = false;
                ControlFlow::Break(())
            }
            _ => ControlFlow::Continue(()),
        },
    );
    clear
}

/// Sealed gap verdict shared by the scope readers: the gap
/// scan over the capture window, without the session
/// channel (callers combine their own channel read).
fn session_gaps_clear(top: &[(String, JsonValue)], window: Option<(u64, u64)>) -> bool {
    let lines = match find_field(top, "event_lines") {
        Some(JsonValue::Array(lines)) => lines.as_slice(),
        _ => &[],
    };
    window.is_some_and(|(start, end)| detail_gaps_clear(lines, start, end))
}

/// One required source's verdict inputs read from a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredSourceEvidence {
    /// True when the source id appears in session exposure sources.
    pub present: bool,
    /// Source status; empty when the source is absent.
    pub status: String,
    /// True when at least one quality channel carries usable evidence.
    pub quality_usable: bool,
    /// True when complete-detail rows (known-zero loss) cover
    /// the capture window with no conflicting row. Absence
    /// claims need this; usability alone (any usable channel)
    /// cannot prove that nothing happened.
    pub detail_complete: bool,
}

impl RequiredSourceEvidence {
    /// Evidence for a source id the session never names.
    pub fn absent() -> Self {
        Self {
            present: false,
            status: String::new(),
            quality_usable: false,
            detail_complete: false,
        }
    }
}

/// Read one required source's status and quality usability.
///
/// The session exposure sources must exist; a missing source id
/// reads as absent rather than erroring. Every row carrying the
/// source id validates fully against the model: catalog
/// membership, capability pairing, identifier shapes, window
/// order, and a quality block of exactly the five exposure
/// channels with frozen statuses and null-or-canonical losses. A
/// row carries usable evidence only when it validates and at
/// least one channel reports a usable status; anything else
/// counts as unusable, failing closed rather than satisfying.
/// Rows for one source combine worst-first: a denied or
/// incomplete row dominates usable ones, and satisfaction needs
/// every row usable, identically in every row order, so
/// conflicting availability never resolves by position. A single
/// row reads exactly its own status and usability. Duplicate
/// coverage never reaches this reader under a verified seal: the
/// seal gate refuses repeated identities first.
pub fn snapshot_source_evidence(
    text: &str,
    source_id: &str,
) -> Result<RequiredSourceEvidence, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    let Some(JsonValue::Object(session)) = find_field(top, "session") else {
        return Err(SealError::new("session", "expected object"));
    };
    let Some(JsonValue::Object(exposure)) = find_field(session, "exposure") else {
        return Err(SealError::new("exposure", "expected object"));
    };
    let Some(JsonValue::Array(sources)) = find_field(exposure, "sources") else {
        return Err(SealError::new("sources", "expected array"));
    };
    let absent = RequiredSourceEvidence::absent();
    let window = session_window(session).map(|(start, end, _)| (start, end));
    // Session-level detail loss fails every source: the session
    // detail channel and sealed detail gaps join the per-row
    // fold below.
    let global = session_detail_clear(session) && session_gaps_clear(top, window);
    match fold_source_evidence(sources, source_id, window)? {
        Some((status, usable, detail)) => Ok(RequiredSourceEvidence {
            present: true,
            status,
            quality_usable: usable,
            detail_complete: detail && global,
        }),
        None => Ok(absent),
    }
}

/// One source's accumulating fold state.
struct SourceFold {
    /// Worst (rank, status, usable) seen so far.
    worst: Option<(u8, String, bool)>,
    /// False once any matching row misses detail-complete.
    all_complete: bool,
    /// Complete-detail spans per observed (subject, phase).
    groups: HashMap<(String, String), Vec<(u64, u64)>>,
}

impl Default for SourceFold {
    /// Empty fold: completeness holds vacuously until a row denies it.
    fn default() -> Self {
        Self {
            worst: None,
            all_complete: true,
            groups: HashMap::new(),
        }
    }
}

/// Fold one matching row into its source state.
///
/// Worst rank, completeness, and span accumulate; a row naming
/// a source without a string status errors exactly as before.
/// Shared step behind the single-shot and batch folds.
fn fold_row(fold: &mut SourceFold, fields: &[(String, JsonValue)]) -> Result<(), SealError> {
    let Some(JsonValue::Str(status)) = find_field(fields, "status") else {
        return Err(SealError::new("status", "expected string"));
    };
    let (usable, span) = decode_coverage_row(fields);
    // Spans group by observed (subject, phase): time never joins
    // across different observation scopes.
    let subject = match find_field(fields, "subject_id") {
        Some(JsonValue::Str(id)) => id.clone(),
        _ => String::new(),
    };
    let phase = match find_field(fields, "phase") {
        Some(JsonValue::Str(phase)) => phase.clone(),
        _ => String::new(),
    };
    let spans = fold.groups.entry((subject, phase)).or_default();
    match span {
        Some(span) => spans.push(span),
        None => fold.all_complete = false,
    }
    let candidate = (evidence_rank(status, usable), status.clone(), usable);
    if fold
        .worst
        .as_ref()
        .is_none_or(|current| candidate < *current)
    {
        fold.worst = Some(candidate);
    }
    Ok(())
}

/// Settle one source's fold: worst status and usability plus
/// detail-complete (every row complete with known-zero loss
/// AND every observed (subject, phase) group covered by its
/// complete spans; a conflicting incomplete row, an uncovered
/// group, a missing or empty window, and gaps all fail
/// closed).
fn finish_fold(fold: &SourceFold, window: Option<(u64, u64)>) -> Option<(String, bool, bool)> {
    let (_, status, usable) = fold.worst.clone()?;
    let covered = window.is_some_and(|(start, end)| {
        !fold.groups.is_empty()
            && fold
                .groups
                .values()
                .all(|spans| spans_cover(spans, start, end))
    });
    Some((status, usable, fold.all_complete && covered))
}

/// Fold one source's coverage rows worst-first in one pass.
///
/// Shared step and settling with the batch reader, so both
/// combine rows identically. Returns `None` when no row names
/// the source; rows without a string id never match.
fn fold_source_evidence(
    sources: &[JsonValue],
    source_id: &str,
    window: Option<(u64, u64)>,
) -> Result<Option<(String, bool, bool)>, SealError> {
    let mut fold = SourceFold::default();
    let mut seen = false;
    for entry in sources {
        let JsonValue::Object(fields) = entry else {
            continue;
        };
        let Some(JsonValue::Str(id)) = find_field(fields, "source_id") else {
            continue;
        };
        if id != source_id {
            continue;
        };
        seen = true;
        fold_row(&mut fold, fields)?;
    }
    if seen {
        Ok(finish_fold(&fold, window))
    } else {
        Ok(None)
    }
}

/// Catalog source with no coverage row: its capture-side
/// binding source is the journal block profile.
pub const JOURNAL_BOUND_SOURCE: &str = "conversion-requests";

/// Scope inputs read from a snapshot in one parse: the session
/// id and version, the terminal status, capture finalization,
/// per-source evidence folded worst-first exactly like
/// [`snapshot_source_evidence`], and the distinct coverage
/// platforms and profiles in encounter order for run-context
/// derivation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopeInputs {
    /// Snapshot session id; records bind to this capture.
    pub session_id: String,
    /// Session schema version; scopes need exposure snapshots.
    pub session_version: String,
    /// Terminal channel status.
    pub terminal_status: String,
    /// Terminal lost records, or `None` when unobservable.
    pub terminal_loss: Option<u64>,
    /// True once session/window/health finalization ran.
    pub finalized: bool,
    /// Per-source evidence in first-encounter order.
    pub sources: Vec<(String, RequiredSourceEvidence)>,
    /// Per-source profile bindings in source-id order: the
    /// unanimous row profile, or `None` when rows disagree.
    /// The journal-bound source binds from the journal block
    /// and its conversion capability profile instead of rows.
    pub source_profiles: Vec<(String, Option<String>)>,
    /// Distinct row platform cells in encounter order.
    pub platforms: Vec<String>,
    /// Distinct row profiles in encounter order.
    pub profiles: Vec<String>,
}

/// Read every scope input in one snapshot parse.
///
/// Mirrors the single-shot readers exactly (same missing-shape
/// errors, same worst-first folding); the scope constructor
/// uses this instead of re-parsing per source. Row count stays
/// uncapped by design (the schema's 64-row authoring cap is not
/// a runtime refusal): the fold costs O(n log n) worst case
/// (per-group span sorts over one pass with hashed
/// membership), like the seal over lines.
pub fn snapshot_scope_inputs(text: &str) -> Result<ScopeInputs, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    scope_inputs_in(top)
}

/// Scope inputs with per-source detail not yet gated by the
/// session verdict: shapes, folds, and run context settle
/// here; the sealed gap verdict applies after, from the
/// bundle's single line replay or a scope-only scan.
struct UngatedScope {
    inputs: ScopeInputs,
    session_clear: bool,
    window: Option<(u64, u64)>,
}

impl UngatedScope {
    /// Apply the session gate: shaped detail stands only
    /// with a clear session channel and clear sealed gaps.
    fn apply(mut self, gaps_clear: bool) -> ScopeInputs {
        let global = self.session_clear && gaps_clear;
        for (_, evidence) in &mut self.inputs.sources {
            evidence.detail_complete = evidence.detail_complete && global;
        }
        self.inputs
    }
}

/// Scope inputs from one parsed snapshot top object.
///
/// The single-shot reader shapes rows here and scans lines
/// for the gap verdict; the combined bundle read shapes
/// through the same core and replays lines once for facts
/// and gaps together.
fn scope_inputs_in(top: &[(String, JsonValue)]) -> Result<ScopeInputs, SealError> {
    let shaped = scope_inputs_shaped(top)?;
    let window = shaped.window;
    // A closed session channel already fails the gate: skip
    // the line scan whose verdict cannot affect any bit.
    let session_clear = shaped.session_clear;
    Ok(shaped.apply(session_clear && session_gaps_clear(top, window)))
}

/// Scope shapes, folds, and run context without the sealed
/// gap verdict.
///
/// Shared by the single-shot reader (which visits lines for
/// the gap verdict alone) and the combined bundle read
/// (which visits lines once for facts and gaps together),
/// so both combine rows identically.
fn scope_inputs_shaped(top: &[(String, JsonValue)]) -> Result<UngatedScope, SealError> {
    let Some(JsonValue::Object(session)) = find_field(top, "session") else {
        return Err(SealError::new("session", "expected object"));
    };
    let session_id = match find_field(session, "session_id") {
        Some(JsonValue::Str(id)) => id.clone(),
        _ => return Err(SealError::new("session_id", "expected string")),
    };
    let session_version = match find_field(session, "schema_version") {
        Some(JsonValue::Str(version)) => version.clone(),
        _ => return Err(SealError::new("schema_version", "expected string")),
    };
    let (terminal_status, terminal_loss) = (|| {
        let JsonValue::Object(quality) = find_field(session, "quality")? else {
            return None;
        };
        let JsonValue::Object(terminal) = find_field(quality, "terminal")? else {
            return None;
        };
        terminal_read_in(terminal).ok()
    })()
    .ok_or_else(|| SealError::new("terminal", "expected status"))?;
    let finalized = match find_field(session, "capture").and_then(|capture| match capture {
        JsonValue::Object(block) => find_field(block, "finalized"),
        _ => None,
    }) {
        Some(JsonValue::Bool(done)) => *done,
        _ => return Err(SealError::new("finalized", "expected boolean")),
    };
    let Some(JsonValue::Object(exposure)) = find_field(session, "exposure") else {
        return Err(SealError::new("exposure", "expected object"));
    };
    let Some(JsonValue::Array(entries)) = find_field(exposure, "sources") else {
        return Err(SealError::new("sources", "expected array"));
    };
    // One pass over the rows: distinct ids in encounter order,
    // run context, and every per-source fold accumulate
    // together, so rows never rescan per id. Membership probes
    // hash; only the emitted orderings stay vectors.
    // The sealed gap verdict applies after this returns,
    // from the bundle replay or a scope-only scan; folds
    // below settle per-row detail without it.
    let window = session_window(session).map(|(start, end, _)| (start, end));
    let mut order: Vec<String> = Vec::new();
    let mut folds: HashMap<&str, SourceFold> = HashMap::new();
    let mut platforms: Vec<String> = Vec::new();
    let mut platform_seen: HashSet<&str> = HashSet::new();
    let mut profiles: Vec<String> = Vec::new();
    let mut profile_seen: HashSet<&str> = HashSet::new();
    let mut bound: HashMap<&str, Option<String>> = HashMap::new();
    for entry in entries {
        let JsonValue::Object(fields) = entry else {
            continue;
        };
        let Some(JsonValue::Str(id)) = find_field(fields, "source_id") else {
            continue;
        };
        // The journal-bound source has no coverage row: its
        // binding comes from the journal block below, so rows
        // naming it are ignored rather than folded.
        if id.as_str() == JOURNAL_BOUND_SOURCE {
            continue;
        }
        if !folds.contains_key(id.as_str()) {
            order.push(id.clone());
            folds.insert(id.as_str(), SourceFold::default());
        }
        fold_row(folds.get_mut(id.as_str()).expect("fold inserted"), fields)?;
        if let Some(JsonValue::Str(cell)) = find_field(fields, "platform_cell")
            && platform_seen.insert(cell.as_str())
        {
            platforms.push(cell.clone());
        }
        if let Some(JsonValue::Str(profile)) = find_field(fields, "profile_id") {
            if profile_seen.insert(profile.as_str()) {
                profiles.push(profile.clone());
            }
            match bound.get_mut(id.as_str()) {
                None => {
                    bound.insert(id.as_str(), Some(profile.clone()));
                }
                Some(slot) => {
                    if slot.as_deref() != Some(profile.as_str()) {
                        *slot = None;
                    }
                }
            }
        }
    }
    // Per-source evidence settles through the shared core, so
    // the single-shot and batch readers combine rows
    // identically.
    let mut sources = Vec::with_capacity(order.len());
    for id in &order {
        let fold = folds.get(id.as_str()).expect("folded source");
        let Some((status, usable, detail)) = finish_fold(fold, window) else {
            continue;
        };
        sources.push((
            id.clone(),
            RequiredSourceEvidence {
                present: true,
                status,
                quality_usable: usable,
                detail_complete: detail,
            },
        ));
    }
    // Per-source bindings in source-id order: rows bind
    // unanimously per source, conflicts bind nothing.
    let mut source_profiles: Vec<(String, Option<String>)> = bound
        .into_iter()
        .map(|(id, pin)| (id.to_string(), pin))
        .collect();
    // The journal-bound source binds from the journal block
    // profile, which the conversion capability profile must
    // agree with; a missing or unequal capability profile
    // makes the binding ambiguous. Its evidence is present
    // but never detail-complete: no journal closure proof
    // exists.
    if let Some(JsonValue::Object(journal)) = find_field(session, "journal") {
        let block = match find_field(journal, "profile_id") {
            Some(JsonValue::Str(profile)) => Some(profile.as_str()),
            _ => None,
        };
        let capability = find_field(session, "capabilities")
            .and_then(|caps| match caps {
                JsonValue::Object(block) => find_field(block, "conversion_results"),
                _ => None,
            })
            .and_then(|results| match results {
                JsonValue::Object(block) => find_field(block, "profile_id"),
                _ => None,
            })
            .and_then(|pin| match pin {
                JsonValue::Str(pin) => Some(pin.as_str()),
                _ => None,
            });
        let pin = match (block, capability) {
            (Some(pinned), Some(agreed)) if pinned == agreed => Some(pinned.to_string()),
            _ => None,
        };
        source_profiles.push((JOURNAL_BOUND_SOURCE.to_string(), pin));
        sources.push((
            JOURNAL_BOUND_SOURCE.to_string(),
            RequiredSourceEvidence {
                present: true,
                status: "available".to_string(),
                quality_usable: true,
                detail_complete: false,
            },
        ));
    }
    source_profiles.sort();
    Ok(UngatedScope {
        inputs: ScopeInputs {
            session_id,
            session_version,
            terminal_status,
            terminal_loss,
            finalized,
            sources,
            source_profiles,
            platforms,
            profiles,
        },
        session_clear: session_detail_clear(session),
        window,
    })
}

/// Replay sealed exposure facts from snapshot bytes.
///
/// Every `exposure_fact` line must build a model-valid fact;
/// other lines are skipped. Call only on verified snapshots:
/// the seal enforces shape and containment, this replays the
/// verified records into evaluation input.
pub fn snapshot_facts(text: &str) -> Result<Vec<ExposureFact>, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    facts_in(top)
}

/// Exposure facts from one parsed snapshot top object.
///
/// The single-shot reader replays through the shared
/// traversal and takes only the facts; the combined bundle
/// read replays once for facts and the gap verdict together.
fn facts_in(top: &[(String, JsonValue)]) -> Result<Vec<ExposureFact>, SealError> {
    let Some(JsonValue::Array(lines)) = find_field(top, "event_lines") else {
        return Err(SealError::new("event_lines", "expected array"));
    };
    // No gap visitor: the verdict is discarded here, so no
    // window is derived for it.
    let mut facts = Vec::new();
    each_event_line(
        lines,
        |data| collect_fact(&mut facts, data),
        |_| ControlFlow::Continue(()),
    )?;
    Ok(facts)
}

/// Read and validate session exposure objects.
///
/// Objects live in the session, which the seal does not digest:
/// they bind by shape validation plus the capture id, weaker
/// than sealed lines. Call only on verified snapshots.
pub fn snapshot_objects(text: &str) -> Result<Vec<ExposureObject>, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    objects_in(top)
}

/// Session exposure objects from one parsed snapshot top object.
///
/// Shared by the single-shot reader and the combined bundle
/// read, so both parse once and validate identically.
fn objects_in(top: &[(String, JsonValue)]) -> Result<Vec<ExposureObject>, SealError> {
    let Some(JsonValue::Object(session)) = find_field(top, "session") else {
        return Err(SealError::new("session", "expected object"));
    };
    let Some(JsonValue::Object(exposure)) = find_field(session, "exposure") else {
        return Err(SealError::new("exposure", "expected object"));
    };
    let Some(JsonValue::Array(objects)) = find_field(exposure, "objects") else {
        return Err(SealError::new("objects", "expected array"));
    };
    let mut out = Vec::with_capacity(objects.len());
    for entry in objects {
        let JsonValue::Object(fields) = entry else {
            return Err(SealError::new("object", "expected object"));
        };
        let Some(object) = object_from_entry(fields) else {
            return Err(SealError::new("object", "unbuildable object"));
        };
        object
            .validate()
            .map_err(|err| SealError::new("object", err.to_string()))?;
        out.push(object);
    }
    Ok(out)
}

/// Scope inputs, facts, and objects from one snapshot parse.
///
/// The evaluation bundle reads everything in one pass after the
/// seal verifies, so a snapshot parses twice per bundle total:
/// once for the seal, once here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundleData {
    /// Scope inputs for attestation.
    pub inputs: ScopeInputs,
    /// Replayed exposure facts.
    pub facts: Vec<ExposureFact>,
    /// Validated session objects.
    pub objects: Vec<ExposureObject>,
}

/// Read scope inputs, facts, and objects in one snapshot parse.
///
/// Order matches the single-shot reads (scope, facts,
/// objects), so shape refusals agree either way; the version
/// gate between shapes and content exists only here
/// (single-shot readers are version-agnostic by design).
pub fn snapshot_bundle_data(text: &str) -> Result<BundleData, SealError> {
    let value = parse_value(text).map_err(|err| SealError::new(err.what, err.message))?;
    let JsonValue::Object(top) = &value else {
        return Err(SealError::new("snapshot", "expected object"));
    };
    let shaped = scope_inputs_shaped(top)?;
    // The version gate sits between session/scope shapes and
    // record content: a legacy bundle refuses here whatever
    // its facts and objects carry, matching the oracle order
    // (seal, shapes, version, content). Combined sessions pass:
    // their journal block binds the journal-bound source.
    let admitted = is_exposure_version(&shaped.inputs.session_version)
        || is_combined_version(&shaped.inputs.session_version);
    if !admitted {
        return Err(SealError::new(
            "version",
            format!(
                "snapshot session version {:?} is not the exposure session version",
                shaped.inputs.session_version
            ),
        ));
    }
    // One replay over the sealed lines serves facts and the
    // gap verdict together; the seal itself parsed them once
    // before, so a snapshot parses twice per bundle total.
    let Some(JsonValue::Array(lines)) = find_field(top, "event_lines") else {
        return Err(SealError::new("event_lines", "expected array"));
    };
    // Without a capture window no gap verdict vouches
    // anything: the gate stays closed like the callers'
    // `is_some_and` before it.
    let window = shaped.window;
    let mut facts = Vec::new();
    let mut gaps_clear = window.is_some();
    each_event_line(
        lines,
        |data| collect_fact(&mut facts, data),
        |data| {
            if let (Some(data), Some((start, end))) = (data, window) {
                gaps_clear = gaps_clear && !gap_line_blocks(data, start, end);
            }
            ControlFlow::Continue(())
        },
    )?;
    let objects = objects_in(top)?;
    Ok(BundleData {
        inputs: shaped.apply(gaps_clear),
        facts,
        objects,
    })
}

fn sealed_flag(fields: &[(String, JsonValue)], key: &str) -> Option<bool> {
    match find_field(fields, key) {
        Some(JsonValue::Bool(flag)) => Some(*flag),
        _ => None,
    }
}

fn sealed_id_list(data: &[(String, JsonValue)], key: &str) -> Option<Vec<String>> {
    let JsonValue::Array(items) = find_field(data, key)? else {
        return None;
    };
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let JsonValue::Str(handle) = item else {
            return None;
        };
        out.push(handle.clone());
    }
    Some(out)
}

/// Build one [`ExposureObject`] from a session object entry.
///
/// Returns `None` for any shape the model cannot take; callers
/// fail closed rather than guessing a value.
fn object_from_entry(fields: &[(String, JsonValue)]) -> Option<ExposureObject> {
    let uncertainty = match find_field(fields, "uncertainty") {
        Some(JsonValue::Object(leaves)) => Uncertainty {
            alias_unknown: sealed_flag(leaves, "alias_unknown")?,
            reuse_unknown: sealed_flag(leaves, "reuse_unknown")?,
            loss_unknown: sealed_flag(leaves, "loss_unknown")?,
            events_missed: sealed_flag(leaves, "events_missed")?,
        },
        _ => return None,
    };
    let expected_boundary = match find_field(fields, "expected_boundary") {
        None => None,
        Some(JsonValue::Object(leaves)) => Some(ExpectedBoundary {
            boundary_type: sealed_str(leaves, "boundary_type")?.to_string(),
            reference: sealed_str(leaves, "reference")?.to_string(),
        }),
        _ => return None,
    };
    Some(ExposureObject {
        object_token: sealed_str(fields, "object_token")?.to_string(),
        generation: sealed_u64(fields, "generation")?,
        object_class: sealed_str(fields, "object_class")?.to_string(),
        namespace: sealed_str(fields, "namespace")?.to_string(),
        origin_source: sealed_str(fields, "origin_source")?.to_string(),
        lifecycle_status: sealed_str(fields, "lifecycle_status")?.to_string(),
        state: sealed_str(fields, "state")?.to_string(),
        state_evidence: sealed_id_list(fields, "state_evidence")?,
        expected_boundary,
        uncertainty,
    })
}

/// Build one [`CoverageSource`] from a coverage entry.
///
/// Returns `None` for any shape the model cannot take: a row
/// that is not exactly the eleven coverage leaves, a window
/// that is not exactly two canonical counts, a missing or
/// mistyped leaf, or a quality block that is not exactly the
/// five exposure channels with exactly a status and a loss
/// count each. Callers fail closed rather than guessing a value.
fn coverage_from_entry(fields: &[(String, JsonValue)]) -> Option<CoverageSource> {
    if !exact_keys(fields, &COVERAGE_SOURCE_FIELDS) {
        return None;
    }
    let Some(JsonValue::Object(window)) = find_field(fields, "window") else {
        return None;
    };
    if !exact_keys(window, &WINDOW_FIELDS) {
        return None;
    }
    let start_ns = sealed_u64(window, "start_ns")?;
    let end_ns = sealed_u64(window, "end_ns")?;
    let Some(JsonValue::Object(quality)) = find_field(fields, "quality") else {
        return None;
    };
    if !exact_keys(quality, &CHANNELS) {
        return None;
    }
    for (_, node) in quality {
        let JsonValue::Object(leaves) = node else {
            return None;
        };
        if !exact_keys(leaves, &["status", "loss_count"]) {
            return None;
        }
    }
    Some(CoverageSource {
        source_id: sealed_str(fields, "source_id")?.to_string(),
        capability: sealed_str(fields, "capability")?.to_string(),
        profile_id: sealed_str(fields, "profile_id")?.to_string(),
        subject_id: sealed_str(fields, "subject_id")?.to_string(),
        platform_cell: sealed_str(fields, "platform_cell")?.to_string(),
        address_namespace: sealed_str(fields, "address_namespace")?.to_string(),
        phase: sealed_str(fields, "phase")?.to_string(),
        status: sealed_str(fields, "status")?.to_string(),
        reason: sealed_str(fields, "reason")?.to_string(),
        window_start_ns: start_ns,
        window_end_ns: end_ns,
        quality: sealed_quality(fields)?,
    })
}

/// Decode one coverage row once for usability and detail.
///
/// The entry builds a [`CoverageSource`] passing the model
/// validator — catalog membership, capability pairing,
/// identifier shapes, window order, and channel statuses —
/// over a nonempty window; a zero-width row observes nothing,
/// however its channels read. Usability needs at least one
/// usable-status channel. The detail span additionally needs
/// the detail channel complete with known-zero loss: a
/// partial or denied channel, a stated nonzero loss, or an
/// unknown (null) loss leaves loss unaccounted, and loss is
/// never converted to zero. A row counts toward cover exactly
/// when it counts here. Membership reuses the model
/// validator's frozen tables, never a copy.
fn decode_coverage_row(fields: &[(String, JsonValue)]) -> (bool, Option<(u64, u64)>) {
    let Some(coverage) = coverage_from_entry(fields) else {
        return (false, None);
    };
    if coverage.validate().is_err() {
        return (false, None);
    }
    if coverage.window_start_ns >= coverage.window_end_ns {
        return (false, None);
    }
    let usable = coverage
        .quality
        .iter()
        .any(|channel| channel.status == "complete_for_scope" || channel.status == "partial");
    let detail = &coverage.quality[DETAIL];
    let span = if detail.status == "complete_for_scope" && detail.loss == Some(0) {
        Some((coverage.window_start_ns, coverage.window_end_ns))
    } else {
        None
    };
    (usable, span)
}

/// True when detail-complete spans cover the capture window.
///
/// Absence over `[start, end)` needs every instant observed by
/// a complete-detail row: a row outside the window, or a narrow
/// row beside a gap, vouches nothing beyond its own span. An
/// empty or reversed capture window covers nothing: absence
/// over it would be vacuous, never proved.
fn spans_cover(spans: &[(u64, u64)], start: u64, end: u64) -> bool {
    if start >= end {
        return false;
    }
    let mut ordered = spans.to_vec();
    ordered.sort();
    let mut covered = start;
    for (from, to) in ordered {
        if from > covered {
            return false;
        }
        covered = covered.max(to);
        if covered >= end {
            return true;
        }
    }
    covered >= end
}

/// Worst-first rank for one matching row: absent 0, incomplete 1, complete 2.
///
/// Mirrors the verdict gate's row mapping: an available row carries
/// usable evidence only with a usable channel, a partial row
/// without one is incomplete evidence, anything else is absent.
/// The verdict combines every matching row worst-first, so
/// conflicting rows never resolve by position.
fn evidence_rank(status: &str, usable: bool) -> u8 {
    if status == "available" {
        if usable { 2 } else { 0 }
    } else if status == "partial" {
        if usable { 2 } else { 1 }
    } else {
        0
    }
}

/// Re-render a parsed integrity object for the seal parser.
fn render_ordered_for_seal(
    fields: &[(String, JsonValue)],
    out: &mut Vec<u8>,
) -> Result<(), SealError> {
    out.push(b'{');
    let mut first = true;
    for key in INTEGRITY_KEYS {
        let Some(value) = find_field(fields, key) else {
            continue;
        };
        if !first {
            out.push(b',');
        }
        first = false;
        quote_into(&mut *out, key);
        out.push(b':');
        render_seal_value(value, out)?;
    }
    out.push(b'}');
    Ok(())
}

/// Render one generic JSON value over its full shape.
///
/// Sibling of [`render_seal_value`] for the commitment seam:
/// the snapshot session subvalue renders here (document key
/// order preserved) and parses through typed `parse_session`,
/// so the commitment recomputes through the one canonical
/// function. Rebuilding canonical bytes from generic JSON in
/// this module is forbidden, because a second encoder drifts.
fn render_json_value(value: &JsonValue, out: &mut Vec<u8>) {
    match value {
        JsonValue::Str(text) => quote_into(&mut *out, text),
        JsonValue::Null => out.extend_from_slice(b"null"),
        JsonValue::Num(text) => out.extend_from_slice(text.as_bytes()),
        JsonValue::Bool(true) => out.extend_from_slice(b"true"),
        JsonValue::Bool(false) => out.extend_from_slice(b"false"),
        JsonValue::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                render_json_value(item, out);
            }
            out.push(b']');
        }
        JsonValue::Object(fields) => render_json_object(fields, out),
    }
}

/// Render one generic JSON object: fields in document order.
fn render_json_object(fields: &[(String, JsonValue)], out: &mut Vec<u8>) {
    out.push(b'{');
    for (index, (key, item)) in fields.iter().enumerate() {
        if index > 0 {
            out.push(b',');
        }
        quote_into(&mut *out, key);
        out.push(b':');
        render_json_value(item, out);
    }
    out.push(b'}');
}

fn render_seal_value(value: &JsonValue, out: &mut Vec<u8>) -> Result<(), SealError> {
    match value {
        JsonValue::Str(text) => quote_into(&mut *out, text),
        JsonValue::Null => out.extend_from_slice(b"null"),
        JsonValue::Object(fields) => {
            out.push(b'{');
            for (index, (key, item)) in fields.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                quote_into(&mut *out, key);
                out.push(b':');
                render_seal_value(item, out)?;
            }
            out.push(b'}');
        }
        JsonValue::Num(_) | JsonValue::Bool(_) | JsonValue::Array(_) => {
            return Err(SealError::new("integrity", "unexpected value"));
        }
    }
    Ok(())
}

/// One evidence identity for containment checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceKey<'a> {
    /// Session-unique evidence handle.
    pub evidence_id: &'a str,
    /// Catalog source entry.
    pub source_id: &'a str,
    /// Measurement epoch.
    pub epoch: u64,
}

/// Reject reused evidence handles and sources mixed across epochs.
///
/// Every evidence handle appears once per snapshot, and one source
/// contributes to exactly one epoch per snapshot; anything else is
/// refused, never merged. Both checks run in linear time over hash
/// sets, so doubling the snapshot near-doubles the cost.
pub fn check_evidence_keys(keys: &[EvidenceKey]) -> Result<(), RecordError> {
    let mut seen: HashSet<&str> = HashSet::with_capacity(keys.len());
    for key in keys {
        if !seen.insert(key.evidence_id) {
            return Err(RecordError::new("evidence_id", "duplicate evidence"));
        }
    }
    let mut epochs: HashMap<&str, u64> = HashMap::new();
    for key in keys {
        match epochs.entry(key.source_id) {
            Entry::Occupied(prior) if *prior.get() != key.epoch => {
                return Err(RecordError::new("source_id", "cross-epoch evidence"));
            }
            Entry::Occupied(_) => {}
            Entry::Vacant(slot) => {
                slot.insert(key.epoch);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::exposure::{
        CLOCK_DOMAINS, CORRELATIONS, EXPOSURE_SOURCES, MEASUREMENTS, PEER_CLASSES,
        QUALITY_STATUSES, SEMANTICS,
    };
    use crate::platform::hash::sha256_hex;

    #[test]
    fn sha_vectors() {
        assert_eq!(sha256_hex(b""), EMPTY_SHA256);
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let thousand = "a".repeat(1000);
        assert_eq!(
            sha256_hex(thousand.as_bytes()),
            "41edece42d63e8d9bf515a9ba6932e1c20cbc9f5a5d134645adb5db1b9737ea3"
        );
    }

    #[test]
    fn canonical_u64_shapes() {
        assert!(is_canonical_u64("0"));
        assert!(is_canonical_u64("18446744073709551615"));
        assert!(!is_canonical_u64(""));
        assert!(!is_canonical_u64("01"));
        assert!(!is_canonical_u64("18446744073709551616"));
        assert!(!is_canonical_u64("1.0"));
        assert!(!is_canonical_u64("-1"));
        assert!(!is_canonical_u64(" 1"));
    }

    #[test]
    fn encoder_refuses_duplicate_keys() {
        let fields = vec![
            ("a", FieldValue::Bool(true)),
            ("a", FieldValue::Bool(false)),
        ];
        let err = render_canonical(&fields).unwrap_err();
        assert_eq!(err.what, "a");
    }

    #[test]
    fn normalize_refuses_malformed_input() {
        assert!(normalize_record("{\"a\":1}").is_err());
        assert!(normalize_record("not json").is_err());
        assert!(normalize_record("{\"a\":01}").is_err());
        assert!(normalize_record("{\"a\":1.5}").is_err());
        assert!(normalize_record("[1,2]").is_err());
        assert!(normalize_record("{\"metric_id\":\"m\"}").is_err());
        let deep = format!("{}\"x{}", "{\"a\":".repeat(70), "}".repeat(70));
        assert!(normalize_record(&deep).is_err());
    }

    #[test]
    fn normalize_enforces_fact_order_and_scalars() {
        let canonical = render_canonical(&[
            ("evidence_id", FieldValue::Text("ev-1")),
            ("source_id", FieldValue::Text("sharing-census")),
            ("epoch", FieldValue::UInt(7)),
            ("operation_id", FieldValue::Text("op-1")),
            ("kind", FieldValue::Text("census-entry")),
            ("direction", FieldValue::Text("egress")),
            ("generation", FieldValue::UInt(1)),
            ("offset", FieldValue::UInt(0)),
            ("length_bytes", FieldValue::UInt(4096)),
            ("native_result", FieldValue::Int(0)),
            ("caller_class", FieldValue::Text("allocator")),
            ("peer_class", FieldValue::Text("none-observed")),
            ("clock_domain", FieldValue::Text("guest_monotonic_active")),
            (
                "observed_interval",
                FieldValue::Object(vec![
                    ("start", FieldValue::UInt(1)),
                    ("end", FieldValue::UInt(2)),
                    ("uncertainty", FieldValue::UInt(0)),
                ]),
            ),
            ("semantics", FieldValue::Text("inventory")),
            (
                "quality",
                FieldValue::Object(vec![
                    (
                        "detail",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "aggregate",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "identity",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "baseline",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "terminal",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::Null),
                        ]),
                    ),
                ]),
            ),
        ])
        .unwrap();
        assert_eq!(normalize_record(&canonical).unwrap(), canonical);
        let shuffled = canonical
            .replacen(
                "\"evidence_id\":\"ev-1\",\"source_id\":\"sharing-census\"",
                "\"source_id\":\"sharing-census\",\"evidence_id\":\"ev-1\"",
                1,
            )
            .replacen(
                "\"start\":\"1\",\"end\":\"2\"",
                "\"end\":\"2\",\"start\":\"1\"",
                1,
            );
        assert_eq!(normalize_record(&shuffled).unwrap(), canonical);
        let bad_u64 = canonical.replacen("\"epoch\":\"7\"", "\"epoch\":\"07\"", 1);
        assert!(normalize_record(&bad_u64).is_err());
        let missing = canonical.replacen("\"semantics\":\"inventory\",", "", 1);
        assert!(normalize_record(&missing).is_err());
    }

    #[test]
    fn normalize_refuses_bare_integer_u64() {
        let canonical =
            include_str!("../../tests/exposure/fixtures/contracts/replay_canonical.json");
        assert!(normalize_record(canonical.trim_end()).is_ok());
        let bare = canonical.replacen("\"epoch\":\"7\"", "\"epoch\":7", 1);
        assert_ne!(bare, canonical);
        let err = normalize_record(bare.trim_end()).unwrap_err();
        assert_eq!(err.what, "epoch");
        assert_eq!(err.message, "non-canonical u64");
        let nested = canonical.replacen("\"uncertainty\":\"50\"", "\"uncertainty\":50", 1);
        assert_ne!(nested, canonical);
        let err = normalize_record(nested.trim_end()).unwrap_err();
        assert_eq!(err.what, "uncertainty");
        assert_eq!(err.message, "non-canonical u64");
    }

    #[test]
    fn normalize_refuses_non_canonical_scalar_types() {
        let canonical =
            include_str!("../../tests/exposure/fixtures/contracts/replay_canonical.json");
        assert!(normalize_record(canonical.trim_end()).is_ok());
        let cases = [
            ("\"epoch\":\"7\"", "\"epoch\":true", "epoch"),
            ("\"epoch\":\"7\"", "\"epoch\":[7]", "epoch"),
            ("\"epoch\":\"7\"", "\"epoch\":null", "epoch"),
            (
                "\"evidence_id\":\"ev-9\"",
                "\"evidence_id\":7",
                "evidence_id",
            ),
            (
                "\"evidence_id\":\"ev-9\"",
                "\"evidence_id\":true",
                "evidence_id",
            ),
            (
                "\"native_result\":0",
                "\"native_result\":\"0\"",
                "native_result",
            ),
            (
                "\"native_result\":0",
                "\"native_result\":[0]",
                "native_result",
            ),
            (
                "\"uncertainty\":\"50\"",
                "\"uncertainty\":false",
                "uncertainty",
            ),
        ];
        for (from, to, what) in cases {
            let bad = canonical.replacen(from, to, 1);
            assert_ne!(bad, canonical, "mutation {to}");
            let err = normalize_record(bad.trim_end()).unwrap_err();
            assert_eq!(err.what, what, "mutation {to}");
        }
        let policy = render_canonical(&[
            ("rule_id", FieldValue::Text("no-unexpected-queue")),
            ("scope_id", FieldValue::Text("virtio-queues")),
            ("result", FieldValue::Text("conforms")),
            (
                "evidence_ids",
                FieldValue::Array(vec![FieldValue::Text("ev-1")]),
            ),
            ("missing_sources", FieldValue::Array(vec![])),
            ("detail_gaps", FieldValue::Array(vec![])),
            ("exceptions_applied", FieldValue::Array(vec![])),
            ("clock_domain", FieldValue::Text("guest_monotonic_active")),
            ("reason", FieldValue::Text("quiet ledger.")),
        ])
        .unwrap();
        assert_eq!(normalize_record(&policy).unwrap(), policy);
        for to in [
            "\"evidence_ids\":[7]",
            "\"evidence_ids\":[null]",
            "\"evidence_ids\":[\"ev-1\",[\"ev-2\"]]",
        ] {
            let bad = policy.replacen("\"evidence_ids\":[\"ev-1\"]", to, 1);
            assert_ne!(bad, policy, "mutation {to}");
            let err = normalize_record(&bad).unwrap_err();
            assert_eq!(err.what, "evidence_ids", "mutation {to}");
        }
    }

    #[test]
    fn normalize_refuses_scalar_strings_in_array_fields() {
        let policy = render_canonical(&[
            ("rule_id", FieldValue::Text("r")),
            ("scope_id", FieldValue::Text("s")),
            ("result", FieldValue::Text("conforms")),
            (
                "evidence_ids",
                FieldValue::Array(vec![FieldValue::Text("ev-1")]),
            ),
            ("missing_sources", FieldValue::Array(vec![])),
            ("detail_gaps", FieldValue::Array(vec![])),
            ("exceptions_applied", FieldValue::Array(vec![])),
            ("clock_domain", FieldValue::Text("guest_monotonic_active")),
            ("reason", FieldValue::Text("quiet")),
        ])
        .unwrap();
        assert_eq!(normalize_record(&policy).unwrap(), policy);
        for (from, to, what) in [
            (
                "\"evidence_ids\":[\"ev-1\"]",
                "\"evidence_ids\":\"ev-1\"",
                "evidence_ids",
            ),
            (
                "\"missing_sources\":[]",
                "\"missing_sources\":\"sharing-census\"",
                "missing_sources",
            ),
            (
                "\"exceptions_applied\":[]",
                "\"exceptions_applied\":\"r\"",
                "exceptions_applied",
            ),
        ] {
            let bad = policy.replacen(from, to, 1);
            assert_ne!(bad, policy, "mutation {to}");
            let err = normalize_record(&bad).unwrap_err();
            assert_eq!(err.what, what, "mutation {to}");
            assert_eq!(err.message, "expected array", "mutation {to}");
        }
        let object = "{\"object_token\":\"tok-1\",\"generation\":\"1\",\
            \"object_class\":\"buffer\",\"namespace\":\"session_token\",\
            \"origin_source\":\"heap-dmabuf-objects\",\"lifecycle_status\":\"live\",\
            \"state\":\"shared\",\"state_evidence\":[\"ev-1\"],\
            \"uncertainty\":{\"alias_unknown\":false,\
            \"reuse_unknown\":false,\"loss_unknown\":false,\"events_missed\":false}}";
        assert_eq!(normalize_record(object).unwrap(), object);
        let bad = object.replacen(
            "\"state_evidence\":[\"ev-1\"]",
            "\"state_evidence\":\"ev-1\"",
            1,
        );
        assert_ne!(bad, object);
        let err = normalize_record(&bad).unwrap_err();
        assert_eq!(err.what, "state_evidence");
        assert_eq!(err.message, "expected array");
    }

    #[test]
    fn normalize_keeps_boolean_and_object_shapes() {
        let channel = "{\"status\":\"complete_for_scope\",\"loss_count\":\"0\"}";
        let quality = format!(
            "{{\"detail\":{channel},\"aggregate\":{channel},\"identity\":{channel},\
            \"baseline\":{channel},\"terminal\":{channel}}}"
        );
        let sample = format!(
            "{{\"sample_id\":\"sample-1\",\"source_id\":\"sharing-census\",\
            \"start_time\":\"1\",\"end_time\":\"2\",\"scope\":\"direct-map\",\
            \"counts\":{{\"apple\":\"1\"}},\"units\":\"bytes\",\"visited\":\"4\",\
            \"returned\":\"2\",\"bounded\":false,\"atomicity\":\"interval\",\
            \"quality\":{quality}}}"
        );
        assert_eq!(normalize_record(&sample).unwrap(), sample);
        let bad_sample = sample.replacen("\"bounded\":false", "\"bounded\":\"false\"", 1);
        assert_ne!(bad_sample, sample);
        let err = normalize_record(&bad_sample).unwrap_err();
        assert_eq!(err.what, "bounded");
        let object = "{\"object_token\":\"tok-1\",\"generation\":\"1\",\
            \"object_class\":\"buffer\",\"namespace\":\"session_token\",\
            \"origin_source\":\"heap-dmabuf-objects\",\"lifecycle_status\":\"live\",\
            \"state\":\"shared\",\"state_evidence\":[\"ev-1\"],\
            \"expected_boundary\":{\"boundary_type\":\"revert_boundary\",\
            \"reference\":\"release\"},\"uncertainty\":{\"alias_unknown\":false,\
            \"reuse_unknown\":false,\"loss_unknown\":false,\"events_missed\":false}}";
        assert_eq!(normalize_record(object).unwrap(), object);
        let bad_object = object.replacen("\"alias_unknown\":false", "\"alias_unknown\":\"no\"", 1);
        assert_ne!(bad_object, object);
        let err = normalize_record(&bad_object).unwrap_err();
        assert_eq!(err.what, "alias_unknown");
    }

    #[test]
    fn counts_sort_by_counter_name() {
        let sample = render_canonical(&[
            ("sample_id", FieldValue::Text("sample-1")),
            ("source_id", FieldValue::Text("sharing-census")),
            ("start_time", FieldValue::UInt(1)),
            ("end_time", FieldValue::UInt(2)),
            ("scope", FieldValue::Text("direct-map")),
            (
                "counts",
                FieldValue::Object(vec![
                    ("zebra", FieldValue::Text("2")),
                    ("apple", FieldValue::Text("1")),
                ]),
            ),
            ("units", FieldValue::Text("bytes")),
            ("visited", FieldValue::UInt(4)),
            ("returned", FieldValue::UInt(2)),
            ("bounded", FieldValue::Bool(false)),
            ("atomicity", FieldValue::Text("interval")),
            (
                "quality",
                FieldValue::Object(vec![
                    (
                        "detail",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "aggregate",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "identity",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "baseline",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                    (
                        "terminal",
                        FieldValue::Object(vec![
                            ("status", FieldValue::Text("complete_for_scope")),
                            ("loss_count", FieldValue::UInt(0)),
                        ]),
                    ),
                ]),
            ),
        ])
        .unwrap();
        let out = normalize_record(&sample).unwrap();
        assert!(out.contains("\"counts\":{\"apple\":\"1\",\"zebra\":\"2\"}"));
    }

    #[test]
    fn encoder_arrays_normalize_byte_equal() {
        let rendered = render_canonical(&[
            ("rule_id", FieldValue::Text("no-unexpected-queue")),
            ("scope_id", FieldValue::Text("virtio-queues")),
            ("result", FieldValue::Text("conforms")),
            (
                "evidence_ids",
                FieldValue::Array(vec![FieldValue::Text("ev-1")]),
            ),
            ("missing_sources", FieldValue::Array(vec![])),
            ("detail_gaps", FieldValue::Array(vec![])),
            ("exceptions_applied", FieldValue::Array(vec![])),
            ("clock_domain", FieldValue::Text("guest_monotonic_active")),
            (
                "reason",
                FieldValue::Text("quiet ledger; next check again."),
            ),
        ])
        .unwrap();
        assert_eq!(normalize_record(&rendered).unwrap(), rendered);
    }

    #[test]
    fn legacy_envelope_has_no_canonical_order() {
        let line = "{\"schema_version\":\"0.3.0\",\"session_id\":\"s\",\"seq\":\"0\",\
            \"ts_ns\":\"1\",\"kind\":\"marker\",\"source\":{\"hook\":\"h\",\"backend\":\"b\",\
            \"profile_id\":\"p\",\"measurement\":\"observed\",\"correlation\":\"direct\"},\
            \"data\":{\"text\":\"note\"}}";
        let err = normalize_record(line).unwrap_err();
        assert_eq!(err.what, "kind");
    }

    #[test]
    fn seal_parses_empty_and_extension_forms() {
        let kinds = "\"bounce_attempt\":\"0\",\"map_result\":\"0\",\"unmap\":\"0\",\"copy\":\"0\",\
            \"sync_request\":\"0\",\"transition_result\":\"0\",\"pool_sample\":\"0\",\"gap\":\"0\",\
            \"marker\":\"0\",\"counter_snapshot\":\"0\"";
        let empty = format!(
            "{{\"algorithm\":\"sha256\",\"events_bytes\":\"0\",\"line_count\":\"0\",\
            \"first_seq\":null,\"last_seq\":null,\"events_sha256\":\"{EMPTY_SHA256}\",\
            \"kinds\":{{{kinds}}}}}"
        );
        let seal = parse_integrity_seal(&empty).unwrap();
        assert_eq!(seal.lines, 0);
        assert_eq!(seal.first, None);
        let extended = format!(
            "{{\"algorithm\":\"sha256\",\"events_bytes\":\"10\",\"line_count\":\"1\",\
            \"first_seq\":\"0\",\"last_seq\":\"0\",\"events_sha256\":\"{}\",\
            \"kinds\":{{{kinds},\"exposure_fact\":\"1\"}}}}",
            "0".repeat(64)
        );
        let seal = parse_integrity_seal(&extended).unwrap();
        assert_eq!(seal.kinds.len(), 11);
        let kinds2 = kinds.replacen("\"marker\":\"0\"", "\"marker\":\"1\"", 1);
        let legacy = format!(
            "{{\"algorithm\":\"sha256\",\"events_bytes\":\"10\",\"line_count\":\"1\",\
            \"first_seq\":\"0\",\"last_seq\":\"0\",\"events_sha256\":\"{}\",\
            \"kinds\":{{{kinds2}}}}}",
            "0".repeat(64)
        );
        let seal = parse_integrity_seal(&legacy).unwrap();
        assert_eq!(seal.kinds.len(), 10);
        let bogus = legacy.replacen("\"gap\":\"0\"", "\"gap\":\"0\",\"bogus\":\"0\"", 1);
        assert!(parse_integrity_seal(&bogus).is_err());
    }

    #[test]
    fn evidence_containment() {
        let clean = [
            EvidenceKey {
                evidence_id: "ev-1",
                source_id: "sharing-census",
                epoch: 7,
            },
            EvidenceKey {
                evidence_id: "ev-2",
                source_id: "sharing-census",
                epoch: 7,
            },
        ];
        check_evidence_keys(&clean).unwrap();
        let duplicate = [
            EvidenceKey {
                evidence_id: "ev-1",
                source_id: "sharing-census",
                epoch: 7,
            },
            EvidenceKey {
                evidence_id: "ev-1",
                source_id: "object-lineage",
                epoch: 7,
            },
        ];
        assert_eq!(
            check_evidence_keys(&duplicate).unwrap_err().what,
            "evidence_id"
        );
        let mixed = [
            EvidenceKey {
                evidence_id: "ev-1",
                source_id: "sharing-census",
                epoch: 7,
            },
            EvidenceKey {
                evidence_id: "ev-2",
                source_id: "sharing-census",
                epoch: 8,
            },
        ];
        assert_eq!(check_evidence_keys(&mixed).unwrap_err().what, "source_id");
    }

    #[test]
    fn evidence_containment_scales_linearly() {
        fn elapsed_for(count: usize) -> std::time::Duration {
            let ids: Vec<String> = (0..count).map(|index| format!("ev-{index:05}")).collect();
            let keys: Vec<EvidenceKey<'_>> = ids
                .iter()
                .map(|id| EvidenceKey {
                    evidence_id: id,
                    source_id: "sharing-census",
                    epoch: 7,
                })
                .collect();
            // Best of three runs, to smooth scheduling noise.
            let mut best = std::time::Duration::MAX;
            for _ in 0..3 {
                let start = std::time::Instant::now();
                check_evidence_keys(&keys).unwrap();
                best = best.min(start.elapsed());
            }
            best
        }
        // A busy machine can slow one pair; quadratic cost fails every pair.
        let mut pairs = Vec::new();
        for _ in 0..10 {
            let (small, big) = (elapsed_for(10_000), elapsed_for(20_000));
            if big < small * 3 {
                return;
            }
            pairs.push((small, big));
        }
        panic!("doubled input must cost well under 3x, took {pairs:?}");
    }

    /// One settled quality channel with measured zero loss.
    fn settled_channel() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("status", FieldValue::Text("complete_for_scope")),
            ("loss_count", FieldValue::UInt(0)),
        ])
    }

    /// Session handle shared by every probe snapshot line.
    const PROBE_SESSION: &str = "sealed-probe-1";
    /// Coverage identity shared by probe snapshots: fact lines
    /// bind against rows carrying this source and profile.
    const PROBE_SOURCE_ID: &str = "sharing-census";
    const PROBE_PROFILE_ID: &str = "synthetic-census-1";

    /// Canonical fact-data fields; tests mutate single leaves from these.
    type FactData = Vec<(&'static str, FieldValue<'static>)>;

    /// One valid fact-data field list carrying the given enum labels.
    fn default_fact_data(semantics: &'static str, clock_domain: &'static str) -> FactData {
        let quality = FieldValue::Object(vec![
            ("detail", settled_channel()),
            ("aggregate", settled_channel()),
            ("identity", settled_channel()),
            ("baseline", settled_channel()),
            ("terminal", settled_channel()),
        ]);
        vec![
            ("evidence_id", FieldValue::Text("ev-1")),
            ("source_id", FieldValue::Text(PROBE_SOURCE_ID)),
            ("epoch", FieldValue::UInt(7)),
            ("operation_id", FieldValue::Text("op-1")),
            ("kind", FieldValue::Text("census-entry")),
            ("direction", FieldValue::Text("egress")),
            ("generation", FieldValue::UInt(1)),
            ("offset", FieldValue::UInt(0)),
            ("length_bytes", FieldValue::UInt(4096)),
            ("native_result", FieldValue::Int(0)),
            ("caller_class", FieldValue::Text("allocator")),
            ("peer_class", FieldValue::Text("none-observed")),
            ("clock_domain", FieldValue::Text(clock_domain)),
            (
                "observed_interval",
                FieldValue::Object(vec![
                    ("start", FieldValue::UInt(1_000_000_000)),
                    ("end", FieldValue::UInt(1_000_000_100)),
                    ("uncertainty", FieldValue::UInt(50)),
                ]),
            ),
            ("semantics", FieldValue::Text(semantics)),
            ("quality", quality),
        ]
    }

    /// Replace one known fact-data field in place.
    fn set_field(data: &mut FactData, key: &str, value: FieldValue<'static>) {
        let slot = data
            .iter_mut()
            .find(|(seen, _)| *seen == key)
            .expect("known fact field");
        slot.1 = value;
    }

    /// Settled quality with one channel reporting the given status.
    fn quality_with_status(channel: &'static str, status: &'static str) -> FieldValue<'static> {
        let mut channels: Vec<(&'static str, FieldValue<'static>)> = Vec::new();
        for name in ["detail", "aggregate", "identity", "baseline", "terminal"] {
            let state = if name == channel {
                status
            } else {
                "complete_for_scope"
            };
            channels.push((
                name,
                FieldValue::Object(vec![
                    ("status", FieldValue::Text(state)),
                    ("loss_count", FieldValue::UInt(0)),
                ]),
            ));
        }
        FieldValue::Object(channels)
    }

    fn probe_source() -> FieldValue<'static> {
        probe_source_with("observed", "direct")
    }

    /// One envelope source block carrying the given labels.
    fn probe_source_with(
        measurement: &'static str,
        correlation: &'static str,
    ) -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("hook", FieldValue::Text("synthetic:exposure")),
            ("backend", FieldValue::Text("synthetic")),
            ("profile_id", FieldValue::Text(PROBE_PROFILE_ID)),
            ("measurement", FieldValue::Text(measurement)),
            ("correlation", FieldValue::Text(correlation)),
        ])
    }

    /// One canonical fact line at the given sequence position.
    fn fact_line(seq: u64, data: FactData) -> String {
        fact_line_with_source(seq, data, probe_source())
    }

    /// One canonical fact line carrying the given source block.
    fn fact_line_with_source(seq: u64, data: FactData, source: FieldValue<'_>) -> String {
        render_canonical(&[
            ("schema_version", FieldValue::Text("0.3.0")),
            ("session_id", FieldValue::Text(PROBE_SESSION)),
            ("seq", FieldValue::UInt(seq)),
            ("ts_ns", FieldValue::UInt(1_100_000_000 + seq)),
            ("kind", FieldValue::Text(EXPOSURE_FACT_KIND)),
            ("source", source),
            ("data", FieldValue::Object(data)),
        ])
        .unwrap()
    }

    /// One canonical marker line; `None` drops the payload entirely.
    fn marker_line(seq: u64, data: Option<FieldValue<'_>>) -> String {
        legacy_line(seq, "marker", Some(1_300_000_000), probe_source(), data)
    }

    /// One canonical legacy line; `None` timestamp or payload drops it.
    fn legacy_line(
        seq: u64,
        kind: &'static str,
        ts_ns: Option<u64>,
        source: FieldValue<'_>,
        data: Option<FieldValue<'_>>,
    ) -> String {
        let mut fields: Vec<(&str, FieldValue)> = vec![
            ("schema_version", FieldValue::Text("0.3.0")),
            ("session_id", FieldValue::Text(PROBE_SESSION)),
            ("seq", FieldValue::UInt(seq)),
        ];
        if let Some(stamp) = ts_ns {
            fields.push(("ts_ns", FieldValue::UInt(stamp)));
        }
        fields.push(("kind", FieldValue::Text(kind)));
        fields.push(("source", source));
        if let Some(payload) = data {
            fields.push(("data", payload));
        }
        render_canonical(&fields).unwrap()
    }

    /// One valid bounce-attempt payload.
    fn bounce_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("device_id", FieldValue::Text("dev-1")),
            ("requested_bytes", FieldValue::UInt(4096)),
            ("forced", FieldValue::Bool(false)),
            ("operation_id", FieldValue::Text("op-9")),
        ])
    }

    /// One canonical bounce-attempt line carrying the given payload.
    fn bounce_line(seq: u64, data: FieldValue<'static>) -> String {
        legacy_line(
            seq,
            "bounce_attempt",
            Some(1_300_000_000),
            probe_source(),
            Some(data),
        )
    }

    /// One canonical line under an explicit contract version, with an
    /// optional observer context.
    fn versioned_line(
        seq: u64,
        version: &'static str,
        kind: &'static str,
        source: FieldValue<'_>,
        data: FieldValue<'_>,
        observer: Option<FieldValue<'_>>,
    ) -> String {
        let mut fields: Vec<(&str, FieldValue)> = vec![
            ("schema_version", FieldValue::Text(version)),
            ("session_id", FieldValue::Text(PROBE_SESSION)),
            ("seq", FieldValue::UInt(seq)),
            ("ts_ns", FieldValue::UInt(1_300_000_000 + seq)),
            ("kind", FieldValue::Text(kind)),
            ("source", source),
        ];
        if let Some(context) = observer {
            fields.push(("observer_context", context));
        }
        fields.push(("data", data));
        render_canonical(&fields).unwrap()
    }

    /// One valid map-result payload: a successful known mapping.
    fn map_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("success", FieldValue::Bool(true)),
            ("mapping_id", FieldValue::Text("m-1")),
            ("return_code", FieldValue::Int(0)),
            ("mapped_bytes", FieldValue::UInt(4096)),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Text("known")),
        ])
    }

    /// One valid unmap payload: a known wire release.
    fn unmap_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("mapping_id", FieldValue::Text("m-1")),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Text("known")),
        ])
    }

    /// One valid copy payload: an observed CPU bounce copy.
    fn copy_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("direction", FieldValue::Text("original_to_bounce")),
            ("bytes", FieldValue::UInt(512)),
        ])
    }

    /// One valid sync-request payload: a known-offset request.
    fn sync_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("offset_known", FieldValue::Bool(true)),
            ("offset", FieldValue::UInt(128)),
            ("length", FieldValue::UInt(512)),
        ])
    }

    /// One valid transition-result payload: a shared conversion.
    fn transition_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("region_id", FieldValue::Text("r-1")),
            ("requested_state", FieldValue::Text("shared")),
            ("success", FieldValue::Bool(true)),
            ("return_code", FieldValue::Int(0)),
            ("offset", FieldValue::UInt(0)),
            ("length", FieldValue::UInt(4096)),
        ])
    }

    /// One valid pool-sample payload: a byte-unit reading.
    fn pool_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("pool_id", FieldValue::Text("swiotlb")),
            ("used_bytes", FieldValue::UInt(1024)),
            ("capacity_bytes", FieldValue::UInt(4096)),
            ("unit", FieldValue::Text("bytes")),
        ])
    }

    /// One valid gap payload: a measured detail loss.
    fn gap_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("channel", FieldValue::Text("detail")),
            ("lost_count", FieldValue::UInt(3)),
            ("reason", FieldValue::Text("ring full")),
            ("window_start_ns", FieldValue::UInt(100)),
            ("window_end_ns", FieldValue::UInt(200)),
        ])
    }

    /// One valid counter-snapshot payload: a profile-scoped reading.
    fn counter_payload() -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("counter_id", FieldValue::Text("swiotlb.bounce_attempts")),
            ("epoch", FieldValue::UInt(7)),
            (
                "scope",
                FieldValue::Object(vec![("profile_id", FieldValue::Text("p-1"))]),
            ),
            ("value", FieldValue::UInt(42)),
            ("unit", FieldValue::Text("count")),
        ])
    }

    /// One envelope source block with one leaf replaced.
    fn probe_source_leaf<'a>(leaf: &str, value: FieldValue<'a>) -> FieldValue<'a> {
        let mut fields: Vec<(&str, FieldValue)> = vec![
            ("hook", FieldValue::Text("synthetic:exposure")),
            ("backend", FieldValue::Text("synthetic")),
            ("profile_id", FieldValue::Text(PROBE_PROFILE_ID)),
            ("measurement", FieldValue::Text("observed")),
            ("correlation", FieldValue::Text("direct")),
        ];
        let slot = fields
            .iter_mut()
            .find(|(seen, _)| *seen == leaf)
            .expect("known source leaf");
        slot.1 = value;
        FieldValue::Object(fields)
    }

    /// One sealed snapshot carrying exactly the given literal lines.
    ///
    /// Each line renders through the canonical encoder and the seal
    /// commits to the literal bytes, so only the shape gates can
    /// refuse: any other refusal would be a builder bug.
    fn sealed_lines_snapshot(lines: &[String], facts: u64, markers: u64) -> String {
        sealed_counted_snapshot(lines, facts, markers, 0)
    }

    /// One sealed snapshot with explicit coverage rows.
    ///
    /// Rows arrive as rendered sources-array JSON: most probes use
    /// the default probe row, while binding tests state their own.
    fn sealed_lines_snapshot_with_rows(
        lines: &[String],
        facts: u64,
        markers: u64,
        rows: &str,
    ) -> String {
        sealed_counted_snapshot_with_rows(lines, facts, markers, 0, rows)
    }

    /// One coverage row binding a source and profile over the probe window.
    fn coverage_row(source: &str, profile: &str) -> String {
        format!(
            "{{\"source_id\":\"{source}\",\"profile_id\":\"{profile}\",\
            \"window\":{{\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"}}}}"
        )
    }

    /// Default probe coverage: the probe source and profile.
    fn default_coverage_rows() -> String {
        coverage_row(PROBE_SOURCE_ID, PROBE_PROFILE_ID)
    }

    /// One sealed snapshot with an explicit bounce-attempt count.
    fn sealed_counted_snapshot(lines: &[String], facts: u64, markers: u64, bounces: u64) -> String {
        sealed_counted_snapshot_with_rows(lines, facts, markers, bounces, &default_coverage_rows())
    }

    /// One sealed snapshot with explicit counts and coverage rows.
    fn sealed_counted_snapshot_with_rows(
        lines: &[String],
        facts: u64,
        markers: u64,
        bounces: u64,
        rows: &str,
    ) -> String {
        assert!(!lines.is_empty(), "probe snapshot carries lines");
        let literal: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let entries: Vec<String> = lines
            .iter()
            .map(|line| {
                format!("{line}\n")
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            })
            .collect();
        let bytes = literal.len();
        let digest = sha256_hex(literal.as_bytes());
        let count = lines.len() as u64;
        let kinds = format!(
            "\"bounce_attempt\":\"{bounces}\",\"map_result\":\"0\",\"unmap\":\"0\",\"copy\":\"0\",\
            \"sync_request\":\"0\",\"transition_result\":\"0\",\"pool_sample\":\"0\",\"gap\":\"0\",\
            \"marker\":\"{markers}\",\"counter_snapshot\":\"0\",\"exposure_fact\":\"{facts}\""
        );
        let integrity = format!(
            "{{\"algorithm\":\"sha256\",\"events_bytes\":\"{bytes}\",\"line_count\":\"{count}\",\
            \"first_seq\":\"0\",\"last_seq\":\"{}\",\"events_sha256\":\"{digest}\",\
            \"kinds\":{{{kinds}}}}}",
            count - 1
        );
        let rendered = entries
            .iter()
            .map(|entry| format!("\"{entry}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"session\":{{\"schema_version\":\"0.3.2\",\
            \"session_id\":\"{PROBE_SESSION}\",\
            \"device_catalog\":{{\"devices\":[{{\"device_id\":\"dev-1\",\"name\":\"probe\",\"identity_status\":\"resolved\"}}]}},\
            \"exposure\":{{\"sources\":[{rows}]}},\
            \"capture\":{{\"window\":{{\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"}},\"integrity\":{integrity}}}}},\
            \"event_lines\":[{rendered}]}}"
        )
    }

    /// Escape literal lines into snapshot string entries.
    fn escape_entries(lines: &[String]) -> (String, Vec<String>) {
        let literal: String = lines.iter().map(|line| format!("{line}\n")).collect();
        let entries: Vec<String> = lines
            .iter()
            .map(|line| {
                format!("{line}\n")
                    .replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('\n', "\\n")
            })
            .collect();
        (literal, entries)
    }

    /// One sealed exposure snapshot with explicit per-kind counts.
    ///
    /// Unlisted kinds commit zero; the exposure-fact count rides in
    /// the same table. Only the shape gates can refuse the lines.
    fn sealed_kind_snapshot(lines: &[String], counts: &[(&str, u64)]) -> String {
        assert!(!lines.is_empty(), "probe snapshot carries lines");
        let (literal, entries) = escape_entries(lines);
        let bytes = literal.len();
        let digest = sha256_hex(literal.as_bytes());
        let count = lines.len() as u64;
        let mut table = String::new();
        for (index, name) in INTEGRITY_KINDS.iter().enumerate() {
            let committed = counts
                .iter()
                .find(|(seen, _)| seen == name)
                .map(|(_, total)| *total)
                .unwrap_or(0);
            if index > 0 {
                table.push(',');
            }
            table.push_str(&format!("\"{name}\":\"{committed}\""));
        }
        let integrity = format!(
            "{{\"algorithm\":\"sha256\",\"events_bytes\":\"{bytes}\",\"line_count\":\"{count}\",\
            \"first_seq\":\"0\",\"last_seq\":\"{}\",\"events_sha256\":\"{digest}\",\
            \"kinds\":{{{table}}}}}",
            count - 1
        );
        let rendered = entries
            .iter()
            .map(|entry| format!("\"{entry}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"session\":{{\"schema_version\":\"0.3.2\",\
            \"session_id\":\"{PROBE_SESSION}\",\
            \"device_catalog\":{{\"devices\":[{{\"device_id\":\"dev-1\",\"name\":\"probe\",\"identity_status\":\"resolved\"}}]}},\
            \"capture\":{{\"window\":{{\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"}},\"integrity\":{integrity}}}}},\
            \"event_lines\":[{rendered}]}}"
        )
    }

    /// One sealed ordinary snapshot: a 0.1.6 session with a ten-key
    /// kinds table committing to exactly the given literal lines.
    fn sealed_legacy_snapshot(lines: &[String], counts: &[(&str, u64)]) -> String {
        assert!(!lines.is_empty(), "probe snapshot carries lines");
        let (literal, entries) = escape_entries(lines);
        let bytes = literal.len();
        let digest = sha256_hex(literal.as_bytes());
        let count = lines.len() as u64;
        let mut table = String::new();
        let mut first = true;
        for name in INTEGRITY_KINDS {
            if name == EXPOSURE_FACT_KIND {
                continue;
            }
            let committed = counts
                .iter()
                .find(|(seen, _)| *seen == name)
                .map(|(_, total)| *total)
                .unwrap_or(0);
            if !first {
                table.push(',');
            }
            first = false;
            table.push_str(&format!("\"{name}\":\"{committed}\""));
        }
        let integrity = format!(
            "{{\"algorithm\":\"sha256\",\"events_bytes\":\"{bytes}\",\"line_count\":\"{count}\",\
            \"first_seq\":\"0\",\"last_seq\":\"{}\",\"events_sha256\":\"{digest}\",\
            \"kinds\":{{{table}}}}}",
            count - 1
        );
        let rendered = entries
            .iter()
            .map(|entry| format!("\"{entry}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!(
            "{{\"session\":{{\"schema_version\":\"0.1.6\",\
            \"session_id\":\"{PROBE_SESSION}\",\
            \"device_catalog\":{{\"devices\":[{{\"device_id\":\"dev-1\",\"name\":\"probe\",\"identity_status\":\"resolved\"}}]}},\
            \"capture\":{{\"window\":{{\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"}},\"integrity\":{integrity}}}}},\
            \"event_lines\":[{rendered}]}}"
        )
    }

    /// One sealed single-fact snapshot carrying the given enum labels.
    fn sealed_fact_snapshot(semantics: &'static str, clock_domain: &'static str) -> String {
        let line = fact_line(0, default_fact_data(semantics, clock_domain));
        sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0)
    }

    /// One sealed single-fact snapshot with mutated fact data.
    fn sealed_mutated_fact(mutate: fn(&mut FactData)) -> String {
        let mut data = default_fact_data("inventory", "guest_monotonic_active");
        mutate(&mut data);
        let line = fact_line(0, data);
        sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0)
    }

    fn break_peer_class(data: &mut FactData) {
        set_field(data, "peer_class", FieldValue::Text("unknown-peer"));
    }

    fn break_interval_order(data: &mut FactData) {
        set_field(
            data,
            "observed_interval",
            FieldValue::Object(vec![
                ("start", FieldValue::UInt(2_000_000_000)),
                ("end", FieldValue::UInt(1_000_000_100)),
                ("uncertainty", FieldValue::UInt(50)),
            ]),
        );
    }

    fn break_source(data: &mut FactData) {
        set_field(data, "source_id", FieldValue::Text("unknown-source"));
    }

    fn break_quality_status(data: &mut FactData) {
        set_field(
            data,
            "quality",
            quality_with_status("detail", "unknown-quality"),
        );
    }

    fn break_stray_parent_reason(data: &mut FactData) {
        data.push((
            "parent_operation_id_reason",
            FieldValue::Text("unknown-parent"),
        ));
    }

    fn break_native_reason(data: &mut FactData) {
        set_field(data, "native_result", FieldValue::Null);
    }

    fn break_evidence_id(data: &mut FactData) {
        set_field(data, "evidence_id", FieldValue::Text(""));
    }

    #[test]
    fn direct_capture_seal_preserves_snapshot_results_and_errors() {
        let session = include_str!("../../examples/ordinary-dma-synthetic/session.json");
        let events = include_str!("../../examples/ordinary-dma-synthetic/events.ndjson");
        let reference = |lines: &str| verify_sealed_snapshot(&snapshot_json(session, lines));
        assert!(reference(events).unwrap().commitment_verified());
        let mut reordered: Vec<&str> = events.split_inclusive('\n').collect();
        reordered.swap(0, 1);
        for input in [
            events.to_string(),
            events.trim_end_matches('\n').to_string(),
            events.replacen('\n', "\r\n", 1),
            reordered.concat(),
            String::new(),
        ] {
            assert_eq!(
                verify_capture_lines(
                    session,
                    SnapshotLines(
                        input.split_inclusive('\n').map(Ok),
                        std::marker::PhantomData
                    )
                ),
                reference(&input)
            );
        }
    }

    #[test]
    fn workload_capture_seal_requires_bound_v4_exposure_records() {
        use crate::model::encode::encode_session;
        use crate::model::workload::{WorkloadBoundary, WorkloadReceipt};

        // Use the ordinary DMA synthetic fixture's admitted exposure lines;
        // the additional boundary is authored test input, not a live claim.
        let original = include_str!("../../examples/ordinary-dma-synthetic/session.json");
        let events = include_str!("../../examples/ordinary-dma-synthetic/events.ndjson");
        let verify = |session: &str| {
            verify_capture_lines(
                session,
                SnapshotLines(
                    events.split_inclusive('\n').map(Ok),
                    std::marker::PhantomData,
                ),
            )
        };
        let mut session = parse_session(original.as_bytes()).unwrap();
        assert!(session.synthetic);
        let floor = session.window_start_ns;
        let ceiling = session.window_end_ns - 1;
        session.workload_boundary = Some(WorkloadBoundary {
            readiness_ns: floor,
            active_end_ns: ceiling,
            requested_follow_up_ns: 10_000_000,
            rejected: false,
            receipt: Some(WorkloadReceipt {
                completion_earliest_ns: floor,
                completion_latest_ns: floor + 1,
                received_ns: floor + 2,
            }),
        });
        session.commitment.version = "4".into();
        session.commitment.sealed_sha256 =
            sha256_hex(canonical_commitment(&session).unwrap().as_bytes());
        let sealed = encode_session(&session).unwrap();
        let verified = verify(&sealed).unwrap();
        assert!(verified.verified() && verified.commitment_verified());
        assert_eq!(verified.lines(), events.lines().count() as u64);

        // Same records and a syntactically valid but changed marker are
        // invalid, not a downgrade to event-only verification.
        session.workload_boundary.as_mut().unwrap().active_end_ns -= 1;
        let tampered = encode_session(&session).unwrap();
        assert_ne!(sealed, tampered);
        assert!(verify(&tampered).is_err());

        session.workload_boundary = None;
        session.commitment.version = "3".into();
        session.has_commitment = false;
        let uncommitted = verify(&encode_session(&session).unwrap()).unwrap();
        assert!(uncommitted.verified());
        assert!(!uncommitted.commitment_verified());
    }

    #[test]
    fn snapshot_splice_preserves_literal_line_bytes() {
        // The splice carries literal line bytes into event_lines:
        // a missing final newline or CRLF endings change the
        // spliced snapshot, so the seal binds them instead of
        // re-normalizing them away. Every snapshot consumer
        // (compare both sides, the report --policy path) inherits
        // the binding through this constructor.
        //
        // RED: str::lines() rebuilds endings.
        let session = "{\"session_id\":\"probe\"}";
        let intact = snapshot_json(session, "{\"a\":1}\n{\"b\":2}\n");
        assert!(
            intact.contains("\"event_lines\": [\"{\\\"a\\\":1}\\n\",\"{\\\"b\\\":2}\\n\"]"),
            "intact splice: {intact}"
        );
        let stripped = snapshot_json(session, "{\"a\":1}\n{\"b\":2}");
        assert_ne!(stripped, intact, "missing final newline changes the splice");
        assert!(
            stripped.contains("\"{\\\"b\\\":2}\"]"),
            "unterminated tail rides as-is: {stripped}"
        );
        let crlf = snapshot_json(session, "{\"a\":1}\r\n{\"b\":2}\r\n");
        assert_ne!(crlf, intact, "CRLF changes the splice");
    }

    #[test]
    fn seal_refuses_unknown_fact_enums() {
        let bad_semantics = sealed_fact_snapshot("guess", "guest_monotonic_active");
        let report = verify_sealed_snapshot(&bad_semantics).expect("tainted parses");
        assert!(!report.verified, "unknown semantics cannot verify");
        let bad_clock = sealed_fact_snapshot("inventory", "wall_clock");
        let report = verify_sealed_snapshot(&bad_clock).expect("tainted parses");
        assert!(!report.verified, "unknown clock domain cannot verify");
    }

    #[test]
    fn fact_interval_past_window_end_fails_seal() {
        let mut data = default_fact_data("inventory", "guest_monotonic_active");
        set_field(
            &mut data,
            "observed_interval",
            FieldValue::Object(vec![
                ("start", FieldValue::UInt(1_000_000_000)),
                ("end", FieldValue::UInt(9_000_000_000)),
                ("uncertainty", FieldValue::UInt(0)),
            ]),
        );
        let line = fact_line(0, data);
        let snapshot = sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0);
        let report = verify_sealed_snapshot(&snapshot).expect("parses");
        assert!(
            !report.verified,
            "observation past capture end cannot verify"
        );
    }

    #[test]
    fn fact_interval_end_is_exclusive_like_the_envelope() {
        // The capture window is [1s, 4s): an interval touching the
        // end refuses, one ending a tick inside verifies.
        let cased = |end: u64| {
            let mut data = default_fact_data("inventory", "guest_monotonic_active");
            set_field(
                &mut data,
                "observed_interval",
                FieldValue::Object(vec![
                    ("start", FieldValue::UInt(1_000_000_000)),
                    ("end", FieldValue::UInt(end)),
                    ("uncertainty", FieldValue::UInt(0)),
                ]),
            );
            let line = fact_line(0, data);
            sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0)
        };
        let report = verify_sealed_snapshot(&cased(4_000_000_000)).expect("parses");
        assert!(
            !report.verified,
            "interval ending exactly at capture end cannot verify"
        );
        let report = verify_sealed_snapshot(&cased(3_999_999_999)).expect("parses");
        assert!(report.verified, "interval inside the window verifies");
    }

    #[test]
    fn cross_clock_facts_skip_the_window_comparison() {
        // A boottime interval is incommensurable with the monotonic
        // window: numerically out-of-window endpoints seal on
        // integrity plus shape, never on a false comparison.
        let mut data = default_fact_data("inventory", "guest_boottime_elapsed");
        set_field(
            &mut data,
            "observed_interval",
            FieldValue::Object(vec![
                ("start", FieldValue::UInt(9_000_000_000)),
                ("end", FieldValue::UInt(9_000_000_100)),
                ("uncertainty", FieldValue::UInt(0)),
            ]),
        );
        let line = fact_line(0, data);
        let snapshot = sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0);
        let report = verify_sealed_snapshot(&snapshot).expect("parses");
        assert!(report.verified, "cross-clock facts skip window containment");
    }

    #[test]
    fn seal_checks_device_membership_like_the_reader() {
        let line = versioned_line(
            0,
            "0.1.1",
            "bounce_attempt",
            probe_source(),
            bounce_payload(),
            None,
        );
        let snapshot =
            sealed_legacy_snapshot(std::slice::from_ref(&line), &[("bounce_attempt", 1)]);
        let report = verify_sealed_snapshot(&snapshot).expect("parses");
        assert!(report.verified, "catalog device verifies");
        // The digest covers the lines, not the session: swapping
        // the catalog entry keeps the bytes committed while
        // breaking membership.
        let unlisted = snapshot.replacen(
            r#""device_id":"dev-1","name":"probe""#,
            r#""device_id":"dev-2","name":"probe""#,
            1,
        );
        assert_ne!(unlisted, snapshot);
        let report = verify_sealed_snapshot(&unlisted).expect("parses");
        assert!(
            !report.verified,
            "bounce naming an unlisted device cannot verify"
        );
    }

    #[test]
    fn legacy_census_rejects_exposure_fact_key() {
        let line = versioned_line(
            0,
            "0.1.1",
            "bounce_attempt",
            probe_source(),
            bounce_payload(),
            None,
        );
        let snapshot =
            sealed_legacy_snapshot(std::slice::from_ref(&line), &[("bounce_attempt", 1)]);
        let tainted = snapshot.replacen(
            r#""counter_snapshot":"0""#,
            r#""counter_snapshot":"0","exposure_fact":"0""#,
            1,
        );
        assert_ne!(tainted, snapshot);
        let report = verify_sealed_snapshot(&tainted).expect("parses");
        assert!(!report.verified, "legacy census cannot name exposure facts");
    }

    #[test]
    fn fact_profile_must_match_coverage_claim() {
        let line = fact_line(0, default_fact_data("inventory", "guest_monotonic_active"));
        let cover =
            |rows: &str| sealed_lines_snapshot_with_rows(std::slice::from_ref(&line), 1, 0, rows);
        let row = |profile: &str, start: &str, end: &str| {
            format!(
                r#"{{"source_id":"sharing-census","profile_id":"{profile}","window":{{"start_ns":"{start}","end_ns":"{end}"}}}}"#
            )
        };
        // The fact line records at 1.1s under synthetic-census-1: a
        // row vouching that profile over [1s, 4s) binds it.
        let report = verify_sealed_snapshot(&cover(&row(
            "synthetic-census-1",
            "1000000000",
            "4000000000",
        )))
        .expect("parses");
        assert!(report.verified, "matching coverage verifies");
        let report =
            verify_sealed_snapshot(&cover(&row("other-profile", "1000000000", "4000000000")))
                .expect("parses");
        assert!(
            !report.verified,
            "line profile must match its coverage claim"
        );
        // Same profile, disjoint window: the line's timestamp must
        // fall in the row's window, not just its profile set.
        let report = verify_sealed_snapshot(&cover(&row(
            "synthetic-census-1",
            "2000000000",
            "4000000000",
        )))
        .expect("parses");
        assert!(
            !report.verified,
            "line timestamp must fall in the row window"
        );
        // Two rows over disjoint windows: swapping the first row's
        // profile unbinds the line even though the second row still
        // claims its profile.
        let pair = format!(
            "{},{}",
            row("other-profile", "1000000000", "2000000000"),
            row("synthetic-census-1", "2000000000", "4000000000"),
        );
        let report = verify_sealed_snapshot(&cover(&pair)).expect("parses");
        assert!(!report.verified, "profile must match the covering row");
        // A windowless row degrades to the claimed profile
        // alone: row shape stays the usability reader's verdict,
        // not the seal's.
        let report = verify_sealed_snapshot(&cover(
            r#"{"source_id":"sharing-census","profile_id":"synthetic-census-1"}"#,
        ))
        .expect("parses");
        assert!(report.verified, "windowless claims keep profile binding");
        let report = verify_sealed_snapshot(&cover(
            r#"{"source_id":"sharing-census","profile_id":"other-profile"}"#,
        ))
        .expect("parses");
        assert!(!report.verified, "windowless claims still check profile");
        // A reversed window degrades the same way: the byte seal
        // holds while the verdict fails the row closed.
        let report = verify_sealed_snapshot(&cover(&row(
            "synthetic-census-1",
            "2000000000",
            "1000000000",
        )))
        .expect("parses");
        assert!(report.verified, "reversed windows keep the byte seal");
    }

    #[test]
    fn counter_snapshot_uses_baseline_floor() {
        // Window [1e9, 4e9) with a baseline cut at 999999999: a
        // counter at the cut verifies, a marker there does not,
        // and without the cut neither does. The seal covers
        // lines only, so the cut splices into the session.
        let shift = |line: String| line.replacen("1300000000", "999999999", 1);
        let counter = shift(versioned_line(
            0,
            "0.3.0",
            "counter_snapshot",
            probe_source(),
            counter_payload(),
            None,
        ));
        let marker = shift(marker_line(
            0,
            Some(FieldValue::Object(vec![(
                "text",
                FieldValue::Text("census sealed"),
            )])),
        ));
        let with_cut = |snapshot: String| {
            snapshot.replacen(
                r#""start_ns":"1000000000""#,
                r#""start_ns":"1000000000","baseline_start_ns":"999999999""#,
                1,
            )
        };
        let snap = sealed_kind_snapshot(std::slice::from_ref(&counter), &[("counter_snapshot", 1)]);
        let report = verify_sealed_snapshot(&with_cut(snap)).expect("parses");
        assert!(report.verified, "counter at baseline cut verifies");
        let snap = sealed_kind_snapshot(std::slice::from_ref(&marker), &[("marker", 1)]);
        let report = verify_sealed_snapshot(&with_cut(snap)).expect("parses");
        assert!(!report.verified, "marker below start cannot verify");
        let snap = sealed_kind_snapshot(std::slice::from_ref(&counter), &[("counter_snapshot", 1)]);
        let report = verify_sealed_snapshot(&snap).expect("parses");
        assert!(!report.verified, "counter below start needs the cut");
    }

    #[test]
    fn seal_treats_unknown_kinds_as_content_failures() {
        // Only known kinds can raise sequence errors; anything
        // else verifies false no matter its sequence number.
        let line = fact_line(0, default_fact_data("inventory", "guest_monotonic_active"));
        let strange = line
            .replacen("\"exposure_fact\"", "\"frobnicate\"", 1)
            .replacen("\"seq\":\"0\"", "\"seq\":\"5\"", 1);
        // Commit a marker count so the kind sum holds; the
        // line itself keeps its unknown kind.
        let snapshot = sealed_lines_snapshot(std::slice::from_ref(&strange), 0, 1);
        let report = verify_sealed_snapshot(&snapshot).expect("parses");
        assert!(
            !report.verified,
            "unknown kinds fail content, never framing"
        );
    }

    #[test]
    fn seal_checks_window_membership_not_spelling() {
        // Probe window is [1000000000, 4000000000), mirroring
        // the capture reader's start-inclusive, end-exclusive
        // rule. The seal commits to the shifted bytes, so only
        // the membership gate can refuse.
        let line = fact_line(0, default_fact_data("inventory", "guest_monotonic_active"));
        assert_eq!(line.matches("1100000000").count(), 1, "ts occurs once");
        for (stamp, want, why) in [
            ("999999999", false, "before start"),
            ("4000000000", false, "end is exclusive"),
            ("1000000000", true, "start is inclusive"),
            ("3999999999", true, "inside window"),
        ] {
            let shifted = line.replacen("1100000000", stamp, 1);
            let snapshot = sealed_lines_snapshot(std::slice::from_ref(&shifted), 1, 0);
            let report = verify_sealed_snapshot(&snapshot).expect("parses");
            assert_eq!(report.verified, want, "{why}");
        }
    }

    #[test]
    fn empty_stream_under_empty_window_verifies() {
        // An empty window matches no event, but an empty sealed
        // stream still verifies: the seal commits to zero bytes.
        let kinds = INTEGRITY_KINDS
            .iter()
            .map(|name| format!("\"{name}\":\"0\""))
            .collect::<Vec<_>>()
            .join(",");
        let snapshot = format!(
            r#"{{"session":{{"schema_version":"0.3.2","session_id":"empty-1","capture":{{"window":{{"start_ns":"100","end_ns":"100"}},"integrity":{{"algorithm":"sha256","events_bytes":"0","line_count":"0","first_seq":null,"last_seq":null,"events_sha256":"{EMPTY_SHA256}","kinds":{{{kinds}}}}}}}}},"event_lines":[]}}"#,
        );
        let report = verify_sealed_snapshot(&snapshot).expect("parses");
        assert!(report.verified, "empty sealed stream must verify");
    }

    #[test]
    fn empty_window_is_coherent_but_matches_nothing() {
        // Empty windows cohere (model-valid) but match no event;
        // reversed windows refuse.
        let session = |start: &str, end: &str| {
            vec![(
                "capture".to_string(),
                JsonValue::Object(vec![(
                    "window".to_string(),
                    JsonValue::Object(vec![
                        ("start_ns".to_string(), JsonValue::Str(start.to_string())),
                        ("end_ns".to_string(), JsonValue::Str(end.to_string())),
                    ]),
                )]),
            )]
        };
        assert_eq!(
            session_window(&session("100", "100")),
            Some((100, 100, None))
        );
        assert_eq!(session_window(&session("200", "100")), None);
        assert_eq!(session_window(&session("x", "100")), None);
    }

    #[test]
    fn baseline_cut_is_optional_but_canonical() {
        let session = |baseline: Option<&str>| {
            let mut window = vec![
                ("start_ns".to_string(), JsonValue::Str("100".to_string())),
                ("end_ns".to_string(), JsonValue::Str("200".to_string())),
            ];
            if let Some(cut) = baseline {
                window.push((
                    "baseline_start_ns".to_string(),
                    JsonValue::Str(cut.to_string()),
                ));
            }
            vec![(
                "capture".to_string(),
                JsonValue::Object(vec![("window".to_string(), JsonValue::Object(window))]),
            )]
        };
        assert_eq!(session_window(&session(None)), Some((100, 200, None)));
        assert_eq!(
            session_window(&session(Some("50"))),
            Some((100, 200, Some(50)))
        );
        assert_eq!(session_window(&session(Some("1x"))), None);
        assert_eq!(session_window(&session(Some("150"))), None);
    }

    #[test]
    fn seal_accepts_every_frozen_fact_enum() {
        for semantics in SEMANTICS {
            let snapshot = sealed_fact_snapshot(semantics, "guest_monotonic_active");
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            assert!(report.verified, "frozen semantics {semantics} must verify");
        }
        for clock in CLOCK_DOMAINS {
            let snapshot = sealed_fact_snapshot("inventory", clock);
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            assert!(report.verified, "frozen clock domain {clock} must verify");
        }
    }

    #[test]
    fn seal_refuses_invalid_fact_fields() {
        for (name, mutate) in [
            ("peer class", break_peer_class as fn(&mut FactData)),
            ("interval order", break_interval_order as fn(&mut FactData)),
            ("source", break_source as fn(&mut FactData)),
            ("quality status", break_quality_status as fn(&mut FactData)),
            (
                "stray parent reason",
                break_stray_parent_reason as fn(&mut FactData),
            ),
            ("native reason", break_native_reason as fn(&mut FactData)),
            ("evidence id", break_evidence_id as fn(&mut FactData)),
        ] {
            let snapshot = sealed_mutated_fact(mutate);
            let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
            assert!(!report.verified, "{name} cannot verify");
        }
    }

    #[test]
    fn seal_accepts_every_frozen_peer_class_source_and_status() {
        for peer in PEER_CLASSES {
            let mut data = default_fact_data("inventory", "guest_monotonic_active");
            set_field(&mut data, "peer_class", FieldValue::Text(peer));
            let line = fact_line(0, data);
            let snapshot = sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0);
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            assert!(report.verified, "frozen peer class {peer} must verify");
        }
        for source in EXPOSURE_SOURCES {
            let mut data = default_fact_data("inventory", "guest_monotonic_active");
            set_field(&mut data, "source_id", FieldValue::Text(source));
            let line = fact_line(0, data);
            let snapshot = sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0);
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            // Probe rows cover the probe source only: rowless
            // catalog sources fail binding, like the oracle.
            if source == PROBE_SOURCE_ID {
                assert!(report.verified, "rowed source {source} must verify");
            } else {
                assert!(
                    !report.verified,
                    "rowless source {source} must fail binding"
                );
            }
        }
        for status in QUALITY_STATUSES {
            let mut data = default_fact_data("inventory", "guest_monotonic_active");
            set_field(&mut data, "quality", quality_with_status("detail", status));
            let line = fact_line(0, data);
            let snapshot = sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0);
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            assert!(report.verified, "quality status {status} must verify");
        }
    }

    #[test]
    fn seal_refuses_malformed_non_fact_lines() {
        let marker = FieldValue::Object(vec![("text", FieldValue::Text("census sealed"))]);
        let control = vec![
            fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
            marker_line(1, Some(marker)),
        ];
        let report =
            verify_sealed_snapshot(&sealed_lines_snapshot(&control, 1, 1)).expect("control parses");
        assert!(report.verified, "valid marker must verify");

        let overlong = "x".repeat(257);
        let payloads: Vec<(&str, Option<FieldValue>)> = vec![
            ("missing payload", None),
            ("mistyped payload", Some(FieldValue::Text("nope"))),
            ("keyless payload", Some(FieldValue::Object(vec![]))),
            (
                "empty annotation",
                Some(FieldValue::Object(vec![("text", FieldValue::Text(""))])),
            ),
            (
                "overlong annotation",
                Some(FieldValue::Object(vec![(
                    "text",
                    FieldValue::Text(&overlong),
                )])),
            ),
            (
                "extra payload key",
                Some(FieldValue::Object(vec![
                    ("text", FieldValue::Text("census sealed")),
                    ("extra", FieldValue::Text("nope")),
                ])),
            ),
        ];
        for (name, payload) in payloads {
            let lines = vec![
                fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
                marker_line(1, payload),
            ];
            let report = verify_sealed_snapshot(&sealed_lines_snapshot(&lines, 1, 1))
                .expect("tainted parses");
            assert!(!report.verified, "marker with {name} cannot verify");
        }
    }

    fn empty_parent_reason(data: &mut FactData) {
        data.push(("parent_operation_id_reason", FieldValue::Text("")));
    }

    fn empty_object_reason(data: &mut FactData) {
        data.push(("object_token_reason", FieldValue::Text("")));
    }

    fn empty_native_reason(data: &mut FactData) {
        data.push(("native_result_reason", FieldValue::Text("")));
    }

    #[test]
    fn seal_refuses_explicit_empty_reasons() {
        for (name, mutate) in [
            ("parent", empty_parent_reason as fn(&mut FactData)),
            ("object", empty_object_reason as fn(&mut FactData)),
            ("native", empty_native_reason as fn(&mut FactData)),
        ] {
            let snapshot = sealed_mutated_fact(mutate);
            let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
            assert!(
                !report.verified,
                "explicit empty {name} reason cannot verify"
            );
        }
        // Absent reasons still verify: presence, not emptiness, is the gate.
        let bare = sealed_fact_snapshot("inventory", "guest_monotonic_active");
        let report = verify_sealed_snapshot(&bare).expect("control parses");
        assert!(report.verified, "absent reasons must verify");
        // A present null with a typed reason still verifies.
        let mut data = default_fact_data("inventory", "guest_monotonic_active");
        set_field(&mut data, "native_result", FieldValue::Null);
        data.push(("native_result_reason", FieldValue::Text("withheld")));
        let line = fact_line(0, data);
        let report =
            verify_sealed_snapshot(&sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0))
                .expect("control parses");
        assert!(report.verified, "null with a typed reason must verify");
    }

    #[test]
    fn seal_refuses_unknown_source_labels() {
        for (measurement, correlation) in [
            ("guess", "direct"),
            ("observed", "guess"),
            ("", "direct"),
            ("observed", ""),
        ] {
            let line = fact_line_with_source(
                0,
                default_fact_data("inventory", "guest_monotonic_active"),
                probe_source_with(measurement, correlation),
            );
            let report =
                verify_sealed_snapshot(&sealed_lines_snapshot(std::slice::from_ref(&line), 1, 0))
                    .expect("tainted parses");
            assert!(
                !report.verified,
                "fact with {measurement}/{correlation} cannot verify"
            );
            let marker = legacy_line(
                0,
                "marker",
                Some(1_300_000_000),
                probe_source_with(measurement, correlation),
                Some(FieldValue::Object(vec![(
                    "text",
                    FieldValue::Text("census sealed"),
                )])),
            );
            let report =
                verify_sealed_snapshot(&sealed_lines_snapshot(std::slice::from_ref(&marker), 0, 1))
                    .expect("tainted parses");
            assert!(
                !report.verified,
                "marker with {measurement}/{correlation} cannot verify"
            );
        }
    }

    #[test]
    fn seal_accepts_frozen_source_labels() {
        for measurement in MEASUREMENTS {
            for correlation in CORRELATIONS {
                let line = fact_line_with_source(
                    0,
                    default_fact_data("inventory", "guest_monotonic_active"),
                    probe_source_with(measurement, correlation),
                );
                let report = verify_sealed_snapshot(&sealed_lines_snapshot(
                    std::slice::from_ref(&line),
                    1,
                    0,
                ))
                .expect("control parses");
                assert!(
                    report.verified,
                    "frozen labels {measurement}/{correlation} must verify"
                );
            }
        }
    }

    #[test]
    fn seal_refuses_non_fact_envelope_breaks() {
        let marker = FieldValue::Object(vec![("text", FieldValue::Text("census sealed"))]);
        // A missing timestamp refuses.
        let lines = vec![
            fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
            legacy_line(1, "marker", None, probe_source(), Some(marker.clone())),
        ];
        let report =
            verify_sealed_snapshot(&sealed_lines_snapshot(&lines, 1, 1)).expect("tainted parses");
        assert!(!report.verified, "marker without ts_ns cannot verify");
        // A non-canonical timestamp refuses.
        let mistimed = legacy_line(
            1,
            "marker",
            Some(1_300_000_000),
            probe_source(),
            Some(marker),
        )
        .replacen("\"ts_ns\":\"1300000000\"", "\"ts_ns\":\"01\"", 1);
        let lines = vec![
            fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
            mistimed,
        ];
        let report =
            verify_sealed_snapshot(&sealed_lines_snapshot(&lines, 1, 1)).expect("tainted parses");
        assert!(
            !report.verified,
            "marker with non-canonical ts_ns cannot verify"
        );
        // A foreign schema version refuses.
        let lines = vec![
            fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
            marker_line(
                1,
                Some(FieldValue::Object(vec![("text", FieldValue::Text("x"))])),
            )
            .replacen(
                "\"schema_version\":\"0.3.0\"",
                "\"schema_version\":\"0.1.1\"",
                1,
            ),
        ];
        let report =
            verify_sealed_snapshot(&sealed_lines_snapshot(&lines, 1, 1)).expect("tainted parses");
        assert!(
            !report.verified,
            "marker with a foreign version cannot verify"
        );
        // An unknown kind refuses.
        let lines = vec![
            fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
            legacy_line(
                1,
                "frobnicate",
                Some(1_300_000_000),
                probe_source(),
                Some(FieldValue::Object(vec![(
                    "text",
                    FieldValue::Text("census sealed"),
                )])),
            ),
        ];
        let report =
            verify_sealed_snapshot(&sealed_lines_snapshot(&lines, 1, 1)).expect("tainted parses");
        assert!(!report.verified, "unknown kind cannot verify");
    }

    #[test]
    fn seal_validates_bounce_attempt_payloads() {
        let control = vec![
            fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
            bounce_line(1, bounce_payload()),
        ];
        let report = verify_sealed_snapshot(&sealed_counted_snapshot(&control, 1, 0, 1))
            .expect("control parses");
        assert!(report.verified, "valid bounce attempt must verify");

        let empty = FieldValue::Object(vec![]);
        let missing = FieldValue::Object(vec![
            ("requested_bytes", FieldValue::UInt(4096)),
            ("forced", FieldValue::Bool(false)),
            ("operation_id", FieldValue::Text("op-9")),
        ]);
        let mistyped = FieldValue::Object(vec![
            ("device_id", FieldValue::Text("dev-1")),
            ("requested_bytes", FieldValue::Text("01")),
            ("forced", FieldValue::Bool(false)),
            ("operation_id", FieldValue::Text("op-9")),
        ]);
        let unforced = FieldValue::Object(vec![
            ("device_id", FieldValue::Text("dev-1")),
            ("requested_bytes", FieldValue::UInt(4096)),
            ("forced", FieldValue::Text("false")),
            ("operation_id", FieldValue::Text("op-9")),
        ]);
        let padded = FieldValue::Object(vec![
            ("device_id", FieldValue::Text("dev-1")),
            ("requested_bytes", FieldValue::UInt(4096)),
            ("forced", FieldValue::Bool(false)),
            ("operation_id", FieldValue::Text("op-9")),
            ("extra", FieldValue::Text("nope")),
        ]);
        for (name, payload) in [
            ("empty payload", empty),
            ("missing device", missing),
            ("non-canonical bytes", mistyped),
            ("mistyped flag", unforced),
            ("extra key", padded),
        ] {
            let lines = vec![
                fact_line(0, default_fact_data("inventory", "guest_monotonic_active")),
                bounce_line(1, payload),
            ];
            let report = verify_sealed_snapshot(&sealed_counted_snapshot(&lines, 1, 0, 1))
                .expect("tainted parses");
            assert!(!report.verified, "bounce with {name} cannot verify");
        }
    }

    #[test]
    fn seal_dispatches_on_session_contract() {
        // A legacy session with valid 0.1.1 lines verifies under
        // legacy rules.
        let lines = vec![
            versioned_line(
                0,
                "0.1.1",
                "bounce_attempt",
                probe_source(),
                bounce_payload(),
                None,
            ),
            versioned_line(
                1,
                "0.1.1",
                "bounce_attempt",
                probe_source(),
                bounce_payload(),
                None,
            ),
        ];
        let snapshot = sealed_legacy_snapshot(&lines, &[("bounce_attempt", 2)]);
        let report = verify_sealed_snapshot(&snapshot).expect("legacy parses");
        assert!(report.verified, "valid legacy lines must verify");
        // An unknown session contract refuses even with valid lines.
        let forged = snapshot.replacen(
            "\"schema_version\":\"0.1.6\"",
            "\"schema_version\":\"9.9.9\"",
            1,
        );
        assert_ne!(forged, snapshot);
        let report = verify_sealed_snapshot(&forged).expect("forged parses");
        assert!(!report.verified, "unknown contract cannot verify");
        // A filtered session seals under the same contract.
        let filtered = snapshot.replacen(
            "\"schema_version\":\"0.1.6\"",
            "\"schema_version\":\"0.1.7\"",
            1,
        );
        assert_ne!(filtered, snapshot);
        let report = verify_sealed_snapshot(&filtered).expect("filtered parses");
        assert!(report.verified, "0.1.7 keeps the legacy contract");
        // A missing session contract refuses.
        let missing = snapshot.replacen("\"schema_version\":\"0.1.6\",", "", 1);
        assert_ne!(missing, snapshot);
        let report = verify_sealed_snapshot(&missing).expect("missing parses");
        assert!(!report.verified, "missing contract cannot verify");
        // An exposure fact verifies nowhere under a legacy contract.
        let fact = fact_line(0, default_fact_data("inventory", "guest_monotonic_active"));
        let snapshot =
            sealed_kind_snapshot(std::slice::from_ref(&fact), &[(EXPOSURE_FACT_KIND, 1)]);
        let legacy = snapshot.replacen(
            "\"schema_version\":\"0.3.2\"",
            "\"schema_version\":\"0.1.6\"",
            1,
        );
        assert_ne!(legacy, snapshot);
        let report = verify_sealed_snapshot(&legacy).expect("tainted parses");
        assert!(!report.verified, "fact under legacy contract cannot verify");
        // A 0.3.0 line verifies nowhere under a legacy contract.
        let marker = versioned_line(
            0,
            "0.3.0",
            "marker",
            probe_source(),
            FieldValue::Object(vec![("text", FieldValue::Text("x"))]),
            None,
        );
        let snapshot = sealed_kind_snapshot(std::slice::from_ref(&marker), &[("marker", 1)]);
        let legacy = snapshot.replacen(
            "\"schema_version\":\"0.3.2\"",
            "\"schema_version\":\"0.1.6\"",
            1,
        );
        assert_ne!(legacy, snapshot);
        let report = verify_sealed_snapshot(&legacy).expect("tainted parses");
        assert!(
            !report.verified,
            "0.3.0 line under legacy contract cannot verify"
        );
    }

    #[test]
    fn seal_validates_all_legacy_payloads() {
        let marker_text = || FieldValue::Object(vec![("text", FieldValue::Text("census sealed"))]);
        let cases: Vec<(&'static str, FieldValue<'static>)> = vec![
            ("bounce_attempt", bounce_payload()),
            ("map_result", map_payload()),
            ("unmap", unmap_payload()),
            ("copy", copy_payload()),
            ("sync_request", sync_payload()),
            ("transition_result", transition_payload()),
            ("pool_sample", pool_payload()),
            ("gap", gap_payload()),
            ("marker", marker_text()),
            ("counter_snapshot", counter_payload()),
        ];
        for (kind, payload) in cases {
            let line = versioned_line(0, "0.3.0", kind, probe_source(), payload, None);
            let snapshot = sealed_kind_snapshot(std::slice::from_ref(&line), &[(kind, 1)]);
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            assert!(report.verified, "valid {kind} must verify");
            let bogus = FieldValue::Object(vec![("bogus", FieldValue::Text("x"))]);
            let line = versioned_line(0, "0.3.0", kind, probe_source(), bogus, None);
            let snapshot = sealed_kind_snapshot(std::slice::from_ref(&line), &[(kind, 1)]);
            let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
            assert!(!report.verified, "bogus {kind} cannot verify");
        }
    }

    #[test]
    fn seal_bounds_legacy_return_codes_to_i64() {
        for kind in ["map_result", "transition_result"] {
            for bound in [i64::MAX, i64::MIN] {
                let payload = if kind == "map_result" {
                    map_payload()
                } else {
                    transition_payload()
                };
                let line = versioned_line(0, "0.3.0", kind, probe_source(), payload, None)
                    .replacen("\"return_code\":0", &format!("\"return_code\":{bound}"), 1);
                let snapshot = sealed_kind_snapshot(std::slice::from_ref(&line), &[(kind, 1)]);
                let report = verify_sealed_snapshot(&snapshot).expect("control parses");
                assert!(report.verified, "{kind} return_code {bound} must verify");
            }
            for overflow in ["9223372036854775808", "-9223372036854775809"] {
                let payload = if kind == "map_result" {
                    map_payload()
                } else {
                    transition_payload()
                };
                let line = versioned_line(0, "0.3.0", kind, probe_source(), payload, None)
                    .replacen(
                        "\"return_code\":0",
                        &format!("\"return_code\":{overflow}"),
                        1,
                    );
                let snapshot = sealed_kind_snapshot(std::slice::from_ref(&line), &[(kind, 1)]);
                let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
                assert!(
                    !report.verified,
                    "{kind} return_code {overflow} cannot verify"
                );
            }
        }
    }

    /// One probe coverage entry carrying the given status.
    ///
    /// Only the duplicate-key leaves ride along: source, subject,
    /// phase, and window identify coverage, never the status.
    fn probe_source_entry(status: &str) -> String {
        format!(
            "{{\"source_id\":\"sharing-census\",\"subject_id\":\"guest-direct-map\",\
            \"phase\":\"pre_attach\",\
            \"window\":{{\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"}},\
            \"status\":\"{status}\"}}"
        )
    }

    /// One sealed probe snapshot carrying the given raw sources array.
    fn snapshot_with_sources(sources: &str) -> String {
        let marker = FieldValue::Object(vec![("text", FieldValue::Text("census sealed"))]);
        let line = marker_line(0, Some(marker));
        let snapshot = sealed_kind_snapshot(std::slice::from_ref(&line), &[("marker", 1)]);
        snapshot.replacen(
            "\"capture\":{",
            &format!("\"exposure\":{{\"sources\":[{sources}]}},\"capture\":{{"),
            1,
        )
    }

    #[test]
    fn seal_refuses_duplicate_coverage_sources() {
        let available = probe_source_entry("available");
        let denied = probe_source_entry("partial");
        for (label, sources) in [
            ("denied-first", format!("{denied},{available}")),
            ("available-first", format!("{available},{denied}")),
            ("identical twins", format!("{available},{available}")),
        ] {
            let snapshot = snapshot_with_sources(&sources);
            let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
            assert!(!report.verified, "{label} duplicate sources cannot verify");
        }
        // One differing key leaf is disjoint coverage, not a
        // duplicate: the seal keeps verifying.
        let splits = [
            available.replace("\"guest-direct-map\"", "\"guest-kernel-memory-management\""),
            available.replace("\"pre_attach\"", "\"observed\""),
            available.replace("\"end_ns\":\"4000000000\"", "\"end_ns\":\"5000000000\""),
            available.replace("\"sharing-census\"", "\"egress-controls\""),
        ];
        for (index, other) in splits.iter().enumerate() {
            assert_ne!(other, &available);
            let snapshot = snapshot_with_sources(&format!("{available},{other}"));
            let report = verify_sealed_snapshot(&snapshot).expect("control parses");
            assert!(report.verified, "split coverage {index} must verify");
        }
    }

    /// One snapshot text carrying a single raw coverage entry.
    fn evidence_snapshot(entry: &str) -> String {
        format!(
            "{{\"session\":{{\"session_id\":\"probe\",\"exposure\":{{\"sources\":[{entry}]}}}}}}"
        )
    }

    /// One raw coverage row with valid metadata and the given status.
    ///
    /// Catalog capability, opaque profile, frozen subject, cell,
    /// namespace, phase and reason, and an ordered window ride
    /// along, so usability failures pin the quality block rather
    /// than the metadata.
    fn full_source_entry(status: &str, quality: &str) -> String {
        format!(
            "{{\"source_id\":\"sharing-census\",\"capability\":\"census\",\
            \"profile_id\":\"synthetic-census-1\",\"subject_id\":\"guest-direct-map\",\
            \"platform_cell\":\"ordinary-linux\",\"address_namespace\":\"guest_physical\",\
            \"phase\":\"pre_attach\",\"status\":\"{status}\",\
            \"reason\":\"adapter-unimplemented\",\
            \"window\":{{\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"}},\
            \"quality\":{quality}}}"
        )
    }

    /// One raw quality channel carrying the given status and loss.
    fn probe_channel(status: &str, loss: &str) -> String {
        format!("{{\"status\":\"{status}\",\"loss_count\":{loss}}}")
    }

    /// One raw quality block with every channel settled and measured.
    fn settled_quality() -> String {
        let channels: Vec<String> = ["detail", "aggregate", "identity", "baseline", "terminal"]
            .iter()
            .map(|name| {
                format!(
                    "\"{name}\":{}",
                    probe_channel("complete_for_scope", "\"0\"")
                )
            })
            .collect();
        format!("{{{}}}", channels.join(","))
    }

    /// One raw quality block with every channel unavailable.
    fn denied_quality() -> String {
        let channels: Vec<String> = ["detail", "aggregate", "identity", "baseline", "terminal"]
            .iter()
            .map(|name| format!("\"{name}\":{}", probe_channel("unavailable", "null")))
            .collect();
        format!("{{{}}}", channels.join(","))
    }

    #[test]
    fn source_evidence_validates_quality_blocks() {
        let usable = settled_quality();
        let none = denied_quality();
        let bogus_channel = format!(
            "{},\"made-up\":{}}}",
            none.strip_suffix('}').expect("quality object closes"),
            probe_channel("complete_for_scope", "\"0\"")
        );
        let bogus_loss = settled_quality().replacen(
            "\"detail\":{\"status\":\"complete_for_scope\",\"loss_count\":\"0\"}",
            "\"detail\":{\"status\":\"partial\",\"loss_count\":\"not-a-count\"}",
            1,
        );
        assert_ne!(bogus_loss, settled_quality());
        assert!(
            bogus_loss
                .contains("\"detail\":{\"status\":\"partial\",\"loss_count\":\"not-a-count\"}"),
            "bad loss corrupts the value with the channel key intact"
        );
        for (label, status, quality, usable) in [
            ("settled available", "available", usable.as_str(), true),
            ("denied partial", "partial", none.as_str(), false),
            ("bogus channel", "partial", bogus_channel.as_str(), false),
            ("bogus loss", "partial", bogus_loss.as_str(), false),
        ] {
            let entry = full_source_entry(status, quality);
            let evidence = snapshot_source_evidence(&evidence_snapshot(&entry), "sharing-census")
                .expect("snapshot carries sources");
            assert!(evidence.present, "{label} source stays present");
            assert_eq!(evidence.status, status);
            assert_eq!(evidence.quality_usable, usable, "{label} usability");
        }
        let bare = "{\"source_id\":\"sharing-census\",\"status\":\"available\"}";
        let evidence = snapshot_source_evidence(&evidence_snapshot(bare), "sharing-census")
            .expect("snapshot carries sources");
        assert!(evidence.present);
        assert!(
            !evidence.quality_usable,
            "available source without quality stays unusable"
        );
    }

    #[test]
    fn source_evidence_combines_coverage_rows_worst_first() {
        let settled = || probe_quality_all("complete_for_scope", FieldValue::UInt(0));
        let denied = || probe_quality_all("unavailable", FieldValue::Null);
        let available_row =
            |subject: &'static str, phase: &'static str, start_ns: u64, end_ns: u64| {
                probe_coverage_identity(
                    "available",
                    settled(),
                    subject,
                    phase,
                    start_ns,
                    end_ns,
                    "adapter-unimplemented",
                )
            };
        let denied_row =
            |subject: &'static str, phase: &'static str, start_ns: u64, end_ns: u64| {
                probe_coverage_identity(
                    "partial",
                    denied(),
                    subject,
                    phase,
                    start_ns,
                    end_ns,
                    "access-denied",
                )
            };
        // One usable row plus one denied row over disjoint
        // coverage: the denied row dominates in either order,
        // and both orders read identical evidence.
        for axis in ["window", "subject", "phase"] {
            let (first, second) = match axis {
                "window" => (
                    available_row(
                        "guest-direct-map",
                        "pre_attach",
                        1_000_000_000,
                        2_000_000_000,
                    ),
                    denied_row(
                        "guest-direct-map",
                        "pre_attach",
                        2_000_000_000,
                        4_000_000_000,
                    ),
                ),
                "subject" => (
                    available_row(
                        "guest-direct-map",
                        "pre_attach",
                        1_000_000_000,
                        4_000_000_000,
                    ),
                    denied_row(
                        "guest-kernel-memory-management",
                        "pre_attach",
                        1_000_000_000,
                        4_000_000_000,
                    ),
                ),
                _ => (
                    available_row(
                        "guest-direct-map",
                        "pre_attach",
                        1_000_000_000,
                        4_000_000_000,
                    ),
                    denied_row("guest-direct-map", "observed", 1_000_000_000, 4_000_000_000),
                ),
            };
            let forward = snapshot_source_evidence(
                &source_snapshot(vec![first.clone(), second.clone()]),
                "sharing-census",
            )
            .expect("snapshot carries sources");
            let backward =
                snapshot_source_evidence(&source_snapshot(vec![second, first]), "sharing-census")
                    .expect("snapshot carries sources");
            assert_eq!(forward, backward, "{axis} rows combine order-free");
            assert!(forward.present, "{axis} source stays present");
            assert_eq!(forward.status, "partial", "{axis} denied row dominates");
            assert!(!forward.quality_usable, "{axis} denied row dominates");
        }
        // Every row usable still combines usable in either order.
        let usable = available_row(
            "guest-direct-map",
            "pre_attach",
            1_000_000_000,
            2_000_000_000,
        );
        let usable_other = available_row(
            "guest-direct-map",
            "pre_attach",
            2_000_000_000,
            4_000_000_000,
        );
        for (label, rows) in [
            (
                "available-first",
                vec![usable.clone(), usable_other.clone()],
            ),
            ("available-second", vec![usable_other, usable]),
        ] {
            let evidence = snapshot_source_evidence(&source_snapshot(rows), "sharing-census")
                .expect("snapshot carries sources");
            assert!(evidence.present, "{label} source stays present");
            assert_eq!(evidence.status, "available", "{label} stays usable");
            assert!(evidence.quality_usable, "{label} stays usable");
        }
        // An unavailable row dominates a usable row in either order.
        let unavailable = probe_coverage_identity(
            "unavailable",
            denied(),
            "guest-direct-map",
            "pre_attach",
            4_000_000_000,
            5_000_000_000,
            "no-safe-source",
        );
        let usable = available_row(
            "guest-direct-map",
            "pre_attach",
            1_000_000_000,
            4_000_000_000,
        );
        let forward = snapshot_source_evidence(
            &source_snapshot(vec![usable.clone(), unavailable.clone()]),
            "sharing-census",
        )
        .expect("snapshot carries sources");
        let backward = snapshot_source_evidence(
            &source_snapshot(vec![unavailable, usable]),
            "sharing-census",
        )
        .expect("snapshot carries sources");
        assert_eq!(forward, backward, "unavailable rows combine order-free");
        assert_eq!(forward.status, "unavailable");
        assert!(!forward.quality_usable);
    }

    #[test]
    fn source_evidence_refuses_invalid_coverage_rows() {
        let entry = full_source_entry("available", &settled_quality());
        let missing = entry.replacen(",\"subject_id\":\"guest-direct-map\"", "", 1);
        assert_ne!(missing, entry);
        assert!(!missing.contains("subject_id"));
        let reversed = entry.replacen(
            "\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"",
            "\"start_ns\":\"4000000000\",\"end_ns\":\"1000000000\"",
            1,
        );
        assert_ne!(reversed, entry);
        let miscapped = entry.replacen(
            "\"capability\":\"census\"",
            "\"capability\":\"host-interfaces\"",
            1,
        );
        assert_ne!(miscapped, entry);
        for (label, mutated) in [
            ("missing subject", missing.as_str()),
            ("reversed window", reversed.as_str()),
            ("wrong capability", miscapped.as_str()),
        ] {
            let evidence = snapshot_source_evidence(&evidence_snapshot(mutated), "sharing-census")
                .expect("snapshot carries sources");
            assert!(evidence.present, "{label} source stays present");
            assert_eq!(
                evidence.status, "available",
                "{label} status stays verbatim"
            );
            assert!(
                !evidence.quality_usable,
                "{label} invalid metadata never supplies usability"
            );
        }
        // A partial row with invalid metadata stays unusable too.
        let denied = full_source_entry("partial", &denied_quality()).replacen(
            "\"start_ns\":\"1000000000\",\"end_ns\":\"4000000000\"",
            "\"start_ns\":\"4000000000\",\"end_ns\":\"1000000000\"",
            1,
        );
        let evidence = snapshot_source_evidence(&evidence_snapshot(&denied), "sharing-census")
            .expect("snapshot carries sources");
        assert_eq!(evidence.status, "partial");
        assert!(!evidence.quality_usable);
    }

    #[test]
    fn source_evidence_refuses_unknown_coverage_fields() {
        let control = full_source_entry("available", &settled_quality());
        let evidence = snapshot_source_evidence(&evidence_snapshot(&control), "sharing-census")
            .expect("snapshot carries sources");
        assert!(evidence.present);
        assert_eq!(evidence.status, "available");
        assert!(evidence.quality_usable, "positive control stays usable");
        let extra_row = format!(
            "{},\"unexpected\":\"synthetic\"}}",
            control.strip_suffix('}').expect("entry object closes")
        );
        assert_ne!(extra_row, control);
        let extra_window = control.replacen(
            "\"end_ns\":\"4000000000\"",
            "\"end_ns\":\"4000000000\",\"unexpected\":\"synthetic\"",
            1,
        );
        assert_ne!(extra_window, control);
        for (label, mutated) in [
            ("extra row field", extra_row.as_str()),
            ("extra window field", extra_window.as_str()),
        ] {
            let evidence = snapshot_source_evidence(&evidence_snapshot(mutated), "sharing-census")
                .expect("snapshot carries sources");
            assert!(evidence.present, "{label} source stays present");
            assert_eq!(
                evidence.status, "available",
                "{label} status stays verbatim"
            );
            assert!(
                !evidence.quality_usable,
                "{label} unknown key never supplies usability"
            );
        }
    }

    #[test]
    fn seal_enforces_legacy_conditionals() {
        let derived = probe_source_with("derived", "direct");
        let unassigned = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("success", FieldValue::Bool(true)),
            ("mapping_id", FieldValue::Null),
            ("return_code", FieldValue::Int(0)),
            ("mapped_bytes", FieldValue::UInt(4096)),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Text("unassigned")),
        ]);
        let failed_wire = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("success", FieldValue::Bool(false)),
            ("mapping_id", FieldValue::Null),
            ("return_code", FieldValue::Int(-12)),
            ("mapped_bytes", FieldValue::Null),
            ("wire_generation", FieldValue::UInt(0)),
            ("wire_identity", FieldValue::Null),
        ]);
        let success_without_mapping = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("success", FieldValue::Bool(true)),
            ("mapping_id", FieldValue::Null),
            ("return_code", FieldValue::Int(0)),
            ("mapped_bytes", FieldValue::UInt(4096)),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Text("known")),
        ]);
        let failed_with_mapping = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("success", FieldValue::Bool(false)),
            ("mapping_id", FieldValue::Text("m-1")),
            ("return_code", FieldValue::Int(0)),
            ("mapped_bytes", FieldValue::Null),
            ("wire_generation", FieldValue::Null),
            ("wire_identity", FieldValue::Null),
        ]);
        let null_generation_known = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("success", FieldValue::Bool(true)),
            ("mapping_id", FieldValue::Text("m-1")),
            ("return_code", FieldValue::Int(0)),
            ("mapped_bytes", FieldValue::UInt(4096)),
            ("wire_generation", FieldValue::Null),
            ("wire_identity", FieldValue::Text("known")),
        ]);
        let missed = FieldValue::Object(vec![
            ("mapping_id", FieldValue::Null),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Text("miss")),
        ]);
        let non_wire = FieldValue::Object(vec![
            ("mapping_id", FieldValue::Text("m-1")),
            ("wire_generation", FieldValue::Null),
            ("wire_identity", FieldValue::Null),
        ]);
        let null_mapping_known = FieldValue::Object(vec![
            ("mapping_id", FieldValue::Null),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Text("known")),
        ]);
        let null_identity_wired = FieldValue::Object(vec![
            ("mapping_id", FieldValue::Text("m-1")),
            ("wire_generation", FieldValue::UInt(3)),
            ("wire_identity", FieldValue::Null),
        ]);
        let unknown_offset = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Null),
            ("offset_known", FieldValue::Bool(false)),
            ("offset", FieldValue::Null),
            ("length", FieldValue::UInt(512)),
        ]);
        let known_without_offset = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("offset_known", FieldValue::Bool(true)),
            ("offset", FieldValue::Null),
            ("length", FieldValue::UInt(512)),
        ]);
        let unknown_with_offset = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("offset_known", FieldValue::Bool(false)),
            ("offset", FieldValue::UInt(128)),
            ("length", FieldValue::UInt(512)),
        ]);
        let resolved = FieldValue::Object(vec![
            ("region_id", FieldValue::Text("r-1")),
            ("requested_state", FieldValue::Text("private")),
            ("success", FieldValue::Bool(false)),
            ("return_code", FieldValue::Null),
            ("offset", FieldValue::UInt(0)),
            ("length", FieldValue::UInt(4096)),
            ("address_space", FieldValue::Text("iova")),
            ("resolution", FieldValue::Text("unresolved")),
            ("generation", FieldValue::Int(2)),
        ]);
        let zero_generation = FieldValue::Object(vec![
            ("region_id", FieldValue::Text("r-1")),
            ("requested_state", FieldValue::Text("shared")),
            ("success", FieldValue::Bool(true)),
            ("return_code", FieldValue::Int(0)),
            ("offset", FieldValue::UInt(0)),
            ("length", FieldValue::UInt(4096)),
            ("generation", FieldValue::Int(0)),
        ]);
        let unknown_pool = FieldValue::Object(vec![
            ("pool_id", FieldValue::Text("swiotlb")),
            ("used_bytes", FieldValue::Null),
            ("capacity_bytes", FieldValue::Null),
            ("unit", FieldValue::Text("unknown")),
            ("reason", FieldValue::Text("denied")),
        ]);
        let paged_pool = FieldValue::Object(vec![
            ("pool_id", FieldValue::Text("swiotlb")),
            ("used_bytes", FieldValue::UInt(1)),
            ("capacity_bytes", FieldValue::UInt(2)),
            ("unit", FieldValue::Text("pages")),
        ]);
        let unknown_loss = FieldValue::Object(vec![
            ("channel", FieldValue::Text("terminal")),
            ("lost_count", FieldValue::Null),
            ("reason", FieldValue::Text("dropped")),
            ("window_start_ns", FieldValue::UInt(100)),
            ("window_end_ns", FieldValue::UInt(200)),
        ]);
        let empty_reason = FieldValue::Object(vec![
            ("channel", FieldValue::Text("detail")),
            ("lost_count", FieldValue::UInt(3)),
            ("reason", FieldValue::Text("")),
            ("window_start_ns", FieldValue::UInt(100)),
            ("window_end_ns", FieldValue::UInt(200)),
        ]);
        let device_scope = FieldValue::Object(vec![
            ("counter_id", FieldValue::Text("c")),
            ("epoch", FieldValue::UInt(0)),
            (
                "scope",
                FieldValue::Object(vec![
                    ("device_id", FieldValue::Text("dev-1")),
                    ("profile_id", FieldValue::Text("p-1")),
                ]),
            ),
            ("value", FieldValue::UInt(0)),
            ("unit", FieldValue::Text("u")),
        ]);
        let empty_scope = FieldValue::Object(vec![
            ("counter_id", FieldValue::Text("c")),
            ("epoch", FieldValue::UInt(0)),
            ("scope", FieldValue::Object(vec![])),
            ("value", FieldValue::UInt(0)),
            ("unit", FieldValue::Text("u")),
        ]);
        let flagged_copy = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("direction", FieldValue::Text("bounce_to_original")),
            ("bytes", FieldValue::UInt(512)),
            ("pool_private", FieldValue::Bool(true)),
            ("offset_past_allocation", FieldValue::Bool(true)),
        ]);
        let sideways_copy = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("direction", FieldValue::Text("sideways")),
            ("bytes", FieldValue::UInt(512)),
        ]);
        let rows: Vec<(&str, &str, FieldValue, FieldValue, bool)> = vec![
            (
                "unassigned map",
                "map_result",
                unassigned,
                probe_source(),
                true,
            ),
            (
                "failed wire map",
                "map_result",
                failed_wire,
                probe_source(),
                true,
            ),
            (
                "success without mapping",
                "map_result",
                success_without_mapping,
                probe_source(),
                false,
            ),
            (
                "failure with mapping",
                "map_result",
                failed_with_mapping,
                probe_source(),
                false,
            ),
            (
                "null generation with known identity",
                "map_result",
                null_generation_known,
                probe_source(),
                false,
            ),
            ("missed unmap", "unmap", missed, probe_source(), true),
            ("non-wire unmap", "unmap", non_wire, probe_source(), true),
            (
                "null mapping with known identity",
                "unmap",
                null_mapping_known,
                probe_source(),
                false,
            ),
            (
                "null identity on wire",
                "unmap",
                null_identity_wired,
                probe_source(),
                false,
            ),
            (
                "unknown sync offset",
                "sync_request",
                unknown_offset,
                probe_source(),
                true,
            ),
            (
                "known sync offset missing",
                "sync_request",
                known_without_offset,
                probe_source(),
                false,
            ),
            (
                "unknown sync offset valued",
                "sync_request",
                unknown_with_offset,
                probe_source(),
                false,
            ),
            (
                "resolved transition",
                "transition_result",
                resolved,
                probe_source(),
                true,
            ),
            (
                "zero transition generation",
                "transition_result",
                zero_generation,
                probe_source(),
                false,
            ),
            (
                "unknown pool reading",
                "pool_sample",
                unknown_pool,
                probe_source(),
                true,
            ),
            (
                "paged pool unit",
                "pool_sample",
                paged_pool,
                probe_source(),
                false,
            ),
            (
                "unknown gap loss",
                "gap",
                unknown_loss,
                probe_source(),
                true,
            ),
            (
                "empty gap reason",
                "gap",
                empty_reason,
                probe_source(),
                false,
            ),
            (
                "device counter scope",
                "counter_snapshot",
                device_scope,
                probe_source(),
                true,
            ),
            (
                "empty counter scope",
                "counter_snapshot",
                empty_scope,
                probe_source(),
                false,
            ),
            ("flagged copy", "copy", flagged_copy, probe_source(), true),
            (
                "sideways copy",
                "copy",
                sideways_copy,
                probe_source(),
                false,
            ),
            ("derived copy", "copy", copy_payload(), derived, false),
        ];
        for (name, kind, payload, source, expect) in rows {
            let line = versioned_line(0, "0.3.0", kind, source, payload, None);
            let snapshot = sealed_kind_snapshot(std::slice::from_ref(&line), &[(kind, 1)]);
            let report = verify_sealed_snapshot(&snapshot).expect("probe parses");
            assert_eq!(report.verified, expect, "{name}");
        }
    }

    #[test]
    fn seal_gates_copy_extras_on_line_version() {
        let extras = FieldValue::Object(vec![
            ("operation_id", FieldValue::Text("op-1")),
            ("mapping_id", FieldValue::Text("m-1")),
            ("direction", FieldValue::Text("original_to_bounce")),
            ("bytes", FieldValue::UInt(512)),
            ("pool_private", FieldValue::Bool(true)),
            ("offset_past_allocation", FieldValue::Bool(true)),
        ]);
        for (version, expect) in [("0.1.1", false), ("0.1.2", true)] {
            let line = versioned_line(0, version, "copy", probe_source(), extras.clone(), None);
            let snapshot = sealed_legacy_snapshot(std::slice::from_ref(&line), &[("copy", 1)]);
            let report = verify_sealed_snapshot(&snapshot).expect("probe parses");
            assert_eq!(report.verified, expect, "copy extras under {version}");
        }
    }

    #[test]
    fn seal_enforces_source_string_bounds() {
        let hook_over = "x".repeat(257);
        let hook_max = "x".repeat(256);
        let backend_over = "x".repeat(65);
        let backend_max = "x".repeat(64);
        let profile_over = "x".repeat(129);
        let profile_max = "x".repeat(128);
        let rows: Vec<(&str, FieldValue, bool)> = vec![
            (
                "empty hook",
                probe_source_leaf("hook", FieldValue::Text("")),
                false,
            ),
            (
                "overlong hook",
                probe_source_leaf("hook", FieldValue::Text(&hook_over)),
                false,
            ),
            (
                "bounded hook",
                probe_source_leaf("hook", FieldValue::Text(&hook_max)),
                true,
            ),
            (
                "empty backend",
                probe_source_leaf("backend", FieldValue::Text("")),
                false,
            ),
            (
                "overlong backend",
                probe_source_leaf("backend", FieldValue::Text(&backend_over)),
                false,
            ),
            (
                "bounded backend",
                probe_source_leaf("backend", FieldValue::Text(&backend_max)),
                true,
            ),
            (
                "empty profile",
                probe_source_leaf("profile_id", FieldValue::Text("")),
                false,
            ),
            (
                "overlong profile",
                probe_source_leaf("profile_id", FieldValue::Text(&profile_over)),
                false,
            ),
            (
                "bounded profile",
                probe_source_leaf("profile_id", FieldValue::Text(&profile_max)),
                true,
            ),
        ];
        for (name, source, expect) in rows {
            let line = fact_line_with_source(
                0,
                default_fact_data("inventory", "guest_monotonic_active"),
                source.clone(),
            );
            // The bounded profile binds against its own row: the
            // bound under test is the string length, not the
            // binding, so the row claims the same long profile.
            let coverage = if name == "bounded profile" {
                coverage_row(PROBE_SOURCE_ID, &profile_max)
            } else {
                default_coverage_rows()
            };
            let report = verify_sealed_snapshot(&sealed_lines_snapshot_with_rows(
                std::slice::from_ref(&line),
                1,
                0,
                &coverage,
            ))
            .expect("probe parses");
            assert_eq!(report.verified, expect, "fact with {name}");
            let marker = versioned_line(
                0,
                "0.3.0",
                "marker",
                source,
                FieldValue::Object(vec![("text", FieldValue::Text("census sealed"))]),
                None,
            );
            let report = verify_sealed_snapshot(&sealed_kind_snapshot(
                std::slice::from_ref(&marker),
                &[("marker", 1)],
            ))
            .expect("probe parses");
            assert_eq!(report.verified, expect, "marker with {name}");
        }
    }

    #[test]
    fn seal_validates_observer_context() {
        let context = FieldValue::Object(vec![
            ("cpu", FieldValue::Int(3)),
            ("pid", FieldValue::Int(100)),
            ("tgid", FieldValue::Int(100)),
            ("comm", FieldValue::Text("memveil")),
            ("cgroup_id", FieldValue::Text("cgroup-1")),
            ("relation", FieldValue::Text("execution_context_only")),
        ]);
        let line = versioned_line(
            0,
            "0.1.1",
            "bounce_attempt",
            probe_source(),
            bounce_payload(),
            Some(context.clone()),
        );
        let snapshot =
            sealed_legacy_snapshot(std::slice::from_ref(&line), &[("bounce_attempt", 1)]);
        let report = verify_sealed_snapshot(&snapshot).expect("control parses");
        assert!(report.verified, "legacy context must verify");
        let bad = FieldValue::Object(vec![("relation", FieldValue::Text("owner"))]);
        let line = versioned_line(
            0,
            "0.1.1",
            "bounce_attempt",
            probe_source(),
            bounce_payload(),
            Some(bad),
        );
        let snapshot =
            sealed_legacy_snapshot(std::slice::from_ref(&line), &[("bounce_attempt", 1)]);
        let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
        assert!(!report.verified, "bad legacy context cannot verify");
        let modern = versioned_line(
            0,
            "0.3.0",
            "marker",
            probe_source(),
            FieldValue::Object(vec![("text", FieldValue::Text("census sealed"))]),
            Some(context),
        );
        let snapshot = sealed_kind_snapshot(std::slice::from_ref(&modern), &[("marker", 1)]);
        let report = verify_sealed_snapshot(&snapshot).expect("tainted parses");
        assert!(
            !report.verified,
            "0.3.0 line with observer context cannot verify"
        );
    }

    /// One quality block with every channel reporting the given
    /// status and loss.
    fn probe_quality_all(status: &'static str, loss: FieldValue<'static>) -> FieldValue<'static> {
        let mut channels: Vec<(&'static str, FieldValue<'static>)> = Vec::new();
        for name in ["detail", "aggregate", "identity", "baseline", "terminal"] {
            channels.push((
                name,
                FieldValue::Object(vec![
                    ("status", FieldValue::Text(status)),
                    ("loss_count", loss.clone()),
                ]),
            ));
        }
        FieldValue::Object(channels)
    }

    /// One coverage-source entry carrying the given status and quality.
    ///
    /// The row is fully valid: catalog capability, opaque profile,
    /// frozen subject, cell, namespace, phase and reason, and an
    /// ordered window, so usability failures pin the quality block
    /// rather than the metadata.
    fn probe_coverage_source(
        status: &'static str,
        quality: FieldValue<'static>,
    ) -> FieldValue<'static> {
        probe_coverage_identity(
            status,
            quality,
            "guest-direct-map",
            "pre_attach",
            1_000_000_000,
            4_000_000_000,
            "adapter-unimplemented",
        )
    }

    /// One coverage-source entry with the given status, quality and identity.
    ///
    /// The subject, phase, window and reason vary across rows of one
    /// source; every other leaf stays catalog-valid.
    #[allow(clippy::too_many_arguments)]
    fn probe_coverage_identity(
        status: &'static str,
        quality: FieldValue<'static>,
        subject: &'static str,
        phase: &'static str,
        window_start_ns: u64,
        window_end_ns: u64,
        reason: &'static str,
    ) -> FieldValue<'static> {
        FieldValue::Object(vec![
            ("source_id", FieldValue::Text("sharing-census")),
            ("capability", FieldValue::Text("census")),
            ("profile_id", FieldValue::Text("synthetic-census-1")),
            ("subject_id", FieldValue::Text(subject)),
            ("platform_cell", FieldValue::Text("ordinary-linux")),
            ("address_namespace", FieldValue::Text("guest_physical")),
            ("phase", FieldValue::Text(phase)),
            ("status", FieldValue::Text(status)),
            ("reason", FieldValue::Text(reason)),
            (
                "window",
                FieldValue::Object(vec![
                    ("start_ns", FieldValue::UInt(window_start_ns)),
                    ("end_ns", FieldValue::UInt(window_end_ns)),
                ]),
            ),
            ("quality", quality),
        ])
    }

    /// One snapshot carrying the given coverage sources and no lines.
    fn source_snapshot(sources: Vec<FieldValue<'_>>) -> String {
        render_canonical(&[
            (
                "session",
                FieldValue::Object(vec![
                    ("schema_version", FieldValue::Text("0.3.0")),
                    ("session_id", FieldValue::Text(PROBE_SESSION)),
                    (
                        "exposure",
                        FieldValue::Object(vec![("sources", FieldValue::Array(sources))]),
                    ),
                ]),
            ),
            ("event_lines", FieldValue::Array(vec![])),
        ])
        .unwrap()
    }

    #[test]
    fn snapshot_source_evidence_reads_quality() {
        let settled = probe_quality_all("complete_for_scope", FieldValue::UInt(0));
        let snapshot = source_snapshot(vec![probe_coverage_source("available", settled)]);
        let evidence =
            snapshot_source_evidence(&snapshot, "sharing-census").expect("reads evidence");
        assert!(evidence.present);
        assert_eq!(evidence.status, "available");
        assert!(evidence.quality_usable);

        let missing = probe_quality_all("unavailable", FieldValue::Null);
        let snapshot = source_snapshot(vec![probe_coverage_source("partial", missing)]);
        let evidence =
            snapshot_source_evidence(&snapshot, "sharing-census").expect("reads evidence");
        assert!(evidence.present);
        assert_eq!(evidence.status, "partial");
        assert!(!evidence.quality_usable, "no usable channel");

        let snapshot = source_snapshot(vec![probe_coverage_source(
            "partial",
            quality_with_status("detail", "unavailable"),
        )]);
        let evidence =
            snapshot_source_evidence(&snapshot, "sharing-census").expect("reads evidence");
        assert!(evidence.quality_usable, "one usable channel suffices");

        let absent =
            snapshot_source_evidence(&snapshot, "egress-controls").expect("reads evidence");
        assert!(!absent.present);
        assert_eq!(absent.status, "");
        assert!(!absent.quality_usable);

        let bare = render_canonical(&[
            (
                "session",
                FieldValue::Object(vec![
                    ("schema_version", FieldValue::Text("0.3.0")),
                    ("session_id", FieldValue::Text(PROBE_SESSION)),
                ]),
            ),
            ("event_lines", FieldValue::Array(vec![])),
        ])
        .unwrap();
        let err = snapshot_source_evidence(&bare, "sharing-census").unwrap_err();
        assert_eq!(err.what, "exposure");
    }

    /// Render one builder row through the product session
    /// encoder and parse it back to row fields: the exact
    /// bytes the seal reader folds.
    fn builder_row_fields(row: &CoverageSource) -> Vec<(String, JsonValue)> {
        use crate::model::encode::encode_session;
        use crate::model::session::{Session, SessionExposure};
        let session = Session {
            has_exposure: true,
            exposure: SessionExposure {
                sources: vec![row.clone()],
                ..Default::default()
            },
            ..Default::default()
        };
        let text = encode_session(&session).expect("row encodes");
        let value = parse_value(&text).expect("session parses");
        let JsonValue::Object(top) = &value else {
            panic!("session object");
        };
        let Some(JsonValue::Object(exposure)) = find_field(top, "exposure") else {
            panic!("exposure object");
        };
        let Some(JsonValue::Array(sources)) = find_field(exposure, "sources") else {
            panic!("sources array");
        };
        assert_eq!(sources.len(), 1, "one row round-trips");
        let JsonValue::Object(fields) = &sources[0] else {
            panic!("row object");
        };
        fields.clone()
    }

    /// Fold one builder row over a session window: the
    /// finished detail bit.
    fn fold_detail(fields: &[(String, JsonValue)], window: Option<(u64, u64)>) -> bool {
        let mut fold = SourceFold::default();
        fold_row(&mut fold, fields).expect("row folds");
        let (_, _, detail) = finish_fold(&fold, window).expect("fold finishes");
        detail
    }

    /// row-23: a clean-close DMA row never completes detail.
    ///
    /// The row decodes to no span (detail loss stays unknown
    /// even on a clean close), so the finish fold denies
    /// detail for every session window. PIN: Step 1 must not
    /// regress into claiming DMA detail.
    #[test]
    fn dma_row_never_detail_complete() {
        use crate::capture::dma::{DmaCapture, DmaCloseHealth, build_dma_coverage};
        let row = build_dma_coverage(
            "synthetic-dma-1",
            "ordinary-linux",
            100,
            200,
            &DmaCapture::new(),
            &DmaCloseHealth::clean(),
        );
        assert_eq!(row.status, "available");
        row.validate().expect("clean row validates");
        let fields = builder_row_fields(&row);
        let (usable, span) = decode_coverage_row(&fields);
        assert!(usable, "clean row stays usable");
        assert_eq!(span, None, "no detail span");
        for window in [
            Some((100, 200)),
            Some((0, 300)),
            Some((120, 180)),
            Some((0, 0)),
            None,
        ] {
            assert!(!fold_detail(&fields, window), "detail false for {window:?}");
        }
    }

    /// row-24: a clean-close lifetimes row never completes
    /// detail.
    ///
    /// Same shape as row-23, separate test so each family kills
    /// its own overclaim mutant. PIN.
    #[test]
    fn lifetimes_row_never_detail_complete() {
        use crate::capture::lifetimes::{
            LifetimesCapture, LifetimesCloseHealth, build_lifetimes_coverage,
        };
        let row = build_lifetimes_coverage(
            "synthetic-lt-1",
            "sev-snp",
            100,
            200,
            &LifetimesCapture::new(),
            &LifetimesCloseHealth::clean(),
        );
        assert_eq!(row.status, "available");
        row.validate().expect("clean row validates");
        let fields = builder_row_fields(&row);
        let (usable, span) = decode_coverage_row(&fields);
        assert!(usable, "clean row stays usable");
        assert_eq!(span, None, "no detail span");
        for window in [
            Some((100, 200)),
            Some((0, 300)),
            Some((120, 180)),
            Some((0, 0)),
            None,
        ] {
            assert!(!fold_detail(&fields, window), "detail false for {window:?}");
        }
    }

    /// Buffers rows enter with the default verdict: no proven
    /// zero, no absence.
    ///
    /// Same shape as row-23/row-24, separate test so the
    /// heap-dmabuf family kills its own overclaim mutant: a
    /// clean-close row decodes to no span (detail loss stays
    /// unknown), so the finish fold denies detail for every
    /// session window, and the family never inherits settlement
    /// by omission. PIN.
    #[test]
    fn buffers_row_never_detail_complete() {
        use crate::capture::buffers::{BuffersCapture, BuffersCloseHealth, build_buffers_coverage};
        let row = build_buffers_coverage(
            "synthetic-bf-1",
            "ordinary-linux",
            100,
            200,
            &BuffersCapture::new(),
            &BuffersCloseHealth::clean(),
        );
        assert_eq!(row.status, "available");
        row.validate().expect("clean row validates");
        let fields = builder_row_fields(&row);
        let (usable, span) = decode_coverage_row(&fields);
        assert!(usable, "clean row stays usable");
        assert_eq!(span, None, "no detail span");
        for window in [
            Some((100, 200)),
            Some((0, 300)),
            Some((120, 180)),
            Some((0, 0)),
            None,
        ] {
            assert!(!fold_detail(&fields, window), "detail false for {window:?}");
        }
    }

    /// S25: scan and traversal rows never cover the session.
    ///
    /// Available mapping and context rows yield spans over
    /// their own read window, but no span covers a strictly
    /// wider session window; direct-map traversal rows yield
    /// no span at all. PIN.
    #[test]
    fn scan_and_traversal_rows_never_cover_session() {
        use crate::analysis::exposure_context::Context;
        use crate::analysis::exposure_mappings::{DaxStatus, Inventory};
        use crate::capture::direct_map::{ClassCounts, TraversalOutcome, build_traversal_coverage};
        use crate::capture::exposure_context_scan::build_coverage as context_coverage;
        use crate::capture::mapping_scan::{
            CoverageCtx, MappingScan, build_coverage as mapping_coverage,
        };
        let ctx = CoverageCtx {
            profile_id: "prof-1".to_string(),
            cell: "ordinary-linux".to_string(),
            start_ns: 100,
            end_ns: 200,
            terminal_status: "partial".to_string(),
            terminal_loss: None,
        };
        // Available mapping row: span over the read window.
        let shot = MappingScan {
            visited: 2,
            returned: 2,
            refused: 0,
            bounded: false,
            status: "available",
            residual: "none",
            counts: (1, 0, 1, 0),
            iomem_read: true,
            pci_read: true,
            dax_known: true,
            inventory: Inventory {
                capture_id: "cap-1".to_string(),
                source_id: "mapping-inventory-scan".to_string(),
                facts: Vec::new(),
                dax: DaxStatus {
                    presence: "absent".to_string(),
                    support: "unsupported".to_string(),
                    access_claim: None,
                },
                refused_entries: 0,
            },
            sizes: Vec::new(),
        };
        let (mapping_row, _) = mapping_coverage(&shot, &ctx);
        mapping_row.validate().expect("mapping row validates");
        assert_eq!(mapping_row.status, "available");
        let mapping_fields = builder_row_fields(&mapping_row);
        assert_eq!(
            decode_coverage_row(&mapping_fields).1,
            Some((100, 200)),
            "mapping span covers the read window"
        );
        // Available context row: span over the read window.
        let scan = crate::capture::exposure_context_scan::ContextScan {
            visited: 2,
            returned: 2,
            refused: 0,
            bounded: false,
            status: "available",
            residual: "none",
            counts: (1, 1, 0, 0),
            swap_empty_ticks: 0,
            swap_activity: Default::default(),
            missing_counts: [0; 4],
            usable: 2,
            gap_intervals: 0,
            gap_ticks: 0,
            gaps: Vec::new(),
            context: Context {
                capture_id: "cap-1".to_string(),
                facts: Vec::new(),
                gaps: Vec::new(),
                refused_samples: 0,
            },
            tick_ts: Vec::new(),
        };
        let (context_row, _) = context_coverage(&scan, &ctx);
        context_row.validate().expect("context row validates");
        assert_eq!(context_row.status, "available");
        let context_fields = builder_row_fields(&context_row);
        assert_eq!(
            decode_coverage_row(&context_fields).1,
            Some((100, 200)),
            "context span covers the read window"
        );
        // Neither span covers a strictly wider session.
        for window in [Some((0, 300)), Some((100, 201)), Some((99, 200))] {
            assert!(
                !fold_detail(&mapping_fields, window),
                "mapping detail false for {window:?}"
            );
            assert!(
                !fold_detail(&context_fields, window),
                "context detail false for {window:?}"
            );
        }
        // Gapless direct-map traversal: no span at all.
        let outcome = TraversalOutcome {
            counts: ClassCounts::default(),
            visited_slots: 8,
            range_slots: 8,
            gaps: Vec::new(),
            wall_ms: 1,
            complete: true,
            start_ns: 100,
            end_ns: 200,
            places: Default::default(),
        };
        let traversal_row = build_traversal_coverage(&outcome, "prof-1", "ordinary-linux", "ev-1");
        traversal_row.validate().expect("traversal row validates");
        assert_eq!(traversal_row.status, "available");
        let traversal_fields = builder_row_fields(&traversal_row);
        let (usable, span) = decode_coverage_row(&traversal_fields);
        assert!(usable, "traversal row stays usable");
        assert_eq!(span, None, "traversal yields no span");
    }
}
