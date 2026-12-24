// SPDX-License-Identifier: GPL-3.0-or-later
//! Strict JSON reader: duplicate-key detection and a nesting cap.
//!
//! Dependency-free on purpose: the crate carries no JSON library.

use std::collections::HashSet;

/// JSON nesting cap.
pub const MAX_JSON_DEPTH: usize = 64;

/// One parsed JSON value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Json {
    /// JSON null.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// JSON string, escapes decoded.
    Str(String),
    /// JSON number in source spelling.
    Num(String),
    /// JSON array.
    Arr(Vec<Json>),
    /// JSON object in source order.
    Obj(Vec<(String, Json)>),
}

/// One read refusal. Callers match on `code`, never text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadError {
    /// Machine-stable refusal code.
    pub code: &'static str,
    /// Human detail; never matched on.
    pub message: String,
}

impl ReadError {
    fn new(code: &'static str, message: String) -> Self {
        Self { code, message }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "ReadError(code={}, message={})", self.code, self.message)
    }
}

impl std::error::Error for ReadError {}

/// Canonical decimal u64: digits only, no sign or leading
/// zeros, range checked. Mirrors the repository integer
/// convention for serialized counts.
pub fn parse_decimal_u64(text: &str) -> Result<u64, ReadError> {
    if text.is_empty() || text.len() > 20 {
        return Err(ReadError::new(
            "bad-integer",
            format!("integer {text:?} is not canonical decimal"),
        ));
    }
    if text.len() > 1 && text.starts_with('0') {
        return Err(ReadError::new(
            "bad-integer",
            format!("integer {text:?} has leading zeros"),
        ));
    }
    if !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ReadError::new(
            "bad-integer",
            format!("integer {text:?} is not canonical decimal"),
        ));
    }
    text.parse::<u64>()
        .map_err(|_| ReadError::new("bad-integer", format!("integer {text:?} overflows u64")))
}

/// Width in bytes of the UTF-8 sequence starting
/// with `lead`, or `None` for a stray continuation
/// byte. Overlong forms and out-of-range leads are
/// rejected; the caller validates the sliced bytes.
fn utf8_char_width(lead: u8) -> Option<usize> {
    if lead < 0x80 {
        Some(1)
    } else if (0xC2..=0xDF).contains(&lead) {
        Some(2)
    } else if (0xE0..=0xEF).contains(&lead) {
        Some(3)
    } else if (0xF0..=0xF4).contains(&lead) {
        Some(4)
    } else {
        None
    }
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

    fn next(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.pos += 1;
        Some(byte)
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn fail(&self, what: &str) -> ReadError {
        ReadError::new("malformed", format!("{what} at byte {}", self.pos))
    }

    fn value(&mut self, depth: usize) -> Result<Json, ReadError> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.object(depth),
            Some(b'[') => self.array(depth),
            Some(b'"') => Ok(Json::Str(self.string()?)),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-') | Some(b'0'..=b'9') => Ok(Json::Num(self.number()?)),
            _ => Err(self.fail("unexpected value")),
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, ReadError> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.fail("bad literal"))
        }
    }

    fn object(&mut self, depth: usize) -> Result<Json, ReadError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(ReadError::new(
                "too-deep",
                "object nests past 64".to_string(),
            ));
        }
        self.next();
        let mut pairs = Vec::new();
        let mut seen = HashSet::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(Json::Obj(pairs));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(self.fail("object key must be a string"));
            }
            let key = self.string()?;
            if !seen.insert(key.clone()) {
                return Err(ReadError::new(
                    "duplicate-key",
                    format!("duplicate key {key:?}"),
                ));
            }
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(self.fail("object key lacks a colon"));
            }
            pairs.push((key, self.value(depth + 1)?));
            self.skip_ws();
            match self.next() {
                Some(b',') => {}
                Some(b'}') => return Ok(Json::Obj(pairs)),
                _ => return Err(self.fail("object lacks a separator")),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Json, ReadError> {
        if depth >= MAX_JSON_DEPTH {
            return Err(ReadError::new(
                "too-deep",
                "array nests past 64".to_string(),
            ));
        }
        self.next();
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value(depth + 1)?);
            self.skip_ws();
            match self.next() {
                Some(b',') => {}
                Some(b']') => return Ok(Json::Arr(items)),
                _ => return Err(self.fail("array lacks a separator")),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ReadError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.fail("short unicode escape"));
        }
        let mut unit = 0u32;
        for _ in 0..4 {
            let digit = self.next().unwrap_or(0);
            let value = match digit {
                b'0'..=b'9' => (digit - b'0') as u32,
                b'a'..=b'f' => (digit - b'a' + 10) as u32,
                b'A'..=b'F' => (digit - b'A' + 10) as u32,
                _ => return Err(self.fail("bad unicode escape")),
            };
            unit = unit * 16 + value;
        }
        Ok(unit)
    }

    fn push_unit(out: &mut String, unit: u32) -> Result<(), ReadError> {
        char::from_u32(unit).map_or_else(
            || {
                Err(ReadError::new(
                    "malformed",
                    "bad unicode scalar".to_string(),
                ))
            },
            |ch| {
                out.push(ch);
                Ok(())
            },
        )
    }

    fn string(&mut self) -> Result<String, ReadError> {
        self.next();
        let mut out = String::new();
        loop {
            let Some(byte) = self.next() else {
                return Err(self.fail("unterminated string"));
            };
            match byte {
                b'"' => return Ok(out),
                b'\\' => match self.next() {
                    Some(b'"') => out.push('"'),
                    Some(b'\\') => out.push('\\'),
                    Some(b'/') => out.push('/'),
                    Some(b'b') => out.push('\u{8}'),
                    Some(b'f') => out.push('\u{c}'),
                    Some(b'n') => out.push('\n'),
                    Some(b'r') => out.push('\r'),
                    Some(b't') => out.push('\t'),
                    Some(b'u') => {
                        let unit = self.hex4()?;
                        if (0xD800..0xDC00).contains(&unit) {
                            if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                return Err(self.fail("lone surrogate half"));
                            }
                            let low = self.hex4()?;
                            if !(0xDC00..0xE000).contains(&low) {
                                return Err(self.fail("lone surrogate half"));
                            }
                            let scalar = 0x1_0000 + ((unit - 0xD800) << 10) + (low - 0xDC00);
                            Self::push_unit(&mut out, scalar)?;
                        } else if (0xDC00..0xE000).contains(&unit) {
                            return Err(self.fail("lone surrogate half"));
                        } else {
                            Self::push_unit(&mut out, unit)?;
                        }
                    }
                    _ => return Err(self.fail("bad escape")),
                },
                0x00..=0x1F => return Err(self.fail("control byte in string")),
                _ => {
                    // The buffer is valid UTF-8 (`parse_json`
                    // takes `&str`), so decode exactly one
                    // scalar value instead of re-validating the
                    // whole tail on every character.
                    let start = self.pos - 1;
                    let width =
                        utf8_char_width(byte).ok_or_else(|| self.fail("bad UTF-8 in string"))?;
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err(self.fail("bad UTF-8 in string"));
                    }
                    let text = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| self.fail("bad UTF-8 in string"))?;
                    let ch = text.chars().next().ok_or_else(|| self.fail("bad UTF-8"))?;
                    out.push(ch);
                    self.pos = end;
                }
            }
        }
    }

    fn number(&mut self) -> Result<String, ReadError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err(self.fail("leading zero in number"));
                }
            }
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => return Err(self.fail("bad number")),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.fail("bad fraction"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err(self.fail("bad exponent"));
            }
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        Ok(String::from_utf8_lossy(&self.bytes[start..self.pos]).into_owned())
    }
}

/// Parse one JSON document with duplicate-key detection.
pub fn parse_json(text: &str) -> Result<Json, ReadError> {
    let mut parser = Parser::new(text);
    let value = parser.value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parser.fail("trailing bytes"));
    }
    Ok(value)
}
