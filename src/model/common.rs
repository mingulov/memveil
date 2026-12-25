// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared schema-directed parse helpers.
//!
//! Session and event parsing share nullable-scalar handling. Every helper
//! rejects unknown input; nothing is skipped or defaulted silently.
//!
//! The document parsers own the JSON cursor; these helpers take the
//! already-extracted token (`None` stands for JSON null / an absent
//! field) and keep the scalar acceptance rules identical.
//!
//! Cursor stepping over objects and arrays (`object_is_empty`,
//! `object_next`, `array_is_empty`, `array_next`, `expect_colon`) stays
//! with the document parsers that own the JSON cursor.

use super::validate::{ValidationError, parse_u64};

/// RFC 3339 in UTC with whole seconds: `2026-12-25T04:10:00Z`.
pub fn utc_text(seconds: u64) -> String {
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Civil date from days, with years that start in March.
    let shifted = days + 719_468;
    let era = shifted / 146_097;
    let day = shifted % 146_097;
    let year = (day - day / 1460 + day / 36_524 - day / 146_096) / 365;
    let in_year = day - (365 * year + year / 4 - year / 100);
    let month = (5 * in_year + 2) / 153;
    let date = in_year - (153 * month + 2) / 5 + 1;
    let (month, next) = if month < 10 {
        (month + 3, 0)
    } else {
        (month - 9, 1)
    };
    let year = year + era * 400 + next;
    format!(
        "{year:04}-{month:02}-{date:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        rest / 60 % 60,
        rest % 60
    )
}

/// When and by which program a recording was made, in one line.
pub fn recorded_line(at: &str, by: &str) -> String {
    let at = at.replace('T', " ").replace('Z', " UTC");
    format!("recorded  {at} by {by}")
}

/// Refuse what is not a time of day as [`utc_text`] writes it.
pub fn check_utc(text: &str, what: &str) -> Result<(), ValidationError> {
    let shape = "dddd-dd-ddTdd:dd:ddZ";
    let fits = text.len() == shape.len()
        && text
            .bytes()
            .zip(shape.bytes())
            .all(|(have, want)| match want {
                b'd' => have.is_ascii_digit(),
                _ => have == want,
            });
    let number = |at: usize| text[at..at + 2].parse::<u32>().unwrap_or(99);
    if fits {
        let year = number(0) * 100 + number(2);
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match number(5) {
            4 | 6 | 9 | 11 => 30,
            2 => 28 + u32::from(leap),
            1..=12 => 31,
            _ => 0,
        };
        let day = (1..=days).contains(&number(8));
        if day && number(11) < 24 && number(14) < 60 && number(17) < 60 {
            return Ok(());
        }
    }
    Err(ValidationError::new(
        what,
        "not a UTC time of whole seconds",
    ))
}

/// A nullable JSON string: absent and null both clear `has`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaybeString {
    /// True only when a JSON string value was present.
    pub has: bool,
    /// The string value; empty unless `has`.
    pub value: String,
}

impl MaybeString {
    /// An absent value.
    pub fn absent() -> Self {
        Self::default()
    }

    /// A present value.
    pub fn of(value: String) -> Self {
        Self { has: true, value }
    }
}

/// A nullable canonical-u64 JSON string.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaybeU64 {
    /// True only when a JSON string value was present.
    pub has: bool,
    /// The parsed value; zero unless `has`.
    pub value: u64,
}

impl MaybeU64 {
    /// An absent value.
    pub fn absent() -> Self {
        Self::default()
    }

    /// A present value.
    pub fn of(value: u64) -> Self {
        Self { has: true, value }
    }
}

/// A nullable JSON integer: absent and null both clear `has`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MaybeI64 {
    /// True only when a JSON integer value was present.
    pub has: bool,
    /// The parsed value; zero unless `has`.
    pub value: i64,
}

impl MaybeI64 {
    /// An absent value.
    pub fn absent() -> Self {
        Self::default()
    }

    /// A present value.
    pub fn of(value: i64) -> Self {
        Self { has: true, value }
    }
}

/// Parse a canonical-u64 JSON string or null token.
pub fn parse_maybe_u64(text: Option<&str>) -> Result<MaybeU64, ValidationError> {
    match text {
        None => Ok(MaybeU64::absent()),
        Some(s) => match parse_u64(s) {
            Ok(v) => Ok(MaybeU64::of(v)),
            Err(inner) => Err(ValidationError::wrap("u64", &inner)),
        },
    }
}

/// Parse a required canonical-u64 JSON string token, relabeled under `what`.
pub fn parse_u64_field(text: &str, what: &str) -> Result<u64, ValidationError> {
    parse_u64(text).map_err(|inner| ValidationError::wrap(what, &inner))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maybe_defaults_are_absent() {
        assert!(!MaybeString::default().has);
        assert_eq!(MaybeString::default().value, "");
        assert!(!MaybeU64::default().has);
        assert_eq!(MaybeU64::default().value, 0);
        assert!(!MaybeI64::default().has);
        assert_eq!(MaybeI64::default().value, 0);
    }

    #[test]
    fn maybe_u64_follows_canonical_u64() {
        let out = parse_maybe_u64(None).unwrap();
        assert!(!out.has);
        let out = parse_maybe_u64(Some("42")).unwrap();
        assert!(out.has);
        assert_eq!(out.value, 42);
        let err = parse_maybe_u64(Some("01")).unwrap_err();
        assert_eq!(err.what, "u64");
        assert_eq!(
            err.message,
            "ValidationError(what=u64, message=leading zero)"
        );
    }

    #[test]
    fn u64_field_relabels_errors() {
        assert_eq!(parse_u64_field("42", "seq"), Ok(42));
        let err = parse_u64_field("01", "seq").unwrap_err();
        assert_eq!(err.what, "seq");
        assert_eq!(
            err.message,
            "ValidationError(what=u64, message=leading zero)"
        );
    }
}
