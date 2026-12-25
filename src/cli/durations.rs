// SPDX-License-Identifier: GPL-3.0-or-later
//! Checked duration parsing for CLI options.
//!
//! Accepted shapes: a strict decimal count of seconds with an
//! optional unit suffix: `s` (seconds), `m` (minutes), or `h`
//! (hours). Bare digits mean seconds, matching the capture
//! options. The digits share the capture rules: 1..20 digits, no
//! leading zeros, no zero, overflow refused. Results are integer
//! nanoseconds.

use super::report::CliError;
use crate::model::validate::parse_u64;

const NS_PER_S: u64 = 1_000_000_000;
const NS_PER_M: u64 = 60_000_000_000;
const NS_PER_H: u64 = 3_600_000_000_000;

/// Parse DURATION to nanoseconds.
pub fn parse_duration_ns(text: &str) -> Result<u64, CliError> {
    seconds(text, "10, 10s, 2m or 1h")
}

fn seconds(text: &str, examples: &str) -> Result<u64, CliError> {
    let (count, unit) = match text.as_bytes().last() {
        Some(b's') => (&text[..text.len() - 1], NS_PER_S),
        Some(b'm') => (&text[..text.len() - 1], NS_PER_M),
        Some(b'h') => (&text[..text.len() - 1], NS_PER_H),
        _ => (text, NS_PER_S),
    };
    scaled(text, count, unit, examples)
}

/// The same, and whole milliseconds.
pub(crate) fn parse_duration_ns_with_millis(text: &str) -> Result<u64, CliError> {
    let examples = "500ms, 10, 10s, 2m or 1h";
    match text.strip_suffix("ms") {
        Some(count) => scaled(text, count, 1_000_000, examples),
        None => seconds(text, examples),
    }
}

/// Parse DURATION to whole seconds.
pub fn parse_duration_s(text: &str) -> Result<u64, CliError> {
    Ok(parse_duration_ns(text)? / NS_PER_S)
}

fn scaled(text: &str, count: &str, unit: u64, examples: &str) -> Result<u64, CliError> {
    let count = parse_u64(count).ok().filter(|count| *count != 0);
    let Some(count) = count else {
        let message = format!("{text} is no duration; write {examples}");
        return Err(CliError { message });
    };
    count.checked_mul(unit).ok_or_else(|| CliError {
        message: format!("{text} is too long"),
    })
}

#[cfg(test)]
mod tests {
    use super::parse_duration_ns;

    #[test]
    fn bare_digits_mean_seconds() {
        assert_eq!(parse_duration_ns("60").expect("60 parses"), 60_000_000_000);
        assert_eq!(parse_duration_ns("1").expect("1 parses"), 1_000_000_000);
    }

    #[test]
    fn unit_suffixes_scale() {
        assert_eq!(parse_duration_ns("5s").expect("5s parses"), 5_000_000_000);
        assert_eq!(parse_duration_ns("2m").expect("2m parses"), 120_000_000_000);
        assert_eq!(
            parse_duration_ns("1h").expect("1h parses"),
            3_600_000_000_000
        );
        assert_eq!(
            parse_duration_ns("24h").expect("24h parses"),
            86_400_000_000_000
        );
    }

    #[test]
    fn rejects_empty_zero_and_leading_zeros() {
        for bad in ["", "0", "00", "01", "0s"] {
            let err = parse_duration_ns(bad).expect_err("must reject");
            assert_eq!(
                err.message,
                format!("{bad} is no duration; write 10, 10s, 2m or 1h")
            );
        }
    }

    #[test]
    fn rejects_bad_shapes() {
        for bad in [
            "s",
            "1x",
            "1S",
            "1H",
            "-5",
            "+5",
            "1 s",
            "1.5",
            " 5",
            "5 ",
            "99999999999999999999999",
        ] {
            let err = parse_duration_ns(bad).expect_err("must reject");
            assert_eq!(
                err.message,
                format!("{bad} is no duration; write 10, 10s, 2m or 1h")
            );
        }
    }

    #[test]
    fn rejects_digit_overflow() {
        let err = parse_duration_ns("18446744073709551616").expect_err("2^64 rejects");
        assert_eq!(
            err.message,
            "18446744073709551616 is no duration; write 10, 10s, 2m or 1h"
        );
    }

    #[test]
    fn rejects_nanosecond_overflow() {
        // u64max seconds cannot fit in nanoseconds.
        let err = parse_duration_ns("18446744073709551615").expect_err("u64max rejects");
        assert_eq!(err.message, "18446744073709551615 is too long");
        // One second past the largest representable second count.
        let err = parse_duration_ns("18446744074s").expect_err("overflow rejects");
        assert_eq!(err.message, "18446744074s is too long");
    }

    #[test]
    fn accepts_largest_representable_second() {
        assert_eq!(
            parse_duration_ns("18446744073s").expect("max second parses"),
            18_446_744_073_000_000_000
        );
    }

    #[test]
    fn seconds_share_the_grammar() {
        use super::parse_duration_s;
        assert_eq!(parse_duration_s("60").expect("bare parses"), 60);
        assert_eq!(parse_duration_s("10s").expect("seconds parse"), 10);
        assert_eq!(parse_duration_s("2m").expect("minutes parse"), 120);
        assert_eq!(parse_duration_s("1h").expect("hours parse"), 3600);
        for bad in ["", "0", "10x", "10ms", "m"] {
            assert!(parse_duration_s(bad).is_err(), "{bad:?} must reject");
        }
        // The largest representable second count survives the round
        // trip; one past it overflows nanoseconds first.
        assert_eq!(
            parse_duration_s("18446744073s").expect("max second parses"),
            18_446_744_073
        );
        assert!(parse_duration_s("18446744074s").is_err());
    }
}
