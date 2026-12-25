// SPDX-License-Identifier: GPL-3.0-or-later
//! Sizes in options: bytes, or a number with K, M or G.

use super::report::CliError;
use crate::model::validate::parse_u64;

/// Parse SIZE to bytes. Zero is a size.
pub(crate) fn parse_size(text: &str) -> Result<u64, CliError> {
    let (count, unit) = match text.as_bytes().last() {
        Some(b'K') => (&text[..text.len() - 1], 1 << 10),
        Some(b'M') => (&text[..text.len() - 1], 1 << 20),
        Some(b'G') => (&text[..text.len() - 1], 1 << 30),
        _ => (text, 1u64),
    };
    let count = parse_u64(count).map_err(|_| CliError {
        message: format!("{text} is no size; write 4096, 512K, 64M or 1G"),
    })?;
    count.checked_mul(unit).ok_or_else(|| CliError {
        message: format!("{text} is too large"),
    })
}

#[cfg(test)]
mod tests {
    use super::parse_size;

    #[test]
    fn a_size_is_bytes_or_has_a_unit() {
        for (text, want) in [
            ("0", 0),
            ("4096", 4096),
            ("512K", 512 << 10),
            ("64M", 64 << 20),
            ("1G", 1 << 30),
        ] {
            assert_eq!(parse_size(text).expect(text), want, "{text}");
        }
        for text in ["", "M", "-1", "1.5M", "64MB", "64m", "1 M", "01", "0x10"] {
            let message = parse_size(text).expect_err(text).message;
            assert!(message.contains("write 4096, 512K, 64M or 1G"), "{message}");
        }
        assert!(parse_size("99999999999999G").is_err());
    }
}
