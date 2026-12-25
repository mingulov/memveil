// SPDX-License-Identifier: GPL-3.0-or-later
//! What `record --one-of N` left out on purpose, as the recording has it.

use super::encode::{EncodeError, put_key, put_qu64};
use super::scan::{Scanner, expect_colon, object_is_empty, object_next, parse_u64_field};
use super::validate::ValidationError;

/// The N that `--one-of` takes.
pub const ONE_OF: std::ops::RangeInclusive<u64> = 2..=1000;

const WHAT: &str = "capture.sample";
const LEFT_OUT: &str = "capture.sample.left_out";

/// 1 of `one_of` mappings was kept, with its copies, syncs and release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sample {
    pub one_of: u64,
    /// Counted in the kernel; `None` in a checkpoint, or when it was not read.
    pub left_out: Option<LeftOut>,
}

/// Calls and bytes that the probes saw and did not record.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeftOut {
    /// Successful maps; a failed one is always recorded.
    pub maps: u64,
    pub map_bytes: u64,
    pub unmaps: u64,
    /// Copies of known length, and the bytes that the kernel copied.
    pub copies_to_device: u64,
    pub copies_to_device_bytes: u64,
    pub copies_from_device: u64,
    pub copies_from_device_bytes: u64,
    pub syncs: u64,
    /// A part of these copies.
    pub copies_private_pool_bytes: u64,
    pub copies_past_allocation: u64,
    /// Copies whose length the probe could not read; in no other number.
    pub copies_of_unknown_length: u64,
}

/// The keys of [`LeftOut`], in the order of the file.
const KEYS: [&str; 11] = [
    "maps",
    "map_bytes",
    "unmaps",
    "copies_to_device",
    "copies_to_device_bytes",
    "copies_from_device",
    "copies_from_device_bytes",
    "syncs",
    "copies_private_pool_bytes",
    "copies_past_allocation",
    "copies_of_unknown_length",
];

impl LeftOut {
    /// All copies, also those of unknown length.
    pub fn copies(&self) -> u64 {
        self.copies_to_device
            .saturating_add(self.copies_from_device)
            .saturating_add(self.copies_of_unknown_length)
    }

    /// Itself, unless the numbers contradict each other.
    pub fn checked(self) -> Option<Self> {
        self.fits().is_ok().then_some(self)
    }

    fn fields(&mut self) -> [&mut u64; KEYS.len()] {
        [
            &mut self.maps,
            &mut self.map_bytes,
            &mut self.unmaps,
            &mut self.copies_to_device,
            &mut self.copies_to_device_bytes,
            &mut self.copies_from_device,
            &mut self.copies_from_device_bytes,
            &mut self.syncs,
            &mut self.copies_private_pool_bytes,
            &mut self.copies_past_allocation,
            &mut self.copies_of_unknown_length,
        ]
    }

    fn parse(scan: &mut Scanner) -> Result<Self, ValidationError> {
        let mut out = Self::default();
        let mut seen = [false; KEYS.len()];
        scan.begin_object(LEFT_OUT)?;
        if !object_is_empty(scan, LEFT_OUT)? {
            loop {
                scan.skip_ws();
                let key = scan.parse_string(LEFT_OUT)?;
                expect_colon(scan, LEFT_OUT)?;
                let Some(at) = KEYS.iter().position(|name| *name == key) else {
                    return Err(scan.unknown_field(LEFT_OUT));
                };
                let field = format!("{LEFT_OUT}.{key}");
                if std::mem::replace(&mut seen[at], true) {
                    return Err(ValidationError::new(field, "duplicate"));
                }
                *out.fields()[at] = parse_u64_field(scan, &field)?;
                if !object_next(scan, LEFT_OUT)? {
                    break;
                }
            }
        }
        scan.end_object(LEFT_OUT)?;
        if seen.contains(&false) {
            return Err(ValidationError::new(LEFT_OUT, "missing field"));
        }
        out.fits()?;
        Ok(out)
    }

    /// No bytes without a call, and no part larger than its whole.
    fn fits(&self) -> Result<(), ValidationError> {
        for (calls, bytes) in [
            (self.maps, self.map_bytes),
            (self.copies_to_device, self.copies_to_device_bytes),
            (self.copies_from_device, self.copies_from_device_bytes),
        ] {
            if calls == 0 && bytes > 0 {
                return Err(ValidationError::new(LEFT_OUT, "bytes without a call"));
            }
        }
        let bytes = self
            .copies_to_device_bytes
            .saturating_add(self.copies_from_device_bytes);
        let copies = self
            .copies_to_device
            .saturating_add(self.copies_from_device);
        if self.copies_private_pool_bytes > bytes || self.copies_past_allocation > copies {
            return Err(ValidationError::new(LEFT_OUT, "a part is more than all"));
        }
        Ok(())
    }
}

impl Sample {
    pub(super) fn parse(scan: &mut Scanner) -> Result<Self, ValidationError> {
        let mut one_of = None;
        let mut left_out = None;
        scan.begin_object(WHAT)?;
        if !object_is_empty(scan, WHAT)? {
            loop {
                scan.skip_ws();
                let key = scan.parse_string(WHAT)?;
                expect_colon(scan, WHAT)?;
                let again = match key.as_str() {
                    "one_of" => {
                        let n = parse_u64_field(scan, "capture.sample.one_of")?;
                        if !ONE_OF.contains(&n) {
                            let why = "not from 2 to 1000";
                            return Err(ValidationError::new("capture.sample.one_of", why));
                        }
                        one_of.replace(n).is_some()
                    }
                    "left_out" => {
                        let found = if scan.peek(LEFT_OUT)? == b'n' {
                            scan.parse_null(LEFT_OUT)?;
                            None
                        } else {
                            Some(LeftOut::parse(scan)?)
                        };
                        left_out.replace(found).is_some()
                    }
                    _ => return Err(scan.unknown_field(WHAT)),
                };
                if again {
                    return Err(ValidationError::new(format!("{WHAT}.{key}"), "duplicate"));
                }
                if !object_next(scan, WHAT)? {
                    break;
                }
            }
        }
        scan.end_object(WHAT)?;
        match (one_of, left_out) {
            (Some(one_of), Some(left_out)) => Ok(Self { one_of, left_out }),
            _ => Err(ValidationError::new(WHAT, "missing field")),
        }
    }

    pub(super) fn put(&self, buf: &mut Vec<u8>) -> Result<(), EncodeError> {
        buf.push(b'{');
        put_key(buf, "one_of")?;
        put_qu64(buf, self.one_of);
        buf.push(b',');
        put_key(buf, "left_out")?;
        match self.left_out {
            None => buf.extend_from_slice(b"null"),
            Some(mut left) => {
                for (i, (key, n)) in KEYS.iter().zip(left.fields()).enumerate() {
                    buf.push(if i == 0 { b'{' } else { b',' });
                    put_key(buf, key)?;
                    put_qu64(buf, *n);
                }
                buf.push(b'}');
            }
        }
        buf.push(b'}');
        Ok(())
    }

    /// Whether the sources of the recording can have left this out.
    pub(super) fn agrees(&self, mappings: bool, copies: bool) -> Result<(), ValidationError> {
        if !mappings {
            return Err(ValidationError::new(WHAT, "mapping-lifecycle did not run"));
        }
        let left = self.left_out.unwrap_or_default();
        if !copies && (left.copies(), left.syncs) != (0, 0) {
            return Err(ValidationError::new(LEFT_OUT, "copy-actual did not run"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::encode::encode_session;
    use crate::model::session::{RecordedSource, Session, parse_session};

    fn left() -> LeftOut {
        LeftOut {
            maps: 9,
            map_bytes: 9 * 4096,
            unmaps: 8,
            copies_to_device: 7,
            copies_to_device_bytes: 7000,
            copies_from_device: 6,
            copies_from_device_bytes: 600,
            syncs: 5,
            copies_private_pool_bytes: 7600,
            copies_past_allocation: 13,
            copies_of_unknown_length: 3,
        }
    }

    /// A recording with these sources that kept 1 of 10 mappings.
    fn stored(left_out: Option<LeftOut>, sources: &[&str]) -> String {
        const WHOLE: &[u8] =
            include_bytes!("../../tests/fixtures/reader/sealed-complete/session.json");
        let mut session: Session = parse_session(WHOLE).expect("fixture");
        for name in sources {
            session.sources.retain(|source| source.name != *name);
            session.sources.push(RecordedSource {
                name: name.to_string(),
                requested: true,
                ran: true,
            });
        }
        session.sample = Some(Sample {
            one_of: 10,
            left_out,
        });
        encode_session(&session).expect("encodes")
    }

    const BOTH: [&str; 2] = ["mapping-lifecycle", "copy-actual"];

    fn refused(text: &str) -> String {
        parse_session(text.as_bytes()).expect_err(text).to_string()
    }

    #[test]
    fn a_sample_reads_back_as_it_was_written() {
        for left_out in [None, Some(left()), Some(LeftOut::default())] {
            let text = stored(left_out, &BOTH);
            let read = parse_session(text.as_bytes()).expect("reads");
            let want = Sample {
                one_of: 10,
                left_out,
            };
            assert_eq!(read.sample, Some(want));
            assert_eq!(encode_session(&read).unwrap(), text);
        }
        let text = stored(Some(left()), &BOTH);
        assert!(
            text.contains(
                r#""filters":{},"sample":{"one_of":"10","left_out":{"maps":"9","map_bytes":"36864","unmaps":"8","copies_to_device":"7","copies_to_device_bytes":"7000","copies_from_device":"6","copies_from_device_bytes":"600","syncs":"5","copies_private_pool_bytes":"7600","copies_past_allocation":"13","copies_of_unknown_length":"3"}}"#
            ),
            "{text}"
        );
    }

    #[test]
    fn a_sample_that_cannot_be_is_refused() {
        let good = stored(Some(left()), &BOTH);
        for (from, to, why) in [
            (r#""one_of":"10""#, r#""one_of":"1""#, "2 to 1000"),
            (r#""one_of":"10""#, r#""one_of":"1001""#, "2 to 1000"),
            (r#""one_of":"10""#, r#""one_of":10"#, "expected"),
            (r#""one_of":"10","#, "", "missing field"),
            (
                r#""one_of":"10","#,
                r#""one_of":"10","one_of":"10","#,
                "duplicate",
            ),
            (r#""syncs":"5","#, "", "missing field"),
            (
                r#""syncs":"5","#,
                r#""syncs":"5","syncs":"5","#,
                "duplicate",
            ),
            (r#""syncs":"5""#, r#""syncs":null"#, "expected"),
            (r#""syncs":"5""#, r#""syncs":"5","more":"5""#, "more"),
            (r#""maps":"9""#, r#""maps":"0""#, "bytes without a call"),
            (
                r#""copies_from_device":"6""#,
                r#""copies_from_device":"0""#,
                "bytes without a call",
            ),
            (
                r#""copies_private_pool_bytes":"7600""#,
                r#""copies_private_pool_bytes":"7601""#,
                "more than all",
            ),
            (
                r#""copies_past_allocation":"13""#,
                r#""copies_past_allocation":"14""#,
                "more than all",
            ),
        ] {
            assert!(good.contains(from), "{from}");
            let said = refused(&good.replacen(from, to, 1));
            assert!(said.contains(why), "{to}: {said}");
        }
    }

    #[test]
    fn a_sample_needs_the_sources_that_it_speaks_of() {
        let said = refused(&stored(None, &[]));
        assert!(said.contains("mapping-lifecycle did not run"), "{said}");
        let said = refused(&stored(Some(left()), &["mapping-lifecycle"]));
        assert!(said.contains("copy-actual did not run"), "{said}");
        let maps = LeftOut {
            maps: 1,
            map_bytes: 512,
            unmaps: 1,
            ..LeftOut::default()
        };
        let text = stored(Some(maps), &["mapping-lifecycle"]);
        parse_session(text.as_bytes()).expect("mappings alone");
    }
}
