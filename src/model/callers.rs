// SPDX-License-Identifier: GPL-3.0-or-later
//! Which code asked for bounce buffers: counts by device and function, made in
//! the kernel. No addresses, and no record for each call.

use super::encode::{EncodeError, put_key, put_opt_str, put_opt_u64, put_qu64};
use super::exposure::CAP_BOUNCE_CALLERS;
use super::scan::{Scanner, array_is_empty, array_next, parse_nullable_u64, parse_u64_field};
use super::session::{DeviceEntry, RecordedSource};
use super::sharing::{Sharer, known, parse_function, parse_object, parse_optional};
use super::validate::{ValidationError, check_opaque_id};
use std::collections::BTreeSet;

/// Most rows one recording keeps: the table of the kernel, and what found no
/// room in it.
pub const MAX_CALLERS: usize = 1025;

const FIELD: &str = "bounce_callers";

/// The section of the source `bounce-callers`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BounceCallers {
    /// Calls that the kernel did not show the probe; `None` when it does not
    /// say how many.
    pub missed_calls: Option<u64>,
    /// The most bytes first.
    pub rows: Vec<BounceCaller>,
}

/// The bounces of one function for one device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BounceCaller {
    /// `None` for calls that the table in the kernel had no room for.
    pub device_id: Option<String>,
    /// Plain name, or `unknown`, which is null in the files.
    pub function: String,
    /// Its module; `None` is none only when `reason` is `named`.
    pub module: Option<String>,
    /// `named`, or why the function is not known.
    pub reason: String,
    pub attempts: u64,
    pub bytes: u64,
}

fn bad(what: &str) -> ValidationError {
    ValidationError::new(FIELD, what)
}

impl BounceCallers {
    /// Attempts and bytes of all rows.
    pub fn total(&self) -> (u64, u64) {
        self.rows.iter().fold((0, 0), |sum: (u64, u64), row| {
            (
                sum.0.saturating_add(row.attempts),
                sum.1.saturating_add(row.bytes),
            )
        })
    }

    /// Check that the section is coherent.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.rows.len() > MAX_CALLERS {
            return Err(bad("too many rows"));
        }
        let mut seen = BTreeSet::new();
        let mut sum = (0u64, 0u64);
        let mut last = u64::MAX;
        for row in &self.rows {
            Sharer {
                function: row.function.clone(),
                module: row.module.clone(),
                module_loaded_at_end: None,
                reason: row.reason.clone(),
            }
            .validate()
            .map_err(|e| bad(&e.message))?;
            if let Some(id) = &row.device_id {
                check_opaque_id(id)?;
            }
            if !seen.insert((&row.device_id, &row.function, &row.module, &row.reason)) {
                return Err(bad("two rows for one function"));
            }
            if row.attempts == 0 || row.bytes > last {
                return Err(bad("rows are not in order"));
            }
            last = row.bytes;
            let add = |a: u64, b| a.checked_add(b).ok_or_else(|| bad("overflow"));
            sum = (add(sum.0, row.attempts)?, add(sum.1, row.bytes)?);
        }
        Ok(())
    }

    /// Check the section against the rest of its recording.
    pub(crate) fn fits(
        &self,
        sources: &[RecordedSource],
        devices: &[DeviceEntry],
    ) -> Result<(), ValidationError> {
        let ran = |source: &RecordedSource| source.ran && source.name == CAP_BOUNCE_CALLERS;
        if !sources.iter().any(ran) {
            return Err(bad("its source did not run"));
        }
        let known: BTreeSet<&str> = devices.iter().map(|d| d.device_id.as_str()).collect();
        let mut ids = self.rows.iter().filter_map(|row| row.device_id.as_deref());
        match ids.all(|id| known.contains(id)) {
            true => Ok(()),
            false => Err(bad("device is not in the catalog")),
        }
    }

    /// The same bytes in the document and the commitment.
    pub(crate) fn put(&self, buf: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.validate()
            .map_err(|e| EncodeError::new(FIELD, e.message))?;
        buf.push(b'{');
        put_key(buf, "missed_calls")?;
        put_opt_u64(
            buf,
            self.missed_calls.is_some(),
            self.missed_calls.unwrap_or(0),
        );
        buf.push(b',');
        put_key(buf, "rows")?;
        buf.push(b'[');
        for (i, row) in self.rows.iter().enumerate() {
            buf.extend_from_slice(if i > 0 { b",{" } else { b"{" });
            for (key, text) in [
                ("device_id", row.device_id.as_deref()),
                ("function", known(&row.function)),
                ("module", row.module.as_deref()),
                ("reason", Some(row.reason.as_str())),
            ] {
                put_key(buf, key)?;
                put_opt_str(buf, text.is_some(), text.unwrap_or(""))?;
                buf.push(b',');
            }
            put_key(buf, "attempts")?;
            put_qu64(buf, row.attempts);
            buf.push(b',');
            put_key(buf, "bytes")?;
            put_qu64(buf, row.bytes);
            buf.push(b'}');
        }
        buf.extend_from_slice(b"]}");
        Ok(())
    }

    /// Read and check one section.
    pub(crate) fn parse(scan: &mut Scanner) -> Result<Self, ValidationError> {
        let mut out = Self::default();
        parse_object(scan, FIELD, &["missed_calls", "rows"], |scan, index| {
            if index == 0 {
                let missed = parse_nullable_u64(scan, FIELD)?;
                out.missed_calls = missed.has.then_some(missed.value);
                return Ok(());
            }
            scan.begin_array(FIELD)?;
            if !array_is_empty(scan, FIELD)? {
                loop {
                    out.rows.push(BounceCaller::parse(scan)?);
                    if out.rows.len() > MAX_CALLERS {
                        return Err(bad("too many rows"));
                    }
                    if !array_next(scan, FIELD)? {
                        break;
                    }
                }
            }
            scan.end_array(FIELD)
        })?;
        out.validate()?;
        Ok(out)
    }
}

impl BounceCaller {
    fn parse(scan: &mut Scanner) -> Result<Self, ValidationError> {
        let mut out = Self {
            device_id: None,
            function: String::new(),
            module: None,
            reason: String::new(),
            attempts: 0,
            bytes: 0,
        };
        let keys = [
            "device_id",
            "function",
            "module",
            "reason",
            "attempts",
            "bytes",
        ];
        parse_object(scan, FIELD, &keys, |scan, index| {
            let text = |scan: &mut Scanner| scan.parse_string(FIELD);
            match index {
                0 => out.device_id = parse_optional(scan, FIELD, text)?,
                1 => out.function = parse_function(scan, FIELD)?,
                2 => out.module = parse_optional(scan, FIELD, text)?,
                3 => out.reason = text(scan)?,
                4 => out.attempts = parse_u64_field(scan, FIELD)?,
                _ => out.bytes = parse_u64_field(scan, FIELD)?,
            }
            Ok(())
        })?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::{BounceCaller, BounceCallers, MAX_CALLERS};
    use crate::model::scan::Scanner;
    use crate::model::session::{DeviceEntry, RecordedSource};

    fn row(device: Option<&str>, function: &str, attempts: u64, bytes: u64) -> BounceCaller {
        BounceCaller {
            device_id: device.map(str::to_string),
            function: function.to_string(),
            module: (function != "unknown").then(|| "virtio_blk".to_string()),
            reason: match function {
                "unknown" => "stack-not-kept",
                _ => "named",
            }
            .to_string(),
            attempts,
            bytes,
        }
    }

    fn table() -> BounceCallers {
        BounceCallers {
            missed_calls: Some(3),
            rows: vec![
                row(Some("d000001"), "virtblk_add_req", 7, 43960),
                row(Some("d000002"), "virtblk_add_req", 1, 500),
                row(None, "unknown", 2, 90),
            ],
        }
    }

    fn read(text: &[u8]) -> Result<BounceCallers, String> {
        let mut scan = Scanner::new(text);
        let out = BounceCallers::parse(&mut scan).map_err(|e| e.message)?;
        assert!(scan.at_end());
        Ok(out)
    }

    #[test]
    fn a_table_reads_back_as_it_was_written() {
        let mut one = table();
        for missed in [Some(3), Some(0), None] {
            one.missed_calls = missed;
            let mut text = Vec::new();
            one.put(&mut text).expect("written");
            assert_eq!(read(&text), Ok(one.clone()));
        }
        assert_eq!(one.total(), (10, 44550));
        one.rows.clear();
        let mut text = Vec::new();
        one.put(&mut text).expect("written");
        assert_eq!(text, br#"{"missed_calls":null,"rows":[]}"#);
        assert_eq!(read(&text), Ok(one));
    }

    #[test]
    fn a_table_that_cannot_be_is_refused() {
        type Edit = fn(&mut Vec<BounceCaller>);
        let cases: [(&str, Edit); 9] = [
            ("rows are not in order", |rows| rows.swap(0, 1)),
            ("rows are not in order", |rows| rows[2].attempts = 0),
            ("two rows for one function", |rows| {
                rows[1] = rows[0].clone()
            }),
            ("overflow", |rows| rows[0].bytes = u64::MAX),
            ("overflow", |rows| rows[0].attempts = u64::MAX),
            ("sharer", |rows| rows[0].function = "0xffff".to_string()),
            ("sharer", |rows| rows[0].module = Some("a b".to_string())),
            ("sharer", |rows| rows[0].reason = "other".to_string()),
            ("too many rows", |rows| {
                let name = |i| row(None, &format!("f{i}"), 1, 1);
                *rows = (0..=MAX_CALLERS).map(name).collect();
            }),
        ];
        for (why, edit) in cases {
            let mut one = table();
            edit(&mut one.rows);
            let said = one.validate().expect_err(why).message;
            assert!(said.contains(why) || why == "sharer", "{said}");
            assert!(one.put(&mut Vec::new()).is_err());
        }
    }

    #[test]
    fn a_table_needs_its_source_and_its_devices() {
        let source = |name: &str, ran| RecordedSource {
            name: name.to_string(),
            requested: true,
            ran,
        };
        let device = |id: &str| DeviceEntry {
            device_id: id.to_string(),
            name: "0000:00:05.0".to_string(),
        };
        let both = [device("d000001"), device("d000002")];
        let ran = [source("bounce-callers", true)];
        assert!(table().fits(&ran, &both).is_ok());
        let why =
            |sources: &[_], devices: &[_]| table().fits(sources, devices).unwrap_err().message;
        assert!(why(&ran, &both[..1]).contains("device is not in the catalog"));
        for sources in [
            source("bounce-callers", false),
            source("attempt-trace", true),
        ] {
            assert!(why(&[sources], &both).contains("its source did not run"));
        }
    }
}
