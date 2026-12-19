// SPDX-License-Identifier: GPL-3.0-or-later
//! Committed event-file measurements for capture format 0.1.4.
//!
//! The integrity object snapshots the literal event-file bytes: total
//! bytes, line count, the exact 0..N-1 sequence span, the lowercase
//! hex sha256 over the bytes including newlines, and per-kind line
//! counts for exactly the ten event kinds, zeros included. Parsing
//! checks structural self-consistency only; presence of the object
//! does not establish that the event file was verified.

use super::scan::{
    Scanner, expect_colon, object_is_empty, object_next, parse_nullable_u64, parse_u64_field,
};
use super::validate::{ValidationError, checked_add};

/// Digest of the empty byte string.
///
/// The model owns this constant so integrity checks never reach
/// down into platform; the hasher itself stays in platform
/// because the build script path-includes it.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// Integrity kind table: the ten legacy event kinds plus the
/// exposure-fact extension key, in census order with the
/// extension last. Pure legacy streams keep the ten-key
/// table; the eleventh key appears exactly when fact lines
/// persist.
pub const INTEGRITY_KINDS: [&str; 11] = [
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

/// Integrity kind table size, derived from the table itself so the
/// two cannot drift when a kind is added.
pub const INTEGRITY_KIND_COUNT: usize = INTEGRITY_KINDS.len();

/// Name one integrity kind by table index; empty when out of range.
pub fn integrity_kind(index: usize) -> &'static str {
    INTEGRITY_KINDS.get(index).copied().unwrap_or("")
}

/// Map one kind name to its integrity table index.
pub fn integrity_kind_index(name: &str) -> Option<usize> {
    INTEGRITY_KINDS.iter().position(|kind| *kind == name)
}

/// Committed-byte snapshot; presence does not establish verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Integrity {
    /// Committed event-file bytes.
    pub events_bytes: u64,
    /// Committed line count.
    pub line_count: u64,
    /// True when sequence bounds were reported.
    pub has_seq: bool,
    /// First committed sequence; zero unless `has_seq`.
    pub first_seq: u64,
    /// Last committed sequence; zero unless `has_seq`.
    pub last_seq: u64,
    /// Lowercase hex sha256 over literal event bytes.
    pub events_sha256: String,
    /// Per-kind line counts in [`integrity_kind`] order.
    pub kinds: [u64; INTEGRITY_KIND_COUNT],
    /// True when the kinds table carried the
    /// exposure-fact extension key (even at zero):
    /// presence, not count, gates the schema check.
    pub has_exposure_fact: bool,
}

impl Default for Integrity {
    fn default() -> Self {
        Self {
            events_bytes: 0,
            line_count: 0,
            has_seq: false,
            first_seq: 0,
            last_seq: 0,
            events_sha256: EMPTY_SHA256.to_string(),
            kinds: [0; INTEGRITY_KIND_COUNT],
            has_exposure_fact: false,
        }
    }
}

impl Integrity {
    /// Check self-consistency: kind sum, empty/non-empty rules, digest.
    pub fn validate(&self) -> Result<(), ValidationError> {
        let mut total = 0u64;
        for kind in self.kinds {
            total = checked_add(total, kind)?;
        }
        if total != self.line_count {
            return Err(ValidationError::new(
                "capture.integrity.kinds",
                "sum differs from line_count",
            ));
        }
        if self.line_count == 0 {
            if self.has_seq || self.events_bytes != 0 || self.events_sha256 != EMPTY_SHA256 {
                return Err(ValidationError::new(
                    "capture.integrity",
                    "invalid empty stream",
                ));
            }
        } else if !self.has_seq
            || self.first_seq != 0
            || self.last_seq != self.line_count - 1
            || self.events_bytes < self.line_count
        {
            return Err(ValidationError::new(
                "capture.integrity",
                "invalid sequence bounds or byte count",
            ));
        }
        if self.events_sha256.len() != 64 {
            return Err(ValidationError::new(
                "capture.integrity.events_sha256",
                "digest length",
            ));
        }
        for b in self.events_sha256.bytes() {
            if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(ValidationError::new(
                    "capture.integrity.events_sha256",
                    "digest must be lowercase hex",
                ));
            }
        }
        Ok(())
    }
}

/// Commitment version: the versioned metadata seal.
pub const COMMITMENT_VERSION: &str = "3";
/// Metadata commitment with the opted-in workload boundary and baseline binding.
pub const WORKLOAD_COMMITMENT_VERSION: &str = "4";

/// Versioned metadata commitment; presence does not establish
/// verification. Version 3 seals every persisted metadata set
/// that can authorize policy evidence (finalization, terminal
/// settlement, the session detail channel, per-source profile
/// bindings, coverage rows, window bounds with the baseline
/// cut, session identity, and the schema version, chained to
/// the v1 event digest) under one digest over fixed-order
/// canonical bytes. Version 2 stays verifiable for replay but
/// never proves absence: it binds neither the session detail
/// channel nor the baseline cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Commitment {
    /// Commitment version, always [`COMMITMENT_VERSION`].
    pub version: String,
    /// Digest algorithm, always `sha256`.
    pub algorithm: String,
    /// Lowercase hex sha256 over the canonical metadata bytes.
    pub sealed_sha256: String,
}

impl Default for Commitment {
    fn default() -> Self {
        Self {
            version: COMMITMENT_VERSION.to_string(),
            algorithm: "sha256".to_string(),
            sealed_sha256: EMPTY_SHA256.to_string(),
        }
    }
}

impl Commitment {
    /// Check structural self-consistency: version, algorithm, digest.
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.version != "2"
            && self.version != COMMITMENT_VERSION
            && self.version != WORKLOAD_COMMITMENT_VERSION
        {
            return Err(ValidationError::new(
                "capture.commitment.version",
                "unsupported version",
            ));
        }
        if self.algorithm != "sha256" {
            return Err(ValidationError::new(
                "capture.commitment.algorithm",
                "unsupported algorithm",
            ));
        }
        if self.sealed_sha256.len() != 64 {
            return Err(ValidationError::new(
                "capture.commitment.sealed_sha256",
                "digest length",
            ));
        }
        for b in self.sealed_sha256.bytes() {
            if !(b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
                return Err(ValidationError::new(
                    "capture.commitment.sealed_sha256",
                    "digest must be lowercase hex",
                ));
            }
        }
        Ok(())
    }
}

/// Parse one commitment object; the cursor must sit on its `{`.
pub(crate) fn parse_commitment(scan: &mut Scanner) -> Result<Commitment, ValidationError> {
    scan.begin_object("capture.commitment")?;
    let mut out = Commitment::default();
    let mut seen: Vec<String> = Vec::new();
    if !object_is_empty(scan, "capture.commitment")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("capture.commitment")?;
            if seen.contains(&key) {
                return Err(ValidationError::new("capture.commitment", "duplicate key"));
            }
            seen.push(key.clone());
            expect_colon(scan, "capture.commitment")?;
            if key == "version" {
                out.version = scan.parse_string("capture.commitment")?;
            } else if key == "algorithm" {
                out.algorithm = scan.parse_string("capture.commitment")?;
            } else if key == "sealed_sha256" {
                out.sealed_sha256 = scan.parse_string("capture.commitment")?;
            } else {
                return Err(ValidationError::new("capture.commitment", "unknown field"));
            }
            if !object_next(scan, "capture.commitment")? {
                break;
            }
        }
    }
    scan.end_object("capture.commitment")?;
    if seen.len() != 3 {
        return Err(ValidationError::new("capture.commitment", "missing field"));
    }
    out.validate()?;
    Ok(out)
}

/// Parse one integrity object; the cursor must sit on its `{`.
pub(crate) fn parse_integrity(scan: &mut Scanner) -> Result<Integrity, ValidationError> {
    scan.begin_object("capture.integrity")?;
    let mut out = Integrity::default();
    let mut seen: Vec<String> = Vec::new();
    let mut first_present = false;
    let mut last_present = false;
    if !object_is_empty(scan, "capture.integrity")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("capture.integrity")?;
            if seen.contains(&key) {
                return Err(ValidationError::new("capture.integrity", "duplicate key"));
            }
            seen.push(key.clone());
            expect_colon(scan, "capture.integrity")?;
            if key == "algorithm" {
                if scan.parse_string("capture.integrity")? != "sha256" {
                    return Err(ValidationError::new(
                        "capture.integrity.algorithm",
                        "unsupported algorithm",
                    ));
                }
            } else if key == "events_bytes" {
                out.events_bytes = parse_u64_field(scan, "capture.integrity.events_bytes")?;
            } else if key == "line_count" {
                out.line_count = parse_u64_field(scan, "capture.integrity.line_count")?;
            } else if key == "first_seq" {
                let v = parse_nullable_u64(scan, "capture.integrity")?;
                first_present = v.has;
                out.first_seq = v.value;
            } else if key == "last_seq" {
                let v = parse_nullable_u64(scan, "capture.integrity")?;
                last_present = v.has;
                out.last_seq = v.value;
            } else if key == "events_sha256" {
                out.events_sha256 = scan.parse_string("capture.integrity")?;
            } else if key == "kinds" {
                scan.begin_object("capture.integrity.kinds")?;
                let mut kinds_seen: Vec<String> = Vec::new();
                if !object_is_empty(scan, "capture.integrity.kinds")? {
                    loop {
                        scan.skip_ws();
                        let name = scan.parse_string("capture.integrity.kinds")?;
                        let index = match integrity_kind_index(&name) {
                            Some(index) if !kinds_seen.contains(&name) => index,
                            _ => {
                                return Err(ValidationError::new(
                                    "capture.integrity.kinds",
                                    "unknown or duplicate kind",
                                ));
                            }
                        };
                        if name == "exposure_fact" {
                            out.has_exposure_fact = true;
                        }
                        kinds_seen.push(name);
                        expect_colon(scan, "capture.integrity.kinds")?;
                        out.kinds[index] = parse_u64_field(scan, "capture.integrity.kinds")?;
                        if !object_next(scan, "capture.integrity.kinds")? {
                            break;
                        }
                    }
                }
                scan.end_object("capture.integrity.kinds")?;
                // Every legacy kind stays mandatory; only the
                // exposure-fact extension key may be absent
                // (a pure legacy stream keeps the ten-key
                // table) and defaults to zero. The sum
                // check still binds any present fact lines.
                for kind in INTEGRITY_KINDS {
                    if kind != "exposure_fact" && !kinds_seen.iter().any(|seen| seen == kind) {
                        return Err(ValidationError::new(
                            "capture.integrity.kinds",
                            "missing kind",
                        ));
                    }
                }
            } else {
                return Err(ValidationError::new("capture.integrity", "unknown field"));
            }
            if !object_next(scan, "capture.integrity")? {
                break;
            }
        }
    }
    scan.end_object("capture.integrity")?;
    if seen.len() != 7 || first_present != last_present {
        return Err(ValidationError::new(
            "capture.integrity",
            "missing field or mismatched sequence bounds",
        ));
    }
    out.has_seq = first_present;
    out.validate()?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn parse(text: &str) -> Result<Integrity, ValidationError> {
        parse_integrity(&mut Scanner::new(text.as_bytes()))
    }

    fn parse_commitment_doc(text: &str) -> Result<Commitment, ValidationError> {
        parse_commitment(&mut Scanner::new(text.as_bytes()))
    }

    #[test]
    fn kind_table_covers_eleven_names_in_order() {
        let names = [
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
        assert_eq!(names.len(), INTEGRITY_KIND_COUNT);
        for (index, name) in names.iter().enumerate() {
            assert_eq!(integrity_kind(index), *name);
            assert_eq!(integrity_kind_index(name), Some(index));
        }
        assert_eq!(integrity_kind(INTEGRITY_KIND_COUNT), "");
        assert_eq!(integrity_kind(usize::MAX), "");
        assert_eq!(integrity_kind_index("nope"), None);
        assert_eq!(integrity_kind_index(""), None);
    }

    #[test]
    fn default_is_the_empty_stream() {
        let v = Integrity::default();
        assert_eq!(v.events_bytes, 0);
        assert_eq!(v.line_count, 0);
        assert!(!v.has_seq);
        assert_eq!(v.events_sha256, EMPTY_SHA256);
        assert!(v.kinds.iter().all(|k| *k == 0));
        v.validate().unwrap();
    }

    #[test]
    fn validate_accepts_nonempty_span() {
        let v = Integrity {
            events_bytes: 100,
            line_count: 3,
            has_seq: true,
            first_seq: 0,
            last_seq: 2,
            events_sha256: DIGEST.to_string(),
            kinds: [2, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
            has_exposure_fact: false,
        };
        v.validate().unwrap();
    }

    #[test]
    fn validate_rejects_bad_spans_and_sums() {
        let v = Integrity {
            line_count: 1,
            has_seq: true,
            last_seq: 0,
            events_bytes: 10,
            events_sha256: DIGEST.to_string(),
            kinds: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            ..Integrity::default()
        };
        v.validate().unwrap();

        let short = Integrity {
            events_bytes: 0,
            ..v.clone()
        };
        assert!(short.validate().is_err());

        let shifted = Integrity {
            first_seq: 1,
            ..v.clone()
        };
        assert!(shifted.validate().is_err());

        let open = Integrity {
            last_seq: 1,
            ..v.clone()
        };
        assert!(open.validate().is_err());

        let noseq = Integrity {
            has_seq: false,
            ..v.clone()
        };
        assert!(noseq.validate().is_err());

        let sum = Integrity {
            kinds: [1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0],
            ..v.clone()
        };
        let err = sum.validate().unwrap_err();
        assert_eq!(err.what, "capture.integrity.kinds");

        let big = Integrity {
            events_bytes: u64::MAX,
            line_count: u64::MAX,
            has_seq: true,
            first_seq: 0,
            last_seq: u64::MAX - 1,
            events_sha256: DIGEST.to_string(),
            kinds: [u64::MAX, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            has_exposure_fact: false,
        };
        let err = big.validate().unwrap_err();
        assert_eq!(err.message, "overflow");
    }

    #[test]
    fn validate_rejects_bad_empty_and_digest() {
        let v = Integrity {
            has_seq: true,
            ..Integrity::default()
        };
        assert!(v.validate().is_err());

        let v = Integrity {
            events_bytes: 1,
            ..Integrity::default()
        };
        assert!(v.validate().is_err());

        let v = Integrity {
            events_sha256: DIGEST.to_string(),
            ..Integrity::default()
        };
        assert!(v.validate().is_err());

        let v = Integrity {
            line_count: 1,
            has_seq: true,
            last_seq: 0,
            events_bytes: 1,
            kinds: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            events_sha256: "0123".to_string(),
            ..Integrity::default()
        };
        let err = v.validate().unwrap_err();
        assert_eq!(err.what, "capture.integrity.events_sha256");
        assert_eq!(err.message, "digest length");

        let v = Integrity {
            line_count: 1,
            has_seq: true,
            last_seq: 0,
            events_bytes: 1,
            kinds: [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            events_sha256: DIGEST.to_uppercase(),
            ..Integrity::default()
        };
        let err = v.validate().unwrap_err();
        assert_eq!(err.message, "digest must be lowercase hex");
    }

    #[test]
    fn parse_roundtrip_empty() {
        let doc = [
            r#"{"algorithm":"sha256","events_bytes":"0","line_count":"0","#,
            r#""first_seq":null,"last_seq":null,"events_sha256":""#,
            EMPTY_SHA256,
            r#"","kinds":{"bounce_attempt":"0","map_result":"0","unmap":"0","#,
            r#""copy":"0","sync_request":"0","transition_result":"0","#,
            r#""pool_sample":"0","gap":"0","marker":"0","counter_snapshot":"0"}}"#,
        ]
        .concat();
        let v = parse(&doc).unwrap();
        assert_eq!(v, Integrity::default());
    }

    #[test]
    fn commitment_roundtrip_and_faults() {
        let doc = format!(r#"{{"version":"2","algorithm":"sha256","sealed_sha256":"{DIGEST}"}}"#);
        let v = parse_commitment_doc(&doc).unwrap();
        assert_eq!(v.version, "2");
        assert_eq!(v.sealed_sha256, DIGEST);
        v.validate().unwrap();
        // Version 3 validates beside version 2; anything
        // else refuses with the same code and message.
        let v3doc = doc.replace(r#""version":"2""#, r#""version":"3""#);
        parse_commitment_doc(&v3doc).unwrap().validate().unwrap();
        let cases = [
            doc.replace(r#""version":"2""#, r#""version":"99""#),
            doc.replace(r#""algorithm":"sha256""#, r#""algorithm":"sha512""#),
            doc.replace(DIGEST, "0123"),
            doc.replace(DIGEST, &DIGEST.to_uppercase()),
            doc.replace(r#"{"version""#, r#"{"extra":1,"version""#),
            doc.replace(r#","sealed_sha256""#, ""),
        ];
        for bad in cases {
            assert!(parse_commitment_doc(&bad).is_err(), "must refuse {bad}");
        }
    }

    #[test]
    fn parse_rejects_structural_faults() {
        let kinds = r#""kinds":{"bounce_attempt":"1","map_result":"0","unmap":"0","copy":"0","sync_request":"0","transition_result":"0","pool_sample":"0","gap":"0","marker":"0","counter_snapshot":"0"}"#;
        let base = format!(
            r#"{{"algorithm":"sha256","events_bytes":"10","line_count":"1","first_seq":"0","last_seq":"0","events_sha256":"{DIGEST}",{kinds}}}"#
        );
        assert!(parse(&base).is_ok());
        let cases = [
            base.replace(r#""algorithm":"sha256""#, r#""algorithm":"sha512""#),
            base.replace(r#""line_count":"1""#, r#""line_count":"01""#),
            base.replace(r#""line_count":"1""#, r#""line_count":"2""#),
            base.replace(r#""first_seq":"0""#, r#""first_seq":null"#),
            base.replace(r#""marker":"0","#, ""),
            base.replace(r#""marker":"0""#, r#""marker":"1""#),
            base.replace(r#""marker":"0""#, r#""marker":"0","marker":"0""#),
            base.replace(r#""gap":"0""#, r#""bogus":"0""#),
            base.replace(r#"{"algorithm""#, r#"{"extra":1,"algorithm""#),
        ];
        for bad in cases {
            assert!(parse(&bad).is_err(), "must refuse {bad}");
        }
    }
}
