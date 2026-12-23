// SPDX-License-Identifier: GPL-3.0-or-later
//! Region identity and observation types.
//!
//! A region is one opaque session-local identity plus the
//! address-space namespace its offsets are relative to. Offsets
//! are relative to the region identity, never raw kernel
//! addresses, and equality across namespaces needs a validated
//! resolver: the same token under another namespace never
//! merges. Generations separate successive lives of one token;
//! state and namespace checks live here so every
//! consumer shares one definition.

use super::validate::{ValidationError, checked_add};

/// One producer-attested initial region interval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionObservation {
    /// Opaque session-local region identity.
    pub region_id: String,
    /// Region state enum.
    pub state: String,
    /// Offset relative to the region identity.
    pub offset: u64,
    /// Interval length in bytes.
    pub length: u64,
    /// Address-space namespace of the offsets.
    pub address_space: String,
    /// Attestation provenance label.
    pub provenance: String,
    /// Mapping generation; starts at 1.
    pub generation: i64,
}

impl Default for RegionObservation {
    fn default() -> Self {
        Self {
            region_id: String::new(),
            state: String::new(),
            offset: 0,
            length: 0,
            address_space: String::new(),
            provenance: String::new(),
            generation: 1,
        }
    }
}

/// Accept exactly shared, private, or unknown.
pub fn check_region_state(v: &str) -> Result<(), ValidationError> {
    if v == "shared" || v == "private" || v == "unknown" {
        return Ok(());
    }
    Err(ValidationError::new("region_state", "bad enum"))
}

/// Accept exactly the four schema address spaces.
pub fn check_region_space(v: &str) -> Result<(), ValidationError> {
    if v == "guest_physical" || v == "kernel_virtual" || v == "iova" || v == "identity_only" {
        return Ok(());
    }
    Err(ValidationError::new("address_space", "bad enum"))
}

/// Return the half-open end, refusing overflow.
pub fn check_region_span(offset: u64, length: u64) -> Result<u64, ValidationError> {
    checked_add(offset, length).map_err(|_| ValidationError::new("region span", "span overflows"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_checks_accept_enums() {
        check_region_state("shared").unwrap();
        check_region_state("private").unwrap();
        check_region_state("unknown").unwrap();
        check_region_space("guest_physical").unwrap();
        check_region_space("kernel_virtual").unwrap();
        check_region_space("iova").unwrap();
        check_region_space("identity_only").unwrap();
        assert_eq!(check_region_span(4096, 4096), Ok(8192));
    }

    #[test]
    fn region_checks_reject() {
        assert!(check_region_state("encrypted").is_err());
        assert!(check_region_space("gphys").is_err());
        assert!(check_region_span(u64::MAX, 1).is_err());
    }

    #[test]
    fn observation_default_generation_is_one() {
        let obs = RegionObservation::default();
        assert_eq!(obs.generation, 1);
        assert_eq!(obs.offset, 0);
        assert_eq!(obs.length, 0);
    }
}
