// SPDX-License-Identifier: GPL-3.0-or-later
//! Opaque correlation identities and registry budgets.
//!
//! Operation, mapping, device, and pool identities are session-local
//! opaque tokens: they name observations, never raw kernel addresses.
//! Every pairing key carries its address-space namespace, so the same
//! token under another device or namespace never merges. Generations
//! are positive per (device, namespace, token) lineages; a reused
//! address gets a new generation, never a resurrected mapping.
//!
//! Budgets below are allocation ceilings from the frozen product
//! contracts, not eager allocations.

use super::validate::ValidationError;

/// Pending-operation registry ceiling.
pub const PENDING_MAX: usize = 65536;
/// Active-operation registry ceiling.
pub const ACTIVE_MAX: usize = 65536;
/// Operation nesting ceiling.
pub const NESTED_MAX: usize = 8;
/// Resolved-mapping registry ceiling.
pub const RESOLVED_MAX: usize = 16384;
/// Retired-mapping registry ceiling.
pub const RETIRED_MAX: usize = 16384;
/// Interned device token ceiling.
pub const DEVICE_MAX_ID: usize = 4096;
/// Pool registry ceiling.
pub const POOL_MAX: usize = 1024;
/// Region registry ceiling.
pub const REGION_MAX: usize = 4096;

/// Accept exactly kvirt, gphys, iova, or tlb-phys.
pub fn check_address_space(v: &str) -> Result<(), ValidationError> {
    if v == "kvirt" || v == "gphys" || v == "iova" || v == "tlb-phys" {
        return Ok(());
    }
    Err(ValidationError::new("address_space", "unknown namespace"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_space_namespaces() {
        check_address_space("kvirt").unwrap();
        check_address_space("gphys").unwrap();
        check_address_space("iova").unwrap();
        check_address_space("tlb-phys").unwrap();
        let err = check_address_space("phys").unwrap_err();
        assert_eq!(err.what, "address_space");
        assert_eq!(err.message, "unknown namespace");
    }
}
