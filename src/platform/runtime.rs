// SPDX-License-Identifier: GPL-3.0-or-later
//! The probe programs inside this program. There is no other source
//! for them: no file is read and no option replaces one.

/// The probe programs, built into this program.
pub mod object {
    pub const ATTEMPT: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_ATTEMPT_PATH"));
    pub const LIFECYCLE: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_LIFECYCLE_PATH"));
    pub const COPY: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_COPY_PATH"));
    pub const DIRECT_MAP: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_DIRECT_MAP_PATH"));
    pub const LIFETIMES: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_LIFETIMES_PATH"));
    pub const DMA: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_DMA_PATH"));
    pub const LOSS_CHECK: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_LOSS_CHECK_PATH"));
    pub const CALLERS: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_CALLERS_PATH"));
    pub const WRITEBACK: &[u8] = include_bytes!(env!("DEP_MEMVEIL_EBPF_WRITEBACK_PATH"));
}

/// (channel, digest) rows in channel order for `--embedded-manifest`.
pub fn embedded_manifest() -> [(&'static str, &'static str); 9] {
    [
        ("attempt", env!("DEP_MEMVEIL_EBPF_ATTEMPT_DIGEST")),
        ("lifecycle", env!("DEP_MEMVEIL_EBPF_LIFECYCLE_DIGEST")),
        ("copy", env!("DEP_MEMVEIL_EBPF_COPY_DIGEST")),
        ("direct-map", env!("DEP_MEMVEIL_EBPF_DIRECT_MAP_DIGEST")),
        ("lifetimes", env!("DEP_MEMVEIL_EBPF_LIFETIMES_DIGEST")),
        ("dma", env!("DEP_MEMVEIL_EBPF_DMA_DIGEST")),
        ("loss-check", env!("DEP_MEMVEIL_EBPF_LOSS_CHECK_DIGEST")),
        ("callers", env!("DEP_MEMVEIL_EBPF_CALLERS_DIGEST")),
        ("writeback", env!("DEP_MEMVEIL_EBPF_WRITEBACK_DIGEST")),
    ]
}

#[cfg(test)]
mod tests {
    use super::{embedded_manifest, object};
    use crate::platform::hash::sha256_hex;

    #[test]
    fn manifest_names_the_built_in_objects() {
        // Nine BPF objects, each with the digest of its own bytes.
        let built_in = [
            ("attempt", object::ATTEMPT),
            ("lifecycle", object::LIFECYCLE),
            ("copy", object::COPY),
            ("direct-map", object::DIRECT_MAP),
            ("lifetimes", object::LIFETIMES),
            ("dma", object::DMA),
            ("loss-check", object::LOSS_CHECK),
            ("callers", object::CALLERS),
            ("writeback", object::WRITEBACK),
        ];
        let manifest = embedded_manifest();
        assert_eq!(manifest.map(|row| row.0), built_in.map(|row| row.0));
        for ((kind, digest), (_, bytes)) in manifest.into_iter().zip(built_in) {
            assert_eq!(&bytes[..4], b"\x7fELF", "kind {kind}");
            assert_eq!(
                u16::from_le_bytes([bytes[18], bytes[19]]),
                247,
                "kind {kind}"
            );
            assert_eq!(digest, sha256_hex(bytes), "kind {kind}");
        }
    }
}
