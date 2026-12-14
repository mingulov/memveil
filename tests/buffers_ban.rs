// SPDX-License-Identifier: GPL-3.0-or-later
//! Birth ban pin: the buffers channel carries its own birth leg
//! and references no dma pairing key, map, or offset.

use std::path::PathBuf;

/// The buffers channel references no dma pairing identity: the
/// three buffers sources carry zero occurrences of each frozen
/// needle.
#[test]
fn buffers_references_no_dma_pairing_identity() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sources = [
        "src/capture/buffers.rs",
        "src/capture/buffer_ledger.rs",
        "crates/ebpf/src/bin/shared_buffers.rs",
    ];
    let needles = [
        "mv_dm_tasks",
        "mv_dm_ops",
        "mv_dm_offs",
        "dma_specs",
        "capture::dma",
    ];
    for source in sources {
        let text = std::fs::read_to_string(root.join(source))
            .unwrap_or_else(|_| panic!("{source} reads"));
        for needle in needles {
            assert!(
                !text.contains(needle),
                "{source} references dma pairing identity ({needle})"
            );
        }
    }
}
