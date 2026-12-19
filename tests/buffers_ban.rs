// SPDX-License-Identifier: GPL-3.0-or-later
//! Birth ban pin: the buffers channel carries its own birth leg
//! and references no dma pairing key, map, or offset.

use std::path::{Path, PathBuf};

const SOURCES: [&str; 3] = [
    "src/capture/buffers.rs",
    "src/capture/buffer_ledger.rs",
    "crates/ebpf/src/bin/shared_buffers.rs",
];

const NEEDLES: [&str; 5] = [
    "mv_dm_tasks",
    "mv_dm_ops",
    "mv_dm_offs",
    "dma_specs",
    "capture::dma",
];

/// First `(source, needle)` hit under `root`, or `None` when
/// every source is clean.
fn first_hit(root: &Path, sources: &[&str]) -> Option<(String, String)> {
    for source in sources {
        let text =
            std::fs::read_to_string(root.join(source)).unwrap_or_else(|_| panic!("{source} reads"));
        for needle in NEEDLES {
            if text.contains(needle) {
                return Some(((*source).to_string(), needle.to_string()));
            }
        }
    }
    None
}

/// The buffers channel references no dma pairing identity: the
/// three buffers sources carry zero occurrences of each frozen
/// needle.
#[test]
fn buffers_references_no_dma_pairing_identity() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    if let Some((source, needle)) = first_hit(&root, &SOURCES) {
        panic!("{source} references dma pairing identity ({needle})");
    }
}

/// Killer K11 `dma-pairing-reference` trip: a buffers source
/// copy carrying one ban needle fails the same check — each
/// frozen needle trips on its own.
#[test]
fn kill11_inserted_needle_trips_ban() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let stage = std::env::temp_dir().join(format!("buffers-ban-k11-{}", std::process::id()));
    std::fs::create_dir_all(&stage).expect("k11 stage dir");
    let clean = std::fs::read_to_string(root.join(SOURCES[0])).expect("staged source reads");
    let staged = stage.join("buffers.rs");
    std::fs::write(&staged, &clean).expect("stage writes");
    assert_eq!(first_hit(&stage, &["buffers.rs"]), None);
    for needle in NEEDLES {
        std::fs::write(&staged, format!("{clean}\n// k11 probe {needle}\n"))
            .expect("needle writes");
        assert_eq!(
            first_hit(&stage, &["buffers.rs"]),
            Some(("buffers.rs".to_string(), needle.to_string())),
            "needle {needle} trips the ban"
        );
    }
    std::fs::remove_dir_all(&stage).ok();
}
