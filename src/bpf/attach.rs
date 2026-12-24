// SPDX-License-Identifier: GPL-3.0-or-later
//! Attach sites: one spec per program plus the frozen per-channel lists.
//!
//! `AttachSpec` mirrors the previous surface (`program`, `kind`, `target_a`,
//! `target_b`); the tracing kind is subdivided into entry/exit so attach
//! never guesses which loader to use. The frozen lists pin the exact
//! programs, kinds, and targets the probes were built for.

use super::session::Channel;

/// How one program attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachKind {
    /// Tracepoint `target_a`/`target_b` (category/event).
    Tracepoint,
    /// `fentry` on the kernel function `target_a`.
    FEntry,
    /// `fexit` on the kernel function `target_a`.
    FExit,
}

/// One requested attach site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachSpec {
    /// Program name in the object.
    pub program: String,
    /// How to attach it.
    pub kind: AttachKind,
    /// Tracepoint category or kernel function name.
    pub target_a: String,
    /// Tracepoint event name; empty for tracing attaches.
    pub target_b: String,
}

impl AttachSpec {
    /// Build one spec from string parts.
    pub fn new(program: &str, kind: AttachKind, target_a: &str, target_b: &str) -> Self {
        Self {
            program: program.to_owned(),
            kind,
            target_a: target_a.to_owned(),
            target_b: target_b.to_owned(),
        }
    }
}

/// Attempt-channel specs: the tracepoint program on its profiled site.
pub fn attempt_specs(tp_system: &str, tp_event: &str) -> Vec<AttachSpec> {
    vec![AttachSpec::new(
        "mv_swiotlb_attempt",
        AttachKind::Tracepoint,
        tp_system,
        tp_event,
    )]
}

/// Lifecycle-channel specs: map-result exit, outer-map entry and exit,
/// unmap entry, then the silent release-hook entry.
pub fn lifecycle_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new(
            "mv_map_result",
            AttachKind::FExit,
            "swiotlb_tbl_map_single",
            "",
        ),
        AttachSpec::new("mv_map_enter", AttachKind::FEntry, "swiotlb_map", ""),
        AttachSpec::new("mv_map_outer", AttachKind::FExit, "swiotlb_map", ""),
        AttachSpec::new(
            "mv_unmap",
            AttachKind::FEntry,
            "__swiotlb_tbl_unmap_single",
            "",
        ),
        AttachSpec::new(
            "mv_release",
            AttachKind::FEntry,
            "swiotlb_release_slots",
            "",
        ),
    ]
}

/// Copy-channel specs: bounce entry precedes exit, then the sync hooks.
/// Both sync directions run through `swiotlb_bounce`, so the bounce pair
/// attaches first and the armed slot gates recovery.
pub fn copy_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new("mv_bounce", AttachKind::FEntry, "swiotlb_bounce", ""),
        AttachSpec::new("mv_bounce_exit", AttachKind::FExit, "swiotlb_bounce", ""),
        AttachSpec::new(
            "mv_sync_device",
            AttachKind::FEntry,
            "__swiotlb_sync_single_for_device",
            "",
        ),
        AttachSpec::new(
            "mv_sync_cpu",
            AttachKind::FEntry,
            "__swiotlb_sync_single_for_cpu",
            "",
        ),
    ]
}

/// Lifetimes-channel specs: exits before entries, so no entry can
/// strand an operation its exit never sees.
pub fn lifetimes_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new(
            "mv_lt_dec_exit",
            AttachKind::FExit,
            "set_memory_decrypted",
            "",
        ),
        AttachSpec::new(
            "mv_lt_enc_exit",
            AttachKind::FExit,
            "set_memory_encrypted",
            "",
        ),
        AttachSpec::new(
            "mv_lt_dec_enter",
            AttachKind::FEntry,
            "set_memory_decrypted",
            "",
        ),
        AttachSpec::new(
            "mv_lt_enc_enter",
            AttachKind::FEntry,
            "set_memory_encrypted",
            "",
        ),
    ]
}

/// DMA-channel specs: exits before entries globally, so no entry
/// can strand an operation its exit never sees. The fexit-only
/// queue-completion program rides with the exits.
pub fn dma_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new(
            "mv_dm_create_exit",
            AttachKind::FExit,
            "vring_create_virtqueue",
            "",
        ),
        AttachSpec::new(
            "mv_dm_map_page_exit",
            AttachKind::FExit,
            "dma_map_page_attrs",
            "",
        ),
        AttachSpec::new(
            "mv_dm_map_sg_exit",
            AttachKind::FExit,
            "dma_map_sg_attrs",
            "",
        ),
        AttachSpec::new("mv_dm_alloc_exit", AttachKind::FExit, "dma_alloc_attrs", ""),
        AttachSpec::new("mv_dm_get_buf", AttachKind::FExit, "virtqueue_get_buf", ""),
        AttachSpec::new(
            "mv_dm_create_enter",
            AttachKind::FEntry,
            "vring_create_virtqueue",
            "",
        ),
        AttachSpec::new("mv_dm_del", AttachKind::FEntry, "vring_del_virtqueue", ""),
        AttachSpec::new("mv_dm_add", AttachKind::FEntry, "virtqueue_add_sgs", ""),
        AttachSpec::new("mv_dm_kick", AttachKind::FEntry, "virtqueue_kick", ""),
        AttachSpec::new("mv_dm_notify", AttachKind::FEntry, "virtqueue_notify", ""),
        AttachSpec::new(
            "mv_dm_map_page_enter",
            AttachKind::FEntry,
            "dma_map_page_attrs",
            "",
        ),
        AttachSpec::new(
            "mv_dm_unmap_page",
            AttachKind::FEntry,
            "dma_unmap_page_attrs",
            "",
        ),
        AttachSpec::new(
            "mv_dm_map_sg_enter",
            AttachKind::FEntry,
            "dma_map_sg_attrs",
            "",
        ),
        AttachSpec::new(
            "mv_dm_unmap_sg",
            AttachKind::FEntry,
            "dma_unmap_sg_attrs",
            "",
        ),
        AttachSpec::new(
            "mv_dm_alloc_enter",
            AttachKind::FEntry,
            "dma_alloc_attrs",
            "",
        ),
        AttachSpec::new("mv_dm_free", AttachKind::FEntry, "dma_free_attrs", ""),
    ]
}

/// Hooks for kernels whose drivers map physical ranges directly. Attached as
/// one group, and only where the running kernel has the functions. The page
/// marks come before the inner hooks, so a nested call is never seen unmarked.
pub fn dma_phys_specs() -> Vec<AttachSpec> {
    [
        ("mv_dm_page_clear", AttachKind::FExit, "dma_map_page_attrs"),
        (
            "mv_dm_unpage_clear",
            AttachKind::FExit,
            "dma_unmap_page_attrs",
        ),
        ("mv_dm_page_mark", AttachKind::FEntry, "dma_map_page_attrs"),
        (
            "mv_dm_unpage_mark",
            AttachKind::FEntry,
            "dma_unmap_page_attrs",
        ),
        ("mv_dm_map_phys_exit", AttachKind::FExit, "dma_map_phys"),
        ("mv_dm_map_phys_enter", AttachKind::FEntry, "dma_map_phys"),
        ("mv_dm_unmap_phys", AttachKind::FEntry, "dma_unmap_phys"),
    ]
    .into_iter()
    .map(|(program, kind, target)| AttachSpec::new(program, kind, target, ""))
    .collect()
}

/// One expected program: name, section kind, and sleepable flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramSpec {
    /// Program name in the object.
    pub name: String,
    /// Section kind the program must live in.
    pub kind: AttachKind,
    /// Sleepable sections are never admitted.
    pub sleepable: bool,
}

/// Frozen program set per channel, in attach order.
pub fn expected_programs(channel: Channel) -> Vec<ProgramSpec> {
    let specs = match channel {
        Channel::Attempt => attempt_specs("swiotlb", "swiotlb_bounced"),
        Channel::Lifecycle => lifecycle_specs(),
        Channel::Copy => copy_specs(),
    };
    specs
        .into_iter()
        .map(|spec| ProgramSpec {
            name: spec.program,
            kind: spec.kind,
            sleepable: false,
        })
        .collect()
}
