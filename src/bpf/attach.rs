// SPDX-License-Identifier: GPL-3.0-or-later
//! Attach sites: one spec per program plus the frozen per-channel lists.
//!
//! `AttachSpec` mirrors the previous surface (`program`, `kind`, `target_a`,
//! `target_b`); the tracing kind is subdivided into entry/exit so attach
//! never guesses which loader to use. The frozen lists pin the exact
//! programs, kinds, and targets the probes were built for.

use super::session::{Channel, SessionError, refusal_name};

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

/// GHCB-bin specs: the exit before the entry, so no
/// entry can strand an operation its exit never sees.
pub fn host_ghcb_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new(
            "mv_ht_ghcb_exit",
            AttachKind::FExit,
            "sev_es_ghcb_hv_call",
            "",
        ),
        AttachSpec::new(
            "mv_ht_ghcb_enter",
            AttachKind::FEntry,
            "sev_es_ghcb_hv_call",
            "",
        ),
    ]
}

/// TDX-bin specs: both conversion exits, both
/// conversion entries, then the single #VE exit.
pub fn host_tdx_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new(
            "mv_ht_tdx_prepare_exit",
            AttachKind::FExit,
            "tdx_enc_status_change_prepare",
            "",
        ),
        AttachSpec::new(
            "mv_ht_tdx_finish_exit",
            AttachKind::FExit,
            "tdx_enc_status_change_finish",
            "",
        ),
        AttachSpec::new(
            "mv_ht_tdx_prepare_enter",
            AttachKind::FEntry,
            "tdx_enc_status_change_prepare",
            "",
        ),
        AttachSpec::new(
            "mv_ht_tdx_finish_enter",
            AttachKind::FEntry,
            "tdx_enc_status_change_finish",
            "",
        ),
        AttachSpec::new(
            "mv_ht_ve_exit",
            AttachKind::FExit,
            "tdx_handle_virt_exception",
            "",
        ),
    ]
}

/// VMBus-bin specs: one tracepoint program per hooked
/// event, `mv_ht_<event>` in aux order.
pub fn host_vmbus_specs() -> Vec<AttachSpec> {
    [
        "vmbus_onoffer",
        "vmbus_onoffer_rescind",
        "vmbus_open",
        "vmbus_onopen_result",
        "vmbus_close_internal",
        "vmbus_release_relid",
        "vmbus_establish_gpadl_header",
        "vmbus_establish_gpadl_body",
        "vmbus_ongpadl_created",
        "vmbus_teardown_gpadl",
        "vmbus_ongpadl_torndown",
        "vmbus_negotiate_version",
        "vmbus_onversion_response",
        "vmbus_request_offers",
        "vmbus_send_modifychannel",
        "vmbus_onmodifychannel_response",
        "vmbus_send_tl_connect_request",
    ]
    .iter()
    .map(|event| {
        AttachSpec::new(
            &format!("mv_ht_{event}"),
            AttachKind::Tracepoint,
            "hyperv",
            event,
        )
    })
    .collect()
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

/// Buffers-channel specs: exits before entries globally, so no entry
/// can strand an operation its exit never sees; tracepoints after
/// fentry/fexit. The snapshot iterator (`mv_bf_iter` on `dmabuf`)
/// attaches last through the dedicated iterator loader, not through
/// these specs.
pub fn buffers_specs() -> Vec<AttachSpec> {
    vec![
        AttachSpec::new("mv_bf_ioctl_exit", AttachKind::FExit, "dma_heap_ioctl", ""),
        AttachSpec::new(
            "mv_bf_mmap_exit",
            AttachKind::FExit,
            "dma_buf_mmap_internal",
            "",
        ),
        AttachSpec::new(
            "mv_bf_release_exit",
            AttachKind::FExit,
            "dma_buf_release",
            "",
        ),
        AttachSpec::new(
            "mv_bf_map_exit",
            AttachKind::FExit,
            "dma_buf_map_attachment",
            "",
        ),
        AttachSpec::new(
            "mv_bf_unmap_exit",
            AttachKind::FExit,
            "dma_buf_unmap_attachment",
            "",
        ),
        AttachSpec::new(
            "mv_bf_attach_exit",
            AttachKind::FExit,
            "dma_buf_dynamic_attach",
            "",
        ),
        AttachSpec::new(
            "mv_bf_ioctl_enter",
            AttachKind::FEntry,
            "dma_heap_ioctl",
            "",
        ),
        AttachSpec::new(
            "mv_bf_detach_enter",
            AttachKind::FEntry,
            "dma_buf_detach",
            "",
        ),
        AttachSpec::new(
            "mv_tp_export",
            AttachKind::Tracepoint,
            "dma_buf",
            "dma_buf_export",
        ),
        AttachSpec::new("mv_tp_fd", AttachKind::Tracepoint, "dma_buf", "dma_buf_fd"),
        AttachSpec::new(
            "mv_tp_get",
            AttachKind::Tracepoint,
            "dma_buf",
            "dma_buf_get",
        ),
        AttachSpec::new(
            "mv_tp_put",
            AttachKind::Tracepoint,
            "dma_buf",
            "dma_buf_put",
        ),
        AttachSpec::new(
            "mv_tp_dyn_attach",
            AttachKind::Tracepoint,
            "dma_buf",
            "dma_buf_dynamic_attach",
        ),
    ]
}

/// Buffers iterator program name in the object.
pub const BUFFERS_ITER_PROGRAM: &str = "mv_bf_iter";
/// Buffers iterator attach target (`bpf_iter_<target>`).
pub const BUFFERS_ITER_TARGET: &str = "dmabuf";

/// Multi-channel attach order, inner channels first: copies execute inside
/// map, sync, and unmap, so the copy hooks are live before any outer hook
/// can fire.
pub const ATTACH_ORDER: [Channel; 3] = [Channel::Copy, Channel::Lifecycle, Channel::Attempt];

/// Multi-channel detach order, outer channels first.
pub const DETACH_ORDER: [Channel; 3] = [Channel::Attempt, Channel::Lifecycle, Channel::Copy];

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

/// Exact-set program gate: every expected program present in its section
/// kind and non-sleepable, no unexpected programs.
pub fn check_programs(channel: Channel, actual: &[ProgramSpec]) -> Result<(), SessionError> {
    let expected = expected_programs(channel);
    for want in &expected {
        let Some(got) = actual.iter().find(|spec| spec.name == want.name) else {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: missing program {}",
                refusal_name(&want.name)
            )));
        };
        if got.kind != want.kind {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: program {}: want section {:?}, got {:?}",
                refusal_name(&want.name),
                want.kind,
                got.kind
            )));
        }
        if got.sleepable {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: program {} must not be sleepable",
                refusal_name(&want.name)
            )));
        }
    }
    for got in actual {
        if !expected.iter().any(|want| want.name == got.name) {
            return Err(SessionError::Geometry(format!(
                "{channel} channel: unexpected program {}",
                refusal_name(&got.name)
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(name: &str, kind: AttachKind, sleepable: bool) -> ProgramSpec {
        ProgramSpec {
            name: name.to_owned(),
            kind,
            sleepable,
        }
    }

    #[test]
    fn frozen_sets_pass() {
        for channel in [Channel::Attempt, Channel::Lifecycle, Channel::Copy] {
            let expected = expected_programs(channel);
            check_programs(channel, &expected).expect("frozen set must pass");
        }
    }

    #[test]
    fn wrong_kind_sleepable_and_extra_refused() {
        let error = check_programs(
            Channel::Attempt,
            &[spec("mv_swiotlb_attempt", AttachKind::FEntry, false)],
        )
        .expect_err("wrong section kind must be refused");
        assert!(error.to_string().contains("mv_swiotlb_attempt"));
        let error = check_programs(
            Channel::Attempt,
            &[spec("mv_swiotlb_attempt", AttachKind::Tracepoint, true)],
        )
        .expect_err("sleepable must be refused");
        assert!(error.to_string().contains("sleepable"));
        let error = check_programs(Channel::Attempt, &[]).expect_err("missing must be refused");
        assert!(error.to_string().contains("missing"));
        let error = check_programs(
            Channel::Attempt,
            &[
                spec("mv_swiotlb_attempt", AttachKind::Tracepoint, false),
                spec("mv_extra", AttachKind::Tracepoint, false),
            ],
        )
        .expect_err("extra must be refused");
        assert!(error.to_string().contains("mv_extra"));
    }
}
