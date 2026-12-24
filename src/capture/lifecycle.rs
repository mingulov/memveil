// SPDX-License-Identifier: GPL-3.0-or-later
//! Lifecycle/copy wire decode and Event mapping.
//!
//! Decodes the 44-byte MVLC v2 and 56-byte MVCP v2 records produced
//! by the swiotlb lifecycle and copy probes. Wire decoding delegates to the
//! shared wire crate; this module maps verdicts onto the shared
//! reason vocabulary and normalizes records onto Events.
//!
//! MVLC v2 carries an opaque mapping generation (0 = unknown).
//! MVCP carries the generation of the mapping when the probe found it.

use crate::capture::normalize::{DecodeError, NormalizeError};
use crate::model::event::Event;
use crate::model::validate::format_u64;

/// MVLC v2 record length in bytes.
pub const LC_LEN: usize = 44;
/// MVCP v2 record length in bytes.
pub const CP_LEN: usize = 56;

/// Frozen probe hook identities shared by normalization,
/// registry admission, and session capabilities: one definition
/// so admission can never skew from emission.
pub const HOOK_MAP_RESULT: &str = "fexit:swiotlb_tbl_map_single";
/// Outer-map entry probe hook identity (session attribution only;
/// the entry point emits no records).
pub const HOOK_MAP_OUTER_ENTER: &str = "fentry:swiotlb_map";
/// Outer-map exit probe hook identity (session attribution only;
/// synthesized cleanups carry the unmap hook identity so the
/// wire stays identical on both kernel shapes).
pub const HOOK_MAP_OUTER: &str = "fexit:swiotlb_map";
/// Unmap probe hook identity.
pub const HOOK_UNMAP: &str = "fentry:__swiotlb_tbl_unmap_single";
/// Release probe hook identity (session attribution only;
/// the silent deleter emits no records).
pub const HOOK_RELEASE: &str = "fentry:swiotlb_release_slots";
/// Sync-for-device probe hook identity.
pub const HOOK_SYNC_DEVICE: &str = "fentry:__swiotlb_sync_single_for_device";
/// Sync-for-cpu probe hook identity.
pub const HOOK_SYNC_CPU: &str = "fentry:__swiotlb_sync_single_for_cpu";
/// Recovery hook for a missed bounce entry. MVCP lacks a per-row
/// discriminator, so both emissions retain the original family label.
pub const HOOK_BOUNCE_EXIT: &str = "fexit:swiotlb_bounce";
/// Bounce-copy probe family label.
pub const HOOK_BOUNCE: &str = "fentry:swiotlb_bounce";

/// Copy record kind.
pub const CP_KIND_COPY: u16 = 2;
/// Copy unknown-effective reasons.
pub const CP_REASON_SLOT_READ: u16 = 1;
/// Copy unknown-effective reasons.
pub const CP_REASON_MASK_READ: u16 = 2;
/// Copy unknown-effective reasons.
pub const CP_REASON_BOUNDS: u16 = 3;
/// Copy unknown-effective reasons.
pub const CP_REASON_LAYOUT: u16 = 5;
/// Copy unknown-effective reasons.
pub const CP_REASON_SHIFT: u16 = 6;

/// One decoded MVLC v2 record: map result or unmap fact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedLifecycle {
    /// Record kind: map or unmap.
    pub kind: u16,
    /// Slots found (map) or entry live (unmap).
    pub ok: bool,
    /// Unmap skipped the sync.
    pub skip_sync: bool,
    /// Raw DMA data direction value.
    pub dir: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Mapping size.
    pub size: u64,
    /// Opaque mapping generation (0 means unknown).
    pub generation: u64,
}

/// One decoded MVCP record: sync request or executed copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedCopy {
    /// Record kind: sync or copy.
    pub kind: u16,
    /// Direction toward the device.
    pub to_device: bool,
    /// Effective length is known.
    pub known: bool,
    /// Effective length was clamped to the room.
    pub clamped: bool,
    /// Invalid slot, nothing copied.
    pub early_zero: bool,
    /// Offset ran past the allocation (wrapped room).
    pub offset_past: bool,
    /// Copy ran against the private pool.
    pub private_pool: bool,
    /// Raw DMA data direction value.
    pub dir: u16,
    /// Unknown-effective reason.
    pub reason: u16,
    /// Record sequence number.
    pub seq: u64,
    /// Kernel timestamp.
    pub ktime: u64,
    /// Requested length.
    pub requested: u64,
    /// Mapping identity class (`MV_CP_IDENT_*`).
    pub identity: u16,
    /// Mapping generation; zero unless the class names one.
    pub generation: u64,
    /// Executed length.
    pub effective: u64,
}

/// Decode and strictly validate one MVLC v2 record.
///
/// Check order matches the C reference: header guard, magic,
/// version (v1 bytes fail here, not on length), length, kind,
/// flags, direction, flag/generation coupling, generation range.
pub fn decode_lifecycle(raw: &[u8]) -> Result<DecodedLifecycle, DecodeError> {
    let wire = memveil_ebpf_common::decode_lifecycle(raw).map_err(|err| {
        let reason = match err {
            memveil_ebpf_common::DecodeError::Short => "PAY_SHORT",
            memveil_ebpf_common::DecodeError::Long => "PAY_LONG",
            memveil_ebpf_common::DecodeError::Magic => "PAY_MAGIC",
            memveil_ebpf_common::DecodeError::Version => "PAY_VERSION",
            memveil_ebpf_common::DecodeError::Kind => "PAY_KIND",
            memveil_ebpf_common::DecodeError::Flags => "PAY_FLAGS",
            memveil_ebpf_common::DecodeError::Dir => "PAY_DIR",
            memveil_ebpf_common::DecodeError::Range => "PAY_RANGE",
            // Unreachable in practice: the lifecycle decoder emits
            // no other verdict. Enumerated (not `_`) so a future
            // DecodeError variant fails the build here instead of
            // panicking at runtime.
            memveil_ebpf_common::DecodeError::NameLen => "PAY_NAMELEN",
            memveil_ebpf_common::DecodeError::Nul => "PAY_NUL",
            memveil_ebpf_common::DecodeError::Pad => "PAY_PAD",
            memveil_ebpf_common::DecodeError::Reason => "PAY_REASON",
            memveil_ebpf_common::DecodeError::TableBad => "PAY_TABLE",
        };
        DecodeError {
            reason: reason.to_string(),
            fatal: true,
        }
    })?;
    Ok(DecodedLifecycle {
        kind: wire.kind,
        ok: wire.ok,
        skip_sync: wire.skip_sync,
        dir: wire.dir,
        seq: wire.seq,
        ktime: wire.ktime,
        size: wire.size,
        generation: wire.generation,
    })
}

/// Decode and strictly validate one MVCP record.
///
/// Check order matches the C reference: length, magic, version,
/// kind, flags (mask plus offset-past/private-pool coupling),
/// direction, then the known/reason cross rules.
pub fn decode_copy(raw: &[u8]) -> Result<DecodedCopy, DecodeError> {
    let wire = memveil_ebpf_common::decode_copy(raw).map_err(|err| {
        let reason = match err {
            memveil_ebpf_common::DecodeError::Short => "PAY_SHORT",
            memveil_ebpf_common::DecodeError::Long => "PAY_LONG",
            memveil_ebpf_common::DecodeError::Magic => "PAY_MAGIC",
            memveil_ebpf_common::DecodeError::Version => "PAY_VERSION",
            memveil_ebpf_common::DecodeError::Kind => "PAY_KIND",
            memveil_ebpf_common::DecodeError::Flags => "PAY_FLAGS",
            memveil_ebpf_common::DecodeError::Dir => "PAY_DIR",
            memveil_ebpf_common::DecodeError::Reason => "PAY_REASON",
            // Unreachable in practice: the copy decoder emits
            // no other verdict. Enumerated (not `_`) so a future
            // DecodeError variant fails the build here instead of
            // panicking at runtime.
            memveil_ebpf_common::DecodeError::NameLen => "PAY_NAMELEN",
            memveil_ebpf_common::DecodeError::Nul => "PAY_NUL",
            memveil_ebpf_common::DecodeError::Pad => "PAY_PAD",
            memveil_ebpf_common::DecodeError::Range => "PAY_RANGE",
            memveil_ebpf_common::DecodeError::TableBad => "PAY_TABLE",
        };
        DecodeError {
            reason: reason.to_string(),
            fatal: true,
        }
    })?;
    Ok(DecodedCopy {
        kind: wire.kind,
        to_device: wire.to_device,
        known: wire.known,
        clamped: wire.clamped,
        early_zero: wire.early_zero,
        offset_past: wire.offset_past,
        private_pool: wire.private_pool,
        dir: wire.dir,
        reason: wire.reason,
        seq: wire.seq,
        ktime: wire.ktime,
        requested: wire.requested,
        effective: wire.effective,
        identity: wire.identity,
        generation: wire.generation,
    })
}

/// Wire reason of an unknown copy, for quality reporting.
pub fn copy_unknown_reason_name(reason: u16) -> String {
    match reason {
        CP_REASON_SLOT_READ => "SLOT_READ".to_string(),
        CP_REASON_MASK_READ => "MASK_READ".to_string(),
        CP_REASON_BOUNDS => "BOUNDS".to_string(),
        CP_REASON_LAYOUT => "LAYOUT".to_string(),
        CP_REASON_SHIFT => "SHIFT".to_string(),
        _ => format!("REASON_{}", format_u64(u64::from(reason))),
    }
}

/// Mint one record-local id; never kernel identity.
fn record_id(seq: u64) -> String {
    format!("lc-{}", format_u64(seq))
}

/// Render one wire generation as an opaque mapping token.
///
/// Shared `gen-{n}` key namespace with the correlation
/// registry: both sides must mint identical tokens or
/// map/unmap pairing silently misattributes.
pub(crate) fn wire_gen_token(generation: u64) -> String {
    format!("gen-{}", format_u64(generation))
}

/// Map one decoded MVLC v2 record onto a normalized Event.
///
/// Kind, timestamp, per-probe hook name, and payload are set;
/// the collector stamps the capture-derived source block and
/// runs the correlation registry before persisting.
pub fn normalize_lifecycle_event(d: &DecodedLifecycle) -> Event {
    let mut ev = Event {
        ts_ns: d.ktime,
        ..Default::default()
    };
    if d.kind == memveil_ebpf_common::MV_LC_KIND_MAP {
        ev.kind = "map_result".to_string();
        ev.source_hook = HOOK_MAP_RESULT.to_string();
        ev.source_backend = "tracing".to_string();
        ev.map_result.operation_id = record_id(d.seq);
        ev.map_result.success = d.ok;
        ev.map_result.has_wire_generation = true;
        ev.map_result.wire_generation = d.generation;
        if d.ok {
            ev.map_result.has_mapped_bytes = true;
            ev.map_result.mapped_bytes = d.size;
            ev.map_result.has_wire_identity = true;
            if d.generation != 0 {
                ev.map_result.has_mapping_id = true;
                ev.map_result.mapping_id = wire_gen_token(d.generation);
                ev.map_result.wire_identity = "known".to_string();
            } else {
                ev.map_result.wire_identity = "unassigned".to_string();
            }
        }
        return ev;
    }
    ev.kind = "unmap".to_string();
    ev.source_hook = HOOK_UNMAP.to_string();
    ev.source_backend = "tracing".to_string();
    ev.unmap.has_wire_generation = true;
    ev.unmap.wire_generation = d.generation;
    ev.unmap.has_wire_identity = true;
    if d.generation != 0 {
        ev.unmap.has_mapping_id = true;
        ev.unmap.mapping_id = wire_gen_token(d.generation);
        ev.unmap.wire_identity = "known".to_string();
    } else {
        ev.unmap.wire_identity = "miss".to_string();
    }
    ev
}

/// The mapping a copy or sync belongs to, when the probe found one: the
/// lifecycle generation it carries, in the map records' token namespace.
fn copy_mapping(d: &DecodedCopy) -> Option<String> {
    use memveil_ebpf_common::{MV_CP_IDENT_IN_MAP, MV_CP_IDENT_IN_UNMAP, MV_CP_IDENT_KNOWN};
    matches!(
        d.identity,
        MV_CP_IDENT_KNOWN | MV_CP_IDENT_IN_MAP | MV_CP_IDENT_IN_UNMAP
    )
    .then(|| wire_gen_token(d.generation))
}

/// Map one decoded MVCP record onto a normalized Event.
///
/// Sync requests become sync_request events with unobserved
/// offset; KNOWN copies become copy events with executed (never
/// requested) bytes; an unknown copy raises non-fatal
/// UNKNOWN_COPY so the collector drops exactly that record
/// instead of persisting an invented length. Both carry the
/// mapping generation when the probe found their mapping.
pub fn normalize_copy_event(d: &DecodedCopy) -> Result<Event, NormalizeError> {
    let mut ev = Event {
        ts_ns: d.ktime,
        ..Default::default()
    };
    if d.kind == memveil_ebpf_common::MV_CP_KIND_SYNC {
        ev.kind = "sync_request".to_string();
        if d.to_device {
            ev.source_hook = HOOK_SYNC_DEVICE.to_string();
        } else {
            ev.source_hook = HOOK_SYNC_CPU.to_string();
        }
        ev.source_backend = "tracing".to_string();
        ev.sync.operation_id = record_id(d.seq);
        ev.sync.wire = true;
        if let Some(mapping) = copy_mapping(d) {
            ev.sync.has_mapping_id = true;
            ev.sync.mapping_id = mapping;
        }
        ev.sync.has_offset = false;
        ev.sync.length = d.requested;
        return Ok(ev);
    }
    if !d.known {
        return Err(NormalizeError {
            reason: "UNKNOWN_COPY".to_string(),
            fatal: false,
        });
    }
    ev.kind = "copy".to_string();
    ev.source_hook = HOOK_BOUNCE.to_string();
    ev.source_backend = "tracing".to_string();
    ev.copy.operation_id = record_id(d.seq);
    ev.copy.wire = true;
    if let Some(mapping) = copy_mapping(d) {
        ev.copy.has_mapping_id = true;
        ev.copy.mapping_id = mapping;
    }
    if d.to_device {
        ev.copy.direction = "original_to_bounce".to_string();
    } else {
        ev.copy.direction = "bounce_to_original".to_string();
    }
    ev.copy.bytes = d.effective;
    ev.copy.pool_private = d.private_pool;
    ev.copy.offset_past_allocation = d.offset_past;
    Ok(ev)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lc_raw(
        kind: u16,
        flags: u16,
        dir: u16,
        seq: u64,
        ktime: u64,
        size: u64,
        generation: u64,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x434C_564Du32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&dir.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ktime.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out.extend_from_slice(&generation.to_le_bytes());
        out
    }

    fn lc_raw_v1(kind: u16, flags: u16, dir: u16, seq: u64, ktime: u64, size: u64) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x434C_564Du32.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&dir.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ktime.to_le_bytes());
        out.extend_from_slice(&size.to_le_bytes());
        out
    }

    // Eight wire fields in record order; a struct would hide the layout.
    #[allow(clippy::too_many_arguments)]
    fn cp_raw(
        kind: u16,
        flags: u16,
        dir: u16,
        seq: u64,
        ktime: u64,
        requested: u64,
        effective: u64,
        reason: u16,
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&0x5043_564Du32.to_le_bytes());
        out.extend_from_slice(&2u16.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&dir.to_le_bytes());
        out.extend_from_slice(&seq.to_le_bytes());
        out.extend_from_slice(&ktime.to_le_bytes());
        out.extend_from_slice(&requested.to_le_bytes());
        out.extend_from_slice(&effective.to_le_bytes());
        out.extend_from_slice(&reason.to_le_bytes());
        out.extend_from_slice(&[0u8; 10]);
        out
    }

    /// The same record with a mapping identity class and generation.
    fn with_ident(mut raw: Vec<u8>, ident: u16, generation: u64) -> Vec<u8> {
        raw[46..48].copy_from_slice(&ident.to_le_bytes());
        raw[48..56].copy_from_slice(&generation.to_le_bytes());
        raw
    }

    fn expect_lc(raw: &[u8], want: &str) {
        let err = decode_lifecycle(raw).expect_err("must reject");
        assert_eq!(err.reason, want);
        assert!(err.fatal);
    }

    fn expect_cp(raw: &[u8], want: &str) {
        let err = decode_copy(raw).expect_err("must reject");
        assert_eq!(err.reason, want);
        assert!(err.fatal);
    }

    #[test]
    fn wire_lengths() {
        assert_eq!(LC_LEN, 44);
        assert_eq!(CP_LEN, 56);
    }

    #[test]
    fn decode_lifecycle_map() {
        let d = decode_lifecycle(&lc_raw(1, 1, 1, 7, 9, 4096, 1)).expect("decodes");
        assert_eq!(d.kind, 1);
        assert!(d.ok);
        assert!(!d.skip_sync);
        assert_eq!(d.dir, 1);
        assert_eq!(d.seq, 7);
        assert_eq!(d.ktime, 9);
        assert_eq!(d.size, 4096);
        assert_eq!(d.generation, 1);
    }

    #[test]
    fn decode_lifecycle_unmap_skip_sync() {
        let d = decode_lifecycle(&lc_raw(2, 3, 2, 8, 10, 1024, 1)).expect("decodes");
        assert_eq!(d.kind, 2);
        assert!(d.ok);
        assert!(d.skip_sync);
        assert_eq!(d.dir, 2);
        assert_eq!(d.size, 1024);
        assert_eq!(d.generation, 1);
    }

    #[test]
    fn decode_copy_known() {
        let d = decode_copy(&cp_raw(2, 3, 1, 3, 4, 4096, 1024, 0)).expect("decodes");
        assert_eq!(d.kind, 2);
        assert!(d.to_device);
        assert!(d.known);
        assert!(!d.clamped);
        assert!(!d.early_zero);
        assert_eq!(d.requested, 4096);
        assert_eq!(d.effective, 1024);
    }

    #[test]
    fn decode_sync_request() {
        let d = decode_copy(&cp_raw(1, 1, 2, 5, 6, 512, 0, 4)).expect("decodes");
        assert_eq!(d.kind, 1);
        assert!(!d.known);
        assert_eq!(d.reason, 4);
        assert_eq!(d.requested, 512);
        assert_eq!(d.effective, 0);
    }

    #[test]
    fn lifecycle_rejections() {
        let good = lc_raw(1, 1, 0, 1, 1, 1, 1);
        expect_lc(&good[..5], "PAY_SHORT");
        expect_lc(&good[..35], "PAY_SHORT");
        let mut long = good.clone();
        long.push(0);
        expect_lc(&long, "PAY_LONG");
        let mut bad = good.clone();
        bad[0] = 0;
        expect_lc(&bad, "PAY_MAGIC");
        expect_lc(&lc_raw_v1(1, 1, 0, 1, 1, 1), "PAY_VERSION");
        let mut bad = good.clone();
        bad[4] = 3;
        expect_lc(&bad, "PAY_VERSION");
        expect_lc(&lc_raw(3, 1, 0, 1, 1, 1, 1), "PAY_KIND");
        expect_lc(&lc_raw(1, 16, 0, 1, 1, 1, 1), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 5, 0, 1, 1, 1, 4), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 9, 0, 1, 1, 1, 4), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 1, 0, 1, 1, 1, 0), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 2, 0, 1, 1, 1, 0), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 8, 0, 1, 1, 1, 0), "PAY_FLAGS");
        expect_lc(&lc_raw(2, 9, 0, 1, 1, 1, 0), "PAY_FLAGS");
        expect_lc(&lc_raw(2, 1, 0, 1, 1, 1, 0), "PAY_FLAGS");
        expect_lc(&lc_raw(2, 5, 0, 1, 1, 1, 4), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 1, 3, 1, 1, 1, 1), "PAY_DIR");
        expect_lc(&lc_raw(1, 1, 0, 1, 1, 1, u64::MAX), "PAY_RANGE");
        expect_lc(&lc_raw(2, 1, 0, 1, 1, 1, u64::MAX), "PAY_RANGE");
    }

    #[test]
    fn copy_rejections() {
        let good = cp_raw(2, 2, 1, 1, 1, 8, 8, 0);
        expect_cp(&good[..47], "PAY_SHORT");
        let mut long = good.clone();
        long.push(0);
        expect_cp(&long, "PAY_LONG");
        let mut bad = good.clone();
        bad[0] = 0;
        expect_cp(&bad, "PAY_MAGIC");
        let mut bad = good.clone();
        bad[4] = 3;
        expect_cp(&bad, "PAY_VERSION");
        expect_cp(&good[..55], "PAY_SHORT");
        expect_cp(&with_ident(good.clone(), 1, 0), "PAY_RANGE");
        // In-map copies go toward the device: a direction-2 one is malformed.
        expect_cp(
            &with_ident(cp_raw(2, 2, 2, 1, 1, 8, 8, 0), 2, 5),
            "PAY_FLAGS",
        );
        expect_cp(&cp_raw(9, 2, 1, 1, 1, 8, 8, 0), "PAY_KIND");
        expect_cp(&cp_raw(2, 16, 1, 1, 1, 8, 8, 0), "PAY_FLAGS");
        expect_cp(&cp_raw(2, 2, 0, 1, 1, 8, 8, 0), "PAY_DIR");
        expect_cp(&cp_raw(2, 2, 1, 1, 1, 8, 8, 5), "PAY_REASON");
        expect_cp(&cp_raw(2, 2, 1, 1, 1, 8, 8, 1), "PAY_REASON");
        expect_cp(&cp_raw(1, 0, 1, 1, 1, 8, 0, 0), "PAY_REASON");
        expect_cp(&cp_raw(2, 0, 1, 1, 1, 8, 0, 0), "PAY_REASON");
        expect_cp(&cp_raw(2, 0, 1, 1, 1, 8, 0, 4), "PAY_REASON");
    }

    #[test]
    fn decode_precedence_multi_fault() {
        let mut bad = lc_raw(9, 1, 0, 1, 1, 1, 1);
        bad[0] = 0;
        expect_lc(&bad, "PAY_MAGIC");
        expect_lc(&lc_raw(9, 16, 3, 1, 1, 1, u64::MAX), "PAY_KIND");
        expect_lc(&lc_raw(1, 16, 3, 1, 1, 1, u64::MAX), "PAY_FLAGS");
        expect_lc(&lc_raw(1, 1, 3, 1, 1, 1, u64::MAX), "PAY_DIR");
        expect_cp(&cp_raw(9, 16, 3, 1, 1, 8, 8, 5), "PAY_KIND");
        expect_cp(&cp_raw(2, 16, 3, 1, 1, 8, 8, 5), "PAY_FLAGS");
        expect_cp(&cp_raw(2, 2, 3, 1, 1, 8, 8, 5), "PAY_DIR");
    }

    #[test]
    fn decode_lifecycle_dir_zero_ok() {
        let d = decode_lifecycle(&lc_raw(1, 1, 0, 1, 1, 8, 9)).expect("decodes");
        assert_eq!(d.dir, 0);
        assert!(d.ok);
        assert_eq!(d.generation, 9);
    }

    #[test]
    fn decode_gen_max_boundary() {
        let top = u64::MAX - 1;
        let d = decode_lifecycle(&lc_raw(1, 1, 0, 1, 1, 8, top)).expect("decodes");
        assert_eq!(d.generation, top);
    }

    #[test]
    fn decode_copy_flags_combo() {
        let d = decode_copy(&cp_raw(2, 14, 1, 1, 1, 8, 8, 0)).expect("decodes");
        assert!(d.known);
        assert!(d.clamped);
        assert!(d.early_zero);
    }

    #[test]
    fn decode_copy_offset_past_known_ok() {
        let d = decode_copy(&cp_raw(2, 18, 1, 1, 1, 8, 8, 0)).expect("decodes");
        assert!(d.known);
        assert!(d.offset_past);
        assert!(!d.private_pool);
    }

    #[test]
    fn decode_copy_offset_past_requires_known() {
        expect_cp(&cp_raw(2, 16, 1, 1, 1, 8, 0, 1), "PAY_FLAGS");
    }

    #[test]
    fn decode_copy_offset_past_rejects_early_zero() {
        expect_cp(&cp_raw(2, 26, 1, 1, 1, 8, 0, 0), "PAY_FLAGS");
    }

    #[test]
    fn decode_copy_private_pool_known_ok() {
        let d = decode_copy(&cp_raw(2, 34, 1, 1, 1, 8, 8, 0)).expect("decodes");
        assert!(d.known);
        assert!(d.private_pool);
        assert!(!d.offset_past);
    }

    #[test]
    fn decode_copy_private_pool_on_sync_rejected() {
        expect_cp(&cp_raw(1, 33, 1, 1, 1, 8, 0, 4), "PAY_FLAGS");
    }

    #[test]
    fn decode_copy_private_pool_to_device_ok() {
        let d = decode_copy(&cp_raw(2, 35, 1, 1, 1, 8, 8, 0)).expect("decodes");
        assert!(d.to_device);
        assert!(d.known);
        assert!(d.private_pool);
        assert!(!d.offset_past);
    }

    #[test]
    fn decode_copy_reason_layout_shift_unknown_ok() {
        let lay = decode_copy(&cp_raw(2, 0, 1, 1, 1, 8, 0, 5)).expect("decodes");
        assert!(!lay.known);
        assert_eq!(lay.reason, 5);
        let shift = decode_copy(&cp_raw(2, 0, 1, 2, 1, 8, 0, 6)).expect("decodes");
        assert!(!shift.known);
        assert_eq!(shift.reason, 6);
    }

    #[test]
    fn decode_copy_reason_seven_rejected() {
        expect_cp(&cp_raw(2, 0, 1, 1, 1, 8, 0, 7), "PAY_REASON");
    }

    #[test]
    fn decode_copy_flag_0x40_rejected() {
        expect_cp(&cp_raw(2, 66, 1, 1, 1, 8, 8, 0), "PAY_FLAGS");
    }

    #[test]
    fn copy_unknown_reason_names() {
        assert_eq!(copy_unknown_reason_name(1), "SLOT_READ");
        assert_eq!(copy_unknown_reason_name(2), "MASK_READ");
        assert_eq!(copy_unknown_reason_name(3), "BOUNDS");
        assert_eq!(copy_unknown_reason_name(5), "LAYOUT");
        assert_eq!(copy_unknown_reason_name(6), "SHIFT");
        assert_eq!(copy_unknown_reason_name(9), "REASON_9");
    }

    // Event normalization tests (from test_lifecycle_events).

    #[test]
    fn map_ok_event() {
        let d = decode_lifecycle(&lc_raw(1, 1, 1, 7, 9, 4096, 7)).unwrap();
        let ev = normalize_lifecycle_event(&d);
        assert_eq!(ev.kind, "map_result");
        assert_eq!(ev.ts_ns, 9);
        assert_eq!(ev.source_hook, "fexit:swiotlb_tbl_map_single");
        assert_eq!(ev.source_backend, "tracing");
        assert_eq!(ev.map_result.operation_id, "lc-7");
        assert!(ev.map_result.success);
        assert!(ev.map_result.has_mapping_id);
        assert_eq!(ev.map_result.mapping_id, "gen-7");
        assert!(!ev.map_result.has_return_code);
        assert!(ev.map_result.has_mapped_bytes);
        assert_eq!(ev.map_result.mapped_bytes, 4096);
        assert!(ev.map_result.has_wire_generation);
        assert_eq!(ev.map_result.wire_generation, 7);
        assert!(ev.map_result.has_wire_identity);
        assert_eq!(ev.map_result.wire_identity, "known");
    }

    #[test]
    fn map_failed_event_carries_no_mapping() {
        let d = decode_lifecycle(&lc_raw(1, 0, 1, 11, 12, 4096, 0)).unwrap();
        let ev = normalize_lifecycle_event(&d);
        assert_eq!(ev.kind, "map_result");
        assert_eq!(ev.map_result.operation_id, "lc-11");
        assert!(!ev.map_result.success);
        assert!(!ev.map_result.has_mapping_id);
        assert!(!ev.map_result.has_mapped_bytes);
        assert!(ev.map_result.has_wire_generation);
        assert!(!ev.map_result.has_wire_identity);
    }

    #[test]
    fn unmap_event() {
        let d = decode_lifecycle(&lc_raw(2, 3, 2, 8, 10, 1024, 8)).unwrap();
        let ev = normalize_lifecycle_event(&d);
        assert_eq!(ev.kind, "unmap");
        assert_eq!(ev.ts_ns, 10);
        assert_eq!(ev.source_hook, "fentry:__swiotlb_tbl_unmap_single");
        assert_eq!(ev.source_backend, "tracing");
        assert!(ev.unmap.has_mapping_id);
        assert_eq!(ev.unmap.mapping_id, "gen-8");
        assert!(ev.unmap.has_wire_generation);
        assert_eq!(ev.unmap.wire_generation, 8);
        assert!(ev.unmap.has_wire_identity);
        assert_eq!(ev.unmap.wire_identity, "known");
    }

    #[test]
    fn unassigned_map_event_carries_no_mapping() {
        let d = decode_lifecycle(&lc_raw(1, 9, 1, 13, 14, 4096, 0)).unwrap();
        let ev = normalize_lifecycle_event(&d);
        assert_eq!(ev.kind, "map_result");
        assert!(ev.map_result.success);
        assert!(!ev.map_result.has_mapping_id);
        assert!(ev.map_result.has_mapped_bytes);
        assert!(ev.map_result.has_wire_generation);
        assert!(ev.map_result.has_wire_identity);
        assert_eq!(ev.map_result.wire_identity, "unassigned");
    }

    #[test]
    fn missed_unmap_event_carries_no_mapping() {
        let d = decode_lifecycle(&lc_raw(2, 5, 1, 15, 16, 4096, 0)).unwrap();
        let ev = normalize_lifecycle_event(&d);
        assert_eq!(ev.kind, "unmap");
        assert!(!ev.unmap.has_mapping_id);
        assert!(ev.unmap.has_wire_generation);
        assert!(ev.unmap.has_wire_identity);
        assert_eq!(ev.unmap.wire_identity, "miss");
    }

    #[test]
    fn known_copy_event() {
        let d = decode_copy(&cp_raw(2, 3, 1, 3, 4, 4096, 1024, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert_eq!(ev.kind, "copy");
        assert_eq!(ev.ts_ns, 4);
        assert_eq!(ev.source_hook, "fentry:swiotlb_bounce");
        assert_eq!(ev.source_backend, "tracing");
        assert_eq!(ev.copy.operation_id, "lc-3");
        assert!(!ev.copy.has_mapping_id);
        assert_eq!(ev.copy.direction, "original_to_bounce");
        assert_eq!(ev.copy.bytes, 1024);
    }

    #[test]
    fn copy_from_device_direction() {
        let d = decode_copy(&cp_raw(2, 2, 2, 25, 26, 2048, 2048, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert_eq!(ev.copy.direction, "bounce_to_original");
        assert_eq!(ev.copy.bytes, 2048);
    }

    #[test]
    fn clamped_copy_keeps_effective() {
        let d = decode_copy(&cp_raw(2, 7, 1, 21, 22, 4096, 1024, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert_eq!(ev.copy.bytes, 1024);
    }

    #[test]
    fn early_zero_copy_persists_proved_zero() {
        let d = decode_copy(&cp_raw(2, 11, 2, 23, 24, 512, 0, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert_eq!(ev.kind, "copy");
        assert_eq!(ev.copy.bytes, 0);
    }

    #[test]
    fn unknown_copy_refuses() {
        let d = decode_copy(&cp_raw(2, 0, 1, 27, 28, 4096, 0, 1)).unwrap();
        let err = normalize_copy_event(&d).expect_err("must reject");
        assert_eq!(err.reason, "UNKNOWN_COPY");
        assert!(!err.fatal);
    }

    #[test]
    fn sync_for_device_event() {
        let d = decode_copy(&cp_raw(1, 1, 2, 5, 6, 512, 0, 4)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert_eq!(ev.kind, "sync_request");
        assert_eq!(ev.ts_ns, 6);
        assert_eq!(ev.source_hook, "fentry:__swiotlb_sync_single_for_device");
        assert_eq!(ev.source_backend, "tracing");
        assert_eq!(ev.sync.operation_id, "lc-5");
        assert!(ev.sync.wire);
        // No identity on the record: no mapping, never an invented one.
        assert!(!ev.sync.has_mapping_id);
        assert!(!ev.sync.has_offset);
        assert_eq!(ev.sync.length, 512);
    }

    #[test]
    fn copy_and_sync_carry_their_mapping_generation() {
        let sync = with_ident(cp_raw(1, 1, 2, 5, 6, 512, 0, 4), 1, 41);
        let ev = normalize_copy_event(&decode_copy(&sync).unwrap()).unwrap();
        assert!(ev.sync.has_mapping_id);
        assert_eq!(ev.sync.mapping_id, "gen-41");
        for (ident, flags, dir) in [(1u16, 3u16, 1u16), (2, 3, 1), (3, 2, 2)] {
            let raw = with_ident(cp_raw(2, flags, dir, 7, 8, 4096, 4096, 0), ident, 42);
            let ev = normalize_copy_event(&decode_copy(&raw).unwrap()).unwrap();
            assert!(ev.copy.wire);
            assert!(ev.copy.has_mapping_id, "ident {ident}");
            assert_eq!(ev.copy.mapping_id, "gen-42");
        }
        let miss = with_ident(cp_raw(2, 3, 1, 7, 8, 4096, 4096, 0), 4, 0);
        let ev = normalize_copy_event(&decode_copy(&miss).unwrap()).unwrap();
        assert!(!ev.copy.has_mapping_id);
    }

    #[test]
    fn sync_for_cpu_event() {
        let d = decode_copy(&cp_raw(1, 0, 1, 29, 30, 256, 0, 4)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert_eq!(ev.kind, "sync_request");
        assert_eq!(ev.source_hook, "fentry:__swiotlb_sync_single_for_cpu");
        assert_eq!(ev.sync.length, 256);
    }

    #[test]
    fn reuse_reports_distinct_event_ids() {
        let a = decode_lifecycle(&lc_raw(1, 1, 1, 121, 1, 4096, 41)).unwrap();
        let b = decode_lifecycle(&lc_raw(1, 1, 1, 122, 2, 4096, 42)).unwrap();
        let eva = normalize_lifecycle_event(&a);
        let evb = normalize_lifecycle_event(&b);
        assert_eq!(eva.map_result.mapping_id, "gen-41");
        assert_eq!(evb.map_result.mapping_id, "gen-42");
        assert_ne!(eva.map_result.mapping_id, evb.map_result.mapping_id);
    }

    #[test]
    fn copy_event_offset_past_field() {
        let d = decode_copy(&cp_raw(2, 18, 1, 31, 32, 4096, 4096, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert!(ev.copy.offset_past_allocation);
        assert!(!ev.copy.pool_private);
    }

    #[test]
    fn copy_event_private_field() {
        let d = decode_copy(&cp_raw(2, 35, 1, 49, 50, 2048, 2048, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert!(ev.copy.pool_private);
        assert!(!ev.copy.offset_past_allocation);
    }

    #[test]
    fn copy_event_plain_has_no_markers() {
        let d = decode_copy(&cp_raw(2, 3, 1, 3, 4, 4096, 1024, 0)).unwrap();
        let ev = normalize_copy_event(&d).expect("normalizes");
        assert!(!ev.copy.pool_private);
        assert!(!ev.copy.offset_past_allocation);
    }

    use super::super::read_u32_le;

    fn corpus_field<'a>(tail: &[&'a str], key: &str) -> &'a str {
        for tok in tail {
            if let Some(rest) = tok.strip_prefix(key) {
                return rest;
            }
        }
        panic!("missing field {key}");
    }

    fn corpus_bit(tail: &[&str], key: &str) -> bool {
        match corpus_field(tail, key) {
            "0" => false,
            "1" => true,
            other => panic!("bad bit {key}{other}"),
        }
    }

    #[test]
    fn lifecycle_wire_corpus_differential() {
        let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/lifecycle-wire");
        let blob = std::fs::read(format!("{dir}/corpus.bin")).expect("corpus.bin");
        let text = std::fs::read_to_string(format!("{dir}/corpus.txt")).expect("corpus.txt");
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .collect();
        let count = read_u32_le(&blob, 0) as usize;
        assert_eq!(count, lines.len(), "bin/txt vector count");
        let mut pos = 4usize;
        let mut seen_lc = 0usize;
        let mut seen_cp = 0usize;
        let mut seen_eff = 0usize;
        for (idx, line) in lines.iter().enumerate() {
            let kind = read_u32_le(&blob, pos);
            pos += 4;
            let rlen = read_u32_le(&blob, pos) as usize;
            pos += 4;
            let inp = &blob[pos..pos + rlen];
            pos += rlen;
            let mut words = line.split_whitespace();
            assert_eq!(words.next().expect("idx"), format!("{idx}"));
            let tag = words.next().expect("tag");
            let verdict = words.next().expect("verdict");
            let tail: Vec<&str> = words.collect();
            match (kind, tag) {
                (1, "lifecycle") => {
                    seen_lc += 1;
                    match decode_lifecycle(inp) {
                        Ok(d) => {
                            assert_eq!(verdict, "OK", "line {idx}");
                            assert_eq!(tail.len(), 8, "line {idx}: field count");
                            assert_eq!(
                                d.kind,
                                corpus_field(&tail, "kind=").parse::<u16>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(d.ok, corpus_bit(&tail, "ok="), "line {idx}");
                            assert_eq!(d.skip_sync, corpus_bit(&tail, "skip="), "line {idx}");
                            assert_eq!(
                                d.dir,
                                corpus_field(&tail, "dir=").parse::<u16>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.seq,
                                corpus_field(&tail, "seq=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.ktime,
                                corpus_field(&tail, "ktime=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.size,
                                corpus_field(&tail, "size=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.generation,
                                corpus_field(&tail, "gen=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                        }
                        Err(err) => assert_eq!(err.reason, verdict, "line {idx}"),
                    }
                }
                (2, "copy") => {
                    seen_cp += 1;
                    match decode_copy(inp) {
                        Ok(d) => {
                            assert_eq!(verdict, "OK", "line {idx}");
                            assert_eq!(tail.len(), 15, "line {idx}: field count");
                            assert_eq!(
                                d.identity,
                                corpus_field(&tail, "ident=").parse::<u16>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.generation,
                                corpus_field(&tail, "gen=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.kind,
                                corpus_field(&tail, "kind=").parse::<u16>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(d.to_device, corpus_bit(&tail, "todevice="), "line {idx}");
                            assert_eq!(d.known, corpus_bit(&tail, "known="), "line {idx}");
                            assert_eq!(d.clamped, corpus_bit(&tail, "clamped="), "line {idx}");
                            assert_eq!(d.early_zero, corpus_bit(&tail, "earlyzero="), "line {idx}");
                            assert_eq!(
                                d.offset_past,
                                corpus_bit(&tail, "offsetpast="),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.private_pool,
                                corpus_bit(&tail, "privatepool="),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.dir,
                                corpus_field(&tail, "dir=").parse::<u16>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.reason,
                                corpus_field(&tail, "reason=").parse::<u16>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.seq,
                                corpus_field(&tail, "seq=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.ktime,
                                corpus_field(&tail, "ktime=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.requested,
                                corpus_field(&tail, "requested=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                            assert_eq!(
                                d.effective,
                                corpus_field(&tail, "effective=").parse::<u64>().unwrap(),
                                "line {idx}"
                            );
                        }
                        Err(err) => assert_eq!(err.reason, verdict, "line {idx}"),
                    }
                }
                // The byte rule runs in the kernel program; the C test checks these.
                (3, "effective") => {
                    seen_eff += 1;
                    assert_eq!(rlen, 25, "line {idx}: effective input length");
                    assert_eq!(verdict, "OK", "line {idx}");
                }
                _ => panic!("line {idx}: bad kind/tag {kind}/{tag}"),
            }
        }
        assert_eq!(pos, blob.len(), "trailing corpus bytes");
        assert!(seen_lc > 0 && seen_cp > 0 && seen_eff > 0);
    }
}
