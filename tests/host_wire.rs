// SPDX-License-Identifier: GPL-3.0-or-later
//! Host-wire contract: the MVHT v1 72-byte record encodes and
//! decodes exactly, and every reject class refuses.
//!
//! The valid corpus covers every wire kind; each reject class
//! (magic, version, kind, source, kind/source pairing, flags,
//! reserved, ranges, pages/aux placement) refuses with its own
//! error. Token 0 is the unattributable marker on
//! object-bearing VMBus kinds only: tokenless kinds must
//! carry a minted operation token, and any out-of-range
//! token rejects. Offline legs run unconditionally on the
//! build host; they never load, attach, or need privileges.

use memveil_ebpf_common::{
    DecodeError, Host, MV_HT_FLAG_HAS_RESULT, MV_HT_FLAG_MATCHED, MV_HT_GHCB_USE, MV_HT_ID_MAX,
    MV_HT_LEN, MV_HT_SOURCE_GHCB, MV_HT_SOURCE_TDX_CONVERSIONS, MV_HT_SOURCE_TDX_VE,
    MV_HT_SOURCE_VMBUS, MV_HT_TDX_REQUEST, MV_HT_TDX_RESULT, MV_HT_VE_OBSERVE, MV_HT_VERSION,
    MV_HT_VMBUS_CLOSE, MV_HT_VMBUS_GPADL_BODY, MV_HT_VMBUS_GPADL_CREATED, MV_HT_VMBUS_GPADL_HEADER,
    MV_HT_VMBUS_GPADL_TEARDOWN, MV_HT_VMBUS_GPADL_TORNDOWN, MV_HT_VMBUS_OBSERVE, MV_HT_VMBUS_OFFER,
    MV_HT_VMBUS_OPEN, MV_HT_VMBUS_OPEN_RESULT, MV_HT_VMBUS_RELEASE, MV_HT_VMBUS_RESCIND,
    decode_host, encode_host, encode_host_control,
};

fn base(kind: u16, source: u16) -> Host {
    Host {
        kind,
        flags: MV_HT_FLAG_HAS_RESULT,
        source,
        seq: 7,
        entry_ns: 100,
        exit_ns: 200,
        token: 3,
        generation: 1,
        epoch: 9,
        pages: 0,
        result: 0,
        aux: 0,
    }
}

/// One valid record per wire kind, with its frozen
/// kind/source pairing and flag class.
fn valid_corpus() -> Vec<Host> {
    let matched = MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT;
    let mut ghcb = base(MV_HT_GHCB_USE, MV_HT_SOURCE_GHCB);
    ghcb.flags = matched;
    let mut request = base(MV_HT_TDX_REQUEST, MV_HT_SOURCE_TDX_CONVERSIONS);
    request.flags = matched;
    request.pages = 2;
    request.aux = 1;
    let mut result = base(MV_HT_TDX_RESULT, MV_HT_SOURCE_TDX_CONVERSIONS);
    result.flags = matched;
    result.pages = 2;
    result.aux = 1;
    let mut ve = base(MV_HT_VE_OBSERVE, MV_HT_SOURCE_TDX_VE);
    ve.entry_ns = 0;
    ve.token = 11;
    ve.generation = 0;
    let mut out = vec![ghcb, request, result, ve];
    for (kind, aux) in [
        (MV_HT_VMBUS_OFFER, 1),
        (MV_HT_VMBUS_RESCIND, 2),
        (MV_HT_VMBUS_OPEN, 3),
        (MV_HT_VMBUS_OPEN_RESULT, 4),
        (MV_HT_VMBUS_CLOSE, 5),
        (MV_HT_VMBUS_RELEASE, 6),
        (MV_HT_VMBUS_GPADL_HEADER, 7),
        (MV_HT_VMBUS_GPADL_BODY, 8),
        (MV_HT_VMBUS_GPADL_CREATED, 9),
        (MV_HT_VMBUS_GPADL_TEARDOWN, 10),
        (MV_HT_VMBUS_GPADL_TORNDOWN, 11),
        (MV_HT_VMBUS_OBSERVE, 12),
        (MV_HT_VMBUS_OBSERVE, 13),
        (MV_HT_VMBUS_OBSERVE, 14),
        (MV_HT_VMBUS_OBSERVE, 15),
        (MV_HT_VMBUS_OBSERVE, 16),
        (MV_HT_VMBUS_OBSERVE, 17),
    ] {
        let mut record = base(kind, MV_HT_SOURCE_VMBUS);
        record.entry_ns = 200;
        record.aux = aux;
        if aux == 11 || aux == 13 {
            // The two no-result events carry no flags.
            record.flags = 0;
        }
        if kind == MV_HT_VMBUS_OBSERVE {
            // Tokenless observe events mint their token
            // with zero generation; channel-keyed ones
            // carry their map token and generation.
            if aux == 15 || aux == 16 {
                record.token = 100 + aux as u64;
                record.generation = 2;
            } else {
                record.token = 100 + aux as u64;
                record.generation = 0;
            }
        }
        out.push(record);
    }
    out
}

#[test]
fn host_wire_valid_corpus_roundtrips() {
    // Every valid kind decodes and re-encodes byte-exactly.
    for record in valid_corpus() {
        let bytes = encode_host(&record);
        assert_eq!(bytes.len(), MV_HT_LEN, "kind {}", record.kind);
        let decoded = decode_host(&bytes).expect("valid decodes");
        assert_eq!(decoded, record, "kind {}", record.kind);
        assert_eq!(encode_host(&decoded), bytes, "kind {}", record.kind);
    }
}

#[test]
fn host_wire_layout_is_byte_exact() {
    // The frozen layout, pinned byte for byte: magic,
    // version, kind, flags, source, then the eight
    // little-endian words and the tail fields.
    let record = Host {
        kind: MV_HT_GHCB_USE,
        flags: MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT,
        source: MV_HT_SOURCE_GHCB,
        seq: 0x0102_0304_0506_0708,
        entry_ns: 100,
        exit_ns: 200,
        token: 3,
        generation: 1,
        epoch: 9,
        pages: 0,
        result: 0,
        aux: 0,
    };
    let bytes = encode_host(&record);
    assert_eq!(&bytes[0..4], &[0x4D, 0x56, 0x48, 0x54]);
    assert_eq!(u16::from_le_bytes([bytes[4], bytes[5]]), MV_HT_VERSION);
    assert_eq!(u16::from_le_bytes([bytes[6], bytes[7]]), MV_HT_GHCB_USE);
    assert_eq!(
        u16::from_le_bytes([bytes[8], bytes[9]]),
        MV_HT_FLAG_MATCHED | MV_HT_FLAG_HAS_RESULT
    );
    assert_eq!(
        u16::from_le_bytes([bytes[10], bytes[11]]),
        MV_HT_SOURCE_GHCB
    );
    assert_eq!(
        u64::from_le_bytes(bytes[12..20].try_into().unwrap()),
        0x0102_0304_0506_0708
    );
    assert_eq!(u64::from_le_bytes(bytes[20..28].try_into().unwrap()), 100);
    assert_eq!(u64::from_le_bytes(bytes[28..36].try_into().unwrap()), 200);
    assert_eq!(u64::from_le_bytes(bytes[36..44].try_into().unwrap()), 3);
    assert_eq!(u64::from_le_bytes(bytes[44..52].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(bytes[52..60].try_into().unwrap()), 9);
    assert_eq!(i32::from_le_bytes(bytes[60..64].try_into().unwrap()), 0);
    assert_eq!(i32::from_le_bytes(bytes[64..68].try_into().unwrap()), 0);
    assert_eq!(u16::from_le_bytes([bytes[68], bytes[69]]), 0);
    assert_eq!(u16::from_le_bytes([bytes[70], bytes[71]]), 0);
}

#[test]
fn host_wire_control_block_is_lifetimes_verbatim() {
    // The 48-byte control block keeps the frozen five-word
    // layout with a zero tail.
    let block = encode_host_control(9, 100, 200, true, false);
    assert_eq!(block.len(), 48);
    assert_eq!(u64::from_le_bytes(block[0..8].try_into().unwrap()), 9);
    assert_eq!(u64::from_le_bytes(block[8..16].try_into().unwrap()), 100);
    assert_eq!(u64::from_le_bytes(block[16..24].try_into().unwrap()), 200);
    assert_eq!(u64::from_le_bytes(block[24..32].try_into().unwrap()), 1);
    assert_eq!(u64::from_le_bytes(block[32..40].try_into().unwrap()), 0);
    assert_eq!(&block[40..48], &[0u8; 8]);
}

#[test]
fn host_wire_reject_classes_refuse() {
    // Every reject class refuses: magic, version, short,
    // long, kind, source, kind/source pairing, flags,
    // reserved, and ranges each fail closed.
    let good = valid_corpus();
    let ghcb = encode_host(&good[0]);
    let mut bad = ghcb;
    bad[0] ^= 0xFF;
    assert_eq!(decode_host(&bad), Err(DecodeError::Magic));
    let mut bad = ghcb;
    bad[4] = 0xFF;
    assert_eq!(decode_host(&bad), Err(DecodeError::Version));
    assert_eq!(decode_host(&ghcb[..71]), Err(DecodeError::Short));
    let mut long = [0u8; MV_HT_LEN + 1];
    long[..MV_HT_LEN].copy_from_slice(&ghcb);
    assert_eq!(decode_host(&long), Err(DecodeError::Long));
    let mut bad = ghcb;
    bad[6] = 9;
    bad[7] = 0;
    assert_eq!(decode_host(&bad), Err(DecodeError::Kind));
    let mut bad = ghcb;
    bad[10] = 9;
    bad[11] = 0;
    assert_eq!(decode_host(&bad), Err(DecodeError::Kind));
    // A GHCB kind on the conversion source mispairs.
    let mut bad = ghcb;
    bad[10] = 2;
    bad[11] = 0;
    assert_eq!(decode_host(&bad), Err(DecodeError::Kind));
    // Unknown flag bits refuse.
    let mut bad = ghcb;
    bad[8] = 0xFF;
    bad[9] = 0xFF;
    assert_eq!(decode_host(&bad), Err(DecodeError::Flags));
    // A pairing kind without MATCHED refuses.
    let mut bad = ghcb;
    bad[8] = MV_HT_FLAG_HAS_RESULT as u8;
    bad[9] = 0;
    assert_eq!(decode_host(&bad), Err(DecodeError::Flags));
    // A nonzero result without HAS_RESULT refuses.
    let mut bad = ghcb;
    bad[8] = MV_HT_FLAG_MATCHED as u8;
    bad[9] = 0;
    bad[64] = 5;
    assert_eq!(decode_host(&bad), Err(DecodeError::Flags));
    // Nonzero reserved refuses.
    let mut bad = ghcb;
    bad[70] = 1;
    assert_eq!(decode_host(&bad), Err(DecodeError::Pad));
    // Pages outside the conversion kinds refuse.
    let mut bad = ghcb;
    bad[60] = 2;
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // Aux outside its kind's closed set refuses.
    let mut bad = ghcb;
    bad[68] = 9;
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A token past the assignable max refuses.
    let mut bad = ghcb;
    bad[36..44].copy_from_slice(&u64::MAX.to_le_bytes());
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // An exit before its entry refuses on a pairing kind.
    let mut bad = ghcb;
    bad[20..28].copy_from_slice(&300u64.to_le_bytes());
    bad[28..36].copy_from_slice(&200u64.to_le_bytes());
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A zero epoch refuses.
    let mut bad = ghcb;
    bad[52..60].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A zero exit refuses.
    let mut bad = ghcb;
    bad[28..36].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A VE result outside {0, -1} refuses.
    let ve = encode_host(&good[3]);
    let mut bad = ve;
    bad[64] = 2;
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A VE record without the result bit refuses.
    let mut bad = ve;
    bad[8] = 0;
    assert_eq!(decode_host(&bad), Err(DecodeError::Flags));
    // The observe kind separates exactly the six optional
    // events; aux 11 there refuses.
    let observe = good.iter().find(|r| r.kind == MV_HT_VMBUS_OBSERVE).unwrap();
    let mut bad = encode_host(observe);
    bad[8] = 0;
    bad[68] = 11;
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A no-result event carrying flags refuses.
    let torndown = encode_host(&good[14]);
    let mut bad = torndown;
    bad[8] = MV_HT_FLAG_HAS_RESULT as u8;
    assert_eq!(decode_host(&bad), Err(DecodeError::Flags));
    // A split entry/exit on a VMBus point observation refuses.
    let mut bad = encode_host(observe);
    bad[20..28].copy_from_slice(&100u64.to_le_bytes());
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
    // A zero generation with a live object token refuses.
    let mut bad = encode_host(&good[4]);
    bad[44..52].copy_from_slice(&0u64.to_le_bytes());
    assert_eq!(decode_host(&bad), Err(DecodeError::Range));
}

#[test]
fn host_wire_token_zero_rules() {
    // Token 0 is the unattributable marker on
    // object-bearing VMBus kinds only: it decodes there,
    // while a zero token on a tokenless kind rejects and
    // the top of the range stays assignable.
    let good = valid_corpus();
    let offer = good.iter().find(|r| r.kind == MV_HT_VMBUS_OFFER).unwrap();
    let mut marker = *offer;
    marker.token = 0;
    marker.generation = 0;
    let bytes = encode_host(&marker);
    let decoded = decode_host(&bytes).expect("marker decodes");
    assert_eq!(decoded.token, 0);
    assert_eq!(decoded.generation, 0);
    let mut ve = base(MV_HT_VE_OBSERVE, MV_HT_SOURCE_TDX_VE);
    ve.entry_ns = 0;
    ve.token = 0;
    ve.generation = 0;
    assert_eq!(decode_host(&encode_host(&ve)), Err(DecodeError::Range));
    let mut top = *offer;
    top.token = MV_HT_ID_MAX;
    top.generation = MV_HT_ID_MAX;
    decode_host(&encode_host(&top)).expect("range top decodes");
    let mut past = *offer;
    past.token = MV_HT_ID_MAX;
    past.generation = MV_HT_ID_MAX.wrapping_add(1);
    assert_eq!(decode_host(&encode_host(&past)), Err(DecodeError::Range));
}
