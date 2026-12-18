// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline retention boundary for host interface metadata.

use memveil::capture::host::{
    HOST_MAX_RETAINED, HostCaptureData, HostReadiness, HostRuntimeEvidence,
};
use memveil_ebpf_common::{
    Host, MV_HT_FLAG_HAS_RESULT, MV_HT_SOURCE_VMBUS, MV_HT_VMBUS_OFFER, MV_HT_VMBUS_OPEN,
    encode_host,
};

fn vmbus_row(kind: u16, aux: u16, token: u64) -> [u8; memveil_ebpf_common::MV_HT_LEN] {
    encode_host(&Host {
        kind,
        flags: MV_HT_FLAG_HAS_RESULT,
        source: MV_HT_SOURCE_VMBUS,
        seq: token,
        entry_ns: 10,
        exit_ns: 10,
        token,
        generation: 1,
        epoch: 9,
        pages: 0,
        result: 0,
        aux,
    })
}

#[test]
fn over_cap_records_do_not_grow_vmbus_lineage_tracking() {
    let source = HostReadiness {
        profile_id: "fixture-vmbus".to_string(),
        evidence_class: "source_reviewed_provisional".to_string(),
        evidence: HostRuntimeEvidence::default(),
        cell: "hyper-v".to_string(),
        bin: "host-vmbus".to_string(),
        sources: vec!["vmbus-channels".to_string()],
        epoch: 9,
        asserted: true,
        birth_offset: 0,
        format_offsets: Vec::new(),
    };
    let mut capture = HostCaptureData::new();

    capture.consume(&vmbus_row(MV_HT_VMBUS_OPEN, 3, 10), &source);
    assert_eq!(
        capture.identity_failures, 1,
        "prefix orphan is still rejected"
    );
    assert!(capture.facts.is_empty());

    capture.consume(&vmbus_row(MV_HT_VMBUS_OFFER, 1, 42), &source);
    assert_eq!(capture.facts.len(), 1);
    let known_lineages = capture.ingest.clone();
    // Model an already-full capture without synthesizing irrelevant
    // events. The subsequent records are exact ordinary wire fixtures.
    capture
        .facts
        .resize_with(HOST_MAX_RETAINED, Default::default);
    capture.consume(&vmbus_row(MV_HT_VMBUS_OFFER, 1, 77), &source);
    capture.consume(&vmbus_row(MV_HT_VMBUS_OPEN, 3, 77), &source);
    capture.consume(&[], &source);

    assert_eq!(capture.facts.len(), HOST_MAX_RETAINED);
    assert_eq!(
        capture.ingest, known_lineages,
        "unretained offers cannot grow state"
    );
    assert_eq!(
        capture.identity_failures, 1,
        "post-cap identity is not inferred"
    );
    assert_eq!(
        capture.detail_drops, 3,
        "all over-cap rows counted exactly once"
    );
    assert!(capture.transport_loss);
    assert_eq!(capture.next_ordinal, 5);
    assert_eq!(capture.drained(), HOST_MAX_RETAINED as u64 + 3);
}
