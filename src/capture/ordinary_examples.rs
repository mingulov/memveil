// SPDX-License-Identifier: GPL-3.0-or-later
//! Native fixture recordings for the two synthetic ordinary-I/O examples.
//! No real kernel source, privilege, or packaged executable can run this builder.

use super::script::{
    ScriptClock, ScriptKernel, ScriptSignal, attempt_payload, batch_poll, cuts, snap_ok, stats_ok,
    timeout_poll,
};
use super::{Collector, CollectorConfig};
use crate::capture::buffers::{
    BF_CNT_EMITTED, BUFFERS_NATIVE_COUNTERS, BuffersScan, FixtureBuffers, ScanRow,
};
use crate::capture::dma::{DM_CNT_EMITTED, DMA_NATIVE_COUNTERS, FixtureDma};
use crate::capture::journal_kernel::JournalKernel;
use crate::capture::lifetimes::{FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS};
use crate::capture::live::LiveWriter;
use crate::capture::reader::{default_limits, read_capture};
use crate::model::event::Event;
use crate::model::session::{EvidenceItem, Session};
use crate::platform::test_support::TestDir;
use memveil_ebpf_common::{
    Bf, Dma, MV_BF_ATTACH, MV_BF_DETACH, MV_BF_EXPORT, MV_BF_FD_INSTALL, MV_BF_FLAG_ATTACH_DYNAMIC,
    MV_BF_FLAG_PRE_EXISTING, MV_BF_GET, MV_BF_IOCTL_ALLOC, MV_BF_MAP, MV_BF_MMAP, MV_BF_PUT,
    MV_BF_RELEASE, MV_BF_TAG_SYSTEM, MV_BF_TAG_UNKNOWN, MV_BF_UNMAP, MV_DMA_OP_ALLOC,
    MV_DMA_OP_FREE, MV_DMA_OP_MAP, MV_DMA_OP_UNMAP, MV_DMA_QUEUE_CREATE, MV_DMA_QUEUE_RETIRE,
    MV_DMA_QUEUE_USE, MV_DMA_USE_ADD, MV_DMA_USE_COMPLETE, MV_DMA_USE_KICK,
};
use std::fs;
use std::path::Path;

const DMA: &str = "ordinary-dma-synthetic";
const BUFFERS: &str = "ordinary-buffers-synthetic";
const MS: u64 = 1_000_000;

fn configuration(path: &Path, profile: &str) -> CollectorConfig {
    CollectorConfig {
        output: path.to_str().expect("fixture path").into(),
        duration_s: 1,
        profile_id: profile.into(),
        evidence: vec![EvidenceItem {
            item_type: "provenance".into(),
            source: "synthetic.fixture".into(),
            interpretation: "Native fixture transports, scripted clock, no live kernel capture"
                .into(),
        }],
        ..CollectorConfig::default()
    }
}

fn record(
    cfg: CollectorConfig,
    base: u64,
    kernel: &mut ScriptKernel,
    dma: &mut FixtureDma,
    buffers: &mut FixtureBuffers,
) {
    let mut collector = Collector::new(cfg);
    collector.synthetic_fixture = true;
    let mut clock = ScriptClock::new();
    clock.add(base);
    let result = collector.run_with_journal(
        kernel,
        &mut JournalKernel::new(),
        &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
        dma,
        buffers,
        &mut clock,
        &mut ScriptSignal::new(),
        &mut LiveWriter::new(),
    );
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert_eq!(result.outcome, "finalized");
}

fn make_dma(path: &Path) {
    let base = 1_000 * MS;
    let mut kernel = ScriptKernel::new();
    kernel.add_poll(
        batch_poll(attempt_payload(1, base + 500 * MS, 4096, "fixture-disk")),
        1,
    );
    kernel.add_poll(timeout_poll(), 2_000);
    // DMA enables the separate channel-0 stats view. Both its baseline
    // and the total baseline precede the one scripted attempt.
    for _ in 0..2 {
        kernel.add_stats(stats_ok(0, 0, 0, 0, 0));
    }
    // Drain, confirmation, channel-0 final, and quiescence re-read.
    for _ in 0..6 {
        kernel.add_stats(stats_ok(1, 1, 0, 0, 0));
    }
    cuts(&mut kernel, 1, 4096, 1, 4096, 0, 0);
    kernel.add_snap(snap_ok(1, 4096, 1, 4096, 0, 0));

    let queue = |kind, generation, when, num| Dma {
        kind,
        flags: 0,
        dir: 0,
        seq: 0,
        entry_ns: when * MS,
        exit_ns: when * MS,
        token: 1,
        idem: generation,
        vdev_index: 0,
        queue_index: 0,
        num_or_nents: num,
        result: 0,
    };
    let operation = |kind, token, size, dir, (entry, exit), result| Dma {
        kind,
        flags: 0,
        dir,
        seq: 0,
        entry_ns: entry * MS,
        exit_ns: exit * MS,
        token,
        idem: size,
        vdev_index: 0,
        queue_index: 0,
        num_or_nents: 0,
        result,
    };
    let rows = vec![
        queue(MV_DMA_QUEUE_CREATE, 1, 20, 128),
        queue(MV_DMA_QUEUE_USE, 1, 120, MV_DMA_USE_ADD),
        queue(MV_DMA_QUEUE_USE, 1, 160, MV_DMA_USE_KICK),
        queue(MV_DMA_QUEUE_USE, 1, 220, MV_DMA_USE_COMPLETE),
        operation(MV_DMA_OP_ALLOC, 6, 8192, 3, (260, 340), 0),
        operation(MV_DMA_OP_MAP, 4, 4096, 1, (450, 550), 0),
        operation(MV_DMA_OP_MAP, 5, 2048, 2, (620, 670), -1),
        // Wire releases never carry a mapping token.
        operation(MV_DMA_OP_UNMAP, 0, 4096, 1, (700, 700), 0),
        operation(MV_DMA_OP_FREE, 0, 8192, 3, (750, 750), 0),
        queue(MV_DMA_QUEUE_RETIRE, 1, 800, 128),
        queue(MV_DMA_QUEUE_CREATE, 2, 900, 128),
    ];
    let mut counts = vec![0; DMA_NATIVE_COUNTERS];
    counts[DM_CNT_EMITTED] = rows.len() as u64;
    record(
        CollectorConfig {
            has_ring_bytes: true,
            ring_bytes: 8 * 1024 * 1024,
            has_dma: true,
            dma_cell: "ordinary-linux".into(),
            dma_profile: DMA.into(),
            ..configuration(path, DMA)
        },
        base,
        &mut kernel,
        &mut FixtureDma::new_relative(rows, counts),
        &mut FixtureBuffers::new(Vec::new(), vec![0; BUFFERS_NATIVE_COUNTERS], Vec::new()),
    );
}

fn make_buffers(path: &Path) {
    let base = 4_000 * MS;
    let existing = MV_BF_FLAG_PRE_EXISTING;
    let dynamic = MV_BF_FLAG_ATTACH_DYNAMIC;
    let rows = [
        // Export and FD install are ordered inside the ioctl window.
        (MV_BF_EXPORT, 1, 11, 0, 0, 120, 125),
        (MV_BF_FD_INSTALL, 1, 11, 0, 7, 130, 130),
        (MV_BF_IOCTL_ALLOC, 0, 0, 0, 7, 100, 180),
        (MV_BF_MMAP, 1, 11, 0, 0, 210, 220),
        (MV_BF_ATTACH, 20, 11, dynamic, 0, 230, 240),
        (MV_BF_MAP, 20, 11, 0, 0, 250, 260),
        (MV_BF_MMAP, 1, 11, 0, 0, 270, 280),
        (MV_BF_PUT, 1, 11, 0, 0, 310, 310),
        (MV_BF_GET, 2, 17, existing, 0, 400, 400),
        (MV_BF_FD_INSTALL, 2, 17, existing, 10, 450, 450),
        (MV_BF_UNMAP, 20, 11, 0, 0, 500, 510),
        (MV_BF_DETACH, 20, 11, 0, 0, 530, 530),
        (MV_BF_RELEASE, 1, 11, 0, 0, 600, 610),
    ];
    let mut counters = vec![0; BUFFERS_NATIVE_COUNTERS];
    counters[BF_CNT_EMITTED] = rows.len() as u64;
    let records = rows
        .into_iter()
        .enumerate()
        .map(|(seq, (kind, token, ino, flags, aux, entry, exit))| Bf {
            kind,
            token,
            ino,
            flags,
            aux,
            seq: seq as u64,
            heap_tag: if kind == MV_BF_IOCTL_ALLOC {
                MV_BF_TAG_UNKNOWN
            } else {
                MV_BF_TAG_SYSTEM
            },
            generation: u64::from(token != 0),
            entry_ns: entry * MS,
            exit_ns: exit * MS,
            result: 0,
        })
        .collect();
    let scans = vec![
        BuffersScan {
            ok: true,
            complete: true,
            ..Default::default()
        },
        BuffersScan {
            ok: true,
            complete: true,
            rows: vec![ScanRow {
                ino: 17,
                size: 4096,
                tag: MV_BF_TAG_SYSTEM,
                generation: 1,
                token: 2,
            }],
            ..Default::default()
        },
    ];
    record(
        CollectorConfig {
            has_attempt: false,
            has_buffers: true,
            buffers_cell: "ordinary-linux".into(),
            buffers_profile: BUFFERS.into(),
            ..configuration(path, BUFFERS)
        },
        base,
        &mut ScriptKernel::new(),
        &mut FixtureDma::new(Vec::new(), vec![0; DMA_NATIVE_COUNTERS]),
        &mut FixtureBuffers::new_relative(records, counters, scans),
    );
}

fn sealed(path: &Path) -> (Session, Vec<Event>) {
    let mut capture = read_capture(
        path.to_str().expect("fixture path"),
        false,
        default_limits(),
    )
    .expect("read sealed fixture");
    assert!(capture.session.synthetic && capture.session.finalized);
    assert_eq!(capture.session.capture_mode, "synthetic");
    assert!(
        capture
            .session
            .evidence
            .iter()
            .any(|item| item.source == "synthetic.fixture")
    );
    let mut events = Vec::new();
    while capture.has_more().expect("capture has more") {
        events.push(capture.next_event().expect("parse fixture event"));
    }
    assert!(capture.integrity_verified && capture.commitment_verified);
    (std::mem::take(&mut capture.session), events)
}

#[test]
fn native_ordinary_examples() {
    let scratch = TestDir::create("memveil-ordinary-examples").expect("scratch");
    let staging = std::env::var_os("MEMVEIL_ORDINARY_FIXTURE_STAGE").map(std::path::PathBuf::from);
    let target = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        // Explicit refresh always writes a new directory, never a checked-in fixture in place.
        fs::create_dir(target).expect("new staging directory");
    }
    for (name, make) in [
        (DMA, make_dma as fn(&Path)),
        (BUFFERS, make_buffers as fn(&Path)),
    ] {
        let generated = target.join(name);
        make(&generated);
        let (session, events) = sealed(&generated);
        assert_eq!(session.exposure.sources.len(), 1);
        assert_eq!(session.exposure.sources[0].status, "available");
        let count = |direction| {
            events
                .iter()
                .filter(|event| event.kind == "exposure_fact" && event.fact.direction == direction)
                .count()
        };
        let expected = if name == DMA {
            let attempts: Vec<_> = events
                .iter()
                .filter(|e| e.kind == "bounce_attempt")
                .collect();
            assert_eq!(attempts.len(), 1);
            let uses = events
                .iter()
                .find(|e| e.kind == "exposure_fact" && e.fact.kind == "queue-use-window")
                .expect("one active generation");
            assert_eq!(uses.fact.length_bytes, 3);
            &[
                ("map-to-device-bounced", 1),
                ("map-from-device-direct", 1),
                ("alloc-none-direct", 1),
                ("unmap-to-device-unknown", 1),
                ("free-none-unknown", 1),
                ("create", 2),
                ("uses-unknown", 1),
                ("retire", 1),
            ][..]
        } else {
            &[
                ("alloc-confirmed", 1),
                ("unknown-unjoined-fd", 1),
                ("use-observed", 2),
                ("use-unknown", 1),
                ("edge-mapped", 1),
                ("edge-unmapped", 1),
                ("edge-detached", 1),
                ("released", 1),
            ][..]
        };
        for (direction, expected_count) in expected {
            assert_eq!(
                count(*direction),
                *expected_count,
                "wrong {direction} count"
            );
        }
        if staging.is_none() {
            let checked = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("examples")
                .join(name);
            let (stored, _) = sealed(&checked);
            assert_eq!(stored.session_id, session.session_id);
            assert_eq!(
                fs::read(generated.join("events.ndjson")).unwrap(),
                fs::read(checked.join("events.ndjson")).unwrap()
            );
        }
    }
}
