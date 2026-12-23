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
    make_dma_fixture(
        path,
        &[
            (120, MV_DMA_USE_ADD),
            (160, MV_DMA_USE_KICK),
            (220, MV_DMA_USE_COMPLETE),
        ],
        &[],
    );
}

fn make_dma_with_uses(path: &Path, uses: [u16; 4]) {
    let rows = [120, 160, 190, 220]
        .into_iter()
        .zip(uses)
        .collect::<Vec<_>>();
    make_dma_fixture(path, &rows, &[]);
}

fn make_dma_fixture(path: &Path, uses: &[(u64, u16)], counter_overrides: &[(usize, u64)]) {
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
    let mut rows = vec![
        queue(MV_DMA_QUEUE_CREATE, 1, 20, 128),
        operation(MV_DMA_OP_ALLOC, 6, 8192, 3, (260, 340), 0),
        operation(MV_DMA_OP_MAP, 4, 4096, 1, (450, 550), 0),
        operation(MV_DMA_OP_MAP, 5, 2048, 2, (620, 670), -1),
        // Wire releases never carry a mapping token.
        operation(MV_DMA_OP_UNMAP, 0, 4096, 1, (700, 700), 0),
        operation(MV_DMA_OP_FREE, 0, 8192, 3, (750, 750), 0),
        queue(MV_DMA_QUEUE_RETIRE, 1, 800, 128),
        queue(MV_DMA_QUEUE_CREATE, 2, 900, 128),
    ];
    rows.splice(
        1..1,
        uses.iter()
            .map(|&(time, site)| queue(MV_DMA_QUEUE_USE, 1, time, site)),
    );
    let mut counts = vec![0; DMA_NATIVE_COUNTERS];
    counts[DM_CNT_EMITTED] = rows.len() as u64;
    for &(counter, value) in counter_overrides {
        counts[counter] = value;
    }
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
    make_buffers_scoped(path, BUFFERS, 1);
}

fn make_buffers_scoped(path: &Path, profile: &str, duration: u64) -> usize {
    make_buffers_fixture(path, profile, duration, BuffersScenario::Base)
}

#[derive(Clone, Copy)]
enum BuffersScenario {
    Base,
    JoinWithheld,
    ReferenceActivity,
    ReferenceCooccurrence { mixed: bool },
    TurnoverIrrelevantTail,
    TurnoverEndpointTail,
}

fn make_buffers_fixture(
    path: &Path,
    profile: &str,
    duration: u64,
    scenario: BuffersScenario,
) -> usize {
    let base = 4_000 * MS;
    let existing = MV_BF_FLAG_PRE_EXISTING;
    let dynamic = MV_BF_FLAG_ATTACH_DYNAMIC;
    let mut rows = vec![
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
    if matches!(scenario, BuffersScenario::JoinWithheld) {
        // A retained birth without a terminal record is not a
        // measured lifetime, despite a successful allocation join.
        rows.pop();
        rows.extend([
            (MV_BF_FD_INSTALL, 3, 21, 0, 12, 710, 710),
            (MV_BF_IOCTL_ALLOC, 0, 0, 0, 12, 650, 780),
            (MV_BF_IOCTL_ALLOC, 0, 0, 0, 13, 800, 900),
        ]);
    }
    if matches!(scenario, BuffersScenario::ReferenceActivity) {
        // Fixture record order is authoritative for the ledger.
        rows.splice(
            8..8,
            [
                (MV_BF_GET, 1, 11, 0, 0, 320, 320),
                (MV_BF_PUT, 1, 11, 0, 0, 330, 330),
            ],
        );
        rows.extend([
            (MV_BF_EXPORT, 3, 21, 0, 0, 680, 685),
            (MV_BF_GET, 3, 21, 0, 0, 700, 700),
        ]);
    }
    if let BuffersScenario::ReferenceCooccurrence { mixed } = scenario {
        let first_tail = if mixed { MV_BF_PUT } else { MV_BF_GET };
        let second_head = if mixed { MV_BF_GET } else { MV_BF_PUT };
        rows.splice(
            7..8,
            [
                (MV_BF_GET, 1, 11, 0, 0, 310, 310),
                (first_tail, 1, 11, 0, 0, 320, 320),
            ],
        );
        rows.extend([
            (MV_BF_EXPORT, 3, 21, 0, 0, 680, 685),
            (second_head, 3, 21, 0, 0, 700, 700),
            (MV_BF_PUT, 3, 21, 0, 0, 710, 710),
        ]);
    }
    if matches!(
        scenario,
        BuffersScenario::TurnoverIrrelevantTail | BuffersScenario::TurnoverEndpointTail
    ) {
        // Both traces finish the stock early attachment and buffer.
        // A subsequent buffer is used repeatedly; the report-detail
        // cap (not the transport cap) falls inside those use rows.
        rows.push((MV_BF_EXPORT, 3, 21, 0, 0, 650, 655));
        rows.extend(std::iter::repeat_n(
            (MV_BF_MMAP, 3, 21, 0, 0, 720, 725),
            4096,
        ));
        let terminal = if matches!(scenario, BuffersScenario::TurnoverEndpointTail) {
            MV_BF_RELEASE
        } else {
            MV_BF_MMAP
        };
        rows.push((terminal, 3, 21, 0, 0, 940, 940));
    }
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
    let mut buffers = FixtureBuffers::new_relative(records, counters, scans);
    record(
        CollectorConfig {
            duration_s: duration,
            has_attempt: false,
            has_buffers: true,
            buffers_cell: "ordinary-linux".into(),
            buffers_profile: profile.into(),
            ..configuration(path, profile)
        },
        base,
        &mut ScriptKernel::new(),
        &mut FixtureDma::new(Vec::new(), vec![0; DMA_NATIVE_COUNTERS]),
        &mut buffers,
    );
    buffers.unconsumed_snapshot_count()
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
fn native_virtio_zero_retained_distinguishes_settled_and_unqualified_windows() {
    use crate::capture::dma::{DM_CNT_RING_DROPS, DM_CNT_UNLINKED_USE};
    use crate::capture::dma_ledger::{DM_FACT_QUEUE_USE_WINDOW, VirtioHookMix};
    use crate::model::exposure::VIRTIO_HOOK_MIX_SCOPE;

    let scratch = TestDir::create("memveil-virtio-zero-retained").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_VIRTIO_ZERO_RETAINED_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    for (name, uses, overrides, proved) in [
        ("settled", &[][..], &[][..], true),
        (
            "producer-unlinked",
            &[][..],
            &[(DM_CNT_UNLINKED_USE, 1)][..],
            false,
        ),
        (
            "transport-loss",
            &[][..],
            &[(DM_CNT_RING_DROPS, 1)][..],
            false,
        ),
        (
            "outside-window",
            &[(10_000, MV_DMA_USE_ADD)][..],
            &[][..],
            false,
        ),
    ] {
        let output = parent.join(name);
        make_dma_fixture(&output, uses, overrides);
        let (session, events) = sealed(&output);
        assert_eq!(session.exposure.sources.len(), 1);
        assert!(
            !events
                .iter()
                .any(|ev| ev.has_fact && ev.fact.kind == DM_FACT_QUEUE_USE_WINDOW)
        );
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|s| s.scope == VIRTIO_HOOK_MIX_SCOPE);
        if proved {
            let sample = sample.expect("settled source must preserve explicit retained zero");
            assert_eq!((sample.visited, sample.returned), (3, 0));
            assert_eq!(
                VirtioHookMix::from_sample(sample, &session.exposure.sources[0])
                    .unwrap()
                    .retained(),
                Some(0)
            );
        } else {
            assert!(sample.is_none(), "{name} must not report a proved zero");
        }
    }
}

#[test]
fn native_virtio_retained_extrema_do_not_encode_interior_hook_times() {
    use crate::capture::dma_ledger::{DM_FACT_QUEUE_USE_WINDOW, VirtioHookMix};
    use crate::model::exposure::VIRTIO_HOOK_MIX_SCOPE;

    let scratch = TestDir::create("memveil-virtio-retained-extrema").expect("scratch");
    let staging = std::env::var_os("MEMVEIL_VIRTIO_EXTREMA_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    let mut previous = None;
    for (name, times, expected) in [
        (
            "early-dense-start",
            [120, 121, 122, 160],
            (119 * MS, 159 * MS),
        ),
        (
            "early-dense-end",
            [120, 158, 159, 160],
            (119 * MS, 159 * MS),
        ),
        ("late-spread", [520, 521, 522, 720], (519 * MS, 719 * MS)),
    ] {
        let output = parent.join(name);
        let uses = times
            .into_iter()
            .zip([
                MV_DMA_USE_ADD,
                MV_DMA_USE_ADD,
                MV_DMA_USE_COMPLETE,
                MV_DMA_USE_KICK,
            ])
            .collect::<Vec<_>>();
        make_dma_fixture(&output, &uses, &[]);
        let (session, events) = sealed(&output);
        let source = &session.exposure.sources[0];
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|row| row.scope == VIRTIO_HOOK_MIX_SCOPE)
            .expect("committed retained split");
        assert_eq!(
            VirtioHookMix::from_sample(sample, source).unwrap().sites,
            [2, 1, 1, 0]
        );
        let window = events
            .iter()
            .find(|ev| ev.has_fact && ev.fact.kind == DM_FACT_QUEUE_USE_WINDOW)
            .expect("saved hook window");
        let open = source.window_start_ns;
        assert_eq!(
            (
                window.fact.observed_start - open,
                window.fact.observed_end - open
            ),
            expected
        );
        if name == "early-dense-end" {
            assert_eq!(previous.take(), Some(session.integrity.events_sha256));
        } else {
            previous = Some(session.integrity.events_sha256);
        }
    }
}

#[test]
fn native_virtio_positive_partial_source_channels() {
    use crate::capture::dma::DM_CNT_RING_DROPS;
    use crate::capture::dma_ledger::{DM_FACT_QUEUE_USE_WINDOW, VirtioHookMix};
    use crate::model::exposure::{DETAIL, TERMINAL, VIRTIO_HOOK_MIX_SCOPE};

    let scratch = TestDir::create("memveil-virtio-partial-quality").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_VIRTIO_PARTIAL_QUALITY_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    for (name, override_count, terminal) in [
        (
            "detail-only",
            (DM_CNT_RING_DROPS, 1),
            ("complete_for_scope", Some(0)),
        ),
        // Two use records and eight other native records actually drain.
        ("terminal-unproved", (DM_CNT_EMITTED, 11), ("partial", None)),
    ] {
        let output = parent.join(name);
        make_dma_fixture(
            &output,
            &[(120, MV_DMA_USE_ADD), (160, MV_DMA_USE_KICK)],
            &[override_count],
        );
        let (session, events) = sealed(&output);
        let source = &session.exposure.sources[0];
        assert_eq!(
            (
                source.status.as_str(),
                source.quality[DETAIL].status.as_str()
            ),
            ("partial", "partial")
        );
        assert_eq!(
            (
                source.quality[TERMINAL].status.as_str(),
                source.quality[TERMINAL].loss
            ),
            terminal
        );
        let sample = session
            .exposure
            .samples
            .iter()
            .find(|row| row.scope == VIRTIO_HOOK_MIX_SCOPE)
            .expect("qualified retained split");
        let mix = VirtioHookMix::from_sample(sample, source).expect("round-tripped split");
        assert_eq!(mix.sites, [1, 0, 1, 0]);
        let saved: Vec<_> = events
            .iter()
            .filter(|ev| ev.has_fact && ev.fact.kind == DM_FACT_QUEUE_USE_WINDOW)
            .collect();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].fact.length_bytes, Some(2));
    }
}

#[test]
fn native_virtio_hook_mix_discriminates_equal_retained_totals() {
    use crate::capture::dma_ledger::VirtioHookMix;
    use crate::model::exposure::VIRTIO_HOOK_MIX_SCOPE;
    use memveil_ebpf_common::MV_DMA_USE_NOTIFY;

    let scratch = TestDir::create("memveil-virtio-hook-mix").expect("scratch");
    let staging = std::env::var_os("MEMVEIL_VIRTIO_HOOK_MIX_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    let mut windows = Vec::new();
    let mut seals = Vec::new();
    for (name, sites, expected) in [
        (
            "add-heavy",
            [
                MV_DMA_USE_ADD,
                MV_DMA_USE_ADD,
                MV_DMA_USE_COMPLETE,
                MV_DMA_USE_KICK,
            ],
            [2, 1, 1, 0],
        ),
        (
            "notify-heavy",
            [
                MV_DMA_USE_ADD,
                MV_DMA_USE_KICK,
                MV_DMA_USE_NOTIFY,
                MV_DMA_USE_NOTIFY,
            ],
            [1, 0, 1, 2],
        ),
    ] {
        let output = parent.join(name);
        make_dma_with_uses(&output, sites);
        let (session, events) = sealed(&output);
        let mut rows = session
            .exposure
            .samples
            .iter()
            .filter(|row| row.scope == VIRTIO_HOOK_MIX_SCOPE);
        let sample = rows.next().expect("final committed hook mix");
        assert!(rows.next().is_none());
        assert_eq!((sample.visited, sample.returned), (7, 4));
        let mix = VirtioHookMix::from_sample(sample, &session.exposure.sources[0]).unwrap();
        assert_eq!(mix.sites, expected);
        assert_eq!(
            (mix.uncatalogued, mix.outside_window, mix.producer_unlinked),
            (0, 0, Some(0))
        );
        seals.push((
            session.integrity.events_sha256.clone(),
            session.commitment.sealed_sha256.clone(),
        ));
        windows.push(
            events
                .into_iter()
                .find(|ev| ev.has_fact && ev.fact.kind == "queue-use-window")
                .unwrap()
                .fact,
        );
    }
    assert_eq!(windows.len(), 2);
    assert_eq!(windows[0], windows[1]);
    assert_eq!(windows[0].length_bytes, Some(4));
    assert_eq!(seals[0].0, seals[1].0, "stored event streams are unchanged");
    assert_ne!(
        seals[0].1, seals[1].1,
        "typed mixes bind to canonical metadata"
    );
}

#[test]
fn page_coherent_dma_captures_page_and_alloc_without_unselected_records() {
    use crate::capture::dma::{DMA_PAGE_PROFILE, DMA_SOURCE_ID};
    use crate::model::exposure::{AGGREGATE, BASELINE, DETAIL};

    let scratch = TestDir::create("memveil-page-coherent").expect("scratch");
    let staging = std::env::var_os("MEMVEIL_PAGE_DMA_FIXTURE_STAGE").map(std::path::PathBuf::from);
    let base_path = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(base_path).expect("new staging directory");
    }
    for foreign in [false, true] {
        let output = base_path.join(if foreign {
            "unexpected-records"
        } else {
            "page-coherent"
        });
        let op = |kind, token, dir, when, details| Dma {
            kind,
            flags: 0,
            dir,
            seq: 0,
            entry_ns: when * MS,
            exit_ns: when * MS,
            token,
            idem: 4096,
            vdev_index: 0,
            queue_index: 0,
            num_or_nents: details,
            result: 0,
        };
        let mut rows = vec![
            op(MV_DMA_OP_MAP, 1, 1, 20, 0),
            op(MV_DMA_OP_ALLOC, 2, 3, 60, 0),
            op(MV_DMA_OP_UNMAP, 0, 1, 80, 0),
            op(MV_DMA_OP_FREE, 0, 3, 100, 0),
        ];
        if foreign {
            // An out-of-scope SG-shaped record and queue birth must
            // degrade the source, not create false observations.
            rows.push(op(MV_DMA_OP_MAP, 3, 1, 110, 4));
            rows.push(Dma {
                idem: 1,
                ..op(MV_DMA_QUEUE_CREATE, 4, 0, 120, 128)
            });
        }
        let mut counts = vec![0; DMA_NATIVE_COUNTERS];
        counts[DM_CNT_EMITTED] = rows.len() as u64;
        record(
            CollectorConfig {
                has_attempt: false,
                has_dma: true,
                dma_cell: "ordinary-linux".into(),
                dma_profile: DMA_PAGE_PROFILE.into(),
                ..configuration(&output, DMA_PAGE_PROFILE)
            },
            2_000 * MS,
            &mut ScriptKernel::new(),
            &mut FixtureDma::new_relative(rows, counts),
            &mut FixtureBuffers::new(Vec::new(), vec![0; BUFFERS_NATIVE_COUNTERS], Vec::new()),
        );
        let (session, events) = sealed(&output);
        let source = &session.exposure.sources[0];
        assert_eq!(source.source_id, DMA_SOURCE_ID);
        assert!(session.exposure.objects.is_empty());
        assert_eq!(source.profile_id, DMA_PAGE_PROFILE);
        assert!(
            !session
                .exposure
                .samples
                .iter()
                .any(|sample| sample.scope == crate::model::exposure::VIRTIO_HOOK_MIX_SCOPE)
        );
        assert_eq!(source.subject_id, "guest-driver-dma");
        assert_eq!(source.status, "partial");
        assert_eq!(
            source.reason,
            if foreign {
                "quarantined"
            } else {
                "channel-not-recorded"
            }
        );
        assert_eq!(source.quality[DETAIL].status, "partial");
        assert_eq!(source.quality[AGGREGATE].loss, None);
        assert_eq!(source.quality[BASELINE].status, "unavailable");
        assert!(
            session
                .evidence
                .iter()
                .any(|item| item.source == "dma-virtio-paths.observation_scope")
        );
        let facts: Vec<_> = events
            .iter()
            .filter(|ev| ev.kind == "exposure_fact")
            .collect();
        assert_eq!(facts.len(), 4);
        assert!(
            facts
                .iter()
                .all(|ev| ev.fact.source_id == DMA_SOURCE_ID && ev.fact.kind == "dma-operation")
        );
        assert!(
            facts
                .iter()
                .all(|ev| ev.fact.direction.ends_with("-unknown"))
        );
        assert!(!events.iter().any(|ev| ev.source_hook.contains("_sg_attrs")));
    }
}

#[test]
fn native_buffers_events_only_never_consumes_baseline_periodic_or_close_scans() {
    use crate::model::exposure::BASELINE;
    use crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE;

    let scratch = TestDir::create("memveil-buffers-events-only").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_EVENTS_ONLY_BUFFERS_FIXTURE_STAGE").map(std::path::PathBuf::from);
    let output = staging.unwrap_or_else(|| Path::new(scratch.as_str()).join("capture"));
    // Run across both periodic scan cutoffs using the scripted clock.
    assert_eq!(
        make_buffers_scoped(&output, BUFFERS_EVENTS_ONLY_PROFILE, 21),
        2
    );
    let (session, events) = sealed(&output);
    let source = &session.exposure.sources[0];
    assert_eq!(source.profile_id, BUFFERS_EVENTS_ONLY_PROFILE);
    assert_eq!(source.quality[BASELINE].status, "unavailable");
    assert_eq!(source.quality[BASELINE].loss, None);
    assert!(
        session
            .evidence
            .iter()
            .any(|entry| entry.source == "heap-dmabuf-objects.observation_scope")
    );
    let facts: Vec<_> = events
        .iter()
        .filter(|event| event.kind == "exposure_fact")
        .collect();
    for direction in [
        "born",
        "released",
        "alloc-confirmed",
        "use-observed",
        "edge-mapped",
        "ref-put-observed",
    ] {
        assert!(facts.iter().any(|event| event.fact.direction == direction));
    }
    assert!(
        facts
            .iter()
            .all(|event| event.fact.quality[BASELINE].status == "unavailable")
    );
    assert!(
        facts
            .iter()
            .all(|event| event.fact.kind != "buffer-scan-agreement")
    );
}

#[test]
fn native_buffer_reference_cooccurrence_distinguishes_equal_raw_totals() {
    use crate::analysis::{buffer_residency::reference_activity, engine::Analyzer};
    use crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE;

    let scratch = TestDir::create("memveil-buffers-reference-cooccurrence").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_BUFFERS_COOCCURRENCE_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    for (name, mixed, expected) in [
        ("mixed-by-generation", true, 2),
        ("separate-by-generation", false, 0),
    ] {
        let output = parent.join(name);
        assert_eq!(
            make_buffers_fixture(
                &output,
                BUFFERS_EVENTS_ONLY_PROFILE,
                1,
                BuffersScenario::ReferenceCooccurrence { mixed }
            ),
            2
        );
        let (session, events) = sealed(&output);
        let end = session.window_end_ns;
        let mut analysis = Analyzer::new(session);
        for event in &events {
            analysis.consume(event).unwrap();
        }
        let summary = reference_activity(&analysis.finish(end, false).unwrap()).unwrap();
        assert_eq!(
            (
                summary.qualified,
                summary.unqualified,
                summary.generations,
                summary.max_per_generation
            ),
            (4, 0, 2, Some(2))
        );
        assert!(summary.iterator_excluded);
        assert_eq!(summary.generations_with_both_roles, expected);
    }
}

#[test]
fn native_buffer_reference_activity_synthetic_sealed_two_generations() {
    use crate::analysis::{buffer_residency::reference_activity, engine::Analyzer};
    use crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE;

    let scratch = TestDir::create("memveil-buffers-reference-activity").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_BUFFERS_REFERENCE_FIXTURE_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    for (profile, remaining, label) in [
        (BUFFERS_EVENTS_ONLY_PROFILE, 2, "events-only"),
        (BUFFERS, 0, "with-inventory"),
    ] {
        let output = parent.join(label);
        assert_eq!(
            make_buffers_fixture(&output, profile, 1, BuffersScenario::ReferenceActivity),
            remaining
        );
        let (session, events) = sealed(&output);
        let end = session.window_end_ns;
        let mut analysis = Analyzer::new(session);
        for event in &events {
            analysis.consume(event).unwrap();
        }
        let report = analysis.finish(end, false).unwrap();
        let summary = reference_activity(&report).unwrap();
        assert_eq!(
            (
                summary.qualified,
                summary.unqualified,
                summary.generations,
                summary.max_per_generation
            ),
            (4, 0, 2, Some(3))
        );
        assert_eq!(
            summary.iterator_excluded,
            profile == BUFFERS_EVENTS_ONLY_PROFILE
        );
        if profile == BUFFERS_EVENTS_ONLY_PROFILE {
            let mut duplicate_scope = report.clone();
            let item = duplicate_scope
                .env
                .evidence
                .iter()
                .find(|item| item.source == "heap-dmabuf-objects.observation_scope")
                .unwrap()
                .clone();
            duplicate_scope.env.evidence.push(item);
            let ambiguous = reference_activity(&duplicate_scope).unwrap();
            assert_eq!(ambiguous.qualified, summary.qualified);
            assert!(!ambiguous.iterator_excluded);
        }
    }
}

#[test]
fn native_turnover_report_cap_separates_mmap_tail_from_endpoint_tail() {
    use crate::analysis::{buffer_residency::summarize, engine::Analyzer};
    use crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE;

    let scratch = TestDir::create("memveil-buffers-turnover-cap").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_TURNOVER_CAP_FIXTURE_STAGE").map(std::path::PathBuf::from);
    let parent = staging
        .as_deref()
        .unwrap_or_else(|| Path::new(scratch.as_str()));
    if staging.is_some() {
        fs::create_dir(parent).expect("new staging directory");
    }
    let mut prefix = None;
    for (name, scenario, expected) in [
        (
            "mmap-tail",
            BuffersScenario::TurnoverIrrelevantTail,
            Some((475_000_000, 490_000_000)),
        ),
        ("endpoint-tail", BuffersScenario::TurnoverEndpointTail, None),
    ] {
        let output = parent.join(name);
        assert_eq!(
            make_buffers_fixture(&output, BUFFERS_EVENTS_ONLY_PROFILE, 1, scenario),
            2
        );
        let (session, events) = sealed(&output);
        assert_eq!(session.exposure.sources[0].status, "available");
        let end = session.window_end_ns;
        let mut analyzer = Analyzer::new(session);
        for event in &events {
            analyzer.consume(event).unwrap();
        }
        let rep = analyzer.finish(end, false).unwrap();
        assert_eq!(rep.exposure_facts.len(), 4096);
        assert!(rep.exposure_facts_withheld > 0);
        if let Some((facts, withheld)) = &prefix {
            assert_eq!(facts, &rep.exposure_facts);
            assert_eq!(*withheld, rep.exposure_facts_withheld);
        } else {
            prefix = Some((rep.exposure_facts.clone(), rep.exposure_facts_withheld));
        }
        assert_eq!(summarize(&rep).unwrap().median_ns, expected, "{name}");
    }
}

#[test]
fn native_buffers_allocation_join_diagnostics_without_terminal_bound() {
    use crate::capture::buffer_ledger::{
        ALLOCATION_JOIN_EVIDENCE, AllocationJoinCounts, AllocationJoinReason,
    };
    use crate::platform::profiles::BUFFERS_EVENTS_ONLY_PROFILE;

    let scratch = TestDir::create("memveil-buffers-withheld").expect("scratch");
    let staging =
        std::env::var_os("MEMVEIL_BUFFERS_WITHHELD_FIXTURE_STAGE").map(std::path::PathBuf::from);
    let output = staging.unwrap_or_else(|| Path::new(scratch.as_str()).join("capture"));
    assert_eq!(
        make_buffers_fixture(
            &output,
            BUFFERS_EVENTS_ONLY_PROFILE,
            1,
            BuffersScenario::JoinWithheld
        ),
        2
    );
    let (session, events) = sealed(&output);
    let entry = session
        .evidence
        .iter()
        .find(|row| row.source == ALLOCATION_JOIN_EVIDENCE)
        .expect("committed retained join decisions");
    let counts = AllocationJoinCounts::parse(&entry.interpretation).unwrap();
    assert_eq!(counts.total(), 3);
    assert_eq!(counts.count(AllocationJoinReason::Confirmed), 1);
    assert_eq!(counts.count(AllocationJoinReason::NoFdCandidate), 1);
    assert_eq!(counts.count(AllocationJoinReason::NoExportCandidate), 1);
    assert!(
        events
            .iter()
            .any(|ev| ev.has_fact && ev.fact.direction == "born")
    );
    assert!(
        !events
            .iter()
            .any(|ev| ev.has_fact && ev.fact.direction == "released")
    );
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
            assert_eq!(uses.fact.length_bytes, Some(3));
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
                ("ref-put-observed", 1),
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
            let fresh_events = fs::read_to_string(generated.join("events.ndjson")).unwrap();
            let saved_events = fs::read_to_string(checked.join("events.ndjson")).unwrap();
            // The old sealed fixture exercises backward replay; only this
            // stricter label should differ in the fresh native capture.
            if name == BUFFERS {
                assert_eq!(
                    fresh_events.replace(
                        r#""direction":"ref-put-observed""#,
                        r#""direction":"importer-ref""#
                    ),
                    saved_events
                );
            } else {
                assert_eq!(fresh_events, saved_events);
            }
        }
    }
}
