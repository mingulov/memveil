// SPDX-License-Identifier: GPL-3.0-or-later
//! What the recorder writes for DMA and virtio queue records, with scripted
//! kernel sources: no real kernel source and no privilege.

use super::script::{
    ScriptClock, ScriptKernel, ScriptSignal, attempt_payload, batch_poll, cuts, snap_ok, stats_ok,
    timeout_poll, zeros,
};
use super::{Collector, CollectorConfig};
use crate::capture::dma::{DM_CNT_EMITTED, DMA_NATIVE_COUNTERS, FixtureDma};
use crate::capture::lifetimes::{FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS};
use crate::capture::live::LiveWriter;
use crate::capture::reader::{default_limits, read_capture};
use crate::model::event::Event;
use crate::model::exposure::FactNumbers;
use crate::model::session::{EvidenceItem, Session};
use crate::platform::test_support::TestDir;
use memveil_ebpf_common::{
    Dma, MV_DMA_OP_ALLOC, MV_DMA_OP_FREE, MV_DMA_OP_MAP, MV_DMA_OP_UNMAP, MV_DMA_QUEUE_CREATE,
    MV_DMA_QUEUE_RETIRE, MV_DMA_QUEUE_USE, MV_DMA_USE_ADD, MV_DMA_USE_COMPLETE, MV_DMA_USE_KICK,
};
use std::fs;
use std::path::Path;

const DMA: &str = "ordinary-dma-synthetic";
const MS: u64 = 1_000_000;

fn configuration(path: &Path) -> CollectorConfig {
    CollectorConfig {
        output: path.to_str().expect("fixture path").into(),
        duration_s: 1,
        evidence: vec![EvidenceItem {
            item_type: "provenance".into(),
            source: "synthetic.fixture".into(),
            interpretation: "Native fixture transports, scripted clock, no live kernel capture"
                .into(),
        }],
        ..CollectorConfig::default()
    }
}

fn record(cfg: CollectorConfig, base: u64, kernel: &mut ScriptKernel, dma: &mut FixtureDma) {
    let mut collector = Collector::new(cfg);
    collector.synthetic_fixture = true;
    let mut clock = ScriptClock::new();
    clock.add(base);
    let result = collector.run_with(
        kernel,
        &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
        dma,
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
        kernel.add_stats(stats_ok(0, 0, 0));
    }
    // Drain, confirmation, channel-0 final, and quiescence re-read.
    for _ in 0..6 {
        kernel.add_stats(stats_ok(1, 1, 0));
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
        thread: 0,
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
        thread: 0,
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
            dma_cell: "none".into(),
            ..configuration(path)
        },
        base,
        &mut kernel,
        &mut FixtureDma::new_relative(rows, counts),
    );
}

fn sealed(path: &Path) -> (Session, Vec<Event>) {
    let mut capture = read_capture(
        path.to_str().expect("fixture path"),
        false,
        default_limits(),
    )
    .expect("read sealed fixture");
    assert!(capture.session.synthetic && capture.session.finalized());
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
    assert!(capture.integrity_verified);
    (std::mem::take(&mut capture.session), events)
}

#[test]
fn queue_events_without_a_place_are_named() {
    use crate::capture::dma::DM_CNT_UNLINKED_USE;
    use crate::capture::dma_ledger::DM_FACT_QUEUE_USE_WINDOW;

    let scratch = TestDir::create("memveil-virtio-no-place").expect("scratch");
    let parent = Path::new(scratch.as_str());
    for (name, uses, overrides, named) in [
        ("settled", &[][..], &[][..], None),
        (
            "no-known-queue",
            &[][..],
            &[(DM_CNT_UNLINKED_USE, 1)][..],
            Some("uses_of_no_known_queue=1"),
        ),
        (
            "outside-window",
            &[(10_000, MV_DMA_USE_ADD)][..],
            &[][..],
            Some("dropped_out_of_window=1"),
        ),
    ] {
        let output = parent.join(name);
        make_dma_fixture(&output, uses, overrides);
        let (session, events) = sealed(&output);
        let window = |ev: &Event| ev.has_fact && ev.fact.kind == DM_FACT_QUEUE_USE_WINDOW;
        assert!(!events.iter().any(window));
        assert!(session.exposure.samples.is_empty());
        let texts = session.evidence.iter();
        let texts: Vec<&str> = texts
            .filter(|item| item.source == "dma-paths")
            .map(|item| item.interpretation.as_str())
            .filter(|text| text.contains("queue") || text.contains("window"))
            .collect();
        assert_eq!(texts, Vec::from_iter(named), "{name}");
    }
}

#[test]
fn native_virtio_retained_extrema_do_not_encode_interior_hook_times() {
    use crate::capture::dma_ledger::DM_FACT_QUEUE_USE_WINDOW;

    let scratch = TestDir::create("memveil-virtio-retained-extrema").expect("scratch");
    let parent = Path::new(scratch.as_str());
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
        let window = events
            .iter()
            .find(|ev| ev.has_fact && ev.fact.kind == DM_FACT_QUEUE_USE_WINDOW)
            .expect("saved hook window");
        let open = source.window_start_ns;
        assert_eq!(
            (
                window.fact.observed_start.unwrap() - open,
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
    use crate::capture::dma_ledger::DM_FACT_QUEUE_USE_WINDOW;
    use crate::model::exposure::{DETAIL, TERMINAL};

    let scratch = TestDir::create("memveil-virtio-partial-quality").expect("scratch");
    let parent = Path::new(scratch.as_str());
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
        let saved: Vec<_> = events
            .iter()
            .filter(|ev| ev.has_fact && ev.fact.kind == DM_FACT_QUEUE_USE_WINDOW)
            .collect();
        assert_eq!(saved.len(), 1);
        assert_eq!(saved[0].fact.numbers, FactNumbers::Uses(2));
    }
}

#[test]
fn page_maps_and_allocations_record_without_queues_and_lists() {
    use crate::capture::dma::DMA_SOURCE_ID;
    use crate::model::exposure::{AGGREGATE, BASELINE, DETAIL};
    use crate::platform::hooks::{DMA_LISTS, DMA_QUEUES};

    let scratch = TestDir::create("memveil-page-coherent").expect("scratch");
    let base_path = Path::new(scratch.as_str());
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
            thread: 0,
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
                dma_cell: "none".into(),
                ..configuration(&output)
            },
            2_000 * MS,
            &mut ScriptKernel::new(),
            &mut FixtureDma::new_relative(rows, counts).without(&[&DMA_QUEUES, &DMA_LISTS]),
        );
        let (session, events) = sealed(&output);
        let source = &session.exposure.sources[0];
        assert_eq!(source.source_id, DMA_SOURCE_ID);
        assert!(session.exposure.objects.is_empty());
        assert!(session.exposure.samples.is_empty());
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
        let named = session.evidence.iter();
        let named: Vec<&str> = named
            .filter(|item| item.source == "hooks.not_counted")
            .map(|item| item.interpretation.as_str())
            .collect();
        assert_eq!(
            named,
            [
                "dma-paths: virtio queues are not counted: why",
                "dma-paths: scatter-gather maps are not counted: why",
            ]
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
fn the_dma_fixture_is_what_the_recorder_writes() {
    let scratch = TestDir::create("memveil-dma-fixture").expect("scratch");
    let target = Path::new(scratch.as_str());
    let name = DMA;
    let generated = target.join(name);
    make_dma(&generated);
    let (session, events) = sealed(&generated);
    assert_eq!(session.exposure.sources.len(), 1);
    assert_eq!(session.exposure.sources[0].status, "available");
    let count = |direction| {
        events
            .iter()
            .filter(|event| event.kind == "exposure_fact" && event.fact.direction == direction)
            .count()
    };
    let attempts: Vec<_> = events
        .iter()
        .filter(|e| e.kind == "bounce_attempt")
        .collect();
    assert_eq!(attempts.len(), 1);
    let uses = events
        .iter()
        .find(|e| e.kind == "exposure_fact" && e.fact.kind == "queue-use-window")
        .expect("one active generation");
    assert_eq!(uses.fact.numbers, FactNumbers::Uses(3));
    let expected = [
        ("map-to-device-bounced", 1),
        ("map-from-device-direct", 1),
        ("alloc-none-direct", 1),
        ("unmap-to-device-unknown", 1),
        ("free-none-unknown", 1),
        ("create", 2),
        ("uses-unknown", 1),
        ("retire", 1),
    ];
    for (direction, expected_count) in expected {
        assert_eq!(count(direction), expected_count, "wrong {direction} count");
    }
    // The fixture that other tests read is what this recorder writes.
    let checked = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name);
    if std::env::var_os("MEMVEIL_WRITE_SYNTHETIC_ORDINARY_FIXTURES").is_some() {
        for file in ["events.ndjson", "session.json"] {
            fs::copy(generated.join(file), checked.join(file)).unwrap();
        }
    }
    let (stored, _) = sealed(&checked);
    assert_eq!(stored.session_id, session.session_id);
    let fresh_events = fs::read_to_string(generated.join("events.ndjson")).unwrap();
    let saved_events = fs::read_to_string(checked.join("events.ndjson")).unwrap();
    assert_eq!(fresh_events, saved_events);
}

/// Every pair of these sources, beside the attempts, writes one recording that
/// reads back with a coverage row for each.
#[test]
fn any_two_sources_record_together() {
    let scratch = TestDir::create("memveil-pairs").expect("scratch");
    type Pick = fn(&mut CollectorConfig);
    let sources: [(&str, Pick); 4] = [
        ("mapping-inventory", |cfg| {
            cfg.mapping_cell = "sev-snp".into()
        }),
        ("exposure-context", |cfg| {
            cfg.context_cell = "sev-snp".into()
        }),
        ("object-lifetimes", |cfg| {
            cfg.has_lifetimes = true;
            cfg.lifetimes_cell = "sev-snp".into();
        }),
        ("dma-paths", |cfg| {
            cfg.has_dma = true;
            cfg.dma_cell = "sev-snp".into();
        }),
    ];
    for (i, (first, pick)) in sources.iter().enumerate() {
        for (j, (second, also)) in sources.iter().enumerate().skip(i + 1) {
            let output = Path::new(scratch.as_str()).join(format!("{i}-{j}"));
            let mut cfg = configuration(&output);
            // No facts of this machine.
            cfg.mapping_root = scratch.as_str().into();
            cfg.context_root = scratch.as_str().into();
            cfg.has_ring_bytes = true;
            cfg.ring_bytes = 8 * 1024 * 1024;
            let mut kernel = ScriptKernel::new();
            kernel.add_poll(timeout_poll(), 5_000);
            zeros(&mut kernel, 50, 50);
            cfg.guest.tech = crate::model::guest::GuestType::SevSnp;
            pick(&mut cfg);
            also(&mut cfg);
            record(
                cfg,
                2_000 * MS,
                &mut kernel,
                &mut FixtureDma::new(Vec::new(), vec![0; DMA_NATIVE_COUNTERS]),
            );
            let (session, _) = sealed(&output);
            let rows = session.exposure.sources.iter();
            let mut rows: Vec<&str> = rows.map(|row| row.source_id.as_str()).collect();
            rows.sort_unstable();
            let mut want = [*first, *second];
            want.sort_unstable();
            assert_eq!(rows, want, "{i} {j}");
        }
    }
}
