// SPDX-License-Identifier: GPL-3.0-or-later
//! Which recordings are complete. The sessions have the rows of real ones.

use super::{lines, recorded};
use crate::analysis::engine::Analyzer;
use crate::model::callers::{BounceCaller, BounceCallers};
use crate::model::event::Event;
use crate::model::exposure::{AGGREGATE, BaselineSample, ChannelQuality, CoverageSource, DETAIL};
use crate::model::report::{Report, verdict_for_session};
use crate::model::sample::{LeftOut, Sample};
use crate::model::session::{EvidenceItem, NOT_COUNTED, RecordedSource, Session, not_counted};
use crate::model::sharing::Sharing;

const EVENTS: [&str; 3] = ["attempt-trace", "mapping-lifecycle", "copy-actual"];
const SHARED: [&str; 4] = [
    "census",
    "object-lifetimes",
    "mapping-inventory",
    "exposure-context",
];

fn row(source: &str, status: &str, reason: &str) -> CoverageSource {
    CoverageSource {
        source_id: source.to_string(),
        status: status.to_string(),
        reason: reason.to_string(),
        quality: std::array::from_fn(|_| ChannelQuality {
            status: "partial".to_string(),
            loss: None,
        }),
        ..CoverageSource::example()
    }
}

fn note(source: &str, text: &str) -> EvidenceItem {
    EvidenceItem {
        item_type: "provenance".to_string(),
        source: source.to_string(),
        interpretation: text.to_string(),
    }
}

fn sample(source: &str, counts: &[(&str, u64)]) -> BaselineSample {
    BaselineSample {
        source_id: source.to_string(),
        counts: counts.iter().map(|(k, n)| (k.to_string(), *n)).collect(),
        bounded: false,
        ..BaselineSample::example()
    }
}

/// A recording of these sources that ran to its end and lost nothing.
fn healthy(sources: &[&str]) -> Session {
    let mut out = Session {
        end_reason: "duration".to_string(),
        window_end_ns: 1_000_000_000,
        ..Session::default()
    };
    let events = sources.iter().any(|name| EVENTS.contains(name));
    let mut add = |name: &str, requested| {
        out.sources.push(RecordedSource {
            name: name.to_string(),
            requested,
            ran: true,
        });
    };
    if events && !sources.contains(&EVENTS[0]) {
        add(EVENTS[0], false);
    }
    for name in sources {
        add(name, true);
    }
    // Without a source of events the recorder proves nothing about them.
    (out.q_detail.status, out.q_terminal.status) = ("partial".into(), "partial".into());
    out.stop.outcome = "partial".to_string();
    if events {
        out.q_detail.status = "complete_for_scope".to_string();
        out.q_detail.has_loss_count = true;
        out.q_terminal.status = "complete_for_scope".to_string();
        out.stop.outcome = "complete".to_string();
    }
    let zeros = |of: &str, names: &[&str]| -> Vec<EvidenceItem> {
        let each = names.iter();
        each.map(|name| note(&format!("{of}.{name}"), "0"))
            .collect()
    };
    for name in sources {
        let rows = &mut out.exposure.sources;
        match *name {
            "mapping-lifecycle" => out.evidence.extend(zeros(
                name,
                &[
                    "mv_map_result_misses",
                    "mv_map_enter_misses",
                    "mv_map_outer_misses",
                    "mv_unmap_misses",
                    "mv_release_misses",
                    "deferred",
                    "recovered",
                    "without_id",
                ],
            )),
            "copy-actual" => out.evidence.extend(zeros(
                name,
                &[
                    "mv_bounce_misses",
                    "mv_sync_device_misses",
                    "mv_sync_cpu_misses",
                    "deferred",
                    "recovered",
                ],
            )),
            "bounce-callers" => {
                out.bounce_callers = Some(BounceCallers {
                    missed_calls: Some(0),
                    rows: Vec::new(),
                });
            }
            "writeback-delay" => {
                rows.push(row(name, "available", "none"));
                out.exposure.samples.push(sample(
                    name,
                    &[
                        ("encrypted-writes", 1),
                        ("writes-past-table", 0),
                        ("writes-not-counted", 0),
                    ],
                ));
            }
            "census" => rows.extend([
                row("census.sharing", "partial", "no-safe-source"),
                row("census.direct-map", "available", "none"),
                row("census.direct-map", "available", "none"),
            ]),
            "exposure-context" => {
                rows.push(row(name, "partial", "no-safe-source"));
                rows.last_mut().expect("a row").quality[DETAIL].loss = Some(0);
                // Each look comes a little late, so a second had none.
                let read = [
                    ("swap-empty-ticks", 4),
                    ("usable-facts", 12),
                    ("gap-swap-0-from", 7),
                    ("gap-swap-0-to", 9),
                ];
                let mut read = sample(name, &read);
                read.sample_id = "context-resample-count".to_string();
                read.quality[AGGREGATE].loss = Some(0);
                rows.last_mut().expect("a row").quality[AGGREGATE].loss = Some(0);
                let disks = [
                    ("block-plain", 3),
                    ("block-tables-unread", 0),
                    ("block-changed", 1),
                ];
                let mut disks = sample(name, &disks);
                disks.sample_id = "block-stack-count".to_string();
                let mut network = sample(name, &[("network-devices", 1)]);
                network.sample_id = "network-bytes".to_string();
                out.exposure.samples.extend([read, disks, network]);
            }
            "mapping-inventory" => {
                rows.push(row(name, "available", "none"));
                out.exposure
                    .samples
                    .push(sample(name, &[("mmio-entries", 0)]));
            }
            "dma-paths" => {
                rows.push(row(name, "partial", "channel-not-recorded"));
                let totals =
                    "results=5 open_calls=0 emitted=9 unread=0 ring_drops=0 not_retained=0";
                out.evidence.push(note("dma-paths.totals", totals));
                let left = "dma_map_resource";
                out.evidence.push(note("dma-paths.not-recorded", left));
            }
            "object-lifetimes" => {
                rows.push(row(name, "available", "none"));
                out.exposure.sharing = Some(Sharing {
                    complete: true,
                    reason: "complete".to_string(),
                    ranges: Vec::new(),
                    shared_pages: 0,
                    returned_pages: 0,
                    returned_unseen_pages: 0,
                    failed_unseen_pages: 0,
                    returned_before: Vec::new(),
                    crosscheck: "agrees".to_string(),
                    crosscheck_reason: "compared".to_string(),
                    crosscheck_pages: Some(0),
                });
            }
            name if EVENTS.contains(&name) => {}
            name => rows.push(row(name, "available", "none")),
        }
    }
    out.has_exposure = !out.exposure.sources.is_empty();
    out
}

fn report(session: &Session) -> Report {
    let mut analyzer = Analyzer::new(session.clone());
    let event = Event {
        kind: "session_end".to_string(),
        ..Event::default()
    };
    analyzer.consume(&event).expect("consumes");
    analyzer
        .finish(session.window_end_ns, false)
        .expect("finishes")
}

/// The reasons, after the check that the recorder and the report agree.
fn missing(session: &Session) -> Vec<String> {
    let (record, report) = (verdict_for_session(session, 0), report(session));
    assert_eq!(record.name, report.verdict.name, "{:?}", report.shortfalls);
    let why = recorded(session);
    assert_eq!(why, lines(&report.shortfalls));
    assert_eq!(record.name == "complete", why.is_empty(), "{why:?}");
    let known = |line: &String| line.strip_prefix("not complete: ").expect("a line").into();
    why.iter().map(known).collect()
}

const EACH: [&[&str]; 14] = [
    &["attempt-trace"],
    &["mapping-lifecycle"],
    &["mapping-lifecycle", "copy-actual"],
    &["attempt-trace", "bounce-callers"],
    &["bounce-callers"],
    // What `io` means.
    &[
        "attempt-trace",
        "mapping-lifecycle",
        "copy-actual",
        "bounce-callers",
    ],
    &["census"],
    &["dma-paths"],
    &["mapping-inventory"],
    &["exposure-context"],
    &["object-lifetimes"],
    &["writeback-delay"],
    &SHARED,
    &["attempt-trace", "census", "dma-paths"],
];

#[test]
fn a_healthy_recording_of_each_source_is_complete() {
    for sources in EACH {
        assert_eq!(missing(&healthy(sources)), [""; 0], "{sources:?}");
    }
}

#[test]
fn only_the_names_of_returns_can_be_missing_in_a_complete_recording() {
    use crate::platform::hooks::{LIFETIMES_CALLERS, LIFETIMES_RETURNERS, Part};
    let with = |part: &Part| {
        let mut session = healthy(&SHARED);
        let line = not_counted("object-lifetimes", part.name, "refused");
        session.evidence.push(note(NOT_COUNTED, &line));
        missing(&session)
    };
    assert_eq!(with(&LIFETIMES_RETURNERS), [""; 0]);
    let why = "object-lifetimes: callers are not counted: refused";
    assert_eq!(with(&LIFETIMES_CALLERS), [why]);
}

#[test]
fn what_is_written_at_the_end_did_not_fail_to_fit_in_a_checkpoint() {
    let mut session = healthy(&["object-lifetimes"]);
    let list = note("exposure.objects_left_out", "written at the end");
    session.evidence.push(list);
    session.end_reason = "in_progress".to_string();
    let why = ["the recording: it was cut off, and this is its last checkpoint"];
    assert_eq!(missing(&session), why);
}

#[test]
fn a_recording_that_did_not_run_to_its_end_is_not_complete() {
    for sources in EACH {
        for (reason, why) in [
            ("cut_off", "it was cut off, and this is its last checkpoint"),
            (
                "in_progress",
                "it was cut off, and this is its last checkpoint",
            ),
            ("error", "an error ended it early"),
            ("size_limit", "the size limit ended it early"),
        ] {
            let mut session = healthy(sources);
            session.end_reason = reason.to_string();
            let line = format!("the recording: {why}");
            assert!(missing(&session).contains(&line), "{sources:?} {reason}");
        }
        let mut stopped = healthy(sources);
        stopped.end_reason = "signal".to_string();
        assert_eq!(missing(&stopped), [""; 0], "{sources:?}");
        // One source was left out.
        let mut left = healthy(sources);
        let last = left.sources.last_mut().expect("a source");
        last.ran = false;
        let line = format!("{}: it was not recorded", last.name);
        assert!(missing(&left).contains(&line), "{sources:?}");
    }
}

/// The one reason of a recording of `source` after `change`.
fn after(source: &str, change: impl Fn(&mut Session)) -> String {
    let mut session = healthy(&[source]);
    change(&mut session);
    let why = missing(&session);
    let [why] = why.as_slice() else {
        panic!("{source}: {why:?}");
    };
    why.split_once(": ").expect("a source").1.to_string()
}

#[test]
fn lost_events_name_their_source() {
    let lost = |session: &mut Session| {
        session.q_detail.status = "partial".to_string();
        session.q_detail.loss_count = 5;
    };
    let unknown = |session: &mut Session| {
        session.q_detail.status = "partial".to_string();
        session.q_detail.has_loss_count = false;
    };
    assert_eq!(after("attempt-trace", lost), "5 records were lost");
    let mut session = healthy(&["attempt-trace"]);
    lost(&mut session);
    let verdict = verdict_for_session(&session, 95);
    assert_eq!(
        (verdict.name.as_str(), verdict.loss_ratio_bps),
        ("partial_known_loss", 500)
    );
    let why = "it is not known how many records were lost";
    assert_eq!(after("attempt-trace", unknown), why);
    assert_eq!(
        after("mapping-lifecycle", |session| {
            lost(session);
            session.evidence[0].interpretation = "5".to_string();
        }),
        "the probes missed 5 map calls"
    );
    // The mapping has a record, but no name: its end is not known.
    let why = after("mapping-lifecycle", |session| {
        session.evidence[7].interpretation = "3".to_string();
    });
    assert!(why.starts_with("3 mappings found no room"), "{why}");
    let mut session = healthy(&["mapping-lifecycle", "copy-actual"]);
    lost(&mut session);
    session.evidence[8].interpretation = "5".to_string();
    let why = ["copy-actual: the probes missed 5 copy calls"];
    assert_eq!(missing(&session), why);
    let why = after("attempt-trace", |session| {
        session.stop.outcome = "partial".to_string();
        session.q_terminal.status = "partial".to_string();
    });
    assert!(why.starts_with("it is not proven"), "{why}");
    let copy = "attempt-trace: the compiler made a copy of a function";
    let why = after("attempt-trace", |session| {
        session.evidence.push(note("hooks.second_copy", copy));
    });
    assert!(why.contains("no probe sees"), "{why}");
}

#[test]
fn a_sample_is_complete_when_all_it_left_out_was_counted() {
    let sampled = |left_out| {
        let mut session = healthy(&["mapping-lifecycle", "copy-actual"]);
        session.sample = Some(Sample {
            one_of: 10,
            left_out,
        });
        missing(&session)
    };
    let nothing: [String; 0] = [];
    assert_eq!(sampled(Some(LeftOut::default())), nothing);
    let left = LeftOut {
        copies_of_unknown_length: 3,
        ..LeftOut::default()
    };
    let why = ["copy-actual: the length of 3 copies is not known"];
    assert_eq!(sampled(Some(left)), why);
    let why = "the calls left out were not counted";
    let both = ["mapping-lifecycle", "copy-actual"].map(|name| format!("{name}: {why}"));
    assert_eq!(sampled(None), both);
}

#[test]
fn copies_without_mappings_say_what_is_missing() {
    let why = after("copy-actual", |session| {
        session.q_detail.status = "partial".to_string();
        session.q_detail.has_loss_count = false;
        session.q_detail.reason =
            "detail loss 0; copy liveness unverified: lifecycle not captured".to_string();
    });
    assert!(why.starts_with("without mapping-lifecycle"), "{why}");
}

#[test]
fn a_filter_that_matched_nothing_is_not_complete() {
    for source in ["attempt-trace", "bounce-callers"] {
        let why = after(source, |session| session.has_filter_device = true);
        assert_eq!(
            why,
            "no device matched the filter, so no attempt was counted"
        );
    }
    let mut session = healthy(&["attempt-trace"]);
    (session.has_filter_device, session.filter_matched) = (true, true);
    assert_eq!(missing(&session), [""; 0]);
}

#[test]
fn each_other_source_has_its_own_losses() {
    let set = |at: usize, status: &'static str, reason: &'static str| {
        move |session: &mut Session| {
            let row = &mut session.exposure.sources[at];
            (row.status, row.reason) = (status.to_string(), reason.to_string());
        }
    };
    let calls = |missed_calls| {
        move |session: &mut Session| {
            session
                .bounce_callers
                .as_mut()
                .expect("a table")
                .missed_calls = missed_calls;
        }
    };
    let written = |key: &'static str, n: Option<u64>| {
        move |session: &mut Session| {
            let counts = &mut session.exposure.samples[0].counts;
            counts.retain(|(name, _)| name != key);
            counts.extend(n.map(|n| (key.to_string(), n)));
        }
    };
    let says = |source: &'static str, text: &'static str| {
        move |session: &mut Session| session.evidence.push(note(source, text))
    };
    let totals = |text: &'static str| {
        move |session: &mut Session| session.evidence[0].interpretation = text.to_string()
    };
    // The settings, the disks and the network devices, in this order.
    let context = |at: usize, key: &'static str, n: u64| {
        move |session: &mut Session| {
            let counts = &mut session.exposure.samples[at].counts;
            counts.retain(|(name, _)| name != key);
            counts.push((key.to_string(), n));
        }
    };
    let without = |at: usize| {
        move |session: &mut Session| {
            session.exposure.samples.remove(at);
        }
    };
    type Change = Box<dyn Fn(&mut Session)>;
    let cases: Vec<(&str, Change, &str)> = vec![
        (
            "census",
            Box::new(set(0, "partial", "access-denied")),
            "the kernel does not let",
        ),
        (
            "census",
            Box::new(set(0, "partial", "quarantined")),
            "a counter of the I/O",
        ),
        (
            "census",
            Box::new(set(0, "unavailable", "no-safe-source")),
            "this kernel does not",
        ),
        (
            "census",
            Box::new(set(2, "partial", "quarantined")),
            "a sweep of the page tables did",
        ),
        (
            "census",
            Box::new(set(1, "partial", "no-safe-source")),
            "this kernel does not",
        ),
        (
            "census",
            Box::new(|s: &mut Session| s.exposure.sources.truncate(2)),
            "a sweep of the page tables is missing",
        ),
        (
            "mapping-inventory",
            Box::new(set(0, "partial", "access-denied")),
            "the kernel refused",
        ),
        (
            "mapping-inventory",
            Box::new(set(0, "partial", "quarantined")),
            "a list could not",
        ),
        (
            "mapping-inventory",
            Box::new(set(0, "unavailable", "no-safe-source")),
            "this kernel",
        ),
        (
            "exposure-context",
            Box::new(set(0, "partial", "quarantined")),
            "some records were",
        ),
        (
            "exposure-context",
            Box::new(|s: &mut Session| s.exposure.sources[0].quality[DETAIL].loss = Some(2)),
            "some records were lost",
        ),
        (
            "exposure-context",
            Box::new(|s: &mut Session| s.exposure.samples[0].bounded = true),
            "its table was full",
        ),
        (
            "exposure-context",
            Box::new(|s: &mut Session| {
                let gap = [("gap-dump-1-from", 3), ("gap-dump-1-to", 6)];
                let gap = gap.map(|(key, n)| (key.to_string(), n));
                s.exposure.samples[0].counts.extend(gap);
            }),
            "for more than two seconds",
        ),
        (
            "exposure-context",
            Box::new(context(0, "denied-facts", 1)),
            "the kernel refused to show a setting",
        ),
        (
            "exposure-context",
            Box::new(context(0, "missing-swap-ticks", 1)),
            "it is not known how much went to swap",
        ),
        (
            "exposure-context",
            Box::new(without(0)),
            "the settings of the kernel were not read",
        ),
        (
            "exposure-context",
            Box::new(context(1, "block-tables-unread", 1)),
            "a list of disks could not",
        ),
        (
            "exposure-context",
            Box::new(context(1, "block-not-listed", 1)),
            "a list of disks could not",
        ),
        (
            "exposure-context",
            Box::new(context(1, "block-cipher-unread", 1)),
            "the cipher of a disk",
        ),
        (
            "exposure-context",
            Box::new(context(1, "block-unknown", 1)),
            "it is not known what is below",
        ),
        (
            "exposure-context",
            Box::new(without(1)),
            "the disks were not read",
        ),
        (
            "exposure-context",
            Box::new(context(2, "network-devices-not-compared", 1)),
            "a network device came",
        ),
        (
            "exposure-context",
            Box::new(context(2, "network-devices-started-again", 1)),
            "the counters of a network device",
        ),
        (
            "exposure-context",
            Box::new(without(2)),
            "the network devices were not read",
        ),
        (
            "mapping-inventory",
            Box::new(|s: &mut Session| {
                let row = &mut s.exposure.sources[0];
                (row.status, row.reason) = ("partial".into(), "no-safe-source".into());
                s.exposure.samples[0].counts.clear();
            }),
            "the list of device memory",
        ),
        (
            "dma-paths",
            Box::new(totals("results=5 emitted=9 ring_drops=3 not_retained=0")),
            "3 DMA records were lost",
        ),
        (
            "dma-paths",
            Box::new(totals("results=5 emitted=9 ring_drops=0 not_retained=7")),
            "sample: 65536 of 65543",
        ),
        (
            "dma-paths",
            Box::new(totals(
                "results=5 open_calls=1 emitted=9 ring_drops=0 not_retained=0",
            )),
            "1 DMA calls have no result",
        ),
        (
            "dma-paths",
            Box::new(set(0, "partial", "quarantined")),
            "some records were lost",
        ),
        (
            "dma-paths",
            Box::new(says("dma-paths", "queue_events_past_limit=2")),
            "its table of queues",
        ),
        (
            "dma-paths",
            Box::new(says(
                "hooks.not_counted",
                "dma-paths: scatter-gather maps are not counted: refused",
            )),
            "scatter-gather maps are not counted",
        ),
        (
            "object-lifetimes",
            Box::new(set(0, "partial", "quarantined")),
            "some records were",
        ),
        (
            "object-lifetimes",
            Box::new(|s: &mut Session| {
                let sharing = s.exposure.sharing.as_mut().expect("a section");
                (sharing.complete, sharing.reason) = (false, "table-full".to_string());
            }),
            "more ranges or calls than",
        ),
        (
            "object-lifetimes",
            Box::new(says("exposure.objects_left_out", "too large")),
            "the list of shared objects",
        ),
        (
            "writeback-delay",
            Box::new(written("writes-not-counted", Some(4))),
            "4 writes were not counted",
        ),
        (
            "writeback-delay",
            Box::new(written("writes-not-counted", None)),
            "this kernel does not say how many",
        ),
        (
            "writeback-delay",
            Box::new(written("writes-past-table", Some(2))),
            "its table of disks was full",
        ),
        (
            "bounce-callers",
            Box::new(calls(Some(4))),
            "4 calls were not counted",
        ),
        (
            "bounce-callers",
            Box::new(calls(None)),
            "this kernel does not say how many",
        ),
        (
            "bounce-callers",
            Box::new(|s: &mut Session| {
                let table = s.bounce_callers.as_mut().expect("a table");
                table.rows.push(BounceCaller {
                    device_id: None,
                    function: "unknown".to_string(),
                    module: None,
                    reason: "stack-not-kept".to_string(),
                    attempts: 2,
                    bytes: 64,
                });
            }),
            "its table was full",
        ),
    ];
    for (source, change, want) in cases {
        let why = after(source, change);
        assert!(why.starts_with(want), "{source}: {why}");
    }
}

#[test]
fn a_part_that_has_no_number_without_its_hooks_is_no_loss() {
    for text in [
        "dma-paths: virtio queues are not counted: no such function",
        "dma-paths: new virtio queues are not counted: too many arguments",
        "object-lifetimes: refused requests for a buffer in the I/O bounce pool are not counted: why",
    ] {
        let source = text.split_once(':').expect("a source").0;
        let mut session = healthy(&[source]);
        session.evidence.push(note("hooks.not_counted", text));
        assert_eq!(missing(&session), [""; 0], "{text}");
    }
}

#[test]
fn the_loss_of_one_source_spoils_the_verdict_of_a_whole_recording() {
    let mut session = healthy(&["attempt-trace", "census", "dma-paths"]);
    session.exposure.sources[2].status = "partial".to_string();
    session.exposure.sources[2].reason = "quarantined".to_string();
    let verdict = verdict_for_session(&session, 10);
    assert_eq!(verdict.name, "partial_unknown_loss");
    assert!(!verdict.ratio_known());
    let why = ["census: a sweep of the page tables did not finish"];
    assert_eq!(missing(&session), why);
}

#[test]
fn at_most_five_lines_say_why() {
    let mut session = healthy(&SHARED);
    session.exposure.sources.clear();
    session.sources.push(RecordedSource {
        name: "dma-paths".to_string(),
        requested: true,
        ran: false,
    });
    assert_eq!(recorded(&session).len(), 5);
    session.end_reason = "error".to_string();
    let why = recorded(&session);
    assert_eq!(
        (why.len(), why[4].as_str()),
        (5, "not complete: and 2 more")
    );
}
