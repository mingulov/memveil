// SPDX-License-Identifier: GPL-3.0-or-later
//! What the recorder writes about the waits of written data, with a scripted
//! probe.

use super::script::{ScriptClock, ScriptKernel, ScriptSignal, timeout_poll};
use super::{Collector, CollectorConfig, Nothing, RunResult};
use crate::analysis::engine::Analyzer;
use crate::bpf::KernelNo;
use crate::capture::live::LiveWriter;
use crate::capture::reader::{default_limits, read_capture};
use crate::capture::writeback::{
    ENCRYPTED, NOT_ENCRYPTED, NOT_KNOWN, SCOPE, WRITES, WaitTable, Waits, WritebackSource, count,
    sample_of,
};
use crate::model::report::Report;
use crate::model::session::{Session, gap_lines};
use crate::platform::test_support::TestDir;
use crate::render::{json::render_json, markdown::render_markdown, text::render_text};
use memveil_ebpf_common::{MV_WB_OFFSETS, mv_wb_class};

/// Counts `table` when its gate has been open; refuses the step `fails`.
#[derive(Clone, Default)]
pub(super) struct ScriptWriteback {
    table: WaitTable,
    fails: &'static str,
    open: bool,
}

impl ScriptWriteback {
    fn step(&self, name: &str) -> Result<(), String> {
        match self.fails == name {
            true => Err(format!("{name}: refused")),
            false => Ok(()),
        }
    }
}

impl WritebackSource for ScriptWriteback {
    fn start(&mut self, offsets: [u64; MV_WB_OFFSETS]) -> Result<(), KernelNo> {
        assert_eq!(offsets, [8, 56, 80]);
        Ok(self.step("load")?)
    }

    fn set_gate(&mut self, open: bool) -> Result<(), String> {
        self.open |= open;
        self.step(if open { "open" } else { "close" })
    }

    fn read(&mut self) -> Result<WaitTable, String> {
        assert!(self.open);
        self.step("read").map(|()| self.table.clone())
    }
}

/// Writes, each with the ticks that it waited.
fn waits(ticks: &[u64]) -> Waits {
    let mut out = Waits::default();
    for wait in ticks {
        out.longest = out.longest.max(*wait);
        out.classes[mv_wb_class(*wait)] += 1;
    }
    out
}

fn two_disks(fails: &'static str) -> ScriptWriteback {
    ScriptWriteback {
        table: WaitTable {
            rows: vec![
                (b"8:0".to_vec(), waits(&[750, 750, 750, 7500])),
                (b"btrfs-1".to_vec(), waits(&[10])),
            ],
            rest: Waits::default(),
            missed: 0,
            hz: Some(250),
        },
        fails,
        open: false,
    }
}

/// Record this source alone in a guest with one disk.
fn record(
    probe: ScriptWriteback,
    edit: impl Fn(&mut CollectorConfig),
) -> (RunResult, Session, Option<Report>) {
    let tmp = TestDir::create("memveil-writeback").expect("mkdtemp");
    let guest = tmp.path().join("guest");
    for (path, text) in [
        ("meta.txt", "arch=x86_64\nrelease=7.0.0\neuid=0\n"),
        (
            "sys/block/sda/uevent",
            "MAJOR=8\nMINOR=0\nDEVNAME=sda\nDISKSEQ=1\n",
        ),
        ("proc/self/mountinfo", "1 0 0:1 / / rw - rootfs rootfs rw\n"),
        ("sys/block/sda/dev", "8:0\n"),
    ] {
        let path = guest.join(path);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dirs");
        std::fs::write(path, text).expect("write");
    }
    std::fs::create_dir_all(guest.join("sys/block/sda/slaves")).expect("dirs");
    let mut cfg = CollectorConfig {
        output: format!("{}/cap", tmp.as_str()),
        duration_s: 1,
        has_attempt: false,
        requested: vec!["writeback-delay".to_string()],
        writeback_cell: "none".to_string(),
        writeback_offsets: [8, 56, 80],
        context_root: guest.to_str().expect("utf-8").to_string(),
        strict: true,
        ..CollectorConfig::default()
    };
    edit(&mut cfg);
    let path = cfg.output.clone();
    let mut kernel = ScriptKernel::new();
    kernel.add_poll(timeout_poll(), 2_000);
    let mut clock = ScriptClock::new();
    clock.add(1_000_000_000);
    let mut collector = Collector::new(cfg);
    collector.set_writeback(Box::new(probe));
    let mut writer = LiveWriter::new();
    let result = collector.run(
        &mut kernel,
        &mut clock,
        &mut ScriptSignal::new(),
        &mut writer,
    );
    let Ok(mut read) = read_capture(&path, false, default_limits()) else {
        return (result, Session::default(), None);
    };
    let session = std::mem::take(&mut read.session);
    let mut analyzer = Analyzer::new(session.clone());
    let report = analyzer
        .finish(session.window_end_ns, false)
        .expect("a report");
    (result, session, Some(report))
}

#[test]
fn the_waits_alone_are_a_complete_recording() {
    let (result, session, report) = record(two_disks(""), |_| {});
    assert_eq!(
        result.exit_code, 0,
        "{} {:?}",
        result.diagnostic, result.not_complete
    );
    assert_eq!(result.empty.len(), 0);
    let sample = sample_of(&session.exposure).expect("a sample");
    let writes = [ENCRYPTED, NOT_ENCRYPTED, NOT_KNOWN].map(|kind| count(sample, kind, WRITES));
    assert_eq!(writes, [Some(0), Some(4), Some(1)]);
    // The names of the devices stay in the recorder.
    let stored = format!("{:?}", session.exposure);
    assert!(
        !stored.contains("8:0") && !stored.contains("btrfs"),
        "{stored}"
    );

    let report = report.expect("a report");
    let lines = [
        "to disks encrypted by dm-crypt: no writes",
        "to disks that are not encrypted: 4 writes: half of them after at most 3.1 s, \
         9 of 10 after at most 31 s, the longest at most 31 s",
        "to what is no disk or is not known: 1 write: half of them after at most 44 ms, \
         9 of 10 after at most 44 ms, the longest at most 44 ms",
    ];
    for page in [render_text(&report), render_markdown(&report)] {
        let page = page.replace('\\', "");
        assert!(page.contains(SCOPE), "{page}");
        for line in lines {
            assert!(page.contains(line), "{line}\n{page}");
        }
    }
    let json = render_json(&report);
    for part in [
        format!("\"note\": \"{SCOPE}\""),
        "\"not_encrypted_writes\": \"4\"".to_string(),
        "\"not_encrypted_half_at_most_ms\": \"3072\"".to_string(),
        "\"not_encrypted_longest_at_most_ms\": \"30004\"".to_string(),
        "\"encrypted_writes\": \"0\"".to_string(),
        "\"omitted_counters\": \"0\"".to_string(),
    ] {
        assert!(json.contains(&part), "{part}\n{json}");
    }
    // A time that is not known is not there.
    assert!(!json.contains("\"encrypted_longest"), "{json}");
}

#[test]
fn a_recording_without_the_source_says_nothing_about_it() {
    let (result, session, report) = record(two_disks(""), |cfg| {
        cfg.writeback_cell = String::new();
        cfg.context_cell = "none".to_string();
        cfg.strict = false;
        cfg.requested = vec!["exposure-context".to_string()];
    });
    assert!(sample_of(&session.exposure).is_none());
    let report = report.unwrap_or_else(|| panic!("{}", result.diagnostic));
    assert!(!render_text(&report).contains("writeback"));
    assert!(!render_json(&report).contains("\"note\""));
}

#[test]
fn what_is_missing_is_said_and_fails_a_strict_recording() {
    let strict = |edit: fn(&mut ScriptWriteback), lower_bound| {
        let mut probe = two_disks("");
        edit(&mut probe);
        let (result, _, report) = record(probe, |cfg| cfg.attempt_loss_lower_bound = lower_bound);
        let text = render_text(&report.expect("a report"));
        (result.exit_code, result.not_complete, text)
    };
    let of = |why: &str| vec![format!("not complete: writeback-delay: {why}")];
    let (code, why, text) = strict(|probe| probe.table.missed = 2, false);
    assert_eq!((code, why), (4, of("2 writes were not counted")));
    assert!(text.contains("not encrypted: at least 4 writes"), "{text}");
    assert!(text.contains("no write was seen, but some were not counted"));
    let (code, why, text) = strict(|_| {}, true);
    let hid = "this kernel does not say how many writes it hid";
    assert_eq!((code, why), (4, of(hid)));
    assert!(text.contains("not encrypted: at least 4 writes"), "{text}");
    let (code, why, text) = strict(|probe| probe.table.rest = waits(&[5]), false);
    assert_eq!((code, why), (4, of("its table of disks was full")));
    assert!(text.contains("is not known: 2 writes"), "{text}");
    // The writes are all there; only the kernel's tick is of no known length.
    let (code, why, text) = strict(|probe| probe.table.hz = None, false);
    assert_eq!((code, why), (0, vec![]));
    assert!(text.contains("how long they waited is not known"), "{text}");
}

#[test]
fn a_recording_without_a_write_says_so() {
    let empty = |missed| {
        let mut probe = two_disks("");
        (probe.table.rows, probe.table.missed) = (Vec::new(), missed);
        let (result, ..) = record(probe, |cfg| cfg.strict = false);
        let empty = result.empty.into_iter();
        empty.map(|e| (e.source, e.why)).collect::<Vec<_>>()
    };
    let of = |why| vec![("writeback-delay".to_string(), why)];
    assert_eq!(empty(0), of(Nothing::Seen));
    assert_eq!(empty(1), of(Nothing::Stored));
}

#[test]
fn a_refused_probe_refuses_the_start_and_a_later_failure_is_named() {
    for step in ["load", "open"] {
        let (result, session, _) = record(two_disks(step), |_| {});
        assert_eq!(result.exit_code, 3);
        assert_eq!(
            result.diagnostic,
            format!("writeback-delay: {step}: refused")
        );
        assert_eq!(session.session_id, "");
    }
    for step in ["close", "read"] {
        let (result, session, _) = record(two_disks(step), |_| {});
        assert_eq!(result.exit_code, 4, "{step}: {}", result.diagnostic);
        assert!(sample_of(&session.exposure).is_none());
        assert!(session.sources.iter().all(|source| !source.ran));
        let gap = format!("not recorded: writeback-delay: {step}: refused");
        assert_eq!(gap_lines(&session.evidence), [gap]);
    }
}
