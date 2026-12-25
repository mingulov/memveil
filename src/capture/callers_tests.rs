// SPDX-License-Identifier: GPL-3.0-or-later
//! What the recorder writes about the code that asks for bounce buffers, with
//! a scripted probe.

use super::script::{ScriptClock, ScriptKernel, ScriptSignal, timeout_poll};
use super::{Collector, CollectorConfig, RunResult};
use crate::bpf::KernelNo;
use crate::capture::callers::{CallerCount, CallerSource, CallerTable};
use crate::capture::live::LiveWriter;
use crate::capture::reader::{default_limits, read_capture};
use crate::model::callers::BounceCaller;
use crate::model::session::{Session, gap_lines};
use crate::platform::test_support::TestDir;

/// Counts `table` when its gate has been open; refuses the step `fails`.
#[derive(Clone, Default)]
pub(super) struct ScriptCallers {
    pub(super) table: CallerTable,
    pub(super) fails: &'static str,
    open: bool,
}

impl ScriptCallers {
    fn step(&self, name: &str) -> Result<(), String> {
        match self.fails == name {
            true => Err(format!("{name}: refused")),
            false => Ok(()),
        }
    }
}

impl CallerSource for ScriptCallers {
    fn start(&mut self, offsets: [u8; 24]) -> Result<(), KernelNo> {
        assert_ne!(offsets, [0; 24]);
        Ok(self.step("load")?)
    }

    fn set_gate(&mut self, open: bool) -> Result<(), String> {
        self.open |= open;
        self.step(if open { "open" } else { "close" })
    }

    fn read(&mut self) -> Result<CallerTable, String> {
        assert!(self.open);
        self.step("read").map(|()| self.table.clone())
    }
}

fn row(device: &str, function: &str, (attempts, bytes): (u64, u64)) -> CallerCount {
    let named = !function.is_empty();
    CallerCount {
        device: device.to_string(),
        function: if named { function } else { "unknown" }.to_string(),
        module: named.then(|| "virtio_blk".to_string()),
        reason: if named { "named" } else { "stack-not-kept" }.to_string(),
        attempts,
        bytes,
    }
}

fn two_disks(fails: &'static str) -> ScriptCallers {
    ScriptCallers {
        table: CallerTable {
            rows: vec![
                row("0000:00:05.0", "virtblk_add_req", (7, 43960)),
                row("0000:00:06.0", "virtblk_add_req", (1, 500)),
                row("", "", (2, 90)),
            ],
            missed: 0,
        },
        fails,
        open: false,
    }
}

/// Record the callers alone, without one record of a call.
fn record(probe: ScriptCallers, edit: impl Fn(&mut CollectorConfig)) -> (RunResult, Session) {
    let tmp = TestDir::create("memveil-callers").expect("mkdtemp");
    let mut cfg = CollectorConfig {
        output: format!("{}/cap", tmp.as_str()),
        duration_s: 1,
        has_attempt: false,
        has_callers: true,
        ..CollectorConfig::default()
    };
    edit(&mut cfg);
    let path = cfg.output.clone();
    let mut kernel = ScriptKernel::new();
    kernel.add_poll(timeout_poll(), 2_000);
    let mut clock = ScriptClock::new();
    clock.add(1_000_000_000);
    let mut collector = Collector::new(cfg);
    collector.set_callers(Box::new(probe));
    let mut writer = LiveWriter::new();
    let result = collector.run(
        &mut kernel,
        &mut clock,
        &mut ScriptSignal::new(),
        &mut writer,
    );
    let read = read_capture(&path, false, default_limits());
    let session = read.map(|mut read| std::mem::take(&mut read.session));
    (result, session.unwrap_or_default())
}

fn ran(session: &Session) -> bool {
    let mut sources = session.sources.iter();
    sources.any(|source| source.name == "bounce-callers" && source.ran)
}

#[test]
fn the_callers_alone_are_a_recording() {
    let (result, session) = record(two_disks(""), |_| {});
    assert_eq!(result.exit_code, 0, "{}", result.diagnostic);
    assert_eq!(session.integrity.line_count, 0);
    assert!(ran(&session));
    let table = session.bounce_callers.expect("a table");
    assert_eq!((table.missed_calls, table.total()), (Some(0), (10, 44550)));
    let want = BounceCaller {
        device_id: Some("d000001".to_string()),
        function: "virtblk_add_req".to_string(),
        module: Some("virtio_blk".to_string()),
        reason: "named".to_string(),
        attempts: 7,
        bytes: 43960,
    };
    assert_eq!(table.rows[0], want);
    assert_eq!(table.rows[1].device_id.as_deref(), Some("d000002"));
    assert_eq!(table.rows[2].device_id, None);
    let names: Vec<_> = session.devices.iter().map(|d| d.name.as_str()).collect();
    assert_eq!(names, ["0000:00:05.0", "0000:00:06.0"]);
}

#[test]
fn a_kernel_that_does_not_count_its_skipped_calls_is_not_called_exact() {
    let missed = |lower_bound, missed| {
        let mut probe = two_disks("");
        probe.table.missed = missed;
        let (_, session) = record(probe, |cfg| cfg.attempt_loss_lower_bound = lower_bound);
        session.bounce_callers.expect("a table").missed_calls
    };
    assert_eq!(missed(false, 3), Some(3));
    assert_eq!(missed(true, 0), None);
    assert_eq!(missed(true, 3), None);
}

#[test]
fn a_device_filter_keeps_the_rows_of_its_device() {
    let only = |name: &str| {
        let (_, session) = record(two_disks(""), |cfg| {
            cfg.has_device_filter = true;
            cfg.device_filter = name.to_string();
        });
        let rows = session.bounce_callers.expect("a table").rows;
        let attempts: Vec<u64> = rows.iter().map(|row| row.attempts).collect();
        (session.filter_matched, session.devices.len(), attempts)
    };
    // What found no room can be of any device.
    assert_eq!(only("0000:00:06.0"), (true, 1, vec![1, 2]));
    assert_eq!(only("0000:00:07.0"), (false, 0, vec![2]));
    let seen = |rows: Vec<CallerCount>, name: &str| {
        let mut probe = two_disks("");
        probe.table.rows = rows;
        let (result, session) = record(probe, |cfg| {
            cfg.has_device_filter = true;
            cfg.device_filter = name.to_string();
        });
        let kept = session.evidence.into_iter();
        let mut kept = kept.filter(|item| item.source == "filter.devices_seen");
        let kept = kept.next().map(|item| item.interpretation);
        (result.unmatched.map(|(_, seen)| seen), kept)
    };
    let disks = || two_disks("").table.rows;
    let both = Some("0000:00:05.0, 0000:00:06.0".to_string());
    assert_eq!(seen(disks(), "nvme0n1"), (both.clone(), both));
    assert_eq!(seen(disks(), "0000:00:06.0"), (None, None));
    let none = (Some(String::new()), Some("none".to_string()));
    assert_eq!(seen(Vec::new(), "nvme0n1"), none);
    let many = (0..11).map(|n| row(&format!("0000:00:{n:02}.0"), "f", (1, 1)));
    let (many, _) = seen(many.collect(), "nvme0n1");
    let many = many.expect("no match");
    assert!(many.ends_with("0000:00:07.0 and 3 more"), "{many}");
}

#[test]
fn a_strict_recording_of_the_callers_passes_unless_calls_are_missing() {
    let strict = |missed, full: bool| {
        let mut probe = two_disks("");
        probe.table.missed = missed;
        if !full {
            probe.table.rows.pop();
        }
        let (result, _) = record(probe, |cfg| {
            cfg.strict = true;
            cfg.requested = vec!["bounce-callers".to_string()];
        });
        (result.exit_code, result.not_complete)
    };
    assert_eq!(strict(0, false), (0, vec![]));
    let full = "not complete: bounce-callers: its table was full".to_string();
    assert_eq!(strict(0, true), (4, vec![full]));
    let missed = "not complete: bounce-callers: 1 call was not counted".to_string();
    assert_eq!(strict(1, false), (4, vec![missed]));
}

#[test]
fn a_refused_probe_ends_only_a_recording_that_names_it() {
    for step in ["load", "open", "close", "read"] {
        let (result, session) = record(two_disks(step), |_| {});
        assert_eq!(result.exit_code, 0, "{step}: {}", result.diagnostic);
        assert!(session.bounce_callers.is_none() && !ran(&session));
        let gap = format!("not recorded: bounce-callers: {step}: refused");
        assert_eq!(gap_lines(&session.evidence), [gap]);
    }
    for step in ["load", "open"] {
        let (result, session) = record(two_disks(step), |cfg| cfg.callers_needed = true);
        assert_eq!(result.exit_code, 3);
        let why = format!("bounce-callers: {step}: refused");
        assert_eq!(result.diagnostic, why);
        assert_eq!(session.session_id, "");
    }
}
