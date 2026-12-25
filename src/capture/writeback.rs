// SPDX-License-Identifier: GPL-3.0-or-later
//! How long written data waits in memory before it goes to a disk. The kernel
//! counts by device; the recording has only the sums of each kind of disk.

use aya::maps::{Array, HashMap};
use aya::programs::TracePoint;
use memveil_ebpf_common::{MV_WB_CLASSES, MV_WB_NAME_BYTES, MV_WB_OFFSETS, MV_WB_ROW_BYTES};
use memveil_ebpf_common::{MV_WB_DISKS, mv_wb_class_end};
use std::os::fd::{AsFd, AsRawFd};

use super::block_facts::quality;
use super::kernel::prog_info;
use crate::bpf::{KernelNo, link};
use crate::model::exposure::{BaselineSample, CAP_WRITEBACK_DELAY, CoverageSource};
use crate::model::session::{Session, SessionExposure};
use crate::platform::block_stack::{Disks, Protection};
use crate::platform::hooks;
use crate::platform::runtime::object;

/// The one sample of the source.
pub const SAMPLE_ID: &str = "writeback-delay-count";
/// The kinds of disk, as the counts begin.
pub const ENCRYPTED: &str = "encrypted";
pub const NOT_ENCRYPTED: &str = "not-encrypted";
pub const NOT_KNOWN: &str = "not-known";
pub const KINDS: [&str; 3] = [ENCRYPTED, NOT_ENCRYPTED, NOT_KNOWN];
/// Their ends. The times are there only when there was a write, and when it is
/// known how long a tick of the kernel is.
pub const WRITES: &str = "writes";
pub const HALF: &str = "half-at-most-ms";
pub const NINE_TENTHS: &str = "nine-tenths-at-most-ms";
pub const LONGEST: &str = "longest-at-most-ms";
/// Writes in `not-known` because the table of devices was full.
pub const PAST_TABLE: &str = "writes-past-table";
/// Writes that are in no other count; absent when nobody knows.
pub const NOT_COUNTED: &str = "writes-not-counted";

/// What the numbers are about, for every place that shows them.
pub const SCOPE: &str = "writes by the kernel's writeback threads and by sync, with the time \
    since the kernel's mark of the first change; it sets this mark again at times, so data can \
    have waited longer. Not counted: what a program writes out itself (fsync, msync, O_SYNC, \
    O_DIRECT), so databases are missing, and what a file system writes out early, as ext4 after \
    a rename";

/// Writes and waits of one backing device, in ticks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Waits {
    pub longest: u64,
    /// Writes of each class.
    pub classes: Vec<u64>,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            longest: 0,
            classes: vec![0; MV_WB_CLASSES],
        }
    }
}

impl Waits {
    fn decode(raw: &[u8; MV_WB_ROW_BYTES]) -> Self {
        let mut words = raw
            .as_chunks::<8>()
            .0
            .iter()
            .copied()
            .map(u64::from_le_bytes);
        let mut next = || words.next().unwrap_or(0);
        Self {
            longest: next(),
            classes: words.collect(),
        }
    }

    fn add(&mut self, other: &Self) {
        self.longest = self.longest.max(other.longest);
        for (sum, more) in self.classes.iter_mut().zip(&other.classes) {
            *sum = sum.saturating_add(*more);
        }
    }

    fn writes(&self) -> u64 {
        self.classes
            .iter()
            .fold(0, |sum, more| sum.saturating_add(*more))
    }

    /// The end of the class with the write that this many tenths of all are
    /// not longer than; never more than the longest. `None` without a write.
    fn at_most(&self, tenths: u64) -> Option<u64> {
        let rank = (u128::from(self.writes()) * u128::from(tenths)).div_ceil(10);
        let mut seen = 0u128;
        let class = self.classes.iter().position(|writes| {
            seen += u128::from(*writes);
            rank > 0 && seen >= rank
        })?;
        Some(mv_wb_class_end(class).min(self.longest))
    }
}

/// A wait of this many ticks is shorter than one more, for both ends are in
/// the middle of a tick.
fn at_most_ms(ticks: u64, hz: u64) -> u64 {
    let ms = ((u128::from(ticks) + 1) * 1000).div_ceil(u128::from(hz.max(1)));
    u64::try_from(ms).unwrap_or(u64::MAX)
}

/// The ticks of a kernel in a second, by the length of one. `None` for a
/// length that no kernel is built with.
fn ticks_per_second(tick_ns: u64) -> Option<u64> {
    let near = |hz: &u64| tick_ns.abs_diff(1_000_000_000 / hz) <= 10_000_000 / hz;
    [100, 250, 300, 1000].into_iter().find(near)
}

/// The kernel states the step of its coarse clock, which is one tick.
fn live_ticks() -> Option<u64> {
    let mut step = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: the pointer is to a live timespec.
    let done = unsafe { libc::clock_getres(libc::CLOCK_MONOTONIC_COARSE, &mut step) };
    if done != 0 || step.tv_sec != 0 {
        return None;
    }
    ticks_per_second(u64::try_from(step.tv_nsec).ok()?)
}

/// What a probe counted since its gate opened.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WaitTable {
    /// By the name of the backing device: a disk's number, or another word.
    pub rows: Vec<(Vec<u8>, Waits)>,
    /// The writes that found no room.
    pub rest: Waits,
    /// Writes that the kernel did not show the probe, or that it could not read.
    pub missed: u64,
    /// Ticks in a second, when they are known.
    pub hz: Option<u64>,
}

/// The probe, for the collector.
pub trait WritebackSource {
    /// Load and attach the probe; it counts nothing before its gate opens.
    fn start(&mut self, offsets: [u64; MV_WB_OFFSETS]) -> Result<(), KernelNo>;
    fn set_gate(&mut self, open: bool) -> Result<(), String>;
    /// What it counted until now.
    fn read(&mut self) -> Result<WaitTable, String>;
}

/// The probe in the running kernel.
#[derive(Default)]
pub struct NativeWriteback {
    bpf: Option<aya::Ebpf>,
    /// What the kernel had skipped when the gate opened, or at the end.
    before: u64,
    at_end: Option<u64>,
}

impl NativeWriteback {
    fn loaded(&mut self) -> Result<&mut aya::Ebpf, String> {
        self.bpf.as_mut().ok_or_else(|| "not loaded".to_string())
    }

    /// Runs that the kernel has skipped since the program was loaded.
    fn skipped(&mut self) -> Result<u64, String> {
        let program = self.loaded()?.program_mut("mv_writeback");
        let program: &mut TracePoint = program
            .ok_or("no program")?
            .try_into()
            .map_err(|_| "not a tracepoint program".to_string())?;
        let fd = program.fd().map_err(|e| e.to_string())?;
        let info = prog_info(i64::from(fd.as_fd().as_raw_fd()));
        match info.ok {
            true => Ok(info.misses),
            false => Err(info.message),
        }
    }
}

impl WritebackSource for NativeWriteback {
    fn start(&mut self, offsets: [u64; MV_WB_OFFSETS]) -> Result<(), KernelNo> {
        let specs = hooks::specs(hooks::WRITEBACK.hooks);
        let [spec] = specs.as_slice() else {
            return Err(KernelNo::plain("no hook"));
        };
        let bpf = aya::Ebpf::load(object::WRITEBACK)
            .map_err(|error| KernelNo::load("the maps and types", &error))?;
        let bpf = self.bpf.insert(bpf);
        link::load(bpf, spec, &mut None)?;
        let map = bpf.map_mut("mv_wb_offsets");
        let map = map.ok_or_else(|| KernelNo::plain("no map"))?;
        Array::<_, [u64; MV_WB_OFFSETS]>::try_from(map)
            .and_then(|mut map| map.set(0, &offsets, 0))
            .map_err(|e| format!("offsets: {e}"))?;
        // The hook goes with the object.
        link::attach(bpf, spec)?;
        Ok(())
    }

    fn set_gate(&mut self, open: bool) -> Result<(), String> {
        if open {
            self.before = self.skipped()?;
        }
        let map = self.loaded()?.map_mut("mv_gate").ok_or("no map")?;
        Array::<_, u64>::try_from(map)
            .and_then(|mut map| map.set(0, &u64::from(open), 0))
            .map_err(|e| format!("gate: {e}"))?;
        if !open {
            // The kernel goes on to count behind a closed gate.
            self.at_end = Some(self.skipped()?);
        }
        Ok(())
    }

    fn read(&mut self) -> Result<WaitTable, String> {
        let skipped = match self.at_end {
            Some(skipped) => skipped,
            None => self.skipped()?,
        };
        let skipped = skipped.saturating_sub(self.before);
        let bpf = self.loaded()?;
        let map = bpf.map("mv_wb_disks").ok_or("no map")?;
        let table = HashMap::<_, [u8; MV_WB_NAME_BYTES], [u8; MV_WB_ROW_BYTES]>::try_from(map)
            .map_err(|e| format!("table: {e}"))?;
        let mut rows = Vec::new();
        for row in table.iter() {
            let (name, raw) = row.map_err(|e| format!("table: {e}"))?;
            let name = name.split(|byte| *byte == 0).next().unwrap_or(&name);
            rows.push((name.to_vec(), Waits::decode(&raw)));
        }
        let map = bpf.map("mv_wb_rest").ok_or("no map")?;
        let rest = Array::<_, [u8; MV_WB_ROW_BYTES]>::try_from(map)
            .and_then(|map| map.get(&0, 0))
            .map_err(|e| format!("rest: {e}"))?;
        let map = bpf.map("mv_wb_unread").ok_or("no map")?;
        let unread = Array::<_, u64>::try_from(map)
            .and_then(|map| map.get(&0, 0))
            .map_err(|e| format!("unread: {e}"))?;
        Ok(WaitTable {
            rows,
            rest: Waits::decode(&rest),
            missed: skipped.saturating_add(unread),
            hz: live_ticks(),
        })
    }
}

/// The probe of a recording: whether it counts, and why not.
#[derive(Default)]
pub(crate) struct WritebackWatch {
    probe: Option<Box<dyn WritebackSource>>,
    /// The kernel says how many writes it did not show the probe.
    pub(crate) counts_misses: bool,
    refused: Option<KernelNo>,
    /// The disks from before the gate opened.
    disks: Option<Disks>,
}

impl WritebackWatch {
    pub(crate) fn set(&mut self, probe: Box<dyn WritebackSource>) {
        self.probe = Some(probe);
    }

    fn with<T, E: Into<KernelNo>>(
        &mut self,
        step: impl FnOnce(&mut dyn WritebackSource) -> Result<T, E>,
    ) -> Option<T> {
        match step(self.probe.as_mut()?.as_mut()) {
            Ok(done) => Some(done),
            Err(why) => {
                self.probe = None;
                self.refused = Some(why.into());
                None
            }
        }
    }

    pub(crate) fn set_disks(&mut self, disks: Option<Disks>) {
        self.disks = disks;
    }

    pub(crate) fn start(&mut self, offsets: [u64; MV_WB_OFFSETS]) -> Result<(), String> {
        self.with(|probe| probe.start(offsets));
        self.or_refuse()
    }

    pub(crate) fn set_gate(&mut self, open: bool) -> Result<(), String> {
        self.with(|probe| probe.set_gate(open));
        self.or_refuse()
    }

    fn or_refuse(&self) -> Result<(), String> {
        match &self.refused {
            Some(no) => Err(format!("{CAP_WRITEBACK_DELAY}: {}", no.message)),
            None => Ok(()),
        }
    }

    pub(crate) fn refused(&self) -> Option<&KernelNo> {
        self.refused.as_ref()
    }

    /// True while the probe counts.
    pub(crate) fn runs(&self) -> bool {
        self.probe.is_some()
    }

    /// The sums for the recording; `now` are the disks of this moment.
    pub(crate) fn section(
        &mut self,
        now: Option<Disks>,
        cell: &str,
        window: (u64, u64),
    ) -> Option<(CoverageSource, BaselineSample)> {
        let table = self.with(|probe| probe.read())?;
        let missed = self.counts_misses.then_some(table.missed);
        let disks = self.disks.as_ref().zip(now.as_ref());
        let kind = |name: &[u8]| disks.map_or(NOT_KNOWN, |(was, is)| kind_of(was, is, name));
        let sample = sample(&table, kind, missed, window);
        let complete = missed == Some(0);
        let mut quality = quality(complete);
        for channel in &mut quality {
            channel.loss = missed;
        }
        let row = CoverageSource {
            source_id: CAP_WRITEBACK_DELAY.to_string(),
            platform_cell: cell.to_string(),
            status: if complete { "available" } else { "partial" }.to_string(),
            reason: match missed {
                Some(0) => "none",
                Some(_) => "quarantined",
                None => "no-safe-source",
            }
            .to_string(),
            window_start_ns: window.0,
            window_end_ns: window.1,
            quality,
        };
        Some((row, sample))
    }
}

/// Whether the source has a count of this name.
pub(crate) fn names(key: &str) -> bool {
    let of_kind = |kind: &str| {
        let what = key
            .strip_prefix(kind)
            .and_then(|rest| rest.strip_prefix('-'));
        what.is_some_and(|what| [WRITES, HALF, NINE_TENTHS, LONGEST].contains(&what))
    };
    KINDS.into_iter().any(of_kind) || [PAST_TABLE, NOT_COUNTED].contains(&key)
}

/// The writes in a recording; `None` without the source.
pub(crate) fn writes_in(session: &Session) -> Option<u64> {
    let sample = sample_of(&session.exposure)?;
    let writes = KINDS.map(|kind| count(sample, kind, WRITES).unwrap_or(0));
    Some(writes.into_iter().fold(0, u64::saturating_add))
}

/// The one sample of the source.
pub(crate) fn sample_of(exposure: &SessionExposure) -> Option<&BaselineSample> {
    let mut all = exposure.samples.iter();
    all.find(|sample| sample.source_id == CAP_WRITEBACK_DELAY)
}

/// One count of a kind of disk.
pub(crate) fn count(sample: &BaselineSample, kind: &str, what: &str) -> Option<u64> {
    let name = format!("{kind}-{what}");
    let mut counts = sample.counts.iter();
    counts.find(|(key, _)| *key == name).map(|(_, n)| *n)
}

/// The kind of disk behind a name. One that came, went or changed, or that is
/// no disk's number, is not known.
fn kind_of(was: &Disks, is: &Disks, name: &[u8]) -> &'static str {
    let Ok(number) = std::str::from_utf8(name) else {
        return NOT_KNOWN;
    };
    match was.kept(is, number) {
        Protection::Crypt => ENCRYPTED,
        Protection::Plain | Protection::NullCipher => NOT_ENCRYPTED,
        Protection::CryptUnread | Protection::Unknown(_) | Protection::Skipped => NOT_KNOWN,
    }
}

fn sample(
    table: &WaitTable,
    kind: impl Fn(&[u8]) -> &'static str,
    missed: Option<u64>,
    window: (u64, u64),
) -> BaselineSample {
    let mut sums = KINDS.map(|kind| (kind, Waits::default()));
    let mut named = 0;
    let mut add = |of: &str, waits: &Waits| {
        for (_, sum) in sums.iter_mut().filter(|(kind, _)| *kind == of) {
            sum.add(waits);
        }
    };
    for (name, waits) in &table.rows {
        let of = kind(name);
        named += u64::from(of != NOT_KNOWN);
        add(of, waits);
    }
    add(NOT_KNOWN, &table.rest);
    let mut counts = Vec::new();
    for (kind, sum) in &sums {
        let mut put = |what: &str, n| counts.push((format!("{kind}-{what}"), n));
        put(WRITES, sum.writes());
        let longest = (sum.writes() > 0).then_some(sum.longest);
        for (what, ticks) in [
            (HALF, sum.at_most(5)),
            (NINE_TENTHS, sum.at_most(9)),
            (LONGEST, longest),
        ] {
            if let Some((ticks, hz)) = ticks.zip(table.hz) {
                put(what, at_most_ms(ticks, hz));
            }
        }
    }
    let past = table.rest.writes();
    counts.push((PAST_TABLE.to_string(), past));
    counts.extend(missed.map(|missed| (NOT_COUNTED.to_string(), missed)));
    let mut quality = quality(missed == Some(0));
    for channel in &mut quality {
        channel.loss = missed;
    }
    BaselineSample {
        sample_id: SAMPLE_ID.to_string(),
        source_id: CAP_WRITEBACK_DELAY.to_string(),
        start_ns: window.0,
        // The end of the window is not in it.
        end_ns: window.1.saturating_sub(1).max(window.0),
        counts,
        units: "count".to_string(),
        visited: (table.rows.len() as u64).min(u64::from(MV_WB_DISKS)),
        returned: named,
        bounded: past > 0,
        quality,
    }
}

#[cfg(test)]
#[path = "writeback_tests.rs"]
mod tests;
