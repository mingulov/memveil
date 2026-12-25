// SPDX-License-Identifier: GPL-3.0-or-later
//! Which code asks for bounce buffers: a small probe of its own beside the
//! attempts. When a kernel refuses it, the recording has all the rest.

use aya::maps::{Array, HashMap};
use aya::programs::TracePoint;
use memveil_ebpf_common::{MV_BC_DEVICE_BYTES, MV_BC_FRAMES, MV_BC_ROW_BYTES, MV_LT_FRAME_BYTES};
use std::collections::{BTreeMap, BTreeSet};
use std::os::fd::{AsFd, AsRawFd};

use super::kernel::prog_info;
use super::lifetimes::frame_text;
use super::normalize::DeviceTable;
use super::sharer::{MORE_FRAMES, name_caller, unnamed};
use crate::bpf::{KernelNo, link};
use crate::model::callers::{BounceCaller, BounceCallers};
use crate::platform::hooks;
use crate::platform::runtime::object;

/// Bounce attempts of one function for one device. Never addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerCount {
    /// Empty for what the table had no room for.
    pub device: String,
    pub function: String,
    pub module: Option<String>,
    /// Why the function is not known, or that it is.
    pub reason: String,
    pub attempts: u64,
    pub bytes: u64,
}

/// What a probe counted since its start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CallerTable {
    pub rows: Vec<CallerCount>,
    /// Calls that the kernel did not show the probe, or that it could not read.
    pub missed: u64,
}

/// The probe, for the collector.
pub trait CallerSource {
    /// Load and attach the probe; it counts nothing before its gate opens.
    fn start(&mut self, offsets: [u8; 24]) -> Result<(), KernelNo>;
    fn set_gate(&mut self, open: bool) -> Result<(), String>;
    /// What it counted until now.
    fn read(&mut self) -> Result<CallerTable, String>;
}

/// The probe in the running kernel.
#[derive(Default)]
pub struct NativeCallers {
    bpf: Option<aya::Ebpf>,
    /// What the kernel had skipped when the gate opened, or at the end.
    before: u64,
    at_end: Option<u64>,
}

impl NativeCallers {
    fn loaded(&mut self) -> Result<&mut aya::Ebpf, String> {
        self.bpf.as_mut().ok_or_else(|| "not loaded".to_string())
    }

    /// Runs that the kernel has skipped since the program was loaded.
    fn skipped(&mut self) -> Result<u64, String> {
        let fd = program(self.loaded()?)?.fd().map_err(|e| e.to_string())?;
        let info = prog_info(i64::from(fd.as_fd().as_raw_fd()));
        match info.ok {
            true => Ok(info.misses),
            false => Err(info.message),
        }
    }
}

impl CallerSource for NativeCallers {
    fn start(&mut self, offsets: [u8; 24]) -> Result<(), KernelNo> {
        let specs = hooks::specs(hooks::CALLERS.hooks);
        let [spec] = specs.as_slice() else {
            return Err(KernelNo::plain("no hook"));
        };
        let bpf = aya::Ebpf::load(object::CALLERS)
            .map_err(|error| KernelNo::load("the maps and types", &error))?;
        let bpf = self.bpf.insert(bpf);
        link::load(bpf, spec, &mut None)?;
        let map = bpf.map_mut("mv_offsets");
        let map = map.ok_or_else(|| KernelNo::plain("no map"))?;
        Array::<_, [u8; 24]>::try_from(map)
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

    fn read(&mut self) -> Result<CallerTable, String> {
        let skipped = match self.at_end {
            Some(skipped) => skipped,
            None => self.skipped()?,
        };
        let skipped = skipped.saturating_sub(self.before);
        let bpf = self.loaded()?;
        let map = bpf.map("mv_callers").ok_or("no map")?;
        let rows = HashMap::<_, u64, [u8; MV_BC_ROW_BYTES]>::try_from(map)
            .map_err(|e| format!("table: {e}"))?;
        let mut found = Vec::new();
        for row in rows.iter() {
            let (_, raw) = row.map_err(|e| format!("table: {e}"))?;
            found.push(decode(&raw));
        }
        let map = bpf.map("mv_callers_rest").ok_or("no map")?;
        let rest = Array::<_, u64>::try_from(map).map_err(|e| format!("rest: {e}"))?;
        let slot = |at| rest.get(&at, 0).map_err(|e| format!("rest: {e}"));
        found.push((String::new(), Vec::new(), slot(0)?, slot(1)?));
        Ok(CallerTable {
            rows: together(found),
            missed: skipped.saturating_add(slot(2)?),
        })
    }
}

/// The table of a recording: whether the probe counts, and why not.
#[derive(Default)]
pub(crate) struct CallerWatch {
    probe: Option<Box<dyn CallerSource>>,
    /// The kernel says how many calls it did not show the probe.
    pub(crate) counts_misses: bool,
    refused: Option<KernelNo>,
    /// The devices that a filter left out.
    pub(crate) others: BTreeSet<String>,
}

impl CallerWatch {
    pub(crate) fn set(&mut self, probe: Box<dyn CallerSource>) {
        self.probe = Some(probe);
    }

    /// What goes wrong ends the counting, not the recording.
    fn with<T, E: Into<KernelNo>>(
        &mut self,
        step: impl FnOnce(&mut dyn CallerSource) -> Result<T, E>,
    ) -> Option<T> {
        let probe = self.probe.as_mut()?;
        match step(probe.as_mut()) {
            Ok(done) => Some(done),
            Err(why) => {
                self.probe = None;
                self.refused = Some(why.into());
                None
            }
        }
    }

    pub(crate) fn start(&mut self, offsets: [u8; 24]) {
        self.with(|probe| probe.start(offsets));
    }

    pub(crate) fn set_gate(&mut self, open: bool) {
        self.with(|probe| probe.set_gate(open));
    }

    /// Why nothing is counted, if it was asked for.
    pub(crate) fn refused(&self) -> Option<&KernelNo> {
        self.refused.as_ref()
    }

    /// True while the probe counts.
    pub(crate) fn runs(&self) -> bool {
        self.probe.is_some()
    }

    /// The table for the recording, with the names of its devices in `devices`.
    pub(crate) fn section(
        &mut self,
        devices: &mut DeviceTable,
        only: Option<&str>,
    ) -> Option<BounceCallers> {
        let table = self.with(|probe| probe.read())?;
        let rows = table.rows.into_iter();
        // What has no device can be of any.
        let of = |row: &CallerCount, only| row.device == only || row.device.is_empty();
        let (rows, others): (Vec<_>, Vec<_>) =
            rows.partition(|row| only.is_none_or(|only| of(row, only)));
        self.others.extend(others.into_iter().map(|row| row.device));
        let mut lost = 0;
        let mut out = Vec::new();
        for row in rows {
            let device_id = match row.device.as_str() {
                "" => None,
                name => match devices.device_for(name.as_bytes()) {
                    Ok(id) => Some(id),
                    // No room for one more device.
                    Err(_) => {
                        lost += row.attempts;
                        continue;
                    }
                },
            };
            out.push(BounceCaller {
                device_id,
                function: row.function,
                module: row.module,
                reason: row.reason,
                attempts: row.attempts,
                bytes: row.bytes,
            });
        }
        let missed = table.missed.saturating_add(lost);
        Some(BounceCallers {
            missed_calls: self.counts_misses.then_some(missed),
            rows: out,
        })
    }
}

fn program(bpf: &mut aya::Ebpf) -> Result<&mut TracePoint, String> {
    bpf.program_mut("mv_bounce_caller")
        .ok_or("no program")?
        .try_into()
        .map_err(|_| "not a tracepoint program".to_string())
}

/// Device, frames, attempts and bytes of one row.
type Row = (String, Vec<String>, u64, u64);

fn decode(raw: &[u8; MV_BC_ROW_BYTES]) -> Row {
    let word = |at: usize| {
        let bytes = raw[at..at + 8].iter().rev();
        bytes.fold(0u64, |sum, byte| (sum << 8) | u64::from(*byte))
    };
    let (device, stack) = raw[16..].split_at(MV_BC_DEVICE_BYTES);
    let count = usize::try_from(word(16 + MV_BC_DEVICE_BYTES)).unwrap_or(usize::MAX);
    let text = stack[8..].as_chunks::<MV_LT_FRAME_BYTES>().0.iter();
    let mut frames: Vec<String> = text.take(count).map(|text| frame_text(text)).collect();
    if count >= MV_BC_FRAMES {
        frames.push(MORE_FRAMES.to_string());
    }
    let name = device.split(|byte| *byte == 0).next().unwrap_or(device);
    let device = String::from_utf8_lossy(name).into_owned();
    (device, frames, word(0), word(8))
}

/// One row for each device and function, the most bytes first.
fn together(rows: Vec<Row>) -> Vec<CallerCount> {
    let mut sums = BTreeMap::new();
    for (device, frames, attempts, bytes) in rows.into_iter().filter(|row| row.2 > 0) {
        let who = match frames.is_empty() {
            true => unnamed("stack-not-kept"),
            false => name_caller(&frames),
        };
        let sum = sums.entry((device, who.function, who.module, who.reason));
        let sum: &mut (u64, u64) = sum.or_default();
        sum.0 = sum.0.saturating_add(attempts);
        sum.1 = sum.1.saturating_add(bytes);
    }
    let rows = sums.into_iter();
    let mut out: Vec<CallerCount> = rows
        .map(|(who, (attempts, bytes))| CallerCount {
            device: who.0,
            function: who.1,
            module: who.2,
            reason: who.3,
            attempts,
            bytes,
        })
        .collect();
    out.sort_by_key(|row| std::cmp::Reverse((row.bytes, row.attempts)));
    out
}

#[cfg(test)]
mod tests {
    use super::{CallerCount, CallerSource, CallerTable, NativeCallers, decode, together};
    use crate::capture::collector::KernelSource;
    use crate::capture::kernel::AyaKernel;
    use crate::platform::runtime::object;
    use crate::platform::trace_offsets::{encode_offsets_table, probe_trace_offsets};
    use memveil_ebpf_common::{MV_BC_FRAMES, MV_BC_ROW_BYTES, MV_LT_FRAME_BYTES};

    fn row(device: &str, (attempts, bytes): (u64, u64), frames: &[&str]) -> [u8; MV_BC_ROW_BYTES] {
        let mut raw = [0u8; MV_BC_ROW_BYTES];
        raw[0..8].copy_from_slice(&attempts.to_le_bytes());
        raw[8..16].copy_from_slice(&bytes.to_le_bytes());
        raw[16..16 + device.len()].copy_from_slice(device.as_bytes());
        raw[80..88].copy_from_slice(&(frames.len() as u64).to_le_bytes());
        for (at, frame) in frames.iter().enumerate() {
            let at = 88 + at * MV_LT_FRAME_BYTES;
            raw[at..at + frame.len()].copy_from_slice(frame.as_bytes());
        }
        raw
    }

    #[test]
    fn stacks_of_one_driver_and_device_are_one_row() {
        let disk = [
            "perf_trace_swiotlb_bounced",
            "swiotlb_tbl_map_single",
            "swiotlb_map",
            "dma_direct_map_phys",
            "dma_map_phys",
            "vring_map_one_sg [virtio_ring]",
            "virtqueue_add_split [virtio_ring]",
            "virtqueue_add_sgs [virtio_ring]",
            "virtblk_add_req [virtio_blk]",
            "virtio_queue_rq [virtio_blk]",
        ];
        let mut deep = disk.to_vec();
        deep.push("blk_mq_dispatch_rq_list");
        let layers = vec!["dma_map_phys"; MV_BC_FRAMES];
        let rows = [
            row("0000:00:05.0", (3, 3000), &disk),
            row("0000:00:05.0", (4, 40960), &deep),
            row("0000:00:06.0", (1, 500), &disk),
            row(
                "eth",
                (1, 64),
                &["swiotlb_tbl_map_single", "0xffffffffc0001234"],
            ),
            row("eth", (2, 10), &layers),
            row("eth", (0, 0), &["never_counted"]),
        ];
        let mut rows: Vec<_> = rows.iter().map(decode).collect();
        rows.push((String::new(), Vec::new(), 5, 7));
        let got = together(rows);
        let got: Vec<_> = got
            .iter()
            .map(|r| {
                let who = (r.function.as_str(), r.module.as_deref(), r.reason.as_str());
                (r.device.as_str(), who, r.attempts, r.bytes)
            })
            .collect();
        let driver = ("virtblk_add_req", Some("virtio_blk"), "named");
        let want = [
            ("0000:00:05.0", driver, 7, 43960),
            ("0000:00:06.0", driver, 1, 500),
            ("eth", ("unknown", None, "symbol-not-found"), 1, 64),
            ("eth", ("unknown", None, "stack-too-deep"), 2, 10),
            ("", ("unknown", None, "stack-not-kept"), 5, 7),
        ];
        assert_eq!(got, want);
    }

    #[test]
    #[ignore = "needs root: tools/vm-root-tests runs it"]
    fn live_callers_name_the_driver_of_every_attempt() {
        let mut kernel = AyaKernel::with_channels(
            object::ATTEMPT.to_vec(),
            "swiotlb",
            "swiotlb_bounced",
            Vec::new(),
            false,
            Vec::new(),
            false,
        );
        let mut callers = NativeCallers::default();
        assert!(kernel.open_session().ok && kernel.load().ok);
        let format = std::fs::read("/sys/kernel/tracing/events/swiotlb/swiotlb_bounced/format");
        let found = probe_trace_offsets(&format.expect("format of the trace event"));
        let (at, end) = (
            [found.loc_off, found.size_off, found.force_off],
            found.fixed_end,
        );
        let table = encode_offsets_table(at[0], at[1], at[2], end);
        assert!(kernel.install_offsets(&table).ok);
        callers
            .start(table.as_slice().try_into().unwrap())
            .expect("counts");
        assert!(kernel.attach().ok);
        callers.set_gate(true).expect("opens");
        assert!(kernel.set_gate(true).ok);
        std::thread::sleep(std::time::Duration::from_secs(3));
        assert!(kernel.set_gate(false).ok);
        callers.set_gate(false).expect("closes");
        assert!(kernel.wait_programs());
        let seen = kernel.read_full_at(0).vals;
        let CallerTable { rows, missed } = callers.read().expect("a table");
        assert_eq!(missed, 0);
        assert!(seen[0] > 0, "no traffic through the bounce buffer");
        let sum = |of: fn(&CallerCount) -> u64| rows.iter().map(of).sum::<u64>();
        // Its gate opens a moment before the other one, and closes after it.
        let more = sum(|row| row.attempts) - seen[0];
        assert!(
            more <= 64,
            "{more} more attempts than the other program saw"
        );
        assert!(sum(|row| row.bytes) >= seen[1]);
        assert_eq!(rows[0].reason, "named", "{rows:?}");
        let disk = |name: &str| name.starts_with("ata_") || name.starts_with("nvme_");
        assert!(
            disk(&rows[0].function) && !rows[0].device.is_empty(),
            "{rows:?}"
        );
        assert!(kernel.close().ok);
    }
}
