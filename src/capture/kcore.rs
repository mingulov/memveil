// SPDX-License-Identifier: GPL-3.0-or-later
//! The walk of the page tables through `/proc/kcore`: the second way.
//!
//! It needs neither the probe nor the kernel's list of all symbols. The walk
//! is the probe's own code; only the reads differ.

use super::direct_map::{CounterRestore, SweepProbe, WalkAddresses};
use super::page_kinds::SharedRuns;
use crate::platform::kcore::Kcore;
use memveil_ebpf_common::{
    DmConfig, DmEnv, DmRun, MV_DM_CHUNK_SLOTS, MV_DM_CNT_LEN, MV_DM_RUNS_LEN, dm_call_end,
    dm_call_open, dm_call_step,
};
use std::time::{Duration, Instant};

/// Stand for the variables whose values the file gives.
const BASE_AT: u64 = 8;
const MARK_AT: u64 = 16;

/// The open file and where the direct map starts, 0 when that is not known.
pub(crate) struct CoreWalk {
    core: Kcore,
    base: u64,
}

impl CoreWalk {
    pub(crate) fn open(ram: &[(u64, u64)]) -> Option<Self> {
        Kcore::open().map(|core| Self::over(core, ram))
    }

    fn over(core: Kcore, ram: &[(u64, u64)]) -> Self {
        let base = core.direct_map(ram).unwrap_or(0);
        Self { core, base }
    }

    /// The word at this address of the kernel's memory.
    pub(crate) fn word(&self, at: u64) -> Option<u64> {
        self.core.read_word(at)
    }

    /// Where the walk starts, from the file alone.
    pub(crate) fn addresses(&self) -> Option<WalkAddresses> {
        (self.core.root != 0 && self.base != 0).then_some(WalkAddresses {
            root: self.core.root,
            base: BASE_AT,
            mask: MARK_AT,
            kcore: true,
            ..WalkAddresses::default()
        })
    }
}

/// The probe's work done here, over [`CoreWalk`].
pub(crate) struct KcoreProbe<'a> {
    core: &'a CoreWalk,
    cfg: DmConfig,
    totals: [u64; MV_DM_CNT_LEN],
    runs: Vec<DmRun>,
    started: Instant,
    stop: &'a mut dyn FnMut() -> bool,
}

impl<'a> KcoreProbe<'a> {
    pub(crate) fn new(core: &'a CoreWalk, stop: &'a mut dyn FnMut() -> bool) -> Self {
        Self {
            core,
            cfg: DmConfig::default(),
            totals: [0; MV_DM_CNT_LEN],
            runs: vec![DmRun::default(); MV_DM_RUNS_LEN],
            started: Instant::now(),
            stop,
        }
    }
}

impl DmEnv for KcoreProbe<'_> {
    fn read(&self, addr: u64) -> Option<u64> {
        match addr {
            BASE_AT => Some(self.core.base),
            MARK_AT => Some(self.core.core.mark),
            _ => self.core.core.read_word(addr),
        }
    }
    fn add(&mut self, idx: usize, n: u64) {
        self.totals[idx] = self.totals[idx].wrapping_add(n);
    }
    fn config(&mut self) -> Option<&mut DmConfig> {
        Some(&mut self.cfg)
    }
    fn piece(&mut self, at: u32) -> Option<&mut DmRun> {
        self.runs.get_mut(at as usize)
    }
}

impl CounterRestore for KcoreProbe<'_> {
    fn restore(&mut self, snapshot: &[u64; MV_DM_CNT_LEN]) -> bool {
        self.totals = *snapshot;
        true
    }
}

impl SweepProbe for KcoreProbe<'_> {
    fn totals(&mut self) -> Option<[u64; MV_DM_CNT_LEN]> {
        Some(self.totals)
    }
    fn config(&mut self) -> Option<DmConfig> {
        Some(self.cfg)
    }
    fn install(&mut self, cfg: &DmConfig) -> bool {
        self.cfg = *cfg;
        true
    }
    fn run(&mut self) -> Option<u32> {
        let mut call = match dm_call_open(self) {
            Ok(call) => call,
            Err(code) => return Some(code as u32),
        };
        for _ in 0..MV_DM_CHUNK_SLOTS {
            if dm_call_step(&mut call, self) {
                break;
            }
        }
        Some(dm_call_end(&call, true, self) as u32)
    }
    fn runs(&mut self) -> Option<SharedRuns> {
        let mut runs = std::mem::take(&mut self.runs);
        runs.truncate(self.cfg.listed as usize);
        Some(SharedRuns {
            runs,
            more: self.cfg.listed as usize > MV_DM_RUNS_LEN,
        })
    }
    fn elapsed(&mut self) -> Duration {
        self.started.elapsed()
    }
    fn stopped(&mut self) -> bool {
        (self.stop)()
    }
}

#[cfg(test)]
#[path = "kcore_tests.rs"]
mod tests;
