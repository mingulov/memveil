// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline analysis: pure reducers over validated events plus diagnosis.
//!
//! The [`Analyzer`](engine::Analyzer) feeds one event stream to every
//! tracker and merges their rows into one report. Trackers never touch
//! live readers; diagnosis reads finished reports only.

pub mod attempts;
pub(crate) mod bounds;
pub(crate) mod changes;
pub mod complete;
pub mod diagnostics;
pub mod engine;
pub(crate) mod exposure_timeline;
pub(crate) mod first_run;
pub(crate) mod gaps;
pub mod mappings;
pub mod metrics;
pub(crate) mod pool_windows;
pub mod pools;
pub(crate) mod sampled;
pub(crate) mod shared_total;
pub(crate) mod sharing;

pub mod activity;
