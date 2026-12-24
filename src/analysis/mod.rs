// SPDX-License-Identifier: GPL-3.0-or-later
//! Offline analysis: pure reducers over validated events plus diagnosis.
//!
//! The [`Analyzer`](engine::Analyzer) feeds one event stream to every
//! tracker and merges their rows into one report. Trackers never touch
//! live readers; diagnosis reads finished reports only.

pub mod attempts;
pub(crate) mod buffer_residency;
pub(crate) mod changes;
pub mod diagnostics;
pub mod engine;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod exposure_compare;
pub mod exposure_context;
pub mod exposure_mappings;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod exposure_policy;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod exposure_quality;
pub(crate) mod exposure_timeline;
pub(crate) mod first_run;
pub(crate) mod gaps;
pub mod journal_conversions;
pub mod journal_findings;
pub mod journal_regions;
pub(crate) mod journal_timing;
pub(crate) mod lifetime_timing;
pub mod mappings;
pub mod metrics;
pub(crate) mod pool_windows;
pub mod pools;
pub mod profile_copy;
pub(crate) mod shared_total;
pub(crate) mod sharing;
pub(crate) mod tdx_phase_timing;

pub mod activity;
