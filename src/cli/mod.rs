// SPDX-License-Identifier: GPL-3.0-or-later
//! Command-line verbs: argument parsing, dispatch helpers, and reporting.
//!
//! Each verb keeps its own parsing and usage next to its runner.
//! `report` additionally hosts the shared CLI infrastructure every
//! verb builds on: exit codes, scrubbed stderr writers, diagnostic
//! escaping, and refusal lines.

#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod compare;
pub mod doctor;
pub mod durations;
pub mod profile;
mod profile_copy;
pub mod record;
pub mod report;
pub mod shared;
pub(crate) mod since;
mod source_quality;
pub mod top;
mod virtio_hook_mix;

pub mod activity;
