// SPDX-License-Identifier: GPL-3.0-or-later
//! Command-line verbs: argument parsing, dispatch helpers, and reporting.
//!
//! Each verb has its table of options and its help next to its runner;
//! `options` has the one parser that reads the tables.
//! `report` additionally hosts the shared CLI infrastructure every
//! verb builds on: exit codes, scrubbed stderr writers, diagnostic
//! escaping, and refusal lines.

pub mod doctor;
mod doctor_page;
pub mod durations;
mod junit;
mod limits;
pub(crate) mod options;
pub(crate) mod pack;
pub mod record;
pub mod report;
pub mod shared;
pub(crate) mod since;
mod sizes;

pub mod activity;
