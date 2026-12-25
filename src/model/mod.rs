// SPDX-License-Identifier: GPL-3.0-or-later
//! Data model: pure scalar types, validators, document parsing,
//! and canonical encoding.

pub mod callers;
pub mod common;
pub mod encode;
pub mod event;
pub mod exposure;
pub mod fingerprint;
pub mod folder;
pub mod guest;
pub mod identity;
pub mod integrity;
pub mod metric;
pub mod report;
pub mod sample;
pub(crate) mod scan;
pub mod session;
pub mod sharing;
pub mod validate;
pub mod workload;
