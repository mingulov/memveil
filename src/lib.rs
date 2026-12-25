// SPDX-License-Identifier: GPL-3.0-or-later
//! Shows what memory a Linux guest shares with its host, and traces its I/O.
//!
//! Wire types, the Aya loader, and the CLI surface live in this crate.
//! The tests of the packages compare the engine version string with theirs.
//!
//! Panic policy: fallible production paths return errors and
//! error-handling paths never panic; `expect` appears only
//! beside its stated invariant (a just-checked length, a
//! by-construction state). Tests use `expect` freely.

// The commands write through the functions of `cli`, which know a closed pipe.
#![warn(clippy::print_stdout)]

/// The support sentence as a literal, for `concat!` help texts.
macro_rules! support_line {
    () => {
        "Tested on AMD SEV-SNP on AWS, and on Hyper-V with VBS isolation. AMD SEV, SEV-ES, Intel TDX and Azure confidential VMs are counted too, but nobody has tested them on a real guest."
    };
}

// The modules are private to the program, so a build reports code that
// nothing reaches. `test-door` opens them for the tests; cargo turns it on
// for tests only (see [dev-dependencies]).
#[cfg(feature = "test-door")]
pub mod analysis;
#[cfg(feature = "test-door")]
pub mod bpf;
#[cfg(feature = "test-door")]
pub mod capture;
#[cfg(feature = "test-door")]
pub mod cli;
#[cfg(feature = "test-door")]
pub mod model;
#[cfg(feature = "test-door")]
pub mod platform;
#[cfg(feature = "test-door")]
pub mod render;
#[cfg(feature = "test-door")]
pub mod say;

#[cfg(not(feature = "test-door"))]
mod analysis;
#[cfg(not(feature = "test-door"))]
mod bpf;
#[cfg(not(feature = "test-door"))]
mod capture;
#[cfg(not(feature = "test-door"))]
mod cli;
#[cfg(not(feature = "test-door"))]
mod model;
#[cfg(not(feature = "test-door"))]
mod platform;
mod program;
#[cfg(not(feature = "test-door"))]
mod render;
#[cfg(not(feature = "test-door"))]
mod say;

pub use program::main;

/// What the two helper programs beside `memveil` need.
#[doc(hidden)]
pub mod helpers {
    pub use crate::capture::budget::{AGGREGATE_OVER_BUDGET, BudgetLoader};
    pub use crate::capture::collector::{
        CollectorConfig, budget_gate, select_loaders, startup_guarded,
    };
    pub use crate::model::encode::canonical_commitment;
    pub use crate::model::event::parse_event;
    pub use crate::model::session::parse_session;
    pub use crate::platform::hash::sha256_hex;
}

/// Engine version reported by `--version` and embedded in reports.
///
/// Single-sourced from the package manifest (name plus version).
pub const PRODUCT_VERSION: &str = env!("CARGO_PKG_VERSION");
/// The name and the version, as `memveil --version` prints them.
pub const ENGINE_VERSION: &str = concat!(env!("CARGO_PKG_NAME"), "-", env!("CARGO_PKG_VERSION"));
