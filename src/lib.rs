// SPDX-License-Identifier: GPL-3.0-or-later
//! Shows what memory a Linux guest shares with its host, and traces its I/O.
//!
//! Wire types, the Aya loader, and the CLI surface live in this crate.
//! The engine version string stays byte-identical with the
//! Mojo implementation so packaged artifacts keep matching drift guards.
//!
//! Panic policy: fallible production paths return errors and
//! error-handling paths never panic; `expect` appears only
//! beside its stated invariant (a just-checked length, a
//! by-construction state) or where Mojo traps on the same
//! input. Tests use `expect` freely.

/// The support sentence as a literal, for `concat!` help texts.
#[macro_export]
macro_rules! support_line {
    () => {
        "Tested on AMD SEV-SNP on AWS. Intel TDX and Hyper-V confidential VMs are not supported for shared totals yet."
    };
}

pub mod analysis;
pub mod bpf;
pub mod capture;
pub mod cli;
pub mod model;
pub mod platform;
pub mod render;

/// Engine version reported by `--version` and embedded in reports.
///
/// Single-sourced from the package manifest (name plus version).
pub const ENGINE_VERSION: &str = concat!(env!("CARGO_PKG_NAME"), "-", env!("CARGO_PKG_VERSION"));

/// The one statement of what was tested, for help and docs.
pub const SUPPORT_LINE: &str = support_line!();
