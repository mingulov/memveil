// SPDX-License-Identifier: GPL-3.0-or-later
//! Aya-based loader for the probe objects.
//!
//! One [`Session`](session::Session) owns one channel object (attempt,
//! lifecycle, or copy): open parses and sanity-checks the ELF, load creates
//! the kernel maps and verifies their live geometry, attach loads and links
//! the frozen per-channel programs, and poll drains decoded frames from the
//! channel ring.

pub mod attach;
pub mod btf;
pub mod maps;
pub mod module;
pub mod offsets;
pub mod poll;
pub mod session;

pub use attach::{AttachKind, AttachSpec, copy_specs, lifecycle_specs};
pub use offsets::{resolve_copy_offsets, verify_lifecycle_dirs};
pub use poll::Frame;
pub use session::{Channel, Session, SessionError};
