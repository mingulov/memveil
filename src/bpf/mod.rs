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
pub(crate) mod link;
pub mod maps;
pub mod module;
pub mod offsets;
pub mod poll;
pub mod refusal;
pub mod session;
pub mod wait;

use crate::platform::btf::{KERNEL_BTF, MAX_KERNEL_BTF_BYTES, known_btf};
use crate::platform::reader::{EvidenceError, read_host_file};

/// The type data of the running kernel as every reader here knows it.
pub(crate) fn kernel_btf() -> Result<Vec<u8>, EvidenceError> {
    read_host_file(KERNEL_BTF, "btf", MAX_KERNEL_BTF_BYTES).map(known_btf)
}

/// The same for the loader.
pub(crate) fn kernel_types() -> Result<aya::Btf, aya::BtfError> {
    let read = std::fs::read(KERNEL_BTF).map_err(|error| aya::BtfError::FileError {
        path: KERNEL_BTF.into(),
        error,
    })?;
    aya::Btf::parse(&known_btf(read), aya::Endianness::default())
}

pub use attach::{AttachKind, AttachSpec, copy_specs, lifecycle_specs};
pub use offsets::{resolve_copy_offsets, verify_lifecycle_dirs};
pub use poll::Frame;
pub use refusal::KernelNo;
pub use session::{Channel, Session, SessionError};
