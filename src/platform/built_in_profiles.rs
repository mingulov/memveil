// SPDX-License-Identifier: GPL-3.0-or-later
//! The shipped profile tree inside the program.
//!
//! One downloaded file runs without a `profiles/` directory. The list
//! is explicit, so a build never picks up a local profile; a test
//! compares it with `profiles/` in both directions.

macro_rules! shipped {
    ($($name:literal,)*) => {
        /// The shipped files as (path under `profiles/`, bytes).
        pub const FILES: &[(&str, &[u8])] =
            &[$(($name, include_bytes!(concat!("../../profiles/", $name)))),*];
    };
}

shipped! {
    "explicit/linux-7.0.14-x86-buffers-events-only.json",
    "explicit/linux-x86-64-dma-page-coherent.json",
    "exposure/catalog.json",
    "exposure/exposure-cells.json",
    "host-candidates/linux-7.0.14-x86-host-hyperv-snp-host.json",
    "host-candidates/linux-7.0.14-x86-host-hyperv-snp-paravisor.json",
    "host-candidates/linux-7.0.14-x86-host-hyperv-tdx-host.json",
    "host-candidates/linux-7.0.14-x86-host-hyperv-tdx-paravisor.json",
    "host-candidates/linux-7.0.14-x86-host-provisional.json",
    "host-candidates/linux-7.0.14-x86-host-snp.json",
    "host-candidates/linux-7.0.14-x86-host-tdx.json",
    "journal-candidates/linux-7.0.14-x86-journal-hyperv-snp-host.json",
    "journal-candidates/linux-7.0.14-x86-journal-hyperv-snp-paravisor.json",
    "journal-candidates/linux-7.0.14-x86-journal-hyperv-tdx-host.json",
    "journal-candidates/linux-7.0.14-x86-journal-hyperv-tdx-paravisor.json",
    "journal-candidates/linux-7.0.14-x86-journal-provisional.json",
    "journal-candidates/linux-7.0.14-x86-journal-snp.json",
    "journal-candidates/linux-7.0.14-x86-journal-tdx.json",
    "linux-7.0.14-x86-buffers-ordinary.json",
    "linux-7.0.14-x86-dma-ordinary.json",
    "linux-7.0.14-x86-lifetimes-hyperv-snp-host.json",
    "linux-7.0.14-x86-lifetimes-hyperv-snp-paravisor.json",
    "linux-7.0.14-x86-lifetimes-hyperv-tdx-host.json",
    "linux-7.0.14-x86-lifetimes-hyperv-tdx-paravisor.json",
    "linux-7.0.14-x86-lifetimes-snp.json",
    "linux-7.0.14-x86-lifetimes-tdx.json",
    "linux-x86_64-6plus-reference.json",
    "linux-x86_64-7.0-reference.json",
    "manifest.txt",
}

/// Directory name of this set. No argument can spell it: argv words
/// hold no NUL.
pub const DIR: &str = "\0built-in";

/// True when `value` is the id of a shipped profile: files are named
/// after their id.
pub fn is_id(value: &str) -> bool {
    FILES.iter().any(|(file, _)| {
        let name = file.rsplit('/').next().unwrap_or(file);
        name.strip_suffix(".json") == Some(value)
    })
}

/// The bytes of `path` when it names a file of this set.
pub fn read(path: &str) -> Option<&'static [u8]> {
    let name = path.strip_prefix(DIR)?.strip_prefix('/')?;
    FILES
        .iter()
        .find(|(file, _)| *file == name)
        .map(|(_, data)| *data)
}
