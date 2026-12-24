// SPDX-License-Identifier: GPL-3.0-or-later
//! Platform adapters: syscall and file interfaces for capture.

pub mod artifact_files;
pub mod block_stack;
pub mod btf;
pub mod built_in_profiles;
pub mod capturefiles;
pub mod clock;
pub mod dm_table;
pub mod evidence;
pub mod gzip;
pub mod hash;
pub mod host_profile;
pub mod iterator;
pub mod journal_profile;
pub mod kernelgate;
pub mod live_hooks;
pub mod narrow;
pub mod outcome;
#[allow(dead_code)] // tests reach parts of it that the program does not
pub mod policy_reader;
pub mod prechecks;
pub mod preflight;
pub mod profiles;
pub mod reader;
pub mod runtime;
pub mod signal;
pub mod stdout;
pub mod tracefs;

#[cfg(test)]
pub(crate) mod test_support {
    //! Shared test-only helpers for the platform adapter suites.
    //!
    //! Fixture trees live in the repository's `tests/fixtures/`
    //! directory; unit tests resolve them through [`repo_root`].
    //! Tests that need a scratch tree use [`TestDir`].

    use std::ffi::CStr;
    use std::path::PathBuf;

    /// Repository root: the crate manifest lives at the repository root.
    pub(crate) fn repo_root() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
    }

    /// Name, good object, offset, bytes that must be there, bytes that
    /// replace them.
    type ElfPatch = (
        &'static str,
        &'static str,
        usize,
        &'static [u8],
        &'static [u8],
    );

    /// Broken objects as one patch of a good one.
    #[rustfmt::skip]
    const ELF_PATCHES: &[ElfPatch] = &[
        ("badarch.o", "ok.o", 18, b"\xf7", b"\x3e"),
        ("badmap.o", "ok.o", 10892, b"\x06", b"\x07"),
        ("badoff.o", "ok.o", 11084, b"\x01", b"\x02"),
        ("badring.o", "ok.o", 11370, b"\x80", b"\x40"),
        ("badsec.o", "ok.o", 29342, b"tracepoint", b"kprobe____"),
        ("emptysec.o", "ok.o", 29664, b"\xb0\x12", b"\x00\x00"),
        ("extern.o", "ok.o", 11048, b"\x01", b"\x02"),
        ("mapsrange.o", "ok.o", 29784, b"\xf0\x12", b"\x40\x7a"),
        ("nobtf.o", "ok.o", 29420, b"B", b"X"),
        ("nodatasec.o", "ok.o", 15056, b"a", b"X"),
        ("nooff.o", "ok.o", 11705, b"o", b"X"),
        ("nosym.o", "ok.o", 29111, b"\x6d", b"\x7f"),
        ("typemaps.o", "ok.o", 29764, b"\x01", b"\x08"),
        ("unlisted.o", "ok.o", 11536, b"\x0e", b"\x00"),
        ("zerosym.o", "ok.o", 21576, b"\xb0\x12", b"\x00\x00"),
        ("cp-nonpow2.o", "cp-ok.o", 61956, b"\x00\x00\x00\x02", b"\xe8\x03\x00\x00"),
        ("cp-wrongsec.o", "cp-ok.o", 118954, b"fentry", b"kprobe"),
        ("lc-wrongsec.o", "lc-ok.o", 305973, b"fentry", b"kprobe"),
    ];

    /// One object of `tests/fixtures/elf/`, or a patched copy of one.
    pub(crate) fn elf_fixture(name: &str) -> Vec<u8> {
        let patch = ELF_PATCHES.iter().find(|patch| patch.0 == name);
        let file = patch.map_or(name, |patch| patch.1);
        let path = repo_root().join("tests/fixtures/elf").join(file);
        let mut raw =
            std::fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        if let Some((_, _, at, old, new)) = patch {
            assert_eq!(&raw[*at..at + old.len()], *old, "{name}: {file} changed");
            raw[*at..at + new.len()].copy_from_slice(new);
        }
        raw
    }

    /// Gate fixture directory for one gate fixture name.
    pub(crate) fn gate_fixture(name: &str) -> String {
        repo_root()
            .join("tests/fixtures/gate")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    /// Capability fixture directory for one capabilities fixture name.
    pub(crate) fn capabilities_fixture(name: &str) -> String {
        repo_root()
            .join("tests/fixtures/capabilities")
            .join(name)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    /// Unique scratch directory under `/tmp`, removed on drop (best effort).
    pub(crate) struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        /// Create a fresh scratch directory with the given name prefix.
        pub(crate) fn create(prefix: &str) -> std::io::Result<TestDir> {
            let mut template = format!("/tmp/{prefix}-XXXXXX").into_bytes();
            template.push(0);
            // SAFETY: mkdtemp mutates the NUL-terminated template in place
            // and returns NULL on failure; the buffer outlives the call.
            let created = unsafe { libc::mkdtemp(template.as_mut_ptr().cast::<libc::c_char>()) };
            if created.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            // SAFETY: mkdtemp replaced the XXXXXX suffix with a NUL-terminated
            // ASCII name on success.
            let path = unsafe { CStr::from_ptr(created) }
                .to_str()
                .map_err(std::io::Error::other)?
                .to_string();
            Ok(TestDir {
                path: PathBuf::from(path),
            })
        }

        /// The scratch directory path.
        pub(crate) fn path(&self) -> &std::path::Path {
            &self.path
        }

        /// The scratch directory path as a string.
        pub(crate) fn as_str(&self) -> &str {
            self.path.to_str().expect("scratch path must be UTF-8")
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }
}
