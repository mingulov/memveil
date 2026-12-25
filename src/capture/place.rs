// SPDX-License-Identifier: GPL-3.0-or-later
//! The place of a recording: checked before anything is loaded, because a
//! start takes seconds. The writer checks again when it creates the directory.

use crate::platform::prechecks;
use std::ffi::CString;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::path::Path;

use super::writer::FINALIZE_RESERVE_BYTES;

/// Why nothing is recorded: reason, code and fix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub(crate) why: String,
    pub(crate) code: &'static str,
    pub(crate) fix: &'static str,
}

fn refuse(why: impl Into<String>, code: &'static str, fix: &'static str) -> Result<(), Refusal> {
    Err(Refusal {
        why: why.into(),
        code,
        fix,
    })
}

const ELSEWHERE: &str = "name a directory on a local disk with --output";

/// Room for the reserve and the first lines.
const LEAST_BYTES: u64 = FINALIZE_RESERVE_BYTES + (1 << 20);

/// Whether `output` can be made, kept private and filled.
pub(crate) fn check_output(output: &str) -> Result<(), Refusal> {
    let path = Path::new(output);
    match std::fs::symlink_metadata(path) {
        Ok(_) => {
            return refuse(
                "the output already exists",
                "output-exists",
                "name a new directory with --output",
            );
        }
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
        Err(e) => {
            return refuse(
                format!("cannot create the output: {e}"),
                "output-denied",
                "name a directory that you can write to with --output",
            );
        }
    }
    let above = match path.parent() {
        Some(above) if above != Path::new("") => above,
        _ => Path::new("."),
    };
    if !above.is_dir() {
        return refuse(
            "cannot create the output: the directory above it does not exist",
            "output-parent-missing",
            "create that directory, or name another one with --output",
        );
    }
    // A name of its own: who waits for the output sees only the real one.
    let trial = above.join(format!(".memveil-{}", std::process::id()));
    match std::fs::DirBuilder::new().mode(0o700).create(&trial) {
        Ok(()) => {
            let checked = check_trial(&trial);
            let _ = std::fs::remove_dir(&trial);
            checked
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => refuse(
            "cannot create the output: cannot write to the directory above it",
            "output-denied",
            "name a directory that you can write to with --output",
        ),
        Err(e) if e.kind() == ErrorKind::StorageFull => no_space(0),
        Err(e) => refuse(
            format!("cannot create the output: {e}"),
            "output-denied",
            "name a directory that you can write to with --output",
        ),
    }
}

fn check_trial(trial: &Path) -> Result<(), Refusal> {
    let Ok(made) = std::fs::symlink_metadata(trial) else {
        return Ok(());
    };
    // SAFETY: pure id query.
    if made.uid() != unsafe { libc::geteuid() } {
        return refuse(
            "a new directory there belongs to another user, as on a network share or a shared folder",
            "output-not-private",
            ELSEWHERE,
        );
    }
    if made.mode() & 0o077 != 0 {
        return refuse(
            "the file system of the output cannot keep a recording private (FAT and exFAT cannot)",
            "output-not-private",
            ELSEWHERE,
        );
    }
    match free_bytes(trial) {
        Some(free) if free < LEAST_BYTES => no_space(free),
        _ => Ok(()),
    }
}

fn no_space(free: u64) -> Result<(), Refusal> {
    refuse(
        format!(
            "no space left for the output: {} MiB free, a recording needs {} MiB while it runs",
            free >> 20,
            LEAST_BYTES >> 20
        ),
        "no-space",
        "make room there, or name a directory on another file system with --output",
    )
}

/// What this user can still write there; none when the file system does not say.
fn free_bytes(path: &Path) -> Option<u64> {
    let name = CString::new(path.as_os_str().as_bytes()).ok()?;
    // SAFETY: an all-zero statvfs is a valid value.
    let mut found: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a terminated path and a live struct.
    if unsafe { libc::statvfs(name.as_ptr(), &mut found) } != 0 || found.f_blocks == 0 {
        return None;
    }
    let blocks = if may_use_reserve() {
        found.f_bfree
    } else {
        found.f_bavail
    };
    Some(blocks.saturating_mul(found.f_frsize))
}

/// Are the blocks that a file system keeps back for this process too? The
/// root of a container often has no right to them.
fn may_use_reserve() -> bool {
    const CAP_SYS_RESOURCE: u32 = 24;
    let first_space =
        std::fs::read(prechecks::P_UID_MAP).map_or(true, |map| prechecks::is_init_uidmap(&map));
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let rights = (status.lines())
        .find_map(|line| line.strip_prefix("CapEff:"))
        .and_then(|rights| u64::from_str_radix(rights.trim(), 16).ok());
    first_space && rights.is_some_and(|rights| rights >> CAP_SYS_RESOURCE & 1 == 1)
}

#[cfg(test)]
mod tests {
    use super::check_output;
    use crate::platform::test_support::TestDir;
    use std::os::unix::fs::PermissionsExt;

    fn code(output: &str) -> &'static str {
        check_output(output).map_or_else(|no| no.code, |()| "")
    }

    #[test]
    fn a_place_is_checked_before_anything_is_loaded() {
        let tmp = TestDir::create("memveil-place").expect("test dir");
        let at = |name: &str| format!("{}/{name}", tmp.as_str());
        std::fs::write(at("file"), "").expect("file");
        std::fs::create_dir(at("closed")).expect("dir");
        std::fs::set_permissions(at("closed"), std::fs::Permissions::from_mode(0o500))
            .expect("mode");
        assert_eq!(code(&at("new")), "");
        assert_eq!(code(&at("file")), "output-exists");
        assert_eq!(code(&at("file/new")), "output-parent-missing");
        assert_eq!(code(&at("none/new")), "output-parent-missing");
        assert_eq!(code(&at(&"x".repeat(300))), "output-denied");
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(code(&at("closed/new")), "output-denied");
        }
        // Nothing of the check stays.
        let names = |dir: &str| std::fs::read_dir(dir).expect("list").count();
        assert_eq!((names(tmp.as_str()), names(&at("closed"))), (2, 0));
    }
}
