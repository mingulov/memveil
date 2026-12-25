// SPDX-License-Identifier: GPL-3.0-or-later
//! A file that is written under a temporary name and gets its own name when it
//! is whole. What exists is never replaced, and a failure leaves nothing.

use crate::say::Refusal;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// renameat2: fail when the new name is taken.
const NOREPLACE: u32 = 1;

pub(crate) struct NewFile {
    file: File,
    temporary: PathBuf,
    path: PathBuf,
}

impl NewFile {
    /// Open it below its temporary name; `option` is where its name came from.
    pub(crate) fn create(path: &Path, option: &str) -> Result<Self, Refusal> {
        let refuse = |why: &str, code, fix: &str| {
            let reason = format!("cannot write the file of {option}: {why}");
            Refusal::new(reason, code, format!("{fix} with {option}"))
        };
        let elsewhere = "name a file in a directory that you can write to";
        let denied = |e: io::Error| match e.kind() {
            ErrorKind::StorageFull | ErrorKind::QuotaExceeded => refuse(
                "no space left",
                "no-space",
                "make room there, or name a file on another file system",
            ),
            _ => refuse(&e.to_string(), "output-denied", elsewhere),
        };
        match std::fs::symlink_metadata(path) {
            Ok(_) => {
                return Err(refuse(
                    "it already exists",
                    "output-exists",
                    "name a new file",
                ));
            }
            Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
            Err(e) => return Err(denied(e)),
        }
        let above = match path.parent() {
            Some(above) if above != Path::new("") => above,
            _ => Path::new("."),
        };
        if path.file_name().is_none() || !above.is_dir() {
            return Err(refuse(
                "the directory above it does not exist",
                "output-parent-missing",
                "create that directory, or name another file",
            ));
        }
        let mut number = 0;
        loop {
            // Another one can be left from a process that was killed.
            let name = format!(".memveil-{}-{number}.tmp", std::process::id());
            let temporary = above.join(name);
            let mut open = OpenOptions::new();
            open.write(true).create_new(true).mode(0o600);
            match open.open(&temporary) {
                Ok(file) => {
                    return Ok(Self {
                        file,
                        temporary,
                        path: path.to_path_buf(),
                    });
                }
                Err(e) if e.kind() == ErrorKind::AlreadyExists && number < 100 => number += 1,
                Err(e) => return Err(denied(e)),
            }
        }
    }

    /// Give the whole file its name, unless something has that name by now.
    pub(crate) fn publish(self) -> io::Result<()> {
        self.file.sync_all()?;
        match std::fs::hard_link(&self.temporary, &self.path) {
            Err(e) if e.kind() != ErrorKind::AlreadyExists => {
                // FAT and some shares have no second names.
                rename_new(&self.temporary, &self.path)
            }
            done => done,
        }
    }
}

/// Rename, unless something has the new name. A file system that does not know
/// this form, as NFS, gets a look and a plain rename.
fn rename_new(from: &Path, to: &Path) -> io::Result<()> {
    let old = CString::new(from.as_os_str().as_bytes())?;
    let new = CString::new(to.as_os_str().as_bytes())?;
    let here = libc::AT_FDCWD;
    // SAFETY: two terminated names; the call returns 0 or -1.
    let done = unsafe {
        let (old, new) = (old.as_ptr(), new.as_ptr());
        libc::syscall(libc::SYS_renameat2, here, old, here, new, NOREPLACE)
    };
    if done == 0 {
        return Ok(());
    }
    let refused = io::Error::last_os_error();
    if refused.raw_os_error() != Some(libc::EINVAL) {
        return Err(refused);
    }
    match std::fs::symlink_metadata(to) {
        Err(e) if e.kind() == ErrorKind::NotFound => std::fs::rename(from, to),
        Err(e) => Err(e),
        Ok(_) => Err(ErrorKind::AlreadyExists.into()),
    }
}

impl Write for NewFile {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.file.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

impl Drop for NewFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.temporary);
    }
}

#[cfg(test)]
mod tests {
    use super::{NewFile, rename_new};
    use crate::platform::test_support::TestDir;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    #[test]
    fn a_rename_replaces_nothing() {
        let tmp = TestDir::create("memveil-new-file").expect("dir");
        let at = |name: &str| tmp.path().join(name);
        std::fs::write(at("a"), "new").unwrap();
        std::fs::write(at("b"), "old").unwrap();
        let taken = rename_new(&at("a"), &at("b")).unwrap_err();
        assert_eq!(taken.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(at("b")).unwrap(), b"old");
        rename_new(&at("a"), &at("c")).unwrap();
        assert_eq!(names(tmp.path()), ["b", "c"]);
    }

    fn names(dir: &Path) -> Vec<String> {
        let list = std::fs::read_dir(dir).expect("list");
        let mut names: Vec<String> = list
            .map(|entry| entry.expect("entry").file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn a_file_gets_its_name_when_it_is_whole() {
        let tmp = TestDir::create("memveil-new").expect("dir");
        let path = tmp.path().join("out");
        let mut new = NewFile::create(&path, "--output").unwrap();
        new.write_all(b"half").unwrap();
        assert!(!path.exists());
        assert_eq!(names(tmp.path()).len(), 1);
        drop(new);
        assert!(names(tmp.path()).is_empty());
        let mut new = NewFile::create(&path, "--output").unwrap();
        new.write_all(b"whole").unwrap();
        new.publish().unwrap();
        assert_eq!(names(tmp.path()), ["out"]);
        assert_eq!(std::fs::read(&path).unwrap(), b"whole");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn nothing_that_exists_is_replaced() {
        let tmp = TestDir::create("memveil-new").expect("dir");
        let path = tmp.path().join("out");
        let mut late = NewFile::create(&path, "--output").unwrap();
        late.write_all(b"new").unwrap();
        std::fs::write(&path, "old").unwrap();
        assert!(late.publish().is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"old");
        assert_eq!(names(tmp.path()), ["out"]);
        std::os::unix::fs::symlink("nowhere", tmp.path().join("link")).unwrap();
        for (name, code) in [
            ("out", "output-exists"),
            ("link", "output-exists"),
            ("out/x", "output-parent-missing"),
            ("none/x", "output-parent-missing"),
            ("", "output-exists"),
        ] {
            let no = NewFile::create(&tmp.path().join(name), "--junit").err();
            let no = no.unwrap_or_else(|| panic!("{name}"));
            assert_eq!(no.code, code, "{name}");
            assert!(no.reason.contains("--junit") && no.fix.contains("--junit"));
        }
        // SAFETY: pure id query.
        if unsafe { libc::geteuid() } != 0 {
            let closed = tmp.path().join("closed");
            std::fs::create_dir(&closed).unwrap();
            std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o500)).unwrap();
            let no = NewFile::create(&closed.join("x"), "--output")
                .err()
                .unwrap();
            assert_eq!(no.code, "output-denied");
        }
    }
}
