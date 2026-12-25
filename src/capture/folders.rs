// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether the disks below the folders of the caller are encrypted. A path is
//! opened to find its mount and goes nowhere else.

use super::block_facts::quality;
use super::exposure_context_scan::SOURCE_ID;
use crate::model::exposure::BaselineSample;
use crate::model::folder::{BASELINE_ID, FolderDisk, SAMPLE_ID};
use crate::platform::block_stack::below_mount;
use crate::platform::dm_table::tables;
use crate::platform::reader::EvidenceReader;
use crate::say::Refusal;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;

/// One look at all folders.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reading {
    pub ts_ns: u64,
    pub states: Vec<FolderDisk>,
}

/// The number of the mount that holds this folder, and the folder: while it is
/// open the kernel gives the number to no other mount. The number of its device
/// does not do: a btrfs subvolume has one of its own.
fn mount_of(folder: &OsStr) -> std::io::Result<(u64, File)> {
    let mut open = std::fs::OpenOptions::new();
    let opened = open
        .read(true)
        .custom_flags(libc::O_PATH | libc::O_DIRECTORY)
        .open(folder)?;
    let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", opened.as_raw_fd()))?;
    let number = info.lines().find_map(|line| line.strip_prefix("mnt_id:"));
    let number = number.and_then(|number| number.trim().parse().ok());
    let number = number.ok_or(ErrorKind::InvalidData)?;
    Ok((number, opened))
}

pub fn read(reader: &EvidenceReader, folders: &[OsString], ts_ns: u64) -> Reading {
    let unknown = |why: &str| FolderDisk::Unknown(why.to_string());
    let state = |folder: &OsString| match mount_of(folder) {
        Ok((mount, _open)) => below_mount(reader, &*tables(reader), mount),
        Err(e) => match e.kind() {
            ErrorKind::NotFound | ErrorKind::NotADirectory => unknown("folder-gone"),
            ErrorKind::PermissionDenied => unknown("folder-denied"),
            _ => unknown("folder-unread"),
        },
    };
    Reading {
        ts_ns,
        states: folders.iter().map(state).collect(),
    }
}

/// The start and the end as two samples; none without a folder.
pub fn samples([open, close]: &[Option<Reading>; 2]) -> Vec<BaselineSample> {
    let sample = |(id, reading): (&str, &Option<Reading>)| {
        let reading = reading.as_ref().filter(|r| !r.states.is_empty())?;
        let all = reading.states.len() as u64;
        let keys = reading.states.iter().zip(1..);
        let known = |state: &FolderDisk| !matches!(state, FolderDisk::Unknown(_));
        Some(BaselineSample {
            sample_id: id.to_string(),
            source_id: SOURCE_ID.to_string(),
            start_ns: reading.ts_ns,
            end_ns: reading.ts_ns,
            counts: keys.map(|(state, n)| (state.key(n), 1)).collect(),
            units: "count".to_string(),
            visited: all,
            returned: all,
            bounded: false,
            quality: quality(reading.states.iter().all(known)),
        })
    };
    let both = [(BASELINE_ID, open), (SAMPLE_ID, close)];
    both.into_iter().filter_map(sample).collect()
}

/// Refuse a folder that is not there. The message has its number, not its path.
pub(crate) fn check(option: &str, folders: &[OsString]) -> Result<(), Refusal> {
    for (folder, number) in folders.iter().zip(1..) {
        let Err(why) = mount_of(folder).map_err(|e| e.kind()) else {
            continue;
        };
        let there = match why {
            ErrorKind::NotFound => "does not exist",
            ErrorKind::NotADirectory => "is not a directory",
            _ => "cannot be opened",
        };
        let reason = format!("{option}: folder {number} of the command line {there}");
        return Err(match why {
            ErrorKind::NotFound | ErrorKind::NotADirectory => {
                Refusal::new(reason, "folder-missing", "name a directory that is there")
            }
            _ => {
                let fix = "name a directory that this user can reach, or use root";
                Refusal::new(reason, "folder-denied", fix)
            }
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::folder::stored;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::TestDir;

    #[test]
    fn a_folder_is_a_number_in_all_that_is_kept_or_said() {
        let dir = TestDir::create("memveil-folders").expect("mkdtemp");
        let at = |name: &str| dir.path().join(name).into_os_string();
        std::fs::create_dir(at("secret")).expect("directory");
        std::fs::write(at("secret-file"), "").expect("file");
        let (mount, _) = mount_of(&at("secret")).expect("a mount");
        for (name, text) in [
            (
                "meta.txt",
                "arch=x86_64\nrelease=7.0.0\neuid=0\n".to_string(),
            ),
            (
                "proc/self/mountinfo",
                format!("{mount} 1 0:40 / /secret rw - nfs4 secret:/x rw\n"),
            ),
        ] {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().expect("parent")).expect("directory");
            std::fs::write(path, text).expect("file");
        }
        let reader = open_evidence_reader(dir.as_str()).expect("opens");
        let folders = [at("secret"), at("secret-gone")];
        let both = [5, 9].map(|ts| Some(read(&reader, &folders, ts)));
        let samples = samples(&both);
        for sample in &samples {
            sample.validate().expect("valid sample");
        }
        assert!(!format!("{samples:?}").contains("secret"));
        let unknown = |why: &str| FolderDisk::Unknown(why.to_string());
        let want = |why| [unknown(why), unknown(why)];
        assert_eq!(
            stored(&samples),
            [want("served-by-the-network"), want("folder-gone")]
        );
        // The end is lost with a recording that did not finish.
        assert_eq!(
            stored(&samples[..1])[0],
            [unknown("served-by-the-network"), unknown("not-recorded")]
        );
        assert_eq!(stored(&[]), Vec::<[FolderDisk; 2]>::new());

        assert_eq!(check("--x", &folders[..1]), Ok(()));
        for (name, want) in [
            (
                "secret-gone",
                "--x: folder 2 of the command line does not exist",
            ),
            (
                "secret-file",
                "--x: folder 2 of the command line is not a directory",
            ),
        ] {
            let no = check("--x", &[at("secret"), at(name)]).unwrap_err();
            assert_eq!((no.reason.as_str(), no.code), (want, "folder-missing"));
            assert!(!no.fix.contains("secret"));
        }
    }

    #[test]
    fn no_folder_leaves_no_sample() {
        let none = || {
            Some(Reading {
                ts_ns: 1,
                states: Vec::new(),
            })
        };
        assert_eq!(samples(&[none(), none()]), Vec::new());
        assert_eq!(samples(&[None, None]), Vec::new());
    }
}
