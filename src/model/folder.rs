// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether the disk below a folder is encrypted, as a recording keeps it: a
//! number for the folder, never its path.

use super::exposure::BaselineSample;

/// The samples with one count for each folder, at the start and at the end.
pub(crate) const BASELINE_ID: &str = "folder-disk-baseline";
pub(crate) const SAMPLE_ID: &str = "folder-disk";
/// Most folders of one recording.
pub(crate) const MAX_FOLDERS: usize = 16;

/// What is below one folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FolderDisk {
    /// Every path to a device passes dm-crypt with a real cipher.
    Encrypted,
    Plain,
    /// Nobody can tell, and the code of why.
    Unknown(String),
}

impl FolderDisk {
    /// The key of the count of the folder with this number, from 1.
    pub(crate) fn key(&self, number: usize) -> String {
        match self {
            Self::Encrypted => format!("folder-{number}-encrypted"),
            Self::Plain => format!("folder-{number}-plain"),
            Self::Unknown(why) => format!("folder-{number}-unknown-{}", why.replace('_', "-")),
        }
    }

    fn read(key: &str, number: usize) -> Option<Self> {
        let state = key.strip_prefix(&format!("folder-{number}-"))?;
        match state {
            "encrypted" => Some(Self::Encrypted),
            "plain" => Some(Self::Plain),
            _ => Some(Self::Unknown(state.strip_prefix("unknown-")?.to_string())),
        }
    }
}

/// The state at the start and at the end of each folder, in the order of the
/// command line. What only one of the two has is unknown in the other.
pub(crate) fn stored(samples: &[BaselineSample]) -> Vec<[FolderDisk; 2]> {
    let of = |id: &str, number: usize| {
        let sample = samples.iter().find(|sample| sample.sample_id == id)?;
        let mut keys = sample.counts.iter().map(|(key, _)| key);
        keys.find_map(|key| FolderDisk::read(key, number))
    };
    let both = |number| [of(BASELINE_ID, number), of(SAMPLE_ID, number)];
    (1..=MAX_FOLDERS)
        .map(both)
        .take_while(|both| *both != [None, None])
        .map(|both| both.map(|one| one.unwrap_or(FolderDisk::Unknown("not-recorded".into()))))
        .collect()
}
