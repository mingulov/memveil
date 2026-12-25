// SPDX-License-Identifier: GPL-3.0-or-later
//! The block stack reading as facts and one count sample of the
//! `exposure-context` source. Mount paths are never carried.

use crate::capture::exposure_context_scan::{NATIVE_OBSERVED, SOURCE_ID};
use crate::model::exposure::{
    BLOCK_SCANNER, BaselineSample, ChannelQuality, ExposureFact, LENGTH_NONE, Quality,
};
use crate::platform::block_stack::{BlockStack, Consumer, Protection, Served, ServedBy};
use crate::platform::dm_ima::{self, Measured};
use std::collections::HashMap;
use std::mem::{Discriminant, discriminant};

/// Entries of one state kept by name; the counts have all.
const MAX_NAMED: usize = 64;

/// Count sample beside the resample counts: the end of the recording.
pub const SAMPLE_ID: &str = "block-stack-count";
/// The counts of the start, without names.
pub const BASELINE_ID: &str = "block-stack-count-baseline";
/// Count: 1 when the disks at the end are not those of the start.
pub const CHANGED: &str = "block-changed";
/// Count: 1 when a part of the start was not read, so that is not known.
pub const START_UNREAD: &str = "block-start-unread";
/// Count: 1 when the end could not be read, and all here is from the start.
pub const READ_AT_START: &str = "block-read-at-start";

/// Sample with the tables that the kernel measured while recording. There is
/// none without such a table, or when nobody could read the kernel's list.
pub const TABLES_ID: &str = "disk-tables-measured";
/// Count: tables of device-mapper that were loaded, each once at least.
pub const TABLE_LOADS: &str = "dm-table-loads";

/// One reading of the kernel's list of measurements and when it was taken.
pub type Tables = (u64, Measured);

pub fn table_loads([open, close]: &[Option<Tables>; 2]) -> Option<BaselineSample> {
    let ((start_ns, start), (end_ns, end)) = ((*open)?, (*close)?);
    let loads = dm_ima::between(start, end)?;
    Some(BaselineSample {
        sample_id: TABLES_ID.to_string(),
        source_id: SOURCE_ID.to_string(),
        start_ns,
        end_ns,
        counts: vec![(TABLE_LOADS.to_string(), loads)],
        units: "count".to_string(),
        visited: loads,
        returned: loads,
        bounded: false,
        quality: quality(true),
    })
}

/// One reading and when it was taken.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockReading {
    pub ts_ns: u64,
    pub stack: BlockStack,
}

pub(super) fn quality(complete: bool) -> Quality {
    let (status, loss) = if complete {
        ("complete_for_scope", Some(0))
    } else {
        ("partial", None)
    };
    std::array::from_fn(|_| ChannelQuality {
        status: status.to_string(),
        loss,
    })
}

/// `block-<role>-<state>-<fstype>-<device>`; only the device may hold `-`.
fn kind(consumer: &Consumer) -> String {
    let state = match &consumer.protection {
        Protection::Crypt => "crypt".to_string(),
        Protection::NullCipher => "nullcipher".to_string(),
        Protection::CryptUnread => "cipherunread".to_string(),
        Protection::Unknown(why) => format!("unknown_{why}"),
        Protection::Plain | Protection::Skipped => "plain".to_string(),
    };
    format!(
        "block-{}-{state}-{}-{}",
        consumer.role, consumer.fstype, consumer.device
    )
}

/// `served-<role>-<by>-<fstype>`; a program is only counted.
fn served_kind(served: &Served) -> Option<String> {
    let by = match served.by {
        ServedBy::Host => "host",
        ServedBy::Network => "network",
        ServedBy::Program => return None,
    };
    Some(format!("served-{}-{by}-{}", served.role, served.fstype))
}

/// Count one more entry of this variant, whatever it carries.
fn below_limit<T>(seen: &mut HashMap<Discriminant<T>, usize>, state: &T) -> bool {
    let seen = seen.entry(discriminant(state)).or_default();
    *seen += 1;
    *seen <= MAX_NAMED
}

/// The readings at the start and at the end.
#[derive(Debug, Default)]
pub struct BlockReadings {
    pub open: Option<BlockReading>,
    pub close: Option<BlockReading>,
}

impl BlockReadings {
    /// The one that the recording shows, and whether it is of the end. An end
    /// that hides what the start had does not count.
    fn shown(&self) -> Option<(&BlockReading, bool)> {
        let unread = |reading: &BlockReading| reading.stack.tables_unread;
        match (&self.open, &self.close) {
            (Some(open), Some(close)) if unread(close) > unread(open) => Some((open, false)),
            (_, Some(close)) => Some((close, true)),
            (open, None) => open.as_ref().map(|open| (open, false)),
        }
    }

    pub fn facts(&self) -> Vec<ExposureFact> {
        let shown = self.shown();
        shown.map_or(Vec::new(), |(reading, closed)| reading.facts(closed))
    }

    /// When the last reading that the recording has was taken.
    pub fn last_ns(&self) -> u64 {
        self.shown().map_or(0, |(reading, _)| reading.ts_ns)
    }

    pub fn samples(&self) -> Vec<BaselineSample> {
        let Some((reading, closed)) = self.shown() else {
            return Vec::new();
        };
        let mut shown = reading.sample();
        let mut out = Vec::new();
        if !closed {
            shown.counts.push((READ_AT_START.to_string(), 1));
        } else if let Some(open) = &self.open {
            let differ = disks(open) != disks(reading);
            let missing = |r: &BlockReading| [r.stack.tables_unread, r.stack.not_listed];
            // The same view twice is no news.
            let unread = missing(open) != [0; 2] && (differ || missing(open) != missing(reading));
            let changed = differ && !unread;
            shown.counts.push((CHANGED.to_string(), changed.into()));
            shown.counts.push((START_UNREAD.to_string(), unread.into()));
            // Nobody finds names of the start here.
            out.push(BaselineSample {
                sample_id: BASELINE_ID.to_string(),
                ..open.sample()
            });
        }
        out.push(shown);
        out
    }
}

/// The disks in an order that a new number of a device does not change.
fn disks(reading: &BlockReading) -> Vec<String> {
    let mut all: Vec<_> = reading.stack.consumers.iter().map(kind).collect();
    all.sort_unstable();
    all
}

impl BlockReading {
    /// The fact kinds of this reading, disks first. Each state has its
    /// own limit, so a long list of one never hides another.
    fn kinds(&self) -> impl Iterator<Item = String> {
        let (mut disks, mut mounts) = (HashMap::new(), HashMap::new());
        let consumers = self.stack.consumers.iter();
        let consumers = consumers.filter(move |c| below_limit(&mut disks, &c.protection));
        let served = self.stack.served.iter();
        let served = served.filter(move |s| below_limit(&mut mounts, &s.by));
        consumers.map(kind).chain(served.filter_map(served_kind))
    }

    pub fn facts(&self, closed: bool) -> Vec<ExposureFact> {
        let when = if closed { "close" } else { "open" };
        let fact = |(n, kind): (usize, String)| ExposureFact {
            evidence_id: format!("block-stack-{n}"),
            source_id: SOURCE_ID.to_string(),
            epoch: 0,
            operation_id: format!("block-stack-{when}"),
            kind,
            direction: "none".to_string(),
            generation: 0,
            bytes: None,
            bytes_reason: LENGTH_NONE.to_string(),
            native_result: Some(NATIVE_OBSERVED),
            caller_class: BLOCK_SCANNER.to_string(),
            peer_class: "none-observed".to_string(),
            observed_start: Some(self.ts_ns),
            observed_end: self.ts_ns,
            semantics: "state".to_string(),
            quality: quality(true),
            ..ExposureFact::default()
        };
        self.kinds().enumerate().map(fact).collect()
    }

    pub fn sample(&self) -> BaselineSample {
        let stack = &self.stack;
        let named = self.kinds().count() as u64;
        let of_storage = stack.served(ServedBy::Host) + stack.served(ServedBy::Network);
        let judged = stack.consumers.len() as u64 + of_storage;
        let counts = [
            ("block-plain", stack.count(|p| *p == Protection::Plain)),
            ("block-crypt", stack.count(|p| *p == Protection::Crypt)),
            (
                "block-null-cipher",
                stack.count(|p| *p == Protection::NullCipher),
            ),
            (
                "block-cipher-unread",
                stack.count(|p| *p == Protection::CryptUnread),
            ),
            (
                "block-unknown",
                stack.count(|p| matches!(p, Protection::Unknown(_))),
            ),
            ("block-file-backed", stack.file_backed),
            ("block-not-listed", stack.not_listed),
            ("block-tables-unread", stack.tables_unread),
            ("served-host", stack.served(ServedBy::Host)),
            ("served-network", stack.served(ServedBy::Network)),
            ("served-program", stack.served(ServedBy::Program)),
        ];
        BaselineSample {
            sample_id: SAMPLE_ID.to_string(),
            source_id: SOURCE_ID.to_string(),
            start_ns: self.ts_ns,
            end_ns: self.ts_ns,
            counts: counts.map(|(k, n)| (k.to_string(), n)).to_vec(),
            units: "count".to_string(),
            visited: judged + stack.not_listed,
            returned: named,
            bounded: stack.not_listed > 0 || named < judged,
            quality: quality(stack.tables_unread == 0 && stack.not_listed == 0),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(consumers: Vec<Consumer>) -> BlockReading {
        BlockReading {
            ts_ns: 7,
            stack: BlockStack {
                consumers,
                ..BlockStack::default()
            },
        }
    }

    #[test]
    fn facts_and_counts_agree_and_validate() {
        let one = |device: &str, protection| Consumer {
            role: "data",
            fstype: "fuse.ntfs".to_string(),
            device: device.to_string(),
            protection,
        };
        let mut got = reading(vec![
            one("dm-3", Protection::Crypt),
            one("sda1", Protection::Plain),
            one("dm-4", Protection::NullCipher),
            one("dm-5", Protection::CryptUnread),
            one(
                "none",
                Protection::Unknown("backing_unresolved".to_string()),
            ),
        ]);
        for (by, fstype) in [
            (ServedBy::Host, "virtiofs"),
            (ServedBy::Network, "nfs4"),
            (ServedBy::Program, "fuse.x"),
        ] {
            got.stack.served.push(Served {
                role: "data",
                by,
                fstype: fstype.to_string(),
            });
        }
        let facts = got.facts(true);
        for fact in &facts {
            fact.validate().expect("valid fact");
        }
        let kinds: Vec<&str> = facts.iter().map(|f| f.kind.as_str()).collect();
        assert_eq!(
            kinds,
            [
                "block-data-crypt-fuse.ntfs-dm-3",
                "block-data-plain-fuse.ntfs-sda1",
                "block-data-nullcipher-fuse.ntfs-dm-4",
                "block-data-cipherunread-fuse.ntfs-dm-5",
                "block-data-unknown_backing_unresolved-fuse.ntfs-none",
                "served-data-host-virtiofs",
                "served-data-network-nfs4",
            ]
        );
        let sample = got.sample();
        sample.validate().expect("valid sample");
        assert_eq!(sample.returned, 7);
        assert_eq!(sample.quality[0].status, "complete_for_scope");
        let ones = sample.counts.iter().filter(|(_, n)| *n == 1);
        let ones: Vec<&str> = ones.map(|(k, _)| k.as_str()).collect();
        assert_eq!(
            ones,
            [
                "block-plain",
                "block-crypt",
                "block-null-cipher",
                "block-cipher-unread",
                "block-unknown",
                "served-host",
                "served-network",
                "served-program",
            ]
        );
        got.stack.tables_unread = 1;
        assert_eq!(got.sample().quality[0].status, "partial");
    }

    /// The counts "changed" and "start not read" of these two readings.
    #[test]
    fn only_other_disks_are_a_change() {
        let one = |device: &str| Consumer {
            role: "data",
            fstype: "ext4".to_string(),
            device: device.to_string(),
            protection: Protection::Plain,
        };
        let said = |open: BlockReading, close: BlockReading| {
            let both = BlockReadings {
                open: Some(open),
                close: Some(close),
            };
            let shown = both.samples().pop().expect("shown");
            let get = |key| shown.counts.iter().find(|c| c.0 == key).map(|c| c.1);
            (get(CHANGED), get(START_UNREAD))
        };
        let partly = |disks: Vec<Consumer>| {
            let mut out = reading(disks);
            out.stack.tables_unread = 1;
            out
        };
        let (a, b) = (|| one("sda1"), || one("sdb1"));
        let same = (Some(0), Some(0));
        assert_eq!(said(reading(vec![a(), b()]), reading(vec![b(), a()])), same);
        let changed = said(reading(vec![a()]), reading(vec![b()]));
        assert_eq!(changed, (Some(1), Some(0)));
        // One list is never readable here, as in some containers.
        assert_eq!(said(partly(vec![a()]), partly(vec![a()])), same);
        let unknown = (Some(0), Some(1));
        assert_eq!(said(partly(vec![a()]), partly(vec![b()])), unknown);
        assert_eq!(said(partly(vec![a()]), reading(vec![a()])), unknown);
    }

    #[test]
    fn served_storage_names_no_path_or_server() {
        use crate::platform::block_stack::read_block_stack;
        use crate::platform::dm_table::tables;
        use crate::platform::reader::open_evidence_reader;
        use crate::platform::test_support::TestDir;
        let dir = TestDir::create("memveil-served").expect("mkdtemp");
        let write = |path: &str, text: &str| {
            let full = dir.path().join(path);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("dirs");
            std::fs::write(full, text).expect("write");
        };
        write("meta.txt", "arch=x86_64\nrelease=7.0.0-test\neuid=0\n");
        write("proc/swaps", "Filename\tType\tSize\tUsed\tPriority\n");
        let mounts = ["virtiofs", "nfs4", "cifs", "fuse.sshfs", "fuse.secretfs"];
        let mounts = mounts.iter().enumerate().map(|(n, fstype)| {
            format!("3{n} 1 0:4{n} / /secret/m{n} rw - {fstype} secret{n}:/secret rw\n")
        });
        write("proc/self/mountinfo", &mounts.collect::<String>());
        let reader = open_evidence_reader(dir.as_str()).expect("opens");
        let got = BlockReading {
            ts_ns: 7,
            stack: read_block_stack(&reader, &*tables(&reader)),
        };
        assert_eq!(got.facts(true).len(), 4);
        assert_eq!(got.sample().returned, 4);
        let stored = format!("{:?} {:?}", got.facts(true), got.sample());
        assert!(!stored.contains("secret"), "{stored}");
    }
}
