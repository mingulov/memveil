// SPDX-License-Identifier: GPL-3.0-or-later
//! Which mounted filesystems and swap areas sit on dm-crypt.
//!
//! Read once, without root, from the kernel's own mount table and
//! block topology. In a confidential guest a block that is not
//! encrypted before it reaches the device is readable by the host.
//! Anything that cannot be followed to the last device is unknown.

use super::preflight::{
    ChildNode, SWAPS_CAP, Subtree, WalkState, is_loop, is_zram, parse_swaps, resolve_branch,
    resolve_child, walk_node,
};
use super::reader::{
    E_DENIED, EvidenceReader, bytes_to_text, list_preflight_dir, preflight_device_segment,
    read_evidence,
};
use std::collections::BTreeMap;

/// Consumers kept by name; the rest are only counted.
pub const MAX_CONSUMERS: usize = 64;
/// Largest mount table read; a longer one is unreadable, not cut.
const MOUNTS_CAP: usize = 4 << 20;
const UEVENT_CAP: usize = 4096;
const MAX_BTRFS_ENTRIES: usize = 256;

/// What the stack below one consumer shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// Every path to a device passes an encrypting dm-crypt layer.
    Crypt,
    /// At least one complete path has none.
    Plain,
    /// Not followed to the end, and why.
    Unknown(String),
    /// Guest memory or a file on another listed filesystem.
    Skipped,
}

/// One mounted filesystem or swap area.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Consumer {
    /// `root`, `boot`, `data` or `swap`.
    pub role: &'static str,
    pub fstype: String,
    /// Kernel device name, or `none` when it was not resolved.
    pub device: String,
    pub protection: Protection,
}

/// One reading of the mount and swap tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockStack {
    pub consumers: Vec<Consumer>,
    /// Loop mounts: their data is a file on another filesystem.
    pub file_backed: u64,
    pub not_listed: u64,
    /// Tables that could not be read: the list is then incomplete.
    pub tables_unread: u64,
}

struct Mount<'a> {
    number: &'a str,
    point: &'a str,
    fstype: &'a str,
    source: &'a str,
}

fn parse_mount(line: &str) -> Option<Mount<'_>> {
    let (left, right) = line.split_once(" - ")?;
    let mut left = left.split(' ');
    let number = left.nth(2)?;
    let point = left.nth(1)?;
    let mut right = right.split(' ');
    Some(Mount {
        number,
        point,
        fstype: right.next()?,
        source: right.next()?,
    })
}

fn rank(point: &str) -> (u8, &'static str) {
    if point == "/" {
        (0, "root")
    } else if point == "/boot" || point.starts_with("/boot/") {
        (1, "boot")
    } else {
        (2, "data")
    }
}

/// Filesystems with their own device number instead of the disk's.
fn block_backed(mount: &Mount<'_>) -> bool {
    !mount.number.starts_with("0:")
        || mount.source.starts_with("/dev/")
        || matches!(mount.fstype, "btrfs" | "zfs" | "bcachefs")
}

fn fstype_label(fstype: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'.';
    if fstype.is_empty() || fstype.len() > 24 || !fstype.bytes().all(plain) {
        return "other".to_string();
    }
    fstype.to_string()
}

fn unknown(reason: &str) -> Protection {
    Protection::Unknown(reason.to_string())
}

/// The kernel name behind a device number.
fn device_name(reader: &EvidenceReader, number: &str) -> Result<String, Protection> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    if !number
        .split_once(':')
        .is_some_and(|(a, b)| digits(a) && digits(b))
    {
        return Err(unknown("unresolved"));
    }
    let raw = read_evidence(
        reader,
        &format!("/sys/dev/block/{number}/uevent"),
        UEVENT_CAP,
    )
    .map_err(|e| {
        unknown(if e.code == E_DENIED {
            "denied"
        } else {
            "unresolved"
        })
    })?;
    String::from_utf8_lossy(&raw)
        .lines()
        .find_map(|l| l.strip_prefix("DEVNAME="))
        .filter(|name| preflight_device_segment(name))
        .map(str::to_string)
        .ok_or_else(|| unknown("unresolved"))
}

fn is_ram_disk(name: &str) -> bool {
    name.strip_prefix("ram")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Follow one named device down to the last one.
fn protection(reader: &EvidenceReader, name: &str) -> Protection {
    if is_ram_disk(name) {
        return Protection::Skipped;
    }
    if is_zram(name.as_bytes()) {
        return swap_protection(reader, format!("/dev/{name}").as_bytes());
    }
    let path = match resolve_child(reader, name) {
        ChildNode::Node { path, .. } => path,
        ChildNode::Denied => return unknown("denied"),
        ChildNode::Truncated => return unknown("truncated"),
        ChildNode::Missing => return unknown("unresolved"),
    };
    let mut walk = WalkState::default();
    let found = walk_node(reader, &path, 0, &mut walk);
    match (walk.failure, found) {
        (Some(reason), _) => failed(&reason),
        (None, Subtree::Encrypted) => Protection::Crypt,
        (None, Subtree::Plain) => Protection::Plain,
    }
}

/// `mixed` is a finished walk that found a path without dm-crypt.
fn failed(reason: &str) -> Protection {
    if reason == "mixed" {
        Protection::Plain
    } else {
        unknown(reason)
    }
}

fn swap_protection(reader: &EvidenceReader, source: &[u8]) -> Protection {
    let entry = super::preflight::SwapEntry {
        source: source.to_vec(),
        deleted: false,
    };
    let branch = resolve_branch(reader, &entry);
    match branch.verdict.as_str() {
        "encrypted" => Protection::Crypt,
        "no_encryption_observed" => Protection::Plain,
        "memory_only" => Protection::Skipped,
        _ => failed(&branch.reason),
    }
}

/// Every member of the btrfs filesystem that holds `source`.
fn btrfs_members(reader: &EvidenceReader, source: &str) -> Option<(String, Vec<String>)> {
    let name = source.strip_prefix("/dev/")?;
    let name = match name.strip_prefix("mapper/") {
        Some(mapper) => mapper_name(reader, mapper)?,
        None => name.to_string(),
    };
    let found = list_preflight_dir(reader, "/sys/fs/btrfs", MAX_BTRFS_ENTRIES).ok()?;
    found.iter().find_map(|fsid| {
        let members = list_preflight_dir(
            reader,
            &format!("/sys/fs/btrfs/{fsid}/devices"),
            MAX_BTRFS_ENTRIES,
        )
        .ok()?;
        members.contains(&name).then(|| (name.clone(), members))
    })
}

fn mapper_name(reader: &EvidenceReader, mapper: &str) -> Option<String> {
    match super::preflight::resolve_mapper(reader, mapper.as_bytes()) {
        super::preflight::MapperHit::Found(n) => Some(format!("dm-{n}")),
        _ => None,
    }
}

/// Several devices hold one filesystem: one open path is enough.
fn combine(all: impl Iterator<Item = Protection>) -> Protection {
    let mut sum = Protection::Skipped;
    for next in all {
        sum = match (sum, next) {
            (Protection::Plain, _) | (_, Protection::Plain) => Protection::Plain,
            (Protection::Unknown(why), _) | (_, Protection::Unknown(why)) => {
                Protection::Unknown(why)
            }
            (Protection::Crypt, _) | (_, Protection::Crypt) => Protection::Crypt,
            _ => Protection::Skipped,
        };
    }
    sum
}

fn mount_consumer(reader: &EvidenceReader, mount: &Mount<'_>) -> (String, Protection) {
    if !mount.number.starts_with("0:") {
        return match device_name(reader, mount.number) {
            Ok(name) if is_loop(name.as_bytes()) => (name, Protection::Skipped),
            Ok(name) => {
                let found = protection(reader, &name);
                (name, found)
            }
            Err(why) => ("none".to_string(), why),
        };
    }
    if mount.fstype == "btrfs"
        && let Some((name, members)) = btrfs_members(reader, mount.source)
    {
        let each: Vec<Protection> = members.iter().map(|m| protection(reader, m)).collect();
        let found = combine(each.iter().cloned());
        // Name the member that decides, so an open one is not hidden.
        let decides = members.iter().zip(&each).find(|(_, p)| **p == found);
        return (decides.map_or(name, |(m, _)| m.clone()), found);
    }
    ("none".to_string(), unknown("backing_unresolved"))
}

impl BlockStack {
    fn add(&mut self, consumer: Consumer) {
        if consumer.protection == Protection::Skipped {
            self.file_backed += u64::from(is_loop(consumer.device.as_bytes()));
        } else if self.consumers.len() < MAX_CONSUMERS {
            self.consumers.push(consumer);
        } else {
            self.not_listed += 1;
        }
    }

    /// Consumers with this protection.
    pub fn count(&self, wanted: fn(&Protection) -> bool) -> u64 {
        self.consumers
            .iter()
            .filter(|c| wanted(&c.protection))
            .count() as u64
    }
}

/// Read the mount and swap tables and follow each entry.
pub fn read_block_stack(reader: &EvidenceReader) -> BlockStack {
    let mut out = BlockStack::default();
    let mounts = read_evidence(reader, "/proc/self/mountinfo", MOUNTS_CAP)
        .map(|raw| bytes_to_text(&raw))
        .unwrap_or_default();
    let parsed: Vec<Mount<'_>> = mounts.lines().filter_map(parse_mount).collect();
    if parsed.is_empty() || parsed.len() != mounts.lines().count() {
        out.tables_unread += 1;
    }
    // One filesystem may be mounted many times; keep its first role.
    let mut unique: BTreeMap<&str, &Mount<'_>> = BTreeMap::new();
    for mount in parsed.iter().filter(|m| block_backed(m)) {
        unique
            .entry(mount.number)
            .and_modify(|kept| {
                if rank(mount.point) < rank(kept.point) {
                    *kept = mount;
                }
            })
            .or_insert(mount);
    }
    let mut ordered: Vec<&Mount<'_>> = unique.into_values().collect();
    ordered.sort_by_key(|m| (rank(m.point).0, m.number));
    let mut seen = BTreeMap::new();
    for mount in ordered {
        let (device, protection) = mount_consumer(reader, mount);
        seen.insert(mount.number, (device.clone(), protection.clone()));
        out.add(Consumer {
            role: rank(mount.point).1,
            fstype: fstype_label(mount.fstype),
            device,
            protection,
        });
    }
    let swaps = read_evidence(reader, "/proc/swaps", SWAPS_CAP)
        .ok()
        .and_then(|raw| parse_swaps(&raw));
    let Some((swaps, truncated)) = swaps else {
        out.tables_unread += 1;
        return out;
    };
    out.not_listed += u64::from(truncated);
    for swap in swaps {
        let source = bytes_to_text(&swap.source);
        let (device, protection) = if swap.deleted {
            ("none".to_string(), unknown("deleted"))
        } else if let Some(name) = source.strip_prefix("/dev/") {
            let name = match name.strip_prefix("mapper/") {
                Some(mapper) => mapper_name(reader, mapper),
                None => Some(name.to_string()),
            }
            .filter(|n| preflight_device_segment(n));
            let found = swap_protection(reader, &swap.source);
            (name.unwrap_or_else(|| "none".to_string()), found)
        } else {
            // A swap file lives on the innermost mount above it.
            parsed
                .iter()
                .filter(|m| below(&source, m.point))
                .max_by_key(|m| m.point.len())
                .and_then(|m| seen.get(m.number).cloned())
                .unwrap_or_else(|| ("none".to_string(), unknown("backing_unresolved")))
        };
        out.add(Consumer {
            role: "swap",
            fstype: "swap".to_string(),
            device,
            protection,
        });
    }
    out
}

fn below(path: &str, point: &str) -> bool {
    point == "/"
        || path
            .strip_prefix(point)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::TestDir;

    /// A fixture guest: disks, layers, mounts and swaps.
    struct Guest {
        dir: TestDir,
        mounts: String,
        swaps: String,
        denied: String,
    }

    impl Guest {
        fn new() -> Self {
            Guest {
                dir: TestDir::create("memveil-block-stack").expect("mkdtemp"),
                mounts: "20 1 0:5 / /proc rw shared:1 - proc proc rw\n".to_string(),
                swaps: "Filename\tType\tSize\tUsed\tPriority\n".to_string(),
                denied: String::new(),
            }
        }

        fn write(&self, path: &str, text: &str) {
            let full = self.dir.path().join(path);
            std::fs::create_dir_all(full.parent().expect("parent")).expect("dirs");
            std::fs::write(full, text).expect("write");
        }

        fn number(&self, number: &str, name: &str) {
            self.write(
                &format!("sys/dev/block/{number}/uevent"),
                &format!("MAJOR=1\nDEVNAME={name}\nDEVTYPE=disk\n"),
            );
        }

        /// A disk or layer with the devices below it.
        fn node(&self, number: &str, name: &str, uuid: Option<&str>, below: &[&str]) {
            self.number(number, name);
            let slaves = self.dir.path().join(format!("sys/block/{name}/slaves"));
            std::fs::create_dir_all(&slaves).expect("slaves");
            for slave in below {
                std::fs::write(slaves.join(slave), "").expect("slave");
            }
            if let Some(uuid) = uuid {
                self.write(&format!("sys/block/{name}/dm/uuid"), &format!("{uuid}\n"));
                self.write(
                    &format!("sys/block/{name}/dm/name"),
                    &format!("map-{name}\n"),
                );
            }
        }

        fn part(&self, number: &str, disk: &str, name: &str) {
            self.number(number, name);
            self.write(&format!("sys/block/{disk}/{name}/partition"), "1\n");
        }

        fn mount(&mut self, number: &str, point: &str, fstype: &str, source: &str) {
            self.mounts +=
                &format!("30 20 {number} / {point} rw,relatime shared:2 - {fstype} {source} rw\n");
        }

        fn swap(&mut self, source: &str) {
            self.swaps += &format!("{source}\tpartition\t1024\t0\t-2\n");
        }

        fn read(&self) -> BlockStack {
            self.write("proc/self/mountinfo", &self.mounts);
            self.write("proc/swaps", &self.swaps);
            self.write(
                "meta.txt",
                &format!(
                    "arch=x86_64\nrelease=7.0.0-test\neuid=1001\n{}",
                    self.denied
                ),
            );
            let reader = open_evidence_reader(self.dir.as_str()).expect("opens");
            read_block_stack(&reader)
        }
    }

    fn rows(stack: &BlockStack) -> Vec<(&str, &str, String)> {
        stack
            .consumers
            .iter()
            .map(|c| {
                let state = match &c.protection {
                    Protection::Crypt => "crypt".to_string(),
                    Protection::Plain => "plain".to_string(),
                    Protection::Unknown(why) => why.clone(),
                    Protection::Skipped => "skipped".to_string(),
                };
                (c.role, c.device.as_str(), state)
            })
            .collect()
    }

    fn row<'a>(role: &'a str, device: &'a str, state: &str) -> (&'a str, &'a str, String) {
        (role, device, state.to_string())
    }

    #[test]
    fn a_stock_image_names_its_unencrypted_partitions() {
        let mut g = Guest::new();
        g.node("259:0", "nvme0n1", None, &[]);
        g.part("259:1", "nvme0n1", "nvme0n1p1");
        g.part("259:2", "nvme0n1", "nvme0n1p16");
        g.mount("259:1", "/", "ext4", "/dev/root");
        g.mount("259:1", "/var/lib/bind", "ext4", "/dev/root");
        g.mount("259:2", "/boot", "ext4", "/dev/nvme0n1p16");
        g.mount("0:30", "/dev/shm", "tmpfs", "tmpfs");
        let stack = g.read();
        assert_eq!(
            rows(&stack),
            [
                row("root", "nvme0n1p1", "plain"),
                row("boot", "nvme0n1p16", "plain")
            ]
        );
        assert_eq!((stack.tables_unread, stack.not_listed), (0, 0));
    }

    #[test]
    fn luks_under_lvm_covers_only_what_stands_on_it() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("8:16", "sdb", None, &[]);
        g.part("8:2", "sda", "sda2");
        g.node("252:0", "dm-0", Some("CRYPT-LUKS2-aa-luks"), &["sda2"]);
        g.node("252:1", "dm-1", Some("LVM-root"), &["dm-0"]);
        // A thin volume reaches one disk through two layers.
        g.node("252:2", "dm-2", Some("LVM-tmeta"), &["dm-0"]);
        g.node("252:3", "dm-3", Some("LVM-tdata"), &["dm-0"]);
        g.node("252:4", "dm-4", Some("LVM-thin"), &["dm-2", "dm-3"]);
        // A volume that also spans the open disk.
        g.node("252:5", "dm-5", Some("LVM-span"), &["dm-0", "sdb"]);
        g.mount("252:1", "/", "xfs", "/dev/mapper/vg-root");
        g.mount("252:4", "/srv", "xfs", "/dev/mapper/vg-thin");
        g.mount("252:5", "/data", "xfs", "/dev/mapper/vg-span");
        assert_eq!(
            rows(&g.read()),
            [
                row("root", "dm-1", "crypt"),
                row("data", "dm-4", "crypt"),
                row("data", "dm-5", "plain")
            ]
        );
    }

    #[test]
    fn verity_and_unnamed_mappers_are_not_encryption() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("252:0", "dm-0", Some("CRYPT-VERITY-aa-root"), &["sda"]);
        g.node("252:1", "dm-1", Some(""), &["sda"]);
        g.node("252:2", "dm-2", Some("CRYPT-NEW-aa"), &["sda"]);
        g.mount("252:0", "/", "erofs", "/dev/mapper/root");
        g.mount("252:1", "/a", "ext4", "/dev/mapper/a");
        g.mount("252:2", "/b", "ext4", "/dev/mapper/b");
        assert_eq!(
            rows(&g.read()),
            [
                row("root", "dm-0", "plain"),
                row("data", "dm-1", "unknown_mapper_type"),
                row("data", "dm-2", "unknown_crypt_type")
            ]
        );
    }

    #[test]
    fn a_partition_continues_at_its_disk() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("252:0", "dm-0", Some("CRYPT-LUKS1-aa"), &["sda"]);
        g.node("9:0", "md0", None, &["dm-0"]);
        g.part("259:1", "md0", "md0p1");
        g.mount("259:1", "/", "ext4", "/dev/md0p1");
        assert_eq!(rows(&g.read()), [row("root", "md0p1", "crypt")]);
    }

    #[test]
    fn one_open_btrfs_member_leaves_the_filesystem_open() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("8:16", "sdb", None, &[]);
        g.node("252:0", "dm-0", Some("CRYPT-LUKS2-aa"), &["sda"]);
        g.write("sys/fs/btrfs/features/raid56", "0\n");
        g.write("sys/fs/btrfs/1b-2c/devices/dm-0", "");
        g.mount("0:36", "/", "btrfs", "/dev/mapper/map-dm-0");
        assert_eq!(rows(&g.read()), [row("root", "dm-0", "crypt")]);
        g.write("sys/fs/btrfs/1b-2c/devices/sdb", "");
        assert_eq!(rows(&g.read()), [row("root", "sdb", "plain")]);
        // Without the member list one device is not the whole answer.
        g.denied = "denied=/sys/fs/btrfs\n".to_string();
        assert_eq!(rows(&g.read()), [row("root", "none", "backing_unresolved")]);
    }

    #[test]
    fn swap_follows_its_device_or_the_filesystem_holding_the_file() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("252:0", "dm-0", Some("CRYPT-PLAIN-swap"), &["sda"]);
        g.node("252:1", "dm-1", Some("CRYPT-LUKS2-data"), &["sda"]);
        g.node("251:0", "zram0", None, &[]);
        g.write("sys/block/zram0/backing_dev", "none\n");
        g.mount("8:0", "/", "ext4", "/dev/sda");
        g.mount("252:1", "/data", "ext4", "/dev/mapper/data");
        for source in [
            "/dev/dm-0",
            "/dev/zram0",
            "/swapfile",
            "/data/swapfile",
            "/database",
        ] {
            g.swap(source);
        }
        assert_eq!(
            rows(&g.read()),
            [
                row("root", "sda", "plain"),
                row("data", "dm-1", "crypt"),
                row("swap", "dm-0", "crypt"),
                row("swap", "sda", "plain"),
                row("swap", "dm-1", "crypt"),
                row("swap", "sda", "plain"),
            ]
        );
    }

    #[test]
    fn loop_images_count_and_memory_disks_do_not() {
        let mut g = Guest::new();
        g.node("7:0", "loop0", None, &[]);
        g.node("1:0", "ram0", None, &[]);
        g.mount("7:0", "/snap/a/1", "squashfs", "/dev/loop0");
        g.mount("1:0", "/mnt", "ext2", "/dev/ram0");
        let stack = g.read();
        assert!(stack.consumers.is_empty());
        assert_eq!(stack.file_backed, 1);
    }

    #[test]
    fn unreadable_stacks_stay_unknown_with_a_reason() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("252:0", "dm-0", Some("CRYPT-LUKS2-aa"), &["sda"]);
        g.mount("252:0", "/", "ext4", "/dev/mapper/a");
        g.mount("8:99", "/gone", "ext4", "/dev/gone");
        g.mount("0:50", "/tank", "zfs", "tank/home");
        g.denied = "denied=/sys/block/dm-0/slaves\n".to_string();
        assert_eq!(
            rows(&g.read()),
            [
                row("root", "dm-0", "denied"),
                row("data", "none", "backing_unresolved"),
                row("data", "none", "unresolved")
            ]
        );
        g.denied = "denied=/proc/self/mountinfo\n".to_string();
        let stack = g.read();
        assert!(stack.consumers.is_empty());
        assert_eq!(stack.tables_unread, 1);
        g.denied = "denied=/proc/swaps\n".to_string();
        assert_eq!(g.read().tables_unread, 1);
    }

    #[test]
    fn a_long_list_is_counted_not_dropped() {
        let mut g = Guest::new();
        for n in 0..MAX_CONSUMERS + 3 {
            let (number, name) = (format!("8:{n}"), format!("sd{n}"));
            g.node(&number, &name, None, &[]);
            g.mount(&number, &format!("/m{n}"), "ext4", "/dev/x");
        }
        let stack = g.read();
        assert_eq!(
            (stack.consumers.len(), stack.not_listed),
            (MAX_CONSUMERS, 3)
        );
        assert_eq!(stack.count(|p| *p == Protection::Plain), 64);
    }
}
