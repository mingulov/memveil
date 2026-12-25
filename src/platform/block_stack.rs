// SPDX-License-Identifier: GPL-3.0-or-later
//! Which mounted filesystems and swap areas sit on dm-crypt, and
//! which mounted storage is no disk at all.
//!
//! Read once from the kernel's own mount table and block topology;
//! only the ciphers need root. In a confidential guest a block that
//! is not encrypted before it reaches the device is readable by the
//! host. Anything that cannot be followed to the last device is
//! unknown.

use super::dm_table::TableSource;
use super::preflight::{
    ChildNode, MapperHit, SWAPS_CAP, SwapEntry, WalkState, is_loop, is_zram, parse_swaps,
    resolve_branch, resolve_child, resolve_mapper, walk_node,
};
use super::reader::{
    E_ABSENT, E_DENIED, EvidenceReader, bytes_to_text, list_preflight_dir,
    preflight_device_segment, read_evidence,
};
use crate::model::folder::FolderDisk;
use std::collections::BTreeMap;

/// Largest mount table read; a longer one is unreadable, not cut.
const MOUNTS_CAP: usize = 4 << 20;
const UEVENT_CAP: usize = 4096;
const MAX_BTRFS_ENTRIES: usize = 256;
const MAX_JOURNALS: usize = 4096;
const MAX_DISKS: usize = 4096;

/// What the stack below one consumer shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Protection {
    /// Every path to a device passes dm-crypt with a real cipher.
    Crypt,
    /// At least one complete path has no dm-crypt.
    Plain,
    /// At least one path has only dm-crypt that writes plain text.
    NullCipher,
    /// dm-crypt is there, but its cipher could not be read.
    CryptUnread,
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

/// Who serves a mounted filesystem that is on no disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServedBy {
    Host,
    Network,
    /// A FUSE filesystem with no device.
    Program,
}

/// One mounted filesystem that is on no disk; its source is not kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// `root`, `boot` or `data`.
    pub role: &'static str,
    pub by: ServedBy,
    pub fstype: String,
}

/// One reading of the mount and swap tables.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BlockStack {
    pub consumers: Vec<Consumer>,
    pub served: Vec<Served>,
    /// Loop mounts: their data is a file on another filesystem.
    pub file_backed: u64,
    /// Swap areas past the reader's limit: nobody judged them.
    pub not_listed: u64,
    /// Tables that could not be read: the list is then incomplete.
    pub tables_unread: u64,
}

struct Mount<'a> {
    id: &'a str,
    number: &'a str,
    point: &'a str,
    fstype: &'a str,
    source: &'a str,
    /// Options of the filesystem itself, not of this mount.
    options: &'a str,
}

fn parse_mount(line: &str) -> Option<Mount<'_>> {
    let (left, right) = line.split_once(" - ")?;
    let mut left = left.split(' ');
    let id = left.next()?;
    let number = left.nth(1)?;
    let point = left.nth(1)?;
    let mut right = right.split(' ');
    Some(Mount {
        id,
        number,
        point,
        fstype: right.next()?,
        source: right.next()?,
        options: right.next().unwrap_or_default(),
    })
}

/// Whether the options name a log, data or journal device beside the
/// main one. Only the option names are looked at.
fn has_second_device(mount: &Mount<'_>) -> bool {
    const NAMES: [&str; 4] = ["logdev=", "rtdev=", "journal_dev=", "journal_path="];
    let named = |option: &str| NAMES.iter().any(|name| option.starts_with(name));
    mount.options.split(',').any(named)
}

/// Whether a journal of ext2 to ext4 can be on another device than this one,
/// and the reason. The kernel lists each journal in use: `sda3-8` is a file in
/// the filesystem of `sda3`, `sdb1` a device. Which filesystem uses that one it
/// does not say.
fn journal_elsewhere(reader: &EvidenceReader, device: &str) -> Option<&'static str> {
    const JOURNALS: &str = "/proc/fs/jbd2";
    let all = match list_preflight_dir(reader, JOURNALS, MAX_JOURNALS) {
        Ok(all) => all,
        Err(why) if why.code == E_ABSENT => return None,
        Err(_) => return Some("journal_unread"),
    };
    let owner = |entry: &str| {
        let (device, file) = entry.rsplit_once('-')?;
        let number = !file.is_empty() && file.bytes().all(|b| b.is_ascii_digit());
        // `dm-7` is a device too.
        (number && device != "dm").then(|| device.replace('!', "/"))
    };
    let owners: Vec<_> = all.iter().map(|entry| owner(entry)).collect();
    let own = owners.iter().flatten().any(|owner| owner == device);
    (!own && owners.contains(&None)).then_some("second_device")
}

/// Filesystems that name all their devices here, or have only one.
fn names_its_disks(fstype: &str) -> bool {
    matches!(
        fstype,
        "ext2"
            | "ext3"
            | "ext4"
            | "xfs"
            | "btrfs"
            | "vfat"
            | "msdos"
            | "exfat"
            | "ntfs3"
            | "iso9660"
            | "udf"
            | "squashfs"
    )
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
        || on_device(mount)
        || matches!(mount.fstype, "btrfs" | "zfs" | "bcachefs")
}

/// Who serves this mount, or none for disks and kernel filesystems.
fn served_by(mount: &Mount<'_>) -> Option<ServedBy> {
    match mount.fstype {
        "virtiofs" | "9p" | "vboxsf" | "fuse.vmhgfs-fuse" => Some(ServedBy::Host),
        "nfs" | "nfs4" | "cifs" | "smb3" | "ceph" | "afs" | "fuse.glusterfs" | "fuse.sshfs" => {
            Some(ServedBy::Network)
        }
        name if is_fuse(name) && !on_device(mount) => Some(ServedBy::Program),
        _ => None,
    }
}

fn is_fuse(fstype: &str) -> bool {
    fstype == "fuse" || fstype.starts_with("fuse.")
}

/// `/dev/fuse` is the default name of a FUSE source, not a device.
fn on_device(mount: &Mount<'_>) -> bool {
    mount.source.starts_with("/dev/") && mount.source != "/dev/fuse"
}

/// Helpers of the desktop and of containers that hold no data.
fn is_helper(fstype: &str) -> bool {
    matches!(
        fstype,
        "fuse.portal" | "fuse.gvfsd-fuse" | "fuse.lxcfs" | "fuse.snapfuse"
    )
}

/// A device name follows this type after a hyphen, so it has none.
fn fstype_label(fstype: &str) -> String {
    if fstype.contains('-') {
        return "other".to_string();
    }
    served_label(fstype)
}

fn served_label(fstype: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_.-".contains(&b);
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
fn protection(reader: &EvidenceReader, tables: &dyn TableSource, name: &str) -> Protection {
    if is_ram_disk(name) {
        return Protection::Skipped;
    }
    if is_zram(name.as_bytes()) {
        return zram_protection(reader, tables, name);
    }
    let path = match resolve_child(reader, name) {
        ChildNode::Node { path, .. } => path,
        ChildNode::Denied => return unknown("denied"),
        ChildNode::Truncated => return unknown("truncated"),
        ChildNode::Missing => return unknown("unresolved"),
    };
    let mut walk = WalkState::default();
    let paths = walk_node(reader, tables, &path, 0, &mut walk);
    // The worst path decides.
    match walk.failure {
        Some(reason) => unknown(&reason),
        None if paths.plain => Protection::Plain,
        None if paths.null_cipher => Protection::NullCipher,
        None if paths.unread => Protection::CryptUnread,
        None => Protection::Crypt,
    }
}

/// One disk: the kernel's own count of it, which no later disk gets, and what
/// its blocks pass.
type Disk = (String, Protection);

/// The disks of one moment, by their numbers (`MAJ:MIN`).
#[derive(Debug, Default)]
pub(crate) struct Disks(BTreeMap<String, Disk>);

impl Disks {
    pub(crate) fn now(reader: &EvidenceReader, tables: &dyn TableSource) -> Self {
        let names = list_preflight_dir(reader, "/sys/block", MAX_DISKS).unwrap_or_default();
        let doubtful = doubtful_disks(reader, tables);
        let disk = |name: &String| {
            let path = format!("/sys/block/{name}/uevent");
            let raw = read_evidence(reader, &path, UEVENT_CAP).ok()?;
            let raw = bytes_to_text(&raw);
            let get = |key| raw.lines().find_map(|line| line.strip_prefix(key));
            let number = format!("{}:{}", get("MAJOR=")?, get("MINOR=")?);
            let below = if is_loop(name.as_bytes()) {
                unknown("loop-file")
            } else {
                protection(reader, tables, name)
            };
            // A plain disk stays one, whatever else is written there.
            let below = match (&below, &doubtful) {
                (Protection::Crypt, None) => unknown("mounts-unread"),
                (Protection::Crypt, Some(all)) if all.contains(name) => unknown("second_device"),
                _ => below,
            };
            Some((number, (get("DISKSEQ=")?.to_string(), below)))
        };
        Self(names.iter().filter_map(disk).collect())
    }

    /// What the blocks of this disk passed at both moments. The number of a
    /// disk that is gone can be given to another one.
    pub(crate) fn kept(&self, later: &Self, number: &str) -> Protection {
        match (self.0.get(number), later.0.get(number)) {
            (Some(before), Some(after)) if before == after => after.1.clone(),
            _ => unknown("not-the-same-disk"),
        }
    }
}

/// Disks with a mount that can write to another disk too. `None` when the
/// mounts could not be read.
fn doubtful_disks(reader: &EvidenceReader, tables: &dyn TableSource) -> Option<Vec<String>> {
    let stack = read_block_stack(reader, tables);
    let doubtful = |consumer: &&Consumer| match consumer.protection {
        Protection::Unknown(_) => true,
        _ => consumer.role != "swap" && !names_its_disks(&consumer.fstype),
    };
    let disk = |consumer: &Consumer| match resolve_child(reader, &consumer.device) {
        // `/sys/block/sda` or `/sys/block/sda/sda3`.
        ChildNode::Node { path, .. } => path.split('/').nth(3).map(str::to_string),
        _ => None,
    };
    let all = stack.consumers.iter().filter(doubtful).filter_map(disk);
    (stack.tables_unread == 0).then(|| all.collect())
}

/// Compressed memory, unless a device stands behind it.
fn zram_protection(reader: &EvidenceReader, tables: &dyn TableSource, name: &str) -> Protection {
    let entry = SwapEntry {
        source: format!("/dev/{name}").into_bytes(),
        deleted: false,
    };
    let branch = resolve_branch(reader, tables, &entry);
    if branch.verdict == "memory_only" {
        Protection::Skipped
    } else {
        unknown(&branch.reason)
    }
}

/// The kernel name of a swap device and what is below it.
fn swap_device(
    reader: &EvidenceReader,
    tables: &dyn TableSource,
    name: &str,
) -> (String, Protection) {
    let name = match name.strip_prefix("mapper/") {
        None => name.to_string(),
        Some(mapper) => match resolve_mapper(reader, mapper.as_bytes()) {
            MapperHit::Found(n) => format!("dm-{n}"),
            MapperHit::Denied => return ("none".to_string(), unknown("denied")),
            MapperHit::Missing => return ("none".to_string(), unknown("unresolved")),
        },
    };
    if !preflight_device_segment(&name) {
        return ("none".to_string(), unknown("unresolved"));
    }
    let found = protection(reader, tables, &name);
    (name, found)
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
    match resolve_mapper(reader, mapper.as_bytes()) {
        MapperHit::Found(n) => Some(format!("dm-{n}")),
        _ => None,
    }
}

/// Several devices hold one filesystem: the worst one decides.
fn combine(all: impl Iterator<Item = Protection>) -> Protection {
    let weight = |p: &Protection| match p {
        Protection::Skipped => 0,
        Protection::Crypt => 1,
        Protection::CryptUnread => 2,
        Protection::Unknown(_) => 3,
        Protection::NullCipher => 4,
        Protection::Plain => 5,
    };
    // The first of equals, so the named member gives the reason.
    all.min_by_key(|p| std::cmp::Reverse(weight(p)))
        .unwrap_or(Protection::Skipped)
}

fn mount_consumer(
    reader: &EvidenceReader,
    tables: &dyn TableSource,
    mount: &Mount<'_>,
) -> (String, Protection) {
    if !mount.number.starts_with("0:") {
        return match device_name(reader, mount.number) {
            Ok(name) if is_loop(name.as_bytes()) => (name, Protection::Skipped),
            Ok(name) => {
                let found = protection(reader, tables, &name);
                (name, found)
            }
            Err(why) => ("none".to_string(), why),
        };
    }
    if mount.fstype == "btrfs"
        && let Some((name, members)) = btrfs_members(reader, mount.source)
    {
        let each: Vec<Protection> = members
            .iter()
            .map(|m| protection(reader, tables, m))
            .collect();
        let found = combine(each.iter().cloned());
        // Name the member that decides, so an open one is not hidden.
        let decides = members.iter().zip(&each).find(|(_, p)| **p == found);
        return (decides.map_or(name, |(m, _)| m.clone()), found);
    }
    ("none".to_string(), unknown("backing_unresolved"))
}

/// The same with a log or a journal on another device.
fn whole_mount(
    reader: &EvidenceReader,
    tables: &dyn TableSource,
    mount: &Mount<'_>,
) -> (String, Protection) {
    let (device, protection) = mount_consumer(reader, tables, mount);
    let open = matches!(protection, Protection::Plain | Protection::NullCipher);
    if has_second_device(mount) && !open {
        return (device, unknown("second_device"));
    }
    if !open
        && protection != Protection::Skipped
        && matches!(mount.fstype, "ext2" | "ext3" | "ext4")
        && let Some(why) = journal_elsewhere(reader, &device)
    {
        return (device, unknown(why));
    }
    (device, protection)
}

/// What is below the mount with this number of the kernel's own table.
pub(crate) fn below_mount(
    reader: &EvidenceReader,
    tables: &dyn TableSource,
    id: u64,
) -> FolderDisk {
    let no = |why: &str| FolderDisk::Unknown(why.to_string());
    let Ok(raw) = read_evidence(reader, "/proc/self/mountinfo", MOUNTS_CAP) else {
        return no("mounts-unread");
    };
    let mounts = bytes_to_text(&raw);
    let id = id.to_string();
    let Some(mount) = mounts.lines().filter_map(parse_mount).find(|m| m.id == id) else {
        return no("mount-not-listed");
    };
    match served_by(&mount) {
        Some(ServedBy::Host) => return no("served-by-the-host"),
        Some(ServedBy::Network) => return no("served-by-the-network"),
        Some(ServedBy::Program) => return no("served-by-a-program"),
        None if block_backed(&mount) => {}
        None => {
            return no(match mount.fstype {
                "tmpfs" | "ramfs" | "devtmpfs" | "hugetlbfs" => "in-memory",
                "overlay" | "aufs" | "ecryptfs" => "on-other-folders",
                _ => "on-no-disk",
            });
        }
    }
    match whole_mount(reader, tables, &mount) {
        (_, Protection::Crypt) if !names_its_disks(mount.fstype) => no("disks-not-known"),
        (_, Protection::Crypt) => FolderDisk::Encrypted,
        (_, Protection::Plain | Protection::NullCipher) => FolderDisk::Plain,
        (_, Protection::CryptUnread) => no("cipher-unread"),
        (_, Protection::Unknown(why)) => no(&why),
        (name, Protection::Skipped) if is_loop(name.as_bytes()) => no("loop-file"),
        (_, Protection::Skipped) => no("in-memory"),
    }
}

impl BlockStack {
    fn add(&mut self, consumer: Consumer) {
        if consumer.protection == Protection::Skipped {
            self.file_backed += u64::from(is_loop(consumer.device.as_bytes()));
        } else {
            self.consumers.push(consumer);
        }
    }

    /// Mounts that are served this way.
    pub fn served(&self, by: ServedBy) -> u64 {
        self.served.iter().filter(|s| s.by == by).count() as u64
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
pub fn read_block_stack(reader: &EvidenceReader, tables: &dyn TableSource) -> BlockStack {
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
    let listed = |m: &&Mount<'_>| served_by(m).is_some() || block_backed(m);
    for mount in parsed
        .iter()
        .filter(|m| !is_helper(m.fstype))
        .filter(listed)
    {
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
        if let Some(by) = served_by(mount) {
            out.served.push(Served {
                role: rank(mount.point).1,
                by,
                fstype: served_label(mount.fstype),
            });
            continue;
        }
        let (device, protection) = whole_mount(reader, tables, mount);
        seen.insert(mount.number, (device.clone(), protection.clone()));
        out.add(Consumer {
            role: rank(mount.point).1,
            fstype: fstype_label(mount.fstype),
            device,
            protection,
        });
    }
    let swaps = match read_evidence(reader, "/proc/swaps", SWAPS_CAP) {
        // A kernel without swap has no such list.
        Err(why) if why.code == E_ABSENT => Some((Vec::new(), false)),
        read => read.ok().and_then(|raw| parse_swaps(&raw)),
    };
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
            swap_device(reader, tables, name)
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
    use crate::platform::dm_table::Layer;
    use crate::platform::reader::open_evidence_reader;
    use crate::platform::test_support::TestDir;

    /// A fixture guest: disks, layers, mounts and swaps.
    struct Guest {
        dir: TestDir,
        mounts: String,
        swaps: String,
        denied: String,
        tables: BTreeMap<String, Layer>,
    }

    impl Guest {
        fn new() -> Self {
            Guest {
                dir: TestDir::create("memveil-block-stack").expect("mkdtemp"),
                mounts: "20 1 0:5 / /proc rw shared:1 - proc proc rw\n".to_string(),
                swaps: "Filename\tType\tSize\tUsed\tPriority\n".to_string(),
                denied: String::new(),
                tables: BTreeMap::new(),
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
            self.write(&format!("sys/block/{name}/dev"), &format!("{number}\n"));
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

        /// One dm-crypt layer with this table.
        fn crypt(&mut self, number: &str, name: &str, below: &[&str], table: Layer) {
            self.node(number, name, Some("CRYPT-LUKS2-aa"), below);
            self.tables.insert(number.to_string(), table);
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
            read_block_stack(&reader, &self.tables)
        }
    }

    /// A folder is judged by its own mount, by the rules of the list of disks.
    #[test]
    fn a_folder_has_the_answer_of_its_mount() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("8:16", "sdb", None, &[]);
        g.node("7:0", "loop0", None, &[]);
        g.crypt("252:0", "dm-0", &["sda"], Layer::Encrypts);
        g.crypt("252:1", "dm-1", &["sdb"], Layer::NullCipher);
        g.crypt("252:2", "dm-2", &["sdb"], Layer::Unread);
        g.node("252:3", "dm-3", Some("LVM-root"), &["dm-0"]);
        g.node("252:4", "dm-4", Some("LVM-span"), &["dm-0", "sdb"]);
        g.write("sys/fs/btrfs/f1/devices/dm-0", "");
        g.write("sys/fs/btrfs/f1/devices/sdb", "");
        g.write("sys/block/zram1/backing_dev", "none\n");
        g.number("253:1", "zram1");
        g.number("1:0", "ram0");
        let unknown = |why: &str| FolderDisk::Unknown(why.to_string());
        let cases = [
            ("8:0", "ext4", "/dev/sda", FolderDisk::Plain),
            ("252:0", "xfs", "/dev/mapper/a", FolderDisk::Encrypted),
            ("252:1", "xfs", "/dev/mapper/b", FolderDisk::Plain),
            ("252:2", "xfs", "/dev/mapper/c", unknown("cipher-unread")),
            ("252:3", "xfs", "/dev/mapper/d", FolderDisk::Encrypted),
            // One open disk is enough.
            ("252:4", "xfs", "/dev/mapper/e", FolderDisk::Plain),
            ("0:50", "btrfs", "/dev/dm-0", FolderDisk::Plain),
            ("7:0", "ext4", "/dev/loop0", unknown("loop-file")),
            ("253:1", "ext4", "/dev/zram1", unknown("in-memory")),
            ("1:0", "ext4", "/dev/ram0", unknown("in-memory")),
            ("9:9", "ext4", "/dev/gone", unknown("unresolved")),
            ("0:51", "tmpfs", "tmpfs", unknown("in-memory")),
            ("0:52", "overlay", "overlay", unknown("on-other-folders")),
            (
                "0:53",
                "nfs4",
                "server:/x",
                unknown("served-by-the-network"),
            ),
            ("0:54", "virtiofs", "tag", unknown("served-by-the-host")),
            ("0:55", "fuse.x", "x", unknown("served-by-a-program")),
            ("0:56", "zfs", "tank", unknown("backing_unresolved")),
            ("0:57", "proc", "proc", unknown("on-no-disk")),
            // It can have more disks and names one.
            ("252:0", "f2fs", "/dev/mapper/a", unknown("disks-not-known")),
            ("8:0", "f2fs", "/dev/sda", FolderDisk::Plain),
        ];
        for ((number, fstype, source, _), id) in cases.iter().zip(100..) {
            g.mounts += &format!("{id} 20 {number} /sub /m{id} rw - {fstype} {source} rw\n");
        }
        g.mounts += "200 20 252:0 / /log rw - xfs /dev/mapper/a rw,logdev=/dev/sdb\n";
        g.read();
        let reader = open_evidence_reader(g.dir.as_str()).expect("opens");
        let of = |id| below_mount(&reader, &g.tables, id);
        for ((_, fstype, source, want), id) in cases.iter().zip(100..) {
            assert_eq!(of(id), *want, "{fstype} {source}");
        }
        assert_eq!(of(200), unknown("second_device"));
        assert_eq!(of(999), unknown("mount-not-listed"));
    }

    fn rows(stack: &BlockStack) -> Vec<(&str, &str, String)> {
        stack
            .consumers
            .iter()
            .map(|c| {
                let state = match &c.protection {
                    Protection::Crypt => "crypt".to_string(),
                    Protection::Plain => "plain".to_string(),
                    Protection::NullCipher => "null".to_string(),
                    Protection::CryptUnread => "unread".to_string(),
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
        g.crypt("252:0", "dm-0", &["sda2"], Layer::Encrypts);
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
        g.node("252:3", "dm-3", Some("my-volume"), &["sda"]);
        g.node("252:4", "dm-4", Some("LVM-aa"), &["sda"]);
        g.node("252:5", "dm-5", Some("part12-mpath-aa"), &["sda"]);
        g.node("252:6", "dm-6", Some("partner-disk"), &["sda"]);
        g.node("252:7", "dm-7", Some("part-1"), &["sda"]);
        g.node("252:8", "dm-8", Some("part1"), &["sda"]);
        g.mount("252:5", "/e", "ext4", "/dev/mapper/e");
        g.mount("252:6", "/f", "ext4", "/dev/mapper/f");
        g.mount("252:7", "/g", "ext4", "/dev/mapper/g");
        g.mount("252:8", "/h", "ext4", "/dev/mapper/h");
        g.mount("252:3", "/c", "ext4", "/dev/mapper/c");
        g.mount("252:4", "/d", "ext4", "/dev/mapper/d");
        g.mount("252:0", "/", "erofs", "/dev/mapper/root");
        g.mount("252:1", "/a", "ext4", "/dev/mapper/a");
        g.mount("252:2", "/b", "ext4", "/dev/mapper/b");
        assert_eq!(
            rows(&g.read()),
            [
                row("root", "dm-0", "plain"),
                row("data", "dm-1", "unknown_mapper_type"),
                row("data", "dm-2", "unknown_crypt_type"),
                // Somebody made it by hand: it can be a crypt target.
                row("data", "dm-3", "unknown_mapper_type"),
                row("data", "dm-4", "plain"),
                row("data", "dm-5", "plain"),
                row("data", "dm-6", "unknown_mapper_type"),
                row("data", "dm-7", "unknown_mapper_type"),
                row("data", "dm-8", "unknown_mapper_type"),
            ]
        );
    }

    /// `dmsetup create` gives no uuid or any uuid.
    #[test]
    fn a_table_decides_whatever_the_uuid_is() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        for (at, uuid) in ["", "my-volume", "CRYPT-NEW-aa"].into_iter().enumerate() {
            let (number, name) = (format!("252:{at}"), format!("dm-{at}"));
            g.node(&number, &name, Some(uuid), &["sda"]);
            for (layer, state) in [
                (Layer::Encrypts, "crypt"),
                (Layer::NullCipher, "null"),
                (Layer::PassesThrough, "plain"),
            ] {
                g.tables.insert(number.clone(), layer);
                assert_eq!(shown(&mut g, &number), state, "{uuid}");
            }
        }
    }

    #[test]
    fn a_partition_continues_at_its_disk() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.crypt("252:0", "dm-0", &["sda"], Layer::Encrypts);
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
        g.crypt("252:0", "dm-0", &["sda"], Layer::Encrypts);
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
        g.crypt("252:0", "dm-0", &["sda"], Layer::Encrypts);
        g.crypt("252:1", "dm-1", &["sda"], Layer::Encrypts);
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

    /// What one mounted device over this stack is said to be.
    fn shown(g: &mut Guest, number: &str) -> String {
        g.mounts.clear();
        g.mount(number, "/data", "xfs", "/dev/mapper/data");
        let stack = g.read();
        let [(_, _, state)] = &rows(&stack)[..] else {
            panic!("one row: {stack:?}");
        };
        state.clone()
    }

    #[test]
    fn a_null_cipher_encrypts_nothing() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.crypt("252:0", "dm-0", &["sda"], Layer::NullCipher);
        g.node("252:1", "dm-1", Some("LVM-data"), &["dm-0"]);
        g.crypt("252:2", "dm-2", &["dm-0"], Layer::Encrypts);
        g.crypt("252:3", "dm-3", &["dm-2"], Layer::NullCipher);
        g.crypt("252:4", "dm-4", &["dm-0"], Layer::NullCipher);
        assert_eq!(shown(&mut g, "252:0"), "null");
        assert_eq!(shown(&mut g, "252:1"), "null");
        assert_eq!(shown(&mut g, "252:2"), "crypt");
        assert_eq!(shown(&mut g, "252:3"), "crypt");
        assert_eq!(shown(&mut g, "252:4"), "null");
    }

    #[test]
    fn linear_under_a_crypt_uuid_goes_on_below() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.crypt("252:0", "dm-0", &["sda"], Layer::PassesThrough);
        g.crypt("252:1", "dm-1", &["sda"], Layer::Encrypts);
        g.crypt("252:2", "dm-2", &["dm-1"], Layer::PassesThrough);
        assert_eq!(shown(&mut g, "252:0"), "plain");
        assert_eq!(shown(&mut g, "252:2"), "crypt");
    }

    #[test]
    fn an_unread_table_is_neither_encrypted_nor_plain() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.crypt("252:0", "dm-0", &["sda"], Layer::Unread);
        g.node("252:1", "dm-1", Some("LVM-data"), &["dm-0"]);
        g.crypt("252:2", "dm-2", &["sda"], Layer::NullCipher);
        g.crypt("252:3", "dm-3", &["dm-2"], Layer::Unread);
        g.crypt("252:4", "dm-4", &["dm-0"], Layer::NullCipher);
        for number in ["252:0", "252:1", "252:3", "252:4"] {
            assert_eq!(shown(&mut g, number), "unread", "{number}");
        }
        // A cipher that was read covers it from above and from below.
        g.crypt("252:5", "dm-5", &["dm-0"], Layer::Encrypts);
        g.crypt("252:6", "dm-6", &["dm-5"], Layer::Unread);
        assert_eq!(shown(&mut g, "252:5"), "crypt");
        assert_eq!(shown(&mut g, "252:6"), "crypt");
    }

    #[test]
    fn the_worst_member_decides() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        g.node("8:16", "sdb", None, &[]);
        g.crypt("252:0", "dm-0", &["sda"], Layer::Encrypts);
        g.crypt("252:1", "dm-1", &["sda"], Layer::NullCipher);
        g.crypt("252:2", "dm-2", &["sda"], Layer::Unread);
        for (n, (below, state)) in [
            (&["dm-0", "sdb"][..], "plain"),
            (&["dm-1", "sdb"], "plain"),
            (&["dm-2", "sdb"], "plain"),
            (&["dm-0", "dm-1"], "null"),
            (&["dm-1", "dm-2"], "null"),
            (&["dm-0", "dm-2"], "unread"),
        ]
        .into_iter()
        .enumerate()
        {
            let (number, name) = (format!("252:1{n}"), format!("dm-1{n}"));
            g.node(&number, &name, Some("LVM-span"), below);
            assert_eq!(shown(&mut g, &number), state, "{below:?}");
            // btrfs holds its members itself.
            let fsid = format!("sys/fs/btrfs/{n}/devices");
            for member in below {
                g.write(&format!("{fsid}/{member}"), "");
            }
            g.mounts.clear();
            g.mount("0:36", "/", "btrfs", &format!("/dev/{}", below[0]));
            let stack = g.read();
            assert_eq!(rows(&stack)[0].2, state, "btrfs {below:?}");
            std::fs::remove_dir_all(g.dir.path().join("sys/fs/btrfs")).expect("btrfs");
        }
    }

    #[test]
    fn swap_follows_the_same_rules() {
        let mut g = Guest::new();
        g.node("8:0", "sda", None, &[]);
        for (n, table) in [
            Layer::Encrypts,
            Layer::NullCipher,
            Layer::PassesThrough,
            Layer::Unread,
        ]
        .into_iter()
        .enumerate()
        {
            g.crypt(&format!("252:{n}"), &format!("dm-{n}"), &["sda"], table);
            g.swap(&format!("/dev/dm-{n}"));
        }
        g.node("252:4", "dm-4", Some("LVM-span"), &["dm-1", "sda"]);
        g.swap("/dev/mapper/map-dm-4");
        g.swap("/dev/mapper/gone");
        // A swap file is as open as the filesystem that holds it.
        g.mount("252:1", "/data", "xfs", "/dev/mapper/data");
        g.swap("/data/swapfile");
        assert_eq!(
            rows(&g.read())[1..],
            [
                row("swap", "dm-0", "crypt"),
                row("swap", "dm-1", "null"),
                row("swap", "dm-2", "plain"),
                row("swap", "dm-3", "unread"),
                row("swap", "dm-4", "plain"),
                row("swap", "none", "unresolved"),
                row("swap", "dm-1", "null"),
            ]
        );
    }

    fn served(stack: &BlockStack) -> Vec<(&str, ServedBy, &str)> {
        stack
            .served
            .iter()
            .map(|s| (s.role, s.by, s.fstype.as_str()))
            .collect()
    }

    #[test]
    fn served_storage_is_listed_without_disks() {
        let mut g = Guest::new();
        // A root over virtiofs or 9p often carries this source.
        g.mount("0:20", "/", "virtiofs", "/dev/root");
        g.mount("0:20", "/usr", "virtiofs", "/dev/root");
        g.mount("0:21", "/srv", "9p", "share");
        g.mount("0:22", "/home", "nfs4", "server:/home");
        g.mount("0:23", "/mnt/a", "cifs", "//server/a");
        g.mount("0:24", "/mnt/b", "ceph", "10.0.0.1:/");
        g.mount("0:25", "/mnt/c", "fuse.example", "example");
        g.mount("0:26", "/mnt/d", "fuse", "/dev/fuse");
        g.mount("0:27", "/run/doc", "fuse.portal", "portal");
        g.mount("0:28", "/run/lxc", "fuse.lxcfs", "/dev/fuse");
        g.mount("0:29", "/tmp", "tmpfs", "tmpfs");
        g.mount("0:30", "/var/lib/c", "overlay", "overlay");
        let stack = g.read();
        assert!(stack.consumers.is_empty(), "{stack:?}");
        assert_eq!(
            served(&stack),
            [
                ("root", ServedBy::Host, "virtiofs"),
                ("data", ServedBy::Host, "9p"),
                ("data", ServedBy::Network, "nfs4"),
                ("data", ServedBy::Network, "cifs"),
                ("data", ServedBy::Network, "ceph"),
                ("data", ServedBy::Program, "fuse.example"),
                ("data", ServedBy::Program, "fuse"),
            ]
        );
        assert_eq!((stack.tables_unread, stack.not_listed), (0, 0));
    }

    #[test]
    fn a_fuse_filesystem_on_a_device_is_a_disk() {
        let mut g = Guest::new();
        g.node("8:16", "sdb", None, &[]);
        g.part("8:17", "sdb", "sdb1");
        g.mount("8:17", "/data", "fuseblk", "/dev/sdb1");
        g.mount("0:31", "/other", "fuse.ntfs", "/dev/sdb1");
        let stack = g.read();
        assert!(stack.served.is_empty());
        assert_eq!(
            rows(&stack),
            [
                row("data", "none", "backing_unresolved"),
                row("data", "sdb1", "plain")
            ]
        );
    }

    #[test]
    fn every_served_mount_is_counted() {
        let mut g = Guest::new();
        for n in 0..66 {
            g.mount(&format!("0:1{n}"), &format!("/n{n}"), "nfs", "server:/n");
            g.mount(&format!("0:2{n}"), &format!("/f{n}"), "fuse.x", "x");
        }
        let stack = g.read();
        assert_eq!(stack.served(ServedBy::Network), 66);
        assert_eq!(stack.served(ServedBy::Program), 66);
        assert_eq!(stack.not_listed, 0);
    }

    #[test]
    fn a_served_type_keeps_its_hyphen() {
        let mut g = Guest::new();
        g.mount("0:20", "/hgfs", "fuse.vmhgfs-fuse", "vmhgfs-fuse");
        assert_eq!(
            served(&g.read()),
            [("data", ServedBy::Host, "fuse.vmhgfs-fuse")]
        );
    }

    #[test]
    fn a_second_device_is_not_called_encrypted() {
        let shown = |table, fstype: &str, option: &str| {
            let mut g = Guest::new();
            g.node("8:0", "sda", None, &[]);
            g.crypt("252:0", "dm-0", &["sda"], table);
            g.mounts = format!(
                "30 20 252:0 / /data rw,relatime - {fstype} /dev/mapper/x rw,attr2{option},noquota\n"
            );
            g.swap("/data/swapfile");
            let stack = g.read();
            assert!(!format!("{stack:?}").contains("secret"));
            let states: Vec<String> = rows(&stack).into_iter().map(|r| r.2).collect();
            // A swap file is as open as its filesystem.
            assert_eq!(states[0], states[1]);
            states[0].clone()
        };
        for (fstype, option) in [
            ("xfs", ",logdev=/dev/secret"),
            ("xfs", ",rtdev=/dev/secret"),
            ("ext4", ",journal_dev=0xsecret"),
            ("ext4", ",journal_path=/dev/secret"),
        ] {
            let on = |table| shown(table, fstype, option);
            assert_eq!(on(Layer::Encrypts), "second_device", "{option}");
            assert_eq!(on(Layer::Unread), "second_device", "{option}");
            // An open main device stays the answer.
            assert_eq!(on(Layer::PassesThrough), "plain", "{option}");
            assert_eq!(on(Layer::NullCipher), "null", "{option}");
        }
        for option in ["", ",logbufs=8", ",nologdev=1"] {
            assert_eq!(shown(Layer::Encrypts, "xfs", option), "crypt", "{option}");
        }
    }

    /// The options of ext4 do not name such a journal; the kernel lists the
    /// journals in use, and only one inside of a filesystem has a number.
    #[test]
    fn a_journal_on_another_disk_is_not_called_encrypted() {
        let shown = |fstype: &str, journals: &[&str], denied: bool| {
            let mut g = Guest::new();
            g.node("8:0", "sda", None, &[]);
            g.crypt("252:1", "dm-1", &["sda"], Layer::Encrypts);
            g.mount("252:1", "/data", fstype, "/dev/mapper/x");
            for journal in journals {
                g.write(&format!("proc/fs/jbd2/{journal}/info"), "");
            }
            if denied {
                g.denied = "denied=/proc/fs/jbd2\n".to_string();
            }
            rows(&g.read()).remove(0).2
        };
        for (journals, want) in [
            (&["dm-1-8"][..], "crypt"),
            (&["dm-1-8", "sdb1"], "crypt"),
            // Without a journal, or with that of another filesystem.
            (&[], "crypt"),
            (&["sda3-8"], "crypt"),
            (&["dm-10-8"], "crypt"),
            (&["sdb1"], "second_device"),
            (&["sda3-8", "nvme0n1p2"], "second_device"),
            (&["dm-7"], "second_device"),
        ] {
            assert_eq!(shown("ext4", journals, false), want, "{journals:?}");
            assert_eq!(shown("xfs", journals, false), "crypt", "{journals:?}");
        }
        assert_eq!(shown("ext3", &["sdb1"], false), "second_device");
        assert_eq!(shown("ext4", &["dm-1-8"], true), "journal_unread");
        assert_eq!(shown("xfs", &[], true), "crypt");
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
        g.crypt("252:0", "dm-0", &["sda"], Layer::Unread);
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
    fn a_kernel_without_swap_has_an_empty_list() {
        let g = Guest::new();
        g.read();
        std::fs::remove_file(g.dir.path().join("proc/swaps")).expect("removed");
        let reader = open_evidence_reader(g.dir.as_str()).expect("opens");
        let stack = read_block_stack(&reader, &g.tables);
        assert_eq!((stack.consumers.len(), stack.tables_unread), (0, 0));
    }

    #[test]
    fn a_long_list_is_counted_not_dropped() {
        let mut g = Guest::new();
        for n in 0..67 {
            let (number, name) = (format!("8:{n}"), format!("sd{n}"));
            g.node(&number, &name, None, &[]);
            g.mount(&number, &format!("/m{n}"), "ext4", "/dev/x");
        }
        let stack = g.read();
        assert_eq!(stack.count(|p| *p == Protection::Plain), 67);
        assert_eq!(stack.not_listed, 0);
    }
}
