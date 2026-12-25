// SPDX-License-Identifier: GPL-3.0-or-later
//! Reads what the guest is and how it is configured, all without privilege.
//! Of each file only the listed names and values leave this module.

use crate::model::fingerprint::{
    ARMED, GuestFacts, HYPERVISORS, MAX_NAMES, NOT_ARMED, NOT_PRESENT, NOT_SET, OPTIONS,
    plain_console, plain_family, plain_option,
};
use crate::model::sharing::{UNKNOWN, plain_module};
use crate::platform::evidence::{GuestInfo, vmpl};
use crate::platform::reader::{
    E_ABSENT, EvidenceReader, cpuid, list_preflight_dir, preflight_device_segment, read_evidence,
    read_first_cpu,
};
use std::collections::BTreeSet;

const MODULES_CAP: usize = 1 << 20;
/// It has some lines for each CPU in each zone.
const ZONEINFO_CAP: usize = 16 << 20;
const SMALL_CAP: usize = 65_536;
const PAGE_BYTES: u64 = 4096;
const MAX_DEVICES: usize = 4096;
/// Leaf where a hypervisor names itself.
const VENDOR_LEAF: u32 = 0x4000_0000;

/// Signatures of [`HYPERVISORS`], without `none`.
const SIGNATURES: [&[u8; 12]; 7] = [
    b"KVMKVMKVM\0\0\0",
    b"Microsoft Hv",
    b"VMwareVMware",
    b"XenVMMXenVMM",
    b"TCGTCGTCGTCG",
    b"bhyve bhyve ",
    b"ACRNACRNACRN",
];

/// First part of a PCI class code.
const PCI_CLASSES: [(&str, &str); 14] = [
    ("00", "unclassified"),
    ("01", "storage"),
    ("02", "network"),
    ("03", "display"),
    ("04", "multimedia"),
    ("05", "memory"),
    ("06", "bridge"),
    ("07", "communication"),
    ("08", "system"),
    ("09", "input"),
    ("0c", "serial-bus"),
    ("10", "encryption"),
    ("12", "accelerator"),
    ("40", "coprocessor"),
];

/// Device classes of Hyper-V, as the kernel's modules name them.
pub(super) const VMBUS_TYPES: [(&str, &str); 15] = [
    ("635161f83edfc546913ff2d2f965ed0e", "network"),
    ("d96361baa104294db60572e2ffb1dc7f", "scsi"),
    ("32264132cb86a2449b5c50d1417354f5", "ide"),
    ("4acc9b2f6900f34ab76b6fd0be528cda", "fibre-channel"),
    ("02780ada77e3ac4a8e770558eb1073f8", "video"),
    ("6dad12f9172bea48bd65f927a61c7684", "keyboard"),
    ("9eb6a8cf4a5bc04cb98b8ba1a1f3f95a", "mouse"),
    ("dc7450528589e2468057a307dc18a502", "balloon"),
    ("1df6c444444400449d52802e27ede19f", "pci"),
    ("292efa3523ea364296ae3a6ebacba440", "backup"),
    ("e7f4a0a9455a964db8278a841e8c03e6", "key-value"),
    ("394f16571591784eab55382f3bd5422d", "heartbeat"),
    ("30e62795aed07b49adcee80ab0175caf", "time"),
    ("31600b0e13523449818b38d90ced39db", "shutdown"),
    ("e34bd134e4dec8419ae76b174977c192", "file-copy"),
];

/// Device ids of the virtio specification.
const VIRTIO_TYPES: [(u32, &str); 14] = [
    (1, "net"),
    (2, "block"),
    (3, "console"),
    (4, "rng"),
    (5, "balloon"),
    (8, "scsi"),
    (9, "9p"),
    (16, "gpu"),
    (18, "input"),
    (19, "vsock"),
    (20, "crypto"),
    (24, "mem"),
    (26, "fs"),
    (27, "pmem"),
];

fn read_text(reader: &EvidenceReader, path: &str, cap: usize) -> Option<String> {
    String::from_utf8(read_evidence(reader, path, cap).ok()?).ok()
}

/// Everything that could be read; the rest stays empty.
pub(crate) fn read(reader: &EvidenceReader, guest: &GuestInfo) -> GuestFacts {
    let cpuinfo = read_first_cpu(reader)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_default();
    let zoneinfo = read_text(reader, "/proc/zoneinfo", ZONEINFO_CAP).unwrap_or_default();
    let modules = read_text(reader, "/proc/modules", MODULES_CAP);
    GuestFacts {
        cpu_family: cpu_family(&cpuinfo).unwrap_or_default(),
        hypervisor: hypervisor(reader, &cpuinfo).unwrap_or_default().into(),
        ram_class_gib: ram_class(&zoneinfo).unwrap_or(0),
        options: options(reader).unwrap_or_default(),
        modules: modules.and_then(|text| loaded(&text)).unwrap_or_default(),
        device_types: device_types(reader).unwrap_or_default(),
        consoles: consoles(reader),
        crash_dump: crash_dump(reader).unwrap_or_default().into(),
        vmpl: vmpl(reader, guest),
    }
}

/// Consoles in use that a virtual machine gets from its host, or that send over
/// the network. A line is `ttyS0   -W- (EC p  )   4:64`; `E` is enabled.
fn consoles(reader: &EvidenceReader) -> Option<Vec<String>> {
    let text = read_text(reader, "/proc/consoles", SMALL_CAP)?;
    let enabled = |line: &str| {
        let flags = line.split_once('(')?.1.split_once(')')?.0;
        flags.contains('E').then_some(())
    };
    let name = |line: &str| line.split_ascii_whitespace().next().map(str::to_string);
    let names = text.lines().filter(|line| enabled(line).is_some());
    sorted(
        names
            .filter_map(name)
            .filter(|n| plain_console(n))
            .collect(),
    )
}

/// Whether a kernel for the time after a crash is loaded.
fn crash_dump(reader: &EvidenceReader) -> Option<&'static str> {
    let path = "/sys/kernel/kexec_crash_loaded";
    match read_evidence(reader, path, 16) {
        Ok(raw) if raw.trim_ascii() == b"1" => Some(ARMED),
        Ok(raw) if raw.trim_ascii() == b"0" => Some(NOT_ARMED),
        // A kernel without this function has no such file.
        Err(e) if e.code == E_ABSENT => Some(NOT_ARMED),
        _ => None,
    }
}

/// Value of the first `key : value` line.
fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        (name.trim() == key).then_some(value.trim())
    })
}

fn cpu_family(cpuinfo: &str) -> Option<String> {
    let family: u32 = field(cpuinfo, "cpu family")?.parse().ok()?;
    let name = format!("{}-{family}", field(cpuinfo, "vendor_id")?);
    plain_family(&name).then_some(name)
}

/// Only a machine that says it is virtual has the vendor leaf.
fn hypervisor(reader: &EvidenceReader, cpuinfo: &str) -> Option<&'static str> {
    let mut flags = field(cpuinfo, "flags")?.split_ascii_whitespace();
    if !flags.any(|flag| flag == "hypervisor") {
        return Some(HYPERVISORS[0]);
    }
    let [_, b, c, d] = cpuid(reader, VENDOR_LEAF)?;
    let signature = [b, c, d].map(u32::to_le_bytes).concat();
    let at = SIGNATURES.iter().position(|s| signature == s[..])?;
    Some(HYPERVISORS[at + 1])
}

/// Pages present in the zones of RAM, in whole GiB, rounded up. The kernel's
/// own total shrinks with what it reserves; zone `Device` is persistent and
/// device memory. A list not understood in full gives no size.
fn ram_class(zoneinfo: &str) -> Option<u64> {
    let mut pages = 0u64;
    // Whether the current zone is RAM, until its size is seen.
    let mut zone: Option<bool> = None;
    for line in zoneinfo.lines() {
        if line.starts_with("Node ") {
            let (_, name) = line.split_once(", zone")?;
            let ram = match name.trim() {
                "DMA" | "DMA32" | "Normal" | "HighMem" | "Movable" => true,
                "Device" => false,
                _ => return None,
            };
            if zone.replace(ram).is_some() {
                return None;
            }
        } else if let Some(size) = line.trim_start().strip_prefix("present ") {
            let size: u64 = size.trim().parse().ok()?;
            if zone.take()? {
                pages = pages.checked_add(size)?;
            }
        }
    }
    let bytes = pages.checked_mul(PAGE_BYTES)?;
    (zone.is_none() && bytes > 0).then(|| bytes.div_ceil(1 << 30))
}

/// The kernel's own splitting: quotes keep blanks, `--` ends its options.
fn words(cmdline: &str) -> Vec<&str> {
    let mut quoted = false;
    cmdline
        .split(|c: char| {
            quoted ^= c == '"';
            !quoted && (c.is_ascii_whitespace() || c == '\0')
        })
        .filter(|word| !word.is_empty())
        .take_while(|word| *word != "--")
        .collect()
}

/// The four settings, all or none.
fn options(reader: &EvidenceReader) -> Option<Vec<(String, String)>> {
    let cmdline = read_text(reader, "/proc/cmdline", SMALL_CAP)?;
    let words = words(&cmdline);
    let given = |name: &str| {
        // A repeated option adds to the earlier one, as in the kernel.
        let values: Vec<_> = words
            .iter()
            .filter_map(|word| word.split_once('='))
            // The kernel takes `-` and `_` in a name as the same.
            .filter(|(key, _)| key.replace('-', "_") == name)
            .map(|(_, value)| value)
            .collect();
        match values.is_empty() {
            true => NOT_SET.to_string(),
            false => values.join(","),
        }
    };
    let value = |name: &str| match name {
        // Not a boot option: the running kernel tells.
        "kexec_load_disabled" => {
            match read_evidence(reader, "/proc/sys/kernel/kexec_load_disabled", 16) {
                Ok(raw) => String::from_utf8_lossy(&raw).trim().to_string(),
                Err(e) if e.code == E_ABSENT => NOT_PRESENT.to_string(),
                Err(_) => UNKNOWN.to_string(),
            }
        }
        _ => given(name),
    };
    let known = |name: &str| {
        let value = value(name);
        match plain_option(name, &value) {
            true => value,
            false => UNKNOWN.to_string(),
        }
    };
    Some(OPTIONS.map(|name| (name.to_string(), known(name))).to_vec())
}

fn sorted(names: BTreeSet<String>) -> Option<Vec<String>> {
    (names.len() <= MAX_NAMES).then(|| names.into_iter().collect())
}

/// Names of the loaded modules from `/proc/modules`; the rest of a line,
/// addresses too, stays here.
fn loaded(text: &str) -> Option<Vec<String>> {
    let mut names = BTreeSet::new();
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        let (name, state) = (fields.next()?, fields.nth(3)?);
        if matches!(state, "Live" | "Loading") {
            names.insert(if plain_module(name) { name } else { UNKNOWN }.to_string());
        }
    }
    sorted(names)
}

/// Kinds of PCI, virtio and Hyper-V devices, never which or how many. A device that
/// cannot be read withholds the list.
fn device_types(reader: &EvidenceReader) -> Option<Vec<String>> {
    let mut types = BTreeSet::new();
    type Kind = fn(&str) -> Option<String>;
    let buses: [(&str, &str, Kind); 3] = [
        ("/sys/bus/pci/devices", "class", pci_type),
        ("/sys/bus/virtio/devices", "device", virtio_type),
        ("/sys/bus/vmbus/devices", "modalias", vmbus_type),
    ];
    for (bus, file, kind) in buses {
        let devices = match list_preflight_dir(reader, bus, MAX_DEVICES) {
            Ok(devices) => devices,
            Err(e) if e.code == E_ABSENT => continue,
            Err(_) => return None,
        };
        for device in devices {
            if !preflight_device_segment(&device.replace(':', "-")) {
                return None;
            }
            let text = read_text(reader, &format!("{bus}/{device}/{file}"), 64)?;
            types.insert(kind(text.trim())?);
        }
    }
    sorted(types)
}

fn code(text: &str) -> Option<u32> {
    u32::from_str_radix(text.strip_prefix("0x")?, 16).ok()
}

/// Class and subclass; the programming interface is left out.
fn pci_type(text: &str) -> Option<String> {
    let class = code(text)?;
    let code = format!("{:04x}", class >> 8 & 0xffff);
    let word = PCI_CLASSES.iter().find(|(base, _)| *base == &code[..2]);
    let word = word.map_or("other", |(_, word)| word);
    Some(format!("pci-{word}-{code}"))
}

fn virtio_type(text: &str) -> Option<String> {
    let id = code(text)?;
    Some(match VIRTIO_TYPES.iter().find(|(known, _)| *known == id) {
        Some((_, word)) => format!("virtio-{word}"),
        None => format!("virtio-type-{id}"),
    })
}

fn vmbus_type(text: &str) -> Option<String> {
    let id = text.strip_prefix("vmbus:")?;
    let word = VMBUS_TYPES.iter().find(|(known, _)| *known == id);
    Some(format!("vmbus-{}", word.map_or("other", |(_, word)| word)))
}

#[cfg(test)]
#[path = "guest_facts_tests.rs"]
mod tests;
