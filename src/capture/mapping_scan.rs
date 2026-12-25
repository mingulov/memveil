// SPDX-License-Identifier: GPL-3.0-or-later
//! Live mapping inventory: allowlisted files to bounded entries.
//!
//! The scan is pure over read outcomes: it classifies
//! `/proc/iomem` lines and counts PCI/DAX sysfs entries. Raw addresses never leave this module:
//! ranges reduce to sizes (or withheld extents), labels
//! reduce to closed classes, and device names reduce to
//! counts. File access itself lives with the caller, which
//! passes outcomes (present/denied/absent/failed) through;
//! the mapping from outcome to residual lives here, next
//! to the expected-set rule it implements.
//!
//! Expected set on the x86_64 floor: iomem plus PCI. A
//! missing iomem or PCI tree is partial (no-safe-source),
//! never a complete-negative; DAX is optional (an absent
//! bus under a visible sysfs establishes zero registered
//! DAX bus devices, not whether DAX is supported; absence with an
//! unreadable PCI tree stays unknown: it cannot be told
//! apart from an unmounted sysfs). Denied reads keep
//! access-denied; I/O failures hold out as quarantined;
//! listings past the entry cap mark bounded.

use crate::model::exposure::{
    BaselineSample, ChannelQuality, CoverageSource, ExposureFact, Quality,
};
use crate::platform::reader::{
    E_ABSENT, E_DENIED, E_TOO_BIG, EvidenceReader, IOMEM_STREAM_CAP, LineSink, list_preflight_dir,
    stream_evidence_lines,
};

/// Entries kept of one inventory; the rest is only counted.
const MAX_ENTRIES: usize = 4096;
/// Native result of an entry with a known extent.
const NATIVE_PRESENT: i64 = 0;
/// Native result of an entry whose extent the kernel withheld.
const NATIVE_DENIED: i64 = -13;

/// One device entry of `/proc/iomem`: no address and no label of the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingEntry {
    /// `mmio` or `dax`.
    pub class: &'static str,
    /// Region size; 0 where the extent was withheld.
    pub size: u64,
    /// True when the kernel showed zeros for both bounds.
    pub withheld: bool,
}

/// One source read outcome: content when present,
/// otherwise the failure mode.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceRead<T> {
    /// Content read cleanly.
    Present(T),
    /// Permission denied.
    Denied,
    /// Path missing.
    Absent,
    /// I/O failure or over the read cap.
    Failed,
    /// Listing held out past the entry cap (bus
    /// listings only): entries exist beyond the cap,
    /// so the sample marks bounded.
    Capped,
}

/// Inputs for one mapping scan: the three source reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingInputs {
    /// What `/proc/iomem` said.
    pub iomem: SourceRead<IomemList>,
    /// Sorted `/sys/bus/pci/devices` entry names.
    pub pci_devices: SourceRead<Vec<String>>,
    /// Sorted `/sys/bus/dax/devices` entry names.
    pub dax_devices: SourceRead<Vec<String>>,
}

/// One mapping scan: entries plus accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingScan {
    /// Candidate records scanned across all sources.
    pub visited: u64,
    /// Facts emitted.
    pub returned: u64,
    /// Refused records (loss).
    pub refused: u64,
    /// True when the entry cap held records out.
    pub bounded: bool,
    /// Status over the expected set.
    pub status: &'static str,
    /// First-failure residual, or "none" when clean.
    pub residual: &'static str,
    /// (mmio_entries, dax_entries, pci_devices, dax_devices).
    pub counts: (u64, u64, u64, u64),
    /// True when iomem read cleanly (mmio/dax counts measured).
    pub iomem_read: bool,
    /// True when the PCI listing read cleanly (pci count measured).
    pub pci_read: bool,
    /// True when DAX presence is known: a listing, or an
    /// absent bus (complete negative, zero measured).
    /// Denied/failed DAX stays unknown.
    pub dax_known: bool,
    /// Kept entries, in file order.
    pub entries: Vec<MappingEntry>,
}

/// Classify one lowercased iomem label: mmio, dax, or skipped.
fn classify_label(lower: &str) -> Option<&'static str> {
    if lower.contains("dax")
        || lower.contains("pmem")
        || lower.contains("nvdimm")
        || lower.contains("persistent memory")
    {
        return Some("dax");
    }
    if lower.contains("pci") || lower.contains("mmio") || lower.contains("mmconfig") {
        return Some("mmio");
    }
    // Bare PCI endpoint addresses carry no "pci" text:
    // `dddd:bb:dd.f` shape (forgiving case).
    let trimmed = lower.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() == 12
        && bytes[4] == b':'
        && bytes[7] == b':'
        && bytes[10] == b'.'
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| [4, 7, 10].contains(&i) || b.is_ascii_hexdigit())
    {
        return Some("mmio");
    }
    None
}

/// Parse one iomem line into (size, label, withheld):
/// `None` unless both bounds decode as hex with end at
/// or past start and the label is non-empty. Ranges are
/// inclusive, so the size is `end - start + 1`
/// (saturating: a full-span range keeps `u64::MAX`). A
/// zero span redacts its extent (the kernel zeroes both
/// bounds for unprivileged readers); a degenerate real
/// span (`X-X`, one byte) keeps its size and reads
/// present, never redacted.
fn parse_iomem_line(line: &str) -> Option<(u64, &str, bool)> {
    let (span, label) = line.split_once(':')?;
    let (from, to) = span.trim().split_once('-')?;
    let start = u64::from_str_radix(from.trim(), 16).ok()?;
    let end = u64::from_str_radix(to.trim(), 16).ok()?;
    if end < start {
        return None;
    }
    let withheld = start == 0 && end == 0;
    let size = if withheld {
        0
    } else {
        end.saturating_sub(start).saturating_add(1)
    };
    let label = label.trim();
    if label.is_empty() {
        return None;
    }
    Some((size, label, withheld))
}

/// What the lines of `/proc/iomem` said. Its size does not grow with the
/// file: the entries kept are capped, the rest only counted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IomemList {
    visited: u64,
    refused: u64,
    bounded: bool,
    listed: bool,
    masked: bool,
    not_text: bool,
    /// Kept entries, in file order.
    entries: Vec<MappingEntry>,
}

impl IomemList {
    /// The list of a whole text.
    #[cfg(feature = "test-door")]
    pub fn of(text: &str) -> Self {
        let mut list = Self::default();
        for line in text.lines() {
            list.see(line);
        }
        list
    }

    fn see(&mut self, line: &str) {
        if line.trim().is_empty() {
            return;
        }
        self.visited = self.visited.saturating_add(1);
        let Some((size, label, withheld)) = parse_iomem_line(line) else {
            self.refused = self.refused.saturating_add(1);
            return;
        };
        self.listed |= !withheld;
        self.masked |= withheld;
        let Some(class) = classify_label(&label.to_lowercase()) else {
            return;
        };
        if self.entries.len() >= MAX_ENTRIES {
            self.bounded = true;
            self.refused = self.refused.saturating_add(1);
            return;
        }
        self.entries.push(MappingEntry {
            class,
            size,
            withheld,
        });
    }
}

impl LineSink for IomemList {
    fn feed(&mut self, line: Vec<u8>) -> String {
        match std::str::from_utf8(&line) {
            Ok(line) => self.see(line),
            Err(_) => self.not_text = true,
        }
        String::new()
    }
}

/// The persistable fact of entry `ordinal`, counted from 1.
///
/// Records are unpositioned by convention (offset 0); length
/// carries the region size, 0 with the denied native result
/// where the extent was withheld.
fn project_fact(entry: &MappingEntry, ordinal: usize, start: u64, end: u64) -> ExposureFact {
    let channel = ChannelQuality {
        status: "complete_for_scope".to_string(),
        loss: Some(0),
    };
    ExposureFact {
        evidence_id: format!("iomem-{ordinal:04}"),
        source_id: "mapping-inventory-scan".to_string(),
        epoch: 0,
        operation_id: "inventory-scan".to_string(),
        kind: format!("{}-entry", entry.class),
        direction: "none".to_string(),
        generation: 0,
        offset: 0,
        length_bytes: Some(entry.size),
        length_bytes_reason: String::new(),
        native_result: Some(if entry.withheld {
            NATIVE_DENIED
        } else {
            NATIVE_PRESENT
        }),
        caller_class: "inventory-scanner".to_string(),
        peer_class: "device".to_string(),
        observed_start: start,
        observed_end: end,
        observed_uncertainty: 0,
        semantics: "inventory".to_string(),
        quality: [
            channel.clone(),
            channel.clone(),
            channel.clone(),
            channel.clone(),
            channel,
        ],
        ..Default::default()
    }
}

/// Listing cap per bus devices dir.
const BUS_LIST_CAP: usize = 4096;

/// Read the three mapping sources through one evidence
/// reader, mapping failures to scan outcomes. Live reads
/// follow links like the framework; fixture reads stay
/// contained.
pub fn read_inputs(reader: &EvidenceReader) -> MappingInputs {
    let mut list = IomemList::default();
    let iomem = match stream_evidence_lines(reader, "/proc/iomem", IOMEM_STREAM_CAP, &mut list) {
        Ok(()) if !list.not_text => SourceRead::Present(list),
        Ok(()) => SourceRead::Failed,
        Err(err) if err.code == E_DENIED => SourceRead::Denied,
        Err(err) if err.code == E_ABSENT => SourceRead::Absent,
        Err(_) => SourceRead::Failed,
    };
    let list_bus = |path: &str| match list_preflight_dir(reader, path, BUS_LIST_CAP) {
        Ok(names) => SourceRead::Present(names),
        Err(err) if err.code == E_DENIED => SourceRead::Denied,
        Err(err) if err.code == E_ABSENT => SourceRead::Absent,
        Err(err) if err.code == E_TOO_BIG => SourceRead::Capped,
        Err(_) => SourceRead::Failed,
    };
    MappingInputs {
        iomem,
        pci_devices: list_bus("/sys/bus/pci/devices"),
        dax_devices: list_bus("/sys/bus/dax/devices"),
    }
}

/// Coverage context: record-time identities for the row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageCtx {
    /// Mapped platform cell.
    pub cell: String,
    /// Scan read span, strictly inside the capture window.
    pub start_ns: u64,
    /// Scan read span end.
    pub end_ns: u64,
    /// Session terminal status (never out-claimed).
    pub terminal_status: String,
    /// Session terminal loss when counted.
    pub terminal_loss: Option<u64>,
}

fn mapping_channel(status: &str, loss: Option<u64>) -> ChannelQuality {
    ChannelQuality {
        status: status.to_string(),
        loss,
    }
}

/// Build the mapping coverage row plus count sample.
///
/// Detail is complete exactly on a clean scan (status
/// available); refused records count as exact loss.
/// Unlike census counts, no event channel feeds these
/// classes, so session detail never gates the grade —
/// but the terminal still copies the session terminal,
/// never better than proved.
pub fn build_coverage(scan: &MappingScan, ctx: &CoverageCtx) -> (CoverageSource, BaselineSample) {
    let graded = if scan.status == "available" {
        "complete_for_scope"
    } else {
        "partial"
    };
    let quality: Quality = [
        mapping_channel(graded, Some(scan.refused)),
        mapping_channel(graded, Some(scan.refused)),
        mapping_channel("complete_for_scope", None),
        mapping_channel("complete_for_scope", None),
        mapping_channel(&ctx.terminal_status, ctx.terminal_loss),
    ];
    let coverage = CoverageSource {
        source_id: "mapping-inventory-scan".to_string(),
        capability: "mapping-inventory".to_string(),
        subject_id: "guest-kernel-memory-management".to_string(),
        platform_cell: ctx.cell.clone(),
        address_namespace: "guest_physical".to_string(),
        phase: "observed".to_string(),
        status: scan.status.to_string(),
        reason: scan.residual.to_string(),
        window_start_ns: ctx.start_ns,
        window_end_ns: ctx.end_ns,
        quality: quality.clone(),
    };
    let (mmio, dax, pci, daxdev) = scan.counts;
    // Unknown classes are omitted, never zeroed: a
    // denied or failed source leaves its classes out
    // of the sample while the residual names the gap.
    // An absent DAX bus is a complete negative, so its
    // measured zero stays.
    let mut counts = Vec::new();
    if scan.dax_known {
        counts.push(("dax-devices".to_string(), daxdev));
    }
    if scan.iomem_read {
        counts.push(("dax-entries".to_string(), dax));
        counts.push(("mmio-entries".to_string(), mmio));
        // Per-entry extent qualification, not a byte total or a unique
        // footprint. Count only the accepted inventory facts in this scan.
        for (class, tally) in ["dax", "mmio"].into_iter().zip(extent_counts(scan)) {
            for (bucket, n) in ["measured", "redacted", "unqualified"]
                .into_iter()
                .zip(tally)
            {
                counts.push((format!("{class}-extents-{bucket}"), n));
            }
        }
    }
    if scan.pci_read {
        counts.push(("pci-devices".to_string(), pci));
    }
    let sample = BaselineSample {
        sample_id: "mapping-sweep-count".to_string(),
        source_id: "mapping-inventory-scan".to_string(),
        start_time: ctx.start_ns,
        end_time: ctx.end_ns,
        scope: "guest-view".to_string(),
        counts,
        units: "count".to_string(),
        visited: scan.visited,
        returned: scan.returned,
        bounded: scan.bounded,
        quality,
    };
    (coverage, sample)
}

fn extent_counts(scan: &MappingScan) -> [[u64; 3]; 2] {
    let mut by_class = [[0; 3]; 2];
    for entry in &scan.entries {
        let class = usize::from(entry.class == "mmio");
        let bucket = match (entry.withheld, entry.size) {
            (false, 1..) => 0,
            // Exactly the observed zero-bounds sentinel, not a generic
            // refusal and not an unavailable iomem source.
            (true, 0) => 1,
            _ => 2,
        };
        by_class[class][bucket] += 1;
    }
    by_class
}

/// One fact for each entry, in file order.
pub fn project_facts(scan: &MappingScan, start: u64, end: u64) -> Vec<ExposureFact> {
    let entries = scan.entries.iter().zip(1..);
    entries
        .map(|(entry, ordinal)| project_fact(entry, ordinal, start, end))
        .collect()
}

/// Build the coverage row plus count sample when the
/// facts of the scan are not in the recording.
///
/// Mirrors the census unavailable row: unknown classes
/// are omitted from counts (never zeroed), detail and
/// aggregate grade partial with unmeasured loss, and
/// the terminal still copies the session terminal.
/// `visited` names the four count classes the scan
/// would have filled; `returned` is zero.
pub fn build_unavailable_coverage(
    residual: &str,
    ctx: &CoverageCtx,
) -> (CoverageSource, BaselineSample) {
    let quality: Quality = [
        mapping_channel("partial", None),
        mapping_channel("partial", None),
        mapping_channel("complete_for_scope", None),
        mapping_channel("complete_for_scope", None),
        mapping_channel(&ctx.terminal_status, ctx.terminal_loss),
    ];
    let coverage = CoverageSource {
        source_id: "mapping-inventory-scan".to_string(),
        capability: "mapping-inventory".to_string(),
        subject_id: "guest-kernel-memory-management".to_string(),
        platform_cell: ctx.cell.clone(),
        address_namespace: "guest_physical".to_string(),
        phase: "observed".to_string(),
        status: "unavailable".to_string(),
        reason: residual.to_string(),
        window_start_ns: ctx.start_ns,
        window_end_ns: ctx.end_ns,
        quality: quality.clone(),
    };
    let sample = BaselineSample {
        sample_id: "mapping-sweep-count".to_string(),
        source_id: "mapping-inventory-scan".to_string(),
        start_time: ctx.start_ns,
        end_time: ctx.end_ns,
        scope: "guest-view".to_string(),
        counts: Vec::new(),
        units: "count".to_string(),
        // mmio-entries, dax-entries, pci-devices,
        // dax-devices: the taxonomy the scan fills.
        visited: 4,
        returned: 0,
        bounded: false,
        quality,
    };
    (coverage, sample)
}

/// Stored close-time scan: the scan plus its read span,
/// projected facts, and emission state.
///
/// Emission state gates assembly so unwritten scans never
/// claim persisted evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingStored {
    /// Scan result.
    pub scan: MappingScan,
    /// Read span start.
    pub start_ns: u64,
    /// Read span end.
    pub end_ns: u64,
    /// Projected facts in emission order.
    pub facts: Vec<ExposureFact>,
    /// True once the facts persisted (vacuously when empty).
    pub emitted: bool,
    /// The residual of the scan; `quarantined` when its facts
    /// could not be written.
    pub residual: String,
}

/// Run one mapping scan over read outcomes.
pub fn scan(inputs: &MappingInputs) -> MappingScan {
    let mut visited: u64 = 0;
    let mut refused: u64 = 0;
    let mut bounded = false;
    let mut residual = "none";
    let mut entries: Vec<MappingEntry> = Vec::new();

    let mut iomem_clean = false;
    let (mut listed, mut masked) = (false, false);
    if let SourceRead::Present(list) = &inputs.iomem {
        iomem_clean = true;
        (visited, refused, bounded) = (list.visited, list.refused, list.bounded);
        (listed, masked) = (list.listed, list.masked);
        entries.clone_from(&list.entries);
    }
    if iomem_clean && entries.is_empty() && !listed {
        // Masked or empty: finding nothing in it says nothing.
        iomem_clean = false;
        residual = if masked {
            "access-denied"
        } else {
            "no-safe-source"
        };
    }
    if !iomem_clean {
        residual = match &inputs.iomem {
            SourceRead::Denied => "access-denied",
            SourceRead::Absent => "no-safe-source",
            SourceRead::Failed => "quarantined",
            // Defensive: the iomem read maps an
            // over-cap file to Failed, never Capped.
            SourceRead::Capped => "quarantined",
            SourceRead::Present(_) => residual,
        };
    }
    let mut pci_count = 0u64;
    let mut pci_clean = false;
    match &inputs.pci_devices {
        SourceRead::Present(names) => {
            pci_clean = true;
            pci_count = names.len() as u64;
            visited = visited.saturating_add(names.len() as u64);
        }
        SourceRead::Denied => {
            if residual == "none" {
                residual = "access-denied";
            }
        }
        SourceRead::Absent => {
            if residual == "none" {
                residual = "no-safe-source";
            }
        }
        SourceRead::Failed => {
            if residual == "none" {
                residual = "quarantined";
            }
        }
        // Entries exist past the listing cap: held out,
        // never silently dropped (bounded marks it).
        // The drain examines exactly cap+1 names before
        // refusing, so visited counts them like refused
        // iomem lines: scanned but not returned.
        SourceRead::Capped => {
            bounded = true;
            visited = visited.saturating_add(BUS_LIST_CAP as u64 + 1);
            if residual == "none" {
                residual = "quarantined";
            }
        }
    }
    let mut dax_count = 0u64;
    let mut dax_known = false;
    match &inputs.dax_devices {
        SourceRead::Present(names) => {
            dax_count = names.len() as u64;
            dax_known = true;
            visited = visited.saturating_add(names.len() as u64);
        }
        // Under a visible bus hierarchy, an absent DAX
        // bus means zero registered DAX bus devices. It
        // does not prove that the kernel lacks DAX support.
        // Without a clean PCI listing, an absent path could
        // instead be an unmounted sysfs; then neither the
        // presence nor device count is established.
        SourceRead::Absent => {
            dax_known = pci_clean;
        }
        SourceRead::Denied => {
            if residual == "none" {
                residual = "access-denied";
            }
        }
        SourceRead::Failed => {
            if residual == "none" {
                residual = "quarantined";
            }
        }
        SourceRead::Capped => {
            bounded = true;
            visited = visited.saturating_add(BUS_LIST_CAP as u64 + 1);
            if residual == "none" {
                residual = "quarantined";
            }
        }
    }
    // An available row always carries measured zero loss.
    if refused > 0 && residual == "none" {
        residual = "quarantined";
    }
    if bounded && residual == "none" {
        residual = "quarantined";
    }
    let status = if residual == "none" {
        "available"
    } else if iomem_clean || pci_clean || dax_known {
        // A whole DAX listing is a measured guest-view count even
        // without the required iomem and PCI classes. A missing DAX
        // path with no PCI witness never sets dax_known.
        "partial"
    } else {
        "unavailable"
    };
    let mmio = entries.iter().filter(|entry| entry.class == "mmio").count() as u64;
    MappingScan {
        visited,
        returned: entries.len() as u64,
        refused,
        bounded,
        status,
        residual,
        counts: (mmio, entries.len() as u64 - mmio, pci_count, dax_count),
        iomem_read: iomem_clean,
        pci_read: pci_clean,
        dax_known,
        entries,
    }
}
