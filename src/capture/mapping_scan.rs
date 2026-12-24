// SPDX-License-Identifier: GPL-3.0-or-later
//! Live mapping-inventory snapshots: allowlisted files to reader text.
//!
//! The producer is pure over read outcomes: it classifies
//! `/proc/iomem` lines, counts PCI/DAX sysfs entries, and
//! builds the fixture-shaped snapshot the reviewed reader
//! validates. Raw addresses never leave this module:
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

use crate::analysis::exposure_mappings::{
    MAX_ENTRIES, MappingFact, NATIVE_DENIED, NATIVE_PRESENT, NATIVE_UNSUPPORTED, read_inventory,
};
use crate::model::exposure::{
    BaselineSample, ChannelQuality, CoverageSource, ExposureFact, Quality, WINDOW_CLOCK_DOMAIN,
};
use crate::platform::reader::{
    E_ABSENT, E_DENIED, E_TOO_BIG, EvidenceReader, IOMEM_STREAM_CAP, LineSink, list_preflight_dir,
    stream_evidence_lines,
};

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

/// One mapping scan: parsed inventory plus accounting.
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
    /// Parsed inventory.
    pub inventory: crate::analysis::exposure_mappings::Inventory,
    /// Region sizes keyed by entry ordinal (`sizes[i]`
    /// belongs to `iomem-{i+1:04}`): the snapshot text
    /// carries no sizes, so the producer keeps them for
    /// fact projection (0 where the extent was
    /// withheld). Positional alignment with
    /// `inventory.facts` does NOT hold: the reader
    /// drops refused entries, so projection keys by
    /// entry id.
    pub sizes: Vec<u64>,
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
    /// Class, size and whether the extent was withheld, in file order.
    entries: Vec<(&'static str, u64, bool)>,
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
        self.entries.push((class, size, withheld));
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

fn escape_json(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out
}

/// Project one inventory fact to a persistable exposure fact.
///
/// The kind slot carries the mapping class (`mmio-entry`
/// / `dax-entry`); the entry trust boundary has no
/// ExposureFact slot and drops here (the reader still
/// enforces non-empty boundaries and never merges across
/// them; persisted facts identify by evidence id).
/// Records are unpositioned by convention (offset 0;
/// length carries the region size where the snapshot
/// established one, else 0 with the denied native
/// result): no consumer reads offset/length for
/// inventory semantics.
pub fn project_fact(entry: &MappingFact, size: u64, start: u64, end: u64) -> ExposureFact {
    // The reader closes the configuration set; anything
    // beyond present/denied maps to unsupported (never
    // established), the fail-closed direction.
    let native = match entry.configuration.as_str() {
        "present" => NATIVE_PRESENT,
        "denied" => NATIVE_DENIED,
        _ => NATIVE_UNSUPPORTED,
    };
    // Reader evidence reads `{capture}:{entry}`; the
    // persisted handle keeps the entry part (capture
    // binding comes from the envelope, and cross-capture
    // handle collisions are legitimate). Neither half
    // can contain a colon (token grammar both sides).
    let evidence_id = entry
        .evidence_id
        .split_once(':')
        .map(|(_, tail)| tail)
        .unwrap_or(entry.evidence_id.as_str());
    let channel = ChannelQuality {
        status: "complete_for_scope".to_string(),
        loss: Some(0),
    };
    ExposureFact {
        evidence_id: evidence_id.to_string(),
        source_id: "mapping-inventory-scan".to_string(),
        epoch: 0,
        operation_id: "inventory-scan".to_string(),
        kind: format!("{}-entry", entry.mapping_class),
        direction: "none".to_string(),
        generation: 0,
        offset: 0,
        length_bytes: Some(size),
        length_bytes_reason: String::new(),
        native_result: Some(native),
        caller_class: "inventory-scanner".to_string(),
        peer_class: entry.peer_class.clone(),
        clock_domain: WINDOW_CLOCK_DOMAIN.to_string(),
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
    /// Admitting profile id.
    pub profile_id: String,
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
        profile_id: ctx.profile_id.clone(),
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
        atomicity: "interval".to_string(),
        quality,
    };
    (coverage, sample)
}

fn extent_counts(scan: &MappingScan) -> [[u64; 3]; 2] {
    let mut by_class = [[0; 3]; 2];
    for entry in &scan.inventory.facts {
        let class = match entry.mapping_class.as_str() {
            "dax" => 0,
            "mmio" => 1,
            _ => continue,
        };
        let bucket = match (entry.configuration.as_str(), entry_size(scan, entry)) {
            ("present", Ok(size)) if size > 0 => 0,
            // Exactly the observed zero-bounds sentinel, not a generic
            // refusal and not an unavailable iomem source.
            ("denied", Ok(0)) => 1,
            _ => 2,
        };
        by_class[class][bucket] += 1;
    }
    by_class
}

fn entry_size(scan: &MappingScan, entry: &MappingFact) -> Result<u64, String> {
    let tail = entry
        .evidence_id
        .split_once(':')
        .map_or("", |(_, tail)| tail);
    let digits = tail
        .strip_prefix("iomem-")
        .ok_or_else(|| format!("unkeyable evidence id: {tail}"))?;
    let ordinal: usize = digits
        .parse()
        .map_err(|_| format!("unkeyable evidence id: {tail}"))?;
    ordinal
        .checked_sub(1)
        .and_then(|index| scan.sizes.get(index).copied())
        .ok_or_else(|| format!("ordinal {ordinal} out of range"))
}

/// Project inventory facts to exposure facts, keying
/// sizes by entry ordinal.
///
/// The reader drops refused entries, so positions do
/// not align: each fact's entry id (`iomem-NNNN`) keys
/// its size. Any break (unparseable id, ordinal out of
/// range) fails the whole projection closed rather
/// than attaching a wrong extent to a fact.
pub fn project_facts(
    scan: &MappingScan,
    start: u64,
    end: u64,
) -> Result<Vec<ExposureFact>, String> {
    let mut facts = Vec::with_capacity(scan.inventory.facts.len());
    for entry in &scan.inventory.facts {
        let size = entry_size(scan, entry)?;
        facts.push(project_fact(entry, size, start, end));
    }
    Ok(facts)
}

/// Build the coverage row plus count sample when the
/// scan itself failed (no parsed inventory).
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
        profile_id: ctx.profile_id.clone(),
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
        atomicity: "interval".to_string(),
        quality,
    };
    (coverage, sample)
}

/// Stored close-time scan: the scan plus its read span,
/// projected facts, and emission state.
///
/// A `None` scan means the scan itself failed (reader or
/// snapshot refused); emission state gates assembly so
/// failed or unwritten scans never claim persisted
/// evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MappingStored {
    /// Scan result; `None` when the scan failed.
    pub scan: Option<MappingScan>,
    /// Read span start.
    pub start_ns: u64,
    /// Read span end.
    pub end_ns: u64,
    /// Projected facts in emission order.
    pub facts: Vec<ExposureFact>,
    /// True once the facts persisted (vacuously when empty).
    pub emitted: bool,
    /// Failure residual when `scan` is `None`
    /// (quarantined: the self-built snapshot or the
    /// size projection broke); mirrors the scan
    /// residual otherwise.
    pub residual: String,
}

/// Run one mapping scan over read outcomes plus the
/// capture id for the snapshot envelope.
///
/// The built snapshot always parses: every emitted
/// value is fixed-vocabulary or an ordinal, and only
/// the capture id varies (escaped; session ids are
/// token-shaped). A read error fails the scan closed
/// instead of panicking the record path.
pub fn scan(inputs: &MappingInputs, capture_id: &str) -> Result<MappingScan, String> {
    let mut visited: u64 = 0;
    let mut refused: u64 = 0;
    let mut bounded = false;
    let mut residual = "none";
    let mut entries: Vec<String> = Vec::new();
    let mut sizes: Vec<u64> = Vec::new();
    let mut mmio = 0u64;
    let mut dax_entries = 0u64;
    let mut ordinal = 0u64;

    let mut iomem_clean = false;
    let (mut listed, mut masked) = (false, false);
    if let SourceRead::Present(list) = &inputs.iomem {
        iomem_clean = true;
        (visited, refused, bounded) = (list.visited, list.refused, list.bounded);
        (listed, masked) = (list.listed, list.masked);
        for &(class, size, withheld) in &list.entries {
            ordinal += 1;
            sizes.push(size);
            let native = if withheld {
                NATIVE_DENIED
            } else {
                NATIVE_PRESENT
            };
            if class == "mmio" {
                mmio += 1;
            } else {
                dax_entries += 1;
            }
            entries.push(format!(
                "{{\"entry_id\":\"iomem-{ordinal:04}\",\"mapping_class\":\"{class}\",\
                 \"peer_class\":\"device\",\"trust_boundary\":\"guest-physical\",\
                 \"address_namespace\":\"guest_physical\",\"native_result\":{native}}}",
            ));
        }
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
    let (dax_presence, dax_support) = match &inputs.dax_devices {
        SourceRead::Present(names) => {
            dax_count = names.len() as u64;
            dax_known = true;
            visited = visited.saturating_add(names.len() as u64);
            if names.is_empty() {
                ("absent", "unknown")
            } else {
                ("present", "supported")
            }
        }
        // Under a visible bus hierarchy, an absent DAX
        // bus means zero registered DAX bus devices. It
        // does not prove that the kernel lacks DAX support.
        // Without a clean PCI listing, an absent path could
        // instead be an unmounted sysfs; then neither the
        // presence nor device count is established.
        SourceRead::Absent => {
            if pci_clean {
                dax_known = true;
                ("absent", "unknown")
            } else {
                ("unknown", "unknown")
            }
        }
        SourceRead::Denied => {
            if residual == "none" {
                residual = "access-denied";
            }
            ("unknown", "unknown")
        }
        SourceRead::Failed => {
            if residual == "none" {
                residual = "quarantined";
            }
            ("unknown", "unknown")
        }
        SourceRead::Capped => {
            bounded = true;
            visited = visited.saturating_add(BUS_LIST_CAP as u64 + 1);
            if residual == "none" {
                residual = "quarantined";
            }
            ("unknown", "unknown")
        }
    };
    let snapshot_text = format!(
        "{{\"format\":\"mapping-inventory-fixture/0.1.0\",\
         \"provenance\":\"live-scan\",\
         \"capture_id\":\"{capture}\",\"source_id\":\"mapping-inventory-scan\",\
         \"entries\":[{entries}],\
         \"dax\":{{\"presence\":\"{dax_presence}\",\"support\":\"{dax_support}\",\
         \"access_proved\":false,\"access_claim\":null}}}}",
        capture = escape_json(capture_id),
        entries = entries.join(","),
    );
    let inventory =
        read_inventory(&snapshot_text).map_err(|err| format!("snapshot refused: {err:?}"))?;
    let returned = inventory.facts.len() as u64;
    // Reader refusals join producer refusals as loss: both
    // sets are disjoint (refused lines never reach the
    // reader), so the sum never double-counts. The
    // residual follows the total, never the producer
    // prefix alone: an available row always carries
    // measured zero loss.
    refused = refused.saturating_add(inventory.refused_entries as u64);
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
    Ok(MappingScan {
        visited,
        returned,
        refused,
        bounded,
        status,
        residual,
        counts: (mmio, dax_entries, pci_count, dax_count),
        iomem_read: iomem_clean,
        pci_read: pci_clean,
        dax_known,
        inventory,
        sizes,
    })
}
