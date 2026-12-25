// SPDX-License-Identifier: GPL-3.0-or-later
//! Sealed exposure record shapes for the 0.3.0 milestone.
//!
//! These are the frozen record types every exposure capability shares:
//! coverage sources, exposure facts, exposure objects and baseline
//! samples. Field lists follow the frozen
//! exposure catalog; closed vocabularies are checked here, while labels
//! whose vocabularies freeze with adapter admission (kinds, directions,
//! caller classes, scopes, object states, counter names, null reasons)
//! keep a bounded shape check only. Semantic admission of those labels
//! happens at freeze time, never by guessing in an adapter.
//!
//! The module declares no parent items and takes no live input;
//! parsing and transport stay with the owning reader and writer.

use super::guest::GuestType;

/// Visited entries per scan: the largest admitted scan (the
/// direct-map traversal visited cap); smaller scans use small
/// fractions, and corrupt huge values still refuse.
pub const MAX_VISITED: u64 = 1 << 32;
/// Returned records per scan: same largest-scan bound as
/// [`MAX_VISITED`].
pub const MAX_RETURNED: u64 = 1 << 32;
/// Opaque identifier length cap in characters.
pub const MAX_ID_LEN: usize = 128;
/// Detail channel index into [`Quality`].
pub const DETAIL: usize = 0;
/// Aggregate channel index into [`Quality`].
pub const AGGREGATE: usize = 1;
/// Identity channel index into [`Quality`].
pub const IDENTITY: usize = 2;
/// Baseline channel index into [`Quality`].
pub const BASELINE: usize = 3;
/// Terminal channel index into [`Quality`].
pub const TERMINAL: usize = 4;
/// Independent quality channels in canonical order.
pub const CHANNELS: [&str; 5] = ["detail", "aggregate", "identity", "baseline", "terminal"];

/// Frozen fact semantics.
pub const SEMANTICS: [&str; 4] = ["result", "inventory", "lifecycle", "state"];
/// Frozen source statuses.
pub const SOURCE_STATUSES: [&str; 3] = ["available", "partial", "unavailable"];
/// Frozen object classes.
pub const OBJECT_CLASSES: [&str; 2] = ["queue", "mapping"];
/// Frozen lifecycle statuses.
pub const LIFECYCLE_STATUSES: [&str; 5] = ["created", "live", "released", "quarantined", "unknown"];
/// Frozen peer classes.
pub const PEER_CLASSES: [&str; 2] = ["none-observed", "device"];
/// Frozen units.
pub const UNITS: [&str; 2] = ["bytes", "count"];
/// Capability id: bounce-attempt observation; the default channel.
pub const CAP_ATTEMPT_TRACE: &str = "attempt-trace";
/// Capability id: internal bounce-allocation results and releases.
pub const CAP_MAPPING_LIFECYCLE: &str = "mapping-lifecycle";
/// Capability id: observed actual CPU bounce copies.
pub const CAP_COPY_ACTUAL: &str = "copy-actual";
/// Capability id: which code asks for bounce buffers, counted in the kernel.
pub const CAP_BOUNCE_CALLERS: &str = "bounce-callers";
/// Capability id: planned sharing census.
pub const CAP_CENSUS: &str = "census";
/// Capability id: planned object lifetimes.
pub const CAP_OBJECT_LIFETIMES: &str = "object-lifetimes";
/// Capability id: planned DMA paths.
pub const CAP_DMA_PATHS: &str = "dma-paths";
/// Capability id: planned mapping inventory.
pub const CAP_MAPPING_INVENTORY: &str = "mapping-inventory";
/// Capability id: planned exposure context.
pub const CAP_EXPOSURE_CONTEXT: &str = "exposure-context";
/// Capability id: how long written data waits before it goes to a disk.
pub const CAP_WRITEBACK_DELAY: &str = "writeback-delay";
/// Part of copy-actual: the sync requests. Not selectable on its own.
pub const CAP_SYNC_REQUESTS: &str = "copy-actual.sync-requests";
/// Samples of the bounce pool, taken whatever is selected.
pub const CAP_POOL_STATS: &str = "pool-stats";
/// Source of one census sweep over the sharing state.
pub const SOURCE_CENSUS_SHARING: &str = "census.sharing";
/// Source of the census of the direct map.
pub const SOURCE_CENSUS_DIRECT_MAP: &str = "census.direct-map";
/// The word for every source that collects from the I/O bounce pool path.
pub const CAP_GROUP_IO: &str = "io";
/// Implemented collection channels; the selection stage admits these.
pub const ORDINARY_CAPABILITIES: [&str; 4] = [
    CAP_ATTEMPT_TRACE,
    CAP_MAPPING_LIFECYCLE,
    CAP_COPY_ACTUAL,
    CAP_BOUNCE_CALLERS,
];
/// Exposure channels.
pub const PLANNED_CAPABILITIES: [&str; 6] = [
    CAP_CENSUS,
    CAP_OBJECT_LIFETIMES,
    CAP_DMA_PATHS,
    CAP_MAPPING_INVENTORY,
    CAP_EXPOSURE_CONTEXT,
    CAP_WRITEBACK_DELAY,
];
/// One source in the words of the help.
#[derive(Debug)]
pub struct SourceWords {
    /// The word for `--capability`.
    pub name: &'static str,
    /// What it records.
    pub records: &'static str,
    /// What the kernel or the guest must have.
    pub needs: &'static str,
    /// It can change in any release.
    pub experimental: bool,
}

const fn words(name: &'static str, records: &'static str, needs: &'static str) -> SourceWords {
    SourceWords {
        name,
        records,
        needs,
        experimental: false,
    }
}

/// Every source; the help, `doctor`, the completions and the man pages read it.
pub const SOURCE_WORDS: [SourceWords; 10] = [
    words(
        CAP_ATTEMPT_TRACE,
        "each request for a bounce buffer",
        "swiotlb tracepoint",
    ),
    words(
        CAP_MAPPING_LIFECYCLE,
        "each buffer taken and freed",
        "hooks, BTF",
    ),
    words(
        CAP_COPY_ACTUAL,
        "each copy to or from a buffer",
        "hooks, BTF",
    ),
    words(
        CAP_BOUNCE_CALLERS,
        "which kernel code asks for them",
        "swiotlb tracepoint, BTF",
    ),
    words(
        CAP_CENSUS,
        "the amount shared, start and end",
        "any kernel, in part",
    ),
    words(
        CAP_OBJECT_LIFETIMES,
        "each range shared or given back",
        "confidential guest, BTF",
    ),
    SourceWords {
        experimental: true,
        ..words(CAP_DMA_PATHS, "DMA maps, queues", "hooks, BTF")
    },
    words(
        CAP_MAPPING_INVENTORY,
        "device memory: MMIO and DAX",
        "any kernel",
    ),
    words(
        CAP_EXPOSURE_CONTEXT,
        "swap, dumps, modules, disks",
        "any kernel",
    ),
    SourceWords {
        experimental: true,
        ..words(
            CAP_WRITEBACK_DELAY,
            "disk write delay",
            "writeback tracepoint",
        )
    },
];

/// Each catalog source with its owning capability.
pub const SOURCE_CAPABILITIES: [(&str, &str); 7] = [
    (SOURCE_CENSUS_SHARING, CAP_CENSUS),
    (SOURCE_CENSUS_DIRECT_MAP, CAP_CENSUS),
    (CAP_OBJECT_LIFETIMES, CAP_OBJECT_LIFETIMES),
    (CAP_DMA_PATHS, CAP_DMA_PATHS),
    (CAP_MAPPING_INVENTORY, CAP_MAPPING_INVENTORY),
    (CAP_EXPOSURE_CONTEXT, CAP_EXPOSURE_CONTEXT),
    (CAP_WRITEBACK_DELAY, CAP_WRITEBACK_DELAY),
];

/// Owning capability for a catalog source, or `None` when unknown.
pub fn source_capability(source_id: &str) -> Option<&'static str> {
    SOURCE_CAPABILITIES
        .iter()
        .find(|(source, _)| *source == source_id)
        .map(|(_, capability)| *capability)
}

/// Planned exposure source identifiers.
pub const EXPOSURE_SOURCES: [&str; 7] = [
    SOURCE_CENSUS_SHARING,
    SOURCE_CENSUS_DIRECT_MAP,
    CAP_OBJECT_LIFETIMES,
    CAP_DMA_PATHS,
    CAP_MAPPING_INVENTORY,
    CAP_EXPOSURE_CONTEXT,
    CAP_WRITEBACK_DELAY,
];
/// Coverage recorded without an identified platform: the guest device
/// node exists but this user cannot read it, or the kernel shows only the
/// `sev` flag.
pub const UNKNOWN_CELL: &str = GuestType::Unknown.word();
/// Source reason codes.
pub const SOURCE_REASONS: [&str; 5] = [
    "none",
    "channel-not-recorded",
    "no-safe-source",
    "access-denied",
    "quarantined",
];
/// Caller class of the block stack facts beside the sampled controls.
pub const BLOCK_SCANNER: &str = "block-scanner";
/// Record quality statuses.
pub const QUALITY_STATUSES: [&str; 3] = ["complete_for_scope", "partial", "unavailable"];

fn is_one_of(value: &str, table: &[&str]) -> bool {
    table.contains(&value)
}

/// True for an implemented collection channel.
pub fn is_ordinary_capability(value: &str) -> bool {
    is_one_of(value, &ORDINARY_CAPABILITIES)
}

/// True for an exposure channel.
pub fn is_planned_capability(value: &str) -> bool {
    is_one_of(value, &PLANNED_CAPABILITIES)
}

/// One raw-list shape failure: machine code plus the offending
/// item (`""` for an empty item). Codes are `empty-item` and
/// `unknown-id`; verbs render their own messages from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapShapeError {
    /// `empty-item` or `unknown-id`.
    pub code: &'static str,
    /// Offending item, or `""` for an empty one.
    pub item: String,
}

/// Split a raw capability list and check item shapes.
///
/// Strict comma split (no trimming, so a spaced item stays a
/// distinct unknown name); empty items and ids outside the
/// ordinary and planned families fail. The single
/// shape check behind every capability parser: verbs add only
/// their own composition rules (duplicates, attempt base) on top of these items.
pub fn split_capability_items(want: &str) -> Result<Vec<String>, CapShapeError> {
    let mut items = Vec::new();
    for item in want.split(',') {
        if item.is_empty() {
            return Err(CapShapeError {
                code: "empty-item",
                item: String::new(),
            });
        }
        if !is_ordinary_capability(item) && !is_planned_capability(item) {
            return Err(CapShapeError {
                code: "unknown-id",
                item: item.to_string(),
            });
        }
        items.push(item.to_string());
    }
    Ok(items)
}

/// True for the sources whose meaning does not depend on the guest
/// technology.
pub fn is_platform_independent(capability: &str) -> bool {
    matches!(
        capability,
        CAP_MAPPING_INVENTORY | CAP_EXPOSURE_CONTEXT | CAP_WRITEBACK_DELAY
    )
}

/// True for the sources that may record [`UNKNOWN_CELL`]: those above,
/// and the census, which shows the encryption mark of any type.
pub fn may_be_unverified(capability: &str) -> bool {
    is_platform_independent(capability) || capability == CAP_CENSUS
}

/// One record validation failure naming its field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureError {
    /// Field or check that failed.
    pub what: String,
    /// Machine-stable reason.
    pub message: String,
}

impl ExposureError {
    /// Build an error from field name and reason.
    pub fn new(what: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            what: what.into(),
            message: message.into(),
        }
    }
}

impl std::fmt::Display for ExposureError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ExposureError(what={}, message={})",
            self.what, self.message
        )
    }
}

impl std::error::Error for ExposureError {}

fn is_id_start(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_id_rest(byte: u8) -> bool {
    is_id_start(byte) || byte == b'.' || byte == b'-'
}

/// True for a bounded opaque identifier: an alphanumeric or underscore
/// start followed by identifier characters, at most [`MAX_ID_LEN`].
pub fn is_opaque_id(value: &str) -> bool {
    let raw = value.as_bytes();
    if raw.is_empty() || raw.len() > MAX_ID_LEN || !is_id_start(raw[0]) {
        return false;
    }
    raw[1..].iter().all(|byte| is_id_rest(*byte))
}

fn check_id(field: &str, value: &str) -> Result<(), ExposureError> {
    if is_opaque_id(value) {
        Ok(())
    } else {
        Err(ExposureError::new(field, "invalid identifier"))
    }
}

fn check_closed(field: &str, value: &str, table: &[&str]) -> Result<(), ExposureError> {
    if table.contains(&value) {
        Ok(())
    } else {
        Err(ExposureError::new(field, "unknown value"))
    }
}

/// One independent quality channel: a status plus an explicit loss count.
///
/// `loss` is `None` when unobservable and `Some(0)` only when measured
/// as zero; the two never collapse.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChannelQuality {
    /// One of [`QUALITY_STATUSES`].
    pub status: String,
    /// Lost records, or `None` when unobservable.
    pub loss: Option<u64>,
}

impl ChannelQuality {
    /// Check the status label; any loss count is structurally valid.
    pub fn validate(&self, field: &str) -> Result<(), ExposureError> {
        check_closed(field, &self.status, &QUALITY_STATUSES)
    }
}

/// Independent detail, aggregate, identity, baseline and terminal quality.
pub type Quality = [ChannelQuality; 5];

/// A settled quality block with every loss measured at zero.
pub fn example_quality() -> Quality {
    [
        ChannelQuality {
            status: "complete_for_scope".to_string(),
            loss: Some(0),
        },
        ChannelQuality {
            status: "complete_for_scope".to_string(),
            loss: Some(0),
        },
        ChannelQuality {
            status: "complete_for_scope".to_string(),
            loss: Some(0),
        },
        ChannelQuality {
            status: "complete_for_scope".to_string(),
            loss: Some(0),
        },
        ChannelQuality {
            status: "complete_for_scope".to_string(),
            loss: Some(0),
        },
    ]
}

/// An unobserved quality block: every channel unavailable, every
/// loss unknown. An unimplemented adapter never claims a measured
/// zero; unknown loss never collapses to one.
pub fn unavailable_quality() -> Quality {
    [
        ChannelQuality {
            status: "unavailable".to_string(),
            loss: None,
        },
        ChannelQuality {
            status: "unavailable".to_string(),
            loss: None,
        },
        ChannelQuality {
            status: "unavailable".to_string(),
            loss: None,
        },
        ChannelQuality {
            status: "unavailable".to_string(),
            loss: None,
        },
        ChannelQuality {
            status: "unavailable".to_string(),
            loss: None,
        },
    ]
}

/// Check all five channels independently.
pub fn validate_quality(quality: &Quality, field: &str) -> Result<(), ExposureError> {
    for (index, channel) in quality.iter().enumerate() {
        channel.validate(&format!("{field}.{}", CHANNELS[index]))?;
    }
    Ok(())
}

/// Coverage claimed by one catalog source over one observed window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageSource {
    /// Catalog source entry this record describes.
    pub source_id: String,
    /// Exact admitted platform cell.
    pub platform_cell: String,
    /// Source status.
    pub status: String,
    /// Source reason code, required even when available.
    pub reason: String,
    /// Observed window start in nanoseconds.
    pub window_start_ns: u64,
    /// Observed window end in nanoseconds.
    pub window_end_ns: u64,
    /// Independent per-source quality.
    pub quality: Quality,
}

impl CoverageSource {
    /// A valid census source on the ordinary reference cell.
    pub fn example() -> Self {
        Self {
            source_id: "census.sharing".to_string(),
            platform_cell: "none".to_string(),
            status: "unavailable".to_string(),
            reason: "no-safe-source".to_string(),
            window_start_ns: 1_000_000_000,
            window_end_ns: 2_000_000_000,
            quality: unavailable_quality(),
        }
    }

    /// The capability that the source belongs to.
    pub fn capability(&self) -> &'static str {
        source_capability(&self.source_id).unwrap_or("")
    }

    /// True when the guest type was unreadable at collection.
    pub fn is_unverified(&self) -> bool {
        self.platform_cell == UNKNOWN_CELL
    }

    /// Check every field against the frozen catalog lists.
    pub fn validate(&self) -> Result<(), ExposureError> {
        check_closed("source_id", &self.source_id, &EXPOSURE_SOURCES)?;
        if !self.is_unverified() {
            if GuestType::parse(&self.platform_cell).is_none() {
                return Err(ExposureError::new("platform_cell", "bad enum"));
            }
        } else if !may_be_unverified(self.capability()) {
            return Err(ExposureError::new(
                "platform_cell",
                "capability needs an identified platform",
            ));
        }
        check_closed("status", &self.status, &SOURCE_STATUSES)?;
        check_closed("reason", &self.reason, &SOURCE_REASONS)?;
        if self.window_start_ns > self.window_end_ns {
            return Err(ExposureError::new("window", "start past end"));
        }
        validate_quality(&self.quality, "quality")
    }
}

/// The length of a scatter list is unknown: longer than the probe reads.
pub const LENGTH_TOO_LONG: &str = "scatter-list-too-long";
/// It ended before the stated number of entries.
pub const LENGTH_ENDED: &str = "scatter-list-ended-early";
/// Part of it could not be read.
pub const LENGTH_UNREAD: &str = "scatter-list-unreadable";
/// The kernel did not show it.
pub const LENGTH_WITHHELD: &str = "withheld";
/// The thing has no length.
pub const LENGTH_NONE: &str = "no-length";
/// Why a fact has no length.
pub const LENGTH_REASONS: [&str; 5] = [
    LENGTH_TOO_LONG,
    LENGTH_ENDED,
    LENGTH_UNREAD,
    LENGTH_WITHHELD,
    LENGTH_NONE,
];

/// The numbers that only one kind of fact has.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum FactNumbers {
    /// This kind has none, or a DMA call had no scatter list.
    #[default]
    None,
    /// Entries of the scatter list that a map call made or an unmap call
    /// was given.
    Entries(u64),
    /// A queue that was created or retired.
    Queue {
        /// Number of the virtio device.
        device_index: u64,
        /// Number of the queue in its device.
        queue_index: u64,
        /// Descriptors; `None` when its creation was not seen.
        queue_size: Option<u64>,
    },
    /// Calls that used the queue in the window.
    Uses(u64),
}

/// One persisted exposure evidence record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExposureFact {
    /// Session-unique evidence handle.
    pub evidence_id: String,
    /// Catalog source entry.
    pub source_id: String,
    /// Measurement epoch; counters restart with it.
    pub epoch: u64,
    /// Operation handle; exists before any object token.
    pub operation_id: String,
    /// Deferred kind label; admission freezes with the adapter.
    pub kind: String,
    /// Deferred direction label; CPU-copy direction stays separate.
    pub direction: String,
    /// Object token; never a physical address.
    pub object_token: Option<String>,
    /// From 1 with a token, which each reuse counts on; 0 without one.
    pub generation: u64,
    /// Requested length, or `None` when unknown; effective length stays
    /// separate.
    pub bytes: Option<u64>,
    /// Typed reason, required exactly when the length is null.
    pub bytes_reason: String,
    /// The numbers of its kind.
    pub numbers: FactNumbers,
    /// Signed native result, or `None` when unobservable.
    pub native_result: Option<i64>,
    /// Deferred caller class; never a raw address.
    pub caller_class: String,
    /// Frozen peer class.
    pub peer_class: String,
    /// Observed interval start on the monotonic clock of the window;
    /// `None` when the entry of a lifetime call was not seen.
    pub observed_start: Option<u64>,
    /// Observed interval end on the same clock.
    ///
    /// Containment checks both recorded endpoints against the
    /// half-open capture window: `start <= from <= to < end`. A
    /// point observation has `from == to` strictly inside the
    /// window; a span may touch the window start but never reach
    /// its end.
    pub observed_end: u64,
    /// Record semantics class.
    pub semantics: String,
    /// Per-record quality; loss stays visible.
    pub quality: Quality,
}

impl ExposureFact {
    /// A valid census fact with the given handle, source and epoch.
    #[cfg(feature = "test-door")]
    pub fn example(evidence_id: &str, source_id: &str, epoch: u64) -> Self {
        Self {
            evidence_id: evidence_id.to_string(),
            source_id: source_id.to_string(),
            epoch,
            operation_id: "op-1".to_string(),
            kind: "census-entry".to_string(),
            direction: "egress".to_string(),
            object_token: Some("tok-1".to_string()),
            generation: 1,
            bytes: Some(4096),
            bytes_reason: String::new(),
            numbers: FactNumbers::None,
            native_result: Some(0),
            caller_class: "allocator".to_string(),
            peer_class: "none-observed".to_string(),
            observed_start: Some(1_000_000_000),
            observed_end: 1_000_000_100,
            semantics: "inventory".to_string(),
            quality: example_quality(),
        }
    }

    /// Check frozen fields closed and deferred labels bounded.
    pub fn validate(&self) -> Result<(), ExposureError> {
        check_id("evidence_id", &self.evidence_id)?;
        check_closed("source_id", &self.source_id, &EXPOSURE_SOURCES)?;
        check_id("operation_id", &self.operation_id)?;
        check_id("kind", &self.kind)?;
        check_id("direction", &self.direction)?;
        if let Some(token) = &self.object_token {
            check_id("object_token", token)?;
        }
        if self.object_token.is_some() != (self.generation != 0) {
            return Err(ExposureError::new("generation", "needs an object_token"));
        }
        if self.bytes.is_none() == self.bytes_reason.is_empty() {
            return Err(ExposureError::new("bytes", "reason shape"));
        }
        if !self.bytes_reason.is_empty() {
            check_closed("bytes_reason", &self.bytes_reason, &LENGTH_REASONS)?;
        }
        self.check_numbers()?;
        check_id("caller_class", &self.caller_class)?;
        check_closed("peer_class", &self.peer_class, &PEER_CLASSES)?;
        if self.observed_start == Some(0) || self.observed_end == 0 {
            return Err(ExposureError::new("observed_interval", "time of zero"));
        }
        match self.observed_start {
            None if self.source_id != "object-lifetimes" => {
                return Err(ExposureError::new("observed_interval", "no start"));
            }
            Some(start) if start > self.observed_end => {
                return Err(ExposureError::new("observed_interval", "start past end"));
            }
            _ => {}
        }
        check_closed("semantics", &self.semantics, &SEMANTICS)?;
        validate_quality(&self.quality, "quality")
    }

    /// Each number is only on its kind of fact, and a queue has no length.
    fn check_numbers(&self) -> Result<(), ExposureError> {
        let listed = self.kind == "dma-operation"
            && (self.direction.starts_with("map-") || self.direction.starts_with("unmap-"));
        let queue = matches!(self.kind.as_str(), "queue-transition" | "queue-use-window");
        let fits = match &self.numbers {
            FactNumbers::None => !queue,
            FactNumbers::Entries(entries) => listed && *entries > 0,
            FactNumbers::Queue { .. } => self.kind == "queue-transition",
            FactNumbers::Uses(uses) => self.kind == "queue-use-window" && *uses > 0,
        };
        if !fits {
            return Err(ExposureError::new("numbers", "wrong for this kind"));
        }
        let without = queue || self.source_id == "exposure-context";
        if without != (self.bytes_reason == LENGTH_NONE) {
            return Err(ExposureError::new("bytes", "wrong for this kind"));
        }
        Ok(())
    }
}

/// Explicit identity gaps: loss and missed events.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Uncertainty {
    /// True when loss cannot be ruled out.
    pub loss_unknown: bool,
    /// True when events were missed.
    pub events_missed: bool,
}

/// One qualified exposure object lifetime.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExposureObject {
    /// Session-local token; never a physical address.
    pub object_token: String,
    /// Counts the reuse of the token, from 1.
    pub generation: u64,
    /// Frozen object class.
    pub object_class: String,
    /// Catalog source that first observed the object.
    pub source_id: String,
    /// Frozen lifecycle status.
    pub lifecycle_status: String,
    /// Deferred object state; unresolved stays explicit.
    pub state: String,
    /// Evidence handles supporting the state claim.
    pub state_evidence: Vec<String>,
    /// Explicit gaps.
    pub uncertainty: Uncertainty,
}

impl ExposureObject {
    /// A valid shared object.
    pub fn example() -> Self {
        Self {
            object_token: "tok-1".to_string(),
            generation: 1,
            object_class: "mapping".to_string(),
            source_id: "object-lifetimes".to_string(),
            lifecycle_status: "live".to_string(),
            state: "shared".to_string(),
            state_evidence: vec!["ev-1".to_string()],
            uncertainty: Uncertainty {
                loss_unknown: false,
                events_missed: false,
            },
        }
    }

    /// Check frozen fields closed and deferred labels bounded.
    pub fn validate(&self) -> Result<(), ExposureError> {
        check_id("object_token", &self.object_token)?;
        if self.generation == 0 {
            return Err(ExposureError::new("generation", "zero"));
        }
        check_closed("object_class", &self.object_class, &OBJECT_CLASSES)?;
        check_closed("source_id", &self.source_id, &EXPOSURE_SOURCES)?;
        let class = match self.source_id.as_str() {
            CAP_DMA_PATHS => "queue",
            CAP_OBJECT_LIFETIMES => "mapping",
            _ => return Err(ExposureError::new("source_id", "a source without objects")),
        };
        if self.object_class != class {
            return Err(ExposureError::new("object_class", "not of this source"));
        }
        check_closed(
            "lifecycle_status",
            &self.lifecycle_status,
            &LIFECYCLE_STATUSES,
        )?;
        check_id("state", &self.state)?;
        for handle in &self.state_evidence {
            check_id("state_evidence", handle)?;
        }
        Ok(())
    }
}

/// One bounded baseline inventory sample.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineSample {
    /// Session-unique sample handle.
    pub sample_id: String,
    /// Catalog source entry.
    pub source_id: String,
    /// Sample start in the stated clock domain.
    pub start_ns: u64,
    /// Sample end; samples are interval-valued.
    pub end_ns: u64,
    /// Observed counts keyed by deferred counter name.
    pub counts: Vec<(String, u64)>,
    /// Frozen units.
    pub units: String,
    /// Entries visited by the scan.
    pub visited: u64,
    /// Records returned; bounded separately from visited.
    pub returned: u64,
    /// True when the scan hit a bound and is explicitly partial.
    pub bounded: bool,
    /// Per-sample quality.
    pub quality: Quality,
}

impl BaselineSample {
    /// A valid census sample with one counter.
    pub fn example() -> Self {
        Self {
            sample_id: "sample-1".to_string(),
            source_id: "census.sharing".to_string(),
            start_ns: 1_000_000_000,
            end_ns: 1_000_500_000,
            counts: vec![("shared-pages".to_string(), 12)],
            units: "bytes".to_string(),
            visited: 64,
            returned: 1,
            bounded: false,
            quality: example_quality(),
        }
    }

    /// Check frozen fields closed, counters unique, bounds honored.
    pub fn validate(&self) -> Result<(), ExposureError> {
        check_id("sample_id", &self.sample_id)?;
        check_closed("source_id", &self.source_id, &EXPOSURE_SOURCES)?;
        if self.start_ns > self.end_ns {
            return Err(ExposureError::new("sample_interval", "start past end"));
        }
        let mut names: Vec<&str> = Vec::new();
        for (name, _) in &self.counts {
            check_id("counts", name)?;
            if names.contains(&name.as_str()) {
                return Err(ExposureError::new("counts", "duplicate counter"));
            }
            names.push(name);
        }
        check_closed("units", &self.units, &UNITS)?;
        if self.visited > MAX_VISITED {
            return Err(ExposureError::new("visited", "over scan bound"));
        }
        if self.returned > MAX_RETURNED {
            return Err(ExposureError::new("returned", "over scan bound"));
        }
        if self.returned > self.visited {
            return Err(ExposureError::new("returned", "above visited"));
        }
        validate_quality(&self.quality, "quality")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_bounds_match_contract() {
        assert_eq!(MAX_VISITED, 4_294_967_296);
        assert_eq!(MAX_RETURNED, 4_294_967_296);
        assert_eq!(
            CHANNELS,
            ["detail", "aggregate", "identity", "baseline", "terminal"]
        );
        assert_eq!(
            (DETAIL, AGGREGATE, IDENTITY, BASELINE, TERMINAL),
            (0, 1, 2, 3, 4)
        );
    }

    #[test]
    fn frozen_vocabularies_pin_closed_lists() {
        for value in EXPOSURE_SOURCES {
            assert!(source_capability(value).is_some());
        }
        assert!(source_capability("conversion-results").is_none());
        let all = ORDINARY_CAPABILITIES.iter().chain(&PLANNED_CAPABILITIES);
        assert!(all.eq(SOURCE_WORDS.iter().map(|source| &source.name)));
        for value in ORDINARY_CAPABILITIES {
            assert!(is_ordinary_capability(value));
        }
        assert!(!is_ordinary_capability("census"));
        for value in PLANNED_CAPABILITIES {
            assert!(is_planned_capability(value));
        }
        assert!(!is_planned_capability("attempt-trace"));
    }

    #[test]
    fn capability_families_partition_all() {
        // The two families never share an id.
        for id in ORDINARY_CAPABILITIES
            .iter()
            .chain(PLANNED_CAPABILITIES.iter())
        {
            let kinds = [is_ordinary_capability(id), is_planned_capability(id)];
            assert_eq!(kinds.iter().filter(|kind| **kind).count(), 1, "id {id}");
        }
    }

    #[test]
    fn capability_list_shape_check() {
        // The shared check behind every parser: strict
        // split, first failure in order wins, both
        // families parse.
        assert_eq!(
            split_capability_items("attempt-trace,census"),
            Ok(vec!["attempt-trace".to_string(), "census".to_string()])
        );
        assert_eq!(
            split_capability_items("attempt-trace,"),
            Err(CapShapeError {
                code: "empty-item",
                item: String::new(),
            })
        );
        assert_eq!(
            split_capability_items("bogus"),
            Err(CapShapeError {
                code: "unknown-id",
                item: "bogus".to_string(),
            })
        );
        // No trimming: a spaced item is unknown, not the id.
        assert_eq!(
            split_capability_items("attempt-trace, census"),
            Err(CapShapeError {
                code: "unknown-id",
                item: " census".to_string(),
            })
        );
    }

    #[test]
    fn an_object_has_the_class_of_its_source() {
        for (source, class, fits) in [
            ("dma-paths", "queue", true),
            ("object-lifetimes", "mapping", true),
            ("dma-paths", "mapping", false),
            ("object-lifetimes", "queue", false),
            ("census", "mapping", false),
        ] {
            let object = ExposureObject {
                source_id: source.to_string(),
                object_class: class.to_string(),
                ..ExposureObject::example()
            };
            assert_eq!(object.validate().is_ok(), fits, "{source} {class}");
        }
        let mut object = ExposureObject::example();
        object.generation = 0;
        assert!(object.validate().is_err());
    }

    #[test]
    fn a_generation_comes_with_its_token() {
        for (token, generation, fits) in [
            (Some("obj-1"), 1, true),
            (None, 0, true),
            (Some("obj-1"), 0, false),
            (None, 1, false),
        ] {
            let mut fact = ExposureFact::example("ev-1", "object-lifetimes", 1);
            fact.object_token = token.map(str::to_string);
            fact.generation = generation;
            assert_eq!(fact.validate().is_ok(), fits, "{token:?} {generation}");
        }
    }

    #[test]
    fn identifier_shapes() {
        assert!(is_opaque_id("ev-1"));
        assert!(is_opaque_id("a.b_c-d"));
        assert!(!is_opaque_id(""));
        assert!(!is_opaque_id("-lead"));
        assert!(!is_opaque_id(".lead"));
        assert!(!is_opaque_id("has space"));
        assert!(!is_opaque_id(&"a".repeat(129)));
    }

    #[test]
    fn source_capability_pairs_follow_catalog() {
        let example = CoverageSource::example();
        assert_eq!(example.status, "unavailable");
        assert_eq!(example.reason, "no-safe-source");
        example.validate().unwrap();
        for (source, capability) in SOURCE_CAPABILITIES {
            assert!(EXPOSURE_SOURCES.contains(&source));
            assert!(PLANNED_CAPABILITIES.contains(&capability));
            assert_eq!(source_capability(source), Some(capability));
            let mut owned = CoverageSource::example();
            owned.source_id = source.to_string();
            assert_eq!(owned.capability(), capability);
            owned.validate().unwrap();
        }
        assert_eq!(source_capability("unknown-source"), None);
    }

    #[test]
    fn unavailable_example_carries_unknown_loss() {
        let example = CoverageSource::example();
        assert_eq!(example.status, "unavailable");
        assert_eq!(example.reason, "no-safe-source");
        for channel in &example.quality {
            assert_eq!(channel.status, "unavailable");
            assert_eq!(channel.loss, None);
        }
        example.validate().unwrap();
    }

    #[test]
    fn windows_and_samples_reject_reversed_bounds() {
        let mut source = CoverageSource::example();
        source.window_start_ns = 2;
        source.window_end_ns = 1;
        assert!(source.validate().is_err());
        let mut fact = ExposureFact::example("ev-1", "census.sharing", 7);
        // Only a lifetime call can have an entry that was not seen.
        fact.observed_start = None;
        assert_eq!(fact.validate().unwrap_err().message, "no start");
        fact.source_id = "object-lifetimes".to_string();
        fact.validate().expect("an unseen entry");
        fact.observed_start = Some(0);
        assert_eq!(fact.validate().unwrap_err().message, "time of zero");
        fact.observed_start = Some(2);
        fact.observed_end = 1;
        assert!(fact.validate().is_err());
        let mut sample = BaselineSample::example();
        sample.start_ns = 2;
        sample.end_ns = 1;
        assert!(sample.validate().is_err());
        sample.start_ns = 1;
        sample.end_ns = 1;
        sample.returned = 2;
        sample.visited = 1;
        assert!(sample.validate().is_err());
        sample.returned = 1;
        sample.visited = MAX_VISITED + 1;
        assert!(sample.validate().is_err());
        sample.visited = 1;
        sample.counts.push(("shared-pages".to_string(), 1));
        assert!(sample.validate().is_err());
    }
}
