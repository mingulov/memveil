// SPDX-License-Identifier: GPL-3.0-or-later
//! Typed capture session: session.json.
//!
//! The parser validates the whole document against the session schemas:
//! required fields, version membership, enum membership, string lengths,
//! array item caps, and no unknown or duplicated keys. Every session is
//! sealed: it carries event integrity metadata and a metadata
//! commitment. Each one splits its correlation
//! quality into relations and counts its checkpoint failures. Structural
//! parsing verifies neither against the event file. The exposure versions
//! require the exposure block with coverage, objects, and baseline samples.
//! The observation window must satisfy start <= end; an empty window is
//! valid and simply matches no event. Device IDs must be unique within the
//! catalog.

use std::collections::HashSet;

use super::callers::BounceCallers;
use super::common::check_utc;
use super::exposure::{
    BaselineSample, ChannelQuality, CoverageSource, ExposureObject, Quality, Uncertainty,
};
use super::exposure::{
    CAP_ATTEMPT_TRACE, CAP_COPY_ACTUAL, CAP_MAPPING_LIFECYCLE, CAP_POOL_STATS, CAP_SYNC_REQUESTS,
};
use super::fingerprint::{GuestFacts, parse_guest_facts};
use super::guest::GuestType;
use super::integrity::{Integrity, check_digest, integrity_kind_index, parse_integrity};
use super::sample::Sample;
use super::scan::parse_nullable_u64;
use super::scan::{
    Scanner, array_is_empty, array_next, expect_colon, object_is_empty, object_next,
    parse_id_field, parse_u64_field,
};
use super::sharing::{Sharing, parse_sharing};
use super::validate::{
    COMMITMENT_MISSING, FORMAT_VERSION, KEY_MISSING, OTHER_FORMAT, ValidationError,
    check_bounded_text, check_opaque_id,
};
use crate::platform::hooks::source_names;

use super::workload::{WorkloadBoundary, parse_workload_boundary};

/// Environment evidence list cap.
pub const MAX_EVIDENCE_ITEMS: usize = 64;
/// Device catalog cap.
pub const MAX_DEVICES: usize = 4096;
/// Capability hook list cap.
pub const MAX_HOOKS: usize = 32;
/// Channel evidence reference cap.
pub const MAX_EVIDENCE_REFS: usize = 32;
/// Exposure coverage entries per session.
pub const MAX_EXPOSURE_SOURCES: usize = 64;
/// Live exposure objects per session.
pub const MAX_EXPOSURE_OBJECTS: usize = 65536;
/// Baseline samples per session.
pub const MAX_BASELINE_SAMPLES: usize = 1024;
/// Counters per baseline sample.
pub const MAX_SAMPLE_COUNTS: usize = 4096;
/// State evidence handles per exposure object.
pub const MAX_OBJECT_STATE_EVIDENCE: usize = 4096;

/// Frozen product name echoed into every session document.
pub(crate) const PRODUCT_NAME: &str = "memveil";
const CORR_RELATION_MAPPING: &str = "mapping_release";
const CORR_RELATION_COPY: &str = "copy_attribution";
const CORR_RELATION_SYNC: &str = "sync_attribution";

/// Cap text at limit codepoints, on a char boundary.
pub(crate) fn truncate_codepoints(text: &str, limit: usize) -> String {
    if text.chars().count() <= limit {
        return text.to_string();
    }
    text.chars().take(limit).collect()
}

/// Evidence source of the isolation the hypervisor states.
pub const HYPERVISOR_ISOLATION: &str = "guest.hypervisor_isolation";
/// How its text ends when a guest source was unreadable.
pub const GUEST_SOURCE_UNREAD: &str = "; some guest evidence unreadable";

/// One environment evidence record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvidenceItem {
    /// Evidence type label.
    pub item_type: String,
    /// Evidence source label.
    pub source: String,
    /// Human interpretation.
    pub interpretation: String,
}

/// Sources of the items that say what the numbers leave out: a capability, a
/// part of one, and calls of a copied function.
pub const LEFT_OUT: &str = "capabilities.left_out";
pub const NOT_COUNTED: &str = "hooks.not_counted";
pub const SECOND_COPY: &str = "hooks.second_copy";
/// Source of the item about `--hooks`: which hooks attach to another name.
pub const HOOK_NAMES: &str = "hooks.names";
/// How that item begins.
pub const FROM_A_FILE: &str = "names from a file: ";
pub const NONE_USED: &str = "none is used here";
/// Before the hooks whose names of the file were not taken.
pub const NOT_USED: &str = "; not used: ";

/// The part of that item about names that a hook used; empty without one.
pub fn used_names(text: &str) -> &str {
    let text = text.strip_prefix(FROM_A_FILE).unwrap_or(text);
    let used = text.split_once(NOT_USED).map_or(text, |(used, _)| used);
    if used == NONE_USED { "" } else { used }
}
/// Sources of the items that say what is not in the files: a capability of a
/// recording that was cut off, and the list of shared objects.
pub const SAVED_AT_END: &str = "sources.saved_at_end";
pub const OBJECTS_LEFT_OUT: &str = "exposure.objects_left_out";

/// How many calls of the shared objects are not in a recording that was cut off.
pub const CALLS_LEFT_OUT: &str = "exposure.calls_left_out";

/// The words for a part of a source that is not recorded.
pub fn not_counted(capability: &str, part: &str, reason: &str) -> String {
    format!("{capability}: {part} are not counted: {reason}")
}

/// Keep the words of a gap within the bound of an item.
pub fn clip_gap(mut text: String) -> String {
    text.truncate(text.floor_char_boundary(1000));
    text
}

/// What the numbers of a recording leave out, one line for each gap.
pub fn gap_lines(evidence: &[EvidenceItem]) -> Vec<String> {
    let line = |item: &EvidenceItem| match item.source.as_str() {
        LEFT_OUT => Some(format!("not recorded: {}", item.interpretation)),
        NOT_COUNTED | SECOND_COPY => Some(item.interpretation.clone()),
        SAVED_AT_END => Some(format!(
            "{}: saved only when a recording ends, and this one was cut off",
            item.interpretation
        )),
        OBJECTS_LEFT_OUT => {
            let left = evidence.iter().find(|item| item.source == CALLS_LEFT_OUT);
            let calls = match left {
                Some(left) => format!(", nor are the last {} of their calls", left.interpretation),
                None => "; each of their calls is".to_string(),
            };
            Some(format!(
                "the list of shared objects is not in this recording{calls}"
            ))
        }
        _ => None,
    };
    evidence.iter().filter_map(line).collect()
}

/// One catalogued device.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeviceEntry {
    /// Interned device token.
    pub device_id: String,
    /// Display name.
    pub name: String,
}

/// One producer capability claim.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Capability {
    /// Capability status enum.
    pub status: String,
    /// Status reason text.
    pub reason: String,
    /// Claimed hook identities.
    pub hooks: Vec<String>,
}

/// One session quality channel claim.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Channel {
    /// Channel status enum.
    pub status: String,
    /// True when a loss count was reported.
    pub has_loss_count: bool,
    /// Lost records; zero unless `has_loss_count`.
    pub loss_count: u64,
    /// Claim scope text.
    pub scope: String,
    /// Status reason text.
    pub reason: String,
    /// Evidence reference labels.
    pub evidence_refs: Vec<String>,
}

/// Session exposure block: coverage claimed
/// by catalog sources, live object lifetimes, and bounded
/// baseline samples sharing the durable capture protocol.
/// Entries reuse the model-owned structs and validators.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionExposure {
    /// Coverage claimed per source.
    pub sources: Vec<CoverageSource>,
    /// Live object lifetimes.
    pub objects: Vec<ExposureObject>,
    /// Bounded baseline samples.
    pub samples: Vec<BaselineSample>,
    /// What was shared and came back; recorded with object-lifetimes.
    pub sharing: Option<Sharing>,
    /// What the guest is and how it is configured; absent in open checkpoints.
    pub guest_facts: Option<GuestFacts>,
}

/// Terminal stop evidence: the six stages, proved or not.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StopState {
    /// Stop outcome enum.
    pub outcome: String,
    /// Outcome reason text.
    pub reason: String,
    /// Stop budget in milliseconds.
    pub budget_ms: u64,
    /// Elapsed stop time in milliseconds.
    pub elapsed_ms: u64,
    /// True when admission closed.
    pub admission_closed: bool,
    /// True when quiescence was observed.
    pub quiescence_observed: bool,
    /// Records drained.
    pub drained_records: u64,
    /// True when the drain completed.
    pub drain_completed: bool,
    /// True when the ring was busy at the drain.
    pub busy_at_drain: bool,
    /// True when counters were sampled.
    pub counters_valid: bool,
    /// Checkpoint failures.
    pub checkpoint_failures: u64,
}

/// The end reason in a checkpoint: the recording goes on.
pub const END_IN_PROGRESS: &str = "in_progress";
/// The end reason that the reader gives a recovered recording. No file holds it.
pub const END_CUT_OFF: &str = "cut_off";
/// The end reasons in a file.
pub const END_REASONS: [&str; 5] = [END_IN_PROGRESS, "duration", "size_limit", "signal", "error"];

/// One source that was asked for or that ran.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecordedSource {
    /// The name that a user gives it.
    pub name: String,
    /// The user asked for it.
    pub requested: bool,
    /// It took part in the recording.
    pub ran: bool,
}

/// One validated capture session header.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[allow(clippy::struct_excessive_bools)]
pub struct Session {
    /// A workload boundary, when recording explicitly opted in.
    pub workload_boundary: Option<WorkloadBoundary>,
    /// Session identity.
    pub session_id: String,
    /// True when a boot identity was reported.
    pub has_boot_id: bool,
    /// Boot identity; empty unless `has_boot_id`.
    pub boot_id: String,
    /// True for synthetic captures.
    pub synthetic: bool,
    /// Producer name const.
    pub product_name: String,
    /// Producer version.
    pub product_version: String,
    /// Time of day of the start: UTC, RFC 3339, whole seconds.
    pub recorded_at: String,
    /// The sources that were asked for or that ran.
    pub sources: Vec<RecordedSource>,
    /// Confidential-environment mode enum.
    pub env_mode: String,
    /// Environment detection enum.
    pub env_detection: String,
    /// Environment evidence records.
    pub evidence: Vec<EvidenceItem>,
    /// Observation window start in nanoseconds.
    pub window_start_ns: u64,
    /// Observation window end in nanoseconds.
    pub window_end_ns: u64,
    /// True when a baseline floor was reported.
    pub has_baseline_start_ns: bool,
    /// Baseline floor; zero unless `has_baseline_start_ns`.
    pub baseline_start_ns: u64,
    /// True when a device filter was reported.
    pub has_filter_device: bool,
    /// Device filter; empty unless `has_filter_device`.
    pub filter_device: String,
    /// True when the reported selector matched a device.
    ///
    /// Meaningless unless `has_filter_device`. The literal
    /// persists only for a matched PCI-scope name; an
    /// unmatched selector, or a matched non-PCI one, keeps
    /// no literal (arbitrary text, including address-shaped
    /// input, never reaches the session).
    pub filter_matched: bool,
    /// What `--one-of` left out; `None` when everything was kept.
    pub sample: Option<Sample>,
    /// Checkpoint generation; zero unless `has_checkpoint_generation`.
    pub checkpoint_generation: u64,
    /// True when a checkpoint generation was reported.
    pub has_checkpoint_generation: bool,
    /// Committed-byte snapshot.
    pub integrity: Integrity,
    /// SHA-256 of the whole session without this field; empty before the seal.
    pub commitment: String,
    /// The duration that the recording was to take, when one was set.
    pub requested_duration_ns: Option<u64>,
    /// Why the recording ended: one of [`END_REASONS`], or [`END_CUT_OFF`] after a recovery.
    pub end_reason: String,
    /// Catalogued devices.
    pub devices: Vec<DeviceEntry>,
    /// Bounce-attempt capability.
    pub cap_attempt_trace: Capability,
    /// Mapping-lifecycle capability.
    pub cap_mapping_lifecycle: Capability,
    /// Copy-bytes capability.
    pub cap_copy_actual: Capability,
    /// Sync-request capability.
    pub cap_sync_requests: Capability,
    /// Pool-statistics capability.
    pub cap_pool_stats: Capability,
    /// Detail quality channel.
    pub q_detail: Channel,
    /// Aggregate quality channel.
    pub q_aggregate: Channel,
    /// Correlation quality channel.
    pub q_correlation: Channel,
    /// Mapping-release relation channel.
    pub q_corr_mapping: Channel,
    /// Copy-attribution relation channel.
    pub q_corr_copy: Channel,
    /// Sync-attribution relation channel.
    pub q_corr_sync: Channel,
    /// Terminal quality channel.
    pub q_terminal: Channel,
    /// Terminal stop evidence.
    pub stop: StopState,
    /// True when a record verdict was reported.
    pub has_verdict: bool,
    /// Verdict name enum; empty unless `has_verdict`.
    pub verdict_name: String,
    /// Verdict loss ratio in basis points.
    pub verdict_loss_bps: Option<i64>,
    /// Verdict delivered records.
    pub verdict_delivered: u64,
    /// Which code asked for bounce buffers; `None` when nobody counted it.
    pub bounce_callers: Option<BounceCallers>,
    /// True when an exposure block was reported.
    pub has_exposure: bool,
    /// Exposure coverage, objects, and samples.
    pub exposure: SessionExposure,
}

impl Session {
    /// The program and the version that recorded.
    pub fn recorded_by(&self) -> String {
        format!("{PRODUCT_NAME} {}", self.product_version)
    }

    /// True when the recording ended: it is no checkpoint.
    pub fn finalized(&self) -> bool {
        self.end_reason != END_IN_PROGRESS && self.end_reason != END_CUT_OFF
    }

    /// True when any source was recorded without an identified platform.
    pub fn has_unverified_source(&self) -> bool {
        self.has_exposure
            && self
                .exposure
                .sources
                .iter()
                .any(CoverageSource::is_unverified)
    }
}

#[derive(Debug, Clone, Default)]
struct Capture {
    window_start_ns: u64,
    window_end_ns: u64,
    has_baseline_start_ns: bool,
    baseline_start_ns: u64,
    has_filter_device: bool,
    filter_device: String,
    filter_matched: bool,
    sample: Option<Sample>,
    checkpoint_generation: u64,
    has_checkpoint_generation: bool,
    has_integrity: bool,
    integrity: Integrity,
    commitment: String,
    requested_duration_ns: Option<u64>,
    end_reason: String,
}

impl Session {
    /// The sources that recorded.
    pub fn ran(&self) -> impl Iterator<Item = &str> {
        let ran = self.sources.iter().filter(|source| source.ran);
        ran.map(|source| source.name.as_str())
    }

    /// Parts that speak of the same thing say the same.
    fn agrees(&self) -> Result<(), ValidationError> {
        let ran = |name| self.ran().any(|source| source == name);
        for (capability, source) in [
            (&self.cap_attempt_trace, CAP_ATTEMPT_TRACE),
            (&self.cap_mapping_lifecycle, CAP_MAPPING_LIFECYCLE),
            (&self.cap_copy_actual, CAP_COPY_ACTUAL),
            (&self.cap_sync_requests, CAP_COPY_ACTUAL),
        ] {
            if capability.status != "unavailable" && !ran(source) {
                return Err(ValidationError::new(
                    "capabilities",
                    format!("{source} did not run"),
                ));
            }
        }
        if let Some(sample) = &self.sample {
            sample.agrees(ran(CAP_MAPPING_LIFECYCLE), ran(CAP_COPY_ACTUAL))?;
        }
        // A guest of Hyper-V can have a type that no guest device proves.
        let guest = |cell: &str| match cell {
            "hyper-v" => true,
            "none" => matches!(self.env_mode.as_str(), "none" | "unknown"),
            cell => cell == self.env_mode,
        };
        if !self
            .exposure
            .sources
            .iter()
            .all(|s| guest(&s.platform_cell))
        {
            return Err(ValidationError::new(
                "exposure.sources.platform_cell",
                "not the guest type of environment.mode",
            ));
        }
        let facts = self.exposure.guest_facts.as_ref();
        if facts.is_some_and(|facts| facts.vmpl.is_some()) && self.env_mode != "sev-snp" {
            return Err(ValidationError::new(
                "exposure.guest_facts",
                "only an AMD SEV-SNP guest has a VMPL",
            ));
        }
        Ok(())
    }
}

fn check_env_mode(value: &str) -> Result<(), ValidationError> {
    match GuestType::parse(value) {
        Some(_) => Ok(()),
        None => Err(ValidationError::new("environment.mode", "bad enum")),
    }
}

fn check_detection(value: &str) -> Result<(), ValidationError> {
    if value == "kernel_reported" || value == "unverified" || value == "conflicting" {
        return Ok(());
    }
    Err(ValidationError::new("environment.detection", "bad enum"))
}

fn check_end_reason(value: &str) -> Result<(), ValidationError> {
    if END_REASONS.contains(&value) {
        return Ok(());
    }
    Err(ValidationError::new("capture.end_reason", "bad enum"))
}

fn check_capability_status(value: &str) -> Result<(), ValidationError> {
    if value == "partial" || value == "unavailable" {
        return Ok(());
    }
    Err(ValidationError::new("capability.status", "bad enum"))
}

fn check_channel_status(value: &str) -> Result<(), ValidationError> {
    if value == "complete_for_scope"
        || value == "partial"
        || value == "unavailable"
        || value == "not_applicable"
    {
        return Ok(());
    }
    Err(ValidationError::new("channel.status", "bad enum"))
}

fn check_stop_outcome(value: &str) -> Result<(), ValidationError> {
    if value == "complete" || value == "partial" {
        return Ok(());
    }
    Err(ValidationError::new("stop.outcome", "bad enum"))
}

fn check_verdict_name(value: &str) -> Result<(), ValidationError> {
    if value == "complete" || value == "partial_known_loss" || value == "partial_unknown_loss" {
        return Ok(());
    }
    Err(ValidationError::new("verdict.name", "bad enum"))
}

fn parse_evidence_item(scan: &mut Scanner) -> Result<EvidenceItem, ValidationError> {
    scan.begin_object("evidence_item")?;
    let mut out = EvidenceItem::default();
    let mut has_type = false;
    let mut has_source = false;
    let mut has_interp = false;
    if !object_is_empty(scan, "evidence_item")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("evidence_item")?;
            expect_colon(scan, "evidence_item")?;
            if key == "type" {
                if has_type {
                    return Err(ValidationError::new("evidence_item.type", "duplicate"));
                }
                let v = scan.parse_string("evidence_item")?;
                check_bounded_text(&v, 1, 64, "evidence_item.type")?;
                out.item_type = v;
                has_type = true;
            } else if key == "source" {
                if has_source {
                    return Err(ValidationError::new("evidence_item.source", "duplicate"));
                }
                let v = scan.parse_string("evidence_item")?;
                check_bounded_text(&v, 1, 256, "evidence_item.source")?;
                out.source = v;
                has_source = true;
            } else if key == "interpretation" {
                if has_interp {
                    return Err(ValidationError::new(
                        "evidence_item.interpretation",
                        "duplicate",
                    ));
                }
                let v = scan.parse_string("evidence_item")?;
                check_bounded_text(&v, 0, 1024, "evidence_item.interpretation")?;
                out.interpretation = v;
                has_interp = true;
            } else {
                return Err(scan.unknown_field("evidence_item"));
            }
            if !object_next(scan, "evidence_item")? {
                break;
            }
        }
    }
    scan.end_object("evidence_item")?;
    if !has_type || !has_source || !has_interp {
        return Err(ValidationError::new("evidence_item", "missing field"));
    }
    Ok(out)
}

fn parse_device(scan: &mut Scanner) -> Result<DeviceEntry, ValidationError> {
    scan.begin_object("device")?;
    let mut out = DeviceEntry::default();
    let mut has_id = false;
    let mut has_name = false;
    if !object_is_empty(scan, "device")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("device")?;
            expect_colon(scan, "device")?;
            if key == "device_id" {
                if has_id {
                    return Err(ValidationError::new("device.device_id", "duplicate"));
                }
                out.device_id = parse_id_field(scan, "device.device_id")?;
                has_id = true;
            } else if key == "name" {
                if has_name {
                    return Err(ValidationError::new("device.name", "duplicate"));
                }
                let v = scan.parse_string("device")?;
                check_bounded_text(&v, 0, 256, "device.name")?;
                out.name = v;
                has_name = true;
            } else {
                return Err(scan.unknown_field("device"));
            }
            if !object_next(scan, "device")? {
                break;
            }
        }
    }
    scan.end_object("device")?;
    if !has_id || !has_name {
        return Err(ValidationError::new("device", "missing field"));
    }
    Ok(out)
}

fn parse_hooks(scan: &mut Scanner) -> Result<Vec<String>, ValidationError> {
    scan.begin_array("capability.hooks")?;
    let mut out: Vec<String> = Vec::new();
    if !array_is_empty(scan, "capability.hooks")? {
        loop {
            scan.skip_ws();
            let v = scan.parse_string("capability.hooks")?;
            check_bounded_text(&v, 1, 256, "capability.hooks[]")?;
            out.push(v);
            if out.len() > MAX_HOOKS {
                return Err(ValidationError::new("capability.hooks", "too many items"));
            }
            if !array_next(scan, "capability.hooks")? {
                break;
            }
        }
    }
    scan.end_array("capability.hooks")?;
    Ok(out)
}

fn parse_capability(scan: &mut Scanner, what: &str) -> Result<Capability, ValidationError> {
    scan.begin_object(what)?;
    let mut out = Capability::default();
    let mut has_status = false;
    let mut has_reason = false;
    let mut has_hooks = false;
    if !object_is_empty(scan, what)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(what)?;
            expect_colon(scan, what)?;
            if key == "status" {
                if has_status {
                    return Err(ValidationError::new(format!("{what}.status"), "duplicate"));
                }
                let v = scan.parse_string(what)?;
                check_capability_status(&v)?;
                out.status = v;
                has_status = true;
            } else if key == "reason" {
                if has_reason {
                    return Err(ValidationError::new(format!("{what}.reason"), "duplicate"));
                }
                let v = scan.parse_string(what)?;
                let field = format!("{what}.reason");
                check_bounded_text(&v, 1, 512, &field)?;
                out.reason = v;
                has_reason = true;
            } else if key == "hooks" {
                if has_hooks {
                    return Err(ValidationError::new(format!("{what}.hooks"), "duplicate"));
                }
                out.hooks = parse_hooks(scan)?;
                has_hooks = true;
            } else {
                return Err(scan.unknown_field(what));
            }
            if !object_next(scan, what)? {
                break;
            }
        }
    }
    scan.end_object(what)?;
    if !has_status || !has_reason || !has_hooks {
        return Err(ValidationError::new(what.to_string(), "missing field"));
    }
    Ok(out)
}

fn parse_channel(scan: &mut Scanner, what: &str) -> Result<Channel, ValidationError> {
    scan.begin_object(what)?;
    let mut out = Channel::default();
    let mut has_status = false;
    let mut has_loss = false;
    let mut has_scope = false;
    let mut has_reason = false;
    let mut has_refs = false;
    if !object_is_empty(scan, what)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(what)?;
            expect_colon(scan, what)?;
            if key == "status" {
                if has_status {
                    return Err(ValidationError::new(format!("{what}.status"), "duplicate"));
                }
                let v = scan.parse_string(what)?;
                check_channel_status(&v)?;
                out.status = v;
                has_status = true;
            } else if key == "loss_count" {
                if has_loss {
                    return Err(ValidationError::new(
                        format!("{what}.loss_count"),
                        "duplicate",
                    ));
                }
                scan.skip_ws();
                if scan.peek(what)? == b'n' {
                    scan.parse_null(what)?;
                } else {
                    let field = format!("{what}.loss_count");
                    out.loss_count = parse_u64_field(scan, &field)?;
                    out.has_loss_count = true;
                }
                has_loss = true;
            } else if key == "scope" {
                if has_scope {
                    return Err(ValidationError::new(format!("{what}.scope"), "duplicate"));
                }
                let v = scan.parse_string(what)?;
                let field = format!("{what}.scope");
                check_bounded_text(&v, 1, 256, &field)?;
                out.scope = v;
                has_scope = true;
            } else if key == "reason" {
                if has_reason {
                    return Err(ValidationError::new(format!("{what}.reason"), "duplicate"));
                }
                let v = scan.parse_string(what)?;
                let field = format!("{what}.reason");
                check_bounded_text(&v, 1, 512, &field)?;
                out.reason = v;
                has_reason = true;
            } else if key == "evidence_refs" {
                if has_refs {
                    return Err(ValidationError::new(
                        format!("{what}.evidence_refs"),
                        "duplicate",
                    ));
                }
                let refs_what = format!("{what}.evidence_refs");
                scan.begin_array(&refs_what)?;
                if !array_is_empty(scan, &refs_what)? {
                    loop {
                        scan.skip_ws();
                        let v = scan.parse_string(&refs_what)?;
                        let item = format!("{what}.evidence_refs[]");
                        check_bounded_text(&v, 1, 256, &item)?;
                        out.evidence_refs.push(v);
                        if out.evidence_refs.len() > MAX_EVIDENCE_REFS {
                            return Err(ValidationError::new(
                                format!("{what}.evidence_refs"),
                                "too many items",
                            ));
                        }
                        if !array_next(scan, &refs_what)? {
                            break;
                        }
                    }
                }
                scan.end_array(&refs_what)?;
                has_refs = true;
            } else {
                return Err(scan.unknown_field(what));
            }
            if !object_next(scan, what)? {
                break;
            }
        }
    }
    scan.end_object(what)?;
    if !has_status || !has_loss || !has_scope || !has_reason || !has_refs {
        return Err(ValidationError::new(what.to_string(), "missing field"));
    }
    Ok(out)
}

fn parse_relations(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("quality.correlation.relations")?;
    let mut seen: Vec<String> = Vec::new();
    if !object_is_empty(scan, "quality.correlation.relations")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("quality.correlation.relations")?;
            expect_colon(scan, "quality.correlation.relations")?;
            if seen.contains(&key) {
                return Err(ValidationError::new(
                    "quality.correlation.relations",
                    "duplicate member",
                ));
            }
            seen.push(key.clone());
            if key == CORR_RELATION_MAPPING {
                out.q_corr_mapping =
                    parse_channel(scan, "quality.correlation.relations.mapping_release")?;
            } else if key == CORR_RELATION_COPY {
                out.q_corr_copy =
                    parse_channel(scan, "quality.correlation.relations.copy_attribution")?;
            } else if key == CORR_RELATION_SYNC {
                out.q_corr_sync =
                    parse_channel(scan, "quality.correlation.relations.sync_attribution")?;
            } else {
                return Err(scan.unknown_field("quality.correlation.relations"));
            }
            if !object_next(scan, "quality.correlation.relations")? {
                break;
            }
        }
    }
    scan.end_object("quality.correlation.relations")?;
    if seen.len() != 3 {
        return Err(ValidationError::new(
            "quality.correlation.relations",
            "missing field",
        ));
    }
    Ok(())
}

fn parse_correlation_channel(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("quality.correlation")?;
    let mut channel = Channel::default();
    let mut has_status = false;
    let mut has_loss = false;
    let mut has_scope = false;
    let mut has_reason = false;
    let mut has_refs = false;
    let mut has_relations = false;
    if !object_is_empty(scan, "quality.correlation")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("quality.correlation")?;
            expect_colon(scan, "quality.correlation")?;
            if key == "status" {
                if has_status {
                    return Err(ValidationError::new(
                        "quality.correlation.status",
                        "duplicate",
                    ));
                }
                let v = scan.parse_string("quality.correlation")?;
                check_channel_status(&v)?;
                channel.status = v;
                has_status = true;
            } else if key == "loss_count" {
                if has_loss {
                    return Err(ValidationError::new(
                        "quality.correlation.loss_count",
                        "duplicate",
                    ));
                }
                scan.skip_ws();
                if scan.peek("quality.correlation")? == b'n' {
                    scan.parse_null("quality.correlation")?;
                } else {
                    channel.loss_count = parse_u64_field(scan, "quality.correlation.loss_count")?;
                    channel.has_loss_count = true;
                }
                has_loss = true;
            } else if key == "scope" {
                if has_scope {
                    return Err(ValidationError::new(
                        "quality.correlation.scope",
                        "duplicate",
                    ));
                }
                let v = scan.parse_string("quality.correlation")?;
                check_bounded_text(&v, 1, 256, "quality.correlation.scope")?;
                channel.scope = v;
                has_scope = true;
            } else if key == "reason" {
                if has_reason {
                    return Err(ValidationError::new(
                        "quality.correlation.reason",
                        "duplicate",
                    ));
                }
                let v = scan.parse_string("quality.correlation")?;
                check_bounded_text(&v, 1, 512, "quality.correlation.reason")?;
                channel.reason = v;
                has_reason = true;
            } else if key == "evidence_refs" {
                if has_refs {
                    return Err(ValidationError::new(
                        "quality.correlation.evidence_refs",
                        "duplicate",
                    ));
                }
                scan.begin_array("quality.correlation.evidence_refs")?;
                if !array_is_empty(scan, "quality.correlation.evidence_refs")? {
                    loop {
                        scan.skip_ws();
                        let v = scan.parse_string("quality.correlation.evidence_refs")?;
                        check_bounded_text(&v, 1, 256, "quality.correlation.evidence_refs[]")?;
                        channel.evidence_refs.push(v);
                        if channel.evidence_refs.len() > MAX_EVIDENCE_REFS {
                            return Err(ValidationError::new(
                                "quality.correlation.evidence_refs",
                                "too many items",
                            ));
                        }
                        if !array_next(scan, "quality.correlation.evidence_refs")? {
                            break;
                        }
                    }
                }
                scan.end_array("quality.correlation.evidence_refs")?;
                has_refs = true;
            } else if key == "relations" {
                if has_relations {
                    return Err(ValidationError::new(
                        "quality.correlation.relations",
                        "duplicate",
                    ));
                }
                parse_relations(scan, out)?;
                has_relations = true;
            } else {
                return Err(scan.unknown_field("quality.correlation"));
            }
            if !object_next(scan, "quality.correlation")? {
                break;
            }
        }
    }
    scan.end_object("quality.correlation")?;
    if !has_status || !has_loss || !has_scope || !has_reason || !has_refs {
        return Err(ValidationError::new("quality.correlation", "missing field"));
    }
    out.q_correlation = channel;
    Ok(())
}

fn parse_environment(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("environment")?;
    let mut has_mode = false;
    let mut has_detection = false;
    let mut has_evidence = false;
    if !object_is_empty(scan, "environment")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("environment")?;
            expect_colon(scan, "environment")?;
            if key == "mode" {
                if has_mode {
                    return Err(ValidationError::new("environment.mode", "duplicate"));
                }
                let v = scan.parse_string("environment")?;
                check_env_mode(&v)?;
                out.env_mode = v;
                has_mode = true;
            } else if key == "detection" {
                if has_detection {
                    return Err(ValidationError::new("environment.detection", "duplicate"));
                }
                let v = scan.parse_string("environment")?;
                check_detection(&v)?;
                out.env_detection = v;
                has_detection = true;
            } else if key == "evidence" {
                if has_evidence {
                    return Err(ValidationError::new("environment.evidence", "duplicate"));
                }
                scan.begin_array("environment.evidence")?;
                if !array_is_empty(scan, "environment.evidence")? {
                    loop {
                        scan.skip_ws();
                        out.evidence.push(parse_evidence_item(scan)?);
                        if out.evidence.len() > MAX_EVIDENCE_ITEMS {
                            return Err(ValidationError::new(
                                "environment.evidence",
                                "too many items",
                            ));
                        }
                        if !array_next(scan, "environment.evidence")? {
                            break;
                        }
                    }
                }
                scan.end_array("environment.evidence")?;
                has_evidence = true;
            } else {
                return Err(scan.unknown_field("environment"));
            }
            if !object_next(scan, "environment")? {
                break;
            }
        }
    }
    scan.end_object("environment")?;
    if !has_mode || !has_detection || !has_evidence {
        return Err(ValidationError::new("environment", "missing field"));
    }
    Ok(())
}

fn parse_window(scan: &mut Scanner) -> Result<Capture, ValidationError> {
    scan.begin_object("window")?;
    let mut out = Capture::default();
    let mut has_start = false;
    let mut has_end = false;
    let mut has_baseline = false;
    if !object_is_empty(scan, "window")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("window")?;
            expect_colon(scan, "window")?;
            if key == "start_ns" {
                if has_start {
                    return Err(ValidationError::new("window.start_ns", "duplicate"));
                }
                out.window_start_ns = parse_u64_field(scan, "window.start_ns")?;
                has_start = true;
            } else if key == "end_ns" {
                if has_end {
                    return Err(ValidationError::new("window.end_ns", "duplicate"));
                }
                out.window_end_ns = parse_u64_field(scan, "window.end_ns")?;
                has_end = true;
            } else if key == "baseline_start_ns" {
                if has_baseline {
                    return Err(ValidationError::new(
                        "window.baseline_start_ns",
                        "duplicate",
                    ));
                }
                out.baseline_start_ns = parse_u64_field(scan, "window.baseline_start_ns")?;
                out.has_baseline_start_ns = true;
                has_baseline = true;
            } else {
                return Err(scan.unknown_field("window"));
            }
            if !object_next(scan, "window")? {
                break;
            }
        }
    }
    scan.end_object("window")?;
    if !has_start || !has_end {
        return Err(ValidationError::new("window", "missing field"));
    }
    Ok(out)
}

fn parse_filters(scan: &mut Scanner) -> Result<(Option<String>, Option<bool>), ValidationError> {
    scan.begin_object("filters")?;
    let mut out: Option<String> = None;
    let mut matched: Option<bool> = None;
    let mut has_device = false;
    let mut has_matched = false;
    if !object_is_empty(scan, "filters")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("filters")?;
            expect_colon(scan, "filters")?;
            if key == "device" {
                if has_device {
                    return Err(ValidationError::new("filters.device", "duplicate"));
                }
                let v = scan.parse_string("filters")?;
                check_bounded_text(&v, 1, 256, "filters.device")?;
                out = Some(v);
                has_device = true;
            } else if key == "matched" {
                if has_matched {
                    return Err(ValidationError::new("filters.matched", "duplicate"));
                }
                scan.skip_ws();
                matched = Some(scan.parse_bool("filters")?);
                has_matched = true;
            } else {
                return Err(scan.unknown_field("filters"));
            }
            if !object_next(scan, "filters")? {
                break;
            }
        }
    }
    scan.end_object("filters")?;
    if out.is_some() && matched.is_some() {
        return Err(ValidationError::new("filters.matched", "beside device"));
    }
    Ok((out, matched))
}

fn parse_capture(scan: &mut Scanner) -> Result<Capture, ValidationError> {
    scan.begin_object("capture")?;
    let mut out = Capture::default();
    let mut has_window = false;
    let mut has_filters = false;
    let mut has_reason = false;
    if !object_is_empty(scan, "capture")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("capture")?;
            expect_colon(scan, "capture")?;
            if key == "window" {
                if has_window {
                    return Err(ValidationError::new("capture.window", "duplicate"));
                }
                let w = parse_window(scan)?;
                out.window_start_ns = w.window_start_ns;
                out.window_end_ns = w.window_end_ns;
                out.has_baseline_start_ns = w.has_baseline_start_ns;
                out.baseline_start_ns = w.baseline_start_ns;
                has_window = true;
            } else if key == "filters" {
                if has_filters {
                    return Err(ValidationError::new("capture.filters", "duplicate"));
                }
                let (device, matched) = parse_filters(scan)?;
                match (device, matched) {
                    (Some(v), _) => {
                        out.filter_device = v;
                        out.has_filter_device = true;
                        out.filter_matched = true;
                    }
                    (None, Some(m)) => {
                        out.has_filter_device = true;
                        out.filter_matched = m;
                    }
                    (None, None) => {}
                }
                has_filters = true;
            } else if key == "sample" {
                if out.sample.is_some() {
                    return Err(ValidationError::new("capture.sample", "duplicate"));
                }
                out.sample = Some(Sample::parse(scan)?);
            } else if key == "checkpoint_generation" {
                if out.has_checkpoint_generation {
                    return Err(ValidationError::new(
                        "capture.checkpoint_generation",
                        "duplicate",
                    ));
                }
                out.checkpoint_generation = parse_u64_field(scan, "capture.checkpoint_generation")?;
                out.has_checkpoint_generation = true;
            } else if key == "integrity" {
                if out.has_integrity {
                    return Err(ValidationError::new("capture.integrity", "duplicate"));
                }
                out.integrity = parse_integrity(scan)?;
                out.has_integrity = true;
            } else if key == "commitment" {
                if !out.commitment.is_empty() {
                    return Err(ValidationError::new("capture.commitment", "duplicate"));
                }
                let digest = scan.parse_string("capture")?;
                check_digest(&digest, "capture.commitment")?;
                out.commitment = digest;
            } else if key == "end_reason" {
                if has_reason {
                    return Err(ValidationError::new("capture.end_reason", "duplicate"));
                }
                let v = scan.parse_string("capture")?;
                check_end_reason(&v)?;
                out.end_reason = v;
                has_reason = true;
            } else if key == "requested_duration_ns" {
                if out.requested_duration_ns.is_some() {
                    return Err(ValidationError::new(
                        "capture.requested_duration_ns",
                        "duplicate",
                    ));
                }
                out.requested_duration_ns =
                    Some(parse_u64_field(scan, "capture.requested_duration_ns")?);
            } else {
                return Err(scan.unknown_field("capture"));
            }
            if !object_next(scan, "capture")? {
                break;
            }
        }
    }
    scan.end_object("capture")?;
    if !has_window || !has_filters {
        return Err(ValidationError::new("capture", "missing field"));
    }
    if !has_reason {
        return Err(ValidationError::new("capture.end_reason", KEY_MISSING));
    }
    if out.window_start_ns > out.window_end_ns {
        return Err(ValidationError::new("window", "start after end"));
    }
    if out.has_baseline_start_ns && out.baseline_start_ns > out.window_start_ns {
        return Err(ValidationError::new("window", "baseline after start"));
    }
    Ok(out)
}

fn parse_exposure_quality_channel(
    scan: &mut Scanner,
    what: &str,
) -> Result<ChannelQuality, ValidationError> {
    scan.begin_object(what)?;
    let mut status = String::new();
    let mut loss: Option<u64> = None;
    let mut has_status = false;
    let mut has_loss = false;
    if !object_is_empty(scan, what)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(what)?;
            expect_colon(scan, what)?;
            if key == "status" {
                if has_status {
                    return Err(ValidationError::new(what, "duplicate"));
                }
                scan.skip_ws();
                status = scan.parse_string(what)?;
                has_status = true;
            } else if key == "loss_count" {
                if has_loss {
                    return Err(ValidationError::new(what, "duplicate"));
                }
                let parsed = parse_nullable_u64(scan, what)?;
                if parsed.has {
                    loss = Some(parsed.value);
                }
                has_loss = true;
            } else {
                return Err(scan.unknown_field(what));
            }
            if !object_next(scan, what)? {
                break;
            }
        }
    }
    scan.end_object(what)?;
    if !has_status || !has_loss {
        return Err(ValidationError::new(what, "missing field"));
    }
    Ok(ChannelQuality { status, loss })
}

fn parse_exposure_quality(scan: &mut Scanner, what: &str) -> Result<Quality, ValidationError> {
    scan.begin_object(what)?;
    let mut detail = None;
    let mut aggregate = None;
    let mut identity = None;
    let mut baseline = None;
    let mut terminal = None;
    if !object_is_empty(scan, what)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(what)?;
            expect_colon(scan, what)?;
            let slot = match key.as_str() {
                "detail" => &mut detail,
                "aggregate" => &mut aggregate,
                "identity" => &mut identity,
                "baseline" => &mut baseline,
                "terminal" => &mut terminal,
                _ => return Err(scan.unknown_field(what)),
            };
            if slot.is_some() {
                return Err(ValidationError::new(what, "duplicate"));
            }
            *slot = Some(parse_exposure_quality_channel(scan, what)?);
            if !object_next(scan, what)? {
                break;
            }
        }
    }
    scan.end_object(what)?;
    match (detail, aggregate, identity, baseline, terminal) {
        (Some(detail), Some(aggregate), Some(identity), Some(baseline), Some(terminal)) => {
            Ok([detail, aggregate, identity, baseline, terminal])
        }
        _ => Err(ValidationError::new(what, "missing field")),
    }
}

fn parse_coverage_source(scan: &mut Scanner) -> Result<CoverageSource, ValidationError> {
    const WHAT: &str = "exposure.sources";
    scan.begin_object(WHAT)?;
    let mut out = CoverageSource {
        source_id: String::new(),
        platform_cell: String::new(),
        status: String::new(),
        reason: String::new(),
        window_start_ns: 0,
        window_end_ns: 0,
        quality: [
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
        ],
    };
    let mut seen = [false; 6];
    if !object_is_empty(scan, WHAT)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(WHAT)?;
            expect_colon(scan, WHAT)?;
            let slot = match key.as_str() {
                "source_id" => 0,
                "platform_cell" => 1,
                "status" => 2,
                "reason" => 3,
                "window" => 4,
                "quality" => 5,
                _ => return Err(scan.unknown_field(WHAT)),
            };
            if seen[slot] {
                return Err(ValidationError::new(WHAT, "duplicate"));
            }
            seen[slot] = true;
            match slot {
                0 => {
                    scan.skip_ws();
                    out.source_id = scan.parse_string(WHAT)?;
                }
                1 => {
                    scan.skip_ws();
                    out.platform_cell = scan.parse_string(WHAT)?;
                }
                2 => {
                    scan.skip_ws();
                    out.status = scan.parse_string(WHAT)?;
                }
                3 => {
                    scan.skip_ws();
                    out.reason = scan.parse_string(WHAT)?;
                }
                4 => {
                    scan.begin_object(WHAT)?;
                    let mut has_start = false;
                    let mut has_end = false;
                    if !object_is_empty(scan, WHAT)? {
                        loop {
                            scan.skip_ws();
                            let key = scan.parse_string(WHAT)?;
                            expect_colon(scan, WHAT)?;
                            if key == "start_ns" {
                                if has_start {
                                    return Err(ValidationError::new(WHAT, "duplicate"));
                                }
                                out.window_start_ns = parse_u64_field(scan, WHAT)?;
                                has_start = true;
                            } else if key == "end_ns" {
                                if has_end {
                                    return Err(ValidationError::new(WHAT, "duplicate"));
                                }
                                out.window_end_ns = parse_u64_field(scan, WHAT)?;
                                has_end = true;
                            } else {
                                return Err(scan.unknown_field(WHAT));
                            }
                            if !object_next(scan, WHAT)? {
                                break;
                            }
                        }
                    }
                    scan.end_object(WHAT)?;
                    if !has_start || !has_end {
                        return Err(ValidationError::new(WHAT, "missing field"));
                    }
                }
                _ => out.quality = parse_exposure_quality(scan, WHAT)?,
            }
            if !object_next(scan, WHAT)? {
                break;
            }
        }
    }
    scan.end_object(WHAT)?;
    if seen.contains(&false) {
        return Err(ValidationError::new(WHAT, "missing field"));
    }
    out.validate()
        .map_err(|err| ValidationError::new(format!("{WHAT}.{}", err.what), err.message))?;
    Ok(out)
}

fn parse_uncertainty(scan: &mut Scanner, what: &str) -> Result<Uncertainty, ValidationError> {
    scan.begin_object(what)?;
    let mut out = Uncertainty {
        loss_unknown: false,
        events_missed: false,
    };
    let mut seen = [false; 2];
    if !object_is_empty(scan, what)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(what)?;
            expect_colon(scan, what)?;
            let slot = match key.as_str() {
                "loss_unknown" => 0,
                "events_missed" => 1,
                _ => return Err(scan.unknown_field(what)),
            };
            if seen[slot] {
                return Err(ValidationError::new(what, "duplicate"));
            }
            seen[slot] = true;
            scan.skip_ws();
            let value = scan.parse_bool(what)?;
            match slot {
                0 => out.loss_unknown = value,
                _ => out.events_missed = value,
            }
            if !object_next(scan, what)? {
                break;
            }
        }
    }
    scan.end_object(what)?;
    if seen.iter().any(|seen| !seen) {
        return Err(ValidationError::new(what, "missing field"));
    }
    Ok(out)
}

fn parse_exposure_object(scan: &mut Scanner) -> Result<ExposureObject, ValidationError> {
    const WHAT: &str = "exposure.objects";
    scan.begin_object(WHAT)?;
    let mut out = ExposureObject {
        object_token: String::new(),
        generation: 0,
        object_class: String::new(),
        source_id: String::new(),
        lifecycle_status: String::new(),
        state: String::new(),
        state_evidence: Vec::new(),
        uncertainty: Uncertainty {
            loss_unknown: false,
            events_missed: false,
        },
    };
    let mut seen = [false; 8];
    if !object_is_empty(scan, WHAT)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(WHAT)?;
            expect_colon(scan, WHAT)?;
            match key.as_str() {
                "object_token" => {
                    if seen[0] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    out.object_token = parse_id_field(scan, WHAT)?;
                    seen[0] = true;
                }
                "generation" => {
                    if seen[1] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    out.generation = parse_u64_field(scan, WHAT)?;
                    seen[1] = true;
                }
                "object_class" => {
                    if seen[2] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    scan.skip_ws();
                    out.object_class = scan.parse_string(WHAT)?;
                    seen[2] = true;
                }
                "source_id" => {
                    if seen[3] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    scan.skip_ws();
                    out.source_id = scan.parse_string(WHAT)?;
                    seen[3] = true;
                }
                "lifecycle_status" => {
                    if seen[4] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    scan.skip_ws();
                    out.lifecycle_status = scan.parse_string(WHAT)?;
                    seen[4] = true;
                }
                "state" => {
                    if seen[5] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    out.state = parse_id_field(scan, WHAT)?;
                    seen[5] = true;
                }
                "state_evidence" => {
                    if seen[6] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    scan.begin_array(WHAT)?;
                    if !array_is_empty(scan, WHAT)? {
                        loop {
                            scan.skip_ws();
                            out.state_evidence.push(parse_id_field(scan, WHAT)?);
                            if out.state_evidence.len() > MAX_OBJECT_STATE_EVIDENCE {
                                return Err(ValidationError::new(WHAT, "too many items"));
                            }
                            if !array_next(scan, WHAT)? {
                                break;
                            }
                        }
                    }
                    scan.end_array(WHAT)?;
                    seen[6] = true;
                }
                "uncertainty" => {
                    if seen[7] {
                        return Err(ValidationError::new(WHAT, "duplicate"));
                    }
                    out.uncertainty = parse_uncertainty(scan, WHAT)?;
                    seen[7] = true;
                }
                _ => return Err(scan.unknown_field(WHAT)),
            }
            if !object_next(scan, WHAT)? {
                break;
            }
        }
    }
    scan.end_object(WHAT)?;
    if seen.iter().any(|seen| !seen) {
        return Err(ValidationError::new(WHAT, "missing field"));
    }
    out.validate()
        .map_err(|err| ValidationError::new(format!("{WHAT}.{}", err.what), err.message))?;
    Ok(out)
}

fn parse_baseline_sample(scan: &mut Scanner) -> Result<BaselineSample, ValidationError> {
    const WHAT: &str = "exposure.samples";
    scan.begin_object(WHAT)?;
    let mut out = BaselineSample {
        sample_id: String::new(),
        source_id: String::new(),
        start_ns: 0,
        end_ns: 0,
        counts: Vec::new(),
        units: String::new(),
        visited: 0,
        returned: 0,
        bounded: false,
        quality: [
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
            ChannelQuality {
                status: String::new(),
                loss: None,
            },
        ],
    };
    let mut seen = [false; 10];
    if !object_is_empty(scan, WHAT)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(WHAT)?;
            expect_colon(scan, WHAT)?;
            let slot = match key.as_str() {
                "sample_id" => 0,
                "source_id" => 1,
                "start_ns" => 2,
                "end_ns" => 3,
                "counts" => 4,
                "units" => 5,
                "visited" => 6,
                "returned" => 7,
                "bounded" => 8,
                "quality" => 9,
                _ => return Err(scan.unknown_field(WHAT)),
            };
            if seen[slot] {
                return Err(ValidationError::new(WHAT, "duplicate"));
            }
            seen[slot] = true;
            match slot {
                0 => out.sample_id = parse_id_field(scan, WHAT)?,
                1 => {
                    scan.skip_ws();
                    out.source_id = scan.parse_string(WHAT)?;
                }
                2 => out.start_ns = parse_u64_field(scan, WHAT)?,
                3 => out.end_ns = parse_u64_field(scan, WHAT)?,
                4 => {
                    scan.begin_object(WHAT)?;
                    if !object_is_empty(scan, WHAT)? {
                        loop {
                            scan.skip_ws();
                            let name = scan.parse_string(WHAT)?;
                            check_opaque_id(&name)
                                .map_err(|inner| ValidationError::wrap(WHAT, &inner))?;
                            expect_colon(scan, WHAT)?;
                            let value = parse_u64_field(scan, WHAT)?;
                            out.counts.push((name, value));
                            if out.counts.len() > MAX_SAMPLE_COUNTS {
                                return Err(ValidationError::new(WHAT, "too many items"));
                            }
                            if !object_next(scan, WHAT)? {
                                break;
                            }
                        }
                    }
                    scan.end_object(WHAT)?;
                }
                5 => {
                    scan.skip_ws();
                    out.units = scan.parse_string(WHAT)?;
                }
                6 => out.visited = parse_u64_field(scan, WHAT)?,
                7 => out.returned = parse_u64_field(scan, WHAT)?,
                8 => {
                    scan.skip_ws();
                    out.bounded = scan.parse_bool(WHAT)?;
                }
                _ => out.quality = parse_exposure_quality(scan, WHAT)?,
            }
            if !object_next(scan, WHAT)? {
                break;
            }
        }
    }
    scan.end_object(WHAT)?;
    if seen.iter().any(|seen| !seen) {
        return Err(ValidationError::new(WHAT, "missing field"));
    }
    out.validate()
        .map_err(|err| ValidationError::new(format!("{WHAT}.{}", err.what), err.message))?;
    Ok(out)
}

fn parse_exposure(scan: &mut Scanner) -> Result<SessionExposure, ValidationError> {
    const WHAT: &str = "exposure";
    scan.begin_object(WHAT)?;
    let mut out = SessionExposure::default();
    let mut has_sources = false;
    let mut has_objects = false;
    let mut has_samples = false;
    if !object_is_empty(scan, WHAT)? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string(WHAT)?;
            expect_colon(scan, WHAT)?;
            if key == "sources" {
                if has_sources {
                    return Err(ValidationError::new(WHAT, "duplicate"));
                }
                scan.begin_array(WHAT)?;
                if !array_is_empty(scan, WHAT)? {
                    loop {
                        scan.skip_ws();
                        out.sources.push(parse_coverage_source(scan)?);
                        if out.sources.len() > MAX_EXPOSURE_SOURCES {
                            return Err(ValidationError::new(WHAT, "too many items"));
                        }
                        if !array_next(scan, WHAT)? {
                            break;
                        }
                    }
                }
                scan.end_array(WHAT)?;
                has_sources = true;
            } else if key == "objects" {
                if has_objects {
                    return Err(ValidationError::new(WHAT, "duplicate"));
                }
                scan.begin_array(WHAT)?;
                if !array_is_empty(scan, WHAT)? {
                    loop {
                        scan.skip_ws();
                        out.objects.push(parse_exposure_object(scan)?);
                        if out.objects.len() > MAX_EXPOSURE_OBJECTS {
                            return Err(ValidationError::new(WHAT, "too many items"));
                        }
                        if !array_next(scan, WHAT)? {
                            break;
                        }
                    }
                }
                scan.end_array(WHAT)?;
                has_objects = true;
            } else if key == "baseline_samples" {
                if has_samples {
                    return Err(ValidationError::new(WHAT, "duplicate"));
                }
                scan.begin_array(WHAT)?;
                if !array_is_empty(scan, WHAT)? {
                    loop {
                        scan.skip_ws();
                        out.samples.push(parse_baseline_sample(scan)?);
                        if out.samples.len() > MAX_BASELINE_SAMPLES {
                            return Err(ValidationError::new(WHAT, "too many items"));
                        }
                        if !array_next(scan, WHAT)? {
                            break;
                        }
                    }
                }
                scan.end_array(WHAT)?;
                has_samples = true;
            } else if key == "sharing" {
                if out.sharing.is_some() {
                    return Err(ValidationError::new(WHAT, "duplicate"));
                }
                out.sharing = Some(parse_sharing(scan)?);
            } else if key == "guest_facts" {
                if out.guest_facts.is_some() {
                    return Err(ValidationError::new(WHAT, "duplicate"));
                }
                out.guest_facts = Some(parse_guest_facts(scan)?);
            } else {
                return Err(scan.unknown_field(WHAT));
            }
            if !object_next(scan, WHAT)? {
                break;
            }
        }
    }
    scan.end_object(WHAT)?;
    if !has_sources || !has_objects || !has_samples {
        return Err(ValidationError::new(WHAT, "missing field"));
    }
    let mut seen = HashSet::new();
    let once = out
        .sources
        .iter()
        .all(|row| seen.insert((&row.source_id, row.window_start_ns, row.window_end_ns)));
    if !once {
        return Err(ValidationError::new("exposure.sources", "duplicate"));
    }
    Ok(out)
}

fn parse_device_catalog(scan: &mut Scanner) -> Result<Vec<DeviceEntry>, ValidationError> {
    scan.begin_object("device_catalog")?;
    let mut out: Vec<DeviceEntry> = Vec::new();
    let mut has_devices = false;
    if !object_is_empty(scan, "device_catalog")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("device_catalog")?;
            expect_colon(scan, "device_catalog")?;
            if key == "devices" {
                if has_devices {
                    return Err(ValidationError::new("device_catalog.devices", "duplicate"));
                }
                scan.begin_array("device_catalog.devices")?;
                if !array_is_empty(scan, "device_catalog.devices")? {
                    loop {
                        scan.skip_ws();
                        out.push(parse_device(scan)?);
                        if out.len() > MAX_DEVICES {
                            return Err(ValidationError::new(
                                "device_catalog.devices",
                                "too many items",
                            ));
                        }
                        if !array_next(scan, "device_catalog.devices")? {
                            break;
                        }
                    }
                }
                scan.end_array("device_catalog.devices")?;
                has_devices = true;
            } else {
                return Err(scan.unknown_field("device_catalog"));
            }
            if !object_next(scan, "device_catalog")? {
                break;
            }
        }
    }
    scan.end_object("device_catalog")?;
    if !has_devices {
        return Err(ValidationError::new("device_catalog", "missing field"));
    }
    for i in 0..out.len() {
        for j in 0..i {
            if out[i].device_id == out[j].device_id {
                return Err(ValidationError::new(
                    "device_catalog.devices",
                    "duplicate device_id",
                ));
            }
        }
    }
    Ok(out)
}

fn parse_product(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("product")?;
    let mut has_name = false;
    let mut has_version = false;
    if !object_is_empty(scan, "product")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("product")?;
            expect_colon(scan, "product")?;
            if key == "name" {
                if has_name {
                    return Err(ValidationError::new("product.name", "duplicate"));
                }
                let v = scan.parse_string("product")?;
                if v != PRODUCT_NAME {
                    return Err(ValidationError::new("product.name", "bad const"));
                }
                out.product_name = v;
                has_name = true;
            } else if key == "version" {
                if has_version {
                    return Err(ValidationError::new("product.version", "duplicate"));
                }
                let v = scan.parse_string("product")?;
                check_bounded_text(&v, 1, 64, "product.version")?;
                out.product_version = v;
                if !is_version(&out.product_version) {
                    return Err(ValidationError::new("product.version", "not a version"));
                }
                has_version = true;
            } else {
                return Err(scan.unknown_field("product"));
            }
            if !object_next(scan, "product")? {
                break;
            }
        }
    }
    scan.end_object("product")?;
    if !has_name || !has_version {
        return Err(ValidationError::new("product", "missing field"));
    }
    Ok(())
}

/// The sources of the recording, each once and in the order of the table.
fn parse_recorded_sources(scan: &mut Scanner) -> Result<Vec<RecordedSource>, ValidationError> {
    scan.begin_array("sources")?;
    let mut out: Vec<RecordedSource> = Vec::new();
    let mut left = source_names();
    if !array_is_empty(scan, "sources")? {
        loop {
            scan.begin_object("sources")?;
            let mut name = None;
            let mut requested = None;
            let mut ran = None;
            if !object_is_empty(scan, "sources")? {
                loop {
                    scan.skip_ws();
                    let key = scan.parse_string("sources")?;
                    expect_colon(scan, "sources")?;
                    let again = match key.as_str() {
                        "name" => name.replace(scan.parse_string("sources")?).is_some(),
                        "requested" => {
                            scan.skip_ws();
                            requested.replace(scan.parse_bool("sources")?).is_some()
                        }
                        "ran" => {
                            scan.skip_ws();
                            ran.replace(scan.parse_bool("sources")?).is_some()
                        }
                        _ => return Err(scan.unknown_field("sources")),
                    };
                    if again {
                        return Err(ValidationError::new("sources", "duplicate"));
                    }
                    if !object_next(scan, "sources")? {
                        break;
                    }
                }
            }
            scan.end_object("sources")?;
            let (Some(name), Some(requested), Some(ran)) = (name, requested, ran) else {
                return Err(ValidationError::new("sources", "missing field"));
            };
            if !requested && !ran {
                return Err(ValidationError::new("sources", "neither requested nor ran"));
            }
            if !left.any(|known| known == name) {
                return Err(ValidationError::new(
                    "sources",
                    "unknown name, or not in order",
                ));
            }
            out.push(RecordedSource {
                name,
                requested,
                ran,
            });
            if !array_next(scan, "sources")? {
                break;
            }
        }
    }
    scan.end_array("sources")?;
    Ok(out)
}

fn parse_capabilities(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("capabilities")?;
    let mut seen: Vec<String> = Vec::new();
    if !object_is_empty(scan, "capabilities")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("capabilities")?;
            expect_colon(scan, "capabilities")?;
            if seen.contains(&key) {
                return Err(ValidationError::new("capabilities", "duplicate member"));
            }
            seen.push(key.clone());
            if key == CAP_ATTEMPT_TRACE {
                out.cap_attempt_trace = parse_capability(scan, "capabilities.attempt-trace")?;
            } else if key == CAP_MAPPING_LIFECYCLE {
                out.cap_mapping_lifecycle =
                    parse_capability(scan, "capabilities.mapping-lifecycle")?;
            } else if key == CAP_COPY_ACTUAL {
                out.cap_copy_actual = parse_capability(scan, "capabilities.copy-actual")?;
            } else if key == CAP_SYNC_REQUESTS {
                out.cap_sync_requests =
                    parse_capability(scan, "capabilities.copy-actual.sync-requests")?;
            } else if key == CAP_POOL_STATS {
                out.cap_pool_stats = parse_capability(scan, "capabilities.pool-stats")?;
            } else {
                return Err(scan.unknown_field("capabilities"));
            }
            if !object_next(scan, "capabilities")? {
                break;
            }
        }
    }
    scan.end_object("capabilities")?;
    if seen.len() != 5 {
        return Err(ValidationError::new("capabilities", "missing field"));
    }
    Ok(())
}

fn parse_quality(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("quality")?;
    let mut seen: Vec<String> = Vec::new();
    if !object_is_empty(scan, "quality")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("quality")?;
            expect_colon(scan, "quality")?;
            if seen.contains(&key) {
                return Err(ValidationError::new("quality", "duplicate member"));
            }
            seen.push(key.clone());
            if key == "detail" {
                out.q_detail = parse_channel(scan, "quality.detail")?;
            } else if key == "aggregate" {
                out.q_aggregate = parse_channel(scan, "quality.aggregate")?;
            } else if key == "correlation" {
                parse_correlation_channel(scan, out)?;
            } else if key == "terminal" {
                out.q_terminal = parse_channel(scan, "quality.terminal")?;
            } else {
                return Err(scan.unknown_field("quality"));
            }
            if !object_next(scan, "quality")? {
                break;
            }
        }
    }
    scan.end_object("quality")?;
    if seen.len() != 4 {
        return Err(ValidationError::new("quality", "missing field"));
    }
    Ok(())
}

fn parse_verdict(scan: &mut Scanner, out: &mut Session) -> Result<(), ValidationError> {
    scan.begin_object("verdict")?;
    let mut has_name = false;
    let mut has_bps = false;
    let mut has_delivered = false;
    if !object_is_empty(scan, "verdict")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("verdict")?;
            expect_colon(scan, "verdict")?;
            if key == "name" {
                if has_name {
                    return Err(ValidationError::new("verdict.name", "duplicate"));
                }
                let v = scan.parse_string("verdict")?;
                check_verdict_name(&v)?;
                out.verdict_name = v;
                has_name = true;
            } else if key == "loss_ratio_bps" {
                if has_bps {
                    return Err(ValidationError::new("verdict.loss_ratio_bps", "duplicate"));
                }
                let v = parse_nullable_u64(scan, "verdict.loss_ratio_bps")?;
                if v.has && v.value > 10000 {
                    return Err(ValidationError::new(
                        "verdict.loss_ratio_bps",
                        "out of range",
                    ));
                }
                out.verdict_loss_bps = v.has.then_some(v.value as i64);
                has_bps = true;
            } else if key == "delivered" {
                if has_delivered {
                    return Err(ValidationError::new("verdict.delivered", "duplicate"));
                }
                out.verdict_delivered = parse_u64_field(scan, "verdict.delivered")?;
                has_delivered = true;
            } else {
                return Err(scan.unknown_field("verdict"));
            }
            if !object_next(scan, "verdict")? {
                break;
            }
        }
    }
    scan.end_object("verdict")?;
    if !has_name || !has_bps || !has_delivered {
        return Err(ValidationError::new("verdict", "missing field"));
    }
    out.has_verdict = true;
    Ok(())
}

/// The stop block, and whether it counts checkpoint failures.
fn parse_stop(scan: &mut Scanner) -> Result<(StopState, bool), ValidationError> {
    scan.begin_object("stop")?;
    let mut out = StopState::default();
    let mut has_checkpoint_failures = false;
    let mut has_outcome = false;
    let mut has_reason = false;
    let mut has_budget = false;
    let mut has_elapsed = false;
    let mut has_closed = false;
    let mut has_quiesced = false;
    let mut has_drained = false;
    let mut has_drain_completed = false;
    let mut has_busy = false;
    let mut has_counters = false;
    if !object_is_empty(scan, "stop")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("stop")?;
            expect_colon(scan, "stop")?;
            if key == "outcome" {
                if has_outcome {
                    return Err(ValidationError::new("stop.outcome", "duplicate"));
                }
                let v = scan.parse_string("stop")?;
                check_stop_outcome(&v)?;
                out.outcome = v;
                has_outcome = true;
            } else if key == "reason" {
                if has_reason {
                    return Err(ValidationError::new("stop.reason", "duplicate"));
                }
                let v = scan.parse_string("stop")?;
                check_bounded_text(&v, 0, 512, "stop.reason")?;
                out.reason = v;
                has_reason = true;
            } else if key == "budget_ms" {
                if has_budget {
                    return Err(ValidationError::new("stop.budget_ms", "duplicate"));
                }
                out.budget_ms = parse_u64_field(scan, "stop.budget_ms")?;
                has_budget = true;
            } else if key == "elapsed_ms" {
                if has_elapsed {
                    return Err(ValidationError::new("stop.elapsed_ms", "duplicate"));
                }
                out.elapsed_ms = parse_u64_field(scan, "stop.elapsed_ms")?;
                has_elapsed = true;
            } else if key == "admission_closed" {
                if has_closed {
                    return Err(ValidationError::new("stop.admission_closed", "duplicate"));
                }
                scan.skip_ws();
                out.admission_closed = scan.parse_bool("stop")?;
                has_closed = true;
            } else if key == "quiescence_observed" {
                if has_quiesced {
                    return Err(ValidationError::new(
                        "stop.quiescence_observed",
                        "duplicate",
                    ));
                }
                scan.skip_ws();
                out.quiescence_observed = scan.parse_bool("stop")?;
                has_quiesced = true;
            } else if key == "drained_records" {
                if has_drained {
                    return Err(ValidationError::new("stop.drained_records", "duplicate"));
                }
                out.drained_records = parse_u64_field(scan, "stop.drained_records")?;
                has_drained = true;
            } else if key == "drain_completed" {
                if has_drain_completed {
                    return Err(ValidationError::new("stop.drain_completed", "duplicate"));
                }
                scan.skip_ws();
                out.drain_completed = scan.parse_bool("stop")?;
                has_drain_completed = true;
            } else if key == "busy_at_drain" {
                if has_busy {
                    return Err(ValidationError::new("stop.busy_at_drain", "duplicate"));
                }
                scan.skip_ws();
                out.busy_at_drain = scan.parse_bool("stop")?;
                has_busy = true;
            } else if key == "counters_valid" {
                if has_counters {
                    return Err(ValidationError::new("stop.counters_valid", "duplicate"));
                }
                scan.skip_ws();
                out.counters_valid = scan.parse_bool("stop")?;
                has_counters = true;
            } else if key == "checkpoint_failures" {
                if has_checkpoint_failures {
                    return Err(ValidationError::new(
                        "stop.checkpoint_failures",
                        "duplicate",
                    ));
                }
                out.checkpoint_failures = parse_u64_field(scan, "stop.checkpoint_failures")?;
                has_checkpoint_failures = true;
            } else {
                return Err(scan.unknown_field("stop"));
            }
            if !object_next(scan, "stop")? {
                break;
            }
        }
    }
    scan.end_object("stop")?;
    if !has_outcome
        || !has_reason
        || !has_budget
        || !has_elapsed
        || !has_closed
        || !has_quiesced
        || !has_drained
        || !has_drain_completed
        || !has_busy
        || !has_counters
    {
        return Err(ValidationError::new("stop", "missing field"));
    }
    if out.outcome == "complete" && !out.reason.is_empty() {
        return Err(ValidationError::new(
            "stop.reason",
            "complete carries no reason",
        ));
    }
    if out.outcome == "partial" && out.reason.is_empty() {
        return Err(ValidationError::new(
            "stop.reason",
            "partial needs a reason",
        ));
    }
    Ok((out, has_checkpoint_failures))
}

/// `1.2.3`, with an optional suffix that begins with `-`, `+` or `~`.
fn is_version(text: &str) -> bool {
    let end = text.find(['-', '+', '~']).unwrap_or(text.len());
    let (numbers, suffix) = text.split_at(end);
    let number = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-+~.".contains(&b);
    numbers.split('.').count() == 3 && numbers.split('.').all(number) && suffix.bytes().all(plain)
}

/// The program that a session names, as far as the file reads.
fn maker(data: &[u8]) -> Option<String> {
    let mut scan = Scanner::new(data);
    scan.skip_ws();
    scan.begin_object("session").ok()?;
    while scan.peek("session").ok()? != b'}' {
        scan.skip_ws();
        let key = scan.parse_string("session").ok()?;
        expect_colon(&mut scan, "session").ok()?;
        if key == "product" {
            let mut product = Session::default();
            // The version may stand before a field that is not known.
            let _ = parse_product(&mut scan, &mut product);
            let version = product.product_version;
            // Formats before 0.7 had the name in the version.
            let version = version.strip_prefix("memveil-").unwrap_or(&version);
            return Some(format!("{PRODUCT_NAME}-{version}"));
        }
        scan.skip_value("session").ok()?;
        object_next(&mut scan, "session").ok()?;
    }
    None
}

/// Parse and validate one session.json document.
pub fn parse_session(data: &[u8]) -> Result<Session, ValidationError> {
    parse_known_session(data).map_err(|error| error.made_by(&maker(data).unwrap_or_default()))
}

fn parse_known_session(data: &[u8]) -> Result<Session, ValidationError> {
    let mut scan = Scanner::new(data);
    scan.skip_ws();
    scan.begin_object("session")?;
    let mut out = Session::default();
    let mut has_version = false;
    let mut has_session = false;
    let mut has_boot = false;
    let mut has_synthetic = false;
    let mut has_product = false;
    let mut has_sources = false;
    let mut has_env = false;
    let mut has_capture = false;
    let mut has_catalog = false;
    let mut has_caps = false;
    let mut has_quality = false;
    let mut has_stop = false;
    let mut has_integrity = false;
    let mut has_checkpoint_failures = false;
    let mut has_verdict_key = false;
    if !object_is_empty(&mut scan, "session")? {
        loop {
            scan.skip_ws();
            let key = scan.parse_string("session")?;
            expect_colon(&mut scan, "session")?;
            if key == "schema_version" {
                if has_version {
                    return Err(ValidationError::new("schema_version", "duplicate"));
                }
                let v = scan.parse_string("session")?;
                if v != FORMAT_VERSION {
                    return Err(ValidationError::new("schema_version", OTHER_FORMAT));
                }
                has_version = true;
            } else if key == "session_id" {
                if has_session {
                    return Err(ValidationError::new("session_id", "duplicate"));
                }
                out.session_id = parse_id_field(&mut scan, "session_id")?;
                has_session = true;
            } else if key == "boot_id" {
                if has_boot {
                    return Err(ValidationError::new("boot_id", "duplicate"));
                }
                out.boot_id = parse_id_field(&mut scan, "boot_id")?;
                out.has_boot_id = true;
                has_boot = true;
            } else if key == "synthetic" {
                if has_synthetic {
                    return Err(ValidationError::new("synthetic", "duplicate"));
                }
                scan.skip_ws();
                out.synthetic = scan.parse_bool("session")?;
                has_synthetic = true;
            } else if key == "product" {
                if has_product {
                    return Err(ValidationError::new("product", "duplicate"));
                }
                parse_product(&mut scan, &mut out)?;
                has_product = true;
            } else if key == "recorded_at" {
                if !out.recorded_at.is_empty() {
                    return Err(ValidationError::new("recorded_at", "duplicate"));
                }
                out.recorded_at = scan.parse_string("session")?;
                check_utc(&out.recorded_at, "recorded_at")?;
            } else if key == "sources" {
                if has_sources {
                    return Err(ValidationError::new("sources", "duplicate"));
                }
                out.sources = parse_recorded_sources(&mut scan)?;
                has_sources = true;
            } else if key == "environment" {
                if has_env {
                    return Err(ValidationError::new("environment", "duplicate"));
                }
                parse_environment(&mut scan, &mut out)?;
                has_env = true;
            } else if key == "capture" {
                if has_capture {
                    return Err(ValidationError::new("capture", "duplicate"));
                }
                let c = parse_capture(&mut scan)?;
                out.window_start_ns = c.window_start_ns;
                out.window_end_ns = c.window_end_ns;
                out.has_baseline_start_ns = c.has_baseline_start_ns;
                out.baseline_start_ns = c.baseline_start_ns;
                out.has_filter_device = c.has_filter_device;
                out.filter_device = c.filter_device;
                out.filter_matched = c.filter_matched;
                out.sample = c.sample;
                out.checkpoint_generation = c.checkpoint_generation;
                out.has_checkpoint_generation = c.has_checkpoint_generation;
                has_integrity = c.has_integrity;
                out.integrity = c.integrity;
                out.commitment = c.commitment;
                out.requested_duration_ns = c.requested_duration_ns;
                out.end_reason = c.end_reason;
                has_capture = true;
            } else if key == "device_catalog" {
                if has_catalog {
                    return Err(ValidationError::new("device_catalog", "duplicate"));
                }
                out.devices = parse_device_catalog(&mut scan)?;
                has_catalog = true;
            } else if key == "capabilities" {
                if has_caps {
                    return Err(ValidationError::new("capabilities", "duplicate"));
                }
                parse_capabilities(&mut scan, &mut out)?;
                has_caps = true;
            } else if key == "quality" {
                if has_quality {
                    return Err(ValidationError::new("quality", "duplicate"));
                }
                parse_quality(&mut scan, &mut out)?;
                has_quality = true;
            } else if key == "stop" {
                if has_stop {
                    return Err(ValidationError::new("stop", "duplicate"));
                }
                (out.stop, has_checkpoint_failures) = parse_stop(&mut scan)?;
                has_stop = true;
            } else if key == "verdict" {
                if has_verdict_key {
                    return Err(ValidationError::new("verdict", "duplicate"));
                }
                parse_verdict(&mut scan, &mut out)?;
                has_verdict_key = true;
            } else if key == "workload_boundary" {
                if out.workload_boundary.is_some() {
                    return Err(ValidationError::new("workload_boundary", "duplicate"));
                }
                out.workload_boundary = Some(parse_workload_boundary(&mut scan)?);
            } else if key == "bounce_callers" {
                if out.bounce_callers.is_some() {
                    return Err(ValidationError::new("bounce_callers", "duplicate"));
                }
                out.bounce_callers = Some(BounceCallers::parse(&mut scan)?);
            } else if key == "exposure" {
                if out.has_exposure {
                    return Err(ValidationError::new("exposure", "duplicate"));
                }
                out.exposure = parse_exposure(&mut scan)?;
                out.has_exposure = true;
            } else {
                return Err(scan.unknown_field("session"));
            }
            if !object_next(&mut scan, "session")? {
                break;
            }
        }
    }
    scan.end_object("session")?;
    if !has_version
        || !has_session
        || !has_synthetic
        || !has_product
        || !has_env
        || !has_capture
        || !has_catalog
        || !has_caps
        || !has_quality
        || !has_stop
    {
        return Err(ValidationError::new("session", "missing field"));
    }
    if out.recorded_at.is_empty() {
        return Err(ValidationError::new("recorded_at", KEY_MISSING));
    }
    if !has_sources {
        return Err(ValidationError::new("sources", KEY_MISSING));
    }
    if !has_integrity {
        return Err(ValidationError::new("capture.integrity", "missing"));
    }
    if out.commitment.is_empty() {
        return Err(ValidationError::new(
            "capture.commitment",
            COMMITMENT_MISSING,
        ));
    }
    // A parsed channel always has a status.
    if out.q_corr_mapping.status.is_empty() {
        return Err(ValidationError::new(
            "quality.correlation.relations",
            KEY_MISSING,
        ));
    }
    if !has_checkpoint_failures {
        return Err(ValidationError::new(
            "stop.checkpoint_failures",
            KEY_MISSING,
        ));
    }
    out.agrees()?;
    if let Some(callers) = &out.bounce_callers {
        callers.fits(&out.sources, &out.devices)?;
    }
    if let Some(boundary) = &out.workload_boundary {
        if !out.finalized() {
            return Err(ValidationError::new(
                "workload_boundary",
                "requires a finalized sealed capture",
            ));
        }
        boundary.validate(out.window_start_ns, out.window_end_ns)?;
    }
    if out.integrity.kinds[integrity_kind_index("exposure_fact").unwrap_or(0)] != 0
        && !out.has_exposure
    {
        return Err(ValidationError::new(
            "capture.integrity.kinds",
            "exposure facts require an exposure block",
        ));
    }
    if out.has_checkpoint_generation && (out.finalized() || out.checkpoint_generation == 0) {
        return Err(ValidationError::new(
            "capture.checkpoint_generation",
            "invalid checkpoint",
        ));
    }
    if !out.finalized() && !out.has_checkpoint_generation {
        return Err(ValidationError::new(
            "capture.checkpoint_generation",
            "required for checkpoint",
        ));
    }
    scan.skip_ws();
    if !scan.at_end() {
        return Err(ValidationError::new("session", "trailing data"));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::integrity::EMPTY_SHA256;
    use std::path::PathBuf;

    const EV012: &str = include_str!("../../tests/fixtures/reader/ev012/session.json");
    const SELECTION: &str =
        include_str!("../../tests/fixtures/reader/selection-retained/session.json");
    const COMPAT: &str = include_str!("../../tests/fixtures/reader/compat-major/session.json");
    const SEALED: &str = include_str!("../../tests/fixtures/reader/sealed-complete/session.json");
    const SEALED_EMPTY: &str =
        include_str!("../../tests/fixtures/reader/sealed-empty/session.json");
    const SEALED_PARTIAL: &str =
        include_str!("../../tests/fixtures/reader/sealed-partial/session.json");
    const SPLIT_COPY: &str =
        include_str!("../../tests/fixtures/reader/f2-dangling-split-copy-ok/session.json");
    const COMPLETE_STOP: &str =
        include_str!("../../tests/fixtures/reader/complete-stop/session.json");
    const BADKIND_SESS: &str = include_str!("../../tests/fixtures/reader/badkind/session.json");
    const BADSEQ_SESS: &str = include_str!("../../tests/fixtures/reader/badseq/session.json");
    const PROVENANCE: &str = include_str!("../../tests/fixtures/reader/provenance/session.json");
    const BASELINE_WINDOW: &str =
        include_str!("../../tests/fixtures/reader/baseline-after-window/session.json");
    const EXPOSURE_030: &str =
        include_str!("../../tests/fixtures/reader/exposure-030/session.json");

    fn parse(text: &str) -> Result<Session, ValidationError> {
        parse_session(text.as_bytes())
    }

    /// The refusal of the parser itself, before it names a program.
    fn err_of(text: &str) -> (String, String) {
        let err = parse_known_session(text.as_bytes()).unwrap_err();
        (err.what, err.message)
    }

    #[test]
    fn fixture_exposure_030_values() {
        let s = parse(EXPOSURE_030).unwrap();
        assert!(s.has_exposure);
        assert_eq!(s.exposure.sources.len(), 1);
        let source = &s.exposure.sources[0];
        assert_eq!(source.source_id, "census.sharing");
        assert_eq!(source.capability(), "census");
        assert_eq!(source.status, "available");
        assert_eq!(source.reason, "none");
        assert_eq!(source.window_start_ns, 10);
        assert_eq!(source.window_end_ns, 20);
        assert!(s.exposure.objects.is_empty());
        assert_eq!(s.exposure.samples.len(), 1);
        let sample = &s.exposure.samples[0];
        assert_eq!(sample.sample_id, "sample-1");
        assert_eq!(sample.source_id, "census.sharing");
        assert_eq!(sample.counts, vec![("pool-used-bytes".to_string(), 0)]);
        assert_eq!(sample.units, "bytes");
        assert_eq!(sample.visited, 7);
        assert_eq!(sample.returned, 1);
        assert!(sample.bounded);
    }

    #[test]
    fn facts_need_an_exposure_block() {
        let with_fact = SEALED.replacen("\"exposure_fact\": \"0\"", "\"exposure_fact\": \"1\"", 1);
        let line = "\"line_count\": \"";
        let at = with_fact.find(line).expect("count") + line.len();
        let end = at + with_fact[at..].find('"').expect("closes");
        let more = with_fact[at..end].parse::<u64>().expect("number") + 1;
        let with_fact = format!("{}{more}{}", &with_fact[..at], &with_fact[end..]);
        let last = with_fact.replacen(
            &format!("\"last_seq\": \"{}\"", more - 2),
            &format!("\"last_seq\": \"{}\"", more - 1),
            1,
        );
        assert_eq!(
            err_of(&last),
            (
                "capture.integrity.kinds".to_string(),
                "exposure facts require an exposure block".to_string()
            )
        );
    }

    #[test]
    fn an_exposure_block_is_optional() {
        let cut = EXPOSURE_030
            .rfind(",\n  \"exposure\": {")
            .expect("fixture carries the block last");
        let without = format!("{}\n}}\n", &EXPOSURE_030[..cut]);
        assert!(!parse(&without).expect("parses").has_exposure);
    }

    #[test]
    fn exposure_entries_refuse_cleanly() {
        // Bad enums, unknown keys, and duplicates refuse
        // with the exposure path attached.
        let bad_unit = EXPOSURE_030.replacen("\"units\": \"bytes\"", "\"units\": \"furlongs\"", 1);
        let (what, _) = err_of(&bad_unit);
        assert!(what.starts_with("exposure.samples"), "{what}");
        let bad_key = EXPOSURE_030.replacen("\"sample_id\":", "\"sample_idx\":", 1);
        let (what, message) = err_of(&bad_key);
        assert_eq!(what, "exposure.samples");
        assert!(
            message.contains("unknown") || message.contains("missing"),
            "{message}"
        );
        let dup = EXPOSURE_030.replacen(
            "\"objects\": [],",
            "\"objects\": [],\n  \"objects\": [],",
            1,
        );
        assert_eq!(
            err_of(&dup),
            ("exposure".to_string(), "duplicate".to_string())
        );
    }

    #[test]
    fn fixture_ev012_session_values() {
        let s = parse(EV012).unwrap();
        assert_eq!(s.session_id, "ev012-session");
        assert!(!s.has_boot_id);
        assert!(s.synthetic);
        assert_eq!(s.product_name, "memveil");
        assert_eq!(s.product_version, "0.1.0");
        assert_eq!(s.env_mode, "unknown");
        assert_eq!(s.env_detection, "unverified");
        assert!(s.evidence.is_empty());
        assert_eq!(s.window_start_ns, 1000000000);
        assert_eq!(s.window_end_ns, 4000000000);
        assert!(!s.has_baseline_start_ns);
        assert!(!s.has_filter_device);
        assert!(s.finalized());
        assert!(!s.has_checkpoint_generation);
        assert!(!s.commitment.is_empty());
        assert_eq!(s.end_reason, "duration");
        assert_eq!(s.devices.len(), 1);
        assert_eq!(s.devices[0].device_id, "dev-1");
        assert_eq!(s.devices[0].name, "testdev0");
        assert_eq!(s.cap_attempt_trace.status, "partial");
        assert_eq!(
            s.cap_attempt_trace.reason,
            "Fictional successful state for analyzer tests; this session is synthetic."
        );
        assert_eq!(s.cap_attempt_trace.hooks, ["swiotlb:swiotlb_bounced"]);
        assert_eq!(s.q_detail.status, "complete_for_scope");
        assert!(s.q_detail.has_loss_count);
        assert_eq!(s.q_detail.loss_count, 0);
        assert_eq!(s.q_detail.scope, "3 bounce_attempt events");
        assert!(s.q_detail.evidence_refs.is_empty());
        assert_eq!(s.q_correlation.status, "complete_for_scope");
        assert_eq!(s.q_corr_mapping, s.q_correlation);
        assert_eq!(s.q_corr_copy, s.q_correlation);
        assert_eq!(s.q_corr_sync, s.q_correlation);
        assert_eq!(s.stop.outcome, "complete");
        assert_eq!(s.stop.reason, "");
        assert_eq!(s.stop.budget_ms, 5000);
        assert_eq!(s.stop.elapsed_ms, 120);
        assert!(s.stop.admission_closed);
        assert!(s.stop.quiescence_observed);
        assert_eq!(s.stop.drained_records, 3);
        assert!(s.stop.drain_completed);
        assert!(!s.stop.busy_at_drain);
        assert!(s.stop.counters_valid);
        assert_eq!(s.stop.checkpoint_failures, 0);
        assert!(s.has_verdict);
        assert_eq!(s.verdict_name, "complete");
        assert_eq!(s.verdict_loss_bps, Some(0));
        assert_eq!(s.verdict_delivered, 3);
    }

    #[test]
    fn fixture_selection_retained_is_minimal() {
        let s = parse(SELECTION).unwrap();
        assert_eq!(s.session_id, "selection-retained-session");
        assert_eq!(s.window_start_ns, 1000000000);
        assert_eq!(s.window_end_ns, 2500000000);
        assert_eq!(s.devices.len(), 1);
        assert!(!s.has_verdict);
    }

    #[test]
    fn a_session_says_whether_the_drain_completed() {
        let without = SEALED.replace("\"drain_completed\": true,", "");
        assert_ne!(without, SEALED);
        assert_eq!(
            err_of(&without),
            ("stop".to_string(), "missing field".to_string())
        );
    }

    #[test]
    fn fixture_compat_major_refuses_fast() {
        // The 1.0.0 version refuses at its key, before any missing-field
        // check could fire (this session also lacks a stop block).
        assert_eq!(
            err_of(COMPAT),
            ("schema_version".to_string(), OTHER_FORMAT.to_string())
        );
    }

    #[test]
    fn fixture_sealed_complete_carries_integrity() {
        let s = parse(SEALED).unwrap();
        assert_eq!(s.session_id, "attempts-3-session");
        assert_eq!(s.integrity.events_bytes, 954);
        assert_eq!(s.integrity.line_count, 3);
        assert!(s.integrity.has_seq);
        assert_eq!(s.integrity.first_seq, 0);
        assert_eq!(s.integrity.last_seq, 2);
        assert_eq!(
            s.integrity.events_sha256,
            "b239cfdde210166464c53025ba6073ebf0e584906baa580a00e3d2b4eaa7218f"
        );
        assert_eq!(s.integrity.kinds[0], 3);
        assert!(s.integrity.kinds[1..].iter().all(|k| *k == 0));
        assert!(s.finalized());
        assert!(s.has_verdict);
        assert_eq!(s.verdict_name, "complete");
    }

    #[test]
    fn fixture_sealed_empty_is_the_empty_stream() {
        let s = parse(SEALED_EMPTY).unwrap();
        assert_eq!(s.integrity.events_bytes, 0);
        assert_eq!(s.integrity.line_count, 0);
        assert!(!s.integrity.has_seq);
        assert_eq!(s.integrity.events_sha256, EMPTY_SHA256);
        assert!(s.integrity.kinds.iter().all(|k| *k == 0));
    }

    #[test]
    fn fixture_sealed_partial_matches_complete_bytes() {
        let s = parse(SEALED_PARTIAL).unwrap();
        assert_eq!(s.integrity.events_bytes, 954);
        assert_eq!(s.integrity.line_count, 3);
        assert_eq!(s.stop.outcome, "partial");
        assert_eq!(s.stop.reason, "fixture predates stop evidence");
    }

    #[test]
    fn fixture_f2_012_carries_relations() {
        let s = parse(SPLIT_COPY).unwrap();
        assert_eq!(s.session_id, "lifecycle-dangling-session");
        assert_eq!(s.q_correlation.status, "partial");
        assert!(!s.q_correlation.has_loss_count);
        assert_eq!(s.q_correlation.scope, "correlated lifecycle events");
        assert_eq!(s.q_corr_mapping.status, "complete_for_scope");
        assert!(s.q_corr_mapping.has_loss_count);
        assert_eq!(s.q_corr_mapping.scope, "mapping and release pairing");
        assert_eq!(s.q_corr_copy.status, "partial");
        assert!(!s.q_corr_copy.has_loss_count);
        assert_eq!(s.q_corr_sync.status, "complete_for_scope");
        assert_eq!(s.q_corr_sync.scope, "sync attribution");
    }

    #[test]
    fn fixture_complete_stop_parses() {
        let s = parse(COMPLETE_STOP).unwrap();
        assert!(s.has_verdict);
        assert_eq!(s.verdict_name, "complete");
        assert_eq!(s.stop.outcome, "complete");
    }

    #[test]
    fn fixture_badkind_and_badseq_sessions_parse() {
        assert!(parse(BADKIND_SESS).is_ok());
        assert!(parse(BADSEQ_SESS).is_ok());
    }

    #[test]
    fn fixture_provenance_carries_evidence() {
        let s = parse(PROVENANCE).unwrap();
        assert_eq!(s.evidence.len(), 3);
        assert_eq!(s.evidence[0].item_type, "provenance");
        assert_eq!(s.evidence[0].source, "kernel.release");
        assert_eq!(s.evidence[0].interpretation, "7.0.0-test");
        assert_eq!(s.evidence[1].source, "attempt-trace.object.sha256");
    }

    #[test]
    fn fixture_baseline_after_window_refuses() {
        assert_eq!(
            err_of(BASELINE_WINDOW),
            ("window".to_string(), "baseline after start".to_string())
        );
    }

    #[test]
    fn another_format_names_the_program_that_reads_it() {
        let ours = crate::ENGINE_VERSION;
        let refused = |version: &str, maker: &str| {
            let text = EV012
                .replacen("\"0.7\"", &format!("\"{version}\""), 1)
                .replacen(
                    "\"version\": \"0.1.0\"",
                    &format!("\"version\": \"{maker}\""),
                    1,
                );
            parse(&text).unwrap_err().told()
        };
        let made = |maker: &str, tail: &str| {
            format!("made by {maker}, this is {ours}: read it with that version{tail}")
        };
        for (version, maker, tail) in [
            ("0.1.7", "memveil-0.6.1", ""),
            ("0.3.4", "memveil-0.6.1-dev", ""),
            ("0.7.1", "memveil-0.7.9", " or a newer one"),
            ("0.8", "memveil-0.10.0", " or a newer one"),
        ] {
            assert_eq!(refused(version, maker), made(maker, tail));
        }
        // A program that is not named, or this one.
        for maker in ["other", "memveil-x", "memveil-0.6.1 /etc", ours] {
            let want = format!("not a recording that {ours} can read");
            assert_eq!(refused("0.6", maker), want);
        }
        // The version is found behind the field that stopped the parser.
        let field = |maker: &str| {
            let text = EV012
                .replacen(
                    "\"version\": \"0.1.0\"",
                    &format!("\"version\": \"{maker}\""),
                    1,
                )
                .replacen(
                    "\"session_id\"",
                    "\"colour\": {\"a\": 1}, \"session_id\"",
                    1,
                );
            parse(&text).unwrap_err().told()
        };
        let maker = "memveil-0.7.9";
        let want = format!("unknown field colour: {}", made(maker, " or a newer one"));
        assert_eq!(field(maker), want);
        assert_eq!(
            field(ours),
            "unknown field colour: the file was changed, or MemVeil did not write it"
        );
    }

    #[test]
    fn every_session_needs_its_seal() {
        // Integrity and the commitment sit next to each other.
        let start = SEALED.find("    \"integrity\": {").expect("integrity");
        let commitment = SEALED.find("    \"commitment\": ").expect("commitment");
        let end = commitment + SEALED[commitment..].find('\n').expect("closed");
        let unsealed = format!(
            "{}{}",
            SEALED[..start].trim_end().trim_end_matches(','),
            &SEALED[end..]
        );
        assert_eq!(
            err_of(&unsealed),
            ("capture.integrity".to_string(), "missing".to_string())
        );
    }

    #[test]
    fn every_session_needs_its_relations_and_checkpoint_count() {
        let start = SEALED.find("\"relations\"").unwrap();
        let comma = SEALED[..start].rfind(',').unwrap();
        let end = start + SEALED[start..].find("\"terminal\"").unwrap();
        let close = SEALED[..end].rfind('}').unwrap();
        let object_end = SEALED[..close].rfind('}').unwrap() + 1;
        let without = format!("{}{}", &SEALED[..comma], &SEALED[object_end..]);
        assert_eq!(
            err_of(&without),
            (
                "quality.correlation.relations".to_string(),
                KEY_MISSING.to_string()
            )
        );
        let without = SEALED.replacen("\"checkpoint_failures\": \"0\",", "", 1);
        assert_eq!(
            err_of(&without),
            (
                "stop.checkpoint_failures".to_string(),
                KEY_MISSING.to_string()
            )
        );
    }

    #[test]
    fn window_order_is_checked() {
        let swapped = EV012.replace(
            "\"start_ns\": \"1000000000\"",
            "\"start_ns\": \"4000000001\"",
        );
        assert_eq!(
            err_of(&swapped),
            ("window".to_string(), "start after end".to_string())
        );
        // An empty window is valid.
        let empty = EV012.replace(
            "\"start_ns\": \"1000000000\"",
            "\"start_ns\": \"4000000000\"",
        );
        assert!(parse(&empty).is_ok());
        // Baseline at or below the start is valid; above refuses.
        let at_start = EV012.replace(
            "\"end_ns\": \"4000000000\"",
            "\"end_ns\": \"4000000000\",\n      \"baseline_start_ns\": \"1000000000\"",
        );
        let s = parse(&at_start).unwrap();
        assert!(s.has_baseline_start_ns);
        assert_eq!(s.baseline_start_ns, 1000000000);
        let above = EV012.replace(
            "\"end_ns\": \"4000000000\"",
            "\"end_ns\": \"4000000000\",\n      \"baseline_start_ns\": \"1000000001\"",
        );
        assert_eq!(
            err_of(&above),
            ("window".to_string(), "baseline after start".to_string())
        );
    }

    #[test]
    fn duplicate_device_ids_refuse() {
        let entry = "{\n        \"device_id\": \"dev-1\",\n        \"name\": \"testdev0\"\n      }";
        let doubled = EV012.replace(entry, &format!("{entry},\n      {entry}"));
        assert_eq!(
            err_of(&doubled),
            (
                "device_catalog.devices".to_string(),
                "duplicate device_id".to_string()
            )
        );
    }

    #[test]
    fn stop_reason_matches_outcome() {
        let with_reason = EV012.replace(
            "\"outcome\": \"complete\",\n    \"reason\": \"\"",
            "\"outcome\": \"complete\",\n    \"reason\": \"x\"",
        );
        assert_eq!(
            err_of(&with_reason),
            (
                "stop.reason".to_string(),
                "complete carries no reason".to_string()
            )
        );
        let no_reason = SEALED_PARTIAL.replace(
            "\"reason\": \"fixture predates stop evidence\"",
            "\"reason\": \"\"",
        );
        assert_eq!(
            err_of(&no_reason),
            (
                "stop.reason".to_string(),
                "partial needs a reason".to_string()
            )
        );
    }

    #[test]
    fn checkpoint_rules() {
        // Checkpoint end without a generation refuses ...
        let ckpt = SEALED.replacen(
            "\"end_reason\": \"duration\"",
            "\"end_reason\": \"in_progress\"",
            1,
        );
        assert_eq!(
            err_of(&ckpt),
            (
                "capture.checkpoint_generation".to_string(),
                "required for checkpoint".to_string()
            )
        );
        // ... a generation completes the checkpoint ...
        let ckpt7 = ckpt.replacen(
            "\"end_reason\": \"in_progress\"",
            "\"end_reason\": \"in_progress\",\n    \"checkpoint_generation\": \"7\"",
            1,
        );
        let s = parse(&ckpt7).unwrap();
        assert!(s.has_checkpoint_generation);
        assert_eq!(s.checkpoint_generation, 7);
        // ... but zero or a settled end reason
        // invalidates it.
        let ckpt0 = ckpt.replacen(
            "\"end_reason\": \"in_progress\"",
            "\"end_reason\": \"in_progress\",\n    \"checkpoint_generation\": \"0\"",
            1,
        );
        assert_eq!(
            err_of(&ckpt0),
            (
                "capture.checkpoint_generation".to_string(),
                "invalid checkpoint".to_string()
            )
        );
        let finalized = SEALED.replacen(
            "\"end_reason\": \"duration\"",
            "\"end_reason\": \"duration\",\n    \"checkpoint_generation\": \"7\"",
            1,
        );
        assert_eq!(
            err_of(&finalized),
            (
                "capture.checkpoint_generation".to_string(),
                "invalid checkpoint".to_string()
            )
        );
        let sealed_fail = SEALED.replace(
            "\"checkpoint_failures\": \"0\"",
            "\"checkpoint_failures\": \"2\"",
        );
        let s = parse(&sealed_fail).unwrap();
        assert_eq!(s.stop.checkpoint_failures, 2);
    }

    #[test]
    fn capability_membership_is_exact() {
        let unknown = EV012.replace(
            "    \"pool-stats\": {",
            "    \"zzz\": {},\n    \"pool-stats\": {",
        );
        assert_eq!(
            err_of(&unknown),
            ("capabilities".to_string(), "unknown field zzz".to_string())
        );
        let dup = EV012.replace(
            "    \"mapping-lifecycle\": {",
            "    \"attempt-trace\": {\"status\": \"partial\", \"reason\": \"x\", \"hooks\": []},\n    \"mapping-lifecycle\": {",
        );
        assert_eq!(
            err_of(&dup),
            ("capabilities".to_string(), "duplicate member".to_string())
        );
        let dropped = EV012.replace(
            ",\n    \"pool-stats\": {\n      \"status\": \"unavailable\",\n      \"reason\": \"No pool source in this fixture.\",\n      \"hooks\": []\n    }",
            "",
        );
        assert_eq!(
            err_of(&dropped),
            ("capabilities".to_string(), "missing field".to_string())
        );
        let bad_status = EV012.replace(
            "\"status\": \"partial\",\n      \"reason\": \"Fictional",
            "\"status\": \"verified\",\n      \"reason\": \"Fictional",
        );
        assert_eq!(
            err_of(&bad_status),
            ("capability.status".to_string(), "bad enum".to_string())
        );
    }

    #[test]
    fn quality_membership_is_exact() {
        let unknown = EV012.replace(
            "    \"terminal\": {",
            "    \"zzz\": {},\n    \"terminal\": {",
        );
        assert_eq!(
            err_of(&unknown),
            ("quality".to_string(), "unknown field zzz".to_string())
        );
        let dropped = EV012.replace(
            ",\n    \"terminal\": {\n      \"status\": \"complete_for_scope\",\n      \"loss_count\": \"0\",\n      \"scope\": \"authored fixture finalization\",\n      \"reason\": \"Authored fixture: finalized.\",\n      \"evidence_refs\": []\n    }",
            "",
        );
        assert_eq!(
            err_of(&dropped),
            ("quality".to_string(), "missing field".to_string())
        );
    }

    #[test]
    fn relation_membership_is_exact() {
        let unknown = SPLIT_COPY.replace(
            "        \"sync_attribution\": {",
            "        \"zzz\": {},\n        \"sync_attribution\": {",
        );
        assert_eq!(
            err_of(&unknown),
            (
                "quality.correlation.relations".to_string(),
                "unknown field zzz".to_string()
            )
        );
        let dropped = SPLIT_COPY.replace(
            ",\n        \"sync_attribution\": {\n          \"status\": \"complete_for_scope\",\n          \"loss_count\": \"0\",\n          \"scope\": \"sync attribution\",\n          \"reason\": \"Authored fixture: sync proof holds.\",\n          \"evidence_refs\": []\n        }",
            "",
        );
        assert_eq!(
            err_of(&dropped),
            (
                "quality.correlation.relations".to_string(),
                "missing field".to_string()
            )
        );
    }

    #[test]
    fn list_caps_are_exact() {
        let refs: Vec<String> = (0..33).map(|i| format!("\"r{i}\"")).collect();
        let many_refs = EV012.replace(
            "\"scope\": \"3 bounce_attempt events\",\n      \"reason\": \"Authored fixture: no loss.\"",
            &format!(
                "\"scope\": \"3 bounce_attempt events\",\n      \"reason\": \"Authored fixture: no loss.\",\n      \"evidence_refs\": [{}]",
                refs.join(", ")
            ),
        );
        assert_eq!(
            err_of(&many_refs),
            (
                "quality.detail.evidence_refs".to_string(),
                "too many items".to_string()
            )
        );
        let hooks: Vec<String> = (0..33).map(|i| format!("\"h{i}\"")).collect();
        let many_hooks = EV012.replace(
            "\"hooks\": [\n        \"swiotlb:swiotlb_bounced\"\n      ]",
            &format!("\"hooks\": [{}]", hooks.join(", ")),
        );
        assert_eq!(
            err_of(&many_hooks),
            ("capability.hooks".to_string(), "too many items".to_string())
        );
    }

    #[test]
    fn integrity_self_checks_match() {
        assert_eq!(
            err_of(&SEALED.replace("\"bounce_attempt\": \"3\"", "\"bounce_attempt\": \"2\"")),
            (
                "capture.integrity.kinds".to_string(),
                "sum differs from line_count".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace("        \"gap\": \"0\",\n", "")),
            (
                "capture.integrity.kinds".to_string(),
                "missing kind".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace(
                "\"gap\": \"0\",",
                "\"gap\": \"0\",\n        \"gap\": \"0\","
            )),
            (
                "capture.integrity.kinds".to_string(),
                "duplicate kind".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace(
                "\"gap\": \"0\",",
                "\"gap\": \"0\",\n        \"zzz\": \"0\","
            )),
            (
                "capture.integrity.kinds".to_string(),
                "unknown field zzz".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace("\"first_seq\": \"0\"", "\"first_seq\": null")),
            (
                "capture.integrity".to_string(),
                "missing field or mismatched sequence bounds".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace("\"bounce_attempt\": \"3\"", "\"bounce_attempt\": 3")),
            (
                "capture.integrity.kinds".to_string(),
                "expected \"".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace("\"first_seq\": \"0\"", "\"first_seq\": \"1\"")),
            (
                "capture.integrity".to_string(),
                "invalid sequence bounds or byte count".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace("\"last_seq\": \"2\"", "\"last_seq\": \"5\"")),
            (
                "capture.integrity".to_string(),
                "invalid sequence bounds or byte count".to_string()
            )
        );
        assert_eq!(
            err_of(&SEALED.replace("\"events_bytes\": \"954\"", "\"events_bytes\": \"2\"")),
            (
                "capture.integrity".to_string(),
                "invalid sequence bounds or byte count".to_string()
            )
        );
        let upper = SEALED.replace(
            "b239cfdde210166464c53025ba6073ebf0e584906baa580a00e3d2b4eaa7218f",
            "8AE8E11A69F9A51AE5371C6264953D13029D5857D56519B23464C3C46A8438EF",
        );
        assert_eq!(
            err_of(&upper),
            (
                "capture.integrity.events_sha256".to_string(),
                "digest must be lowercase hex".to_string()
            )
        );
        let short = SEALED.replace(
            "b239cfdde210166464c53025ba6073ebf0e584906baa580a00e3d2b4eaa7218f",
            "8ae8e11a",
        );
        assert_eq!(
            err_of(&short),
            (
                "capture.integrity.events_sha256".to_string(),
                "digest length".to_string()
            )
        );
        let with_seq = SEALED_EMPTY
            .replace("\"first_seq\": null", "\"first_seq\": \"0\"")
            .replace("\"last_seq\": null", "\"last_seq\": \"0\"");
        assert_eq!(
            err_of(&with_seq),
            (
                "capture.integrity".to_string(),
                "invalid empty stream".to_string()
            )
        );
    }

    #[test]
    fn verdict_basis_points_cap_at_10000() {
        let over = EV012.replace("\"loss_ratio_bps\": \"0\"", "\"loss_ratio_bps\": \"10001\"");
        assert_eq!(
            err_of(&over),
            (
                "verdict.loss_ratio_bps".to_string(),
                "out of range".to_string()
            )
        );
        let max = EV012.replace("\"loss_ratio_bps\": \"0\"", "\"loss_ratio_bps\": \"10000\"");
        assert_eq!(parse(&max).unwrap().verdict_loss_bps, Some(10000));
        let unknown = EV012.replace("\"loss_ratio_bps\": \"0\"", "\"loss_ratio_bps\": null");
        assert_eq!(parse(&unknown).unwrap().verdict_loss_bps, None);
    }

    #[test]
    fn nullable_presence_matrices_match() {
        // Boot: present, null, bad id.
        let boot = EV012.replace(
            "\"session_id\": \"ev012-session\",",
            "\"session_id\": \"ev012-session\",\n  \"boot_id\": \"b1\",",
        );
        let s = parse(&boot).unwrap();
        assert!(s.has_boot_id);
        assert_eq!(s.boot_id, "b1");
        assert_eq!(
            err_of(&boot.replace("\"boot_id\": \"b1\"", "\"boot_id\": null")),
            ("boot_id".to_string(), "expected \"".to_string())
        );
        assert_eq!(
            err_of(&boot.replace("\"boot_id\": \"b1\"", "\"boot_id\": \"bad id\"")).0,
            "boot_id".to_string()
        );
    }

    #[test]
    fn filters_matched_tracks_selector_outcome() {
        let unmatched = EV012.replace("\"filters\": {}", "\"filters\": {\"matched\": false}");
        let s = parse(&unmatched).unwrap();
        assert!(s.has_filter_device);
        assert!(s.filter_device.is_empty());
        assert!(!s.filter_matched);
        let nameless = EV012.replace("\"filters\": {}", "\"filters\": {\"matched\": true}");
        let s = parse(&nameless).unwrap();
        assert!(s.has_filter_device);
        assert!(s.filter_device.is_empty());
        assert!(s.filter_matched);
        let named = EV012.replace("\"filters\": {}", "\"filters\": {\"device\": \"dev-9\"}");
        let s = parse(&named).unwrap();
        assert!(s.has_filter_device);
        assert_eq!(s.filter_device, "dev-9");
        assert_eq!(
            err_of(&EV012.replace(
                "\"filters\": {}",
                "\"filters\": {\"device\": \"dev-9\", \"matched\": true}"
            )),
            ("filters.matched".to_string(), "beside device".to_string())
        );
        assert_eq!(
            err_of(&EV012.replace(
                "\"filters\": {}",
                "\"filters\": {\"matched\": false, \"matched\": false}"
            ))
            .0,
            "filters.matched".to_string()
        );
    }

    #[test]
    fn a_coverage_row_is_there_once() {
        let mut s = parse(EXPOSURE_030).unwrap();
        let encode = crate::model::encode::encode_session;
        let row = s.exposure.sources[0].clone();
        s.exposure.sources.push(row);
        // Another status does not make it another row.
        s.exposure.sources[1].status = "partial".into();
        assert_eq!(
            err_of(&encode(&s).unwrap()),
            ("exposure.sources".to_string(), "duplicate".to_string())
        );
        s.exposure.sources[1].window_end_ns -= 1;
        assert_eq!(
            parse(&encode(&s).unwrap()).unwrap().exposure.sources.len(),
            2
        );
    }

    #[test]
    fn a_session_agrees_with_itself() {
        let encode = crate::model::encode::encode_session;
        let said = |s: &Session| err_of(&encode(s).unwrap());
        let whole = parse(EV012).unwrap();
        assert_ne!(whole.cap_attempt_trace.status, "unavailable");
        for ran in [false, true] {
            let mut s = whole.clone();
            s.sources.retain(|source| source.name != CAP_ATTEMPT_TRACE);
            s.sources.push(RecordedSource {
                name: CAP_ATTEMPT_TRACE.into(),
                requested: true,
                ran,
            });
            if ran {
                parse(&encode(&s).unwrap()).unwrap();
            } else {
                assert_eq!(said(&s).1, "attempt-trace did not run");
            }
        }
        let whole = parse(EXPOSURE_030).unwrap();
        for (mode, cell, fits) in [
            ("sev-snp", "sev-snp", true),
            ("sev-snp", "hyper-v", true),
            ("sev-snp", "tdx", false),
            ("sev-snp", "none", false),
            ("none", "none", true),
            ("unknown", "none", true),
            ("none", "sev-snp", false),
        ] {
            let mut s = whole.clone();
            s.env_mode = mode.into();
            for row in &mut s.exposure.sources {
                row.platform_cell = cell.into();
            }
            if fits {
                parse(&encode(&s).unwrap()).unwrap();
            } else {
                assert_eq!(said(&s).0, "exposure.sources.platform_cell");
            }
        }
        for mode in ["sev-snp", "sev", "tdx", "none", "unknown"] {
            let mut s = whole.clone();
            s.env_mode = mode.into();
            for row in &mut s.exposure.sources {
                row.platform_cell = "hyper-v".into();
            }
            s.exposure.guest_facts = Some(GuestFacts {
                vmpl: Some(2),
                ..GuestFacts::default()
            });
            if mode == "sev-snp" {
                parse(&encode(&s).unwrap()).unwrap();
            } else {
                assert_eq!(said(&s).0, "exposure.guest_facts", "{mode}");
            }
        }
    }

    #[test]
    fn a_recording_says_when_how_long_why_and_from_what() {
        let mut s = parse(EV012).unwrap();
        s.requested_duration_ns = Some(7_000_000_000);
        s.cap_attempt_trace.status = "unavailable".into();
        s.sources = vec![
            RecordedSource {
                name: "copy-actual".into(),
                requested: false,
                ran: true,
            },
            RecordedSource {
                name: "dma-paths".into(),
                requested: true,
                ran: false,
            },
        ];
        let text = crate::model::encode::encode_session(&s).unwrap();
        assert_eq!(parse(&text).unwrap(), s);

        let (at, asked) = (
            r#","recorded_at":"2026-12-25T04:10:00Z""#,
            r#","requested_duration_ns":"7000000000""#,
        );
        let list = r#","sources":[{"name":"copy-actual","requested":false,"ran":true},{"name":"dma-paths","requested":true,"ran":false}]"#;
        let end = r#","end_reason":"duration""#;
        let without = |part: &str| {
            assert_eq!(text.matches(part).count(), 1, "{part}");
            text.replace(part, "")
        };
        let missing = |what: &str| (what.to_string(), KEY_MISSING.to_string());
        assert_eq!(err_of(&without(at)), missing("recorded_at"));
        assert_eq!(err_of(&without(list)), missing("sources"));
        assert_eq!(err_of(&without(end)), missing("capture.end_reason"));
        let open = parse(&without(asked)).unwrap();
        assert_eq!(open.requested_duration_ns, None);

        for bad in [
            r#"[{"name":"dma-paths","requested":true,"ran":true},{"name":"copy-actual","requested":true,"ran":true}]"#,
            r#"[{"name":"copy-actual","requested":true,"ran":true},{"name":"copy-actual","requested":true,"ran":true}]"#,
            r#"[{"name":"other","requested":true,"ran":true}]"#,
            r#"[{"name":"copy-actual","requested":false,"ran":false}]"#,
            r#"[{"name":"copy-actual","requested":true}]"#,
        ] {
            let bad = text.replace(list, &format!(",\"sources\":{bad}"));
            assert_eq!(err_of(&bad).0, "sources", "{bad}");
        }
        for bad in [
            "2026-12-25 04:10:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-25T24:00:00Z",
            "",
        ] {
            let bad = text.replace("2026-12-25T04:10:00Z", bad);
            assert_eq!(err_of(&bad).0, "recorded_at", "{bad}");
        }
    }

    #[test]
    fn filters_end_reason_and_env_enums_match() {
        let filtered = EV012.replace("\"filters\": {}", "\"filters\": {\"device\": \"dev-9\"}");
        let s = parse(&filtered).unwrap();
        assert!(s.has_filter_device);
        assert_eq!(s.filter_device, "dev-9");
        assert_eq!(
            err_of(&EV012.replace("\"filters\": {}", "\"filters\": {\"device\": \"\"}")),
            ("filters.device".to_string(), "too short".to_string())
        );
        let ended = |word: &str| {
            let text = EV012.replace("\"end_reason\": \"duration\"", word);
            assert_ne!(text, EV012);
            text
        };
        assert!(parse(&ended("\"end_reason\": null")).is_err());
        for word in ["none", "unknown", "checkpoint", END_CUT_OFF, ""] {
            assert_eq!(
                err_of(&ended(&format!("\"end_reason\": \"{word}\""))),
                ("capture.end_reason".to_string(), "bad enum".to_string()),
                "{word}"
            );
        }
        for word in ["size_limit", "signal", "error"] {
            let s = parse(&ended(&format!("\"end_reason\": \"{word}\""))).unwrap();
            assert_eq!(s.end_reason, word);
        }
        assert_eq!(
            err_of(&EV012.replace("\"mode\": \"unknown\"", "\"mode\": \"bogus\"")),
            ("environment.mode".to_string(), "bad enum".to_string())
        );
        assert_eq!(
            err_of(&EV012.replace("\"detection\": \"unverified\"", "\"detection\": \"bogus\"")),
            ("environment.detection".to_string(), "bad enum".to_string())
        );
    }

    #[test]
    fn loss_count_forms_match() {
        // Detail carries "0"; aggregate carries null in this fixture.
        let s = parse(EV012).unwrap();
        assert!(s.q_detail.has_loss_count);
        assert!(!s.q_aggregate.has_loss_count);
        assert_eq!(
            err_of(&EV012.replacen("\"loss_count\": \"0\"", "\"loss_count\": 0", 1)),
            (
                "quality.detail.loss_count".to_string(),
                "expected \"".to_string()
            )
        );
    }

    #[test]
    fn corpus_walk_matches_pinned_verdicts() {
        // Every reader fixture parses, except the pinned per-line and
        // per-session refusals below. Each pin names the reason class.
        use crate::model::event::parse_event;
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reader");
        let rejects: &[(&str, usize, &str, &str)] = &[
            ("adv-bad-seq-int", 0, "event.seq", "number: leading zero"),
            ("adv-bad-utf8", 0, "data", "invalid utf-8 in string"),
            ("adv-depth-64", 0, "event", "expected {"),
            ("adv-depth-65", 0, "event", "expected {"),
            ("adv-nul", 0, "data", "control in string"),
            (
                "adv-unknown-field",
                0,
                "event",
                "unknown field future_field",
            ),
            ("badkind", 0, "kind", "unknown event kind"),
            ("corrupt-tail", 2, "event", "want : in event"),
            ("interior-corrupt", 1, "event", "expected \""),
            ("open-checkpoint", 3, "source", "unexpected end of input"),
            ("size-ok", 0, "event", "expected {"),
            ("size-over", 0, "event", "expected {"),
            (
                "unsanitized-error",
                0,
                "event",
                "unknown field with a name that cannot be shown",
            ),
            // Bare integer failures: one fixture
            // per message class through fact.native_result.
            ("adv-int-bad", 0, "integer", "bad integer"),
            ("adv-int-leading-zero", 0, "integer", "leading zero"),
            ("adv-int-overflow", 0, "integer", "integer overflow"),
        ];
        // Cursor offsets for the bare integer fixtures above.
        let int_offsets: &[(&str, usize, usize)] = &[
            ("adv-int-bad", 0, 19),
            ("adv-int-leading-zero", 0, 19),
            ("adv-int-overflow", 0, 37),
        ];
        let session_rejects: &[(&str, &str, &str)] = &[
            ("compat-major", "schema_version", OTHER_FORMAT),
            ("baseline-after-window", "window", "baseline after start"),
            (
                "unsanitized-session",
                "session",
                "unknown field with a name that cannot be shown",
            ),
        ];
        let mut entries: Vec<PathBuf> = std::fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        assert!(!entries.is_empty());
        for dir in entries {
            let name = dir.file_name().unwrap().to_str().unwrap().to_string();
            // A real recording of 0.2.0, kept to be refused.
            if name == "exposure-030-live-a" {
                continue;
            }
            let session_path = dir.join("session.json");
            if session_path.exists() {
                let bytes = std::fs::read(&session_path).unwrap();
                let verdict = parse_known_session(&bytes);
                match session_rejects.iter().find(|r| r.0 == name) {
                    Some(pin) => {
                        let err = verdict.unwrap_err();
                        assert_eq!(err.what, pin.1, "{name}/session.json what");
                        assert_eq!(err.message, pin.2, "{name}/session.json message");
                    }
                    None => {
                        verdict
                            .unwrap_or_else(|err| panic!("{name}/session.json must parse: {err}"));
                    }
                }
            }
            let events_path = dir.join("events.ndjson");
            if !events_path.exists() {
                continue;
            }
            let bytes = std::fs::read(&events_path).unwrap();
            for (index, line) in bytes
                .split(|b| *b == b'\n')
                .filter(|l| !l.is_empty())
                .enumerate()
            {
                let verdict = parse_event(line);
                match rejects.iter().find(|r| r.0 == name && r.1 == index) {
                    Some(pin) => {
                        let err = verdict.unwrap_err();
                        assert_eq!(err.what, pin.2, "{name}:{index} what");
                        assert_eq!(err.message, pin.3, "{name}:{index} message");
                        if let Some(off) = int_offsets.iter().find(|o| o.0 == name && o.1 == index)
                        {
                            assert_eq!(err.offset, Some(off.2), "{name}:{index} offset");
                        }
                    }
                    None => {
                        verdict.unwrap_or_else(|err| panic!("{name}:{index} must parse: {err}"));
                    }
                }
            }
        }
    }

    #[test]
    fn product_session_keys_and_trailing_match() {
        assert_eq!(
            err_of(&EV012.replace("\"name\": \"memveil\"", "\"name\": \"other\"")),
            ("product.name".to_string(), "bad const".to_string())
        );
        assert_eq!(
            err_of(&EV012.replace("\"version\": \"0.1.0\"", "\"version\": \"\"")),
            ("product.version".to_string(), "too short".to_string())
        );
        assert_eq!(
            err_of(&EV012.replace(
                "\"session_id\": \"ev012-session\",",
                "\"session_id\": \"ev012-session\",\n  \"session_id\": \"dup\","
            )),
            ("session_id".to_string(), "duplicate".to_string())
        );
        assert_eq!(
            err_of(&EV012.replace(
                "\"session_id\": \"ev012-session\",",
                "\"session_id\": \"ev012-session\",\n  \"zzz\": 1,"
            )),
            ("session".to_string(), "unknown field zzz".to_string())
        );
        assert_eq!(
            err_of("{}"),
            ("session".to_string(), "missing field".to_string())
        );
        assert_eq!(
            err_of(&format!("{EV012} x")),
            ("session".to_string(), "trailing data".to_string())
        );
    }
}
