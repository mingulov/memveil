// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared collection service: admission plus the collector run.
//!
//! The record verb, live top, and the qualify smoke share
//! this one narrow boundary: run options with fixed
//! defaults, capability parsing, profile admission
//! ([`decide_record`]), artifact discovery, and
//! [`run_collector_with`], which runs admission plus
//! collection and returns the raw outcome. Pre-run
//! refusals return exit 3 with an unprefixed diagnostic
//! and create no BPF or output resource; each command
//! adds its own verb prefix and renders its own output.
//! Ownership repair of a finalized capture stays shared
//! through [`repair_warning_for`] (pure: it returns the
//! warn-once line, else ""), while writing that line
//! stays with the calling command. Argument parsing and
//! presentation stay in the commands.
//!
//! Objects resolve explicitly or from the linked-in
//! artifacts ("": the statically linked loader needs no
//! bridge file, so an empty bridge is the normal case,
//! not a refusal).

use super::buffers::NativeBuffers;
use super::buffers::{BUFFERS_PROFILE_NOT_ADMITTED, BuffersScope, buffers_gate};
use super::collector::{
    Collector, CollectorConfig, EXIT_INVALID, EXIT_REFUSAL, RunResult, truncate_text,
};
use super::dma::NativeDma;
use super::dma::{DMA_PAGE_PROFILE, DMA_PROFILE_NOT_ADMITTED, DmaScope, dma_preflight};
use super::host::{
    HostDispatch, HostReadiness, HostRuntimeEvidence, NativeHost, admit_host,
    fix_for_host_discovery, gather_host_evidence, host_loader_for_bin, host_preflight,
    select_host_binding,
};
use super::journal_admission::{
    JournalDispatch, JournalReadiness, admit_journal, fix_for_discovery, gather_journal_evidence,
    select_journal_binding,
};
use super::journal_kernel::JournalKernel as NativeJournalKernel;
use super::kernel::AyaKernel;
use super::lifetimes::NativeLifetimes;
use super::lifetimes::{
    LIFETIMES_PEER_TOPOLOGY_NOT_BOUND, LIFETIMES_PROFILE_NOT_ADMITTED, LIFETIMES_RETAINED_SNP_ID,
    LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND, lifetimes_preflight, lifetimes_required_binding,
    lifetimes_runtime_ok,
};
use super::live::WriterSource;
use super::loadcheck::{LoadDiag, LoadRefusal, diagnose_load, parse_load_refusal};
use super::loss_check::{LossCheck, check_live};
use super::reader::DEFAULT_MAX_EVENTS_BYTES as REPLAY_MAX_EVENTS_BYTES;
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_CENSUS, CAP_CONVERSION_JOURNAL, CAP_CONVERSION_OBSERVE, CAP_COPY_ACTUAL,
    CAP_DMA_PATHS, CAP_EXPOSURE_CONTEXT, CAP_HOST_INTERFACES, CAP_MAPPING_INVENTORY,
    CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES, CAP_SHARED_BUFFERS, ORDINARY_CAPABILITIES,
    is_adapter_shipped, is_ordinary_capability, is_planned_capability, split_capability_items,
};
use crate::model::host::{HOST_PROFILE_NOT_ADMITTED, HostSelection};
use crate::model::journal::{JOURNAL_PROFILE_NOT_ADMITTED, JournalSelection, select_journal};
use crate::model::session::{EvidenceItem, GUEST_SOURCE_UNREAD, HYPERVISOR_ISOLATION};
use crate::model::validate::check_opaque_id;
use crate::platform::artifact_files::{join_root, open_bridge_snapshot, restore_capture_ownership};
use crate::platform::btf::{read_btf_copy_fb, read_btf_maps, read_btf_maps_ring};
use crate::platform::clock::{MonoClock, check_timens_live};
use crate::platform::evidence::{
    EnvironmentEvidence, GuestInfo, HypervInfo, KernelInfo, detect_environment,
    guest_conflict_detail, guest_source_unread, platform_cell_for_capability, stated_isolation,
    topology_matches, unknown_cell_reason, unknown_cell_remedy, unknown_guest_hint,
};
use crate::platform::hash::sha256_hex;
use crate::platform::kernelgate::{GateVerdict, kernel_gate, remedy_for};
use crate::platform::narrow::{
    LiveValue, MAX_NARROW_BTF_BYTES, MAX_NARROW_FORMAT_BYTES, MAX_NARROW_IMAGE_BYTES,
    MAX_NARROW_OBJECT_BYTES, MAX_NARROW_RING_BYTES, NarrowLive, OffsetProbe, check_narrow,
    check_narrow_extra, parse_narrow_note, probe_trace_offsets, read_live_bid, read_live_bytes,
    read_live_config, verify_object, verify_object_program,
};
use crate::platform::profiles::{
    BUFFERS_EVENTS_ONLY_PROFILE, Profile, ProfileHook, default_receipts_dir, explicit_profile,
    hook_site_paths_agree, load_profiles, named_profile, select_attempt_hook, select_profile,
    tracing_gap, verify_live_interfaces, verify_live_receipt, verify_qualification_receipt,
};
use crate::platform::reader::{
    host_file_denied, open_evidence_reader, read_evidence, read_host_file, readlink_self,
};
use crate::platform::runtime::{discover_bridge, discover_object, embedded_object, live_uids};
use crate::platform::signal::LiveSignalSource;
use crate::platform::tracefs::{probe_tracefs, tracefs_translate};

/// Default capture duration in seconds.
pub const DEFAULT_DURATION_S: u64 = 60;
/// Default events budget: always replays under the report cap.
pub const DEFAULT_MAX_EVENTS_BYTES: u64 = REPLAY_MAX_EVENTS_BYTES as u64;
/// Minimum record budget in bytes.
pub const MIN_RECORD_BYTES: u64 = 131072;
/// Maximum record budget in bytes.
pub const MAX_RECORD_BYTES: u64 = 4294967296;
/// Profile document read cap in bytes.
pub const MAX_PROFILE_DOC_BYTES: usize = 1048576;
/// Capabilities that attach no hook, so a profile need not declare them.
pub const HOOKLESS_CAPS: [&str; 3] = [CAP_CENSUS, CAP_MAPPING_INVENTORY, CAP_EXPOSURE_CONTEXT];
/// The capabilities one recording of shared memory takes together.
pub const SHARED_CAPS: &str = "census,object-lifetimes,mapping-inventory,exposure-context";
const PROGRAM: &str = "mv_swiotlb_attempt";
// Capability ids and family classifiers import from the model
// contract, the single owner (see `model::exposure`). The
// journal selector (`docs/conversion-journal.md`) stays
// recognized by the parser so admission answers it with the
// frozen admission code (exit 3) instead of as an unknown id
// (exit 2): the record channel behind it admits only on an
// exact rebound-evidence match, refusing before native or
// output creation otherwise.
const RING_LC_MAP: &str = "mv_lifecycle";
const RING_CP_MAP: &str = "mv_copies";

/// Parsed record arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordOptions {
    /// Capture duration in seconds.
    pub duration_s: u64,
    /// Request a bounded post-workload horizon and a one-shot receipt on stdin.
    pub observe_after_ms: Option<u64>,
    /// Events budget in bytes.
    pub max_events_bytes: u64,
    /// Output capture directory.
    pub output: String,
    /// Explicit attempt object path.
    pub object: String,
    /// Explicit bridge path.
    pub bridge: String,
    /// True when --bridge was passed.
    pub has_bridge: bool,
    /// Explicit profile id or path.
    pub profile: String,
    /// True when --profile was passed.
    pub has_profile: bool,
    /// Profiles directory.
    pub profiles_dir: String,
    /// True when --profiles-dir was passed.
    pub has_profiles_dir: bool,
    /// Explicit lifecycle object path.
    pub lc_object: String,
    /// Explicit copy object path.
    pub cp_object: String,
    /// Explicit journal object path.
    pub journal_object: String,
    /// Explicit journal-leg profile id or path (mixed requests).
    pub journal_profile: String,
    /// True when --journal-profile was passed.
    pub has_journal_profile: bool,
    /// True when bounded journal caller processing is requested.
    pub journal_callers: bool,
    /// True when the sev-guest reload exercise runs before the window.
    pub exercise_sev_guest: bool,
    /// Explicit host object path.
    pub host_object: String,
    /// Explicit host-leg profile id or path.
    pub host_profile: String,
    /// True when --host-profile was passed.
    pub has_host_profile: bool,
    /// Requested capabilities list.
    pub capabilities: String,
    /// Device selector.
    pub device: String,
    /// True when --device was passed.
    pub has_device: bool,
    /// Strict exit mode.
    pub strict: bool,
}

impl Default for RecordOptions {
    fn default() -> Self {
        Self {
            duration_s: DEFAULT_DURATION_S,
            observe_after_ms: None,
            max_events_bytes: DEFAULT_MAX_EVENTS_BYTES,
            output: String::new(),
            object: String::new(),
            bridge: String::new(),
            has_bridge: false,
            profile: String::new(),
            has_profile: false,
            profiles_dir: String::new(),
            has_profiles_dir: false,
            lc_object: String::new(),
            cp_object: String::new(),
            journal_object: String::new(),
            journal_profile: String::new(),
            has_journal_profile: false,
            journal_callers: false,
            exercise_sev_guest: false,
            host_object: String::new(),
            host_profile: String::new(),
            has_host_profile: false,
            capabilities: String::new(),
            device: String::new(),
            has_device: false,
            strict: false,
        }
    }
}

/// One admitted extra channel: verified bytes, hash, ring.
///
/// Lifecycle and copy channels admit identically shaped
/// artifacts (verified object bytes, sha256, bound ring
/// size) through the same static checks; the struct
/// keeps that accounting grouped while each channel's
/// programs, ring map, and event semantics stay
/// explicit at its own call site. `present` False
/// carries empty artifacts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExtraChannel {
    /// True when the channel was requested and verified.
    pub present: bool,
    /// Verified object bytes.
    pub elf: Vec<u8>,
    /// Bound ring size.
    pub ring_bytes: i64,
    /// Object sha256.
    pub object_sha: String,
}

/// One admission decision: mode, hook, identity, bytes.
///
/// `ok` False carries an exit-3 `refusal`; otherwise
/// `kind` is validated, local-auto, candidate, or partial, `hook`
/// is the selected tracepoint hook with a verified live
/// layout, and `elf` is the verified object bytes (read
/// once, hashed and handed to the session unchanged).
/// Bound decisions also carry the measured narrow
/// identities (config/src, btf, format, image, image
/// build-id); partial decisions leave them empty so the
/// capture marks each one unavailable. `selected_caps`
/// names the requested capabilities in order; a selected
/// extra channel carries its verified object bytes, hash,
/// and bound ring size in `lc`/`cp`, and never runs
/// partial. `layout_evidence` carries one line per
/// checked 0.1.2 layout item. Admitted decisions carry
/// the probed
/// load-time table offsets (`off_*`, -1 when never
/// probed). Refusals carry a machine `refusal_code`
/// (`profile` for selection refusals), whether the
/// evidence was `refusal_unknown`, and a user `fix`
/// line ("" when none applies).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanDecision {
    /// True when admission succeeded.
    pub ok: bool,
    /// Refusal reason; empty when ok.
    pub refusal: String,
    /// Machine refusal code.
    pub refusal_code: String,
    /// True when the refusal is uncertainty.
    pub refusal_unknown: bool,
    /// User fix line.
    pub fix: String,
    /// validated, local-auto, candidate, or partial.
    pub kind: String,
    /// Admitted profile.
    pub profile: Profile,
    /// Selected tracepoint hook.
    pub hook: ProfileHook,
    /// Human decision reason.
    pub reason: String,
    /// Object sha256.
    pub object_sha: String,
    /// Bound ring size.
    pub ring_bytes: i64,
    /// Probed dev_name offset.
    pub off_loc: i64,
    /// Probed size offset.
    pub off_size: i64,
    /// Probed force offset.
    pub off_force: i64,
    /// Probed dynamic-data floor.
    pub off_fixed_end: i64,
    /// Verified object bytes.
    pub elf: Vec<u8>,
    /// Tracepoint system.
    pub tp_system: String,
    /// Tracepoint event.
    pub tp_event: String,
    /// Measured config identity.
    pub measured_config: LiveValue,
    /// Measured config source.
    pub measured_config_src: String,
    /// Measured BTF identity.
    pub measured_btf: LiveValue,
    /// Measured format identity.
    pub measured_format: LiveValue,
    /// Measured image identity.
    pub measured_image: LiveValue,
    /// Measured image build-id.
    pub measured_image_bid: LiveValue,
    /// Requested capabilities in order.
    pub selected_caps: String,
    /// One line per checked layout item.
    pub layout_evidence: Vec<String>,
    /// Admitted extra channels as (word, channel) pairs in
    /// admission order ("lc", "cp"); later batches append
    /// exposure channels here instead of growing fields.
    pub channels: Vec<(String, ExtraChannel)>,
}

impl ScanDecision {
    /// Admitted extra channel by word, or a default absent
    /// channel when the word was not admitted.
    pub fn channel(&self, name: &str) -> ExtraChannel {
        self.channels
            .iter()
            .find(|(word, _)| word == name)
            .map(|(_, channel)| channel.clone())
            .unwrap_or_default()
    }
}

impl Default for ScanDecision {
    fn default() -> Self {
        Self {
            ok: false,
            refusal: String::new(),
            refusal_code: String::new(),
            refusal_unknown: false,
            fix: String::new(),
            kind: String::new(),
            profile: Profile::default(),
            hook: ProfileHook::default(),
            reason: String::new(),
            object_sha: String::new(),
            ring_bytes: 0,
            off_loc: -1,
            off_size: -1,
            off_force: -1,
            off_fixed_end: -1,
            elf: Vec::new(),
            tp_system: String::new(),
            tp_event: String::new(),
            measured_config: LiveValue {
                state: String::new(),
                value: String::new(),
                detail: String::new(),
            },
            measured_config_src: String::new(),
            measured_btf: LiveValue {
                state: String::new(),
                value: String::new(),
                detail: String::new(),
            },
            measured_format: LiveValue {
                state: String::new(),
                value: String::new(),
                detail: String::new(),
            },
            measured_image: LiveValue {
                state: String::new(),
                value: String::new(),
                detail: String::new(),
            },
            measured_image_bid: LiveValue {
                state: String::new(),
                value: String::new(),
                detail: String::new(),
            },
            selected_caps: String::new(),
            layout_evidence: Vec::new(),
            channels: Vec::new(),
        }
    }
}

/// One admitted extra channel from its verified object.
///
/// The caller verified the object already (unwanted
/// channels carry a default verification); presence
/// follows the request, bytes follow presence.
fn channel_state(want: bool, verified: &ExtraOut) -> ExtraChannel {
    if !want {
        return ExtraChannel::default();
    }
    ExtraChannel {
        present: true,
        elf: verified.elf.clone(),
        ring_bytes: verified.ring,
        object_sha: verified.sha.clone(),
    }
}

fn refuse_scan(reason: String) -> ScanDecision {
    refuse_scan_code(reason, "profile")
}

/// One admission refusal with an explicit machine code.
fn refuse_scan_code(reason: String, code: &str) -> ScanDecision {
    ScanDecision {
        ok: false,
        refusal: reason,
        refusal_code: code.to_string(),
        ..Default::default()
    }
}

/// One kernel-gate refusal: reason, code, unknown flag, fix.
fn refuse_scan_gate(gate: &GateVerdict) -> ScanDecision {
    ScanDecision {
        ok: false,
        refusal: gate.reason.clone(),
        refusal_code: gate.code.clone(),
        refusal_unknown: gate.unknown,
        fix: gate.remedy.clone(),
        ..Default::default()
    }
}

/// One live refusal code, defaulting to the selection class.
fn live_skip_code(code: &str) -> String {
    if code.is_empty() {
        return "profile".to_string();
    }
    code.to_string()
}

/// One live-check refusal: reason, code, unknown flag, fix.
fn refuse_scan_live(reason: String, code: &str, unknown: bool) -> ScanDecision {
    let refusal_code = live_skip_code(code);
    let fix = remedy_for(&refusal_code);
    ScanDecision {
        ok: false,
        refusal: reason,
        refusal_code,
        refusal_unknown: unknown,
        fix,
        ..Default::default()
    }
}

/// Last path component: refusal reasons leak no layout.
fn refusal_basename(path: &str) -> String {
    let b = path.as_bytes();
    let mut cut = 0;
    for (i, byte) in b.iter().enumerate() {
        if *byte == 0x2F {
            cut = i + 1;
        }
    }
    if cut >= b.len() {
        return path.to_string();
    }
    String::from_utf8(b[cut..].to_vec()).unwrap_or_else(|_| path.to_string())
}

/// Parsed capability request: caps in order, or err.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsOut {
    /// True when the request parsed.
    pub ok: bool,
    /// Requested caps in order.
    pub caps: Vec<String>,
    /// Requested caps with no record channel yet, in order.
    pub unwired: Vec<String>,
    /// Parse failure; empty when ok.
    pub err: String,
}

/// Requested ids with no record channel yet: planned ids
/// whose collection adapter has not shipped. Consumers
/// refuse `no-record-channel` (exit 3) on a non-empty list
/// before attach or output creation, never as unknown
/// (exit 2).
pub fn unwired_caps(caps: &[String]) -> Vec<String> {
    caps.iter()
        .filter(|cap| is_planned_capability(cap) && !is_adapter_shipped(cap))
        .cloned()
        .collect()
}

/// Resolve the capability list plus journal options into a selection.
///
/// The sole item "all" expands to the three ordinary record channels
/// (never the opt-in journal); everything else follows the frozen
/// journal selection contract: duplicates, unknown ids, journal
/// options without the journal, and a device filter with the
/// journal refuse. Host options without
/// host-interfaces refuse by the same shape.
pub fn collection_selection(
    capabilities: &str,
    callers: bool,
    device: bool,
    journal_object: bool,
    host_options: bool,
) -> Result<JournalSelection, crate::model::validate::ValidationError> {
    let mut selected = capabilities.to_string();
    if selected == "all" {
        selected = ORDINARY_CAPABILITIES.join(",");
    }
    let selection = select_journal(&selected, callers, device, journal_object)?;
    if host_options {
        let host = split_capability_items(&selected)
            .map(|items| items.iter().any(|item| item == CAP_HOST_INTERFACES))
            .unwrap_or(false);
        if !host {
            return Err(crate::model::validate::ValidationError::new(
                "host option",
                "requires host-interfaces",
            ));
        }
    }
    Ok(selection)
}

/// Parse requested capabilities in order.
///
/// Empty means attempt-trace alone; the sole item "all"
/// expands to the three record channels. Unknown ids and
/// empty items refuse, and duplicate names are usage errors.
/// Requests naming an ordinary capability resolve attempt-trace
/// implicitly when it is missing: the attempt channel stays the
/// mandatory base channel without refusing wellformed lists.
/// Journal-only lists (conversion-journal and conversion-observe,
/// which name global conversion collection) need no
/// attempt hook; every consumer refuses them explicitly
/// (exit 3), never as unknown (exit 2). Planned ids parse
/// and land in `unwired` for the same exit-3 treatment.
pub fn parse_requested_caps(want: &str) -> CapsOut {
    let mut out = CapsOut::default();
    if want == "all" {
        out.caps
            .extend(ORDINARY_CAPABILITIES.iter().map(|cap| cap.to_string()));
        out.ok = true;
        return out;
    }
    let mut items = Vec::new();
    if want.is_empty() {
        items.push(CAP_ATTEMPT_TRACE.to_string());
    } else {
        match split_capability_items(want) {
            Ok(parsed) => items = parsed,
            Err(err) if err.code == "empty-item" => {
                out.err = "bad capability list".to_string();
                return out;
            }
            Err(err) => {
                out.err = format!("unknown capability: {}", err.item);
                return out;
            }
        }
    }
    for item in &items {
        for previous in &out.caps {
            if previous == item {
                out.err = format!("duplicate capability: {item}");
                return out;
            }
        }
        out.caps.push(item.clone());
    }
    let mut has_attempt = false;
    let mut has_ordinary = false;
    for cap in &out.caps {
        if cap == CAP_ATTEMPT_TRACE {
            has_attempt = true;
        }
        if is_ordinary_capability(cap) {
            has_ordinary = true;
        }
    }
    if has_ordinary && !has_attempt {
        let mut caps = vec![CAP_ATTEMPT_TRACE.to_string()];
        caps.extend(out.caps.iter().cloned());
        out.caps = caps;
    }
    out.unwired = unwired_caps(&out.caps);
    out.ok = true;
    out
}

/// True when the doc admits the capability for capture.
///
/// Both supported and candidate declarations select;
/// the decision kind already tells them apart. Only
/// unsupported or missing declarations refuse.
fn cap_selectable(doc: &Profile, cap: &str) -> bool {
    for c in &doc.caps {
        if c.id == cap {
            return c.status == "supported" || c.status == "candidate";
        }
    }
    false
}

/// First hook a requested cap names that the doc lacks.
fn cap_unknown_hook(doc: &Profile, cap: &str) -> String {
    for c in &doc.caps {
        if c.id == cap {
            for want in &c.hooks {
                let mut found = false;
                for h in &doc.hooks {
                    if h.name == *want {
                        found = true;
                        break;
                    }
                }
                if !found {
                    return want.clone();
                }
            }
            return String::new();
        }
    }
    String::new()
}

/// One frozen tracing program: name plus section kind.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ProgWant {
    name: String,
    section: String,
}

fn lc_progs() -> Vec<ProgWant> {
    vec![
        ProgWant {
            name: "mv_map_result".to_string(),
            section: "fexit/".to_string(),
        },
        ProgWant {
            name: "mv_map_enter".to_string(),
            section: "fentry/".to_string(),
        },
        ProgWant {
            name: "mv_map_outer".to_string(),
            section: "fexit/".to_string(),
        },
        ProgWant {
            name: "mv_unmap".to_string(),
            section: "fentry/".to_string(),
        },
    ]
}

fn cp_progs() -> Vec<ProgWant> {
    vec![
        ProgWant {
            name: "mv_bounce".to_string(),
            section: "fentry/".to_string(),
        },
        ProgWant {
            name: "mv_bounce_exit".to_string(),
            section: "fexit/".to_string(),
        },
        ProgWant {
            name: "mv_sync_device".to_string(),
            section: "fentry/".to_string(),
        },
        ProgWant {
            name: "mv_sync_cpu".to_string(),
            section: "fentry/".to_string(),
        },
    ]
}

/// Frozen attempt program names for load diagnostics.
pub fn attempt_program_names() -> Vec<String> {
    vec![PROGRAM.to_string()]
}

/// Frozen lifecycle program names for load diagnostics.
pub fn lifecycle_program_names() -> Vec<String> {
    lc_progs().iter().map(|w| w.name.clone()).collect()
}

/// Frozen copy program names for load diagnostics.
pub fn copy_program_names() -> Vec<String> {
    cp_progs().iter().map(|w| w.name.clone()).collect()
}

/// True when a parsed refusal names an EINVAL/EACCES load errno.
///
/// Only load-phase verifier-rejected refusals earn a replay:
/// other errnos carry no verifier lines worth recovering, a
/// codeless diagnostic replays nothing at all, and a link-phase
/// failure's program already loaded successfully — the link
/// failure itself has no verifier log, so a replay would reach
/// the next program and append its foreign verifier log to
/// this link refusal.
fn is_load_errno_failure(refusal: Option<&LoadRefusal>) -> bool {
    matches!(refusal, Some(parsed) if parsed.code == "verifier-rejected" && !parsed.link_phase)
}

/// 0/1/2 for the load channel a parsed refusal blames, else 0.
///
/// The blamed channel is the classifying header's own tag, so
/// routing can never disagree with the stamped code; the
/// verifier replay diagnoses the blamed object's load. An
/// unparsed diagnostic answers the attempt default, and the
/// caller replays only when `is_load_errno_failure` holds, so a
/// codeless diagnostic replays nothing at all.
fn load_fail_channel(refusal: Option<&LoadRefusal>) -> i64 {
    refusal.map(|parsed| parsed.channel).unwrap_or(0)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct ExtraOut {
    ok: bool,
    refusal: String,
    elf: Vec<u8>,
    sha: String,
    ring: i64,
}

/// Static admission for one extra channel object.
///
/// Verifies every frozen tracing program in its section
/// kind over the resolved bytes, and reads the channel
/// ring size from BTF. Refusals name the channel word.
fn verify_extra_object(
    elf: &[u8],
    word: &str,
    ring_var: &str,
    ring_word: &str,
    wants: &[ProgWant],
) -> ExtraOut {
    let mut out = ExtraOut::default();
    for want in wants {
        let chk = verify_object_program(elf, &want.name, &want.section);
        if !chk.ok {
            out.refusal = format!("{word} object refused: {}", chk.message);
            return out;
        }
    }
    let maps = read_btf_maps_ring(elf, ring_var, ring_word);
    if !maps.ok {
        out.refusal = format!("{word} object refused: {}", maps.message);
        return out;
    }
    if maps.ring_bytes > MAX_NARROW_RING_BYTES {
        out.refusal = format!("{word} object ring too large");
        return out;
    }
    if word == "cp" {
        let fb = read_btf_copy_fb(elf);
        if !fb.ok {
            out.refusal = format!("{word} object refused: {}", fb.message);
            return out;
        }
    }
    out.ok = true;
    out.elf = elf.to_vec();
    out.sha = sha256_hex(elf);
    out.ring = maps.ring_bytes;
    out
}

/// Split a `system:event` hook name into C identifiers.
fn split_site(name: &str) -> Option<(String, String)> {
    let raw = name.as_bytes();
    let mut cut: Option<usize> = None;
    for (i, byte) in raw.iter().enumerate() {
        if *byte == 0x3A {
            if cut.is_some() {
                return None;
            }
            cut = Some(i);
        }
    }
    let cut = cut?;
    if cut == 0 || cut + 1 >= raw.len() {
        return None;
    }
    for (i, byte) in raw.iter().enumerate() {
        if i == cut {
            continue;
        }
        let ok = byte.is_ascii_alphanumeric() || *byte == 0x5F;
        if !ok {
            return None;
        }
    }
    let sys = String::from_utf8(raw[..cut].to_vec()).ok()?;
    let evt = String::from_utf8(raw[cut + 1..].to_vec()).ok()?;
    Some((sys, evt))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BindingOut {
    ok: bool,
    reason: String,
    config: LiveValue,
    config_src: String,
    btf: LiveValue,
    format: LiveValue,
    image: LiveValue,
    image_bid: LiveValue,
}

fn live_value_empty() -> LiveValue {
    LiveValue {
        state: String::new(),
        value: String::new(),
        detail: String::new(),
    }
}

impl Default for BindingOut {
    fn default() -> Self {
        Self {
            ok: false,
            reason: String::new(),
            config: live_value_empty(),
            config_src: String::new(),
            btf: live_value_empty(),
            format: live_value_empty(),
            image: live_value_empty(),
            image_bid: live_value_empty(),
        }
    }
}

/// Full narrow binding of one doc against live identity.
///
/// Release must equal the recorded revision, the note
/// must parse, every live source must match, requested
/// extra channels must bind their object bytes and ring
/// sizes, and the live format bytes must equal the
/// embedded text.
#[allow(clippy::too_many_arguments)]
fn check_binding(
    root: &str,
    release: &str,
    doc: &Profile,
    hook: &ProfileHook,
    object_sha: &str,
    ring_bytes: i64,
    format_bytes: &[u8],
    lc_sha: &str,
    lc_ring: i64,
    cp_sha: &str,
    cp_ring: i64,
    want_lc: bool,
    want_cp: bool,
) -> BindingOut {
    let mut out = BindingOut::default();
    if release != doc.identity.source.revision {
        out.reason = "release != revision".to_string();
        return out;
    }
    let parsed = parse_narrow_note(&doc.identity.source.note);
    if !parsed.ok {
        out.reason = parsed.message;
        return out;
    }
    let bind = parsed.bindings;
    let mut live = NarrowLive::new();
    let cfg = read_live_config(root, release);
    live.config = cfg.value;
    live.config_src = cfg.src;
    live.btf = read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", MAX_NARROW_BTF_BYTES);
    live.format = LiveValue {
        state: "value".to_string(),
        value: sha256_hex(format_bytes),
        detail: String::new(),
    };
    live.object = LiveValue {
        state: "value".to_string(),
        value: object_sha.to_string(),
        detail: String::new(),
    };
    live.image = read_live_bytes(
        root,
        &format!("/boot/vmlinuz-{release}"),
        "image",
        MAX_NARROW_IMAGE_BYTES,
    );
    live.image_bid = read_live_bid(root);
    live.ring = LiveValue {
        state: "value".to_string(),
        value: format!("{ring_bytes}"),
        detail: String::new(),
    };
    out.config = live.config.clone();
    out.config_src = live.config_src.clone();
    out.btf = live.btf.clone();
    out.format = live.format.clone();
    out.image = live.image.clone();
    out.image_bid = live.image_bid.clone();
    let verdict = check_narrow(&bind, &live);
    if verdict.state != "bound" {
        out.reason = format!("{} {}", verdict.state, verdict.key);
        return out;
    }
    live.lc_object = LiveValue {
        state: "value".to_string(),
        value: lc_sha.to_string(),
        detail: String::new(),
    };
    live.lc_ring = LiveValue {
        state: "value".to_string(),
        value: format!("{lc_ring}"),
        detail: String::new(),
    };
    live.cp_object = LiveValue {
        state: "value".to_string(),
        value: cp_sha.to_string(),
        detail: String::new(),
    };
    live.cp_ring = LiveValue {
        state: "value".to_string(),
        value: format!("{cp_ring}"),
        detail: String::new(),
    };
    let extra = check_narrow_extra(&bind, &live, want_lc, want_cp);
    if extra.state != "bound" {
        out.reason = format!("{} {}", extra.state, extra.key);
        return out;
    }
    if !hook.format_has {
        out.reason = "uncheckable format_text".to_string();
        return out;
    }
    let want = hook.format_text.as_bytes();
    if want.len() != format_bytes.len() {
        out.reason = "mismatch format_text".to_string();
        return out;
    }
    for i in 0..want.len() {
        if want[i] != format_bytes[i] {
            out.reason = "mismatch format_text".to_string();
            return out;
        }
    }
    out.ok = true;
    out.reason = String::new();
    out
}

/// Measure live narrow identities without comparing.
///
/// Reads the same live sources `check_binding`
/// hashes (config plus source, btf, format, image,
/// image build-id) for live-path candidates, which
/// carry no parsed note to compare against. No format
/// text comparison runs here. Hookless requests pass
/// no format bytes, and the format identity records
/// unmeasured instead of hashing empty input.
fn measure_binding(root: &str, release: &str, format_bytes: Option<&[u8]>) -> BindingOut {
    let mut out = BindingOut::default();
    let mut live = NarrowLive::new();
    let cfg = read_live_config(root, release);
    live.config = cfg.value;
    live.config_src = cfg.src;
    live.btf = read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", MAX_NARROW_BTF_BYTES);
    live.format = match format_bytes {
        Some(bytes) => LiveValue {
            state: "value".to_string(),
            value: sha256_hex(bytes),
            detail: String::new(),
        },
        None => LiveValue {
            state: "unmeasured".to_string(),
            value: String::new(),
            detail: "no attempt hook selected".to_string(),
        },
    };
    live.image = read_live_bytes(
        root,
        &format!("/boot/vmlinuz-{release}"),
        "image",
        MAX_NARROW_IMAGE_BYTES,
    );
    live.image_bid = read_live_bid(root);
    out.config = live.config.clone();
    out.config_src = live.config_src.clone();
    out.btf = live.btf.clone();
    out.format = live.format.clone();
    out.image = live.image.clone();
    out.image_bid = live.image_bid.clone();
    out.ok = true;
    out.reason = String::new();
    out
}

fn covers(kernel: &KernelInfo, doc: &Profile) -> bool {
    select_profile(kernel, std::slice::from_ref(doc)).has_profile
}

/// True when a verifying receipt covers every wanted cap.
///
/// The receipt at <receipts-dir>/<id>.json must verify
/// against the doc, the live kernel, and the resolved
/// bridge hash, and qualify each requested capability.
/// Docs with a parseable narrow note verify exactly;
/// docs with no usable note verify against fresh live
/// measurements plus the given live-resolved object
/// shas. An empty pdir, a missing file, or any verify
/// failure yields False: scan falls through to the next
/// candidate. `bridge_mismatch` reports True when the
/// receipt was otherwise valid but named another
/// bridge, so the fallback reason can name it. Never
/// raises.
#[allow(clippy::too_many_arguments)]
fn receipt_covers(
    doc: &Profile,
    kernel: &KernelInfo,
    want: &[String],
    pdir: &str,
    bridge_sha: &str,
    root: &str,
    obj_attempt: &str,
    obj_lc: &str,
    obj_cp: &str,
) -> (bool, bool) {
    if pdir.is_empty() {
        return (false, false);
    }
    let path = format!("{}/{}.json", default_receipts_dir(pdir), doc.profile_id);
    let raw = match read_host_file(&path, "receipt", MAX_PROFILE_DOC_BYTES) {
        Ok(raw) => raw,
        Err(_) => return (false, false),
    };
    let noted = doc.identity.source.has_note && parse_narrow_note(&doc.identity.source.note).ok;
    let hit_caps: Vec<String> = if noted {
        let v = verify_qualification_receipt(&raw, doc, kernel, bridge_sha);
        if !v.ok {
            return (false, v.bridge_mismatch);
        }
        v.caps
    } else {
        let v = verify_live_receipt(
            &raw,
            doc,
            kernel,
            bridge_sha,
            root,
            obj_attempt,
            obj_lc,
            obj_cp,
        );
        if !v.ok {
            return (false, v.bridge_mismatch);
        }
        v.caps
    };
    for cap in want {
        let mut found = false;
        for hit in &hit_caps {
            if hit == cap {
                found = true;
                break;
            }
        }
        if !found {
            return (false, false);
        }
    }
    (true, false)
}

/// Read hook format bytes; "" when readable.
///
/// Failures name the translated path and the evidence
/// error, keeping the `format unreadable` prefix the
/// release gate matches.
fn read_format(root: &str, hook: &ProfileHook) -> Result<Vec<u8>, String> {
    let treader = match open_evidence_reader(root) {
        Ok(treader) => treader,
        Err(e) => {
            return Err(format!("format unreadable: {}: {}", hook.format_path, e));
        }
    };
    let fpath = tracefs_translate(&probe_tracefs(&treader), &hook.format_path);
    match read_evidence(&treader, &fpath, MAX_NARROW_FORMAT_BYTES) {
        Ok(raw) => Ok(raw),
        Err(e) => Err(format!("format unreadable: {fpath}: {e}")),
    }
}

struct AdmittedHook {
    hook: ProfileHook,
    raw: Vec<u8>,
    sys: String,
    evt: String,
    probe: OffsetProbe,
}

/// Copy an admitted attempt hook into the decision.
///
/// Hookless requests (census-only, mapping-only,
/// context-only, or combined) admit no hook: the
/// decision keeps its default empty hook, offsets, and
/// tracepoint site instead of probing tracefs.
fn apply_hook(out: &mut ScanDecision, admitted: &Option<AdmittedHook>) {
    if let Some(a) = admitted {
        out.hook = a.hook.clone();
        out.off_loc = a.probe.loc_off;
        out.off_size = a.probe.size_off;
        out.off_force = a.probe.force_off;
        out.off_fixed_end = a.probe.fixed_end;
        out.tp_system = a.sys.clone();
        out.tp_event = a.evt.clone();
    }
}

/// Select, read, verify, and probe one doc's hook.
///
/// "" when admitted, with the table offsets probed from
/// the same raw buffer the format binding hashes, so the
/// offsets inherit that binding.
fn admit_hook(root: &str, doc: &Profile) -> Result<AdmittedHook, String> {
    let sel = select_attempt_hook(doc);
    if !sel.ok {
        return Err(sel.refusal);
    }
    let hook = sel.hook;
    if !hook_site_paths_agree(&hook) {
        return Err(format!("hook {} paths disagree with its site", hook.name));
    }
    let raw = read_format(root, &hook)?;
    let probe = probe_trace_offsets(&raw);
    if !probe.ok {
        return Err(format!("layout: {}", probe.message));
    }
    let Some((sys, evt)) = split_site(&hook.name) else {
        return Err("bad hook site".to_string());
    };
    Ok(AdmittedHook {
        hook,
        raw,
        sys,
        evt,
        probe,
    })
}

/// First reason a doc cannot satisfy the request, else "".
///
/// Every requested extra capability needs a supported
/// or candidate declaration whose named hooks all
/// exist in the doc; the message names the capability
/// and the document. A hookless capability the doc does
/// not declare is no gap: nothing attaches, so there is
/// nothing for the doc to bind. The attempt channel keeps
/// its legacy hook selection and refusals below.
fn selection_gap(doc: &Profile, caps: &[String]) -> String {
    for cap in caps {
        if cap == CAP_ATTEMPT_TRACE || undeclared_hookless(doc, cap) {
            continue;
        }
        if !cap_selectable(doc, cap) {
            return format!("capability {cap} unsupported by {}", doc.profile_id);
        }
        let missing = cap_unknown_hook(doc, cap);
        if !missing.is_empty() {
            return format!("capability {cap} names unknown hook {missing}");
        }
    }
    String::new()
}

/// True for a hookless capability the doc says nothing about.
fn undeclared_hookless(doc: &Profile, cap: &str) -> bool {
    HOOKLESS_CAPS.contains(&cap) && !doc.caps.iter().any(|decl| decl.id == cap)
}

/// Scan order: docs with a gap first, so their verdict never wins, then
/// docs declaring the whole request, then docs silent on a hookless part.
fn scan_rank(doc: &Profile, caps: &[String]) -> u8 {
    if !selection_gap(doc, caps).is_empty() {
        0
    } else if !caps.iter().any(|cap| undeclared_hookless(doc, cap)) {
        1
    } else {
        2
    }
}

/// True when the doc is bound to no platform, or to this guest's.
fn fits_guest(doc: &Profile, env: &EnvironmentEvidence) -> bool {
    let (technology, topology) = lifetimes_required_binding(doc);
    (technology.is_empty() && topology.is_empty())
        || (lifetimes_runtime_ok(&env.guest.tech, &env.guest.conflict, &technology)
            && topology_matches(&topology, &env.hyperv))
}

/// True when both platform axes are read and nothing contradicts them.
fn guest_known(env: &EnvironmentEvidence) -> bool {
    env.guest.tech != "unknown"
        && env.guest.conflict.is_empty()
        && env.hyperv.conflict.is_empty()
        && (env.hyperv.present == "absent"
            || (env.hyperv.present == "present" && env.hyperv.paravisor != "unknown"))
}

/// Why no doc of a default scan takes the request, and the doc judged.
///
/// Judges the doc for this guest that takes most of the request, the last
/// one on a tie. A doc for another platform is never judged or named; on
/// an unknown platform all are judged and no platform's doc is named.
fn scan_gap<'a>(
    docs: &[&'a Profile],
    caps: &[String],
    env: &EnvironmentEvidence,
) -> (String, &'a Profile) {
    let known = guest_known(env);
    let whose = if known { " for this guest" } else { "" };
    let takes = |doc: &Profile| -> Vec<&str> {
        caps.iter()
            .filter(|cap| *cap != CAP_ATTEMPT_TRACE && !HOOKLESS_CAPS.contains(&cap.as_str()))
            .filter(|cap| selection_gap(doc, std::slice::from_ref(*cap)).is_empty())
            .map(String::as_str)
            .collect()
    };
    let best = docs
        .iter()
        .copied()
        .filter(|doc| !known || fits_guest(doc, env))
        .max_by_key(|doc| (takes(doc).len(), selection_gap(doc, caps).is_empty()));
    let doc = best.unwrap_or(docs[docs.len() - 1]);
    let missing = caps
        .iter()
        .find(|cap| !selection_gap(doc, std::slice::from_ref(*cap)).is_empty());
    let judged = best.is_some();
    if judged {
        let Some(cap) = missing else {
            return (tracing_gap(doc, caps), doc);
        };
        // The doc's own words, unless they would name a doc for a
        // platform this guest is not known to be.
        let silent = !doc.caps.iter().any(|decl| decl.id == *cap);
        if cap_selectable(doc, cap) || (!silent && fits_guest(doc, env)) {
            return (selection_gap(doc, caps), doc);
        }
    }
    let cap = missing
        .or_else(|| caps.iter().find(|cap| *cap != CAP_ATTEMPT_TRACE))
        .unwrap_or(&caps[0]);
    let mut reason = format!("capability {cap} unsupported: no usable profile{whose} declares it");
    let with = takes(doc);
    if judged && !with.is_empty() {
        reason += &format!(" together with {}", with.join(", "));
    }
    (reason, doc)
}

/// First privilege-independent selection gap, else "".
fn static_gap(doc: &Profile, caps: &[String]) -> String {
    let gap = selection_gap(doc, caps);
    if !gap.is_empty() {
        return gap;
    }
    tracing_gap(doc, caps)
}

/// True when the lifetimes capability is requested but unbound
/// under `doc`: declaration or tracing bindings fail for it
/// alone. Binding failures elsewhere keep their own codes.
fn lifetimes_gap(doc: &Profile, caps: &[String]) -> bool {
    if !caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        return false;
    }
    let single = vec![CAP_OBJECT_LIFETIMES.to_string()];
    !selection_gap(doc, &single).is_empty() || !tracing_gap(doc, &single).is_empty()
}

/// True when the dma capability is requested but unbound
/// under `doc`: declaration or tracing bindings fail for it
/// alone. Binding failures elsewhere keep their own codes.
fn dma_gap(doc: &Profile, caps: &[String]) -> bool {
    if !caps.iter().any(|cap| cap == CAP_DMA_PATHS) {
        return false;
    }
    let single = vec![CAP_DMA_PATHS.to_string()];
    !selection_gap(doc, &single).is_empty() || !tracing_gap(doc, &single).is_empty()
}

/// True when the buffers capability is requested but unbound
/// under `doc`: declaration or tracing bindings fail for it
/// alone. Binding failures elsewhere keep their own codes.
fn buffers_gap(doc: &Profile, caps: &[String]) -> bool {
    if !caps.iter().any(|cap| cap == CAP_SHARED_BUFFERS) {
        return false;
    }
    let single = vec![CAP_SHARED_BUFFERS.to_string()];
    !selection_gap(doc, &single).is_empty() || !tracing_gap(doc, &single).is_empty()
}

/// One binding refusal, recoded to the lifetimes leg when the
/// lifetimes capability is requested but unbound under `doc`,
/// else to the dma leg when the dma capability is requested
/// but unbound, else to the buffers leg. Lifetimes keeps
/// precedence in mixed sets, then dma, then buffers.
fn refuse_binding(doc: &Profile, caps: &[String], gap: String) -> ScanDecision {
    if lifetimes_gap(doc, caps) {
        return refuse_scan_code(gap, LIFETIMES_PROFILE_NOT_ADMITTED);
    }
    if dma_gap(doc, caps) {
        return refuse_scan_code(gap, DMA_PROFILE_NOT_ADMITTED);
    }
    if buffers_gap(doc, caps) {
        return refuse_scan_code(gap, BUFFERS_PROFILE_NOT_ADMITTED);
    }
    refuse_scan(gap)
}

/// Scan-mode skip code: the lifetimes leg when the lifetimes
/// capability is requested but unbound under `doc`, else the
/// dma leg when the dma capability is requested but unbound,
/// else the buffers leg, else the generic selection class.
fn binding_skip_code(doc: &Profile, caps: &[String]) -> String {
    if lifetimes_gap(doc, caps) {
        return LIFETIMES_PROFILE_NOT_ADMITTED.to_string();
    }
    if dma_gap(doc, caps) {
        return DMA_PROFILE_NOT_ADMITTED.to_string();
    }
    if buffers_gap(doc, caps) {
        return BUFFERS_PROFILE_NOT_ADMITTED.to_string();
    }
    "profile".to_string()
}

/// Resolve one explicit `--profile` selection to its document:
/// a loaded-profile id match, else a file.
/// Returns the diagnostic decide_record reports on failure.
fn resolve_explicit_doc(
    explicit: &str,
    profiles: &[Profile],
    kernel: &KernelInfo,
) -> Result<Profile, String> {
    let doc = match named_profile(profiles, explicit) {
        Ok(Some(doc)) => doc,
        Ok(None) => return Err(format!("unknown --profile: {}", refusal_basename(explicit))),
        Err(e) => return Err(format!("cannot parse --profile: {e}")),
    };
    if !covers(kernel, &doc) {
        return Err("profile does not cover this kernel".to_string());
    }
    Ok(doc)
}

/// Lifetimes pre-decision: the binding (i) and runtime (ii)
/// legs ahead of the privileged gates.
///
/// Gate order is fixed: kernel floor, then document binding
/// (declaration plus tracing bindings under the selected
/// doc), then the guest verdict against the required SNP
/// technology. Every leg refuses privilege-independently
/// (exit 3, no attach, no output); `None` proceeds to the
/// full ordinary decision, whose live checks and bindings
/// still gate recording.
/// Lifetimes static pre-decision: kernel floor plus static
/// profile declarations, refusing case (i). The live
/// config/BTF/object legs run inside the full decision, and
/// the runtime-technology leg runs after live binding
/// clears ([`lifetimes_runtime_decision`]), so binding
/// failures keep precedence over the runtime refusal.
pub(crate) fn lifetimes_pre_decision(
    caps: &[String],
    kernel: &KernelInfo,
    profiles: &[Profile],
    explicit: &str,
    has_explicit: bool,
) -> Option<RunResult> {
    if !caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        return None;
    }
    let refused = |diagnostic: String, fix: String, code: &str| RunResult {
        exit_code: EXIT_REFUSAL,
        end_reason: String::new(),
        outcome: String::new(),
        diagnostic,
        fix,
        code: code.to_string(),
        unknown: false,
        trusted: true,
    };
    if has_explicit {
        let doc = match resolve_explicit_doc(explicit, profiles, kernel) {
            Ok(doc) => doc,
            Err(diagnostic) => {
                return Some(refused(
                    diagnostic,
                    String::new(),
                    LIFETIMES_PROFILE_NOT_ADMITTED,
                ));
            }
        };
        let single = vec![CAP_OBJECT_LIFETIMES.to_string()];
        let gap = selection_gap(&doc, &single);
        let gap = if gap.is_empty() {
            tracing_gap(&doc, &single)
        } else {
            gap
        };
        if !gap.is_empty() {
            return Some(refused(gap, String::new(), LIFETIMES_PROFILE_NOT_ADMITTED));
        }
    } else {
        let bound = profiles
            .iter()
            .filter(|doc| covers(kernel, doc) && lifetimes_default_doc(doc))
            .any(|doc| !lifetimes_gap(doc, caps));
        if !bound {
            return Some(refused(
                format!(
                    "capability {} has no profile whose hooks this kernel has",
                    CAP_OBJECT_LIFETIMES
                ),
                String::new(),
                LIFETIMES_PROFILE_NOT_ADMITTED,
            ));
        }
    }
    None
}

/// Resolve the selected lifetimes document's required
/// runtime binding: the (technology, topology, profile id)
/// triple the runtime legs judge. `None` exactly when the
/// lifetimes cap is unrequested or pre-decision already
/// refused.
///
/// Selection mirrors pre-decision exactly: an explicit
/// selector resolves its document (a loaded or shipped id
/// first, else a file, else nothing); default selection binds
/// through the first covering `validated` document with no
/// lifetimes gap in manifest order.
pub(crate) fn lifetimes_selected_required(
    caps: &[String],
    kernel: &KernelInfo,
    profiles: &[Profile],
    explicit: &str,
    has_explicit: bool,
) -> Option<(String, String, String)> {
    if !caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        return None;
    }
    if has_explicit {
        let doc = resolve_explicit_doc(explicit, profiles, kernel).ok()?;
        let single = vec![CAP_OBJECT_LIFETIMES.to_string()];
        if !selection_gap(&doc, &single).is_empty() || !tracing_gap(&doc, &single).is_empty() {
            return None;
        }
        let (technology, topology) = lifetimes_required_binding(&doc);
        return Some((technology, topology, doc.profile_id.clone()));
    }
    // A validated document first, else the packaged SNP document.
    let usable = |doc: &&Profile| covers(kernel, doc) && !lifetimes_gap(doc, caps);
    let doc = profiles
        .iter()
        .filter(usable)
        .find(|doc| doc.status == "validated")
        .or_else(|| {
            profiles
                .iter()
                .filter(usable)
                .find(|doc| doc.profile_id == LIFETIMES_RETAINED_SNP_ID)
        })?;
    let (technology, topology) = lifetimes_required_binding(doc);
    Some((technology, topology, doc.profile_id.clone()))
}

/// Lifetimes runtime-technology decision, refusing case
/// (ii). Runs after the full decision clears live binding,
/// so a binding failure refuses case (i) before the runtime
/// leg is ever judged. The runtime leg judges first, then
/// the topology leg.
pub(crate) fn lifetimes_runtime_decision(
    guest: &GuestInfo,
    hyperv: &HypervInfo,
    required_technology: &str,
    required_topology: &str,
) -> Option<RunResult> {
    if required_technology.is_empty() {
        return Some(RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "no runtime technology is declared by the profile".to_string(),
            fix: "select a lifetimes profile that declares its runtime technology".to_string(),
            code: LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND.to_string(),
            unknown: false,
            trusted: true,
        });
    }
    if !lifetimes_runtime_ok(&guest.tech, &guest.conflict, required_technology) {
        // The SNP strings are exact history; TDX mirrors
        // them. The parser closes the technology, so the
        // fallback arm is unreachable defense.
        let (diagnostic, fix) = match required_technology {
            "snp" => {
                let found = match guest.tech.as_str() {
                    "" | "unknown" => "unknown",
                    tech => tech,
                };
                let fix = if found == "unknown" {
                    unknown_guest_hint(&guest_conflict_detail(guest), hyperv)
                } else {
                    "run inside an SEV-SNP guest".to_string()
                };
                (
                    format!("needs an identified SEV-SNP guest (found: {found})"),
                    fix,
                )
            }
            "tdx" => (
                "tdx runtime evidence is not bound by the profile".to_string(),
                if guest.tech == "unknown" {
                    unknown_guest_hint(&guest_conflict_detail(guest), hyperv)
                } else {
                    "run inside a TDX guest with the TDX lifetimes profile".to_string()
                },
            ),
            other => (
                format!("{other} runtime evidence is not bound by the profile"),
                format!("run inside a {other} guest with the {other} lifetimes profile"),
            ),
        };
        return Some(RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic,
            fix,
            code: LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND.to_string(),
            unknown: false,
            trusted: true,
        });
    }
    if !topology_matches(required_topology, hyperv) {
        // The diagnostic is always the peer leg's; the fix
        // follows the required topology. The declared
        // topology is parser-closed on new documents and
        // empty on retained ones, so the fallback arm is
        // unreachable defense.
        let fix = match required_topology {
            "hyperv-paravisor" => {
                "run inside a Hyper-V guest whose paravisor topology is bound by the profile"
                    .to_string()
            }
            "hyperv-host" => {
                "run inside a Hyper-V guest whose host topology is bound by the profile".to_string()
            }
            _ => "run outside Hyper-V or select a Hyper-V lifetimes profile".to_string(),
        };
        return Some(RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "peer topology is not bound by the profile".to_string(),
            fix,
            code: LIFETIMES_PEER_TOPOLOGY_NOT_BOUND.to_string(),
            unknown: false,
            trusted: true,
        });
    }
    None
}

/// True when a default selection may bind the lifetimes leg to `doc`: a
/// validated document, or the packaged SNP document, whose hooks the
/// running kernel's checks then decide.
fn lifetimes_default_doc(doc: &Profile) -> bool {
    doc.status == "validated" || doc.profile_id == LIFETIMES_RETAINED_SNP_ID
}

/// True when the doc carries a parseable narrow note.
fn noted_doc(doc: &Profile) -> bool {
    if !doc.identity.source.has_note {
        return false;
    }
    parse_narrow_note(&doc.identity.source.note).ok
}

/// True when a noted-doc receipt routes without privilege.
///
/// Reuses receipt coverage for noted docs only; callers
/// must never pass a live doc here, whose receipt check
/// reads fresh live measurements behind the gate. Sets
/// denied_drop when the receipt file itself is denied,
/// bridge_drop when the receipt is blocked only by the
/// bridge.
fn static_receipt_ok(
    doc: &Profile,
    kernel: &KernelInfo,
    want: &[String],
    pdir: &str,
    bridge_sha: &str,
) -> (bool, bool, bool) {
    let (ok, bridge_drop) = receipt_covers(doc, kernel, want, pdir, bridge_sha, "", "", "", "");
    if ok {
        return (true, false, false);
    }
    let mut denied_drop = false;
    if !pdir.is_empty() {
        let path = format!("{}/{}.json", default_receipts_dir(pdir), doc.profile_id);
        if host_file_denied(&path) {
            denied_drop = true;
        }
    }
    (false, denied_drop, bridge_drop)
}

/// One unreadable-gate refusal: unknown, never admitted.
fn refuse_gate_unreadable(detail: String) -> ScanDecision {
    let mut out = refuse_scan(format!("kernel gate unreadable: {detail}"));
    out.refusal_unknown = true;
    out
}

/// True when the doc can only take the live path.
///
/// Reference docs (any status but validated) whose
/// narrow note is unusable - the source carries no
/// note or the note fails to parse - never bind
/// exactly; they verify live interfaces instead.
/// Docs with a parseable note never take the live
/// path.
fn live_doc(doc: &Profile) -> bool {
    if doc.status == "validated" {
        return false;
    }
    if !doc.identity.source.has_note {
        return true;
    }
    !parse_narrow_note(&doc.identity.source.note).ok
}
/// The optional ordinary subprofiles require an explicit standalone
/// selection and live verification. Neither can be a default fallback.
fn explicit_ordinary_scope(profile_id: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match profile_id {
        DMA_PAGE_PROFILE => Some((
            CAP_DMA_PATHS,
            "page/coherent DMA requires standalone dma-paths and live verification",
            DMA_PROFILE_NOT_ADMITTED,
        )),
        BUFFERS_EVENTS_ONLY_PROFILE => Some((
            CAP_SHARED_BUFFERS,
            "events-only profile requires standalone shared-buffers and live verification",
            BUFFERS_PROFILE_NOT_ADMITTED,
        )),
        _ => None,
    }
}

/// Decide admission: scan, object statics, hook, binding.
///
/// Explicit mode resolves one doc (id first, then file)
/// and enforces full binding when bindings exist. Scan
/// mode tries each covering validated doc in order, then
/// each covering reference doc whose receipt under
/// the receipts dir for the profiles dir verifies
/// (against the doc, the live kernel, and
/// ``bridge_sha``, the bare hex sha256 of the
/// resolved bridge) and covers the
/// requested capabilities ("" disables receipts), and
/// falls back to the first covering doc as partial. A
/// receipt blocked only by the bridge falls through to
/// partial with a reason naming the bridge mismatch,
/// never local-auto; requested extras with an unchecked
/// bridge ("") refuse unknown as bridge-unchecked
/// instead. Static object failures refuse
/// everywhere; identity failures fall through in scan
/// mode only. Requested extra capabilities need a
/// supported declaration, a resolvable object path, and
/// full extended binding; they never fall back to
/// partial. Reference docs without a usable narrow
/// note take the live path instead: their tracing
/// interfaces verify against the live host, and
/// success admits a candidate carrying measured
/// identities without exact binding.
///
/// Empty object paths resolve to the linked-in
/// artifacts; only an explicit unreadable path refuses.
#[allow(clippy::too_many_arguments)]
pub fn decide_record(
    root: &str,
    kernel: &KernelInfo,
    profiles: &[Profile],
    explicit: &str,
    has_explicit: bool,
    object_path: &str,
    lc_object: &str,
    cp_object: &str,
    want_caps: &str,
    profiles_dir: &str,
    bridge_sha: &str,
) -> ScanDecision {
    let mut out = ScanDecision::default();
    let ask = parse_requested_caps(want_caps);
    if !ask.ok {
        return refuse_scan(ask.err);
    }
    // Unwired channels refuse before profiles, hooks, or
    // objects are even considered: a mixed request never
    // records its wired half alone.
    if !ask.unwired.is_empty() {
        return refuse_scan_code(
            format!(
                "capability {} has no record channel",
                ask.unwired.join(", ")
            ),
            "no-record-channel",
        );
    }
    let mut want_lc = false;
    let mut want_cp = false;
    // Hookless requests (census-only, mapping-only,
    // context-only, or combined) admit no attempt hook:
    // nothing attaches, so tracefs format reads and
    // offset probes must not gate them.
    let mut want_attempt_hook = false;
    for cap in &ask.caps {
        if cap == CAP_MAPPING_LIFECYCLE {
            want_lc = true;
        }
        if cap == CAP_COPY_ACTUAL {
            want_cp = true;
        }
        if cap == CAP_ATTEMPT_TRACE {
            want_attempt_hook = true;
        }
        if cap == CAP_CONVERSION_OBSERVE {
            return refuse_scan(format!(
                "capability {CAP_CONVERSION_OBSERVE} has no record channel"
            ));
        }
        if cap == CAP_CONVERSION_JOURNAL {
            return refuse_scan(JOURNAL_PROFILE_NOT_ADMITTED.to_string());
        }
        // The ordinary decision never admits host: the
        // host-only path owns host-interfaces end to end,
        // so a direct call refuses closed with the binding
        // code instead of judging half a row.
        if cap == CAP_HOST_INTERFACES {
            return refuse_scan(HOST_PROFILE_NOT_ADMITTED.to_string());
        }
    }
    // Lifetimes selections refuse live-binding failures
    // like the service channels: the legacy partial fallback
    // never admits an unbound lifetimes leg.
    let want_lifetimes = ask.caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES);
    let want_dma = ask.caps.iter().any(|cap| cap == CAP_DMA_PATHS);
    let want_buffers = ask.caps.iter().any(|cap| cap == CAP_SHARED_BUFFERS);
    let want_extra = want_lc || want_cp || want_lifetimes || want_dma || want_buffers;
    let mut selected = ask.caps[0].clone();
    for cap in ask.caps.iter().skip(1) {
        selected = selected + "," + cap;
    }
    let mut candidates: Vec<Profile> = Vec::new();
    let want_explicit = has_explicit;
    if want_explicit {
        match resolve_explicit_doc(explicit, profiles, kernel) {
            Ok(doc) => {
                if let Some((capability, reason, code)) = explicit_ordinary_scope(&doc.profile_id)
                    && (ask.caps.as_slice() != [capability]
                        || doc.status != "reference-unvalidated"
                        || !live_doc(&doc))
                {
                    return refuse_scan_code(reason.to_string(), code);
                }
                candidates.push(doc);
            }
            Err(diagnostic) => return refuse_scan(diagnostic),
        }
    } else {
        for p in profiles {
            // Reduced scopes are never automatic fallbacks, even in an
            // external manifest that deliberately lists them.
            if explicit_ordinary_scope(&p.profile_id).is_none() && covers(kernel, p) {
                candidates.push(p.clone());
            }
        }
        if candidates.is_empty() {
            return refuse_scan("no profile covers this kernel".to_string());
        }
    }
    if want_lc && lc_object.is_empty() && embedded_object("lifecycle").is_none() {
        return refuse_scan("no object: pass --lc-object PATH".to_string());
    }
    if want_cp && cp_object.is_empty() && embedded_object("copy").is_none() {
        return refuse_scan("no object: pass --cp-object PATH".to_string());
    }
    // The lifetimes object gates admission like the channel
    // objects: a missing embedded object refuses binding
    // case (i), never fails at load.
    if want_lifetimes && embedded_object("lifetimes").is_none() {
        return refuse_scan_code(
            "no object: no lifetimes object available".to_string(),
            LIFETIMES_PROFILE_NOT_ADMITTED,
        );
    }
    // The dma object gates admission like the lifetimes
    // object: a missing embedded object refuses binding,
    // never fails at load.
    if want_dma && embedded_object("dma").is_none() {
        return refuse_scan_code(
            "no object: no dma object available".to_string(),
            DMA_PROFILE_NOT_ADMITTED,
        );
    }
    // The buffers object gates admission like the dma
    // object: a missing embedded object refuses binding,
    // never fails at load.
    if want_buffers && embedded_object("buffers").is_none() {
        return refuse_scan_code(
            "no object: no buffers object available".to_string(),
            BUFFERS_PROFILE_NOT_ADMITTED,
        );
    }
    let elf: Vec<u8> = match resolve_channel_object(object_path, "attempt") {
        Ok(elf) => elf,
        Err(_) => return refuse_scan("object unreadable".to_string()),
    };
    let accuse = verify_object(&elf, PROGRAM);
    if !accuse.ok {
        return refuse_scan(format!("object refused: {}", accuse.message));
    }
    let maps = read_btf_maps(&elf);
    if !maps.ok {
        return refuse_scan(format!("object refused: {}", maps.message));
    }
    let ring = maps.ring_bytes;
    let sha = sha256_hex(&elf);
    if ring > MAX_NARROW_RING_BYTES {
        return refuse_scan("object ring too large".to_string());
    }
    let mut lc = ExtraOut::default();
    if want_lc {
        let lc_elf = match resolve_channel_object(lc_object, "lifecycle") {
            Ok(elf) => elf,
            Err(_) => return refuse_scan("lc object unreadable".to_string()),
        };
        lc = verify_extra_object(&lc_elf, "lc", RING_LC_MAP, "lifecycle", &lc_progs());
        if !lc.ok {
            return refuse_scan(lc.refusal.clone());
        }
    }
    let mut cp = ExtraOut::default();
    if want_cp {
        let cp_elf = match resolve_channel_object(cp_object, "copy") {
            Ok(elf) => elf,
            Err(_) => return refuse_scan("cp object unreadable".to_string()),
        };
        cp = verify_extra_object(&cp_elf, "cp", RING_CP_MAP, "copy", &cp_progs());
        if !cp.ok {
            return refuse_scan(cp.refusal.clone());
        }
    }
    let gate_reader = match open_evidence_reader(root) {
        Ok(reader) => reader,
        Err(e) => return refuse_gate_unreadable(e.to_string()),
    };
    // Privilege-independent selection refuses before the
    // kernel gate. Receipt checks against fresh live
    // measurements, hook format reads, live checks, and
    // bindings all run after it.
    if ask.caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        // Explicit docs bind the leg on their declarations;
        // default scans bind it through a validated document or
        // the packaged SNP document. Either way the refusal keeps
        // the binding code, whatever the privilege.
        let bound = if want_explicit {
            candidates.iter().any(|doc| !lifetimes_gap(doc, &ask.caps))
        } else {
            candidates
                .iter()
                .any(|doc| lifetimes_default_doc(doc) && !lifetimes_gap(doc, &ask.caps))
        };
        if !bound {
            let reason = if want_explicit {
                static_gap(&candidates[0], &ask.caps)
            } else {
                format!(
                    "capability {} has no profile whose hooks this kernel has",
                    CAP_OBJECT_LIFETIMES
                )
            };
            return refuse_scan_code(reason, LIFETIMES_PROFILE_NOT_ADMITTED);
        }
    }
    if want_explicit {
        let egap = static_gap(&candidates[0], &ask.caps);
        if !egap.is_empty() {
            return refuse_binding(&candidates[0], &ask.caps, egap);
        }
    } else if want_extra {
        let mut pool: Vec<usize> = Vec::new();
        let mut denied_drop = false;
        let mut bridge_drop = false;
        for (i, candidate) in candidates.iter().enumerate() {
            if candidate.status == "validated" || live_doc(candidate) {
                pool.push(i);
            } else if noted_doc(candidate) {
                let (ok_static, dd, bd) =
                    static_receipt_ok(candidate, kernel, &ask.caps, profiles_dir, bridge_sha);
                if ok_static {
                    pool.push(i);
                } else if dd {
                    denied_drop = true;
                } else if bd {
                    bridge_drop = true;
                }
            }
        }
        let bridge_open = bridge_drop && bridge_sha.is_empty();
        if !pool.is_empty() {
            // One doc without a gap goes on to the live checks.
            let docs: Vec<&Profile> = pool.iter().map(|r| &candidates[*r]).collect();
            if docs
                .iter()
                .all(|doc| !static_gap(doc, &ask.caps).is_empty())
            {
                if bridge_open {
                    return refuse_scan_live(
                        "bridge unchecked: cannot verify receipts".to_string(),
                        "bridge-unchecked",
                        true,
                    );
                }
                let (gap, doc) = scan_gap(&docs, &ask.caps, &detect_environment(&gate_reader));
                return refuse_binding(doc, &ask.caps, gap);
            }
        } else if !denied_drop {
            if bridge_open {
                return refuse_scan_live(
                    "bridge unchecked: cannot verify receipts".to_string(),
                    "bridge-unchecked",
                    true,
                );
            }
            return refuse_scan("no profile satisfies requested capabilities".to_string());
        }
    }
    let gated = kernel_gate(&gate_reader, &kernel.release, &ask.caps);
    if !gated.ok {
        return refuse_scan_gate(&gated);
    }
    let mut order: Vec<usize> = Vec::new();
    let mut order_receipt: Vec<bool> = Vec::new();
    let mut order_live: Vec<bool> = Vec::new();
    let mut saw_bridge_mismatch = false;
    let mut saw_noted_bridge_mismatch = false;
    if want_explicit {
        order.push(0);
        order_receipt.push(false);
        order_live.push(live_doc(&candidates[0]));
    } else {
        // Default lifetimes binding takes validated documents,
        // then the packaged SNP document checked live; no other
        // receipt-backed or live candidate enters the order.
        let validated_only = want_lifetimes && !want_explicit;
        for (i, candidate) in candidates.iter().enumerate() {
            if candidate.status == "validated" {
                order.push(i);
                order_receipt.push(false);
                order_live.push(false);
            }
        }
        if validated_only {
            for (i, candidate) in candidates.iter().enumerate() {
                if candidate.profile_id == LIFETIMES_RETAINED_SNP_ID
                    && candidate.status != "validated"
                {
                    order.push(i);
                    order_receipt.push(false);
                    order_live.push(true);
                }
            }
        } else {
            for (i, candidate) in candidates.iter().enumerate() {
                if candidate.status == "validated" {
                    continue;
                }
                let (covers, mism) = receipt_covers(
                    candidate,
                    kernel,
                    &ask.caps,
                    profiles_dir,
                    bridge_sha,
                    root,
                    &sha,
                    &lc.sha,
                    &cp.sha,
                );
                if covers {
                    order.push(i);
                    order_receipt.push(true);
                    order_live.push(false);
                } else if mism {
                    saw_bridge_mismatch = true;
                    if !live_doc(candidate) {
                        saw_noted_bridge_mismatch = true;
                    }
                }
            }
            for (i, candidate) in candidates.iter().enumerate() {
                if candidate.status == "validated" {
                    continue;
                }
                if live_doc(candidate) {
                    order.push(i);
                    order_receipt.push(false);
                    order_live.push(true);
                }
            }
        }
    }
    // Skip verdicts are last-wins like the pool above:
    // docs that declare the requested caps judge after
    // docs that omit them, so the packaged SNP doc never
    // shadows the declaring docs' verdicts. Stable within
    // each group; success still binds the first doc that
    // clears, and explicit selection is a single doc.
    let mut slots: Vec<usize> = (0..order.len()).collect();
    slots.sort_by_key(|oi| scan_rank(&candidates[order[*oi]], &ask.caps));
    let order: Vec<usize> = slots.iter().map(|oi| order[*oi]).collect();
    let order_receipt: Vec<bool> = slots.iter().map(|oi| order_receipt[*oi]).collect();
    let order_live: Vec<bool> = slots.iter().map(|oi| order_live[*oi]).collect();
    let mut skip_reason = String::new();
    let mut skip_code = "profile".to_string();
    let mut skip_unknown = false;
    for oi in 0..order.len() {
        let doc = candidates[order[oi]].clone();
        let gap = selection_gap(&doc, &ask.caps);
        if !gap.is_empty() {
            if want_explicit {
                return refuse_binding(&doc, &ask.caps, gap);
            }
            skip_reason = gap;
            skip_code = binding_skip_code(&doc, &ask.caps);
            skip_unknown = false;
            continue;
        }
        let tgap = tracing_gap(&doc, &ask.caps);
        if !tgap.is_empty() {
            if want_explicit {
                return refuse_binding(&doc, &ask.caps, tgap);
            }
            skip_reason = tgap;
            skip_code = binding_skip_code(&doc, &ask.caps);
            skip_unknown = false;
            continue;
        }
        let admitted: Option<AdmittedHook> = if want_attempt_hook {
            match admit_hook(root, &doc) {
                Ok(admitted) => Some(admitted),
                Err(herr) => {
                    if want_explicit {
                        return refuse_scan(herr);
                    }
                    skip_reason = herr;
                    skip_code = "profile".to_string();
                    skip_unknown = false;
                    continue;
                }
            }
        } else {
            None
        };
        if order_live[oi] {
            // The lifetimes leg verifies first and alone, so
            // its live failures refuse case (i) under the
            // lifetimes code even inside mixed selections;
            // the dma leg verifies next and alone under the
            // dma code; the remaining legs keep their
            // existing codes.
            let mut lt_caps: Vec<String> = Vec::new();
            let mut dm_caps: Vec<String> = Vec::new();
            let mut other_caps: Vec<String> = Vec::new();
            for cap in &ask.caps {
                if cap == CAP_OBJECT_LIFETIMES {
                    lt_caps.push(cap.clone());
                } else if cap == CAP_DMA_PATHS {
                    dm_caps.push(cap.clone());
                } else {
                    other_caps.push(cap.clone());
                }
            }
            let mut evidence: Vec<String> = Vec::new();
            if !lt_caps.is_empty() {
                let lt = verify_live_interfaces(root, &doc, &lt_caps);
                if !lt.ok {
                    if want_explicit {
                        return refuse_scan_live(
                            format!("live check failed: {}", lt.reason),
                            LIFETIMES_PROFILE_NOT_ADMITTED,
                            lt.unknown,
                        );
                    }
                    skip_reason = format!("live check failed: {}", lt.reason);
                    skip_code = LIFETIMES_PROFILE_NOT_ADMITTED.to_string();
                    skip_unknown = lt.unknown;
                    continue;
                }
                evidence.extend(lt.evidence);
            }
            if !dm_caps.is_empty() {
                let dm = verify_live_interfaces(root, &doc, &dm_caps);
                if !dm.ok {
                    if want_explicit {
                        return refuse_scan_live(
                            format!("live check failed: {}", dm.reason),
                            DMA_PROFILE_NOT_ADMITTED,
                            dm.unknown,
                        );
                    }
                    skip_reason = format!("live check failed: {}", dm.reason);
                    skip_code = DMA_PROFILE_NOT_ADMITTED.to_string();
                    skip_unknown = dm.unknown;
                    continue;
                }
                evidence.extend(dm.evidence);
            }
            // An undeclared hookless capability has no interface to verify.
            other_caps.retain(|cap| !undeclared_hookless(&doc, cap));
            if !other_caps.is_empty() {
                let live = verify_live_interfaces(root, &doc, &other_caps);
                if !live.ok {
                    if want_explicit {
                        if want_extra {
                            return refuse_scan_live(
                                format!("live check failed: {}", live.reason),
                                &live.code,
                                live.unknown,
                            );
                        }
                        out.ok = true;
                        out.kind = "partial".to_string();
                        out.reason = format!(
                            "explicit {} (reference, live check failed: {})",
                            doc.profile_id, live.reason
                        );
                        out.profile = doc;
                        apply_hook(&mut out, &admitted);
                        out.object_sha = sha.clone();
                        out.ring_bytes = ring;
                        out.elf = elf.clone();
                        out.selected_caps = selected.clone();
                        return out;
                    }
                    skip_reason = format!("live check failed: {}", live.reason);
                    skip_code = live_skip_code(&live.code);
                    skip_unknown = live.unknown;
                    continue;
                }
                evidence.extend(live.evidence);
            }
            out.layout_evidence = evidence;
            let measured = measure_binding(
                root,
                &kernel.release,
                admitted.as_ref().map(|a| a.raw.as_slice()),
            );
            out.ok = true;
            out.kind = "candidate".to_string();
            out.reason = format!(
                "candidate {}: live interfaces verified (profile unvalidated)",
                doc.profile_id
            );
            out.profile = doc;
            apply_hook(&mut out, &admitted);
            out.object_sha = sha.clone();
            out.ring_bytes = ring;
            out.elf = elf.clone();
            out.measured_config = measured.config;
            out.measured_config_src = measured.config_src;
            out.measured_btf = measured.btf;
            out.measured_format = measured.format;
            out.measured_image = measured.image;
            out.measured_image_bid = measured.image_bid;
            out.selected_caps = selected.clone();
            out.channels = vec![
                ("lc".to_string(), channel_state(want_lc, &lc)),
                ("cp".to_string(), channel_state(want_cp, &cp)),
            ];
            return out;
        }
        let parsed = parse_narrow_note(&doc.identity.source.note);
        if !parsed.ok {
            if want_explicit {
                if want_extra {
                    return refuse_scan(format!("binding failed: {}", parsed.message));
                }
                // Unparseable bindings are never validated,
                // whatever the document status claims: without
                // a parsed note no identity check ran. Both
                // statuses proceed as unbound partials with
                // wording that reserves "validated" for
                // successful binding checks.
                out.ok = true;
                out.kind = "partial".to_string();
                if doc.status == "validated" {
                    out.reason = format!("explicit {} (unbound, no bindings)", doc.profile_id);
                } else {
                    out.reason = format!("explicit {} (reference, no bindings)", doc.profile_id);
                }
                out.profile = doc;
                apply_hook(&mut out, &admitted);
                out.object_sha = sha.clone();
                out.ring_bytes = ring;
                out.elf = elf.clone();
                out.selected_caps = selected.clone();
                return out;
            }
            skip_reason = format!("binding failed: {}", parsed.message);
            skip_code = "profile".to_string();
            skip_unknown = false;
            continue;
        }
        // A named doc with bindings takes a hookless-only request:
        // nothing attaches, so nothing is bound and the grade says so.
        if want_explicit && admitted.is_none() && !want_extra {
            out.ok = true;
            out.kind = "partial".to_string();
            out.reason = format!(
                "explicit {} (nothing attaches, bindings not checked)",
                doc.profile_id
            );
            out.profile = doc;
            out.object_sha = sha.clone();
            out.ring_bytes = ring;
            out.elf = elf.clone();
            out.selected_caps = selected.clone();
            return out;
        }
        // Binding-checked paths (validated, receipt, narrow
        // note) verify attempt-channel artifacts a hookless
        // request never admits: without an attempt hook
        // there is nothing to bind, so the check fails
        // closed with a hookless reason instead of running
        // against empty bytes.
        let bound = match admitted.as_ref() {
            Some(a) => check_binding(
                root,
                &kernel.release,
                &doc,
                &a.hook,
                &sha,
                ring,
                &a.raw,
                &lc.sha,
                lc.ring,
                &cp.sha,
                cp.ring,
                want_lc,
                want_cp,
            ),
            None => BindingOut {
                ok: false,
                reason: "hookless request cannot verify attempt bindings".to_string(),
                ..Default::default()
            },
        };
        if !bound.ok {
            if want_explicit {
                return refuse_scan(format!("binding failed: {}", bound.reason));
            }
            skip_reason = format!("binding failed: {}", bound.reason);
            skip_code = "profile".to_string();
            skip_unknown = false;
            continue;
        }
        out.ok = true;
        if doc.status == "validated" {
            out.kind = "validated".to_string();
            out.reason = format!("validated {}: bindings hold", doc.profile_id);
        } else if order_receipt[oi] {
            out.kind = "local-auto".to_string();
            out.reason = format!(
                "local-auto {}: receipt verified, bindings hold",
                doc.profile_id
            );
        } else {
            out.kind = "candidate".to_string();
            out.reason = format!(
                "candidate {}: bindings hold (profile unvalidated)",
                doc.profile_id
            );
        }
        out.profile = doc;
        apply_hook(&mut out, &admitted);
        out.object_sha = sha.clone();
        out.ring_bytes = ring;
        out.elf = elf.clone();
        out.measured_config = bound.config;
        out.measured_config_src = bound.config_src;
        out.measured_btf = bound.btf;
        out.measured_format = bound.format;
        out.measured_image = bound.image;
        out.measured_image_bid = bound.image_bid;
        out.selected_caps = selected.clone();
        out.channels = vec![
            ("lc".to_string(), channel_state(want_lc, &lc)),
            ("cp".to_string(), channel_state(want_cp, &cp)),
        ];
        return out;
    }
    // Scan mode only: explicit always returns inside the loop.
    if want_extra {
        if bridge_sha.is_empty() && saw_noted_bridge_mismatch {
            return refuse_scan_live(
                "bridge unchecked: cannot verify receipts".to_string(),
                "bridge-unchecked",
                true,
            );
        }
        if skip_reason.is_empty() {
            return refuse_scan("no profile satisfies requested capabilities".to_string());
        }
        let docs: Vec<&Profile> = order.iter().map(|i| &candidates[*i]).collect();
        if docs
            .iter()
            .all(|doc| !selection_gap(doc, &ask.caps).is_empty())
        {
            skip_reason = scan_gap(&docs, &ask.caps, &detect_environment(&gate_reader)).0;
        }
        // Default lifetimes binding needs validated
        // standing: when nothing bound and the leg was
        // requested by default, the lifetimes leg is
        // determinative, so the refusal keeps case (i)
        // with the underlying reason.
        let code = if want_lifetimes && !want_explicit {
            LIFETIMES_PROFILE_NOT_ADMITTED.to_string()
        } else {
            skip_code
        };
        return refuse_scan_live(skip_reason, &code, skip_unknown);
    }
    // The fallback skips the in-loop checks, so it takes the
    // first doc whose declarations and tracing bindings hold:
    // never one that marks a hookless capability unsupported or
    // declares it with hooks that bind nothing. Attempt-trace
    // never gaps either check (legacy hook selection below),
    // so its fallback is the first doc.
    let Some(first) = candidates
        .iter()
        .find(|doc| static_gap(doc, &ask.caps).is_empty())
        .cloned()
    else {
        let docs: Vec<&Profile> = candidates.iter().collect();
        let (gap, doc) = scan_gap(&docs, &ask.caps, &detect_environment(&gate_reader));
        return refuse_binding(doc, &ask.caps, gap);
    };
    let admitted: Option<AdmittedHook> = if want_attempt_hook {
        match admit_hook(root, &first) {
            Ok(admitted) => Some(admitted),
            Err(perr) => return refuse_scan(perr),
        }
    } else {
        None
    };
    out.ok = true;
    out.kind = "partial".to_string();
    let mut had_validated = false;
    for candidate in &candidates {
        if candidate.status == "validated" {
            had_validated = true;
            break;
        }
    }
    if saw_bridge_mismatch {
        out.reason = format!("partial {}: receipt bridge mismatch", first.profile_id);
    } else if had_validated {
        out.reason = format!("partial {}: narrow identity unverified", first.profile_id);
    } else {
        out.reason = format!("partial {}: no validated profile", first.profile_id);
    }
    out.profile = first;
    apply_hook(&mut out, &admitted);
    out.object_sha = sha.clone();
    out.ring_bytes = ring;
    out.elf = elf.clone();
    out.selected_caps = selected.clone();
    out
}

/// Resolve one channel's object bytes: explicit path wins verbatim, else the linked-in artifact.
///
/// Shared by record admission and doctor load-check so both judge the
/// same bytes under zero-config.
pub(crate) fn resolve_channel_object(path: &str, kind: &str) -> Result<Vec<u8>, ()> {
    if !path.is_empty() {
        return read_host_file(path, "object", MAX_NARROW_OBJECT_BYTES).map_err(|_| ());
    }
    embedded_object(kind).map(|b| b.to_vec()).ok_or(())
}
/// Sha256 of the resolved bridge, else "" when unreadable.
///
/// Load-check admission binds receipts to the resolved
/// bridge bytes; an unresolvable bridge leaves every
/// receipt unchecked.
pub fn loadcheck_bridge_sha(bridge: &str, has_bridge: bool) -> String {
    let path = resolve_bridge(bridge, has_bridge);
    let snap = open_bridge_snapshot(&path);
    snap.sha.clone()
}

/// Explicit --bridge verbatim, else zero-config discovery.
///
/// Thin delegate over discover_bridge: the ambient env
/// value, live uids, and kernel-resolved executable path
/// feed the pure order. Never argv[0], PATH, or the working directory.
pub fn resolve_bridge(bridge: &str, has_bridge: bool) -> String {
    let exe_path = readlink_self().unwrap_or_default();
    let env_value = std::env::var("LMB_NATIVE_LIB").unwrap_or_default();
    discover_bridge(bridge, has_bridge, &env_value, live_uids(), &exe_path)
}

/// Explicit object path verbatim, else the linked-in artifact.
///
/// `kind` is attempt, lifecycle, or copy. An explicit
/// path wins unprobed; otherwise "" names the embedded
/// object bytes the loader carries.
pub fn resolve_object(explicit: &str) -> String {
    let has_explicit = !explicit.is_empty();
    discover_object("", explicit, has_explicit, "")
}

/// Live boot id when present and well-formed, else None.
fn read_boot_id(root: &str) -> Option<String> {
    let mut raw = read_host_file(
        &join_root(root, "/proc/sys/kernel/random/boot_id"),
        "boot_id",
        4096,
    )
    .ok()?;
    while !raw.is_empty() && raw[raw.len() - 1] == 0x0A {
        raw.pop();
    }
    if raw.is_empty() {
        return None;
    }
    let text = String::from_utf8(raw).ok()?;
    check_opaque_id(&text).ok()?;
    Some(text)
}

/// The decision, and where its profile came from. One item: the
/// session keeps a limited number of them.
fn decision_item(decision: &ScanDecision) -> EvidenceItem {
    let doc = &decision.profile;
    // A long reason must not push the digest over the text limit.
    let mut text = truncate_text(&decision.reason, 384);
    if !doc.origin.is_empty() {
        text += &format!("; profile {} sha256:{}", doc.origin, doc.sha256);
    }
    value_item("profile.decision".to_string(), text)
}

/// A profile id, and where the document came from when one was named.
fn named_id(profile_id: &str, document_source: &str) -> String {
    if document_source.is_empty() {
        profile_id.to_string()
    } else {
        format!("{profile_id}; profile {document_source}")
    }
}

fn value_item(source: String, value: String) -> EvidenceItem {
    EvidenceItem {
        item_type: "provenance".to_string(),
        source,
        interpretation: value,
    }
}

/// Attempt-loss items from the live check: its result, plus a bound
/// item unless the kernel was seen to count skipped programs.
pub fn attempt_loss_evidence(release: &str, check: &LossCheck) -> Vec<EvidenceItem> {
    let mut out = vec![value_item(
        "attempt.loss_check".to_string(),
        check.provenance(),
    )];
    if check.lower_bound() {
        out.push(EvidenceItem {
            item_type: "attempt-loss-bound".to_string(),
            source: format!("kernel {release}"),
            interpretation: check.reason(),
        });
    }
    out
}

/// Append one present channel's hash and ring provenance.
///
/// Lifecycle and copy channels report the identical pair
/// (``<name>.object.sha256``, ``<name>.ring.bytes``);
/// absent channels append nothing.
fn append_channel_evidence(evidence: &mut Vec<EvidenceItem>, name: &str, channel: &ExtraChannel) {
    if !channel.present {
        return;
    }
    evidence.push(value_item(
        format!("{name}.object.sha256"),
        channel.object_sha.clone(),
    ));
    evidence.push(value_item(
        format!("{name}.ring.bytes"),
        format!("{}", channel.ring_bytes),
    ));
}

/// Append one layout item per checked CO-RE layout line.
///
/// Each line was verified against kernel BTF by the live
/// layout check; the item names that source.
fn append_layout_evidence(evidence: &mut Vec<EvidenceItem>, lines: &[String]) {
    for (i, line) in lines.iter().enumerate() {
        // Two capabilities can check the same layout; one item says it.
        if lines[..i].contains(line) {
            continue;
        }
        evidence.push(EvidenceItem {
            item_type: "layout".to_string(),
            source: "kernel BTF".to_string(),
            interpretation: line.clone(),
        });
    }
}

/// One provenance item from a measured live identity.
///
/// Valued reads render their bare hex; anything else is
/// an explicit unavailable marker, never empty or zero.
/// Empty states mean no binding ran (partial decisions);
/// other states carry the read failure reason.
pub fn render_provenance(source: &str, v: &LiveValue) -> EvidenceItem {
    let mut item = EvidenceItem {
        item_type: "provenance".to_string(),
        source: source.to_string(),
        interpretation: String::new(),
    };
    if v.state == "value" {
        item.interpretation = v.value.clone();
    } else if v.state.is_empty() {
        item.interpretation = "unavailable: narrow identity unverified".to_string();
    } else if v.detail.is_empty() {
        item.interpretation = format!("unavailable: {}", v.state);
    } else {
        item.interpretation = format!("unavailable: {}: {}", v.state, v.detail);
    }
    item
}

/// Armed journal channel: readiness plus staged object bytes.
struct JournalArmed {
    /// Admitted profile id.
    profile_id: String,
    /// Evidence class the admitted profile declares.
    evidence_class: String,
    /// Staged object bytes the native source loads.
    elf: Vec<u8>,
    /// Rebound evidence the decision matched.
    evidence: crate::capture::journal_admission::JournalRuntimeEvidence,
    /// `journal.exercise` provenance when the exercise was asked for.
    exercise: Option<String>,
}

/// Budget bounds shared by the ordinary and journal-only paths.
fn check_record_budget(max_events_bytes: u64) -> Option<RunResult> {
    if max_events_bytes < MIN_RECORD_BYTES {
        return Some(RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: format!("budget {max_events_bytes} below 131072"),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        });
    }
    if max_events_bytes > MAX_RECORD_BYTES {
        return Some(RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: format!("budget {max_events_bytes} above 4294967296"),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        });
    }
    None
}

/// Resolve the journal object bytes: an explicit path wins
/// verbatim and is never root-joined, else the embedded
/// channel artifact. Unreadable or absent resolves to None,
/// which refuses at the object binding.
pub(crate) fn resolve_journal_object(explicit: &str) -> Option<Vec<u8>> {
    if !explicit.is_empty() {
        return std::fs::read(explicit).ok();
    }
    embedded_object("journal").map(|bytes| bytes.to_vec())
}

/// Resolve the host object bytes for one bin: explicit
/// path bytes verbatim, else the embedded object for
/// the binding's bin. An empty provisional bin resolves
/// no object (the status gate refuses first anyway).
pub(crate) fn resolve_host_object(explicit: &str, bin: &str) -> Option<Vec<u8>> {
    if !explicit.is_empty() {
        return std::fs::read(explicit).ok();
    }
    if bin.is_empty() {
        return None;
    }
    embedded_object(bin).map(|bytes| bytes.to_vec())
}

/// Strip the journal cap from a mixed capability list.
fn strip_journal_caps(capabilities: &str) -> String {
    capabilities
        .split(',')
        .filter(|item| *item != CAP_CONVERSION_JOURNAL)
        .collect::<Vec<_>>()
        .join(",")
}

/// Refusal code when the hooks miss what the sev-guest reload causes.
pub const JOURNAL_EXERCISE_FAILED: &str = "journal_exercise_failed";

/// Run the opt-in sev-guest exercise; Ok carries the provenance text.
///
/// Only on an identified SEV-SNP guest. A failed exercise refuses before
/// any output; one that cannot run here is recorded and the capture goes on.
fn run_sev_guest_exercise(
    root: &str,
    ready: &JournalReadiness,
    elf: &[u8],
) -> Result<String, Box<RunResult>> {
    use crate::capture::journal_exercise::{Exercise, SysModules, exercise_sev_guest};
    let refuse = |code: &str, diagnostic: String, fix: &str| {
        Box::new(RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic,
            fix: fix.to_string(),
            code: code.to_string(),
            unknown: false,
            trusted: true,
        })
    };
    if ready.evidence.guest_tech != "snp" || !ready.evidence.guest_conflict.is_empty() {
        return Err(refuse(
            JOURNAL_EXERCISE_FAILED,
            "--exercise-sev-guest needs an identified SEV-SNP guest".to_string(),
            "drop --exercise-sev-guest on this guest",
        ));
    }
    let mut journal = NativeJournalKernel::new();
    journal.setup(elf.to_vec(), journal_owned_module_stable());
    let mut modules = SysModules::new(root);
    let mut clock = MonoClock::new();
    let outcome = exercise_sev_guest(&mut journal, &mut modules, &mut clock);
    if let Exercise::Failed(why) = &outcome {
        return Err(refuse(
            JOURNAL_EXERCISE_FAILED,
            format!("sev-guest exercise failed: {why}"),
            "the journal hooks may not see conversions on this kernel; record without the exercise only if you accept that",
        ));
    }
    Ok(outcome.provenance())
}

/// Admission evidence of one ordinary run, in capture order.
fn run_evidence(
    decision: &ScanDecision,
    release: &str,
    guest: &GuestInfo,
    compiled_out: bool,
    loss: Option<&LossCheck>,
    bridge: &LiveValue,
    armed: Option<&JournalArmed>,
) -> Vec<EvidenceItem> {
    let mut evidence = Vec::new();
    evidence.push(decision_item(decision));
    if compiled_out {
        evidence.push(value_item(
            "clock.time_namespace".into(),
            "compiled-out.builtin-proc-config".into(),
        ));
    }
    evidence.push(value_item(
        "object.sha256".to_string(),
        decision.object_sha.clone(),
    ));
    evidence.push(value_item(
        "ring.bytes".to_string(),
        format!("{}", decision.ring_bytes),
    ));
    evidence.push(value_item(
        "capabilities.selected".to_string(),
        decision.selected_caps.clone(),
    ));
    if let Some(check) = loss {
        evidence.extend(attempt_loss_evidence(release, check));
    }
    for (word, channel) in &decision.channels {
        append_channel_evidence(&mut evidence, word, channel);
    }
    append_layout_evidence(&mut evidence, &decision.layout_evidence);
    if release.is_empty() {
        evidence.push(value_item(
            "kernel.release".to_string(),
            "unavailable: release unknown".to_string(),
        ));
    } else {
        evidence.push(value_item(
            "kernel.release".to_string(),
            release.to_string(),
        ));
    }
    evidence.extend(stated_isolation_item(guest));
    evidence.push(render_provenance(
        "kernel.build_id",
        &decision.measured_image_bid,
    ));
    evidence.push(render_provenance(
        "config.sha256",
        &decision.measured_config,
    ));
    let mut config_src = LiveValue {
        state: String::new(),
        value: String::new(),
        detail: String::new(),
    };
    if !decision.measured_config_src.is_empty() {
        config_src.state = "value".to_string();
        config_src.value = decision.measured_config_src.clone();
    }
    evidence.push(render_provenance("config.src", &config_src));
    evidence.push(render_provenance("btf.sha256", &decision.measured_btf));
    evidence.push(render_provenance(
        "format.sha256",
        &decision.measured_format,
    ));
    evidence.push(render_provenance("image.sha256", &decision.measured_image));
    evidence.push(render_provenance("bridge.sha256", bridge));
    evidence.push(value_item(
        "bridge.abi".to_string(),
        "abi-v1 (required)".to_string(),
    ));
    if let Some(armed) = armed {
        push_journal_evidence(&mut evidence, &armed.profile_id, &armed.evidence);
        if let Some(text) = &armed.exercise {
            evidence.push(value_item("journal.exercise".to_string(), text.clone()));
        }
    }
    evidence
}

/// Record the rebound journal evidence on the run.
fn push_journal_evidence(
    evidence: &mut Vec<EvidenceItem>,
    profile_id: &str,
    rebound: &crate::capture::journal_admission::JournalRuntimeEvidence,
) {
    evidence.push(value_item(
        "journal.profile_id".to_string(),
        named_id(profile_id, &rebound.document_source),
    ));
    evidence.push(value_item(
        "journal.source".to_string(),
        format!(
            "{}/{}/{}",
            rebound.release, rebound.architecture, rebound.page_size
        ),
    ));
    evidence.push(value_item(
        "journal.config.sha256".to_string(),
        rebound.config_sha256.clone(),
    ));
    evidence.push(value_item(
        "journal.btf.sha256".to_string(),
        rebound.btf_sha256.clone(),
    ));
    evidence.push(value_item(
        "journal.object.sha256".to_string(),
        rebound.object_sha256.clone(),
    ));
    // The rebound guest verdict behind the runtime leg; unknown
    // when undetectable (profiles declaring no technology
    // record whatever the host showed, unjudged).
    let technology = if rebound.guest_tech.is_empty() {
        "unknown".to_string()
    } else if rebound.guest_conflict.is_empty() {
        rebound.guest_tech.clone()
    } else {
        format!("{}+conflict", rebound.guest_tech)
    };
    evidence.push(value_item(
        "journal.runtime.technology".to_string(),
        technology,
    ));
    if rebound.live_hooks == Some(Ok(())) {
        evidence.push(value_item(
            "journal.checks".to_string(),
            "passed on this kernel: hook signatures, one symbol per hook, packaged object"
                .to_string(),
        ));
    }
}

/// Run one admitted journal-only capture.
///
/// Owned-module stability asserted by shipping record.
///
/// Always false: no owned module is asserted on the
/// recording host, so owned-module caller labels stay
/// unresolved (zeroed) on both the journal-only and the
/// mixed path. The conversion oracle witness relies on this
/// shape: driven tuples carry unresolved callers and are
/// attributed by window-bound exact ordered tuple-sequence
/// agreement plus the window-bound independent tracer
/// counters, never by an owned label. Any future verified
/// stability flips this one decision (with its proof) and
/// re-pins the witness.
pub(crate) fn journal_owned_module_stable() -> bool {
    false
}

/// The guest verdict admission read, as the capture header records it.
/// An unread verdict stays unknown.
fn rebound_guest(tech: &str, conflict: &str) -> GuestInfo {
    GuestInfo {
        tech: if tech.is_empty() { "unknown" } else { tech }.to_string(),
        signals: Vec::new(),
        asserted: false,
        conflict: conflict.to_string(),
    }
}

/// Collector settings for a journal-only run.
pub(crate) fn journal_only_config(
    root: &str,
    opts: &RecordOptions,
    ready: &JournalReadiness,
    exercise: Option<String>,
) -> CollectorConfig {
    let mut cfg = CollectorConfig {
        duration_s: opts.duration_s,
        max_events_bytes: opts.max_events_bytes,
        output: opts.output.clone(),
        profile_id: ready.profile_id.clone(),
        pid: std::process::id() as i64,
        has_journal: true,
        journal_only: true,
        journal_callers: opts.journal_callers,
        journal_profile: ready.profile_id.clone(),
        journal_evidence_class: ready.evidence_class.clone(),
        strict: opts.strict,
        has_attempt: false,
        guest: rebound_guest(&ready.evidence.guest_tech, &ready.evidence.guest_conflict),
        ..Default::default()
    };
    if let Some(boot_id) = read_boot_id(root) {
        cfg.has_boot_id = true;
        cfg.boot_id = boot_id;
    }
    cfg.evidence.push(value_item(
        "kernel.release".to_string(),
        ready.evidence.release.clone(),
    ));
    push_journal_evidence(&mut cfg.evidence, &ready.profile_id, &ready.evidence);
    if let Some(text) = exercise {
        cfg.evidence
            .push(value_item("journal.exercise".to_string(), text));
    }
    cfg
}

/// Budget and time-namespace gates mirror the ordinary path;
/// ordinary profiles and receipts do not apply (the kernel
/// floor already applied at admission; capability failures
/// surface as prepare/attach refusals instead). No
/// load-replay tail: journal failures are fixed messages
/// with no verifier text to recover.
fn run_journal_only<W: WriterSource>(
    root: &str,
    opts: &RecordOptions,
    writer: &mut W,
    ready: JournalReadiness,
    elf: Vec<u8>,
    exercise: Option<String>,
) -> RunResult {
    if let Some(refusal) = check_record_budget(opts.max_events_bytes) {
        return refusal;
    }
    let timens = check_timens_live();
    if !timens.ok {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "time namespace unverifiable".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    if timens.offset {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "time namespace offset present".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    let cfg = journal_only_config(root, opts, &ready, exercise);
    let mut kernel =
        AyaKernel::with_channels(Vec::new(), "", "", Vec::new(), false, Vec::new(), false);
    let mut journal = NativeJournalKernel::new();
    journal.setup(elf, journal_owned_module_stable());
    let mut clock = MonoClock::new();
    let mut signal = LiveSignalSource::new();
    let mut collector = Collector::new(cfg);
    let mut lifetimes = NativeLifetimes::new();
    let mut dma = NativeDma::new();
    let mut buffers = NativeBuffers::new();
    collector.run_with_journal(
        &mut kernel,
        &mut journal,
        &mut lifetimes,
        &mut dma,
        &mut buffers,
        &mut clock,
        &mut signal,
        writer,
    )
}

/// Collector settings for a host-only run.
pub(crate) fn host_only_config(
    root: &str,
    opts: &RecordOptions,
    ready: &HostReadiness,
) -> CollectorConfig {
    let mut cfg = CollectorConfig {
        duration_s: opts.duration_s,
        max_events_bytes: opts.max_events_bytes,
        output: opts.output.clone(),
        profile_id: ready.profile_id.clone(),
        pid: std::process::id() as i64,
        strict: opts.strict,
        has_attempt: false,
        host_loader: host_loader_for_bin(&ready.bin),
        host_cell: ready.cell.clone(),
        host_profile: ready.profile_id.clone(),
        guest: rebound_guest(&ready.evidence.guest_tech, &ready.evidence.guest_conflict),
        ..Default::default()
    };
    if let Some(boot_id) = read_boot_id(root) {
        cfg.has_boot_id = true;
        cfg.boot_id = boot_id;
    }
    cfg.evidence.push(value_item(
        "kernel.release".to_string(),
        ready.evidence.release.clone(),
    ));
    push_host_evidence(&mut cfg.evidence, &ready.profile_id, &ready.evidence);
    cfg
}

/// Host-only execution: the admitted bin object loads
/// behind the budget guard with the preflighted offsets
/// and the absent-optional skip set, then the collector
/// runs its host path. Mirrors the journal-only run one
/// channel over.
fn run_host_only<W: WriterSource>(
    root: &str,
    opts: &RecordOptions,
    writer: &mut W,
    ready: HostReadiness,
    elf: Vec<u8>,
) -> RunResult {
    if let Some(refusal) = check_record_budget(opts.max_events_bytes) {
        return refusal;
    }
    let timens = check_timens_live();
    if !timens.ok {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "time namespace unverifiable".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    if timens.offset {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "time namespace offset present".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    let cfg = host_only_config(root, opts, &ready);
    let mut host = NativeHost::new();
    host.setup(elf, host_loader_for_bin(&ready.bin));
    host.set_preflighted_birth(ready.birth_offset);
    host.set_preflighted_formats(ready.format_offsets.clone());
    let skipped: Vec<String> = ready
        .evidence
        .hook_inventory
        .iter()
        .filter(|verdict| !verdict.ok)
        .filter_map(|verdict| verdict.hook.strip_prefix("hyperv:").map(str::to_string))
        .collect();
    host.set_skip_events(skipped);
    let mut clock = MonoClock::new();
    let mut signal = LiveSignalSource::new();
    let mut collector = Collector::new(cfg);
    collector.run_with_host(&mut host, ready, &mut clock, &mut signal, writer)
}

/// Record the rebound host evidence on the run.
fn push_host_evidence(
    evidence: &mut Vec<EvidenceItem>,
    profile_id: &str,
    rebound: &HostRuntimeEvidence,
) {
    evidence.push(value_item(
        "host.profile_id".to_string(),
        named_id(profile_id, &rebound.document_source),
    ));
    evidence.push(value_item(
        "host.source".to_string(),
        format!(
            "{}/{}/{}",
            rebound.release, rebound.architecture, rebound.page_size
        ),
    ));
    evidence.push(value_item(
        "host.config.sha256".to_string(),
        rebound.config_sha256.clone(),
    ));
    evidence.push(value_item(
        "host.btf.sha256".to_string(),
        rebound.btf_sha256.clone(),
    ));
    evidence.push(value_item(
        "host.object.sha256".to_string(),
        rebound.object_sha256.clone(),
    ));
    let technology = if rebound.guest_tech.is_empty() {
        "unknown".to_string()
    } else if rebound.guest_conflict.is_empty() {
        rebound.guest_tech.clone()
    } else {
        format!("{}+conflict", rebound.guest_tech)
    };
    evidence.push(value_item(
        "host.runtime.technology".to_string(),
        technology,
    ));
    if rebound.live_hooks == Some(Ok(())) {
        evidence.push(value_item(
            "host.checks".to_string(),
            "passed on this kernel: hook signature, one symbol, es_result values, packaged object"
                .to_string(),
        ));
    }
}

/// What the hypervisor states about isolation, for the capture.
fn stated_isolation_item(guest: &GuestInfo) -> Option<EvidenceItem> {
    let stated = stated_isolation(guest)?;
    let unread = if guest_source_unread(guest) {
        GUEST_SOURCE_UNREAD
    } else {
        ""
    };
    Some(value_item(
        HYPERVISOR_ISOLATION.to_string(),
        format!("{stated} (stated by the hypervisor, not attested){unread}"),
    ))
}

/// Map one requested exposure capability to its platform
/// cell, or refuse when the environment verdict cannot
/// map. Proven Hyper-V isolation names the `hyper-v`
/// cell; a proven-absent bus defers to the guest mapping.
///
/// Empty string when the capability was not requested.
/// Each exposure capability maps independently; a mixed
/// request refuses as a whole on the first unmappable
/// channel.
fn exposure_cell(
    caps: &[String],
    cap: &str,
    guest: &GuestInfo,
    hyperv: &HypervInfo,
) -> Result<String, String> {
    if !caps.iter().any(|candidate| candidate == cap) {
        return Ok(String::new());
    }
    match platform_cell_for_capability(cap, guest, hyperv) {
        Some(cell) => Ok(cell.to_string()),
        None => Err(unknown_cell_reason(cap, guest)),
    }
}

/// Platform cell of each exposure channel, empty when not requested.
struct ExposureCells {
    census: String,
    mapping: String,
    context: String,
    lifetimes: String,
    dma: String,
    buffers: String,
}

/// Collector settings for one admitted selection: every channel records
/// the admitted profile and the platform cell the guest maps to.
fn collector_config(
    root: &str,
    opts: &RecordOptions,
    caps: &[String],
    decision: &ScanDecision,
    cells: ExposureCells,
    lifetimes_profile: String,
) -> CollectorConfig {
    // Live captures sample the default SWIOTLB pool counters at
    // start, periodically, and close; unreadable counters stay
    // in the samples as unavailable halves, never as failed runs.
    CollectorConfig {
        duration_s: opts.duration_s,
        max_events_bytes: opts.max_events_bytes,
        output: opts.output.clone(),
        profile_id: decision.profile.profile_id.clone(),
        grade: decision.kind.clone(),
        off_loc: decision.off_loc,
        off_size: decision.off_size,
        off_force: decision.off_force,
        off_fixed_end: decision.off_fixed_end,
        has_pool_sample: true,
        pid: std::process::id() as i64,
        has_ring_bytes: true,
        ring_bytes: decision.ring_bytes as u32,
        has_lifecycle: decision.channel("lc").present,
        lifecycle_ring_bytes: decision.channel("lc").ring_bytes as u32,
        has_copy: decision.channel("cp").present,
        copy_ring_bytes: decision.channel("cp").ring_bytes as u32,
        has_device_filter: opts.has_device,
        device_filter: opts.device.clone(),
        strict: opts.strict,
        census_cell: cells.census,
        mapping_cell: cells.mapping,
        // The scan follows the evidence root the cell
        // came from: a fixture root must never receive
        // live-host facts under its guest cell.
        mapping_root: root.to_string(),
        context_cell: cells.context,
        // The resample follows the same root for the
        // same reason.
        context_root: root.to_string(),
        // The traversal follows the same root for the
        // same reason.
        direct_map_root: root.to_string(),
        // The same root again: never facts of another guest.
        guest_facts_root: Some(root.to_string()),
        has_attempt: caps.iter().any(|cap| cap == CAP_ATTEMPT_TRACE),
        has_lifetimes: caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES),
        lifetimes_cell: cells.lifetimes,
        lifetimes_profile,
        has_dma: caps.iter().any(|cap| cap == CAP_DMA_PATHS),
        dma_cell: cells.dma,
        dma_profile: decision.profile.profile_id.clone(),
        has_buffers: caps.iter().any(|cap| cap == CAP_SHARED_BUFFERS),
        buffers_cell: cells.buffers,
        buffers_profile: decision.profile.profile_id.clone(),
        ..Default::default()
    }
}

/// True when a journal-ready request takes the ordinary
/// path (journal armed): attempts always do, as does the
/// combined journal-plus-lifetimes envelope. Other exposure
/// mixes never reach here: the entry point refuses them
/// before admission.
fn journal_takes_ordinary_path(selection_attempts: bool, caps: &[String]) -> bool {
    selection_attempts || caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES)
}

/// Run admission plus collection; return the raw outcome.
///
/// `root` is the evidence root ("" for the live host) and
/// `profiles_dir` holds `manifest.txt`. Absent bridge
/// and object paths are discovered (explicit user input
/// wins verbatim and is never root-joined). Pre-run
/// refusals return exit 3 with an empty end reason and
/// the diagnostic unprefixed; the caller adds its verb
/// prefix. The collector runs only on approval, so
/// refusals create no BPF or output resource.
fn workload_refusal(reason: &str) -> RunResult {
    RunResult {
        exit_code: EXIT_REFUSAL,
        end_reason: String::new(),
        outcome: String::new(),
        diagnostic: reason.to_string(),
        fix: String::new(),
        code: "workload-receipt-unavailable".to_string(),
        unknown: false,
        trusted: true,
    }
}

/// Admit configured recording and run its bounded capture.
pub fn run_collector_with<W: WriterSource>(
    root: &str,
    profiles_dir: &str,
    mut opts: RecordOptions,
    writer: &mut W,
) -> RunResult {
    let selection = match collection_selection(
        &opts.capabilities,
        opts.journal_callers,
        opts.has_device,
        !opts.journal_object.is_empty(),
        opts.has_host_profile || !opts.host_object.is_empty(),
    ) {
        Ok(selection) => selection,
        Err(_) => {
            return RunResult {
                exit_code: EXIT_INVALID,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic: "invalid capability/journal selector".to_string(),
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: true,
            };
        }
    };
    // Unwired channels refuse before journal admission,
    // native setup, or output creation: standalone and
    // mixed requests alike never record a partial set.
    // (CLI parsing already rejected malformed lists, so a
    // failed re-parse here falls through untouched.)
    let precheck = parse_requested_caps(&opts.capabilities);
    let workload = if let Some(ms) = opts.observe_after_ms {
        if selection.journal && !journal_takes_ordinary_path(selection.attempts, &precheck.caps)
            || precheck.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES)
        {
            return workload_refusal(
                "the standalone journal and host recorders do not accept workload markers",
            );
        }
        let Some(ns) = ms
            .checked_mul(1_000_000)
            .filter(|ns| *ns != 0 && *ns <= crate::model::workload::MAX_FOLLOW_UP_NS)
        else {
            return workload_refusal("invalid workload follow-up duration");
        };
        match super::workload::WorkloadTracker::from_stdin(ns) {
            Ok(tracker) => Some(tracker),
            Err(_) => {
                return workload_refusal("workload completion input must be an owned stdin pipe");
            }
        }
    } else {
        None
    };
    if precheck.ok && !precheck.unwired.is_empty() {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: format!(
                "capability {} has no record channel",
                precheck.unwired.join(", ")
            ),
            fix: String::new(),
            code: "no-record-channel".to_string(),
            unknown: false,
            trusted: true,
        };
    }
    // Host interfaces record alone: any other capability
    // alongside refuses here, before admission, attach, or
    // output, on every entry path.
    if precheck.ok
        && precheck.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES)
        && precheck.caps.len() > 1
    {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic:
                "host interfaces cannot record with other selections: mixed envelope unsupported"
                    .to_string(),
            fix: String::new(),
            code: "mixed-envelope-unsupported".to_string(),
            unknown: false,
            trusted: true,
        };
    }
    // The session envelope carries exposure or a journal block,
    // except for the combined envelope (session 0.3.1), which
    // admits exactly journal-plus-lifetimes (plus legacy
    // channels). Any other exposure id mixed with journal
    // refuses here, before journal admission, attach, or
    // output.
    if selection.journal
        && precheck.caps.iter().any(|cap| {
            cap == CAP_CENSUS
                || cap == CAP_MAPPING_INVENTORY
                || cap == CAP_EXPOSURE_CONTEXT
                || cap == CAP_DMA_PATHS
                || cap == CAP_SHARED_BUFFERS
        })
    {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic:
                "journal and exposure selections cannot record together: mixed envelope unsupported"
                    .to_string(),
            fix: String::new(),
            code: "mixed-envelope-unsupported".to_string(),
            unknown: false,
            trusted: true,
        };
    }
    // Capabilities the ordinary stage decides: journal requests
    // strip the journal cap after the journal admits, so the
    // ordinary decision never sees it.
    let mut ordinary_caps = opts.capabilities.clone();
    // Armed journal channel: readiness plus the staged object
    // bytes the native source loads.
    let mut journal_armed: Option<JournalArmed> = None;
    if selection.journal {
        // Admission precedes all native and output creation:
        // discover the candidate, rebind runtime evidence at
        // dispatch time, and admit only on an exact match.
        // Refusals carry the bare frozen code plus the failed
        // gate; readiness arms the channel (journal-only runs
        // its own path, mixed requests fall through to ordinary
        // admission below).
        // The journal leg binds distinctly: an explicit
        // --journal-profile wins for mixed requests, else the
        // shared --profile (journal-only behavior unchanged).
        let (journal_selector, journal_has_selector) = if opts.has_journal_profile {
            (opts.journal_profile.as_str(), true)
        } else {
            (opts.profile.as_str(), opts.has_profile)
        };
        let binding =
            match select_journal_binding(profiles_dir, journal_selector, journal_has_selector) {
                Ok(binding) => binding,
                Err(failure) => {
                    return RunResult {
                        exit_code: EXIT_REFUSAL,
                        end_reason: String::new(),
                        outcome: String::new(),
                        diagnostic: JOURNAL_PROFILE_NOT_ADMITTED.to_string(),
                        fix: fix_for_discovery(failure),
                        code: String::new(),
                        unknown: false,
                        trusted: true,
                    };
                }
            };
        let elf = resolve_journal_object(&opts.journal_object);
        let evidence = gather_journal_evidence(root, elf.as_deref(), &binding);
        let sub = JournalSelection {
            attempts: false,
            journal: true,
            callers: selection.callers,
        };
        match admit_journal(sub, false, &binding, &evidence) {
            JournalDispatch::Refused(refusal) => {
                return RunResult {
                    exit_code: refusal.exit_code,
                    end_reason: String::new(),
                    outcome: String::new(),
                    diagnostic: refusal.reason,
                    fix: refusal.fix,
                    code: String::new(),
                    unknown: false,
                    trusted: true,
                };
            }
            JournalDispatch::Ready(ready) => {
                let exercise = if opts.exercise_sev_guest {
                    match run_sev_guest_exercise(root, &ready, elf.as_deref().unwrap_or_default()) {
                        Ok(text) => Some(text),
                        Err(refusal) => return *refusal,
                    }
                } else {
                    None
                };
                if !journal_takes_ordinary_path(selection.attempts, &precheck.caps) {
                    return run_journal_only(
                        root,
                        &opts,
                        writer,
                        ready,
                        elf.unwrap_or_default(),
                        exercise,
                    );
                }
                ordinary_caps = strip_journal_caps(&opts.capabilities);
                journal_armed = Some(JournalArmed {
                    profile_id: ready.profile_id.clone(),
                    evidence_class: ready.evidence_class.clone(),
                    elf: elf.unwrap_or_default(),
                    evidence: ready.evidence.clone(),
                    exercise,
                });
            }
        }
    }
    // Host admission precedes all native and output creation,
    // after the journal block: discover the candidate (an
    // explicit --host-profile wins, else the shared
    // --profile, else the built-in SNP binding), stage the
    // bin object, rebind runtime evidence at dispatch time,
    // and admit only on an exact match. The mix arm above
    // guarantees host-interfaces stands alone here.
    if precheck.ok && precheck.caps.iter().any(|cap| cap == CAP_HOST_INTERFACES) {
        let (host_selector, host_has_selector) = if opts.has_host_profile {
            (opts.host_profile.as_str(), true)
        } else {
            (opts.profile.as_str(), opts.has_profile)
        };
        let binding = match select_host_binding(profiles_dir, host_selector, host_has_selector) {
            Ok(binding) => binding,
            Err(failure) => {
                return RunResult {
                    exit_code: EXIT_REFUSAL,
                    end_reason: String::new(),
                    outcome: String::new(),
                    diagnostic: HOST_PROFILE_NOT_ADMITTED.to_string(),
                    fix: fix_for_host_discovery(failure),
                    code: String::new(),
                    unknown: false,
                    trusted: true,
                };
            }
        };
        let elf = resolve_host_object(&opts.host_object, &binding.host_bin);
        let evidence = gather_host_evidence(root, elf.as_deref(), &binding);
        match admit_host(HostSelection { host: true }, &binding, &evidence) {
            HostDispatch::Refused(refusal) => {
                return RunResult {
                    exit_code: refusal.exit_code,
                    end_reason: String::new(),
                    outcome: String::new(),
                    diagnostic: refusal.reason,
                    fix: refusal.fix,
                    code: String::new(),
                    unknown: false,
                    trusted: true,
                };
            }
            HostDispatch::Ready(ready) => {
                let preflight = host_preflight(root, &ready);
                if !preflight.ok {
                    return RunResult {
                        exit_code: EXIT_REFUSAL,
                        end_reason: String::new(),
                        outcome: String::new(),
                        diagnostic: HOST_PROFILE_NOT_ADMITTED.to_string(),
                        fix: preflight.reason,
                        code: String::new(),
                        unknown: false,
                        trusted: true,
                    };
                }
                let mut armed = ready;
                armed.birth_offset = preflight.birth_offset;
                armed.format_offsets = preflight.format_offsets;
                return run_host_only(root, &opts, writer, armed, elf.unwrap_or_default());
            }
        }
    }
    if let Some(refusal) = check_record_budget(opts.max_events_bytes) {
        return refusal;
    }
    // The statically linked loader needs no bridge file:
    // an empty bridge is the normal case, not a refusal.
    // The snapshot's open file description feeds the
    // admission hash and the provenance below, so no
    // pathname swap can slip a different bridge between
    // the receipt check and the run. An unreadable
    // bridge hashes to "": receipts cannot admit
    // local-auto, and provenance marks the identity
    // uncheckable.
    let bridge = resolve_bridge(&opts.bridge, opts.has_bridge);
    let snap = open_bridge_snapshot(&bridge);
    let bridge_sha = snap.sha.clone();
    let mut bridge_v = LiveValue {
        state: String::new(),
        value: String::new(),
        detail: String::new(),
    };
    if !bridge_sha.is_empty() {
        bridge_v.state = "value".to_string();
        bridge_v.value = bridge_sha.clone();
    } else if bridge.is_empty() {
        bridge_v.state = "uncheckable".to_string();
        bridge_v.detail = "no bridge file (statically linked loader)".to_string();
    } else {
        bridge_v.state = "uncheckable".to_string();
        bridge_v.detail = "bridge unreadable".to_string();
    }
    let object_path = resolve_object(&opts.object);
    let lc_object = resolve_object(&opts.lc_object);
    let cp_object = resolve_object(&opts.cp_object);
    let reader = match open_evidence_reader(root) {
        Ok(reader) => reader,
        Err(e) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic: format!("cannot open evidence: {e}"),
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
    };
    let env = detect_environment(&reader);
    // Exposure coverage names an exact platform cell: refuse
    // requests the guest verdict cannot map before
    // profiles, attach, or output. Other channels proceed;
    // a mixed request still refuses as a whole, never
    // records its wired half alone.
    let cell_fix = unknown_cell_remedy(&env.guest, &env.hyperv);
    let census_cell = match exposure_cell(&precheck.caps, CAP_CENSUS, &env.guest, &env.hyperv) {
        Ok(cell) => cell,
        Err(diagnostic) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic,
                fix: cell_fix.clone(),
                code: "profile".to_string(),
                unknown: false,
                trusted: true,
            };
        }
    };
    let mapping_cell = match exposure_cell(
        &precheck.caps,
        CAP_MAPPING_INVENTORY,
        &env.guest,
        &env.hyperv,
    ) {
        Ok(cell) => cell,
        Err(diagnostic) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic,
                fix: cell_fix.clone(),
                code: "profile".to_string(),
                unknown: false,
                trusted: true,
            };
        }
    };
    let context_cell = match exposure_cell(
        &precheck.caps,
        CAP_EXPOSURE_CONTEXT,
        &env.guest,
        &env.hyperv,
    ) {
        Ok(cell) => cell,
        Err(diagnostic) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic,
                fix: cell_fix.clone(),
                code: "profile".to_string(),
                unknown: false,
                trusted: true,
            };
        }
    };
    let dma_cell = match exposure_cell(&precheck.caps, CAP_DMA_PATHS, &env.guest, &env.hyperv) {
        Ok(cell) => cell,
        Err(diagnostic) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic,
                fix: cell_fix.clone(),
                code: "profile".to_string(),
                unknown: false,
                trusted: true,
            };
        }
    };
    let buffers_cell =
        match exposure_cell(&precheck.caps, CAP_SHARED_BUFFERS, &env.guest, &env.hyperv) {
            Ok(cell) => cell,
            Err(diagnostic) => {
                return RunResult {
                    exit_code: EXIT_REFUSAL,
                    end_reason: String::new(),
                    outcome: String::new(),
                    diagnostic,
                    fix: cell_fix.clone(),
                    code: "profile".to_string(),
                    unknown: false,
                    trusted: true,
                };
            }
        };
    // The cell resolves without refusing: binding failures keep
    // precedence (floor/status before runtime), so the runtime
    // leg below refuses only after the decision clears (i).
    let lifetimes_cell = exposure_cell(
        &precheck.caps,
        CAP_OBJECT_LIFETIMES,
        &env.guest,
        &env.hyperv,
    )
    .unwrap_or_default();
    let profiles = match load_profiles(profiles_dir) {
        Ok(profiles) => profiles,
        Err(e) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic: format!("cannot load profiles: {e}"),
                fix: String::new(),
                code: String::new(),
                unknown: false,
                trusted: false,
            };
        }
    };
    if opts.has_profile {
        opts.profile = explicit_profile(profiles_dir, &profiles, &opts.profile);
    }
    // The lifetimes static legs run here, after the journal
    // leg and before the privileged ordinary gates, refusing
    // case (i); the live binding legs run inside the full
    // decision, and the runtime leg runs after live binding
    // clears — each atomic with no attach or output.
    if let Some(refusal) = lifetimes_pre_decision(
        &precheck.caps,
        &env.kernel,
        &profiles,
        &opts.profile,
        opts.has_profile,
    ) {
        return refusal;
    }
    // Mixed journal requests arrive with the journal cap already
    // stripped: the ordinary decision sees ordinary caps only.
    let decision = decide_record(
        root,
        &env.kernel,
        &profiles,
        &opts.profile,
        opts.has_profile,
        &object_path,
        &lc_object,
        &cp_object,
        &ordinary_caps,
        profiles_dir,
        &bridge_sha,
    );
    if !decision.ok {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: decision.refusal.clone(),
            fix: decision.fix.clone(),
            code: decision.refusal_code.clone(),
            unknown: decision.refusal_unknown,
            trusted: true,
        };
    }
    // The lifetimes layout/object preflight runs after live
    // binding clears and before the runtime leg and any
    // loader call: the passive checks move ahead of
    // admission and startup, and the checked offset carries
    // into the loader. Any failure refuses case (i).
    let mut lifetimes_preflight_offset: Option<u64> = None;
    if precheck.caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        let preflight = lifetimes_preflight(root);
        if !preflight.ok {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic: preflight.reason.clone(),
                fix: String::new(),
                code: LIFETIMES_PROFILE_NOT_ADMITTED.to_string(),
                unknown: preflight.unknown,
                trusted: true,
            };
        }
        lifetimes_preflight_offset = Some(preflight.birth_offset);
    }
    // The lifetimes runtime leg judges only after live
    // binding clears: a binding failure above already
    // refused case (i), so reaching here with evidence the
    // selected document does not bind refuses case (ii)
    // before any loader call. An unselected document fails
    // closed through the undeclared arm.
    if precheck.caps.iter().any(|cap| cap == CAP_OBJECT_LIFETIMES) {
        let required = lifetimes_selected_required(
            &precheck.caps,
            &env.kernel,
            &profiles,
            &opts.profile,
            opts.has_profile,
        )
        .unwrap_or((String::new(), String::new(), String::new()));
        if let Some(refusal) =
            lifetimes_runtime_decision(&env.guest, &env.hyperv, &required.0, &required.1)
        {
            return refusal;
        }
    }
    // The dma geometry/offset preflight runs after live
    // binding clears and before any loader call: the
    // passive checks move ahead of admission and startup,
    // and the checked offsets carry into the loader. Any
    // failure refuses under the single dma code. Dma has
    // no runtime-technology leg: the ordinary host profile
    // binds the channel wherever live verification passes.
    let dma_scope = DmaScope::for_profile(&decision.profile.profile_id);
    let mut dma_preflight_offsets: Option<[u64; 3]> = None;
    if precheck.caps.iter().any(|cap| cap == CAP_DMA_PATHS) {
        let preflight = dma_preflight(root, dma_scope);
        if !preflight.ok {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic: preflight.reason.clone(),
                fix: String::new(),
                code: DMA_PROFILE_NOT_ADMITTED.to_string(),
                unknown: preflight.unknown,
                trusted: true,
            };
        }
        if dma_scope == DmaScope::Full {
            dma_preflight_offsets = Some(preflight.offsets);
        }
    }
    // The selected scope controls only whether a snapshot iterator is
    // requested. Shared object, event BTF, heap and tracepoint checks
    // remain identical and precede loader construction in both scopes.
    let mut buffers_preflight_offsets = None;
    if precheck.caps.iter().any(|cap| cap == CAP_SHARED_BUFFERS) {
        match buffers_gate(
            root,
            BuffersScope::for_profile(&decision.profile.profile_id),
        ) {
            Ok(offsets) => buffers_preflight_offsets = Some(offsets),
            Err(failure) => {
                return RunResult {
                    exit_code: EXIT_REFUSAL,
                    end_reason: String::new(),
                    outcome: String::new(),
                    diagnostic: failure.reason,
                    fix: String::new(),
                    code: BUFFERS_PROFILE_NOT_ADMITTED.to_string(),
                    unknown: failure.unknown,
                    trusted: true,
                };
            }
        }
    }
    let timens = crate::platform::clock::check_timens_for_record(&precheck.caps, root.is_empty());
    if !timens.ok {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "time namespace unverifiable".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    if timens.offset {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "time namespace offset present".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    // Offset probes gate attempt-channel runs only:
    // hookless requests admit no hook to probe.
    if selection.attempts
        && (decision.off_loc < 0
            || decision.off_size < 0
            || decision.off_force < 0
            || decision.off_fixed_end < 0)
    {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "admission did not probe offsets".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: true,
        };
    }
    // The lifetimes channel carries the SELECTED lifetimes
    // document id: the doc the runtime leg judged is the doc
    // coverage names. Unrequested selections keep the
    // ordinary decision's id, harmless with the channel off.
    let lifetimes_selected = lifetimes_selected_required(
        &precheck.caps,
        &env.kernel,
        &profiles,
        &opts.profile,
        opts.has_profile,
    );
    let cells = ExposureCells {
        census: census_cell,
        mapping: mapping_cell,
        context: context_cell,
        lifetimes: lifetimes_cell,
        dma: dma_cell,
        buffers: buffers_cell,
    };
    let mut cfg = collector_config(
        root,
        &opts,
        &precheck.caps,
        &decision,
        cells,
        lifetimes_selected
            .map(|selected| selected.2)
            .unwrap_or_else(|| decision.profile.profile_id.clone()),
    );
    if let Some(armed) = &journal_armed {
        cfg.has_journal = true;
        cfg.journal_only = false;
        cfg.journal_callers = opts.journal_callers;
        cfg.journal_profile = armed.profile_id.clone();
        cfg.journal_evidence_class = armed.evidence_class.clone();
    }
    if let Some(boot_id) = read_boot_id(root) {
        cfg.has_boot_id = true;
        cfg.boot_id = boot_id;
    }
    cfg.guest = env.guest.clone();
    let loss = cfg.has_attempt.then(check_live);
    if let Some(check) = &loss {
        cfg.attempt_loss_lower_bound = check.lower_bound();
        cfg.attempt_loss_reason = check.reason();
    }
    cfg.evidence = run_evidence(
        &decision,
        &env.kernel.release,
        &env.guest,
        timens.ok && !timens.message.is_empty(),
        loss.as_ref(),
        &bridge_v,
        journal_armed.as_ref(),
    );
    let mut kernel = AyaKernel::with_channels(
        decision.elf.clone(),
        &decision.tp_system,
        &decision.tp_event,
        decision.channel("lc").elf.clone(),
        decision.channel("lc").present,
        decision.channel("cp").elf.clone(),
        decision.channel("cp").present,
    );
    let mut clock = MonoClock::new();
    let mut signal = LiveSignalSource::new();
    let want_lifetimes = cfg.has_lifetimes;
    let want_dma = cfg.has_dma;
    let mut collector = Collector::new(cfg);
    collector.set_workload(workload);
    let mut journal = NativeJournalKernel::new();
    if let Some(armed) = &journal_armed {
        journal.setup(armed.elf.clone(), journal_owned_module_stable());
    }
    let mut lifetimes = NativeLifetimes::new();
    // Admission already verified the embedded object, so a
    // failed setup here fails closed before any loader call,
    // under the same binding code. The preflighted offset
    // carries into the loader, which writes it verbatim.
    if want_lifetimes && !lifetimes.setup_embedded() {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "no object: no lifetimes object available".to_string(),
            fix: String::new(),
            code: LIFETIMES_PROFILE_NOT_ADMITTED.to_string(),
            unknown: false,
            trusted: true,
        };
    }
    if want_lifetimes && let Some(offset) = lifetimes_preflight_offset {
        lifetimes.set_preflighted_offset(offset);
    }
    let want_buffers = precheck.caps.iter().any(|cap| cap == CAP_SHARED_BUFFERS);
    let mut dma = NativeDma::new();
    // Admission already verified the embedded object, so a
    // failed setup here fails closed before any loader call,
    // under the same binding code. The preflighted offsets
    // carry into the loader, which writes them verbatim.
    if want_dma && !dma.setup_embedded() {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "no object: no dma object available".to_string(),
            fix: String::new(),
            code: DMA_PROFILE_NOT_ADMITTED.to_string(),
            unknown: false,
            trusted: true,
        };
    }
    dma.set_scope(dma_scope);
    if want_dma && let Some(offsets) = dma_preflight_offsets {
        dma.set_preflighted_offsets(offsets);
    }
    let mut buffers = NativeBuffers::new();
    // Admission already verified the embedded object, so a
    // failed setup here fails closed before any loader call,
    // under the same binding code. The preflighted offsets
    // carry into the loader, which writes them verbatim.
    if want_buffers && !buffers.setup_embedded() {
        return RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "no object: no buffers object available".to_string(),
            fix: String::new(),
            code: BUFFERS_PROFILE_NOT_ADMITTED.to_string(),
            unknown: false,
            trusted: true,
        };
    }
    if want_buffers && let Some(offsets) = buffers_preflight_offsets {
        buffers.set_preflighted_offsets(offsets);
    }
    let mut out = if journal_armed.is_some() || want_lifetimes || want_dma || want_buffers {
        collector.run_with_journal(
            &mut kernel,
            &mut journal,
            &mut lifetimes,
            &mut dma,
            &mut buffers,
            &mut clock,
            &mut signal,
            writer,
        )
    } else {
        collector.run(&mut kernel, &mut clock, &mut signal, writer)
    };
    // Retain the bridge snapshot through the run above and
    // the load replay below: this explicit binding keeps
    // the fd open across the whole collection.
    let _snap = snap;
    let mut replay_lines = false;
    // One parse feeds routing, replay eligibility, and the stamp
    // below: the three read the same structure, never free text.
    let refusal = parse_load_refusal(&out.diagnostic);
    if is_load_errno_failure(refusal.as_ref()) {
        let fail_ch = load_fail_channel(refusal.as_ref());
        let diag: LoadDiag = if fail_ch == 1 {
            diagnose_load(&decision.channel("lc").elf, &lifecycle_program_names())
        } else if fail_ch == 2 {
            diagnose_load(&decision.channel("cp").elf, &copy_program_names())
        } else {
            diagnose_load(&decision.elf, &attempt_program_names())
        };
        for line in &diag.lines {
            out.diagnostic += &format!("\n{line}");
        }
        replay_lines = !diag.lines.is_empty();
    }
    stamp_parsed_refusal_code(&mut out, replay_lines, refusal.as_ref());
    out
}

/// Fix for a stamped load/attach refusal code: the shared remedy,
/// except a verifier rejection earns the evidence-aware text —
/// link-phase wording when the blamed segment failed linking an
/// already loaded program (the link step itself has no verifier
/// log), otherwise the
/// shared tail pointer when replay lines exist and the honest
/// lineless text when they do not. A refusal that yields no lines
/// (the blamed object loads fine, as in a link failure) fails
/// honest here, never silent with a promise of absent lines.
fn refusal_fix(code: &str, replay_lines: bool, link_phase: bool) -> String {
    if code == "verifier-rejected" && link_phase {
        return "the program loaded but the kernel refused to attach it; run as root and check the attach target".to_string();
    }
    if code == "verifier-rejected" && !replay_lines {
        return "the kernel verifier rejected the object; no verifier lines were recovered"
            .to_string();
    }
    remedy_for(code)
}

/// Stamp a parsed load/attach refusal onto a codeless refusal.
///
/// The collector reports the diagnostic without a machine code;
/// the parsed code (and its phase-aware remedy) stamps the
/// result so record agrees with the load-check doctor.
/// `replay_lines` tells whether the refusal replay appended
/// verifier lines, so the remedy never promises absent lines.
/// Non-refusals and already-coded results pass through untouched.
fn stamp_parsed_refusal_code(
    out: &mut RunResult,
    replay_lines: bool,
    refusal: Option<&LoadRefusal>,
) {
    if out.exit_code == EXIT_REFUSAL
        && out.code.is_empty()
        && let Some(parsed) = refusal
    {
        out.code = parsed.code.clone();
        let code = out.code.clone();
        out.fix = refusal_fix(&code, replay_lines, parsed.link_phase);
    }
}

/// Stamp a load/attach refusal code onto a codeless refusal.
///
/// Parses the diagnostic once, then stamps from the parse: the
/// offline shape of the record refusal path, where the live path
/// threads its own earlier parse through instead.
#[cfg(test)]
fn stamp_load_refusal_code(out: &mut RunResult, replay_lines: bool) {
    let refusal = parse_load_refusal(&out.diagnostic);
    stamp_parsed_refusal_code(out, replay_lines, refusal.as_ref());
}

/// Warn-once line for a failed ownership repair, with newline.
///
/// The record-flow wording stays fixed across callers:
/// live top and the qualify smoke reuse the record
/// flow, so their repair warnings keep the record
/// prefix, as before.
pub fn ownership_warning(uid: i64, gid: i64) -> String {
    format!("memveil record: warning: cannot restore capture ownership to {uid}:{gid}\n")
}

/// Restore a finalized capture's ownership; warn, or "".
///
/// Best-effort hand-back of a root-made capture to the
/// invoking user through the writer's finalize pin
/// (dev/inode continuity; only the recorded dir and
/// files transfer). Returns the warn-once line when an
/// attempted repair did not hold, else "": the capture
/// stands either way. Call only for a finalized
/// outcome; never raises.
pub fn repair_warning_for<W: WriterSource>(output: &str, writer: &W) -> String {
    let repair = restore_capture_ownership(output, &writer.finalized_identity());
    if repair.attempted && !repair.repaired {
        return ownership_warning(repair.uid, repair.gid);
    }
    String::new()
}

/// Evidence of attempts, lifecycle, copies and a named journal in one
/// recording, with every optional item of a run that worked.
#[cfg(test)]
pub(crate) fn largest_mix_evidence() -> Vec<EvidenceItem> {
    let channel = ExtraChannel {
        present: true,
        ..ExtraChannel::default()
    };
    let example = crate::platform::test_support::repo_root().join("examples/lifecycle-copy");
    let session = std::fs::read(example.join("session.json")).expect("example");
    let session = crate::model::session::parse_session(&session).expect("parses");
    let layouts = session.evidence.iter().filter(|e| e.source == "kernel BTF");
    let decision = ScanDecision {
        reason: "r".repeat(600),
        profile: load_profiles(crate::platform::built_in_profiles::DIR).expect("loads")[0].clone(),
        channels: vec![
            ("lc".to_string(), channel.clone()),
            ("cp".to_string(), channel),
        ],
        layout_evidence: layouts.map(|e| e.interpretation.clone()).collect(),
        ..ScanDecision::default()
    };
    let guest = GuestInfo {
        tech: "snp".to_string(),
        signals: vec!["hyperv-isolation:snp".to_string()],
        asserted: false,
        conflict: String::new(),
    };
    let armed = JournalArmed {
        profile_id: "journal".to_string(),
        evidence_class: String::new(),
        elf: Vec::new(),
        evidence: crate::capture::journal_admission::JournalRuntimeEvidence {
            document_source: "file sha256:ab".to_string(),
            live_hooks: Some(Ok(())),
            ..Default::default()
        },
        exercise: Some("seen".to_string()),
    };
    let bridge = LiveValue {
        state: String::new(),
        value: String::new(),
        detail: String::new(),
    };
    run_evidence(
        &decision,
        "7.0.0",
        &guest,
        true,
        Some(&LossCheck::LowerBound),
        &bridge,
        Some(&armed),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        ExtraChannel, RecordOptions, ScanDecision, attempt_loss_evidence, decide_record,
        is_load_errno_failure, journal_owned_module_stable, journal_takes_ordinary_path,
        lifetimes_pre_decision, lifetimes_runtime_decision, lifetimes_selected_required,
        load_fail_channel, loadcheck_bridge_sha, ownership_warning, parse_requested_caps,
        refusal_fix, render_provenance, repair_warning_for, resolve_bridge, resolve_channel_object,
        resolve_explicit_doc, resolve_object, run_collector_with, split_site,
        stamp_load_refusal_code,
    };
    use crate::bpf::session::{Channel, SessionError, format_failed_link, spec_for_program};
    use crate::capture::collector::EXIT_REFUSAL;
    use crate::capture::collector::script::{
        ScriptClock, ScriptKernel, ScriptSignal, ScriptWriter, zeros,
    };
    use crate::capture::collector::{Collector, CollectorConfig, EXIT_OK, RunResult};
    use crate::capture::kernel::session_message;
    use crate::capture::lifetimes::{
        LIFETIMES_PROFILE_NOT_ADMITTED, LIFETIMES_RETAINED_SNP_ID,
        LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND,
    };
    use crate::capture::live::WriterSource;
    use crate::capture::loadcheck::parse_load_refusal;
    use crate::cli::report::refusal_stderr_lines;
    use crate::platform::evidence::KernelInfo;
    use crate::platform::narrow::LiveValue;
    use crate::platform::outcome::OpOut;
    use crate::platform::profiles::load_profiles;
    use crate::platform::test_support::{TestDir, repo_root};

    fn fixture(path: &str) -> String {
        repo_root()
            .join(path)
            .to_str()
            .expect("fixture path must be UTF-8")
            .to_string()
    }

    fn live_value(state: &str, value: &str, detail: &str) -> LiveValue {
        LiveValue {
            state: state.to_string(),
            value: value.to_string(),
            detail: detail.to_string(),
        }
    }

    #[test]
    fn decision_evidence_keeps_the_digest_of_the_profile() {
        let evidence = super::largest_mix_evidence();
        let text = |source: &str| {
            let mut found = evidence.iter().filter(|e| e.source == source);
            let item = found.next().expect(source);
            assert!(found.next().is_none(), "{source} twice");
            item.interpretation.clone()
        };
        let decision = text("profile.decision");
        let doc = &load_profiles(crate::platform::built_in_profiles::DIR).expect("loads")[0];
        let suffix = format!("rrr; profile built-in sha256:{}", doc.sha256);
        assert!(decision.ends_with(&suffix), "{decision}");
        assert!(decision.len() <= 512, "{}", decision.len());
        assert_eq!(
            text("journal.profile_id"),
            "journal; profile file sha256:ab"
        );
        for (i, item) in evidence.iter().enumerate() {
            assert!(
                !evidence[..i].contains(item),
                "{} repeats",
                item.interpretation
            );
        }
    }

    #[test]
    fn shipping_record_asserts_no_owned_module() {
        // Both shipping journal paths (journal-only and
        // mixed) resolve owned-module stability through the
        // one decision: no owned module is asserted, so the
        // owned caller labels stay zeroed and the oracle
        // witness attributes driven tuples by exact
        // ordered tuple-sequence agreement plus the
        // independent tracer counters.
        assert!(!journal_owned_module_stable());
    }

    #[test]
    fn caps_parse_matrix() {
        let empty = parse_requested_caps("");
        assert!(empty.ok);
        assert_eq!(empty.caps, vec!["attempt-trace".to_string()]);
        let all = parse_requested_caps("all");
        assert!(all.ok);
        assert_eq!(all.caps.len(), 3);
        assert_eq!(all.caps[1], "mapping-lifecycle");
        assert_eq!(all.caps[2], "copy-actual");
        let dup = parse_requested_caps("attempt-trace,copy-actual,attempt-trace");
        assert!(!dup.ok);
        assert_eq!(dup.err, "duplicate capability: attempt-trace");
        let bad = parse_requested_caps("attempt-trace,,copy-actual");
        assert!(!bad.ok);
        assert_eq!(bad.err, "bad capability list");
        let unknown = parse_requested_caps("attempt-trace,nope");
        assert!(!unknown.ok);
        assert_eq!(unknown.err, "unknown capability: nope");
        // Ordinary channels without the base resolve it implicitly.
        let lifecycle = parse_requested_caps("mapping-lifecycle");
        assert!(lifecycle.ok);
        assert_eq!(lifecycle.caps, vec!["attempt-trace", "mapping-lifecycle"]);
        let noattempt = parse_requested_caps("copy-actual");
        assert!(noattempt.ok);
        assert_eq!(noattempt.caps, vec!["attempt-trace", "copy-actual"]);
        // Journal-only lists parse without attempt hooks;
        // mixed journal/ordinary lists keep attempts present.
        let journal = parse_requested_caps("conversion-journal");
        assert!(journal.ok);
        assert_eq!(journal.caps, vec!["conversion-journal".to_string()]);
        let observe = parse_requested_caps("conversion-observe");
        assert!(observe.ok);
        let mixed_journal = parse_requested_caps("copy-actual,conversion-journal");
        assert!(mixed_journal.ok);
        assert_eq!(mixed_journal.caps[0], "attempt-trace");
        let mixed_ok = parse_requested_caps("attempt-trace,conversion-journal");
        assert!(mixed_ok.ok);
    }

    #[test]
    fn caps_planned_parse_shipped() {
        // Every planned id ships its adapter, so every
        // planned request parses with an empty unwired
        // list; the exit-3 unwired treatment below waits
        // for the next planned id. Attempt injection still
        // fires beside planned ids.
        let solo = parse_requested_caps("host-interfaces");
        assert!(solo.ok, "{}", solo.err);
        assert_eq!(solo.caps, vec!["host-interfaces".to_string()]);
        assert!(solo.unwired.is_empty());
        let mixed = parse_requested_caps("attempt-trace,host-interfaces");
        assert!(mixed.ok, "{}", mixed.err);
        assert_eq!(mixed.caps, vec!["attempt-trace", "host-interfaces"]);
        assert!(mixed.unwired.is_empty());
        let injected = parse_requested_caps("mapping-lifecycle,host-interfaces");
        assert!(injected.ok, "{}", injected.err);
        assert_eq!(
            injected.caps,
            vec!["attempt-trace", "mapping-lifecycle", "host-interfaces"]
        );
        assert!(injected.unwired.is_empty());
        for planned in [
            "census",
            "object-lifetimes",
            "dma-paths",
            "shared-buffers",
            "host-interfaces",
            "mapping-inventory",
            "exposure-context",
        ] {
            let parsed = parse_requested_caps(planned);
            assert!(parsed.ok, "{planned}: {}", parsed.err);
            assert!(parsed.unwired.is_empty(), "{planned} ships");
        }
        let wired = parse_requested_caps("attempt-trace,mapping-lifecycle");
        assert!(wired.ok, "{}", wired.err);
        assert!(wired.unwired.is_empty());
        let journal = parse_requested_caps("conversion-journal");
        assert!(journal.ok);
        assert!(journal.unwired.is_empty());
        // Shipped adapters parse with nothing unwired.
        let census = parse_requested_caps("census");
        assert!(census.ok, "{}", census.err);
        assert_eq!(census.caps, vec!["census".to_string()]);
        assert!(census.unwired.is_empty());
        let mapping = parse_requested_caps("mapping-inventory");
        assert!(mapping.ok, "{}", mapping.err);
        assert_eq!(mapping.caps, vec!["mapping-inventory".to_string()]);
        assert!(mapping.unwired.is_empty());
        let context = parse_requested_caps("exposure-context");
        assert!(context.ok, "{}", context.err);
        assert_eq!(context.caps, vec!["exposure-context".to_string()]);
        assert!(context.unwired.is_empty());
        let both = parse_requested_caps("census,mapping-inventory");
        assert!(both.ok, "{}", both.err);
        assert!(both.unwired.is_empty());
        let census_mixed = parse_requested_caps("attempt-trace,census");
        assert!(census_mixed.ok, "{}", census_mixed.err);
        assert!(census_mixed.unwired.is_empty());
        let dma = parse_requested_caps("dma-paths");
        assert!(dma.ok, "{}", dma.err);
        assert_eq!(dma.caps, vec!["dma-paths".to_string()]);
        assert!(dma.unwired.is_empty());
        let dma_mixed = parse_requested_caps("attempt-trace,dma-paths");
        assert!(dma_mixed.ok, "{}", dma_mixed.err);
        let buffers = parse_requested_caps("shared-buffers");
        assert!(buffers.ok, "{}", buffers.err);
        assert_eq!(buffers.caps, vec!["shared-buffers".to_string()]);
        assert!(buffers.unwired.is_empty());
        let buffers_mixed = parse_requested_caps("attempt-trace,shared-buffers");
        assert!(buffers_mixed.ok, "{}", buffers_mixed.err);
        assert!(dma_mixed.unwired.is_empty());
    }

    #[test]
    fn buffers_events_only_requires_an_explicit_standalone_live_profile() {
        use crate::capture::buffers::BUFFERS_PROFILE_NOT_ADMITTED;
        use crate::model::exposure::CAP_SHARED_BUFFERS;
        use crate::platform::profiles::{
            BUFFERS_EVENTS_ONLY_PROFILE, Profile, parse_profile_bytes,
        };
        let doc = parse_profile_bytes(include_bytes!(
            "../../profiles/explicit/linux-7.0.14-x86-buffers-events-only.json"
        ))
        .expect("experimental profile parses");
        let decide = |doc: Profile, explicit: bool, capability: &str| {
            decide_record(
                "/nonexistent-buffers-readiness-root",
                &scan_kernel(),
                &[doc],
                BUFFERS_EVENTS_ONLY_PROFILE,
                explicit,
                "",
                "",
                "",
                capability,
                "",
                "",
            )
        };
        let automatic = decide(doc.clone(), false, CAP_SHARED_BUFFERS);
        assert_eq!(automatic.refusal, "no profile covers this kernel");
        let mixed = decide(doc.clone(), true, "attempt-trace,shared-buffers");
        assert_eq!(mixed.refusal_code, BUFFERS_PROFILE_NOT_ADMITTED);
        assert!(mixed.refusal.contains("standalone"));
        let mut validated = doc;
        validated.status = "validated".to_string();
        let forbidden = decide(validated, true, CAP_SHARED_BUFFERS);
        assert_eq!(forbidden.refusal_code, BUFFERS_PROFILE_NOT_ADMITTED);
        assert!(forbidden.refusal.contains("live verification"));
    }

    fn scan_kernel() -> KernelInfo {
        KernelInfo {
            release: "7.0.0-test".to_string(),
            arch: "x86_64".to_string(),
        }
    }

    fn scan_profiles() -> Vec<crate::platform::profiles::Profile> {
        load_profiles(&fixture("tests/fixtures/scan/profiles")).expect("load profiles")
    }

    #[test]
    fn lifetimes_live_binding_failure_refuses_own_code() {
        // Explicit lifetimes-only admission with a
        // failing live binding (the fixture BTF carries no
        // set_memory_* functions) refuses case (i) — never
        // the legacy partial admission.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            &fixture("profiles/linux-7.0.14-x86-lifetimes-snp.json"),
            true,
            &fixture("tests/fixtures/elf/ok.o"),
            &fixture("tests/fixtures/elf/lc-ok.o"),
            &fixture("tests/fixtures/elf/cp-ok.o"),
            "object-lifetimes",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok, "live failure must refuse");
        assert_ne!(decision.kind, "partial", "live failure never partial");
        assert_eq!(decision.refusal_code, LIFETIMES_PROFILE_NOT_ADMITTED);
        assert!(
            decision.refusal.contains("live check failed"),
            "{}",
            decision.refusal
        );
    }

    fn packaged_snp_doc() -> crate::platform::profiles::Profile {
        let bytes = std::fs::read(fixture("profiles/linux-7.0.14-x86-lifetimes-snp.json"))
            .expect("packaged doc reads");
        crate::platform::profiles::parse_profile_bytes(&bytes).expect("packaged doc parses")
    }

    #[test]
    fn packaged_snp_doc_routes_both_envelope_variants() {
        // One packaged document statically routes
        // the journal-plus-lifetimes envelope with and
        // without legacy channels — the static pre-decision
        // clears for both selections under explicit choice.
        use crate::model::exposure::{CAP_ATTEMPT_TRACE, CAP_OBJECT_LIFETIMES};
        let doc = packaged_snp_doc();
        let path = fixture("profiles/linux-7.0.14-x86-lifetimes-snp.json");
        for caps in [
            vec![CAP_OBJECT_LIFETIMES.to_string()],
            vec![
                CAP_ATTEMPT_TRACE.to_string(),
                CAP_OBJECT_LIFETIMES.to_string(),
            ],
        ] {
            let decision = lifetimes_pre_decision(
                &caps,
                &scan_kernel(),
                std::slice::from_ref(&doc),
                &path,
                true,
            );
            assert!(decision.is_none(), "variant routes: {caps:?}");
        }
    }

    #[test]
    fn default_lifetimes_binds_the_packaged_snp_document() {
        // With no profile named, the packaged SNP document binds the leg,
        // and the running kernel's checks decide; without it nothing does.
        use crate::model::exposure::CAP_OBJECT_LIFETIMES;
        let profiles = load_profiles(&fixture("profiles")).expect("repo profiles load");
        let caps = vec![CAP_OBJECT_LIFETIMES.to_string()];
        assert!(lifetimes_pre_decision(&caps, &scan_kernel(), &profiles, "", false).is_none());
        let selected = lifetimes_selected_required(&caps, &scan_kernel(), &profiles, "", false)
            .expect("selects");
        assert_eq!(
            selected,
            (
                "snp".to_string(),
                String::new(),
                LIFETIMES_RETAINED_SNP_ID.to_string()
            )
        );
        let others: Vec<crate::platform::profiles::Profile> = profiles
            .into_iter()
            .filter(|doc| doc.profile_id != LIFETIMES_RETAINED_SNP_ID)
            .collect();
        let refusal =
            lifetimes_pre_decision(&caps, &scan_kernel(), &others, "", false).expect("refuses");
        assert_eq!(refusal.code, LIFETIMES_PROFILE_NOT_ADMITTED);
        assert_eq!(refusal.exit_code, EXIT_REFUSAL);
    }

    #[test]
    fn packaged_snp_doc_routes_lifecycle_and_copy_selections() {
        // The packaged document binds
        // the legacy mapping-lifecycle and copy-actual
        // selections from the frozen mixed envelope —
        // capabilities declared, hooks bound.
        use super::selection_gap;
        use crate::model::exposure::{
            CAP_COPY_ACTUAL, CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES,
        };
        use crate::platform::profiles::tracing_gap;
        let doc = packaged_snp_doc();
        for caps in [
            vec![CAP_MAPPING_LIFECYCLE.to_string()],
            vec![CAP_COPY_ACTUAL.to_string()],
            vec![
                CAP_OBJECT_LIFETIMES.to_string(),
                CAP_MAPPING_LIFECYCLE.to_string(),
                CAP_COPY_ACTUAL.to_string(),
            ],
        ] {
            assert!(
                selection_gap(&doc, &caps).is_empty(),
                "lc/cp declares: {caps:?}"
            );
            assert!(tracing_gap(&doc, &caps).is_empty(), "lc/cp binds: {caps:?}");
        }
    }

    #[test]
    fn default_lc_refusal_unchanged_by_packaged_declarations() {
        // Characterization (green both
        // sides by design, not a RED pin): ordinary
        // selections prepend the attempt leg, so hook
        // admission gates before live verification and all
        // three manifest documents fail closed identically
        // on this fixture. The widened packaged
        // declarations change no default-lifecycle outcome:
        // the refusal stays the shared admission failure
        // with the generic code, never a selection gap.
        // (Reworks the narrower-doc pin, whose omit
        // premise the new declarations retire; omitter
        // precedence stays pinned below with a synthetic
        // doc, and the new declarations stay RED-pinned by
        // the routing pins.)
        let profiles = load_profiles(&fixture("profiles")).expect("repo profiles load");
        assert!(
            profiles
                .iter()
                .any(|doc| doc.profile_id == "linux-7.0.14-x86-lifetimes-snp"),
            "manifest lists the packaged document"
        );
        let decision = decide_record(
            &fixture("tests/fixtures/capabilities/ordinary-7.0"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            &fixture("tests/fixtures/elf/ok.o"),
            &fixture("tests/fixtures/elf/lc-ok.o"),
            &fixture("tests/fixtures/elf/cp-ok.o"),
            "mapping-lifecycle",
            &fixture("profiles"),
            "",
        );
        assert!(!decision.ok, "admission failures refuse");
        assert!(
            !decision.refusal.contains("unsupported by"),
            "{}",
            decision.refusal
        );
        assert_eq!(decision.refusal, "layout: missing field common_type");
        assert_eq!(decision.refusal_code, "profile");
    }

    #[test]
    fn pool_verdict_prefers_declaring_doc_over_narrower_doc() {
        // Pool verdicts are
        // last-wins; docs that declare the requested caps
        // judge after docs that omit them. The packaged SNP
        // doc now declares the legacy channels, so the
        // omitter role moves to a synthetic doc (the
        // partial minus its lifecycle capability) while the
        // precedence property stays identical.
        let bytes = std::fs::read(fixture("tests/fixtures/scan/profiles/lc-missing.json"))
            .expect("partial doc reads");
        let partial =
            crate::platform::profiles::parse_profile_bytes(&bytes).expect("partial doc parses");
        let mut omitter = partial.clone();
        omitter.profile_id = "pool-omitter".to_string();
        omitter.caps.retain(|cap| cap.id != "mapping-lifecycle");
        let profiles = vec![partial, omitter];
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            &fixture("tests/fixtures/elf/ok.o"),
            &fixture("tests/fixtures/elf/lc-ok.o"),
            &fixture("tests/fixtures/elf/cp-ok.o"),
            "mapping-lifecycle",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok, "all pool docs gap");
        assert!(
            !decision.refusal.contains("pool-omitter"),
            "{}",
            decision.refusal
        );
        assert!(
            decision.refusal.contains("missing frozen hook"),
            "{}",
            decision.refusal
        );
    }

    #[test]
    fn manifest_id_selection_binds_snp_doc() {
        // Explicit ID selection resolves the
        // packaged document through the manifest-backed
        // lookup, declaring both envelope variants.
        let profiles = load_profiles(&fixture("profiles")).expect("repo profiles load");
        let doc = resolve_explicit_doc("linux-7.0.14-x86-lifetimes-snp", &profiles, &scan_kernel())
            .expect("ID resolves");
        let caps: Vec<String> = doc.caps.iter().map(|cap| cap.id.clone()).collect();
        assert!(caps.iter().any(|cap| cap == "object-lifetimes"));
        assert!(caps.iter().any(|cap| cap == "attempt-trace"));
        // The packaged ID also binds
        // the legacy envelope selections.
        assert!(caps.iter().any(|cap| cap == "mapping-lifecycle"));
        assert!(caps.iter().any(|cap| cap == "copy-actual"));
    }

    #[test]
    fn lifetimes_runtime_leg_judges_guest_evidence() {
        // The runtime leg judges after live
        // binding clears — direct pin of its guest table.
        use crate::platform::evidence::{GuestInfo, HypervInfo};
        let absent = HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        };
        let snp = GuestInfo {
            tech: "snp".to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: String::new(),
        };
        assert!(lifetimes_runtime_decision(&snp, &absent, "snp", "").is_none());
        for (tech, conflict) in [
            ("ordinary", ""),
            ("unknown", ""),
            ("snp", "sev-guest and tdx-guest nodes both present"),
        ] {
            let guest = GuestInfo {
                tech: tech.to_string(),
                signals: Vec::new(),
                asserted: false,
                conflict: conflict.to_string(),
            };
            let refusal = lifetimes_runtime_decision(&guest, &absent, "snp", "").expect("refuses");
            assert_eq!(refusal.code, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND);
            assert_eq!(refusal.exit_code, EXIT_REFUSAL);
            assert_eq!(
                refusal.diagnostic,
                format!("needs an identified SEV-SNP guest (found: {tech})")
            );
            let fix = if tech == "unknown" {
                "run as root (sudo) so the guest can be identified"
            } else {
                "run inside an SEV-SNP guest"
            };
            assert_eq!(refusal.fix, fix);
        }
        // Root cannot settle a contradiction: the fix names it.
        let guest = GuestInfo {
            tech: "unknown".to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: "load the sev-guest module".to_string(),
        };
        let refusal = lifetimes_runtime_decision(&guest, &absent, "snp", "").expect("refuses");
        assert_eq!(refusal.fix, "load the sev-guest module");
        // Unreadable evidence beside it still needs root.
        let guest = GuestInfo {
            signals: vec!["sev-vmpl:denied".to_string()],
            ..guest
        };
        let refusal = lifetimes_runtime_decision(&guest, &absent, "snp", "").expect("refuses");
        assert!(refusal.fix.contains("load the sev-guest module"));
        assert!(refusal.fix.contains("sudo"), "{}", refusal.fix);
    }

    #[test]
    fn stated_hyperv_isolation_admits_no_lifetimes_profile() {
        use crate::platform::evidence::detect_environment;
        use crate::platform::reader::open_evidence_reader;
        for (root, tech) in [
            ("hyperv-isolated-snp", "snp"),
            ("hyperv-isolated-tdx", "tdx"),
        ] {
            let reader =
                open_evidence_reader(&fixture(&format!("tests/fixtures/capabilities/{root}")))
                    .expect("fixture opens");
            let env = detect_environment(&reader);
            for topology in ["", "hyperv-paravisor", "hyperv-host"] {
                let refusal = lifetimes_runtime_decision(&env.guest, &env.hyperv, tech, topology)
                    .expect("refuses");
                assert_eq!(refusal.code, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND);
                // Root cannot identify this guest, so sudo is no fix.
                assert!(!refusal.fix.contains("sudo"), "{}", refusal.fix);
                assert!(
                    refusal.fix.contains(&format!("states {tech} isolation")),
                    "{}",
                    refusal.fix
                );
            }
            // Kernel-proven technology with a stated paravisor binds none either.
            let mut proven = env.guest.clone();
            proven.tech = tech.to_string();
            assert!(
                lifetimes_runtime_decision(&proven, &env.hyperv, tech, "hyperv-paravisor")
                    .is_some()
            );
        }
    }

    /// Record hookless sources over one fixture and read the capture back.
    fn hookless_capture(root: &str, name: &str) -> crate::model::session::Session {
        use crate::capture::live::LiveWriter;
        let tmp = TestDir::create(name).expect("mkdtemp");
        let opts = RecordOptions {
            output: format!("{}/cap", tmp.as_str()),
            capabilities: "exposure-context".to_string(),
            duration_s: 1,
            ..Default::default()
        };
        let mut writer = LiveWriter::new();
        let out = run_collector_with(root, &fixture("profiles"), opts, &mut writer);
        assert_eq!(out.exit_code, EXIT_OK, "{} {}", out.diagnostic, out.fix);
        let bytes = std::fs::read(format!("{}/cap/session.json", tmp.as_str())).expect("session");
        crate::model::session::parse_session(&bytes).expect("parses")
    }

    #[test]
    fn a_capture_of_an_isolated_guest_holds_the_statement() {
        let stated = |name: &str| {
            let root = fixture(&format!("tests/fixtures/capabilities/{name}"));
            let session = hookless_capture(&root, "memveil-stated-isolation");
            let items: Vec<String> = session
                .evidence
                .iter()
                .filter(|item| item.source == "guest.hypervisor_isolation")
                .map(|item| item.interpretation.clone())
                .collect();
            (session.env_mode, session.env_detection, items)
        };
        assert_eq!(
            stated("hyperv-isolated-snp"),
            (
                "unknown".to_string(),
                "unverified".to_string(),
                vec!["snp paravisor=present (stated by the hypervisor, not attested)".to_string()]
            )
        );
        let (mode, _, items) = stated("hyperv-ordinary-7.0");
        assert_eq!(mode, "none");
        assert!(items.is_empty(), "{items:?}");
    }

    #[test]
    fn stated_isolation_is_recorded_as_provenance() {
        use crate::platform::evidence::detect_environment;
        use crate::platform::reader::open_evidence_reader;
        let item = |root: &str| {
            let root = fixture(&format!("tests/fixtures/capabilities/{root}"));
            let reader = open_evidence_reader(&root).expect("fixture opens");
            super::stated_isolation_item(&detect_environment(&reader).guest)
        };
        let stated = item("hyperv-isolated-snp").expect("recorded");
        assert_eq!(stated.item_type, "provenance");
        assert_eq!(stated.source, "guest.hypervisor_isolation");
        assert_eq!(
            stated.interpretation,
            "snp paravisor=present (stated by the hypervisor, not attested)"
        );
        assert_eq!(item("hyperv-ordinary-7.0"), None);
        assert_eq!(item("snp-7.0"), None);
        // Beside an unread guest source the capture says so.
        let root = fixture("tests/fixtures/capabilities/hyperv-isolated-snp");
        let mut reader = open_evidence_reader(&root).expect("fixture opens");
        reader.denied.push("/dev/sev-guest".to_string());
        let unread = super::stated_isolation_item(&detect_environment(&reader).guest);
        assert_eq!(
            unread.expect("recorded").interpretation,
            "snp paravisor=present (stated by the hypervisor, not attested); \
             some guest evidence unreadable"
        );
    }

    #[test]
    fn lifetimes_runtime_leg_generalizes_technology_and_topology() {
        // TDX-required legs admit TDX evidence with the TDX
        // strings; undeclared legs refuse with the undeclared
        // strings; Hyper-V documents refuse unknown and
        // mismatched peers with per-required fixes; standalone
        // documents refuse Hyper-V-present guests.
        use crate::capture::lifetimes::LIFETIMES_PEER_TOPOLOGY_NOT_BOUND;
        use crate::platform::evidence::{GuestInfo, HypervInfo};
        let guest = |tech: &str| GuestInfo {
            tech: tech.to_string(),
            signals: Vec::new(),
            asserted: false,
            conflict: String::new(),
        };
        let hyperv = |present: &str, paravisor: &str| HypervInfo {
            present: present.to_string(),
            isolation: "tdx".to_string(),
            paravisor: paravisor.to_string(),
            asserted: true,
            isolation_stated: false,
            conflict: String::new(),
        };
        let absent = HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        };
        assert!(lifetimes_runtime_decision(&guest("tdx"), &absent, "tdx", "").is_none());
        let refusal =
            lifetimes_runtime_decision(&guest("snp"), &absent, "tdx", "").expect("refuses");
        assert_eq!(refusal.code, LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND);
        assert_eq!(
            refusal.diagnostic,
            "tdx runtime evidence is not bound by the profile"
        );
        assert_eq!(
            refusal.fix,
            "run inside a TDX guest with the TDX lifetimes profile"
        );
        let refusal = lifetimes_runtime_decision(&guest("tdx"), &absent, "", "").expect("refuses");
        assert_eq!(
            refusal.diagnostic,
            "no runtime technology is declared by the profile"
        );
        assert_eq!(
            refusal.fix,
            "select a lifetimes profile that declares its runtime technology"
        );
        let host = hyperv("present", "absent");
        assert!(
            lifetimes_runtime_decision(&guest("tdx"), &host, "tdx", "hyperv-host").is_none(),
            "matching Hyper-V binding admits"
        );
        let unknown = HypervInfo::default();
        let refusal = lifetimes_runtime_decision(&guest("tdx"), &unknown, "tdx", "hyperv-host")
            .expect("refuses");
        assert_eq!(refusal.code, LIFETIMES_PEER_TOPOLOGY_NOT_BOUND);
        assert_eq!(
            refusal.diagnostic,
            "peer topology is not bound by the profile"
        );
        assert_eq!(
            refusal.fix,
            "run inside a Hyper-V guest whose host topology is bound by the profile"
        );
        let refusal = lifetimes_runtime_decision(&guest("tdx"), &host, "tdx", "").expect("refuses");
        assert_eq!(refusal.code, LIFETIMES_PEER_TOPOLOGY_NOT_BOUND);
        assert_eq!(
            refusal.fix,
            "run outside Hyper-V or select a Hyper-V lifetimes profile"
        );
    }

    #[test]
    fn lifetimes_selected_required_resolves_selected_doc() {
        // The selector names the required pair plus the doc
        // id: explicit selections resolve their document,
        // the packaged SNP document resolves the retained
        // pair, and unrequested caps resolve nothing.
        use crate::model::exposure::CAP_OBJECT_LIFETIMES;
        let doc = packaged_snp_doc();
        let caps = vec![CAP_OBJECT_LIFETIMES.to_string()];
        let kernel = scan_kernel();
        let found = lifetimes_selected_required(
            &caps,
            &kernel,
            std::slice::from_ref(&doc),
            &fixture("profiles/linux-7.0.14-x86-lifetimes-snp.json"),
            true,
        )
        .expect("explicit SNP resolves");
        assert_eq!(found.0, "snp");
        assert!(found.1.is_empty());
        assert_eq!(found.2, "linux-7.0.14-x86-lifetimes-snp");
        assert!(
            lifetimes_selected_required(&[], &kernel, std::slice::from_ref(&doc), "", false)
                .is_none()
        );
    }

    #[test]
    fn service_extra_channels_grouped() {
        // Requested extras verify as artifacts and land
        // grouped per channel (bytes, hash, ring), never
        // partial: the decision carries all three objects.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            &fixture("tests/fixtures/scan/profiles/valid-lc.json"),
            true,
            &fixture("tests/fixtures/elf/ok.o"),
            &fixture("tests/fixtures/elf/lc-ok.o"),
            &fixture("tests/fixtures/elf/cp-ok.o"),
            "attempt-trace,mapping-lifecycle,copy-actual",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "validated");
        assert_eq!(decision.ring_bytes, 8388608);
        assert!(decision.channel("lc").present);
        assert!(decision.channel("cp").present);
        assert_eq!(decision.channel("lc").ring_bytes, 33554432);
        assert_eq!(decision.channel("cp").ring_bytes, 33554432);
        // Hashes bind the exact admitted bytes.
        assert_eq!(decision.object_sha.len(), 64);
        assert_eq!(decision.channel("lc").object_sha.len(), 64);
        assert_eq!(decision.channel("cp").object_sha.len(), 64);
        assert!(!decision.elf.is_empty());
        assert!(!decision.channel("lc").elf.is_empty());
        assert!(!decision.channel("cp").elf.is_empty());
        assert_eq!(
            decision.selected_caps,
            "attempt-trace,mapping-lifecycle,copy-actual"
        );
        // The channel map keeps admission order: evidence
        // lines render lc before cp exactly as before.
        let words: Vec<&str> = decision
            .channels
            .iter()
            .map(|(word, _)| word.as_str())
            .collect();
        assert_eq!(words, vec!["lc", "cp"]);
        assert!(decision.channel("nope").elf.is_empty());
        assert!(!decision.channel("nope").present);
    }

    #[test]
    fn service_host_channel_refuses_pre_decision() {
        // The ordinary scan decision never admits host:
        // standalone and mixed requests refuse closed with
        // the binding code before profiles, hooks, or
        // objects are considered. The host-only path owns
        // host-interfaces end to end; a direct call lands
        // here.
        let profiles = scan_profiles();
        for want in ["host-interfaces", "attempt-trace,host-interfaces"] {
            let decision = decide_record(
                &fixture("tests/fixtures/scan/ok"),
                &scan_kernel(),
                &profiles,
                "",
                false,
                &fixture("tests/fixtures/elf/ok.o"),
                "",
                "",
                want,
                &fixture("tests/fixtures/scan/profiles"),
                "",
            );
            assert!(!decision.ok, "want {want}");
            assert_eq!(decision.refusal_code, "profile", "want {want}");
            assert_eq!(decision.refusal, "host_profile_not_admitted", "want {want}");
        }
    }

    #[test]
    fn service_unknown_profile_refuses() {
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            "no-such-profile",
            true,
            &fixture("tests/fixtures/elf/ok.o"),
            "",
            "",
            "",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(decision.refusal.contains("unknown --profile"));
        assert_eq!(decision.refusal_code, "profile");
    }

    #[test]
    fn service_bad_caps_refuse() {
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            &fixture("tests/fixtures/elf/ok.o"),
            "",
            "",
            "attempt-trace,nope",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(decision.refusal.contains("unknown capability"));
    }

    #[test]
    fn service_conversion_cap_refuses() {
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            &fixture("tests/fixtures/elf/ok.o"),
            "",
            "",
            "attempt-trace,conversion-observe",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(
            decision
                .refusal
                .contains("conversion-observe has no record channel")
        );
    }

    #[test]
    fn service_journal_cap_refuses() {
        let profiles = scan_profiles();
        for want in ["conversion-journal", "attempt-trace,conversion-journal"] {
            let decision = decide_record(
                &fixture("tests/fixtures/scan/ok"),
                &scan_kernel(),
                &profiles,
                "",
                false,
                &fixture("tests/fixtures/elf/ok.o"),
                "",
                "",
                want,
                &fixture("tests/fixtures/scan/profiles"),
                "",
            );
            assert!(!decision.ok, "{want}");
            assert_eq!(decision.refusal, "journal_profile_not_admitted", "{want}");
        }
    }

    #[test]
    fn service_unreadable_object_refuses() {
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            "/nonexistent/object.o",
            "",
            "",
            "",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert_eq!(decision.refusal, "object unreadable");
    }

    #[test]
    fn service_no_coverage_refuses() {
        let profiles = scan_profiles();
        let kernel = KernelInfo {
            release: "7.0.0-test".to_string(),
            arch: "riscv64".to_string(),
        };
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &kernel,
            &profiles,
            "",
            false,
            &fixture("tests/fixtures/elf/ok.o"),
            "",
            "",
            "",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert_eq!(decision.refusal, "no profile covers this kernel");
    }

    #[test]
    fn service_missing_extra_object_refuses() {
        // An explicit unreadable extra object names its channel.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/ok"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            &fixture("tests/fixtures/elf/ok.o"),
            "/nonexistent/lc.o",
            "",
            "attempt-trace,mapping-lifecycle",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert_eq!(decision.refusal, "lc object unreadable");
    }

    #[test]
    fn split_site_matrix() {
        assert_eq!(
            split_site("swiotlb:swiotlb_bounced"),
            Some(("swiotlb".to_string(), "swiotlb_bounced".to_string()))
        );
        assert_eq!(split_site("nosite"), None);
        assert_eq!(split_site(":evt"), None);
        assert_eq!(split_site("sys:"), None);
        assert_eq!(split_site("a:b:c"), None);
        assert_eq!(split_site("sy-s:evt"), None);
        assert_eq!(split_site("sys:ev t"), None);
    }

    #[test]
    fn render_provenance_matrix() {
        let v = render_provenance("k", &live_value("value", "ab12", ""));
        assert_eq!(v.interpretation, "ab12");
        let u = render_provenance("k", &live_value("", "", ""));
        assert_eq!(u.interpretation, "unavailable: narrow identity unverified");
        let s = render_provenance("k", &live_value("mismatch", "", ""));
        assert_eq!(s.interpretation, "unavailable: mismatch");
        let d = render_provenance("k", &live_value("uncheckable", "", "denied"));
        assert_eq!(d.interpretation, "unavailable: uncheckable: denied");
    }

    #[test]
    fn ownership_warning_shape() {
        assert_eq!(
            ownership_warning(1000, 100),
            "memveil record: warning: cannot restore capture ownership to 1000:100\n"
        );
    }

    #[test]
    fn resolve_object_explicit_verbatim() {
        assert_eq!(resolve_object("/x/y.o"), "/x/y.o");
        assert_eq!(resolve_object(""), "");
    }

    #[test]
    fn resolve_channel_object_explicit_or_embedded() {
        // Explicit bytes win verbatim; an empty path falls back to
        // the embedded artifact; unknown kinds and missing files
        // refuse. Admission and load-check share this rule.
        for kind in ["attempt", "lifecycle", "copy", "journal"] {
            let got = resolve_channel_object("", kind).expect("embedded bytes");
            let want = crate::platform::runtime::embedded_object(kind).expect("embedded");
            assert_eq!(got, want.to_vec());
        }
        assert!(resolve_channel_object("", "bogus").is_err());
        assert!(resolve_channel_object("tests/fixtures/elf/no-such.o", "attempt").is_err());
        let path = fixture("tests/fixtures/elf/ok.o");
        let got = resolve_channel_object(&path, "attempt").expect("explicit bytes");
        assert_eq!(got, std::fs::read(&path).expect("read fixture"));
    }

    #[test]
    fn resolve_bridge_explicit_verbatim() {
        assert_eq!(resolve_bridge("/x/y.so", true), "/x/y.so");
    }

    #[test]
    fn loadcheck_bridge_sha_empty() {
        // No bridge anywhere: empty hash, never raises.
        let sha = loadcheck_bridge_sha("/nonexistent-bridge.so", true);
        assert_eq!(sha, "");
    }

    #[test]
    fn attempt_loss_evidence_matrix() {
        let exact = attempt_loss_evidence("7.3.0", &crate::capture::loss_check::LossCheck::Exact);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].source, "attempt.loss_check");
        assert!(exact[0].interpretation.starts_with("exact: "));
        let old =
            attempt_loss_evidence("5.14.0", &crate::capture::loss_check::LossCheck::LowerBound);
        assert_eq!(old.len(), 2);
        assert_eq!(old[1].item_type, "attempt-loss-bound");
        assert!(
            old[1]
                .interpretation
                .starts_with(crate::capture::loss_check::LOWER_BOUND_PHRASE)
        );
    }

    struct NullWriter;

    impl WriterSource for NullWriter {
        fn create(&mut self, _path: &str, _budget: u64) -> crate::capture::live::CreateOut {
            crate::capture::live::CreateOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }
        fn append(&mut self, _line: &[u8]) -> crate::capture::live::AppendOut {
            crate::capture::live::AppendOut {
                ok: true,
                kind: String::new(),
                message: String::new(),
            }
        }
        fn append_closing(&mut self, _line: &[u8]) -> crate::capture::live::AppendOut {
            self.append(_line)
        }
        fn group_begin(&mut self) -> crate::capture::live::GroupOut {
            crate::capture::live::GroupOut {
                ok: true,
                mark: 0,
                kind: String::new(),
            }
        }
        fn group_end(&mut self) -> crate::capture::live::AppendOut {
            self.append(&[])
        }
        fn group_abort(&mut self, _mark: u64) -> crate::capture::live::AppendOut {
            self.append(&[])
        }
        fn checkpoint(&mut self, _session: &[u8]) -> crate::capture::live::AppendOut {
            self.append(&[])
        }
        fn finalize(&mut self, _session: &[u8]) -> crate::capture::live::FinalOut {
            crate::capture::live::FinalOut {
                status: "finalized".to_string(),
                note: String::new(),
            }
        }
        fn abandon(&mut self) -> String {
            String::new()
        }
        fn discard(&mut self) {}
        fn committed_len(&self) -> u64 {
            0
        }
        fn finalized_identity(&self) -> Vec<u64> {
            Vec::new()
        }
    }

    fn run_opts() -> RecordOptions {
        RecordOptions {
            output: "/nonexistent-refusal/cap".to_string(),
            bridge: "test-bridge".to_string(),
            has_bridge: true,
            ..Default::default()
        }
    }

    #[test]
    fn service_run_bad_budgets_refuse() {
        // Budgets gate before any resource exists.
        for budget in [131071u64, 4294967297u64] {
            let mut opts = run_opts();
            opts.max_events_bytes = budget;
            let mut writer = NullWriter;
            let out = run_collector_with("", "", opts, &mut writer);
            assert_eq!(out.exit_code, EXIT_REFUSAL);
            assert!(out.diagnostic.contains("budget"));
            assert!(out.trusted);
        }
    }

    #[test]
    fn service_run_no_bridge_proceeds() {
        // The statically linked loader needs no bridge
        // file: an empty bridge proceeds to evidence,
        // which "" (live host) opens, then to profiles.
        let tmp = TestDir::create("memveil-run").expect("mkdtemp");
        let mut opts = run_opts();
        opts.has_bridge = false;
        opts.bridge = String::new();
        opts.profiles_dir = format!("{}/no-profiles", tmp.as_str());
        let mut writer = NullWriter;
        let out = run_collector_with("", &opts.profiles_dir.clone(), opts, &mut writer);
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        // Past bridge resolution, the missing profiles dir refuses.
        assert!(out.diagnostic.contains("cannot load profiles"));
        assert!(!out.trusted);
    }

    #[test]
    fn service_run_host_refuses_pre_attach() {
        // The run path refuses host selections before
        // native work or output: standalone through the
        // built-in binding's live checks (the nonexistent
        // root has no BTF), mixed through the host-mix
        // refusal ahead of admission.
        for (want, code, diagnostic) in [
            ("host-interfaces", "", "host_hooks_not_usable"),
            (
                "attempt-trace,host-interfaces",
                "mixed-envelope-unsupported",
                "host interfaces cannot record with other selections: mixed envelope unsupported",
            ),
        ] {
            let mut opts = run_opts();
            opts.capabilities = want.to_string();
            let mut writer = NullWriter;
            let out = run_collector_with(
                "/nonexistent-evidence-root-xyz",
                "/nonexistent-profiles-dir-xyz",
                opts,
                &mut writer,
            );
            assert_eq!(out.exit_code, EXIT_REFUSAL, "want {want}");
            assert_eq!(out.code, code, "want {want}");
            assert_eq!(out.diagnostic, diagnostic, "want {want}");
            assert!(out.trusted, "want {want}");
        }
    }

    #[test]
    fn service_run_journal_plus_exposure_refuses_pre_attach() {
        // The session envelope carries exposure or a
        // journal block, never both, so a mixed request
        // refuses before journal admission, attach, or
        // output: the nonexistent root and profiles dir
        // below would refuse first if the check ran any
        // later. Every exposure mix refuses alike until
        // the mixed envelope is supported.
        for want in [
            "conversion-journal,exposure-context",
            "conversion-journal,census",
            "conversion-journal,mapping-inventory",
            "conversion-journal,dma-paths",
            "conversion-journal,shared-buffers",
            "attempt-trace,conversion-journal,exposure-context",
        ] {
            let mut opts = run_opts();
            opts.capabilities = want.to_string();
            let mut writer = NullWriter;
            let out = run_collector_with(
                "/nonexistent-evidence-root-xyz",
                "/nonexistent-profiles-dir-xyz",
                opts,
                &mut writer,
            );
            assert_eq!(out.exit_code, EXIT_REFUSAL, "want {want}");
            assert_eq!(out.code, "mixed-envelope-unsupported", "want {want}");
            assert!(
                out.end_reason.is_empty() && out.outcome.is_empty(),
                "want {want}: no capture ran"
            );
            assert!(out.trusted, "want {want}");
        }
    }

    #[test]
    fn service_census_only_skips_tracing_admission() {
        // Hookless census admits on a host with no
        // tracefs, no BTF, and no config: nothing
        // attaches, so the tracing stack must not gate
        // it. The decision keeps the default empty hook
        // and an unmeasured format identity.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            &fixture("tests/fixtures/scan/profiles/census-ref.json"),
            true,
            "",
            "",
            "",
            "census",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "candidate");
        assert_eq!(decision.off_loc, -1);
        assert!(decision.tp_system.is_empty());
        assert_eq!(decision.measured_format.state, "unmeasured");
    }

    #[test]
    fn journal_mixed_takes_ordinary_path() {
        fn caps(ids: &[&str]) -> Vec<String> {
            ids.iter().map(|id| id.to_string()).collect()
        }
        // Attempts always take the ordinary path.
        assert!(journal_takes_ordinary_path(true, &caps(&[])));
        assert!(journal_takes_ordinary_path(
            true,
            &caps(&["conversion-journal"])
        ));
        // Hookless exposure never takes the ordinary
        // path with a journal: the entry point refuses
        // the mix before admission (the envelope carries
        // one block or the other, never both).
        assert!(!journal_takes_ordinary_path(false, &caps(&["census"])));
        assert!(!journal_takes_ordinary_path(
            false,
            &caps(&["mapping-inventory"])
        ));
        assert!(!journal_takes_ordinary_path(
            false,
            &caps(&["exposure-context"])
        ));
        assert!(!journal_takes_ordinary_path(
            false,
            &caps(&[
                "conversion-journal",
                "census",
                "mapping-inventory",
                "exposure-context",
            ])
        ));
        // Journal alone stays journal-only.
        assert!(!journal_takes_ordinary_path(
            false,
            &caps(&["conversion-journal"])
        ));
        assert!(!journal_takes_ordinary_path(false, &caps(&[])));
    }

    #[test]
    fn service_mapping_only_skips_tracing_admission() {
        // Hookless mapping admits on a host with no
        // tracefs, no BTF, and no config: the snapshot
        // reads /proc and sysfs, so the tracing stack
        // must not gate it.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            &fixture("tests/fixtures/scan/profiles/mapping-ref.json"),
            true,
            "",
            "",
            "",
            "mapping-inventory",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "candidate");
        assert_eq!(decision.off_loc, -1);
        assert!(decision.tp_system.is_empty());
        assert_eq!(decision.measured_format.state, "unmeasured");
    }

    #[test]
    fn service_context_only_skips_tracing_admission() {
        // Hookless exposure-context admits on a host
        // with no tracefs, no BTF, and no config: the
        // resample reads control files, so the tracing
        // stack must not gate it.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            &fixture("tests/fixtures/scan/profiles/context-ref.json"),
            true,
            "",
            "",
            "",
            "exposure-context",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "candidate");
        assert_eq!(decision.off_loc, -1);
        assert!(decision.tp_system.is_empty());
        assert_eq!(decision.measured_format.state, "unmeasured");
    }

    #[test]
    fn service_attempt_still_needs_tracepoint_format() {
        // The hookless skip is hookless-only:
        // attempt-trace on the same bare root refuses
        // naming the unreadable tracepoint format.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            &fixture("tests/fixtures/scan/profiles/ref.json"),
            true,
            &fixture("tests/fixtures/elf/ok.o"),
            "",
            "",
            "attempt-trace",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(
            decision.refusal.contains("format unreadable")
                || decision.refusal.contains("tracepoint")
                || decision.refusal.contains("tracefs"),
            "{}",
            decision.refusal
        );
    }

    #[test]
    fn page_coherent_dma_requires_explicit_standalone_live_admission() {
        let doc = crate::platform::profiles::parse_profile_bytes(include_bytes!(
            "../../profiles/explicit/linux-x86-64-dma-page-coherent.json"
        ))
        .expect("narrow profile");
        assert_eq!(doc.profile_id, super::DMA_PAGE_PROFILE);
        let kernel = scan_kernel();
        let root = fixture("tests/fixtures/scan/notracing");
        let profiles_dir = fixture("tests/fixtures/scan/profiles");
        let decide = |docs: &[crate::platform::profiles::Profile], selector: &str, caps: &str| {
            decide_record(
                &root,
                &kernel,
                docs,
                selector,
                !selector.is_empty(),
                "",
                "",
                "",
                caps,
                &profiles_dir,
                "",
            )
        };
        let default = decide(std::slice::from_ref(&doc), "", "dma-paths");
        assert!(!default.ok);
        assert!(
            default.refusal.contains("no profile covers"),
            "{}",
            default.refusal
        );
        let mixed = decide(
            std::slice::from_ref(&doc),
            &doc.profile_id,
            "dma-paths,attempt-trace",
        );
        assert!(!mixed.ok);
        assert!(
            mixed.refusal.contains("requires standalone dma-paths"),
            "{}",
            mixed.refusal
        );
        let mut wrong_status = doc.clone();
        wrong_status.status = "validated".into();
        let exact_without_live = decide(
            std::slice::from_ref(&wrong_status),
            &wrong_status.profile_id,
            "dma-paths",
        );
        assert!(!exact_without_live.ok);
    }

    #[test]
    fn hookless_capabilities_need_no_profile() {
        // Each alone is admitted under a profile that never declared
        // it, named or not; one that says `unsupported` still refuses.
        let snp = packaged_snp_doc();
        let mut denies = snp.clone();
        denies.profile_id = "denies-hookless".to_string();
        for cap in super::HOOKLESS_CAPS {
            assert!(!snp.caps.iter().any(|decl| decl.id == cap), "{cap}");
            denies
                .caps
                .push(crate::platform::profiles::ProfileCapability {
                    id: cap.to_string(),
                    status: "unsupported".to_string(),
                    hooks: Vec::new(),
                    reason: "synthetic".to_string(),
                });
        }
        let decide = |doc: &crate::platform::profiles::Profile, explicit: bool, cap: &str| {
            decide_record(
                &fixture("tests/fixtures/scan/notracing"),
                &scan_kernel(),
                std::slice::from_ref(doc),
                if explicit { &doc.profile_id } else { "" },
                explicit,
                "",
                "",
                "",
                cap,
                &fixture("tests/fixtures/scan/profiles"),
                "",
            )
        };
        for cap in super::HOOKLESS_CAPS {
            for explicit in [false, true] {
                let decision = decide(&snp, explicit, cap);
                assert!(decision.ok, "{cap} {explicit}: {}", decision.refusal);
                assert_eq!(decision.kind, "candidate", "{cap} {explicit}");
                assert_eq!(decision.profile.profile_id, snp.profile_id);
                let refused = decide(&denies, explicit, cap);
                assert!(!refused.ok, "{cap} {explicit}");
                assert_eq!(
                    refused.refusal,
                    format!("capability {cap} unsupported by denies-hookless")
                );
            }
        }
    }

    #[test]
    fn four_way_rows_name_the_selected_profile_and_platform() {
        // Every coverage row of the shared-memory selection carries the
        // SNP profile that admitted it and the SNP cell, although that
        // profile declares only one of the four.
        use crate::capture::buffers::{BUFFERS_NATIVE_COUNTERS, FixtureBuffers};
        use crate::capture::dma::{DMA_NATIVE_COUNTERS, FixtureDma};
        use crate::capture::lifetimes::{FixtureLifetimes, LIFETIMES_NATIVE_COUNTERS};
        use crate::model::exposure::{
            CAP_CENSUS, CAP_EXPOSURE_CONTEXT, CAP_MAPPING_INVENTORY, CAP_OBJECT_LIFETIMES,
        };
        use crate::platform::evidence::detect_environment;
        use crate::platform::reader::open_evidence_reader;
        let root = fixture("tests/fixtures/capabilities/snp-7.0");
        let env = detect_environment(&open_evidence_reader(&root).expect("root opens"));
        let caps = parse_requested_caps(super::SHARED_CAPS).caps;
        let cell = |cap: &str| {
            super::exposure_cell(&caps, cap, &env.guest, &env.hyperv).expect("cell maps")
        };
        let cells = super::ExposureCells {
            census: cell(CAP_CENSUS),
            mapping: cell(CAP_MAPPING_INVENTORY),
            context: cell(CAP_EXPOSURE_CONTEXT),
            lifetimes: cell(CAP_OBJECT_LIFETIMES),
            dma: String::new(),
            buffers: String::new(),
        };
        let decision = ScanDecision {
            ok: true,
            kind: "candidate".to_string(),
            profile: packaged_snp_doc(),
            ..Default::default()
        };
        let tmp = TestDir::create("memveil-four-way").expect("scratch");
        let opts = RecordOptions {
            duration_s: 1,
            output: format!("{}/cap", tmp.as_str()),
            ..Default::default()
        };
        let cfg = super::collector_config(
            &root,
            &opts,
            &caps,
            &decision,
            cells,
            LIFETIMES_RETAINED_SNP_ID.to_string(),
        );
        let mut clock = ScriptClock::new();
        clock.add(0);
        let mut signal = ScriptSignal::new();
        signal.add("pending");
        let result = Collector::new(cfg).run_with_journal(
            &mut ScriptKernel::new(),
            &mut super::NativeJournalKernel::new(),
            &mut FixtureLifetimes::new(Vec::new(), vec![0; LIFETIMES_NATIVE_COUNTERS]),
            &mut FixtureDma::new(Vec::new(), vec![0; DMA_NATIVE_COUNTERS]),
            &mut FixtureBuffers::new(Vec::new(), vec![0; BUFFERS_NATIVE_COUNTERS], Vec::new()),
            &mut clock,
            &mut signal,
            &mut ScriptWriter::new(),
        );
        assert_eq!(result.exit_code, EXIT_OK, "{}", result.diagnostic);
        let raw = std::fs::read(format!("{}/cap/session.json", tmp.as_str())).expect("session");
        let session = crate::model::session::parse_session(&raw).expect("session parses");
        for cap in &caps {
            assert!(
                session
                    .exposure
                    .sources
                    .iter()
                    .any(|row| row.capability == *cap),
                "{cap} has a row"
            );
        }
        for row in &session.exposure.sources {
            assert_eq!(
                row.profile_id, LIFETIMES_RETAINED_SNP_ID,
                "{}",
                row.source_id
            );
            assert_eq!(row.platform_cell, "sev-snp", "{}", row.source_id);
        }
    }

    #[test]
    fn hookless_fallback_judges_every_profile() {
        // The bindings of neither profile hold here. The first says
        // `unsupported`, so the second takes it; if both say so, the
        // refusal about all profiles is true.
        let valid = scan_profiles().remove(0);
        let mut denies = valid.clone();
        denies.profile_id = "denies-census".to_string();
        denies
            .caps
            .push(crate::platform::profiles::ProfileCapability {
                id: "census".to_string(),
                status: "unsupported".to_string(),
                hooks: Vec::new(),
                reason: "synthetic".to_string(),
            });
        let decide = |docs: &[crate::platform::profiles::Profile]| {
            decide_record(
                &fixture("tests/fixtures/scan/notracing"),
                &scan_kernel(),
                docs,
                "",
                false,
                "",
                "",
                "",
                "census",
                &fixture("tests/fixtures/scan/profiles"),
                "",
            )
        };
        let taken = decide(&[denies.clone(), valid.clone()]);
        assert!(taken.ok, "{}", taken.refusal);
        assert_eq!(taken.kind, "partial");
        assert_eq!(taken.profile.profile_id, valid.profile_id);
        let refused = decide(&[denies.clone(), denies]);
        assert_eq!(
            refused.refusal,
            "capability census unsupported by denies-census"
        );
    }

    #[test]
    fn hookless_selection_prefers_a_declaring_profile() {
        // Admission without a declaration never takes a recording
        // away from a profile that declares the capability.
        let raw = std::fs::read(fixture("tests/fixtures/scan/profiles/census-ref.json"))
            .expect("read doc");
        let declares = crate::platform::profiles::parse_profile_bytes(&raw).expect("parse doc");
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &[packaged_snp_doc(), declares.clone()],
            "",
            false,
            "",
            "",
            "",
            "census",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.profile.profile_id, declares.profile_id);
    }

    #[test]
    fn service_fallback_admits_undeclared_census() {
        // The only manifest profile never declared the capability;
        // it attaches no hook, so the fallback records under it.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            "",
            "",
            "",
            "census",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "partial");
        assert_eq!(decision.profile.profile_id, profiles[0].profile_id);
    }

    #[test]
    fn service_fallback_admits_undeclared_mapping() {
        // The only manifest profile never declared the capability;
        // it attaches no hook, so the fallback records under it.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            "",
            "",
            "",
            "mapping-inventory",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "partial");
        assert_eq!(decision.profile.profile_id, profiles[0].profile_id);
    }

    #[test]
    fn service_fallback_refuses_hooked_census_doc() {
        // A doc declaring census with hooks binds nothing
        // frozen: the in-loop tracing check skips it, and
        // the fallback must not admit it leniently.
        let raw = std::fs::read(fixture("tests/fixtures/scan/profiles/census-hooked.json"))
            .expect("read doc");
        let doc = crate::platform::profiles::parse_profile_bytes(&raw).expect("parse doc");
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &[doc],
            "",
            false,
            "",
            "",
            "",
            "census",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(
            decision.refusal.contains("binds no frozen")
                || decision.refusal.contains("not a tracing hook"),
            "{}",
            decision.refusal
        );
    }

    #[test]
    fn service_fallback_refuses_hooked_mapping_doc() {
        // A doc declaring mapping-inventory with hooks
        // binds nothing frozen: the in-loop tracing
        // check skips it, and the fallback must not
        // admit it leniently.
        let raw = std::fs::read(fixture("tests/fixtures/scan/profiles/mapping-hooked.json"))
            .expect("read doc");
        let doc = crate::platform::profiles::parse_profile_bytes(&raw).expect("parse doc");
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &[doc],
            "",
            false,
            "",
            "",
            "",
            "mapping-inventory",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(
            decision.refusal.contains("binds no frozen")
                || decision.refusal.contains("not a tracing hook"),
            "{}",
            decision.refusal
        );
    }

    #[test]
    fn service_fallback_admits_undeclared_context() {
        // The only manifest profile never declared the capability;
        // it attaches no hook, so the fallback records under it.
        let profiles = scan_profiles();
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &profiles,
            "",
            false,
            "",
            "",
            "",
            "exposure-context",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(decision.ok, "{}", decision.refusal);
        assert_eq!(decision.kind, "partial");
        assert_eq!(decision.profile.profile_id, profiles[0].profile_id);
    }

    #[test]
    fn service_fallback_refuses_hooked_context_doc() {
        // A doc declaring exposure-context with hooks
        // binds nothing frozen: the in-loop tracing
        // check skips it, and the fallback must not
        // admit it leniently.
        let raw = std::fs::read(fixture("tests/fixtures/scan/profiles/context-hooked.json"))
            .expect("read doc");
        let doc = crate::platform::profiles::parse_profile_bytes(&raw).expect("parse doc");
        let decision = decide_record(
            &fixture("tests/fixtures/scan/notracing"),
            &scan_kernel(),
            &[doc],
            "",
            false,
            "",
            "",
            "",
            "exposure-context",
            &fixture("tests/fixtures/scan/profiles"),
            "",
        );
        assert!(!decision.ok);
        assert!(
            decision.refusal.contains("binds no frozen")
                || decision.refusal.contains("not a tracing hook"),
            "{}",
            decision.refusal
        );
    }

    #[test]
    fn service_run_census_cell_unknown_refuses() {
        // Census on a contradicted guest verdict refuses
        // naming the gap before profiles, attach, or output:
        // coverage names an exact cell or nothing.
        let mut opts = run_opts();
        opts.capabilities = "census".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/conflicting-evidence"),
            "/nonexistent-profiles-dir-xyz",
            opts,
            &mut writer,
        );
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert_eq!(out.code, "profile");
        assert!(
            out.diagnostic.contains("platform cell unknown for census"),
            "{}",
            out.diagnostic
        );
        assert!(out.trusted);
    }

    #[test]
    fn service_run_mapping_cell_unknown_refuses() {
        // Mapping on a contradicted guest verdict refuses
        // naming the gap before profiles, attach, or output:
        // coverage names an exact cell or nothing.
        let mut opts = run_opts();
        opts.capabilities = "mapping-inventory".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/conflicting-evidence"),
            "/nonexistent-profiles-dir-xyz",
            opts,
            &mut writer,
        );
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert_eq!(out.code, "profile");
        assert!(
            out.diagnostic
                .contains("platform cell unknown for mapping-inventory"),
            "{}",
            out.diagnostic
        );
        assert!(out.trusted);
    }

    #[test]
    fn service_run_context_cell_unknown_refuses() {
        // Context on a contradicted guest verdict refuses
        // naming the gap before profiles, attach, or
        // output: coverage names an exact cell or nothing.
        let mut opts = run_opts();
        opts.capabilities = "exposure-context".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/conflicting-evidence"),
            "/nonexistent-profiles-dir-xyz",
            opts,
            &mut writer,
        );
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert_eq!(out.code, "profile");
        assert!(
            out.diagnostic
                .contains("platform cell unknown for exposure-context"),
            "{}",
            out.diagnostic
        );
        assert!(out.trusted);
    }

    #[test]
    fn service_run_conflict_is_named_per_capability() {
        // A contradicted guest refuses with the contradiction, so an
        // unloaded sev-guest module names its remedy.
        for root in ["snp-device-no-node", "snp-device-vmpl-no-node"] {
            for cap in [
                "census",
                "mapping-inventory",
                "exposure-context",
                "dma-paths",
                "shared-buffers",
            ] {
                let mut opts = run_opts();
                opts.capabilities = cap.to_string();
                let mut writer = NullWriter;
                let out = run_collector_with(
                    &fixture(&format!("tests/fixtures/capabilities/{root}")),
                    "/nonexistent-profiles-dir-xyz",
                    opts,
                    &mut writer,
                );
                assert_eq!(out.exit_code, EXIT_REFUSAL, "{root}/{cap}");
                assert!(
                    out.diagnostic
                        .contains(&format!("platform cell unknown for {cap}"))
                        && out.diagnostic.contains("load the sev-guest module"),
                    "{root}/{cap}: {}",
                    out.diagnostic
                );
            }
        }
    }

    #[test]
    fn service_run_denied_node_hooked_caps_name_the_remedy() {
        // Sources that need an identified platform refuse and
        // say how to identify it, before profiles or output.
        for cap in ["census", "dma-paths", "shared-buffers"] {
            let mut opts = run_opts();
            opts.capabilities = cap.to_string();
            let mut writer = NullWriter;
            let out = run_collector_with(
                &fixture("tests/fixtures/capabilities/denied-guest-node"),
                "/nonexistent-profiles-dir-xyz",
                opts,
                &mut writer,
            );
            assert_eq!(out.exit_code, EXIT_REFUSAL, "{cap}");
            assert!(
                out.diagnostic.contains("platform cell unknown"),
                "{cap}: {}",
                out.diagnostic
            );
            assert!(out.fix.contains("sudo"), "{cap}: {}", out.fix);
            assert!(out.fix.contains("/dev/sev-guest"), "{cap}: {}", out.fix);
        }
    }

    #[test]
    fn service_run_denied_node_hookless_caps_pass_the_cell_gate() {
        // The hookless scanners read no guest type: they pass
        // the cell gate and stop later, at the missing profiles.
        for caps in [
            "mapping-inventory",
            "exposure-context",
            "mapping-inventory,exposure-context",
        ] {
            let mut opts = run_opts();
            opts.capabilities = caps.to_string();
            let mut writer = NullWriter;
            let out = run_collector_with(
                &fixture("tests/fixtures/capabilities/denied-guest-node"),
                "/nonexistent-profiles-dir-xyz",
                opts,
                &mut writer,
            );
            assert_eq!(out.exit_code, EXIT_REFUSAL, "{caps}");
            assert!(
                out.diagnostic.contains("cannot load profiles"),
                "{caps}: {}",
                out.diagnostic
            );
        }
        // One source that needs the platform refuses the set.
        let mut opts = run_opts();
        opts.capabilities = "mapping-inventory,census".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/denied-guest-node"),
            "/nonexistent-profiles-dir-xyz",
            opts,
            &mut writer,
        );
        assert!(
            out.diagnostic.contains("platform cell unknown for census"),
            "{}",
            out.diagnostic
        );
    }

    #[test]
    fn exposure_cell_names_hyperv_cell_on_proven_isolation() {
        // Proven Hyper-V isolation names the hyper-v cell
        // on every exposure lane (§5.4 census row shape);
        // a proven-absent bus defers to the guest mapping,
        // and an unrequested capability maps empty.
        use crate::model::exposure::CAP_CENSUS;
        use crate::platform::evidence::{GuestInfo, HypervInfo};
        let guest = GuestInfo {
            tech: "snp".to_string(),
            signals: Vec::new(),
            asserted: true,
            conflict: String::new(),
        };
        let proven = HypervInfo {
            present: "present".to_string(),
            isolation: "snp".to_string(),
            paravisor: "present".to_string(),
            asserted: true,
            isolation_stated: false,
            conflict: String::new(),
        };
        let absent = HypervInfo {
            present: "absent".to_string(),
            isolation: "unknown".to_string(),
            paravisor: "unknown".to_string(),
            asserted: false,
            isolation_stated: false,
            conflict: String::new(),
        };
        let caps = vec![CAP_CENSUS.to_string()];
        assert_eq!(
            super::exposure_cell(&caps, CAP_CENSUS, &guest, &proven),
            Ok("hyper-v".to_string())
        );
        assert_eq!(
            super::exposure_cell(&caps, CAP_CENSUS, &guest, &absent),
            Ok("sev-snp".to_string())
        );
        assert_eq!(
            super::exposure_cell(&[], CAP_CENSUS, &guest, &proven),
            Ok(String::new())
        );
    }

    #[test]
    fn service_run_cannot_open_evidence() {
        let opts = run_opts();
        let mut writer = NullWriter;
        let out = run_collector_with("/nonexistent-evidence-root-xyz", "", opts, &mut writer);
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert!(out.diagnostic.contains("cannot open evidence"));
        assert!(!out.trusted);
    }

    #[test]
    fn service_run_cannot_load_profiles() {
        let tmp = TestDir::create("memveil-run").expect("mkdtemp");
        let mut opts = run_opts();
        opts.profiles_dir = format!("{}/no-profiles", tmp.as_str());
        let mut writer = NullWriter;
        let out = run_collector_with("", &opts.profiles_dir.clone(), opts, &mut writer);
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert!(out.diagnostic.contains("cannot load profiles"));
        assert!(!out.trusted);
    }

    #[test]
    fn repair_warning_unattempted_empty() {
        // No finalize pin, no sudo: nothing attempted, no warning.
        let writer = NullWriter;
        assert_eq!(repair_warning_for("/tmp/whatever", &writer), "");
    }

    #[test]
    fn scan_decision_defaults_unprobed() {
        let d = ScanDecision::default();
        assert!(!d.ok);
        assert_eq!(d.off_loc, -1);
        assert_eq!(d.off_size, -1);
        assert_eq!(d.off_force, -1);
        assert_eq!(d.off_fixed_end, -1);
        assert!(!d.channel("lc").present);
        assert!(!d.channel("cp").present);
    }

    #[test]
    fn extra_channel_default_absent() {
        let c = ExtraChannel::default();
        assert!(!c.present);
        assert!(c.elf.is_empty());
    }

    fn failed_out(message: &str) -> OpOut {
        OpOut {
            ok: false,
            message: message.to_string(),
        }
    }

    /// Drive one scripted refusal through the collector and the
    /// refusal-code stamp: the offline shape of the record
    /// refusal path.
    fn run_scripted_refusal(tmp: &TestDir, load_out: OpOut, attach_out: OpOut) -> RunResult {
        let cfg = CollectorConfig {
            duration_s: 60,
            max_events_bytes: 134217728,
            output: format!("{}/cap", tmp.as_str()),
            profile_id: "refuse-probe".to_string(),
            pid: 4242,
            ..Default::default()
        };
        let mut kernel = ScriptKernel::new();
        kernel.load_out = load_out;
        kernel.attach_out = attach_out;
        zeros(&mut kernel, 2, 2);
        let mut clock = ScriptClock::new();
        clock.add(1000000000);
        let mut signal = ScriptSignal::new();
        let mut writer = ScriptWriter::new();
        let mut collector = Collector::new(cfg);
        let mut result = collector.run(&mut kernel, &mut clock, &mut signal, &mut writer);
        // The scripted path performs no verifier replay, so the
        // stamp never promises replay lines here.
        stamp_load_refusal_code(&mut result, false);
        result
    }

    fn ok_out() -> OpOut {
        OpOut {
            ok: true,
            message: String::new(),
        }
    }

    /// The exact attach-path nested-load diagnostic the kernel
    /// layer reports when the verifier rejects a program load
    /// during attach.
    fn nested_attach_failure() -> String {
        "ch2 op=3 domain=2 code=-13 EACCES: verifier rejected, see log: copy channel program `mv_bounce`: load for swiotlb_bounce failed: Permission denied (os error 13)".to_string()
    }

    #[test]
    fn attach_nested_refusal_emits_code_line() {
        // Attach-path nested load rejection: exit 3, no
        // capture, and the exact verifier-rejected code line.
        let tmp = TestDir::create("memveil-refuse").expect("mkdtemp");
        let failed = nested_attach_failure();
        let result = run_scripted_refusal(&tmp, ok_out(), failed_out(&failed));
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.end_reason, "unknown");
        assert_eq!(result.outcome, "refused");
        assert_eq!(result.diagnostic, format!("attach: {failed}"));
        assert!(
            !std::path::Path::new(&format!("{}/cap", tmp.as_str())).exists(),
            "a refused record leaves no capture"
        );
        assert_eq!(result.code, "verifier-rejected");
        let lines = refusal_stderr_lines("record", &result.diagnostic, &result.code, &result.fix);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], "memveil record: code: verifier-rejected\n");
        // The scripted path performs no verifier replay, so its
        // lineless diagnostic earns the honest remedy, not the tail
        // pointer the live path shows above real replay lines.
        assert_eq!(
            lines[2],
            "memveil record: fix: the kernel verifier rejected the object; no verifier lines were recovered\n"
        );
    }

    #[test]
    fn attach_link_refusal_emits_code_line() {
        // Ordinary link failure, same errno: classified by the
        // errno, not by nested-load wording. The site marker —
        // not the cause text — steers the remedy, so even this
        // older producer shape (verifier cause, link site) earns
        // the honest link wording.
        let tmp = TestDir::create("memveil-refuse").expect("mkdtemp");
        let failed = "ch2 op=3 domain=2 code=-13 EACCES: verifier rejected, see log: copy channel program `mv_bounce`: attach to swiotlb_bounce failed: Permission denied (os error 13)".to_string();
        let result = run_scripted_refusal(&tmp, ok_out(), failed_out(&failed));
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.outcome, "refused");
        assert_eq!(result.diagnostic, format!("attach: {failed}"));
        assert!(
            !std::path::Path::new(&format!("{}/cap", tmp.as_str())).exists(),
            "a refused record leaves no capture"
        );
        assert_eq!(result.code, "verifier-rejected");
        let lines = refusal_stderr_lines("record", &result.diagnostic, &result.code, &result.fix);
        assert_eq!(lines[1], "memveil record: code: verifier-rejected\n");
        assert_eq!(
            lines[2],
            "memveil record: fix: the program loaded but the kernel refused to attach it; run as root and check the attach target\n"
        );
    }

    #[test]
    fn load_phase_refusal_emits_code_line() {
        // Load-phase refusal with the same errno: the
        // precedent pin for the attach-path contract.
        let tmp = TestDir::create("memveil-refuse").expect("mkdtemp");
        let failed = "ch0 op=2 domain=2 code=-13 EACCES: verifier rejected, see log: attempt channel: load failed: Permission denied (os error 13)".to_string();
        let result = run_scripted_refusal(&tmp, failed_out(&failed), ok_out());
        assert_eq!(result.exit_code, EXIT_REFUSAL);
        assert_eq!(result.outcome, "refused");
        assert_eq!(result.diagnostic, format!("load: {failed}"));
        assert!(
            !std::path::Path::new(&format!("{}/cap", tmp.as_str())).exists(),
            "a refused record leaves no capture"
        );
        assert_eq!(result.code, "verifier-rejected");
        let lines = refusal_stderr_lines("record", &result.diagnostic, &result.code, &result.fix);
        assert_eq!(lines[1], "memveil record: code: verifier-rejected\n");
    }

    #[test]
    fn real_link_errno_flows_to_code_line() {
        // A genuine ordinary-link failure end to end: the program
        // loads, then the raw-tracepoint link syscall refuses
        // EACCES and rollback succeeds (no suffix). Aya's Display
        // names only the failed call while the errno rides the
        // source chain, so every stage below must carry the real
        // errno without any injected code text.
        let error = aya::programs::ProgramError::from(aya::sys::SyscallError {
            call: "bpf_raw_tracepoint_open",
            io_error: std::io::Error::from_raw_os_error(libc::EACCES),
        });
        // Premise pin: the loader Display really is codeless, which
        // is why formatting it alone loses the errno.
        assert_eq!(error.to_string(), "`bpf_raw_tracepoint_open` failed");
        let spec = spec_for_program("mv_bounce").expect("copy channel bounce spec");
        let tag = format!("{} channel program `{}`", Channel::Copy, spec.program);
        let message = format_failed_link(&tag, &spec, &error);
        assert!(
            !message.contains("code=-13"),
            "the link message must not inject the code itself: {message}"
        );
        let oped = session_message(3, &SessionError::Attach(message));
        // Collector verb plus kernel channel tag wrap the segment.
        let diagnostic = format!("attach: ch2 {oped}");
        assert!(
            diagnostic.contains("op=3 domain=2 code=-13 EACCES"),
            "the op-3 segment carries the real errno: {diagnostic}"
        );
        let mut result = RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic,
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        };
        // A link failure's blamed object loads fine, so the replay
        // yields no lines; the remedy names the failed link
        // operation instead of the verifier, which never ran.
        stamp_load_refusal_code(&mut result, false);
        assert_eq!(result.code, "verifier-rejected");
        let lines = refusal_stderr_lines("record", &result.diagnostic, &result.code, &result.fix);
        assert_eq!(lines[1], "memveil record: code: verifier-rejected\n");
        assert_eq!(
            lines[2],
            "memveil record: fix: the program loaded but the kernel refused to attach it; run as root and check the attach target\n"
        );
    }

    #[test]
    fn real_link_errno_carries_link_worded_diagnosis() {
        // A genuine ordinary-link failure end to end: the program
        // loads, then the raw-tracepoint link syscall refuses
        // EACCES. The machine code stays verifier-rejected per
        // the errno contract, but every human-readable word must
        // name the failed link operation — the program loaded fine
        // and only its link failed.
        let error = aya::programs::ProgramError::from(aya::sys::SyscallError {
            call: "bpf_raw_tracepoint_open",
            io_error: std::io::Error::from_raw_os_error(libc::EACCES),
        });
        let spec = spec_for_program("mv_bounce").expect("copy channel bounce spec");
        let tag = format!("{} channel program `{}`", Channel::Copy, spec.program);
        let message = format_failed_link(&tag, &spec, &error);
        let oped = session_message(3, &SessionError::Attach(message));
        let diagnostic = format!("attach: ch2 {oped}");
        assert!(
            oped.contains("attach refused"),
            "the cause names the failed link operation: {oped}"
        );
        assert!(
            !oped.contains("verifier rejected"),
            "a link failure never blames the verifier: {oped}"
        );
        let mut result = RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic,
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        };
        stamp_load_refusal_code(&mut result, false);
        assert_eq!(result.code, "verifier-rejected");
        let lines = refusal_stderr_lines("record", &result.diagnostic, &result.code, &result.fix);
        assert_eq!(lines[1], "memveil record: code: verifier-rejected\n");
        assert_eq!(
            lines[2],
            "memveil record: fix: the program loaded but the kernel refused to attach it; run as root and check the attach target\n"
        );
    }

    /// Replay eligibility plus blamed channel for one
    /// diagnostic through the production call pattern: parse
    /// once, then route from the parse.
    fn replay_routing(diagnostic: &str) -> (bool, i64) {
        let refusal = parse_load_refusal(diagnostic);
        (
            is_load_errno_failure(refusal.as_ref()),
            load_fail_channel(refusal.as_ref()),
        )
    }

    #[test]
    fn load_fail_channel_recognizes_collector_verbs() {
        // The collector prefixes the first tagged segment with its
        // verb ("attach: ch2 ...", "load: ch1 ..."): the blamed
        // channel hides behind ": ", not just the string start or
        // a join separator. Missing it replays the attempt object
        // instead of the blamed one.
        assert_eq!(
            replay_routing(
                "attach: ch2 op=3 domain=2 code=-13 EACCES: verifier rejected, see log: copy channel program `mv_bounce`: load for swiotlb_bounce failed: Permission denied (os error 13)"
            ),
            (true, 2)
        );
        assert_eq!(
            replay_routing("load: ch1 op=2 domain=2 code=-22 EINVAL: x"),
            (true, 1)
        );
        // Bare tags, joins, and untagged diagnostics keep their
        // established shapes; a non-verifier errno classifies but
        // earns no replay.
        assert_eq!(replay_routing("ch2 op=3 domain=2 code=-13: x"), (true, 2));
        assert_eq!(
            replay_routing("ch0 op=2 domain=2: x; ch2 op=3 domain=2 code=-13: y"),
            (true, 2)
        );
        assert_eq!(
            replay_routing("load: ch0 op=2 domain=2 code=-1: x"),
            (false, 0)
        );
        assert_eq!(replay_routing("op=2 domain=2 code=-13: x"), (true, 0));
        // Two errno'd segments route to the first classifying
        // header — the one whose errno selects the stamped code —
        // never to a later tag the code ignores.
        assert_eq!(
            replay_routing("attach: ch2 op=3 domain=2 code=-13: x; ch1 op=2 domain=2 code=-13: y"),
            (true, 2)
        );
        // A rollback note names a channel without blaming it:
        // "rollback ch2:" carries a colon, never the tag's space,
        // and the codeless diagnostic replays nothing at all.
        assert_eq!(
            replay_routing("attach: ch0 op=2 domain=2: x; rollback ch2: detach failed"),
            (false, 0)
        );
    }

    #[test]
    fn codeless_diagnostic_replays_nothing() {
        // Replay eligibility and channel routing read the same
        // parsed refusal as the classifier: a codeless geometry
        // refusal whose free text happens to name a channel and
        // an errno replays no object at all.
        let diagnostic =
            "load: ch0 op=2 domain=2: attempt channel: unexpected map extra: ch2 note code=-13";
        assert_eq!(crate::capture::loadcheck::load_refusal_code(diagnostic), "");
        let refusal = parse_load_refusal(diagnostic);
        assert_eq!(refusal, None);
        assert!(
            !is_load_errno_failure(refusal.as_ref()),
            "a codeless diagnostic is never replay-eligible"
        );
        assert_eq!(load_fail_channel(refusal.as_ref()), 0);
    }

    #[test]
    fn blamed_channel_routing_follows_the_classifying_header() {
        // Genuine shapes route to the blamed object: the channel
        // tag of the header whose errno slot classified, with
        // untagged diagnostics replaying the attempt object.
        assert_eq!(
            replay_routing("attach: ch2 op=3 domain=2 code=-13 EACCES: x"),
            (true, 2)
        );
        assert_eq!(
            replay_routing("load: ch1 op=2 domain=2 code=-22 EINVAL: x"),
            (true, 1)
        );
        assert_eq!(
            replay_routing("ch0 op=2 domain=2: x; ch2 op=3 domain=2 code=-13: y"),
            (true, 2)
        );
        assert_eq!(replay_routing("op=2 domain=2 code=-13: x"), (true, 0));
        // A codeless later tag votes nothing: the blamed object is
        // the copy one even though ch1 is named.
        assert_eq!(
            replay_routing("attach: ch2 op=3 domain=2 code=-13: x; ch1 op=2 domain=2: y"),
            (true, 2)
        );
        // A non-verifier errno classifies but replays nothing:
        // only EINVAL/EACCES refusals carry verifier lines worth
        // recovering.
        assert_eq!(
            replay_routing("load: ch0 op=2 domain=2 code=-1 EPERM: x"),
            (false, 0)
        );
    }

    #[test]
    fn refusal_fix_honesty_matrix() {
        // Only the verifier remedy promises lines, so only it
        // branches on the replay evidence; link-phase refusals
        // name the failed attach instead, since the verifier
        // never ran; every other code keeps the shared remedy
        // either way.
        assert_eq!(
            refusal_fix("verifier-rejected", false, false),
            "the kernel verifier rejected the object; no verifier lines were recovered"
        );
        assert!(
            !refusal_fix("verifier-rejected", false, false).contains("lines above"),
            "a lineless remedy must not promise lines"
        );
        assert_eq!(
            refusal_fix("verifier-rejected", true, false),
            crate::platform::kernelgate::remedy_for("verifier-rejected")
        );
        assert!(
            refusal_fix("verifier-rejected", true, false).contains("lines above"),
            "real replay lines earn the tail pointer"
        );
        for replay_lines in [false, true] {
            let fix = refusal_fix("verifier-rejected", replay_lines, true);
            assert_eq!(
                fix,
                "the program loaded but the kernel refused to attach it; run as root and check the attach target"
            );
            assert!(
                !fix.contains("verifier"),
                "a link remedy never names the verifier: {fix}"
            );
        }
        for code in ["load-eperm", "load-enomem", "load-failed"] {
            let shared = crate::platform::kernelgate::remedy_for(code);
            assert_eq!(refusal_fix(code, false, false), shared);
            assert_eq!(refusal_fix(code, true, false), shared);
            assert_eq!(
                refusal_fix(code, false, true),
                shared,
                "the link flag only steers the verifier text"
            );
        }
    }

    #[test]
    fn attach_nested_refusal_with_lines_keeps_tail_pointer() {
        // The fixed live shape: the blamed-channel replay appends
        // real verifier lines to the diagnostic, so the stamp
        // keeps the shared tail-pointer remedy and the lines are
        // really above it in the rendered refusal line.
        let tmp = TestDir::create("memveil-refuse").expect("mkdtemp");
        let failed = nested_attach_failure();
        let mut result = run_scripted_refusal(&tmp, ok_out(), failed_out(&failed));
        assert_eq!(result.code, "verifier-rejected");
        // Replay the fixed production append verbatim: one newline
        // plus each tail line, then re-stamp with lines present.
        result.code.clear();
        result.fix.clear();
        result.diagnostic += "\n0: R1=ctx() R2=0";
        result.diagnostic += "\n1: R0=0";
        stamp_load_refusal_code(&mut result, true);
        assert_eq!(result.code, "verifier-rejected");
        let lines = refusal_stderr_lines("record", &result.diagnostic, &result.code, &result.fix);
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[1], "memveil record: code: verifier-rejected\n");
        assert_eq!(
            lines[2],
            "memveil record: fix: the kernel verifier rejected the object; see the verifier lines above\n"
        );
        assert!(
            lines[0].contains("R1=ctx()") && lines[0].contains("R0=0"),
            "the promised lines are really in the refusal line: {}",
            lines[0]
        );
    }

    #[test]
    fn refusal_stamp_base_control() {
        // Base control: finalized runs stay codeless and print
        // no code line; coded and unclassified refusals pass
        // through untouched. The finalized and pre-coded
        // controls carry a classifiable op-3 errno, so each
        // preservation guard is tested independently: without
        // its guard, the stamp would fire here.
        let classifiable =
            "ch2 op=3 domain=2 code=-13 EACCES: verifier rejected, see log: x".to_string();
        let mut done = RunResult {
            exit_code: EXIT_OK,
            end_reason: "complete".to_string(),
            outcome: "finalized".to_string(),
            diagnostic: classifiable.clone(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        };
        stamp_load_refusal_code(&mut done, false);
        assert!(done.code.is_empty());
        assert!(done.fix.is_empty());
        let lines = refusal_stderr_lines("record", "ready", &done.code, &done.fix);
        assert_eq!(lines, vec!["memveil record: ready\n".to_string()]);
        let mut coded = RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic: classifiable,
            fix: "check the lockdown state".to_string(),
            code: "tracefs-hidden".to_string(),
            unknown: false,
            trusted: false,
        };
        stamp_load_refusal_code(&mut coded, false);
        assert_eq!(coded.code, "tracefs-hidden");
        assert_eq!(coded.fix, "check the lockdown state");
        let mut other_op = RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic: "op=4 domain=2 code=-13: poll failed".to_string(),
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        };
        stamp_load_refusal_code(&mut other_op, false);
        assert!(other_op.code.is_empty());
        assert!(other_op.fix.is_empty());
    }

    /// The genuine mv_bounce link-EACCES diagnostic, built exactly
    /// like `real_link_errno_flows_to_code_line`: the program
    /// loads, then the raw-tracepoint link syscall refuses EACCES.
    fn genuine_link_eacces_diagnostic() -> String {
        let error = aya::programs::ProgramError::from(aya::sys::SyscallError {
            call: "bpf_raw_tracepoint_open",
            io_error: std::io::Error::from_raw_os_error(libc::EACCES),
        });
        let spec = spec_for_program("mv_bounce").expect("copy channel bounce spec");
        let tag = format!("{} channel program `{}`", Channel::Copy, spec.program);
        let message = format_failed_link(&tag, &spec, &error);
        let oped = session_message(3, &SessionError::Attach(message));
        format!("attach: ch2 {oped}")
    }

    #[test]
    fn link_phase_verifier_rejection_replays_nothing() {
        // A genuine link denial parses link-phase with the
        // verifier-rejected machine code —
        // but the blamed program loaded fine and only its link
        // failed, so no replay may run (a replay would reach the next
        // program and append its foreign verifier log to this
        // link refusal). The machine code and link remedy stay.
        let diagnostic = genuine_link_eacces_diagnostic();
        let refusal = parse_load_refusal(&diagnostic).expect("a link errno classifies");
        assert_eq!(refusal.code, "verifier-rejected");
        assert_eq!(refusal.channel, 2);
        assert_eq!(refusal.op, 3);
        assert!(
            refusal.link_phase,
            "the blamed segment failed linking: {diagnostic}"
        );
        assert_eq!(
            replay_routing(&diagnostic),
            (false, 2),
            "a link-phase failure must not replay: {diagnostic}"
        );
        // The stamp still codes the refusal and words the remedy
        // for the failed link (no replay lines: nothing replayed).
        let mut result = RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic,
            fix: String::new(),
            code: String::new(),
            unknown: false,
            trusted: false,
        };
        stamp_load_refusal_code(&mut result, false);
        assert_eq!(result.code, "verifier-rejected");
        assert_eq!(
            result.fix,
            "the program loaded but the kernel refused to attach it; run as root and check the attach target"
        );
    }

    #[test]
    fn nested_load_phase_verifier_rejection_still_replays() {
        // Control: an attach-path nested program-load rejection
        // genuinely failed verification, so its blamed-channel
        // replay stays eligible.
        let diagnostic = format!("attach: {}", nested_attach_failure());
        let refusal = parse_load_refusal(&diagnostic).expect("a nested errno classifies");
        assert_eq!(refusal.code, "verifier-rejected");
        assert!(
            !refusal.link_phase,
            "a nested load failure is load-phase: {diagnostic}"
        );
        assert_eq!(
            replay_routing(&diagnostic),
            (true, 2),
            "a load-phase failure keeps its replay: {diagnostic}"
        );
    }

    #[test]
    fn link_phase_first_header_suppresses_later_load_replay() {
        // The first classifying header wins: when it is
        // link-phase, no replay runs even though a later segment
        // names a load-phase errno.
        let diagnostic = "attach: ch2 op=3 domain=2 code=-13 EACCES: attach refused: copy channel program `mv_bounce`: attach to swiotlb_bounce failed: Permission denied (os error 13); ch1 op=2 domain=2 code=-22 EINVAL: x";
        let refusal = parse_load_refusal(diagnostic).expect("the first errno classifies");
        assert_eq!(refusal.code, "verifier-rejected");
        assert_eq!(refusal.channel, 2);
        assert!(
            refusal.link_phase,
            "the classifying header is link-phase: {diagnostic}"
        );
        assert_eq!(
            replay_routing(diagnostic),
            (false, 2),
            "a link-phase classifying header suppresses replay: {diagnostic}"
        );
    }
}
