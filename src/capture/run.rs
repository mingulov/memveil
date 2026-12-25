// SPDX-License-Identifier: GPL-3.0-or-later
//! Shared collection service: admission plus the collector run.
//!
//! The record verb and live top share
//! this one narrow boundary: run options with fixed
//! defaults, capability parsing, admission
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

use super::budget::memory_needed;
use super::callers::NativeCallers;
use super::collector::{
    Collector, CollectorConfig, EXIT_INVALID, EXIT_REFUSAL, KernelSource, RunResult,
};
use super::dma::{DmaKernel, NativeDma};
use super::judge::{Admitted, Evidence, judge_request, tracepoint_file, with_base};
use super::kernel::AyaKernel;
use super::lifetimes::{LifetimesKernel, NativeLifetimes};
use super::live::WriterSource;
use super::loadcheck::{LoadDiag, LoadRefusal, diagnose_load, parse_load_refusal};
use super::loss_check::{LossCheck, check_live};
use super::pools::mapping_room;
use crate::bpf::Channel;
use crate::bpf::maps::ring_bytes;
use crate::cli::report::CliError;
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_CENSUS, CAP_COPY_ACTUAL, CAP_DMA_PATHS,
    CAP_EXPOSURE_CONTEXT, CAP_GROUP_IO, CAP_MAPPING_INVENTORY, CAP_MAPPING_LIFECYCLE,
    CAP_OBJECT_LIFETIMES, ORDINARY_CAPABILITIES, is_ordinary_capability, split_capability_items,
};
use crate::model::session::{
    EvidenceItem, GUEST_SOURCE_UNREAD, HYPERVISOR_ISOLATION, NOT_COUNTED, clip_gap,
};
use crate::model::validate::check_opaque_id;
use crate::platform::artifact_files::{join_root, restore_capture_ownership};
use crate::platform::btf::MAX_KERNEL_BTF_BYTES;
use crate::platform::clock::{MonoClock, check_timens};
use crate::platform::evidence::{
    GuestInfo, detect_environment, guest_source_unread, platform_cell_for_capability,
    stated_isolation,
};
use crate::platform::hash::sha256_hex;
use crate::platform::hooks::{ATTEMPT, COPY, LIFECYCLE, Source};
use crate::platform::kernelgate::remedy_for;
use crate::platform::live_config::{
    LiveValue, MAX_IMAGE_BYTES, read_live_bid, read_live_bytes, read_live_config,
};
use crate::platform::outcome::OpOut;
use crate::platform::prechecks::check_memcg;
use crate::platform::reader::{
    EvidenceReader, open_evidence_reader, read_evidence, read_host_file,
};
use crate::platform::runtime::object;
use crate::platform::signal::LiveSignalSource;
use crate::platform::trace_offsets::{MAX_FORMAT_BYTES, OffsetProbe};
use std::io::Write as _;
use std::time::Duration;

/// Default capture duration in seconds.
pub const DEFAULT_DURATION_S: u64 = 60;
/// Default events budget: always replays under the report cap.
pub const DEFAULT_MAX_EVENTS_BYTES: u64 = 1 << 30;
/// The capabilities one recording of shared memory takes together.
pub const SHARED_CAPS: &str = "census,object-lifetimes,mapping-inventory,exposure-context";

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
            capabilities: String::new(),
            device: String::new(),
            has_device: false,
            strict: false,
        }
    }
}

/// Parsed capability request: caps in order, or err.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapsOut {
    /// True when the request parsed.
    pub ok: bool,
    /// Requested caps in order.
    pub caps: Vec<String>,
    /// The caps without those that the program adds.
    pub asked: Vec<String>,
    /// True for `all`: each of them that can run.
    pub every: bool,
    /// Parse failure; empty when ok.
    pub err: String,
}

/// A device filter needs an ordinary channel: hookless exposure
/// records no attempts to narrow.
pub fn check_device_selection(caps: &[String], device: bool) -> Result<(), CliError> {
    if device && !caps.iter().any(|cap| is_ordinary_capability(cap)) {
        return Err(CliError {
            message: "--device selects alongside ordinary channels only".into(),
        });
    }
    Ok(())
}

/// Parse requested capabilities in order.
///
/// Empty means the attempts and, where it can run, the count of their
/// callers; the sole item "io" means each of the four record channels that can
/// run. Unknown ids and empty items refuse, and duplicate names are usage
/// errors. Mappings and copies bring attempt-trace with them when it is not
/// named.
pub fn parse_requested_caps(want: &str) -> CapsOut {
    let mut out = CapsOut::default();
    if want == CAP_GROUP_IO {
        out.caps
            .extend(ORDINARY_CAPABILITIES.iter().map(|cap| cap.to_string()));
        out.asked = out.caps.clone();
        out.every = true;
        out.ok = true;
        return out;
    }
    let mut items = Vec::new();
    if want.is_empty() {
        items.push(CAP_ATTEMPT_TRACE.to_string());
        items.push(CAP_BOUNCE_CALLERS.to_string());
        out.every = true;
    } else {
        match split_capability_items(want) {
            Ok(parsed) => items = parsed,
            Err(err) if err.code == "empty-item" => {
                out.err = "bad capability list".to_string();
                return out;
            }
            Err(err) => {
                out.err = format!("unknown capability: {}", err.item);
                if err.item == "all" {
                    out.err += " (use io for all sources of the I/O bounce pool)";
                }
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
    out.asked = out.caps.clone();
    let needs_attempts = |cap: &String| with_base(cap).len() > 1;
    let has_attempt = out.caps.iter().any(|cap| cap == CAP_ATTEMPT_TRACE);
    if !has_attempt && out.caps.iter().any(needs_attempts) {
        out.caps.insert(0, CAP_ATTEMPT_TRACE.to_string());
    }
    out.ok = true;
    out
}

/// The programs of a source, for load diagnostics.
pub fn program_names(source: &Source) -> Vec<String> {
    let parts = source.parts.iter().flat_map(|part| part.hooks);
    let hooks = source.hooks.iter().chain(parts);
    hooks.map(|hook| hook.program.to_string()).collect()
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

/// What identifies the running kernel, as the recording names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct KernelIdentity {
    config: LiveValue,
    config_src: String,
    btf: LiveValue,
    format: LiveValue,
    image: LiveValue,
    image_bid: LiveValue,
}

/// Read the running kernel's identity. Without attempts there is no format
/// text, and its hash is said to be unmeasured.
fn measure_kernel(root: &str, release: &str, format_bytes: Option<&[u8]>) -> KernelIdentity {
    let config = read_live_config(root, release);
    let format = match format_bytes {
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
    KernelIdentity {
        config: config.value,
        config_src: config.src,
        btf: read_live_bytes(root, "/sys/kernel/btf/vmlinux", "btf", MAX_KERNEL_BTF_BYTES),
        format,
        image: read_live_bytes(
            root,
            &format!("/boot/vmlinuz-{release}"),
            "image",
            MAX_IMAGE_BYTES,
        ),
        image_bid: read_live_bid(root),
    }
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
        "attempt-trace.loss-check".to_string(),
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
/// Empty states mean that nothing was read;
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
        item.interpretation = "unavailable: not measured".to_string();
    } else if v.detail.is_empty() {
        item.interpretation = format!("unavailable: {}", v.state);
    } else {
        item.interpretation = format!("unavailable: {}: {}", v.state, v.detail);
    }
    item
}

/// Give a refusal for lack of space its code and its advice.
fn name_full_disk(out: &mut RunResult) {
    let full = [super::writer::NO_SPACE, "(os error 28)", "(os error 122)"];
    // A program that the kernel refuses can have the same number.
    let load = parse_load_refusal(&out.diagnostic).is_some();
    if out.code.is_empty() && !load && full.iter().any(|text| out.diagnostic.contains(text)) {
        out.code = "no-space".to_string();
        out.fix =
            "make room there, or name a directory on another file system with --output".to_string();
    }
}

/// What an admitted request records with.
struct Admission {
    request: Admitted,
    measured: KernelIdentity,
}

impl Admission {
    fn has(&self, capability: &str) -> bool {
        self.request
            .sources
            .iter()
            .any(|(source, _)| source.capability == capability)
    }
}

/// What the recording and `doctor` say about an admitted request.
pub(crate) fn decision_text(request: &Admitted) -> &'static str {
    if request.sources.is_empty() {
        "nothing attaches, no hook checked"
    } else {
        "checked on this running kernel"
    }
}

/// The bytes that describe the tracepoint of the attempts, when they are asked for.
fn attempt_format(reader: &EvidenceReader, request: &Admitted) -> Option<Vec<u8>> {
    let (_, ready) = request
        .sources
        .iter()
        .find(|(_, ready)| ready.attempt_offsets().is_some())?;
    let site = ready.hooks.first()?;
    let name = format!("{}:{}", site.target_a, site.target_b);
    let path = tracepoint_file(reader, &name, "format");
    read_evidence(reader, &path, MAX_FORMAT_BYTES).ok()
}

/// Admission evidence of one ordinary run, in capture order.
fn run_evidence(
    admission: &Admission,
    release: &str,
    guest: &GuestInfo,
    no_timens: bool,
    loss: Option<&LossCheck>,
) -> Vec<EvidenceItem> {
    let mut evidence = Vec::new();
    evidence.push(value_item(
        "hooks.check".to_string(),
        decision_text(&admission.request).to_string(),
    ));
    // Parts that do not record follow once their source is attached.
    evidence.extend(
        admission
            .request
            .gaps()
            .into_iter()
            .filter(|item| item.source != NOT_COUNTED),
    );
    if no_timens {
        evidence.push(value_item("clock.time_namespace".into(), "absent".into()));
    }
    evidence.push(value_item(
        "capabilities.selected".to_string(),
        admission.request.caps.join(","),
    ));
    if let Some(check) = loss {
        evidence.extend(attempt_loss_evidence(release, check));
    }
    for (source, ready) in &admission.request.sources {
        let name = source.capability;
        let (elf, channel) = match name {
            CAP_ATTEMPT_TRACE => (object::ATTEMPT, Some(Channel::Attempt)),
            CAP_MAPPING_LIFECYCLE => (object::LIFECYCLE, Some(Channel::Lifecycle)),
            CAP_COPY_ACTUAL => (object::COPY, Some(Channel::Copy)),
            CAP_OBJECT_LIFETIMES => (object::LIFETIMES, None),
            _ => (object::DMA, None),
        };
        evidence.push(value_item(format!("{name}.object.sha256"), sha256_hex(elf)));
        if let Some(channel) = channel {
            let bytes = ring_bytes(channel).to_string();
            evidence.push(value_item(format!("{name}.ring.bytes"), bytes));
        }
        // The capabilities name the hooks of the other three. A part that the
        // kernel refuses later has its own line.
        if channel.is_none() {
            let parts = ready.parts.iter().flat_map(|(_, sites)| sites);
            let mut functions: Vec<&str> = Vec::new();
            for site in ready.hooks.iter().chain(parts) {
                if !functions.contains(&&site.target_a[..]) {
                    functions.push(&site.target_a);
                }
            }
            let names = clip_gap(functions.join(","));
            evidence.push(value_item(format!("{name}functions"), names));
        }
    }
    let layouts: Vec<String> = admission
        .request
        .sources
        .iter()
        .flat_map(|(_, ready)| ready.layouts.clone())
        .collect();
    append_layout_evidence(&mut evidence, &layouts);
    let release = if release.is_empty() {
        "unavailable: release unknown"
    } else {
        release
    };
    evidence.push(value_item(
        "kernel.release".to_string(),
        release.to_string(),
    ));
    evidence.extend(stated_isolation_item(guest));
    let measured = &admission.measured;
    evidence.push(render_provenance("kernel.build_id", &measured.image_bid));
    evidence.push(render_provenance("config.sha256", &measured.config));
    let mut config_src = LiveValue::default();
    if !measured.config_src.is_empty() {
        config_src.state = "value".to_string();
        config_src.value = measured.config_src.clone();
    }
    evidence.push(render_provenance("config.src", &config_src));
    evidence.push(render_provenance("btf.sha256", &measured.btf));
    evidence.push(render_provenance("format.sha256", &measured.format));
    evidence.push(render_provenance("image.sha256", &measured.image));
    evidence
}

/// What the hypervisor states about isolation, for the capture.
pub(crate) fn stated_isolation_item(guest: &GuestInfo) -> Option<EvidenceItem> {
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

/// Platform cell of each exposure channel, empty when not requested.
struct ExposureCells {
    census: String,
    mapping: String,
    context: String,
    lifetimes: String,
    dma: String,
}

/// Collector settings for one admitted selection: every channel records
/// the platform cell the guest maps to.
fn collector_config(
    root: &str,
    opts: &RecordOptions,
    admission: &Admission,
    cells: ExposureCells,
) -> CollectorConfig {
    let has = |capability| admission.has(capability);
    let offsets = admission
        .request
        .sources
        .iter()
        .find_map(|(_, ready)| ready.attempt_offsets());
    let offset = |field: fn(&OffsetProbe) -> i64| offsets.map_or(-1, field);
    // Live captures sample the default SWIOTLB pool counters at
    // start, periodically, and close; unreadable counters stay
    // in the samples as unavailable halves, never as failed runs.
    CollectorConfig {
        duration_s: opts.duration_s,
        requested: parse_requested_caps(&opts.capabilities).asked,
        max_events_bytes: opts.max_events_bytes,
        output: opts.output.clone(),
        off_loc: offset(|probe| probe.loc_off),
        off_size: offset(|probe| probe.size_off),
        off_force: offset(|probe| probe.force_off),
        off_fixed_end: offset(|probe| probe.fixed_end),
        has_pool_sample: true,
        pid: std::process::id() as i64,
        has_ring_bytes: true,
        ring_bytes: ring_bytes(Channel::Attempt),
        has_lifecycle: has(CAP_MAPPING_LIFECYCLE),
        lifecycle_ring_bytes: ring_bytes(Channel::Lifecycle),
        has_copy: has(CAP_COPY_ACTUAL),
        copy_ring_bytes: ring_bytes(Channel::Copy),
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
        has_attempt: has(CAP_ATTEMPT_TRACE),
        has_callers: has(CAP_BOUNCE_CALLERS),
        callers_needed: !parse_requested_caps(&opts.capabilities).every,
        has_lifetimes: has(CAP_OBJECT_LIFETIMES),
        lifetimes_cell: cells.lifetimes,
        has_dma: has(CAP_DMA_PATHS),
        dma_cell: cells.dma,
        ..Default::default()
    }
}

/// Run admission plus collection; return the raw outcome.
///
/// `root` is the evidence root ("" for the live host). Pre-run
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
        code: "workload-receipt-unavailable".to_string(),
        trusted: true,
        ..RunResult::default()
    }
}

/// When memory runs out, let the kernel end other processes first: the recorder
/// does not fill it, and its end would lose the last part of the recording.
fn spare_recorder() {
    const SCORE: &str = "/proc/self/oom_score_adj";
    let score = std::fs::read_to_string(SCORE).unwrap_or_default();
    if score.trim().parse::<i32>().is_ok_and(|score| score > -500) {
        // Only root may lower it.
        let _ = std::fs::write(SCORE, "-500");
    }
}

/// Refuse what this place cannot hold before anything is loaded.
fn check_room(
    reader: &EvidenceReader,
    caps: &[String],
    output: &str,
    live: bool,
) -> Option<RunResult> {
    let refuse = |why: String, code: &str, fix: &str| {
        Some(RunResult {
            exit_code: EXIT_REFUSAL,
            diagnostic: why,
            code: code.to_string(),
            fix: fix.to_string(),
            trusted: true,
            ..RunResult::default()
        })
    };
    if live && let Err(no) = super::place::check_output(output) {
        return refuse(no.why, no.code, no.fix);
    }
    let memory = check_memcg(reader, memory_needed(caps, mapping_room(reader)));
    if memory.state == "fail" {
        let fix = remedy_for(&memory.code);
        return refuse(memory.reason, &memory.code, &fix);
    }
    None
}

/// Admit configured recording and run its bounded capture.
pub fn run_collector_with<W: WriterSource>(
    root: &str,
    opts: RecordOptions,
    writer: &mut W,
) -> RunResult {
    let precheck = parse_requested_caps(&opts.capabilities);
    if !precheck.ok {
        return RunResult {
            exit_code: EXIT_INVALID,
            end_reason: String::new(),
            outcome: String::new(),
            diagnostic: "invalid capability selector".to_string(),
            trusted: true,
            ..RunResult::default()
        };
    }
    let workload = if let Some(ms) = opts.observe_after_ms {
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
    if root.is_empty() {
        spare_recorder();
    }
    let reader = match open_evidence_reader(root) {
        Ok(reader) => reader,
        Err(e) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                end_reason: String::new(),
                outcome: String::new(),
                diagnostic: format!("cannot open evidence: {e}"),
                ..RunResult::default()
            };
        }
    };
    let env = detect_environment(&reader);
    let timens = check_timens();
    let evidence = Evidence::new(&reader, &env, &timens);
    let request = match judge_request(&precheck.caps, precheck.every, &evidence) {
        Ok(request) => request,
        Err(no) => {
            return RunResult {
                exit_code: EXIT_REFUSAL,
                diagnostic: no.reason,
                fix: no.fix,
                code: no.code,
                works: no.works,
                unknown: no.unknown,
                trusted: true,
                ..RunResult::default()
            };
        }
    };
    if let Some(refusal) = check_room(&reader, &request.caps, &opts.output, root.is_empty()) {
        return refusal;
    }
    writer.gaps(&request.gaps());
    let format = attempt_format(&reader, &request);
    // The judge has refused what needs a guest that is not known.
    let cell = |capability: &str| {
        let asked = request.caps.iter().any(|cap| cap == capability);
        let cell = asked.then(|| platform_cell_for_capability(capability, &env.guest, &env.hyperv));
        cell.flatten().unwrap_or_default().to_string()
    };
    let cells = ExposureCells {
        census: cell(CAP_CENSUS),
        mapping: cell(CAP_MAPPING_INVENTORY),
        context: cell(CAP_EXPOSURE_CONTEXT),
        lifetimes: cell(CAP_OBJECT_LIFETIMES),
        dma: cell(CAP_DMA_PATHS),
    };
    let admission = Admission {
        request,
        measured: measure_kernel(root, &env.kernel.release, format.as_deref()),
    };
    let mut cfg = collector_config(root, &opts, &admission, cells);
    if let Some(boot_id) = read_boot_id(root) {
        cfg.has_boot_id = true;
        cfg.boot_id = boot_id;
    }
    cfg.guest = env.guest.clone();
    let loss = (cfg.has_attempt || cfg.has_callers).then(check_live);
    if let Some(check) = &loss {
        cfg.attempt_loss_lower_bound = check.lower_bound();
        cfg.attempt_loss_reason = check.reason();
    }
    cfg.evidence = run_evidence(
        &admission,
        &env.kernel.release,
        &env.guest,
        timens.ok && !timens.message.is_empty(),
        loss.as_ref(),
    );
    // The sites follow with the hand-over below.
    let mut kernel = AyaKernel::with_channels(
        object::ATTEMPT.to_vec(),
        "",
        "",
        object::LIFECYCLE.to_vec(),
        cfg.has_lifecycle,
        object::COPY.to_vec(),
        cfg.has_copy,
    );
    kernel.set_guest_encrypted(env.guest.memory_encrypted());
    kernel.set_mapping_room(mapping_room(&reader));
    let mut clock = MonoClock::new();
    let mut signal = LiveSignalSource::new();
    let want_lifetimes = cfg.has_lifetimes;
    let want_dma = cfg.has_dma;
    let want_callers = cfg.has_callers;
    let mut collector = Collector::new(cfg);
    collector.set_workload(workload);
    if want_callers {
        collector.set_callers(Box::new(NativeCallers::default()));
    }
    let mut lifetimes = NativeLifetimes::new();
    if want_lifetimes {
        lifetimes.setup_embedded();
    }
    let mut dma = NativeDma::new();
    if want_dma {
        dma.setup_embedded();
    }
    for (source, ready) in &admission.request.sources {
        ready.hand_over(source, &mut kernel, &mut lifetimes, &mut dma);
    }
    let mut out = if want_lifetimes || want_dma {
        collector.run_with(
            &mut kernel,
            &mut lifetimes,
            &mut dma,
            &mut clock,
            &mut signal,
            writer,
        )
    } else {
        collector.run(&mut kernel, &mut clock, &mut signal, writer)
    };
    name_full_disk(&mut out);
    let told = |text: &str| drop(writeln!(std::io::stderr(), "memveil: {text}"));
    let saved = out.outcome == "finalized";
    remove_hooks(HOOKS_SLOW, saved, told, || {
        [kernel.close(), lifetimes.close(), dma.close()]
    });
    let mut replay_lines = false;
    // One parse feeds routing, replay eligibility, and the stamp
    // below: the three read the same structure, never free text.
    let refusal = parse_load_refusal(&out.diagnostic);
    if is_load_errno_failure(refusal.as_ref()) {
        let fail_ch = load_fail_channel(refusal.as_ref());
        let diag: LoadDiag = if fail_ch == 1 {
            diagnose_load(object::LIFECYCLE, &program_names(&LIFECYCLE))
        } else if fail_ch == 2 {
            diagnose_load(object::COPY, &program_names(&COPY))
        } else {
            diagnose_load(object::ATTEMPT, &program_names(&ATTEMPT))
        };
        for line in &diag.lines {
            out.diagnostic += &format!("\n{line}");
        }
        replay_lines = !diag.lines.is_empty();
    }
    stamp_parsed_refusal_code(&mut out, replay_lines, refusal.as_ref());
    out
}

/// How long the removal of the hooks can take without a word.
const HOOKS_SLOW: Duration = Duration::from_secs(2);

/// Remove the hooks when the recording is written, for the kernel can need a
/// minute for it. A failure is only told: what is left goes with the program.
fn remove_hooks(
    slow: Duration,
    saved: bool,
    say: impl Fn(&str) + Sync,
    remove: impl FnOnce() -> [OpOut; 3],
) {
    let (done, wait) = std::sync::mpsc::channel::<()>();
    let say = &say;
    let gone = std::thread::scope(|scope| {
        let watch = move || {
            if wait.recv_timeout(slow) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                say(if saved {
                    "the recording is complete; the kernel is removing the hooks"
                } else {
                    "the kernel is removing the hooks"
                });
            }
        };
        // Without a thread only the word is missing.
        let _ = std::thread::Builder::new().spawn_scoped(scope, watch);
        let gone = remove();
        drop(done);
        gone
    });
    for left in gone.iter().filter(|out| !out.ok) {
        say(&format!(
            "the kernel did not remove all hooks, they go when this program ends: {}",
            left.message
        ));
    }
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
/// live top reuses the record
/// flow, so its repair warnings keep the record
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

/// Evidence of attempts, lifecycle, and copies in one
/// recording, with every optional item of a run that worked.
#[cfg(test)]
pub(crate) fn largest_mix_evidence() -> Vec<EvidenceItem> {
    use super::judge::{Offsets, Ready};
    use crate::model::guest::GuestType;
    let layouts = [
        "dma_data_direction.DMA_BIDIRECTIONAL: size 32 bits",
        "dma_data_direction.DMA_FROM_DEVICE: size 32 bits",
        "dma_data_direction.DMA_TO_DEVICE: size 32 bits",
        "device.dma_io_tlb_mem: offset 5376 bits, size 64 bits",
        "device.dma_parms: offset 5120 bits, size 64 bits",
        "device_dma_parameters.min_align_mask: offset 32 bits, size 32 bits",
        "io_tlb_mem.cc_shared: offset 1296 bits, size 8 bits",
        "io_tlb_pool.end: offset 64 bits, size 64 bits",
        "io_tlb_pool.nslabs: offset 192 bits, size 64 bits",
        "io_tlb_pool.slots: offset 448 bits, size 64 bits",
        "io_tlb_pool.start: offset 0 bits, size 64 bits",
        "io_tlb_slot.alloc_size: offset 64 bits, size 64 bits",
        "io_tlb_slot.orig_addr: offset 0 bits, size 64 bits",
        "io_tlb_slot: size 192 bits",
    ]
    .map(str::to_string)
    .to_vec();
    let ready = |source, layouts| {
        let ready = Ready {
            hooks: Vec::new(),
            parts: Vec::new(),
            missing: Vec::new(),
            copies: Vec::new(),
            offsets: Offsets::None,
            layouts,
            unrecorded: Vec::new(),
        };
        (source, ready)
    };
    let admission = Admission {
        request: Admitted {
            sources: vec![
                ready(&ATTEMPT, layouts),
                ready(&LIFECYCLE, Vec::new()),
                ready(&COPY, Vec::new()),
            ],
            caps: ORDINARY_CAPABILITIES.map(str::to_string).to_vec(),
            left_out: Vec::new(),
        },
        measured: KernelIdentity::default(),
    };
    let guest = GuestInfo {
        tech: GuestType::SevSnp,
        signals: vec!["hyperv-isolation:sev-snp".to_string()],
        asserted: false,
        conflict: String::new(),
    };
    run_evidence(
        &admission,
        "7.0.0",
        &guest,
        true,
        Some(&LossCheck::LowerBound),
    )
}

#[cfg(test)]
mod tests {
    use super::{
        RecordOptions, attempt_loss_evidence, is_load_errno_failure, load_fail_channel,
        ownership_warning, parse_requested_caps, refusal_fix, render_provenance,
        repair_warning_for, run_collector_with, stamp_load_refusal_code,
    };
    use crate::bpf::session::{Channel, SessionError, format_failed_link, spec_for_program};
    use crate::capture::collector::EXIT_REFUSAL;
    use crate::capture::collector::script::{
        ScriptClock, ScriptKernel, ScriptSignal, ScriptWriter, zeros,
    };
    use crate::capture::collector::{Collector, CollectorConfig, EXIT_OK, RunResult};
    use crate::capture::kernel::session_message;
    use crate::model::guest::GuestType;

    use crate::capture::live::WriterSource;
    use crate::capture::loadcheck::parse_load_refusal;
    use crate::cli::report::refusal_stderr_lines;

    use crate::platform::live_config::LiveValue;
    use crate::platform::outcome::OpOut;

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
    fn an_unknown_capability_is_refused_before_the_writer() {
        let opts = RecordOptions {
            capabilities: "attempt-trace,nope".to_string(),
            ..Default::default()
        };
        let mut writer = ScriptWriter::new();
        let result = run_collector_with("", opts, &mut writer);
        assert_eq!(result.exit_code, 2);
        assert_eq!(result.diagnostic, "invalid capability selector");
        assert_eq!(writer.creates, 0);
    }

    #[test]
    fn a_source_that_the_program_adds_was_not_asked_for() {
        let asked = |want: &str| parse_requested_caps(want).asked;
        assert_eq!(asked("copy-actual"), ["copy-actual"]);
        assert_eq!(asked(""), ["attempt-trace", "bounce-callers"]);
        assert_eq!(asked("bounce-callers"), ["bounce-callers"]);
        assert_eq!(asked("io").len(), 4);
        assert_eq!(asked("copy-actual,census"), ["copy-actual", "census"]);
    }

    #[test]
    fn caps_parse_matrix() {
        let empty = parse_requested_caps("");
        assert!(empty.ok);
        assert_eq!(empty.caps, ["attempt-trace", "bounce-callers"]);
        // The callers alone are a recording too.
        let callers = parse_requested_caps("bounce-callers");
        assert!(callers.ok && !callers.every);
        assert_eq!(callers.caps, ["bounce-callers"]);
        let all = parse_requested_caps("io");
        assert!(all.ok);
        assert_eq!(all.caps.len(), 4);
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
        assert!(!parse_requested_caps("conversion-observe").ok);
    }

    #[test]
    fn caps_planned_parse_shipped() {
        // Attempt injection still fires beside exposure ids.
        let solo = parse_requested_caps("dma-paths");
        assert!(solo.ok, "{}", solo.err);
        assert_eq!(solo.caps, vec!["dma-paths".to_string()]);
        let mixed = parse_requested_caps("attempt-trace,dma-paths");
        assert!(mixed.ok, "{}", mixed.err);
        assert_eq!(mixed.caps, vec!["attempt-trace", "dma-paths"]);
        let injected = parse_requested_caps("mapping-lifecycle,dma-paths");
        assert!(injected.ok, "{}", injected.err);
        assert_eq!(
            injected.caps,
            vec!["attempt-trace", "mapping-lifecycle", "dma-paths"]
        );
        for planned in [
            "census",
            "object-lifetimes",
            "dma-paths",
            "mapping-inventory",
            "exposure-context",
        ] {
            let parsed = parse_requested_caps(planned);
            assert!(parsed.ok, "{planned}: {}", parsed.err);
        }
        let wired = parse_requested_caps("attempt-trace,mapping-lifecycle");
        assert!(wired.ok, "{}", wired.err);
        let census = parse_requested_caps("census");
        assert!(census.ok, "{}", census.err);
        assert_eq!(census.caps, vec!["census".to_string()]);
        let mapping = parse_requested_caps("mapping-inventory");
        assert!(mapping.ok, "{}", mapping.err);
        assert_eq!(mapping.caps, vec!["mapping-inventory".to_string()]);
        let context = parse_requested_caps("exposure-context");
        assert!(context.ok, "{}", context.err);
        assert_eq!(context.caps, vec!["exposure-context".to_string()]);
        let both = parse_requested_caps("census,mapping-inventory");
        assert!(both.ok, "{}", both.err);
        let census_mixed = parse_requested_caps("attempt-trace,census");
        assert!(census_mixed.ok, "{}", census_mixed.err);
        let dma = parse_requested_caps("dma-paths");
        assert!(dma.ok, "{}", dma.err);
        assert_eq!(dma.caps, vec!["dma-paths".to_string()]);
        let dma_mixed = parse_requested_caps("attempt-trace,dma-paths");
        assert!(dma_mixed.ok, "{}", dma_mixed.err);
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
        let out = run_collector_with(root, opts, &mut writer);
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
                vec![
                    "sev-snp paravisor=present (stated by the hypervisor, not attested)"
                        .to_string()
                ]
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
            "sev-snp paravisor=present (stated by the hypervisor, not attested)"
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
            "sev-snp paravisor=present (stated by the hypervisor, not attested); \
             some guest evidence unreadable"
        );
    }

    #[test]
    fn render_provenance_matrix() {
        let v = render_provenance("k", &live_value("value", "ab12", ""));
        assert_eq!(v.interpretation, "ab12");
        let u = render_provenance("k", &live_value("", "", ""));
        assert_eq!(u.interpretation, "unavailable: not measured");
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
    fn a_new_recording_has_no_bridge_rows() {
        let rows = super::largest_mix_evidence();
        assert!(rows.iter().any(|row| row.source == "image.sha256"));
        assert!(rows.iter().all(|row| !row.source.starts_with("bridge")));
    }

    #[test]
    fn attempt_loss_evidence_matrix() {
        let exact = attempt_loss_evidence("7.3.0", &crate::capture::loss_check::LossCheck::Exact);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].source, "attempt-trace.loss-check");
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
        fn unwritten(&self) -> usize {
            0
        }

        fn flush(&mut self) -> crate::capture::live::AppendOut {
            crate::capture::live::AppendOut {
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
            ..Default::default()
        }
    }

    #[test]
    fn service_run_census_cell_unknown_refuses() {
        // Census on a contradicted guest verdict refuses
        // naming the gap before attach, or output:
        // coverage names an exact cell or nothing.
        let mut opts = run_opts();
        opts.capabilities = "census".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/conflicting-evidence"),
            opts,
            &mut writer,
        );
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert_eq!(out.code, "guest-unknown");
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
        // naming the gap before attach, or output:
        // coverage names an exact cell or nothing.
        let mut opts = run_opts();
        opts.capabilities = "mapping-inventory".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/conflicting-evidence"),
            opts,
            &mut writer,
        );
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert_eq!(out.code, "guest-unknown");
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
        // naming the gap before attach, or
        // output: coverage names an exact cell or nothing.
        let mut opts = run_opts();
        opts.capabilities = "exposure-context".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/conflicting-evidence"),
            opts,
            &mut writer,
        );
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert_eq!(out.code, "guest-unknown");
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
            ] {
                let mut opts = run_opts();
                opts.capabilities = cap.to_string();
                let mut writer = NullWriter;
                let out = run_collector_with(
                    &fixture(&format!("tests/fixtures/capabilities/{root}")),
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
        // say how to identify it, before output.
        for cap in ["census", "dma-paths"] {
            let mut opts = run_opts();
            opts.capabilities = cap.to_string();
            let mut writer = NullWriter;
            let out = run_collector_with(
                &fixture("tests/fixtures/capabilities/denied-guest-node"),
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
    fn an_admitted_request_reaches_the_collector_and_the_recording() {
        use super::*;
        let kernel = crate::capture::judge::tests::kernel_like("base");
        let reader = open_evidence_reader(kernel.as_str()).expect("reader");
        let mut env = detect_environment(&reader);
        env.guest.tech = GuestType::None;
        env.hyperv.present = "absent".to_string();
        let clock = crate::platform::clock::TimensOut {
            ok: true,
            offset: false,
            message: String::new(),
        };
        let evidence = Evidence::new(&reader, &env, &clock);
        for (caps, copies) in [("io", true), ("attempt-trace", false), ("census", false)] {
            let ask = parse_requested_caps(caps);
            let caps = &ask.caps;
            let request = judge_request(caps, ask.every, &evidence).expect("runs");
            assert_eq!(request.caps, *caps);
            let format = attempt_format(&reader, &request);
            let admission = Admission {
                request,
                measured: measure_kernel(kernel.as_str(), "7.0.0", format.as_deref()),
            };
            let cells = ExposureCells {
                census: "c".to_string(),
                mapping: "m".to_string(),
                context: "x".to_string(),
                lifetimes: "l".to_string(),
                dma: "d".to_string(),
            };
            let mut opts = run_opts();
            opts.capabilities = caps.join(",");
            let cfg = collector_config("", &opts, &admission, cells);
            assert_eq!(cfg.requested, *caps);
            let attempts = caps[0] == CAP_ATTEMPT_TRACE;
            assert_eq!((cfg.has_attempt, cfg.has_copy), (attempts, copies));
            assert_eq!(cfg.has_lifecycle, copies);
            let offsets = [cfg.off_loc, cfg.off_size, cfg.off_force, cfg.off_fixed_end];
            assert!(
                offsets.iter().all(|off| (*off > 0) == attempts),
                "{offsets:?}"
            );
            let shown = [&cfg.census_cell, &cfg.mapping_cell, &cfg.context_cell];
            assert_eq!(shown, ["c", "m", "x"]);
            assert_eq!((&*cfg.lifetimes_cell, &*cfg.dma_cell), ("l", "d"));
            let items = run_evidence(&admission, "7.0.0", &env.guest, false, None);
            let text = |source: &str| {
                let item = items.iter().find(|item| item.source == source);
                item.map(|item| item.interpretation.clone())
            };
            assert_eq!(text("copy-actual.object.sha256").is_some(), copies);
            // Only what loads is named.
            assert_eq!(text("attempt-trace.object.sha256").is_some(), attempts);
            let measured = format.map(|raw| sha256_hex(&raw));
            assert_eq!(measured.is_some(), attempts);
            if attempts {
                assert_eq!(text("format.sha256"), measured);
                let want = "checked on this running kernel";
                assert_eq!(text("hooks.check").as_deref(), Some(want));
            }
        }
    }

    #[test]
    fn a_recording_names_the_source_that_all_left_out() {
        use super::*;
        let kernel = crate::capture::judge::tests::kernel_like("base");
        let list = "sys/kernel/tracing/available_filter_functions";
        let list = kernel.path().join(list);
        let text = std::fs::read_to_string(&list).expect("list");
        std::fs::write(&list, text.replace("swiotlb_bounce\n", "\n")).expect("cut");
        let reader = open_evidence_reader(kernel.as_str()).expect("reader");
        let env = detect_environment(&reader);
        let clock = crate::platform::clock::TimensOut {
            ok: true,
            offset: false,
            message: String::new(),
        };
        let evidence = Evidence::new(&reader, &env, &clock);
        let ask = parse_requested_caps("io");
        let request = judge_request(&ask.caps, ask.every, &evidence).expect("two run");
        let admission = Admission {
            request,
            measured: KernelIdentity::default(),
        };
        let items = run_evidence(&admission, "7.0.0", &env.guest, false, None);
        let text = |source: &str| {
            let item = items.iter().find(|item| item.source == source);
            item.map_or("", |item| &item.interpretation)
        };
        assert_eq!(
            text("capabilities.selected"),
            "attempt-trace,mapping-lifecycle,bounce-callers"
        );
        let why = "copy-actual: fentry:swiotlb_bounce: function swiotlb_bounce not listed in \
                   available_filter_functions";
        assert_eq!(text("capabilities.left_out"), why);
        let lines = crate::model::session::gap_lines(&items);
        assert_eq!(lines, [format!("not recorded: {why}")]);
        assert_eq!(text("copy-actual.object.sha256"), "");
    }

    #[test]
    fn service_run_denied_node_hookless_caps_pass_the_cell_gate() {
        // The hookless scanners read no guest type: they pass every
        // gate and stop later, at the writer that takes nothing.
        for caps in [
            "mapping-inventory",
            "exposure-context",
            "mapping-inventory,exposure-context",
        ] {
            let mut opts = run_opts();
            opts.duration_s = 1;
            opts.capabilities = caps.to_string();
            let mut writer = NullWriter;
            let out = run_collector_with(
                &fixture("tests/fixtures/capabilities/denied-guest-node"),
                opts,
                &mut writer,
            );
            assert_ne!(out.exit_code, EXIT_REFUSAL, "{caps}: {}", out.diagnostic);
        }
        // Neither does the page-table census, behind the sev flag alone.
        let mut opts = run_opts();
        opts.duration_s = 1;
        opts.capabilities = "census,mapping-inventory,exposure-context".to_string();
        let out = run_collector_with(
            &fixture("tests/fixtures/gate/cc-sev-nonode"),
            opts,
            &mut NullWriter,
        );
        assert!(
            !out.diagnostic.contains("platform cell"),
            "{}",
            out.diagnostic
        );
        // One source that needs the platform refuses the set.
        let mut opts = run_opts();
        opts.capabilities = "mapping-inventory,census".to_string();
        let mut writer = NullWriter;
        let out = run_collector_with(
            &fixture("tests/fixtures/capabilities/denied-guest-node"),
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
    fn service_run_cannot_open_evidence() {
        let opts = run_opts();
        let mut writer = NullWriter;
        let out = run_collector_with("/nonexistent-evidence-root-xyz", opts, &mut writer);
        assert_eq!(out.exit_code, EXIT_REFUSAL);
        assert!(out.diagnostic.contains("cannot open evidence"));
        assert!(!out.trusted);
    }

    #[test]
    fn repair_warning_unattempted_empty() {
        // No finalize pin, no sudo: nothing attempted, no warning.
        let writer = NullWriter;
        assert_eq!(repair_warning_for("/tmp/whatever", &writer), "");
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
            ..RunResult::default()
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
            ..RunResult::default()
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
            ..RunResult::default()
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
            ..RunResult::default()
        };
        stamp_load_refusal_code(&mut coded, false);
        assert_eq!(coded.code, "tracefs-hidden");
        assert_eq!(coded.fix, "check the lockdown state");
        let mut other_op = RunResult {
            exit_code: EXIT_REFUSAL,
            end_reason: "unknown".to_string(),
            outcome: "refused".to_string(),
            diagnostic: "op=4 domain=2 code=-13: poll failed".to_string(),
            ..RunResult::default()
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
            ..RunResult::default()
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

    #[test]
    fn a_slow_or_failed_removal_of_the_hooks_is_told() {
        use std::time::Duration;
        let ok = || OpOut {
            ok: true,
            message: String::new(),
        };
        let told = |slow: u64, takes: u64, saved: bool, last: OpOut| {
            let words = std::sync::Mutex::new(Vec::new());
            super::remove_hooks(
                Duration::from_millis(slow),
                saved,
                |text| words.lock().expect("words").push(text.to_string()),
                || {
                    std::thread::sleep(Duration::from_millis(takes));
                    [ok(), ok(), last]
                },
            );
            words.into_inner().expect("words")
        };
        assert!(told(60_000, 0, true, ok()).is_empty());
        let slow = "the kernel is removing the hooks";
        assert_eq!(told(5, 200, false, ok()), [slow]);
        assert_eq!(
            told(5, 200, true, ok()),
            [format!("the recording is complete; {slow}")]
        );
        let failed = OpOut {
            ok: false,
            message: "busy".to_string(),
        };
        assert_eq!(
            told(60_000, 0, true, failed),
            ["the kernel did not remove all hooks, they go when this program ends: busy"]
        );
    }
}
