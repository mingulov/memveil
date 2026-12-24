// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether one source can record on the kernel that runs.
//!
//! The table of hooks says what a source needs, and the running kernel says
//! what there is. No release number and no list of known kernels decides.

use crate::bpf::Channel;
use crate::bpf::attach::{AttachKind, AttachSpec};
use crate::capture::dma::{
    DMA_OFFSETS, DMA_PROFILE_NOT_ADMITTED, NativeDma, resolve_dma_offsets, unrecorded_paths,
};
use crate::capture::kernel::AyaKernel;
use crate::capture::lifetimes::{
    LIFETIMES_PEER_TOPOLOGY_NOT_BOUND, LIFETIMES_PROFILE_NOT_ADMITTED,
    LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND, NativeLifetimes, checked_birth_offset,
};
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_COPY_ACTUAL, CAP_DMA_PATHS, CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES,
};
use crate::platform::btf::{classify_btf_message, read_btf_func_proto, read_btf_func_sig};
use crate::platform::clock::{TimensOut, timens_problem};
use crate::platform::evidence::{EnvironmentEvidence, unknown_guest_fix};
use crate::platform::hooks::{Hook, Item, Layout, SOURCES, Source, Target};
use crate::platform::kernelgate::{
    MAX_FILTER_FUNCS_BYTES, filter_line_counts, kernel_gate, read_ftrace_enabled, read_ftrace_text,
    remedy_for,
};
use crate::platform::live_hooks::check_symbol;
use crate::platform::narrow::{MAX_NARROW_FORMAT_BYTES, OffsetProbe, probe_trace_offsets};
use crate::platform::profiles::{
    CANNOT_RUN, LiveVerdict, MAX_KALLSYMS_BYTES, ProfileLayout, frozen_sig_matches,
    live_kallsyms_split, live_refuse, live_refuse_code, live_unknown, live_unknown_code,
    read_live_btf, sig_width_refusal, verify_core_layouts,
};
use crate::platform::reader::{E_ABSENT, E_DENIED, EvidenceReader, bytes_to_text, read_evidence};
use crate::platform::tracefs::{probe_tracefs, tracefs_translate};

/// What the judge reads. The caller reads the guest and the clock once for
/// all sources.
pub(crate) struct Evidence<'a> {
    pub reader: &'a EvidenceReader,
    pub env: &'a EnvironmentEvidence,
    pub clock: &'a TimensOut,
}

/// Offsets found on the running kernel, for the loader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offsets {
    None,
    Attempt(OffsetProbe),
    Birth(u64),
    Dma([u64; DMA_OFFSETS]),
}

/// What the loader and the recording take over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ready {
    /// The attach sites, with the names that this kernel has.
    pub hooks: Vec<AttachSpec>,
    /// The optional group; empty when this kernel lacks a part of it.
    pub optional: Vec<AttachSpec>,
    pub offsets: Offsets,
    /// One line for each checked type or member.
    pub layouts: Vec<String>,
    /// Entry points of this kernel that no hook records.
    pub unrecorded: Vec<String>,
}

impl Ready {
    /// Give the loader of this source what was found.
    pub(crate) fn hand_over(
        &self,
        source: &Source,
        kernel: &mut AyaKernel,
        lifetimes: &mut NativeLifetimes,
        dma: &mut NativeDma,
    ) {
        let sites = self.hooks.clone();
        match source.capability {
            CAP_ATTEMPT_TRACE => kernel.set_sites(Channel::Attempt, sites),
            CAP_MAPPING_LIFECYCLE => kernel.set_sites(Channel::Lifecycle, sites),
            CAP_COPY_ACTUAL => kernel.set_sites(Channel::Copy, sites),
            CAP_OBJECT_LIFETIMES => lifetimes.set_sites(sites),
            _ => dma.set_sites(sites, self.optional.clone()),
        }
        match self.offsets {
            Offsets::Birth(offset) => lifetimes.set_preflighted_offset(offset),
            Offsets::Dma(offsets) => dma.set_preflighted_offsets(offsets),
            // The collector writes them, see `attempt_offsets`.
            Offsets::Attempt(_) | Offsets::None => {}
        }
    }

    /// The offsets of the tracepoint fields, for the collector.
    pub(crate) fn attempt_offsets(&self) -> Option<&OffsetProbe> {
        match &self.offsets {
            Offsets::Attempt(probe) => Some(probe),
            _ => None,
        }
    }
}

/// Why a source does not record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    /// True when the evidence could not be read, else this kernel cannot.
    pub unknown: bool,
    pub reason: String,
    pub code: String,
    /// What to do; empty when nothing helps.
    pub fix: String,
}

impl Refusal {
    fn new(unknown: bool, reason: String, code: &str, fix: String) -> Self {
        let code = code.to_string();
        Self {
            unknown,
            reason,
            code,
            fix,
        }
    }
}

/// An admitted request: what each source of it hands over.
pub(crate) type Admitted = Vec<(&'static Source, Ready)>;

/// Judge one request as a whole. A capability without a source attaches
/// nothing: only the kernel gate and the clock speak about it.
pub(crate) fn judge_request(caps: &[String], evidence: &Evidence) -> Result<Admitted, Refusal> {
    let sources: Vec<&'static Source> = SOURCES
        .into_iter()
        .filter(|source| caps.iter().any(|cap| cap == source.capability))
        .collect();
    let ready = judge_sources(&sources, caps, evidence)?;
    Ok(sources.into_iter().zip(ready).collect())
}

/// Judge one source, in the order in which a recording meets the obstacles.
#[cfg(test)]
fn judge(source: &Source, evidence: &Evidence) -> Result<Ready, Refusal> {
    let caps = [source.capability.to_string()];
    judge_sources(&[source], &caps, evidence).map(|mut ready| ready.remove(0))
}

fn judge_sources(
    sources: &[&Source],
    caps: &[String],
    evidence: &Evidence,
) -> Result<Vec<Ready>, Refusal> {
    let kernel = &evidence.env.kernel;
    if !sources.is_empty() && kernel.arch != "x86_64" {
        let reason = format!(
            "this kernel runs on {}, the probes read x86_64 only",
            kernel.arch
        );
        return Err(Refusal::new(false, reason, "", String::new()));
    }
    let gate = kernel_gate(evidence.reader, &kernel.release, caps);
    if !gate.ok {
        return Err(Refusal::new(
            gate.unknown,
            gate.reason,
            &gate.code,
            gate.remedy,
        ));
    }
    let ready = sources
        .iter()
        .map(|source| judge_source(source, evidence))
        .collect::<Result<_, _>>()?;
    match check_clock(evidence.clock) {
        Some(no) => Err(no),
        None => Ok(ready),
    }
}

/// The kernel and the guest, for one source.
fn judge_source(source: &Source, evidence: &Evidence) -> Result<Ready, Refusal> {
    let ready = check_kernel(source, evidence.reader).map_err(|no| {
        // These two sources have one code for everything the kernel lacks.
        let code = match source.capability {
            CAP_OBJECT_LIFETIMES => LIFETIMES_PROFILE_NOT_ADMITTED,
            CAP_DMA_PATHS => DMA_PROFILE_NOT_ADMITTED,
            _ => &no.code,
        };
        Refusal::new(no.unknown, no.reason, code, remedy_for(code))
    })?;
    if source.capability == CAP_OBJECT_LIFETIMES
        && let Some(refusal) = check_guest(evidence.env)
    {
        return Err(refusal);
    }
    Ok(ready)
}

/// Everything that the kernel's own files say about the source.
fn check_kernel(source: &Source, reader: &EvidenceReader) -> Result<Ready, LiveVerdict> {
    let mut ready = Ready {
        hooks: Vec::new(),
        optional: Vec::new(),
        offsets: Offsets::None,
        layouts: Vec::new(),
        unrecorded: Vec::new(),
    };
    let traces = |hook: &Hook| hook.kind == AttachKind::Tracepoint;
    let mut btf = Vec::new();
    if !source.layouts.is_empty() || !source.hooks.iter().all(traces) {
        let read = read_live_btf(reader, &mut btf);
        if !read.ok {
            return Err(read);
        }
    }
    let mut functions: Vec<(String, &str)> = Vec::new();
    for hook in source.hooks {
        if traces(hook) {
            let target = hook.first();
            ready.offsets = Offsets::Attempt(check_tracepoint(reader, target.name)?);
            ready.hooks.push(hook.at(target));
        } else {
            let target = find_function(reader, &btf, hook)?;
            functions.push((label(hook, target), target.name));
            ready.hooks.push(hook.at(target));
        }
    }
    let layouts: Vec<ProfileLayout> = source
        .layouts
        .iter()
        .map(|row| layout_row(source.capability, row))
        .collect();
    let read = verify_core_layouts(&btf, &layouts, source.capability, &mut ready.layouts);
    if !read.ok {
        return Err(read);
    }
    if !functions.is_empty() {
        check_ftrace(reader, &functions)?;
    }
    // All of the optional group or nothing.
    let group: Option<Vec<AttachSpec>> = source
        .optional
        .iter()
        .map(|hook| {
            find_function(reader, &btf, hook)
                .ok()
                .map(|target| hook.at(target))
        })
        .collect();
    ready.optional = group.unwrap_or_default();
    match source.capability {
        CAP_OBJECT_LIFETIMES => {
            check_copies(reader, &functions)?;
            ready.offsets = Offsets::Birth(checked_birth_offset(&btf)?);
        }
        CAP_DMA_PATHS => {
            ready.offsets = Offsets::Dma(resolve_dma_offsets(&btf).map_err(|no| LiveVerdict {
                unknown: no.unknown,
                reason: no.reason,
                ..LiveVerdict::default()
            })?);
            ready.unrecorded = unrecorded_paths(&btf, !ready.optional.is_empty());
        }
        _ => {}
    }
    Ok(ready)
}

/// How messages name a hook.
fn label(hook: &Hook, target: &Target) -> String {
    match hook.kind {
        AttachKind::FEntry => format!("fentry:{}", target.name),
        AttachKind::FExit => format!("fexit:{}", target.name),
        AttachKind::Tracepoint => target.name.to_string(),
    }
}

fn layout_row(capability: &str, row: &Layout) -> ProfileLayout {
    let (target, field) = match row.item {
        Item::Field(name) => ("field", name),
        Item::Enumerator(name) => ("enumerator", name),
        Item::Type => ("type", ""),
    };
    ProfileLayout {
        capability: capability.to_string(),
        target: target.to_string(),
        struct_name: row.owner.to_string(),
        field_name: field.to_string(),
        type_kind: row.kind.to_string(),
        bit_size: row.bits,
        optional: row.optional,
    }
}

/// The first of the hook's functions that this kernel declares as the probe
/// reads it. Else the refusal of one that exists, or of the preferred one.
fn find_function(
    reader: &EvidenceReader,
    btf: &[u8],
    hook: &Hook,
) -> Result<&'static Target, LiveVerdict> {
    let mut other_shape = None;
    for target in hook.targets {
        let name = label(hook, target);
        let live = read_btf_func_sig(btf, target.name);
        if !live.ok {
            let code = classify_btf_message(&live.message);
            if !code.is_empty() {
                return Err(live_unknown_code(
                    format!("{name}: {}", live.message),
                    &code,
                ));
            }
            if live.message != format!("function {} not found", target.name) {
                other_shape.get_or_insert(live_refuse(format!("{name}: {}", live.message)));
            }
            continue;
        }
        let width = sig_width_refusal(&name, &live);
        if !width.is_empty() {
            other_shape.get_or_insert(live_refuse_code(width, "signature-width"));
            continue;
        }
        if target
            .signatures
            .iter()
            .any(|known| frozen_sig_matches(&live, known, target.name))
        {
            return Ok(target);
        }
        let shape = read_btf_func_proto(btf, target.name);
        let shape = if shape.ok {
            format!(" (live: {})", shape.canonical)
        } else {
            String::new()
        };
        other_shape.get_or_insert(live_refuse_code(
            format!(
                "{name}: this kernel's function takes other arguments or returns another \
                 type, {CANNOT_RUN}{shape}"
            ),
            "signature-mismatch",
        ));
    }
    Err(other_shape.unwrap_or_else(|| {
        let target = hook.first();
        live_kallsyms_split(reader, &label(hook, target), target.name)
    }))
}

/// Where the kernel describes one tracepoint.
pub(crate) fn tracepoint_file(reader: &EvidenceReader, site: &str, name: &str) -> String {
    let path = format!(
        "/sys/kernel/tracing/events/{}/{name}",
        site.replace(':', "/")
    );
    tracefs_translate(&probe_tracefs(reader), &path)
}

/// The format of the tracepoint as the probe reads it, and the id with which
/// the kernel attaches it.
fn check_tracepoint(reader: &EvidenceReader, site: &str) -> Result<OffsetProbe, LiveVerdict> {
    let file = |name: &str| tracepoint_file(reader, site, name);
    let failed = |reason: String, code: u32| {
        if code == E_ABSENT {
            live_refuse(reason)
        } else {
            live_unknown(reason)
        }
    };
    let path = file("format");
    let raw = read_evidence(reader, &path, MAX_NARROW_FORMAT_BYTES)
        .map_err(|e| failed(format!("format unreadable: {path}: {e}"), e.code))?;
    let probe = probe_trace_offsets(&raw);
    if !probe.ok {
        return Err(live_refuse(format!("layout: {}", probe.message)));
    }
    read_evidence(reader, &file("id"), MAX_NARROW_FORMAT_BYTES).map_err(|e| {
        let what = match e.code {
            E_ABSENT => "absent",
            E_DENIED => "denied (privilege)",
            _ => "unreadable",
        };
        failed(format!("tracepoint {site} id {what}"), e.code)
    })?;
    Ok(probe)
}

/// Function tracing is on, and the kernel can trace exactly one function of
/// each name.
fn check_ftrace(reader: &EvidenceReader, functions: &[(String, &str)]) -> Result<(), LiveVerdict> {
    match read_ftrace_enabled(reader).value.as_str() {
        "0" => {
            return Err(live_refuse_code(
                "kernel.ftrace_enabled is 0 (function tracing disabled)".to_string(),
                "ftrace-disabled",
            ));
        }
        "denied" => {
            return Err(live_unknown_code(
                "kernel.ftrace_enabled denied".to_string(),
                "ftrace-unknown",
            ));
        }
        "malformed" => {
            let text = read_ftrace_text(reader);
            return Err(live_unknown_code(
                format!("kernel.ftrace_enabled unreadable: {text}"),
                "ftrace-unknown",
            ));
        }
        _ => {}
    }
    let list = "available_filter_functions";
    let path = tracefs_translate(
        &probe_tracefs(reader),
        &format!("/sys/kernel/tracing/{list}"),
    );
    let raw = read_evidence(reader, &path, MAX_FILTER_FUNCS_BYTES).map_err(|e| match e.code {
        E_ABSENT => live_refuse(format!("{list} absent (kernel built without ftrace)")),
        E_DENIED => live_unknown(format!("{list} denied (privilege)")),
        _ => live_unknown(format!("{list} unreadable: {e}")),
    })?;
    let text = bytes_to_text(&raw);
    for (name, function) in functions {
        let count = text
            .split('\n')
            .filter(|line| filter_line_counts(line, function))
            .count();
        if count == 0 {
            return Err(live_refuse(format!(
                "{name}: function {function} not listed in {list}"
            )));
        }
        if count > 1 {
            return Err(live_refuse_code(
                format!("{name}: hook {function} ambiguous ({count} {list} lines)"),
                "hook-ambiguous",
            ));
        }
    }
    Ok(())
}

/// A second copy of a function would convert memory unseen.
fn check_copies(reader: &EvidenceReader, functions: &[(String, &str)]) -> Result<(), LiveVerdict> {
    let words = |reason: String| format!("lifetimes hooks not usable: {reason}");
    let raw = read_evidence(reader, "/proc/kallsyms", MAX_KALLSYMS_BYTES).map_err(|_| {
        live_unknown(words(
            "the kernel symbol table is not readable (/proc/kallsyms)".to_string(),
        ))
    })?;
    let symbols = String::from_utf8_lossy(&raw);
    for (_, function) in functions {
        check_symbol(&symbols, function).map_err(|reason| live_refuse(words(reason)))?;
    }
    Ok(())
}

/// Conversions mean something only in an identified SEV-SNP or TDX guest. The
/// hooked functions are the same on Hyper-V, so its topology does not matter.
fn check_guest(env: &EnvironmentEvidence) -> Option<Refusal> {
    let (guest, hyperv) = (&env.guest, &env.hyperv);
    let known = matches!(guest.tech.as_str(), "snp" | "tdx");
    if !known || !guest.conflict.is_empty() {
        let found = match guest.tech.as_str() {
            "" => "unknown",
            tech => tech,
        };
        let reason = if known {
            format!("the signs of the {found} guest contradict each other")
        } else {
            format!("needs an identified SEV-SNP or TDX guest (found: {found})")
        };
        return Some(Refusal {
            unknown: false,
            reason,
            code: LIFETIMES_RUNTIME_TECHNOLOGY_NOT_BOUND.to_string(),
            fix: if known || found == "unknown" {
                unknown_guest_fix(guest, hyperv)
            } else {
                "run inside an SEV-SNP or TDX guest".to_string()
            },
        });
    }
    if hyperv.conflict.is_empty() {
        return None;
    }
    Some(Refusal {
        unknown: false,
        reason: "the signs of Hyper-V contradict each other".to_string(),
        code: LIFETIMES_PEER_TOPOLOGY_NOT_BOUND.to_string(),
        fix: hyperv.conflict.clone(),
    })
}

/// A shifted clock would give wrong event times.
fn check_clock(clock: &TimensOut) -> Option<Refusal> {
    let (reason, fix) = timens_problem(clock)?;
    Some(Refusal::new(!clock.ok, reason, "", fix.to_string()))
}

#[cfg(test)]
#[path = "judge_tests.rs"]
pub(crate) mod tests;
