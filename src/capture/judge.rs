// SPDX-License-Identifier: GPL-3.0-or-later
//! Whether one source can record on the kernel that runs.
//!
//! The table of hooks says what a source needs, and the running kernel says
//! what there is. No release number and no list of known kernels decides.

use crate::bpf::attach::{AttachKind, AttachSpec};
use crate::bpf::offsets::{resolve_copy_offsets_from_btf, verify_lifecycle_dirs_from_btf};
use crate::bpf::{Channel, SessionError};
use crate::capture::dma::{
    DMA_NOT_AVAILABLE, DMA_OFFSETS, NativeDma, resolve_list_offsets, resolve_queue_offsets,
    unrecorded_paths,
};
use crate::capture::kernel::AyaKernel;
use crate::capture::lifetimes::{
    GUEST_NOT_SUPPORTED, GUEST_SIGNS_CONFLICT, LIFETIMES_NOT_AVAILABLE, NativeLifetimes,
    checked_birth_offset,
};
use crate::model::exposure::{
    CAP_ATTEMPT_TRACE, CAP_BOUNCE_CALLERS, CAP_CENSUS, CAP_COPY_ACTUAL, CAP_DMA_PATHS,
    CAP_EXPOSURE_CONTEXT, CAP_MAPPING_INVENTORY, CAP_MAPPING_LIFECYCLE, CAP_OBJECT_LIFETIMES,
    CAP_WRITEBACK_DELAY,
};
use crate::model::guest::GuestType;
use crate::model::session::{
    EvidenceItem, FROM_A_FILE, HOOK_NAMES, LEFT_OUT, NONE_USED, NOT_COUNTED, NOT_USED, SECOND_COPY,
    clip_gap, not_counted,
};
use crate::platform::btf::{BtfFunctions, classify_btf_message, read_btf_func_proto};
use crate::platform::clock::{TimensOut, timens_problem};
use crate::platform::evidence::{
    EnvironmentEvidence, platform_cell_for_capability, unknown_cell_reason, unknown_cell_remedy,
    unknown_guest_words,
};
use crate::platform::hook_names::HookNames;
use crate::platform::hooks::{
    DMA_LISTS, DMA_NEW_QUEUES, DMA_QUEUES, Hook, Part, SOURCES, Source, Target,
};
use crate::platform::kernelgate::{
    GateFacts, MAX_FILTER_FUNCS_BYTES, filter_line, judge_gate, read_ftrace_enabled,
    read_ftrace_text, read_gate, remedy_for,
};
use crate::platform::live_hooks::{any_form, check_symbols, compiler_copies};
use crate::platform::live_types::{
    CANNOT_RUN, LiveVerdict, MAX_KALLSYMS_BYTES, frozen_sig_matches, live_kallsyms_split,
    live_refuse, live_refuse_code, live_unknown, live_unknown_code, read_live_btf, read_module_btf,
    sig_width_refusal, verify_core_layouts,
};
use crate::platform::reader::{E_ABSENT, E_DENIED, EvidenceReader, bytes_to_text, read_evidence};
use crate::platform::trace_offsets::{
    MAX_FORMAT_BYTES, OffsetProbe, probe_trace_offsets, probe_writeback_offsets,
};
use crate::platform::tracefs::{probe_tracefs, tracefs_translate};
use crate::say::Refusal;
use memveil_ebpf_common::MV_WB_OFFSETS;
use std::cell::{OnceCell, RefCell};

/// What the judge reads. The caller reads the guest and the clock once for
/// all sources, and the judge every large file of the kernel once: some take
/// the kernel a second.
pub(crate) struct Evidence<'a> {
    pub reader: &'a EvidenceReader,
    pub env: &'a EnvironmentEvidence,
    pub clock: &'a TimensOut,
    /// Those of `--hooks`.
    names: HookNames,
    symbols: OnceCell<Option<String>>,
    types: OnceCell<Result<BtfFunctions, LiveVerdict>>,
    traced: OnceCell<Result<String, LiveVerdict>>,
    gate: OnceCell<GateFacts>,
    judged: RefCell<Vec<(&'static str, Result<Ready, Refusal>)>>,
}

impl<'a> Evidence<'a> {
    pub(crate) fn new(
        reader: &'a EvidenceReader,
        env: &'a EnvironmentEvidence,
        clock: &'a TimensOut,
    ) -> Self {
        Self {
            reader,
            env,
            clock,
            names: HookNames::default(),
            symbols: OnceCell::new(),
            types: OnceCell::new(),
            traced: OnceCell::new(),
            gate: OnceCell::new(),
            judged: RefCell::new(Vec::new()),
        }
    }

    /// Try these names of functions first.
    pub(crate) fn with_names(mut self, names: &HookNames) -> Self {
        self.names.clone_from(names);
        self
    }

    /// The kernel symbol table, or `None` when it cannot be read.
    pub(crate) fn symbols(&self) -> Option<&str> {
        let read = || read_evidence(self.reader, "/proc/kallsyms", MAX_KALLSYMS_BYTES).ok();
        let text = || Some(String::from_utf8_lossy(&read()?).into_owned());
        self.symbols.get_or_init(text).as_deref()
    }

    /// The type data of the kernel, or why it cannot be used.
    fn types(&self) -> Result<&BtfFunctions, LiveVerdict> {
        let read = || match self.gate().types.take() {
            Some(types) => Ok(BtfFunctions::new(types)),
            None => read_live_btf(self.reader).map(BtfFunctions::new),
        };
        self.types.get_or_init(read).as_ref().map_err(Clone::clone)
    }

    /// The functions that the kernel can trace, or why nobody knows.
    fn traced(&self) -> Result<&str, LiveVerdict> {
        let read = || read_traced(self.reader);
        let list = self.traced.get_or_init(read).as_ref();
        list.map(String::as_str).map_err(Clone::clone)
    }

    /// What the checks before any source read.
    pub(crate) fn gate(&self) -> &GateFacts {
        let read = || read_gate(self.reader, &self.env.kernel.release);
        self.gate.get_or_init(read)
    }
}

/// Offsets found on the running kernel, for the loader.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Offsets {
    None,
    Attempt(OffsetProbe),
    Birth(u64),
    Dma([u64; DMA_OFFSETS]),
    Writeback([u64; MV_WB_OFFSETS]),
}

/// A part of a source that attaches, and where.
pub(crate) type PartSites = (&'static Part, Vec<AttachSpec>);

/// A hook at a function that has another name than in the table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Renamed {
    pub hook: &'static str,
    pub name: String,
}

/// What the loader and the recording take over.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Ready {
    /// The attach sites, with the names that this kernel has.
    pub hooks: Vec<AttachSpec>,
    pub parts: Vec<PartSites>,
    /// The parts that this kernel cannot give, each with the reason.
    pub missing: Vec<(&'static Part, String)>,
    /// Hooked functions of which the compiler made a copy that no probe sees.
    pub copies: Vec<(String, String)>,
    pub offsets: Offsets,
    /// The hooks that attach to a name of `--hooks`.
    pub renamed: Vec<Renamed>,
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
            // One tracepoint, which needs no other name anywhere.
            CAP_BOUNCE_CALLERS | CAP_WRITEBACK_DELAY => {}
            CAP_MAPPING_LIFECYCLE => kernel.set_sites(Channel::Lifecycle, sites),
            CAP_COPY_ACTUAL => kernel.set_sites(Channel::Copy, sites),
            CAP_OBJECT_LIFETIMES => {
                let parts = self.parts.iter().flat_map(|(_, sites)| sites.clone());
                lifetimes.set_sites(sites, parts.collect(), self.missing.clone());
            }
            _ => {
                dma.set_sites(sites, self.parts.clone(), self.missing.clone());
                dma.set_unrecorded(self.unrecorded.clone());
            }
        }
        match self.offsets {
            Offsets::Birth(offset) => lifetimes.set_preflighted_offset(offset),
            Offsets::Dma(offsets) => dma.set_preflighted_offsets(offsets),
            // The collector writes them, see `attempt_offsets`.
            Offsets::Attempt(_) | Offsets::Writeback(_) | Offsets::None => {}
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

/// The offsets that the probe of the writeback needs, for the collector.
pub(crate) fn writeback_offsets(request: &Admitted) -> [u64; MV_WB_OFFSETS] {
    let mut all = request.sources.iter().map(|(_, ready)| &ready.offsets);
    let found = all.find_map(|offsets| match offsets {
        Offsets::Writeback(found) => Some(*found),
        _ => None,
    });
    found.unwrap_or_default()
}

fn no(unknown: bool, reason: String, code: &'static str, fix: impl Into<String>) -> Refusal {
    Refusal {
        unknown,
        ..Refusal::new(reason, code, fix)
    }
}

fn gap_item(source: &str, text: String) -> EvidenceItem {
    EvidenceItem {
        item_type: "provenance".to_string(),
        source: source.to_string(),
        interpretation: clip_gap(text),
    }
}

/// A source that does not record.
pub(crate) fn left_out_item(capability: &str, reason: &str) -> EvidenceItem {
    gap_item(LEFT_OUT, format!("{capability}: {reason}"))
}

/// A part of a source that does not record.
pub(crate) fn not_counted_item(capability: &str, part: &Part, reason: &str) -> EvidenceItem {
    gap_item(NOT_COUNTED, not_counted(capability, part.name, reason))
}

/// An admitted request.
#[derive(Debug, Default)]
pub(crate) struct Admitted {
    /// What each source hands over.
    pub sources: Vec<(&'static Source, Ready)>,
    /// The capabilities that record, in order.
    pub caps: Vec<String>,
    /// The others, only where the request was for every one that can run.
    pub left_out: Vec<(String, Refusal)>,
}

impl Admitted {
    /// What the numbers leave out, for the recording, its report and `doctor`.
    pub(crate) fn gaps(&self) -> Vec<EvidenceItem> {
        let item = gap_item;
        let left = self.left_out.iter();
        let mut gaps: Vec<EvidenceItem> = left
            .map(|(cap, no)| left_out_item(cap, &no.reason))
            .collect();
        for (source, ready) in &self.sources {
            let cap = source.capability;
            for (part, reason) in &ready.missing {
                gaps.push(not_counted_item(cap, part, reason));
            }
            for (function, copy) in &ready.copies {
                // The reports know a function by its name in the table.
                let mut renamed = ready.renamed.iter();
                let of = renamed.find(|renamed| renamed.name == *function);
                let of = of.map_or(String::new(), |of| format!(", in place of {},", of.hook));
                let text = format!(
                    "{cap}: the compiler made a copy of {function}{of} ({copy}) that no probe \
                     sees: its numbers are \"at least\""
                );
                gaps.push(item(SECOND_COPY, text));
            }
        }
        gaps
    }

    /// Which hooks attach to a name of `--hooks`; `None` without that option.
    pub(crate) fn hook_names(&self, names: &HookNames) -> Option<EvidenceItem> {
        if names.is_empty() {
            return None;
        }
        let renamed = || self.sources.iter().flat_map(|(_, ready)| &ready.renamed);
        let mut used: Vec<String> = Vec::new();
        for renamed in renamed() {
            let text = format!("{} is {} here", renamed.hook, renamed.name);
            if !used.contains(&text) {
                used.push(text);
            }
        }
        let unused: Vec<&str> = names
            .hooks()
            .filter(|hook| renamed().all(|renamed| renamed.hook != *hook))
            .collect();
        let mut text = format!("{FROM_A_FILE}{NONE_USED}");
        if !used.is_empty() {
            text = format!("{FROM_A_FILE}{}", used.join(", "));
        }
        if !unused.is_empty() {
            text += &format!("{NOT_USED}{}", unused.join(", "));
        }
        // Whole names, also in a text that is too long.
        if clip_gap(text.clone()) != text {
            text = clip_gap(text);
            text.truncate(text.rfind(", ").unwrap_or(text.len()));
        }
        Some(gap_item(HOOK_NAMES, text))
    }
}

/// Judge one request as a whole. A capability without a source attaches
/// nothing: only the guest, the kernel gate and the clock speak about it.
///
/// With `every` the request is for each source that can run, and the others
/// are named. Else one that cannot run refuses the request, and the refusal
/// names the request that works.
pub(crate) fn judge_request(
    caps: &[String],
    every: bool,
    evidence: &Evidence,
) -> Result<Admitted, Refusal> {
    let mut whole = match judge_caps(caps, evidence) {
        Ok(sources) => {
            return Ok(Admitted {
                sources,
                caps: caps.to_vec(),
                left_out: Vec::new(),
            });
        }
        Err(no) => no,
    };
    if caps.len() == 1 {
        return Err(whole);
    }
    let mut out = Admitted::default();
    for cap in caps {
        match judge_caps(&with_base(cap), evidence) {
            Ok(_) => out.caps.push(cap.clone()),
            Err(no) => out.left_out.push((cap.clone(), no)),
        }
    }
    if out.caps.is_empty() || out.left_out.is_empty() {
        return Err(whole);
    }
    if every {
        out.sources = judge_caps(&out.caps, evidence)?;
        return Ok(out);
    }
    let left: Vec<&str> = out.left_out.iter().map(|(cap, _)| cap.as_str()).collect();
    whole.works = format!(
        "without {}: --capability {}",
        left.join(","),
        out.caps.join(",")
    );
    Err(whole)
}

/// One capability as it is recorded: bounce maps and copies never without
/// the attempts.
pub(crate) fn with_base(cap: &str) -> Vec<String> {
    let mut caps = vec![cap.to_string()];
    if matches!(cap, CAP_MAPPING_LIFECYCLE | CAP_COPY_ACTUAL) {
        caps.insert(0, CAP_ATTEMPT_TRACE.to_string());
    }
    caps
}

fn judge_caps(
    caps: &[String],
    evidence: &Evidence,
) -> Result<Vec<(&'static Source, Ready)>, Refusal> {
    check_cells(caps, evidence.env)?;
    let sources: Vec<&'static Source> = SOURCES
        .into_iter()
        .filter(|source| caps.iter().any(|cap| cap == source.capability))
        .collect();
    let ready = judge_sources(&sources, caps, evidence)?;
    Ok(sources.into_iter().zip(ready).collect())
}

/// These name the platform in their coverage, so the guest must be known. The
/// guest that conversions need is judged after their hooks.
fn check_cells(caps: &[String], env: &EnvironmentEvidence) -> Result<(), Refusal> {
    let (guest, hyperv) = (&env.guest, &env.hyperv);
    for cap in [
        CAP_CENSUS,
        CAP_MAPPING_INVENTORY,
        CAP_EXPOSURE_CONTEXT,
        CAP_DMA_PATHS,
        CAP_WRITEBACK_DELAY,
    ] {
        if caps.iter().any(|asked| asked == cap)
            && platform_cell_for_capability(cap, guest, hyperv).is_none()
        {
            let reason = unknown_cell_reason(cap, guest, hyperv);
            let fix = unknown_cell_remedy(guest, hyperv);
            return Err(Refusal::new(reason, "guest-unknown", fix));
        }
    }
    Ok(())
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
        return Err(no(false, reason, "", ""));
    }
    let gate = judge_gate(evidence.gate(), caps);
    if !gate.ok {
        return Err(no(gate.unknown, gate.reason, gate.code, gate.remedy));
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

/// The kernel and the guest, for one source: judged once.
fn judge_source(source: &Source, evidence: &Evidence) -> Result<Ready, Refusal> {
    let cap = source.capability;
    let before = evidence.judged.borrow();
    if let Some((_, judged)) = before.iter().find(|(known, _)| *known == cap) {
        return judged.clone();
    }
    drop(before);
    let judged = judge_new(source, evidence);
    evidence.judged.borrow_mut().push((cap, judged.clone()));
    judged
}

fn judge_new(source: &Source, evidence: &Evidence) -> Result<Ready, Refusal> {
    let ready = check_kernel(source, evidence).map_err(|no| {
        // These two sources have one code for everything the kernel lacks.
        let code = match source.capability {
            CAP_OBJECT_LIFETIMES => LIFETIMES_NOT_AVAILABLE,
            CAP_DMA_PATHS => DMA_NOT_AVAILABLE,
            _ => no.code,
        };
        let fix = Some(remedy_for(no.code)).filter(|fix| !fix.is_empty());
        let fix = fix.unwrap_or_else(|| remedy_for(code));
        self::no(no.unknown, no.reason, code, fix)
    })?;
    if source.capability == CAP_OBJECT_LIFETIMES
        && let Some(refusal) = check_guest(evidence.env)
    {
        return Err(refusal);
    }
    Ok(ready)
}

/// Everything that the kernel's own files say about the source.
fn check_kernel(source: &Source, evidence: &Evidence) -> Result<Ready, LiveVerdict> {
    let reader = evidence.reader;
    let mut ready = Ready {
        hooks: Vec::new(),
        parts: Vec::new(),
        missing: Vec::new(),
        copies: Vec::new(),
        renamed: Vec::new(),
        offsets: Offsets::None,
        layouts: Vec::new(),
        unrecorded: Vec::new(),
    };
    let traces = |hook: &Hook| hook.kind == AttachKind::Tracepoint;
    let none = BtfFunctions::new(Vec::new());
    let needed = !source.layouts.is_empty() || !source.hooks.iter().all(traces);
    let btf = if needed { evidence.types()? } else { &none };
    for hook in source.hooks {
        if traces(hook) {
            let target = hook.first();
            ready.offsets = check_tracepoint(reader, target.name, offsets_of(source))?;
            ready.hooks.push(hook.at(target.name));
        } else {
            let site = find_function(btf, hook, &evidence.names)?;
            let site = site.ok_or_else(|| absent(evidence, hook))?;
            ready.hooks.push(site);
        }
    }
    let read = verify_core_layouts(&btf.data, source.layouts, &mut ready.layouts);
    if !read.ok {
        return Err(read);
    }
    let mut traced = "";
    if !source.hooks.iter().all(traces) {
        traced = evidence.traced()?;
        check_traced(traced, &ready.hooks)?;
        check_replaced(evidence, source.hooks, &ready.hooks)?;
    }
    let mut offsets = [0; DMA_OFFSETS];
    for part in source.parts {
        if part.is_pointless(&ready.missing) {
            continue;
        }
        let sites = check_part(part, evidence, btf, traced, &mut offsets);
        match sites {
            Ok(sites) => ready.parts.push((part, sites)),
            Err(_) if nothing_to_count(part, btf, traced, &evidence.names) => {}
            Err(no) => ready.missing.push((part, no.reason)),
        }
    }
    ready.renamed = renamed(source, &ready);
    let functions: Vec<(&str, Option<&str>)> = ready
        .hooks
        .iter()
        .chain(ready.parts.iter().flat_map(|(_, sites)| sites))
        .filter(|site| site.kind != AttachKind::Tracepoint)
        .map(|site| (site.target_a.as_str(), site.module.as_deref()))
        .collect();
    match source.capability {
        // What the loader reads again: its refusal must not come later.
        CAP_MAPPING_LIFECYCLE if !source.layouts.is_empty() => {
            verify_lifecycle_dirs_from_btf(&btf.data).map_err(not_as_read)?;
        }
        CAP_COPY_ACTUAL if !source.layouts.is_empty() => {
            resolve_copy_offsets_from_btf(&btf.data, evidence.env.guest.memory_encrypted())
                .map_err(not_as_read)?;
        }
        CAP_OBJECT_LIFETIMES => {
            check_copies(evidence, &functions[..ready.hooks.len()])?;
            ready.offsets = Offsets::Birth(checked_birth_offset(&btf.data)?);
        }
        CAP_DMA_PATHS => {
            ready.offsets = Offsets::Dma(offsets);
            ready.unrecorded = unrecorded_paths(evidence.symbols(), &ready.renamed);
        }
        _ => {}
    }
    if source.capability != CAP_OBJECT_LIFETIMES {
        if !functions.is_empty()
            && let Some(symbols) = evidence.symbols()
        {
            ready.copies = compiler_copies(symbols, &functions);
        }
        return Ok(ready);
    }
    for (part, sites) in std::mem::take(&mut ready.parts) {
        let own: Vec<_> = sites
            .iter()
            .map(|site| (site.target_a.as_str(), site.module.as_deref()))
            .collect();
        match check_copies(evidence, &own) {
            Ok(()) => ready.parts.push((part, sites)),
            Err(no) => ready.missing.push((part, no.reason)),
        }
    }
    Ok(ready)
}

/// The types of this kernel are not what the probe reads.
fn not_as_read(why: SessionError) -> LiveVerdict {
    live_refuse_code(why.to_string(), "layout-kind")
}

/// The sites of one part, with the offsets that only its probes read.
fn check_part(
    part: &'static Part,
    evidence: &Evidence,
    btf: &BtfFunctions,
    traced: &str,
    offsets: &mut [u64; DMA_OFFSETS],
) -> Result<Vec<AttachSpec>, LiveVerdict> {
    let mut modules: Vec<(String, BtfFunctions)> = Vec::new();
    let mut sites = Vec::new();
    for hook in part.hooks {
        if let Some(site) = find_function(btf, hook, &evidence.names)? {
            sites.push(site);
        } else if part.in_module
            && let Some(module) = module_of(traced, hook, &evidence.names)?
        {
            sites.push(find_in_module(evidence, btf, &mut modules, hook, module)?);
        } else {
            return Err(absent(evidence, hook));
        }
    }
    check_traced(traced, &sites)?;
    check_replaced(evidence, part.hooks, &sites)?;
    let read = if *part == DMA_QUEUES || *part == DMA_NEW_QUEUES {
        // The module knows the types of the kernel too.
        let types = modules.first().map_or(btf, |(_, types)| types);
        resolve_queue_offsets(&types.data, offsets)
    } else if *part == DMA_LISTS {
        resolve_list_offsets(&btf.data, offsets)
    } else {
        Ok(())
    };
    read.map_err(|no| LiveVerdict {
        unknown: no.unknown,
        reason: no.reason,
        ..LiveVerdict::default()
    })?;
    Ok(sites)
}

/// The loaded module that has the hook's function, if the image has none of
/// that name. The kernel lists a module's functions with its name.
fn module_of<'a>(
    traced: &'a str,
    hook: &Hook,
    names: &HookNames,
) -> Result<Option<&'a str>, LiveVerdict> {
    for wanted in names_of(hook, names) {
        let lines = traced.split('\n').map(filter_line);
        let places: Vec<Option<&str>> = lines
            .filter(|(function, _)| *function == wanted)
            .map(|(_, module)| module)
            .collect();
        match places[..] {
            [] => {}
            [module] => return Ok(module),
            _ if places.contains(&None) => return Ok(None),
            _ => {
                let name = label(hook.kind, wanted);
                return Err(ambiguous(&name, wanted, places.len()));
            }
        }
    }
    Ok(None)
}

/// The site of one hook in a loaded module. `modules` keeps the type data of
/// those that were read.
fn find_in_module(
    evidence: &Evidence,
    btf: &BtfFunctions,
    modules: &mut Vec<(String, BtfFunctions)>,
    hook: &Hook,
    module: &str,
) -> Result<AttachSpec, LiveVerdict> {
    let known = modules.iter().position(|(name, _)| name == module);
    let at = match known {
        Some(at) => at,
        None => {
            let types = read_module_btf(evidence.reader, &btf.data, module)?;
            modules.push((module.to_string(), BtfFunctions::new(types)));
            modules.len() - 1
        }
    };
    let site = find_function(&modules[at].1, hook, &evidence.names)?;
    let mut site = site.ok_or_else(|| {
        let name = hook.first().name;
        live_refuse(format!(
            "{}: function {name} is not in the type data of the module {module}",
            label(hook.kind, name)
        ))
    })?;
    site.module = Some(module.to_string());
    Ok(site)
}

/// True when this kernel is known to have none of the functions whose calls
/// the part would count.
fn nothing_to_count(part: &Part, btf: &BtfFunctions, traced: &str, names: &HookNames) -> bool {
    let given = part
        .hooks
        .iter()
        .flat_map(|hook| names.of(hook.first().name));
    let mut counts = part.counts.to_vec();
    counts.extend(given.map(String::as_str));
    let in_module = || {
        let mut names = traced.split('\n').map(|line| filter_line(line).0);
        names.any(|name| counts.contains(&name))
    };
    !part.counts.is_empty()
        && btf.has_any(&counts) == Some(false)
        && !(part.in_module && in_module())
}

/// How messages name a hook.
pub(crate) fn label(kind: AttachKind, function: &str) -> String {
    match kind {
        AttachKind::FEntry => format!("fentry:{function}"),
        AttachKind::FExit => format!("fexit:{function}"),
        AttachKind::Tracepoint => function.to_string(),
    }
}

/// The first of the hook's functions that this type data declares as the
/// probe reads it. Else the refusal of one that exists, or none.
fn find_function(
    btf: &BtfFunctions,
    hook: &Hook,
    names: &HookNames,
) -> Result<Option<AttachSpec>, LiveVerdict> {
    let mut other_shape = None;
    for function in names_of(hook, names) {
        let name = label(hook.kind, function);
        let live = btf.signature(function);
        if !live.ok {
            let code = classify_btf_message(&live.message);
            if !code.is_empty() {
                return Err(live_unknown_code(format!("{name}: {}", live.message), code));
            }
            if live.message != format!("function {function} not found") {
                other_shape.get_or_insert(live_refuse(format!("{name}: {}", live.message)));
            }
            continue;
        }
        let width = sig_width_refusal(&name, &live);
        if !width.is_empty() {
            other_shape.get_or_insert(live_refuse_code(width, "signature-width"));
            continue;
        }
        // A name of the user stands for the function of the table: any of its
        // shapes will do.
        let mut own = hook
            .targets
            .iter()
            .filter(|t| t.name == function)
            .peekable();
        let fits = |target: &Target| {
            let mut known = target.signatures.iter();
            known.any(|known| frozen_sig_matches(&live, known, target.name))
        };
        let fits = match own.peek() {
            Some(_) => own.any(fits),
            None => hook.targets.iter().any(fits),
        };
        if fits {
            return Ok(Some(hook.at(function)));
        }
        let shape = read_btf_func_proto(&btf.data, function);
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
    other_shape.map_or(Ok(None), Err)
}

/// Why no type data has a function of the hook.
fn absent(evidence: &Evidence, hook: &Hook) -> LiveVerdict {
    let name = hook.first().name;
    let mut no = live_kallsyms_split(evidence.symbols(), &label(hook.kind, name), name);
    if !evidence.names.of(name).is_empty() {
        no.reason += ", nor any name of --hooks";
    }
    no
}

/// The names of the function of a hook: those of the user, then its own.
fn names_of<'a>(hook: &'a Hook, names: &'a HookNames) -> impl Iterator<Item = &'a str> {
    let own = hook.targets.iter().map(|target| target.name);
    let given = names.of(hook.first().name).iter().map(String::as_str);
    given.chain(own)
}

/// The hooks whose place has a name that is not in the table.
fn renamed(source: &Source, ready: &Ready) -> Vec<Renamed> {
    let mut out: Vec<Renamed> = Vec::new();
    let parts = ready.parts.iter().flat_map(|(_, sites)| sites);
    for site in ready.hooks.iter().chain(parts) {
        let mut hooks = source.all_hooks();
        let Some(hook) = hooks.find(|hook| hook.program == site.program) else {
            continue;
        };
        if from_the_file(hook, site) && out.iter().all(|seen| seen.name != site.target_a) {
            out.push(Renamed {
                hook: hook.first().name,
                name: site.target_a.clone(),
            });
        }
    }
    out
}

fn from_the_file(hook: &Hook, site: &AttachSpec) -> bool {
    let mut known = hook.targets.iter();
    site.kind != AttachKind::Tracepoint && known.all(|target| target.name != site.target_a)
}

/// A name of `--hooks` stands in for a function that is gone. When the kernel
/// still has that one in any form, its calls would be missed.
fn check_replaced(
    evidence: &Evidence,
    hooks: &[Hook],
    sites: &[AttachSpec],
) -> Result<(), LiveVerdict> {
    for (hook, site) in hooks.iter().zip(sites) {
        if !from_the_file(hook, site) {
            continue;
        }
        let (own, name) = (hook.first().name, &site.target_a);
        let given = format!("--hooks gives {name} for {own}");
        let symbols = evidence.symbols().ok_or_else(|| {
            live_unknown(format!(
                "{given}, and nobody can tell whether this kernel has {own} too: its symbol \
                 table is not readable (/proc/kallsyms)"
            ))
        })?;
        let mut usual = hook.targets.iter();
        if let Some(found) = usual.find_map(|target| any_form(symbols, target.name)) {
            return Err(live_refuse(format!(
                "{given}, but this kernel has {found} too, and no probe would see its calls"
            )));
        }
    }
    Ok(())
}

/// Where the kernel describes one tracepoint.
pub(crate) fn tracepoint_file(reader: &EvidenceReader, site: &str, name: &str) -> String {
    let path = format!(
        "/sys/kernel/tracing/events/{}/{name}",
        site.replace(':', "/")
    );
    tracefs_translate(&probe_tracefs(reader), &path)
}

/// How the format of the tracepoint of this source is read.
type ReadFormat = fn(&[u8]) -> Result<Offsets, String>;

fn offsets_of(source: &Source) -> ReadFormat {
    if source.capability == CAP_WRITEBACK_DELAY {
        return |raw| probe_writeback_offsets(raw).map(Offsets::Writeback);
    }
    |raw| match probe_trace_offsets(raw) {
        probe if probe.ok => Ok(Offsets::Attempt(probe)),
        probe => Err(probe.message),
    }
}

/// The format of the tracepoint as the probe reads it, and the id with which
/// the kernel attaches it.
fn check_tracepoint(
    reader: &EvidenceReader,
    site: &str,
    read: ReadFormat,
) -> Result<Offsets, LiveVerdict> {
    let file = |name: &str| tracepoint_file(reader, site, name);
    let failed = |reason: String, code: u32| {
        if code == E_ABSENT {
            live_refuse(reason)
        } else {
            live_unknown(reason)
        }
    };
    let path = file("format");
    let raw = read_evidence(reader, &path, MAX_FORMAT_BYTES)
        .map_err(|e| failed(format!("format unreadable: {e}"), e.code))?;
    let offsets =
        read(&raw).map_err(|why| live_refuse_code(format!("layout: {why}"), "layout-missing"))?;
    read_evidence(reader, &file("id"), MAX_FORMAT_BYTES).map_err(|e| {
        let what = match e.code {
            E_ABSENT => "absent",
            E_DENIED => "denied (privilege)",
            _ => "unreadable",
        };
        failed(format!("tracepoint {site} id {what}"), e.code)
    })?;
    Ok(offsets)
}

const TRACED: &str = "available_filter_functions";

/// Function tracing is on: the functions that the kernel can trace.
fn read_traced(reader: &EvidenceReader) -> Result<String, LiveVerdict> {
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
    let list = TRACED;
    let path = tracefs_translate(
        &probe_tracefs(reader),
        &format!("/sys/kernel/tracing/{list}"),
    );
    let raw = read_evidence(reader, &path, MAX_FILTER_FUNCS_BYTES).map_err(|e| match e.code {
        E_ABSENT => live_refuse(format!("{list} absent (kernel built without ftrace)")),
        E_DENIED => live_unknown(format!("{list} denied (privilege)")),
        _ => live_unknown(format!("{list} unreadable: {e}")),
    })?;
    Ok(bytes_to_text(&raw))
}

/// Two functions of one name: the probe would see one of them.
fn ambiguous(name: &str, function: &str, count: usize) -> LiveVerdict {
    live_refuse_code(
        format!("{name}: hook {function} ambiguous ({count} {TRACED} lines)"),
        "hook-ambiguous",
    )
}

/// The kernel can trace exactly one function of each name, in the image or in
/// the module where the hook goes.
fn check_traced(text: &str, sites: &[AttachSpec]) -> Result<(), LiveVerdict> {
    let wanted: Vec<(&str, Option<&str>)> = sites
        .iter()
        .map(|site| (site.target_a.as_str(), site.module.as_deref()))
        .collect();
    let mut counts = vec![0; sites.len()];
    for line in text.split('\n').map(filter_line) {
        for (count, wanted) in counts.iter_mut().zip(&wanted) {
            *count += usize::from(line == *wanted);
        }
    }
    for (site, count) in sites.iter().zip(counts) {
        let function = site.target_a.as_str();
        let name = label(site.kind, function);
        if count == 0 {
            return Err(live_refuse(format!(
                "{name}: function {function} not listed in {TRACED}"
            )));
        }
        if count > 1 {
            return Err(ambiguous(&name, function, count));
        }
    }
    Ok(())
}

/// A second copy of a function would convert memory unseen.
fn check_copies(
    evidence: &Evidence,
    functions: &[(&str, Option<&str>)],
) -> Result<(), LiveVerdict> {
    let words = |reason: String| format!("object-lifetimes hooks not usable: {reason}");
    let symbols = evidence.symbols().ok_or_else(|| {
        live_unknown(words(
            "the kernel symbol table is not readable (/proc/kallsyms)".to_string(),
        ))
    })?;
    let names: Vec<&str> = functions.iter().map(|(function, _)| *function).collect();
    check_symbols(symbols, &names).map_err(|reason| live_refuse(words(reason)))
}

/// Conversions mean something only in an identified AMD SEV or TDX guest, or
/// where Hyper-V states isolation: the hooked functions are the same there.
fn check_guest(env: &EnvironmentEvidence) -> Option<Refusal> {
    let (guest, hyperv) = (&env.guest, &env.hyperv);
    let known = matches!(
        guest.tech,
        GuestType::Sev | GuestType::SevEs | GuestType::SevSnp | GuestType::Tdx
    );
    let isolated = hyperv.isolation_stated && hyperv.conflict.is_empty();
    if !(known || isolated) || !guest.conflict.is_empty() {
        let found = guest.tech.word();
        let (why, fix) = unknown_guest_words(guest, hyperv);
        let why = if why.is_empty() {
            why
        } else {
            format!(": {why}")
        };
        return Some(if known {
            let reason = format!("the signs of the {found} guest contradict each other{why}");
            Refusal::new(reason, GUEST_SIGNS_CONFLICT, fix)
        } else {
            let needs = "needs an AMD SEV or Intel TDX guest, or an isolated one on Hyper-V";
            let (why, fix) = match found {
                "unknown" => (why, fix),
                _ => (String::new(), "run inside such a guest"),
            };
            Refusal::new(
                format!("{needs} (found: {found}{why})"),
                GUEST_NOT_SUPPORTED,
                fix,
            )
        });
    }
    if !hyperv.conflict.is_empty() {
        let why = &hyperv.conflict;
        let reason = format!("the signs of Hyper-V contradict each other: {why}");
        return Some(Refusal::new(reason, GUEST_SIGNS_CONFLICT, ""));
    }
    // The recording names the platform, and without a name nothing runs.
    if platform_cell_for_capability(CAP_OBJECT_LIFETIMES, guest, hyperv).is_none() {
        let (reason, fix) = if hyperv.present == "present" {
            ("Hyper-V does not say how it isolates this guest", "")
        } else {
            (
                "it could not be read whether this guest is on Hyper-V",
                "allow root to read /sys/bus/vmbus",
            )
        };
        return Some(no(
            true,
            reason.to_string(),
            "guest-unknown",
            fix.to_string(),
        ));
    }
    None
}

/// A shifted clock would give wrong event times.
fn check_clock(clock: &TimensOut) -> Option<Refusal> {
    let (reason, fix) = timens_problem(clock)?;
    Some(no(!clock.ok, reason, "", fix.to_string()))
}

#[cfg(test)]
#[path = "judge_tests.rs"]
pub(crate) mod tests;
