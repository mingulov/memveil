// SPDX-License-Identifier: GPL-3.0-or-later
//! Load one program, give it its hook, and take the hook away again: the same
//! for every source.

use super::attach::{AttachKind, AttachSpec};
use super::kernel_types;
use super::refusal::{KernelNo, program_for, words};
use aya::programs::{
    Program, ProgramError,
    fentry::{FEntry, FEntryLinkId},
    fexit::{FExit, FExitLinkId},
    trace_point::{TracePoint, TracePointLinkId},
};
use aya::{Btf, Ebpf};
use std::os::fd::OwnedFd;

/// One hook in use.
pub(crate) enum Link {
    TracePoint {
        program: String,
        id: TracePointLinkId,
    },
    FEntry {
        program: String,
        id: FEntryLinkId,
    },
    FExit {
        program: String,
        id: FExitLinkId,
    },
    /// On a function of a module; closing it removes the hook.
    Module(OwnedFd),
}

/// One program of the object as the type its hook needs.
fn typed<'a, T>(bpf: &'a mut Ebpf, name: &str) -> Result<&'a mut T, KernelNo>
where
    &'a mut T: TryFrom<&'a mut Program, Error = ProgramError>,
{
    let program = bpf
        .program_mut(name)
        .ok_or_else(|| KernelNo::plain(format!("no program {name}")))?;
    program
        .try_into()
        .map_err(|_| KernelNo::plain(format!("program {name} is of another type")))
}

/// Load one program without its hook; false when it was loaded before.
/// `types` is read when the first program needs it.
pub(crate) fn load(
    bpf: &mut Ebpf,
    spec: &AttachSpec,
    types: &mut Option<Btf>,
) -> Result<bool, KernelNo> {
    let (name, target) = (&spec.program, &spec.target_a);
    let what = program_for(spec);
    if types.is_none() && spec.kind != AttachKind::Tracepoint {
        *types = Some(kernel_types().map_err(|error| KernelNo::load(&what, &error))?);
    }
    let done = match (spec.kind, types.as_ref()) {
        (AttachKind::FEntry, Some(types)) => typed::<FEntry>(bpf, name)?.load(target, types),
        (AttachKind::FExit, Some(types)) => typed::<FExit>(bpf, name)?.load(target, types),
        _ => typed::<TracePoint>(bpf, name)?.load(),
    };
    match done {
        Ok(()) => Ok(true),
        Err(ProgramError::AlreadyLoaded) => Ok(false),
        Err(error) => Err(KernelNo::load(&what, &error)),
    }
}

/// Give one loaded program its hook.
pub(crate) fn attach(bpf: &mut Ebpf, spec: &AttachSpec) -> Result<Link, KernelNo> {
    let program = spec.program.clone();
    let no = |error: ProgramError| KernelNo::attach(spec, &error);
    match spec.kind {
        AttachKind::Tracepoint => {
            let point = typed::<TracePoint>(bpf, &program)?;
            let id = point.attach(&spec.target_a, &spec.target_b).map_err(no)?;
            Ok(Link::TracePoint { program, id })
        }
        AttachKind::FEntry => {
            let id = typed::<FEntry>(bpf, &program)?.attach().map_err(no)?;
            Ok(Link::FEntry { program, id })
        }
        AttachKind::FExit => {
            let id = typed::<FExit>(bpf, &program)?.attach().map_err(no)?;
            Ok(Link::FExit { program, id })
        }
    }
}

/// Both steps for a program that nothing loaded before.
pub(crate) fn load_and_attach(
    bpf: &mut Ebpf,
    spec: &AttachSpec,
    types: &mut Option<Btf>,
) -> Result<Link, KernelNo> {
    load(bpf, spec, types)?;
    attach(bpf, spec)
}

/// Remove one hook; its program stays loaded.
pub(crate) fn detach(bpf: &mut Ebpf, link: Link) -> Result<(), KernelNo> {
    let (program, done) = match link {
        Link::TracePoint { program, id } => {
            let done = typed::<TracePoint>(bpf, &program)?.detach(id);
            (program, done)
        }
        Link::FEntry { program, id } => {
            let done = typed::<FEntry>(bpf, &program)?.detach(id);
            (program, done)
        }
        Link::FExit { program, id } => {
            let done = typed::<FExit>(bpf, &program)?.detach(id);
            (program, done)
        }
        Link::Module(link) => {
            drop(link);
            return Ok(());
        }
    };
    done.map_err(|error| KernelNo::plain(format!("{program} keeps its hook: {}", words(&error))))
}

/// Remove the hooks, the newest first; what went wrong with each that stays.
pub(crate) fn detach_all(bpf: &mut Ebpf, links: &mut Vec<Link>) -> Vec<String> {
    let links = std::mem::take(links).into_iter().rev();
    links
        .filter_map(|link| detach(bpf, link).err())
        .map(|no| no.message)
        .collect()
}
