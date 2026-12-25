// SPDX-License-Identifier: GPL-3.0-or-later
//! Attach sites: one spec per program plus the frozen per-channel lists.
//!
//! `AttachSpec` mirrors the previous surface (`program`, `kind`, `target_a`,
//! `target_b`); the tracing kind is subdivided into entry/exit so attach
//! never guesses which loader to use. The programs and their targets come
//! from the table in `platform::hooks`.

use super::session::Channel;
use crate::platform::hooks::{ATTEMPT, COPY, LIFECYCLE, specs};

/// How one program attaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttachKind {
    /// Tracepoint `target_a`/`target_b` (category/event).
    Tracepoint,
    /// `fentry` on the kernel function `target_a`.
    FEntry,
    /// `fexit` on the kernel function `target_a`.
    FExit,
}

/// One requested attach site.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachSpec {
    /// Program name in the object.
    pub program: String,
    /// How to attach it.
    pub kind: AttachKind,
    /// Tracepoint category or kernel function name.
    pub target_a: String,
    /// Tracepoint event name; empty for tracing attaches.
    pub target_b: String,
    /// The loaded module that has the function; none for the kernel image.
    pub module: Option<String>,
}

impl AttachSpec {
    /// Build one spec from string parts.
    pub fn new(program: &str, kind: AttachKind, target_a: &str, target_b: &str) -> Self {
        Self {
            program: program.to_owned(),
            kind,
            target_a: target_a.to_owned(),
            target_b: target_b.to_owned(),
            module: None,
        }
    }
}

/// Attempt-channel specs: the tracepoint program on its site.
#[cfg(any(test, feature = "test-door"))]
pub fn attempt_specs(tp_system: &str, tp_event: &str) -> Vec<AttachSpec> {
    vec![AttachSpec::new(
        "mv_swiotlb_attempt",
        AttachKind::Tracepoint,
        tp_system,
        tp_event,
    )]
}

/// Lifecycle-channel sites in attach order.
pub fn lifecycle_specs() -> Vec<AttachSpec> {
    specs(LIFECYCLE.hooks)
}

/// Copy-channel sites in attach order.
pub fn copy_specs() -> Vec<AttachSpec> {
    specs(COPY.hooks)
}

/// One expected program: name, section kind, and sleepable flag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProgramSpec {
    /// Program name in the object.
    pub name: String,
    /// Section kind the program must live in.
    pub kind: AttachKind,
    /// Sleepable sections are never admitted.
    pub sleepable: bool,
}

/// Frozen program set per channel, in attach order.
pub fn expected_programs(channel: Channel) -> Vec<ProgramSpec> {
    let specs = match channel {
        Channel::Attempt => specs(ATTEMPT.hooks),
        Channel::Lifecycle => lifecycle_specs(),
        Channel::Copy => copy_specs(),
    };
    specs
        .into_iter()
        .map(|spec| ProgramSpec {
            name: spec.program,
            kind: spec.kind,
            sleepable: false,
        })
        .collect()
}
