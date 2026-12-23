// SPDX-License-Identifier: GPL-3.0-or-later
//! Buffers ledgers: object lines plus edge lines plus the
//! unknown-by-default classifier.
//!
//! The object ledger keeps one line per `(token, generation)`
//! joined by dmabuf `ino`; the edge ledger keeps one line per
//! `edge_token` joined by the probe-minted edge identity. The
//! classifier grades every in-window event under the frozen
//! 29-row table (C1-C29): births prove through tag-1 exports,
//! heap allocation confirms through the ioctl+fd+export triple,
//! edges transition through attach/map/unmap/detach, and
//! snapshot scans agree per stamped line identity without
//! ever destroying.
//! Anything unproven resolves UNKNOWN (typed, never zero,
//! never a silent merge): unjoined sizes stay unknown, failed
//! snapshots grade partial, and transport loss voids every
//! positive window-wide.
//!
//! Two constructions carry load-bearing comments below: the
//! C3 triple join runs on `(fd, window, order, uniqueness)`
//! because the task id never crosses the ring (NO_TASK_NAMES),
//! and userside sizes come only from scans because the frozen
//! wire carries no size field.

use memveil_ebpf_common::{
    MV_BF_ATTACH, MV_BF_DETACH, MV_BF_EXPORT, MV_BF_FD_INSTALL, MV_BF_GET, MV_BF_IOCTL_ALLOC,
    MV_BF_MAP, MV_BF_MMAP, MV_BF_PUT, MV_BF_RELEASE, MV_BF_UNMAP,
};
use std::collections::{HashMap, HashSet};

use crate::model::exposure::{
    ChannelQuality, ExposureFact, ExposureObject, Maybe, Quality, example_quality,
};

/// Buffers source id for facts and objects.
pub const BF_SOURCE: &str = "heap-dmabuf-objects";
/// Buffers object class.
pub const BF_CLASS_BUFFER: &str = "buffer";
/// Buffers object namespace.
pub const BF_NAMESPACE: &str = "session_token";
/// Buffers fact kind: object lifecycle events (C1-C12, C23).
pub const BF_FACT_BUFFER_TRANSITION: &str = "buffer-transition";
/// Buffers fact kind: edge events (C13-C22).
pub const BF_FACT_EDGE_TRANSITION: &str = "buffer-edge-transition";
/// Buffers fact kind: scan verdicts (C24-C29).
pub const BF_FACT_SCAN_AGREEMENT: &str = "buffer-scan-agreement";
/// Native event-envelope role, shared by the collector and analysis.
pub(crate) const BF_TRANSITIONS_HOOK: &str = "buffers:transitions";
/// Backend for that native event-envelope role.
pub(crate) const BF_TRACE_BACKEND: &str = "tracing";
/// Unobserved caller class (no caller ever crosses the ring).
pub const BF_CALLER_UNOBSERVED: &str = "unobserved";
/// A linked dma_buf_get observation, not a holder identity or count.
pub(crate) const BF_REF_GET: &str = "ref-get-observed";
/// A linked dma_buf_put observation, including possible inventory activity.
pub(crate) const BF_REF_PUT: &str = "ref-put-observed";
/// Legacy fact emitted for either hook. Its direction is not typed.
pub(crate) const BF_REF_LEGACY: &str = "importer-ref";

/// One normalized buffer event (kinds 1-7).
#[derive(Debug, Clone)]
pub struct BufferObservation {
    /// Capture epoch.
    pub epoch: u64,
    /// Object token (0 unminted, paired by `ino`).
    pub token: u64,
    /// Reuse generation (0 exactly when token is 0).
    pub generation: u64,
    /// Dmabuf file identity (0 on kind 1 only).
    pub ino: u64,
    /// Heap tag: 0 unknown/other, 1 system.
    pub heap_tag: u16,
    /// Pre-existing line flag (use before export).
    pub pre_existing: bool,
    /// Wire kind: 1-7.
    pub kind: u16,
    /// Fd on kinds 1 and 3, else 0.
    pub aux_fd: u32,
    /// Entry nanoseconds.
    pub entry_ns: u64,
    /// Exit nanoseconds.
    pub exit_ns: u64,
    /// Boolean result: 0 success, -1 failed.
    pub result: i32,
    /// Wire sequence (diagnostic only).
    pub seq: u64,
    /// Capture ordinal; ties break stably.
    pub ordinal: u64,
}

/// One normalized edge event (kinds 8-11).
#[derive(Debug, Clone)]
pub struct EdgeObservation {
    /// Capture epoch.
    pub epoch: u64,
    /// Minted edge token on kind 8, resolving edge token on
    /// kinds 9-11, 0 unminted (paired by `ino` where possible).
    pub edge_token: u64,
    /// Carried token (equals `edge_token`; kept for symmetry
    /// with the buffer observation shape).
    pub token: u64,
    /// Bound object generation (0 exactly when token is 0).
    pub generation: u64,
    /// Dmabuf file identity.
    pub ino: u64,
    /// Heap tag: 0 unknown/other, 1 system.
    pub heap_tag: u16,
    /// Pending-consumed dynamic flag (kind 8 only).
    pub dynamic: bool,
    /// Pre-existing line flag (use before export).
    pub pre_existing: bool,
    /// Wire kind: 8-11.
    pub kind: u16,
    /// Entry nanoseconds.
    pub entry_ns: u64,
    /// Exit nanoseconds.
    pub exit_ns: u64,
    /// Boolean result: 0 success, -1 failed.
    pub result: i32,
    /// Wire sequence (diagnostic only).
    pub seq: u64,
    /// Capture ordinal; ties break stably.
    pub ordinal: u64,
}

/// One snapshot scan input: parsed rows plus completion.
#[derive(Debug, Clone)]
pub struct ScanInput {
    /// Parsed snapshot rows in stream order.
    pub rows: Vec<ScanRowInput>,
    /// True when the scan read to end-of-stream.
    pub complete: bool,
    /// Dropped unparseable line count (C29 when nonzero).
    pub dropped_lines: u64,
    /// CLOCK_MONOTONIC start stamp (0 unknown): with the
    /// completion stamp it bounds the observed interval for
    /// windowed scan verdicts.
    pub started_ns: u64,
    /// CLOCK_MONOTONIC completion stamp (0 unknown): orders
    /// the scan against releases for C24 vs C27.
    pub completed_ns: u64,
}

/// One parsed snapshot row input.
#[derive(Debug, Clone, Copy)]
pub struct ScanRowInput {
    /// Dmabuf file identity.
    pub ino: u64,
    /// Live size in bytes.
    pub size: u64,
    /// Heap tag: 1 system, 0 other.
    pub tag: u16,
    /// Minted generation (0 when the birth was never observed).
    pub generation: u64,
    /// Minted object token (0 when the birth was never observed).
    pub token: u64,
}

/// Buffers ledger input: one window of events plus scans.
#[derive(Debug, Clone)]
pub struct BuffersInput {
    /// Normalized buffer events.
    pub buffers: Vec<BufferObservation>,
    /// Normalized edge events.
    pub edges: Vec<EdgeObservation>,
    /// Snapshot scans in run order.
    pub scans: Vec<ScanInput>,
    /// True when a snapshot read failed (unknown-by-default
    /// plus partial grading, never false agreement).
    pub scan_failed: bool,
    /// True when the edge/pending-table budget exhausted
    /// mid-window (counter 17 nonzero): clear-bit attaches
    /// resolve UNKNOWN, never static.
    pub edge_exhaustion: bool,
    /// Window start, inclusive.
    pub window_start_ns: u64,
    /// Window end, exclusive.
    pub window_end_ns: u64,
    /// Transport loss anywhere upstream (voids positives).
    pub transport_loss: bool,
    /// True when the buffers close settled every leg.
    pub close_ok: bool,
}

/// One resolved object line (ledger-level detail).
#[derive(Debug, Clone)]
pub struct BufferLine {
    /// Object token.
    pub token: u64,
    /// Lineage generation.
    pub generation: u64,
    /// Dmabuf file identity.
    pub ino: u64,
    /// Heap tag: 0 unknown/other, 1 system.
    pub heap_tag: u16,
    /// Authoritative size (from scans only; None unknown).
    pub size_bytes: Option<u64>,
    /// Resolved state: born, live, released, pre-existing, unknown.
    pub state: String,
    /// True when the birth proved (tag-1 export, covered).
    pub born: bool,
    /// True when heap allocation confirmed (C3 triple).
    pub confirmed: bool,
    /// Capture ordinal of the birth observation.
    pub birth_ordinal: u64,
}

/// One resolved edge line (ledger-level detail).
#[derive(Debug, Clone)]
pub struct EdgeLine {
    /// Edge token.
    pub edge_token: u64,
    /// Bound object token: the real object lineage, or the
    /// C15 placeholder key until the birth export reconciles
    /// it (attach-before-export only).
    pub obj_token: u64,
    /// Bound object generation.
    pub obj_gen: u64,
    /// Pending-consumed dynamic flag.
    pub is_dynamic: bool,
    /// Resolved state: attached, mapped, unmapped, detached, unknown.
    pub state: String,
    /// Capture ordinal of the attach observation.
    pub attach_ordinal: u64,
}

/// One event that names no line and cannot mint one. It never
/// mints, never merges, and never borrows a sibling line's
/// identity.
#[derive(Debug, Clone)]
pub struct UnlinkedBufferUse {
    /// Wire kind.
    pub kind: u16,
    /// Dmabuf file identity (0 on kind 1 only).
    pub ino: u64,
    /// Provenance label (`edge_without_edge` for C18/C20/C22).
    pub provenance: String,
    /// Capture ordinal.
    pub ordinal: u64,
}

/// Closed outcomes for the existing C3 join decision. These describe
/// retained successful ioctl rows, never all allocation attempts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum AllocationJoinReason {
    /// A unique forward and reverse join was confirmed.
    Confirmed,
    /// No eligible FD install in the fully examined slice.
    NoFdCandidate,
    /// At least two eligible FD installs.
    CompetingFd,
    /// No eligible export in the fully examined slice.
    NoExportCandidate,
    /// At least two eligible exports.
    CompetingExport,
    /// Another retained window or FD install competes.
    CompetingReverse,
    /// Reverse check did not prove a containing window.
    ReverseUnproved,
    /// The bounded search did not settle uniqueness.
    WorkLimit,
    /// Transport loss prevents all positive joins.
    TransportUnproved,
}

use AllocationJoinReason as JoinReason;

const JOIN_OUTCOMES: [(JoinReason, &str, &str); 9] = [
    (JoinReason::Confirmed, "confirmed", "confirmed"),
    (JoinReason::NoFdCandidate, "no_fd", "no eligible FD install"),
    (
        JoinReason::CompetingFd,
        "competing_fd",
        "competing FD installs",
    ),
    (
        JoinReason::NoExportCandidate,
        "no_export",
        "no eligible export",
    ),
    (
        JoinReason::CompetingExport,
        "competing_export",
        "competing exports",
    ),
    (
        JoinReason::CompetingReverse,
        "competing_reverse",
        "competing reverse links",
    ),
    (
        JoinReason::ReverseUnproved,
        "reverse_unproved",
        "reverse window unproved",
    ),
    (
        JoinReason::WorkLimit,
        "work_limit",
        "join work limit reached",
    ),
    (
        JoinReason::TransportUnproved,
        "transport_unproved",
        "transport integrity unproved",
    ),
];

/// A bounded summary with no FD numbers, tokens, inodes or timestamps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocationJoinCounts([u64; JOIN_OUTCOMES.len()]);

/// Committed metadata key for the join diagnostic, not a new wire event.
pub(crate) const ALLOCATION_JOIN_EVIDENCE: &str = "heap-dmabuf-objects.allocation_join";

impl AllocationJoinCounts {
    /// Number of retained synchronous ioctl rows assigned this outcome.
    pub fn count(self, reason: AllocationJoinReason) -> u64 {
        self.0[reason as usize]
    }

    /// The denominator: retained in-window successful ioctl rows.
    pub fn total(self) -> u64 {
        self.0.into_iter().sum()
    }

    fn increment(&mut self, reason: JoinReason) {
        self.0[reason as usize] += 1;
    }

    pub(crate) fn evidence(self) -> Option<String> {
        (self.total() > 0).then(|| {
            let mut evidence = "v1".to_string();
            for (reason, key, _) in JOIN_OUTCOMES {
                use std::fmt::Write as _;
                write!(&mut evidence, ";{key}={}", self.count(reason)).expect("write string");
            }
            evidence
        })
    }

    pub(crate) fn parse(text: &str) -> Option<Self> {
        let mut fields = text.split(';');
        if fields.next()? != "v1" {
            return None;
        }
        let mut result = Self::default();
        for (reason, key, _) in JOIN_OUTCOMES {
            let (name, value) = fields.next()?.split_once('=')?;
            if name != key
                || value.is_empty()
                || value.len() > 5
                || (value.len() > 1 && value.starts_with('0'))
                || !value.as_bytes().iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            result.0[reason as usize] = value.parse().ok()?;
        }
        let cap = super::buffers::BUFFERS_MAX_RETAINED as u64;
        (fields.next().is_none() && (1..=cap).contains(&result.total())).then_some(result)
    }

    pub(crate) fn withheld(self) -> impl Iterator<Item = (u64, &'static str)> {
        JOIN_OUTCOMES
            .into_iter()
            .filter(|(reason, _, _)| *reason != JoinReason::Confirmed)
            .map(move |(reason, _, label)| (self.count(reason), label))
            .filter(|(count, _)| *count != 0)
    }
}

/// Buffers ledger output.
#[derive(Debug, Clone)]
pub struct ResolvedBuffers {
    /// Persisted buffer objects.
    pub objects: Vec<ExposureObject>,
    /// Persisted buffer facts.
    pub facts: Vec<ExposureFact>,
    /// Resolved object line detail.
    pub lines: Vec<BufferLine>,
    /// Resolved edge line detail.
    pub edges: Vec<EdgeLine>,
    /// Unlinked unknown samples.
    pub unlinked: Vec<UnlinkedBufferUse>,
    /// Events outside the window (or undecodable),
    /// counted, never silent.
    pub dropped_out_of_window: u64,
    /// C3 candidate installs held because more than one successful
    /// ioctl window could contain them (userspace identity failures).
    pub identity_failures: u64,
    /// C3 forward join work: candidate installs and exports examined
    /// while pairing ioctl windows. Each window slices a time index and
    /// withholds after a per-leg work cap. Reverse lookups use a separate
    /// index and at most one bounded install slice per forward claim.
    pub candidate_probes: u64,
    /// Classification of each retained in-window successful ioctl once.
    pub allocation_join_counts: AllocationJoinCounts,
}

fn in_window(entry_ns: u64, exit_ns: u64, start_ns: u64, end_ns: u64) -> bool {
    // A zero entry is the unknown-entry marker (unmatched
    // exits): it joins the window by its exit endpoint.
    (entry_ns == 0 || entry_ns >= start_ns) && exit_ns < end_ns && exit_ns >= start_ns
}

/// Per-fact quality: the settled block, degraded on
/// transport loss (detail and identity partial, unknown
/// counts), mirroring the dma resolver. A failed close
/// additionally degrades terminal quality (an unsettled
/// cutoff proves no terminal evidence), mirroring the
/// source coverage row.
fn fact_quality(transport_loss: bool, close_ok: bool) -> Quality {
    let mut quality = example_quality();
    if transport_loss {
        quality[0] = ChannelQuality {
            status: "partial".to_string(),
            loss: None,
        };
        quality[2] = ChannelQuality {
            status: "partial".to_string(),
            loss: None,
        };
    }
    if !close_ok {
        quality[4] = ChannelQuality {
            status: "partial".to_string(),
            loss: None,
        };
    }
    quality
}

/// Absent optional token.
fn absent_token() -> Maybe<String> {
    Maybe {
        present: false,
        value: None,
        reason: String::new(),
    }
}

/// Present optional token.
fn present_token(token: String) -> Maybe<String> {
    Maybe {
        present: true,
        value: Some(token),
        reason: String::new(),
    }
}

/// Object token handle for one minted identity.
fn token_handle(token: u64) -> String {
    format!("tok-{token}")
}

/// One accumulating object line.
#[derive(Debug, Clone)]
struct LineAccum {
    token: u64,
    generation: u64,
    ino: u64,
    heap_tag: u16,
    size_bytes: Option<u64>,
    born: bool,
    confirmed: bool,
    released: bool,
    released_ns: u64,
    pre_existing: bool,
    birth_ordinal: u64,
    /// True only for attach-minted placeholders: an observed
    /// use never minted this key, so the birth export may
    /// retire it, but no attach ever treats it as proved.
    provisional: bool,
    /// Exit stamp of the first observation that minted the
    /// line (0 unknown): scan verdicts window on it.
    birth_exit_ns: u64,
}

/// One accumulating edge line.
#[derive(Debug, Clone)]
struct EdgeAccum {
    edge_token: u64,
    obj_token: u64,
    obj_gen: u64,
    is_dynamic: bool,
    mapped: bool,
    detached: bool,
    attach_ordinal: u64,
    /// True while bound to an attach-minted placeholder key:
    /// the birth export rebinds provisional edges to the real
    /// lineage and clears it.
    provisional: bool,
}

/// C3 join work cap: one ioctl examines at most this many
/// installs, and at most this many exports, while proving
/// its pair unique. A slice walk that outruns the cap
/// withholds its ioctl (uniqueness unprovable within
/// budget), so total join work stays linear in the ioctl
/// count no matter how the windows overlap. Well-formed
/// captures never approach it: sequential allocs slice one
/// row per ioctl per leg.
const JOIN_SLICE_WORK_CAP: usize = 128;

/// Entry-sorted successful ioctl windows with the two largest exit times
/// seen at each position. The second-largest exit distinguishes one
/// containing window from several without scanning a heavily reused fd.
struct IoctlWindows(Vec<(u64, [u64; 2])>);

impl IoctlWindows {
    fn new(mut windows: Vec<(u64, [u64; 2])>) -> Self {
        windows.sort_unstable_by_key(|row| row.0);
        let mut largest = [0; 2];
        for (_, ends) in &mut windows {
            let end = ends[0];
            if end >= largest[0] {
                largest = [end, largest[0]];
            } else if end > largest[1] {
                largest[1] = end;
            }
            *ends = largest;
        }
        Self(windows)
    }

    /// Number of windows strictly containing both bounds, capped at two.
    fn containing(&self, first_entry: u64, last_stamp: u64) -> usize {
        let end = self.0.partition_point(|row| row.0 < first_entry);
        end.checked_sub(1).map_or(0, |i| {
            self.0[i]
                .1
                .iter()
                .filter(|&&exit| exit > last_stamp)
                .count()
        })
    }
}

/// Resolve one window of buffer and edge events plus snapshot
/// scans into lines plus their persisted objects and facts.
///
/// Join rules: object events join their line by `ino` with the
/// wire `(token, generation)` verified exact (a mismatch is an
/// unknown sample, never a merge); edge events join by the
/// carried edge token; the C3 triple joins ioctl+fd by `fd`
/// and fd+export by `ino` within the window with uniqueness
/// (the task id never crosses the ring, so simultaneity plus
/// uniqueness carries the join). Transport loss voids every
/// positive window-wide; edge exhaustion downgrades clear-bit
/// attaches; truncated or parse-failed scans stay UNKNOWN and
/// never agree or disagree; a live line missing from every
/// complete scan covering its exact lineage disagrees
/// without ever auto-releasing.
pub fn resolve_buffers(input: &BuffersInput) -> ResolvedBuffers {
    let loss = input.transport_loss;
    let mut dropped = 0u64;
    // Windowed events in ordinal order (stable on ties).
    let mut buffers: Vec<&BufferObservation> = input.buffers.iter().collect();
    buffers.sort_by_key(|obs| obs.ordinal);
    let mut edges: Vec<&EdgeObservation> = input.edges.iter().collect();
    edges.sort_by_key(|obs| obs.ordinal);
    // Index in-window exports, ioctls, and fd-installs for
    // the C3 triple join.
    let mut exports: Vec<&BufferObservation> = Vec::new();
    let mut ioctls: Vec<&BufferObservation> = Vec::new();
    let mut fds: Vec<&BufferObservation> = Vec::new();
    for obs in &buffers {
        if !in_window(
            obs.entry_ns,
            obs.exit_ns,
            input.window_start_ns,
            input.window_end_ns,
        ) {
            continue;
        }
        match obs.kind {
            MV_BF_EXPORT if obs.token != 0 => {
                exports.push(*obs);
            }
            MV_BF_IOCTL_ALLOC if obs.result == 0 => {
                ioctls.push(*obs);
            }
            MV_BF_FD_INSTALL => {
                fds.push(*obs);
            }
            _ => {}
        }
    }
    // Triple confirmation: each successful ioctl opens its own
    // (enter, exit) window; the fd-install joins by `fd` and the
    // tag-1 export by `ino`, each landing strictly inside that
    // window, unique on both legs, the export ordered before
    // the fd-install, and both stamped with the exact same
    // object lineage. Per-ioctl windows (not capture-wide
    // uniqueness) let sequential allocs reuse an fd: disjoint
    // windows never collide. The task id never crosses the
    // ring, so a competing ioctl can rule out a confirmation
    // even if its own forward candidates are ambiguous.
    let mut confirmed_exports: HashSet<u64> = HashSet::new();
    let mut confirmed_fds: HashSet<u64> = HashSet::new();
    let mut identity_failures = 0u64;
    let mut candidate_probes = 0u64;
    let retained_ioctls = ioctls.len() as u64;
    let mut allocation_join_counts = AllocationJoinCounts::default();
    if loss {
        allocation_join_counts.0[JoinReason::TransportUnproved as usize] = retained_ioctls;
    } else {
        // Candidate indexes bound the join: each ioctl probes
        // only same-fd installs and same-lineage exports
        // (ino plus the exact wire token and generation)
        // instead of re-scanning the retained event lists
        // per ioctl. Each bucket additionally time-orders
        // on entry, so an ioctl slices out its own window
        // instead of scanning the bucket: same-fd reuse
        // across sequential allocs probes one install per
        // ioctl, never the whole reuse history per ioctl.
        // A per-ioctl per-leg work cap bounds even the
        // pathological slice: a walk that outruns the cap
        // withholds its ioctl (uniqueness unprovable
        // within budget), so overlap can never rebuild
        // the cross-product the index removes.
        let mut fds_by_fd: HashMap<u32, Vec<&BufferObservation>> = HashMap::new();
        for fd in &fds {
            fds_by_fd.entry(fd.aux_fd).or_default().push(fd);
        }
        for bucket in fds_by_fd.values_mut() {
            bucket.sort_by_key(|fd| fd.entry_ns);
        }
        let mut exports_by_lineage: HashMap<(u64, u64, u64), Vec<&BufferObservation>> =
            HashMap::new();
        for ex in &exports {
            exports_by_lineage
                .entry((ex.ino, ex.token, ex.generation))
                .or_default()
                .push(ex);
        }
        for bucket in exports_by_lineage.values_mut() {
            bucket.sort_by_key(|ex| ex.entry_ns);
        }
        // First pass: each ioctl's unique in-window pair.
        let mut claims = Vec::new();
        for ioctl in &ioctls {
            let candidates = fds_by_fd
                .get(&ioctl.aux_fd)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            // The entry window slices the time-ordered
            // bucket; only the slice is examined. On
            // well-formed rows (entry at most exit) the
            // entry upper bound is implied by the exit
            // bound below, so the slice keeps exact join
            // semantics. A corrupt ioctl window (entry
            // past exit) slices empty and confirms
            // nothing, as does a corrupt install whose
            // entry lands outside the window; an inverted
            // install with both stamps inside the window
            // still joins on its entry stamp. The slice
            // walk stops once ambiguity is established, and
            // once the work cap is spent: a unique install
            // needs its slice up to the cap (a second match
            // anywhere withholds), the second match itself
            // ends the walk, and a walk that outruns the cap
            // withholds its ioctl (uniqueness unprovable
            // within budget). Ambiguous overlap costs two
            // visits per ioctl; match-poor slices cost at
            // most the cap; short slices match the full scan
            // exactly (one confirms, anything else withholds).
            let start = candidates.partition_point(|fd| fd.entry_ns <= ioctl.entry_ns);
            let end = candidates
                .partition_point(|fd| fd.entry_ns < ioctl.exit_ns)
                .max(start);
            let mut matched: Vec<&&BufferObservation> = Vec::new();
            let mut examined = 0usize;
            for fd in candidates[start..end].iter().take(JOIN_SLICE_WORK_CAP) {
                examined += 1;
                candidate_probes += 1;
                if fd.exit_ns < ioctl.exit_ns {
                    matched.push(fd);
                    if matched.len() == 2 {
                        break;
                    }
                }
            }
            if matched.len() != 1 || examined < end - start {
                let reason = if matched.len() > 1 {
                    JoinReason::CompetingFd
                } else if examined < end - start {
                    JoinReason::WorkLimit
                } else {
                    JoinReason::NoFdCandidate
                };
                allocation_join_counts.increment(reason);
                continue;
            }
            let fd_obs = matched[0];
            let candidates = exports_by_lineage
                .get(&(fd_obs.ino, fd_obs.token, fd_obs.generation))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let start = candidates.partition_point(|ex| ex.entry_ns <= ioctl.entry_ns);
            let end = candidates
                .partition_point(|ex| ex.entry_ns < ioctl.exit_ns)
                .max(start);
            // Same early stop as the install leg (a second
            // matching export proves ambiguity and ends the
            // walk) under the same work cap: a walk that
            // outruns the cap withholds its ioctl.
            let mut matched: Vec<&&BufferObservation> = Vec::new();
            let mut examined = 0usize;
            for ex in candidates[start..end].iter().take(JOIN_SLICE_WORK_CAP) {
                examined += 1;
                candidate_probes += 1;
                if ex.heap_tag == 1
                    && ex.exit_ns < ioctl.exit_ns
                    && ex.exit_ns < fd_obs.entry_ns
                    && ex.token == fd_obs.token
                    && ex.generation == fd_obs.generation
                {
                    matched.push(ex);
                    if matched.len() == 2 {
                        break;
                    }
                }
            }
            if matched.len() != 1 || examined < end - start {
                let reason = if matched.len() > 1 {
                    JoinReason::CompetingExport
                } else if examined < end - start {
                    JoinReason::WorkLimit
                } else {
                    JoinReason::NoExportCandidate
                };
                allocation_join_counts.increment(reason);
                continue;
            }
            claims.push((*matched[0], *fd_obs));
        }
        // Reverse uniqueness includes every eligible ioctl and install,
        // not just the surviving forward singletons. A broad ioctl with
        // several choices can still compete with a narrow singleton.
        if !claims.is_empty() {
            let mut ioctl_rows = HashMap::<u32, Vec<_>>::new();
            for ioctl in ioctls {
                ioctl_rows
                    .entry(ioctl.aux_fd)
                    .or_default()
                    .push((ioctl.entry_ns, [ioctl.exit_ns, 0]));
            }
            let windows: HashMap<_, _> = ioctl_rows
                .into_iter()
                .map(|(fd, rows)| (fd, IoctlWindows::new(rows)))
                .collect();
            let mut installs_by_lineage: HashMap<_, Vec<_>> = HashMap::new();
            for fd in fds {
                installs_by_lineage
                    .entry((fd.ino, fd.token, fd.generation))
                    .or_default()
                    .push(fd);
            }
            for installs in installs_by_lineage.values_mut() {
                installs.sort_unstable_by_key(|fd| fd.entry_ns);
            }
            let mut ambiguous_fds = HashSet::new();
            for (export, fd) in claims {
                let fd_end = fd.entry_ns.max(fd.exit_ns);
                let reverse = windows[&fd.aux_fd].containing(fd.entry_ns, fd_end);
                if reverse != 1 {
                    ambiguous_fds.insert(fd.ordinal);
                    allocation_join_counts.increment(if reverse == 0 {
                        JoinReason::ReverseUnproved
                    } else {
                        JoinReason::CompetingReverse
                    });
                    continue;
                }
                let installs = &installs_by_lineage[&(export.ino, export.token, export.generation)];
                let later =
                    &installs[installs.partition_point(|other| other.entry_ns <= export.exit_ns)..];
                // The selected install is part of this slice. An unchecked
                // alternative can only withhold a claim, never confirm one.
                if later.len() > JOIN_SLICE_WORK_CAP {
                    allocation_join_counts.increment(JoinReason::WorkLimit);
                    continue;
                }
                if later.iter().any(|other| {
                    other.ordinal != fd.ordinal
                        && windows.get(&other.aux_fd).is_some_and(|group| {
                            group.containing(
                                export.entry_ns.min(other.entry_ns),
                                export
                                    .entry_ns
                                    .max(export.exit_ns)
                                    .max(other.entry_ns)
                                    .max(other.exit_ns),
                            ) > 0
                        })
                }) {
                    allocation_join_counts.increment(JoinReason::CompetingReverse);
                    continue;
                }
                allocation_join_counts.increment(JoinReason::Confirmed);
                confirmed_exports.insert(export.ordinal);
                confirmed_fds.insert(fd.ordinal);
            }
            identity_failures = ambiguous_fds.len() as u64;
        }
    }
    debug_assert_eq!(allocation_join_counts.total(), retained_ioctls);
    let mut lines: HashMap<(u64, u64), LineAccum> = HashMap::new();
    let mut lines_by_ino: HashMap<u64, (u64, u64)> = HashMap::new();
    let mut edge_lines: HashMap<u64, EdgeAccum> = HashMap::new();
    let mut facts: Vec<ExposureFact> = Vec::new();
    let mut unlinked: Vec<UnlinkedBufferUse> = Vec::new();
    let mut push_fact = |fact: ExposureFact| facts.push(fact);
    // Merge the two streams in ordinal order for one stable pass.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Stream {
        Buffer(usize),
        Edge(usize),
    }
    let mut order: Vec<(u64, Stream)> = Vec::new();
    for (i, obs) in buffers.iter().enumerate() {
        order.push((obs.ordinal, Stream::Buffer(i)));
    }
    for (i, obs) in edges.iter().enumerate() {
        order.push((obs.ordinal, Stream::Edge(i)));
    }
    order.sort_by_key(|(ordinal, _)| *ordinal);
    for (_, item) in order {
        match item {
            Stream::Buffer(i) => {
                let obs = buffers[i];
                if !in_window(
                    obs.entry_ns,
                    obs.exit_ns,
                    input.window_start_ns,
                    input.window_end_ns,
                ) {
                    dropped += 1;
                    continue;
                }
                classify_buffer(
                    obs,
                    input,
                    loss,
                    &confirmed_exports,
                    &confirmed_fds,
                    &mut lines,
                    &mut lines_by_ino,
                    &mut edge_lines,
                    &mut unlinked,
                    &mut push_fact,
                );
            }
            Stream::Edge(i) => {
                let obs = edges[i];
                if !in_window(
                    obs.entry_ns,
                    obs.exit_ns,
                    input.window_start_ns,
                    input.window_end_ns,
                ) {
                    dropped += 1;
                    continue;
                }
                classify_edge(
                    obs,
                    input,
                    loss,
                    &mut lines,
                    &mut lines_by_ino,
                    &mut edge_lines,
                    &mut unlinked,
                    &mut push_fact,
                );
            }
        }
    }
    classify_scans(input, loss, &mut lines, &mut facts);
    // Persist one object per line plus the ledger detail.
    let mut objects = Vec::new();
    let mut detail: Vec<BufferLine> = Vec::new();
    let mut keys: Vec<(u64, u64)> = lines.keys().copied().collect();
    keys.sort();
    for key in keys {
        let line = &lines[&key];
        let state = if loss {
            "unknown"
        } else if line.released {
            "released"
        } else if line.pre_existing && !line.born {
            "pre-existing"
        } else if line.born {
            "live"
        } else {
            "unknown"
        };
        let lifecycle_status = if loss {
            "unknown"
        } else if line.released {
            "released"
        } else if line.born || line.pre_existing {
            "live"
        } else {
            "unknown"
        };
        objects.push(ExposureObject {
            object_token: token_handle(line.token),
            generation: line.generation,
            object_class: BF_CLASS_BUFFER.to_string(),
            namespace: BF_NAMESPACE.to_string(),
            origin_source: BF_SOURCE.to_string(),
            lifecycle_status: lifecycle_status.to_string(),
            state: state.to_string(),
            state_evidence: vec![format!("bfl-{}-{}", line.token, line.generation)],
            expected_boundary: None,
            uncertainty: crate::model::exposure::Uncertainty {
                alias_unknown: false,
                reuse_unknown: line.pre_existing,
                loss_unknown: loss,
                events_missed: false,
            },
        });
        detail.push(BufferLine {
            token: line.token,
            generation: line.generation,
            ino: line.ino,
            heap_tag: line.heap_tag,
            size_bytes: line.size_bytes,
            state: state.to_string(),
            born: line.born && !loss,
            confirmed: line.confirmed && !loss,
            birth_ordinal: line.birth_ordinal,
        });
    }
    let mut edge_detail: Vec<EdgeLine> = Vec::new();
    let mut ekeys: Vec<u64> = edge_lines.keys().copied().collect();
    ekeys.sort();
    for key in ekeys {
        let edge = &edge_lines[&key];
        let state = if loss {
            "unknown"
        } else if edge.detached {
            "detached"
        } else if edge.mapped {
            "mapped"
        } else {
            "attached"
        };
        edge_detail.push(EdgeLine {
            edge_token: edge.edge_token,
            obj_token: edge.obj_token,
            obj_gen: edge.obj_gen,
            is_dynamic: edge.is_dynamic,
            state: state.to_string(),
            attach_ordinal: edge.attach_ordinal,
        });
    }
    ResolvedBuffers {
        objects,
        facts,
        lines: detail,
        edges: edge_detail,
        unlinked,
        dropped_out_of_window: dropped,
        identity_failures,
        candidate_probes,
        allocation_join_counts,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_buffer(
    obs: &BufferObservation,
    input: &BuffersInput,
    loss: bool,
    confirmed_exports: &HashSet<u64>,
    confirmed_fds: &HashSet<u64>,
    lines: &mut HashMap<(u64, u64), LineAccum>,
    lines_by_ino: &mut HashMap<u64, (u64, u64)>,
    edge_lines: &mut HashMap<u64, EdgeAccum>,
    unlinked: &mut Vec<UnlinkedBufferUse>,
    push_fact: &mut dyn FnMut(ExposureFact),
) {
    let quality = fact_quality(loss, input.close_ok);
    // Line lookup by `ino` with the wire identity verified
    // exact: a mismatch is an unknown sample, never a merge.
    // Every join needs a born line: a tag-0 or pre-existing
    // line never satisfies a join, so its later events fall
    // to the unknown arms (unlinked use, release, fd, put),
    // never positives — except release/put, which resolve
    // terminally on a key-matching pre-existing line (the
    // use minted it, so the `ino` is known).
    let line_key = lines_by_ino.get(&obs.ino).copied();
    let line_matches = match line_key {
        Some(key) => {
            (obs.token == 0 || key == (obs.token, obs.generation))
                && lines.get(&key).is_some_and(|line| line.born)
        }
        None => false,
    };
    let pre_matches = match line_key {
        Some(key) => {
            obs.token != 0
                && key == (obs.token, obs.generation)
                && lines
                    .get(&key)
                    .is_some_and(|line| !line.born && line.pre_existing)
        }
        None => false,
    };
    match obs.kind {
        MV_BF_IOCTL_ALLOC => {
            // No classifier row: the ioctl is the alloc
            // request leg of the C3 triple, never a verdict
            // of its own. Failed ioctls (result -1) prove no
            // object; successful ones join through C3.
        }
        MV_BF_EXPORT => {
            if obs.token == 0 || loss {
                push_fact(buffer_fact(obs, "unknown", None, input.close_ok, &quality));
                if obs.token != 0 {
                    ensure_line(lines, lines_by_ino, obs, false);
                }
                return;
            }
            if obs.heap_tag != 1 {
                // C2: tag-0 export. The line exists (later
                // events join by `ino`) but its origin stays
                // UNKNOWN, never positive.
                ensure_line(lines, lines_by_ino, obs, false);
                push_fact(buffer_fact(
                    obs,
                    "unknown-origin",
                    Some((obs.token, obs.generation)),
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            match line_key {
                Some(key) if key == (obs.token, obs.generation) => {
                    // C23 needs a live (born) row: the birth
                    // completes a pre-existing
                    // (use-before-export) line instead, which
                    // the probe minted under this same key.
                    let born = lines.get(&key).is_some_and(|line| line.born);
                    if born {
                        push_fact(buffer_fact(
                            obs,
                            "live-observation",
                            Some(key),
                            input.close_ok,
                            &quality,
                        ));
                    } else {
                        let confirmed = confirmed_exports.contains(&obs.ordinal);
                        let line = ensure_line(lines, lines_by_ino, obs, true);
                        line.born = true;
                        line.confirmed = confirmed;
                        push_fact(buffer_fact(
                            obs,
                            "born",
                            Some(key),
                            input.close_ok,
                            &quality,
                        ));
                    }
                }
                _ => {
                    // Placeholder reconciliation: attaches
                    // before the export left provisional
                    // placeholders keyed by edge tokens under
                    // this `ino` (the probe's own mint never
                    // crosses on kind-8 rows, so each attach
                    // minted or reused one); the birth export
                    // carries the real object lineage, so each
                    // same-generation placeholder retires (no
                    // phantom lines) and its live bound edges
                    // rebind to the real lineage. Anything a
                    // use proved stays: only provisional lines
                    // retire, and anything terminal stays put —
                    // released lines keep their verdicts and
                    // detached edges keep their bindings (a
                    // victim still carrying a detached edge is
                    // kept with it, never dangling).
                    let new_key = (obs.token, obs.generation);
                    let victims: Vec<(u64, u64)> = lines
                        .iter()
                        .filter(|(key, line)| {
                            **key != new_key
                                && line.ino == obs.ino
                                && !line.born
                                && line.pre_existing
                                && line.provisional
                                && !line.released
                                && line.generation == obs.generation
                                && !edge_lines.values().any(|edge| {
                                    edge.provisional
                                        && edge.detached
                                        && edge.obj_token == key.0
                                        && edge.obj_gen == key.1
                                })
                        })
                        .map(|(key, _)| *key)
                        .collect();
                    for victim in victims {
                        lines.remove(&victim);
                        for edge in edge_lines.values_mut() {
                            if edge.provisional
                                && !edge.detached
                                && edge.obj_token == victim.0
                                && edge.obj_gen == victim.1
                            {
                                edge.obj_token = obs.token;
                                edge.obj_gen = obs.generation;
                                edge.provisional = false;
                            }
                        }
                    }
                    // C1: birth. Same-token gen+1 and fresh
                    // tokens both land here; the probe mints
                    // per the frozen reuse rules.
                    let confirmed = confirmed_exports.contains(&obs.ordinal);
                    let line = ensure_line(lines, lines_by_ino, obs, true);
                    line.confirmed = confirmed;
                    push_fact(buffer_fact(
                        obs,
                        "born",
                        Some((obs.token, obs.generation)),
                        input.close_ok,
                        &quality,
                    ));
                }
            }
        }
        MV_BF_FD_INSTALL => {
            if loss || !confirmed_fds.contains(&obs.ordinal) {
                // C4: unjoined fd-install. The counted
                // unlinked sample never merges.
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: String::new(),
                    ordinal: obs.ordinal,
                });
                push_fact(buffer_fact(
                    obs,
                    "unknown-unjoined-fd",
                    None,
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // C3: the triple joined. Heap path proven.
            push_fact(buffer_fact(
                obs,
                "alloc-confirmed",
                Some((obs.token, obs.generation)),
                input.close_ok,
                &quality,
            ));
        }
        MV_BF_MMAP => {
            if obs.token == 0 || !line_matches || loss {
                if obs.pre_existing && obs.token != 0 {
                    // C7: use-before-export. The probe minted
                    // the pre-existing line (bit0); userside
                    // keeps it with unknown size.
                    ensure_line(lines, lines_by_ino, obs, false);
                    push_fact(buffer_fact(
                        obs,
                        "use-unknown",
                        Some((obs.token, obs.generation)),
                        input.close_ok,
                        &quality,
                    ));
                    return;
                }
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: String::new(),
                    ordinal: obs.ordinal,
                });
                push_fact(buffer_fact(
                    obs,
                    "unknown-unlinked-use",
                    None,
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // C5/C6: the result bit is the verdict (mmap≠success).
            let verdict = if obs.result == 0 {
                "use-observed"
            } else {
                "use-failed"
            };
            push_fact(buffer_fact(
                obs,
                verdict,
                Some((obs.token, obs.generation)),
                input.close_ok,
                &quality,
            ));
        }
        MV_BF_RELEASE => {
            if obs.token == 0 || loss || (!line_matches && !pre_matches) {
                // Release on unknown `ino`: the release names
                // no proved line, so it stays an unlinked
                // sample — never a line, never a zero.
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: String::new(),
                    ordinal: obs.ordinal,
                });
                push_fact(buffer_fact(
                    obs,
                    "unknown-unlinked-release",
                    None,
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // C8: release is the kernel's own last-ref
            // verdict, including on a key-matching
            // pre-existing line (the use minted it, so the
            // `ino` is known). Open edges do not block it;
            // the line goes terminal and stays kept.
            if let Some(line) = lines.get_mut(&(obs.token, obs.generation)) {
                line.released = true;
                line.released_ns = obs.exit_ns;
            }
            push_fact(buffer_fact(
                obs,
                "released",
                Some((obs.token, obs.generation)),
                input.close_ok,
                &quality,
            ));
        }
        MV_BF_GET => {
            if obs.token == 0 || !line_matches || loss {
                if obs.pre_existing && obs.token != 0 {
                    // C11: get mirrors C7.
                    ensure_line(lines, lines_by_ino, obs, false);
                    push_fact(buffer_fact(
                        obs,
                        "use-unknown",
                        Some((obs.token, obs.generation)),
                        input.close_ok,
                        &quality,
                    ));
                    return;
                }
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: String::new(),
                    ordinal: obs.ordinal,
                });
                push_fact(buffer_fact(
                    obs,
                    "unknown-unlinked-use",
                    None,
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // The linked kernel get hook is direct observation;
            // it does not identify a holder or measure a refcount.
            push_fact(buffer_fact(
                obs,
                BF_REF_GET,
                Some((obs.token, obs.generation)),
                input.close_ok,
                &quality,
            ));
        }
        MV_BF_PUT => {
            if obs.token == 0 || loss || (!line_matches && !pre_matches) {
                // C12: put on unknown `ino`. Unlinked.
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: String::new(),
                    ordinal: obs.ordinal,
                });
                push_fact(buffer_fact(
                    obs,
                    "unknown-unlinked-put",
                    None,
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // A linked put hook includes key-matching pre-existing
            // lines; it can also come from the inventory iterator.
            // Unlike the release tracepoint, it does not close a line.
            push_fact(buffer_fact(
                obs,
                BF_REF_PUT,
                Some((obs.token, obs.generation)),
                input.close_ok,
                &quality,
            ));
        }
        _ => {}
    }
}

/// Ensure the object line for one minted observation: insert
/// when absent (birth flag marks C1), refresh the `ino` index
/// to the newest lineage.
fn ensure_line<'a>(
    lines: &'a mut HashMap<(u64, u64), LineAccum>,
    lines_by_ino: &mut HashMap<u64, (u64, u64)>,
    obs: &BufferObservation,
    born: bool,
) -> &'a mut LineAccum {
    let key = (obs.token, obs.generation);
    lines_by_ino.insert(obs.ino, key);
    lines.entry(key).or_insert_with(|| LineAccum {
        token: obs.token,
        generation: obs.generation,
        ino: obs.ino,
        heap_tag: obs.heap_tag,
        size_bytes: None,
        born,
        confirmed: false,
        released: false,
        released_ns: 0,
        pre_existing: obs.pre_existing,
        birth_ordinal: obs.ordinal,
        // Use- and export-minted lines are proved by the
        // observation itself; only attach-minted
        // placeholders resolve provisionally.
        provisional: false,
        // First observation exit: scan verdicts window on
        // it (a scan that ended before this tick never
        // observed the lineage).
        birth_exit_ns: obs.exit_ns,
    })
}

#[allow(clippy::too_many_arguments)]
fn classify_edge(
    obs: &EdgeObservation,
    input: &BuffersInput,
    loss: bool,
    lines: &mut HashMap<(u64, u64), LineAccum>,
    lines_by_ino: &mut HashMap<u64, (u64, u64)>,
    edge_lines: &mut HashMap<u64, EdgeAccum>,
    unlinked: &mut Vec<UnlinkedBufferUse>,
    push_fact: &mut dyn FnMut(ExposureFact),
) {
    let quality = fact_quality(loss, input.close_ok);
    match obs.kind {
        MV_BF_ATTACH => {
            if loss || obs.edge_token == 0 {
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: String::new(),
                    ordinal: obs.ordinal,
                });
                push_fact(edge_fact(obs, "unknown", input.close_ok, &quality));
                return;
            }
            // Attach on an `ino` with no proved line mints
            // the pre-existing placeholder (bit0) and still
            // attaches. The object joins by `ino`: the
            // kind-8 wire row carries the edge token in its
            // token field, so `(token, generation)` never
            // names the object line — but the row's
            // generation still gates which line it may bind.
            let line_key = lines_by_ino.get(&obs.ino).copied();
            // Proved binding: the `ino` line binds only when
            // it carries this same generation and is still
            // live — a born line, or a pre-existing line an
            // observed use minted (never a placeholder) that
            // no release has closed. A stale generation or a
            // terminal line never binds: the attach mints or
            // reuses a provisional placeholder instead, so a
            // recycled `ino` cannot inherit the old lineage
            // and a dead line cannot gain a new edge.
            let proved_key = match line_key {
                Some(key) if key.1 == obs.generation => lines
                    .get(&key)
                    .filter(|line| {
                        !line.released && (line.born || (!line.provisional && line.pre_existing))
                    })
                    .map(|_| key),
                _ => None,
            };
            // An unresolved placeholder for this (`ino`,
            // generation) is reused, never forked: later
            // attaches of the same generation bind the same
            // provisional key until the birth export
            // reconciles it. A new generation mints its own
            // placeholder beside it — generations never share
            // a provisional key.
            let reuse_key = lines.iter().find_map(|(key, line)| {
                (line.provisional
                    && !line.released
                    && line.ino == obs.ino
                    && line.generation == obs.generation)
                    .then_some(*key)
            });
            if proved_key.is_none() && reuse_key.is_none() {
                // The placeholder reuses the edge token as
                // its key: unique across both ledgers via the
                // shared counter, since the probe's own
                // pre-existing mint never crosses the ring on
                // kind-8 rows. The birth export reconciles it
                // to the real lineage (no phantom second
                // line); until then bound edges carry the
                // placeholder key provisionally.
                let key = (obs.token, obs.generation);
                // The fresh placeholder claims the `ino` slot
                // only when nothing holds it: a proved line
                // (even terminal, even another generation)
                // keeps its slot so later joins still find it.
                lines_by_ino.entry(obs.ino).or_insert(key);
                lines.entry(key).or_insert_with(|| LineAccum {
                    token: obs.token,
                    generation: obs.generation,
                    ino: obs.ino,
                    heap_tag: obs.heap_tag,
                    size_bytes: None,
                    born: false,
                    confirmed: false,
                    released: false,
                    released_ns: 0,
                    pre_existing: true,
                    birth_ordinal: obs.ordinal,
                    provisional: true,
                    birth_exit_ns: obs.exit_ns,
                });
            }
            // The edge binds the validated key: the proved
            // live line (the real object lineage), else the
            // reused placeholder, else the fresh placeholder
            // above. The verdict reads the binding itself:
            // only a proved born line attaches plainly.
            let (obj_token, obj_gen, edge_provisional, bound_born) = match (proved_key, reuse_key) {
                (Some(key), _) => (
                    key.0,
                    key.1,
                    false,
                    lines.get(&key).is_some_and(|line| line.born),
                ),
                (None, Some(key)) => (key.0, key.1, true, false),
                (None, None) => (obs.token, obs.generation, true, false),
            };
            // The window-level exhaustion rule: a clear dynamic
            // bit under pending-table exhaustion may mean a
            // dropped enrichment rather than a static attach,
            // so clear-bit rows resolve UNKNOWN, never static.
            // A set bit proves consumption and still attaches.
            // The downgrade voids only the dynamic verdict:
            // the edge attached (attach fexit success), so
            // the line inserts and later map/detach resolve
            // on it instead of falsely resolving C18/C22.
            if !obs.dynamic && input.edge_exhaustion {
                edge_lines.insert(
                    obs.edge_token,
                    EdgeAccum {
                        edge_token: obs.edge_token,
                        obj_token,
                        obj_gen,
                        is_dynamic: false,
                        mapped: false,
                        detached: false,
                        attach_ordinal: obs.ordinal,
                        provisional: edge_provisional,
                    },
                );
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: "edge_exhaustion_window".to_string(),
                    ordinal: obs.ordinal,
                });
                push_fact(edge_fact(
                    obs,
                    "unknown-edge-exhaustion",
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            edge_lines.insert(
                obs.edge_token,
                EdgeAccum {
                    edge_token: obs.edge_token,
                    obj_token,
                    obj_gen,
                    is_dynamic: obs.dynamic,
                    mapped: false,
                    detached: false,
                    attach_ordinal: obs.ordinal,
                    provisional: edge_provisional,
                },
            );
            // Attach claims no transfer and no ownership: the
            // verdict names the origin knowledge (born lines
            // attach plainly, unborn lines attach as
            // pre-existing) while the binding above carries
            // the proved key.
            let verdict = if obs.dynamic {
                "edge-attached-dynamic"
            } else if bound_born {
                "edge-attached"
            } else {
                "edge-attached-pre-existing"
            };
            push_fact(edge_fact(obs, verdict, input.close_ok, &quality));
        }
        MV_BF_DETACH => {
            let live = matches!(
                edge_lines.get(&obs.edge_token),
                Some(edge) if obs.edge_token != 0 && !edge.detached
            );
            if !live || loss {
                // C22: detach on a closed or unknown edge.
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: "edge_without_edge".to_string(),
                    ordinal: obs.ordinal,
                });
                push_fact(edge_fact(
                    obs,
                    "unknown-edge-without-edge",
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // C21: detach closes the edge terminal (kept).
            if let Some(edge) = edge_lines.get_mut(&obs.edge_token) {
                edge.detached = true;
            }
            push_fact(edge_fact(obs, "edge-detached", input.close_ok, &quality));
        }
        MV_BF_MAP => {
            let live = matches!(
                edge_lines.get(&obs.edge_token),
                Some(edge) if obs.edge_token != 0 && !edge.detached
            );
            if !live || loss {
                // C18: map with no edge.
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: "edge_without_edge".to_string(),
                    ordinal: obs.ordinal,
                });
                push_fact(edge_fact(
                    obs,
                    "unknown-edge-without-edge",
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // C16/C17: the result bit is the verdict
            // (map≠success); a failed map leaves the edge
            // unchanged.
            if obs.result == 0 {
                if let Some(edge) = edge_lines.get_mut(&obs.edge_token) {
                    edge.mapped = true;
                }
                push_fact(edge_fact(obs, "edge-mapped", input.close_ok, &quality));
            } else {
                push_fact(edge_fact(obs, "edge-map-failed", input.close_ok, &quality));
            }
        }
        MV_BF_UNMAP => {
            let mapped = matches!(
                edge_lines.get(&obs.edge_token),
                Some(edge) if obs.edge_token != 0 && edge.mapped && !edge.detached
            );
            if !mapped || loss {
                // C20: unmap with no (mapped) edge.
                unlinked.push(UnlinkedBufferUse {
                    kind: obs.kind,
                    ino: obs.ino,
                    provenance: "edge_without_edge".to_string(),
                    ordinal: obs.ordinal,
                });
                push_fact(edge_fact(
                    obs,
                    "unknown-edge-without-edge",
                    input.close_ok,
                    &quality,
                ));
                return;
            }
            // C19: unmap returns the edge live (attached).
            if let Some(edge) = edge_lines.get_mut(&obs.edge_token) {
                edge.mapped = false;
            }
            push_fact(edge_fact(obs, "edge-unmapped", input.close_ok, &quality));
        }
        _ => {}
    }
}

/// One buffer-transition fact: `offset` carries the dmabuf
/// `ino` identity and `direction` carries the classifier
/// verdict; sizes ride scan facts only (the wire has no
/// size field).
fn buffer_fact(
    obs: &BufferObservation,
    verdict: &str,
    identity: Option<(u64, u64)>,
    _close_ok: bool,
    quality: &Quality,
) -> ExposureFact {
    ExposureFact {
        evidence_id: format!("bfb-{}-{}-{}", obs.kind, obs.ino, obs.ordinal),
        source_id: BF_SOURCE.to_string(),
        epoch: obs.epoch,
        operation_id: format!("op-bf-{}", obs.ordinal),
        parent_operation_id: absent_token(),
        kind: BF_FACT_BUFFER_TRANSITION.to_string(),
        direction: verdict.to_string(),
        object_token: match identity {
            Some((token, _)) => present_token(token_handle(token)),
            None => absent_token(),
        },
        generation: identity.map(|(_, generation)| generation).unwrap_or(0),
        offset: obs.ino,
        length_bytes: Some(0),
        length_bytes_reason: String::new(),
        native_result: Some(i64::from(obs.result)),
        native_result_reason: String::new(),
        caller_class: BF_CALLER_UNOBSERVED.to_string(),
        peer_class: "none-observed".to_string(),
        clock_domain: "guest_monotonic_active".to_string(),
        observed_start: obs.entry_ns,
        observed_end: obs.exit_ns,
        observed_uncertainty: obs.exit_ns.saturating_sub(obs.entry_ns),
        semantics: "result".to_string(),
        quality: quality.clone(),
    }
}

/// One buffer-edge-transition fact: `offset` carries the
/// dmabuf `ino` identity, `object_token` carries the edge
/// token, and `direction` carries the classifier verdict.
fn edge_fact(
    obs: &EdgeObservation,
    verdict: &str,
    _close_ok: bool,
    quality: &Quality,
) -> ExposureFact {
    ExposureFact {
        evidence_id: format!("bfe-{}-{}-{}", obs.kind, obs.ino, obs.ordinal),
        source_id: BF_SOURCE.to_string(),
        epoch: obs.epoch,
        operation_id: format!("op-bfe-{}", obs.ordinal),
        parent_operation_id: absent_token(),
        kind: BF_FACT_EDGE_TRANSITION.to_string(),
        direction: verdict.to_string(),
        object_token: if obs.edge_token == 0 {
            absent_token()
        } else {
            present_token(format!("edge-{}", obs.edge_token))
        },
        generation: obs.generation,
        offset: obs.ino,
        length_bytes: Some(0),
        length_bytes_reason: String::new(),
        native_result: Some(i64::from(obs.result)),
        native_result_reason: String::new(),
        caller_class: BF_CALLER_UNOBSERVED.to_string(),
        peer_class: "none-observed".to_string(),
        clock_domain: "guest_monotonic_active".to_string(),
        observed_start: obs.entry_ns,
        observed_end: obs.exit_ns,
        observed_uncertainty: obs.exit_ns.saturating_sub(obs.entry_ns),
        semantics: "result".to_string(),
        quality: quality.clone(),
    }
}

/// One buffer-scan-agreement fact: `offset` carries the
/// `ino`, `length_bytes` carries the live scan size, and
/// `direction` carries the scan verdict. The observed
/// interval is the scan's own walk when the caller passes
/// one scan's stamps, or the capture window for verdicts
/// spanning scans.
#[allow(clippy::too_many_arguments)]
fn scan_fact(
    verdict: &str,
    ino: u64,
    size: u64,
    identity: Option<(u64, u64)>,
    epoch: u64,
    ordinal: u64,
    interval_start_ns: u64,
    interval_end_ns: u64,
    quality: &Quality,
) -> ExposureFact {
    ExposureFact {
        evidence_id: format!("bfs-{verdict}-{ino}-{ordinal}"),
        source_id: BF_SOURCE.to_string(),
        epoch,
        operation_id: format!("op-bfs-{ordinal}"),
        parent_operation_id: absent_token(),
        kind: BF_FACT_SCAN_AGREEMENT.to_string(),
        direction: verdict.to_string(),
        object_token: match identity {
            Some((token, _)) => present_token(token_handle(token)),
            None => absent_token(),
        },
        generation: identity.map(|(_, generation)| generation).unwrap_or(0),
        offset: ino,
        length_bytes: Some(size),
        length_bytes_reason: String::new(),
        native_result: Some(0),
        native_result_reason: String::new(),
        caller_class: BF_CALLER_UNOBSERVED.to_string(),
        peer_class: "none-observed".to_string(),
        clock_domain: "guest_monotonic_active".to_string(),
        observed_start: interval_start_ns,
        observed_end: interval_end_ns.saturating_sub(1).max(interval_start_ns),
        observed_uncertainty: interval_end_ns.saturating_sub(interval_start_ns),
        semantics: "inventory".to_string(),
        quality: quality.clone(),
    }
}

/// A scan wholly inside the event window may carry
/// verdicts: started at or after coverage began and
/// completed before it ended. A scan that started before
/// coverage never observed the covered interval, and the
/// post-detach scan completes past the window end — both
/// stay outside verdicts. An unstamped scan (fixtures
/// only) keeps legacy eligibility.
fn scan_orders_in_window(scan: &ScanInput, window_start_ns: u64, window_end_ns: u64) -> bool {
    (scan.completed_ns == 0 || scan.completed_ns < window_end_ns)
        && (scan.started_ns == 0 || scan.started_ns >= window_start_ns)
}

/// A scan whose completion orders after the lineage's first
/// observation may agree with it; a scan that ended before
/// the lineage was ever observed never saw it. An
/// unstamped scan (fixtures only) keeps legacy eligibility.
fn scan_orders_after_birth(scan: &ScanInput, birth_exit_ns: u64) -> bool {
    scan.completed_ns == 0 || scan.completed_ns > birth_exit_ns
}

/// A scan covering the lineage's live interval for absence
/// verdicts: complete, parse-clean, completed inside the
/// window after the first observation, and started no
/// earlier than it. Unknown stamps (fixtures only) keep
/// legacy coverage.
fn scan_covers_lineage(
    scan: &ScanInput,
    birth_exit_ns: u64,
    window_start_ns: u64,
    window_end_ns: u64,
) -> bool {
    scan.complete
        && scan.dropped_lines == 0
        && scan_orders_in_window(scan, window_start_ns, window_end_ns)
        && scan_orders_after_birth(scan, birth_exit_ns)
        && (scan.started_ns == 0 || scan.started_ns >= birth_exit_ns)
}

/// Observed interval for one scan's facts: the scan's own
/// stamps when known, else the capture window (legacy
/// unstamped scans). A stamped scan's rows are evidence
/// about that scan's walk — never about the whole capture
/// — so post-detach inventory stamps outside the event
/// window exactly where the walk ran.
fn scan_fact_interval(scan: &ScanInput, window_start_ns: u64, window_end_ns: u64) -> (u64, u64) {
    if scan.completed_ns == 0 {
        (window_start_ns, window_end_ns)
    } else {
        (scan.started_ns, scan.completed_ns)
    }
}

fn classify_scans(
    input: &BuffersInput,
    loss: bool,
    lines: &mut HashMap<(u64, u64), LineAccum>,
    facts: &mut Vec<ExposureFact>,
) {
    let quality = fact_quality(loss || input.scan_failed, input.close_ok);
    // Only complete, parse-clean scans participate: truncated
    // (C28) and parse-failed (C29) scans resolve whole-scan
    // UNKNOWN and never agree or disagree.
    let mut usable: Vec<&ScanInput> = Vec::new();
    for (index, scan) in input.scans.iter().enumerate() {
        if !scan.complete {
            let (start, end) = scan_fact_interval(scan, input.window_start_ns, input.window_end_ns);
            facts.push(scan_fact(
                "scan-truncated-unknown",
                0,
                0,
                None,
                0,
                index as u64,
                start,
                end,
                &quality,
            ));
            continue;
        }
        if scan.dropped_lines != 0 {
            let (start, end) = scan_fact_interval(scan, input.window_start_ns, input.window_end_ns);
            facts.push(scan_fact(
                "scan-parse-failed-unknown",
                0,
                0,
                None,
                0,
                index as u64,
                start,
                end,
                &quality,
            ));
            continue;
        }
        usable.push(scan);
    }
    // Scan rows persist with their own scan's stamps:
    // per-line agreement below. Stamped rows (the iterator
    // joined the buffer row) key the line directly by
    // (`token`, `generation`); only token-0 rows (birth
    // never observed) fall back to the `ino` scan, so two
    // generations sharing an `ino` never agree with the
    // wrong lineage. Unknown-typed rows (scan-only,
    // mismatch) persist from every usable scan; agreement
    // below additionally windows each scan on its stamps.
    for (index, scan) in usable.iter().enumerate() {
        let (interval_start, interval_end) =
            scan_fact_interval(scan, input.window_start_ns, input.window_end_ns);
        for row in &scan.rows {
            let mut keyed_mismatch = false;
            let line_key = if row.token != 0 {
                let key = (row.token, row.generation);
                if lines.contains_key(&key) {
                    Some(key)
                } else {
                    // The stamped lineage names no line: when
                    // the `ino` is known elsewhere the identity
                    // disagrees, else the row is scan-only.
                    keyed_mismatch = lines.values().any(|line| line.ino == row.ino);
                    None
                }
            } else {
                lines
                    .iter()
                    .find(|(_, line)| line.ino == row.ino)
                    .map(|(key, _)| *key)
            };
            match line_key {
                None => {
                    let verdict = if keyed_mismatch {
                        "unknown-scan-mismatch"
                    } else {
                        // C25: scan-only `ino`. Typed unknown,
                        // never merged.
                        "scan-only"
                    };
                    facts.push(scan_fact(
                        verdict,
                        row.ino,
                        row.size,
                        None,
                        0,
                        (index * 1_000_000 + facts.len()) as u64,
                        interval_start,
                        interval_end,
                        &quality,
                    ));
                }
                Some(key) => {
                    let (
                        token,
                        generation,
                        ino,
                        heap_tag,
                        size_bytes,
                        released,
                        released_ns,
                        birth_exit_ns,
                    ) = {
                        let line = &lines[&key];
                        (
                            line.token,
                            line.generation,
                            line.ino,
                            line.heap_tag,
                            line.size_bytes,
                            line.released,
                            line.released_ns,
                            line.birth_exit_ns,
                        )
                    };
                    let agrees = token == row.token
                        && generation == row.generation
                        && ino == row.ino
                        && heap_tag == row.tag;
                    // Size consistency across scans: dmabuf
                    // sizes are immutable, so a second size
                    // for the same lineage must match.
                    let size_ok = match size_bytes {
                        Some(size) => size == row.size,
                        None => true,
                    };
                    if !agrees || !size_ok {
                        facts.push(scan_fact(
                            "unknown-scan-mismatch",
                            row.ino,
                            row.size,
                            None,
                            0,
                            (index * 1_000_000 + facts.len()) as u64,
                            interval_start,
                            interval_end,
                            &quality,
                        ));
                        continue;
                    }
                    // Transport loss voids scan positives
                    // window-wide like event positives:
                    // agreements stay silent and sizes stay
                    // unmerged (unknown-typed rows above still
                    // persist with degraded quality).
                    if loss {
                        continue;
                    }
                    // Agreement needs a live (born) line:
                    // a tag-0 or pre-existing line is unknown
                    // origin, so an agreeing row stays silent
                    // instead of merging an authoritative size
                    // into an unknown.
                    let born = lines.get(&key).is_some_and(|line| line.born);
                    if !born {
                        continue;
                    }
                    // Agreement needs the scan windowed on the
                    // lineage: a scan that ended before the
                    // first observation never saw it, a scan
                    // started before coverage began never saw
                    // the covered interval, and a scan
                    // completed past the window end (the
                    // post-detach snapshot) verdicts nothing.
                    // Any way the row stays silent — never
                    // agreeing, never merging a size.
                    if !scan_orders_in_window(scan, input.window_start_ns, input.window_end_ns)
                        || !scan_orders_after_birth(scan, birth_exit_ns)
                    {
                        continue;
                    }
                    if let Some(line) = lines.get_mut(&key) {
                        line.size_bytes = Some(row.size);
                    }
                    // Liveness is scan-time, not final: a scan
                    // that completed before the release
                    // observed a live line (C24) even when the
                    // line is terminal at resolve. Unknown
                    // stamps fall back to terminal (the release
                    // itself is proved; liveness is not).
                    let live_at_scan = !released
                        || (scan.completed_ns != 0
                            && released_ns != 0
                            && scan.completed_ns < released_ns);
                    if released && !live_at_scan {
                        // C27: identity agrees on a terminal
                        // line. No state change, never re-lives.
                        facts.push(scan_fact(
                            "scan-agree-terminal",
                            row.ino,
                            row.size,
                            Some(key),
                            0,
                            (index * 1_000_000 + facts.len()) as u64,
                            interval_start,
                            interval_end,
                            &quality,
                        ));
                    } else {
                        // C24: scan agrees (identity plus tag;
                        // the scan size becomes authoritative
                        // because the wire carries no size).
                        facts.push(scan_fact(
                            "scan-agree",
                            row.ino,
                            row.size,
                            Some(key),
                            0,
                            (index * 1_000_000 + facts.len()) as u64,
                            interval_start,
                            interval_end,
                            &quality,
                        ));
                    }
                }
            }
        }
    }
    // Absence disagrees per exact lineage (never
    // auto-releases): a live line missing from every
    // complete scan covering its lineage disagrees.
    // Truncated, failed, out-of-window, and absent scans
    // leave unscanned lines UNKNOWN, never disagreeing;
    // loss voids even the disagreement. Only a row for the
    // exact lineage stills the verdict — a row for an older
    // generation on a recycled `ino` never stills a newer
    // one.
    if loss {
        return;
    }
    let mut keys: Vec<(u64, u64)> = lines.keys().copied().collect();
    keys.sort();
    for key in keys {
        let line = &lines[&key];
        if !line.born || line.released {
            continue;
        }
        let covering: Vec<&&ScanInput> = usable
            .iter()
            .filter(|scan| {
                scan_covers_lineage(
                    scan,
                    line.birth_exit_ns,
                    input.window_start_ns,
                    input.window_end_ns,
                )
            })
            .collect();
        if covering.is_empty() {
            continue;
        }
        let seen = covering.iter().any(|scan| {
            scan.rows.iter().any(|row| {
                (row.token != 0 && (row.token, row.generation) == key && row.ino == line.ino)
                    || (row.token == 0 && row.ino == line.ino)
            })
        });
        if seen {
            continue;
        }
        // Absence spans the covering scans, so the
        // disagreement keeps the capture window — only
        // single-scan facts carry one scan's walk.
        facts.push(scan_fact(
            "scan-disagree",
            line.ino,
            0,
            Some(key),
            0,
            facts.len() as u64,
            input.window_start_ns,
            input.window_end_ns,
            &quality,
        ));
    }
}
