// SPDX-License-Identifier: GPL-3.0-or-later
//! DMA ledger: queue lines plus outer-operation facts from
//! normalized completions (no byte parsing, no I/O).
//!
//! Two ledgers reconcile independently over one capture
//! window and never join each other. The queue ledger
//! keeps one line per wire `(token, generation)` in
//! namespace `session_token`: create/use/retire events
//! join their line exactly, use-before-create mints a
//! pre-existing line (the create is never invented), and
//! create-after-retire advances the generation on the
//! same token. The operation ledger pairs outer
//! completions (map/unmap/alloc/free) with bounce
//! attempts through the exact pre-pass join (equal size,
//! overlapping window, bidirectional singleton over the
//! FULL eligible relation, pair-budgeted):
//! attempt-linked completions resolve bounced only
//! with settled coverage over a complete relation
//! (a lost competing completion can leave a survivor
//! falsely unique); unlinked completions resolve
//! direct only with attempt coverage
//! (a settled attempt stream over the window) and no
//! overlapping attempt of any size, else unknown —
//! admitted completions are never dropped. Releases
//! (wire token 0) carry no opaque mapping identity, so
//! they always persist unlinked-unknown and never
//! inherit or consume an observed mapping.
//!
//! Sharing is attributed, never assumed: an operation
//! shares only with operation-specific bounce evidence
//! (its linked attempt), queue observations persist
//! separately as unattributed co-occurrence, and a queue
//! shares via observed descriptors. The persisted facts
//! carry path and outcome; the resolver structs carry
//! the sharing claim for later batches.

use crate::capture::correlation::{CorrelationError, CorrelationRegistry};
use crate::model::exposure::{
    BaselineSample, ChannelQuality, CoverageSource, ExposureFact, ExposureObject, Maybe, Quality,
    Uncertainty, VIRTIO_HOOK_MIX_SCOPE, example_quality,
};
use std::collections::BTreeMap;

/// Queue-create wire kind.
pub const DM_QUEUE_CREATE: u16 = 1;
/// Queue-use wire kind.
pub const DM_QUEUE_USE: u16 = 2;
/// Queue-retire wire kind.
pub const DM_QUEUE_RETIRE: u16 = 3;
/// Operation-map wire kind.
pub const DM_OP_MAP: u16 = 4;
/// Operation-unmap wire kind.
pub const DM_OP_UNMAP: u16 = 5;
/// Operation-alloc wire kind.
pub const DM_OP_ALLOC: u16 = 6;
/// Operation-free wire kind.
pub const DM_OP_FREE: u16 = 7;

/// Queue-use site: add.
pub const DM_USE_ADD: u16 = 1;
/// Queue-use site: get_buf completion.
pub const DM_USE_COMPLETE: u16 = 2;
/// Queue-use site: kick.
pub const DM_USE_KICK: u16 = 3;
/// Queue-use site: notify.
pub const DM_USE_NOTIFY: u16 = 4;

/// Path: attempt-linked.
pub const DM_PATH_BOUNCED: &str = "bounced";
/// Path: admitted without an attempt.
pub const DM_PATH_DIRECT: &str = "direct";
/// Path: unlinked or ambiguous.
pub const DM_PATH_UNKNOWN: &str = "unknown";

/// Outcome: map completed.
pub const DM_OUTCOME_MAPPED: &str = "mapped";
/// Outcome: unmap completed.
pub const DM_OUTCOME_UNMAPPED: &str = "unmapped";
/// Outcome: alloc completed.
pub const DM_OUTCOME_ALLOCATED: &str = "allocated";
/// Outcome: release completed.
pub const DM_OUTCOME_RELEASED: &str = "released";
/// Outcome: outer failed.
pub const DM_OUTCOME_FAILED: &str = "failed";

/// Fact kind: one per queue create/retire transition.
pub const DM_FACT_QUEUE_TRANSITION: &str = "queue-transition";
/// Fact kind: one windowed use aggregate per queue.
pub const DM_FACT_QUEUE_USE_WINDOW: &str = "queue-use-window";
/// Fact kind: one per outer op completion.
pub const DM_FACT_DMA_OPERATION: &str = "dma-operation";

/// Queue state: created, use observed.
pub const DM_STATE_ACTIVE: &str = "active";
/// Queue state: created, no use in window.
pub const DM_STATE_IDLE: &str = "idle";
/// Queue state: del observed.
pub const DM_STATE_RETIRED: &str = "retired";
/// Queue state: use seen, create never seen.
pub const DM_STATE_PRE_EXISTING: &str = "pre-existing";

/// Caller class: queues and outer ops carry no caller.
pub const DM_CALLER_UNOBSERVED: &str = "unobserved";
/// Registry namespace for dma hooks.
pub const DM_NAMESPACE_GPHYS: &str = "gphys";
/// Object namespace for queue lines.
pub const DM_NAMESPACE_SESSION: &str = "session_token";
/// Exposure source for dma facts and objects.
pub const DM_SOURCE: &str = "dma-virtio-paths";

/// The sixteen dma hook names admitted under gphys.
pub const DM_HOOK_NAMES: [&str; 16] = [
    "fentry:vring_create_virtqueue",
    "fexit:vring_create_virtqueue",
    "fentry:vring_del_virtqueue",
    "fentry:virtqueue_add_sgs",
    "fexit:virtqueue_get_buf",
    "fentry:virtqueue_kick",
    "fentry:virtqueue_notify",
    "fentry:dma_map_page_attrs",
    "fexit:dma_map_page_attrs",
    "fentry:dma_unmap_page_attrs",
    "fentry:dma_map_sg_attrs",
    "fexit:dma_map_sg_attrs",
    "fentry:dma_unmap_sg_attrs",
    "fentry:dma_alloc_attrs",
    "fexit:dma_alloc_attrs",
    "fentry:dma_free_attrs",
];

/// Hook names for direct physical-range maps and unmaps.
pub const DM_DIRECT_HOOK_NAMES: [&str; 2] = ["fexit:dma_map_phys", "fentry:dma_unmap_phys"];

/// Most queue lines retained per window: the in-probe
/// table size. Events for further identities stay
/// unlinked unknown samples with alias_unknown instead
/// of minting.
pub const DMA_MAX_LINES: usize = 1024;

/// Admit every dma hook name under gphys: the only
/// registry change dma needs, since linked completions
/// pair through the existing pending store and unlinked
/// completions through the existing wire path.
pub fn admit_dma_hooks(registry: &mut CorrelationRegistry) -> Result<(), CorrelationError> {
    for hook in DM_HOOK_NAMES.into_iter().chain(DM_DIRECT_HOOK_NAMES) {
        registry.admit_hook(hook, DM_NAMESPACE_GPHYS)?;
    }
    Ok(())
}

/// Bytes of one operation, or why they are unknown.
pub type OpSize = Result<u64, &'static str>;
/// The scatter list was longer than the probe reads.
pub const DM_SIZE_TOO_LONG: &str = "scatter-list-too-long";
/// The scatter list ended before the stated number of entries.
pub const DM_SIZE_ENDED: &str = "scatter-list-ended-early";
/// Part of the scatter list could not be read.
pub const DM_SIZE_UNREAD: &str = "scatter-list-unreadable";

/// One normalized outer op completion.
#[derive(Debug, Clone)]
pub struct OpCompletion {
    /// Capture epoch.
    pub epoch: u64,
    /// Op token (0 on unmap/free: paired userside).
    pub token: u64,
    /// Device token (probe-side; never on the wire).
    pub dev_token: u64,
    /// Wire kind: map/unmap/alloc/free.
    pub kind: u16,
    /// Requested size in bytes.
    pub size_bytes: OpSize,
    /// Raw dma_data_direction 0..3.
    pub dir: u16,
    /// Mapped nents for op-map, else 0.
    pub nents: u16,
    /// True for a direct physical-range map or unmap.
    pub direct: bool,
    /// Entry nanoseconds (0 when the entry is unknown).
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

/// One bounce attempt (existing channel evidence).
#[derive(Debug, Clone)]
pub struct BounceAttempt {
    /// Attempt operation id.
    pub operation_id: String,
    /// Requested bytes.
    pub requested_bytes: u64,
    /// Attempt entry nanoseconds.
    pub entry_ns: u64,
    /// Attempt exit nanoseconds.
    pub exit_ns: u64,
}

/// Operation ledger input: one window of completions.
#[derive(Debug, Clone)]
pub struct OpInput {
    /// Normalized completions.
    pub completions: Vec<OpCompletion>,
    /// Bounce attempts for the pre-pass join.
    pub attempts: Vec<BounceAttempt>,
    /// True when the attempt stream settled over this
    /// window (drained and reconciled with zero loss),
    /// so zero attempts means zero bounces. Without
    /// coverage no unlinked completion resolves direct.
    pub attempt_coverage: bool,
    /// Window start, inclusive.
    pub window_start_ns: u64,
    /// Window end, exclusive.
    pub window_end_ns: u64,
    /// Transport loss anywhere upstream.
    pub transport_loss: bool,
    /// True when the dma close settled every leg.
    pub close_ok: bool,
}

/// One resolved outer operation.
#[derive(Debug, Clone)]
pub struct DmaOperation {
    /// Operation handle: the attempt's id when linked, a
    /// minted direct id otherwise.
    pub operation_id: String,
    /// Wire kind: map/unmap/alloc/free.
    pub kind: u16,
    /// Wire token (0 on releases).
    pub token: u64,
    /// Mapped nents for op-map, released nents for
    /// op-unmap, else 0.
    pub nents: u16,
    /// Mapping token for registry pairing: the own token
    /// for successful maps, the paired mapping's token
    /// for paired releases, else None.
    pub mapping_token: Option<u64>,
    /// Requested size in bytes.
    pub size_bytes: OpSize,
    /// Resolved path: bounced, direct, or unknown.
    pub path: String,
    /// Resolved outcome.
    pub outcome: String,
    /// True only with operation-specific bounce
    /// evidence (the linked attempt).
    pub shared: bool,
    /// Cited attempt id when linked.
    pub attempt: Option<String>,
    /// Capture ordinal.
    pub ordinal: u64,
}

/// Operation ledger output.
#[derive(Debug, Clone)]
pub struct ResolvedOperations {
    /// Resolved operations in ordinal order.
    pub operations: Vec<DmaOperation>,
    /// Persisted dma-operation facts.
    pub facts: Vec<ExposureFact>,
    /// Completions outside the window (or undecodable),
    /// counted, never silent.
    pub dropped_out_of_window: u64,
    /// True when the join's pair budget exhausted: the
    /// candidate relation is unproven, so every unlinked
    /// completion resolved unknown.
    pub join_truncated: bool,
}

/// One normalized queue event.
#[derive(Debug, Clone)]
pub struct QueueObservation {
    /// Capture epoch.
    pub epoch: u64,
    /// Queue token.
    pub token: u64,
    /// Queue generation, 1-based.
    pub generation: u64,
    /// Virtio device index.
    pub vdev_index: u32,
    /// Queue index.
    pub queue_index: u16,
    /// Queue num (create/retire) or 0.
    pub num: u16,
    /// True when the num saturated on the wire.
    pub num_saturated: bool,
    /// Wire kind: create/use/retire.
    pub kind: u16,
    /// Use-site code for kind use, else 0.
    pub site: u16,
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

/// Queue ledger input: one window of events.
#[derive(Debug, Clone)]
pub struct QueueInput {
    /// Normalized queue events.
    pub observations: Vec<QueueObservation>,
    /// Window start, inclusive.
    pub window_start_ns: u64,
    /// Window end, exclusive.
    pub window_end_ns: u64,
    /// Transport loss anywhere upstream.
    pub transport_loss: bool,
    /// True when the dma close settled every leg.
    pub close_ok: bool,
}

/// One resolved queue line (ledger-level detail).
#[derive(Debug, Clone)]
pub struct QueueLine {
    /// Queue token.
    pub token: u64,
    /// Queue generation.
    pub generation: u64,
    /// Resolved state.
    pub state: String,
    /// Adds observed.
    pub adds: u64,
    /// Completions observed.
    pub completions: u64,
    /// Kicks observed.
    pub kicks: u64,
    /// Notifies observed.
    pub notifies: u64,
}

/// One event that names no line and cannot mint one:
/// retention overflow. It never mints, never merges, and
/// never borrows a sibling line's identity.
#[derive(Debug, Clone)]
pub struct UnlinkedUse {
    /// Queue token.
    pub token: u64,
    /// Queue generation.
    pub generation: u64,
    /// Capture ordinal.
    pub ordinal: u64,
    /// Always true: the sample is unattributed.
    pub alias_unknown: bool,
}

/// Queue ledger output.
#[derive(Debug, Clone)]
pub struct ResolvedQueues {
    /// Persisted queue objects.
    pub objects: Vec<ExposureObject>,
    /// Persisted queue facts.
    pub facts: Vec<ExposureFact>,
    /// Resolved line detail.
    pub lines: Vec<QueueLine>,
    /// Unlinked unknown samples.
    pub unlinked: Vec<UnlinkedUse>,
    /// Events outside the window (or undecodable),
    /// counted, never silent.
    pub dropped_out_of_window: u64,
}

const HOOK_MIX_NAMES: [&str; 6] = [
    "virtio-add-entry",
    "virtio-get-buf-return",
    "virtio-kick-entry",
    "virtio-notify-entry",
    "virtio-uncatalogued-record",
    "virtio-outside-window-record",
];
const PRODUCER_UNLINKED: &str = "virtio-producer-unlinked-use";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VirtioHookMix {
    pub sites: [u64; 4],
    /// All queue record kinds for generations which could not be retained.
    pub uncatalogued: u64,
    pub outside_window: u64,
    /// An existing producer counter, not part of the retained denominator.
    pub producer_unlinked: Option<u64>,
}

impl VirtioHookMix {
    pub(crate) fn retained(&self) -> Option<u64> {
        let count = self.sites.into_iter().try_fold(0u64, u64::checked_add)?;
        (count <= super::dma::DMA_MAX_RETAINED as u64).then_some(count)
    }

    fn settled_for_zero(quality: &Quality) -> bool {
        use crate::model::exposure::{AGGREGATE, DETAIL, TERMINAL};
        quality[DETAIL].status == "complete_for_scope"
            && quality[DETAIL].loss.is_none_or(|lost| lost == 0)
            && [AGGREGATE, TERMINAL].iter().all(|&channel| {
                quality[channel].status == "complete_for_scope" && quality[channel].loss == Some(0)
            })
    }

    // A literal empty retained cohort needs its own positive source
    // evidence. An absent sample or an empty queue catalog is not this.
    fn proves_zero(&self, source: &CoverageSource) -> bool {
        use super::dma::{
            DMA_CAPABILITY, DMA_NAMESPACE, DMA_PAGE_PROFILE, DMA_PHASE, DMA_SUBJECT_ID,
        };
        self.uncatalogued == 0
            && self.outside_window == 0
            && self.producer_unlinked == Some(0)
            && source.source_id == DM_SOURCE
            && source.capability == DMA_CAPABILITY
            && source.subject_id == DMA_SUBJECT_ID
            && source.address_namespace == DMA_NAMESPACE
            && source.phase == DMA_PHASE
            && !source.profile_id.is_empty()
            && source.profile_id != DMA_PAGE_PROFILE
            && source.status == "available"
            && source.reason == "none"
            && source.window_start_ns > 0
            && source.window_start_ns < source.window_end_ns
            && Self::settled_for_zero(&source.quality)
    }

    fn accounted(&self) -> Option<u64> {
        self.retained()?
            .checked_add(self.uncatalogued)?
            .checked_add(self.outside_window)
    }

    pub(crate) fn from_queues(
        queues: &ResolvedQueues,
        producer_unlinked: Option<u64>,
    ) -> Option<Self> {
        let mut sites = [0u64; 4];
        for line in &queues.lines {
            for (sum, add) in
                sites
                    .iter_mut()
                    .zip([line.adds, line.completions, line.kicks, line.notifies])
            {
                *sum = sum.checked_add(add)?;
            }
        }
        let mix = Self {
            sites,
            uncatalogued: u64::try_from(queues.unlinked.len()).ok()?,
            outside_window: queues.dropped_out_of_window,
            producer_unlinked,
        };
        let fact_total = queues
            .facts
            .iter()
            .filter(|fact| fact.kind == DM_FACT_QUEUE_USE_WINDOW)
            .try_fold(0u64, |sum, fact| sum.checked_add(fact.length_bytes?))?;
        (mix.retained()? == fact_total).then_some(mix)
    }

    pub(crate) fn sample(&self, source: &CoverageSource, visited: u64) -> Option<BaselineSample> {
        let retained = self.retained()?;
        if self.accounted()? > visited
            || visited > super::dma::DMA_MAX_RETAINED as u64
            || retained == 0 && !self.proves_zero(source)
        {
            return None;
        }
        let [add, get, kick, notify] = self.sites;
        let mut counts: Vec<_> = HOOK_MIX_NAMES
            .into_iter()
            .zip([
                add,
                get,
                kick,
                notify,
                self.uncatalogued,
                self.outside_window,
            ])
            .map(|(name, count)| (name.to_string(), count))
            .collect();
        if let Some(count) = self.producer_unlinked {
            counts.push((PRODUCER_UNLINKED.to_string(), count));
        }
        // This is a retained interval, not an inventory baseline.
        let mut quality = source.quality.clone();
        quality[crate::model::exposure::BASELINE] = ChannelQuality {
            status: "unavailable".into(),
            loss: None,
        };
        if self.uncatalogued != 0 || self.outside_window != 0 || self.producer_unlinked != Some(0) {
            quality[crate::model::exposure::DETAIL] = ChannelQuality {
                status: "partial".into(),
                loss: None,
            };
            quality[crate::model::exposure::AGGREGATE] = ChannelQuality {
                status: "partial".into(),
                loss: None,
            };
        }
        Some(BaselineSample {
            sample_id: VIRTIO_HOOK_MIX_SCOPE.into(),
            source_id: DM_SOURCE.into(),
            start_time: source.window_start_ns,
            end_time: source.window_end_ns,
            scope: VIRTIO_HOOK_MIX_SCOPE.into(),
            counts,
            units: "count".into(),
            visited,
            returned: retained,
            bounded: self.uncatalogued != 0,
            atomicity: "interval".into(),
            quality,
        })
    }

    pub(crate) fn from_sample(sample: &BaselineSample, source: &CoverageSource) -> Option<Self> {
        if !(6..=7).contains(&sample.counts.len())
            || sample.sample_id != VIRTIO_HOOK_MIX_SCOPE
            || sample.scope != VIRTIO_HOOK_MIX_SCOPE
            || sample.source_id != DM_SOURCE
            || source.source_id != DM_SOURCE
            || sample.units != "count"
            || sample.atomicity != "interval"
            || sample.start_time != source.window_start_ns
            || sample.end_time != source.window_end_ns
            || sample.start_time >= sample.end_time
            || sample.visited > super::dma::DMA_MAX_RETAINED as u64
        {
            return None;
        }
        let mut values = [None; 6];
        let mut producer_unlinked = None;
        for (name, value) in &sample.counts {
            let slot = if name == PRODUCER_UNLINKED {
                &mut producer_unlinked
            } else {
                &mut values[HOOK_MIX_NAMES
                    .iter()
                    .position(|candidate| name == candidate)?]
            };
            if slot.replace(*value).is_some() {
                return None;
            }
        }
        let [add, get, kick, notify, uncatalogued, outside_window] = values;
        let mix = Self {
            sites: [add?, get?, kick?, notify?],
            uncatalogued: uncatalogued?,
            outside_window: outside_window?,
            producer_unlinked,
        };
        let retained = mix.retained()?;
        (retained == sample.returned
            && mix.accounted()? <= sample.visited
            && sample.bounded == (mix.uncatalogued != 0)
            && (retained != 0
                || mix.proves_zero(source) && Self::settled_for_zero(&sample.quality)))
        .then_some(mix)
    }
}

/// Maximum timestamp-candidate pairs evaluated per window, counting
/// forward and reverse scans. Disjoint pairs removed by the time index
/// need no evaluation. Past this bound the relation is unproven, so
/// nothing links and all associations are unknown. The index and counts
/// use linear space; the join never materializes a relation.
pub const DMA_JOIN_MAX_PAIRS: usize = 1_000_000;

/// One bounded pre-pass join outcome.
#[derive(Debug, Clone)]
pub struct JoinOutcome {
    /// Linked attempt index per completion (all None
    /// when truncated).
    pub links: Vec<Option<usize>>,
    /// True per completion when any attempt window
    /// overlaps it (any size): unattributed bounce
    /// evidence, so the completion cannot resolve
    /// direct. All true when truncated.
    pub any_overlap: Vec<bool>,
    /// True when the pair budget exhausted before the
    /// relation proved.
    pub truncated: bool,
}

/// True when two half-open windows overlap.
fn windows_overlap(a_entry: u64, a_exit: u64, b_entry: u64, b_exit: u64) -> bool {
    a_entry < b_exit && b_entry < a_exit
}

struct IndexedWindow {
    original: usize,
    entry: u64,
    max_exit: u64,
}

/// Start-sorted intervals with a prefix maximum end. A query excludes both
/// the prefix that ended before it and the suffix not yet started. A long
/// earlier interval can retain intervening non-overlaps in the candidate
/// slice; the exact interval predicate still runs on those rows.
struct WindowIndex(Vec<IndexedWindow>);

impl WindowIndex {
    fn new(windows: impl Iterator<Item = (u64, u64)>) -> Self {
        let mut rows: Vec<_> = windows
            .enumerate()
            .map(|(original, (entry, max_exit))| IndexedWindow {
                original,
                entry,
                max_exit,
            })
            .collect();
        rows.sort_unstable_by_key(|row| row.entry);
        let mut max_exit = 0;
        for row in &mut rows {
            max_exit = max_exit.max(row.max_exit);
            row.max_exit = max_exit;
        }
        Self(rows)
    }

    fn candidates(&self, entry: u64, exit: u64) -> &[IndexedWindow] {
        let past = self.0.partition_point(|row| row.entry < exit);
        let first = self.0[..past].partition_point(|row| row.max_exit <= entry);
        &self.0[first..past]
    }
}

/// Pre-pass join: the linked attempt index per completion.
///
/// A completion links an attempt exactly when sizes agree
/// and the half-open windows overlap, and the link holds
/// only as a bidirectional singleton over the FULL
/// eligible candidate relation: the completion names one
/// attempt alone AND that attempt names this completion
/// alone, or no link. Filtering either side before
/// counting (a reverse-degree pass) mis-links asymmetric
/// overlaps, so both degrees count over the unfiltered
/// relation. Directions never join (attempts carry
/// none). A completion of unknown size never links and
/// keeps every attempt it overlaps from linking.
/// Non-singleton candidates stay unlinked with
/// wire-derived status. At most `max_pairs` pairs are
/// evaluated; past the budget the outcome truncates
/// (nothing links, every overlap reads true).
pub fn link_attempts_bounded(
    completions: &[OpCompletion],
    attempts: &[BounceAttempt],
    max_pairs: usize,
) -> JoinOutcome {
    let truncated = || JoinOutcome {
        links: vec![None; completions.len()],
        any_overlap: vec![true; completions.len()],
        truncated: true,
    };
    // Pass 1: per-completion equal-size candidate count
    // (capped at 2 — none, one, or many is all the
    // singleton needs) plus any-size overlap, over the
    // full attempt stream with no reverse filtering.
    let mut counts = vec![0u8; completions.len()];
    let mut first = vec![None; completions.len()];
    let mut any_overlap = vec![false; completions.len()];
    let mut pairs: usize = 0;
    let attempt_windows = WindowIndex::new(attempts.iter().map(|a| (a.entry_ns, a.exit_ns)));
    for (i, completion) in completions.iter().enumerate() {
        for candidate in attempt_windows.candidates(completion.entry_ns, completion.exit_ns) {
            let j = candidate.original;
            let attempt = &attempts[j];
            if pairs >= max_pairs {
                return truncated();
            }
            pairs += 1;
            if !windows_overlap(
                completion.entry_ns,
                completion.exit_ns,
                attempt.entry_ns,
                attempt.exit_ns,
            ) {
                continue;
            }
            any_overlap[i] = true;
            if completion.size_bytes != Ok(attempt.requested_bytes) {
                continue;
            }
            if counts[i] == 0 {
                first[i] = Some(j);
            }
            counts[i] += 1;
            if counts[i] == 2 {
                // Any overlap is already true (both
                // equal-size matches overlap), so the
                // count cap loses nothing.
                break;
            }
        }
    }
    // Pass 2: each singleton candidate's attempt degree,
    // over the full completion stream, capped at 2.
    let mut links = vec![None; completions.len()];
    if !counts.contains(&1) {
        return JoinOutcome {
            links,
            any_overlap,
            truncated: false,
        };
    }
    let completion_windows = WindowIndex::new(completions.iter().map(|c| (c.entry_ns, c.exit_ns)));
    for i in 0..completions.len() {
        let Some(j) = first[i] else { continue };
        if counts[i] != 1 {
            continue;
        }
        let attempt = &attempts[j];
        let mut degree = 0u8;
        for candidate in completion_windows.candidates(attempt.entry_ns, attempt.exit_ns) {
            let other = &completions[candidate.original];
            if pairs >= max_pairs {
                return truncated();
            }
            pairs += 1;
            // An unknown size may be this one: it never joins, and it
            // leaves no other completion alone with the attempt.
            if other
                .size_bytes
                .map_or(true, |size| size == attempt.requested_bytes)
                && windows_overlap(
                    other.entry_ns,
                    other.exit_ns,
                    attempt.entry_ns,
                    attempt.exit_ns,
                )
            {
                degree += 1;
                if degree == 2 {
                    break;
                }
            }
        }
        if degree == 1 {
            links[i] = Some(j);
        }
    }
    JoinOutcome {
        links,
        any_overlap,
        truncated: false,
    }
}

/// Pre-pass join over small inputs: exact, unbounded.
/// Production resolution uses [`link_attempts_bounded`]
/// with [`DMA_JOIN_MAX_PAIRS`].
pub fn link_attempts(
    completions: &[OpCompletion],
    attempts: &[BounceAttempt],
) -> Vec<Option<usize>> {
    link_attempts_bounded(completions, attempts, usize::MAX).links
}

/// True inside the half-open capture window.
fn in_window(entry_ns: u64, exit_ns: u64, start_ns: u64, end_ns: u64) -> bool {
    entry_ns >= start_ns && exit_ns < end_ns
}

/// Op label for one wire kind, or None when undecodable.
fn op_label(kind: u16) -> Option<&'static str> {
    match kind {
        DM_OP_MAP => Some("map"),
        DM_OP_UNMAP => Some("unmap"),
        DM_OP_ALLOC => Some("alloc"),
        DM_OP_FREE => Some("free"),
        _ => None,
    }
}

/// Direction label for one raw direction, or None when undecodable.
fn dir_label(dir: u16) -> Option<&'static str> {
    match dir {
        0 => Some("bidirectional"),
        1 => Some("to-device"),
        2 => Some("from-device"),
        3 => Some("none"),
        _ => None,
    }
}

/// Outcome for one (kind, result) pair.
fn outcome_label(kind: u16, result: i32) -> &'static str {
    if result != 0 {
        return DM_OUTCOME_FAILED;
    }
    match kind {
        DM_OP_MAP => DM_OUTCOME_MAPPED,
        DM_OP_UNMAP => DM_OUTCOME_UNMAPPED,
        DM_OP_ALLOC => DM_OUTCOME_ALLOCATED,
        _ => DM_OUTCOME_RELEASED,
    }
}

/// Per-fact quality: the settled block, degraded on
/// transport loss (detail and identity partial, unknown
/// counts), mirroring the lifetimes resolver. A failed
/// close additionally degrades terminal quality (an
/// unsettled cutoff proves no terminal evidence),
/// mirroring the source coverage row.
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

/// Resolve one window of outer completions into operations
/// plus their persisted facts.
///
/// Path rule: a linked completion resolves bounced
/// only with settled coverage over a complete join
/// relation (a lost competing completion can leave
/// a surviving attempt falsely unique, so the link
/// alone never mints); an unlinked completion
/// resolves direct only with attempt coverage and
/// no overlapping attempt of any size — otherwise
/// unknown. Transport loss voids coverage at the
/// classifier, so a lossy stream never resolves
/// direct or bounced. Releases always resolve
/// unlinked-unknown: no
/// opaque mapping identity crosses the wire, so no
/// release inherits or consumes an observed mapping.
/// Outcome always follows the wire result, never the
/// path. Join exhaustion degrades fact quality like
/// transport loss (the relation is unproven).
pub fn resolve_dma_operations(input: &OpInput) -> ResolvedOperations {
    let join = link_attempts_bounded(&input.completions, &input.attempts, DMA_JOIN_MAX_PAIRS);
    let covered = input.attempt_coverage && !input.transport_loss;
    // A singleton mints a positive association only
    // over a settled stream and a complete relation:
    // under a lossy candidate relation a surviving
    // attempt can look unique against the wrong map.
    let settled = covered && !join.truncated;
    let loss = input.transport_loss || join.truncated;
    let mut order: Vec<usize> = (0..input.completions.len()).collect();
    order.sort_by_key(|&i| input.completions[i].ordinal);
    let mut operations = Vec::new();
    let mut facts = Vec::new();
    let mut dropped = 0u64;
    for &i in &order {
        let completion = &input.completions[i];
        let Some(op) = op_label(completion.kind) else {
            dropped += 1;
            continue;
        };
        let Some(dir) = dir_label(completion.dir) else {
            dropped += 1;
            continue;
        };
        if !in_window(
            completion.entry_ns,
            completion.exit_ns,
            input.window_start_ns,
            input.window_end_ns,
        ) {
            dropped += 1;
            continue;
        }
        let release = completion.kind == DM_OP_UNMAP || completion.kind == DM_OP_FREE;
        // Releases never attempt-link: the bounce question
        // belongs to a mapping the release cannot name.
        // An unsettled or truncated relation likewise
        // refuses the link: the attempt and the outer
        // result persist with unknown association.
        let linked = if release || !settled {
            None
        } else {
            join.links[i].map(|j| input.attempts[j].operation_id.clone())
        };
        let (operation_id, path, mapping_token) = if release {
            (
                format!("op-dm-{}", completion.ordinal),
                DM_PATH_UNKNOWN.to_string(),
                None,
            )
        } else if let Some(attempt) = linked.clone() {
            (attempt, DM_PATH_BOUNCED.to_string(), None)
        } else if !covered {
            // No settled attempt stream (the source was
            // never selected, the stream never settled,
            // or transport loss voids it): a bounce
            // could have happened unobserved, so direct
            // is unproven.
            (
                format!("op-dm-{}", completion.ordinal),
                DM_PATH_UNKNOWN.to_string(),
                None,
            )
        } else if join.any_overlap[i] {
            // An overlapping attempt of any size is
            // unattributed bounce evidence (a sub-size
            // overlap is an unattributed segment); only a
            // linked singleton resolves bounced and only
            // a clean window resolves direct.
            (
                format!("op-dm-{}", completion.ordinal),
                DM_PATH_UNKNOWN.to_string(),
                None,
            )
        } else {
            (
                format!("op-dm-{}", completion.ordinal),
                DM_PATH_DIRECT.to_string(),
                None,
            )
        };
        let mapping_token = if !release && completion.result == 0 && completion.kind == DM_OP_MAP {
            Some(completion.token)
        } else {
            mapping_token
        };
        let outcome = outcome_label(completion.kind, completion.result);
        let shared = path == DM_PATH_BOUNCED;
        facts.push(ExposureFact {
            evidence_id: format!("dmo-{}-{}", completion.token, completion.ordinal),
            source_id: DM_SOURCE.to_string(),
            epoch: completion.epoch,
            operation_id: operation_id.clone(),
            parent_operation_id: absent_token(),
            kind: DM_FACT_DMA_OPERATION.to_string(),
            direction: format!("{op}-{dir}-{path}"),
            object_token: absent_token(),
            generation: 0,
            offset: if completion.kind == DM_OP_MAP || completion.kind == DM_OP_UNMAP {
                u64::from(completion.nents)
            } else {
                0
            },
            length_bytes: completion.size_bytes.ok(),
            length_bytes_reason: completion.size_bytes.err().unwrap_or_default().to_string(),
            native_result: Some(i64::from(completion.result)),
            native_result_reason: String::new(),
            caller_class: DM_CALLER_UNOBSERVED.to_string(),
            peer_class: if shared { "device" } else { "none-observed" }.to_string(),
            clock_domain: "guest_monotonic_active".to_string(),
            observed_start: completion.entry_ns,
            observed_end: completion.exit_ns,
            observed_uncertainty: completion.exit_ns.saturating_sub(completion.entry_ns),
            semantics: "result".to_string(),
            quality: fact_quality(loss, input.close_ok),
        });
        operations.push(DmaOperation {
            operation_id,
            kind: completion.kind,
            token: completion.token,
            nents: completion.nents,
            mapping_token,
            size_bytes: completion.size_bytes,
            path,
            outcome: outcome.to_string(),
            shared,
            attempt: linked,
            ordinal: completion.ordinal,
        });
    }
    ResolvedOperations {
        operations,
        facts,
        dropped_out_of_window: dropped,
        join_truncated: join.truncated,
    }
}

/// One accumulating queue line.
struct LineAccum {
    vdev_index: u32,
    queue_index: u16,
    num: u16,
    num_saturated: bool,
    created: bool,
    create_failed: bool,
    retired: bool,
    epoch: u64,
    adds: u64,
    completions: u64,
    kicks: u64,
    notifies: u64,
    use_epochs: Vec<u64>,
    use_start_ns: u64,
    use_end_ns: u64,
    transitions: Vec<usize>,
}

/// Resolve one window of queue events into lines plus
/// their persisted objects and facts.
///
/// Events join their line by wire `(token, generation)`
/// exactly. Use-before-create mints a pre-existing line;
/// an event past the retention cap stays an unlinked
/// unknown sample. Line state derives from transitions:
/// retire wins (a use never unretires, so post-del
/// traffic stays visible as counts on a retired line),
/// then create (active with uses, idle without), else
/// pre-existing. One windowed use fact persists per line
/// with uses; transitions persist one fact each.
pub fn resolve_dma_queues(input: &QueueInput) -> ResolvedQueues {
    let mut order: Vec<usize> = (0..input.observations.len()).collect();
    order.sort_by_key(|&i| input.observations[i].ordinal);
    let mut lines: BTreeMap<(u64, u64), LineAccum> = BTreeMap::new();
    let mut unlinked = Vec::new();
    let mut dropped = 0u64;
    // First pass: group events onto lines, minting
    // pre-existing lines for use-before-create.
    for &i in &order {
        let obs = &input.observations[i];
        let usable = matches!(obs.kind, DM_QUEUE_CREATE | DM_QUEUE_USE | DM_QUEUE_RETIRE)
            && (obs.kind != DM_QUEUE_USE
                || matches!(
                    obs.site,
                    DM_USE_ADD | DM_USE_COMPLETE | DM_USE_KICK | DM_USE_NOTIFY
                ));
        if !usable {
            dropped += 1;
            continue;
        }
        if !in_window(
            obs.entry_ns,
            obs.exit_ns,
            input.window_start_ns,
            input.window_end_ns,
        ) {
            dropped += 1;
            continue;
        }
        let key = (obs.token, obs.generation);
        if !lines.contains_key(&key) && lines.len() >= DMA_MAX_LINES {
            // Retention overflow: the event names no line
            // and no line can mint, so it stays an
            // unlinked unknown sample.
            unlinked.push(UnlinkedUse {
                token: obs.token,
                generation: obs.generation,
                ordinal: obs.ordinal,
                alias_unknown: true,
            });
            continue;
        }
        let line = lines.entry(key).or_insert_with(|| LineAccum {
            vdev_index: obs.vdev_index,
            queue_index: obs.queue_index,
            num: 0,
            num_saturated: false,
            created: false,
            create_failed: false,
            retired: false,
            epoch: obs.epoch,
            adds: 0,
            completions: 0,
            kicks: 0,
            notifies: 0,
            use_epochs: Vec::new(),
            use_start_ns: u64::MAX,
            use_end_ns: 0,
            transitions: Vec::new(),
        });
        match obs.kind {
            DM_QUEUE_CREATE => {
                line.created = true;
                line.num = obs.num;
                line.num_saturated = obs.num_saturated;
                if obs.result != 0 {
                    line.create_failed = true;
                }
                line.transitions.push(i);
            }
            DM_QUEUE_RETIRE => {
                line.retired = true;
                line.transitions.push(i);
            }
            _ => {
                match obs.site {
                    DM_USE_ADD => line.adds += 1,
                    DM_USE_COMPLETE => line.completions += 1,
                    DM_USE_KICK => line.kicks += 1,
                    _ => line.notifies += 1,
                }
                line.use_epochs.push(obs.epoch);
                line.use_start_ns = line.use_start_ns.min(obs.entry_ns);
                line.use_end_ns = line.use_end_ns.max(obs.exit_ns);
            }
        }
    }
    // Second pass: persist objects and facts in line order.
    let mut objects = Vec::new();
    let mut facts = Vec::new();
    let mut detail = Vec::new();
    for ((token, generation), line) in &lines {
        let uses = line.adds + line.completions + line.kicks + line.notifies;
        let state = if line.retired {
            DM_STATE_RETIRED
        } else if line.created {
            if uses > 0 {
                DM_STATE_ACTIVE
            } else {
                DM_STATE_IDLE
            }
        } else {
            DM_STATE_PRE_EXISTING
        };
        let lifecycle = if line.create_failed && !line.retired {
            "quarantined"
        } else if line.retired {
            "released"
        } else if line.created {
            if uses > 0 { "live" } else { "created" }
        } else {
            "live"
        };
        let object_token = format!("q-{token}");
        let mut evidence = Vec::new();
        for &i in &line.transitions {
            let obs = &input.observations[i];
            let direction = if obs.kind == DM_QUEUE_CREATE {
                "create"
            } else {
                "retire"
            };
            let evidence_id = format!(
                "dmq-{token}-{generation}-{}-{}",
                obs_kind(obs.kind),
                obs.ordinal
            );
            evidence.push(evidence_id.clone());
            let mut quality = fact_quality(input.transport_loss, input.close_ok);
            if line.num_saturated {
                // Saturation degrades identity precision:
                // the persisted num is the saturated
                // spelling, never the true count.
                quality[2] = ChannelQuality {
                    status: "partial".to_string(),
                    loss: None,
                };
            }
            facts.push(ExposureFact {
                evidence_id,
                source_id: DM_SOURCE.to_string(),
                epoch: obs.epoch,
                operation_id: format!("op-dm-q-{token}-{generation}"),
                parent_operation_id: absent_token(),
                kind: DM_FACT_QUEUE_TRANSITION.to_string(),
                direction: direction.to_string(),
                object_token: present_token(object_token.clone()),
                generation: *generation,
                offset: (u64::from(line.vdev_index) << 32) | u64::from(line.queue_index),
                length_bytes: Some(u64::from(line.num)),
                length_bytes_reason: String::new(),
                native_result: Some(i64::from(obs.result)),
                native_result_reason: String::new(),
                caller_class: DM_CALLER_UNOBSERVED.to_string(),
                peer_class: "none-observed".to_string(),
                clock_domain: "guest_monotonic_active".to_string(),
                observed_start: obs.entry_ns,
                observed_end: obs.exit_ns,
                observed_uncertainty: obs.exit_ns.saturating_sub(obs.entry_ns),
                semantics: "lifecycle".to_string(),
                quality,
            });
        }
        if uses > 0 {
            let evidence_id = format!("dmq-{token}-{generation}-use");
            evidence.push(evidence_id.clone());
            facts.push(ExposureFact {
                evidence_id,
                source_id: DM_SOURCE.to_string(),
                epoch: line.use_epochs.iter().copied().min().unwrap_or(line.epoch),
                operation_id: format!("op-dm-q-{token}-{generation}"),
                parent_operation_id: absent_token(),
                kind: DM_FACT_QUEUE_USE_WINDOW.to_string(),
                direction: "uses-unknown".to_string(),
                object_token: present_token(object_token.clone()),
                generation: *generation,
                offset: 0,
                length_bytes: Some(uses),
                length_bytes_reason: String::new(),
                native_result: None,
                native_result_reason: "not-applicable".to_string(),
                caller_class: DM_CALLER_UNOBSERVED.to_string(),
                peer_class: "device".to_string(),
                clock_domain: "guest_monotonic_active".to_string(),
                observed_start: line.use_start_ns,
                observed_end: line.use_end_ns,
                observed_uncertainty: line.use_end_ns.saturating_sub(line.use_start_ns),
                semantics: "state".to_string(),
                quality: fact_quality(input.transport_loss, input.close_ok),
            });
        }
        objects.push(ExposureObject {
            object_token: object_token.clone(),
            generation: *generation,
            object_class: "queue".to_string(),
            namespace: DM_NAMESPACE_SESSION.to_string(),
            origin_source: DM_SOURCE.to_string(),
            lifecycle_status: lifecycle.to_string(),
            state: state.to_string(),
            state_evidence: evidence,
            expected_boundary: None,
            uncertainty: Uncertainty {
                alias_unknown: false,
                reuse_unknown: false,
                loss_unknown: input.transport_loss,
                events_missed: input.transport_loss,
            },
        });
        detail.push(QueueLine {
            token: *token,
            generation: *generation,
            state: state.to_string(),
            adds: line.adds,
            completions: line.completions,
            kicks: line.kicks,
            notifies: line.notifies,
        });
    }
    ResolvedQueues {
        objects,
        facts,
        lines: detail,
        unlinked,
        dropped_out_of_window: dropped,
    }
}

/// Short transition label for evidence ids.
fn obs_kind(kind: u16) -> &'static str {
    if kind == DM_QUEUE_CREATE {
        "create"
    } else {
        "retire"
    }
}
