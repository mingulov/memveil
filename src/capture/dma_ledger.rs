// SPDX-License-Identifier: GPL-3.0-or-later
//! DMA ledger: queue lines plus outer-operation facts from
//! normalized completions (no byte parsing, no I/O).
//!
//! Two ledgers reconcile independently over one capture
//! window and never join each other. The queue ledger
//! keeps one line per wire `(token, generation)` in
//! tokens of the session: create/use/retire events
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
use crate::capture::judge::label;
use crate::model::exposure::{
    ChannelQuality, ExposureFact, ExposureObject, FactNumbers, LENGTH_ENDED, LENGTH_NONE,
    LENGTH_TOO_LONG, LENGTH_UNREAD, Quality, Uncertainty, example_quality,
};
use crate::platform::hooks::DMA;
use std::collections::{BTreeMap, BTreeSet};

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
/// Exposure source for dma facts and objects.
pub const DM_SOURCE: &str = "dma-paths";

/// Most queue lines retained per window: the in-probe
/// table size. Events for further identities are
/// counted as unlinked.
pub const DMA_MAX_LINES: usize = 1024;

/// Admit every dma hook name under gphys: the only
/// registry change dma needs, since linked completions
/// pair through the existing pending store and unlinked
/// completions through the existing wire path.
pub fn admit_dma_hooks(registry: &mut CorrelationRegistry) -> Result<(), CorrelationError> {
    for hook in DMA.all_hooks() {
        registry.admit_hook(&label(hook.kind, hook.first().name), DM_NAMESPACE_GPHYS)?;
    }
    Ok(())
}

/// Bytes of one operation, or why they are unknown.
pub type OpSize = Result<u64, &'static str>;
/// The scatter list was longer than the probe reads.
pub const DM_SIZE_TOO_LONG: &str = LENGTH_TOO_LONG;
/// The scatter list ended before the stated number of entries.
pub const DM_SIZE_ENDED: &str = LENGTH_ENDED;
/// Part of the scatter list could not be read.
pub const DM_SIZE_UNREAD: &str = LENGTH_UNREAD;

/// One normalized outer op completion.
#[derive(Debug, Clone)]
pub struct OpCompletion {
    /// Capture epoch.
    pub epoch: u64,
    /// Op token; on unmap/free that of the mapping, 0 unknown.
    pub token: u64,
    /// Wire kind: map/unmap/alloc/free.
    pub kind: u16,
    /// Requested size in bytes.
    pub size_bytes: OpSize,
    /// Raw dma_data_direction 0..3.
    pub dir: u16,
    /// Mapped nents for op-map, else 0.
    pub nents: u16,
    /// True for a direct physical-range map or unmap, and for an allocation on
    /// a chosen memory node.
    pub direct: bool,
    /// True for a map or unmap of a scatter list.
    pub list: bool,
    /// The thread that called; never written.
    pub thread: u32,
    /// Entry nanoseconds (0 when the entry is unknown).
    pub entry_ns: u64,
    /// Exit nanoseconds.
    pub exit_ns: u64,
    /// Boolean result: 0 success, -1 failed.
    pub result: i32,
    /// Capture ordinal; ties break stably.
    pub ordinal: u64,
}

impl OpCompletion {
    /// True for an unmap or a free.
    fn releases(&self) -> bool {
        matches!(self.kind, DM_OP_UNMAP | DM_OP_FREE)
    }

    /// The probe that saw the call.
    pub fn hook(&self) -> &'static str {
        match (self.kind, self.list, self.direct) {
            (DM_OP_MAP, true, _) => "fexit:dma_map_sg_attrs",
            (DM_OP_MAP, _, true) => "fexit:dma_map_phys",
            (DM_OP_MAP, ..) => "fexit:dma_map_page_attrs",
            (DM_OP_UNMAP, true, _) => "fentry:dma_unmap_sg_attrs",
            (DM_OP_UNMAP, _, true) => "fentry:dma_unmap_phys",
            (DM_OP_UNMAP, ..) => "fentry:dma_unmap_page_attrs",
            (DM_OP_ALLOC, _, true) => "fexit:dma_alloc_attrs_node",
            (DM_OP_ALLOC, ..) => "fexit:dma_alloc_attrs",
            _ => "fentry:dma_free_attrs",
        }
    }
}

/// One bounce attempt (existing channel evidence).
#[derive(Debug, Clone)]
pub struct BounceAttempt {
    /// Attempt operation id.
    pub operation_id: String,
    /// Requested bytes.
    pub requested_bytes: u64,
    /// When it was, in nanoseconds.
    pub at_ns: u64,
    /// The thread that bounced; never written.
    pub thread: u32,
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
    /// The probe that saw the call.
    pub hook: &'static str,
    /// Mapping token for registry pairing: the own token
    /// for successful maps, the paired mapping's token
    /// for paired releases, else None.
    pub mapping_token: Option<u64>,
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

/// Queue ledger output.
#[derive(Debug, Clone)]
pub struct ResolvedQueues {
    /// Persisted queue objects.
    pub objects: Vec<ExposureObject>,
    /// Persisted queue facts.
    pub facts: Vec<ExposureFact>,
    /// Events past the line cap: counted, never given to another line.
    pub unlinked: u64,
    /// Events outside the window (or undecodable),
    /// counted, never silent.
    pub dropped_out_of_window: u64,
}

/// What the bounces inside one DMA call say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bounced {
    /// There is none.
    No,
    /// The call bounced; this is the first one.
    By(usize),
    /// A bounce that this call cannot have asked for.
    Odd,
}

/// The bounces that the thread of each call made while it was in the call.
///
/// A call that interrupts another one ends first and takes its own. When its
/// record is lost and the other call did not bounce, that one gets the bounce if
/// the size fits: too rare to withhold all others for. A list
/// bounces once for each part that needs it, any other call once as a whole.
pub fn link_attempts(completions: &[OpCompletion], attempts: &[BounceAttempt]) -> Vec<Bounced> {
    let mut bounces: Vec<usize> = (0..attempts.len()).collect();
    let place = |j: usize| (attempts[j].thread, attempts[j].at_ns);
    bounces.sort_by_key(|&j| place(j));
    let mut taken = vec![false; bounces.len()];
    let mut calls: Vec<usize> = (0..completions.len())
        .filter(|&i| !completions[i].releases() && completions[i].entry_ns != 0)
        .collect();
    calls.sort_by_key(|&i| completions[i].exit_ns);
    let mut links = vec![Bounced::No; completions.len()];
    for i in calls {
        let call = &completions[i];
        let start = bounces.partition_point(|&j| place(j) < (call.thread, call.entry_ns));
        let mut bytes = 0u64;
        for (&j, taken) in bounces[start..].iter().zip(&mut taken[start..]) {
            if place(j) > (call.thread, call.exit_ns) {
                break;
            }
            if std::mem::replace(taken, true) {
                continue;
            }
            bytes = bytes.saturating_add(attempts[j].requested_bytes);
            let fits = match call.size_bytes {
                Ok(size) if call.list => bytes <= size,
                Ok(size) => bytes == size,
                Err(_) => true,
            };
            links[i] = match links[i] {
                _ if !fits => Bounced::Odd,
                Bounced::No => Bounced::By(j),
                earlier => earlier,
            };
        }
    }
    links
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

/// Resolve one window of outer completions into operations
/// plus their persisted facts.
///
/// A call bounced when its thread did so inside it. That is a fact also when
/// other records are lost. It is direct only when no attempt can be missing.
/// A release names its mapping only when that is among the records and none
/// is missing; it never says a path. The outcome always follows the wire
/// result, never the path.
pub fn resolve_dma_operations(input: &OpInput) -> ResolvedOperations {
    let links = link_attempts(&input.completions, &input.attempts);
    let covered = input.attempt_coverage && !input.transport_loss;
    let mut order: Vec<usize> = (0..input.completions.len()).collect();
    order.sort_by_key(|&i| input.completions[i].ordinal);
    let mut operations = Vec::new();
    let mut facts = Vec::new();
    let mut dropped = 0u64;
    let mut live = BTreeSet::new();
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
        let release = completion.releases();
        let linked = match links[i] {
            Bounced::By(j) => Some(input.attempts[j].operation_id.clone()),
            _ => None,
        };
        let path = match links[i] {
            Bounced::By(_) => DM_PATH_BOUNCED,
            Bounced::No if covered && !release => DM_PATH_DIRECT,
            _ => DM_PATH_UNKNOWN,
        };
        let operation_id = linked
            .clone()
            .unwrap_or_else(|| format!("op-dm-{}", completion.ordinal));
        let token = completion.token;
        let mapping_token = match completion.kind {
            DM_OP_MAP if completion.result == 0 => {
                live.insert(token);
                Some(token)
            }
            DM_OP_UNMAP if !input.transport_loss && live.remove(&token) => Some(token),
            _ => None,
        };
        let shared = path == DM_PATH_BOUNCED;
        facts.push(ExposureFact {
            evidence_id: format!("dmo-{}-{}", completion.token, completion.ordinal),
            source_id: DM_SOURCE.to_string(),
            epoch: completion.epoch,
            operation_id: operation_id.clone(),
            kind: DM_FACT_DMA_OPERATION.to_string(),
            direction: format!("{op}-{dir}-{path}"),
            object_token: None,
            generation: 0,
            numbers: match completion.nents {
                0 => FactNumbers::None,
                entries => FactNumbers::Entries(u64::from(entries)),
            },
            length_bytes: completion.size_bytes.ok(),
            length_bytes_reason: completion.size_bytes.err().unwrap_or_default().to_string(),
            native_result: Some(i64::from(completion.result)),
            caller_class: DM_CALLER_UNOBSERVED.to_string(),
            peer_class: if shared { "device" } else { "none-observed" }.to_string(),
            observed_start: Some(completion.entry_ns),
            observed_end: completion.exit_ns,
            semantics: "result".to_string(),
            quality: fact_quality(input.transport_loss, input.close_ok),
        });
        operations.push(DmaOperation {
            operation_id,
            kind: completion.kind,
            hook: completion.hook(),
            mapping_token,
            attempt: linked,
            ordinal: completion.ordinal,
        });
    }
    ResolvedOperations {
        operations,
        facts,
        dropped_out_of_window: dropped,
    }
}

/// One accumulating queue line.
struct LineAccum {
    vdev_index: u32,
    queue_index: u16,
    /// `None` when no creation was seen, or it named too many to count.
    num: Option<u16>,
    num_saturated: bool,
    created: bool,
    create_failed: bool,
    retired: bool,
    epoch: u64,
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
    let mut unlinked = 0u64;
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
            unlinked += 1;
            continue;
        }
        let line = lines.entry(key).or_insert_with(|| LineAccum {
            vdev_index: obs.vdev_index,
            queue_index: obs.queue_index,
            num: None,
            num_saturated: false,
            created: false,
            create_failed: false,
            retired: false,
            epoch: obs.epoch,
            use_epochs: Vec::new(),
            use_start_ns: u64::MAX,
            use_end_ns: 0,
            transitions: Vec::new(),
        });
        match obs.kind {
            DM_QUEUE_CREATE => {
                line.created = true;
                line.num = (!obs.num_saturated).then_some(obs.num);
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
                line.use_epochs.push(obs.epoch);
                line.use_start_ns = line.use_start_ns.min(obs.entry_ns);
                line.use_end_ns = line.use_end_ns.max(obs.exit_ns);
            }
        }
    }
    // Second pass: persist objects and facts in line order.
    let mut objects = Vec::new();
    let mut facts = Vec::new();
    for ((token, generation), line) in &lines {
        let uses = line.use_epochs.len() as u64;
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
                // The size is unknown, so the identity is less precise.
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
                kind: DM_FACT_QUEUE_TRANSITION.to_string(),
                direction: direction.to_string(),
                object_token: Some(object_token.clone()),
                generation: *generation,
                numbers: FactNumbers::Queue {
                    device_index: u64::from(line.vdev_index),
                    queue_index: u64::from(line.queue_index),
                    queue_size: line.num.map(u64::from),
                },
                length_bytes: None,
                length_bytes_reason: LENGTH_NONE.to_string(),
                native_result: Some(i64::from(obs.result)),
                caller_class: DM_CALLER_UNOBSERVED.to_string(),
                peer_class: "none-observed".to_string(),
                observed_start: Some(obs.entry_ns),
                observed_end: obs.exit_ns,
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
                kind: DM_FACT_QUEUE_USE_WINDOW.to_string(),
                direction: "uses-unknown".to_string(),
                object_token: Some(object_token.clone()),
                generation: *generation,
                numbers: FactNumbers::Uses(uses),
                length_bytes: None,
                length_bytes_reason: LENGTH_NONE.to_string(),
                native_result: None,
                caller_class: DM_CALLER_UNOBSERVED.to_string(),
                peer_class: "device".to_string(),
                observed_start: Some(line.use_start_ns),
                observed_end: line.use_end_ns,
                semantics: "state".to_string(),
                quality: fact_quality(input.transport_loss, input.close_ok),
            });
        }
        objects.push(ExposureObject {
            object_token: object_token.clone(),
            generation: *generation,
            object_class: "queue".to_string(),
            origin_source: DM_SOURCE.to_string(),
            lifecycle_status: lifecycle.to_string(),
            state: state.to_string(),
            state_evidence: evidence,
            uncertainty: Uncertainty {
                loss_unknown: input.transport_loss,
                events_missed: input.transport_loss,
            },
        });
    }
    ResolvedQueues {
        objects,
        facts,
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
