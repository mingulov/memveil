// SPDX-License-Identifier: GPL-3.0-or-later
//! DMA ledger tests: the Step-2 RED pins.
//!
//! Each test drives the real dma ledger over synthetic
//! completions (no producer exists yet, so the suite fails
//! to build until the ledger lands): a bounced outer map
//! links its attempt with the attempt cited, a direct
//! outer map pairs without an attempt and is never
//! dropped, a failed outer keeps its copy paired with no
//! mapping minted, coherent cycles alone carry no
//! host-sharing claim, and a silent device reads
//! path-unknown with the queue shared-via-descriptors,
//! plus the exact-join controls (singleton link,
//! ambiguous unlink, queue reuse, window drop, validity).

use memveil::capture::correlation::CorrelationRegistry;
use memveil::capture::dma_ledger::{
    BounceAttempt, DM_CALLER_UNOBSERVED, DM_FACT_DMA_OPERATION, DM_FACT_QUEUE_TRANSITION,
    DM_FACT_QUEUE_USE_WINDOW, DM_HOOK_NAMES, DM_NAMESPACE_GPHYS, DM_OP_ALLOC, DM_OP_FREE,
    DM_OP_MAP, DM_OP_UNMAP, DM_PATH_BOUNCED, DM_PATH_DIRECT, DM_PATH_UNKNOWN, DM_QUEUE_CREATE,
    DM_QUEUE_RETIRE, DM_QUEUE_USE, DM_STATE_ACTIVE, DM_STATE_IDLE, DM_STATE_PRE_EXISTING,
    DM_STATE_RETIRED, DM_USE_ADD, DM_USE_COMPLETE, DM_USE_KICK, DM_USE_NOTIFY, DMA_JOIN_MAX_PAIRS,
    DMA_MAX_LINES, OpCompletion, OpInput, QueueInput, QueueObservation, admit_dma_hooks,
    link_attempts_bounded, resolve_dma_operations, resolve_dma_queues,
};
use memveil::model::event::Event;
use memveil::model::exposure::{ExposureFact, FactNumbers};

fn link_attempts(completions: &[OpCompletion], attempts: &[BounceAttempt]) -> Vec<Option<usize>> {
    link_attempts_bounded(completions, attempts, DMA_JOIN_MAX_PAIRS).links
}

/// The path that a fact says: the last word of its direction.
fn path(fact: &ExposureFact) -> &str {
    fact.direction.rsplit('-').next().expect("a direction")
}

fn op(
    token: u64,
    kind: u16,
    size_bytes: u64,
    entry_ns: u64,
    exit_ns: u64,
    result: i32,
    ordinal: u64,
) -> OpCompletion {
    OpCompletion {
        epoch: 7,
        token,
        kind,
        size_bytes: Ok(size_bytes),
        dir: 1,
        nents: 0,
        direct: false,
        entry_ns,
        exit_ns,
        result,
        ordinal,
    }
}

fn attempt(operation_id: &str, requested_bytes: u64, entry_ns: u64, exit_ns: u64) -> BounceAttempt {
    BounceAttempt {
        operation_id: operation_id.to_string(),
        requested_bytes,
        entry_ns,
        exit_ns,
    }
}

fn op_input(completions: Vec<OpCompletion>, attempts: Vec<BounceAttempt>) -> OpInput {
    OpInput {
        completions,
        attempts,
        // Ledger pins assume a settled attempt stream
        // (the W3 shape); the standalone shape opts
        // out per test.
        attempt_coverage: true,
        window_start_ns: 50,
        window_end_ns: 1000,
        transport_loss: false,
        close_ok: true,
    }
}

fn queue(
    token: u64,
    generation: u64,
    kind: u16,
    site: u16,
    entry_ns: u64,
    exit_ns: u64,
    ordinal: u64,
) -> QueueObservation {
    QueueObservation {
        epoch: 7,
        token,
        generation,
        vdev_index: 0,
        queue_index: 1,
        num: 256,
        num_saturated: false,
        kind,
        site,
        entry_ns,
        exit_ns,
        result: 0,
        ordinal,
    }
}

fn queue_input(observations: Vec<QueueObservation>) -> QueueInput {
    QueueInput {
        observations,
        window_start_ns: 50,
        window_end_ns: 1000,
        transport_loss: false,
        close_ok: true,
    }
}

fn base(kind: &str, hook: &str, seq: u64) -> Event {
    Event {
        session_id: "s1".to_string(),
        seq,
        ts_ns: 1000 + seq,
        kind: kind.to_string(),
        source_hook: hook.to_string(),
        source_backend: "test".to_string(),
        source_correlation: "direct".to_string(),
        ..Default::default()
    }
}

fn bounce(op: &str, device: &str, seq: u64) -> Event {
    let mut ev = base("bounce_attempt", "fentry:dma_map_page_attrs", seq);
    ev.bounce.device_id = device.to_string();
    ev.bounce.requested_bytes = 4096;
    ev.bounce.operation_id = op.to_string();
    ev
}

fn outer_map(op: &str, ok: bool, mapping: &str, seq: u64) -> Event {
    let mut ev = base("map_result", "fexit:dma_map_page_attrs", seq);
    ev.map_result.operation_id = op.to_string();
    ev.map_result.success = ok;
    if !mapping.is_empty() {
        ev.map_result.has_mapping_id = true;
        ev.map_result.mapping_id = mapping.to_string();
    }
    if ok {
        ev.map_result.has_mapped_bytes = true;
        ev.map_result.mapped_bytes = 4096;
    }
    ev
}

fn outer_copy(op: &str, seq: u64) -> Event {
    let mut ev = base("copy", "fentry:dma_map_page_attrs", seq);
    ev.copy.operation_id = op.to_string();
    ev.copy.direction = "original_to_bounce".to_string();
    ev.copy.bytes = 4096;
    ev
}

fn paired(ev: &Event) -> bool {
    ev.source_correlation == "direct"
}

#[test]
fn dma_namespace_and_hooks_are_frozen() {
    assert_eq!(DM_NAMESPACE_GPHYS, "gphys");
    assert_eq!(DM_HOOK_NAMES.len(), 16);
    for want in [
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
    ] {
        assert!(DM_HOOK_NAMES.contains(&want), "hook {want} admitted");
    }
    let mut registry = CorrelationRegistry::new();
    admit_dma_hooks(&mut registry).expect("dma hooks admit under gphys");
    let out = registry
        .normalize(bounce("op-1", "d000001", 1), "ring")
        .expect("attempt normalizes");
    assert!(paired(&out));
}

#[test]
fn dma_bounced_op_pairs_with_attempt() {
    // Outer map + attempt (equal size, overlapping
    // window, bidirectional singleton) links bounced
    // with the attempt cited; no link, no bounced
    // claim.
    let input = op_input(
        vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)],
        vec![attempt("op-bounce-1", 4096, 105, 145)],
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    let operation = &out.operations[0];
    assert_eq!(path(&out.facts[0]), DM_PATH_BOUNCED);
    assert_eq!(operation.operation_id, "op-bounce-1");
    assert_eq!(operation.attempt.as_deref(), Some("op-bounce-1"));
    assert_eq!(out.facts.len(), 1);
    let fact = &out.facts[0];
    assert_eq!(fact.kind, DM_FACT_DMA_OPERATION);
    assert_eq!(fact.direction, "map-to-device-bounced");
    assert_eq!(fact.native_result, Some(0));
    assert_eq!(fact.length_bytes, Some(4096));
    assert_eq!(fact.caller_class, DM_CALLER_UNOBSERVED);
    assert_eq!(fact.peer_class, "device");
    fact.validate().expect("bounced fact validates");
    // The pre-pass join itself is exact: size, window,
    // and singleton all gate the link.
    let completions = vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)];
    assert_eq!(
        link_attempts(&completions, &[attempt("op-a", 4096, 105, 145)]),
        vec![Some(0)]
    );
    assert_eq!(
        link_attempts(&completions, &[attempt("op-a", 2048, 105, 145)]),
        vec![None],
        "size mismatch never links"
    );
    assert_eq!(
        link_attempts(&completions, &[attempt("op-a", 4096, 160, 200)]),
        vec![None],
        "disjoint window never links"
    );
    assert_eq!(
        link_attempts(
            &completions,
            &[
                attempt("op-a", 4096, 105, 145),
                attempt("op-b", 4096, 110, 140)
            ]
        ),
        vec![None],
        "non-singleton candidates never link"
    );
}

#[test]
fn dma_direct_op_pairs_without_attempt() {
    // Outer map with zero attempts pairs direct with a
    // minted mapping: admitted, never dropped.
    let input = op_input(vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)], Vec::new());
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    let operation = &out.operations[0];
    assert_eq!(path(&out.facts[0]), DM_PATH_DIRECT);
    assert!(!operation.operation_id.is_empty());
    assert_eq!(operation.attempt, None);
    assert_eq!(out.facts.len(), 1);
    assert_eq!(out.facts[0].direction, "map-to-device-direct");
    assert_eq!(out.facts[0].peer_class, "none-observed");
    out.facts[0].validate().expect("direct fact validates");
    // The registry mints the direct mapping through the
    // wire path: the completion is admitted, never
    // dropped for lacking an attempt.
    let mut registry = CorrelationRegistry::new();
    admit_dma_hooks(&mut registry).expect("dma hooks admit");
    let mut ev = base("map_result", "fexit:dma_map_page_attrs", 1);
    ev.map_result.operation_id = operation.operation_id.clone();
    ev.map_result.success = true;
    ev.map_result.has_mapping_id = true;
    ev.map_result.mapping_id = "gen-1".to_string();
    ev.map_result.has_mapped_bytes = true;
    ev.map_result.mapped_bytes = 4096;
    ev.map_result.wire = true;
    ev.map_result.has_generation = true;
    ev.map_result.generation = 1;
    ev.map_result.has_identity = true;
    ev.map_result.identity = "known".to_string();
    let out = registry.normalize(ev, "ring").expect("direct normalizes");
    assert!(paired(&out));
    assert_eq!(registry.active_count(), 1);
    assert_eq!(registry.generation_of("d", "gphys", "gen-1").unwrap(), 1);
}

#[test]
fn dma_failed_outer_keeps_copy_without_mapping() {
    // Registry semantics only: this hand-built copy
    // NAMES the pending op, so it pairs under the op
    // and keeps its evidence through outer failure
    // with no live mapping minted (never a
    // DMA-success claim). Shipping copies carry
    // record-local lc-{seq} ids and pair only by
    // identity when named — the v1 copy wire carries
    // no operation identity, so live copies never
    // take this arm.
    let input = op_input(
        vec![op(9, DM_OP_MAP, 4096, 100, 150, -1, 0)],
        vec![attempt("op-fail-1", 4096, 105, 145)],
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    let operation = &out.operations[0];
    assert_eq!(path(&out.facts[0]), DM_PATH_BOUNCED);
    assert_eq!(operation.operation_id, "op-fail-1");
    assert_eq!(out.facts.len(), 1);
    assert_eq!(out.facts[0].direction, "map-to-device-bounced");
    assert_eq!(out.facts[0].native_result, Some(-1));
    let mut registry = CorrelationRegistry::new();
    admit_dma_hooks(&mut registry).expect("dma hooks admit");
    let opened = registry
        .normalize(bounce("op-fail-1", "d000001", 1), "ring")
        .expect("attempt opens pending");
    assert!(paired(&opened));
    let copied = registry
        .normalize(outer_copy("op-fail-1", 2), "ring")
        .expect("copy normalizes under pending");
    assert!(paired(&copied), "copy pairs under the pending op");
    let failed = registry
        .normalize(outer_map("op-fail-1", false, "", 3), "ring")
        .expect("failure normalizes");
    assert!(paired(&failed));
    assert_eq!(
        registry.active_count(),
        0,
        "a failed outer mints no mapping"
    );
    assert!(
        paired(&copied),
        "the copy keeps its pairing through the failure"
    );
}

#[test]
fn dma_coherent_never_auto_shared() {
    // Alloc/free cycles alone (the W4 shape) carry no
    // host-sharing claim: sharing needs queue-use or
    // bounce evidence beside them.
    let input = op_input(
        vec![
            op(11, DM_OP_ALLOC, 8192, 100, 150, 0, 0),
            OpCompletion {
                token: 0,
                kind: DM_OP_FREE,
                entry_ns: 200,
                exit_ns: 250,
                ordinal: 1,
                ..op(11, DM_OP_ALLOC, 8192, 100, 150, 0, 0)
            },
        ],
        Vec::new(),
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 2);
    assert_eq!(out.facts.len(), 2);
    for fact in &out.facts {
        assert_eq!(fact.peer_class, "none-observed");
        fact.validate().expect("coherent fact validates");
    }
    assert_eq!(out.facts[0].direction, "alloc-to-device-direct");
    assert_eq!(out.facts[1].direction, "free-to-device-unknown");
    // No queue-side input exists anymore: sharing is
    // purely operation-specific (bounce-derived), so
    // queue observations beside these cycles — recorded
    // separately as unattributed co-occurrence — cannot
    // promote them. The resolver input carries no queue
    // leg at all.
    let beside = op_input(vec![op(11, DM_OP_ALLOC, 8192, 100, 150, 0, 0)], Vec::new());
    let out = resolve_dma_operations(&beside);
    assert_eq!(out.facts[0].peer_class, "none-observed");
}

#[test]
fn dma_silent_device_never_private() {
    // Queue-use with zero dma/tp activity (the W5 shape)
    // reads path-unknown with the queue
    // shared-via-descriptors; silence is never private.
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_USE, DM_USE_ADD, 100, 100, 0),
        queue(5, 1, DM_QUEUE_USE, DM_USE_COMPLETE, 110, 110, 1),
        queue(5, 1, DM_QUEUE_USE, DM_USE_KICK, 120, 120, 2),
        queue(5, 1, DM_QUEUE_USE, DM_USE_NOTIFY, 130, 130, 3),
    ]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.objects.len(), 1);
    let object = &out.objects[0];
    assert_eq!(object.object_class, "queue");
    assert_eq!(object.generation, 1);
    // Use-before-create mints the pre-existing line; the
    // create is never invented.
    assert_eq!(object.state, DM_STATE_PRE_EXISTING);
    assert_eq!(object.lifecycle_status, "live");
    object.validate().expect("queue object validates");
    // One windowed use fact per (queue, window): counts
    // only, path-unknown, shared-via-descriptors.
    assert_eq!(out.facts.len(), 1);
    let fact = &out.facts[0];
    assert_eq!(fact.kind, DM_FACT_QUEUE_USE_WINDOW);
    assert_eq!(fact.direction, "uses-unknown");
    assert_eq!(fact.numbers, FactNumbers::Uses(4));
    assert_eq!(fact.peer_class, "device");
    assert_eq!(fact.native_result, None);
    fact.validate().expect("use-window fact validates");
    assert!(
        !format!("{fact:?}").contains("private"),
        "silence is never private"
    );
}

#[test]
fn dma_queue_create_use_retire_lifecycle() {
    // Create/use/retire transitions resolve onto one line
    // with per-transition facts and a windowed use fact.
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_CREATE, 0, 100, 120, 0),
        queue(5, 1, DM_QUEUE_USE, DM_USE_ADD, 200, 200, 1),
        queue(5, 1, DM_QUEUE_USE, DM_USE_COMPLETE, 210, 210, 2),
        queue(5, 1, DM_QUEUE_RETIRE, 0, 300, 300, 3),
    ]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.objects.len(), 1);
    assert_eq!(out.objects[0].state, DM_STATE_RETIRED);
    assert_eq!(out.objects[0].lifecycle_status, "released");
    let kinds: Vec<&str> = out.facts.iter().map(|fact| fact.kind.as_str()).collect();
    assert_eq!(
        kinds,
        vec![
            DM_FACT_QUEUE_TRANSITION,
            DM_FACT_QUEUE_TRANSITION,
            DM_FACT_QUEUE_USE_WINDOW
        ]
    );
    assert_eq!(out.facts[0].direction, "create");
    assert_eq!(out.facts[1].direction, "retire");
    for fact in &out.facts[..2] {
        let queue = FactNumbers::Queue {
            device_index: 0,
            queue_index: 1,
            queue_size: Some(256),
        };
        assert_eq!(fact.numbers, queue);
    }
    for fact in &out.facts {
        fact.validate().expect("queue fact validates");
    }
}

#[test]
fn a_queue_size_that_was_not_seen_is_null() {
    let retired = queue(5, 1, DM_QUEUE_RETIRE, 0, 300, 300, 0);
    let too_large = QueueObservation {
        num: u16::MAX,
        num_saturated: true,
        ..queue(6, 1, DM_QUEUE_CREATE, 0, 310, 320, 1)
    };
    let out = resolve_dma_queues(&queue_input(vec![retired, too_large]));
    assert_eq!(out.facts.len(), 2);
    for fact in &out.facts {
        fact.validate().expect("queue fact validates");
        let FactNumbers::Queue { queue_size, .. } = fact.numbers else {
            panic!("{fact:?}");
        };
        assert_eq!(queue_size, None);
    }
}

#[test]
fn only_a_call_with_a_scatter_list_has_entries() {
    let page = op(9, DM_OP_MAP, 4096, 100, 150, 0, 0);
    let list = OpCompletion {
        nents: 3,
        ..op(9, DM_OP_UNMAP, 4096, 200, 200, 0, 1)
    };
    let out = resolve_dma_operations(&op_input(vec![page, list], Vec::new()));
    let numbers: Vec<_> = out.facts.iter().map(|fact| fact.numbers.clone()).collect();
    assert_eq!(numbers, [FactNumbers::None, FactNumbers::Entries(3)]);
}

#[test]
fn dma_queue_reuse_mints_new_generation() {
    // Create-after-retire of the same pair mints
    // (token, gen+1) on the same token; the older
    // generation keeps its terminal state.
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_CREATE, 0, 100, 120, 0),
        queue(5, 1, DM_QUEUE_RETIRE, 0, 200, 200, 1),
        queue(5, 2, DM_QUEUE_CREATE, 0, 300, 320, 2),
        queue(5, 2, DM_QUEUE_USE, DM_USE_ADD, 400, 400, 3),
    ]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.objects.len(), 2);
    assert_eq!(out.objects[0].generation, 1);
    assert_eq!(out.objects[0].state, DM_STATE_RETIRED);
    assert_eq!(out.objects[1].generation, 2);
    assert_eq!(out.objects[1].state, DM_STATE_ACTIVE);
    assert_eq!(out.objects[0].object_token, out.objects[1].object_token);
}

#[test]
fn dma_created_idle_without_use() {
    // Created with no use in the window stays idle: no
    // use observed, no sharing evidenced.
    let input = queue_input(vec![queue(5, 1, DM_QUEUE_CREATE, 0, 100, 120, 0)]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.objects.len(), 1);
    assert_eq!(out.objects[0].state, DM_STATE_IDLE);
    assert_eq!(out.objects[0].lifecycle_status, "created");
    assert_eq!(out.facts.len(), 1);
    assert_eq!(out.facts[0].kind, DM_FACT_QUEUE_TRANSITION);
    assert_eq!(out.facts[0].peer_class, "none-observed");
}

#[test]
fn dma_unlinked_use_never_mints() {
    // A use event whose token no line owns mints its own
    // pre-existing line: use-before-create is not
    // unlinked, and it never merges or borrows.
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_CREATE, 0, 100, 120, 0),
        queue(9, 1, DM_QUEUE_USE, DM_USE_ADD, 200, 200, 1),
    ]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.objects.len(), 2);
    let stray = out
        .objects
        .iter()
        .find(|object| object.object_token == "q-9")
        .expect("stray token keeps its own pre-existing line");
    assert_eq!(stray.state, DM_STATE_PRE_EXISTING);
    assert_eq!(out.unlinked, 0, "use-before-create is not unlinked");
    // A use that names a retired generation joins the
    // retired line exactly: the token resolves, so the
    // event is attributed, and a use never unretires —
    // post-del traffic stays visible as counts on the
    // retired line (the teardown anomaly signal).
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_CREATE, 0, 100, 120, 0),
        queue(5, 1, DM_QUEUE_RETIRE, 0, 200, 200, 1),
        queue(5, 2, DM_QUEUE_CREATE, 0, 300, 320, 2),
        queue(5, 1, DM_QUEUE_USE, DM_USE_ADD, 400, 400, 3),
    ]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.unlinked, 0, "a resolved token joins");
    assert_eq!(out.objects.len(), 2);
    let retired = out
        .objects
        .iter()
        .find(|object| object.generation == 1)
        .expect("retired line persists");
    assert_eq!(retired.state, DM_STATE_RETIRED);
    let of_first = |fact: &&ExposureFact| fact.generation == 1 && fact.semantics == "state";
    let uses: Vec<_> = out
        .facts
        .iter()
        .filter(of_first)
        .map(|f| f.numbers.clone())
        .collect();
    assert_eq!(uses, [FactNumbers::Uses(1)]);
    // A queue made again without a hook on its creation: the
    // probe gives the use the next generation.
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_USE, DM_USE_ADD, 100, 100, 0),
        queue(5, 1, DM_QUEUE_RETIRE, 0, 200, 200, 1),
        queue(5, 2, DM_QUEUE_USE, DM_USE_ADD, 300, 300, 2),
    ]);
    let out = resolve_dma_queues(&input);
    let states: Vec<_> = out
        .objects
        .iter()
        .map(|o| (o.generation, o.state.as_str()))
        .collect();
    assert_eq!(states, [(1, DM_STATE_RETIRED), (2, DM_STATE_PRE_EXISTING)]);
    // Retention overflow stays unlinked unknown: past the
    // line cap no line can mint, so the sample is counted
    // and never borrows a sibling line.
    let mut observations = Vec::new();
    for token in 0..=(DMA_MAX_LINES as u64) {
        observations.push(queue(
            1000 + token,
            1,
            DM_QUEUE_USE,
            DM_USE_ADD,
            100,
            100,
            token,
        ));
    }
    let out = resolve_dma_queues(&queue_input(observations));
    assert_eq!(out.objects.len(), DMA_MAX_LINES);
    assert_eq!(out.unlinked, 1);
}

#[test]
fn dma_sg_with_subsize_attempts_resolves_unknown() {
    // W4 shape: a 12,288-byte sg op with three forced
    // 4,096-byte attempts inside its window. Segment
    // attribution is insufficient (no equal-size
    // singleton), so the op resolves unknown — the
    // absence of an equal-size attempt is never proof
    // of direct.
    let mut completion = op(9, DM_OP_MAP, 12288, 100, 150, 0, 0);
    completion.nents = 3;
    let input = op_input(
        vec![completion],
        vec![
            attempt("op-sg-a", 4096, 105, 120),
            attempt("op-sg-b", 4096, 121, 135),
            attempt("op-sg-c", 4096, 136, 145),
        ],
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.operations[0].attempt, None);
    assert_eq!(out.facts[0].direction, "map-to-device-unknown");
}

#[test]
fn dma_unselected_attempt_source_resolves_unknown() {
    // Zero attempts with the attempt source unselected
    // (standalone dma): no coverage, so unknown — only
    // an authoritative empty attempt stream (the W3
    // shape) resolves direct.
    let mut input = op_input(vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)], Vec::new());
    input.attempt_coverage = false;
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.facts[0].direction, "map-to-device-unknown");
}

#[test]
fn dma_size_mismatched_overlap_resolves_unknown() {
    // An overlapping attempt of a different size is
    // unattributed bounce evidence, not proof of direct.
    let input = op_input(
        vec![op(9, DM_OP_MAP, 8192, 100, 150, 0, 0)],
        vec![attempt("op-x", 4096, 105, 145)],
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.operations[0].attempt, None);
}

#[test]
fn dma_join_asymmetric_overlap_stays_unlinked() {
    // A overlaps X and Y while B overlaps only Y: a
    // reverse-degree filter must not discard Y and link
    // A-X. The bidirectional singleton runs over the
    // FULL eligible relation (A has two candidates, Y
    // has two completions), so nothing links and both
    // stay unknown.
    let completions = vec![
        op(9, DM_OP_MAP, 4096, 100, 150, 0, 0),
        op(10, DM_OP_MAP, 4096, 135, 160, 0, 1),
    ];
    let attempts = vec![
        attempt("op-x", 4096, 105, 120),
        attempt("op-y", 4096, 130, 145),
    ];
    assert_eq!(
        link_attempts(&completions, &attempts),
        vec![None, None],
        "asymmetric overlap links nothing"
    );
    let out = resolve_dma_operations(&op_input(completions, attempts));
    assert_eq!(out.operations.len(), 2);
    for (operation, fact) in out.operations.iter().zip(&out.facts) {
        assert_eq!(path(fact), DM_PATH_UNKNOWN);
        assert_eq!(operation.attempt, None);
    }
}

#[test]
fn dma_sparse_join_keeps_all_separated_bounces() {
    // 1,100 disjoint equal-size windows, each with a unique, strictly
    // interior attempt. Unrelated time ranges must not consume the budget.
    let mut completions = Vec::new();
    let mut attempts = Vec::new();
    for i in 0..1100u64 {
        let at = 100 + i * 10;
        completions.push(op(1000 + i, DM_OP_MAP, 4096, at, at + 5, 0, i));
        attempts.push(attempt(&format!("op-t{i}"), 4096, at + 1, at + 4));
    }
    let join = memveil::capture::dma_ledger::link_attempts_bounded(&completions, &attempts, 2200);
    assert!(
        !join.truncated,
        "one forward and reverse visit per pair suffices"
    );
    let short = memveil::capture::dma_ledger::link_attempts_bounded(&completions, &attempts, 2199);
    assert!(short.truncated);
    assert!(short.links.iter().all(Option::is_none));
    let mut input = op_input(completions, attempts);
    input.window_start_ns = 50;
    input.window_end_ns = 100_000;
    let out = resolve_dma_operations(&input);
    assert!(
        !out.join_truncated,
        "non-overlapping intervals spend no pair budget"
    );
    assert_eq!(out.operations.len(), 1100);
    for (i, operation) in out.operations.iter().enumerate() {
        assert_eq!(path(&out.facts[i]), DM_PATH_BOUNCED);
        assert_eq!(
            operation.attempt.as_deref(),
            Some(format!("op-t{i}").as_str())
        );
    }
}

#[test]
fn unknown_size_never_joins_and_is_never_zero() {
    let unknown = OpCompletion {
        size_bytes: Err("scatter-list-too-long"),
        ..op(9, DM_OP_MAP, 0, 100, 150, 0, 0)
    };
    // The attempt lies in the window of the unknown one alone: no size
    // agrees, so nothing links, and the overlap still stops "direct".
    let alone = op_input(vec![unknown.clone()], vec![attempt("op-a", 4096, 105, 145)]);
    let out = resolve_dma_operations(&alone);
    assert_eq!(out.operations[0].attempt, None);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.facts[0].length_bytes, None);
    assert_eq!(out.facts[0].length_bytes_reason, "scatter-list-too-long");
    out.facts[0].validate().expect("an unknown size validates");
    // An attempt of zero bytes is no match either.
    assert_eq!(
        link_attempts(
            std::slice::from_ref(&unknown),
            &[attempt("op-z", 0, 105, 145)]
        ),
        vec![None]
    );
    // The unknown one may be the bounced one, so the known one of the
    // same size does not take the attempt.
    let known = op(10, DM_OP_MAP, 4096, 100, 150, 0, 1);
    assert_eq!(
        link_attempts(
            &[known.clone(), unknown],
            &[attempt("op-a", 4096, 105, 145)]
        ),
        vec![None, None]
    );
    assert_eq!(
        link_attempts(&[known], &[attempt("op-a", 4096, 105, 145)]),
        vec![Some(0)]
    );
}

#[test]
fn dma_index_agrees_with_materialized_overlap_relation() {
    use memveil::capture::dma_ledger::link_attempts_bounded;

    // Deterministic shapes include tied stamps, point intervals, mixed sizes,
    // nested intervals and input in arbitrary order. A small full-matrix
    // oracle uses original ordinals and computes both degrees independently.
    let mut random = 17u64;
    let mut draw = |bound| {
        random = random.wrapping_mul(6364136223846793005).wrapping_add(1);
        (random >> 33) % bound
    };
    for _ in 0..256 {
        let completions: Vec<_> = (0..draw(9))
            .map(|ordinal| {
                let begin = 100 + draw(11);
                op(
                    5 + ordinal,
                    DM_OP_MAP,
                    4096 * (1 + draw(2)),
                    begin,
                    begin + draw(12),
                    0,
                    ordinal,
                )
            })
            .collect();
        let attempts: Vec<_> = (0..draw(9))
            .map(|ordinal| {
                let begin = 100 + draw(11);
                attempt(
                    &format!("a-{ordinal}"),
                    4096 * (1 + draw(2)),
                    begin,
                    begin + draw(12),
                )
            })
            .collect();
        let mut forward = vec![vec![]; completions.len()];
        let mut reverse = vec![0; attempts.len()];
        let mut overlaps = vec![false; completions.len()];
        for (i, completion) in completions.iter().enumerate() {
            for (j, attempt) in attempts.iter().enumerate() {
                if attempt.entry_ns >= completion.exit_ns || completion.entry_ns >= attempt.exit_ns
                {
                    continue;
                }
                overlaps[i] = true;
                if completion.size_bytes == Ok(attempt.requested_bytes) {
                    forward[i].push(j);
                    reverse[j] += 1;
                }
            }
        }
        let links = forward
            .iter()
            .map(|row| match row.as_slice() {
                [j] if reverse[*j] == 1 => Some(*j),
                _ => None,
            })
            .collect::<Vec<_>>();
        let indexed = link_attempts_bounded(&completions, &attempts, 1000);
        assert!(!indexed.truncated);
        assert_eq!(indexed.any_overlap, overlaps);
        assert_eq!(indexed.links, links);
    }
}

#[test]
fn dma_join_truncation_forces_unknown() {
    // Every one of 1,100 operations overlaps every attempt,
    // but no sizes match. The real candidate work exceeds
    // the budget: every operation remains unknown.
    let mut completions = Vec::new();
    let mut attempts = Vec::new();
    for i in 0..1100u64 {
        completions.push(op(1000 + i, DM_OP_MAP, 4096, 100, 4_000, 0, i));
        attempts.push(attempt(&format!("op-t{i}"), 2048, 1000 + i, 1001 + i));
    }
    let mut input = op_input(completions, attempts);
    input.window_start_ns = 50;
    input.window_end_ns = 100_000;
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1100);
    assert!(out.join_truncated, "the budget exhaustion flags");
    for (operation, fact) in out.operations.iter().zip(&out.facts) {
        assert_eq!(path(fact), DM_PATH_UNKNOWN);
        assert_eq!(operation.attempt, None);
    }
    // Join exhaustion degrades fact quality like
    // transport loss: the relation
    // is unproven, so detail and identity read
    // partial on every fact.
    assert_eq!(out.facts.len(), 1100);
    for fact in &out.facts {
        assert_eq!(fact.quality[0].status, "partial");
        assert_eq!(fact.quality[2].status, "partial");
    }
    // Small inputs never truncate: the exact join still
    // links a clean singleton through the bounded path.
    assert!(!resolve_dma_operations(&op_input(vec![], vec![])).join_truncated);
}

#[test]
fn dma_ambiguous_outer_stays_unlinked() {
    // Concurrent identical ops (non-singleton candidate
    // set) stay unlinked with wire-derived status:
    // ambiguous joins fail, exactly like B4.
    let input = op_input(
        vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)],
        vec![
            attempt("op-a", 4096, 105, 145),
            attempt("op-b", 4096, 110, 140),
        ],
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.operations[0].attempt, None);
    assert_eq!(out.facts[0].direction, "map-to-device-unknown");
}

#[test]
fn dma_release_never_inherits_mapping() {
    // Releases carry no opaque mapping identity on the
    // wire, so even a same-shape release stays
    // unlinked-unknown: it never inherits (or consumes)
    // an observed mapping. A second same-shape release
    // (the unrelated pre-existing mapping's unmap) is
    // equally unlinked — no pairing, no consumption.
    let input = op_input(
        vec![
            op(9, DM_OP_MAP, 4096, 100, 150, 0, 0),
            OpCompletion {
                token: 0,
                kind: DM_OP_UNMAP,
                entry_ns: 200,
                exit_ns: 210,
                ordinal: 1,
                ..op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)
            },
            OpCompletion {
                token: 0,
                kind: DM_OP_UNMAP,
                entry_ns: 220,
                exit_ns: 230,
                ordinal: 2,
                ..op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)
            },
        ],
        Vec::new(),
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 3);
    for release in &out.operations[1..] {
        assert_eq!(release.mapping_token, None);
        assert_ne!(
            release.operation_id, out.operations[0].operation_id,
            "a release never joins a mapping's operation"
        );
    }
    assert_eq!(out.facts[1].direction, "unmap-to-device-unknown");
    assert_eq!(out.facts[2].direction, "unmap-to-device-unknown");
    // A dangling release (no live mapping) stays
    // unlinked-unknown, never erasure or reprivatization.
    let input = op_input(
        vec![OpCompletion {
            token: 0,
            kind: DM_OP_UNMAP,
            ..op(0, DM_OP_MAP, 4096, 200, 210, 0, 0)
        }],
        Vec::new(),
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
}

#[test]
fn dma_transport_loss_voids_direct() {
    // A settled attempt stream with zero attempts and
    // zero overlaps still resolves unknown when the
    // input carries transport loss:
    // the classifier voids coverage on loss, so a
    // lossy stream never resolves direct.
    let mut input = op_input(vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)], Vec::new());
    input.transport_loss = true;
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.facts[0].direction, "map-to-device-unknown");
}

#[test]
fn dma_lossy_singleton_never_mints_bounced() {
    // Two same-size overlapping maps race one bounce
    // window, but the dma stream loses the completion
    // that actually bounced — the surviving attempt
    // looks like a singleton against the other map.
    // The candidate relation is incomplete, so the
    // survivor resolves unknown with its own id and
    // the wire outcome: a singleton mints a positive
    // association only over a settled stream and a
    // complete relation, never from the link alone.
    // An unsettled attempt stream refuses the
    // singleton the same way.
    for lossy in [
        OpInput {
            transport_loss: true,
            ..op_input(
                vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)],
                vec![attempt("op-survivor", 4096, 105, 145)],
            )
        },
        OpInput {
            attempt_coverage: false,
            ..op_input(
                vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)],
                vec![attempt("op-survivor", 4096, 105, 145)],
            )
        },
    ] {
        let out = resolve_dma_operations(&lossy);
        assert_eq!(out.operations.len(), 1);
        let operation = &out.operations[0];
        assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
        assert_eq!(operation.operation_id, "op-dm-0");
        assert_eq!(operation.attempt, None);
        assert_eq!(out.facts.len(), 1);
        assert_eq!(out.facts[0].direction, "map-to-device-unknown");
        assert_eq!(out.facts[0].peer_class, "none-observed");
    }
    // The settled twin keeps the positive control: a
    // singleton over a settled stream and a complete
    // relation still links bounced (the W2 shape).
    let out = resolve_dma_operations(&op_input(
        vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)],
        vec![attempt("op-survivor", 4096, 105, 145)],
    ));
    assert_eq!(path(&out.facts[0]), DM_PATH_BOUNCED);
    assert_eq!(out.operations[0].operation_id, "op-survivor");
}

#[test]
fn dma_failed_close_degrades_fact_terminal_quality() {
    // A failed close degrades terminal quality on
    // every fact, ops and queues alike: an
    // unsettled cutoff proves no terminal
    // evidence, mirroring the source coverage row. A
    // settled close keeps the complete block.
    let mut ops = op_input(vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)], Vec::new());
    ops.close_ok = false;
    let out = resolve_dma_operations(&ops);
    assert_eq!(out.facts.len(), 1);
    assert_eq!(out.facts[0].quality[4].status, "partial");
    let mut queues = queue_input(vec![queue(5, 1, DM_QUEUE_CREATE, 0, 100, 120, 0)]);
    queues.close_ok = false;
    let out = resolve_dma_queues(&queues);
    assert_eq!(out.facts.len(), 1);
    assert_eq!(out.facts[0].quality[4].status, "partial");
    let out = resolve_dma_operations(&op_input(
        vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)],
        Vec::new(),
    ));
    assert_eq!(out.facts[0].quality[4].status, "complete_for_scope");
    let out = resolve_dma_queues(&queue_input(vec![queue(
        5,
        1,
        DM_QUEUE_CREATE,
        0,
        100,
        120,
        0,
    )]));
    assert_eq!(out.facts[0].quality[4].status, "complete_for_scope");
}

#[test]
fn dma_window_edges_drop_counted() {
    let mut input = op_input(
        vec![
            op(9, DM_OP_MAP, 4096, 49, 60, 0, 0),
            op(9, DM_OP_MAP, 4096, 60, 1000, 0, 1),
            op(9, DM_OP_MAP, 4096, 60, 999, 0, 2),
        ],
        Vec::new(),
    );
    input.window_start_ns = 50;
    input.window_end_ns = 1000;
    let out = resolve_dma_operations(&input);
    assert_eq!(out.dropped_out_of_window, 2);
    assert_eq!(out.operations.len(), 1);
    let input = queue_input(vec![
        queue(5, 1, DM_QUEUE_CREATE, 0, 49, 60, 0),
        queue(5, 1, DM_QUEUE_CREATE, 0, 60, 999, 1),
    ]);
    let out = resolve_dma_queues(&input);
    assert_eq!(out.dropped_out_of_window, 1);
    assert_eq!(out.objects.len(), 1);
}
