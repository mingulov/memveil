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
    BounceAttempt, Bounced, DM_CALLER_UNOBSERVED, DM_FACT_DMA_OPERATION, DM_FACT_QUEUE_TRANSITION,
    DM_FACT_QUEUE_USE_WINDOW, DM_NAMESPACE_GPHYS, DM_OP_ALLOC, DM_OP_FREE, DM_OP_MAP, DM_OP_UNMAP,
    DM_PATH_BOUNCED, DM_PATH_DIRECT, DM_PATH_UNKNOWN, DM_QUEUE_CREATE, DM_QUEUE_RETIRE,
    DM_QUEUE_USE, DM_STATE_ACTIVE, DM_STATE_IDLE, DM_STATE_PRE_EXISTING, DM_STATE_RETIRED,
    DM_USE_ADD, DM_USE_COMPLETE, DM_USE_KICK, DM_USE_NOTIFY, DMA_MAX_LINES, OpCompletion, OpInput,
    QueueInput, QueueObservation, admit_dma_hooks, link_attempts, resolve_dma_operations,
    resolve_dma_queues,
};
use memveil::model::event::Event;
use memveil::model::exposure::{ExposureFact, FactNumbers};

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
        list: false,
        thread: 7,
        entry_ns,
        exit_ns,
        result,
        ordinal,
    }
}

fn attempt(operation_id: &str, requested_bytes: u64, at_ns: u64) -> BounceAttempt {
    BounceAttempt {
        operation_id: operation_id.to_string(),
        requested_bytes,
        at_ns,
        thread: 7,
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
fn dma_hooks_are_admitted_under_their_namespace() {
    assert_eq!(DM_NAMESPACE_GPHYS, "gphys");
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
        vec![attempt("op-bounce-1", 4096, 105)],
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
}

#[test]
fn a_bounce_belongs_to_the_call_that_its_thread_was_in() {
    let call = |thread, entry_ns, exit_ns, ordinal| OpCompletion {
        thread,
        ..op(9, DM_OP_MAP, 4096, entry_ns, exit_ns, 0, ordinal)
    };
    let bounce = |thread, at_ns, requested_bytes| BounceAttempt {
        thread,
        ..attempt("op-a", requested_bytes, at_ns)
    };
    let one = [call(7, 100, 150, 0)];
    for (thread, at, bytes, want) in [
        (7, 100, 4096, Bounced::By(0)),
        (7, 150, 4096, Bounced::By(0)),
        (7, 99, 4096, Bounced::No),
        (7, 151, 4096, Bounced::No),
        // At the same time, but another thread.
        (8, 120, 4096, Bounced::No),
        // Not what this call asked for.
        (7, 120, 2048, Bounced::Odd),
    ] {
        assert_eq!(link_attempts(&one, &[bounce(thread, at, bytes)]), [want]);
    }
    let twice = [bounce(7, 110, 4096), bounce(7, 120, 4096)];
    assert_eq!(link_attempts(&one, &twice), [Bounced::Odd]);
    // Two processors at the same time, and an interrupt inside a call.
    let calls = [
        call(7, 100, 200, 0),
        call(8, 100, 200, 1),
        call(7, 120, 160, 2),
        call(9, 100, 200, 3),
    ];
    let bounces = [
        bounce(7, 190, 4096),
        bounce(7, 130, 4096),
        bounce(8, 130, 4096),
    ];
    assert_eq!(
        link_attempts(&calls, &bounces),
        [Bounced::By(0), Bounced::By(2), Bounced::By(1), Bounced::No]
    );
    // A release and a call of unknown start take none.
    let mut others = [call(7, 100, 200, 0), call(7, 0, 200, 1)];
    others[0].kind = DM_OP_UNMAP;
    assert_eq!(link_attempts(&others, &bounces), [Bounced::No; 2]);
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
        vec![attempt("op-fail-1", 4096, 105)],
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
fn a_scatter_list_that_bounced_in_parts_bounced() {
    let list = |size_bytes| OpCompletion {
        size_bytes,
        nents: 3,
        list: true,
        ..op(9, DM_OP_MAP, 0, 100, 150, 0, 0)
    };
    let parts = vec![attempt("op-sg-a", 4096, 105), attempt("op-sg-b", 4096, 121)];
    for size in [Ok(12288), Ok(8192), Err("scatter-list-too-long")] {
        let out = resolve_dma_operations(&op_input(vec![list(size)], parts.clone()));
        assert_eq!(out.operations[0].attempt.as_deref(), Some("op-sg-a"));
        assert_eq!(out.operations[0].hook, "fexit:dma_map_sg_attrs");
        assert_eq!(out.facts[0].direction, "map-to-device-bounced");
        assert_eq!(out.facts[0].length_bytes, size.ok());
        out.facts[0].validate().expect("a bounced list validates");
    }
    // More than the list holds.
    let out = resolve_dma_operations(&op_input(vec![list(Ok(4096))], parts));
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.operations[0].attempt, None);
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
        vec![attempt("op-x", 4096, 105)],
    );
    let out = resolve_dma_operations(&input);
    assert_eq!(out.operations.len(), 1);
    assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
    assert_eq!(out.operations[0].attempt, None);
}

#[test]
fn an_unknown_size_is_never_zero() {
    let unknown = OpCompletion {
        size_bytes: Err("scatter-list-too-long"),
        list: true,
        ..op(9, DM_OP_MAP, 0, 100, 150, 0, 0)
    };
    let out = resolve_dma_operations(&op_input(vec![unknown], Vec::new()));
    assert_eq!(path(&out.facts[0]), DM_PATH_DIRECT);
    assert_eq!(out.facts[0].length_bytes, None);
    assert_eq!(out.facts[0].length_bytes_reason, "scatter-list-too-long");
    out.facts[0].validate().expect("an unknown size validates");
}

#[test]
fn a_release_names_its_mapping_only_when_that_is_recorded() {
    let map = |token, ordinal| op(token, DM_OP_MAP, 4096, 100, 150, 0, ordinal);
    let unmap = |token, ordinal| op(token, DM_OP_UNMAP, 4096, 200, 200, 0, ordinal);
    let tokens = |input: &OpInput| {
        let out = resolve_dma_operations(input);
        let releases = out.operations.iter().zip(&out.facts);
        let releases = releases.filter(|(operation, _)| operation.kind == DM_OP_UNMAP);
        let tokens = releases.map(|(operation, fact)| {
            assert_eq!(fact.direction, "unmap-to-device-unknown");
            assert_eq!(operation.attempt, None);
            operation.mapping_token
        });
        tokens.collect::<Vec<_>>()
    };
    // The second one is not known to the probe, the third belongs to a map
    // before the recording, the last is a repeat.
    let mut input = op_input(
        vec![
            map(9, 0),
            map(10, 1),
            unmap(10, 2),
            unmap(0, 3),
            unmap(8, 4),
            unmap(9, 5),
            unmap(9, 6),
        ],
        Vec::new(),
    );
    assert_eq!(tokens(&input), [Some(10), None, None, Some(9), None]);
    // The map of a release may be the record that is missing.
    input.transport_loss = true;
    assert_eq!(tokens(&input), [None; 5]);
    // A failed map has nothing to give back.
    let mut failed = map(9, 0);
    failed.result = -1;
    assert_eq!(
        tokens(&op_input(vec![failed, unmap(9, 1)], Vec::new())),
        [None]
    );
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
fn a_seen_bounce_counts_also_when_records_are_missing() {
    // The bounce is in the call's own thread, so no lost record can own it.
    // Without one, the lost record may have been it.
    let good = op_input(vec![op(9, DM_OP_MAP, 4096, 100, 150, 0, 0)], Vec::new());
    for lossy in [
        OpInput {
            transport_loss: true,
            ..good.clone()
        },
        OpInput {
            attempt_coverage: false,
            ..good
        },
    ] {
        let out = resolve_dma_operations(&lossy);
        assert_eq!(path(&out.facts[0]), DM_PATH_UNKNOWN);
        assert_eq!(out.operations[0].operation_id, "op-dm-0");
        let out = resolve_dma_operations(&OpInput {
            attempts: vec![attempt("op-seen", 4096, 105)],
            ..lossy
        });
        assert_eq!(path(&out.facts[0]), DM_PATH_BOUNCED);
        assert_eq!(out.operations[0].operation_id, "op-seen");
    }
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
