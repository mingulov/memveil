// SPDX-License-Identifier: GPL-3.0-or-later
//! Buffers ledger pins (§13 pins 1-10): the classifier contract
//! as failing-before-producer tests, each with its named killer.
//!
//! Killer index (K-series, unit-level; each killer is a named
//! transformation whose kill assertion the pin must trip):
//! K1 `drop-fd-join`, K2 `release-on-first-close`, K3
//! `put-as-destruction`, K4 `attach-moves-object`, K5
//! `result-ignored`, K6 `udmabuf-promoted`, K7 `count-verdict`,
//! K8 `recycle-merges-tags`, K9 `scan-releases`, K10
//! `skip-malformed`. (K11 `dma-pairing-reference` trips the
//! birth ban in `tests/buffers_ban.rs`.)
//!
//! Trip ledger: K1/K2/K6/K8/K10 trip through committed
//! killer-input tests (`kill*` below: the pin's positive
//! fails under the killer input and the killed outcome is
//! asserted, so every suite run re-trips them). K3/K4/K5/K7/K9
//! are implementation mutants whose kill assertions are the
//! pins' own negative assertions; each was verified by running
//! its pin against the killer-mutated resolver (mutate,
//! observe FAIL, revert).

use memveil::capture::buffer_ledger::{
    AllocationJoinReason, BufferObservation, BuffersInput, EdgeObservation, ScanInput,
    ScanRowInput, resolve_buffers,
};
use memveil_ebpf_common::{
    MV_BF_ATTACH, MV_BF_DETACH, MV_BF_EXPORT, MV_BF_FD_INSTALL, MV_BF_GET, MV_BF_IOCTL_ALLOC,
    MV_BF_MAP, MV_BF_MMAP, MV_BF_PUT, MV_BF_RELEASE, MV_BF_UNMAP,
};

#[allow(clippy::too_many_arguments)]
fn buffer(
    kind: u16,
    token: u64,
    generation: u64,
    ino: u64,
    heap_tag: u16,
    aux_fd: u32,
    result: i32,
    ordinal: u64,
) -> BufferObservation {
    BufferObservation {
        epoch: 1,
        token,
        generation,
        ino,
        heap_tag,
        pre_existing: false,
        kind,
        aux_fd,
        entry_ns: 1000 + ordinal * 10,
        exit_ns: 1005 + ordinal * 10,
        result,
        seq: ordinal,
        ordinal,
    }
}

#[allow(clippy::too_many_arguments)]
fn edge(
    kind: u16,
    edge_token: u64,
    token: u64,
    generation: u64,
    ino: u64,
    heap_tag: u16,
    dynamic: bool,
    result: i32,
    ordinal: u64,
) -> EdgeObservation {
    EdgeObservation {
        epoch: 1,
        edge_token,
        token,
        generation,
        ino,
        heap_tag,
        dynamic,
        pre_existing: false,
        kind,
        entry_ns: 2000 + ordinal * 10,
        exit_ns: 2005 + ordinal * 10,
        result,
        seq: ordinal,
        ordinal,
    }
}

fn scan_row(ino: u64, size: u64, tag: u16, generation: u64, token: u64) -> ScanRowInput {
    ScanRowInput {
        ino,
        size,
        tag,
        generation,
        token,
    }
}

/// Successful ioctl with a covering (enter, exit) window:
/// the C3 join needs its fd-install and export strictly
/// inside. Pins that join a triple build their ioctl here.
fn ioctl(fd: u32, ordinal: u64) -> BufferObservation {
    let mut obs = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, fd, 0, ordinal);
    obs.entry_ns = 900;
    obs.exit_ns = 2000;
    obs
}

fn input(
    buffers: Vec<BufferObservation>,
    edges: Vec<EdgeObservation>,
    scans: Vec<ScanInput>,
) -> BuffersInput {
    windowed_input(buffers, edges, scans, 0, 1_000_000)
}

fn windowed_input(
    buffers: Vec<BufferObservation>,
    edges: Vec<EdgeObservation>,
    scans: Vec<ScanInput>,
    window_start_ns: u64,
    window_end_ns: u64,
) -> BuffersInput {
    BuffersInput {
        buffers,
        edges,
        scans,
        scan_failed: false,
        edge_exhaustion: false,
        window_start_ns,
        window_end_ns,
        transport_loss: false,
        close_ok: true,
    }
}

fn complete_scan(rows: Vec<ScanRowInput>) -> ScanInput {
    stamped_scan(rows, 0)
}

fn stamped_scan(rows: Vec<ScanRowInput>, completed_ns: u64) -> ScanInput {
    windowed_scan(rows, 0, completed_ns)
}

fn windowed_scan(rows: Vec<ScanRowInput>, started_ns: u64, completed_ns: u64) -> ScanInput {
    ScanInput {
        rows,
        complete: true,
        dropped_lines: 0,
        started_ns,
        completed_ns,
    }
}

fn verdicts(resolved: &memveil::capture::buffer_ledger::ResolvedBuffers) -> Vec<String> {
    resolved
        .facts
        .iter()
        .map(|fact| fact.direction.clone())
        .collect()
}

/// Pin 1: shared-origin alloc mints `(token, 1)` with tag 1
/// (system) — export+fd+ioctl joined by (fd, window).
/// Killer K1 `drop-fd-join`: feed export+ioctl without
/// fd-install ⇒ this pin must fail (no triple join, no mint).
#[test]
fn pin1_shared_origin_alloc_mints_token_one() {
    let resolved = resolve_buffers(&input(
        vec![
            ioctl(9, 0),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 2),
        ],
        vec![],
        vec![],
    ));
    assert_eq!(resolved.lines.len(), 1);
    let line = &resolved.lines[0];
    assert_eq!((line.token, line.generation), (7, 1));
    assert_eq!(line.heap_tag, 1);
    assert!(line.born);
    assert!(line.confirmed);
    assert_eq!(line.state, "live");
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(
        verdicts.contains(&"alloc-confirmed".to_string()),
        "{verdicts:?}"
    );
    // The object persists with a live lifecycle.
    assert_eq!(resolved.objects.len(), 1);
    assert_eq!(resolved.objects[0].lifecycle_status, "live");
    assert_eq!(resolved.objects[0].object_token, "tok-7");
}

/// C3 windows: sequential allocs reusing one fd join their own
/// fd-install and export, because disjoint ioctl windows never
/// collide (the two-alloc shape).
#[test]
fn ioctl_windows_join_despite_fd_reuse() {
    let mut first = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 2);
    first.entry_ns = 900;
    first.exit_ns = 1100;
    let mut second = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 6);
    second.entry_ns = 1900;
    second.exit_ns = 2100;
    let mut export2 = buffer(MV_BF_EXPORT, 8, 1, 22222, 1, 0, 0, 4);
    export2.entry_ns = 2000;
    export2.exit_ns = 2005;
    let mut fd2 = buffer(MV_BF_FD_INSTALL, 8, 1, 22222, 1, 9, 0, 5);
    fd2.entry_ns = 2010;
    fd2.exit_ns = 2015;
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 1),
            first,
            buffer(MV_BF_RELEASE, 7, 1, 11111, 1, 0, 0, 3),
            export2,
            fd2,
            second,
            buffer(MV_BF_RELEASE, 8, 1, 22222, 1, 0, 0, 7),
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| v.as_str() == "alloc-confirmed")
            .count(),
        2,
        "{verdicts:?}"
    );
    assert_eq!(
        verdicts.iter().filter(|v| v.as_str() == "born").count(),
        2,
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 2);
    for line in &resolved.lines {
        assert_eq!(line.state, "released");
        assert!(line.confirmed);
    }
}

/// C3 ambiguity: overlapping same-fd ioctl windows claim one
/// fd-install, so neither confirms (unknown by default).
#[test]
fn overlapping_same_fd_windows_confirm_neither() {
    let mut first = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 2);
    first.entry_ns = 900;
    first.exit_ns = 1100;
    let mut second = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 3);
    second.entry_ns = 950;
    second.exit_ns = 1150;
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 1),
            first,
            second,
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        !verdicts.contains(&"alloc-confirmed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"unknown-unjoined-fd".to_string()),
        "{verdicts:?}"
    );
    // The export still births its line; only the triple
    // confirmation is withheld.
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    // The ambiguous fd-install counts one identity failure.
    assert_eq!(resolved.identity_failures, 1);
}

/// A broad successful ioctl can contain two installs, so its forward
/// ambiguity must not disappear when checking another ioctl's singleton.
#[test]
fn asymmetric_install_window_does_not_confirm_allocation() {
    let mut narrow = ioctl(9, 0);
    narrow.exit_ns = 1030;
    let broad = ioctl(9, 4);
    let export = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1);
    let fd = buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 2);
    let unrelated = buffer(MV_BF_FD_INSTALL, 8, 1, 54321, 1, 9, 0, 3);

    let ambiguous = resolve_buffers(&input(
        vec![
            narrow.clone(),
            export.clone(),
            fd.clone(),
            unrelated.clone(),
            broad,
        ],
        vec![],
        vec![],
    ));
    let got = verdicts(&ambiguous);
    assert!(!got.iter().any(|v| v == "alloc-confirmed"), "{got:?}");
    assert!(got.iter().any(|v| v == "born"));
    assert_eq!(ambiguous.identity_failures, 1);

    let unique = resolve_buffers(&input(vec![narrow, export, fd, unrelated], vec![], vec![]));
    assert!(unique.lines[0].confirmed);
}

/// The same export can be eligible through a different install even
/// when the competing ioctl has no unique forward candidate.
#[test]
fn asymmetric_export_window_does_not_confirm_allocation() {
    let narrow = ioctl(9, 0);
    let broad = ioctl(10, 5);
    let export = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1);
    let fd = buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 2);
    let other_fd = buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 10, 0, 3);
    let unrelated = buffer(MV_BF_FD_INSTALL, 8, 1, 54321, 1, 10, 0, 4);

    let ambiguous = resolve_buffers(&input(
        vec![
            narrow.clone(),
            export.clone(),
            fd.clone(),
            other_fd.clone(),
            unrelated.clone(),
            broad.clone(),
        ],
        vec![],
        vec![],
    ));
    let got = verdicts(&ambiguous);
    assert!(!got.iter().any(|v| v == "alloc-confirmed"), "{got:?}");
    assert!(got.iter().any(|v| v == "born"));
    assert_eq!(
        ambiguous.identity_failures, 0,
        "only the export is ambiguous"
    );

    let no_alternate_lineage = BufferObservation {
        token: 9,
        ino: 45678,
        ..other_fd
    };
    let unique = resolve_buffers(&input(
        vec![narrow, export, fd, no_alternate_lineage, unrelated, broad],
        vec![],
        vec![],
    ));
    assert!(unique.lines[0].confirmed);
}

/// Pin 2: second-holder retention. The first close emits
/// nothing and the mapping stays valid; release lands only
/// after the last close (R1).
/// Killer K2 `release-on-first-close`: move release to the
/// first close ⇒ this pin must fail.
#[test]
fn pin2_second_holder_retention() {
    // Two fd-installs (two holders via SCM_RIGHTS), one mmap
    // proving the mapping, then a single release at the end.
    // No release fact may appear before the last close.
    let buffers = vec![
        ioctl(9, 0),
        buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
        buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 2),
        buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 10, 0, 3),
        buffer(MV_BF_MMAP, 7, 1, 12345, 1, 0, 0, 4),
        buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 5),
    ];
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let verdicts = verdicts(&resolved);
    // Exactly one release verdict, and it is the last
    // buffer-transition verdict in ordinal order.
    let released: Vec<_> = resolved
        .facts
        .iter()
        .filter(|fact| fact.direction == "released")
        .collect();
    assert_eq!(released.len(), 1, "{verdicts:?}");
    assert_eq!(released[0].operation_id, "op-bf-5");
    // The mmap use observed while both holders were live.
    assert!(
        verdicts.contains(&"use-observed".to_string()),
        "{verdicts:?}"
    );
    // Terminal state kept on the line.
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].state, "released");
}

/// Pin 3: importer `put` before last-ref is not destruction.
/// A put without release keeps LIVE; an fd close emits
/// nothing (no wire row, so no fact).
/// Killer K3 `put-as-destruction`: treat importer put as
/// destruction ⇒ this pin must fail.
#[test]
fn pin3_put_before_last_ref_keeps_live() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_GET, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_PUT, 7, 1, 12345, 1, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    for (operation, direction) in [
        ("op-bf-1", "ref-get-observed"),
        ("op-bf-2", "ref-put-observed"),
    ] {
        let fact = resolved
            .facts
            .iter()
            .find(|f| f.operation_id == operation)
            .expect("linked kernel reference hook");
        assert_eq!(fact.direction, direction, "{verdicts:?}");
        assert_eq!(fact.native_result, Some(0));
        assert_eq!(fact.caller_class, "unobserved");
    }
    assert!(!verdicts.contains(&"released".to_string()), "{verdicts:?}");
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].state, "live");
    assert!(resolved.lines[0].born);
}

/// Pin 4: `attach` ≠ transfer. The edge mints; the object
/// state stays unchanged (R2). The attach carries the edge
/// token on the wire (the object joins by `ino`, never by
/// the token field).
/// Killer K4 `attach-moves-object`: attach mutates object
/// state ⇒ this pin must fail.
#[test]
fn pin4_attach_mints_edge_object_unchanged() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1)],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        verdicts.contains(&"edge-attached".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(resolved.edges.len(), 1);
    assert_eq!(resolved.edges[0].edge_token, 11);
    assert_eq!(resolved.edges[0].state, "attached");
    assert!(!resolved.edges[0].is_dynamic);
    // The edge binds the real object lineage (the `ino`
    // line's key), never the wire edge token.
    assert_eq!(resolved.edges[0].obj_token, 7);
    assert_eq!(resolved.edges[0].obj_gen, 1);
    // The object line is untouched by the attach: still born
    // live, no release, no state change.
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].state, "live");
    assert!(resolved.lines[0].born);
}

/// Pin 5: `mmap` ≠ success and `map` ≠ success. Result -1
/// yields USE-FAILED / MAP-FAILED with the object/edge live
/// (R3).
/// Killer K5 `result-ignored`: read mmap -1 / NULL map as
/// success ⇒ this pin must fail.
#[test]
fn pin5_result_bit_is_the_verdict() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_MMAP, 7, 1, 12345, 1, 0, -1, 1),
        ],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 2),
            edge(MV_BF_MAP, 11, 11, 1, 12345, 1, false, -1, 3),
        ],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"use-failed".to_string()), "{verdicts:?}");
    assert!(
        !verdicts.contains(&"use-observed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"edge-map-failed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"edge-mapped".to_string()),
        "{verdicts:?}"
    );
    // Both the object and the edge stay live.
    assert_eq!(resolved.lines[0].state, "live");
    assert_eq!(resolved.edges[0].state, "attached");
}

/// Pin 6: the generic-nonshared negative stays negative.
/// A udmabuf-shape birth (tag 0) yields zero positives.
/// Killer K6 `udmabuf-promoted`: promote a tag-0 row to tag
/// 1 ⇒ this pin must fail.
#[test]
fn pin6_udmabuf_stays_negative() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 99999, 0, 0, 0, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 99999, 0, 12, 0, 1),
            buffer(MV_BF_MMAP, 7, 1, 99999, 0, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    // Zero positives: every C-row join needs C1, so the
    // tag-0 lineage yields unknown arms only (C2/C4/C7).
    assert!(!verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(
        !verdicts.contains(&"alloc-confirmed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"use-observed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"unknown-origin".to_string()),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"unknown-unlinked-use".to_string()),
        "{verdicts:?}"
    );
    assert!(!resolved.lines[0].born);
    assert!(!resolved.lines[0].confirmed);
    assert_eq!(resolved.lines[0].state, "unknown");
}

/// Pin 7: refcount-only signal is insufficient. A count-only
/// input (ioctl requests without any fd/export birth) yields
/// unknown everywhere (R4, pinned negative).
/// Killer K7 `count-verdict`: count-only input yields a
/// positive ⇒ this pin must fail.
#[test]
fn pin7_count_only_input_yields_no_positive() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 0),
            buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 10, 0, 1),
        ],
        vec![],
        vec![],
    ));
    // No birth, no line, no positive of any kind.
    assert!(resolved.lines.is_empty());
    assert!(resolved.objects.is_empty());
    assert!(resolved.facts.is_empty());
    assert!(resolved.edges.is_empty());
}

/// Pin 8: ino-reuse mints `(token, gen+1)` same-tag; a tag
/// change mints fresh; the old generation keeps terminal state.
/// Killer K8 `recycle-merges-tags`: same-ino cross-tag export
/// reuses the token ⇒ this pin must fail.
#[test]
fn pin8_ino_reuse_mints_per_tag() {
    // Same-tag recycle: (7,1) released, then (7,2) reborn.
    let same_tag = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_EXPORT, 7, 2, 12345, 1, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    assert_eq!(same_tag.lines.len(), 2);
    let gen1 = same_tag
        .lines
        .iter()
        .find(|line| line.generation == 1)
        .expect("gen 1 kept");
    let gen2 = same_tag
        .lines
        .iter()
        .find(|line| line.generation == 2)
        .expect("gen 2 minted");
    assert_eq!(gen1.token, 7);
    assert_eq!(gen1.state, "released");
    assert_eq!(gen2.token, 7);
    assert_eq!(gen2.state, "live");
    // Cross-tag recycle: (7,1) released, then a FRESH token
    // (9,1) — never (7,2).
    let cross_tag = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_EXPORT, 9, 1, 12345, 0, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    assert_eq!(cross_tag.lines.len(), 2);
    assert!(
        cross_tag
            .lines
            .iter()
            .any(|line| line.token == 9 && line.generation == 1),
        "cross-tag mints fresh: {:?}",
        cross_tag.lines
    );
    assert!(
        !cross_tag
            .lines
            .iter()
            .any(|line| line.token == 7 && line.generation == 2),
        "cross-tag never reuses: {:?}",
        cross_tag.lines
    );
    let old = cross_tag
        .lines
        .iter()
        .find(|line| line.token == 7)
        .expect("old lineage kept");
    assert_eq!(old.state, "released");
}

/// Pin 9: scan disagreement never releases. C26 yields a
/// DISAGREE row with the object LIVE (R6, scan≠destroyer).
/// Killer K9 `scan-releases`: C26 input releases the object
/// ⇒ this pin must fail.
#[test]
fn pin9_scan_disagreement_never_releases() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        // A complete scan that omits the live line's ino.
        vec![complete_scan(vec![scan_row(77777, 4096, 1, 3, 5)])],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        verdicts.contains(&"scan-disagree".to_string()),
        "{verdicts:?}"
    );
    // The object stays LIVE: the scan is not a destroyer.
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].state, "live");
    assert!(!verdicts.contains(&"released".to_string()), "{verdicts:?}");
}

/// Scan silence on unknown origin: a tag-0 (C2) line is
/// not a live line, so neither a present row (no C24) nor
/// an absent row (no C26) yields a scan verdict for it.
#[test]
fn scan_silent_on_unborn_line() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 99999, 0, 0, 0, 0)],
        vec![],
        vec![
            complete_scan(vec![scan_row(99999, 4096, 0, 1, 7)]),
            complete_scan(vec![]),
        ],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        !verdicts.contains(&"scan-agree".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"scan-disagree".to_string()),
        "{verdicts:?}"
    );
    assert!(!resolved.lines[0].born);
}

/// Pin 10: a malformed iter line resolves the whole scan
/// UNKNOWN (C29, never a skipped line).
/// Killer K10 `skip-malformed`: skip the line and mark the
/// scan complete ⇒ this pin must fail.
#[test]
fn pin10_malformed_line_voids_whole_scan() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![ScanInput {
            rows: vec![scan_row(12345, 8192, 1, 1, 7)],
            complete: true,
            dropped_lines: 1,
            started_ns: 0,
            completed_ns: 0,
        }],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        verdicts.contains(&"scan-parse-failed-unknown".to_string()),
        "{verdicts:?}"
    );
    // No agreement from a parse-failed scan, even though the
    // surviving row matches the line exactly.
    assert!(
        !verdicts.contains(&"scan-agree".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"scan-disagree".to_string()),
        "{verdicts:?}"
    );
}

/// Use-before-export: mmap/get/attach on an unknown `ino`
/// mint a pre-existing line (bit0) with unknown size (C7/C11/C15).
#[test]
fn pre_existing_mints_on_use_before_export() {
    let mut mmap = buffer(MV_BF_MMAP, 7, 1, 12345, 0, 0, 0, 0);
    mmap.pre_existing = true;
    let mut get = buffer(MV_BF_GET, 8, 1, 23456, 1, 0, 0, 1);
    get.pre_existing = true;
    let resolved = resolve_buffers(&input(
        vec![mmap, get],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 34567, 1, false, 0, 2)],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| v.as_str() == "use-unknown")
            .count(),
        2,
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"edge-attached-pre-existing".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 3);
    for line in &resolved.lines {
        assert_eq!(line.state, "pre-existing");
        assert_eq!(line.size_bytes, None);
        assert!(!line.born);
    }
}

/// Exhaustion rule: clear-bit attaches resolve UNKNOWN under
/// pending-table exhaustion (never static), while set-bit
/// attaches still attach. The downgrade voids only the
/// dynamic verdict: the edge line inserts, so later map and
/// detach resolve on it instead of falsely resolving
/// C18/C22.
#[test]
fn exhaustion_window_downgrades_clear_bit_attaches() {
    let mut clean = input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1),
            edge(MV_BF_ATTACH, 12, 12, 1, 12345, 1, true, 0, 2),
            edge(MV_BF_MAP, 11, 11, 1, 12345, 1, false, 0, 3),
            edge(MV_BF_DETACH, 11, 11, 1, 12345, 1, false, 0, 4),
        ],
        vec![],
    );
    let resolved = resolve_buffers(&clean);
    assert!(
        verdicts(&resolved).contains(&"edge-attached".to_string()),
        "clear-bit attaches when clean"
    );
    clean.edge_exhaustion = true;
    let exhausted = resolve_buffers(&clean);
    let verdicts = verdicts(&exhausted);
    assert!(
        verdicts.contains(&"unknown-edge-exhaustion".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"edge-attached".to_string()),
        "{verdicts:?}"
    );
    // The set bit proves consumption and still attaches.
    assert!(
        verdicts.contains(&"edge-attached-dynamic".to_string()),
        "{verdicts:?}"
    );
    // The downgraded edge still transitions: map and detach
    // resolve on the inserted line, never C18/C22.
    assert!(
        verdicts.contains(&"edge-mapped".to_string()),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"edge-detached".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"unknown-edge-without-edge".to_string()),
        "{verdicts:?}"
    );
    // Both edges bind the real object lineage.
    assert_eq!(exhausted.edges.len(), 2);
    for line in &exhausted.edges {
        assert_eq!((line.obj_token, line.obj_gen), (7, 1));
    }
    // The downgrade carries one typed provenance item.
    assert!(
        exhausted
            .unlinked
            .iter()
            .any(|sample| sample.provenance == "edge_exhaustion_window"),
        "downgrade provenance: {:?}",
        exhausted.unlinked
    );
}

/// Edge lifecycle: attach → map → unmap → detach transitions
/// one edge terminal (kept), with detach/map/unmap on unknown
/// edges resolving UNKNOWN with `edge_without_edge`.
#[test]
fn edge_lifecycle_transitions_terminal() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1),
            edge(MV_BF_MAP, 11, 11, 1, 12345, 1, false, 0, 2),
            edge(MV_BF_UNMAP, 11, 11, 1, 12345, 1, false, 0, 3),
            edge(MV_BF_DETACH, 11, 11, 1, 12345, 1, false, 0, 4),
            edge(MV_BF_MAP, 0, 0, 0, 12345, 1, false, 0, 5),
            edge(MV_BF_UNMAP, 0, 0, 0, 12345, 1, false, 0, 6),
            edge(MV_BF_DETACH, 0, 0, 0, 12345, 1, false, 0, 7),
        ],
        vec![],
    ));
    let cycle = verdicts(&resolved);
    for want in [
        "edge-attached",
        "edge-mapped",
        "edge-unmapped",
        "edge-detached",
    ] {
        assert!(cycle.contains(&want.to_string()), "{cycle:?}");
    }
    assert_eq!(
        cycle
            .iter()
            .filter(|v| v.as_str() == "unknown-edge-without-edge")
            .count(),
        3,
        "{cycle:?}"
    );
    assert_eq!(resolved.edges.len(), 1);
    assert_eq!(resolved.edges[0].state, "detached");
    // Detach on the now-closed edge is likewise unknown.
    let again = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1),
            edge(MV_BF_DETACH, 11, 11, 1, 12345, 1, false, 0, 2),
            edge(MV_BF_DETACH, 11, 11, 1, 12345, 1, false, 0, 3),
        ],
        vec![],
    ));
    let again_verdicts = verdicts(&again);
    assert!(
        again_verdicts.contains(&"unknown-edge-without-edge".to_string()),
        "{again_verdicts:?}"
    );
}

/// Scan agreement: a complete scan row on a live line agrees
/// (C24, size authoritative from the scan); on a released
/// line it agrees terminal without re-living (C27); unknown
/// inos stay scan-only without merging (C25).
#[test]
fn scan_agreement_per_ino() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_EXPORT, 8, 1, 23456, 1, 0, 0, 1),
            buffer(MV_BF_RELEASE, 8, 1, 23456, 1, 0, 0, 2),
        ],
        vec![],
        vec![complete_scan(vec![
            scan_row(12345, 8192, 1, 1, 7),
            scan_row(23456, 4096, 1, 1, 8),
            scan_row(99999, 4096, 0, 0, 0),
        ])],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"scan-agree".to_string()), "{verdicts:?}");
    assert!(
        verdicts.contains(&"scan-agree-terminal".to_string()),
        "{verdicts:?}"
    );
    assert!(verdicts.contains(&"scan-only".to_string()), "{verdicts:?}");
    // Sizes are authoritative from the scan only.
    let live = resolved
        .lines
        .iter()
        .find(|line| line.ino == 12345)
        .expect("live line");
    assert_eq!(live.size_bytes, Some(8192));
    // The released line never re-lives.
    let terminal = resolved
        .lines
        .iter()
        .find(|line| line.ino == 23456)
        .expect("terminal line");
    assert_eq!(terminal.state, "released");
    // The scan-only ino never merges into a line.
    assert_eq!(resolved.lines.len(), 2);
}

/// Killer K1 `drop-fd-join` trip: export+ioctl without
/// fd-install never confirms the triple — pin 1's positive
/// fails (no `alloc-confirmed`, the line stays unconfirmed).
#[test]
fn kill1_drop_fd_join_kills_triple_confirm() {
    let resolved = resolve_buffers(&input(
        vec![ioctl(9, 0), buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1)],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        !verdicts.contains(&"alloc-confirmed".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 1);
    assert!(resolved.lines[0].born);
    assert!(!resolved.lines[0].confirmed);
}

/// Killer K2 `release-on-first-close` trip: the release moved
/// to the first close lands early — pin 2's last-close order
/// fails (the release verdict is not last).
#[test]
fn kill2_early_release_kills_last_close_order() {
    let resolved = resolve_buffers(&input(
        vec![
            ioctl(9, 0),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 2),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 3),
            buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 10, 0, 4),
            buffer(MV_BF_MMAP, 7, 1, 12345, 1, 0, 0, 5),
        ],
        vec![],
        vec![],
    ));
    let released: Vec<_> = resolved
        .facts
        .iter()
        .filter(|fact| fact.direction == "released")
        .collect();
    assert_eq!(released.len(), 1);
    assert_eq!(released[0].operation_id, "op-bf-3");
}

/// Killer K6 `udmabuf-promoted` trip: pin 6's input with the
/// tag promoted 0→1 births — pin 6's zero-positive fails (the
/// pin reads the tag value, not the input shape).
#[test]
fn kill6_promoted_tag_kills_negative() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 99999, 1, 0, 0, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 99999, 1, 12, 0, 1),
            buffer(MV_BF_MMAP, 7, 1, 99999, 1, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(
        verdicts.contains(&"use-observed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"unknown-origin".to_string()),
        "{verdicts:?}"
    );
}

/// Killer K8 `recycle-merges-tags` trip: the cross-tag export
/// reusing token 7 lands on the old lineage — pin 8's
/// freshness fails (a (7, 2) line exists).
#[test]
fn kill8_reused_token_kills_freshness() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_EXPORT, 7, 2, 12345, 0, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    assert!(
        resolved
            .lines
            .iter()
            .any(|line| line.token == 7 && line.generation == 2),
        "killer reuses the token: {:?}",
        resolved.lines
    );
}

/// Killer K10 `skip-malformed` trip (input shape): the dropped
/// line skipped with the scan marked complete agrees — pin
/// 10's parse-failure fails (the pin reads `dropped_lines`,
/// not the surviving rows).
#[test]
fn kill10_skipped_line_kills_parse_failure() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![ScanInput {
            rows: vec![scan_row(12345, 8192, 1, 1, 7)],
            complete: true,
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        }],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"scan-agree".to_string()), "{verdicts:?}");
    assert!(
        !verdicts.contains(&"scan-parse-failed-unknown".to_string()),
        "{verdicts:?}"
    );
}

/// C15 reconciliation: attach-before-export mints the
/// placeholder under the edge token, and the birth export
/// retires it (no phantom second line) with bound edges
/// rebound to the real lineage.
#[test]
fn attach_before_export_reconciles_no_phantom() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0),
            edge(MV_BF_DETACH, 11, 11, 1, 12345, 1, false, 0, 2),
        ],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        verdicts.contains(&"edge-attached-pre-existing".to_string()),
        "{verdicts:?}"
    );
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    // Exactly one object line, born under the real lineage.
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(
        (resolved.lines[0].token, resolved.lines[0].generation),
        (7, 1)
    );
    assert!(resolved.lines[0].born);
    assert_eq!(resolved.lines[0].state, "live");
    // The edge rebound from the placeholder to the real
    // lineage, and its detach resolves on the live edge.
    assert_eq!(resolved.edges.len(), 1);
    assert_eq!(resolved.edges[0].edge_token, 11);
    assert_eq!(resolved.edges[0].obj_token, 7);
    assert_eq!(resolved.edges[0].obj_gen, 1);
    assert_eq!(resolved.edges[0].state, "detached");
    assert!(
        verdicts.contains(&"edge-detached".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"unknown-edge-without-edge".to_string()),
        "{verdicts:?}"
    );
    // Mirror: two attaches before one export share the one
    // reused placeholder, which retires with both edges
    // rebound to the birth.
    let twice = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 2)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0),
            edge(MV_BF_ATTACH, 12, 12, 1, 12345, 1, true, 0, 1),
        ],
        vec![],
    ));
    assert_eq!(twice.lines.len(), 1);
    assert_eq!((twice.lines[0].token, twice.lines[0].generation), (7, 1));
    assert!(twice.lines[0].born);
    assert_eq!(twice.edges.len(), 2);
    for line in &twice.edges {
        assert_eq!((line.obj_token, line.obj_gen), (7, 1));
    }
}

/// Pre-existing use then release: release and put on a
/// key-matching pre-existing line resolve terminally
/// (released plus a put observation) instead of unlinking; a
/// key mismatch still unlinks.
#[test]
fn pre_existing_use_then_release_resolves_terminal() {
    let mut mmap = buffer(MV_BF_MMAP, 7, 1, 12345, 0, 0, 0, 0);
    mmap.pre_existing = true;
    let resolved = resolve_buffers(&input(
        vec![
            mmap,
            buffer(MV_BF_PUT, 7, 1, 12345, 0, 0, 0, 1),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 0, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let terminal_verdicts = verdicts(&resolved);
    assert!(
        terminal_verdicts.contains(&"use-unknown".to_string()),
        "{terminal_verdicts:?}"
    );
    assert!(
        terminal_verdicts.contains(&"ref-put-observed".to_string()),
        "{terminal_verdicts:?}"
    );
    assert!(
        terminal_verdicts.contains(&"released".to_string()),
        "{terminal_verdicts:?}"
    );
    assert!(
        !terminal_verdicts.contains(&"unknown-unlinked-release".to_string()),
        "{terminal_verdicts:?}"
    );
    assert!(
        !terminal_verdicts.contains(&"unknown-unlinked-put".to_string()),
        "{terminal_verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].state, "released");
    // Mirror: a release naming the wrong key stays unlinked
    // and leaves the pre-existing line live.
    let mut stray_mmap = buffer(MV_BF_MMAP, 7, 1, 12345, 0, 0, 0, 0);
    stray_mmap.pre_existing = true;
    let stray = resolve_buffers(&input(
        vec![stray_mmap, buffer(MV_BF_RELEASE, 9, 1, 12345, 0, 0, 0, 1)],
        vec![],
        vec![],
    ));
    let stray_verdicts = verdicts(&stray);
    assert!(
        stray_verdicts.contains(&"unknown-unlinked-release".to_string()),
        "{stray_verdicts:?}"
    );
    assert!(
        !stray_verdicts.contains(&"released".to_string()),
        "{stray_verdicts:?}"
    );
    assert_eq!(stray.lines[0].state, "pre-existing");
}

/// Recycle plus scan: stamped rows key their own lineage
/// directly, so two generations sharing an `ino` agree
/// with the right generation every time (no HashMap-order
/// dependence); a stamped row naming an absent lineage on
/// a known `ino` mismatches instead of merging.
#[test]
fn recycle_plus_scan_keys_lineage() {
    for _ in 0..25 {
        let resolved = resolve_buffers(&input(
            vec![
                buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
                buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
                buffer(MV_BF_EXPORT, 7, 2, 12345, 1, 0, 0, 2),
            ],
            vec![],
            vec![complete_scan(vec![
                scan_row(12345, 4096, 1, 1, 7),
                scan_row(12345, 8192, 1, 2, 7),
            ])],
        ));
        let verdicts = verdicts(&resolved);
        assert_eq!(
            verdicts
                .iter()
                .filter(|v| v.as_str() == "scan-agree")
                .count(),
            1,
            "{verdicts:?}"
        );
        assert_eq!(
            verdicts
                .iter()
                .filter(|v| v.as_str() == "scan-agree-terminal")
                .count(),
            1,
            "{verdicts:?}"
        );
        assert!(
            !verdicts.contains(&"unknown-scan-mismatch".to_string()),
            "{verdicts:?}"
        );
        // Sizes attribute per lineage, never crossed.
        let gen1 = resolved
            .lines
            .iter()
            .find(|line| line.generation == 1)
            .expect("gen 1 kept");
        let gen2 = resolved
            .lines
            .iter()
            .find(|line| line.generation == 2)
            .expect("gen 2 minted");
        assert_eq!(gen1.size_bytes, Some(4096));
        assert_eq!(gen2.size_bytes, Some(8192));
    }
    // A stamped row naming an absent lineage on a known
    // `ino` mismatches (typed unknown, never merged).
    let mismatch = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![complete_scan(vec![scan_row(12345, 4096, 1, 2, 7)])],
    ));
    let mismatch_verdicts = verdicts(&mismatch);
    assert!(
        mismatch_verdicts.contains(&"unknown-scan-mismatch".to_string()),
        "{mismatch_verdicts:?}"
    );
    assert!(
        !mismatch_verdicts.contains(&"scan-agree".to_string()),
        "{mismatch_verdicts:?}"
    );
    assert_eq!(mismatch.lines.len(), 1);
    assert_eq!(mismatch.lines[0].size_bytes, None);
    // Mirror: a stamped row naming an absent lineage on
    // an unknown `ino` stays scan-only, not a mismatch.
    let only = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![complete_scan(vec![scan_row(99999, 4096, 1, 1, 9)])],
    ));
    let only_verdicts = verdicts(&only);
    assert!(
        only_verdicts.contains(&"scan-only".to_string()),
        "{only_verdicts:?}"
    );
    assert!(
        !only_verdicts.contains(&"unknown-scan-mismatch".to_string()),
        "{only_verdicts:?}"
    );
    // A self-contradictory row (a real lineage's stamp on
    // a foreign `ino`) mismatches instead of agreeing or
    // merging: the keyed lookup never trusts the stamp
    // past the `ino` join.
    let contra = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![complete_scan(vec![scan_row(99999, 4096, 1, 1, 7)])],
    ));
    let contra_verdicts = verdicts(&contra);
    assert!(
        contra_verdicts.contains(&"unknown-scan-mismatch".to_string()),
        "{contra_verdicts:?}"
    );
    assert!(
        !contra_verdicts.contains(&"scan-agree".to_string()),
        "{contra_verdicts:?}"
    );
    assert_eq!(contra.lines[0].size_bytes, None);
}

/// C23: a double-export of a live row is a live observation
/// with no generation bump and no second line.
#[test]
fn double_export_of_live_row_is_observation() {
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(
        verdicts.contains(&"live-observation".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].generation, 1);
    assert_eq!(resolved.lines[0].state, "live");
}

/// C28: a truncated scan resolves whole-scan UNKNOWN and
/// never agrees or disagrees, even with matching rows.
#[test]
fn truncated_scan_resolves_whole_scan_unknown() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![ScanInput {
            rows: vec![scan_row(12345, 8192, 1, 1, 7)],
            complete: false,
            dropped_lines: 0,
            started_ns: 0,
            completed_ns: 0,
        }],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        verdicts.contains(&"scan-truncated-unknown".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"scan-agree".to_string()),
        "{verdicts:?}"
    );
    assert!(
        !verdicts.contains(&"scan-disagree".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines[0].size_bytes, None);
}

/// Transport loss voids every positive window-wide: event
/// births, edge attaches, and scan agreements all resolve
/// unknown with sizes unmerged, while unknown-typed rows
/// (scan-only, mismatch) persist degraded.
#[test]
fn transport_loss_voids_every_positive() {
    let mut lost = input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
        ],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 2)],
        vec![complete_scan(vec![
            scan_row(12345, 8192, 1, 1, 7),
            scan_row(99999, 4096, 0, 0, 0),
        ])],
    );
    lost.transport_loss = true;
    let resolved = resolve_buffers(&lost);
    let lost_verdicts = verdicts(&resolved);
    for positive in [
        "born",
        "released",
        "edge-attached",
        "scan-agree",
        "scan-agree-terminal",
        "scan-disagree",
    ] {
        assert!(
            !lost_verdicts.contains(&positive.to_string()),
            "{lost_verdicts:?}"
        );
    }
    assert!(
        lost_verdicts.contains(&"unknown".to_string()),
        "{lost_verdicts:?}"
    );
    assert!(
        lost_verdicts.contains(&"scan-only".to_string()),
        "{lost_verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].state, "unknown");
    assert!(!resolved.lines[0].born);
    assert_eq!(resolved.lines[0].size_bytes, None);
    assert!(resolved.edges.is_empty());
    // No-over-void control: the same input without loss
    // births, releases, attaches, and agrees terminal (the
    // scan stamp is unknown, so the released line reads
    // C27, not C24). The attach lands after the release, so
    // it binds provisionally — never the terminal line —
    // and reads the pre-existing verdict.
    lost.transport_loss = false;
    let clean = resolve_buffers(&lost);
    let clean_verdicts = verdicts(&clean);
    for positive in [
        "born",
        "released",
        "edge-attached-pre-existing",
        "scan-agree-terminal",
        "scan-only",
    ] {
        assert!(
            clean_verdicts.contains(&positive.to_string()),
            "{clean_verdicts:?}"
        );
    }
}

/// A failed close degrades terminal quality on every fact
/// without voiding verdicts.
#[test]
fn failed_close_degrades_terminal_quality() {
    let mut unsettled = input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
        ],
        vec![],
        vec![],
    );
    unsettled.close_ok = false;
    let resolved = resolve_buffers(&unsettled);
    assert!(!resolved.facts.is_empty());
    for fact in &resolved.facts {
        assert_eq!(fact.quality[4].status, "partial");
    }
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(verdicts.contains(&"released".to_string()), "{verdicts:?}");
    // Control: a settled close keeps terminal quality whole.
    unsettled.close_ok = true;
    let settled = resolve_buffers(&unsettled);
    for fact in &settled.facts {
        assert_eq!(fact.quality[4].status, "complete_for_scope");
    }
}

/// Out-of-window events count as drops, never facts.
#[test]
fn out_of_window_events_count_as_drops() {
    let mut past = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0);
    past.entry_ns = 2_000_000;
    past.exit_ns = 2_000_005;
    let mut past_edge = edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1);
    past_edge.entry_ns = 3_000_000;
    past_edge.exit_ns = 3_000_005;
    let resolved = resolve_buffers(&input(
        vec![past, buffer(MV_BF_EXPORT, 8, 1, 23456, 1, 0, 0, 2)],
        vec![past_edge],
        vec![],
    ));
    assert_eq!(resolved.dropped_out_of_window, 2);
    // Only the in-window birth resolves.
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(resolved.lines[0].token, 8);
    assert!(resolved.edges.is_empty());
}

/// Scan-time liveness: a scan that completed before the
/// release agrees (C24) even though the line is terminal at
/// resolve; a scan after the release agrees terminal (C27).
#[test]
fn scan_liveness_is_scan_time() {
    let export = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0);
    let mut release = buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1);
    release.entry_ns = 2000;
    release.exit_ns = 2010;
    let resolved = resolve_buffers(&input(
        vec![export, release],
        vec![],
        vec![
            stamped_scan(vec![scan_row(12345, 4096, 1, 1, 7)], 1500),
            stamped_scan(vec![scan_row(12345, 4096, 1, 1, 7)], 2500),
        ],
    ));
    let verdicts = verdicts(&resolved);
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| v.as_str() == "scan-agree")
            .count(),
        1,
        "{verdicts:?}"
    );
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| v.as_str() == "scan-agree-terminal")
            .count(),
        1,
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines[0].state, "released");
}

/// Triple order: an fd-install that precedes its candidate
/// export never confirms, even with an exact lineage and a
/// covering ioctl window — the birth must come first.
#[test]
fn triple_rejects_reversed_export_fd_order() {
    let resolved = resolve_buffers(&input(
        vec![
            ioctl(9, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 1),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        !verdicts.contains(&"alloc-confirmed".to_string()),
        "{verdicts:?}"
    );
    assert!(
        verdicts.contains(&"unknown-unjoined-fd".to_string()),
        "{verdicts:?}"
    );
    // The export still births its line; only the triple
    // confirmation is withheld.
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert_eq!(resolved.lines.len(), 1);
    assert!(!resolved.lines[0].confirmed);
}

/// Triple lineage: an fd-install stamped with a different
/// token or generation than its candidate export never
/// confirms, even ordered and inside one ioctl window.
#[test]
fn triple_rejects_mismatched_stamped_lineage() {
    // Wrong token, exact order and window.
    let token = resolve_buffers(&input(
        vec![
            ioctl(9, 0),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_FD_INSTALL, 9, 1, 12345, 1, 9, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let token_verdicts = verdicts(&token);
    assert!(
        !token_verdicts.contains(&"alloc-confirmed".to_string()),
        "{token_verdicts:?}"
    );
    // Wrong generation, exact order and window.
    let generation = resolve_buffers(&input(
        vec![
            ioctl(9, 0),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_FD_INSTALL, 7, 2, 12345, 1, 9, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let generation_verdicts = verdicts(&generation);
    assert!(
        !generation_verdicts.contains(&"alloc-confirmed".to_string()),
        "{generation_verdicts:?}"
    );
    // Control: the exact ordered triple still confirms.
    let valid = resolve_buffers(&input(
        vec![
            ioctl(9, 0),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 2),
        ],
        vec![],
        vec![],
    ));
    let valid_verdicts = verdicts(&valid);
    assert!(
        valid_verdicts.contains(&"alloc-confirmed".to_string()),
        "{valid_verdicts:?}"
    );
    assert!(valid.lines[0].confirmed);
}

/// Triple ambiguity, export leg: two ioctls on different
/// fds sharing one export confirm neither, mirroring the
/// shared-install leg (the install counter stays zero here:
/// it counts ambiguous installs only).
#[test]
fn triple_rejects_shared_export_both_directions() {
    let mut first = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 3);
    first.entry_ns = 900;
    first.exit_ns = 1100;
    let mut second = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 10, 0, 4);
    second.entry_ns = 950;
    second.exit_ns = 1150;
    let mut fd_second = buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 10, 0, 2);
    fd_second.entry_ns = 1020;
    fd_second.exit_ns = 1025;
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 1),
            fd_second,
            first,
            second,
        ],
        vec![],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(
        !verdicts.contains(&"alloc-confirmed".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| v.as_str() == "unknown-unjoined-fd")
            .count(),
        2,
        "{verdicts:?}"
    );
    assert_eq!(resolved.identity_failures, 0);
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(!resolved.lines[0].confirmed);
}

/// Attach binds a use-proved pre-existing key: a get mints
/// the line, the attach binds it (no second line, no index
/// overwrite), and the exact-key release resolves terminal.
/// Mirror: the same shape through a pre-existing mmap.
#[test]
fn attach_binds_proved_pre_existing_line() {
    let mut get = buffer(MV_BF_GET, 7, 1, 12345, 1, 0, 0, 0);
    get.pre_existing = true;
    let resolved = resolve_buffers(&input(
        vec![get, buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 2)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1)],
        vec![],
    ));
    let got = verdicts(&resolved);
    assert!(got.contains(&"use-unknown".to_string()), "{got:?}");
    assert!(
        got.contains(&"edge-attached-pre-existing".to_string()),
        "{got:?}"
    );
    assert!(got.contains(&"released".to_string()), "{got:?}");
    assert!(
        !got.contains(&"unknown-unlinked-release".to_string()),
        "{got:?}"
    );
    // Exactly one line: the proved key, terminal.
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(
        (resolved.lines[0].token, resolved.lines[0].generation),
        (7, 1)
    );
    assert_eq!(resolved.lines[0].state, "released");
    // The edge binds the proved key, not a placeholder.
    assert_eq!(resolved.edges.len(), 1);
    assert_eq!(resolved.edges[0].edge_token, 11);
    assert_eq!(
        (resolved.edges[0].obj_token, resolved.edges[0].obj_gen),
        (7, 1)
    );
    // Mirror through mmap: same binding, same terminal.
    let mut mmap = buffer(MV_BF_MMAP, 7, 1, 12345, 0, 0, 0, 0);
    mmap.pre_existing = true;
    let mirror = resolve_buffers(&input(
        vec![mmap, buffer(MV_BF_RELEASE, 7, 1, 12345, 0, 0, 0, 2)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 0, false, 0, 1)],
        vec![],
    ));
    assert_eq!(mirror.lines.len(), 1);
    assert_eq!(mirror.lines[0].state, "released");
    assert_eq!((mirror.edges[0].obj_token, mirror.edges[0].obj_gen), (7, 1));
    let mirror_verdicts = verdicts(&mirror);
    assert!(
        mirror_verdicts.contains(&"released".to_string()),
        "{mirror_verdicts:?}"
    );
}

/// Attach before any use keeps the edge provisional: the
/// placeholder carries the edge, the later proved use mints
/// its own line beside it, and the exact-key release still
/// resolves terminal on the proved key.
#[test]
fn attach_before_use_keeps_edge_provisional() {
    let mut get = buffer(MV_BF_GET, 7, 1, 12345, 1, 0, 0, 1);
    get.pre_existing = true;
    let resolved = resolve_buffers(&input(
        vec![get, buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 2)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0)],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"released".to_string()), "{verdicts:?}");
    assert!(
        !verdicts.contains(&"unknown-unlinked-release".to_string()),
        "{verdicts:?}"
    );
    // Two lines: the released proved key plus the still
    // unresolved placeholder (no birth ever observed).
    assert_eq!(resolved.lines.len(), 2);
    let proved = resolved
        .lines
        .iter()
        .find(|line| line.token == 7)
        .expect("proved line kept");
    assert_eq!(proved.state, "released");
    let placeholder = resolved
        .lines
        .iter()
        .find(|line| line.token == 11)
        .expect("placeholder kept");
    assert_eq!(placeholder.state, "pre-existing");
    // The edge stays on the placeholder key, provisionally.
    assert_eq!(resolved.edges.len(), 1);
    assert_eq!(
        (resolved.edges[0].obj_token, resolved.edges[0].obj_gen),
        (11, 1)
    );
}

/// Two attaches on one unknown `ino` share a single
/// provisional placeholder: the second attach reuses the
/// unresolved key instead of forking a second line.
#[test]
fn two_attaches_share_one_provisional_placeholder() {
    let resolved = resolve_buffers(&input(
        vec![],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0),
            edge(MV_BF_ATTACH, 12, 12, 1, 12345, 1, true, 0, 1),
        ],
        vec![],
    ));
    assert_eq!(resolved.lines.len(), 1);
    assert_eq!(
        (resolved.lines[0].token, resolved.lines[0].generation),
        (11, 1)
    );
    assert_eq!(resolved.lines[0].state, "pre-existing");
    assert_eq!(resolved.edges.len(), 2);
    for line in &resolved.edges {
        assert_eq!((line.obj_token, line.obj_gen), (11, 1));
    }
}

/// Birth sweep reconciles same-generation placeholders
/// only: a cross-generation placeholder survives the birth
/// with its edge still bound, while the birth mints
/// alongside it.
#[test]
fn birth_sweep_reconciles_same_generation_only() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1)],
        vec![edge(MV_BF_ATTACH, 11, 11, 2, 12345, 1, false, 0, 0)],
        vec![],
    ));
    assert!(verdicts(&resolved).contains(&"born".to_string()));
    assert_eq!(resolved.lines.len(), 2);
    let born = resolved
        .lines
        .iter()
        .find(|line| line.token == 7)
        .expect("birth mints");
    assert!(born.born);
    let placeholder = resolved
        .lines
        .iter()
        .find(|line| line.token == 11)
        .expect("cross-generation placeholder kept");
    assert_eq!(placeholder.state, "pre-existing");
    assert_eq!(
        (resolved.edges[0].obj_token, resolved.edges[0].obj_gen),
        (11, 2)
    );
    // Control: the same-generation placeholder still retires.
    let control = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0)],
        vec![],
    ));
    assert_eq!(control.lines.len(), 1);
    assert_eq!(
        (control.lines[0].token, control.lines[0].generation),
        (7, 1)
    );
    assert_eq!(
        (control.edges[0].obj_token, control.edges[0].obj_gen),
        (7, 1)
    );
}

/// Birth sweep preserves terminal verdicts: a released
/// placeholder line survives the birth, and a detached edge
/// keeps its placeholder binding (its line stays to carry
/// it, never dangling).
#[test]
fn birth_sweep_preserves_terminal_lines_and_edges() {
    // Released placeholder line: the release names the
    // placeholder key before the birth export lands.
    let released = resolve_buffers(&input(
        vec![
            buffer(MV_BF_RELEASE, 11, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 2),
        ],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0)],
        vec![],
    ));
    let released_verdicts = verdicts(&released);
    assert!(
        released_verdicts.contains(&"released".to_string()),
        "{released_verdicts:?}"
    );
    assert_eq!(released.lines.len(), 2);
    let victim = released
        .lines
        .iter()
        .find(|line| line.token == 11)
        .expect("released placeholder kept");
    assert_eq!(victim.state, "released");
    assert_eq!(
        (released.edges[0].obj_token, released.edges[0].obj_gen),
        (11, 1)
    );
    // Detached edge: the terminal binding pins its line.
    let detached = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 2)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0),
            edge(MV_BF_DETACH, 11, 11, 1, 12345, 1, false, 0, 1),
        ],
        vec![],
    ));
    assert_eq!(detached.lines.len(), 2);
    assert_eq!(detached.edges[0].state, "detached");
    assert_eq!(
        (detached.edges[0].obj_token, detached.edges[0].obj_gen),
        (11, 1)
    );
    // Control: a live edge still rebinds (the existing
    // attach-before-export pin covers the detached-after
    // shape; this covers live-through-resolve).
    let live = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0)],
        vec![],
    ));
    assert_eq!(live.lines.len(), 1);
    assert_eq!((live.edges[0].obj_token, live.edges[0].obj_gen), (7, 1));
}

/// Recycle with an old edge: the old edge stays bound to
/// the old released generation when the `ino` recycles —
/// the sweep never deletes a use-proved line nor rebinds a
/// settled edge onto the new generation.
#[test]
fn recycle_with_old_edge_preserves_old_lineage() {
    let mut get = buffer(MV_BF_GET, 7, 1, 12345, 1, 0, 0, 0);
    get.pre_existing = true;
    let resolved = resolve_buffers(&input(
        vec![
            get,
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 2),
            buffer(MV_BF_EXPORT, 7, 2, 12345, 1, 0, 0, 3),
        ],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1)],
        vec![],
    ));
    let verdicts = verdicts(&resolved);
    assert!(verdicts.contains(&"released".to_string()), "{verdicts:?}");
    assert!(verdicts.contains(&"born".to_string()), "{verdicts:?}");
    assert!(
        !verdicts.contains(&"unknown-unlinked-release".to_string()),
        "{verdicts:?}"
    );
    assert_eq!(resolved.lines.len(), 2);
    let old = resolved
        .lines
        .iter()
        .find(|line| line.generation == 1)
        .expect("old lineage kept");
    assert_eq!(old.state, "released");
    let new = resolved
        .lines
        .iter()
        .find(|line| line.generation == 2)
        .expect("new lineage mints");
    assert_eq!(new.state, "live");
    assert_eq!(
        (resolved.edges[0].obj_token, resolved.edges[0].obj_gen),
        (7, 1)
    );
}

/// Scan verdicts window on time: a scan that ended before
/// the first observation never saw the lineage, and a scan
/// completed at or past the window end (the post-detach
/// snapshot) verdicts nothing — both stay silent, while a
/// covering in-window scan still agrees.
#[test]
fn scan_verdicts_window_on_time_boundaries() {
    let birth = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0);
    // Pre-birth scan with a matching row: silent.
    let early = resolve_buffers(&input(
        vec![birth.clone()],
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 8192, 1, 1, 7)],
            500,
            900,
        )],
    ));
    let early_verdicts = verdicts(&early);
    assert!(
        !early_verdicts.contains(&"scan-agree".to_string()),
        "{early_verdicts:?}"
    );
    assert!(
        !early_verdicts.contains(&"scan-disagree".to_string()),
        "{early_verdicts:?}"
    );
    assert_eq!(early.lines[0].size_bytes, None);
    // Post-window scan with a matching row: silent
    // (completion exactly on the close tick is past it).
    let late = resolve_buffers(&input(
        vec![birth.clone()],
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 8192, 1, 1, 7)],
            900_000,
            1_000_000,
        )],
    ));
    let late_verdicts = verdicts(&late);
    assert!(
        !late_verdicts.contains(&"scan-agree".to_string()),
        "{late_verdicts:?}"
    );
    assert!(
        !late_verdicts.contains(&"scan-disagree".to_string()),
        "{late_verdicts:?}"
    );
    assert_eq!(late.lines[0].size_bytes, None);
    // Control: a covering in-window scan still agrees.
    let control = resolve_buffers(&input(
        vec![birth],
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 8192, 1, 1, 7)],
            2000,
            3000,
        )],
    ));
    let control_verdicts = verdicts(&control);
    assert!(
        control_verdicts.contains(&"scan-agree".to_string()),
        "{control_verdicts:?}"
    );
    assert_eq!(control.lines[0].size_bytes, Some(8192));
}

/// Same-`ino` recycle: a row for the old generation never
/// stills the new generation's absence verdict — the old
/// lineage keeps its admitted agreement while the new one
/// disagrees. Mirror: a row for the new lineage stills it.
#[test]
fn recycle_old_row_never_stills_new_disagreement() {
    let events = vec![
        buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
        buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
        buffer(MV_BF_EXPORT, 7, 2, 12345, 1, 0, 0, 2),
    ];
    let resolved = resolve_buffers(&input(
        events,
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 4096, 1, 1, 7)],
            2000,
            3000,
        )],
    ));
    let got = verdicts(&resolved);
    // Admitted-agreement control: the old released lineage
    // still agrees terminal on its own row.
    assert!(got.contains(&"scan-agree-terminal".to_string()), "{got:?}");
    // The new live lineage disagrees: the old row is not
    // its row.
    let disagrees: Vec<_> = resolved
        .facts
        .iter()
        .filter(|fact| fact.direction == "scan-disagree")
        .collect();
    assert_eq!(disagrees.len(), 1, "{got:?}");
    assert_eq!(disagrees[0].generation, 2);
    assert_eq!(disagrees[0].object_token.value.as_deref(), Some("tok-7"));
    // Mirror: a row for the new lineage stills the verdict
    // and agrees beside the old terminal agreement.
    let mirror = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
            buffer(MV_BF_EXPORT, 7, 2, 12345, 1, 0, 0, 2),
        ],
        vec![],
        vec![windowed_scan(
            vec![
                scan_row(12345, 4096, 1, 1, 7),
                scan_row(12345, 8192, 1, 2, 7),
            ],
            2000,
            3000,
        )],
    ));
    let mirror_verdicts = verdicts(&mirror);
    assert!(
        mirror_verdicts.contains(&"scan-agree".to_string()),
        "{mirror_verdicts:?}"
    );
    assert!(
        mirror_verdicts.contains(&"scan-agree-terminal".to_string()),
        "{mirror_verdicts:?}"
    );
    assert!(
        !mirror_verdicts.contains(&"scan-disagree".to_string()),
        "{mirror_verdicts:?}"
    );
}

/// Stale-generation attach never binds the proved line: a
/// generation-2 attach over a live generation-1 line mints a
/// provisional placeholder instead of inheriting the old
/// lineage, and the verdict reads the provisional binding.
/// Mirror: the same staleness over a released line, and a
/// same-generation attach to a released line (a dead line
/// gains no new edge). Control: the same-generation live
/// attach still binds proved.
#[test]
fn attach_stale_generation_never_binds_proved_line() {
    // Stale over live: born (7,1) stays live, the gen-2
    // attach binds its own provisional placeholder.
    let stale_live = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![edge(MV_BF_ATTACH, 11, 11, 2, 12345, 1, false, 0, 1)],
        vec![],
    ));
    let got = verdicts(&stale_live);
    assert!(
        got.contains(&"edge-attached-pre-existing".to_string()),
        "{got:?}"
    );
    assert!(!got.contains(&"edge-attached".to_string()), "{got:?}");
    assert_eq!(stale_live.edges.len(), 1);
    assert_eq!(
        (stale_live.edges[0].obj_token, stale_live.edges[0].obj_gen),
        (11, 2)
    );
    assert_eq!(stale_live.lines.len(), 2);
    let proved = stale_live
        .lines
        .iter()
        .find(|line| (line.token, line.generation) == (7, 1))
        .expect("proved line kept");
    assert_eq!(proved.state, "live");
    assert!(proved.born);
    let placeholder = stale_live
        .lines
        .iter()
        .find(|line| (line.token, line.generation) == (11, 2))
        .expect("provisional placeholder minted");
    assert_eq!(placeholder.state, "pre-existing");
    // Dynamic mirror: the verdict carries the dynamic bit
    // but the binding stays provisional, never proved.
    let dynamic = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![edge(MV_BF_ATTACH, 11, 11, 2, 12345, 1, true, 0, 1)],
        vec![],
    ));
    assert!(
        verdicts(&dynamic).contains(&"edge-attached-dynamic".to_string()),
        "{:?}",
        verdicts(&dynamic)
    );
    assert_eq!(
        (dynamic.edges[0].obj_token, dynamic.edges[0].obj_gen),
        (11, 2)
    );
    // Stale over released: the terminal line keeps its
    // verdict and gains no edge.
    let stale_released = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
        ],
        vec![edge(MV_BF_ATTACH, 11, 11, 2, 12345, 1, false, 0, 2)],
        vec![],
    ));
    let released_verdicts = verdicts(&stale_released);
    assert!(
        released_verdicts.contains(&"released".to_string()),
        "{released_verdicts:?}"
    );
    assert!(
        released_verdicts.contains(&"edge-attached-pre-existing".to_string()),
        "{released_verdicts:?}"
    );
    assert_eq!(
        (
            stale_released.edges[0].obj_token,
            stale_released.edges[0].obj_gen
        ),
        (11, 2)
    );
    let dead = stale_released
        .lines
        .iter()
        .find(|line| (line.token, line.generation) == (7, 1))
        .expect("released line kept");
    assert_eq!(dead.state, "released");
    // Same generation to a released line: still
    // provisional — a dead line gains no new edge even
    // when the generation matches.
    let same_gen_dead = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0),
            buffer(MV_BF_RELEASE, 7, 1, 12345, 1, 0, 0, 1),
        ],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 2)],
        vec![],
    ));
    let dead_verdicts = verdicts(&same_gen_dead);
    assert!(
        dead_verdicts.contains(&"edge-attached-pre-existing".to_string()),
        "{dead_verdicts:?}"
    );
    assert!(
        !dead_verdicts.contains(&"edge-attached".to_string()),
        "{dead_verdicts:?}"
    );
    assert_eq!(
        (
            same_gen_dead.edges[0].obj_token,
            same_gen_dead.edges[0].obj_gen
        ),
        (11, 1)
    );
    // Control: the same-generation live attach still binds
    // proved — the generation gate is exact, never early.
    let control = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 1)],
        vec![],
    ));
    assert!(
        verdicts(&control).contains(&"edge-attached".to_string()),
        "{:?}",
        verdicts(&control)
    );
    assert_eq!(
        (control.edges[0].obj_token, control.edges[0].obj_gen),
        (7, 1)
    );
    assert_eq!(control.lines.len(), 1);
}

/// Cross-generation provisional attaches fork per
/// generation: generations never share a provisional key,
/// while same-generation attaches still share one. A later
/// birth reconciles only its own generation's placeholder.
#[test]
fn attach_cross_generation_provisional_forks_per_generation() {
    let resolved = resolve_buffers(&input(
        vec![],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0),
            edge(MV_BF_ATTACH, 12, 12, 2, 12345, 1, false, 0, 1),
            edge(MV_BF_ATTACH, 13, 13, 1, 12345, 1, false, 0, 2),
        ],
        vec![],
    ));
    // Two placeholders (one per generation), never one
    // shared key and never three forked lines.
    assert_eq!(resolved.lines.len(), 2);
    for line in &resolved.lines {
        assert_eq!(line.state, "pre-existing");
    }
    assert_eq!(resolved.edges.len(), 3);
    let bound: Vec<(u64, u64, u64)> = {
        let mut rows: Vec<(u64, u64, u64)> = resolved
            .edges
            .iter()
            .map(|line| (line.edge_token, line.obj_token, line.obj_gen))
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(bound, vec![(11, 11, 1), (12, 12, 2), (13, 11, 1)]);
    // The later birth reconciles only its own
    // generation: the gen-1 placeholder retires and its
    // edges rebind, while the gen-2 placeholder and its
    // edge stay provisional beside the birth.
    let birth = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 3)],
        vec![
            edge(MV_BF_ATTACH, 11, 11, 1, 12345, 1, false, 0, 0),
            edge(MV_BF_ATTACH, 12, 12, 2, 12345, 1, false, 0, 1),
        ],
        vec![],
    ));
    assert!(verdicts(&birth).contains(&"born".to_string()));
    assert_eq!(birth.lines.len(), 2);
    assert!(
        birth
            .lines
            .iter()
            .any(|line| (line.token, line.generation) == (7, 1) && line.born)
    );
    assert!(
        birth
            .lines
            .iter()
            .any(|line| (line.token, line.generation) == (12, 2))
    );
    let rebound: Vec<(u64, u64, u64)> = {
        let mut rows: Vec<(u64, u64, u64)> = birth
            .edges
            .iter()
            .map(|line| (line.edge_token, line.obj_token, line.obj_gen))
            .collect();
        rows.sort();
        rows
    };
    assert_eq!(rebound, vec![(11, 7, 1), (12, 12, 2)]);
}

/// A scan that started before coverage never agrees, even
/// when it completes inside the window with a matching row:
/// verdicts need both coverage boundaries, not just
/// completion. Mirror: a scan starting exactly on the
/// coverage tick still agrees — the start boundary is
/// exact, never early.
#[test]
fn scan_starting_before_coverage_never_agrees() {
    let mut birth = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0);
    birth.entry_ns = 6000;
    birth.exit_ns = 6005;
    // Pre-coverage start, in-window completion: silent, no
    // size merged.
    let early = resolve_buffers(&windowed_input(
        vec![birth.clone()],
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 8192, 1, 1, 7)],
            1000,
            7000,
        )],
        5000,
        1_000_000,
    ));
    let early_verdicts = verdicts(&early);
    assert!(
        !early_verdicts.contains(&"scan-agree".to_string()),
        "{early_verdicts:?}"
    );
    assert!(
        !early_verdicts.contains(&"scan-disagree".to_string()),
        "{early_verdicts:?}"
    );
    assert_eq!(early.lines[0].size_bytes, None);
    // Boundary mirror: starting exactly on the coverage
    // tick still agrees.
    let boundary = resolve_buffers(&windowed_input(
        vec![birth.clone()],
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 8192, 1, 1, 7)],
            5000,
            7000,
        )],
        5000,
        1_000_000,
    ));
    let boundary_verdicts = verdicts(&boundary);
    assert!(
        boundary_verdicts.contains(&"scan-agree".to_string()),
        "{boundary_verdicts:?}"
    );
    assert_eq!(boundary.lines[0].size_bytes, Some(8192));
    // Control: a fully covered scan still agrees.
    let control = resolve_buffers(&windowed_input(
        vec![birth],
        vec![],
        vec![windowed_scan(
            vec![scan_row(12345, 8192, 1, 1, 7)],
            6010,
            7000,
        )],
        5000,
        1_000_000,
    ));
    assert!(
        verdicts(&control).contains(&"scan-agree".to_string()),
        "{:?}",
        verdicts(&control)
    );
}

/// Post-detach inventory stamps outside the event window:
/// the post-detach walk completes past coverage, so its
/// rows persist with the scan's own stamps (verdicting
/// nothing) instead of the capture interval.
#[test]
fn post_detach_inventory_stamps_outside_event_window() {
    let resolved = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 0)],
        vec![],
        vec![windowed_scan(
            vec![
                scan_row(12345, 8192, 1, 1, 7),
                scan_row(99999, 4096, 0, 0, 0),
            ],
            1_000_100,
            1_000_200,
        )],
    ));
    let got = verdicts(&resolved);
    // The known row stays silent (the walk verdicts
    // nothing past coverage); the unknown row persists.
    assert!(!got.contains(&"scan-agree".to_string()), "{got:?}");
    assert!(got.contains(&"scan-only".to_string()), "{got:?}");
    assert_eq!(resolved.lines[0].size_bytes, None);
    // The persisted row carries the walk's own stamps —
    // wholly past the window end, never the capture
    // interval.
    let only: Vec<_> = resolved
        .facts
        .iter()
        .filter(|fact| fact.direction == "scan-only")
        .collect();
    assert_eq!(only.len(), 1);
    assert_eq!(only[0].observed_start, 1_000_100);
    assert_eq!(only[0].observed_end, 1_000_199);
    assert_eq!(only[0].observed_uncertainty, 100);
    assert!(only[0].observed_start >= 1_000_000);
}

/// Per-scan facts carry their own scan's walk: two held
/// buffers over three scans agree six times with three
/// distinct intervals (never one shared capture interval),
/// and the evidence ordinals still decode the scan index.
/// Control: an unstamped scan keeps the window interval.
#[test]
fn per_scan_facts_carry_distinct_scan_intervals() {
    let scans = vec![
        windowed_scan(
            vec![
                scan_row(11111, 4096, 1, 1, 7),
                scan_row(22222, 4096, 1, 1, 8),
            ],
            2000,
            3000,
        ),
        windowed_scan(
            vec![
                scan_row(11111, 4096, 1, 1, 7),
                scan_row(22222, 4096, 1, 1, 8),
            ],
            4000,
            5000,
        ),
        windowed_scan(
            vec![
                scan_row(11111, 4096, 1, 1, 7),
                scan_row(22222, 4096, 1, 1, 8),
            ],
            6000,
            7000,
        ),
    ];
    let resolved = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 0),
            buffer(MV_BF_EXPORT, 8, 1, 22222, 1, 0, 0, 1),
        ],
        vec![],
        scans,
    ));
    let agrees: Vec<_> = resolved
        .facts
        .iter()
        .filter(|fact| fact.direction == "scan-agree")
        .collect();
    assert_eq!(agrees.len(), 6);
    let mut intervals: Vec<(u64, u64)> = agrees
        .iter()
        .map(|fact| (fact.observed_start, fact.observed_end))
        .collect();
    intervals.sort();
    intervals.dedup();
    assert_eq!(
        intervals,
        vec![(2000, 2999), (4000, 4999), (6000, 6999)],
        "each scan stamps its own walk"
    );
    for fact in &agrees {
        assert_eq!(
            fact.observed_uncertainty, 1000,
            "uncertainty spans one walk"
        );
    }
    // The evidence ordinals still decode the scan index
    // (index * 1000000 + row), two rows per scan.
    for (index, fact) in agrees.iter().enumerate() {
        let ordinal: u64 = fact
            .evidence_id
            .rsplit('-')
            .next()
            .expect("ordinal handle")
            .parse()
            .expect("numeric ordinal");
        assert_eq!(ordinal / 1_000_000, (index / 2) as u64);
    }
    // Control: an unstamped scan keeps the window
    // interval (legacy fixtures without stamps).
    let legacy = resolve_buffers(&input(
        vec![buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 0)],
        vec![],
        vec![complete_scan(vec![scan_row(99999, 4096, 0, 0, 0)])],
    ));
    let legacy_only: Vec<_> = legacy
        .facts
        .iter()
        .filter(|fact| fact.direction == "scan-only")
        .collect();
    assert_eq!(legacy_only.len(), 1);
    assert_eq!(legacy_only[0].observed_start, 0);
    assert_eq!(legacy_only[0].observed_end, 999_999);
}

/// Same-fd reuse stays linear: disjoint ioctl windows
/// reusing fd 9 all confirm, while the join examines one
/// window slice per ioctl — never the whole reuse history
/// per ioctl.
#[test]
fn same_fd_reuse_confirms_all_with_bounded_work() {
    for windows in [2u64, 64, 2048] {
        let mut buffers = Vec::new();
        for i in 0..windows {
            let base = i * 100;
            let mut ioctl = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, i);
            ioctl.entry_ns = base;
            ioctl.exit_ns = base + 90;
            let mut export = buffer(MV_BF_EXPORT, 1000 + i, 1, 100_000 + i, 1, 0, 0, 100_000 + i);
            export.entry_ns = base + 1;
            export.exit_ns = base + 5;
            let mut fd = buffer(
                MV_BF_FD_INSTALL,
                1000 + i,
                1,
                100_000 + i,
                1,
                9,
                0,
                200_000 + i,
            );
            fd.entry_ns = base + 10;
            fd.exit_ns = base + 20;
            buffers.push(ioctl);
            buffers.push(export);
            buffers.push(fd);
        }
        let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
        let got = verdicts(&resolved);
        assert_eq!(
            got.iter()
                .filter(|v| v.as_str() == "alloc-confirmed")
                .count(),
            windows as usize,
            "all {windows} windows confirm"
        );
        assert_eq!(
            got.iter().filter(|v| v.as_str() == "born").count(),
            windows as usize,
            "all {windows} births mint"
        );
        assert_eq!(resolved.identity_failures, 0);
        // One install plus one export examined per window:
        // the time index slices each ioctl's own window
        // instead of re-scanning the fd-9 bucket per ioctl
        // (which would examine windows-squared installs).
        assert_eq!(resolved.candidate_probes, 2 * windows);
    }
    // Control: overlapping same-fd windows still confirm
    // neither (the ambiguity rule survives the index).
    let ambiguous = resolve_buffers(&input(
        vec![
            buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 0),
            buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 1),
            {
                let mut first = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 2);
                first.entry_ns = 900;
                first.exit_ns = 1100;
                first
            },
            {
                let mut second = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 3);
                second.entry_ns = 950;
                second.exit_ns = 1150;
                second
            },
        ],
        vec![],
        vec![],
    ));
    assert!(
        !verdicts(&ambiguous).contains(&"alloc-confirmed".to_string()),
        "{:?}",
        verdicts(&ambiguous)
    );
}

/// Overlapping same-fd windows withhold all with bounded
/// work: no ioctl sees a unique install, and the join
/// stops scanning a window's slice once a second install
/// proves ambiguity — two visits per ioctl, never the
/// whole slice per ioctl.
#[test]
fn overlapping_fd_reuse_withholds_all_with_bounded_work() {
    let windows = 2048u64;
    let mut buffers = Vec::new();
    for i in 0..windows {
        // Every install lands inside every window (all
        // entries past every ioctl entry, all exits before
        // every ioctl exit), so each slice spans the whole
        // bucket: without the early stop this shape costs
        // windows-squared visits.
        let mut ioctl = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, i);
        ioctl.entry_ns = i;
        ioctl.exit_ns = 10_000 + i;
        let mut export = buffer(MV_BF_EXPORT, 1000 + i, 1, 100_000 + i, 1, 0, 0, 100_000 + i);
        export.entry_ns = 3000 + i;
        export.exit_ns = 3010 + i;
        let mut fd = buffer(
            MV_BF_FD_INSTALL,
            1000 + i,
            1,
            100_000 + i,
            1,
            9,
            0,
            200_000 + i,
        );
        fd.entry_ns = 3020 + i;
        fd.exit_ns = 3030 + i;
        buffers.push(ioctl);
        buffers.push(export);
        buffers.push(fd);
    }
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let got = verdicts(&resolved);
    let confirmed = got
        .iter()
        .filter(|v| v.as_str() == "alloc-confirmed")
        .count();
    let born = got.iter().filter(|v| v.as_str() == "born").count();
    assert_eq!(confirmed, 0, "no window confirms");
    // Every export is still observed (a birth row each);
    // withholding means none of them joins a triple.
    assert_eq!(born, windows as usize, "all exports observed");
    assert_eq!(resolved.identity_failures, 0);
    // Two install visits per ioctl: the second matching
    // install proves ambiguity and stops the slice walk
    // (the export leg never runs past an ambiguous
    // install leg).
    assert_eq!(resolved.candidate_probes, 2 * windows);
}

/// Ambiguous exports withhold with a bounded second leg:
/// one window whose install is unique but whose export
/// repeats withholds while examining only two exports,
/// never the whole same-ino bucket.
#[test]
fn ambiguous_exports_withhold_with_bounded_second_leg() {
    let mut ioctl = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 0);
    ioctl.entry_ns = 100;
    ioctl.exit_ns = 10_000;
    let mut fd = buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 1);
    fd.entry_ns = 9000;
    fd.exit_ns = 9100;
    let mut buffers = vec![ioctl, fd];
    for i in 0..64u64 {
        let mut export = buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 100 + i);
        export.entry_ns = 200 + i;
        export.exit_ns = 210 + i;
        buffers.push(export);
    }
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let got = verdicts(&resolved);
    assert!(!got.contains(&"alloc-confirmed".to_string()), "{got:?}");
    // One install plus two exports: the second matching
    // export proves ambiguity and stops the slice walk
    // (without the early stop this shape costs 65).
    assert_eq!(resolved.candidate_probes, 3);
}

/// A corrupt install outside the window (entry past the
/// window's exit) confirms nothing: it drops out of the
/// time slice instead of joining a triple on its exit
/// stamp alone. An inverted install with both stamps
/// inside the window still joins; see the pin below.
#[test]
fn corrupt_entry_past_exit_confirms_nothing() {
    let mut ioctl = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 0);
    ioctl.entry_ns = 100;
    ioctl.exit_ns = 190;
    let mut export = buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 1);
    export.entry_ns = 101;
    export.exit_ns = 105;
    // Exit inside the window, but entry past it: the exit
    // stamp alone never joins.
    let mut fd = buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 2);
    fd.entry_ns = 195;
    fd.exit_ns = 180;
    let resolved = resolve_buffers(&input(vec![ioctl, export, fd], vec![], vec![]));
    let got = verdicts(&resolved);
    assert!(!got.contains(&"alloc-confirmed".to_string()), "{got:?}");
    assert!(got.contains(&"unknown-unjoined-fd".to_string()), "{got:?}");
}

/// An inverted install with both stamps inside the window
/// still joins: only the entry stamp slices the bucket,
/// so a corrupt order inside the window confirms like a
/// sound row (out-of-window corrupt rows drop out
/// instead, see the pin above).
#[test]
fn inverted_install_inside_window_still_joins() {
    let mut ioctl = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 0);
    ioctl.entry_ns = 100;
    ioctl.exit_ns = 190;
    let mut export = buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 1);
    export.entry_ns = 101;
    export.exit_ns = 105;
    // Entry past exit, but both stamps inside the window:
    // the entry stamp slices in and the exit stamp passes
    // the filter, so the triple still confirms.
    let mut fd = buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 2);
    fd.entry_ns = 150;
    fd.exit_ns = 140;
    let resolved = resolve_buffers(&input(vec![ioctl, export, fd], vec![], vec![]));
    let got = verdicts(&resolved);
    assert!(got.contains(&"alloc-confirmed".to_string()), "{got:?}");
}

/// A corrupt ioctl window (entry past exit) slices empty:
/// the join confirms nothing instead of panicking, beside
/// a well-formed window that still confirms.
#[test]
fn corrupt_ioctl_window_confirms_nothing() {
    let mut corrupt = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 0);
    corrupt.entry_ns = 190;
    corrupt.exit_ns = 100;
    let mut export = buffer(MV_BF_EXPORT, 7, 1, 11111, 1, 0, 0, 1);
    export.entry_ns = 101;
    export.exit_ns = 105;
    let mut fd = buffer(MV_BF_FD_INSTALL, 7, 1, 11111, 1, 9, 0, 2);
    fd.entry_ns = 110;
    fd.exit_ns = 120;
    let mut sound = buffer(MV_BF_IOCTL_ALLOC, 0, 0, 0, 0, 9, 0, 3);
    sound.entry_ns = 200;
    sound.exit_ns = 290;
    let mut export2 = buffer(MV_BF_EXPORT, 8, 1, 22222, 1, 0, 0, 4);
    export2.entry_ns = 201;
    export2.exit_ns = 205;
    let mut fd2 = buffer(MV_BF_FD_INSTALL, 8, 1, 22222, 1, 9, 0, 5);
    fd2.entry_ns = 210;
    fd2.exit_ns = 220;
    let resolved = resolve_buffers(&input(
        vec![corrupt, export, fd, sound, export2, fd2],
        vec![],
        vec![],
    ));
    let got = verdicts(&resolved);
    // Exactly the sound window confirms; the corrupt one
    // joins nothing and panics nothing.
    assert_eq!(
        got.iter()
            .filter(|v| v.as_str() == "alloc-confirmed")
            .count(),
        1,
        "{got:?}"
    );
    assert!(got.contains(&"unknown-unjoined-fd".to_string()), "{got:?}");
}

/// Recycled-inode overlap withholds all with a bounded
/// export leg: overlapping ioctl windows, one distinct fd
/// per window, one inode recycled across released
/// generations, tag 0. No export matches any window, and
/// the lineage index hands each ioctl only its own
/// generation's export — two visits per ioctl, never the
/// whole same-ino bucket per ioctl.
#[test]
fn export_leg_overlap_zero_match_withholds_with_bounded_work() {
    let windows = 2048u64;
    let mut buffers = Vec::new();
    for i in 0..windows {
        let inode = 42;
        let token = 7;
        let generation = i + 1;
        let fd_num = 9 + i as u32;
        let base = 100_000 + i * 100;
        let mut window = ioctl(fd_num, i * 4 + 3);
        window.entry_ns = 1000 + i;
        window.exit_ns = 600_000 + i;
        let mut export = buffer(MV_BF_EXPORT, token, generation, inode, 0, 0, 0, i * 4);
        export.entry_ns = base;
        export.exit_ns = base;
        let mut fd = buffer(
            MV_BF_FD_INSTALL,
            token,
            generation,
            inode,
            0,
            fd_num,
            0,
            i * 4 + 1,
        );
        fd.entry_ns = base + 10;
        fd.exit_ns = base + 10;
        let mut release = buffer(MV_BF_RELEASE, token, generation, inode, 0, 0, 0, i * 4 + 2);
        release.entry_ns = base + 20;
        release.exit_ns = base + 20;
        buffers.push(export);
        buffers.push(fd);
        buffers.push(release);
        buffers.push(window);
    }
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let got = verdicts(&resolved);
    assert_eq!(
        got.iter()
            .filter(|v| v.as_str() == "alloc-confirmed")
            .count(),
        0,
        "no window confirms"
    );
    // One install plus one export examined per window: the
    // export index keys the exact lineage, so each ioctl
    // visits only its own generation's export (without the
    // lineage key this shape costs windows * (windows + 1)
    // visits).
    assert_eq!(resolved.candidate_probes, 2 * windows);
}

/// Recycled-inode overlap confirms all with a bounded
/// export leg: the same overlapping distinct-fd recycled
/// shape as the zero-match pin, but tag 1, so every window
/// holds exactly one lineage-matching export. All windows
/// confirm at two visits per ioctl.
#[test]
fn export_leg_overlap_one_match_confirms_all_with_bounded_work() {
    let windows = 2048u64;
    let mut buffers = Vec::new();
    for i in 0..windows {
        let inode = 42;
        let token = 7;
        let generation = i + 1;
        let fd_num = 9 + i as u32;
        let base = 100_000 + i * 100;
        let mut window = ioctl(fd_num, i * 4 + 3);
        window.entry_ns = 1000 + i;
        window.exit_ns = 600_000 + i;
        let mut export = buffer(MV_BF_EXPORT, token, generation, inode, 1, 0, 0, i * 4);
        export.entry_ns = base;
        export.exit_ns = base;
        let mut fd = buffer(
            MV_BF_FD_INSTALL,
            token,
            generation,
            inode,
            1,
            fd_num,
            0,
            i * 4 + 1,
        );
        fd.entry_ns = base + 10;
        fd.exit_ns = base + 10;
        let mut release = buffer(MV_BF_RELEASE, token, generation, inode, 1, 0, 0, i * 4 + 2);
        release.entry_ns = base + 20;
        release.exit_ns = base + 20;
        buffers.push(export);
        buffers.push(fd);
        buffers.push(release);
        buffers.push(window);
    }
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let got = verdicts(&resolved);
    assert_eq!(
        got.iter()
            .filter(|v| v.as_str() == "alloc-confirmed")
            .count(),
        windows as usize,
        "all {windows} windows confirm"
    );
    assert_eq!(resolved.identity_failures, 0);
    // One install plus one export examined per window (the
    // pre-index shape costs windows * (windows + 1) visits
    // for the same confirmations).
    assert_eq!(resolved.candidate_probes, 2 * windows);
}

#[test]
fn allocation_join_diagnostics_separate_ineligible_missing_and_competing_observations() {
    use AllocationJoinReason::*;
    let call = ioctl(9, 10);
    let export = buffer(MV_BF_EXPORT, 7, 1, 12345, 1, 0, 0, 1);
    let fd = buffer(MV_BF_FD_INSTALL, 7, 1, 12345, 1, 9, 0, 3);
    let second_export = BufferObservation {
        ordinal: 2,
        ..export.clone()
    };
    let second_fd = BufferObservation {
        ordinal: 4,
        ..fd.clone()
    };
    for (rows, reason, expected) in [
        (vec![call.clone(), export.clone()], NoFdCandidate, 1),
        (vec![call.clone(), fd.clone()], NoExportCandidate, 1),
        (vec![call.clone(), fd.clone(), second_fd], CompetingFd, 1),
        (
            vec![call.clone(), fd.clone(), export.clone(), second_export],
            CompetingExport,
            1,
        ),
        (
            vec![call.clone(), ioctl(9, 11), fd.clone(), export.clone()],
            CompetingReverse,
            2,
        ),
        (vec![call.clone(), fd.clone(), export.clone()], Confirmed, 1),
    ] {
        let resolved = resolve_buffers(&input(rows, vec![], vec![]));
        assert_eq!(resolved.allocation_join_counts.total(), expected);
        assert_eq!(
            resolved.allocation_join_counts.count(reason),
            expected,
            "{reason:?}"
        );
        assert_eq!(
            verdicts(&resolved)
                .iter()
                .filter(|v| v.as_str() == "alloc-confirmed")
                .count(),
            usize::from(reason == Confirmed),
        );
    }

    let failed = BufferObservation {
        result: -1,
        ..call.clone()
    };
    let resolved = resolve_buffers(&input(vec![failed], vec![], vec![]));
    assert_eq!(resolved.allocation_join_counts.total(), 0);

    let mut broken = input(vec![call, fd, export], vec![], vec![]);
    broken.transport_loss = true;
    let resolved = resolve_buffers(&broken);
    assert_eq!(resolved.allocation_join_counts.total(), 1);
    assert_eq!(resolved.allocation_join_counts.count(TransportUnproved), 1);
    assert_eq!(resolved.candidate_probes, 0);
    assert!(!verdicts(&resolved).iter().any(|v| v == "alloc-confirmed"));
}

/// Same-fd overlap withholds all with a bounded install
/// leg: overlapping ioctl windows share fd 9, every
/// install entry lands inside every window, but every
/// install exit falls past every ioctl exit, so no install
/// ever matches. Each ioctl walks its slice only up to the
/// per-ioctl work cap, then withholds.
#[test]
fn install_leg_overlap_zero_match_withholds_with_bounded_work() {
    let windows = 2048u64;
    let mut buffers = Vec::new();
    for i in 0..windows {
        let mut window = ioctl(9, i * 3 + 2);
        window.entry_ns = i;
        window.exit_ns = 10_000 + i;
        let mut export = buffer(MV_BF_EXPORT, 1000 + i, 1, 100_000 + i, 1, 0, 0, i * 3);
        export.entry_ns = 3000 + i;
        export.exit_ns = 3010 + i;
        let mut fd = buffer(
            MV_BF_FD_INSTALL,
            1000 + i,
            1,
            100_000 + i,
            1,
            9,
            0,
            i * 3 + 1,
        );
        fd.entry_ns = 3020 + i;
        fd.exit_ns = 20_000 + i;
        buffers.push(export);
        buffers.push(fd);
        buffers.push(window);
    }
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let got = verdicts(&resolved);
    assert_eq!(
        got.iter()
            .filter(|v| v.as_str() == "alloc-confirmed")
            .count(),
        0,
        "no window confirms"
    );
    // The per-ioctl work cap (128 visits on this leg) ends
    // each match-poor slice walk; the export leg never runs
    // past a withheld install leg (without the cap this
    // shape costs windows-squared visits).
    assert_eq!(resolved.candidate_probes, 128 * windows);
    assert_eq!(resolved.allocation_join_counts.total(), windows);
    assert_eq!(
        resolved
            .allocation_join_counts
            .count(AllocationJoinReason::WorkLimit),
        windows
    );
    assert_eq!(
        resolved
            .allocation_join_counts
            .count(AllocationJoinReason::NoFdCandidate),
        0
    );
}

/// Disjoint recycled-inode windows confirm all at unchanged
/// cost: the same distinct-fd recycled-inode triple as the
/// overlap pins, but with disjoint ioctl windows. The fix
/// changes nothing here — one install plus one export per
/// window before and after.
#[test]
fn disjoint_recycled_inode_confirms_all_at_unchanged_cost() {
    let windows = 2048u64;
    let mut buffers = Vec::new();
    for i in 0..windows {
        let inode = 42;
        let token = 7;
        let generation = i + 1;
        let fd_num = 9 + i as u32;
        let base = 100_000 + i * 100;
        let mut window = ioctl(fd_num, i * 4 + 3);
        window.entry_ns = base - 50;
        window.exit_ns = base + 50;
        let mut export = buffer(MV_BF_EXPORT, token, generation, inode, 1, 0, 0, i * 4);
        export.entry_ns = base;
        export.exit_ns = base;
        let mut fd = buffer(
            MV_BF_FD_INSTALL,
            token,
            generation,
            inode,
            1,
            fd_num,
            0,
            i * 4 + 1,
        );
        fd.entry_ns = base + 10;
        fd.exit_ns = base + 10;
        let mut release = buffer(MV_BF_RELEASE, token, generation, inode, 1, 0, 0, i * 4 + 2);
        release.entry_ns = base + 20;
        release.exit_ns = base + 20;
        buffers.push(export);
        buffers.push(fd);
        buffers.push(release);
        buffers.push(window);
    }
    let resolved = resolve_buffers(&input(buffers, vec![], vec![]));
    let got = verdicts(&resolved);
    assert_eq!(
        got.iter()
            .filter(|v| v.as_str() == "alloc-confirmed")
            .count(),
        windows as usize,
        "all {windows} windows confirm"
    );
    assert_eq!(resolved.identity_failures, 0);
    assert_eq!(resolved.candidate_probes, 2 * windows);
}
