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
    BufferObservation, BuffersInput, EdgeObservation, ScanInput, ScanRowInput, resolve_buffers,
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
    BuffersInput {
        buffers,
        edges,
        scans,
        scan_failed: false,
        edge_exhaustion: false,
        window_start_ns: 0,
        window_end_ns: 1_000_000,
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
    assert_eq!(
        verdicts
            .iter()
            .filter(|v| v.as_str() == "importer-ref")
            .count(),
        2,
        "{verdicts:?}"
    );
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
/// (released plus importer-ref) instead of unlinking; a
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
        terminal_verdicts.contains(&"importer-ref".to_string()),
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
    // C27, not C24).
    lost.transport_loss = false;
    let clean = resolve_buffers(&lost);
    let clean_verdicts = verdicts(&clean);
    for positive in [
        "born",
        "released",
        "edge-attached",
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
