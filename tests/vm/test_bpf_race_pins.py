#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side pins for the identity-race fixes.

The lifecycle and copy probes' race behavior is qualified
by the multi-CPU VM stress gate
(tests/vm/test_identity_races.py), which needs a trusted
runner. These pins run on every host and fail closed if
the fixed semantics silently revert: exist-only generation
insert, delete-own-generation unmap, and an avalanched
call id. White-box by design: the flags are the fix.
(Ported to the Rust probes at the cutover; the C-probe
originals retired with the C tree.)
"""

import os
import re

REPO = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LIFECYCLE = os.path.join(
    REPO, "crates", "ebpf", "src", "lifecycle.rs")
COPY = os.path.join(
    REPO, "crates", "ebpf", "src", "copy.rs")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def test_gen_insert_is_exist_only():
    src = read(LIFECYCLE)
    assert re.search(
        r"MV_GEN_TABLE\.insert\(key, gen, BPF_NOEXIST as u64\)",
        src), "gen claim has no exist-only insert"
    assert "MV_GEN_TABLE.insert" in src, "gen claim insert not found"
    assert not re.search(r"MV_GEN_TABLE\.insert\([^)]*BPF_ANY", src), \
        "gen_table takes BPF_ANY; concurrent same-key maps " \
        "would overwrite"


def test_gen_insert_reclaims_tombstones():
    # A failed delete leaves a zero tombstone behind; with
    # exist-only insert the map path must reclaim it (BPF_EXIST
    # update) instead of stranding the key unassignable.
    src = read(LIFECYCLE)
    assert "BPF_NOEXIST" in src, "insert is not exist-only"
    assert re.search(
        r"fn mv_claim_gen[\s\S]{0,1200}BPF_EXIST", src), \
        "no tombstone-reclaim path in the claim function"


def test_unmap_deletes_own_generation():
    # Lookup-then-delete can remove a newer generation; the
    # unmap path must tombstone only the generation it read.
    src = read(LIFECYCLE)
    assert re.search(
        r"fn try_mv_unmap[\s\S]*?"
        r"count_cas\(slot, gen, 0\)", src), \
        "unmap has no compare-and-swap tombstone on its slot"


def test_outer_enter_arms_unconditionally():
    # The arming insert must overwrite: a stuck predecessor is
    # garbage by definition, and NOEXIST would strand the key.
    src = read(LIFECYCLE)
    m = re.search(
        r"fn try_mv_map_enter[\s\S]*?fn try_mv_map_outer", src)
    assert m, "outer-enter region not found"
    assert "BPF_ANY" in m.group(0), \
        "outer arming is not unconditional-overwrite"


def test_outer_synthesizes_on_retired_proof_only():
    # The synthesizer must never blind-spend: it emits iff the
    # release hook retired exactly this pending generation
    # (both kernel-observed facts about the same inner), then
    # deletes the proof so concurrent same-key fexits emit at
    # most once. No generation-table CAS or delete may remain
    # in the synth path: the release already retired the slot,
    # and any live generation there belongs to a reuser.
    src = read(LIFECYCLE)
    m = re.search(
        r"fn try_mv_map_outer\([\s\S]*", src)
    assert m, "outer region not found"
    body = m.group(0)
    assert "MV_LC_RETIRED" in body, \
        "outer exit never consults the retired proof"
    assert "retired == pending.gen" in body, \
        "outer exit never matches proof to pending"
    spend = body.find("MV_LC_RETIRED.remove")
    assert spend >= 0, "outer exit never spends the proof"
    emit = body.find("MV_LC_KIND_UNMAP", spend)
    assert emit > spend, "outer emits before spending the proof"
    assert "count_cas(gslot, pending.gen, 0)" not in body, \
        "outer exit still blind-spends the generation table"
    assert "MV_GEN_TABLE.remove" not in body, \
        "outer exit deletes from the generation table"


def test_outer_gen_zero_never_synthesizes():
    # A diverted inner has no claimed generation, and no mark
    # can attribute its cleanup: a same-task IRQ reusing the
    # slot shares pid_tgid and could take any mark, emitting
    # a phantom duplicate with no kernel event behind it. The
    # gen-0 branch must spend its pending entry and return
    # with no marker table, no CAS, and no emit.
    src = read(LIFECYCLE)
    assert "MV_LC_UNMAP_SEEN" not in src, \
        "cleanup marker table resurrected"
    m = re.search(
        r"if pending\.gen == 0 \{[\s\S]*?let _ = MV_LC_PENDING\.remove",
        src)
    assert m, "gen-0 branch not found"
    body = m.group(0)
    assert "count_cas" not in body, \
        "gen-0 branch still CASes"
    assert "MV_LC_KIND_UNMAP" not in body, \
        "gen-0 branch still emits a phantom cleanup"


def test_retired_proof_map_is_lru():
    # Stranded proofs (bypass release + idle/missed fexit)
    # must be reclaimed by later writes, never pin the
    # table: the retired map is LRU_HASH, not HASH.
    src = read(LIFECYCLE)
    assert "LruHashMap<GenKey, u64>" in src, \
        "retired proof map is not LRU"
    assert "static MV_LC_RETIRED: LruHashMap" in src, \
        "MV_LC_RETIRED is not an LruHashMap"


def test_release_retires_silently():
    # The release hook retires stranded generations before a
    # reuse can consume them. It guards the frozen argument
    # layout, takes a live generation by CAS, records the
    # retired proof for the outer fexit, never emits, and
    # never deletes (a reuser may reclaim the tombstone
    # between the CAS and any remove).
    src = read(LIFECYCLE)
    body = _probe_body(src, "try_mv_release")
    assert "func_arg_cnt" in body, \
        "release has no argument-count guard"
    assert "MV_FLAG_ARGCNT" in body, \
        "release never raises ARGCNT"
    assert "count_cas(slot, current, 0)" in body, \
        "release takes no generation by CAS"
    assert "MV_LC_RETIRED.insert" in body, \
        "release records no retired proof"
    assert re.search(
        r"count_cas\(slot, current, 0\)\s*\} == current\s*\{"
        r"[^}]*MV_LC_RETIRED\.insert", body), \
        "release proof insert is not gated on the won CAS"
    assert "mv_emit_lc" not in body, \
        "release hook emits (must stay silent)"
    assert "MV_GEN_TABLE.remove" not in body, \
        "release hook deletes (must leave tombstones)"


def test_outer_skips_foreign_pending():
    # A foreign entry belongs to its owner: the outer exit
    # must return without deleting anything (unfilled own
    # entries are left for the next arming to overwrite).
    src = read(LIFECYCLE)
    m = re.search(
        r"if pending\.pid != me \|\| pending\.filled == 0 \{[\s\S]*?\n    \}",
        src)
    assert m, "outer foreign-entry branch not found"
    assert "MV_LC_PENDING.remove" not in m.group(0), \
        "outer exit deletes on the fallback path"


def test_outer_pid_zero_spends_without_synthesizing():
    # pid_tgid 0 never synthesizes (the pid gate cannot
    # separate two idle CPUs arming the same key), but it
    # must still spend its own entry: a gate before the
    # success spend would strand every idle-context map.
    src = read(LIFECYCLE)
    m = re.search(
        r"fn try_mv_map_outer\([\s\S]*", src)
    assert m, "outer region not found"
    body = m.group(0)
    gate = re.search(
        r"if me == 0 \{\s*let _ = MV_LC_PENDING\.remove",
        body)
    assert gate, "outer exit has no pid-0 spend-and-return gate"
    success = body.find("Outer success")
    assert 0 <= success < gate.start(), \
        "pid-0 gate sits before the success spend"


def test_lost_map_cleans_own_generation():
    # The lost-record cleanup must not delete a newer
    # generation that won the key after our insert.
    src = read(LIFECYCLE)
    m = re.search(
        r"fn mv_map_result[\s\S]*?fn try_mv_unmap", src)
    assert m, "mv_map_result region not found"
    assert "count_cas(slot, gen, 0)" in m.group(0), \
        "map cleanup has no compare-and-swap on its slot"


def test_call_id_avalanches():
    # The XOR call id collides systematically; the fixed id
    # avalanches all three inputs (splitmix64 finalizer).
    src = read(COPY)
    m = re.search(
        r"fn call_id\("
        r"[\s\S]*?\n\}\n",
        src)
    assert m, "call_id not found"
    body = m.group(0)
    flat = body.replace("_", "").lower()
    assert "0xbf58476d1ce4e5b9" in flat, \
        "call id lacks the avalanche mixer"
    assert "tlb_addr ^" not in body, \
        "call id still uses the plain XOR shape"


def _probe_body(src, name):
    m = re.search(
        r"fn %s\([\s\S]*?\n\}\n" % re.escape(name), src)
    assert m, "%s not found" % name
    return m.group(0)


def test_fexit_guards_arg_layout():
    # Every fexit/fentry probe checks the frozen argument
    # count before reading any argument: a signature drift
    # would otherwise read garbage as addresses. The flag
    # surfaces to verdicts (userspace voids on ARGCNT).
    for path, fns in (
            (LIFECYCLE, ("try_mv_map_result", "try_mv_unmap",
                         "try_mv_map_enter", "try_mv_map_outer",
                         "try_mv_release")),
            (COPY, ("mv_sync_device", "mv_sync_cpu", "mv_bounce",
                    "mv_bounce_exit"))):
        src = read(path)
        for name in fns:
            body = _probe_body(src, name)
            assert "func_arg_cnt" in body, \
                "%s has no argument-count guard" % name
            assert "MV_FLAG_ARGCNT" in body, \
                "%s never raises ARGCNT" % name


def test_fexit_ret_failure_raises():
    # A failed return-value read must raise, never emit or
    # silently continue: both fexit paths check ctx.ret().
    src = read(LIFECYCLE)
    for name in ("try_mv_map_result", "try_mv_map_outer"):
        body = _probe_body(src, name)
        assert "ctx.ret()" in body, \
            "%s never reads the return value" % name
        assert re.search(
            r"Err\(_\) => \{\s*mv_raise\(MV_FLAG_ARGCNT\);\s*return;",
            body), "%s swallows a failed return read" % name


def test_invalid_phys_takes_fail_path():
    # DMA_MAPPING_ERROR (all-ones phys) must take the
    # failure branch in both fexit paths, never the
    # success claim: the inner drops its arming and emits
    # an ok=false map, the outer synthesizes cleanup.
    src = read(LIFECYCLE)
    assert "ret == MV_INVALID_PHYS" in src, \
        "no invalid-phys fail branch"
    inner = _probe_body(src, "try_mv_map_result")
    assert re.search(
        r"if ret == MV_INVALID_PHYS \{[\s\S]*?"
        r"MV_LC_KIND_MAP, 0,", inner), \
        "inner error path emits no failing map record"
    outer = _probe_body(src, "try_mv_map_outer")
    assert re.search(
        r"if ret != MV_INVALID_PHYS \{[\s\S]*?return;\s*\n    \}",
        outer), "outer success return is not fenced first"
