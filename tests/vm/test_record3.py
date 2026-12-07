#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Shipped three-channel record against oracle scenario 1.

SUPERSEDED by tests/vm/test_battery.py case `record3`
(battery port: the sealed-candidate record runs directly
under the bound reference profile with no bridge); kept
until the reviewed removal step.

Boots the guest, runs the real `memveil record` with the
attempt plus lifecycle plus copy channels under a minted
test profile, drives oracle 0.4.0 scenario 1 (nested
4096+1024 maps, cpu syncs, witnessed copies, paired
unmaps), and compares the shipped capture against the
frozen canonical scenario-1 expectations. Address-blind
throughout: mapping identity travels on wire generations.
"""

import json
import os
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from consume import parse_oracle_log
from evidence_retention import (expected_from_verified,
                                retain_failure)
import gate_kernel  # noqa: E402
from lifecycle_env import (BRIDGE, COPY_PROBE, LIFECYCLE_PROBE,
                           ensure_oracle_module,
                           require_lifecycle_env)
from test_attempt_capture import evidence
from vm_boot import cleanup, run_guest, verify_exports

REPO = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
ATTEMPT_PROBE = os.path.join(
    REPO, "build", "bpf", "swiotlb_attempt.bpf.o")
SPEC = os.path.join(REPO, "tests", "vm", "fixtures",
                    "canonical-expectations.json")


def _mint_profile(lc_obj=None, cp_obj=None):
    if (lc_obj is None) != (cp_obj is None):
        raise ValueError(
            "mint needs both lc and cp objects or neither")
    out = os.path.join(REPO, "build", "vm",
                       "record3-profile.json")
    argv = [sys.executable,
           os.path.join(REPO, "tests", "vm",
                        "mint_record3_profile.py"),
           "--base", str(gate_kernel.SELECTED), "--out", out]
    if lc_obj is not None:
        argv += ["--lc", str(lc_obj), "--cp", str(cp_obj)]
    proc = subprocess.run(
        argv, capture_output=True, text=True, timeout=180)
    assert proc.returncode == 0, proc.stderr[-2000:]
    with open(out) as handle:
        profile = json.load(handle)
    assert profile["schema_version"] == "0.1.2", profile
    assert {hook["function"] for hook in profile["hooks"]
            if hook["kind"] == "tracing"} == {
        "swiotlb_tbl_map_single",
        "__swiotlb_tbl_unmap_single",
        "__swiotlb_sync_single_for_device",
        "__swiotlb_sync_single_for_cpu",
        "swiotlb_bounce"}, profile
    return profile


def _events(path):
    with open(path) as handle:
        return [json.loads(line) for line in handle
                if line.strip()]


def check_capture_session(events, session, record, tag,
                          span_lo, span_hi, profile_id,
                          paired=True, end_reason="duration",
                          strict_loss=True,
                          expect_decision=None):
    """Session-wide record admission, quality, and ordering.

    paired=True expects the designed v2 split (correlation
    honestly partial); single-channel captures without
    lifecycle refs pass paired=False (correlation not
    applicable: attempt counting has nothing to correlate).
    expect_decision overrides the admitted profile
    decision string for rebound legs (the battery runner
    admits under the bound reference profile instead of
    the retired record3-ephemeral mint). strict_loss
    demands exact loss accounting, and detail accepts the
    honest lifecycle partial (partial status, zero loss,
    lower-bound label) beside complete_for_scope.
    """
    bad = []
    if record["exit"] != 0:
        bad.append("%s: record exit %r != 0 (non-strict)"
                   % (tag, record["exit"]))
    if session["capture"]["finalized"] is not True:
        bad.append("%s: capture not finalized" % tag)
    decision = evidence(session, "profile.decision")
    want_decision = ("candidate %s: "
                     "bindings hold (profile unvalidated)"
                     % profile_id) if expect_decision is None \
        else expect_decision
    if decision != want_decision:
        bad.append("%s: profile decision %r" % (tag, decision))
    if session["capture"].get("end_reason") != end_reason:
        bad.append("%s: end_reason %r want %r"
                   % (tag, session["capture"].get("end_reason"),
                      end_reason))
    window = session["capture"]["window"]
    span = int(window["end_ns"]) - int(window["start_ns"])
    if not span_lo <= span <= span_hi:
        bad.append("%s: window span %d ns outside [%d, %d]"
                   % (tag, span, span_lo, span_hi))
    for channel in ("detail", "aggregate"):
        quality = session["quality"][channel]
        if strict_loss:
            honest_partial = (
                channel == "detail"
                and quality["status"] == "partial"
                and quality["loss_count"] == "0"
                and "lifecycle loss counts are a lower bound"
                in quality["reason"])
            if quality["status"] != "complete_for_scope" \
                    and not honest_partial:
                bad.append("%s: %s quality %r"
                           % (tag, channel, quality))
            if quality["loss_count"] != "0":
                bad.append("%s: %s loss %r"
                           % (tag, channel,
                              quality["loss_count"]))
        elif quality["status"] not in (
                "complete_for_scope", "partial"):
            bad.append("%s: %s quality %r"
                       % (tag, channel, quality))
    corr = session["quality"]["correlation"]
    if paired:
        if corr["status"] != "partial":
            bad.append("%s: correlation quality %r" % (tag, corr))
        for phrase in ("copy without pending operation",
                       "sync references unknown mapping"):
            if phrase not in corr["reason"]:
                bad.append("%s: correlation reason %r"
                           % (tag, corr["reason"]))
    elif corr["status"] != "not_applicable":
        bad.append("%s: 1ch correlation quality %r" % (tag, corr))
    elif "needs no cross-event correlation" not in corr["reason"]:
        bad.append("%s: 1ch correlation reason %r"
                   % (tag, corr["reason"]))
    if session["quality"]["terminal"]["status"] != "partial":
        bad.append("%s: terminal quality %r"
                   % (tag, session["quality"]["terminal"]))
    seqs = [int(e["seq"]) for e in events]
    if seqs != sorted(seqs) or len(set(seqs)) != len(seqs):
        bad.append("%s: event seq not ordered unique" % tag)
    sids = {e["session_id"] for e in events}
    if sids != {session["session_id"]}:
        bad.append("%s: session ids %r" % (tag, sids))
    return bad


def check_lifetimes(maps, unmaps, tag, exact):
    """Generation-paired release order; lifetimes never negative."""
    bad = []
    born = {}
    for event in maps:
        gen = event["data"]["wire_generation"]
        if gen is None:
            continue
        born.setdefault(gen, int(event["ts_ns"]))
    for event in unmaps:
        gen = event["data"]["wire_generation"]
        if gen not in born:
            bad.append("%s: unmap without map gen %r"
                       % (tag, gen))
        elif int(event["ts_ns"]) < born[gen]:
            bad.append("%s: negative lifetime gen %r" % (tag, gen))
    if exact and sorted(
            e["data"]["wire_generation"] for e in unmaps
            ) != sorted(born):
        bad.append("%s: unmap gens differ from map gens" % tag)
    return bad


def check_oracle_slice(events, tag):
    """Exact scenario-1 multisets plus generation pairing."""
    bad = []
    kinds = {}
    for event in events:
        kinds.setdefault(event["kind"], []).append(event)
    maps = kinds.get("map_result", [])
    unmaps = kinds.get("unmap", [])
    syncs = kinds.get("sync_request", [])
    copies = kinds.get("copy", [])
    attempts = kinds.get("bounce_attempt", [])
    if len(maps) != 2:
        bad.append("%s: want 2 map_result, got %d"
                   % (tag, len(maps)))
    if len(unmaps) != 2:
        bad.append("%s: want 2 unmap, got %d"
                   % (tag, len(unmaps)))
    if len(syncs) != 2:
        bad.append("%s: want 2 sync_request, got %d"
                   % (tag, len(syncs)))
    if len(copies) != 2:
        bad.append("%s: want 2 copy, got %d"
                   % (tag, len(copies)))
    if len(attempts) != 2:
        bad.append("%s: want 2 bounce_attempt, got %d"
                   % (tag, len(attempts)))
    if sorted(e["data"]["mapped_bytes"] for e in maps
              ) != ["1024", "4096"]:
        bad.append("%s: map sizes %r"
                   % (tag, [e["data"].get("mapped_bytes")
                            for e in maps]))
    if [e["data"]["success"] for e in maps] != [True, True]:
        bad.append("%s: map success %r" % (tag, maps))
    gens = [e["data"]["wire_generation"] for e in maps]
    if any(g in (None, "0") for g in gens):
        bad.append("%s: map gen unassigned %r" % (tag, gens))
    if len(set(gens)) != 2:
        bad.append("%s: maps share gen %r" % (tag, gens))
    bad += check_lifetimes(maps, unmaps, tag, True)
    if sorted(e["data"]["length"] for e in syncs
              ) != ["1024", "4096"]:
        bad.append("%s: sync lengths %r" % (tag, syncs))
    for e in syncs:
        if (e["data"]["offset_known"],
                e["data"]["offset"]) != (False, None):
            bad.append("%s: sync offset %r" % (tag, e))
    if sorted(e["data"]["bytes"] for e in copies
              ) != ["1024", "4096"]:
        bad.append("%s: copy bytes %r" % (tag, copies))
    for e in copies:
        if e["data"]["direction"] != "original_to_bounce":
            bad.append("%s: copy dir %r" % (tag, e))
    return bad


def check_record3_capture(events, session, record, tag,
                          expect_decision=None):
    """Session checks plus whole-capture scenario-1 multisets."""
    bad = check_capture_session(
        events, session, record, tag,
        20_000_000_000, 45_000_000_000, "record3-ephemeral",
        expect_decision=expect_decision)
    bad += check_oracle_slice(events, tag)
    kinds = {}
    for event in events:
        kinds.setdefault(event["kind"], []).append(event)
    ends = {}
    for snap in kinds.get("counter_snapshot", []):
        ends.setdefault(snap["data"]["counter_id"], []).append(
            snap["data"]["value"])
    if sorted(ends.get("swiotlb.bounce_attempts", [])) != [
            "0", "2"]:
        bad.append("%s: attempt counter %r" % (tag, ends))
    if sorted(ends.get("swiotlb.requested_bytes", [])) != [
            "0", "5120"]:
        bad.append("%s: bytes counter %r" % (tag, ends))
    pools = kinds.get("pool_sample", [])
    # Closing pair (baseline-held, final) trails the periodic
    # samples; the 30 s window fires about once a second,
    # fewer under load (skipped ticks never backfill).
    periodic = len(pools) - 2
    if not 10 <= periodic <= 40:
        bad.append("%s: want 10..40 periodic pool_sample, got %d"
                   % (tag, periodic))
    elif pools[-1]["data"]["used_bytes"] != pools[-2][
            "data"]["used_bytes"]:
        bad.append("%s: pool not drained to baseline %r"
                   % (tag, pools[-2:]))
    return sorted(bad)


def check_record3_witness(ops_log, events, tag, per_op):
    """Executed-copy witness ties for one scenario-1 run.

    Every oracle op must carry exactly its frozen witness
    entries — the expected map kind, its own outcome
    mapping, and the verified lengths — and the
    witnessed-executed total must equal the captured copy
    bytes: requested sizes alone never prove executed
    copies, and matching totals alone never prove the
    right op witnessed them. per_op is the frozen
    scenario-1 per-op table.
    """
    bad = []
    witnessed = 0
    for op in sorted(ops_log):
        entries = ops_log[op].get("witness", [])
        if not entries:
            bad.append("%s: op %d lacks executed-copy witness"
                       % (tag, op))
            continue
        for entry in entries:
            if entry["verified"] != entry["copied"]:
                bad.append(
                    "%s: op %d witness copy=%s verified %d "
                    "!= copied %d" % (
                        tag, op, entry["copy"],
                        entry["verified"], entry["copied"]))
            witnessed += entry["verified"]
        want = per_op.get(str(op), {}).get("witness")
        if want is None:
            bad.append("%s: op %d lacks frozen witness "
                       "expectation" % (tag, op))
            continue
        mapping = ops_log[op].get("mapping")
        expected = sorted((kind, mapping, copied, verified)
                          for kind, copied, verified in want)
        got = sorted((entry["copy"], entry.get("mapping"),
                      entry["copied"], entry["verified"])
                     for entry in entries)
        if got != expected:
            bad.append("%s: op %d witness %r != frozen %r"
                       % (tag, op, got, expected))
    eff = sum(int(event["data"]["bytes"]) for event in events
              if event["kind"] == "copy")
    if eff != witnessed:
        bad.append("%s: captured copy bytes %d != "
                   "witnessed-executed %d" % (tag, eff, witnessed))
    return sorted(bad)


def test_record3_three_channel_capture():
    require_lifecycle_env(LIFECYCLE_PROBE, COPY_PROBE,
                          ATTEMPT_PROBE, BRIDGE,
                          retired_to="the battery record3 case")
    ensure_oracle_module()
    _mint_profile()
    with open(SPEC) as handle:
        frozen = json.load(handle)
    assert frozen["frozen_for_module"] == "0.4.0", frozen
    tmp = None
    try:
        tmp, proc = run_guest("record3", timeout=900)
        assert proc.returncode == 0, \
            "guest failed: %s" % proc.stderr[-2000:]
        got = verify_exports(
            tmp, "record3",
            ["identity.json", "record.json",
             "cap-session.json", "cap-events.ndjson",
             "r3-oracle.log"])
        expected = expected_from_verified(got, "record3")
        ident = json.loads(got["identity.json"].read_text())
        assert ident["release"] == gate_kernel.selected().release, ident
        record = json.loads(got["record.json"].read_text())
        session = json.loads(
            got["cap-session.json"].read_text())
        events = _events(got["cap-events.ndjson"])
        ops_log, releases, complete = parse_oracle_log(
            str(got["r3-oracle.log"]))
        assert complete, "oracle scenario 1 incomplete"
        assert len(ops_log) == 2, ops_log
        assert sorted(entry["requested"] for entry in
                      ops_log.values()) == [1024, 4096], ops_log
        bad = check_record3_capture(events, session,
                                    record, "r3")
        assert not bad, "\n".join(bad)
        witnessed = frozen["n"]["witnessed_total"]
        eff = sum(int(e["data"]["bytes"]) for e in events
                  if e["kind"] == "copy")
        assert eff == witnessed, (eff, witnessed)
        print("r3: 2 maps + 2 syncs + 2 copies + "
              "%d attempts, eff=%d ok"
              % (sum(1 for e in events
                     if e["kind"] == "bounce_attempt"),
                 eff))
    except Exception:
        retain_failure(tmp, "record3")
        print(f"gate artifacts kept at {tmp}")
        raise
    else:
        cleanup(tmp, "record3", expected=expected)


def _witness_ops_log(tmp_path, witness_lines):
    """Parsed scenario-1 oracle traffic with chosen witness lines."""
    lines = []
    for op, size in ((0, 4096), (1, 1024)):
        lines.append("op=%d attempt requested=%d forced=0"
                     % (op, size))
        lines.append("op=%d outcome=success mapping=%d mapped=%d"
                     % (op, op, size))
    lines.extend(witness_lines)
    lines.append("mapping=0 release lifetime_ns=112398446")
    lines.append("mapping=1 release lifetime_ns=2732290")
    lines.append("script complete ops=2")
    path = tmp_path / "r3-oracle.log"
    path.write_text("".join("[0.0] mv-oracle: %s\n" % line
                            for line in lines))
    ops, _, _ = parse_oracle_log(str(path))
    return ops


def _witness_copy_events(*sizes):
    return [{"kind": "copy", "data": {"bytes": str(size)}}
            for size in sizes]


def test_record3_witness_accepts_verified_run(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=1 witness copy=map copied=1024 verified=1024",
    ])
    assert check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_per_op()) == []


def test_record3_witness_flags_missing_entries(tmp_path):
    ops = _witness_ops_log(tmp_path, [])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_per_op())
    assert any("lacks executed-copy witness" in reason
               for reason in bad), bad


def test_record3_witness_flags_unverified_bytes(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=1 witness copy=map copied=1024 verified=512",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_per_op())
    assert any("verified" in reason for reason in bad), bad


def test_record3_witness_flags_sum_mismatch(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=1 witness copy=map copied=1024 verified=1024",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 512), "r3",
        per_op=_frozen_per_op())
    assert any("witnessed-executed" in reason
               for reason in bad), bad


def _frozen_per_op():
    with open(SPEC) as handle:
        return json.load(handle)["n"]["per_op"]


def test_record3_witness_flags_swapped_sizes(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=1024 verified=1024",
        "op=1 mapping=1 witness copy=map copied=4096 verified=4096",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_per_op())
    assert any("op 0" in reason and "witness" in reason
               for reason in bad), bad


def test_record3_witness_flags_wrong_mapping(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=1 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=0 witness copy=map copied=1024 verified=1024",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_per_op())
    assert any("op 0" in reason and "witness" in reason
               for reason in bad), bad
