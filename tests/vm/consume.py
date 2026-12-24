#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Host-side parsing and comparison for the lifecycle VM gates.

Parses mv_consume output files (lc/cp event lines plus the
summary line) and mv-oracle: dmesg logs, checks counter
conservation, and compares consumed probe records against the
independent oracle-module ground truth. Every comparison
returns a sorted mismatch list, empty on agreement; the gates
treat any mismatch as a failure.

The scripted-traffic expectations replicate the oracle module
rules (tests/kernel/memveil_dma_oracle.c) and the
kernel-source-backed swiotlb call chains, never MemVeil
reducer math.
"""

import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from oracle_ledger import OracleLedger, bucket_of, bucket_upper_edge
from oracle_ledger import nearest_rank
from support.seal import related, seal

LC_SIZES = (512, 1024, 2048, 4096)

LC_LINE = re.compile(
    r"^lc kind=(\d+) ok=(\d+) skip=(\d+) dir=(\d+)"
    r" seq=(\d+) ktime=(\d+) size=(\d+) gen=(\d+)$"
)
CP_LINE = re.compile(
    r"^cp kind=(\d+) todev=(\d+) known=(\d+) clamp=(\d+)"
    r" ezero=(\d+) dir=(\d+) reason=(\d+)"
    r" seq=(\d+) ktime=(\d+) req=(\d+) eff=(\d+)$"
)
SUMMARY_LINE = re.compile(
    r"^summary observed=(\d+) badframe=(\d+) badrec=(\d+)"
    r" cnt_obs=(\d+) cnt_obsb=(\d+) cnt_emit=(\d+)"
    r" cnt_emitb=(\d+) cnt_fail=(\d+) cnt_flags=(\d+)"
    r" rx=(\d+) dlv=(\d+) mal=(\d+) drop=(\d+)$"
)

ORACLE_LINE = re.compile(r"mv-oracle: (.*)$")
ORACLE_ATTEMPT = re.compile(r"^op=(\d+) attempt requested=(\d+) forced=(\d+)$")
ORACLE_OUTCOME = re.compile(
    r"^op=(\d+) outcome=(success|failure)"
    r"(?: mapping=(\d+) mapped=(\d+)| rc=(-\d+|-EIO))?$"
)
ORACLE_SYNC = re.compile(
    r"^op=(\d+) mapping=(\d+) sync dir=(\d+) len=(\d+)"
    r"(?: for=(device|cpu))?(?: stale=1)?$"
)
ORACLE_RELEASE = re.compile(r"^mapping=(\d+) release lifetime_ns=(\d+)$")
ORACLE_COMPLETE = re.compile(r"^script complete ops=(\d+)$")
ORACLE_WITNESS = re.compile(
    r"^op=(\d+) mapping=(\d+)"
    r" witness copy=(map|sync|release|inner-map|clamped|early)"
    r" copied=(\d+) verified=(\d+)"
    r"(?: pre=(\d+) post=(\d+))?(?: stale=(\d+))?$"
)
ORACLE_INNER_MAP = re.compile(
    r"^op=(\d+) inner-probe map ok=(\d+) mapped=(\d+)$"
)
ORACLE_INNER = re.compile(
    r"^op=(\d+) inner=(healthy|unknown)"
    r" retry=(success|failed)(?: rc=(-EIO|-ENOMEM))?$"
)


def parse_consume_file(path):
    """Parse one consumer file into (events, summary).

    Every event line must match the lc/cp grammar exactly;
    exactly one summary line must close the file. Raises
    ValueError naming file and line on any defect.
    """
    events = []
    summary = None
    with open(path) as handle:
        lines = handle.read().split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for lineno, line in enumerate(lines, 1):
        if line.startswith("summary "):
            if summary is not None:
                raise ValueError("%s:%d: second summary" % (path, lineno))
            match = SUMMARY_LINE.match(line)
            if not match:
                raise ValueError(
                    "%s:%d: malformed summary" % (path, lineno))
            summary = {
                "observed": int(match.group(1)),
                "badframe": int(match.group(2)),
                "badrec": int(match.group(3)),
                "cnt_obs": int(match.group(4)),
                "cnt_obsb": int(match.group(5)),
                "cnt_emit": int(match.group(6)),
                "cnt_emitb": int(match.group(7)),
                "cnt_fail": int(match.group(8)),
                "cnt_flags": int(match.group(9)),
                "rx": int(match.group(10)),
                "dlv": int(match.group(11)),
                "mal": int(match.group(12)),
                "drop": int(match.group(13)),
            }
            continue
        if summary is not None:
            raise ValueError(
                "%s:%d: event after summary" % (path, lineno))
        match = LC_LINE.match(line)
        if match:
            events.append({
                "ring": "lc",
                "kind": int(match.group(1)),
                "ok": int(match.group(2)),
                "skip": int(match.group(3)),
                "dir": int(match.group(4)),
                "seq": int(match.group(5)),
                "ktime": int(match.group(6)),
                "size": int(match.group(7)),
                "gen": int(match.group(8)),
            })
            continue
        match = CP_LINE.match(line)
        if match:
            events.append({
                "ring": "cp",
                "kind": int(match.group(1)),
                "todev": int(match.group(2)),
                "known": int(match.group(3)),
                "clamp": int(match.group(4)),
                "ezero": int(match.group(5)),
                "dir": int(match.group(6)),
                "reason": int(match.group(7)),
                "seq": int(match.group(8)),
                "ktime": int(match.group(9)),
                "req": int(match.group(10)),
                "eff": int(match.group(11)),
            })
            continue
        raise ValueError(
            "%s:%d: malformed line" % (path, lineno))
    if summary is None:
        raise ValueError("%s: missing summary" % path)
    return events, summary


def validate_records(events, tag):
    """Validate the entire retained window, including loss/short windows."""
    bad = []
    for e in events:
        ok = all(type(v) is int and 0 <= v < 1 << 64
                 for k, v in e.items() if k != "ring")
        if e.get("ring") == "lc":
            ok = ok and e["kind"] in (1, 2) and e["dir"] in (0, 1, 2)
            ok = ok and e["ok"] in (0, 1) and e["skip"] in (0, 1)
            ok = ok and (e["kind"] != 1 or e["skip"] == 0)
            ok = ok and (e["kind"] != 2 or e["ok"] == 1)
        elif e.get("ring") == "cp":
            ok = ok and e["kind"] in (1, 2) and e["dir"] in (0, 1, 2)
            ok = ok and all(e[k] in (0, 1) for k in
                            ("todev", "known", "clamp", "ezero"))
            if e["kind"] == 1:
                ok = ok and (e["known"], e["reason"], e["eff"],
                             e["clamp"], e["ezero"]) == (0, 4, 0, 0, 0)
            elif e["kind"] == 2:
                ok = ok and e["dir"] in (1, 2)
                ok = ok and e["todev"] == int(e["dir"] == 1)
                if e["known"]:
                    ok = ok and e["reason"] == 0 and e["eff"] <= e["req"]
                    ok = ok and (not e["ezero"] or e["eff"] == 0)
                    ok = ok and (not e["clamp"] or e["eff"] < e["req"])
                    ok = ok and (e["clamp"] or e["ezero"] or e["eff"] == e["req"])
                else:
                    ok = ok and e["reason"] in (1, 2, 3) and e["eff"] == 0
                    ok = ok and (e["clamp"], e["ezero"]) == (0, 0)
        else:
            ok = False
        if not ok:
            bad.append("%s: invalid semantic record seq=%r" % (tag, e.get("seq")))
    return sorted(bad)


def check_retained_script(lc, cp, ops, fail_op, tag):
    """Retained classes must be a submultiset of independent script facts."""
    from collections import Counter
    want = scripted_expectation(ops, fail_op)
    got = consumed_multisets(lc, cp)
    return sorted("%s: retained %s outside oracle" % (tag, key)
                  for key in want if Counter(got[key]) - Counter(want[key]))


def check_identity_closure(lc_events, tag):
    """A known unmap generation must follow its persisted map.

    Loss may hide a map, but then the probe must report the
    release as a miss (gen 0): a known generation whose map
    never reached the ring is a dangling identity.
    """
    bad = []
    mapped = set()
    for e in sorted(lc_events, key=lambda ev: ev["seq"]):
        if e["kind"] == 1 and e["gen"]:
            mapped.add(e["gen"])
        elif e["kind"] == 2 and e["gen"] and e["gen"] not in mapped:
            bad.append("%s: unmap seq %d claims gen %d with no persisted map"
                       % (tag, e["seq"], e["gen"]))
    if len(bad) > 5:
        bad = bad[:5] + ["%s: %d more dangling" % (tag, len(bad) - 5)]
    return bad


def check_conservation(events, summary, tag):
    """Check one window's counter conservation laws.

    Returns a sorted mismatch list. Laws: delivered lines equal
    the observed count; observed equals emitted plus submit
    failures while the epoch is clean; emitted bytes equal the
    delivered byte sum exactly; any flag bit invalidates the
    epoch; bridge delivery is exact (received equals delivered,
    nothing malformed or dropped).
    """
    bad = validate_records(events, tag)
    if any(type(v) is not int or v < 0 for v in summary.values()):
        return sorted(bad + [tag + ": invalid summary counters"])
    size_key = "size" if events and events[0]["ring"] == "lc" else "req"
    if not events:
        size_key = "req"
    if summary["observed"] != len(events):
        bad.append("%s: observed %d != %d lines"
                   % (tag, summary["observed"], len(events)))
    if summary["cnt_flags"] != 0:
        bad.append("%s: epoch invalid flags=%d"
                   % (tag, summary["cnt_flags"]))
    if summary["cnt_obs"] != summary["cnt_emit"] + summary["cnt_fail"]:
        bad.append("%s: obs %d != emit %d + fail %d"
                   % (tag, summary["cnt_obs"], summary["cnt_emit"],
                      summary["cnt_fail"]))
    if summary["cnt_fail"] == 0:
        if summary["cnt_obsb"] != summary["cnt_emitb"]:
            bad.append("%s: byte aggregates diverge without loss"
                       % tag)
    elif summary["cnt_obsb"] < summary["cnt_emitb"]:
        bad.append("%s: emitted bytes exceed observed" % tag)
    delivered_bytes = sum(e[size_key] for e in events)
    if delivered_bytes != summary["cnt_emitb"]:
        bad.append("%s: delivered bytes %d != emitted %d"
                   % (tag, delivered_bytes, summary["cnt_emitb"]))
    if len(events) != summary["cnt_emit"] or len(events) != summary["dlv"]:
        bad.append("%s: emitted/delivered cardinality differs from retained" % tag)
    seqs = [e["seq"] for e in events]
    if len(set(seqs)) != len(seqs):
        bad.append("%s: duplicate seq" % tag)
    if seqs != sorted(seqs):
        bad.append("%s: seq out of order" % tag)
    if any(seq >= summary["cnt_obs"] for seq in seqs):
        bad.append("%s: sequence outside observed epoch" % tag)
    if summary["cnt_obs"] - len(set(seqs)) != summary["cnt_fail"]:
        bad.append("%s: ordinal holes differ from submit loss" % tag)
    if summary["rx"] != summary["dlv"]:
        bad.append("%s: bridge rx %d != dlv %d"
                   % (tag, summary["rx"], summary["dlv"]))
    if summary["mal"] != 0 or summary["drop"] != 0:
        bad.append("%s: bridge mal=%d drop=%d"
                   % (tag, summary["mal"], summary["drop"]))
    if summary["badframe"] != 0 or summary["badrec"] != 0:
        bad.append("%s: badframe=%d badrec=%d"
                   % (tag, summary["badframe"], summary["badrec"]))
    return sorted(bad)


def parse_oracle_log(path):
    """Parse an mv-oracle: dmesg log into traffic facts.

    Returns (ops, releases, complete_ops) where ops maps op
    index to its attempt/outcome/sync facts and releases maps
    mapping index to lifetime_ns. Raises ValueError on unknown
    line shapes (besides the known held-open/exit/mask notes).
    """
    ops = {}
    releases = {}

    def op_entry(i):
        return ops.setdefault(i, {"syncs": []})

    complete_ops = None
    with open(path) as handle:
        for raw in handle:
            match = ORACLE_LINE.search(raw)
            if not match:
                continue
            body = match.group(1).strip()
            hit = ORACLE_ATTEMPT.match(body)
            if hit:
                entry = op_entry(int(hit.group(1)))
                if "requested" in entry:
                    raise ValueError("duplicate oracle attempt")
                entry["requested"] = int(hit.group(2))
                entry["forced"] = int(hit.group(3))
                continue
            hit = ORACLE_OUTCOME.match(body)
            if hit:
                entry = op_entry(int(hit.group(1)))
                if "success" in entry:
                    raise ValueError("duplicate oracle outcome")
                entry["success"] = hit.group(2) == "success"
                if entry["success"] and (hit.group(3) is None or hit.group(4) is None):
                    raise ValueError("oracle success lacks mapping/bytes")
                if not entry["success"] and hit.group(5) is None:
                    raise ValueError("oracle failure lacks return code")
                if entry["success"]:
                    entry["mapping"] = int(hit.group(3))
                    entry["mapped"] = int(hit.group(4))
                elif hit.group(5) == "-EIO":
                    entry["rc"] = -5
                else:
                    entry["rc"] = int(hit.group(5))
                continue
            hit = ORACLE_SYNC.match(body)
            if hit:
                entry = op_entry(int(hit.group(1)))
                entry["syncs"].append(
                    {"mapping": int(hit.group(2)),
                     "dir": int(hit.group(3)),
                     "len": int(hit.group(4)),
                     "for": hit.group(5) or "device",
                     "stale": hit.group(0).endswith("stale=1")})
                continue
            hit = ORACLE_RELEASE.match(body)
            if hit:
                if int(hit.group(1)) in releases:
                    raise ValueError("duplicate oracle release")
                releases[int(hit.group(1))] = int(hit.group(2))
                continue
            hit = ORACLE_COMPLETE.match(body)
            if hit:
                if complete_ops is not None:
                    raise ValueError("duplicate oracle completion")
                complete_ops = int(hit.group(1))
                continue
            hit = ORACLE_WITNESS.match(body)
            if hit:
                entry = op_entry(int(hit.group(1)))
                wit = {"mapping": int(hit.group(2)),
                       "copy": hit.group(3),
                       "copied": int(hit.group(4)),
                       "verified": int(hit.group(5))}
                if hit.group(6) is not None:
                    wit["pre"] = int(hit.group(6))
                    wit["post"] = int(hit.group(7))
                if hit.group(8) is not None:
                    wit["stale"] = int(hit.group(8))
                entry.setdefault("witness", []).append(wit)
                continue
            hit = ORACLE_INNER_MAP.match(body)
            if hit:
                entry = op_entry(int(hit.group(1)))
                if "inner_map" in entry:
                    raise ValueError("duplicate inner-probe map")
                entry["inner_map"] = {
                    "ok": int(hit.group(2)),
                    "mapped": int(hit.group(3))}
                continue
            hit = ORACLE_INNER.match(body)
            if hit:
                entry = op_entry(int(hit.group(1)))
                if "inner" in entry:
                    raise ValueError("duplicate inner verdict")
                entry["inner"] = {
                    "health": hit.group(2),
                    "retry": hit.group(3),
                    "rc": hit.group(4)}
                continue
            if re.match(r"^op=\d+ mapping=\d+ (held-open|exit-release)$",
                        body):
                continue
            if re.match(r"^op=\d+ fail-probe (mask|map) rc=-?\d+$", body):
                continue
            if body in ("unloaded",):
                continue
            if body == "refusing to load without mv_oracle_arm=1":
                continue
            raise ValueError("unknown oracle line: %s" % body)
    return ops, releases, complete_ops


def scripted_expectation(ops, fail_op=-1):
    """Expected probe multisets for one scripted module run.

    Replicates the module script rules: sizes cycle
    512/1024/2048/4096, directions alternate TO/FROM, op 1
    syncs twice, the last successful op stays held until exit.
    Every map (even the fail-probe's inner success) carries a
    map-time TO bounce; sync_for_device bounces only for TO;
    release bounces only for FROM. Returns multisets as sorted
    lists of tuples.
    """
    maps = []
    unmaps = []
    syncs_dev = []
    syncs_cpu = []
    bounces = []
    for i in range(ops):
        size = LC_SIZES[i % len(LC_SIZES)]
        direction = 2 if i % 2 else 1
        failed = (i == fail_op)
        maps.append((size, direction, 1))
        # Map-time bounce always runs TO_DEVICE (the hook call
        # hardcodes the direction), whatever the mapping dir.
        bounces.append((1, size, 1))
        if failed:
            unmaps.append((size, direction, 1))
            continue
        syncs = 2 if i == 1 else 1
        for _ in range(syncs):
            syncs_dev.append((size, direction))
            if direction == 1:
                bounces.append((1, size, direction))
        syncs_cpu.append((size, direction))
        if direction == 2:
            bounces.append((0, size, direction))
        unmaps.append((size, direction, 1))
    return {
        "maps": sorted(maps),
        "unmaps": sorted(unmaps),
        "syncs_dev": sorted(syncs_dev),
        "syncs_cpu": sorted(syncs_cpu),
        "bounces": sorted(bounces),
    }


def consumed_multisets(lc_events, cp_events):
    """Multisets of consumed probe records, same shapes."""
    maps = sorted(
        (e["size"], e["dir"], e["ok"]) for e in lc_events
        if e["kind"] == 1)
    unmaps = sorted(
        (e["size"], e["dir"], e["skip"]) for e in lc_events
        if e["kind"] == 2)
    syncs_dev = sorted(
        (e["req"], e["dir"]) for e in cp_events
        if e["kind"] == 1 and e["todev"] == 1)
    syncs_cpu = sorted(
        (e["req"], e["dir"]) for e in cp_events
        if e["kind"] == 1 and e["todev"] == 0)
    bounces = sorted(
        (e["todev"], e["req"], e["dir"]) for e in cp_events
        if e["kind"] == 2)
    return {
        "maps": maps,
        "unmaps": unmaps,
        "syncs_dev": syncs_dev,
        "syncs_cpu": syncs_cpu,
        "bounces": bounces,
    }


def compare_multisets(lc_events, cp_events, want, tag):
    """Compare consumed records against frozen multisets.

    Multiset equality per record class plus the stray-class
    rule. Returns a sorted mismatch list.
    """
    bad = []
    got = consumed_multisets(lc_events, cp_events)
    for key in ("maps", "unmaps", "syncs_dev", "syncs_cpu",
                "bounces"):
        if got[key] != want[key]:
            bad.append("%s: %s multiset differs: got %d want %d"
                       % (tag, key, len(got[key]), len(want[key])))
            for item in sorted(set(got[key]) ^ set(want[key])):
                bad.append("%s: %s drift %r" % (tag, key, item))
    return sorted(bad)


def check_record_flags(lc_events, cp_events, tag):
    """Strict per-record flag rules for directed scripted traffic.

    Maps ok without skip, unmaps ok with skip-sync, syncs
    carry no bytes, every bounce known with effective equal
    to requested, bounce direction consistent with todev.
    Returns a sorted mismatch list.
    """
    bad = []
    for e in lc_events:
        if e["kind"] not in (1, 2):
            bad.append("%s: stray lc kind %d" % (tag, e["kind"]))
        elif e["kind"] == 1 and (e["ok"], e["skip"]) != (1, 0):
            bad.append("%s: map flags ok=%d skip=%d"
                       % (tag, e["ok"], e["skip"]))
        elif e["kind"] == 2 and (e["ok"], e["skip"]) != (1, 1):
            bad.append("%s: unmap flags ok=%d skip=%d"
                       % (tag, e["ok"], e["skip"]))
    for e in cp_events:
        if e["kind"] == 1:
            if (e["known"], e["reason"], e["eff"]) != (0, 4, 0):
                bad.append("%s: sync carries bytes %r" % (tag, e))
            if (e["clamp"], e["ezero"]) != (0, 0):
                bad.append("%s: sync flags %r" % (tag, e))
        elif e["kind"] == 2:
            if (e["known"], e["reason"]) != (1, 0):
                bad.append("%s: bounce unknown %r" % (tag, e))
            if e["eff"] != e["req"]:
                bad.append("%s: bounce eff %d != req %d"
                           % (tag, e["eff"], e["req"]))
            if (e["clamp"], e["ezero"]) != (0, 0):
                bad.append("%s: bounce flags %r" % (tag, e))
            want_todev = 1 if e["dir"] == 1 else 0
            if e["todev"] != want_todev:
                bad.append("%s: bounce dir/todev %r" % (tag, e))
        else:
            bad.append("%s: stray cp kind %d" % (tag, e["kind"]))
    return sorted(bad)


def compare_scripted(lc_events, cp_events, ops, fail_op, tag):
    """Compare consumed records against the scripted rules.

    Multiset equality per record class plus the strict flag
    rules. Returns a sorted mismatch list.
    """
    want = scripted_expectation(ops, fail_op)
    bad = compare_multisets(lc_events, cp_events, want, tag)
    bad += check_record_flags(lc_events, cp_events, tag)
    return sorted(bad)


def check_oracle_script(ops_log, releases, complete_ops, ops,
                        fail_op, tag):
    """Check the module log ran the scripted sequence.

    Every op attempted once with the cycled size, outcomes
    success except the fail-probe, sync counts exact, every
    successful mapping released exactly once. Returns a sorted
    mismatch list.
    """
    bad = []
    if complete_ops != ops:
        bad.append("%s: script complete ops=%r want %d"
                   % (tag, complete_ops, ops))
    if sorted(ops_log) != list(range(ops)):
        bad.append("%s: op coverage %r" % (tag, sorted(ops_log)))
        return sorted(bad)
    for i in range(ops):
        entry = ops_log[i]
        want_size = LC_SIZES[i % len(LC_SIZES)]
        if entry.get("requested") != want_size:
            bad.append("%s: op %d requested %r want %d"
                       % (tag, i, entry.get("requested"), want_size))
        if entry.get("forced") != 0:
            bad.append("%s: op %d forced" % (tag, i))
        if i == fail_op:
            if "success" not in entry:
                bad.append("%s: fail op %d has no outcome"
                           % (tag, i))
            elif entry.get("success") is not False:
                bad.append("%s: fail op %d unexpectedly succeeded"
                           % (tag, i))
            if entry.get("syncs"):
                bad.append("%s: fail op %d synced" % (tag, i))
            continue
        if entry.get("success") is not True:
            bad.append("%s: op %d outcome %r"
                       % (tag, i, entry.get("success")))
            continue
        if entry.get("mapping") != i or entry.get("mapped") != want_size:
            bad.append("%s: op %d mapping %r" % (tag, i, entry))
        want_syncs = 2 if i == 1 else 1
        want_dir = 2 if i % 2 else 1
        syncs = entry.get("syncs", [])
        if len(syncs) != want_syncs:
            bad.append("%s: op %d %d syncs want %d"
                       % (tag, i, len(syncs), want_syncs))
        for sync in syncs:
            core = {k: sync[k] for k in ("mapping", "dir", "len")}
            if core != {"mapping": i, "dir": want_dir,
                        "len": want_size}:
                bad.append("%s: op %d sync %r" % (tag, i, sync))
            if sync.get("for", "device") != "device" or sync.get(
                    "stale", False):
                bad.append("%s: op %d nonstandard sync %r"
                           % (tag, i, sync))
    want_released = sorted(i for i in range(ops) if i != fail_op)
    if sorted(releases) != want_released:
        bad.append("%s: released %r want %r"
                   % (tag, sorted(releases), want_released))
    return sorted(bad)


def replay_oracle_ledger(ops_log, releases):
    """Replay oracle facts into an independent OracleLedger.

    Attempts/outcomes/releases come straight from the module
    log; executed copies derive by the source-backed rule
    (map-time TO bounce per success, sync_for_device bounce
    per TO sync, release bounce per FROM mapping). The
    ledger never sees probe output.
    """
    ledger = OracleLedger()
    for i in sorted(ops_log):
        entry = ops_log[i]
        ledger.record_attempt(i, "dev-1", entry["requested"],
                              entry["forced"])
        # The fail-probe has a successful inner allocation, released
        # internally before its deliberately failed outer result.
        size = entry["requested"]
        ledger.record_allocation(i, True, mapping=i, mapped_bytes=size)
        ledger.record_copy(i, "original_to_bounce", size, mapping=i)
        if entry.get("success") is True:
            size = entry["mapped"]
            ledger.record_outcome(i, True, mapping=i,
                                  mapped_bytes=size)
            direction = (entry["syncs"][0]["dir"]
                         if entry["syncs"] else None)
            for sync in entry["syncs"]:
                if sync["dir"] == 1:
                    ledger.record_copy(i, "original_to_bounce",
                                       sync["len"], mapping=i)
            if direction == 2:
                ledger.record_copy(i, "bounce_to_original", size,
                                   mapping=i)
        else:
            ledger.record_outcome(i, False,
                                  return_code=entry.get("rc"))
            ledger.record_release(i)
    for mapping in sorted(releases):
        ledger.record_release(mapping, releases[mapping])
    ledger.seal()
    return ledger


def check_oracle_witness(ops_log, releases, complete_ops, spec,
                         tag):
    """Check one witness window against its frozen spec.

    The spec names every attempt, outcome, sync, release,
    executed-copy witness and inner verdict before the run;
    anything else (or anything missing) is a mismatch. The
    witness multiset per op must match exactly: kind, copied
    and verified bytes. Returns a sorted mismatch list.
    """
    bad = []
    ops = spec["ops"]
    if complete_ops != ops:
        bad.append("%s: script complete ops=%r want %d"
                   % (tag, complete_ops, ops))
    if sorted(ops_log) != list(range(ops)):
        bad.append("%s: op coverage %r" % (tag, sorted(ops_log)))
        return sorted(bad)
    for i in range(ops):
        entry = ops_log[i]
        want = spec["per_op"][str(i)]
        if entry.get("requested") != want["requested"]:
            bad.append("%s: op %d requested %r want %d"
                       % (tag, i, entry.get("requested"),
                          want["requested"]))
        if entry.get("forced") != 0:
            bad.append("%s: op %d forced" % (tag, i))
        if entry.get("success") is not want["success"]:
            bad.append("%s: op %d success %r want %r"
                       % (tag, i, entry.get("success"),
                          want["success"]))
            continue
        if want["success"]:
            if (entry.get("mapping") != i
                    or entry.get("mapped") != want["requested"]):
                bad.append("%s: op %d mapping %r"
                           % (tag, i, entry))
        got_syncs = sorted((s["dir"], s["len"])
                           for s in entry.get("syncs", []))
        want_syncs = sorted(tuple(s) for s in want["syncs"])
        if got_syncs != want_syncs:
            bad.append("%s: op %d syncs %r want %r"
                       % (tag, i, got_syncs, want_syncs))
        got_wit = sorted((w["copy"], w["copied"], w["verified"])
                         for w in entry.get("witness", []))
        want_wit = sorted(tuple(w) for w in want["witness"])
        if got_wit != want_wit:
            bad.append("%s: op %d witness %r want %r"
                       % (tag, i, got_wit, want_wit))
        for w in entry.get("witness", []):
            if w["mapping"] != i:
                bad.append("%s: op %d witness mapping %r"
                           % (tag, i, w))
        if want["inner"] is None:
            if "inner" in entry or "inner_map" in entry:
                bad.append("%s: op %d unexpected inner evidence"
                           % (tag, i))
        else:
            if entry.get("inner_map") != {
                    "ok": 1, "mapped": want["requested"]}:
                bad.append("%s: op %d inner_map %r"
                           % (tag, i, entry.get("inner_map")))
            if entry.get("inner") != {
                    "health": "healthy", "retry": "success",
                    "rc": None}:
                bad.append("%s: op %d inner %r"
                           % (tag, i, entry.get("inner")))
    want_released = sorted(
        i for i in range(ops) if spec["per_op"][str(i)]["success"])
    if sorted(releases) != want_released:
        bad.append("%s: released %r want %r"
                   % (tag, sorted(releases), want_released))
    return sorted(bad)


def replay_oracle_witness_ledger(ops_log, releases):
    """Replay witness-window facts into an OracleLedger.

    Attempts, outcomes and releases come from the module log;
    every copy comes from an executed-copy witness line with
    fully verified bytes, never from a rule. Inner allocation
    success for a success op needs its map witness; for the
    fail op the healthy retry replays under a separate inner
    identity while the failed op keeps its unwitnessed copy
    unknown. Raises ValueError when any grounding is missing
    or partial.
    """
    ledger = OracleLedger()
    for i in sorted(ops_log):
        entry = ops_log[i]
        ledger.record_attempt(i, "dev-1", entry["requested"],
                              entry["forced"])
        witnessed = {}
        for w in entry.get("witness", []):
            if w["mapping"] != i:
                raise ValueError(
                    "op %d witness names mapping %d"
                    % (i, w["mapping"]))
            if w["copy"] == "clamped":
                if w.get("pre") != w["verified"] or "post" not in w:
                    raise ValueError(
                        "op %d clamped witness lacks pre/post proof"
                        % i)
                witnessed.setdefault("clamped", []).append(
                    w["verified"])
                continue
            if w["copy"] == "early":
                if w["verified"] != 0 or w.get("stale") != w["copied"]:
                    raise ValueError(
                        "op %d early witness lacks stale proof" % i)
                continue
            if w["verified"] != w["copied"]:
                raise ValueError(
                    "op %d %s witnessed %d of %d bytes"
                    % (i, w["copy"], w["verified"],
                       w["copied"]))
            witnessed.setdefault(w["copy"], []).append(w["copied"])
        if entry.get("success") is True:
            if witnessed.get("map") != [entry["mapped"]]:
                raise ValueError(
                    "op %d lacks a full map witness" % i)
            if witnessed.get("inner-map"):
                raise ValueError(
                    "op %d succeeded yet carries inner-map witness"
                    % i)
            ledger.record_allocation(i, True, mapping=i,
                                     mapped_bytes=entry["mapped"])
            ledger.record_outcome(i, True, mapping=i,
                                  mapped_bytes=entry["mapped"])
        else:
            if entry.get("inner", {}).get("health") != "healthy":
                raise ValueError(
                    "op %d lacks healthy inner evidence" % i)
            # The failed outer op keeps no allocation, release,
            # or copy: the healthy retry is a separate mapping
            # with its own identity, and the original copy
            # stays unwitnessed. Attributing retry evidence to
            # the failed op would conflate later allocator
            # health with the original operation.
            for kind in ("map", "sync", "release"):
                if witnessed.get(kind):
                    raise ValueError(
                        "op %d failed yet carries %s witness"
                        % (i, kind))
            inner = "%d:inner" % i
            ledger.record_attempt(inner, "dev-1",
                                  entry["requested"],
                                  entry["forced"])
            ledger.record_allocation(inner, True, mapping=inner,
                                     mapped_bytes=entry["requested"])
            for copied in witnessed.get("inner-map", []):
                ledger.record_copy(inner, "original_to_bounce",
                                   copied, mapping=inner,
                                   witnessed=copied)
            ledger.record_release(inner)
            ledger.record_outcome(i, False,
                                  return_code=entry.get("rc"))
            continue
        # Direction attribution is the source-backed hook rule
        # (map-time and sync bounces run to-device, release
        # bounces run to-cpu); the executed bytes are witnessed.
        for copied in witnessed.get("map", []):
            ledger.record_copy(i, "original_to_bounce", copied,
                               mapping=i, witnessed=copied)
        for copied in witnessed.get("sync", []):
            ledger.record_copy(i, "original_to_bounce", copied,
                               mapping=i, witnessed=copied)
        for copied in witnessed.get("clamped", []):
            ledger.record_copy(i, "original_to_bounce", copied,
                               mapping=i, witnessed=copied)
        for copied in witnessed.get("release", []):
            ledger.record_copy(i, "bounce_to_original", copied,
                               mapping=i, witnessed=copied)
    for mapping in sorted(releases):
        ledger.record_release(mapping, releases[mapping])
    ledger.seal()
    return ledger


def _reconstructed_event(session_id, seq, ts_ns, kind, hook, profile_id,
                data):
    return {
        "schema_version": "0.1.2",
        "session_id": session_id,
        "seq": str(seq),
        "ts_ns": str(ts_ns),
        "kind": kind,
        "source": {"hook": "reconstructed:" + hook, "backend": "laboratory-reconstruction",
                   "profile_id": profile_id,
                   "measurement": "observed",
                   "correlation": "unpaired"},
        "data": data,
    }


def translate_session(lc_events, cp_events, ops_log, out_dir,
                      session_id, profile_id):
    """Translate one scripted window into a live session dir.

    This is a synthetic reconstruction, not a product capture.
    Pairing is by request size, which the scripted traffic
    keeps unique per op; anything ambiguous fails loudly
    instead of guessing. The caller must verify counter
    conservation first: no writer-quiescence guarantee is inferred.
    Returns the (probe_lifetimes, ordinals) pairing record.
    """
    sizes = {}
    for i, entry in ops_log.items():
        if entry.get("success") is not True:
            raise ValueError("op %d did not succeed" % i)
        size = entry["requested"]
        if size in sizes:
            raise ValueError("size %d repeats, pairing lost"
                             % size)
        sizes[size] = i
    op_of = {}
    map_ktime = {}
    for event in lc_events:
        if event["kind"] != 1:
            continue
        if event["size"] not in sizes:
            raise ValueError("unpaired map size %d"
                             % event["size"])
        op_of[event["size"]] = sizes[event["size"]]
        map_ktime[event["size"]] = event["ktime"]
    staged = []
    for event in lc_events:
        op = op_of.get(event["size"])
        if op is None:
            raise ValueError("unpaired lifecycle size %d"
                             % event["size"])
        if event["kind"] == 1:
            staged.append((event["ktime"], 0, _reconstructed_event(
                session_id, 0, event["ktime"], "map_result",
                "swiotlb:swiotlb_tbl_map_single", profile_id,
                {"operation_id": "op-%d" % op, "success": True,
                 "mapping_id": "map-%d" % op,
                 "return_code": None,
                 "mapped_bytes": str(event["size"]),
                 "wire_generation": None,
                 "wire_identity": None})))
        else:
            staged.append((event["ktime"], 0, _reconstructed_event(
                session_id, 0, event["ktime"], "unmap",
                "swiotlb:__swiotlb_tbl_unmap_single", profile_id,
                {"mapping_id": "map-%d" % op,
                 "wire_generation": None,
                 "wire_identity": None})))
    for event in cp_events:
        op = op_of.get(event["req"])
        if op is None:
            raise ValueError("unpaired copy size %d"
                             % event["req"])
        if event["kind"] == 1:
            staged.append((event["ktime"], 0, _reconstructed_event(
                session_id, 0, event["ktime"], "sync_request",
                "swiotlb:__swiotlb_sync_single", profile_id,
                {"operation_id": "op-%d" % op,
                 "mapping_id": "map-%d" % op, "offset_known": True,
                 "offset": "0",
                 "length": str(event["req"])})))
        else:
            staged.append((event["ktime"], 0, _reconstructed_event(
                session_id, 0, event["ktime"], "copy",
                "swiotlb:swiotlb_bounce", profile_id,
                {"operation_id": "op-%d" % op,
                 "mapping_id": "map-%d" % op,
                 "direction": ("original_to_bounce"
                               if event["todev"] == 1
                               else "bounce_to_original"),
                 "bytes": str(event["eff"])})))
    for i, entry in sorted(ops_log.items()):
        size = entry["requested"]
        first = min(e["ktime"] for e in lc_events + cp_events
                    if e.get("size", e.get("req")) == size)
        staged.append((first - 1, -1, _reconstructed_event(
            session_id, 0, first - 1, "bounce_attempt",
            "swiotlb:swiotlb_bounced", profile_id,
            {"device_id": "dev-1",
             "requested_bytes": str(size), "forced": bool(entry.get("forced", False)),
             "operation_id": "op-%d" % i})))
    staged.sort(key=lambda item: (item[0], item[1]))
    events = []
    for _, _, event in staged:
        if event["kind"] == "bounce_attempt":
            event["source"]["measurement"] = "derived"
        events.append(event)
    start = min(e["ktime"] for e in lc_events + cp_events) - 1
    end = max(e["ktime"] for e in lc_events + cp_events) + 1
    session = {
        "schema_version": "0.1.7",
        "session_id": session_id,
        "synthetic": True,
        "product": {"name": "memveil", "version": "0.1.0",
                    "build": None},
        "environment": {"mode": "unknown",
                        "detection": "unverified",
                        "asserted_mode": None,
                        "attestation": "not_performed",
                        "evidence": []},
        "capture": {"mode": "synthetic",
                    "window": {"start_ns": str(start),
                               "end_ns": str(end)},
                    "filters": {"device": None},
                    "finalized": True, "end_reason": "duration"},
        "device_catalog": {"devices": [
            {"device_id": "dev-1", "name": "memveil-oracle",
             "driver": "platform-test",
             "identity_status": "resolved"}]},
        "baseline": {"complete": False,
                     "region_observations": []},
        "capabilities": {},
        "quality": {
            "detail": {"status": "complete_for_scope",
                       "loss_count": "0",
                       "scope": "live scripted window",
                       "reason": "Gate-verified conservation."},
            "aggregate": {"status": "unavailable",
                          "loss_count": None,
                          "scope": "counter snapshots",
                          "reason": "No counter snapshots."},
            "correlation": related({
                "status": "partial",
                "loss_count": "0",
                "scope": "size-paired live events",
                "reason": "Request-size reconstruction does not prove observational pairing."}),
            "baseline": {"status": "not_applicable",
                         "loss_count": None,
                         "scope": "lifecycle metrics",
                         "reason": "No baseline needed."},
            "terminal": {"status": "partial",
                         "loss_count": "0",
                         "scope": "gate finalization",
                         "reason": "Reconstructed fixture; writer quiescence not proved."}},
        "stop": {"checkpoint_failures": "0",
                 "outcome": "partial",
                 "reason": "Reconstructed fixture; writer quiescence not proved.",
                 "budget_ms": "5000",
                 "elapsed_ms": "0",
                 "admission_closed": False,
                 "quiescence_observed": False,
                 "writers_settled": "0",
                 "in_flight_at_close": "0",
                 "late_submits_drained": "0",
                 "drained_records": "0",
                 "busy_at_drain": False,
                 "counters_valid": False,
                 "open_mappings": "0"},
    }
    for cap, hook in (
            ("bounce_attempts", "swiotlb:swiotlb_bounced"),
            ("mapping_lifecycle",
             "swiotlb:swiotlb_tbl_map_single"),
            ("copy_bytes", "swiotlb:swiotlb_bounce"),
            ("sync_requests",
             "swiotlb:__swiotlb_sync_single")):
        session["capabilities"][cap] = {
            "status": "verified",
            "reason": "Synthetic fixture reconstruction; not live product qualification.",
            "hooks": [hook], "profile_id": profile_id}
    for cap in ("conversion_results", "region_state",
                "pool_stats", "task_context"):
        session["capabilities"][cap] = {
            "status": "unavailable",
            "reason": "No source in this session.",
            "hooks": [], "profile_id": None}
    os.makedirs(out_dir, exist_ok=True)
    raw = seal(session, events)
    with open(os.path.join(out_dir, "session.json"), "w") as fh:
        json.dump(session, fh, indent=1, sort_keys=True)
        fh.write("\n")
    with open(os.path.join(out_dir, "events.ndjson"), "wb") as fh:
        fh.write(raw)
    probe_lifetimes = {}
    for event in lc_events:
        op = op_of[event["size"]]
        slot = probe_lifetimes.setdefault(op, {})
        if event["kind"] == 1:
            slot["map"] = event["ktime"]
        else:
            slot["unmap"] = event["ktime"]
    return probe_lifetimes


def author_reducer_fixture(reconstruction_dir, fixture_dir):
    """Project a reconstruction into a separately authored synthetic model.

    Direct relations are authored only inside this fixture. The original
    unpaired capture remains untouched, and this projection is never live
    producer, device-identity, kernel-copy or terminal-settlement evidence.
    """
    from pathlib import Path
    source = Path(reconstruction_dir)
    session = json.loads((source / "session.json").read_text())
    if session.get("synthetic") is not True or session["capture"]["mode"] != "synthetic":
        raise ValueError("authored projection requires a synthetic reconstruction")
    session["session_id"] = "authored-" + session["session_id"]
    session["quality"]["detail"]["scope"] = "authored synthetic fixture"
    session["quality"]["detail"]["reason"] = "Authored synthetic records; original laboratory window checked separately."
    session["quality"]["correlation"] = related(dict(status="complete_for_scope", loss_count="0",
        scope="authored relations in synthetic reducer fixture",
        reason="Authored identities from unique-size rule; observational pairing remains unproved."))
    session["quality"]["terminal"]["status"] = "partial"
    session["quality"]["terminal"]["reason"] = "Synthetic reconstruction; writer quiescence not proved."
    for cap in session["capabilities"].values():
        if cap["profile_id"] is not None:
            cap["profile_id"] = "authored-" + cap["profile_id"]
            cap["hooks"] = ["fixture:" + h for h in cap["hooks"]]
            cap["reason"] = "Authored synthetic model only; no live producer qualification."
    events = []
    for line in (source / "events.ndjson").read_text().splitlines():
        event = json.loads(line)
        event["session_id"] = session["session_id"]
        event["source"]["backend"] = "synthetic-fixture"
        event["source"]["hook"] = "fixture:" + event["source"]["hook"]
        event["source"]["profile_id"] = "authored-" + event["source"]["profile_id"]
        event["source"]["correlation"] = "direct"
        events.append(event)
    target = Path(fixture_dir)
    target.mkdir(parents=True, exist_ok=False)
    raw = seal(session, events)
    (target / "session.json").write_text(json.dumps(session,indent=1,sort_keys=True)+"\n")
    (target / "events.ndjson").write_bytes(raw)


def compare_live(report, ledger, probe_lifetimes=None,
                 witnessed=False):
    """Exact reducer comparison to probe intervals; module bound is separate.

    This compares a synthetic translated report. A module duration alone
    cannot establish interval containment or authorize arbitrary lower metrics.
    With witnessed=True every copy must carry a full executed-byte
    witness before the metric comparison runs.
    """
    from oracle_ledger import compare, compare_witnessed
    if probe_lifetimes is None:
        return ["missing independently extracted probe lifetimes"]
    aligned = OracleLedger()
    for e in ledger.entries:
        e = dict(e)
        if e["kind"] == "release" and e["duration_ns"] is not None:
            slot = probe_lifetimes.get(e["mapping"], {})
            if "map" not in slot or "unmap" not in slot:
                return ["unpaired independently extracted probe lifetime"]
            e["duration_ns"] = slot["unmap"] - slot["map"]
            if e["duration_ns"] < 0:
                return ["negative independently extracted probe lifetime"]
        kind = e.pop("kind")
        aligned._add(kind, **e)
    aligned.seal()
    if witnessed:
        return compare_witnessed(report, aligned)
    return compare(report, aligned)


def check_lifetime_ordering(probe_lifetimes, releases, tag):
    """Duration upper bound only; this does not prove interval containment."""
    bad = []
    for op, slot in sorted(probe_lifetimes.items()):
        if "map" not in slot or "unmap" not in slot:
            bad.append("%s: op %d unpaired probe ends" % (tag, op))
            continue
        probe_dur = slot["unmap"] - slot["map"]
        module_dur = releases.get(op)
        if module_dur is None:
            bad.append("%s: op %d never released" % (tag, op))
            continue
        if probe_dur < 0:
            bad.append("%s: op %d negative probe life" % (tag, op))
        if probe_dur > module_dur:
            bad.append("%s: op %d probe %d exceeds module %d"
                       % (tag, op, probe_dur, module_dur))
    return sorted(bad)
