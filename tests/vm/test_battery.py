#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Scenario-battery runner for the blocked legs, case-selectable.

Unarmed (default) the runner self-tests offline: pinned-byte
verification, consumer build plus decoder vectors,
current layouts, wrong-pair and malformed-wire
refusals, manifest
checks, per-leg judge preservation on synthetic logs built
through the real consumer replay path, and refusal paths
for every selection and input error. No boot, no
privileges. Standalone:
`python3 tests/vm/test_battery.py [--self-test]`.

Armed (MEMVEIL_VM_BATTERY=1 with --case/--out, requiring a
live-VM lease) the runner boots the pinned guest once per
case, runs that case's choreography, re-derives every
verdict host-side from the exported observations, and
writes stamped receipts. --expect-release refuses when it
conflicts with the
pinned guest release. The `saturation` case runs on the
bound 4 KiB test pair the armed run stages, and refuses
without it. The guest command line carries only the staged
inputs
filename: the full inputs doc travels through the shared
export dir, and any guest argv projecting past the kernel
command-line budget refuses before booting. Every boot
captures the guest console to the case transcript.
"""

import argparse
import ast
import fcntl
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "stress-consumer"))
import battery_core as core
import battery_guest
import guest_oracle
import stress_core as score
from capture_durability import check_shell_inert_path
from consume import (parse_consume_file, parse_oracle_log,
                     scripted_expectation)
from test_canonical import (check_clamp_extras,
                            check_early_extras, check_window)
from test_copy_semantics import check_window as check_copy_window
from test_faults import judge_faults_capture
from test_lifecycle import check_step, expected_effective
from test_record3 import (_events, check_record3_capture,
                          check_record3_witness)
from test_saturation import judge_saturation_flood
from test_stop_races import judge_stop_cycles

REPO = Path(__file__).resolve().parent.parent.parent
GUEST = REPO / "tests" / "vm" / "battery_guest.py"
ARM_ENV = "MEMVEIL_VM_BATTERY"
SPEC = REPO / "tests" / "vm" / "fixtures" / "canonical-expectations.json"

# The guest owns the canonical per-case inventory; the host
# judges exactly that list, never a private copy.
EXPORT_NAMES = {case: battery_guest.export_names_for_case(case)
                for case in core.CASES}

# Guest command-line budget. vng base64-encodes the whole
# --exec payload into virtme.exec= on the guest kernel
# command line, so the projected total is the fixed vng
# overhead plus 4*ceil(exec_chars/3), bounded by the x86
# COMMAND_LINE_SIZE of 2048. Past that the kernel
# truncates the exec and the guest hangs silently, so the
# runner refuses pre-boot instead. Dry-run measurements
# (vng 1.41, pinned guest row, --rwdir export shape) put
# the fixed overhead at 654 chars on microvm and 694 on
# the full-machine faults shape without verbose console
# capture, 626 and 666 with it; the constant below covers
# the worst measured shape plus host-path variance (the
# fixed part embeds host paths, so it shifts with the
# user and install locations). The exec budget is the
# largest payload with 768 + 4*ceil(n/3) <= 2048.
COMMAND_LINE_SIZE = 2048
VNG_CMDLINE_OVERHEAD = 768
GUEST_EXEC_BUDGET = 960
# Real-case guest argvs must project this far under the
# ceiling, so ordinary argv growth trips the offline test
# before it trips the kernel.
CMDLINE_HEADROOM = 400


def project_cmdline_total(exec_chars):
    """Projected kernel cmdline chars for an --exec payload.

    exec_chars is the length of the joined --exec string;
    vng base64-encodes those exact bytes into virtme.exec=.
    """
    return VNG_CMDLINE_OVERHEAD + 4 * ((exec_chars + 2) // 3)


def cmdline_over_budget(exec_chars):
    """True when a payload length must refuse pre-boot."""
    return project_cmdline_total(exec_chars) > COMMAND_LINE_SIZE


def sha_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def check(name, cond, detail=""):
    print("%s %s %s" % ("ok" if cond else "FAIL", name,
                        detail if not cond else ""))
    return bool(cond)


def consumer_run(args, timeout=120, binary=None):
    exe = binary or score.CONSUMER_RELEASE
    return subprocess.run([exe] + args,
                          capture_output=True, text=True,
                          timeout=timeout)


# -- Synthetic windows (real consumer replay) ----------------

SIZES = (512, 1024, 2048, 4096)


def replay_consumer(tmp, tag, ring, wire, counts,
                    binary=None):
    """Decode synthetic wire through the real consumer.

    binary names the built executable under check; without
    it the call falls back to the in-tree path (kept only
    for out-of-band callers — the self-test always passes
    the build it just stamped).
    """
    wire_path = os.path.join(tmp, "%s.wire" % tag)
    with open(wire_path, "wb") as handle:
        handle.write(wire)
    out = os.path.join(tmp, "%s.txt" % tag)
    proc = consumer_run(["--replay", wire_path, ring, out,
                         "--counts", ",".join(
                             str(v) for v in counts)],
                        binary=binary)
    if proc.returncode != 0:
        raise ValueError("replay %s failed: %s"
                         % (tag, proc.stdout.strip()[-200:]))
    return out


def scripted_wire(ops=4, fail_op=-1, drop_lc=(), drop_cp=(),
                  ktime_base=1000000, ktime_step=1000000,
                  skip_flip=()):
    """Scripted probe wire plus counts, with induced loss.

    Builds the exact 4-op scripted traffic the oracle
    module emits (map-time bounce before each map result,
    sync bounces after, releases paired by nonzero
    generation), dropping the named ordinals to model ring
    loss. drop_lc/drop_cp name lc/cp ordinal positions to
    omit; skip_flip names unmap ordinals whose skip bit
    clears. Returns (lc_wire, lc_counts, cp_wire,
    cp_counts).
    """
    lc_recs = []
    cp_recs = []
    gen = [0]

    def lc(kind, ok, skip, dirc, size, gen_v):
        gen[0] += 1
        ktime = ktime_base + gen[0] * ktime_step
        return (score.encode_lc(kind, ok, skip, dirc,
                                len(lc_recs), ktime, size,
                                gen_v), size)

    def cp(kind, todev, known, clamp, ezero, dirc, reason,
           req, eff):
        gen[0] += 1
        ktime = ktime_base + gen[0] * ktime_step
        return (score.encode_cp(kind, todev, known, clamp,
                                ezero, dirc, reason,
                                len(cp_recs), ktime, req,
                                eff), req)

    for i in range(ops):
        size = SIZES[i % len(SIZES)]
        direction = 2 if i % 2 else 1
        gen_v = i + 1
        if i != fail_op:
            cp_recs.append(cp(2, 1, True, False, False, 1,
                              0, size, size))
        else:
            # The fail probe's inner success still bounces.
            cp_recs.append(cp(2, 1, True, False, False, 1,
                              0, size, size))
        lc_recs.append(lc(1, True, False, direction, size,
                          gen_v))
        if i == fail_op:
            lc_recs.append(lc(2, True, True, direction,
                              size, gen_v))
            continue
        syncs = 2 if i == 1 else 1
        for _ in range(syncs):
            # Sync todev follows for-device/for-cpu, not the
            # mapping direction: every for-device sync lands
            # in syncs_dev whatever its dir.
            cp_recs.append(cp(1, 1, False, False, False,
                              direction, 4, size, 0))
            if direction == 1:
                cp_recs.append(cp(2, 1, True, False, False,
                                  1, 0, size, size))
        cp_recs.append(cp(1, 0, False, False, False,
                          direction, 4, size, 0))
        if direction == 2:
            cp_recs.append(cp(2, 0, True, False, False, 2,
                              0, size, size))
        flip = len(lc_recs) in skip_flip
        lc_recs.append(lc(2, True, not flip, direction,
                          size, gen_v))

    def pack(recs, dropped, kind):
        kept = [rec for n, rec in enumerate(recs)
                if n not in dropped]
        # Ordinals are dense positions: dropped records
        # leave holes, so re-encode kept records with
        # their original ordinals.
        wire = b""
        total = 0
        for n, (blob, size) in enumerate(recs):
            if n in dropped:
                continue
            wire += blob
            total += size
        obs = len(recs)
        emit = len(kept)
        obsb = sum(size for _, size in recs)
        return wire, [obs, obsb, emit, total,
                      obs - emit, 0]

    lc_wire, lc_counts = pack(lc_recs, set(drop_lc), "lc")
    cp_wire, cp_counts = pack(cp_recs, set(drop_cp), "cp")
    return lc_wire, lc_counts, cp_wire, cp_counts


def oracle_script_log(ops=4, fail_op=-1, witness=False):
    """Synthetic mv-oracle: log for one scripted window."""
    lines = []
    for i in range(ops):
        size = SIZES[i % len(SIZES)]
        direction = 2 if i % 2 else 1
        lines.append("op=%d attempt requested=%d forced=0"
                     % (i, size))
        if i == fail_op:
            lines.append("op=%d outcome=failure rc=-EIO" % i)
            continue
        lines.append("op=%d outcome=success mapping=%d "
                     "mapped=%d" % (i, i, size))
        if witness:
            lines.append("op=%d mapping=%d witness copy=map "
                         "copied=%d verified=%d"
                         % (i, i, size, size))
        syncs = 2 if i == 1 else 1
        for _ in range(syncs):
            lines.append("op=%d mapping=%d sync dir=%d "
                         "len=%d for=device"
                         % (i, i, direction, size))
            if witness and direction == 1:
                lines.append("op=%d mapping=%d witness "
                             "copy=sync copied=%d verified=%d"
                             % (i, i, size, size))
        if witness and direction == 2:
            lines.append("op=%d mapping=%d witness "
                         "copy=release copied=%d verified=%d"
                         % (i, i, size, size))
        lines.append("mapping=%d release lifetime_ns=%d"
                     % (i, 1000 + i))
    lines.append("script complete ops=%d" % ops)
    return "".join("[0.0] mv-oracle: %s\n" % line
                   for line in lines)


def oracle_canonical_log(spec):
    """Synthetic oracle log from one frozen canonical spec."""
    lines = []
    for key in sorted(spec["per_op"], key=int):
        i = int(key)
        want = spec["per_op"][key]
        lines.append("op=%d attempt requested=%d forced=0"
                     % (i, want["requested"]))
        lines.append("op=%d outcome=success mapping=%d "
                     "mapped=%d" % (i, i, want["requested"]))
        for copy, copied, verified in want["witness"]:
            extra = ""
            if copy == "clamped":
                extra = " pre=%d post=%d" % (verified,
                                             verified)
            if copy == "early":
                extra = " stale=%d" % copied
            lines.append("op=%d mapping=%d witness copy=%s "
                         "copied=%d verified=%d%s"
                         % (i, i, copy, copied, verified,
                            extra))
        stale = any(kind == "early" for kind, _, _
                      in want["witness"])
        for dirc, length in want["syncs"]:
            lines.append("op=%d mapping=%d sync dir=%d "
                         "len=%d for=device%s"
                         % (i, i, dirc, length,
                            " stale=1" if stale else ""))
        lines.append("mapping=%d release lifetime_ns=%d"
                     % (i, 1000 + i))
    lines.append("script complete ops=%d" % spec["ops"])
    return "".join("[0.0] mv-oracle: %s\n" % line
                   for line in lines)


def canonical_wire(spec, clamped=None, early=False,
                   ktime_base=1000000):
    """Synthetic probe wire from one frozen spec's multisets."""
    probes = spec["probes"]
    lc_recs = []
    cp_recs = []
    tick = [0]

    def ktime():
        tick[0] += 1
        return ktime_base + tick[0] * 1000000

    gen = [0]
    for size, dirc, ok in probes["maps"]:
        gen[0] += 1
        lc_recs.append((score.encode_lc(
            1, True, False, dirc, len(lc_recs),
            ktime(), size, gen[0]), size))
    for size, dirc, skip in probes["unmaps"]:
        lc_recs.append((score.encode_lc(
            2, True, bool(skip), dirc, len(lc_recs),
            ktime(), size, gen[0]), size))
    for req, dirc in probes["syncs_dev"]:
        cp_recs.append((score.encode_cp(
            1, 1, False, False, False, dirc, 4,
            len(cp_recs), ktime(), req, 0), req))
    for req, dirc in probes["syncs_cpu"]:
        cp_recs.append((score.encode_cp(
            1, 0, False, False, False, dirc, 4,
            len(cp_recs), ktime(), req, 0), req))
    early_left = 1 if early else 0
    for todev, req, dirc in probes["bounces"]:
        is_clamp = clamped is not None and req == clamped[0] \
            and todev == 1
        # The early window carries two identical bounce
        # tuples; exactly one is the early-zero copy.
        is_early = early_left > 0 and req == 2048 \
            and todev == 1
        if is_early:
            early_left -= 1
        eff = req
        clamp = 0
        ezero = 0
        if is_clamp:
            eff = clamped[1]
            clamp = 1
        if is_early:
            eff = 0
            ezero = 1
        cp_recs.append((score.encode_cp(
            2, todev, True, bool(clamp), bool(ezero),
            dirc, 0, len(cp_recs), ktime(), req, eff),
            req))

    def pack(recs):
        wire = b"".join(blob for blob, _ in recs)
        total = sum(size for _, size in recs)
        return wire, [len(recs), total, len(recs), total,
                      0, 0]

    return pack(lc_recs) + pack(cp_recs)


def synth_session(session_id="cap-synth-1", start_ns=1000000,
                  span_ns=30000000000, end_reason="duration",
                  detail_status="complete_for_scope",
                  loss_count="0", detail_reason=None,
                  aggregate_status="complete_for_scope",
                  aggregate_loss="0",
                  correlation="partial", terminal="partial",
                  decision=None):
    """Synthetic capture session with strict quality shapes."""
    if detail_reason is None:
        detail_reason = "detail loss 0 (submit_fail=(0) " \
            "malformed=(0) dropped=(0) " \
            "recursion_missed=(0) size_omitted=(0) " \
            "duration_omitted=(0) signal_omitted=(0) " \
            "rejected=(0) write_failed=(0))"
    corr_reason = "copy without pending operation; sync " \
        "references unknown mapping"
    if correlation == "not_applicable":
        corr_reason = "attempt counting needs no " \
            "cross-event correlation"
    return {
        "session_id": session_id,
        "capture": {
            "finalized": True,
            "end_reason": end_reason,
            "window": {"start_ns": str(start_ns),
                       "end_ns": str(start_ns + span_ns)},
        },
        "quality": {
            "detail": {"status": detail_status,
                       "loss_count": loss_count,
                       "reason": detail_reason},
            "aggregate": {"status": aggregate_status,
                          "loss_count": aggregate_loss,
                          "reason": "counter snapshots present "
                                    "(valid cut, identity holds, "
                                    "coverage valid)"},
            "correlation": {"status": correlation,
                            "reason": corr_reason},
            "terminal": {"status": terminal, "reason": ""},
        },
        "environment": {
            "evidence": [
                {"source": "profile.decision",
                 "interpretation": decision or
                 core.PROFILE_DECISION},
            ],
        },
    }


def synth_event(session_id, seq, ts_ns, kind, data):
    """Synthetic capture event with correlation source."""
    return {"session_id": session_id, "seq": seq,
            "ts_ns": ts_ns, "kind": kind, "data": data,
            "source": {"correlation": "paired"}}


def write_events(path, events):
    with open(path, "w") as handle:
        for event in events:
            handle.write(json.dumps(event,
                                    sort_keys=True) + "\n")


# -- Host judgment (one case from verified exports) ----------

def judge_identity(ident, manifest, case):
    """Recheck the exported guest identity host-side.

    Returns a reason list (empty ok): the booted release
    and the live BTF bytes must equal the pinned
    expectations, and every measured input digest must
    equal the manifest-bound bytes, independent of the
    guest's own gate. The saturation case measures the
    bound test objects instead of the fixture pair.
    """
    bad = []
    if ident.get("release") != core.EXPECT_RELEASE:
        bad.append("guest booted release %r, expected %r"
                   % (ident.get("release"),
                      core.EXPECT_RELEASE))
    if ident.get("btf_sha256") != \
            guest_oracle.GUEST_BTF_SHA256:
        bad.append("guest live BTF differs from the pinned "
                   "bytes")
    digests = ident.get("digests", {})
    oracle = manifest.get("oracle", {})
    if digests.get("ko") != oracle.get("ko_sha256"):
        bad.append("guest measured oracle bytes differ from "
                   "the pinned fixture")
    if case == "saturation":
        test_objects = manifest.get("test_objects", {})
        for channel in ("lc", "cp"):
            if digests.get("test-%s" % channel) != \
                    test_objects.get(channel, {}).get(
                        "sha256"):
                bad.append("guest measured %s test bytes "
                           "differ from the binding"
                           % channel)
        return bad
    objects = manifest.get("objects", {})
    for channel in ("lc", "cp"):
        if digests.get(channel) != objects.get(
                channel, {}).get("sha256"):
            bad.append("guest measured %s bytes differ from "
                       "the boot binding" % channel)
    return bad


def judge_record_identity(ident, manifest, files):
    """Identity plus record-leg input checks; reason list."""
    bad = judge_identity(ident, manifest, "record3")
    digests = ident.get("digests", {})
    if digests.get("attempt") != manifest.get(
            "objects", {}).get("attempt", {}).get("sha256"):
        bad.append("guest measured attempt bytes differ "
                   "from the boot binding")
    if digests.get("binary") != manifest.get(
            "binary", {}).get("sha256"):
        bad.append("guest measured binary bytes differ from "
                   "the boot binding")
    profile = manifest.get("profile", {})
    if digests.get("profile") != profile.get("sha256"):
        bad.append("guest measured profile bytes differ "
                   "from the bound profile")
    try:
        exported = json.loads(
            files["profile.json"].read_text())
    except (KeyError, ValueError, OSError) as exc:
        return bad + ["profile export unreadable: %s" % exc]
    if exported.get("profile_id") != core.PROFILE_ID:
        bad.append("exported profile id %r" %
                   exported.get("profile_id"))
    try:
        if sha_file(str(files["profile.json"])) != \
                profile.get("sha256"):
            bad.append("exported profile bytes differ from "
                       "the bound profile")
    except OSError as exc:
        bad.append("exported profile unreadable: %s" % exc)
    return bad


def judge_case(files, case, manifest):
    """Host re-derivation of one case; (reasons, metrics).

    Every verdict is re-derived here from the exported
    observations through the shared battery judges; the
    guest exports carry no verdicts.
    """
    try:
        ident = json.loads(
            files["identity.json"].read_text())
    except (KeyError, ValueError, OSError) as exc:
        return (["%s: identity unreadable: %s" % (case, exc)],
                {})
    if case in ("faults", "record3"):
        bad = judge_record_identity(ident, manifest, files)
    else:
        bad = judge_identity(ident, manifest, case)
    metrics = {}
    try:
        if case == "matrix":
            for delay_ms in (1000, 100, 10):
                try:
                    check_step(files, delay_ms)
                except AssertionError as exc:
                    bad.append(str(exc))
        elif case == "copy":
            for tag, fail_op in (("a", -1), ("b", 2)):
                try:
                    check_copy_window(files, tag, fail_op)
                except AssertionError as exc:
                    bad.append(str(exc))
        elif case in ("canonical-c", "canonical-e"):
            frozen = json.loads(SPEC.read_text())
            if frozen["frozen_for_module"] != "0.4.0":
                return (bad + ["%s: canonical spec drift"
                               % case], metrics)
            tag = "c" if case == "canonical-c" else "e"
            spec = frozen[tag]
            if tag == "c":
                reasons, _, _, ops, _ = check_window(
                    files, tag, spec, clamped=(4096, 1024))
                reasons += check_clamp_extras(ops, tag)
            else:
                reasons, _, _, ops, _ = check_window(
                    files, tag, spec, early=True)
                reasons += check_early_extras(ops, tag)
            bad += reasons
        elif case == "saturation":
            bad += judge_saturation_flood(files)
        elif case == "stop":
            ledger = json.loads(
                files["ledger.json"].read_text())
            bad += judge_stop_cycles(files, ledger)
        elif case == "faults":
            try:
                bad += judge_faults_capture(
                    files,
                    expect_decision=core.PROFILE_DECISION)
            except AssertionError as exc:
                bad.append(str(exc))
            bad += judge_faults_channels(files)
        elif case == "record3":
            bad += judge_record3_capture(files)
        elif case == "skipsync":
            bad += core.judge_skipsync(
                str(files["w-lc.txt"]), str(files["w-cp.txt"]),
                str(files["w-oracle.log"]), "w")
        else:
            bad.append("bad case %r" % (case,))
    except (ValueError, OSError, KeyError) as exc:
        bad.append("%s: case files unreadable: %s"
                   % (case, exc))
    return sorted(bad), metrics


def judge_record3_capture(files):
    """Record3 judgment: shared capture checks plus oracle ties."""
    bad = []
    try:
        record = json.loads(
            files["record.json"].read_text())
        session = json.loads(
            files["cap-session.json"].read_text())
        events = _events(str(files["cap-events.ndjson"]))
        ops_log, _, complete = parse_oracle_log(
            str(files["r3-oracle.log"]))
    except (ValueError, OSError, KeyError) as exc:
        return ["r3: capture files unreadable: %s" % exc]
    if not complete:
        bad.append("r3: oracle scenario 1 incomplete")
    if len(ops_log) != 2:
        bad.append("r3: oracle ops %r" % sorted(ops_log))
    if sorted(entry["requested"] for entry in
              ops_log.values()) != [1024, 4096]:
        bad.append("r3: oracle sizes %r" % (ops_log,))
    bad += check_record3_capture(
        events, session, record, "r3",
        expect_decision=core.PROFILE_DECISION)
    try:
        frozen = json.loads(SPEC.read_text())
        witnessed = frozen["n"]["witnessed_total"]
    except (ValueError, OSError, KeyError) as exc:
        return bad + ["r3: canonical spec unreadable: %s"
                      % exc]
    eff = sum(int(e["data"]["bytes"]) for e in events
              if e["kind"] == "copy")
    if eff != witnessed:
        bad.append("r3: copy bytes %d != witnessed %d"
                   % (eff, witnessed))
    bad += check_record3_witness(ops_log, events, "r3",
                                 per_op=frozen["n"]["per_op"])
    return sorted(bad)


def _faults_caps(files):
    """Load every faults capture; raises on unreadable files."""
    caps = {}
    for tag in ("f3a", "f3b", "f5a", "f5b", "f5c", "f6"):
        record = json.loads(
            files["%s-record.json" % tag].read_text())
        session = json.loads(
            files["%s-session.json" % tag].read_text())
        events = _events(
            str(files["%s-events.ndjson" % tag]))
        ops, _, _ = parse_oracle_log(
            str(files["%s-oracle.log" % tag]))
        caps[tag] = (record, session, events, ops)
    return caps


def judge_faults_channels(files):
    """Per-channel loss reconcile for the faults floods.

    Strengthens the shared pooled checks: every flood
    channel reconciles its recorded plus omitted records
    against its own prediction, so one channel
    over-counting while another under-counts cannot pass.
    """
    bad = []
    try:
        caps = _faults_caps(files)
        ledger = {row["scenario"]: row for row in json.loads(
            files["faults.json"].read_text())}
    except (ValueError, OSError, KeyError) as exc:
        return ["ft: capture files unreadable: %s" % exc]
    want = scripted_expectation(300, -1)
    want_channels = {
        "attempt": len(want["maps"]),
        "lifecycle": len(want["maps"]) + len(want["unmaps"]),
        "copy": len(want["syncs_dev"]) + len(want["syncs_cpu"])
                + len(want["bounces"]),
    }
    for tag in ("f3a", "f3b"):
        _, session, events, _ = caps[tag]
        try:
            cut, _, _ = parse_oracle_log(
                str(files["%s-cut-oracle.log" % tag]))
        except (ValueError, OSError) as exc:
            bad.append("ft-%s: cut log unreadable: %s"
                       % (tag, exc))
            continue
        window = ledger[tag]["window"]
        sl = [e for e in events
              if window[0] <= int(e["ts_ns"]) <= window[1]]
        prefix = core.scripted_prefix_expectation(set(cut))
        bad += core.check_per_channel_loss(
            sl, session, prefix, "ft-%s" % tag,
            strict_total=False)
    for tag in ("f5a", "f5b"):
        _, session, events, _ = caps[tag]
        window = ledger[tag]["window"]
        sl = [e for e in events
              if window[0] <= int(e["ts_ns"]) <= window[1]]
        if tag == "f5a":
            kinds = {e["kind"] for e in sl}
            if kinds - {"bounce_attempt", "counter_snapshot",
                        "pool_sample"}:
                bad.append("ft-f5a: 1ch slice carries %r"
                           % (kinds,))
            bad += core.check_per_channel_loss(
                [e for e in sl
                 if e["kind"] == "bounce_attempt"],
                session,
                {"attempt": want_channels["attempt"],
                 "lifecycle": 0, "copy": 0},
                "ft-f5a")
        else:
            bad += core.check_per_channel_loss(
                sl, session, want_channels, "ft-f5b")
    _, session, events, _ = caps["f5c"]
    window = ledger["f5c"]["window"]
    sl = [e for e in events
          if window[0] <= int(e["ts_ns"]) <= window[1]]
    bad += core.check_per_channel_loss(
        sl, session, want_channels, "ft-f5c")
    return sorted(bad)


# -- Unarmed self-test: pins --------------------------------

def self_test_pins():
    """Every pinned byte still matches its source."""
    ok = True
    for rel, want in [
            ("tests/vm/fixtures/aya/swiotlb_lifecycle.bpf.o",
             core.FIXTURE_LC_SHA256),
            ("tests/vm/fixtures/aya/swiotlb_copy.bpf.o",
             core.FIXTURE_CP_SHA256),
            ("tests/vm/fixtures/aya/swiotlb_attempt.bpf.o",
             core.FIXTURE_ATTEMPT_SHA256),
            ("tests/vm/fixtures/aya-test/"
             "swiotlb_lifecycle-test.bpf.o",
             core.TEST_LC_SHA256),
            ("tests/vm/fixtures/aya-test/"
             "swiotlb_copy-test.bpf.o",
             core.TEST_CP_SHA256)]:
        got = sha_file(str(REPO / rel))
        ok = check("pins-%s" % rel.rsplit("/", 1)[1].split(
            ".")[0], got == want, got[:16]) and ok
    try:
        oracle = score.oracle_digest(str(REPO))
        ok = check("pins-oracle",
                   len(oracle["memveil_dma_oracle.c"]) == 64
                   and len(oracle["Makefile"]) == 64) and ok
    except (ValueError, OSError, KeyError) as exc:
        ok = check("pins-oracle", False, str(exc)) and ok
    try:
        guest_oracle.verify_fixture()
        ok = check("pins-oracle-fixture", True) and ok
    except (ValueError, OSError) as exc:
        ok = check("pins-oracle-fixture", False,
                   str(exc)[:200]) and ok
    try:
        prof = core.profile_pins(str(REPO))
        ok = check("pins-profile",
                   prof["sha256"] == core.PROFILE_SHA256
                   and prof["profile_id"] == core.PROFILE_ID,
                   prof["sha256"][:16]) and ok
    except (ValueError, OSError) as exc:
        ok = check("pins-profile", False, str(exc)) and ok
    # The shared clean-tree gate (score.launch_build) owns its
    # hermetic proof in the stress suite; this suite stubs it
    # where manifests need a record.
    return ok


def self_test_gate_constants():
    """Mirrored battery constants still equal their sources."""
    ok = True
    try:
        tree = ast.parse((REPO / "tests" / "vm"
                          / "guest_lifecycle.py").read_text())
        found = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) \
                    and len(node.targets) == 1 \
                    and isinstance(node.targets[0], ast.Name):
                key = node.targets[0].id
                if key in ("LC_SITES", "CP_SITES"):
                    try:
                        found[key] = ast.literal_eval(
                            node.value)
                    except ValueError:
                        pass
        ok = check("const-sites-lc",
                   found.get("LC_SITES") == core.LC_SITES,
                   "%r" % (found.get("LC_SITES"),)) and ok
        ok = check("const-sites-cp",
                   found.get("CP_SITES") == core.CP_SITES,
                   "%r" % (found.get("CP_SITES"),)) and ok
    except OSError as exc:
        ok = check("const-sites", False, str(exc)) and ok
    ok = check("const-release",
               core.EXPECT_RELEASE
               == battery_guest.EXPECT_RELEASE
               == guest_oracle.GUEST_RELEASE,
               "%r" % (core.EXPECT_RELEASE,)) and ok
    try:
        entry = core.pinned_guest_entry(str(REPO))
        source = entry.get("source", {})
        ok = check("const-vng-tag",
                   source.get("vng_version") == core.VNG_TAG
                   and entry.get("release")
                   == core.EXPECT_RELEASE) and ok
        ok = check("const-vmlinuz",
                   source.get("vmlinuz_sha256")
                   == core.VMLINUZ_SHA256) and ok
        ok = check("const-modules",
                   source.get("modules_manifest_sha256")
                   == core.MODULES_MANIFEST_SHA256) and ok
        try:
            binding = core.guest_binding(str(REPO))
            ok = check("const-guest-binding",
                       binding["vng_tag"] == core.VNG_TAG
                       and binding["release"]
                       == core.EXPECT_RELEASE) and ok
        except ValueError as exc:
            ok = check("const-guest-binding", False,
                       str(exc)) and ok
    except ValueError as exc:
        ok = check("const-guest-lock", False, str(exc)) and ok
    try:
        run_rs = (REPO / "src" / "capture"
                  / "run.rs").read_text()
        ok = check(
            "const-decision-phrase",
            "candidate {}: live interfaces verified "
            "(profile unvalidated)" in run_rs) and ok
        ok = check(
            "const-decision-shape",
            core.PROFILE_DECISION
            == "candidate %s: live interfaces verified "
               "(profile unvalidated)" % core.PROFILE_ID) \
            and ok
    except OSError as exc:
        ok = check("const-decision", False, str(exc)) and ok
    try:
        text = (REPO / "src" / "capture"
                / "collector.rs").read_text()
        ok = check("const-loss-grammar",
                   "detail loss {} ({pairs})" in text
                   and "; channels attempt:(" in text) and ok
    except OSError as exc:
        ok = check("const-loss-grammar", False,
                   str(exc)) and ok
    try:
        text = (REPO / "src" / "capture"
                / "writer.rs").read_text()
        ok = check("const-reserve",
                   "FINALIZE_RESERVE_BYTES: u64 = "
                   "17 * 1024 * 1024" in text
                   and battery_guest.FINALIZE_RESERVE_BYTES
                   == 17 * 1024 * 1024) and ok
        ok = check("const-reserve-prepare",
                   "pub fn prepare(" in text
                   and "reserve allocation failed: errno "
                   in text) and ok
    except OSError as exc:
        ok = check("const-reserve", False, str(exc)) and ok
    try:
        text = (REPO / "src" / "capture"
                / "collector.rs").read_text()
        ok = check("const-refusal-exit",
                   "pub const EXIT_REFUSAL: i64 = 3;"
                   in text
                   and battery_guest.EXIT_REFUSAL == 3) \
            and ok
    except OSError as exc:
        ok = check("const-refusal-exit", False,
                   str(exc)) and ok
    try:
        text = (REPO / "src" / "capture"
                / "live.rs").read_text()
        made = text.index("fn create(")
        ok = check("const-reserve-before-ready",
                   made < text.index("w.prepare()",
                                     made)) and ok
    except (OSError, ValueError) as exc:
        ok = check("const-reserve-before-ready", False,
                   str(exc)[:80]) and ok
    ok = check("const-cases",
               set(core.CASES) == set(EXPORT_NAMES)
               and len(core.CASES) == 9) and ok
    for case in core.CASES:
        try:
            names = battery_guest.export_names_for_case(case)
        except ValueError as exc:
            ok = check("const-inventory-%s" % case, False,
                       str(exc)) and ok
            continue
        ok = check("const-inventory-%s" % case,
                   names == EXPORT_NAMES[case]
                   and len(names) == len(set(names))
                   and "identity.json" in names
                   and "input-verify.json" in names,
                   "%d names" % len(names)) and ok
    try:
        battery_guest.export_names_for_case("bogus")
        ok = check("const-inventory-bogus", False,
                   "accepted") and ok
    except ValueError:
        ok = check("const-inventory-bogus", True) and ok
    return ok


# -- Unarmed self-test: consumer build + layouts ----------------

def self_test_consumer_build():
    """Release consumer builds pinned; its self-check is green.

    Returns (ok, binary): every later offline check runs
    the built executable, never the assumed in-tree path,
    so an alternate target dir cannot silently validate
    stale bytes. On a failed build the path falls back to
    the in-tree default so the later checks still execute
    (and fail loudly when it is absent).
    """
    try:
        built = score.build_consumer()
    except ValueError as exc:
        return (check("build-consumer", False,
                      str(exc)[:300]),
                score.CONSUMER_RELEASE)
    ok = True
    ok = check("build-consumer",
               os.path.isfile(built["path"])) and ok
    ok = check("build-aya-pin",
               built["build"]["locked"].get("aya") == "0.14.0"
               and built["build"]["locked"].get("aya-obj")
               == "0.3.0",
               "%r" % (built["build"]["locked"],)) and ok
    proc = consumer_run(["--self-check"],
                        binary=built["path"])
    ok = check("build-self-check",
               proc.returncode == 0 and "ok" in proc.stdout,
               (proc.stdout + proc.stderr).strip()[-200:]) \
        and ok
    digest_proc = consumer_run([
        "--verify-layout",
        str(REPO / "tests/vm/fixtures/aya/"
                   "swiotlb_lifecycle.bpf.o"),
        "mv_lifecycle"],
        binary=built["path"])
    parsed = score.parse_verify_layout(digest_proc.stdout)
    ok = check("build-sha-agrees",
               parsed["sha256"] == sha_file(
                   str(REPO / "tests/vm/fixtures/aya/"
                             "swiotlb_lifecycle.bpf.o"))
               == core.FIXTURE_LC_SHA256) and ok
    return ok, built["path"]


LAYOUT_WANT = {
    ("c9", "lc"): {
        "family": "aya", "core": "no",
        "maps": {
            "mv_counts": {"type": 2, "key": 4, "value": 8,
                          "entries": 6},
            "mv_lifecycle": {"type": 27, "key": 0, "value": 0,
                             "entries": 33554432},
            "mv_gen_table": {"type": 1, "key": 16, "value": 8,
                             "entries": 32768},
            "mv_gen_next": {"type": 2, "key": 4, "value": 8,
                            "entries": 1},
            "mv_lc_pending": {"type": 1, "key": 32, "value": 32,
                            "entries": 1024},
            "mv_lc_retired": {"type": 9, "key": 16, "value": 8,
                            "entries": 1024},
        },
        "programs": {"mv_map_result": "fexit",
                     "mv_map_enter": "fentry",
                     "mv_map_outer": "fexit",
                     "mv_unmap": "fentry",
                     "mv_release": "fentry"},
    },
    ("c9", "cp"): {
        "family": "aya", "core": "no",
        "maps": {
            "mv_counts": {"type": 2, "key": 4, "value": 8,
                          "entries": 6},
            "mv_claims": {"type": 2, "key": 4, "value": 16,
                          "entries": 4096},
            "mv_copy_fb": {"type": 2, "key": 4, "value": 8,
                           "entries": 4},
            "mv_copies": {"type": 27, "key": 0, "value": 0,
                          "entries": 33554432},
            "mv_copy_offs": {"type": 2, "key": 4, "value": 112,
                             "entries": 1},
        },
        "programs": {"mv_bounce": "fentry",
                     "mv_bounce_exit": "fexit",
                     "mv_sync_device": "fentry",
                     "mv_sync_cpu": "fentry"},
    },
    ("test", "lc"): {
        "family": "aya", "core": "no",
        "maps": {
            "mv_counts": {"type": 2, "key": 4, "value": 8,
                          "entries": 6},
            "mv_lifecycle": {"type": 27, "key": 0, "value": 0,
                             "entries": 4096},
            "mv_gen_table": {"type": 1, "key": 16, "value": 8,
                             "entries": 32768},
            "mv_gen_next": {"type": 2, "key": 4, "value": 8,
                            "entries": 1},
            "mv_lc_pending": {"type": 1, "key": 32, "value": 32,
                            "entries": 1024},
            "mv_lc_retired": {"type": 9, "key": 16, "value": 8,
                            "entries": 1024},
        },
        "programs": {"mv_map_result": "fexit",
                     "mv_map_enter": "fentry",
                     "mv_map_outer": "fexit",
                     "mv_unmap": "fentry",
                     "mv_release": "fentry"},
    },
    ("test", "cp"): {
        "family": "aya", "core": "no",
        "maps": {
            "mv_counts": {"type": 2, "key": 4, "value": 8,
                          "entries": 6},
            "mv_claims": {"type": 2, "key": 4, "value": 16,
                          "entries": 4096},
            "mv_copy_fb": {"type": 2, "key": 4, "value": 8,
                           "entries": 4},
            "mv_copies": {"type": 27, "key": 0, "value": 0,
                          "entries": 4096},
            "mv_copy_offs": {"type": 2, "key": 4, "value": 112,
                             "entries": 1},
        },
        "programs": {"mv_bounce": "fentry",
                     "mv_bounce_exit": "fexit",
                     "mv_sync_device": "fentry",
                     "mv_sync_cpu": "fentry"},
    },
}


def self_test_layouts(tmp, pairs, binary=None):
    """Fixture and test layouts verified against pinned bytes, offline."""
    rings = {"lc": "mv_lifecycle", "cp": "mv_copies"}
    ok = True
    for (name, channel), want in sorted(LAYOUT_WANT.items()):
        proc = consumer_run(["--verify-layout",
                             pairs[name][channel]["path"],
                             rings[channel]],
                            binary=binary)
        parsed = score.parse_verify_layout(proc.stdout)
        tag = "layout-%s-%s" % (name, channel)
        good = proc.returncode == 0 \
            and parsed["verdict"] == "PASS"
        ok = check(tag, good, proc.stdout.strip().split(
            "\n")[-1] if not good else "") and ok
        ok = check(tag + "-family",
                   parsed["family"] == want["family"]
                   and parsed["core_relocations"]
                   == want["core"],
                   "%r" % parsed) and ok
        ok = check(tag + "-maps",
                   parsed["maps"] == want["maps"],
                   "%r" % (parsed["maps"],)) and ok
        kinds = {key: row["kind"] for key, row in
                 parsed["programs"].items()}
        sleepable = any(row["sleepable"] for row in
                        parsed["programs"].values())
        ok = check(tag + "-progs",
                   kinds == want["programs"]
                   and not sleepable,
                   "%r" % (parsed["programs"],)) and ok
        ok = check(tag + "-sha",
                   parsed["sha256"]
                   == pairs[name][channel]["sha256"]) and ok
    proc = consumer_run(["--verify-layout",
                         pairs["c9"]["cp"]["path"],
                         "mv_lifecycle"],
                        binary=binary)
    ok = check("layout-cross-channel",
               proc.returncode == 1
               and "neither family" in proc.stdout,
               "exit=%d" % proc.returncode) and ok
    proc = consumer_run(["--verify-layout",
                         pairs["test"]["lc"]["path"],
                         "mv_copies"],
                        binary=binary)
    ok = check("layout-cross-channel-test",
               proc.returncode == 1
               and "neither family" in proc.stdout,
               "exit=%d" % proc.returncode) and ok
    return ok


def self_test_wrong_pair(pairs, binary=None):
    """Wrong-pair refusals through the real consume entrypoint.

    The digest and family gates fire before any privilege or
    BTF need, so these run fully offline with no boot.
    """
    ok = True
    c9_lc = pairs["c9"]["lc"]["path"]
    test_lc = pairs["test"]["lc"]["path"]
    never = os.path.join(tempfile.gettempdir(),
                         "battery-never-written")
    cases = [
        ("family-swap",
         ["--expect-family", "c", c9_lc, "mv_lifecycle",
          core.LC_SITES, "1", never],
         "family mismatch"),
        ("digest-wrong",
         ["--expect-sha256", "0" * 64, c9_lc, "mv_lifecycle",
          core.LC_SITES, "1", never],
         "digest mismatch"),
        ("digest-test-as-c9",
         ["--expect-sha256", core.FIXTURE_LC_SHA256, test_lc,
          "mv_lifecycle", core.LC_SITES, "1", never],
         "digest mismatch"),
        ("digest-c9-as-test",
         ["--expect-sha256", core.TEST_LC_SHA256, c9_lc,
          "mv_lifecycle", core.LC_SITES, "1", never],
         "digest mismatch"),
        ("sites-short",
         [c9_lc, "mv_lifecycle", "mv_map_result:x",
          "1", never],
         "exactly the mv_lifecycle program set"),
    ]
    for name, argv, want in cases:
        proc = consumer_run(argv, binary=binary)
        ok = check("refuse-%s" % name,
                   proc.returncode == 1
                   and want in proc.stdout,
                   "exit=%d %s" % (proc.returncode,
                                   proc.stdout.strip()[
                                       -160:])) and ok
    return ok


def self_test_test_objects(tmp):
    """Test-pair staging: pins bind, drift and gaps refuse."""
    ok = True
    try:
        pair = core.materialize_test_objects(
            str(REPO), os.path.join(tmp, "test-objects"))
    except (ValueError, OSError) as exc:
        return check("testobj-materialize", False,
                     str(exc)[:160])
    ok = check("testobj-materialize",
               pair["lc"]["sha256"] == core.TEST_LC_SHA256
               and pair["cp"]["sha256"]
               == core.TEST_CP_SHA256) and ok
    try:
        staged_ok = sha_file(pair["lc"]["path"]) \
            == core.TEST_LC_SHA256 \
            and sha_file(pair["cp"]["path"]) \
            == core.TEST_CP_SHA256 \
            and os.path.dirname(pair["lc"]["path"]) \
            == os.path.dirname(pair["cp"]["path"])
    except OSError as exc:
        return check("testobj-staged", False,
                     str(exc)[:160]) and ok
    ok = check("testobj-staged", staged_ok) and ok
    fake = os.path.join(tmp, "fake-repo")
    for rel in (core.TEST_LC_REL, core.TEST_CP_REL):
        dst = os.path.join(fake, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.copyfile(str(REPO / rel), dst)
    with open(os.path.join(fake, core.TEST_LC_REL),
              "r+b") as handle:
        handle.seek(64)
        byte = handle.read(1)
        if len(byte) != 1:
            return check("testobj-drift", False,
                         "tamper setup failed") and ok
        handle.seek(64)
        handle.write(bytes([byte[0] ^ 1]))
    try:
        core.materialize_test_objects(
            fake, os.path.join(tmp, "fake-out"))
        ok = check("testobj-drift", False, "accepted") and ok
    except ValueError as exc:
        ok = check("testobj-drift", "drift" in str(exc),
                   str(exc)[:160]) and ok
    os.remove(os.path.join(fake, core.TEST_CP_REL))
    shutil.copyfile(str(REPO / core.TEST_LC_REL),
                    os.path.join(fake, core.TEST_LC_REL))
    try:
        core.materialize_test_objects(
            fake, os.path.join(tmp, "fake-out2"))
        ok = check("testobj-missing", False, "accepted") \
            and ok
    except ValueError as exc:
        ok = check("testobj-missing",
                   "unreadable" in str(exc),
                   str(exc)[:160]) and ok
    return ok


def self_test_staging_inputs(tmp):
    """Release staging: binary plus OUT_DIR objects bound to the manifest."""
    ok = True
    try:
        core.parse_embedded_manifest(
            "attempt %s\nlifecycle %s\ncopy %s\njournal %s\ndirect-map %s\nlifetimes %s\n"
            % ("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64, "f" * 64))
    except AttributeError:
        return check("stage-helpers", False,
                     "battery_core lacks the staging resolvers")
    manifest = core.parse_embedded_manifest(
        "attempt %s\nlifecycle %s\ncopy %s\njournal %s\ndirect-map %s\nlifetimes %s\n"
        % ("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64, "f" * 64))
    ok = check("stage-parse-ok",
               manifest == {"attempt": "a" * 64,
                            "lifecycle": "b" * 64,
                            "copy": "c" * 64,
                            "journal": "d" * 64,
                            "direct-map": "e" * 64,
                            "lifetimes": "f" * 64}) and ok
    try:
        core.parse_embedded_manifest("bogus line\n")
        ok = check("stage-parse-bad", False, "accepted") and ok
    except ValueError as exc:
        ok = check("stage-parse-bad", "manifest" in str(exc),
                   str(exc)[:160]) and ok

    bodies = {"attempt": b"fake-attempt-elf",
              "lifecycle": b"fake-lifecycle-elf",
              "copy": b"fake-copy-elf",
              "journal": b"fake-journal-elf",
              "direct-map": b"fake-direct-map-elf",
              "lifetimes": b"fake-lifetimes-elf"}
    fake = os.path.join(tmp, "fake-release")
    blobs = _fake_release_repo(fake, bodies)
    try:
        staged_binary = core.resolve_release_binary(fake)
    except ValueError as exc:
        return check("stage-resolve", False, str(exc)[:160]) and ok
    ok = check("stage-resolve",
               staged_binary == os.path.join(
                   fake, "target", "release", "memveil")) and ok
    try:
        out_dir = core.resolve_bpf_out_dir(
            os.path.join(fake, "target", "release"))
    except ValueError as exc:
        return check("stage-out-dir", False, str(exc)[:160]) and ok
    ok = check("stage-out-dir", out_dir.endswith(
        os.path.join("memveil", "unit0", "out"))) and ok
    saved, score.launch_build = score.launch_build, \
        lambda repo: {"source_commit": "a" * 40,
                      "tree_clean": True}
    try:
        inputs = core.materialize(
            fake, os.path.join(tmp, "fake-inputs"))
    except (ValueError, OSError) as exc:
        return check("stage-materialize", False,
                     str(exc)[:200]) and ok
    finally:
        score.launch_build = saved
    ok = check("stage-materialize",
               inputs["binary"]["sha256"]
               == sha_file(inputs["binary"]["path"])
               and inputs["lc"]["sha256"] == blobs["lifecycle"]
               and inputs["cp"]["sha256"] == blobs["copy"]
               and inputs["attempt"]["sha256"] == blobs["attempt"]
               and inputs["profile"]["sha256"]
               == core.PROFILE_SHA256) and ok
    drifted = os.path.join(tmp, "fake-drift")
    _fake_release_repo(drifted, bodies)
    with open(os.path.join(
            drifted, "target", "release", "build", "memveil",
            "unit0", "out", "memveil-ebpf-copy"), "wb") as handle:
        handle.write(b"tampered-copy-elf")
    saved, score.launch_build = score.launch_build, \
        lambda repo: {"source_commit": "a" * 40,
                      "tree_clean": True}
    try:
        core.materialize(drifted,
                         os.path.join(tmp, "fake-drift-out"))
        ok = check("stage-manifest-drift", False, "accepted") and ok
    except ValueError as exc:
        ok = check("stage-manifest-drift",
                   "manifest" in str(exc),
                   str(exc)[:200]) and ok
    finally:
        score.launch_build = saved
    empty = os.path.join(tmp, "fake-empty")
    os.makedirs(empty, exist_ok=True)
    try:
        core.resolve_release_binary(empty)
        ok = check("stage-missing-binary", False, "accepted") and ok
    except ValueError as exc:
        ok = check("stage-missing-binary",
                   "cargo build --release" in str(exc),
                   str(exc)[:200]) and ok
    no_bpf = os.path.join(tmp, "fake-no-bpf")
    os.makedirs(os.path.join(no_bpf, "target", "release"),
                exist_ok=True)
    with open(os.path.join(no_bpf, "target", "release",
                            "memveil"), "wb") as handle:
        handle.write(b"fake")
    try:
        core.resolve_bpf_out_dir(
            os.path.join(no_bpf, "target", "release"))
        ok = check("stage-no-bpf", False, "accepted") and ok
    except ValueError as exc:
        ok = check("stage-no-bpf",
                   "cargo build --release" in str(exc),
                   str(exc)[:200]) and ok
    twin = os.path.join(tmp, "fake-twin")
    first = os.path.join(twin, "target", "release", "build",
                         "memveil", "aaa", "out")
    second = os.path.join(twin, "target", "release", "build",
                          "memveil", "bbb", "out")
    for path in (first, second):
        os.makedirs(path, exist_ok=True)
        for channel in ("attempt", "lifecycle", "copy", "journal",
                        "direct-map", "lifetimes"):
            with open(os.path.join(
                    path, "memveil-ebpf-" + channel), "wb") as handle:
                handle.write(b"bodies agree")
    old, new = 1700000000.0, 1700000100.0
    for channel in ("attempt", "lifecycle", "copy", "journal",
                    "direct-map", "lifetimes"):
        os.utime(os.path.join(first, "memveil-ebpf-" + channel),
                 (old, old))
        os.utime(os.path.join(second, "memveil-ebpf-" + channel),
                 (new, new))
    try:
        picked = core.resolve_bpf_out_dir(
            os.path.join(twin, "target", "release"))
    except ValueError as exc:
        return check("stage-newest-wins", False,
                     str(exc)[:160]) and ok
    ok = check("stage-newest-wins", picked == second, picked) and ok
    with open(os.path.join(second, "memveil-ebpf-copy"),
              "wb") as handle:
        handle.write(b"bodies diverge")
    os.utime(os.path.join(second, "memveil-ebpf-copy"), (new, new))
    try:
        core.resolve_bpf_out_dir(
            os.path.join(twin, "target", "release"))
        ok = check("stage-divergent", False, "accepted") and ok
    except ValueError as exc:
        ok = check("stage-divergent", "divergent" in str(exc),
                   str(exc)[:200]) and ok
    gate = argparse.Namespace(
        binary="/w/memveil", profile="/w/prof.json",
        profiles_dir="/w/profiles", attempt_obj="/w/at.o",
        lc_obj="/w/lc.o", cp_obj="/w/cp.o")
    embedded = battery_guest.record_argv(
        gate, 30, ("copy-actual",), "/w/cap")
    ok = check("stage-embedded-argv",
               "--object" not in embedded
               and "--lc-object" not in embedded
               and "--cp-object" not in embedded
               and "--bridge" not in embedded
               and embedded[1] == "record",
               " ".join(embedded)) and ok
    explicit = battery_guest.record_argv(
        gate, 10, ("copy-actual",), "/w/cap",
        objects={"attempt": "/w/bad-at.o", "lc": "/w/bad-lc.o",
                 "cp": "/w/bad-cp.o"})
    ok = check("stage-explicit-argv",
               explicit[explicit.index("--object") + 1]
               == "/w/bad-at.o"
               and explicit[explicit.index("--lc-object") + 1]
               == "/w/bad-lc.o"
               and explicit[explicit.index("--cp-object") + 1]
               == "/w/bad-cp.o",
               " ".join(explicit)) and ok
    return ok


def self_test_prefix_rule():
    """Prefix expectations match the scripted rule exactly."""
    ok = True
    for ops in (1, 2, 3, 4, 5, 8, 300):
        want = scripted_expectation(ops, -1)
        channels = {
            "attempt": len(want["maps"]),
            "lifecycle": len(want["maps"])
                         + len(want["unmaps"]),
            "copy": len(want["syncs_dev"])
                    + len(want["syncs_cpu"])
                    + len(want["bounces"]),
        }
        got = core.scripted_prefix_expectation(set(range(ops)))
        ok = check("prefix-%d" % ops, got == channels,
                   "%r vs %r" % (got, channels)) and ok
    return ok


# -- Unarmed self-test: judge preservation --------------------

def synth_manifest():
    """Self-consistent manifest for synthetic judgments."""
    manifest = {
        "oracle": {"ko_sha256": guest_oracle.KO_SHA256},
        "objects": {
            "lc": {"sha256": core.FIXTURE_LC_SHA256},
            "cp": {"sha256": core.FIXTURE_CP_SHA256},
            "attempt": {"sha256": core.FIXTURE_ATTEMPT_SHA256},
        },
        "binary": {"sha256": "syn-binary"},
        "profile": {"sha256": core.PROFILE_SHA256,
                    "profile_id": core.PROFILE_ID},
        "test_objects": {"bound": False},
    }
    return manifest


def synth_identity(record=False):
    """Self-consistent guest identity for synthetic judgments."""
    digests = {"ko": guest_oracle.KO_SHA256,
               "lc": core.FIXTURE_LC_SHA256,
               "cp": core.FIXTURE_CP_SHA256}
    if record:
        digests["attempt"] = core.FIXTURE_ATTEMPT_SHA256
        digests["binary"] = "syn-binary"
        digests["profile"] = core.PROFILE_SHA256
    return {"release": core.EXPECT_RELEASE,
            "btf_sha256": guest_oracle.GUEST_BTF_SHA256,
            "digests": digests}


def synth_window_files(tmp, tag, lc_wire, lc_counts, cp_wire,
                       cp_counts, oracle_text, binary=None):
    """Replay one synthetic window; return {name: Path}."""
    out = {}
    lc_path = replay_consumer(tmp, "%s-lc" % tag,
                              "mv_lifecycle", lc_wire,
                              lc_counts, binary=binary)
    cp_path = replay_consumer(tmp, "%s-cp" % tag, "mv_copies",
                              cp_wire, cp_counts,
                              binary=binary)
    oracle_path = os.path.join(tmp, "%s-oracle.log" % tag)
    with open(oracle_path, "w") as handle:
        handle.write(oracle_text)
    out["%s-lc.txt" % tag] = Path(lc_path)
    out["%s-cp.txt" % tag] = Path(cp_path)
    out["%s-oracle.log" % tag] = Path(oracle_path)
    return out


def synth_case_files(tmp, windows, binary=None):
    """Full synthetic export set for one consumer case."""
    files = {}
    ident_path = os.path.join(tmp, "identity.json")
    with open(ident_path, "w") as handle:
        handle.write(json.dumps(synth_identity(),
                                sort_keys=True))
    files["identity.json"] = Path(ident_path)
    for tag, lc_wire, lc_counts, cp_wire, cp_counts, \
            oracle_text in windows:
        files.update(synth_window_files(
            tmp, tag, lc_wire, lc_counts, cp_wire,
            cp_counts, oracle_text, binary=binary))
    return files


def self_test_matrix(tmp, binary=None):
    """Matrix leg preserved: rates, multisets, bytes, pacing."""
    ok = True
    windows = []
    for delay_ms, step in ((1000, 1000000000), (100, 100000000),
                           (10, 10000000)):
        lc_wire, lc_counts, cp_wire, cp_counts = \
            scripted_wire(ktime_step=step)
        windows.append(("s%d" % delay_ms, lc_wire, lc_counts,
                        cp_wire, cp_counts,
                        oracle_script_log()))
    files = synth_case_files(tmp, windows, binary=binary)
    bad, _ = judge_case(files, "matrix", synth_manifest())
    ok = check("judge-matrix", bad == [],
               "; ".join(bad[:3])) and ok
    # Effective bytes derive from the oracle log by rule,
    # never from probe output.
    ops_log = parse_oracle_log(
        str(files["s1000-oracle.log"]))[0]
    want_eff = expected_effective(ops_log)
    got_eff = sum(e["eff"] for e in
                  parse_consume_file(
                      str(files["s1000-cp.txt"]))[0]
                  if e["kind"] == 2)
    ok = check("judge-matrix-bytes", got_eff == want_eff,
               "%d vs %d" % (got_eff, want_eff)) and ok
    return ok


def self_test_copy(tmp, binary=None):
    """Copy leg preserved: nested order, failed-outer survival."""
    ok = True
    lc_a, lc_ac, cp_a, cp_ac = scripted_wire()
    lc_b, lc_bc, cp_b, cp_bc = scripted_wire(fail_op=2)
    files = synth_case_files(tmp, [
        ("a", lc_a, lc_ac, cp_a, cp_ac,
         oracle_script_log()),
        ("b", lc_b, lc_bc, cp_b, cp_bc,
         oracle_script_log(fail_op=2)),
    ], binary=binary)
    bad, _ = judge_case(files, "copy", synth_manifest())
    ok = check("judge-copy", bad == [],
               "; ".join(bad[:3])) and ok
    # The failed outer op keeps no successful outer map or
    # release while its inner copy survives.
    ops_log = parse_oracle_log(
        str(files["b-oracle.log"]))[0]
    releases = parse_oracle_log(
        str(files["b-oracle.log"]))[1]
    entry = ops_log[2]
    cp = parse_consume_file(str(files["b-cp.txt"]))[0]
    survivors = [e for e in cp if e["kind"] == 2
                 and e["req"] == entry["requested"]]
    ok = check("judge-copy-failouter",
               entry.get("success") is False
               and 2 not in releases and survivors,
               "%r" % (entry,)) and ok
    # The failed-outer proof is load-bearing: a release for
    # the failed op fails the window.
    text = oracle_script_log(fail_op=2)
    text += "[0.0] mv-oracle: mapping=2 release " \
        "lifetime_ns=999\n"
    files = synth_case_files(tmp, [
        ("b", lc_b, lc_bc, cp_b, cp_bc, text),
    ], binary=binary)
    try:
        check_copy_window(files, "b", 2)
        ok = check("judge-copy-failouter-rel", False,
                   "failed-op release passed") and ok
    except AssertionError:
        ok = check("judge-copy-failouter-rel", True) and ok
    return ok


def self_test_canonical(tmp, binary=None):
    """Canonical legs preserved: clamp + early, selectable."""
    ok = True
    frozen = json.loads(SPEC.read_text())
    lc_wire, lc_counts, cp_wire, cp_counts = \
        canonical_wire(frozen["c"], clamped=(4096, 1024))
    files = synth_case_files(tmp, [
        ("c", lc_wire, lc_counts, cp_wire, cp_counts,
         oracle_canonical_log(frozen["c"])),
    ], binary=binary)
    bad, _ = judge_case(files, "canonical-c",
                        synth_manifest())
    ok = check("judge-canonical-c", bad == [],
               "; ".join(bad[:3])) and ok
    lc_wire, lc_counts, cp_wire, cp_counts = \
        canonical_wire(frozen["e"], early=True)
    files = synth_case_files(tmp, [
        ("e", lc_wire, lc_counts, cp_wire, cp_counts,
         oracle_canonical_log(frozen["e"])),
    ], binary=binary)
    bad, _ = judge_case(files, "canonical-e",
                        synth_manifest())
    ok = check("judge-canonical-e", bad == [],
               "; ".join(bad[:3])) and ok
    return ok


def self_test_stop(tmp, binary=None):
    """Stop leg preserved: 5 cycles, victim, quiet, short."""
    ok = True
    lc_full, lc_full_c, cp_full, cp_full_c = scripted_wire()
    # Short window: op-3's unmap (lc ordinal 7), cpu-sync
    # (cp ordinal 15), and release bounce (cp ordinal 16)
    # never persist; the held mapping's release triple is
    # absent while everything else stays exact.
    short_lc, short_lc_c, short_cp, short_cp_c = \
        scripted_wire(drop_lc=(7,), drop_cp=(15, 16))
    quiet = (b"", [0, 0, 0, 0, 0, 0],
             b"", [0, 0, 0, 0, 0, 0])
    oracle = oracle_script_log()
    windows = [
        ("c0", lc_full, lc_full_c, cp_full, cp_full_c,
         oracle),
        ("c3", lc_full, lc_full_c, cp_full, cp_full_c,
         oracle),
        ("c2", quiet[0], quiet[1], quiet[2], quiet[3], ""),
        ("c4", short_lc, short_lc_c, short_cp, short_cp_c,
         oracle),
    ]
    files = synth_case_files(tmp, windows, binary=binary)
    # Victim cycle: survivor lc plus oracle only; the cp
    # file never landed.
    solo = synth_window_files(tmp, "c1x", lc_full, lc_full_c,
                              cp_full, cp_full_c, oracle,
                              binary=binary)
    files["c1-lc.txt"] = solo["c1x-lc.txt"]
    files["c1-oracle.log"] = solo["c1x-oracle.log"]
    ledger = [
        {"cycle": 0, "mode": "stop-both", "lc_exit": 0,
         "cp_exit": 0},
        {"cycle": 1, "mode": "term-cp", "lc_exit": 0,
         "cp_exit": -15, "victim_alive": True,
         "victim_rc": -15, "victim_signal": 15,
         "victim_signal_ns": 12345, "victim_file": False},
        {"cycle": 2, "mode": "quiet", "lc_exit": 0,
         "cp_exit": 0},
        {"cycle": 3, "mode": "stop-lc", "lc_exit": 0,
         "cp_exit": 0},
        {"cycle": 4, "mode": "short", "lc_exit": 0,
         "cp_exit": 0},
    ]
    ledger_path = os.path.join(tmp, "ledger.json")
    with open(ledger_path, "w") as handle:
        handle.write(json.dumps(ledger, sort_keys=True))
    files["ledger.json"] = Path(ledger_path)
    bad, _ = judge_case(files, "stop", synth_manifest())
    ok = check("judge-stop", bad == [],
               "; ".join(bad[:3])) and ok
    # A victim file with a final summary fails; an absent
    # victim file with the death receipt passes.
    victim_path = os.path.join(tmp, "c1-cp.txt")
    with open(victim_path, "w") as handle:
        handle.write("summary observed=0 badframe=0 badrec=0 "
                     "cnt_obs=0 cnt_obsb=0 cnt_emit=0 "
                     "cnt_emitb=0 cnt_fail=0 cnt_flags=0 "
                     "rx=0 dlv=0 mal=0 drop=0\n")
    files["c1-cp.txt"] = Path(victim_path)
    bad, _ = judge_case(files, "stop", synth_manifest())
    ok = check("judge-stop-victim-summary",
               any("summary" in reason for reason in bad),
               "; ".join(bad[:2])) and ok
    return ok


def self_test_saturation(tmp, binary=None):
    """Saturation judge preserved on a synthetic loss flood."""
    ok = True
    lc_wire, lc_counts, cp_wire, cp_counts = scripted_wire(
        drop_lc=(6, 7), drop_cp=(0, 3))
    files = synth_case_files(tmp, [
        ("flood", lc_wire, lc_counts, cp_wire, cp_counts,
         oracle_script_log()),
    ], binary=binary)
    reasons = judge_saturation_flood(files, ops=4)
    ok = check("judge-saturation", reasons == [],
               "; ".join(reasons[:3])) and ok
    # No induced loss fails the flood judgment.
    lc_wire, lc_counts, cp_wire, cp_counts = scripted_wire()
    files = synth_case_files(tmp, [
        ("flood", lc_wire, lc_counts, cp_wire, cp_counts,
         oracle_script_log()),
    ], binary=binary)
    reasons = judge_saturation_flood(files, ops=4)
    ok = check("judge-saturation-noloss",
               any("no loss induced" in reason
                   for reason in reasons),
               "; ".join(reasons[:2])) and ok
    return ok


def self_test_skipsync(tmp, binary=None):
    """Skip-sync judge: pass plus the three refusal shapes."""
    ok = True
    lc_wire, lc_counts, cp_wire, cp_counts = scripted_wire()
    files = synth_case_files(tmp, [
        ("w", lc_wire, lc_counts, cp_wire, cp_counts,
         oracle_script_log(witness=True)),
    ], binary=binary)
    bad, _ = judge_case(files, "skipsync", synth_manifest())
    ok = check("judge-skipsync", bad == [],
               "; ".join(bad[:3])) and ok
    # Empty window fails.
    files = synth_case_files(tmp, [
        ("w", b"", [0, 0, 0, 0, 0, 0],
         b"", [0, 0, 0, 0, 0, 0], ""),
    ], binary=binary)
    bad, _ = judge_case(files, "skipsync", synth_manifest())
    ok = check("judge-skipsync-empty",
               any("empty window" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # Flipped skip flag fails.
    lc_wire, lc_counts, cp_wire, cp_counts = scripted_wire(
        skip_flip=(3,))
    files = synth_case_files(tmp, [
        ("w", lc_wire, lc_counts, cp_wire, cp_counts,
         oracle_script_log(witness=True)),
    ], binary=binary)
    bad, _ = judge_case(files, "skipsync", synth_manifest())
    ok = check("judge-skipsync-flip",
               any("skip" in reason for reason in bad),
               "; ".join(bad[:2])) and ok
    # Missing release fails.
    text = oracle_script_log(witness=True)
    kept = [line for line in text.split("\n")
            if "mapping=1 release" not in line]
    lc_wire, lc_counts, cp_wire, cp_counts = scripted_wire()
    files = synth_case_files(tmp, [
        ("w", lc_wire, lc_counts, cp_wire, cp_counts,
         "\n".join(kept)),
    ], binary=binary)
    bad, _ = judge_case(files, "skipsync", synth_manifest())
    ok = check("judge-skipsync-norel",
               any("release" in reason for reason in bad),
               "; ".join(bad[:2])) and ok
    # Skip-path purity: a release copy on a TO op fails.
    text = oracle_script_log(witness=True)
    text += "[0.0] mv-oracle: op=0 mapping=0 witness " \
        "copy=release copied=512 verified=512\n"
    lc_wire, lc_counts, cp_wire, cp_counts = scripted_wire()
    files = synth_case_files(tmp, [
        ("w", lc_wire, lc_counts, cp_wire, cp_counts, text),
    ], binary=binary)
    bad, _ = judge_case(files, "skipsync", synth_manifest())
    ok = check("judge-skipsync-torel",
               any("skip path" in reason for reason in bad),
               "; ".join(bad[:2])) and ok
    return ok


# -- Unarmed self-test: loss grammar + record legs ------------

def loss_session(loss_count, buckets, channels=None):
    """Synthetic session carrying one Detail reason."""
    pairs = " ".join("%s=(%d)" % (name, buckets[name])
                     for name in core.LOSS_BUCKETS)
    reason = "detail loss %d (%s)" % (loss_count, pairs)
    if channels is not None:
        parts = []
        for name in ("attempt", "lifecycle", "copy"):
            if name not in channels:
                continue
            triple = channels[name]
            parts.append(
                "%s:(submit_fail=%s malformed=%s dropped=%s)"
                % (name, triple[0], triple[1], triple[2]))
        reason += "; channels " + " ".join(parts)
    return synth_session(loss_count=str(loss_count),
                         detail_reason=reason,
                         detail_status="partial"
                         if loss_count else "complete_for_scope")


def loss_events(session_id, start, attempt=0, lifecycle=0,
                copy=0, gen_base=1):
    """Synthetic detail events with paired generations."""
    events = []
    seq = [0]
    ts = [start]

    def nxt():
        seq[0] += 1
        ts[0] += 1000
        return seq[0] - 1, ts[0]

    for i in range(attempt):
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "bounce_attempt",
            {"requested_bytes": "512"}))
    maps = lifecycle // 2
    for i in range(maps):
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "map_result",
            {"mapped_bytes": "512", "success": True,
             "wire_generation": str(gen_base + i)}))
    for i in range(lifecycle - maps):
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "unmap",
            {"wire_generation": str(gen_base + i)}))
    for i in range(copy):
        seq_v, ts_v = nxt()
        kind = "sync_request" if i % 2 else "copy"
        data = {"length": "512", "offset_known": False,
                "offset": None} if kind == "sync_request" \
            else {"bytes": "512",
                  "direction": "original_to_bounce"}
        events.append(synth_event(session_id, seq_v, ts_v,
                                  kind, data))
    return events


def self_test_loss_grammar():
    """Strict loss parsing plus per-channel reconcile."""
    ok = True
    zero = dict((name, 0) for name in core.LOSS_BUCKETS)
    session = loss_session(0, zero)
    try:
        loss = core.parse_detail_loss(session)
        ok = check("loss-exact-zero",
                   loss["loss_count"] == 0
                   and loss["channels"] is None
                   and not loss["unknown"]) and ok
    except ValueError as exc:
        ok = check("loss-exact-zero", False, str(exc)) and ok
    buckets = dict(zero, duration_omitted=10)
    session = loss_session(
        10, buckets,
        {"attempt": (0, 0, 0), "lifecycle": (0, 0, 0),
         "copy": (0, 0, 0)})
    try:
        loss = core.parse_detail_loss(session)
        ok = check("loss-channels",
                   loss["buckets"]["duration_omitted"] == 10
                   and loss["channels"]["copy"] ==
                   {"submit_fail": 0, "malformed": 0,
                    "dropped": 0}) and ok
    except ValueError as exc:
        ok = check("loss-channels", False, str(exc)) and ok
    session = loss_session(9, buckets)
    try:
        core.parse_detail_loss(session)
        ok = check("loss-head-mismatch", False,
                   "accepted") and ok
    except ValueError as exc:
        ok = check("loss-head-mismatch",
                   "bucket sum" in str(exc),
                   str(exc)[:120]) and ok
    session = synth_session(
        loss_count="0",
        detail_reason="detail loss unknown (drain budget "
                      "exhausted; known: submit_fail=(3) "
                      "malformed=(0) dropped=(0) "
                      "recursion_missed=(0) size_omitted=(0) "
                      "duration_omitted=(0) signal_omitted=(0) "
                      "rejected=(0) write_failed=(0))",
        detail_status="partial")
    try:
        loss = core.parse_detail_loss(session)
        ok = check("loss-unknown",
                   loss["unknown"]
                   and loss["cause"] == "drain budget "
                                        "exhausted") and ok
    except ValueError as exc:
        ok = check("loss-unknown", False, str(exc)) and ok
    session = synth_session(loss_count="0",
                            detail_reason="detail loss 0 (submit_fail=(0))")
    try:
        core.parse_detail_loss(session)
        ok = check("loss-drift", False, "accepted") and ok
    except ValueError as exc:
        ok = check("loss-drift",
                   "grammar drift" in str(exc),
                   str(exc)[:120]) and ok
    # Per-channel reconcile: exact, over-count, pooled
    # disagreement, unknown.
    events = loss_events("s", 1000, attempt=10, lifecycle=20,
                         copy=30)
    want = {"attempt": 10, "lifecycle": 20, "copy": 30}
    session = loss_session(0, zero)
    ok = check("channels-exact",
               core.check_per_channel_loss(
                   events, session, want, "t") == []) and ok
    events = loss_events("s", 1000, attempt=11, lifecycle=20,
                         copy=29)
    bad = core.check_per_channel_loss(events, session, want,
                                      "t")
    ok = check("channels-overcount",
               any("over predicted" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    buckets = dict(zero, submit_fail=2)
    session = loss_session(
        2, buckets,
        {"attempt": (1, 0, 0), "lifecycle": (0, 0, 0),
         "copy": (0, 0, 0)})
    events = loss_events("s", 1000, attempt=8, lifecycle=20,
                         copy=30)
    bad = core.check_per_channel_loss(events, session, want,
                                      "t")
    ok = check("channels-disagree",
               any("sums 1 != pooled 2" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    buckets = dict(zero, submit_fail=2)
    session = loss_session(
        2, buckets,
        {"attempt": (2, 0, 0), "lifecycle": (0, 0, 0),
         "copy": (0, 0, 0)})
    bad = core.check_per_channel_loss(events, session, want,
                                      "t")
    ok = check("channels-exact-loss", bad == [],
               "; ".join(bad[:2])) and ok
    session = synth_session(
        loss_count="5",
        detail_reason="detail loss unknown (cut; known: "
                      "submit_fail=(5) malformed=(0) "
                      "dropped=(0) recursion_missed=(0) "
                      "size_omitted=(0) duration_omitted=(0) "
                      "signal_omitted=(0) rejected=(0) "
                      "write_failed=(0))",
        detail_status="partial")
    bad = core.check_per_channel_loss(events, session, want,
                                      "t")
    ok = check("channels-unknown",
               any("unreconciled" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # The product's own golden reasons parse: the strict
    # grammar is anchored to formatter outputs, not to
    # remembered strings.
    try:
        goldens = re.findall(
            r"detail loss \d+ \([a-z_]+=\(\d+\)"
            r"(?: [a-z_]+=\(\d+\))*\)"
            r"(?:; channels (?:attempt|lifecycle|copy):"
            r"\([^)]*\)"
            r"(?: (?:attempt|lifecycle|copy):\([^)]*\))*)?",
            (REPO / "src" / "capture"
             / "collector.rs").read_text())
    except OSError as exc:
        return check("loss-golden", False, str(exc)) and ok
    parsed = 0
    for reason in goldens:
        head = int(reason.split(" ", 2)[2].split(" ", 1)[0])
        session = synth_session(
            loss_count=str(head), detail_reason=reason,
            detail_status="partial" if head
            else "complete_for_scope")
        try:
            loss = core.parse_detail_loss(session)
            assert loss["loss_count"] == head
            parsed += 1
        except (ValueError, AssertionError) as exc:
            ok = check("loss-golden", False,
                       "%s: %s" % (reason[:60], exc)) and ok
    ok = check("loss-golden", parsed >= 2 and parsed
               == len(goldens),
               "%d/%d parsed" % (parsed, len(goldens))) and ok
    return ok


def scenario1_events(session_id, start, gens=("11", "12")):
    """Synthetic nested scenario-1 detail events."""
    events = []
    ts = [start]
    seq = [0]

    def nxt():
        out = (seq[0], ts[0])
        seq[0] += 1
        ts[0] += 1000000
        return out

    sizes = (("4096", gens[0]), ("1024", gens[1]))
    for size, gen in sizes:
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "bounce_attempt",
            {"requested_bytes": size}))
    for size, gen in sizes:
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "map_result",
            {"mapped_bytes": size, "success": True,
             "wire_generation": gen}))
    for size, _ in sizes:
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "sync_request",
            {"length": size, "offset_known": False,
             "offset": None}))
    for size, _ in sizes:
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "copy",
            {"bytes": size,
             "direction": "original_to_bounce"}))
    for size, gen in sizes:
        seq_v, ts_v = nxt()
        events.append(synth_event(
            session_id, seq_v, ts_v, "unmap",
            {"wire_generation": gen}))
    return events


def flood_events(session_id, start, ops=300, drop=(),
                 gen_base=1):
    """Synthetic scripted-flood detail events with drops.

    drop names (kind, index) detail records to omit,
    where index counts that kind's emission order.
    """
    from consume import LC_SIZES
    events = []
    ts = [start]
    seq = [0]
    omitted = {"bounce_attempt": 0, "map_result": 0,
               "unmap": 0, "sync_request": 0, "copy": 0}

    def nxt():
        out = (seq[0], ts[0])
        seq[0] += 1
        ts[0] += 1000
        return out

    def emit(kind, data):
        seq_v, ts_v = nxt()
        events.append(synth_event(session_id, seq_v, ts_v,
                                  kind, data))

    def maybe(kind, data):
        if (kind, omitted[kind]) in drop:
            omitted[kind] += 1
            return
        omitted[kind] += 1
        emit(kind, data)

    gen = gen_base
    for i in range(ops):
        size = LC_SIZES[i % len(LC_SIZES)]
        direction = 2 if i % 2 else 1
        maybe("bounce_attempt",
              {"requested_bytes": str(size)})
        maybe("map_result",
              {"mapped_bytes": str(size), "success": True,
               "wire_generation": str(gen)})
        syncs = 2 if i == 1 else 1
        for _ in range(syncs):
            maybe("sync_request",
                  {"length": str(size), "offset_known": False,
                   "offset": None})
        maybe("sync_request",
              {"length": str(size), "offset_known": False,
               "offset": None})
        maybe("copy", {"bytes": str(size),
                       "direction": "original_to_bounce"})
        if direction == 1:
            for _ in range(syncs):
                maybe("copy",
                      {"bytes": str(size),
                       "direction": "original_to_bounce"})
        else:
            maybe("copy", {"bytes": str(size),
                           "direction":
                           "bounce_to_original"})
        maybe("unmap", {"wire_generation": str(gen)})
        gen += 1
    return events


def counter_events(session_id, seq_start, ts, pairs):
    """Synthetic counter snapshots for exact counter pairs."""
    events = []
    seq = seq_start
    for counter_id, values in pairs:
        for value in values:
            events.append(synth_event(
                session_id, seq, ts, "counter_snapshot",
                {"counter_id": counter_id,
                 "value": value}))
            seq += 1
    return events


def pool_events(session_id, seq_start, ts, count,
                used="100", baseline="100"):
    """Synthetic pool samples with a closing baseline pair."""
    events = []
    seq = seq_start
    for _ in range(count):
        events.append(synth_event(
            session_id, seq, ts, "pool_sample",
            {"used_bytes": used}))
        seq += 1
    for tail in (baseline, used):
        events.append(synth_event(
            session_id, seq, ts, "pool_sample",
            {"used_bytes": tail}))
        seq += 1
    return events


def self_test_record3(tmp):
    """Record3 leg preserved on a synthetic scenario-1 capture."""
    ok = True
    session_id = "cap-synth-r3"
    start = 5000000
    events = scenario1_events(session_id, start)
    seq = len(events)
    events += counter_events(
        session_id, seq, start + 100,
        [("swiotlb.bounce_attempts", ("0", "2")),
         ("swiotlb.requested_bytes", ("0", "5120"))])
    events += pool_events(session_id, len(events),
                          start + 200, 12)
    session = synth_session(session_id=session_id,
                            start_ns=1000000,
                            span_ns=30000000000,
                            detail_status="partial",
                            detail_reason="detail loss 0; lifecycle "
                            "loss counts are a lower bound")
    record = {"exit": 0, "ready": "ready session=r3"}
    oracle = ("[0.0] mv-oracle: op=0 attempt requested=4096 "
              "forced=0\n"
              "[0.0] mv-oracle: op=0 outcome=success "
              "mapping=0 mapped=4096\n"
              "[0.0] mv-oracle: op=0 mapping=0 witness copy=map "
              "copied=4096 verified=4096\n"
              "[0.0] mv-oracle: mapping=0 release "
              "lifetime_ns=10\n"
              "[0.0] mv-oracle: op=1 attempt requested=1024 "
              "forced=0\n"
              "[0.0] mv-oracle: op=1 outcome=success "
              "mapping=1 mapped=1024\n"
              "[0.0] mv-oracle: op=1 mapping=1 witness copy=map "
              "copied=1024 verified=1024\n"
              "[0.0] mv-oracle: mapping=1 release "
              "lifetime_ns=11\n"
              "[0.0] mv-oracle: script complete ops=2\n")
    files = {"identity.json": None}
    ident_path = os.path.join(tmp, "r3-identity.json")
    with open(ident_path, "w") as handle:
        handle.write(json.dumps(synth_identity(record=True),
                                sort_keys=True))
    files = {"identity.json": Path(ident_path)}
    for name, doc in (("record.json", record),
                      ("cap-session.json", session)):
        path = os.path.join(tmp, "r3-%s" % name)
        with open(path, "w") as handle:
            handle.write(json.dumps(doc, sort_keys=True))
        files[name] = Path(path)
    events_path = os.path.join(tmp, "r3-cap-events.ndjson")
    write_events(events_path, events)
    files["cap-events.ndjson"] = Path(events_path)
    oracle_path = os.path.join(tmp, "r3-oracle.log")
    with open(oracle_path, "w") as handle:
        handle.write(oracle)
    files["r3-oracle.log"] = Path(oracle_path)
    prof_path = os.path.join(tmp, "r3-profile.json")
    shutil.copyfile(str(REPO / core.PROFILE_REL), prof_path)
    files["profile.json"] = Path(prof_path)
    bad, _ = judge_case(files, "record3", synth_manifest())
    ok = check("judge-record3", bad == [],
               "; ".join(bad[:3])) and ok
    # The retired mint decision no longer admits: the
    # rebound leg pins the reference decision exactly.
    stale = dict(session)
    stale["environment"] = {"evidence": [
        {"source": "profile.decision",
         "interpretation": "candidate record3-ephemeral: "
                           "bindings hold (profile "
                           "unvalidated)"}]}
    stale_path = os.path.join(tmp, "r3-stale-session.json")
    with open(stale_path, "w") as handle:
        handle.write(json.dumps(stale, sort_keys=True))
    files["cap-session.json"] = Path(stale_path)
    bad, _ = judge_case(files, "record3", synth_manifest())
    ok = check("judge-record3-decision",
               any("profile decision" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # A partial without the lower-bound label still fails:
    # only the honest lifecycle shape passes strict loss.
    bare = dict(session)
    bare["quality"] = dict(session["quality"])
    bare["quality"]["detail"] = {
        "status": "partial", "loss_count": "0",
        "reason": "Detail loss 0"}
    bare_path = os.path.join(tmp, "r3-bare-session.json")
    with open(bare_path, "w") as handle:
        handle.write(json.dumps(bare, sort_keys=True))
    files["cap-session.json"] = Path(bare_path)
    bad, _ = judge_case(files, "record3", synth_manifest())
    ok = check("judge-record3-unlabeled-partial",
               any("detail quality" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    return ok


def synth_faults_files(tmp):
    """Full synthetic faults export set, self-consistent."""
    from consume import LC_SIZES
    files = {}
    ident_path = os.path.join(tmp, "ft-identity.json")
    with open(ident_path, "w") as handle:
        handle.write(json.dumps(synth_identity(record=True),
                                sort_keys=True))
    files["identity.json"] = Path(ident_path)
    prof_path = os.path.join(tmp, "ft-profile.json")
    shutil.copyfile(str(REPO / core.PROFILE_REL), prof_path)
    files["profile.json"] = Path(prof_path)
    ledger = []
    base = [100000000]

    def window_for(span):
        start = base[0]
        base[0] += span + 100000000
        return [start - 1000, start + span]

    def put(tag, record, session, events, oracle_text):
        for name, doc in (("%s-record.json" % tag, record),
                          ("%s-session.json" % tag, session)):
            path = os.path.join(tmp, "ft-%s" % name)
            with open(path, "w") as handle:
                handle.write(json.dumps(doc, sort_keys=True))
            files[name] = Path(path)
        events_path = os.path.join(
            tmp, "ft-%s-events.ndjson" % tag)
        write_events(events_path, events)
        files["%s-events.ndjson" % tag] = Path(events_path)
        oracle_path = os.path.join(tmp, "ft-%s-oracle.log"
                                   % tag)
        with open(oracle_path, "w") as handle:
            handle.write(oracle_text)
        files["%s-oracle.log" % tag] = Path(oracle_path)

    def ledger_row(scenario, window=None, exit=0, stderr="",
                   cap=True):
        row = {"scenario": scenario, "exit": exit,
               "stderr": stderr, "progs_before": 5,
               "progs_after": 5, "maps_before": 7,
               "maps_after": 7, "settle_s": 1.0, "cap": cap}
        if window is not None:
            row["window"] = window
        ledger.append(row)

    for tag in ("f1", "f2"):
        ledger_row(tag, exit=3, stderr="refused", cap=False)
    zero = dict((name, 0) for name in core.LOSS_BUCKETS)
    suffix3 = "; channels attempt:(submit_fail=0 " \
        "malformed=0 dropped=0) lifecycle:(submit_fail=0 " \
        "malformed=0 dropped=0) copy:(submit_fail=0 " \
        "malformed=0 dropped=0)"

    def zero_reason(channels=False):
        pairs = " ".join("%s=(0)" % name
                         for name in core.LOSS_BUCKETS)
        reason = "detail loss 0 (%s)" % pairs
        return reason + (suffix3 if channels else "")

    # Signal cuts: 150-op cut logs, partial event prefixes.
    for tag, paired in (("f3a", False), ("f3b", True)):
        window = window_for(200000000)
        session_id = "cap-synth-%s" % tag
        start = window[0] + 1000
        events = []
        seq = [0]

        def nxt():
            out = seq[0]
            seq[0] += 1
            return out
        ts = [start]

        def tick():
            ts[0] += 1000
            return ts[0]
        for i in range(100):
            size = LC_SIZES[i % len(LC_SIZES)]
            events.append(synth_event(
                session_id, nxt(), tick(), "bounce_attempt",
                {"requested_bytes": str(size)}))
        if paired:
            for i in range(60):
                size = LC_SIZES[i % len(LC_SIZES)]
                events.append(synth_event(
                    session_id, nxt(), tick(), "map_result",
                    {"mapped_bytes": str(size),
                     "success": True,
                     "wire_generation": str(i + 1)}))
            for i in range(60):
                events.append(synth_event(
                    session_id, nxt(), tick(), "unmap",
                    {"wire_generation": str(i + 1)}))
            for i in range(40):
                size = LC_SIZES[i % len(LC_SIZES)]
                events.append(synth_event(
                    session_id, nxt(), tick(), "sync_request",
                    {"length": str(size),
                     "offset_known": False, "offset": None}))
            for i in range(40):
                size = LC_SIZES[i % len(LC_SIZES)]
                events.append(synth_event(
                    session_id, nxt(), tick(), "copy",
                    {"bytes": str(size),
                     "direction": "original_to_bounce"}))
            events.append(synth_event(
                session_id, nxt(), tick(), "pool_sample",
                {"used_bytes": "100"}))
            events.append(synth_event(
                session_id, nxt(), tick(), "pool_sample",
                {"used_bytes": "120"}))
        session = synth_session(
            session_id=session_id, start_ns=start - 5000000,
            span_ns=10000000000, end_reason="signal",
            detail_reason=zero_reason(paired),
            correlation="partial" if paired
            else "not_applicable")
        put(tag, {"exit": 0, "ready": "ready session=%s" % tag},
            session, events, oracle_script_log(ops=300))
        cut_path = os.path.join(tmp, "ft-%s-cut-oracle.log"
                                % tag)
        with open(cut_path, "w") as handle:
            handle.write(oracle_script_log(ops=150))
        files["%s-cut-oracle.log" % tag] = Path(cut_path)
        ledger_row(tag, window)
    # Signal-cut report over the f3b capture.
    f3b_events = _events(str(files["f3b-events.ndjson"]))
    kinds = {}
    for event in f3b_events:
        kinds.setdefault(event["kind"], []).append(event)
    attempts = kinds.get("bounce_attempt", [])
    maps = kinds.get("map_result", [])
    copies = kinds.get("copy", [])
    syncs = kinds.get("sync_request", [])
    unmaps = kinds.get("unmap", [])
    ok_maps = [e for e in maps if e["data"]["success"]]
    born = {e["data"]["wire_generation"] for e in ok_maps
            if e["data"]["wire_generation"]
            not in (None, "0")}
    paired = [e for e in unmaps
              if e["data"]["wire_generation"] in born]
    samples = kinds.get("pool_sample", [])
    todev = sum(int(e["data"]["bytes"]) for e in copies
                if e["data"]["direction"]
                == "original_to_bounce")
    tocpu = sum(int(e["data"]["bytes"]) for e in copies
                if e["data"]["direction"]
                == "bounce_to_original")
    unpaired = sum(1 for e in maps + copies + syncs + unmaps
                   if e["source"]["correlation"]
                   == "unpaired")
    report = {
        "metrics": [
            {"name": "bounce_attempts", "value": str(
                len(attempts)), "scope": "all devices",
             "coverage": "complete"},
            {"name": "requested_bounce_bytes", "value": str(
                sum(int(e["data"]["requested_bytes"])
                    for e in attempts)),
             "scope": "all devices", "coverage": "complete"},
            {"name": "successful_allocations",
             "value": str(len(ok_maps)), "scope": "all",
             "coverage": "complete"},
            {"name": "mapped_bytes_total", "value": str(
                sum(int(e["data"]["mapped_bytes"])
                    for e in ok_maps)), "scope": "all",
             "coverage": "complete"},
            {"name": "copy_original_to_bounce_bytes",
             "value": str(todev), "scope": "all",
             "coverage": "partial"},
            {"name": "copy_bounce_to_original_bytes",
             "value": str(tocpu), "scope": "all",
             "coverage": "partial"},
            {"name": "unpaired_lifecycle_events",
             "value": str(unpaired), "scope": "all",
             "coverage": "complete"},
            {"name": "sync_requests",
             "value": str(len(syncs)), "scope": "all",
             "coverage": "complete"},
            {"name": "completed_lifetime_count",
             "value": str(len(paired)), "scope": "all",
             "coverage": "complete"},
            {"name": "pool_used_bytes",
             "value": samples[-1]["data"]["used_bytes"],
             "scope": "all", "coverage": "complete"},
        ],
        "findings": [{"code": "UNPAIRED_LIFECYCLE"}],
    }
    report_path = os.path.join(tmp, "ft-f3b-report.json")
    with open(report_path, "w") as handle:
        handle.write(json.dumps(report, sort_keys=True))
    files["f3b-report.json"] = Path(report_path)
    ledger_row("f3b-report", exit=0)
    # Full-filesystem honesty: the error session plus
    # its kept prefix, integrity derived from the exact
    # bytes the way the writer accounts its committed
    # stream (pool baseline first, then the scenario-1
    # traffic cut mid-capture).
    f4_path = os.path.join(tmp, "ft-f4-oracle.log")
    with open(f4_path, "w") as handle:
        handle.write(oracle_script_log(ops=2))
    files["f4-oracle.log"] = Path(f4_path)
    f4_id = "cap-synth-f4"
    f4_events = [synth_event(f4_id, 0, 5000000,
                             "pool_sample",
                             {"used_bytes": "100"})]
    for pos, event in enumerate(
            scenario1_events(f4_id, 5001000)[:4]):
        event["seq"] = pos + 1
        f4_events.append(event)
    f4_events_path = os.path.join(tmp, "ft-f4-events.ndjson")
    write_events(f4_events_path, f4_events)
    files["f4-events.ndjson"] = Path(f4_events_path)
    with open(f4_events_path, "rb") as handle:
        f4_raw = handle.read()
    f4_lines = [json.loads(line) for line in
                f4_raw.decode("utf-8").splitlines()
                if line.strip()]
    f4_kinds = dict((kind, "0") for kind in
                    ("bounce_attempt", "map_result", "unmap",
                     "copy", "sync_request",
                     "transition_result", "pool_sample",
                     "gap", "marker", "counter_snapshot"))
    for line in f4_lines:
        kind = line["kind"]
        f4_kinds[kind] = str(int(f4_kinds[kind]) + 1)
    f4_session = synth_session(
        session_id=f4_id, start_ns=1000000,
        span_ns=10000000000, end_reason="error")
    f4_session["capture"]["integrity"] = {
        "algorithm": "sha256",
        "events_bytes": str(len(f4_raw)),
        "line_count": str(len(f4_lines)),
        "first_seq": "0",
        "last_seq": str(len(f4_lines) - 1),
        "events_sha256": hashlib.sha256(f4_raw).hexdigest(),
        "kinds": f4_kinds,
    }
    f4_session_path = os.path.join(tmp, "ft-f4-session.json")
    with open(f4_session_path, "w") as handle:
        handle.write(json.dumps(f4_session, sort_keys=True))
    files["f4-session.json"] = Path(f4_session_path)
    ledger_row("f4", exit=1, stderr="enospc", cap=True)
    ledger[-1]["events_kept"] = True
    ledger[-1]["ready"] = "ready session=f4"
    ledger[-1]["done"] = "record: end=error outcome=error " \
        "exit=1"
    # Paced floods: 1ch attempts plus exact 3ch multisets.
    window = window_for(600000000)
    session_id = "cap-synth-f5a"
    start = window[0] + 1000
    events = []
    for i in range(300):
        size = LC_SIZES[i % len(LC_SIZES)]
        events.append(synth_event(
            session_id, i, start + i * 1000,
            "bounce_attempt",
            {"requested_bytes": str(size)}))
    session = synth_session(
        session_id=session_id, start_ns=start - 5000000,
        span_ns=120000000000,
        detail_reason=zero_reason(False),
        correlation="not_applicable")
    put("f5a", {"exit": 0, "ready": "ready session=f5a"},
        session, events, oracle_script_log(ops=300))
    ledger_row("f5a", window)
    window = window_for(600000000)
    session_id = "cap-synth-f5b"
    start = window[0] + 1000
    events = flood_events(session_id, start)
    session = synth_session(
        session_id=session_id, start_ns=start - 5000000,
        span_ns=120000000000,
        detail_reason=zero_reason(True))
    put("f5b", {"exit": 0, "ready": "ready session=f5b"},
        session, events, oracle_script_log(ops=300))
    ledger_row("f5b", window)
    # Burst flood: 10 omitted records reconciled exactly.
    window = window_for(600000000)
    session_id = "cap-synth-f5c"
    start = window[0] + 1000
    drop = tuple([("map_result", i) for i in range(290, 294)]
                 + [("unmap", i) for i in range(290, 294)]
                 + [("copy", 0), ("copy", 1)])
    events = flood_events(session_id, start, drop=drop)
    buckets = dict(zero, duration_omitted=10)
    pairs = " ".join("%s=(%d)" % (name, buckets[name])
                     for name in core.LOSS_BUCKETS)
    reason = "detail loss 10 (%s)%s" % (pairs, suffix3)
    session = synth_session(
        session_id=session_id, start_ns=start - 5000000,
        span_ns=120000000000, detail_status="partial",
        loss_count="10", detail_reason=reason)
    put("f5c", {"exit": 0, "ready": "ready session=f5c"},
        session, events, oracle_script_log(ops=300))
    ledger_row("f5c", window)
    # Attach race: scenario-1 slice exact, nothing early.
    window = window_for(200000000)
    session_id = "cap-synth-f6"
    start = window[0] + 1000
    events = scenario1_events(session_id, start)
    session = synth_session(
        session_id=session_id, start_ns=start - 5000000,
        span_ns=60000000000,
        detail_reason=zero_reason(True))
    oracle = ("[0.0] mv-oracle: op=0 attempt requested=4096 "
              "forced=0\n"
              "[0.0] mv-oracle: op=0 outcome=success "
              "mapping=0 mapped=4096\n"
              "[0.0] mv-oracle: mapping=0 release "
              "lifetime_ns=10\n"
              "[0.0] mv-oracle: op=1 attempt requested=1024 "
              "forced=0\n"
              "[0.0] mv-oracle: op=1 outcome=success "
              "mapping=1 mapped=1024\n"
              "[0.0] mv-oracle: mapping=1 release "
              "lifetime_ns=11\n"
              "[0.0] mv-oracle: script complete ops=2\n")
    put("f6", {"exit": 0, "ready": "ready session=f6"},
        session, events, oracle)
    ledger_row("f6", window)
    ledger_path = os.path.join(tmp, "ft-faults.json")
    with open(ledger_path, "w") as handle:
        handle.write(json.dumps(ledger, sort_keys=True))
    files["faults.json"] = Path(ledger_path)
    return files


def self_test_faults(tmp):
    """Faults leg preserved on a synthetic seven-scenario boot."""
    ok = True
    files = synth_faults_files(tmp)
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-faults", bad == [],
               "; ".join(bad[:3])) and ok
    # f3a/f3b alone leave the leg open: dropping the burst
    # flood's reconcile fails the judgment.
    files = synth_faults_files(tmp)
    events = _events(str(files["f5c-events.ndjson"]))
    extra = dict(events[0])
    extra["seq"] = max(e["seq"] for e in events) + 1
    events.append(extra)
    write_events(str(files["f5c-events.ndjson"]), events)
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-faults-burst",
               bad != [], "burst drift passed") and ok
    # Unknown loss fails closed: the burst reconcile never
    # passes undeclared gaps.
    files = synth_faults_files(tmp)
    session = json.loads(
        files["f5c-session.json"].read_text())
    session["quality"]["detail"]["reason"] = \
        "detail loss unknown (cut; known: submit_fail=(10) " \
        "malformed=(0) dropped=(0) recursion_missed=(0) " \
        "size_omitted=(0) duration_omitted=(0) " \
        "signal_omitted=(0) rejected=(0) write_failed=(0))"
    files["f5c-session.json"].write_text(json.dumps(session))
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-faults-unknown",
               any("unreconciled" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    return ok


def _f4_calls_in_order(node):
    """Call nodes under node in execution order (post-order walk)."""
    found = []
    for child in ast.iter_child_nodes(node):
        found.extend(_f4_calls_in_order(child))
    if isinstance(node, ast.Call):
        found.append(node)
    return found


class _FakeRec:
    """Minimal Popen stand-in for readiness tests."""
    def __init__(self, stdout_fh, exits):
        self.stdout = stdout_fh
        self._exits = list(exits)
        self.returncode = None
        self.killed = False

    def poll(self):
        if self._exits:
            self.returncode = self._exits.pop(0)
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class _BoundedFile:
    """Fake bounded-filesystem file: N writes, then err."""
    def __init__(self, budget, err=None):
        import errno as errno_mod
        self.left = budget
        self.writes = 0
        self.errno = err if err is not None \
            else errno_mod.ENOSPC

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, chunk):
        if self.left <= 0:
            raise OSError(self.errno, "injected")
        self.left -= 1
        self.writes += 1
        return len(chunk)


class _ZeroFile:
    """Fake file whose writes report zero without error."""
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, chunk):
        return 0


def self_test_f4_staging(tmp):
    """f4 admits the reserve, then fills; await classified."""
    from unittest import mock
    import errno as errno_mod
    import io
    ok = True
    reserve = battery_guest.FINALIZE_RESERVE_BYTES
    headroom = battery_guest.F4_HEADROOM_BYTES
    size = battery_guest.f4_fs_bytes()
    # Admission on mocked filesystem sizes: the new
    # staging admits the reserve plus headroom, the
    # old 64k staging (and its ~8k free) cannot.
    ok = check("f4-admits",
               size == reserve + headroom
               and battery_guest.f4_admits_start(size)) \
        and ok
    ok = check("f4-rejects-starved",
               not battery_guest.f4_admits_start(65536)
               and not battery_guest.f4_admits_start(8192)) \
        and ok
    # Reserve boundary: the bare reserve with zero
    # headroom is rejected (prepare needs staging and
    # baseline bytes past the fallocate), the staged
    # size is admitted with margin.
    ok = check("f4-boundary",
               not battery_guest.f4_admits_start(reserve - 1)
               and not battery_guest.f4_admits_start(reserve)
               and battery_guest.f4_admits_start(size)) and ok
    # Headroom covers the modeled pre-fill need (a 4 KiB
    # baseline line plus 64 one-KiB slow-guest events,
    # two orders past any millisecond-scale
    # ready-to-fill window); the mount arg stays KiB-exact.
    ok = check("f4-headroom",
               headroom >= 4096 + 64 * 1024
               and size % 1024 == 0) and ok
    # Fill-after-start, pinned structurally: in
    # run_faults the f4 fill runs strictly after the f4
    # readiness wait, the mount precedes both, and the
    # starved pre-start staging is gone.
    try:
        tree = ast.parse(GUEST.read_text())
    except OSError as exc:
        return check("f4-order", False, str(exc)) and ok
    faults = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) \
                and node.name == "run_faults":
            faults = node
            break

    def kind(call):
        func = call.func
        if isinstance(func, ast.Name):
            if func.id == "sh" and call.args \
                    and isinstance(call.args[0], ast.List) \
                    and call.args[0].elts \
                    and isinstance(call.args[0].elts[0],
                                   ast.Constant) \
                    and call.args[0].elts[0].value == "mount":
                return "mount"
            if func.id == "await_record_ready":
                for arg in call.args:
                    if isinstance(arg, ast.Constant) \
                            and arg.value == "f4-record.stderr":
                        return "await-f4"
                return "await"
            if func.id == "fill_to_full":
                return "fill"
        elif isinstance(func, ast.Attribute) \
                and func.attr == "Popen":
            return "popen"
        return ""
    calls = _f4_calls_in_order(faults) \
        if faults is not None else []
    kinds = [kind(call) for call in calls]

    def pos(want):
        return [i for i, got in enumerate(kinds)
                if got == want]
    mounts, awaits, fills = \
        pos("mount"), pos("await-f4"), pos("fill")
    order = (faults is not None and len(mounts) == 1
             and len(awaits) == 1 and len(fills) == 1
             and mounts[0] < awaits[0] < fills[0])
    ok = check("f4-order", order,
               "%d mount %d await-f4 %d fill"
               % (len(mounts), len(awaits), len(fills))) \
        and ok
    denied = False
    if len(awaits) == 1:
        for word in calls[awaits[0]].keywords:
            if word.arg == "allow_refusal" \
                    and isinstance(word.value, ast.Constant):
                denied = word.value.value is False
    ok = check("f4-requires-ready", denied) and ok
    dump = ast.dump(faults) if faults is not None else ""
    ok = check("f4-no-starved-staging",
               "size=64k" not in dump
               and "57344" not in dump) and ok
    # Mocked growth: the filler stops quietly at ENOSPC
    # and fails loudly on anything else.
    seen = {}
    fake_file = []

    def fake_open(path, mode="r", buffering=-1, **kw):
        seen["mode"] = mode
        seen["buffering"] = buffering
        return fake_file[0]

    def fails_quietly(fn):
        """Run fn; return its FAIL text, else None."""
        with mock.patch.object(sys, "stderr",
                               io.StringIO()) as err:
            try:
                fn()
            except SystemExit:
                return err.getvalue()
        return None
    fake_file.append(_BoundedFile(3))
    with mock.patch("builtins.open", fake_open):
        battery_guest.fill_to_full("filler")
    ok = check("f4-fill-stops",
               fake_file[0].writes == 3
               and seen.get("buffering") == 0
               and seen.get("mode") == "ab") and ok
    fake_file[0] = _BoundedFile(0)
    with mock.patch("builtins.open", fake_open):
        battery_guest.fill_to_full("filler")
    ok = check("f4-fill-full-now",
               fake_file[0].writes == 0) and ok
    fake_file[0] = _BoundedFile(3, errno_mod.EIO)
    with mock.patch("builtins.open", fake_open):
        text = fails_quietly(
            lambda: battery_guest.fill_to_full("filler"))
    ok = check("f4-fill-other-errno",
               text is not None
               and "filler failed" in text,
               (text or "")[:80]) and ok
    fake_file[0] = _ZeroFile()
    with mock.patch("builtins.open", fake_open):
        text = fails_quietly(
            lambda: battery_guest.fill_to_full("filler"))
    ok = check("f4-fill-zero",
               text is not None
               and "zero bytes" in text,
               (text or "")[:80]) and ok
    # ENOSPC on open means already full (quiet); any
    # other open errno fails loudly.
    def raise_open(path, mode="r", buffering=-1, **kw):
        raise OSError(open_errno[0], "injected")
    open_errno = [errno_mod.ENOSPC]
    with mock.patch("builtins.open", raise_open):
        text = fails_quietly(
            lambda: battery_guest.fill_to_full("filler"))
    ok = check("f4-fill-open-full", text is None) and ok
    open_errno[0] = errno_mod.EACCES
    with mock.patch("builtins.open", raise_open):
        text = fails_quietly(
            lambda: battery_guest.fill_to_full("filler"))
    ok = check("f4-fill-open-other",
               text is not None
               and "filler failed" in text,
               (text or "")[:80]) and ok

    # Readiness branches: success, expected refusal,
    # and every unexpected death shape.
    def pipe_with(text):
        """Pipe read end serving text, write end closed (EOF)."""
        rd, wr = os.pipe()
        if text:
            os.write(wr, text.encode())
        os.close(wr)
        return os.fdopen(rd, "r", buffering=1)
    work = os.path.join(tmp, "f4-await")
    os.makedirs(work)
    errname = "t-record.stderr"
    with open(os.path.join(work, errname), "wb") as handle:
        handle.write(b"tail-bytes")
    stdout = pipe_with("noise\nready session=t start_ns=1\n")
    try:
        ready, tail = battery_guest.await_record_ready(
            _FakeRec(stdout, []), work, errname)
    finally:
        stdout.close()
    ok = check("await-ready",
               ready == "ready session=t start_ns=1"
               and tail() == "tail-bytes") and ok
    stdout = pipe_with("")
    try:
        state = battery_guest.await_record_ready(
            _FakeRec(stdout, [3]), work, errname,
            allow_refusal=True)
    finally:
        stdout.close()
    ok = check("await-refused-allowed",
               state[0] is None
               and state[1]() == "tail-bytes") and ok
    for tag, exits, allow, want in (
            ("denied", [3], False,
             "refused pre-readiness"),
            ("died", [1], False,
             "died pre-readiness (exit 1)"),
            ("signal", [-15], False,
             "died pre-readiness (signal 15)")):
        stdout = pipe_with("")
        try:
            text = fails_quietly(
                lambda: battery_guest.await_record_ready(
                    _FakeRec(stdout, exits), work, errname,
                    allow_refusal=allow))
        finally:
            stdout.close()
        ok = check("await-%s" % tag,
                   text is not None and want in text,
                   (text or "")[:80]) and ok
    # Timeout without waiting: the clock jumps past the
    # deadline while the process stays alive.
    stdout = pipe_with("")
    rec = _FakeRec(stdout, [])
    try:
        with mock.patch("time.monotonic",
                        side_effect=[100.0, 161.0]):
            text = fails_quietly(
                lambda: battery_guest.await_record_ready(
                    rec, work, errname))
    finally:
        stdout.close()
    ok = check("await-timeout",
               text is not None
               and "never reached readiness" in text
               and rec.killed,
               (text or "")[:80]) and ok
    return ok


# -- Unarmed self-test: f4 error-session judge ---------------

def self_test_f4_judge(tmp):
    """f4 admits only the honest error session."""
    ok = True
    files = synth_faults_files(tmp)
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-honest", bad == [],
               "; ".join(bad[:3])) and ok

    def rewrite(name, mut):
        with open(files[name]) as handle:
            doc = handle.read()
        if name.endswith(".json"):
            loaded = json.loads(doc)
            mut(loaded)
            files[name].write_text(json.dumps(loaded))
        else:
            files[name].write_text(mut(doc))

    def f4_row(loaded):
        for row in loaded:
            if row["scenario"] == "f4":
                return row
        raise AssertionError("synth lacks f4")

    # The pre-reserve shape no longer admits: exit 1
    # without the error session fails.
    files = synth_faults_files(tmp)
    rewrite("faults.json",
            lambda loaded: f4_row(loaded).update(cap=False))
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-stale",
               any("'cap': False" in reason for reason in
                   bad),
               "; ".join(bad[:2])) and ok
    # A finalized outcome over an exit-1 ENOSPC run is
    # dishonest, whatever the session claims.
    files = synth_faults_files(tmp)
    rewrite("faults.json", lambda loaded: f4_row(loaded)
            .update(done="record: end=error "
                         "outcome=finalized exit=1"))
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-outcome",
               any("outcome=finalized" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # A clean end reason over an exit-1 run is
    # dishonest, whatever the done line claims.
    files = synth_faults_files(tmp)
    rewrite("f4-session.json",
            lambda doc: doc["capture"].update(
                end_reason="duration"))
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-end-reason",
               any("end_reason 'duration'" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # Dropped events break the session's committed
    # accounting: bytes, count, and digest all move.
    files = synth_faults_files(tmp)
    rewrite("f4-events.ndjson",
            lambda text: "".join(
                text.splitlines(keepends=True)[:-1]))
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-events",
               any("events digest mismatch" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # A renumbered middle event breaks the prefix even
    # when the accounting is recomputed honestly over
    # the altered bytes: bytes, count, and digest all
    # agree, only the 0-based prefix fails.
    files = synth_faults_files(tmp)
    lines = files["f4-events.ndjson"].read_text().splitlines()
    renumbered = json.loads(lines[2])
    renumbered["seq"] = 99
    lines[2] = json.dumps(renumbered, sort_keys=True)
    files["f4-events.ndjson"].write_text(
        "\n".join(lines) + "\n")

    def reaccount(doc):
        blob = files["f4-events.ndjson"].read_bytes()
        kept = [json.loads(line) for line in
                blob.decode("utf-8").splitlines()
                if line.strip()]
        claim = doc["capture"]["integrity"]
        claim["events_bytes"] = str(len(blob))
        claim["line_count"] = str(len(kept))
        claim["first_seq"] = "0"
        claim["last_seq"] = str(len(kept) - 1)
        claim["events_sha256"] = \
            hashlib.sha256(blob).hexdigest()
    rewrite("f4-session.json", reaccount)
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-seq",
               any("not a 0-based prefix" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # The error session must carry the admitted profile
    # decision, like every other leg.
    files = synth_faults_files(tmp)

    def bogus_decision(doc):
        doc["environment"]["evidence"][0][
            "interpretation"] = "bogus"
    rewrite("f4-session.json", bogus_decision)
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-decision",
               any("profile decision" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # An error session with zero events fails: f4 always
    # keeps at least its pre-readiness baseline prefix.
    files = synth_faults_files(tmp)
    rewrite("f4-events.ndjson", lambda text: "")
    empty_sha = hashlib.sha256(b"").hexdigest()

    def zero_integrity(doc):
        doc["capture"]["integrity"] = {
            "algorithm": "sha256", "events_bytes": "0",
            "line_count": "0", "first_seq": None,
            "last_seq": None, "events_sha256": empty_sha,
            "kinds": {},
        }
    rewrite("f4-session.json", zero_integrity)
    bad, _ = judge_case(files, "faults", synth_manifest())
    ok = check("judge-f4-empty",
               any("no events kept" in reason
                   for reason in bad),
               "; ".join(bad[:2])) and ok
    # The drained verdict is the last non-empty stdout
    # line past the consumed ready line, or empty.
    import io
    for tag, rest, want in (
            ("done",
             "record: end=error outcome=error exit=1\n",
             "record: end=error outcome=error exit=1"),
            ("padded",
             "chatter\n\n  \nrecord: end=error "
             "outcome=error exit=1\n\n",
             "record: end=error outcome=error exit=1"),
            ("silent", "", "")):
        stream = io.StringIO(
            "ready session=f4 start_ns=1\n" + rest)
        stream.readline()
        got = battery_guest.drain_done_line(
            _FakeRec(stream, []))
        ok = check("judge-f4-drain-%s" % tag,
                   got == want, "%r" % got) and ok
    # run_faults drains the f4 outcome line exactly once.
    try:
        tree = ast.parse(GUEST.read_text())
    except OSError as exc:
        return check("judge-f4-done-wired", False,
                     str(exc)) and ok
    faults = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) \
                and node.name == "run_faults":
            faults = node
            break
    drains = [call for call in
              _f4_calls_in_order(faults)
              if isinstance(call.func, ast.Name)
              and call.func.id == "drain_done_line"] \
        if faults is not None else []
    ok = check("judge-f4-done-wired", len(drains) == 1,
               "%d drains" % len(drains)) and ok
    return ok


# -- Unarmed self-test: manifest + selection ------------------

def self_test_manifest(tmp):
    """Input manifest round-trip plus tamper refusals."""
    try:
        binary = core.resolve_release_binary(str(REPO))
        core.resolve_bpf_out_dir(os.path.dirname(binary))
    except ValueError:
        print("ok manifest SKIP (no release build in tree)")
        return True
    ok = True
    # Synthetic build record: the clean-tree gate owns its
    # hermetic proof in the stress suite.
    saved, score.launch_build = score.launch_build, \
        lambda repo: {"source_commit": "a" * 40,
                      "tree_clean": True}
    try:
        inputs = core.materialize(
            str(REPO), os.path.join(tmp, "inputs"))
    except (ValueError, OSError) as exc:
        return check("manifest-materialize", False,
                     str(exc)[:200])
    finally:
        score.launch_build = saved
    ok = check("manifest-materialize",
               inputs["binary"]["sha256"]
               == sha_file(inputs["binary"]["path"])
               and inputs["lc"]["sha256"]
               == sha_file(inputs["lc"]["path"])) and ok
    prof_dir = os.path.dirname(inputs["profile"]["path"])
    try:
        listed = open(os.path.join(
            prof_dir, "manifest.txt")).read().split()
        ok = check("manifest-profiles-dir",
                   listed == ["battery-profile.json"]
                   and sha_file(
                       inputs["profile"]["path"])
                   == core.PROFILE_SHA256) and ok
    except OSError as exc:
        ok = check("manifest-profiles-dir", False,
                   str(exc)) and ok
    try:
        built = score.build_consumer()
    except ValueError as exc:
        return check("manifest-consumer", False,
                     str(exc)[:200])
    commit = core.git_head(str(REPO))
    cases = [c for c in core.CASES if c != "saturation"]
    try:
        staged = write_guest_inputs_docs(
            tmp, cases, os.path.join(tmp, "inputs.json"),
            built, inputs, None, "")
    except (ValueError, OSError) as exc:
        return check("manifest-inputs-stage", False,
                     str(exc)[:200])
    manifest = core.write_input_manifest(
        os.path.join(tmp, "inputs.json"), inputs,
        {"sha256": built["sha256"], "build": built["build"]},
        cases, ["test_battery", "--case", "matrix"], commit,
        guest_inputs=staged)
    ok = check("manifest-verify",
               core.verify_input_manifest(
                   manifest, built["path"]) == [],
               "; ".join(core.verify_input_manifest(
                   manifest, built["path"])[:2])) and ok
    ok = check("manifest-guest-inputs",
               sorted(manifest["guest_inputs"])
               == sorted(cases)
               and manifest["guest_inputs"][
                   "matrix"]["file"]
               == core.GUEST_INPUTS_FILE) and ok
    ok = check("manifest-cases",
               manifest["cases"] == cases
               and manifest["schema"] == core.SCHEMA
               and manifest["runner_commit"] == commit) \
        and ok
    ok = check("manifest-oracle",
               manifest["oracle"]["ko_sha256"]
               == guest_oracle.KO_SHA256
               and manifest["oracle"]["guest_release"]
               == core.EXPECT_RELEASE) and ok
    # Every tamper refuses with its own reason.
    tampers = []

    def tampered(path, value):
        import copy
        other = copy.deepcopy(manifest)
        node = other
        for key in path[:-1]:
            node = node[key]
        node[path[-1]] = value
        return other
    tampers.append(("schema",
                    tampered(["schema"], "bogus/0")))
    tampers.append(("cases",
                    tampered(["cases"], ["matrix",
                                         "bogus"])))
    tampers.append(("consumer",
                    tampered(["consumer", "binary_sha256"],
                             "0" * 64)))
    tampers.append(("binary",
                    tampered(["binary", "sha256"], "0" * 64)))
    tampers.append(("lc-bytes",
                    tampered(["objects", "lc", "sha256"],
                             "0" * 64)))
    tampers.append(("profile",
                    tampered(["profile", "sha256"], "0" * 64)))
    tampers.append(("oracle",
                    tampered(["oracle", "ko_sha256"],
                             "0" * 64)))
    tampers.append(("guest",
                    tampered(["guest", "vmlinuz_sha256"],
                             "0" * 64)))
    tampers.append(("build",
                    tampered(["build", "source_commit"],
                             "not-a-commit")))
    tampers.append(("guest-inputs",
                    tampered(["guest_inputs", "matrix",
                              "sha256"], "0" * 64)))
    for name, other in tampers:
        reasons = core.verify_input_manifest(
            other, built["path"])
        ok = check("manifest-tamper-%s" % name,
                   reasons != [],
                   "tamper passed") and ok
    # Saturation without bound test objects refuses.
    sat = tampered(["cases"],
                   ["matrix", "saturation"])
    reasons = core.verify_input_manifest(sat, built["path"])
    ok = check("manifest-saturation-unbound",
               any("test objects" in reason
                   for reason in reasons),
               "; ".join(reasons[:2])) and ok
    # Malformed shapes refuse instead of crashing.
    nulls = tampered(["objects"], None)
    reasons = core.verify_input_manifest(nulls, built["path"])
    ok = check("manifest-null-objects",
               any("not a mapping" in reason
                   for reason in reasons),
               "; ".join(reasons[:2])) and ok
    # Bound test objects round-trip with the real small-ring
    # bytes: the staged pair, the guest-inputs doc, and the
    # manifest all bind the pinned test digests.
    try:
        real_pair = core.materialize_test_objects(
            str(REPO), os.path.join(tmp, "dev-test-objects"))
    except (ValueError, OSError) as exc:
        return check("manifest-saturation-stage", False,
                     str(exc)[:200])
    sat_pair = {"bound": True,
                "lc": real_pair["lc"],
                "cp": real_pair["cp"]}
    try:
        sat_staged = write_guest_inputs_docs(
            tmp, ["saturation"],
            os.path.join(tmp, "inputs-bound.json"), built,
            inputs, sat_pair, "")
    except (ValueError, OSError) as exc:
        return check("manifest-saturation-stage", False,
                     str(exc)[:200])
    bound = core.write_input_manifest(
        os.path.join(tmp, "inputs-bound.json"), inputs,
        {"sha256": built["sha256"], "build": built["build"]},
        ["saturation"], ["test_battery", "--case",
                         "saturation"], commit,
        test_objects={
            "lc": {"path": real_pair["lc"]["path"]},
            "cp": {"path": real_pair["cp"]["path"]}},
        guest_inputs=sat_staged)
    reasons = core.verify_input_manifest(bound, built["path"])
    ok = check("manifest-saturation-bound",
               reasons == [], "; ".join(reasons[:2])) and ok
    ok = check("manifest-bound-stamps",
               bound["test_objects"]["bound"] is True
               and bound["test_objects"]["lc"]["sha256"]
               == core.TEST_LC_SHA256
               and bound["test_objects"]["cp"]["sha256"]
               == core.TEST_CP_SHA256) and ok
    # A wrong consumer binary refuses against the manifest.
    other = os.path.join(tmp, "other-consumer")
    with open(other, "wb") as handle:
        handle.write(b"not the consumer")
    reasons = core.verify_input_manifest(manifest, other)
    ok = check("manifest-consumer-drift",
               any("consumer digest" in reason
                   for reason in reasons),
               "; ".join(reasons[:2])) and ok
    return ok


def parse_cases(values):
    """Parse --case values into an ordered unique case list.

    Refuses unknown names and repeats: a repeated case
    would boot twice for one receipt row.
    """
    cases = []
    for value in values:
        for name in value.split(","):
            name = name.strip()
            if not name:
                continue
            if name not in core.CASES:
                raise ValueError(
                    "bad --case %r: want one of %s"
                    % (name, ", ".join(core.CASES)))
            if name in cases:
                raise ValueError("duplicate --case %s"
                                 % name)
            cases.append(name)
    if not cases:
        raise ValueError("no --case selected")
    return cases


def self_test_selection():
    """Case selection: valid sets pass, bad input refuses."""
    ok = True
    try:
        cases = parse_cases(["matrix,copy",
                             "canonical-c"])
        ok = check("select-split",
                   cases == ["matrix", "copy",
                             "canonical-c"],
                   "%r" % (cases,)) and ok
    except ValueError as exc:
        ok = check("select-split", False, str(exc)) and ok
    for name, values in (("unknown", ["bogus"]),
                         ("dup", ["matrix,matrix"]),
                         ("empty", [""]),
                         ("none", [])):
        try:
            parse_cases(values)
            ok = check("select-%s" % name, False,
                       "accepted") and ok
        except ValueError:
            ok = check("select-%s" % name, True) and ok
    return ok


def build_guest_inputs(case, manifest_path, built, inputs,
                       test_objects, expect_release):
    """Staged inputs doc bytes for one case (host-tested).

    Carries every path and digest the guest flow verifies;
    the host writes these exact bytes to the shared export
    dir and binds their digest in the run manifest, while
    the guest command line carries only the pointer
    filename. Refuses the saturation case until its test
    objects bind. test_objects is the manifest test-object
    entry (or None when unbound).
    """
    if case not in core.CASES:
        raise ValueError("bad case %r" % (case,))
    if case == "saturation":
        if not test_objects or not test_objects.get("bound"):
            raise ValueError(
                "saturation needs bound 4 KiB test objects")
        test_lc = {"path": test_objects["lc"]["path"],
                   "sha256": test_objects["lc"]["sha256"]}
        test_cp = {"path": test_objects["cp"]["path"],
                   "sha256": test_objects["cp"]["sha256"]}
    else:
        test_lc = {"path": "", "sha256": ""}
        test_cp = {"path": "", "sha256": ""}
    doc = {
        "schema": core.GUEST_INPUTS_SCHEMA,
        "case": case,
        "expect_release": expect_release,
        "manifest": str(manifest_path),
        "consumer": {"path": built["path"],
                     "sha256": built["sha256"]},
        "ko": {"path": guest_oracle.FIXTURE_KO,
               "sha256": guest_oracle.KO_SHA256},
        "lc": {"path": inputs["lc"]["path"],
               "sha256": inputs["lc"]["sha256"]},
        "cp": {"path": inputs["cp"]["path"],
               "sha256": inputs["cp"]["sha256"]},
        "attempt": {"path": inputs["attempt"]["path"],
                    "sha256": inputs["attempt"]["sha256"]},
        "binary": {"path": inputs["binary"]["path"],
                   "sha256": inputs["binary"]["sha256"]},
        "profile": {"path": inputs["profile"]["path"],
                    "sha256": inputs["profile"]["sha256"]},
        "profiles_dir": os.path.dirname(
            inputs["profile"]["path"]),
        "test_lc": test_lc,
        "test_cp": test_cp,
    }
    return (json.dumps(doc, indent=2, sort_keys=True)
            + "\n").encode("utf-8")


def write_guest_inputs_docs(work, cases, manifest_path, built,
                            inputs, test_objects,
                            expect_release):
    """Stage one inputs doc per case; return {case: path}."""
    staged = {}
    for case in cases:
        blob = build_guest_inputs(
            case, manifest_path, built, inputs,
            test_objects, expect_release)
        doc_path = os.path.join(work, "guest-inputs-%s.json"
                                % case)
        with open(doc_path, "wb") as handle:
            handle.write(blob)
        staged[case] = doc_path
    return staged


def build_guest_argv(case):
    """Guest command line for one case (host-tested wiring).

    Carries only the staged inputs filename: the full
    inputs doc travels through the shared export dir, so
    the joined payload stays far under GUEST_EXEC_BUDGET
    however long the host paths grow.
    """
    if case not in core.CASES:
        raise ValueError("bad case %r" % (case,))
    return [sys.executable, str(GUEST), "/tmp/vmgate-work",
            "/tmp/export",
            "--inputs", core.GUEST_INPUTS_FILE]


def self_test_guest_argv(tmp):
    """Guest argv carries only the staged inputs pointer."""
    ok = True
    try:
        argv = build_guest_argv("matrix")
        joined = " ".join(argv)
        ok = check("argv-pointer",
                   argv[-2:] == ["--inputs",
                                core.GUEST_INPUTS_FILE]
                   and "--bridge" not in joined
                   and not re.search(r"[0-9a-f]{64}",
                                     joined),
                   joined[-160:]) and ok
    except ValueError as exc:
        ok = check("argv-pointer", False, str(exc)) and ok
    try:
        argv = build_guest_argv("saturation")
        ok = check("argv-saturation-shape",
                   argv[-2:] == ["--inputs",
                                core.GUEST_INPUTS_FILE],
                   " ".join(argv)[-160:]) and ok
    except ValueError as exc:
        ok = check("argv-saturation-shape", False,
                   str(exc)) and ok
    try:
        build_guest_argv("bogus")
        ok = check("argv-bogus", False, "accepted") and ok
    except ValueError:
        ok = check("argv-bogus", True) and ok
    return ok


def synth_inputs():
    """Self-consistent inputs dict for offline doc tests."""
    return {
        "lc": {"path": "/w/lc.o", "sha256": core.FIXTURE_LC_SHA256},
        "cp": {"path": "/w/cp.o", "sha256": core.FIXTURE_CP_SHA256},
        "attempt": {"path": "/w/at.o",
                    "sha256": core.FIXTURE_ATTEMPT_SHA256},
        "binary": {"path": "/w/memveil", "sha256": "b" * 64},
        "profile": {"path": "/w/prof.json",
                    "sha256": core.PROFILE_SHA256},
    }


def self_test_cmdline_budget(tmp):
    """Cmdline projection refuses over budget, frees real argvs."""
    ok = True
    ok = check("budget-arithmetic",
               project_cmdline_total(GUEST_EXEC_BUDGET)
               == COMMAND_LINE_SIZE
               and project_cmdline_total(
                   GUEST_EXEC_BUDGET + 1)
               == COMMAND_LINE_SIZE + 4) and ok
    for length, want in ((0, False),
                         (GUEST_EXEC_BUDGET - 1, False),
                         (GUEST_EXEC_BUDGET, False),
                         (GUEST_EXEC_BUDGET + 1, True),
                         (1939, True)):
        try:
            over = cmdline_over_budget(length)
            ok = check("budget-%d" % length, over == want,
                       "over=%s want=%s" % (over, want)) \
                and ok
        except ValueError as exc:
            ok = check("budget-%d" % length, False,
                       str(exc)) and ok
    worst = 0
    worst_case = ""
    all_ok = True
    for case in core.CASES:
        argv = build_guest_argv(case)
        total = project_cmdline_total(
            len(shlex.join(argv)))
        if total > worst:
            worst = total
            worst_case = case
        if total > COMMAND_LINE_SIZE - CMDLINE_HEADROOM:
            all_ok = False
    ok = check("budget-real-argvs", all_ok,
               "worst %s projects %d (ceiling %d, "
               "headroom floor %d)"
               % (worst_case, worst, COMMAND_LINE_SIZE,
                  COMMAND_LINE_SIZE - CMDLINE_HEADROOM)) \
        and ok
    return ok


def self_test_guest_inputs(tmp):
    """Inputs docs stage, parse, bind, and refuse tampering."""
    ok = True
    built = {"path": "/w/stress-consume",
             "sha256": "c" * 64}
    inputs = synth_inputs()
    try:
        staged = write_guest_inputs_docs(
            tmp, ["matrix", "record3"], "/w/inputs.json",
            built, inputs, None, "")
    except (ValueError, OSError) as exc:
        return check("inputs-stage", False, str(exc)[:160])
    ok = check("inputs-stage",
               sorted(staged) == ["matrix", "record3"],
               "%r" % (sorted(staged),)) and ok
    try:
        blob = open(staged["matrix"], "rb").read()
        doc = json.loads(blob.decode("utf-8"))
        ok = check("inputs-doc",
                   doc["schema"]
                   == core.GUEST_INPUTS_SCHEMA
                   and doc["case"] == "matrix"
                   and doc["lc"]["sha256"]
                   == core.FIXTURE_LC_SHA256
                   and doc["ko"]["sha256"]
                   == guest_oracle.KO_SHA256
                   and doc["test_lc"] == {"path": "",
                                          "sha256": ""},
                   blob[:120].decode("utf-8",
                                     "replace")) and ok
    except (OSError, ValueError) as exc:
        ok = check("inputs-doc", False, str(exc)[:160]) \
            and ok
    try:
        build_guest_inputs("saturation", "/w/inputs.json",
                           built, inputs, None, "")
        ok = check("inputs-saturation-unbound", False,
                   "accepted") and ok
    except ValueError as exc:
        ok = check("inputs-saturation-unbound",
                   "test objects" in str(exc),
                   str(exc)[:160]) and ok
    bound = {"bound": True,
             "lc": {"path": "/w/tlc.o", "sha256": "d" * 64},
             "cp": {"path": "/w/tcp.o", "sha256": "e" * 64}}
    try:
        blob = build_guest_inputs(
            "saturation", "/w/inputs.json", built, inputs,
            bound, "")
        doc = json.loads(blob.decode("utf-8"))
        ok = check("inputs-saturation-bound",
                   doc["test_lc"]["path"] == "/w/tlc.o"
                   and doc["test_cp"]["sha256"]
                   == "e" * 64,
                   blob[:120].decode("utf-8",
                                     "replace")) and ok
    except ValueError as exc:
        ok = check("inputs-saturation-bound", False,
                   str(exc)[:160]) and ok
    export = os.path.join(tmp, "export")
    os.makedirs(export, exist_ok=True)
    staged_copy = os.path.join(export, core.GUEST_INPUTS_FILE)
    shutil.copyfile(staged["matrix"], staged_copy)
    manifest_path = os.path.join(tmp, "manifest.json")
    with open(staged_copy, "r+b") as handle:
        raw = handle.read().replace(b"/w/inputs.json",
                                    manifest_path.encode())
        handle.seek(0)
        handle.write(raw)
        handle.truncate()
    with open(manifest_path, "w") as handle:
        handle.write(json.dumps({
            "guest_inputs": {
                "matrix": {
                    "file": core.GUEST_INPUTS_FILE,
                    "sha256": sha_file(staged_copy),
                },
            },
        }))
    try:
        fields, observed = battery_guest.parse_guest_inputs(
            export, core.GUEST_INPUTS_FILE)
        ok = check("inputs-parse",
                   fields["case"] == "matrix"
                   and fields["lc_sha"] == core.FIXTURE_LC_SHA256
                   and fields["manifest"] == manifest_path
                   and observed == sha_file(staged_copy),
                   observed[:16]) and ok
    except ValueError as exc:
        ok = check("inputs-parse", False,
                   str(exc)[:160]) and ok
    with open(staged_copy, "ab") as handle:
        handle.write(b" ")
    try:
        battery_guest.parse_guest_inputs(
            export, core.GUEST_INPUTS_FILE)
        ok = check("inputs-tamper", False, "accepted") \
            and ok
    except ValueError as exc:
        ok = check("inputs-tamper",
                   "differ from the manifest binding"
                   in str(exc),
                   str(exc)[:160]) and ok
    for label, name in (("absolute", "/etc/hostname"),
                        ("escape", "../inputs.json"),
                        ("empty", "")):
        try:
            battery_guest.parse_guest_inputs(export, name)
            ok = check("inputs-pointer-%s" % label, False,
                       "accepted") and ok
        except ValueError as exc:
            ok = check("inputs-pointer-%s" % label,
                       "bare filename" in str(exc),
                       str(exc)[:160]) and ok
    return ok


def self_test_identity():
    """Identity re-checks pass clean and catch every drift."""
    ok = True
    manifest = synth_manifest()
    ident = synth_identity()
    ok = check("identity-consumer",
               judge_identity(ident, manifest, "matrix")
               == []) and ok
    ident = synth_identity(record=True)
    files = {"profile.json": REPO / core.PROFILE_REL}
    ok = check("identity-record",
               judge_record_identity(ident, manifest, files)
               == []) and ok
    drifts = [
        ("release", {"release": "bogus"}, "matrix"),
        ("btf", {"btf_sha256": "0" * 64}, "matrix"),
        ("ko", {"digests": {"ko": "0" * 64}}, "matrix"),
        ("lc", {"digests": {"lc": "0" * 64}}, "matrix"),
    ]
    for name, patch, case in drifts:
        ident = synth_identity()
        for key, value in patch.items():
            if key == "digests":
                ident["digests"].update(value)
            else:
                ident[key] = value
        bad = judge_identity(ident, manifest, case)
        ok = check("identity-drift-%s" % name, bad != [],
                   "drift passed") and ok
    ident = synth_identity(record=True)
    ident["digests"]["profile"] = "0" * 64
    bad = judge_record_identity(ident, manifest, files)
    ok = check("identity-drift-profile", bad != [],
               "drift passed") and ok
    return ok


def self_test_inputs_binding(tmp):
    """Guest-observed inputs digest must match the binding."""
    ok = True
    export = os.path.join(tmp, "bound-export")
    os.makedirs(export, exist_ok=True)
    staged = os.path.join(export, core.GUEST_INPUTS_FILE)
    with open(staged, "wb") as handle:
        handle.write(b'{"case": "matrix"}\n')
    digest = sha_file(staged)
    manifest = {"guest_inputs": {
        "matrix": {"file": core.GUEST_INPUTS_FILE,
                   "sha256": digest}}}
    verify_path = os.path.join(tmp, "input-verify.json")

    def files_for(doc):
        with open(verify_path, "w") as handle:
            handle.write(json.dumps(doc))
        return {"input-verify.json": Path(verify_path)}

    good = {"case": "matrix",
            "guest_inputs_file": core.GUEST_INPUTS_FILE,
            "guest_inputs_sha256": digest}
    ok = check("binding-clean",
               check_guest_inputs_binding(
                   files_for(good), "matrix", manifest,
                   export) == []) and ok
    drifted = dict(good, guest_inputs_sha256="0" * 64)
    ok = check("binding-drift",
               check_guest_inputs_binding(
                   files_for(drifted), "matrix", manifest,
                   export) != [],
               "drift passed") and ok
    renamed = dict(good, case="copy")
    ok = check("binding-case",
               check_guest_inputs_binding(
                   files_for(renamed), "matrix", manifest,
                   export) != [],
               "case swap passed") and ok
    with open(staged, "ab") as handle:
        handle.write(b" ")
    ok = check("binding-staged",
               check_guest_inputs_binding(
                   files_for(good), "matrix", manifest,
                   export) != [],
               "staged tamper passed") and ok
    os.unlink(verify_path)
    ok = check("binding-missing",
               check_guest_inputs_binding(
                   {}, "matrix", manifest, export) != [],
               "missing verify passed") and ok
    return ok


def self_test_receipt_drift(tmp, binary=None):
    """Receipt-time manifest must still equal the judged snapshot."""
    from types import SimpleNamespace
    import contextlib
    import io
    import vm_process
    ok = True
    manifest = {
        "runner_commit": "self-test",
        "consumer": {"binary_sha256": "self-test"},
        "oracle": {"ko_sha256": guest_oracle.KO_SHA256},
        "guest_inputs": {
            "skipsync": {"file": core.GUEST_INPUTS_FILE,
                         "sha256": "a" * 64},
            "saturation": {"file": core.GUEST_INPUTS_FILE,
                           "sha256": "b" * 64},
        },
    }
    manifest_path = os.path.join(tmp, "drift-inputs.json")

    def rewrite(doc):
        with open(manifest_path, "w") as handle:
            handle.write(json.dumps(doc, indent=2,
                                    sort_keys=True) + "\n")

    rewrite(manifest)
    ok = check("receipt-drift-clean",
               check_manifest_receipt_drift(
                   manifest_path, manifest, "skipsync")
               == []) and ok
    # A post-judgment mutation of the selected case's
    # digest refuses and names the drifted fields.
    mutated = json.loads(json.dumps(manifest))
    mutated["guest_inputs"]["skipsync"]["sha256"] = "0" * 64
    rewrite(mutated)
    bad = check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync")
    ok = check("receipt-drift-digest",
               len(bad) == 1 and "drifted" in bad[0]
               and "guest_inputs" in bad[0],
               "; ".join(bad)) and ok
    # Drift confined to the other case's entry still
    # refuses: the receipt retains the whole manifest,
    # so the compare covers the whole snapshot.
    mutated = json.loads(json.dumps(manifest))
    mutated["guest_inputs"]["saturation"]["sha256"] = \
        "0" * 64
    rewrite(mutated)
    bad = check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync")
    ok = check("receipt-drift-other-case",
               len(bad) == 1 and "drifted" in bad[0],
               "; ".join(bad)) and ok
    # A non-digest field mutation refuses the same way.
    mutated = json.loads(json.dumps(manifest))
    mutated["runner_commit"] = "drifted-commit"
    rewrite(mutated)
    bad = check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync")
    ok = check("receipt-drift-field",
               len(bad) == 1 and "drifted" in bad[0]
               and "runner_commit" in bad[0],
               "; ".join(bad)) and ok
    bad = check_manifest_receipt_drift(
        os.path.join(tmp, "drift-missing.json"),
        manifest, "skipsync")
    ok = check("receipt-drift-unreadable",
               len(bad) == 1 and "unreadable" in bad[0],
               "; ".join(bad)) and ok
    with open(manifest_path, "w") as handle:
        handle.write("[1, 2]\n")
    bad = check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync")
    ok = check("receipt-drift-shape",
               len(bad) == 1 and "not a mapping" in bad[0],
               "; ".join(bad)) and ok
    # A repeated top-level member refuses even when the
    # last value matches: the retained bytes would keep
    # both values under one name.
    drifted_inputs = json.loads(json.dumps(
        manifest["guest_inputs"]))
    drifted_inputs["skipsync"]["sha256"] = "0" * 64
    with open(manifest_path, "w") as handle:
        handle.write(
            '{"guest_inputs": %s, "consumer": %s, '
            '"oracle": %s, "runner_commit": %s, '
            '"guest_inputs": %s}\n'
            % (json.dumps(drifted_inputs, sort_keys=True),
               json.dumps(manifest["consumer"]),
               json.dumps(manifest["oracle"]),
               json.dumps(manifest["runner_commit"]),
               json.dumps(manifest["guest_inputs"],
                          sort_keys=True)))
    bad = check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync")
    ok = check("receipt-drift-duplicate",
               len(bad) == 1 and "duplicate" in bad[0]
               and "guest_inputs" in bad[0],
               "; ".join(bad)) and ok
    # A repeated nested member refuses the same way.
    entry_dup = ('{"file": %s, "sha256": %s, '
                 '"sha256": %s}'
                 % (json.dumps(core.GUEST_INPUTS_FILE),
                    json.dumps("0" * 64),
                    json.dumps("a" * 64)))
    with open(manifest_path, "w") as handle:
        handle.write(
            '{"consumer": {"binary_sha256": "self-test"}, '
            '"guest_inputs": {"saturation": '
            '{"file": %s, "sha256": %s}, "skipsync": %s}, '
            '"oracle": {"ko_sha256": %s}, '
            '"runner_commit": "self-test"}\n'
            % (json.dumps(core.GUEST_INPUTS_FILE),
               json.dumps("b" * 64), entry_dup,
               json.dumps(guest_oracle.KO_SHA256)))
    bad = check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync")
    ok = check("receipt-drift-nested-duplicate",
               len(bad) == 1 and "duplicate" in bad[0]
               and "sha256" in bad[0],
               "; ".join(bad)) and ok
    # The saver writes the exact bytes the guard
    # validated: a mutation landing after the guard
    # cannot reach the stamped receipt.
    rewrite(manifest)
    retained = {}
    guard_ok = (check_manifest_receipt_drift(
        manifest_path, manifest, "skipsync", retained)
        == [])
    held = retained.get("raw")
    guard_ok = guard_ok and held == open(
        manifest_path, "rb").read()
    mutated = json.loads(json.dumps(manifest))
    mutated["guest_inputs"]["skipsync"]["sha256"] = \
        "0" * 64
    rewrite(mutated)
    held_boot = os.path.join(tmp, "held-boot")
    held_export = os.path.join(held_boot, "export")
    os.makedirs(held_export, exist_ok=True)
    for name, blob in (
            ("boot.json", b'{"case": "skipsync"}\n'),
            ("guest.stdout", b"guest out\n"),
            ("guest.stderr", b"console\n"),
            ("guest.exit", b"0")):
        with open(os.path.join(held_boot, name),
                  "wb") as handle:
            handle.write(blob)
    staged = b'{"case": "skipsync"}\n'
    with open(os.path.join(held_export,
                           core.GUEST_INPUTS_FILE),
              "wb") as handle:
        handle.write(staged)
    name = "identity.json"
    with open(os.path.join(held_export, name),
              "wb") as handle:
        handle.write(b"{}\n")
    digest = sha_file(os.path.join(held_export, name))
    with open(os.path.join(held_export, name + ".sha256"),
              "w") as handle:
        handle.write("%s  %s\n" % (digest, name))
    held_out = Path(tmp) / "held-out"
    held_ok = False
    detail = "guard refused the honest manifest"
    if guard_ok:
        try:
            save_case_receipts(
                held_out, "skipsync", Path(held_boot),
                Path(held_export),
                {name: Path(held_export) / name}, [name],
                manifest_path,
                {"runner_commit": "self-test",
                 "consumer": {"binary_sha256":
                              "self-test"},
                 "build": {}, "oracle": {},
                 "guest": {}, "profile": {}},
                [], {}, held)
            kept = (held_out / "inputs.json").read_bytes()
            disk = open(manifest_path, "rb").read()
            held_ok = kept == held and kept != disk
            detail = "kept=%d disk=%d" % (len(kept),
                                          len(disk))
        except (OSError, KeyError, TypeError) as exc:
            detail = str(exc)[:160]
    ok = check("receipt-drift-held-bytes",
               guard_ok and held_ok, detail) and ok
    # Path level, normal plus saturation: honest evidence
    # judges PASS with byte-identical receipts, while a
    # post-judgment on-disk mutation refuses before any
    # receipt is stamped. The stub guest parses the bound
    # doc, then drifts the on-disk digest.
    for case in ("skipsync", "saturation"):
        names = EXPORT_NAMES[case]
        path_case = os.path.join(tmp, "drift-%s" % case)
        os.makedirs(path_case)
        staged = b'{"case": "%s"}\n' % case.encode()
        digest = hashlib.sha256(staged).hexdigest()
        wire = os.path.join(path_case, "wire")
        os.makedirs(wire, exist_ok=True)
        if case == "saturation":
            lc_wire, lc_counts, cp_wire, cp_counts = \
                scripted_wire(ops=300, drop_lc=(6, 7),
                              drop_cp=(0, 3))
            oracle_text = oracle_script_log(ops=300)
            tag = "flood"
        else:
            lc_wire, lc_counts, cp_wire, cp_counts = \
                scripted_wire()
            oracle_text = oracle_script_log(witness=True)
            tag = "w"
        files = synth_window_files(
            wire, tag, lc_wire, lc_counts, cp_wire,
            cp_counts, oracle_text, binary=binary)
        blob = {name: path.read_bytes()
                for name, path in files.items()}
        digests = {"ko": guest_oracle.KO_SHA256}
        if case == "saturation":
            digests["test-lc"] = core.TEST_LC_SHA256
            digests["test-cp"] = core.TEST_CP_SHA256
        else:
            digests["lc"] = core.FIXTURE_LC_SHA256
            digests["cp"] = core.FIXTURE_CP_SHA256
        blob["identity.json"] = (json.dumps(
            {"release": core.EXPECT_RELEASE,
             "btf_sha256": guest_oracle.GUEST_BTF_SHA256,
             "digests": digests}) + "\n").encode()
        blob["input-verify.json"] = (json.dumps(
            {"case": case,
             "guest_inputs_file": core.GUEST_INPUTS_FILE,
             "guest_inputs_sha256": digest})
            + "\n").encode()
        judged = synth_manifest()
        judged.update({
            "runner_commit": "self-test",
            "consumer": {"binary_sha256": "self-test"},
            "build": {},
            "guest": {},
            "guest_inputs": {
                case: {"file": core.GUEST_INPUTS_FILE,
                       "sha256": digest},
            },
        })
        if case == "saturation":
            judged["test_objects"] = {
                "bound": True,
                "lc": {"sha256": core.TEST_LC_SHA256},
                "cp": {"sha256": core.TEST_CP_SHA256},
            }
        disk_path = os.path.join(path_case, "inputs.json")
        with open(disk_path, "w") as handle:
            handle.write(json.dumps(judged, indent=2,
                                    sort_keys=True) + "\n")
        staged_path = os.path.join(path_case, "staged.json")
        with open(staged_path, "wb") as handle:
            handle.write(staged)
        mutate = []

        def stub(cmd, timeout=None):
            export = [arg.split("=", 2)[-1] for arg in cmd
                      if arg.startswith(
                          "--rwdir=/tmp/export=")][0]
            seen = sha_file(os.path.join(
                export, core.GUEST_INPUTS_FILE))
            if seen != digest:
                return SimpleNamespace(
                    stdout="", stderr="tampered inputs\n",
                    returncode=1)
            if mutate:
                disk = json.loads(open(disk_path).read())
                disk["guest_inputs"][case]["sha256"] = \
                    "0" * 64
                with open(disk_path, "w") as handle:
                    handle.write(json.dumps(
                        disk, indent=2, sort_keys=True)
                        + "\n")
            for name in names:
                with open(os.path.join(export, name),
                          "wb") as handle:
                    handle.write(blob[name])
                sidecar = sha_file(os.path.join(export,
                                                name))
                with open(os.path.join(export,
                                       name + ".sha256"),
                          "w") as handle:
                    handle.write("%s  %s\n" % (sidecar,
                                               name))
            return SimpleNamespace(
                stdout="guest out\n",
                stderr="guest console\n", returncode=0)

        saved_guest = vm_process.run_owned_guest
        vm_process.run_owned_guest = stub
        try:
            logged = io.StringIO()
            with contextlib.redirect_stdout(logged):
                rc = armed_boot_case(
                    case,
                    SimpleNamespace(
                        out=os.path.join(path_case, "out"),
                        keep=False),
                    disk_path, judged, staged_path,
                    {"prefix": ["vng"], "harness": {}})
        finally:
            vm_process.run_owned_guest = saved_guest
        receipt = os.path.join(path_case, "out", case,
                               "host-verdict.json")
        honest = rc == 0
        detail = "rc=%r" % (rc,)
        if honest:
            try:
                kept = json.loads(open(os.path.join(
                    path_case, "out", case,
                    "inputs.json")).read())
                pinned = sha_file(os.path.join(
                    path_case, "out", case,
                    "host-guest-inputs.json"))
                kept_raw = open(os.path.join(
                    path_case, "out", case, "inputs.json"),
                    "rb").read()
                disk_raw = open(disk_path, "rb").read()
                honest = (
                    json.loads(open(receipt).read())[
                        "verdict"] == "PASS"
                    and kept == judged
                    and kept_raw == disk_raw
                    and pinned == digest)
                detail = "rc=0 pinned=%s" % pinned[:16]
            except (OSError, ValueError, KeyError) as exc:
                honest = False
                detail = str(exc)[:160]
        ok = check("receipt-drift-%s-honest" % case,
                   honest, detail) and ok
        mutate.append(True)
        saved_guest = vm_process.run_owned_guest
        vm_process.run_owned_guest = stub
        try:
            logged = io.StringIO()
            with contextlib.redirect_stdout(logged):
                rc = armed_boot_case(
                    case,
                    SimpleNamespace(
                        out=os.path.join(path_case,
                                         "out-drift"),
                        keep=False),
                    disk_path, judged, staged_path,
                    {"prefix": ["vng"], "harness": {}})
        finally:
            vm_process.run_owned_guest = saved_guest
        logged_text = logged.getvalue()
        kept = logged_text.rsplit("kept at ", 1)[1].strip() \
            if "kept at " in logged_text else ""
        refused = (
            rc == 1 and "drifted" in logged_text
            and "guest_inputs" in logged_text
            and not os.path.exists(os.path.join(
                path_case, "out-drift"))
            and kept and os.path.isdir(kept))
        lines = logged_text.strip().splitlines()
        detail = lines[-1][:160] if lines \
            else "rc=%r" % (rc,)
        if kept:
            shutil.rmtree(kept, ignore_errors=True)
        ok = check("receipt-drift-%s-refuses" % case,
                   refused, detail) and ok
        # A mutation landing mid-save (after the clean
        # guard, during the first guest-file copy) cannot
        # corrupt the receipt: the saver stamps the exact
        # bytes the guard validated.
        del mutate[:]
        with open(disk_path, "w") as handle:
            handle.write(json.dumps(judged, indent=2,
                                    sort_keys=True) + "\n")
        before = open(disk_path, "rb").read()
        real_copy2 = shutil.copy2
        fired = []

        def hooked(src, dst, *args, **kwargs):
            if (not fired
                    and os.path.basename(str(src)) in names):
                fired.append(True)
                disk = json.loads(open(disk_path).read())
                disk["guest_inputs"][case]["sha256"] = \
                    "0" * 64
                with open(disk_path, "w") as handle:
                    handle.write(json.dumps(
                        disk, indent=2, sort_keys=True)
                        + "\n")
            return real_copy2(src, dst, *args, **kwargs)

        saved_guest = vm_process.run_owned_guest
        vm_process.run_owned_guest = stub
        shutil.copy2 = hooked
        try:
            logged = io.StringIO()
            with contextlib.redirect_stdout(logged):
                rc = armed_boot_case(
                    case,
                    SimpleNamespace(
                        out=os.path.join(path_case,
                                         "out-race"),
                        keep=False),
                    disk_path, judged, staged_path,
                    {"prefix": ["vng"], "harness": {}})
        finally:
            vm_process.run_owned_guest = saved_guest
            shutil.copy2 = real_copy2
        race_ok = rc == 0 and fired == [True]
        detail = "rc=%r fired=%r" % (rc, bool(fired))
        if race_ok:
            try:
                kept_raw = open(os.path.join(
                    path_case, "out-race", case,
                    "inputs.json"), "rb").read()
                pinned = sha_file(os.path.join(
                    path_case, "out-race", case,
                    "host-guest-inputs.json"))
                race_ok = (
                    json.loads(open(os.path.join(
                        path_case, "out-race", case,
                        "host-verdict.json")).read())[
                            "verdict"] == "PASS"
                    and kept_raw == before
                    and json.loads(kept_raw)[
                        "guest_inputs"][case]["sha256"]
                    == pinned == digest)
                detail = "rc=0 pinned=%s" % pinned[:16]
            except (OSError, ValueError,
                    KeyError) as exc:
                race_ok = False
                detail = str(exc)[:160]
        ok = check("receipt-drift-%s-race-held" % case,
                   race_ok, detail) and ok
        # A prepended duplicate member refuses end to
        # end: no receipt, forensics kept.
        drifted_inputs = json.loads(json.dumps(
            judged["guest_inputs"]))
        drifted_inputs[case]["sha256"] = "0" * 64
        chunks = ['"guest_inputs": %s'
                  % json.dumps(drifted_inputs,
                               sort_keys=True)]
        for key in sorted(judged):
            if key == "guest_inputs":
                continue
            chunks.append('"%s": %s'
                          % (key, json.dumps(judged[key],
                                             sort_keys=True)))
        chunks.append('"guest_inputs": %s'
                      % json.dumps(judged["guest_inputs"],
                                   sort_keys=True))
        with open(disk_path, "w") as handle:
            handle.write("{" + ", ".join(chunks) + "}\n")
        saved_guest = vm_process.run_owned_guest
        vm_process.run_owned_guest = stub
        try:
            logged = io.StringIO()
            with contextlib.redirect_stdout(logged):
                rc = armed_boot_case(
                    case,
                    SimpleNamespace(
                        out=os.path.join(path_case,
                                         "out-dup"),
                        keep=False),
                    disk_path, judged, staged_path,
                    {"prefix": ["vng"], "harness": {}})
        finally:
            vm_process.run_owned_guest = saved_guest
        logged_text = logged.getvalue()
        kept = logged_text.rsplit("kept at ", 1)[1].strip() \
            if "kept at " in logged_text else ""
        dup_ok = (
            rc == 1 and "duplicate" in logged_text
            and not os.path.exists(os.path.join(
                path_case, "out-dup"))
            and kept and os.path.isdir(kept))
        lines = logged_text.strip().splitlines()
        detail = lines[-1][:160] if lines \
            else "rc=%r" % (rc,)
        if kept:
            shutil.rmtree(kept, ignore_errors=True)
        ok = check("receipt-drift-%s-duplicate-refuses" % case,
                   dup_ok, detail) and ok
    return ok


def self_test_inputs_manifest(tmp):
    """Manifest guest-inputs round-trip over synthetic inputs."""
    ok = True
    consumer_path = os.path.join(tmp, "consumer")
    with open(consumer_path, "wb") as handle:
        handle.write(b"synthetic consumer")
    consumer_sha = sha_file(consumer_path)
    binary_path = os.path.join(tmp, "memveil")
    with open(binary_path, "wb") as handle:
        handle.write(b"synthetic binary")
    binary_sha = sha_file(binary_path)
    aya = REPO / "tests" / "vm" / "fixtures" / "aya"
    inputs = {
        "binary": {"path": binary_path,
                   "sha256": binary_sha},
        "attempt": {"path": str(
            aya / "swiotlb_attempt.bpf.o"),
            "sha256": core.FIXTURE_ATTEMPT_SHA256},
        "lc": {"path": str(
            aya / "swiotlb_lifecycle.bpf.o"),
            "sha256": core.FIXTURE_LC_SHA256},
        "cp": {"path": str(
            aya / "swiotlb_copy.bpf.o"),
            "sha256": core.FIXTURE_CP_SHA256},
        "profile": {"path": str(REPO / core.PROFILE_REL),
                    "sha256": core.PROFILE_SHA256,
                    "profile_id": core.PROFILE_ID},
        "build": {"source_commit": "a" * 40,
                  "tree_clean": True},
        "oracle": {
            "ko": guest_oracle.FIXTURE_KO,
            "ko_sha256": guest_oracle.KO_SHA256,
            "ko_vermagic": guest_oracle.GUEST_VERMAGIC,
            "btf_sha256": guest_oracle.GUEST_BTF_SHA256,
            "guest_release": guest_oracle.GUEST_RELEASE,
        },
        "guest": {
            "row": "7.0",
            "vng_tag": core.VNG_TAG,
            "release": core.EXPECT_RELEASE,
            "vmlinuz_sha256": core.VMLINUZ_SHA256,
            "modules_manifest_sha256":
                core.MODULES_MANIFEST_SHA256,
        },
    }
    built = {"path": consumer_path, "sha256": consumer_sha,
             "build": "synthetic"}
    cases = ["matrix", "record3"]
    try:
        staged = write_guest_inputs_docs(
            tmp, cases, os.path.join(tmp, "syn-inputs.json"),
            built, inputs, None, "")
    except (ValueError, OSError) as exc:
        return check("syn-inputs-stage", False,
                     str(exc)[:160])
    try:
        manifest = core.write_input_manifest(
            os.path.join(tmp, "syn-inputs.json"), inputs,
            {"sha256": consumer_sha, "build": "synthetic"},
            cases, ["synthetic"], "syn-commit",
            guest_inputs=staged)
    except (ValueError, OSError) as exc:
        return check("syn-inputs-write", False,
                     str(exc)[:160])
    reasons = core.verify_input_manifest(
        manifest, consumer_path)
    ok = check("syn-inputs-verify", reasons == [],
               "; ".join(reasons[:2])) and ok
    import copy
    drifted = copy.deepcopy(manifest)
    drifted["guest_inputs"]["matrix"]["sha256"] = "0" * 64
    ok = check("syn-inputs-tamper",
               core.verify_input_manifest(
                   drifted, consumer_path) != [],
               "tamper passed") and ok
    dropped = copy.deepcopy(manifest)
    del dropped["guest_inputs"]["record3"]
    ok = check("syn-inputs-dropped",
               any("record3" in reason for reason in
                   core.verify_input_manifest(
                       dropped, consumer_path)),
               "dropped entry passed") and ok
    with open(staged["matrix"], "ab") as handle:
        handle.write(b" ")
    ok = check("syn-inputs-bytes",
               any("bytes differ" in reason
                   for reason in core.verify_input_manifest(
                       manifest, consumer_path)),
               "rewritten bytes passed") and ok
    try:
        syn_pair = core.materialize_test_objects(
            str(REPO), os.path.join(tmp, "syn-test-objects"))
    except (ValueError, OSError) as exc:
        return check("syn-sat-stage", False,
                     str(exc)[:160]) and ok
    syn_entry = {"bound": True, "lc": syn_pair["lc"],
                 "cp": syn_pair["cp"]}
    try:
        sat_staged = write_guest_inputs_docs(
            tmp, ["saturation"],
            os.path.join(tmp, "syn-sat-inputs.json"), built,
            inputs, syn_entry, "")
    except (ValueError, OSError) as exc:
        return check("syn-sat-stage", False,
                     str(exc)[:160]) and ok
    try:
        with open(sat_staged["saturation"], "rb") as handle:
            doc = json.loads(
                handle.read().decode("utf-8"))
        ok = check("syn-sat-doc",
                   doc["test_lc"]["sha256"]
                   == core.TEST_LC_SHA256
                   and doc["test_cp"]["path"]
                   == syn_pair["cp"]["path"]) and ok
    except (OSError, ValueError) as exc:
        ok = check("syn-sat-doc", False,
                   str(exc)[:160]) and ok
    try:
        sat_manifest = core.write_input_manifest(
            os.path.join(tmp, "syn-sat-inputs.json"), inputs,
            {"sha256": consumer_sha, "build": "synthetic"},
            ["saturation"], ["synthetic"], "syn-commit",
            test_objects={
                "lc": {"path": syn_pair["lc"]["path"]},
                "cp": {"path": syn_pair["cp"]["path"]}},
            guest_inputs=sat_staged)
    except (ValueError, OSError) as exc:
        return check("syn-sat-write", False,
                     str(exc)[:160]) and ok
    reasons = core.verify_input_manifest(
        sat_manifest, consumer_path)
    ok = check("syn-sat-verify", reasons == [],
               "; ".join(reasons[:2])) and ok
    tampered = copy.deepcopy(sat_manifest)
    tampered["test_objects"]["lc"]["sha256"] = "0" * 64
    ok = check("syn-sat-tamper",
               any("test object" in reason
                   for reason in core.verify_input_manifest(
                       tampered, consumer_path)),
               "tamper passed") and ok
    return ok


def self_test_export_spelling_guard():
    """Boot wiring refuses rewritten exports, keeps honest ones."""
    ok = True
    flight = {"prefix": ["vng"], "harness": {}}
    try:
        argv = build_vng_argv("matrix", flight, "/tmp/x",
                             "exec payload")
        ok = check("export-spelling-honest",
                   "--rwdir=/tmp/export=/tmp/x" in argv,
                   " ".join(argv[-2:])) and ok
    except ValueError as exc:
        ok = check("export-spelling-honest", False,
                   str(exc)) and ok
    for num, evil in enumerate(('/tmp/x"y', "/tmp/has space",
                                "/tmp/o$(touch_x)", "/tmp/a;b")):
        try:
            build_vng_argv("matrix", flight, evil, "exec payload")
            ok = check("export-spelling-%d" % num, False,
                       "accepted %r" % evil) and ok
        except ValueError:
            ok = check("export-spelling-%d" % num, True) and ok
    return ok


def self_test_console_capture(tmp):
    """Boots stay verbose and transcripts land in receipts."""
    ok = True
    flight = {"prefix": ["vng"], "harness": {}}
    micro = build_vng_argv("matrix", flight, "/tmp/x",
                           "exec payload")
    full = build_vng_argv("faults", flight, "/tmp/x",
                          "exec payload")
    ok = check("console-verbose",
               "--verbose" in micro and "--verbose" in full
               and micro[-2:] == ["--exec", "exec payload"]
               and "--disable-microvm" not in micro
               and "--disable-microvm" in full,
               " ".join(micro[-6:])) and ok
    boot = os.path.join(tmp, "mock-boot")
    export = os.path.join(boot, "export")
    os.makedirs(export, exist_ok=True)
    transcript = ("[boot] console line\n"
                  "battery-guest: matrix exported\n")
    for name, blob in (
            ("boot.json", b'{"case": "matrix"}\n'),
            ("guest.stdout", b"guest out\n"),
            ("guest.stderr", transcript.encode()),
            ("guest.exit", b"0")):
        with open(os.path.join(boot, name), "wb") as handle:
            handle.write(blob)
    staged = b'{"case": "matrix"}\n'
    with open(os.path.join(export, core.GUEST_INPUTS_FILE),
              "wb") as handle:
        handle.write(staged)
    name = "identity.json"
    with open(os.path.join(export, name), "wb") as handle:
        handle.write(b"{}\n")
    digest = sha_file(os.path.join(export, name))
    with open(os.path.join(export, name + ".sha256"),
              "w") as handle:
        handle.write("%s  %s\n" % (digest, name))
    manifest_path = os.path.join(tmp, "mock-inputs.json")
    with open(manifest_path, "w") as handle:
        handle.write("{}\n")
    manifest = {"runner_commit": "mock",
                "consumer": {}, "build": {},
                "oracle": {}, "guest": {}, "profile": {}}
    out = Path(tmp) / "receipt" / "matrix"
    try:
        save_case_receipts(
            out, "matrix", Path(boot), Path(export),
            {name: Path(export) / name}, [name],
            manifest_path, manifest, [], {})
    except OSError as exc:
        return check("console-receipt", False,
                     str(exc)[:160])
    try:
        kept = (out / "host-guest.stderr").read_text()
        verdict = json.loads(
            (out / "host-verdict.json").read_text())
        pinned = (out / "host-guest-inputs.json"
                  ).read_bytes()
        ok = check("console-receipt",
                   kept == transcript
                   and verdict["console_transcript"]
                   == "host-guest.stderr"
                   and pinned == staged,
                   kept[:80]) and ok
    except (OSError, ValueError) as exc:
        ok = check("console-receipt", False,
                   str(exc)[:160]) and ok
    return ok


def run_self_test(work=None):
    """Full offline suite: proofs plus unarmed checks. No boot."""
    print("battery self-test (unarmed, offline)")
    tmp = work or tempfile.mkdtemp(prefix="vmgate-battery-")
    os.makedirs(tmp, exist_ok=True)
    keep = work is not None
    ok = True
    try:
        ok = self_test_pins() and ok
        ok = self_test_gate_constants() and ok
        build_ok, consumer = self_test_consumer_build()
        ok = build_ok and ok
        pairs = {"c9": {
            "lc": {"path": str(
                REPO / "tests/vm/fixtures/aya/"
                       "swiotlb_lifecycle.bpf.o"),
                "sha256": core.FIXTURE_LC_SHA256},
            "cp": {"path": str(
                REPO / "tests/vm/fixtures/aya/"
                       "swiotlb_copy.bpf.o"),
                "sha256": core.FIXTURE_CP_SHA256}},
            "test": {
                "lc": {"path": str(
                    REPO / "tests/vm/fixtures/aya-test/"
                           "swiotlb_lifecycle-test.bpf.o"),
                    "sha256": core.TEST_LC_SHA256},
                "cp": {"path": str(
                    REPO / "tests/vm/fixtures/aya-test/"
                           "swiotlb_copy-test.bpf.o"),
                    "sha256": core.TEST_CP_SHA256}}}
        ok = self_test_layouts(tmp, pairs,
                                  binary=consumer) and ok
        ok = self_test_wrong_pair(pairs, binary=consumer) and ok
        ok = self_test_test_objects(tmp) and ok
        ok = self_test_staging_inputs(tmp) and ok
        ok = self_test_prefix_rule() and ok
        ok = self_test_matrix(tmp, binary=consumer) and ok
        ok = self_test_copy(tmp, binary=consumer) and ok
        ok = self_test_canonical(tmp, binary=consumer) and ok
        ok = self_test_stop(tmp, binary=consumer) and ok
        ok = self_test_saturation(tmp, binary=consumer) and ok
        ok = self_test_skipsync(tmp, binary=consumer) and ok
        ok = self_test_loss_grammar() and ok
        ok = self_test_record3(tmp) and ok
        ok = self_test_faults(tmp) and ok
        ok = self_test_f4_staging(tmp) and ok
        ok = self_test_f4_judge(tmp) and ok
        ok = self_test_manifest(tmp) and ok
        ok = self_test_selection() and ok
        ok = self_test_guest_argv(tmp) and ok
        ok = self_test_cmdline_budget(tmp) and ok
        ok = self_test_guest_inputs(tmp) and ok
        ok = self_test_inputs_binding(tmp) and ok
        ok = self_test_receipt_drift(tmp, binary=consumer) and ok
        ok = self_test_inputs_manifest(tmp) and ok
        ok = self_test_export_spelling_guard() and ok
        ok = self_test_console_capture(tmp) and ok
        ok = self_test_identity() and ok
    finally:
        if not keep:
            shutil.rmtree(tmp, ignore_errors=True)
    print("battery self-test: %s" % ("PASS" if ok else "FAIL"))
    return ok


# -- Armed run (prepared; needs the live-VM lease) ---------------

def armed_preflight():
    """Resolve vng + harness versions; armed failures are fatal."""
    from test_attempt_capture import find_vng, gate_prefix
    from harness_env import check_harness_versions
    vng = find_vng()
    if not vng:
        print("FAIL vm-battery: armed but vng missing")
        return None
    try:
        harness = check_harness_versions(vng)
    except ValueError as exc:
        print("FAIL vm-battery: armed but %s" % (exc,))
        return None
    try:
        prefix, _env = gate_prefix()
    except Exception as exc:  # pytest.skip/fail raise here
        print("FAIL vm-battery: armed but %s" % (exc,))
        return None
    return {"vng": vng, "harness": harness, "prefix": prefix}


def verify_guest_cache():
    """Verify the pinned guest kernel cache against the lock.

    Returns (ok, detail, kernel_ref): nothing is fetched
    here; a missing cache names the tool that fills it.
    """
    from kernel_matrix import verify_entry_cache
    try:
        entry = core.pinned_guest_entry(str(REPO))
    except ValueError as exc:
        return False, str(exc), None
    home = os.path.expanduser("~")
    try:
        ok, why, ref = verify_entry_cache(home, entry)
    except Exception as exc:
        return False, "cache verify failed: %s" % exc, None
    return ok, why, ref


def verify_exports(export, case):
    """Exact inventory + sidecar check; returns {ok, files, reasons}.

    The host-staged inputs doc shares the export dir but
    is not guest output: the binding check verifies it
    separately, so the guest inventory excludes it here.
    """
    names = EXPORT_NAMES[case]
    result = {"ok": False, "files": {}, "reasons": []}
    try:
        have = {p.name for p in export.iterdir()}
    except OSError as exc:
        result["reasons"].append("export unreadable: %s" % (exc,))
        return result
    have.discard(core.GUEST_INPUTS_FILE)
    want = set(names) | {"%s.sha256" % n for n in names}
    if have != want:
        result["reasons"].append(
            "export inventory drift: %s" % sorted(have ^ want))
        return result
    for name in names:
        path = export / name
        sidecar = export / ("%s.sha256" % name)
        try:
            digest = sha_file(path)
            text = sidecar.read_text().strip()
        except OSError as exc:
            result["reasons"].append("%s unreadable: %s" % (name, exc))
            return result
        if text != "%s  %s" % (digest, name):
            result["reasons"].append("%s sidecar mismatch" % name)
            return result
        result["files"][name] = path
    result["ok"] = True
    return result


def build_vng_argv(case, flight, export, exec_str):
    """vng command for one case (host-tested wiring).

    Always verbose: that routes the guest console to the
    captured stderr instead of /dev/null, so a boot that
    never reaches the guest flow still leaves a console
    transcript in the case's host-guest.stderr.

    The export reaches the launcher command raw, so its
    spelling is gated first.
    """
    check_shell_inert_path(export, "export path")
    cmd = flight["prefix"] + ["--run", core.VNG_TAG, "-m",
                              "6G", "--append",
                              "swiotlb=force", "--verbose"]
    if core.CASE_NETWORK[case]:
        cmd += ["--disable-microvm", "--network", "user",
                "--qemu-opts=-cpu host",
                "--qemu-opts=-device pcnet,netdev=pcnet0"
                " -netdev user,id=pcnet0,net=10.0.3.0/24"]
    cmd += ["--rwdir=/tmp/export=%s" % (export,),
            "--exec", exec_str]
    return cmd


def check_guest_inputs_binding(files, case, manifest, export):
    """Refuse unless the guest saw the exact staged bytes.

    Returns a reason list (empty ok): the guest-observed
    digest exported in input-verify.json must equal the
    manifest-bound digest for this case, and the staged
    copy still in the export dir must hash the same.
    """
    try:
        observed = json.loads(
            files["input-verify.json"].read_text())
    except (KeyError, ValueError, OSError) as exc:
        return ["%s: input-verify unreadable: %s"
                % (case, exc)]
    bad = []
    if observed.get("case") != case:
        bad.append("%s: input-verify names case %r"
                   % (case, observed.get("case")))
    entry = manifest.get("guest_inputs", {}).get(case, {})
    if observed.get("guest_inputs_file") != entry.get("file"):
        bad.append("%s: guest saw inputs file %r, bound %r"
                   % (case, observed.get("guest_inputs_file"),
                      entry.get("file")))
    if observed.get("guest_inputs_sha256") \
            != entry.get("sha256"):
        bad.append("%s: guest-observed inputs digest "
                   "differs from the manifest binding"
                   % case)
    try:
        staged = sha_file(str(Path(export)
                              / core.GUEST_INPUTS_FILE))
    except OSError as exc:
        return sorted(bad + ["%s: staged inputs "
                             "unreadable: %s" % (case, exc)])
    if staged != entry.get("sha256"):
        bad.append("%s: staged inputs bytes differ from "
                   "the manifest binding" % case)
    return sorted(bad)


class _DuplicateMember(ValueError):
    """A manifest object repeated a member name."""


def _object_no_dupes(pairs):
    """Build a mapping, refusing repeated member names.

    The receipt retains the source manifest bytes, so a
    repeated member would stamp two values under one
    name; fail closed instead of silently keeping one.
    """
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise _DuplicateMember(
                "duplicate member %r" % (key,))
        obj[key] = value
    return obj


def check_manifest_receipt_drift(manifest_path, manifest,
                                 case, retained=None):
    """Refuse when the on-disk manifest drifts from the judged one.

    Returns a reason list (empty ok): the receipt path
    retains the on-disk manifest bytes, so a post-judgment
    mutation would stamp evidence the host never judged.
    The re-read must match the in-memory snapshot exactly,
    with no repeated member at any level. On success the
    exact validated bytes are stored as retained["raw"]
    when retained is not None, so the saver writes the
    judged bytes without re-reading the live path.
    """
    try:
        with open(manifest_path, "rb") as handle:
            raw = handle.read()
    except OSError as exc:
        return ["%s: receipt manifest unreadable: %s"
                % (case, exc)]
    try:
        disk = json.loads(raw.decode("utf-8"),
                          object_pairs_hook=_object_no_dupes)
    except _DuplicateMember as exc:
        return ["%s: receipt manifest refused: %s"
                % (case, exc)]
    except ValueError as exc:
        return ["%s: receipt manifest unreadable: %s"
                % (case, exc)]
    if isinstance(disk, dict) and disk == manifest:
        if retained is not None:
            retained["raw"] = raw
        return []
    if isinstance(disk, dict):
        keys = sorted(key for key in set(disk) | set(manifest)
                      if disk.get(key) != manifest.get(key))
        detail = "fields %s" % (", ".join(keys),)
    else:
        detail = "top level is not a mapping"
    return ["%s: on-disk inputs manifest drifted from the "
            "judged snapshot (%s)" % (case, detail)]


def save_case_receipts(out, case, tmp, export, files, names,
                       manifest_path, manifest, bad, metrics,
                       manifest_bytes=None):
    """Copy one case receipt set; raises OSError on failure.

    The boot console transcript lands in the receipt as
    host-guest.stderr (the verbose boot routes the guest
    console to the captured stderr);
    host-guest-inputs.json pins the staged inputs bytes
    the guest had to see. Production callers must check
    first via check_manifest_receipt_drift and pass the
    validated bytes as manifest_bytes, so the receipt
    keeps the judged bytes; the live manifest path is
    never re-read on the save path. Without them the
    manifest path is copied (offline probes only).
    """
    out.mkdir(parents=True, exist_ok=True)
    for name in names:
        shutil.copy2(files[name], out / name)
        shutil.copy2(export / ("%s.sha256" % name),
                     out / ("%s.sha256" % name))
    if manifest_bytes is None:
        shutil.copy2(manifest_path, out / "inputs.json")
    else:
        (out / "inputs.json").write_bytes(manifest_bytes)
    shutil.copy2(export / core.GUEST_INPUTS_FILE,
                 out / "host-guest-inputs.json")
    for name in ("boot.json", "guest.stdout",
                 "guest.stderr", "guest.exit"):
        shutil.copy2(tmp / name, out / ("host-%s" % name))
    (out / "host-verdict.json").write_text(json.dumps(
        {"verdict": "PASS" if not bad else "FAIL",
         "case": case, "reasons": bad, "metrics": metrics,
         "console_transcript": "host-guest.stderr",
         "runner_commit": manifest["runner_commit"],
         "consumer": manifest["consumer"],
         "build": manifest["build"],
         "oracle": manifest["oracle"],
         "guest": manifest["guest"],
         "profile": manifest["profile"]},
        indent=2, sort_keys=True) + "\n")


def armed_boot_case(case, args, manifest_path, manifest,
                    staged_inputs, flight):
    """Boot once, run one case in-guest, judge host-side."""
    from vm_process import run_owned_guest
    names = EXPORT_NAMES[case]
    tmp = Path(tempfile.mkdtemp(prefix="vmgate-battery-boot-"))
    export = tmp / "export"
    export.mkdir()
    guest_argv = build_guest_argv(case)
    exec_str = shlex.join(guest_argv)
    projected = project_cmdline_total(len(exec_str))
    if cmdline_over_budget(len(exec_str)):
        (tmp / "boot.json").write_text(json.dumps(
            {"case": case, "refused": "cmdline budget",
             "exec_chars": len(exec_str),
             "projected_cmdline": projected,
             "cmdline_ceiling": COMMAND_LINE_SIZE,
             "exec_budget": GUEST_EXEC_BUDGET},
            indent=2, sort_keys=True) + "\n")
        print("FAIL vm-battery %s: guest argv projects to "
              "%d cmdline chars (exec %d chars, budget %d "
              "total / %d exec); refusing boot, artifacts "
              "kept at %s"
              % (case, projected, len(exec_str),
                 COMMAND_LINE_SIZE, GUEST_EXEC_BUDGET, tmp))
        return 2
    try:
        shutil.copyfile(staged_inputs,
                        export / core.GUEST_INPUTS_FILE)
        copied = sha_file(export / core.GUEST_INPUTS_FILE)
    except OSError as exc:
        print("FAIL vm-battery %s: staged inputs copy "
              "failed (%s); artifacts kept at %s"
              % (case, exc, tmp))
        return 1
    bound = manifest.get("guest_inputs", {}).get(case, {})
    if copied != bound.get("sha256"):
        print("FAIL vm-battery %s: staged inputs copy "
              "differs from the manifest binding; "
              "artifacts kept at %s" % (case, tmp))
        return 1
    cmd = build_vng_argv(case, flight, export, exec_str)
    (tmp / "boot.json").write_text(json.dumps(
        {"case": case, "cmd": cmd, "manifest": manifest,
         "harness": flight["harness"],
         "exec_chars": len(exec_str),
         "projected_cmdline": projected,
         "cmdline_ceiling": COMMAND_LINE_SIZE,
         "exec_budget": GUEST_EXEC_BUDGET,
         "guest_inputs_sha256": copied},
        indent=2, sort_keys=True) + "\n")
    timeout = core.CASE_TIMEOUTS[case]
    try:
        proc = run_owned_guest(cmd, timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        (tmp / "guest.stdout").write_text(exc.stdout or "")
        (tmp / "guest.stderr").write_text(exc.stderr or "")
        (tmp / "guest.exit").write_text("timeout")
        print("FAIL vm-battery %s: guest timed out after %ds; "
              "artifacts kept at %s" % (case, timeout, tmp))
        # A hung boot aborts the remaining cases: judge
        # failures continue, but a hang is near-certainly
        # environmental and would burn every later timeout.
        return 2
    (tmp / "guest.stdout").write_text(proc.stdout or "")
    (tmp / "guest.stderr").write_text(proc.stderr or "")
    (tmp / "guest.exit").write_text(str(proc.returncode))
    if proc.returncode != 0:
        print("FAIL vm-battery %s: guest exit %d; artifacts "
              "kept at %s" % (case, proc.returncode, tmp))
        return 1
    verified = verify_exports(export, case)
    if not verified["ok"]:
        print("FAIL vm-battery %s: %s; artifacts kept at %s"
              % (case, "; ".join(verified["reasons"]), tmp))
        return 1
    bad, metrics = judge_case(verified["files"], case, manifest)
    bad = sorted(bad + check_guest_inputs_binding(
        verified["files"], case, manifest, export))
    retained = {}
    drift_bad = check_manifest_receipt_drift(
        manifest_path, manifest, case, retained)
    if drift_bad:
        print("FAIL vm-battery %s: %s; artifacts kept at %s"
              % (case, "; ".join(drift_bad), tmp))
        return 1
    out = Path(args.out) / case
    try:
        save_case_receipts(out, case, tmp, export,
                           verified["files"], names,
                           manifest_path, manifest, bad,
                           metrics, retained["raw"])
    except OSError as exc:
        print("FAIL vm-battery %s: receipt failed (%s); "
              "artifacts kept at %s" % (case, exc, tmp))
        return 1
    if not args.keep:
        shutil.rmtree(tmp, ignore_errors=True)
    else:
        print("vm-battery %s: guest tmp kept at %s" % (case, tmp))
    if bad:
        print("FAIL vm-battery %s: %s"
              % (case, "; ".join(bad)))
        return 1
    print("ok vm-battery %s PASS (%s)" % (case, out))
    return 0


def prepare_armed_inputs(repo, work, cases, argv,
                         expect_release, runner_commit=None):
    """Build, stage, and manifest one armed battery run.

    The exact preparation armed_run boots from, factored
    so the offline chain test drives it with only the
    boot stubbed: release build plus materialize, consumer
    build plus verified staging under the guest-visible
    work dir (never the host build path), per-case inputs
    docs, the run manifest, and the pre-boot verification.
    Takes no lock and boots nothing. Returns
    {"manifest_path", "manifest", "staged", "inputs",
    "consumer", "release", "commit"}. Raises ValueError or
    OSError like the steps it runs.
    """
    release = core.build_release(repo)
    inputs = core.materialize(
        repo, os.path.join(work, "inputs"), built=release)
    inputs["build"]["release_build"] = release
    built = score.build_consumer()
    consumer = core.stage_consumer(work, built)
    commit = runner_commit or core.git_head(repo)
    manifest_path = os.path.join(work, "inputs.json")
    if "saturation" in cases:
        test_pair = core.materialize_test_objects(
            repo, os.path.join(work, "test-objects"))
        guest_pair = {"bound": True, "lc": test_pair["lc"],
                      "cp": test_pair["cp"]}
        manifest_pair = {
            "lc": {"path": test_pair["lc"]["path"]},
            "cp": {"path": test_pair["cp"]["path"]}}
    else:
        guest_pair = None
        manifest_pair = None
    staged = write_guest_inputs_docs(
        work, cases, manifest_path, consumer, inputs,
        guest_pair, expect_release)
    manifest = core.write_input_manifest(
        manifest_path, inputs,
        {"sha256": consumer["sha256"],
         "build": consumer["build"]},
        cases, argv, commit, test_objects=manifest_pair,
        guest_inputs=staged)
    reasons = core.verify_input_manifest(
        manifest, consumer["path"])
    if reasons:
        raise ValueError("armed inputs refused: %s"
                         % "; ".join(reasons))
    return {"manifest_path": manifest_path,
            "manifest": manifest, "staged": staged,
            "inputs": inputs, "consumer": consumer,
            "release": release, "commit": commit}


def armed_run(args):
    """Armed battery: one pinned boot per selected case."""
    if os.environ.get(ARM_ENV) != "1":
        print("FAIL vm-battery: armed run needs %s=1" % ARM_ENV)
        return 2
    if not args.out:
        print("FAIL vm-battery: armed needs --out")
        return 2
    if getattr(args, "expect_release", "") not in (
            "", core.EXPECT_RELEASE):
        print("FAIL vm-battery: conflicting --expect-release %r"
              % (args.expect_release,))
        return 2
    try:
        cases = parse_cases(args.case)
    except ValueError as exc:
        print("FAIL vm-battery: %s" % exc)
        return 2
    flight = armed_preflight()
    if flight is None:
        return 1
    cache_ok, cache_why, _ = verify_guest_cache()
    if not cache_ok:
        print("FAIL vm-battery: pinned guest cache refused: %s"
              % (cache_why,))
        return 1
    lock_dir = REPO / "build" / "vm"
    try:
        lock_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print("FAIL vm-battery: lock dir failed: %s" % (exc,))
        return 1
    # The run work dir lives under the repo build tree so
    # the guest resolves every input path identically; the
    # guest /tmp is a private overlay.
    work = Path(tempfile.mkdtemp(prefix="battery-",
                                 dir=str(lock_dir)))
    try:
        prep = prepare_armed_inputs(
            str(REPO), str(work), cases, sys.argv,
            args.expect_release)
    except (ValueError, OSError) as exc:
        print("FAIL vm-battery: %s" % exc)
        shutil.rmtree(work, ignore_errors=True)
        return 1
    manifest_path = Path(prep["manifest_path"])
    manifest = prep["manifest"]
    staged = prep["staged"]
    lease = (lock_dir / "suite.lock").open("a+")
    try:
        fcntl.flock(lease, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        lease.close()
        print("FAIL vm-battery: VM suite lease already owned; "
              "one live executor at a time")
        shutil.rmtree(work, ignore_errors=True)
        return 1
    rc = 0
    try:
        try:
            guest_oracle.verify_fixture()
        except (ValueError, OSError) as exc:
            print("FAIL vm-battery: oracle fixture refused: %s"
                  % (exc,))
            return 1
        for case in cases:
            step = armed_boot_case(case, args, manifest_path,
                                   manifest, staged[case],
                                   flight)
            if step == 2:
                rc = step
                break
            if step != 0:
                rc = step
    except Exception as exc:
        print("FAIL vm-battery: armed but %s" % (exc,))
        return 1
    finally:
        lease.close()
        if not args.keep:
            shutil.rmtree(work, ignore_errors=True)
        else:
            print("vm-battery: work kept at %s" % (work,))
    return rc


# -- pytest entry points ------------------------------------------

def test_self_test_unarmed(tmp_path):
    assert run_self_test(work=str(tmp_path / "self"))


def _stub_toolchain(tmp_path):
    """Fake cargo/rustc recording argv, cwd, and toolchain env."""
    bindir = tmp_path / "bin"
    bindir.mkdir()
    log = tmp_path / "calls.log"
    (bindir / "cargo").write_text(
        "#!/bin/sh\n"
        "echo \"cargo pwd=$(pwd) argv=$* "
        "rustup=${RUSTUP_TOOLCHAIN-unset}\" >> \"%s\"\n"
        "if [ \"$1\" = \"metadata\" ]; then\n"
        # Faithful miniature of cargo target-dir
        # resolution: the build env overrides win in
        # cargo's precedence order, else the manifest
        # dir's in-tree target dir.
        "  dir=\"\"\n"
        "  prev=\"\"\n"
        "  for arg in \"$@\"; do\n"
        "    if [ \"$prev\" = \"--manifest-path\" ]; then\n"
        "      dir=$(dirname \"$arg\")\n"
        "    fi\n"
        "    prev=\"$arg\"\n"
        "  done\n"
        "  if [ -n \"${CARGO_BUILD_TARGET_DIR:-}\" ]; then\n"
        "    target=\"$CARGO_BUILD_TARGET_DIR\"\n"
        "  elif [ -n \"${CARGO_TARGET_DIR:-}\" ]; then\n"
        "    target=\"$CARGO_TARGET_DIR\"\n"
        "  else\n"
        "    target=\"$dir/target\"\n"
        "  fi\n"
        "  printf '{\"target_directory\":\"%%s\"}\\n' \"$target\"\n"
        "  exit 0\n"
        "fi\n"
        "if [ \"$1\" = \"build\" ]; then\n"
        # Faithful miniature of cargo's executable report:
        # the build env overrides win in cargo's precedence
        # order, and a target triple qualifies the bindir
        # below the reported base. Both owned binaries are
        # reported; the caller selects its own.
        "  if [ -n \"${CARGO_BUILD_TARGET_DIR:-}\" ]; then\n"
        "    base=\"$CARGO_BUILD_TARGET_DIR\"\n"
        "  elif [ -n \"${CARGO_TARGET_DIR:-}\" ]; then\n"
        "    base=\"$CARGO_TARGET_DIR\"\n"
        "  else\n"
        "    base=\"$(pwd)/target\"\n"
        "  fi\n"
        "  if [ -n \"${CARGO_BUILD_TARGET:-}\" ]; then\n"
        "    bindir=\"$base/$CARGO_BUILD_TARGET/release\"\n"
        "  else\n"
        "    bindir=\"$base/release\"\n"
        "  fi\n"
        "  printf '{\"reason\":\"compiler-artifact\","
        "\"package_id\":\"path+file:///stub/memveil#memveil@0.3.0\","
        "\"manifest_path\":\"%%s/Cargo.toml\","
        "\"target\":{\"kind\":[\"bin\"],\"name\":\"memveil\"},"
        "\"executable\":\"%%s/memveil\",\"fresh\":true}\\n' "
        "\"$(pwd)\" \"$bindir\"\n"
        "  printf '{\"reason\":\"compiler-artifact\","
        "\"package_id\":\"path+file:///stub/consumer"
        "#memveil-stress-consumer@0.0.0\","
        "\"manifest_path\":\"%%s/Cargo.toml\","
        "\"target\":{\"kind\":[\"bin\"],\"name\":\"stress-consume\"},"
        "\"executable\":\"%%s/stress-consume\",\"fresh\":true}\\n' "
        "\"$(pwd)\" \"$bindir\"\n"
        "fi\n"
        "echo \"cargo-stub 0.0.0\"\n"
        "exit ${STUB_CARGO_EXIT:-0}\n" % log)
    (bindir / "rustc").write_text(
        "#!/bin/sh\n"
        "echo \"rustc argv=$* "
        "rustup=${RUSTUP_TOOLCHAIN-unset}\" >> \"%s\"\n"
        "echo \"rustc-stub 0.0.0\"\n"
        "exit 0\n" % log)
    os.chmod(bindir / "cargo", 0o755)
    os.chmod(bindir / "rustc", 0o755)
    return bindir, log


def _stub_repo(tmp_path):
    repo = tmp_path / "repo"
    (repo / "target" / "release").mkdir(parents=True)
    (repo / "target" / "release" / "memveil").write_text("elf")
    return repo


def _fake_release_repo(root, artifacts, target="target"):
    """Stub release layout: manifest-pinned binary plus OUT_DIR objects."""
    out_dir = os.path.join(
        root, target, "release", "build", "memveil",
        "unit0", "out")
    os.makedirs(out_dir, exist_ok=True)
    blobs = {}
    for channel, body in artifacts.items():
        path = os.path.join(out_dir, "memveil-ebpf-" + channel)
        with open(path, "wb") as handle:
            handle.write(body)
        blobs[channel] = hashlib.sha256(body).hexdigest()
    script = os.path.join(root, target, "release", "memveil")
    with open(script, "w") as handle:
        handle.write("#!/bin/sh\n"
                     "if [ \"$1\" = \"--embedded-manifest\" ]; then\n"
                     "printf '%s'\n"
                     "exit 0\nfi\nexit 2\n"
                     % "".join("%s %s\\n" % (channel, blobs[channel])
                               for channel in ("attempt", "lifecycle",
                                             "copy", "journal",
                                             "direct-map", "lifetimes")))
    os.chmod(script, 0o755)
    prof_dir = os.path.join(root, "profiles")
    os.makedirs(prof_dir, exist_ok=True)
    shutil.copyfile(str(REPO / core.PROFILE_REL),
                    os.path.join(prof_dir,
                                 "linux-x86_64-7.0-reference.json"))
    lock_dir = os.path.join(root, "tests", "vm")
    os.makedirs(lock_dir, exist_ok=True)
    shutil.copyfile(str(REPO / "tests" / "vm" / "kernels.lock.json"),
                    os.path.join(lock_dir, "kernels.lock.json"))
    return blobs


_FAKE_BODIES = {"attempt": b"fake-attempt-elf",
                "lifecycle": b"fake-lifecycle-elf",
                "copy": b"fake-copy-elf",
                "journal": b"fake-journal-elf",
                "direct-map": b"fake-direct-map-elf",
                "lifetimes": b"fake-lifetimes-elf"}


def test_build_release_honors_cargo_target_dir(tmp_path, monkeypatch):
    bindir, log = _stub_toolchain(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    target = tmp_path / "elsewhere"
    (target / "release").mkdir(parents=True)
    binary = target / "release" / "memveil"
    binary.write_text("elsewhere-elf")
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("CARGO_TARGET_DIR", str(target))
    monkeypatch.delenv("CARGO_BUILD_TARGET_DIR", raising=False)
    monkeypatch.setattr(score, "assert_clean_tree",
                        lambda repo_arg: "e" * 40)
    stamp = core.build_release(str(repo))
    assert stamp["binary"] == str(binary), stamp
    assert stamp["binary_sha256"] == hashlib.sha256(
        b"elsewhere-elf").hexdigest(), stamp


def test_cargo_target_dir_honors_build_env_override(
        tmp_path, monkeypatch):
    alt = tmp_path / "build-env-target"
    alt.mkdir()
    monkeypatch.setenv("CARGO_BUILD_TARGET_DIR", str(alt))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    assert score.cargo_target_dir(str(REPO)) == str(alt)


def test_cargo_target_dir_honors_config_target_dir(
        tmp_path, monkeypatch):
    proj = tmp_path / "cfgproj"
    (proj / "src").mkdir(parents=True)
    (proj / ".cargo").mkdir(parents=True)
    (proj / "Cargo.toml").write_text(
        "[package]\nname = \"cfgproj\"\nversion = \"0.0.0\"\n"
        "edition = \"2021\"\n")
    (proj / "src" / "main.rs").write_text("fn main() {}\n")
    alt = tmp_path / "cfg-target"
    (proj / ".cargo" / "config.toml").write_text(
        "[build]\ntarget-dir = \"%s\"\n" % alt)
    monkeypatch.delenv("CARGO_BUILD_TARGET_DIR", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    assert score.cargo_target_dir(str(proj)) == str(alt)


def test_build_release_binds_reported_target_dir(
        tmp_path, monkeypatch):
    bindir, _log = _stub_toolchain(tmp_path)
    repo = tmp_path / "repo"
    repo.mkdir()
    target = tmp_path / "reported"
    (target / "release").mkdir(parents=True)
    binary = target / "release" / "memveil"
    binary.write_text("reported-elf")
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("CARGO_BUILD_TARGET_DIR", str(target))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(score, "assert_clean_tree",
                        lambda repo_arg: "e" * 40)
    stamp = core.build_release(str(repo))
    assert stamp["binary"] == str(binary), stamp
    assert stamp["binary_sha256"] == hashlib.sha256(
        b"reported-elf").hexdigest(), stamp


def test_build_release_binds_reported_executable_under_target_triple(
        tmp_path, monkeypatch):
    bindir, _log = _stub_toolchain(tmp_path)
    repo = tmp_path / "repo"
    triple = "x86_64-unknown-linux-test"
    qualified = repo / "target" / triple / "release"
    qualified.mkdir(parents=True)
    (qualified / "memveil").write_text("qualified-elf")
    stale = repo / "target" / "release" / "memveil"
    stale.parent.mkdir(parents=True)
    stale.write_text("stale-elf")
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("CARGO_BUILD_TARGET", triple)
    monkeypatch.delenv("CARGO_BUILD_TARGET_DIR", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(score, "assert_clean_tree",
                        lambda repo_arg: "e" * 40)
    stamp = core.build_release(str(repo))
    assert stamp["binary"] == str(qualified / "memveil"), stamp
    assert stamp["binary_sha256"] == hashlib.sha256(
        b"qualified-elf").hexdigest(), stamp


def test_build_consumer_binds_reported_executable_under_target_triple(
        tmp_path, monkeypatch):
    bindir, _log = _stub_toolchain(tmp_path)
    consumer_home = tmp_path / "consumer"
    triple = "x86_64-unknown-linux-test"
    qualified = consumer_home / "target" / triple / "release"
    qualified.mkdir(parents=True)
    (qualified / "stress-consume").write_text(
        "qualified-consumer-elf")
    stale = consumer_home / "target" / "release" \
        / "stress-consume"
    stale.parent.mkdir(parents=True)
    stale.write_text("stale-elf")
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("CARGO_BUILD_TARGET", triple)
    monkeypatch.delenv("CARGO_BUILD_TARGET_DIR", raising=False)
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(score, "CONSUMER_DIR",
                        str(consumer_home))
    monkeypatch.setattr(score, "CONSUMER_RELEASE", str(stale))
    built = score.build_consumer()
    assert built["path"] == str(
        qualified / "stress-consume"), built
    assert built["sha256"] == hashlib.sha256(
        b"qualified-consumer-elf").hexdigest(), built


def test_consumer_run_uses_explicit_binary(tmp_path):
    exe = tmp_path / "fake-consume"
    exe.write_text("#!/bin/sh\necho explicit-consumer-ok\n")
    os.chmod(exe, 0o755)
    proc = consumer_run(["--self-check"], binary=str(exe))
    assert proc.returncode == 0 \
        and "explicit-consumer-ok" in proc.stdout, \
        (proc.returncode, proc.stdout[-200:])


def test_offline_layout_checks_use_explicit_binary(tmp_path):
    pairs = {}
    for name in ("c9", "test"):
        pairs[name] = {}
        for channel in ("lc", "cp"):
            pairs[name][channel] = {"path": "/w/never.o",
                                    "sha256": "0" * 64}
    assert self_test_layouts(
        str(tmp_path), pairs, binary="/bin/false") is False


def test_self_test_consumer_build_validates_built_binary(
        tmp_path, monkeypatch):
    fixture = REPO / "tests/vm/fixtures/aya/" \
        "swiotlb_lifecycle.bpf.o"
    want = sha_file(str(fixture))
    exe = tmp_path / "built-consume"
    exe.write_text(
        "#!/bin/sh\n"
        "if [ \"$1\" = \"--self-check\" ]; then\n"
        "  echo ok\n"
        "  exit 0\n"
        "fi\n"
        "echo \"sha256: %s\"\n"
        "exit 0\n" % want)
    os.chmod(exe, 0o755)
    monkeypatch.setattr(
        score, "build_consumer", lambda: {
            "path": str(exe), "sha256": sha_file(str(exe)),
            "build": {"locked": {"aya": "0.14.0",
                                 "aya-obj": "0.3.0"}}})
    monkeypatch.setattr(score, "CONSUMER_RELEASE",
                        str(tmp_path / "missing-consume"))
    ok, path = self_test_consumer_build()
    assert ok is True and path == str(exe), (ok, path)


def test_build_consumer_binds_reported_target_dir(
        tmp_path, monkeypatch):
    bindir, _log = _stub_toolchain(tmp_path)
    consumer_home = tmp_path / "consumer"
    stale_dir = consumer_home / "target" / "release"
    stale_dir.mkdir(parents=True)
    stale = stale_dir / "stress-consume"
    stale.write_text("stale-elf")
    target = tmp_path / "consumer-target"
    (target / "release").mkdir(parents=True)
    binary = target / "release" / "stress-consume"
    binary.write_text("reported-consumer-elf")
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("CARGO_BUILD_TARGET_DIR", str(target))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(score, "CONSUMER_DIR",
                        str(consumer_home))
    monkeypatch.setattr(score, "CONSUMER_RELEASE", str(stale))
    built = score.build_consumer()
    assert built["path"] == str(binary), built
    assert built["sha256"] == hashlib.sha256(
        b"reported-consumer-elf").hexdigest(), built


def test_reported_executable_rejects_dotdot_escape(
        tmp_path, monkeypatch):
    import pytest
    target = tmp_path / "target"
    (target / "release").mkdir(parents=True)
    monkeypatch.setattr(
        score, "cargo_target_dir",
        lambda manifest_dir, env=None: str(target))
    evil = os.path.join(
        str(target), "release", "..", "..",
        "evil", "stress-consume")
    with pytest.raises(ValueError):
        score.reported_executable_under_target_dir(
            evil, str(tmp_path), {})


def test_reported_executable_rejects_symlink_escape(
        tmp_path, monkeypatch):
    import pytest
    target = tmp_path / "target"
    (target / "release").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.mkdir()
    (target / "release" / "link").symlink_to(
        outside, target_is_directory=True)
    monkeypatch.setattr(
        score, "cargo_target_dir",
        lambda manifest_dir, env=None: str(target))
    evil = str(target / "release" / "link"
               / "stress-consume")
    with pytest.raises(ValueError):
        score.reported_executable_under_target_dir(
            evil, str(tmp_path), {})


def test_reported_executable_accepts_nested_target_path(
        tmp_path, monkeypatch):
    target = tmp_path / "target"
    (target / "release").mkdir(parents=True)
    monkeypatch.setattr(
        score, "cargo_target_dir",
        lambda manifest_dir, env=None: str(target))
    for binary in (
            str(target / "release" / "stress-consume"),
            str(target / "x86_64-unknown-linux-gnu"
                 / "release" / "stress-consume")):
        assert score.reported_executable_under_target_dir(
            binary, str(tmp_path), {}) == binary, binary


def test_armed_preparation_stages_consumer_under_work(
        tmp_path, monkeypatch):
    bindir, _log = _stub_toolchain(tmp_path)
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    fake = tmp_path / "fake-alt-prep"
    # An alternate target outside the shared tree (the
    # guest's /tmp is a private overlay): handing the
    # guest the host build path would hide the bytes.
    alt = tmp_path / "host-tmp" / "alt-target"
    _fake_release_repo(str(fake), _FAKE_BODIES,
                       target=str(alt))
    consumer_home = fake / "consumer"
    (alt / "release" / "stress-consume").write_text(
        "alt-consumer-elf")
    stale = consumer_home / "target" / "release" \
        / "stress-consume"
    stale.parent.mkdir(parents=True)
    stale.write_text("stale-elf")
    monkeypatch.setenv("CARGO_BUILD_TARGET_DIR", str(alt))
    monkeypatch.delenv("CARGO_TARGET_DIR", raising=False)
    monkeypatch.setattr(score, "CONSUMER_DIR",
                        str(consumer_home))
    monkeypatch.setattr(score, "CONSUMER_RELEASE", str(stale))
    monkeypatch.setattr(score, "assert_clean_tree",
                        lambda repo_arg: "e" * 40)
    monkeypatch.setattr(score, "launch_build",
                        lambda repo: {"source_commit": "e" * 40,
                                      "tree_clean": True})
    work = tmp_path / "work"
    work.mkdir()
    prep = prepare_armed_inputs(
        str(fake), str(work), ["matrix"], ["test"], "",
        runner_commit="e" * 40)
    assert prep["release"]["binary"] == str(
        alt / "release" / "memveil"), prep["release"]
    assert prep["inputs"]["binary"]["sha256"] \
        == prep["release"]["binary_sha256"]
    consumer = prep["consumer"]
    assert consumer["path"].startswith(
        str(work) + os.sep), consumer
    assert consumer["sha256"] == hashlib.sha256(
        b"alt-consumer-elf").hexdigest(), consumer
    with open(consumer["path"], "rb") as handle:
        assert handle.read() == b"alt-consumer-elf"
    doc = json.loads(open(
        prep["staged"]["matrix"], "rb").read().decode("utf-8"))
    for key in ("consumer", "binary", "lc", "cp",
                "attempt", "profile"):
        assert doc[key]["path"].startswith(
            str(work) + os.sep), (key, doc[key])
    assert doc["consumer"]["path"] == consumer["path"], doc
    assert doc["consumer"]["sha256"] \
        == consumer["sha256"], doc
    assert core.verify_input_manifest(
        prep["manifest"], consumer["path"]) == []


def test_materialize_stages_built_binary(tmp_path):
    fake = str(tmp_path / "fake-target-dir")
    _fake_release_repo(fake, _FAKE_BODIES, target="elsewhere")
    binary = os.path.join(fake, "elsewhere", "release", "memveil")
    built = {"binary": binary,
             "binary_sha256": sha_file(binary)}
    saved, score.launch_build = score.launch_build, \
        lambda repo: {"source_commit": "a" * 40,
                      "tree_clean": True}
    try:
        inputs = core.materialize(
            fake, str(tmp_path / "built-inputs"), built=built)
    finally:
        score.launch_build = saved
    assert inputs["binary"]["sha256"] == built["binary_sha256"]
    with open(inputs["binary"]["path"], "rb") as handle:
        staged = handle.read()
    with open(binary, "rb") as handle:
        assert staged == handle.read()


def test_materialize_refuses_swapped_staged_binary(tmp_path):
    fake = str(tmp_path / "fake-swapped")
    _fake_release_repo(fake, _FAKE_BODIES)
    binary = os.path.join(fake, "target", "release", "memveil")
    built = {"binary": binary,
             "binary_sha256": "0" * 64}
    saved, score.launch_build = score.launch_build, \
        lambda repo: {"source_commit": "a" * 40,
                      "tree_clean": True}
    try:
        try:
            core.materialize(
                fake, str(tmp_path / "swapped-inputs"), built=built)
        except ValueError as exc:
            assert "successful build" in str(exc), exc
        else:
            raise AssertionError("swapped staged bytes passed")
    finally:
        score.launch_build = saved


def test_build_release_uses_pinned_locked_recipe(tmp_path, monkeypatch):
    bindir, log = _stub_toolchain(tmp_path)
    repo = _stub_repo(tmp_path)
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("RUSTUP_TOOLCHAIN", "session-override")
    monkeypatch.setattr(score, "assert_clean_tree",
                        lambda repo_arg: "e" * 40)
    stamp = core.build_release(str(repo))
    calls = log.read_text().splitlines()
    assert calls[0] == "cargo pwd=%s argv=build --release --locked " \
        "--message-format=json rustup=unset" % repo, calls
    assert stamp["source_commit"] == "e" * 40, stamp
    assert stamp["tree_clean"] is True, stamp


def test_build_release_refuses_before_building(tmp_path, monkeypatch):
    bindir, log = _stub_toolchain(tmp_path)
    repo = _stub_repo(tmp_path)
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    def dirty(repo_arg):
        raise ValueError("refusing dirty tree at " + "d" * 40)
    monkeypatch.setattr(score, "assert_clean_tree", dirty)
    try:
        core.build_release(str(repo))
    except ValueError as exc:
        assert "dirty" in str(exc), exc
    else:
        raise AssertionError("dirty tree reached the build")
    assert not log.exists(), "no cargo call on a dirty tree"


def test_build_release_reports_build_failure(tmp_path, monkeypatch):
    bindir, log = _stub_toolchain(tmp_path)
    repo = _stub_repo(tmp_path)
    monkeypatch.setenv("PATH", "%s%s%s" % (
        bindir, os.pathsep, os.environ.get("PATH", "")))
    monkeypatch.setenv("STUB_CARGO_EXIT", "101")
    monkeypatch.setattr(score, "assert_clean_tree",
                        lambda repo_arg: "e" * 40)
    try:
        core.build_release(str(repo))
    except ValueError as exc:
        assert "release build failed" in str(exc), exc
    else:
        raise AssertionError("failed build passed")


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


def _frozen_record3_per_op():
    return json.loads(SPEC.read_text())["n"]["per_op"]


def test_record3_witness_accepts_verified_run(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=1 witness copy=map copied=1024 verified=1024",
    ])
    assert check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_record3_per_op()) == []


def test_record3_witness_flags_missing_entries(tmp_path):
    ops = _witness_ops_log(tmp_path, [])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_record3_per_op())
    assert any("lacks executed-copy witness" in reason
               for reason in bad), bad


def test_record3_witness_flags_unverified_bytes(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=1 witness copy=map copied=1024 verified=512",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_record3_per_op())
    assert any("verified" in reason for reason in bad), bad


def test_record3_witness_flags_sum_mismatch(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=1 witness copy=map copied=1024 verified=1024",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 512), "r3",
        per_op=_frozen_record3_per_op())
    assert any("witnessed-executed" in reason
               for reason in bad), bad


def test_record3_witness_flags_swapped_sizes(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=0 witness copy=map copied=1024 verified=1024",
        "op=1 mapping=1 witness copy=map copied=4096 verified=4096",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_record3_per_op())
    assert any("op 0" in reason and "witness" in reason
               for reason in bad), bad


def test_record3_witness_flags_wrong_mapping(tmp_path):
    ops = _witness_ops_log(tmp_path, [
        "op=0 mapping=1 witness copy=map copied=4096 verified=4096",
        "op=1 mapping=0 witness copy=map copied=1024 verified=1024",
    ])
    bad = check_record3_witness(
        ops, _witness_copy_events(4096, 1024), "r3",
        per_op=_frozen_record3_per_op())
    assert any("op 0" in reason and "witness" in reason
               for reason in bad), bad


def test_armed_battery():
    import pytest
    if os.environ.get(ARM_ENV) != "1":
        pytest.skip("battery armed run needs MEMVEIL_VM_BATTERY=1")

    class Args:
        pass
    args = Args()
    raw = os.environ.get("MV_BATTERY_CASE", "")
    args.case = [item for item in raw.split(";") if item]
    args.out = os.environ.get(
        "MV_BATTERY_OUT",
        str(REPO / "build" / "vm" / "battery"))
    args.keep = os.environ.get("MV_BATTERY_KEEP", "") == "1"
    args.expect_release = os.environ.get(
        "MV_BATTERY_EXPECT_RELEASE", "")
    assert armed_run(args) == 0


def _wrapper_battery_body():
    """The suite_battery text the offline wrapper dispatches."""
    text = (REPO / "tools" / "test").read_text()
    start = text.index("suite_battery() {")
    end = text.index("\n}\n", start)
    return text[start:end]


def test_offline_wrapper_excludes_armed_under_inherited_env(
        tmp_path, monkeypatch):
    body = _wrapper_battery_body()
    assert "test_battery.py" in body, body
    assert "test_armed_battery" in body and (
        "deselect" in body
        or "not test_armed_battery" in body), body
    # Functionally: the wrapper's exclusion keeps the armed
    # test uncollected even with the arming var inherited,
    # so the offline suite can never boot a guest.
    monkeypatch.setenv(ARM_ENV, "1")
    proc = subprocess.run(
        [sys.executable, "-m", "pytest",
         str(REPO / "tests" / "vm" / "test_battery.py"),
         "--collect-only", "-q",
         "-k", "not test_armed_battery"],
        capture_output=True, text=True, timeout=120,
        cwd=str(REPO))
    assert proc.returncode == 0, proc.stderr[-500:]
    assert "test_armed_battery" not in proc.stdout, \
        proc.stdout[-500:]


def test_offline_wrapper_clears_arming_var(monkeypatch):
    body = _wrapper_battery_body()
    assert "env -u %s" % ARM_ENV in body, body
    # Functionally: with the arming variable cleared the
    # way the wrapper clears it, the armed entry point
    # skips even under an explicit selection — so offline
    # safety never depends on the test's name.
    monkeypatch.setenv(ARM_ENV, "1")
    env = dict(os.environ)
    env.pop(ARM_ENV, None)
    proc = subprocess.run(
        [sys.executable, "-m", "pytest",
         "%s::test_armed_battery"
         % (REPO / "tests" / "vm" / "test_battery.py"),
         "-q"],
        capture_output=True, text=True, timeout=120,
        cwd=str(REPO), env=env)
    assert proc.returncode == 0, proc.stderr[-500:]
    assert "1 skipped" in proc.stdout, proc.stdout[-500:]


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--case", action="append", default=[])
    parser.add_argument("--out", default="")
    parser.add_argument("--keep", action="store_true")
    parser.add_argument("--expect-release", default="",
                        help="refuse unless the guest release "
                             "matches (must equal the pin)")
    args = parser.parse_args(argv)
    if args.self_test or (not args.case and not args.out):
        return 0 if run_self_test() else 1
    return armed_run(args)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
