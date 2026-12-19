#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Self-tests for the committed shared-buffers campaign judge.

Each workload's synthetic baseline judges PASS, and each
retained wrong-holder mutant M1-M20 judges FAIL with its
frozen kill assertion. Baselines mirror shipping ledger
shapes (evidence handles, verdict vocabulary, quality
blocks) without a guest.
"""

import json
import os
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import buffers_judge as judge

INO_A = 1001
INO_B = 1002


def make_fact(kind, ino, ordinal, verdict, token=None,
              generation=0, entry=100, span=10):
    if kind == judge.KIND_SCAN:
        evidence = "bfs-%s-%d-%d" % (verdict, ino, ordinal)
    else:
        # buf()/edge() stamp the numeric-kind handle below.
        evidence = "pending"
    return {
        "evidence_id": evidence,
        "source_id": judge.SOURCE,
        "kind": kind,
        "direction": verdict,
        "object_token": ({"present": True, "value": token,
                           "reason": ""}
                          if token is not None else
                          {"present": False, "value": None,
                           "reason": ""}),
        "generation": generation,
        "offset": ino,
        "observed_start": entry,
        "observed_end": entry + span,
        "_seq": ordinal,
    }


def buf(kind_num, ino, ordinal, verdict, token=None,
        generation=0, entry=100):
    fact = make_fact(judge.KIND_BUFFER, ino, ordinal, verdict,
                     token, generation, entry)
    fact["evidence_id"] = "bfb-%d-%d-%d" % (kind_num, ino,
                                            ordinal)
    return fact


def edge(kind_num, ino, ordinal, verdict, token, entry=100,
         generation=1, native_result=0):
    fact = make_fact(judge.KIND_EDGE, ino, ordinal, verdict,
                     token, generation, entry)
    fact["evidence_id"] = "bfe-%d-%d-%d" % (kind_num, ino,
                                            ordinal)
    fact["native_result"] = native_result
    return fact


def scan(ino, ordinal, verdict, token, generation, entry=100,
         length_bytes=4096):
    fact = make_fact(judge.KIND_SCAN, ino, ordinal, verdict,
                     token, generation, entry)
    fact["length_bytes"] = length_bytes
    return fact


def make_object(token, generation, state, lifecycle=None):
    return {
        "object_token": token,
        "generation": generation,
        "object_class": "dmabuf",
        "namespace": "session_token",
        "origin_source": judge.SOURCE,
        "lifecycle_status": lifecycle or state,
        "state": state,
        "state_evidence": ["bfl-%s-%d" % (token, generation)],
    }


def make_session(objects, lossy=False):
    if lossy:
        status, reason, detail = "partial", "quarantined", "partial"
    else:
        status, reason, detail = "available", "none", \
            "complete_for_scope"
    quality = [{"status": detail, "loss": 0}] + [
        {"status": "complete_for_scope", "loss": 0}] * 4
    return {
        "exposure": {
            "sources": [{
                "source_id": judge.SOURCE,
                "capability": "shared-buffers",
                "status": status,
                "reason": reason,
                "quality": quality,
            }],
            "objects": objects,
        }
    }


WITNESS_W1 = """\
B6_ALLOC heap=system len=4096 fd_ok=1
B6_FSTAT ino=1001
B6_MMAP pid=11 result=0
B6_MMAP pid=12 result=0
B6_CLOSE pid=11 order=1 t=170
B6_AFTER_CLOSE pid=12 value=a5 retained=1
B6_CLOSE pid=12 order=2 t=175
B6_DONE exit=0
"""

TRACEFS_W1 = """\
dma_buf_export 1
dma_buf_fd 1
dma_buf_get 0
dma_buf_put 0
"""


def baseline_w1():
    facts = [
        buf(judge.K_EXPORT, INO_A, 1, "born", "tok-1", 1, 100),
        buf(judge.K_FD_INSTALL, INO_A, 2, "alloc-confirmed",
            "tok-1", 1, 120),
        buf(judge.K_MMAP, INO_A, 3, "use-observed", "tok-1", 1,
            140),
        buf(judge.K_MMAP, INO_A, 4, "use-observed", "tok-1", 1,
            160),
        buf(judge.K_RELEASE, INO_A, 5, "released", "tok-1", 1,
            180),
    ]
    session = make_session([make_object("tok-1", 1, "released")])
    witness = judge.parse_witness(_write_temp(WITNESS_W1))
    tracefs = judge.parse_tracefs(_write_temp(TRACEFS_W1))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


def baseline_w2():
    facts = [
        buf(judge.K_EXPORT, INO_A, 1, "born", "tok-1", 1, 100),
        buf(judge.K_FD_INSTALL, INO_A, 2, "alloc-confirmed",
            "tok-1", 1, 120),
        buf(judge.K_GET, INO_A, 3, "importer-ref", "tok-1", 1,
            140),
        edge(judge.K_ATTACH, INO_A, 4, "edge-attached-dynamic",
             "tok-9", 150),
        edge(judge.K_MAP, INO_A, 5, "edge-mapped", "tok-9", 160),
        edge(judge.K_UNMAP, INO_A, 6, "edge-unmapped", "tok-9",
             170),
        edge(judge.K_DETACH, INO_A, 7, "edge-detached", "tok-9",
             180),
        buf(judge.K_PUT, INO_A, 8, "importer-ref", "tok-1", 1,
            190),
        buf(judge.K_RELEASE, INO_A, 9, "released", "tok-1", 1,
            200),
    ]
    session = make_session(
        [make_object("tok-1", 1, "released")])
    witness_text = ("B6_ALLOC heap=system len=4096 fd_ok=1\n"
                    "B6_FSTAT ino=1001\n"
                    "B6_ATTACH_CYCLE trigger=ok\n"
                    "B6_DONE exit=0\n")
    oracle_text = ("memveil_dmabuf_oracle: op=get outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=attach outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=map outcome=ok "
                   "count=1 nents=2\n"
                   "memveil_dmabuf_oracle: op=unmap outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=detach outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=put outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: scenario=w2 "
                   "mode=dynamic balanced=1\n")
    witness = judge.parse_witness(_write_temp(witness_text))
    oracle = judge.parse_oracle(_write_temp(oracle_text))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 1\ndma_buf_fd 1\ndma_buf_get 1\n"
        "dma_buf_put 1\ndma_buf_dynamic_attach 1\n"))
    return session, facts, witness, oracle, tracefs


def baseline_w3():
    facts = [
        # The C2 typed unknown keeps its token (frozen
        # "never positive, never zero"); the exemption in
        # nothing-minted covers exactly this fact.
        buf(judge.K_EXPORT, 2001, 1, "unknown-origin", "tok-1",
            1),
        buf(judge.K_FD_INSTALL, 2001, 2, "unknown-unjoined-fd"),
        buf(judge.K_MMAP, 2001, 3, "unknown-unlinked-use"),
        buf(judge.K_RELEASE, 2001, 4,
            "unknown-unlinked-release"),
    ]
    session = make_session([])
    witness = judge.parse_witness(_write_temp(
        "B6_ALLOC heap=udmabuf len=4096 fd_ok=1\n"
        "B6_FSTAT ino=2001\n"
        "B6_MMAP pid=11 result=0\n"
        "B6_DONE exit=0\n"))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 1\ndma_buf_fd 1\ndma_buf_get 0\n"
        "dma_buf_put 0\n"))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


def baseline_w4():
    facts = []
    ordinal = 1
    for token, ino in (("tok-1", INO_A), ("tok-2", INO_B)):
        facts.append(buf(judge.K_EXPORT, ino, ordinal, "born",
                         token, 1, 100))
        ordinal += 1
        facts.append(buf(judge.K_FD_INSTALL, ino, ordinal,
                         "alloc-confirmed", token, 1, 120))
        ordinal += 1
    for round in range(3):
        for token, ino in (("tok-1", INO_A), ("tok-2", INO_B)):
            # Production scan ordinals carry the scan index
            # (index * 1000000 + row), which the per-scan
            # cardinality check decodes.
            facts.append(scan(ino, round * 1000000 + ordinal,
                              "scan-agree", token, 1,
                              200 + round * 20))
            ordinal += 1
    for token, ino in (("tok-1", INO_A), ("tok-2", INO_B)):
        facts.append(buf(judge.K_RELEASE, ino, ordinal,
                         "released", token, 1, 300))
        ordinal += 1
    session = make_session([make_object("tok-1", 1, "released"),
                            make_object("tok-2", 1, "released")])
    witness = judge.parse_witness(_write_temp(
        "B6_ALLOC heap=system len=4096 fd_ok=1\n"
        "B6_FSTAT ino=1001\n"
        "B6_ALLOC heap=system len=4096 fd_ok=1\n"
        "B6_FSTAT ino=1002\n"
        "B6_DONE exit=0\n"))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 2\ndma_buf_fd 2\ndma_buf_get 0\n"
        "dma_buf_put 0\n"))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


def baseline_w2s():
    facts = [
        buf(judge.K_EXPORT, INO_A, 1, "born", "tok-1", 1, 100),
        buf(judge.K_FD_INSTALL, INO_A, 2, "alloc-confirmed",
            "tok-1", 1, 120),
        buf(judge.K_GET, INO_A, 3, "importer-ref", "tok-1", 1,
            140),
        edge(judge.K_ATTACH, INO_A, 4, "edge-attached",
             "tok-9", 150),
        edge(judge.K_MAP, INO_A, 5, "edge-mapped", "tok-9", 160),
        edge(judge.K_UNMAP, INO_A, 6, "edge-unmapped", "tok-9",
             170),
        edge(judge.K_DETACH, INO_A, 7, "edge-detached", "tok-9",
             180),
        buf(judge.K_PUT, INO_A, 8, "importer-ref", "tok-1", 1,
            190),
        buf(judge.K_RELEASE, INO_A, 9, "released", "tok-1", 1,
            200),
    ]
    session = make_session(
        [make_object("tok-1", 1, "released")])
    witness_text = ("B6_ALLOC heap=system len=4096 fd_ok=1\n"
                    "B6_FSTAT ino=1001\n"
                    "B6_ATTACH_CYCLE trigger=ok\n"
                    "B6_DONE exit=0\n")
    oracle_text = ("memveil_dmabuf_oracle: op=get outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=attach outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=map outcome=ok "
                   "count=1 nents=2\n"
                   "memveil_dmabuf_oracle: op=unmap outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=detach outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: op=put outcome=ok "
                   "count=1\n"
                   "memveil_dmabuf_oracle: scenario=w2-static "
                   "mode=static balanced=1\n")
    witness = judge.parse_witness(_write_temp(witness_text))
    oracle = judge.parse_oracle(_write_temp(oracle_text))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 1\ndma_buf_fd 1\ndma_buf_get 1\n"
        "dma_buf_put 1\ndma_buf_dynamic_attach 1\n"))
    return session, facts, witness, oracle, tracefs


def baseline_wpre():
    facts = [
        buf(judge.K_MMAP, INO_A, 1, "use-unknown", "tok-1", 1,
            100),
        buf(judge.K_RELEASE, INO_A, 2, "released", "tok-1", 1,
            200),
    ]
    session = make_session(
        [make_object("tok-1", 1, "released")])
    witness = judge.parse_witness(_write_temp(
        "B6_ALLOC heap=system len=4096 fd_ok=1\n"
        "B6_FSTAT ino=1001\n"
        "B6_MMAP pid=11 result=0\n"
        "B6_CLOSE pid=11 order=1 t=150\n"
        "B6_DONE exit=0\n"))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 0\ndma_buf_fd 0\ndma_buf_get 0\n"
        "dma_buf_put 0\n"))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


def baseline_w5():
    # The held buffer draws one scan put per non-empty scan:
    # two mid-scan puts reach BPF, the close-scan put lands
    # in tracefs only (hooks detached), hence put 3 vs 2.
    facts = [
        buf(judge.K_EXPORT, INO_A, 1, "born", "tok-1", 1, 100),
        buf(judge.K_FD_INSTALL, INO_A, 2, "alloc-confirmed",
            "tok-1", 1, 120),
        buf(judge.K_MMAP, INO_A, 3, "use-failed", "tok-1", 1,
            140),
        buf(judge.K_PUT, INO_A, 4, "importer-ref", "tok-1", 1,
            200),
        buf(judge.K_PUT, INO_A, 5, "importer-ref", "tok-1", 1,
            300),
    ]
    session = make_session([make_object("tok-1", 1, "live")])
    witness = judge.parse_witness(_write_temp(
        "B6_FSTAT ino=1001\nB6_MMAP pid=11 result=-22\n"
        "B6_DONE exit=0\n"))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 1\ndma_buf_fd 1\ndma_buf_get 0\n"
        "dma_buf_put 3\n"))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


def baseline_w6():
    # No kernel recycle: two fresh tokens, both closed.
    facts = [
        buf(judge.K_EXPORT, INO_A, 1, "born", "tok-1", 1, 100),
        buf(judge.K_FD_INSTALL, INO_A, 2, "alloc-confirmed",
            "tok-1", 1, 120),
        buf(judge.K_RELEASE, INO_A, 3, "released", "tok-1", 1,
            140),
        buf(judge.K_EXPORT, INO_B, 4, "born", "tok-2", 1, 200),
        buf(judge.K_FD_INSTALL, INO_B, 5, "alloc-confirmed",
            "tok-2", 1, 220),
        buf(judge.K_RELEASE, INO_B, 6, "released", "tok-2", 1,
            240),
    ]
    session = make_session([make_object("tok-1", 1, "released"),
                            make_object("tok-2", 1, "released")])
    witness = judge.parse_witness(_write_temp(
        "B6_FSTAT ino=1001\nB6_FSTAT ino=1002\nB6_DONE exit=0\n"))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 2\ndma_buf_fd 2\ndma_buf_get 0\n"
        "dma_buf_put 0\n"))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


def baseline_w6_recycled():
    # Kernel recycled the ino: one token, gen steps one,
    # old gen terminal, both gens closed.
    facts = [
        buf(judge.K_EXPORT, INO_A, 1, "born", "tok-1", 1, 100),
        buf(judge.K_FD_INSTALL, INO_A, 2, "alloc-confirmed",
            "tok-1", 1, 120),
        buf(judge.K_RELEASE, INO_A, 3, "released", "tok-1", 1,
            140),
        buf(judge.K_EXPORT, INO_A, 4, "born", "tok-1", 2, 200),
        buf(judge.K_FD_INSTALL, INO_A, 5, "alloc-confirmed",
            "tok-1", 2, 220),
        buf(judge.K_RELEASE, INO_A, 6, "released", "tok-1", 2,
            240),
    ]
    session = make_session([make_object("tok-1", 1, "released"),
                            make_object("tok-1", 2, "released")])
    witness = judge.parse_witness(_write_temp(
        "B6_FSTAT ino=1001\nB6_FSTAT ino=1001\nB6_DONE exit=0\n"))
    tracefs = judge.parse_tracefs(_write_temp(
        "dma_buf_export 2\ndma_buf_fd 2\ndma_buf_get 0\n"
        "dma_buf_put 0\n"))
    return session, facts, witness, {"ops": [], "balanced": []}, \
        tracefs


_TEMPS = []


def _write_temp(text):
    handle, path = tempfile.mkstemp(prefix="judge-baseline-")
    with os.fdopen(handle, "w", encoding="utf-8") as out:
        out.write(text)
    _TEMPS.append(path)
    return path


def teardown_module():
    for path in _TEMPS:
        try:
            os.unlink(path)
        except OSError:
            pass
    del _TEMPS[:]


BASELINES = {"w1": baseline_w1, "w2": baseline_w2,
             "w2s": baseline_w2s, "w3": baseline_w3,
             "w4": baseline_w4, "w5": baseline_w5,
             "w6": baseline_w6, "wpre": baseline_wpre}

# Mutant -> workloads whose baselines feed it.
MUTANT_WORKLOADS = {"M1": ["w1"], "M2": ["w4"], "M3": ["w2"],
                    "M4": ["w1"], "M5": ["w4"], "M6": ["w3"],
                    "M7": ["w2"], "M8": ["w2"],
                    "M9": ["wpre"], "M10": ["wpre"],
                    "M11": ["w4"], "M12": ["w1"],
                    "M13": ["wpre"], "M14": ["wpre"],
                    "M15": ["w2", "w2s"], "M16": ["w2", "w2s"],
                    "M17": ["w4"], "M18": ["w4"],
                    "M19": ["w1", "w4"], "M20": ["w2", "w2s"]}


def test_baselines_pass():
    for workload, build in sorted(BASELINES.items()):
        session, facts, witness, oracle, tracefs = build()
        judgment = judge.judge(workload, session, facts,
                               witness, oracle, tracefs)
        assert judgment.passed(), \
            "%s: %s" % (workload, judgment.failures)


def test_mutants_fail_with_kill_assertion():
    for mutant, workloads in sorted(MUTANT_WORKLOADS.items()):
        for workload in workloads:
            session, facts, witness, oracle, tracefs = \
                BASELINES[workload]()
            clean = judge.judge(workload, session, facts,
                                witness, oracle, tracefs)
            assert clean.passed(), \
                "%s baseline must pass: %s" % (workload,
                                               clean.failures)
            judgment = judge.judge(workload, session, facts,
                                   witness, oracle, tracefs,
                                   mutant)
            assert not judgment.passed(), \
                "%s on %s must FAIL" % (mutant, workload)
            kill = judge.MUTANT_KILLS[mutant]
            assert any(f.startswith(kill)
                       for f in judgment.failures), \
                "%s kill %s missing in %s" % (mutant, kill,
                                              judgment.failures)


def test_lossy_source_fails():
    session, facts, witness, oracle, tracefs = baseline_w1()
    session = make_session([make_object("tok-1", 1, "released")],
                           lossy=True)
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("loss-free")
               for f in judgment.failures)


def test_cli_file_mode():
    session, facts, witness, oracle, tracefs = baseline_w1()
    tmpdir = tempfile.mkdtemp(prefix="judge-cli-")
    session_path = os.path.join(tmpdir, "session.json")
    events_path = os.path.join(tmpdir, "events.ndjson")
    witness_path = os.path.join(tmpdir, "holder.log")
    tracefs_path = os.path.join(tmpdir, "tracefs.counts")
    with open(session_path, "w", encoding="utf-8") as handle:
        json.dump(session, handle)
    with open(events_path, "w", encoding="utf-8") as handle:
        for seq, fact in enumerate(facts, 1):
            event = {"schema_version": "0.1.2",
                     "session_id": "s1", "seq": seq,
                     "ts_ns": fact["observed_end"],
                     "kind": "exposure_fact",
                     "source": {"hook": "buffers:transitions",
                                "backend": "tracing",
                                "profile_id": "p",
                                "measurement": "observed",
                                "correlation": "direct"},
                     "data": {key: value
                              for key, value in fact.items()
                              if not key.startswith("_")}}
            handle.write(json.dumps(event) + "\n")
    with open(witness_path, "w", encoding="utf-8") as handle:
        handle.write(WITNESS_W1)
    with open(tracefs_path, "w", encoding="utf-8") as handle:
        handle.write(TRACEFS_W1)
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "buffers_judge.py")
    proc = subprocess.run(
        [sys.executable, script, "w1", "--session", session_path,
         "--events", events_path, "--witness", witness_path,
         "--tracefs", tracefs_path],
        capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "PASS" in proc.stdout
    proc = subprocess.run(
        [sys.executable, script, "w1", "--session", session_path,
         "--events", events_path, "--witness", witness_path,
         "--tracefs", tracefs_path, "--mutant", "M1"],
        capture_output=True, text=True)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "FAIL" in proc.stdout


def ship_shape_fact(fact):
    """Rewrite one fixture fact into the shipping NDJSON shape."""
    out = dict(fact)
    token = out.get("object_token")
    if isinstance(token, dict):
        out["object_token"] = token.get("value") or ""
    for key in ("generation", "offset", "length_bytes"):
        if key in out:
            out[key] = str(out[key])
    start = out.pop("observed_start", 0)
    end = out.pop("observed_end", start)
    out["observed_interval"] = {"start": str(start),
                                "end": str(end),
                                "uncertainty": "0"}
    return out


def ship_shape_session(session):
    """Rewrite one fixture session into the shipping shape."""
    out = json.loads(json.dumps(session))
    exposure = out.get("exposure", {})
    for obj in exposure.get("objects", []):
        if "generation" in obj:
            obj["generation"] = str(obj["generation"])
    for source in exposure.get("sources", []):
        quality = source.get("quality")
        if isinstance(quality, list):
            channels = {}
            for name, channel in zip(judge.QUALITY_CHANNELS,
                                     quality):
                loss = channel.get("loss")
                channels[name] = {
                    "status": channel.get("status"),
                    "loss_count": (None if loss is None
                                   else str(loss))}
            source["quality"] = channels
    return out


def test_shipping_shape_passes():
    session, facts, witness, oracle, tracefs = baseline_w1()
    session = ship_shape_session(session)
    facts = [ship_shape_fact(fact) for fact in facts]
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures


def test_tracefs_put_correction_has_teeth():
    session, facts, witness, oracle, tracefs = baseline_w5()
    judgment = judge.judge("w5", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures
    # One more tracefs put than BPF plus live-at-close
    # objects means a genuinely missed put: still FAIL.
    tracefs = dict(tracefs, dma_buf_put=4)
    judgment = judge.judge("w5", session, facts, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("tracefs-dma_buf_put-agrees")
               for f in judgment.failures), judgment.failures


def test_w6_recycle_passes():
    session, facts, witness, oracle, tracefs = \
        baseline_w6_recycled()
    judgment = judge.judge("w6", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures


def test_w2_preserves_typed_get_put_and_rejects_reversed_legs():
    session, facts, witness, oracle, tracefs = baseline_w2()
    hook_facts = [f for f in facts if f.get("direction") == "importer-ref"]
    assert len(hook_facts) == 2
    for fact in hook_facts:
        kind = judge.evidence_parts(fact)[1]
        fact["direction"] = {judge.K_GET: "ref-get-observed",
                             judge.K_PUT: "ref-put-observed"}[kind]
    judgment = judge.judge("w2", session, facts, witness, oracle, tracefs)
    assert judgment.passed(), judgment.failures
    hook_facts[0]["direction"], hook_facts[1]["direction"] = (
        hook_facts[1]["direction"], hook_facts[0]["direction"])
    judgment = judge.judge("w2", session, facts, witness, oracle, tracefs)
    assert not judgment.passed()
    assert sum(f.startswith("exact-object-tuple")
               for f in judgment.failures) == 2, judgment.failures


def test_w2_requires_dynamic_on_dynamic_path():
    # On the dynamic oracle path a static verdict fails: the
    # true leg reads dynamic.
    session, facts, witness, oracle, tracefs = baseline_w2()
    static = json.loads(json.dumps(facts))
    for fact in static:
        _, kind, _, _ = judge.evidence_parts(fact)
        if fact.get("kind") == judge.KIND_EDGE \
                and kind == judge.K_ATTACH:
            fact["direction"] = "edge-attached"
    judgment = judge.judge("w2", session, static, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("w2-dynamic-true")
               for f in judgment.failures), judgment.failures


def test_w2s_static_negative_passes():
    # The static oracle path passes with a static verdict
    # (the tracepoint fires, yet the verdict reads static),
    # and a dynamic verdict fails there.
    session, facts, witness, oracle, tracefs = baseline_w2s()
    judgment = judge.judge("w2s", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures
    dynamic = json.loads(json.dumps(facts))
    for fact in dynamic:
        _, kind, _, _ = judge.evidence_parts(fact)
        if fact.get("kind") == judge.KIND_EDGE \
                and kind == judge.K_ATTACH:
            fact["direction"] = "edge-attached-dynamic"
    judgment = judge.judge("w2s", session, dynamic, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("w2s-static-true")
               for f in judgment.failures), judgment.failures


def test_w2_rejects_static_oracle():
    # A static oracle cycle never feeds the dynamic row:
    # the mode check fails even when every step is ok.
    session, facts, witness, _, tracefs = baseline_w2()
    _, _, _, static_oracle, _ = baseline_w2s()
    judgment = judge.judge("w2", session, facts, witness,
                           static_oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("w2-oracle-dynamic-cycle")
               for f in judgment.failures), judgment.failures


def test_m1_first_close_shape_fails_both_ordering_legs():
    # The frozen M1 (release at the literal first-close
    # witness stamp) fails both the last-use leg and the
    # close-stamp leg, while the first-use pair still
    # passes.
    session, facts, witness, oracle, tracefs = baseline_w1()
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, tracefs, "M1")
    assert not judgment.passed()
    assert any(f.startswith("order-last-use-before-release")
               for f in judgment.failures), judgment.failures
    assert any(f.startswith("release-after-last-close-stamp")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("order-kind-4-before-5")
                   for f in judgment.failures), \
        judgment.failures


def test_m2_full_swap_fails_holder_binding_only():
    # The frozen M2 (full ino exchange) keeps both
    # lineages whole and witnessed: continuity and
    # membership pass, holder binding fails.
    session, facts, witness, oracle, tracefs = baseline_w4()
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs, "M2")
    assert not judgment.passed()
    assert any(f.startswith("identity-ino-holder-bound")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("identity-ino-continuity")
                   for f in judgment.failures), \
        judgment.failures
    assert not any(f.startswith("identity-ino-witnessed")
                   for f in judgment.failures), \
        judgment.failures


def test_m2_single_row_swap_still_fails():
    # A partial swap (one row carries the other's ino)
    # still fails continuity: the new leg adds binding
    # without weakening the old one.
    session, facts, witness, oracle, tracefs = baseline_w4()
    swapped = json.loads(json.dumps(facts))
    for fact in swapped:
        if judge.token_of(fact) == "tok-1":
            fact["offset"] = INO_B
            break
    judgment = judge.judge("w4", session, swapped, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("identity-ino-continuity")
               for f in judgment.failures), judgment.failures


def test_w4_tracefs_agreement_has_teeth():
    session, facts, witness, oracle, tracefs = baseline_w4()
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures
    tampered = dict(tracefs, dma_buf_export=1)
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tampered)
    assert not judgment.passed()
    assert any(f.startswith("tracefs-dma_buf_export-agrees")
               for f in judgment.failures), judgment.failures


def test_tracefs_missing_event_fails_closed():
    # A broken tracefs capture (event count missing) fails
    # its check instead of passing vacuously.
    session, facts, witness, oracle, tracefs = baseline_w1()
    partial = dict(tracefs)
    del partial["dma_buf_fd"]
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, partial)
    assert not judgment.passed()
    assert any(f.startswith("tracefs-dma_buf_fd-agrees")
               for f in judgment.failures), judgment.failures
    empty = {}
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, empty)
    assert not judgment.passed()
    assert any(f.startswith("tracefs-")
               for f in judgment.failures), judgment.failures


def test_release_close_stamp_comparison_has_teeth():
    session, facts, witness, oracle, tracefs = baseline_w1()
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures
    # A release before the last close stamp fails.
    early = json.loads(json.dumps(facts))
    for fact in early:
        _, kind, _, _ = judge.evidence_parts(fact)
        if fact.get("kind") == judge.KIND_BUFFER \
                and kind == judge.K_RELEASE:
            fact["observed_start"] = 170
            fact["observed_end"] = 174
    judgment = judge.judge("w1", session, early, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("release-after-last-close-stamp")
               for f in judgment.failures), judgment.failures


def test_m7_m8_kill_static_mirror():
    # The edge-tuple mutants kill the static mirror with
    # the same assertions as the dynamic leg.
    for mutant, kill in (("M7", "exact-edge-tuple"),
                         ("M8", "exact-edge-generation")):
        session, facts, witness, oracle, tracefs = \
            baseline_w2s()
        judgment = judge.judge("w2s", session, facts,
                               witness, oracle, tracefs,
                               mutant)
        assert not judgment.passed(), mutant
        assert any(f.startswith(kill)
                   for f in judgment.failures), \
            "%s: %s" % (mutant, judgment.failures)


def test_m12_kills_any_workload():
    # A missing buffers source row reads as loss on every
    # workload, not just the pinned one.
    session, facts, witness, oracle, tracefs = baseline_w4()
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs, "M12")
    assert not judgment.passed()
    assert any(f.startswith("loss-free")
               for f in judgment.failures), judgment.failures


def test_m11_keeps_six_count():
    # Six copies of one agreement keep the bare six-count:
    # only the per-scan cardinality check sees the mutant.
    session, facts, witness, oracle, tracefs = baseline_w4()
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs, "M11")
    assert not judgment.passed()
    assert any(f.startswith("w4-per-scan-cardinality")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("w4-six-agreements")
                   for f in judgment.failures), \
        judgment.failures


def test_no_auto_release_direct():
    # The scan-absence negative runs as a direct helper
    # check: no workload disagrees by design, so no
    # workload feeds it.
    facts = [scan(INO_A, 9, "scan-disagree", "tok-1", 1)]
    live = make_session([make_object("tok-1", 1, "live")])
    judgment = judge.Judgment()
    judge.check_no_auto_release(judgment, facts, live)
    assert judgment.passed(), judgment.failures
    gone = make_session([make_object("tok-1", 1, "released")])
    judgment = judge.Judgment()
    judge.check_no_auto_release(judgment, facts, gone)
    assert not judgment.passed()
    assert any(f.startswith("disagree-object-live")
               for f in judgment.failures), judgment.failures
    judgment = judge.Judgment()
    judge.check_no_auto_release(judgment, [], live)
    assert not judgment.passed()
    assert any(f.startswith("disagree-row-present")
               for f in judgment.failures), judgment.failures


def test_m17_legs_have_teeth():
    # The frozen M17 trips both the lineage and the size
    # legs; each leg also trips alone while the other
    # passes.
    session, facts, witness, oracle, tracefs = baseline_w4()
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs, "M17")
    assert not judgment.passed()
    assert any(f.startswith("w4-scan-lineage-bound")
               for f in judgment.failures), judgment.failures
    assert any(f.startswith("w4-scan-size-matches-witness")
               for f in judgment.failures), judgment.failures
    size_only = json.loads(json.dumps(facts))
    for fact in size_only:
        if fact.get("kind") == judge.KIND_SCAN \
                and fact.get("direction") == "scan-agree":
            fact["length_bytes"] = 1
    judgment = judge.judge("w4", session, size_only, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("w4-scan-size-matches-witness")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("w4-scan-lineage-bound")
                   for f in judgment.failures), \
        judgment.failures
    gen_only = json.loads(json.dumps(facts))
    for fact in gen_only:
        if fact.get("kind") == judge.KIND_SCAN \
                and fact.get("direction") == "scan-agree":
            fact["generation"] = 99
    judgment = judge.judge("w4", session, gen_only, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("w4-scan-lineage-bound")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("w4-scan-size-matches-witness")
                   for f in judgment.failures), \
        judgment.failures


def test_m13_failed_mmap_witness_still_fails():
    # The holder witness needs a SUCCESSFUL mmap: a
    # failed-only witness fails the holder leg even
    # though a mmap line is present.
    session, facts, witness, oracle, tracefs = baseline_wpre()
    witness = json.loads(json.dumps(witness))
    for row in witness.get("mmap", []):
        row["result"] = "-22"
    judgment = judge.judge("wpre", session, facts, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("wpre-holder-mmap-witnessed")
               for f in judgment.failures), judgment.failures


def test_m14_keeps_kind_leg():
    # The frozen M14 unlinks the use but keeps its mmap
    # kind: the kind leg passes while the link leg fails.
    session, facts, witness, oracle, tracefs = baseline_wpre()
    judgment = judge.judge("wpre", session, facts, witness,
                           oracle, tracefs, "M14")
    assert not judgment.passed()
    assert any(f.startswith("wpre-use-linked")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("wpre-mmap-witnessed")
                   for f in judgment.failures), \
        judgment.failures


def test_m15_sees_through_decoy():
    # The frozen M15 trips the birth-bound lineage gate
    # while the session-set gate still passes (the decoy
    # licenses generation 91 there): the kill comes from
    # the birth, never the session set.
    for baseline in (baseline_w2, baseline_w2s):
        session, facts, witness, oracle, tracefs = baseline()
        judgment = judge.judge(
            "w2" if baseline is baseline_w2 else "w2s",
            session, facts, witness, oracle, tracefs, "M15")
        assert not judgment.passed()
        assert any(f.startswith("exact-edge-lineage")
                   for f in judgment.failures), \
            judgment.failures
        assert not any(f.startswith("exact-edge-generation")
                       for f in judgment.failures), \
            judgment.failures


def test_m15_decoy_alone_passes():
    # A decoy session object with no facts behind it is
    # inert: edges still ride the birth lineage, so the
    # run passes. The gate reads the birth, and an
    # unreferenced object claims nothing.
    session, facts, witness, oracle, tracefs = baseline_w2()
    session = json.loads(json.dumps(session))
    session["exposure"]["objects"].append(
        make_object("tok-91", 91, "released"))
    judgment = judge.judge("w2", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures


def test_m16_skips_failed_verdicts():
    # A failed map verdict legitimately carries a failed
    # native result: the native gate only binds success
    # verdicts, so M7 never trips it.
    session, facts, witness, oracle, tracefs = baseline_w2()
    judgment = judge.judge("w2", session, facts, witness,
                           oracle, tracefs, "M7")
    assert not judgment.passed()
    assert any(f.startswith("exact-edge-tuple")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("exact-edge-native-result")
                   for f in judgment.failures), \
        judgment.failures
    assert not any(f.startswith("exact-edge-native-present")
                   for f in judgment.failures), \
        judgment.failures


def test_m18_sees_through_decoy():
    # The frozen M18 trips the birth-bound scan gate while
    # the session-membership gate still passes (the decoy
    # licenses generation 99 there): the kill comes from
    # the birth, never the session set.
    session, facts, witness, oracle, tracefs = baseline_w4()
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs, "M18")
    assert not judgment.passed()
    assert any(f.startswith("w4-scan-birth-bound")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("w4-scan-lineage-bound")
                   for f in judgment.failures), \
        judgment.failures


def test_m18_decoy_alone_passes():
    # A decoy session object with no scan rows behind it is
    # inert: agreements still ride their births, so the run
    # passes. The gate reads the birth, and an unreferenced
    # object claims nothing.
    session, facts, witness, oracle, tracefs = baseline_w4()
    session = json.loads(json.dumps(session))
    session["exposure"]["objects"].append(
        make_object("tok-99", 99, "released"))
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures


def test_scan_generation_bound_to_birth():
    # Same token, decoyed generation: the session set
    # licenses (tok-1, 99) but the birth for the ino reads
    # (tok-1, 1), so only the birth gate fails.
    session, facts, witness, oracle, tracefs = baseline_w4()
    session = json.loads(json.dumps(session))
    session["exposure"]["objects"].append(
        make_object("tok-1", 99, "released"))
    moved = json.loads(json.dumps(facts))
    for fact in moved:
        if fact.get("kind") == judge.KIND_SCAN \
                and fact.get("direction") == "scan-agree" \
                and fact.get("offset") == INO_A:
            fact["generation"] = 99
    judgment = judge.judge("w4", session, moved, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("w4-scan-birth-bound")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("w4-scan-lineage-bound")
                   for f in judgment.failures), \
        judgment.failures


def test_scan_row_without_birth_keeps_session_gating():
    # A scan agreement on an ino with no birth row
    # (pre-existing use) keeps session-membership gating:
    # it passes on the session lineage and fails the
    # membership leg on a foreign one, never the birth leg.
    facts = [scan(2001, 1, "scan-agree", "tok-x", 7, 100)]
    live = make_session([make_object("tok-x", 7, "live")])
    witness = judge.parse_witness(_write_temp(
        "B6_ALLOC heap=system len=4096 fd_ok=1\n"
        "B6_FSTAT ino=2001\n"))
    judgment = judge.Judgment()
    judge.check_w4_scan_lineage_and_size(judgment, facts,
                                         live, witness)
    assert judgment.passed(), judgment.failures
    foreign = json.loads(json.dumps(facts))
    foreign[0]["generation"] = 98
    judgment = judge.Judgment()
    judge.check_w4_scan_lineage_and_size(judgment, foreign,
                                         live, witness)
    assert not judgment.passed()
    assert any(f.startswith("w4-scan-lineage-bound")
               for f in judgment.failures), judgment.failures
    assert not any(f.startswith("w4-scan-birth-bound")
                   for f in judgment.failures), \
        judgment.failures


def test_quality_names_correct_wire_passes():
    # A wire-shaped quality block with the true five names
    # passes on the mirror workload too: the name gate
    # rejects renames, never the shipping shape.
    session, facts, witness, oracle, tracefs = baseline_w4()
    session = ship_shape_session(session)
    judgment = judge.judge("w4", session, facts, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures


def test_quality_names_missing_channel_fails():
    # A wire-shaped quality block with a channel missing
    # (four of five) fails the name gate beside the loss it
    # already reads as: validation covers renames and
    # drops alike.
    session, facts, witness, oracle, tracefs = baseline_w1()
    session = ship_shape_session(session)
    for source in session["exposure"]["sources"]:
        quality = source.get("quality")
        if isinstance(quality, dict):
            del quality["baseline"]
    judgment = judge.judge("w1", session, facts, witness,
                           oracle, tracefs)
    assert not judgment.passed()
    assert any(f.startswith("quality-names-exact")
               for f in judgment.failures), judgment.failures
    assert any(f.startswith("loss-free")
               for f in judgment.failures), judgment.failures


def test_native_zero_string_passes():
    # A wire-numeric native result ("0") still coerces and
    # passes: the strict gate rejects malformed values,
    # never the shipping string form.
    session, facts, witness, oracle, tracefs = baseline_w2()
    wired = json.loads(json.dumps(facts))
    for fact in wired:
        if fact.get("kind") == judge.KIND_EDGE:
            fact["native_result"] = "0"
    judgment = judge.judge("w2", session, wired, witness,
                           oracle, tracefs)
    assert judgment.passed(), judgment.failures
