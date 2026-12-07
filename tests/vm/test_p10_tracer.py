#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Failure-path pins for the p10 guest row tracer handling.

The DMA rows run record under strace; on timeout the
runner must stop the tracer AND its tracee together (a
bare kill of the strace PID orphans the recorder into
failure copy-out), and the pre-readiness wait must stay
bounded. The functional test sources the real guest
script with P10_GUEST_ROW_SOURCE_ONLY=1 and drives its
stop function against a real strace+sleep tree; the
structural pins keep both timeout paths on that
function. No boot, no privileges.
"""

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "tests" / "vm" / "p10-guest-row.sh"


def _script_text():
    return SCRIPT.read_text()


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def _children_of(pid):
    kids = []
    for stat in Path("/proc").glob("[0-9]*/stat"):
        try:
            line = stat.read_text()
        except OSError:
            continue
        try:
            after = line.rsplit(")", 1)[1]
            ppid = int(after.split()[1])
        except (IndexError, ValueError):
            continue
        if ppid == pid:
            kids.append(int(stat.parent.name))
    return kids


def test_stop_tracer_tree_kills_tracer_and_tracee(tmp_path):
    if shutil.which("strace") is None:
        pytest.skip("strace missing: tracer stop untestable")
    if shutil.which("sleep") is None:
        pytest.skip("sleep missing: tracer stop untestable")
    log = tmp_path / "strace.log"
    tracer = subprocess.Popen(
        ["strace", "-f", "-qq", "-o", str(log), "sleep", "60"])
    try:
        tracees = []
        for _ in range(50):
            if tracer.poll() is not None:
                break
            tracees = _children_of(tracer.pid)
            if tracees:
                break
            time.sleep(0.1)
        assert tracer.poll() is None, "strace exited before the stop"
        assert tracees, "strace has no tracee child to stop"
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=tracer-test\n"
            "source '%s'\n"
            "stop_tracer_tree %d\n" % (SCRIPT, tracer.pid)
        )
        proc = subprocess.run(
            ["bash", "-c", driver],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr[-800:]
        tracer.wait(timeout=10)
        for pid in tracees:
            for _ in range(50):
                if not _alive(pid):
                    break
                time.sleep(0.1)
            assert not _alive(pid), \
                "tracee %d orphaned by the stop" % pid
        assert not _alive(tracer.pid), "tracer survived the stop"
    finally:
        if tracer.poll() is None:
            tracer.kill()
            tracer.wait(timeout=10)


def test_pre_readiness_wait_is_bounded():
    text = _script_text()
    # A live tracer tree that never prints readiness is
    # stopped (bounded) and fails the row through the one
    # post-launch cleanup path.
    assert "fail_after_launch \"record never reached " \
        "readiness\"" in text, text[-1500:]


def test_timeout_path_kills_tree():
    text = _script_text()
    assert "fail_after_launch \"record hung past its " \
        "window\"" in text, text[-1500:]
    assert "kill -9 \"$REC\"" not in text, \
        "bare tracer kill orphans the recorder"


def test_stop_tracer_tree_kills_descendants(tmp_path):
    if shutil.which("strace") is None:
        pytest.skip("strace missing: tracer stop untestable")
    if shutil.which("sleep") is None:
        pytest.skip("sleep missing: tracer stop untestable")
    log = tmp_path / "strace.log"
    tracer = subprocess.Popen(
        ["strace", "-f", "-qq", "-o", str(log),
         "bash", "-c", "sleep 60 & wait"])
    try:
        kids, grandkids = [], []
        for _ in range(50):
            if tracer.poll() is not None:
                break
            kids = _children_of(tracer.pid)
            grandkids = [g for k in kids
                         for g in _children_of(k)]
            if grandkids:
                break
            time.sleep(0.1)
        assert tracer.poll() is None, "strace exited before the stop"
        assert grandkids, "no grandchild tracee to stop"
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=tracer-test\n"
            "source '%s'\n"
            "stop_tracer_tree %d\n" % (SCRIPT, tracer.pid)
        )
        proc = subprocess.run(
            ["bash", "-c", driver],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode == 0, proc.stderr[-800:]
        tracer.wait(timeout=10)
        for pid in kids + grandkids:
            for _ in range(50):
                if not _alive(pid):
                    break
                time.sleep(0.1)
            assert not _alive(pid), \
                "tracee %d orphaned by the stop" % pid
        assert not _alive(tracer.pid), "tracer survived the stop"
    finally:
        for pid in grandkids:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        if tracer.poll() is None:
            tracer.kill()
            tracer.wait(timeout=10)


def test_fail_after_launch_stops_tree_and_fails(tmp_path):
    if shutil.which("strace") is None:
        pytest.skip("strace missing: tracer stop untestable")
    if shutil.which("sleep") is None:
        pytest.skip("sleep missing: tracer stop untestable")
    log = tmp_path / "strace.log"
    tracer = subprocess.Popen(
        ["strace", "-f", "-qq", "-o", str(log), "sleep", "60"])
    try:
        tracees = []
        for _ in range(50):
            if tracer.poll() is not None:
                break
            tracees = _children_of(tracer.pid)
            if tracees:
                break
            time.sleep(0.1)
        assert tracer.poll() is None, "strace exited before the stop"
        assert tracees, "strace has no tracee child to stop"
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=cleanup-test\n"
            "source '%s'\n"
            "REC=%d\n"
            "fail_after_launch \"boom\"\n" % (SCRIPT, tracer.pid)
        )
        proc = subprocess.run(
            ["bash", "-c", driver],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode == 1, \
            (proc.returncode, proc.stderr[-800:])
        assert "boom" in proc.stderr, proc.stderr[-800:]
        tracer.wait(timeout=10)
        for pid in tracees:
            assert not _alive(pid), \
                "tracee %d orphaned by the cleanup" % pid
        assert not _alive(tracer.pid), "tracer survived the cleanup"
    finally:
        for pid in tracees:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        if tracer.poll() is None:
            tracer.kill()
            tracer.wait(timeout=10)


def test_stop_reaps_only_after_confirmed_exit():
    text = _script_text()
    body = text[text.index("stop_tracer_tree() {"):
                text.index("export_strace_watches() {")]
    # The reap runs only after the survivor checks pass: a
    # wait on a live child would block without bound.
    assert body.rindex("survived") < body.index("wait "), body


def test_post_launch_failures_share_one_cleanup_path():
    text = _script_text()
    # Every failure between recorder launch and its reap
    # stops the owned tree through the one bounded helper
    # before failure copy-out, so a live recorder never
    # runs beside its own partial exports.
    for cause in ("tracing off failed", "trace clear failed",
                  "tracepoint enable failed", "tracing on failed",
                  "insmod oracle failed",
                  "record hung past its window",
                  "record never reached readiness"):
        assert "fail_after_launch \"%s\"" % cause in text, cause


def test_stop_binds_tracees_at_launch_survives_tracer_death(
        tmp_path):
    if shutil.which("strace") is None:
        pytest.skip("strace missing: tracer stop untestable")
    if shutil.which("sleep") is None:
        pytest.skip("sleep missing: tracer stop untestable")
    log = tmp_path / "strace.log"
    ready = tmp_path / "ready"
    go = tmp_path / "go"
    tracer = subprocess.Popen(
        ["strace", "-f", "-qq", "-o", str(log), "sleep", "60"])
    try:
        tracees = []
        for _ in range(50):
            if tracer.poll() is not None:
                break
            tracees = _children_of(tracer.pid)
            if tracees:
                break
            time.sleep(0.1)
        assert tracer.poll() is None, "strace exited before the bind"
        assert tracees, "strace has no tracee child to bind"
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=orphan-test\n"
            "source '%s'\n"
            "bind_tracee_ownership %d\n"
            "touch '%s'\n"
            "for _ in $(seq 100); do\n"
            "  [ -f '%s' ] && break\n"
            "  sleep 0.1\n"
            "done\n"
            "stop_tracer_tree %d\n"
            % (SCRIPT, tracer.pid, ready, go, tracer.pid)
        )
        proc = subprocess.Popen(
            ["bash", "-c", driver],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True)
        try:
            for _ in range(100):
                if ready.exists():
                    break
                if proc.poll() is not None:
                    break
                time.sleep(0.1)
            assert ready.exists(), \
                "launch bind never completed"
            # The tracer dies first: the kernel reparents
            # the tracee, so the /proc walk alone would
            # miss it and only the launch binding names it.
            tracer.kill()
            tracer.wait(timeout=10)
            assert _alive(tracees[0]), \
                "tracee died with the tracer: no orphan to stop"
            assert _children_of(tracer.pid) == [], \
                "dead tracer still shows children"
            go.touch()
            _, stderr = proc.communicate(timeout=60)
            assert proc.returncode == 0, stderr[-800:]
            for pid in tracees:
                for _ in range(50):
                    if not _alive(pid):
                        break
                    time.sleep(0.1)
                assert not _alive(pid), \
                    "orphaned tracee %d survived the stop" % pid
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.communicate(timeout=10)
    finally:
        for pid in tracees:
            try:
                os.kill(pid, 9)
            except OSError:
                pass
        if tracer.poll() is None:
            tracer.kill()
            tracer.wait(timeout=10)


def test_failure_copy_out_gated_on_confirmed_stop(tmp_path):
    if shutil.which("sleep") is None:
        pytest.skip("sleep missing: copy-out gate untestable")
    # A live owned recorder skips failure copy-out; a
    # stopped one copies. Both directions pin the gate.
    sleeper = subprocess.Popen(["sleep", "60"])
    try:
        out = tmp_path / "out"
        out.mkdir()
        (out / "marker.txt").write_text("partial\n")
        live = tmp_path / "live-share"
        live.mkdir()
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=gate-test\n"
            "source '%s'\n"
            "SHARE='%s'\n"
            "OUT='%s'\n"
            "REC=%d\n"
            "OWNED_TRACEES=\"%d\"\n"
            "fail \"boom\"\n"
            % (SCRIPT, live, out, sleeper.pid, sleeper.pid)
        )
        proc = subprocess.run(
            ["bash", "-c", driver],
            capture_output=True, text=True, timeout=60)
        assert proc.returncode == 1, \
            (proc.returncode, proc.stderr[-800:])
        assert "boom" in proc.stderr, proc.stderr[-800:]
        assert not (live / "out" / "gate-test-failed").exists(), \
            "failure copy-out ran beside a live recorder"
        assert sleeper.poll() is None, \
            "the gate must not kill the recorder itself"
    finally:
        if sleeper.poll() is None:
            sleeper.kill()
            sleeper.wait(timeout=10)
    stopped = tmp_path / "stopped-share"
    stopped.mkdir()
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=gate-test\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "REC=%d\n"
        "OWNED_TRACEES=\"\"\n"
        "fail \"boom\"\n"
        % (SCRIPT, stopped, out, 2 ** 30)
    )
    proc = subprocess.run(
        ["bash", "-c", driver],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1, \
        (proc.returncode, proc.stderr[-800:])
    copied = stopped / "out" / "gate-test-failed" / "marker.txt"
    assert copied.is_file(), \
        "failure copy-out skipped after a confirmed stop"


def test_fail_after_launch_tears_down_tracing_and_oracle(
        tmp_path):
    if shutil.which("sleep") is None:
        pytest.skip("sleep missing: teardown untestable")
    out = tmp_path / "out"
    out.mkdir()
    share = tmp_path / "share"
    share.mkdir()
    tracing = tmp_path / "tracing"
    enable = tracing / "events" / "swiotlb" / "swiotlb_bounced"
    enable.mkdir(parents=True)
    (tracing / "tracing_on").write_text("1")
    (enable / "enable").write_text("1")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    rmmod_log = tmp_path / "rmmod.log"
    (bindir / "rmmod").write_text(
        "#!/bin/sh\necho \"$@\" >> \"%s\"\nexit 0\n" % rmmod_log)
    os.chmod(bindir / "rmmod", 0o755)
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "export PATH='%s':\"$PATH\"\n"
        "ROW=teardown-test\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "TR='%s'\n"
        "NEED_ORACLE=1\n"
        "ORACLE_LOADED=1\n"
        "sleep 60 &\n"
        "REC=$!\n"
        "fail_after_launch \"boom\"\n"
        % (bindir, SCRIPT, share, out, tracing)
    )
    proc = subprocess.run(
        ["bash", "-c", driver],
        capture_output=True, text=True, timeout=60)
    assert proc.returncode == 1, \
        (proc.returncode, proc.stderr[-800:])
    assert "boom" in proc.stderr, proc.stderr[-800:]
    assert (tracing / "tracing_on").read_text().strip() == "0", \
        "failure left tracing on"
    assert (enable / "enable").read_text().strip() == "0", \
        "failure left the owned tracepoint enabled"
    assert "memveil_dma_oracle" in rmmod_log.read_text(), \
        "failure left the owned oracle loaded"


def test_launch_binds_ownership_and_exited_tracer_stops_owned():
    text = _script_text()
    # The launch site binds tracee ownership before the
    # readiness wait, so the stop path still names the
    # recorder after the tracer dies and the kernel
    # reparents it; the already-exited branch stops the
    # bound pids before it judges the exit code.
    assert "bind_tracee_ownership \"$REC\"" in text, text[-1500:]
    branch = text[text.index("already-exited tracer"):
                  text.index("echo \"$CODE\" > \"$OUT/record.exit\"")]
    assert "stop_owned_tree" in branch, branch
