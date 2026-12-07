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
