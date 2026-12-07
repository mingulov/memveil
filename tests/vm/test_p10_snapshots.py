#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Failure-path pins for p10 oracle snapshots and scratch binding.

The mapping row brackets record with independent oracle
snapshots, and the context row formats a staged scratch
disk for its swapfile workload. These pins keep three
failure properties: a failed bus listing marks FAILED
(never a silent empty success), the mapping branch banks
the recorder exit before the after-snapshot (never the
snapshot status), and scratch selection binds to the
launcher-staged identity while rejecting mounted or root
descendants. Functional probes source the real guest
script with P10_GUEST_ROW_SOURCE_ONLY=1; structural pins
keep the branch shapes. No boot, no privileges.
"""

import os
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent.parent
SCRIPT = REPO / "tests" / "vm" / "p10-guest-row.sh"


def _script_text():
    return SCRIPT.read_text()


def _drive(body, timeout=60):
    proc = subprocess.run(
        ["bash", "-c", body],
        capture_output=True, text=True, timeout=timeout)
    return proc


def test_bus_snapshot_lists_sorted_names(tmp_path):
    bus = tmp_path / "bus"
    bus.mkdir()
    (bus / "0000:00:02.0").touch()
    (bus / "0000:00:01.0").touch()
    out = tmp_path / "listing"
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "snap_bus_dir '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, bus, out)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    assert out.read_text().split() == ["0000:00:01.0", "0000:00:02.0"]


def test_bus_snapshot_missing_dir_marks_absent(tmp_path):
    out = tmp_path / "listing"
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "snap_bus_dir '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, tmp_path / "no-such-bus", out)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    assert out.read_text() == "ABSENT\n"


def test_bus_snapshot_failed_read_marks_failed(tmp_path):
    if os.geteuid() == 0:
        pytest.skip("root reads through permission bits")
    if os.name != "posix":
        pytest.skip("POSIX permission probe")
    bus = tmp_path / "bus"
    bus.mkdir()
    (bus / "0000:00:01.0").touch()
    os.chmod(bus, 0)
    out = tmp_path / "listing"
    try:
        driver = (
            "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
            "ROW=probe\n"
            "source '%s'\n"
            "SHARE='%s'\n"
            "OUT='%s'\n"
            "snap_bus_dir '%s' '%s'\n"
            % (SCRIPT, tmp_path, tmp_path, bus, out)
        )
        proc = _drive(driver)
    finally:
        os.chmod(bus, stat.S_IRWXU)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    assert out.read_text() == "FAILED\n", \
        "a failed listing is explicit, never an empty success"


def test_mapping_branch_preserves_recorder_status():
    text = _script_text()
    start = text.index("        mapping)")
    branch = text[start:text.index("            ;;", start)]
    assert "snap_mapping_inputs after" in branch, branch
    assert "CODE=$?" in branch, \
        "the mapping branch banks the recorder exit: %s" % branch
    assert branch.index("CODE=$?") < \
        branch.index("snap_mapping_inputs after"), \
        "the bank lands before the after-snapshot: %s" % branch


def test_scratch_selection_requires_launcher_identity():
    assert "scratch-expect" in _script_text(), \
        "scratch selection binds to the launcher-staged identity"


def test_scratch_selection_rejects_mounted_descendants(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text(
        "/dev/vda1 / ext4 rw 0 0\n"
        "none /dev/shm tmpfs rw 0 0\n"
    )
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "mounted_or_root /dev/vda ''\n"
        % (SCRIPT, tmp_path, tmp_path, mounts)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "mounted_or_root /dev/vdb ''\n"
        % (SCRIPT, tmp_path, tmp_path, mounts)
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "an unmounted disk is not blocked: %s" % proc.stderr[-800:]


def test_scratch_selection_rejects_root_descendants(tmp_path):
    mounts = tmp_path / "mounts"
    mounts.write_text("none /dev/shm tmpfs rw 0 0\n")
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "P10_TEST_MOUNTS='%s'\n"
        "mounted_or_root /dev/vda /dev/vda1\n"
        % (SCRIPT, tmp_path, tmp_path, mounts)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])


def test_context_failures_release_owned_workload_state():
    assert "fail_context" in _script_text(), \
        "workload failures past scratch setup release owned state"
