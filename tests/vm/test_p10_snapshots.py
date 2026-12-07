#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Failure-path pins for p10 oracle snapshots and scratch binding.

The mapping row brackets record with independent oracle
snapshots, and the context rows format a staged scratch
disk for their swapfile workloads. These pins keep the
failure properties: a failed bus listing marks FAILED
(never a silent empty success), the mapping branch banks
the recorder exit before the after-snapshot (never the
snapshot status), scratch selection binds to the
launcher-staged size plus the stamped device token
while rejecting mounted or root descendants,
snapshot failures past acquisition route through
owned-resource cleanup, transient cleanup restores
the owned swaps bind before releasing swap, and the
gap-change row drives its swapoff inside the masked
span. Functional probes source the real guest script
with P10_GUEST_ROW_SOURCE_ONLY=1; structural pins keep
the branch shapes. No boot, no privileges.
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


def test_scratch_expect_carries_device_token():
    assert "token=" in _script_text(), \
        "scratch selection binds to the launcher-stamped device token"


def test_scratch_token_match_guards_format(tmp_path):
    token = "b1r2-probe-token"
    good = tmp_path / "disk-good"
    bad = tmp_path / "disk-bad"
    for path in (good, bad):
        with open(path, "wb") as handle:
            handle.write(b"\0" * (1048576 + 64))
    with open(good, "r+b") as handle:
        handle.seek(1048576)
        handle.write(token.encode())
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, good, token)
    )
    proc = _drive(driver)
    assert proc.returncode == 0, (proc.returncode, proc.stderr[-800:])
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, bad, token)
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "an unstamped disk never formats: %s" % proc.stderr[-800:]
    driver = (
        "export P10_GUEST_ROW_SOURCE_ONLY=1\n"
        "ROW=probe\n"
        "source '%s'\n"
        "SHARE='%s'\n"
        "OUT='%s'\n"
        "scratch_token_ok '%s' '%s'\n"
        % (SCRIPT, tmp_path, tmp_path, good, "b1r2-wrong-token")
    )
    proc = _drive(driver)
    assert proc.returncode != 0, \
        "a foreign token never formats: %s" % proc.stderr[-800:]


def test_snapshot_failures_route_through_owned_cleanup():
    text = _script_text()
    for name in ("snap_file() {", "snap_bus_dir() {"):
        start = text.index(name)
        end = text.index("\n}\n", start)
        body = text[start:end]
        assert "row_fail" in body, \
            "%s routes through owned-resource cleanup: %s" % (name, body)


def test_context_branches_fail_through_owned_cleanup():
    text = _script_text()
    assert "row_fail() { fail_context" in text, \
        "scratch workload branches fail through owned cleanup"
    assert "row_fail() { fail_denied" in text, \
        "the denied branch fails through bind cleanup"


def test_transient_cleanup_restores_bind_before_swap_release():
    text = _script_text()
    start = text.index("context_cleanup() {")
    body = text[start:text.index("\nfail_context()", start)]
    assert "BIND_ACTIVE" in body, \
        "cleanup tracks the owned swaps bind: %s" % body
    assert body.index("BIND_ACTIVE") < \
        body.index('grep -qF "$SWAPFILE" /proc/swaps'), \
        "cleanup restores the bind before checking swap: %s" % body


def test_masked_failure_witness_exists():
    assert "P10_FAIL_WORKLOAD_MASKED" in _script_text(), \
        "a failure witness inside the masked interval proves bind cleanup"


def test_gap_change_row_drives_swapoff_inside_mask():
    text = _script_text()
    guard = '[ "$ROW" = "context-gap-change" ]'
    assert guard in text, \
        "a between-samples change row proves gap handling on change"
    start = text.index(guard)
    branch = text[start:text.index("exit 0", start)]
    for key in ("bind-pre", "swapoff-pre", "restore-pre"):
        assert key in branch, "%s brackets the change: %s" % (key, branch[-500:])
    assert branch.index('"bind uptime=') < \
        branch.index('"swapoff-pre uptime=') < \
        branch.index('"restore-pre uptime='), \
        "swapoff lands inside the masked span: %s" % branch[-500:]
