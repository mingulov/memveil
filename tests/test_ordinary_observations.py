# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the helper's orchestration with an explicitly fake CLI, not a live capture."""

import os
import subprocess
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "examples/ordinary-observations/run.sh"


def executable(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def test_two_windows_pass_explicit_profile_and_do_not_retain_workload(tmp_path):
    fake = tmp_path / "fake-memveil"
    fakebin = tmp_path / "fake-bin"
    fakebin.mkdir()
    trace = tmp_path / "trace"
    executable(
        fake,
        """#!/usr/bin/env bash
printf '<call>\\n' >> "$TRACE"
printf '%s\\n' "$@" >> "$TRACE"
case "$1" in
 doctor) echo 'fake doctor';;
 record)
   while (($#)); do if [[ "$1" == --output ]]; then out=$2; break; fi; shift; done
   mkdir "$out"; echo 'ready session=fake start_ns=1'
   [[ "$out" != */io ]] || sleep 2;;
 report) echo 'synthetic test report';;
 *) exit 2;;
esac
""",
    )
    executable(fakebin / "dd", "#!/bin/sh\nexit 0\n")
    output = tmp_path / "result"
    env = os.environ | {
        "MEMVEIL": str(fake),
        "MEMVEIL_PROFILES_DIR": str(tmp_path / "profiles with spaces"),
        "MEMVEIL_PROFILE": str(tmp_path / "profile with spaces.json"),
        "TRACE": str(trace),
        "PATH": f"{fakebin}:{os.environ['PATH']}",
        "DURATION_SECONDS": "4",
    }
    proc = subprocess.run([str(SCRIPT), str(output)], env=env, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    assert (output / "idle.report.txt").read_text() == "synthetic test report\n"
    assert (output / "io.report.json").read_text() == "synthetic test report\n"
    assert not (output / "workload.tmp").exists()
    argv = trace.read_text().splitlines()
    assert argv.count(str(tmp_path / "profiles with spaces")) == 3
    assert argv.count(str(tmp_path / "profile with spaces.json")) == 3
    assert argv.count("mapping-inventory,exposure-context") == 3


def test_admission_refusal_does_not_create_fake_capture(tmp_path):
    output = tmp_path / "refused"
    proc = subprocess.run(
        [str(SCRIPT), str(output)],
        env=os.environ | {"MEMVEIL": "/bin/false"},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 3
    assert not (output / "idle").exists()
    assert not (output / "io").exists()


def test_existing_output_directory_is_not_modified(tmp_path):
    output = tmp_path / "existing"
    output.mkdir()
    marker = output / "keep.txt"
    marker.write_text("keep", encoding="utf-8")
    proc = subprocess.run(
        [str(SCRIPT), str(output)],
        env=os.environ | {"MEMVEIL": "/bin/false"},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 2
    assert marker.read_text(encoding="utf-8") == "keep"
    assert list(output.iterdir()) == [marker]


def test_record_failure_after_successful_doctor_never_fakes_capture(tmp_path):
    fake = tmp_path / "fake-memveil"
    executable(fake, "#!/bin/sh\n[ \"$1\" = doctor ] && exit 0\nexit 3\n")
    output = tmp_path / "record-refused"
    proc = subprocess.run(
        [str(SCRIPT), str(output)],
        env=os.environ | {"MEMVEIL": str(fake)},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert proc.returncode == 3
    assert "Idle capture failed" in proc.stderr
    assert not (output / "idle").exists()
    assert not (output / "io").exists()
    assert not list(output.glob("*.report.*"))
