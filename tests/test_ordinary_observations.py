# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the helper's orchestration with an explicitly fake CLI, not a live capture."""

import json
import os
import subprocess
from pathlib import Path


SCRIPT = Path(__file__).resolve().parents[1] / "examples/ordinary-observations/run.sh"


def executable(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(0o755)


def example_env(tmp_path, scenario="positive"):
    fake = tmp_path / "fake-memveil"
    fakebin = tmp_path / "fake-bin"
    fakebin.mkdir()
    trace = tmp_path / "trace"
    executable(
        fake,
        """#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
with open(os.environ['TRACE'], 'a', encoding='utf-8') as l:
    print('<call>', *args, sep='\\n', file=l)
scenario = os.environ.get('FAKE_SCENARIO')
verb = args[0]
if verb == 'doctor':
    print('fake doctor')
elif verb == 'record':
    path = Path(args[args.index('--output') + 1]); path.mkdir()
    floor = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    if path.name == 'io' and scenario == 'already-past-cutoff':
        floor -= 4_000_000_001
    print(f'ready session=fake start_ns={floor}', flush=True)
    if path.name == 'io':
        # Simulate the recorder process staying alive during finalization.
        time.sleep(2)
    end = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    if path.name == 'io' and scenario == 'already-closed':
        end = floor + 1
    payload = dict(session_id='fake', synthetic=False, capture=dict(mode='live',
        finalized=True, end_reason='duration', window=dict(start_ns=str(floor), end_ns=str(end))))
    (path/'session.json').write_text(json.dumps(payload), encoding='utf-8')
elif verb == 'report':
    if 'json' in args:
        print(json.dumps(dict(session_id='fake', synthetic=False,
            integrity=dict(status='verified', commitment='absent' if scenario=='uncommitted' else 'verified'))))
    else:
        print('synthetic test report')
else:
    sys.exit(2)
""",
    )
    executable(fakebin / "dd", "#!/bin/sh\nexit 0\n")
    env = os.environ | {
        "MEMVEIL": str(fake),
        "MEMVEIL_PROFILES_DIR": str(tmp_path / "profiles with spaces"),
        "MEMVEIL_PROFILE": str(tmp_path / "profile with spaces.json"),
        "TRACE": str(trace),
        "PATH": f"{fakebin}:{os.environ['PATH']}",
        "DURATION_SECONDS": "4",
        "FAKE_SCENARIO": scenario,
    }
    return env, trace


def test_two_windows_pass_explicit_profile_and_do_not_retain_workload(tmp_path):
    env, trace = example_env(tmp_path)
    output = tmp_path / "result with spaces"
    proc = subprocess.run([str(SCRIPT), str(output)], env=env, capture_output=True, text=True, timeout=15)
    assert proc.returncode == 0, proc.stderr
    assert (output / "idle.report.txt").read_text() == "synthetic test report\n"
    report = json.loads((output / "io.report.json").read_text())
    assert report["integrity"]["commitment"] == "verified"
    receipt = json.loads((output / "workload-window.json").read_text())
    assert receipt["status"] == "contained"
    assert 0 < int(receipt["start_offset_ns"]) < int(receipt["end_offset_ns"]) < int(receipt["planned_active_ns"])
    assert receipt["workload_bytes"] == 32 * 1024 * 1024
    assert "session_id" not in receipt and str(output) not in str(receipt)
    assert not (output / "workload.tmp").exists()
    argv = trace.read_text().splitlines()
    assert argv.count(str(tmp_path / "profiles with spaces")) == 3
    assert argv.count(str(tmp_path / "profile with spaces.json")) == 3
    assert argv.count("mapping-inventory,exposure-context") == 3
    assert argv.count("--max-events-bytes") == argv.count("8388608") == 2


def test_living_recorder_is_not_proof_of_workload_overlap(tmp_path):
    for variant, reason in [("already-closed", "outside-capture-window"),
                            ("already-past-cutoff", "outside-requested-window"),
                            ("uncommitted", "unverified-active-window")]:
        trial = tmp_path / variant
        trial.mkdir()
        env, _ = example_env(trial, variant)
        output = trial / "control"
        proc = subprocess.run([str(SCRIPT), str(output)], env=env, capture_output=True, text=True, timeout=15)
        assert proc.returncode == 3, (variant, proc.returncode, proc.stderr)
        receipt = json.loads((output / "workload-window.json").read_text())
        assert receipt == {"schema":"memveil-owned-write-window-v1", "status":"unproven", "reason":reason}
        assert (output / "io.report.json").is_file()
        assert not (output / "workload.tmp").exists()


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
