# SPDX-License-Identifier: GPL-3.0-or-later
"""The scripts under examples/ordinary-observations run with the real program."""
import json
import os
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support.program import PROGRAM, ROOT

SCRIPTS = ROOT / 'examples/ordinary-observations'


def start(*args, **env):
    return subprocess.run([str(arg) for arg in args], env={**os.environ, **env},
                          stdin=subprocess.DEVNULL, capture_output=True,
                          text=True, timeout=300)


def test_two_windows_and_a_write_in_the_second(tmp_path):
    out = tmp_path / 'new'
    env = {'MEMVEIL': PROGRAM, 'DURATION_SECONDS': '4'}
    done = start('bash', SCRIPTS / 'run.sh', out, **env)
    assert done.returncode == 0, done.stderr
    receipt = json.loads((out / 'workload-window.json').read_text())
    assert receipt['status'] == 'contained'
    assert not (out / 'workload.tmp').exists()
    for window in 'idle', 'io':
        report = json.loads((out / f'{window}.report.json').read_text())
        assert report['integrity']['status'] == 'verified'
        assert (out / f'{window}.report.txt').stat().st_size > 0
    # A second run does not write over the first.
    again = start('bash', SCRIPTS / 'run.sh', out, **env)
    assert again.returncode == 2 and 'Refusing to overwrite' in again.stderr


def test_a_refused_recording_leaves_no_window(tmp_path):
    out = tmp_path / 'new'
    done = start('bash', SCRIPTS / 'run.sh', out, MEMVEIL=PROGRAM,
                 MEMVEIL_PROFILE='no-such-profile')
    assert done.returncode == 3 and 'Doctor refused' in done.stderr
    assert not (out / 'idle').exists()
    assert not (out / 'workload-window.json').exists()


def test_two_owner_states_around_one_snapshot(tmp_path):
    done = start(sys.executable, SCRIPTS / 'snapshot-control.py',
                 '--memveil', PROGRAM, tmp_path)
    assert done.returncode == 0, done.stderr
    result = json.loads(done.stdout)
    marks = [row['marks'] for row in result['external_owner_control']['phases']]
    assert marks == [[True, True], [True, True], [False, True], [False, True],
                     [False, False]]
    low, high = result['native_snapshot']['sweep_from_attach_ns']
    assert 0 <= low <= high < result['native_snapshot']['recorded_window_ns']
    assert not list(tmp_path.iterdir())
