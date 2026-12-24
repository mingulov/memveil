# SPDX-License-Identifier: GPL-3.0-or-later
"""200 changed recordings; no report of them may say what is not in them."""
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support.program import PROGRAM


def test_200_changed_recordings(tmp_path):
    done = subprocess.run(
        [sys.executable, Path(__file__).with_name('run.py'), '--seeds', '200',
         '--binary', PROGRAM, '--regress', tmp_path / 'failed'],
        stdin=subprocess.DEVNULL, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    assert 'fuzz: 200 cases, 0 failures\n' in done.stdout
