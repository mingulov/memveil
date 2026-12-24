# SPDX-License-Identifier: GPL-3.0-or-later
"""The program under test: MEMVEIL_BIN, else the release build."""
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROGRAM = os.path.realpath(
    os.environ.get('MEMVEIL_BIN') or ROOT / 'target/release/memveil')
if not os.access(PROGRAM, os.X_OK):
    raise SystemExit('no program at %s: run cargo build --release --locked, '
                     'or set MEMVEIL_BIN' % PROGRAM)
