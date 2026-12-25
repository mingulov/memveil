# SPDX-License-Identifier: GPL-3.0-or-later
"""Every recording under examples/ passes the
published schemas, and the report of the program says what the recording
says. A new recording is found by itself."""
import subprocess

import pytest

from support import recording
from support.program import PROGRAM, ROOT

RECORDINGS = sorted({path.parent.relative_to(ROOT).as_posix()
                     for name in ("session.json", "checkpoint.json",
                                  "events.ndjson")
                     for path in (ROOT / "examples").rglob(name)})


def test_the_recorded_examples_are_found():
    assert {"examples/lifecycle-copy", "examples/shared",
            "examples/real-capture"} <= set(RECORDINGS)


@pytest.mark.parametrize("name", RECORDINGS)
def test_example_recording_is_valid(name):
    session, counts = recording.read_capture(ROOT / name)
    done = subprocess.run([PROGRAM, "report", "--format", "json", ROOT / name],
                          capture_output=True, timeout=120)
    assert done.returncode == 0, done.stderr
    recording.compare(recording.parse(done.stdout), session, counts)
