# SPDX-License-Identifier: GPL-3.0-or-later
"""Every recording under examples/ and every shipped profile passes the
published schemas, and the report of the program says what the recording
says. A new recording is found by itself."""
import json
import subprocess

import pytest

from support import recording
from support.program import PROGRAM, ROOT

RECORDINGS = sorted({path.parent.relative_to(ROOT).as_posix()
                     for name in ("session.json", "checkpoint.json",
                                  "events.ndjson")
                     for path in (ROOT / "examples").rglob(name)})


def test_every_shipped_profile_is_valid():
    shipped = (ROOT / "profiles/manifest.txt").read_text().split()
    names = [name for name in shipped if name.endswith(".json")]
    names += ["explicit/" + path.name
              for path in (ROOT / "profiles/explicit").glob("*.json")]
    assert len(names) > 8, names
    for name in names:
        profile = json.loads((ROOT / "profiles" / name).read_text())
        recording.valid("profile", profile)
        assert not name.endswith("-reference.json") or profile["layouts"]


def test_the_recorded_examples_are_found():
    assert {"examples/lifecycle-copy",
            "examples/real-capture"} <= set(RECORDINGS)


@pytest.mark.parametrize("name", RECORDINGS)
def test_example_recording_is_valid(name):
    session, counts = recording.read_capture(ROOT / name)
    done = subprocess.run([PROGRAM, "report", "--format", "json", ROOT / name],
                          capture_output=True, timeout=120)
    assert done.returncode == 0, done.stderr
    recording.compare(recording.parse(done.stdout), session, counts)
