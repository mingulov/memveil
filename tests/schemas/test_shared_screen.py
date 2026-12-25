# SPDX-License-Identifier: GPL-3.0-or-later
"""The JSON of `memveil shared` passes its schema, and the schema names every
fact, for each made-up recording that ended."""
import subprocess

import pytest

from support import recording
from support.program import PROGRAM, ROOT

RECORDINGS = sorted(path.parent.relative_to(ROOT).as_posix() for path in
                    (ROOT / "tests/fixtures").rglob("session.json"))
SCHEMA = recording.VALIDATORS["shared-v0.7.schema.json"]


def shared(name, *more):
    return subprocess.run([PROGRAM, "shared", "--from", ROOT / name, *more],
                          capture_output=True, timeout=120, text=True)


def test_each_recording_gives_a_screen_or_a_reason():
    shown = 0
    for name in RECORDINGS:
        done = shared(name, "--format", "json")
        if done.returncode == 2:
            assert not done.stdout, name
            assert "cannot read the recording: " in done.stderr, name
            continue
        assert done.returncode == 0, (name, done.stderr)
        doc = recording.parse(done.stdout.encode())
        SCHEMA.validate(doc)
        named = SCHEMA.schema["properties"]["facts"]["properties"]
        assert set(doc["facts"]) <= set(named), name
        assert int(doc["duration_ns"]) > 0, name
        # The text is of the same recording and says when it was.
        assert shared(name).stdout.startswith("recorded  20"), name
        shown += 1
    assert shown >= 5


@pytest.mark.parametrize("edit", [
    lambda doc: doc["facts"].pop("disk"),
    lambda doc: doc.update(format_version="0.6"),
    lambda doc: doc["facts"]["guest"].update(status="fine"),
    lambda doc: doc["facts"]["guest"]["values"].update(bytes=4096),
])
def test_the_schema_refuses_another_form(edit):
    name = "tests/fixtures/copy-recordings/baseline"
    doc = recording.parse(shared(name, "--format", "json").stdout.encode())
    SCHEMA.validate(doc)
    edit(doc)
    assert not SCHEMA.is_valid(doc)
    # What a later release adds is no error.
    doc = recording.parse(shared(name, "--format", "json").stdout.encode())
    doc["facts"]["later"] = {"status": "known"}
    doc["more"] = 1
    assert SCHEMA.is_valid(doc)


def test_each_limit_has_an_entry_of_the_schema():
    name = "tests/fixtures/shared/driver-there-and-back"
    done = shared(name, "--format", "json", "--strict", "--fail-if-grown", "0:hv_netvsc",
                  "--fail-if-kept", "0:nvme", "--fail-if-stray", "0", "--fail-if-over", "1M")
    assert done.returncode == 5, done.stderr
    doc = recording.parse(done.stdout.encode())
    SCHEMA.validate(doc)
    got = [(c["option"], c["name"], c["found_bytes"], c["verdict"]) for c in doc["checks"]]
    assert got == [
        ("--fail-if-grown", "hv_netvsc", "0", "ok"),
        ("--fail-if-kept", "nvme", None, "not-judged"),
        ("--fail-if-stray", None, "0", "ok"),
        ("--fail-if-over", None, "289255424", "over"),
    ]
    doc["checks"][0]["verdict"] = "fine"
    assert not SCHEMA.is_valid(doc)
