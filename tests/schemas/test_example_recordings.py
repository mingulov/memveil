# SPDX-License-Identifier: GPL-3.0-or-later
"""Every recording under examples/ passes the published schemas and
the check that tools/validate-schemas has for its version. A new
recording is found by itself; one of an unknown version fails."""
import json
import subprocess
import sys
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[2]
TOOL = ROOT / "tools" / "validate-schemas"
sys.path.insert(0, str(ROOT / "tests" / "cli"))
from memveil_bin import resolve_memveil_bin  # noqa: E402

SCHEMAS = {path.name: json.loads(path.read_text())
           for path in (ROOT / "schemas").glob("*.schema.json")}
REGISTRY = Registry().with_resources(
    (name, Resource.from_contents(doc)) for name, doc in SCHEMAS.items())
RECORDINGS = sorted({path.parent.relative_to(ROOT).as_posix()
                     for name in ("session.json", "checkpoint.json",
                                  "events.ndjson")
                     for path in (ROOT / "examples").rglob(name)})
# The tool has no check of its own for these; the schemas have.
SCHEMA_ONLY = ("0.3.2", "0.3.3")


def check(family, document, where):
    name = "%s-v%s.schema.json" % (family, document["schema_version"])
    issue = next(Draft202012Validator(
        SCHEMAS[name], registry=REGISTRY).iter_errors(document), None)
    assert issue is None, "%s: %s" % (where, issue and issue.message)


def test_every_shipped_profile_is_valid():
    shipped = (ROOT / "profiles/manifest.txt").read_text().split()
    names = [name for name in shipped if name.endswith(".json")]
    names += ["explicit/" + path.name
              for path in (ROOT / "profiles/explicit").glob("*.json")]
    assert len(names) > 8, names
    for name in names:
        path = ROOT / "profiles" / name
        check("profile", json.loads(path.read_text()), name)
        done = subprocess.run(
            [sys.executable, str(TOOL), "--check-profile", str(path)],
            capture_output=True, text=True, timeout=60, check=False)
        assert done.returncode == 0, name + done.stdout + done.stderr


def test_the_recorded_examples_are_found():
    assert {"examples/lifecycle-copy",
            "examples/real-capture"} <= set(RECORDINGS)


@pytest.mark.parametrize("name", RECORDINGS)
def test_example_recording_is_valid(name):
    folder = ROOT / name
    session = json.loads((folder / "session.json").read_text())
    check("session", session, "session.json")
    with open(folder / "events.ndjson", encoding="utf-8") as lines:
        for number, line in enumerate(lines, 1):
            check("event", json.loads(line), "line %d" % number)
    version = session["schema_version"]
    if version in SCHEMA_ONLY:
        return
    command = [sys.executable, str(TOOL)]
    if version == "0.3.4":
        command += ["--check-workload", str(folder),
                    "--memveil", resolve_memveil_bin()]
    else:
        command.append(str(folder))
    done = subprocess.run(command, capture_output=True, text=True,
                          timeout=300, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
