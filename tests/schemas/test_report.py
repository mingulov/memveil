# SPDX-License-Identifier: GPL-3.0-or-later
"""The JSON of `memveil report` passes its schema for each recording that it
can read, and the schemas name every field that the program writes."""
import subprocess

from support import recording
from support.program import PROGRAM, ROOT

RECORDINGS = sorted(path.parent.relative_to(ROOT).as_posix()
                    for top in ("tests/fixtures", "examples")
                    for path in (ROOT / top).rglob("session.json"))


def unnamed(schema, doc, root=None, at=""):
    """The fields of `doc` that `schema` neither names nor describes."""
    root = root or schema
    while "$ref" in schema:
        name = schema["$ref"].removeprefix("#/")
        schema = root
        for part in name.split("/"):
            schema = schema[part]
    found = set()
    if isinstance(doc, list) and isinstance(schema.get("items"), dict):
        for item in doc:
            found |= unnamed(schema["items"], item, root, at + "[]")
    if isinstance(doc, dict) and "properties" in schema:
        rest = schema.get("additionalProperties")
        for key, value in doc.items():
            known = schema["properties"].get(key, rest)
            if isinstance(known, dict):
                found |= unnamed(known, value, root, f"{at}.{key}")
            else:
                found.add(f"{at}.{key}")
    return found


def test_the_report_of_each_recording_passes_the_schema():
    schema = recording.VALIDATORS["report-v0.7.schema.json"]
    shown, more = 0, set()
    for name in RECORDINGS:
        done = subprocess.run(
            [PROGRAM, "report", "--format", "json", "--allow-partial", ROOT / name],
            capture_output=True, timeout=120)
        if done.returncode == 2:
            continue
        doc = recording.parse(done.stdout)
        schema.validate(doc)
        more |= unnamed(schema.schema, doc)
        shown += 1
    assert shown >= 80
    assert not more
