# SPDX-License-Identifier: GPL-3.0-or-later
"""The JSON of `memveil shared` passes its schema, and the schema names every
fact, for each made-up recording that ended."""
import json
import shutil
import subprocess

import pytest

from support import recording
from support.program import PROGRAM, ROOT
from support.seal import commit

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
    done = shared(name, "--format", "json", "--fail-if-plain")
    assert done.returncode == 4, done.stderr
    doc = recording.parse(done.stdout.encode())
    SCHEMA.validate(doc)
    assert [(c["name"], c["verdict"]) for c in doc["checks"]] == [(None, "not-judged")]
    doc["checks"][0]["verdict"] = "fine"
    assert not SCHEMA.is_valid(doc)


def test_the_facts_of_a_guest_with_a_mark_and_hidden_channels(tmp_path):
    """Made up from a recording with VBS isolation, which has neither."""
    source = ROOT / "tests/fixtures/shared/driver-there-and-back"
    shutil.copytree(source, tmp_path / "made-up")
    session = json.loads((source / "session.json").read_text())
    session["environment"].update(mode="sev-snp", detection="kernel_reported")
    session["exposure"]["guest_facts"]["vmpl"] = "2"
    for sample in session["exposure"]["baseline_samples"]:
        counts = sample["counts"]
        if "kernel-shared-slots" not in counts:
            continue
        listed, channels = (int(counts[key]) for key in
                            ("kernel-shared-slots", "vmbus-channels"))
        del counts["direct-enc-marked-slots"]
        counts.update({
            "direct-shared-marked-slots": str(listed),
            "listed-and-marked-slots": str(listed - 1),
            "only-listed-slots": "1", "only-marked-slots": "1",
            "vmbus-hidden-rings": "1", "vmbus-hidden-buffers": "0"})
        for word, number, hidden in (("network", 1, 1), ("other", channels - 1, 0)):
            counts.update({"vmbus-channels-" + word: str(number),
                           "vmbus-hidden-rings-" + word: str(hidden),
                           "vmbus-hidden-buffers-" + word: "0"})
    assert commit(session)
    (tmp_path / "made-up/session.json").write_text(json.dumps(session))
    done = shared(tmp_path / "made-up", "--format", "json")
    assert done.returncode == 0, done.stderr
    doc = recording.parse(done.stdout.encode())
    SCHEMA.validate(doc)
    facts = doc["facts"]
    assert facts["guest"]["values"]["vmpl"] == "2"
    assert facts["list_and_page_tables"]["values"] == {
        "both_pages": str(listed - 1), "only_list_pages": "1",
        "only_tables_pages": "1"}
    assert [row["values"]["class"] for row in facts["device_channels"]] == [
        "network", "other"]
    for value in ("4", 2):
        facts["guest"]["values"]["vmpl"] = value
        assert not SCHEMA.is_valid(doc)
