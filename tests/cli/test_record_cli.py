# SPDX-License-Identifier: GPL-3.0-or-later
"""What `record` and `doctor` refuse or say without privileges."""
import json
import os
import subprocess

import pytest

from support import recording
from support.program import PROGRAM



@pytest.fixture(autouse=True)
def normal_user():
    assert os.geteuid() != 0, "run these tests as a normal user"


def memveil(*args, **options):
    return subprocess.run([PROGRAM, *map(str, args)], capture_output=True,
                          text=True, timeout=120, **options)


def refused(verb, path, args, code, reasons):
    done = memveil(verb, "--output", path, *args)
    assert done.returncode == code, done.stderr
    assert any(reason in done.stderr for reason in reasons), done.stderr
    assert not path.exists()


@pytest.mark.parametrize("args,code,reason", [
    (("--bogus",), 2, "unknown option"),
    (("--duration", 0), 2, "--duration: 0 is no duration"),
    (("--duration", "bogus"), 2, "--duration: bogus is no duration"),
    (("--device", ""), 2, "--device needs a value"),
    (("--device", "d" * 257), 2, "--device must be 1..256 characters"),
    (("--max-events-bytes", 131071), 2, "from 131072 to 4294967296, not 131071"),
    (("--max-events-bytes", 4294967297), 2, "from 131072 to 4294967296, not 4294967297"),
    (("--capability", "attempt-trace,nope"), 2, "unknown capability: nope"),
    ((), 3, "code: tracefs-denied")], ids=str)
def test_record_refuses_and_leaves_nothing(tmp_path, args, code, reason):
    refused("record", tmp_path / "out", args, code, [reason])


def test_a_record_without_rights_leaves_a_used_directory_as_it_was(tmp_path):
    # Without root it ends before it looks at the place: src/capture/place.rs tests that.
    (tmp_path / "session.json").write_text("{}")
    done = memveil("record", "--output", tmp_path)
    assert done.returncode == 3 and "code: tracefs-denied" in done.stderr, done.stderr
    assert [path.name for path in tmp_path.iterdir()] == ["session.json"]
    assert (tmp_path / "session.json").read_text() == "{}"


def test_record_needs_an_output_and_has_a_help():
    done = memveil("record")
    assert done.returncode == 2 and "missing --output" in done.stderr
    done = memveil("record", "--help")
    assert done.returncode == 0 and "usage: memveil record" in done.stdout


@pytest.mark.parametrize("args,code,reasons", [
    (("--capability", "attempt-trace,attempt-trace"), 2,
     ("duplicate capability: attempt-trace",)),
    (("--capability", "conversion-observe"), 2,
     ("unknown capability: conversion-observe",)),
    (("--capability", "census", "--device", "device"), 2,
     ("--device selects alongside ordinary channels only",))], ids=str)
def test_bad_selections_are_refused(tmp_path, args, code, reasons):
    refused("record", tmp_path / "out", args, code, reasons)


def test_lifecycle_alone_brings_the_attempts(tmp_path):
    done = memveil("record", "--output", tmp_path / "out", "--capability",
                   "mapping-lifecycle")
    assert done.returncode == 3
    assert "attempt-trace is required" not in done.stderr


def doctor(*args):
    done = memveil("doctor", "--format", "json", *args)
    doc = json.loads(done.stdout)
    works = doc["verdict"] != "unavailable"
    assert done.returncode == (0 if works else 3), done.stderr
    if not args:
        assert works == (doc["shared"]["status"] != "does-not-work")
    recording.valid("doctor", doc)
    return doc


def test_doctor_says_where_it_runs():
    doc, here = doctor(), os.uname()
    assert doc["mode"] == "passive" and doc["requested"] == []
    assert doc["checked_at"].endswith("Z") and doc["guest"]["platform"]
    assert doc["kernel"]["release"] == here.release
    assert doc["kernel"]["arch"] == here.machine
    assert doc["privilege"]["euid"] == str(os.geteuid())
    doc["capabilities"][0]["remedy"] = None
    with pytest.raises(ValueError):
        recording.valid("doctor", doc)


def test_doctor_promises_nothing_that_it_did_not_check():
    doc = doctor("--capability", "io")
    assert doc["mode"] == "passive" and doc["verdict"] == "unavailable"
    assert len(doc["capabilities"]) == 4 and not {"shared", "record"} & set(doc)
    assert {cap["status"] for cap in doc["capabilities"]} <= {
        "unknown", "unavailable", "unsupported"}
    doc = doctor("--load-check", "--capability", "attempt-trace")
    assert (doc["mode"], doc["load"][0]["state"]) == ("load-check", "skipped")


def test_doctor_text_help_and_wrong_use():
    done = memveil("doctor")
    assert done.returncode in (0, 3) and done.stdout.isascii()
    lines = done.stdout.splitlines()
    version = memveil("version").stdout.strip().removeprefix("memveil-")
    assert lines[0].startswith("memveil %s, 20" % version)
    assert [line[:9] for line in lines if line[:6] in ("shared", "record")] == [
        "shared   ", "record   "]
    done = memveil("doctor", "--help")
    assert done.returncode == 0 and done.stdout
    done = memveil("doctor", "--bogus")
    assert (done.returncode, done.stdout) == (2, "") and done.stderr


@pytest.mark.parametrize("args", [(), ("--capability", "io")], ids=str)
def test_doctor_does_not_wait_for_input(args):
    reader, writer = os.pipe()
    try:
        done = memveil("doctor", *args, stdin=reader)
    finally:
        os.close(reader)
        os.close(writer)
    assert done.returncode in (0, 3) and done.stdout
