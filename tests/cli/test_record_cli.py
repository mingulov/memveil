# SPDX-License-Identifier: GPL-3.0-or-later
"""What `record`, `top` and `doctor` refuse or say without privileges."""
import json
import os
import subprocess

import pytest

from support import recording
from support.program import PROGRAM, ROOT

ELF = ROOT / "tests/fixtures/elf"
OBJECT = ("--object", ELF / "ok.o")
JOURNAL = ("journal_runtime_technology_not_bound", "journal_hooks_not_usable",
           "journal_peer_topology_not_bound")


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
    (("--duration", 0), 2, "bad duration: 0"),
    (("--duration", "bogus"), 2, "bad duration: bogus"),
    (("--device", ""), 2, "--device needs a value"),
    (("--device", "d" * 257), 2, "--device must be 1..256 characters"),
    (("--max-events-bytes", 131071), 3, "below 131072"),
    (("--max-events-bytes", 4294967297), 3, "above 4294967296"),
    (("--profile", "definitely-not-a-profile"), 3, "unknown --profile"),
    (("--capability", "attempt-trace,nope"), 2, "unknown capability: nope"),
    ((), 3, "code: tracefs-denied")], ids=str)
def test_record_refuses_and_leaves_nothing(tmp_path, args, code, reason):
    refused("record", tmp_path / "out", (*OBJECT, *args), code, [reason])


def test_record_refuses_a_file_that_is_no_probe(tmp_path):
    data = bytearray((ELF / "ok.o").read_bytes())
    data[18] = 62  # e_machine: x86-64
    (tmp_path / "x86.o").write_bytes(data)
    refused("record", tmp_path / "out", ("--object", tmp_path / "x86.o"), 3,
            ["object refused: not a BPF object"])


def test_record_needs_an_output_and_has_a_help():
    done = memveil("record")
    assert done.returncode == 2 and "missing --output" in done.stderr
    done = memveil("record", "--help")
    assert done.returncode == 0 and "usage: memveil record" in done.stdout


@pytest.mark.parametrize("verb", ["record", "top"])
@pytest.mark.parametrize("args,code,reasons", [
    (("--capability", "conversion-journal"), 3, JOURNAL),
    (("--capability", "conversion-journal", "--journal-callers"), 3, JOURNAL),
    (("--capability", "conversion-journal", "--journal-object", "absent.o"),
     3, ("journal_profile_not_admitted", "journal_hooks_not_usable")),
    (("--journal-callers",), 2, ("requires conversion-journal",)),
    (("--journal-object", "absent.o"), 2, ("requires conversion-journal",)),
    (("--capability", "attempt-trace,attempt-trace"), 2,
     ("duplicate capability: attempt-trace",)),
    (("--capability", "conversion-observe", *OBJECT), 2,
     ("unknown capability: conversion-observe",)),
    (("--capability", "conversion-journal", "--device", "device"), 2,
     ("global",))], ids=str)
def test_journal_selections_are_refused(tmp_path, verb, args, code, reasons):
    refused(verb, tmp_path / "out", args, code, reasons)


def test_a_mixed_journal_has_no_live_view(tmp_path):
    mixed = ("--capability", "attempt-trace,conversion-journal")
    refused("record", tmp_path / "out", mixed, 3, JOURNAL)
    refused("top", tmp_path / "out", mixed, 2, ["only on its own"])


def test_lifecycle_alone_brings_the_attempts(tmp_path):
    done = memveil("record", "--output", tmp_path / "out", "--capability",
                   "mapping-lifecycle", "--profiles-dir", tmp_path / "none")
    assert done.returncode == 3
    assert "attempt-trace is required" not in done.stderr


def doctor(*args):
    done = memveil("doctor", "--json", *args)
    assert done.returncode == 3, done.stderr
    doc = json.loads(done.stdout)
    recording.valid("doctor", doc)
    return doc


def test_doctor_says_where_it_runs():
    doc, here = doctor(), os.uname()
    assert (doc["mode"], doc["verdict"]) == ("passive", "unavailable")
    assert doc["kernel"]["release"] == here.release
    assert doc["kernel"]["arch"] == here.machine
    assert doc["privilege"]["euid"] == os.geteuid()
    doc["capabilities"][0]["remedy"] = None
    with pytest.raises(ValueError):
        recording.valid("doctor", doc)


def test_doctor_promises_nothing_that_it_did_not_check():
    doc = doctor("--capability", "all")
    assert doc["mode"] == "passive" and doc["capabilities"]
    assert {cap["status"] for cap in doc["capabilities"]} <= {
        "unknown", "unavailable", "unsupported"}
    doc = doctor("--load-check", "--capability", "attempt-trace")
    assert (doc["mode"], doc["load"][0]["state"]) == ("load-check", "skipped")


def test_doctor_text_help_and_wrong_use():
    done = memveil("doctor")
    assert done.returncode == 3
    assert "memveil doctor (passive, live evidence)" in (
        done.stdout.splitlines()[0])
    done = memveil("doctor", "--help")
    assert done.returncode == 0 and done.stdout
    done = memveil("doctor", "--bogus")
    assert (done.returncode, done.stdout) == (2, "") and done.stderr


@pytest.mark.parametrize("args", [(), ("--capability", "all")], ids=str)
def test_doctor_does_not_wait_for_input(args):
    reader, writer = os.pipe()
    try:
        done = memveil("doctor", *args, stdin=reader)
    finally:
        os.close(reader)
        os.close(writer)
    assert done.returncode == 3 and done.stdout
