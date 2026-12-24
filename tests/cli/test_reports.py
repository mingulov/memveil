# SPDX-License-Identifier: GPL-3.0-or-later
"""`memveil report` over the stored recordings: exit codes, exact text, and
JSON that a count of the events confirms."""
import json
import os
from pathlib import Path
import subprocess

import pytest

from support import recording
from support.program import PROGRAM, ROOT

FIXTURES = ROOT / "tests/fixtures"
ATTEMPTS = FIXTURES / "attempts"
READER = FIXTURES / "reader"


def memveil(*args, **options):
    return subprocess.run([PROGRAM, *map(str, args)], capture_output=True,
                          timeout=120, **options)


def refused(done, code=2):
    assert (done.returncode, done.stdout) == (code, b""), done.stderr
    assert done.stderr and b"\x1b" not in done.stderr
    return done.stderr


@pytest.mark.parametrize("name,flags,golden", [
    ("attempts", (), "attempts.txt"),
    ("attempts", ("--format", "markdown"), "attempts.md"),
    ("reader/escape", (), "escape.txt"),
    ("reader/escape", ("--format", "markdown"), "escape.md"),
    ("lifecycle/lifecycle-nested", (), "lifecycle-nested.txt"),
    ("lifecycle/copy-before-failure", (), "copy-before-failure.txt"),
    ("pools/pressure", (), "pool-pressure.txt"),
    ("regions/region-union", (), "region-union.txt"),
    ("regions/gen-lineage", (), "gen-lineage.txt"),
    ("regions/conversion-uncertain", (), "conversion-uncertain.txt"),
    ("attempts", ("--max-line-bytes", 65536, "--max-session-bytes", 16777216,
                  "--max-events-bytes", 4294967296), "attempts.txt")])
def test_the_text_is_the_stored_one(name, flags, golden):
    done = memveil("report", *flags, FIXTURES / name)
    assert done.returncode == 0, done.stderr
    assert done.stdout == (
        ROOT / "tests/golden" / ("report-" + golden)).read_bytes()


# Name, events, attempts, requested bytes, and the exit code with --strict.
COUNTS = """
attempts 3 3 9216 4
lifecycle/lifecycle-nested 6 1 4096 4
lifecycle/copy-before-failure 3 1 4096 4
lifecycle/unpaired 2 1 4096 4
lifecycle/relations-copy-only 5 1 4096 4
lifecycle/pre-window-releases 4 1 4096 4
lifecycle/relations-lost-release 6 1 4096 4
reader/f2-dangling-unmap-expected 8 2 5120 4
reader/correlation-loss-attempts 3 3 9216 4
pools/pressure 4 1 512 4
regions/region-union 4 1 4096 4
regions/gen-lineage 2 1 4096 4
regions/conversion-uncertain 3 1 4096 4
regions/ordinary-noop 2 1 4096 4
regions/late-attach 1 1 4096 4
reader/multidev 3 3 7168 4
reader/counters 7 3 9216 4
reader/counters-single 1 0 0 4
reader/detail-gap 3 2 5120 4
reader/empty-events 0 0 0 4
reader/unavailable-detail 0 0 0 4
reader/f6-absent-asserted 3 3 9216 4
reader/f6-absent-driver 3 3 9216 4
reader/f8-terminal-gap 4 3 9216 4
reader/f8-aggregate-gap 4 3 9216 4
reader/f8-detail-producer-loss 3 3 9216 4
reader/f8-baseline-gap 4 3 9216 4
reader/f8-correlation-gap 4 3 9216 4
reader/f9-mismatch 5 3 9216 4
reader/f9-agree 5 3 9216 4
reader/f9-inconclusive-scope 5 3 9216 4
reader/f9-inconclusive-loss 5 2 5120 4
reader/f9-unit 5 3 9216 4
reader/f9-partial-detail 5 3 9216 4
reader/f9-profile-change 5 3 9216 4
reader/f9-filtered-global 5 3 9216 4
reader/complete-stop 3 3 9216 0
reader/optional-correlation 3 3 9216 4
reader/literal-filter 3 3 9216 4
reader/selection-retained 7 1 4096 4
reader/selection-unmatched 2 0 0 4
reader/selection-long 2 0 0 4
reader/provenance 0 0 0 4
reader/f2-dangling-split-copy-ok 8 2 5120 4
reader/ev012 3 1 4096 0
"""


@pytest.mark.parametrize("line", COUNTS.split("\n")[1:-1],
                         ids=lambda line: line.split()[0])
def test_a_count_of_the_events_confirms_the_report(line):
    name, *numbers, strict = line.split()
    session, counts = recording.read_capture(FIXTURES / name)
    assert numbers == [str(counts[key].total()) for key in (
        "kinds", "attempts", "bytes")]
    for flags, code in ((), 0), (("--strict",), int(strict)):
        done = memveil("report", "--format=json", *flags, FIXTURES / name)
        assert (done.returncode, done.stderr) == (code, b"")
        recording.compare(recording.parse(done.stdout), session, counts)


REFUSED = """
badkind compat-major overflow open-checkpoint valid-no-newline no-such
f2-unknown-device f2-unknown-snapshot-device f2-duplicate-op
f2-duplicate-mapping f2-early-unmap f2-unknown-copy f2-unknown-sync
f2-double-unmap f2-contradictory-provenance f2-dangling-unmap-denied
f3-sum-overflow f3-span-sync f3-span-transition f3-baseline
"""


@pytest.mark.parametrize("name", REFUSED.split())
def test_a_wrong_recording_is_refused(name):
    refused(memveil("report", READER / name))


@pytest.mark.parametrize("name", ["corrupt-tail", "interior-corrupt",
                                  "valid-no-newline"])
def test_a_damaged_recording_is_not_read_in_part(name):
    refused(memveil("report", "--allow-partial", READER / name))


@pytest.mark.parametrize("strict", [(), ("--strict",)])
def test_a_checkpoint_is_read_on_request_and_is_never_complete(strict):
    done = memveil("report", "--allow-partial", *strict,
                   READER / "open-checkpoint")
    assert done.returncode == 4 and done.stdout


@pytest.mark.parametrize("name,secret", [
    ("unsanitized-error", b"dummy_pin_0000"),
    ("unsanitized-session", b"sess_dummy_pin_9999")])
def test_a_refusal_does_not_repeat_what_it_read(name, secret):
    assert secret not in refused(memveil("report", READER / name))


@pytest.mark.parametrize("args", [
    ("report", "--max-line-bytes", 65537, ATTEMPTS),
    ("report", "--max-session-bytes", 16777217, ATTEMPTS),
    ("report", "--max-events-bytes", 4294967297, ATTEMPTS),
    ("report", "--max-events-bytes", 10, ATTEMPTS),
    ("report", "--format", "yaml", ATTEMPTS), ("report", "--nope", ATTEMPTS),
    ("report", "--horizon", 2500000000, ATTEMPTS),
    ("report",), (), ("frobnicate",)], ids=str)
def test_a_wrong_use_is_refused(args):
    refused(memveil(*args))


def test_help_and_version():
    for args in ("--help",), ("report", "--help"):
        done = memveil(*args)
        assert done.returncode == 0 and done.stdout
    version = next(line.split('"')[1] for line in (
        ROOT / "Cargo.toml").read_text().splitlines()
        if line.startswith("version = "))
    assert memveil("--version").stdout.decode() == "memveil-%s\n" % version


def test_the_origin_of_a_recording_is_kept():
    doc = json.loads(memveil("report", "--format", "json",
                             READER / "provenance").stdout)
    got = {item["source"]: item["interpretation"]
           for item in doc["environment"]["evidence"]
           if item.get("type") == "provenance"}
    assert got.items() >= {"kernel.release": "7.0.0-test",
                           "object.sha256": "ab" * 32,
                           "output.fs": "tmpfs"}.items()


def text(name):
    done = memveil("report", READER / name)
    assert done.returncode == 0, done.stderr
    return done.stdout.decode()


def test_a_device_filter_is_named_where_it_counts():
    out = text("literal-filter")
    assert "recorded devices (filter: testdev0)" in out
    assert "all devices" not in out
    lines = text("selection-retained").split("\n")
    out = "\n".join(lines)
    for part in ("recorded devices (filter: testdev0)",
                 "successful_allocations = 1",
                 "copy_original_to_bounce_bytes = 4096",
                 "counter comparison inconclusive"):
        assert part in out
    # The filter does not apply to conversions.
    [row] = [i for i, line in enumerate(lines)
             if "conversion_requests = 1 count" in line]
    assert "filter:" not in "\n".join(lines[row:row + 2])


def test_a_filter_that_matched_nothing_is_said_and_not_repeated():
    out = text("selection-unmatched")
    assert "recorded devices (filter matched no devices)" in out
    assert "devices (0):" in out
    assert "never-seen" not in out and "{device=" not in out
    raw = memveil("report", "--format", "json",
                  READER / "selection-unmatched").stdout.decode()
    assert "never-seen" not in raw
    assert any("matched no devices" in note
               for note in json.loads(raw)["limitations"])


def test_a_long_filter_does_not_fill_the_scopes():
    out = text("selection-long")
    assert "recorded devices (filtered)" in out and "longsel-zzzz" in out
    assert all(len(line) <= 256 + len("    scope: ")
               for line in out.split("\n") if line.startswith("    scope: "))
    doc = json.loads(memveil("report", "--format", "json",
                             READER / "selection-long").stdout)
    name = "longsel-" + "z" * 248
    assert not any(name in row["scope"] for row in doc["metrics"])
    assert any(name in note for note in doc["limitations"])


def test_errors_are_added_to_a_log(tmp_path):
    log = Path(tmp_path, "log")
    log.write_text("earlier\n")
    with open(log, "a") as sink:
        done = subprocess.run([PROGRAM, "report"], stderr=sink,
                              stdout=subprocess.DEVNULL, timeout=120)
    assert done.returncode == 2
    first, *_, last = log.read_text().splitlines()
    assert first == "earlier" and last.startswith("memveil report:")


def test_the_program_needs_no_bpf_library():
    done = subprocess.run(["ldd", PROGRAM], capture_output=True, text=True)
    names = [line.split()[0] for line in done.stdout.splitlines() if line]
    assert not [name for name in names if "bpf" in os.path.basename(name)]
