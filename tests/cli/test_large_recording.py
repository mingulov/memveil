# SPDX-License-Identifier: GPL-3.0-or-later
"""Large recordings: exact sums, a report of bounded size, bounded memory."""
import json
import subprocess
import sys
import time

import pytest

from support import recording
from support.program import PROGRAM, ROOT
from support.seal import seal_bytes

SOURCE = ROOT / "tests/fixtures/attempts"
SESSION = json.loads((SOURCE / "session.json").read_text())
EVENT = json.loads((SOURCE / "events.ndjson").read_text().splitlines()[0])
SIZES = (512, 1024, 2048, 4096)


def write(path, count, change, session=SESSION):
    """A sealed recording of `count` events, each made by `change`."""
    path.mkdir()
    (path / "session.json").write_text(json.dumps(session))
    with open(path / "events.ndjson", "w") as out:
        for number in range(count):
            event = dict(EVENT, seq=str(number),
                         ts_ns=str(1000000000 + number * 1000),
                         data=dict(EVENT["data"], operation_id="op-%d" % number))
            change(event, number)
            out.write(json.dumps(event) + "\n")
    seal_bytes(path)


def size(event, number):
    event["data"]["requested_bytes"] = str(SIZES[number % 4])


# A child starts with the peak memory of its parent, so a small process
# starts the program and not this one.
MEASURE = """
import resource, subprocess, sys
with open(sys.argv[1] + "/out", "wb") as out, open(sys.argv[1] + "/err", "wb") as err:
    code = subprocess.call(sys.argv[2:], stdout=out, stderr=err)
print(code, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
"""


def report(path, *flags):
    """(exit code, output, errors, KiB of memory) of one report."""
    done = subprocess.run(
        [sys.executable, "-c", MEASURE, str(path), PROGRAM, "report", *flags,
         str(path)], check=True, stdout=subprocess.PIPE, text=True)
    code, memory = map(int, done.stdout.split())
    return (code, (path / "out").read_text(), (path / "err").read_text(),
            memory)


def test_600000_records_need_no_more_memory_than_the_limit(tmp_path):
    path, count = tmp_path / "large", 600000
    write(path, count, size)
    start = time.monotonic()
    code, out, err, memory = report(path)
    assert time.monotonic() - start <= 60
    assert code == 0, err
    assert "bounce_attempts = %d count" % count in out
    assert "requested_bounce_bytes = %d bytes" % (
        count // 4 * sum(SIZES)) in out
    assert memory <= 256 * 1024
    # Refused by its size, before it is read.
    code, out, err, memory = report(path, "--max-events-bytes", "134217728")
    assert (code, out) == (2, "") and "integrity" not in err and err
    assert memory <= 200000


# So many open mappings are followed at once (docs/resource-limits.md).
FOLLOWED = 65536


@pytest.mark.parametrize("count", [FOLLOWED, FOLLOWED + 4])
def test_open_mappings_are_followed_up_to_the_limit(tmp_path, count):
    source = ROOT / "tests/fixtures/lifecycle/open-at-end"
    session = json.loads((source / "session.json").read_text())
    first = json.loads((source / "events.ndjson").read_text().splitlines()[1])
    left = count // 4

    def mapping(event, number):
        """All of them are open at once; then all but each fourth end."""
        event.update(first, seq=event["seq"], ts_ns=event["ts_ns"])
        if number < count:
            event["data"] = dict(
                first["data"], operation_id="op-%d" % number,
                mapping_id="map-%d" % number,
                mapped_bytes=str(SIZES[number % 4]))
        else:
            number -= count
            event.update(kind="unmap", data={
                "mapping_id": "map-%d" % (number // 3 * 4 + number % 3),
                "wire_generation": None, "wire_identity": None})

    path = tmp_path / "open"
    write(path, count + 3 * left, mapping, session)
    start = time.monotonic()
    code, out, err, memory = report(path, "--format", "json")
    assert time.monotonic() - start <= 60
    assert memory <= 256 * 1024
    assert code == 0, err
    doc = json.loads(out)
    got = {m["name"]: m["value"] for m in doc["metrics"]
           if not any(m["dimensions"].values())}
    want = {"open_mappings": str(left),
            "live_observed_allocation_bytes": str(left * SIZES[3]),
            "peak_live_observed_allocation_bytes": str(left * sum(SIZES))}
    if count > FOLLOWED:
        assert ("Bounded tables refused 4 lifecycle records; affected totals "
                "degrade.") in doc["limitations"]
        want = dict.fromkeys(want)
    else:
        want["completed_lifetime_count"] = str(count - left)
    want["successful_allocations"] = str(count)
    assert {name: got[name] for name in want} == want


def test_a_large_session_file_is_refused_unread(tmp_path):
    path = tmp_path / "session"
    write(path, 1, size)
    with open(path / "session.json", "a") as out:
        out.write(" " * 17000000)
    code, out, err, memory = report(path)
    assert (code, out) == (2, "") and "session.json too large" in err
    assert memory <= 100000


@pytest.mark.parametrize("devices", [2041, 2043])
def test_more_devices_than_rows_are_counted_in_a_note(tmp_path, devices):
    session = json.loads(json.dumps(SESSION))
    session["device_catalog"]["devices"] = [
        {"device_id": "dev-%d" % i, "name": "testdev%d" % i,
         "driver": "synthetic-test", "identity_status": "resolved"}
        for i in range(devices)]
    write(tmp_path / "many", devices, lambda event, number: event[
        "data"].update(device_id="dev-%d" % number), session)
    code, out, err, _ = report(tmp_path / "many", "--format", "json")
    assert code == 0, err
    doc = json.loads(out)
    recording.compare(doc, *recording.read_capture(tmp_path / "many"))
    assert ("2 devices lack detail rows: metric budget exhausted."
            in doc["limitations"]) == (devices == 2043)


def test_many_notes_are_cut_and_the_cut_is_said(tmp_path):
    def counter(event, number):
        event.update(kind="counter_snapshot", data={
            "counter_id": "vendor.flood-%d" % number, "epoch": "3",
            "scope": {"device_id": None, "profile_id": "synthetic-attempts-1"},
            "value": "10", "unit": "count"})
    write(tmp_path / "flood", 300, counter)
    code, out, err, _ = report(tmp_path / "flood", "--format", "json")
    assert code == 0, err
    doc = json.loads(out)
    recording.compare(doc, *recording.read_capture(tmp_path / "flood"))
    assert len(doc["limitations"]) <= 256
    assert any("further limitations withheld." in note
               for note in doc["limitations"])
