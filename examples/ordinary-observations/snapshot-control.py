# SPDX-License-Identifier: GPL-3.0-or-later
"""Place two owner-controlled mapping states around one ordinary MemVeil snapshot."""

import argparse
from contextlib import ExitStack
import ctypes
import fcntl
import json
import mmap
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import time

NS = 1_000_000_000
SOURCE = "mapping-inventory-scan"
COUNTS = ("mmio-entries", "dax-entries", "pci-devices", "dax-devices")
PHASES = (
    ("processed", (True, True)),
    ("first-view-closed", (True, True)),
    ("early-last-view-closed", (False, True)),
    ("after-capture", (False, True)),
    ("late-last-view-closed", (False, False)),
)
READY = re.compile(rb"ready session=([A-Za-z0-9._:-]{1,128}) start_ns=([0-9]{1,20})\n")


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def now():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def ns(value):
    require(isinstance(value, str) and re.fullmatch(r"0|[1-9][0-9]{0,19}", value),
            "invalid native timestamp or count")
    number = int(value)
    require(number < 2**64, "native timestamp or count overflow")
    return number


class Flock(ctypes.Structure):
    # Linux x86-64 struct flock; checked by the live mark calibration.
    _fields_ = [("kind", ctypes.c_short), ("whence", ctypes.c_short),
                ("start", ctypes.c_int64), ("length", ctypes.c_int64), ("pid", ctypes.c_int)]


def mark_present(observer, position):
    query = Flock(fcntl.F_WRLCK, os.SEEK_SET, position, 1, 0)
    answer = Flock.from_buffer_copy(fcntl.fcntl(observer, fcntl.F_OFD_GETLK, bytes(query)))
    if answer.kind == fcntl.F_UNLCK:
        return False
    require(answer.kind == fcntl.F_RDLCK and answer.whence == os.SEEK_SET
            and answer.start == position and answer.length == 1 and answer.pid == -1,
            "unexpected advisory mark")
    return True


def map_issuance(path, stack, data, position):
    with path.open("rb") as issued:
        request = Flock(fcntl.F_RDLCK, os.SEEK_SET, position, 1, 0)
        fcntl.fcntl(issued.fileno(), fcntl.F_OFD_SETLK, bytes(request))
        # Two views of this issuance, both over the same offset. Without
        # trackfd=False Python would keep its own duplicate descriptors.
        views = [stack.enter_context(mmap.mmap(issued.fileno(), len(data),
                 access=mmap.ACCESS_READ, trackfd=False)) for _ in range(2)]
    return views


def unique(items, error):
    require(len(items) == 1, error)
    return items[0]


def confirm(session, report, ready, phases, duration, listening=0):
    capture = session["capture"]
    integrity = report["integrity"]
    start, end = (ns(capture["window"][key]) for key in ("start_ns", "end_ns"))
    require(session["session_id"] == report["session_id"] == ready[0]
            and 0 < ready[1] <= start < end and capture["mode"] == "live"
            and capture["end_reason"] == "duration" and capture["finalized"] is True
            and session["synthetic"] is False and report["synthetic"] is False
            and integrity["status"] == integrity["commitment"] == "verified",
            "expected one finalized live duration capture with verified integrity")
    sample = unique([row for row in session["exposure"]["baseline_samples"]
                     if row["source_id"] == SOURCE and row["sample_id"] == "mapping-sweep-count"],
                    "missing or ambiguous native mapping sweep")
    output = report["observations"]
    printed = unique([row for row in output["samples"] if row["source_id"] == SOURCE],
                     "missing or ambiguous reported mapping sweep")
    low, high = ns(sample["start_time"]), ns(sample["end_time"])
    require(start <= low <= high < end and low == ns(printed["start_ns"])
            and high == ns(printed["end_ns"])
            and sample["scope"] == printed["scope"] == "guest-view"
            and sample["units"] == printed["units"] == "count"
            and sample["atomicity"] == printed["atomicity"] == "interval",
            "mapping snapshot is not the literal retained interval")
    source = unique([row for row in output["sources"] if row["source_id"] == SOURCE
                     and ns(row["start_ns"]) <= low <= high <= ns(row["end_ns"])
                     and low < ns(row["end_ns"])], "no unique covering mapping source")
    counts = printed["counts"]
    require(source["status"] in ("available", "partial") and any(k in counts for k in COUNTS),
            "mapping snapshot unavailable")
    for key in COUNTS:
        require(sample["counts"].get(key) == counts.get(key),
                "reported count differs from the verified mapping sample")
        if key in counts:
            ns(counts[key])

    require(len(phases) == len(PHASES), "incomplete owner phase roster")
    cursor = start
    for (name, left, right, marks), (expected_name, expected_marks) in zip(phases, PHASES):
        require(name == expected_name and marks == expected_marks and cursor <= left <= right,
                "owner phases or mark polarity did not match")
        cursor = right
    # The recorder counts duration from its ready line, no earlier than either value.
    require(phases[2][2] < min(low, max(start, listening) + duration*NS)
            and end <= phases[3][1], "owner marks did not straddle the snapshot and capture close")
    return {
        "schema": "memveil-owned-snapshot-control-v1",
        "external_owner_control": {
            "scope": "Two independent opens of one generated file at the same offset;"
                     " two read-only views per open; numeric descriptors closed before processing.",
            "phases": [{"phase": name, "from_attach_ns": [left-start, right-start], "marks": list(marks)}
                       for name, left, right, marks in phases],
        },
        "native_snapshot": {
            "sweep_from_attach_ns": [low-start, high-start],
            "recorded_window_ns": end-start,
            "verified_events": ns(integrity["verified_events"]),
            "source_status": source["status"],
            "terminal_status": report["quality"]["terminal"]["status"],
            "counts": {key: counts.get(key) for key in COUNTS},
        },
        "limit": "Owner marks are external and are not part of the native capture commitment."
                 " The MemVeil sweep does not measure these views, continuous state, file lifetime,"
                 " page residence, or erasure.",
    }


def read_small(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit+1)
    require(len(raw) <= limit, "native output exceeds the control's read budget")
    return raw


def read_ready(path):
    raw = read_small(path, 16*1024)
    rows = [r for r in raw.splitlines(keepends=True) if r.startswith(b"ready ")]
    require(len(rows) <= 1, "ambiguous recorder readiness")
    if not rows or not rows[0].endswith(b"\n"):
        return None
    match = READY.fullmatch(rows[0])
    require(match, "invalid recorder readiness")
    return match[1].decode("ascii"), ns(match[2].decode("ascii"))


def await_ready(record, path):
    """The ready line, and a clock value from before the recorder wrote it (0 if unknown)."""
    # A first sweep of the guest's memory comes before ready.
    stop = now() + 120*NS
    listening = 0
    while record.poll() is None and now() < stop:
        read_at = now()
        if ready := read_ready(path):
            return ready, listening
        listening = read_at
        time.sleep(0.01)
    raise ValueError("recorder never confirmed readiness")


def run(binary, profiles, scratch, duration):
    common = ["--capability", "mapping-inventory,exposure-context"]
    if profiles is not None:
        common.extend(("--profiles-dir", profiles))
    with tempfile.TemporaryDirectory(dir=scratch, prefix="memveil-snapshot-control.") as tmp, ExitStack() as stack:
        root = Path(tmp)
        backing = root / "generated"
        data = bytes([165]) * mmap.PAGESIZE
        backing.write_bytes(data)
        observer = stack.enter_context(backing.open("rb"))
        positions = [len(data)*2, len(data)*3]
        phases = []

        def marks():
            return tuple(mark_present(observer.fileno(), p) for p in positions)

        def observe(index, action):
            label, expected = PHASES[index]
            before = now()
            action()
            observed = marks()
            after = now()
            require(observed == expected, f"owner advisory control unavailable at {label}")
            phases.append((label, before, after, observed))

        require(marks() == (False, False), "unexpected mark on newly generated file")
        with (root / "doctor.log").open("xb") as doctor:
            admission = subprocess.run([binary, "doctor", *common], stdout=doctor,
                                       stderr=subprocess.STDOUT, timeout=30, check=False)
        require(admission.returncode == 0, f"passive doctor refused (exit {admission.returncode})")
        capture = root / "capture"
        ready_log = root / "record.stdout"
        with ready_log.open("xb") as out, (root / "record.stderr").open("xb") as err:
            with subprocess.Popen(
                [binary, "record", *common, "--duration", str(duration),
                 "--max-events-bytes", "8388608", "--output", capture],
                stdout=out, stderr=err, start_new_session=True,
            ) as record:
                try:
                    ready, listening = await_ready(record, ready_log)
                    views = []
                    def process_views():
                        views.extend(map_issuance(backing, stack, data, p) for p in positions)
                        # Both issued descriptors are closed before processing.
                        require(all(view[:] == data for pair in views for view in pair),
                                "generated view contents differed")

                    def close_first():
                        views[0][0].close()
                        views[1][1].close()

                    observe(0, process_views)
                    observe(1, close_first)
                    observe(2, views[0][1].close)
                    require(record.wait(timeout=duration+35) == 0, "native recorder failed")
                    observe(3, lambda: None)
                    observe(4, views[1][0].close)
                finally:
                    if record.poll() is None:
                        record.terminate()
                        try:
                            record.wait(timeout=8)
                        except subprocess.TimeoutExpired:
                            record.kill()
                            record.wait()
        require(read_ready(ready_log) == ready, "recorder readiness changed")
        rendered = root / "report.json"
        with rendered.open("xb") as report_out:
            replay = subprocess.run([binary, "report", "--format", "json", capture],
                                    stdout=report_out, stderr=subprocess.DEVNULL,
                                    timeout=30, check=False)
        require(replay.returncode == 0, "native verified report refused")
        return confirm(json.loads(read_small(capture/"session.json", 16*1024*1024)),
                       json.loads(read_small(rendered, 16*1024*1024)), ready, phases, duration, listening)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memveil", type=Path, required=True, help="trusted native executable")
    parser.add_argument("--profiles-dir", type=Path, help="matching profiles directory")
    parser.add_argument("--duration", type=int, default=3, choices=range(2, 9))
    parser.add_argument("owned_scratch", type=Path, help="existing owned writable scratch directory")
    args = parser.parse_args()
    scratch = args.owned_scratch
    os.umask(0o077)
    try:
        require(sys.platform == "linux" and os.uname().machine == "x86_64"
                and sys.version_info[:2] >= (3, 13)
                and hasattr(fcntl, "F_OFD_SETLK") and hasattr(fcntl, "F_OFD_GETLK"),
                "requires Linux x86-64 with OFD locks and Python 3.13 or newer")
        require(scratch.is_dir() and scratch.stat().st_uid == os.geteuid()
                and os.access(scratch, os.W_OK | os.X_OK), "scratch must be owned and writable")
        signal.signal(signal.SIGTERM, signal.default_int_handler)
        print(json.dumps(run(args.memveil.resolve(), args.profiles_dir, scratch.resolve(), args.duration),
                         sort_keys=True))
    except ValueError as exc:
        print(f"Snapshot control unavailable: {exc}", file=sys.stderr)
        return 3
    except (OSError, KeyError, TypeError, RecursionError, subprocess.SubprocessError, KeyboardInterrupt) as exc:
        print(f"Snapshot control unavailable: {type(exc).__name__}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
