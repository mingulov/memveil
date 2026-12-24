# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare one recording with counters that are not MemVeil's.

Reads the files that numbers_guest.py left. Expected values come from
the logs of the two DMA test modules and from the kernel's own trace
histograms. What is missing, unknown or lost is a failure, never a skip.
"""

import json
import re
from collections import namedtuple
from pathlib import Path

Failure = namedtuple("Failure", "channel expected recorded")

# The two modules' devices in the kernel's histogram.
DMA_DEV = "memveil-oracle"
SG_DEV = "memveil-sg-oracle"
# A list up to this long must have a size; a longer one can be unknown,
# with this reason.
SIZED_ENTRIES = 2048
TOO_LONG = "scatter-list-too-long"
NOT_LINKED = "not linked to a device"
SHARED_LINES = (
    "ordinary VM, no memory encryption",
    "all of it: without memory encryption the host can read all memory "
    "of this VM",
)

DMA_TRY = re.compile(r"mv-oracle: op=(\d+) attempt requested=(\d+)")
DMA_OK = re.compile(r"mv-oracle: op=(\d+) outcome=success mapping=\d+ "
                    r"mapped=(\d+)")
SG = re.compile(r"mv-sg-oracle: op=(\d+) sg-list shape=\S+ nents=(\d+) "
                r"mapped=(\d+) total=(\d+)")
SG_END = "mv-sg-oracle: complete rc=0"
HIST = re.compile(r"^\{ (\w+):\s*(\S+)\s*\} hitcount:\s*(\d+)\s+"
                  r"(?:size|len):\s*(\d+)", re.M)
DROPPED = re.compile(r"^\s*Dropped:\s*(\d+)", re.M)


class Missing(Exception):
    """An input that the comparison needs is not there."""

    def __init__(self, channel, expected, recorded):
        super().__init__(channel)
        self.failure = Failure(channel, expected, recorded)


def read(out, name):
    try:
        return Path(out, name).read_text(errors="replace")
    except OSError:
        raise Missing("guest", "file " + name, "missing") from None


def read_json(out, name):
    try:
        return json.loads(read(out, name))
    except ValueError:
        raise Missing("guest", "valid JSON in " + name, "invalid") from None


def histogram(out, name):
    """{key: (hits, bytes)} of one kernel histogram without a dropped hit."""
    text = read(out, name + ".hist")
    rows = {key: (int(hits), int(size))
            for _, key, hits, size in HIST.findall(text)}
    dropped = DROPPED.search(text)
    if not rows or not dropped:
        raise Missing("kernel counter " + name, "a histogram with rows",
                      "missing")
    if dropped[1] != "0":
        raise Missing("kernel counter " + name, "0 dropped",
                      dropped[1] + " dropped")
    return rows


def module_log(text):
    """Sizes of the single mappings, and (entries, bytes) of the lists."""
    tried = dict(DMA_TRY.findall(text))
    mapped = dict(DMA_OK.findall(text))
    lists = [(int(n), int(done), int(size))
             for _, n, done, size in SG.findall(text)]
    if not tried or tried != mapped:
        raise Missing("DMA module log", "every attempt mapped",
                      "%d of %d" % (len(mapped), len(tried)))
    if not lists or SG_END not in text or any(n != d for n, d, _ in lists):
        raise Missing("list module log", "every list mapped, complete",
                      "%d lists, not complete" % len(lists))
    singles = [int(mapped[op]) for op in sorted(mapped, key=int)]
    return singles, [(n, size) for n, _, size in lists]


def cell(rows, name):
    """Value and text of the one row that covers all devices."""
    found = [m for m in rows if m["name"] == name
             and not any(m["dimensions"].values())]
    if len(found) != 1:
        return None, "%d rows" % len(found)
    if found[0]["value"] is None:
        return None, "no value: " + found[0]["notes"]
    return int(found[0]["value"]), found[0]["value"]


def list_sizes(events, singles, lists):
    """Failures in the sizes of maps and unmaps, in the order made."""
    want = [(1, size) for size in singles] + lists
    facts = {"map": [], "unmap": []}
    for line in events.splitlines():
        event = json.loads(line)
        data = event.get("data", {})
        if (event.get("kind") == "exposure_fact"
                and data.get("kind") == "dma-operation"):
            facts[data["direction"].split("-", 1)[0]].append(data)
    out = []
    for call, got in facts.items():
        if len(got) != len(want):
            out.append(Failure("dma-paths %s calls" % call, len(want),
                               len(got)))
            continue
        for i, ((entries, size), data) in enumerate(zip(want, got)):
            recorded = data["length_bytes"]
            if recorded == str(size):
                continue
            reason = data.get("length_bytes_reason")
            if (recorded is None and entries > SIZED_ENTRIES
                    and reason == TOO_LONG):
                continue
            where = ("list %d of %d entries" % (i - len(singles), entries)
                     if i >= len(singles) else "single mapping %d" % i)
            out.append(Failure("dma-paths %s size, %s" % (call, where), size,
                               recorded or "unknown (%s)" % reason))
    return out


def losses(session):
    """Every loss that the recording declares, or cannot state."""
    out = []
    for name in ("detail", "aggregate"):
        lost = session["quality"][name]["loss_count"]
        if lost != "0":
            out.append(Failure("declared loss, " + name, 0,
                               "unknown" if lost is None else lost))
    return out


def compare(out):
    """All failures of one guest run; an empty list is a pass."""
    read(out, "done.txt")
    for step in ("record.log", "report.json", "shared.txt"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("guest", "exit 0 of " + step, code)
    if read(out, "traffic.txt").strip() != "inside":
        raise Missing("guest", "traffic inside the recording",
                      "the recording ended first")
    singles, lists = module_log(read(out, "dmesg.txt"))
    attempts = histogram(out, "attempts")
    copies = histogram(out, "copies")
    missed = read(out, "kprobe_profile.txt").split()
    if len(missed) != 3 or missed[2] != "0":
        raise Missing("kernel counter copies", "0 missed", " ".join(missed)
                      or "missing")
    fails = []
    # Two witnesses: the module logs and the kernel must agree first.
    entries = sum(n for n, _ in lists)
    for device, want in (
            (DMA_DEV, (len(singles), sum(singles))),
            (SG_DEV, (entries, sum(size for _, size in lists)))):
        if attempts.get(device) != want:
            fails.append(Failure("kernel counter attempts, " + device, want,
                                 attempts.get(device, "missing")))
    hits = sum(n for n, _ in attempts.values())
    size = sum(n for _, n in attempts.values())
    session = read_json(out, "capture/session.json")
    fails += losses(session)
    rows = read_json(out, "report.json")["metrics"]
    # enum dma_data_direction: 1 is to the device, 2 is from it.
    for name, want in (
            ("bounce_attempts", hits),
            ("requested_bounce_bytes", size),
            ("successful_allocations", hits),
            ("failed_allocations", 0),
            ("mapped_bytes_total", size),
            ("copy_original_to_bounce_bytes", copies.get("1", (0, 0))[1]),
            ("copy_bounce_to_original_bytes", copies.get("2", (0, 0))[1])):
        value, text = cell(rows, name)
        if value != want:
            fails.append(Failure(name, want, text))
    for m in rows:
        if m["name"] == "copy_private_pool_bytes":
            fails.append(Failure(m["name"], "no row", m["value"]))
    for name in ("copy_original_to_bounce_bytes",
                 "copy_bounce_to_original_bytes"):
        found = [m for m in rows if m["name"] == name
                 and m["dimensions"]["device_id"]]
        if not found:
            fails.append(Failure(name + " of a device",
                                 "no value, " + NOT_LINKED, "no row"))
        for m in found:
            if m["value"] is not None or NOT_LINKED not in m["notes"]:
                fails.append(Failure(
                    "%s of device %s" % (name, m["dimensions"]["device_id"]),
                    "no value, " + NOT_LINKED,
                    m["value"] or "no value: " + m["notes"]))
    fails += list_sizes(read(out, "capture/events.ndjson"), singles, lists)
    shared = read(out, "shared.txt")
    for line in SHARED_LINES:
        if line not in shared:
            fails.append(Failure("shared", repr(line), "not on the screen"))
    return fails


def check(out):
    """Like compare(); a missing input is one failure."""
    try:
        return compare(out)
    except Missing as exc:
        return [exc.failure]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return [Failure("guest", "files of the known form", repr(exc))]
