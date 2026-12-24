# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare one recording with counters that are not MemVeil's.

Reads the files that numbers_guest.py left. Expected values come from
the logs of the two DMA test modules and from the kernel's own trace
histograms, which must agree first. What is missing, unknown or lost is
a failure, never a skip. kernel_skips() tells the one loss that is worth
another run.
"""

import json
import re
from collections import Counter, namedtuple
from pathlib import Path

Failure = namedtuple("Failure", "channel expected recorded")
# One dma_map call: its entries, bytes and direction.
Call = namedtuple("Call", "entries size direction")

# The two modules' devices in the kernel's histogram.
DMA_DEV = "memveil-oracle"
SG_DEV = "memveil-sg-oracle"
# A list up to this long must have a size; a longer one can be unknown,
# with this reason.
SIZED_ENTRIES = 2048
TOO_LONG = "scatter-list-too-long"
NOT_LINKED = "not linked to a device"
# The unmaps of lists have no recorded map: these rows must stay empty.
WITHHELD = ("live_observed_allocation_bytes", "open_mappings",
            "peak_live_observed_allocation_bytes",
            "oldest_open_mapping_age_ns", "allocation_byte_microseconds")
# The program's own list of what its declared loss is made of.
ONLY_SKIPS = re.compile(r"detail loss (\d+) \((?:\w+=\(0\) )*"
                        r"recursion_missed=\(\1\)(?: \w+=\(0\))*\)")
SHARED_LINES = (
    "ordinary VM, no memory encryption",
    "all of it: without memory encryption the host can read all memory "
    "of this VM",
)

# enum dma_data_direction, as in the module log and the histogram.
TO_DEVICE, FROM_DEVICE = "1", "2"

DMA_TRY = re.compile(r"mv-oracle: op=(\d+) attempt requested=(\d+)")
DMA_OK = re.compile(r"mv-oracle: op=(\d+) outcome=success mapping=\d+ "
                    r"mapped=(\d+)")
DMA_SYNC = re.compile(r"mv-oracle: op=(\d+) mapping=\d+ sync dir=([12]) "
                      r"len=(\d+) for=device")
DMA_FREE = re.compile(r"mv-oracle: mapping=(\d+) release ")
DMA_END = re.compile(r"mv-oracle: script complete ops=(\d+)")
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
    """The dma_map calls of both modules and the sync requests of one.

    Each call is unmapped again, and each entry gets its own bounce slot.
    """
    tried = dict(DMA_TRY.findall(text))
    mapped = dict(DMA_OK.findall(text))
    end = DMA_END.search(text)
    if not tried or tried != mapped or not end or int(end[1]) != len(tried):
        raise Missing("DMA module log", "every attempt mapped, complete",
                      "%d of %d, %s" % (len(mapped), len(tried),
                                        end[0] if end else "no end"))
    syncs = DMA_SYNC.findall(text)
    ways = {op: way for op, way, _ in syncs}
    if set(ways) != set(mapped) or set(DMA_FREE.findall(text)) != set(mapped):
        raise Missing("DMA module log", "a sync and a release of every mapping",
                      "not all")
    lists = [(int(n), int(done), int(size))
             for _, n, done, size in SG.findall(text)]
    if not lists or SG_END not in text or any(n != d for n, d, _ in lists):
        raise Missing("list module log", "every list mapped, complete",
                      "%d lists, not complete" % len(lists))
    singles = [Call(1, int(mapped[op]), ways[op])
               for op in sorted(mapped, key=int)]
    return (singles, [Call(n, size, TO_DEVICE) for n, _, size in lists],
            [(way, int(size)) for _, way, size in syncs])


def total(calls):
    """(bounce slots, bytes) of some calls."""
    return sum(c.entries for c in calls), sum(c.size for c in calls)


def expected_copies(calls, syncs):
    """{direction: (copies, bytes)} that the kernel makes for the calls.

    Every map fills its slot, whatever the direction. A sync for the
    device and the unmap copy only in the direction of the mapping.
    """
    maps, size = total(calls)
    synced = [n for way, n in syncs if way == TO_DEVICE]
    return {TO_DEVICE: (maps + len(synced), size + sum(synced)),
            FROM_DEVICE: total([c for c in calls
                                if c.direction == FROM_DEVICE])}


def cell(rows, name):
    """Value and text of the one row that covers all devices."""
    found = [m for m in rows if m["name"] == name
             and not any(m["dimensions"].values())]
    if len(found) != 1:
        return None, "%d rows" % len(found)
    if found[0]["value"] is None:
        return None, "no value: " + found[0]["notes"]
    return int(found[0]["value"]), found[0]["value"]


def event_name(event):
    """Kind and layer of one recorded event."""
    kind, hook = event["kind"], event["source"]["hook"]
    if kind == "copy":
        return "copy events, " + event["data"]["direction"]
    if kind in ("map_result", "unmap"):
        return "%s events, %s" % (
            kind, "bounce slots" if "swiotlb" in hook else "DMA calls")
    if kind == "sync_request":
        return kind + " events, for " + hook.rsplit("_", 1)[1]
    return kind + " events"


BOUNCE_MAPS = "map_result events, bounce slots"
SIZE_FIELD = {"bounce_attempt": "requested_bytes", "map_result": "mapped_bytes",
              "copy": "bytes", "sync_request": "length"}


def event_totals(events):
    """{name: (events, bytes)}; an unknown size adds no bytes."""
    hits, size = Counter(), Counter()
    for event in events:
        name = event_name(event)
        hits[name] += 1
        size[name] += int(event["data"].get(
            SIZE_FIELD.get(event["kind"])) or 0)
    return {name: (hits[name], size[name]) for name in hits}


def counter_change(events, name):
    """Last minus first snapshot of one of the program's counters."""
    values = [int(e["data"]["value"]) for e in events
              if e["kind"] == "counter_snapshot"
              and e["data"]["counter_id"] == name]
    return values[-1] - values[0] if len(values) > 1 else "missing"


def call_sizes(events, singles, lists):
    """Failures in size, direction and end of each call, in the order made."""
    want = singles + lists
    got = {"dma-paths map": [], "dma-paths unmap": [], "map_result": []}
    for event in events:
        data = event["data"]
        if (event["kind"] == "exposure_fact"
                and data["kind"] == "dma-operation"):
            call, way = data["direction"].split("-", 1)
            got["dma-paths " + call].append(
                (data["length_bytes"], data.get("length_bytes_reason"), way))
        elif event_name(event) == "map_result events, DMA calls":
            got["map_result"].append(
                (data["mapped_bytes"], data.get("mapped_bytes_reason"), None))
    out = []
    for channel, calls in got.items():
        if len(calls) != len(want):
            out.append(Failure(channel + " calls", len(want), len(calls)))
            continue
        for i, (call, (size, reason, way)) in enumerate(zip(want, calls)):
            where = ("list %d of %d entries" % (i - len(singles), call.entries)
                     if i >= len(singles) else "single mapping %d" % i)
            right = ("to-device" if call.direction == TO_DEVICE
                     else "from-device")
            if way is not None and not way.startswith(right + "-"):
                out.append(Failure("%s direction, %s" % (channel, where),
                                   right, way))
            if way is not None and way.endswith("-direct"):
                # swiotlb=force: no call goes past the bounce buffers.
                out.append(Failure("%s end, %s" % (channel, where),
                                   "not direct", way))
            if size == str(call.size) or (
                    size is None and call.entries > SIZED_ENTRIES
                    and reason == TOO_LONG):
                continue
            out.append(Failure("%s size, %s" % (channel, where), call.size,
                               size or "unknown (%s)" % reason))
    return out


def losses(session, skipped):
    """Every loss that the recording declares, or cannot state."""
    out = []
    quality = session["quality"]
    for name in ("detail", "aggregate"):
        if quality[name]["loss_count"] is None:
            out.append(Failure("declared loss, " + name, 0, "unknown"))
    parts = dict(quality, **quality["correlation"]["relations"])
    for name, part in parts.items():
        # The other parts have no number in a good recording either.
        want = skipped if name == "detail" else 0
        if part["loss_count"] not in (None, str(want)):
            out.append(Failure("declared loss, " + name, want,
                               part["loss_count"]))
    return out


def per_device(rows, attempts):
    """The devices' own rows; the recording does not know their names."""
    def values(name):
        return {m["dimensions"]["device_id"]: int(m["value"] or 0)
                for m in rows if m["name"] == name
                and m["dimensions"]["device_id"]}
    hits, size = values("bounce_attempts"), values("requested_bounce_bytes")
    got = sorted((hits.get(d, 0), size.get(d, 0)) for d in {*hits, *size})
    want = sorted(attempts.values())
    return [] if got == want else [
        Failure("bounce_attempts and bytes by device", want, got)]


def compare(out, skipped=0):
    """All failures of one guest run; an empty list is a pass.

    skipped: this many map records are missing, and nothing else.
    """
    read(out, "done.txt")
    for step in ("record.log", "report.json", "shared.txt"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("guest", "exit 0 of " + step, code)
    if read(out, "traffic.txt").strip() != "inside":
        raise Missing("guest", "traffic inside the recording",
                      "the recording ended first")
    singles, lists, syncs = module_log(read(out, "dmesg.txt"))
    attempts = histogram(out, "attempts")
    copies = histogram(out, "copies")
    profile = read(out, "kprobe_profile.txt").split()
    if len(profile) != 3 or profile[2] != "0":
        raise Missing("kernel counter copies", "0 missed", " ".join(profile)
                      or "missing")
    others = sorted(set(attempts) - {DMA_DEV, SG_DEV})
    fails = []

    def expect(channel, want, got):
        """Exact, or at least that much when another device adds to it."""
        if got == want or (others and isinstance(got, tuple)
                           and all(g >= w for g, w in zip(got, want))):
            return
        fails.append(Failure(channel, want, got))

    # Two witnesses: the module logs and the kernel must agree first.
    calls = singles + lists
    made = expected_copies(calls, syncs)
    for device, want in ((DMA_DEV, total(singles)), (SG_DEV, total(lists))):
        if attempts.get(device) != want:
            fails.append(Failure("kernel counter attempts, " + device, want,
                                 attempts.get(device, "missing")))
    ways = ((TO_DEVICE, "original_to_bounce"),
            (FROM_DEVICE, "bounce_to_original"))
    for way, name in ways:
        expect("kernel counter copies, " + name, made[way],
               copies.get(way, "missing"))
    counted = sum(n for n, _ in copies.values())
    if int(profile[1]) < counted:
        fails.append(Failure("kernel counter copies", "%d hits" % counted,
                             profile[1]))

    hits = sum(n for n, _ in attempts.values())
    size = sum(n for _, n in attempts.values())
    # The kernel's count; where it has none, the modules' logs are right.
    copied = {way: copies.get(way, made[way]) for way, _ in ways}
    session = read_json(out, "capture/session.json")
    fails += losses(session, skipped)

    events = [json.loads(line) for line in
              read(out, "capture/events.ndjson").splitlines()]
    found = event_totals(events)
    slots = total(calls)[0]
    maps = (hits - skipped, size)
    if skipped:
        # Which ones is not known, so neither is their size.
        maps = maps[0], found.get(BOUNCE_MAPS, maps)[1]
    for name, want in (
            ("bounce_attempt events", (hits, size)),
            (BOUNCE_MAPS, maps),
            ("copy events, original_to_bounce", copied[TO_DEVICE]),
            ("copy events, bounce_to_original", copied[FROM_DEVICE])):
        if found.get(name) != want:
            fails.append(Failure(name, want, found.get(name, "missing")))
    # The kernel counters do not see these; the module logs do.
    expect("unmap events, bounce slots", (slots, 0),
           found.get("unmap events, bounce slots", "missing"))
    expect("unmap events, DMA calls", (len(calls), 0),
           found.get("unmap events, DMA calls", "missing"))
    expect("sync_request events, for device",
           (len(syncs), sum(n for _, n in syncs)),
           found.get("sync_request events, for device", "missing"))
    # The kernel makes one for each slot that it unmaps.
    expect("sync_request events, for cpu", total(calls),
           found.get("sync_request events, for cpu", "missing"))
    for name, want in (("swiotlb.bounce_attempts", hits),
                       ("swiotlb.requested_bytes", size)):
        got = counter_change(events, name)
        if got != want:
            fails.append(Failure("counter " + name, want, got))
    fails += call_sizes(events, singles, lists)

    rows = read_json(out, "report.json")["metrics"]
    synced = sum(n for name, (n, _) in found.items()
                 if name.startswith("sync_request"))
    released = found.get("unmap events, bounce slots", (0, 0))[0]
    for name, want in (
            ("bounce_attempts", hits),
            ("requested_bounce_bytes", size),
            ("counter_bounce_attempts", hits),
            ("counter_requested_bounce_bytes", size),
            ("successful_allocations", maps[0]),
            ("failed_allocations", 0),
            ("mapped_bytes_total", maps[1]),
            ("copy_original_to_bounce_bytes", copied[TO_DEVICE][1]),
            ("copy_bounce_to_original_bytes", copied[FROM_DEVICE][1]),
            # These two against the events, which are checked above.
            ("sync_requests", synced),
            ("completed_lifetime_count", released - skipped)):
        value, text = cell(rows, name)
        if value != want:
            fails.append(Failure(name, want, text))
    # Not known, or not recorded here: never a number.
    for name in ("conversion_request_bytes", "known_shared_region_bytes",
                 *WITHHELD):
        value, text = cell(rows, name)
        if value is not None or not text.startswith("no value"):
            fails.append(Failure(name, "no value", text))
    fails += per_device(rows, attempts)
    for m in rows:
        if "private_pool" in m["name"]:
            fails.append(Failure(m["name"], "no row", m["value"]))
    for name in ("successful_allocations", "mapped_bytes_total",
                 "copy_original_to_bounce_bytes",
                 "copy_bounce_to_original_bytes"):
        shares = [m for m in rows if m["name"] == name
                  and m["dimensions"]["device_id"]]
        if not shares:
            fails.append(Failure(name + " of a device",
                                 "no value, " + NOT_LINKED, "no row"))
        for m in shares:
            if m["value"] is not None or NOT_LINKED not in m["notes"]:
                fails.append(Failure(
                    "%s of device %s" % (name, m["dimensions"]["device_id"]),
                    "no value, " + NOT_LINKED,
                    m["value"] or "no value: " + m["notes"]))
    shared = read(out, "shared.txt")
    for line in SHARED_LINES:
        if line not in shared:
            fails.append(Failure("shared", repr(line), "not on the screen"))
    if fails and others:
        # Its calls add to the numbers above: say so first.
        fails.insert(0, Failure("guest", "no other device in use",
                                "active: " + ", ".join(others)))
    return fails


def kernel_skips(out):
    """How many map records are missing because the kernel skipped our probe.

    0 unless this explains every failure: the recording declares only such
    a loss, one of its probes was skipped as often, and all else is right.
    """
    try:
        reason = read_json(out, "capture/session.json")[
            "quality"]["detail"]["reason"]
        only = ONLY_SKIPS.match(reason)
        skipped = int(only[1]) if only else 0
        counts = [int(line.split()[1])
                  for line in read(out, "misses.txt").splitlines()]
        if skipped and skipped in counts and not compare(out, skipped):
            return skipped
    except (Missing, KeyError, TypeError, ValueError, IndexError):
        pass
    return 0


def check(out):
    """Like compare(); a missing input is one failure."""
    try:
        return compare(out)
    except Missing as exc:
        return [exc.failure]
    except (KeyError, TypeError, ValueError, AttributeError) as exc:
        return [Failure("guest", "files of the known form", repr(exc))]
