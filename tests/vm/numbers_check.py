# SPDX-License-Identifier: GPL-3.0-or-later
"""Compare the recordings with counters that are not MemVeil's.

Reads the files that numbers_guest.py left. Expected values come from
the logs of the three test modules and from the kernel's own trace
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
# What is open, and for how long: a number only when no record is missing.
OPEN_ROWS = ("live_observed_allocation_bytes", "open_mappings",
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
              "copy": "bytes", "sync_request": "bytes"}


def event_totals(events):
    """{name: (events, bytes)}; an unknown size adds no bytes."""
    hits, size = Counter(), Counter()
    for event in events:
        name = event_name(event)
        hits[name] += 1
        size[name] += int(event["data"].get(
            SIZE_FIELD.get(event["kind"])) or 0)
    return {name: (hits[name], size[name]) for name in hits}


def open_rows(events, session):
    """OPEN_ROWS as the records of the bounce slots and their times give them.

    The number and size of these records are checked against the kernel's.
    """
    slots, now, most, spent = {}, 0, 0, 0
    for event in events:
        name, data = event_name(event), event["data"]
        if name not in (BOUNCE_MAPS, "unmap events, bounce slots"):
            continue
        at = int(event["ts_ns"])
        if name == BOUNCE_MAPS:
            slots[data["mapping_id"]] = int(data["mapped_bytes"]), at
            now += int(data["mapped_bytes"])
            most = max(most, now)
        else:
            size, since = slots.pop(data["mapping_id"], (0, at))
            now -= size
            spent += size * ((at - since) // 1000)
    end = int(session["capture"]["window"]["end_ns"])
    ages = [end - since for _, since in slots.values()]
    spent += sum(size * ((end - since) // 1000)
                 for size, since in slots.values())
    return dict(zip(OPEN_ROWS, (now, len(slots), most,
                                max(ages, default=None), spent)))


def row_failures(rows, wants, where=""):
    """Failures of rows; None is a row that says why it has no value."""
    out = []
    for name, want in wants.items():
        value, text = cell(rows, name)
        if value != want or (want is None
                             and not text.startswith("no value")):
            out.append(Failure(where + name,
                               "no value" if want is None else want, text))
    return out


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
                (data["bytes"], data.get("bytes_reason"), way))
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
    if "sample" in session["capture"]:
        fails.append(Failure("sample", "none without --one-of",
                             session["capture"]["sample"]))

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
    known = (dict.fromkeys(OPEN_ROWS) if skipped
             else open_rows(events, session))
    fails += row_failures(rows, {"conversion_request_bytes": None, **known})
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
    # The screen folds long lines.
    shared = " ".join(read(out, "shared.txt").split())
    for line in SHARED_LINES:
        if line not in shared:
            fails.append(Failure("shared", repr(line), "not on the screen"))
    if fails and others:
        # Its calls add to the numbers above: say so first.
        fails.insert(0, Failure("guest", "no other device in use",
                                "active: " + ", ".join(others)))
    return fails


RECORDER_KIB = 256 * 1024


def overload(out):
    """Failures of the recording that got more than it can store.

    What is stored and what is declared as lost must be all that the kernel
    counted. The kernels of this check count every skipped run of a probe;
    before Linux 6.7 this would be a lower bound.
    """
    for step in ("overload.log", "overload.json", "overload.txt"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("overload", "exit 0 of " + step, code)
    hits = sum(n for n, _ in histogram(out, "overload").values())
    stored = int(read(out, "overload.stored"))
    fails = []
    memory = int(read(out, "overload.memory"))
    if not memory:
        raise Missing("overload", "the memory of the program", "0 KiB")
    if memory > RECORDER_KIB:
        fails.append(Failure("overload, memory of the program, KiB",
                             "at most %d" % RECORDER_KIB, memory))
    lost = hits - stored
    if lost <= 0:
        fails.append(Failure("overload", "fewer records than the %d of the "
                             "kernel" % hits, stored))
    report = read_json(out, "overload.json")
    said = report["quality"]["detail"]["loss_count"]
    if said != str(lost):
        fails.append(Failure("overload, lost records", lost, said))
    if report["quality"]["detail"]["status"] != "partial":
        fails.append(Failure("overload, status", "partial",
                             report["quality"]["detail"]["status"]))
    if "detail: partial loss=%d\n" % lost not in read(out, "overload.txt"):
        fails.append(Failure("overload, text report", "loss=%d" % lost,
                             "not there"))
    for name, want in (("bounce_attempts", stored),
                       ("counter_bounce_attempts", hits)):
        value, text = cell(report["metrics"], name)
        if value != want:
            fails.append(Failure("overload, " + name, want, text))
    return fails


# What the guest gives to --one-of.
ONE_OF = 8
SG_TIME = re.compile(r"mv-sg-oracle: time nents=(\d+) rounds=(\d+) ")
WHOLE = (1, 1, 1)


def stored_calls(events):
    """What the events of a recording hold, small enough to leave the guest.

    calls: {name: [events, bytes]}. mappings: [maps, copies, unmaps, how many
    mappings have so many]. unpaired: events that name no mapping, or that the
    program could not pair.
    """
    hits, size, unpaired = Counter(), Counter(), 0
    each = {}
    for event in events:
        name, kind = event_name(event), event["kind"]
        hits[name] += 1
        size[name] += int(event["data"].get(SIZE_FIELD.get(kind)) or 0)
        if kind not in ("map_result", "copy", "unmap"):
            continue
        mapping = event["data"].get("mapping_id")
        if not mapping or event["source"].get("correlation") == "unpaired":
            unpaired += 1
            continue
        at = ("map_result", "copy", "unmap").index(kind)
        each.setdefault(mapping, [0, 0, 0])[at] += 1
    shapes = Counter(map(tuple, each.values()))
    return {"calls": {name: [hits[name], size[name]] for name in hits},
            "mappings": [[*shape, n] for shape, n in sorted(shapes.items())],
            "unpaired": unpaired}


def sampled(out):
    """Failures of the recording that kept 1 of 8 mappings.

    Its totals must be the kernel's, also those that no record has: what is
    stored and what it says it left out are all calls. A mapping is there with
    its copy and its release, or not at all.
    """
    for step in ("sampled.log", "sampled.json"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("sampled", "exit 0 of " + step, code)
    attempts = histogram(out, "sampled-attempts")
    copies = histogram(out, "sampled-copies")
    run = read(out, "sampled.dmesg").split(SG_END)
    lists = SG_TIME.findall(run[-2]) if len(run) > 1 else []
    made = sum(int(n) * int(rounds) for n, rounds in lists)
    if not made:
        raise Missing("list module log", "the lists of the sample", "none")
    fails = []

    def expect(channel, want, got):
        if got != want:
            fails.append(Failure("sampled, " + channel, want, got))

    expect("kernel counter attempts, " + SG_DEV, made,
           attempts.get(SG_DEV, (0, 0))[0])
    hits = sum(n for n, _ in attempts.values())
    size = sum(n for _, n in attempts.values())
    to_bounce = copies.get(TO_DEVICE, (0, 0))
    back = copies.get(FROM_DEVICE, (0, 0))

    text = read(out, "sampled-session.json")
    session = read_json(out, "sampled-session.json")
    sample = session["capture"].get("sample") or {}
    expect("one_of", str(ONE_OF), sample.get("one_of"))
    left = sample.get("left_out")
    if left is None:
        raise Missing("sampled", "what was left out", "not there")
    left = {name: int(n) for name, n in left.items()}
    expect("copies of unknown length", 0, left["copies_of_unknown_length"])
    expect("lost records", "0", session["quality"]["detail"]["loss_count"])
    expect("silent hooks", 0, text.count("hooks silent"))

    stored = read_json(out, "sampled-stored.json")
    calls = {name: tuple(n) for name, n in stored["calls"].items()}
    expect("attempts on record", (hits, size),
           calls.get("bounce_attempt events"))
    # A release has no size.
    for name, want, more in (
            (BOUNCE_MAPS, (hits, size), (left["maps"], left["map_bytes"])),
            ("unmap events, bounce slots", (hits, 0), (left["unmaps"], 0)),
            ("copy events, original_to_bounce", to_bounce,
             (left["copies_to_device"], left["copies_to_device_bytes"])),
            ("copy events, bounce_to_original", back,
             (left["copies_from_device"],
              left["copies_from_device_bytes"]))):
        have = calls.get(name, (0, 0))
        expect(name + " and left out", want,
               (have[0] + more[0], have[1] + more[1]))
    rows = read_json(out, "sampled.json")["metrics"]
    for name, want in (("bounce_attempts", hits),
                       ("successful_allocations", hits),
                       ("mapped_bytes_total", size),
                       ("copy_original_to_bounce_bytes", to_bounce[1]),
                       ("copy_bounce_to_original_bytes", back[1])):
        value, said = cell(rows, name)
        expect("report, " + name, want, value if value is not None else said)
    low = [row["name"] for row in rows if row.get("at_least")]
    expect("report, lower bounds", [], low)
    for name in OPEN_ROWS:
        expect("report, " + name, None, cell(rows, name)[0])

    kept = calls.get(BOUNCE_MAPS, (0, 0))[0]
    if abs(kept * ONE_OF - hits) * 20 > hits:
        expect("mappings on record", "%d, or 5 %% more or less"
               % (hits // ONE_OF), kept)
    broken = [shape for shape in stored["mappings"]
              if (shape[0], min(shape[1], 1), shape[2]) != WHOLE]
    expect("mappings without a map, a copy or a release", [], broken)
    expect("events without a mapping", 0, stored["unpaired"])
    return fails


SCRIPT_END = "mv-oracle: script complete"
HELD = re.compile(r"mv-oracle: op=\d+ mapping=\d+ held-open")


def edges(out):
    """Failures of a mapping from before the recording, and of a failed one.

    The first load of the module left one mapping, which ends in the
    recording. In the second load one call fails after it got its slot: the
    kernel gives that slot back by itself.
    """
    code = read(out, "edges.log.exit").strip()
    if code != "0" or read(out, "edges.in-time").strip() != "True":
        raise Missing("edges", "exit 0 after the traffic", code)
    first, second = read(out, "edges.dmesg").split(SCRIPT_END)[-3:-1]
    tried, mapped = DMA_TRY.findall(second), dict(DMA_OK.findall(second))
    if len(HELD.findall(first)) != 1 or len(mapped) != len(tried) - 1:
        raise Missing("DMA module log", "one mapping kept and one failed",
                      "%d of %d mapped" % (len(mapped), len(tried)))
    events = [json.loads(line) for line in
              read(out, "edges.ndjson").splitlines()]
    slots = len(tried), sum(int(size) for _, size in tried)
    found = event_totals(events)
    synced = [int(size) for _, way, size in DMA_SYNC.findall(second)
              if way == TO_DEVICE]
    fails = []
    for name, want in (
            ("bounce_attempt events", slots), (BOUNCE_MAPS, slots),
            # The failed call had filled its slot already.
            ("copy events, original_to_bounce",
             (slots[0] + len(synced), slots[1] + sum(synced))),
            ("unmap events, bounce slots", (slots[0] + 1, 0)),
            ("unmap events, DMA calls", (len(mapped) + 1, 0))):
        if found.get(name) != want:
            fails.append(Failure("edges, " + name, want,
                                 found.get(name, "missing")))
    want = [op in mapped for op, _ in tried]
    calls = {"dma-paths": [e["data"]["native_result"] == 0 for e in events
                           if e["data"].get("kind") == "dma-operation"
                           and e["data"]["direction"].startswith("map-")],
             "map_result": [e["data"]["success"] for e in events
                            if event_name(e) == "map_result events, DMA calls"]}
    fails += [Failure("edges, success of each call, " + name, want, got)
              for name, got in calls.items() if got != want]
    rows = read_json(out, "edges.json")["metrics"]
    # The old mapping has an end only: no lifetime, and nothing is open.
    for name, want in (("completed_lifetime_count", slots[0]),
                       *((name, None) for name in OPEN_ROWS)):
        value, text = cell(rows, name)
        if value != want:
            fails.append(Failure("edges, " + name, want or "no value", text))
    return fails


DMA_SHORT = re.compile(r"mv-oracle: op=0 mapping=0 witness copy=(clamped|early) "
                       r"copied=(\d+) verified=(\d+)")
SLOT_MAP = "fexit:swiotlb_tbl_map_single"


def kept(out):
    """Failures of short copies, and of a mapping that nothing unmapped.

    The module asked for more than its mapping holds, then for a copy after
    the unmap; it read its bounce slot to see what the kernel really copied.
    Its last mapping was there until after the end of the recording.
    """
    for step in ("kept.log", "kept.json"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("kept", "exit 0 of " + step, code)
    if read(out, "kept.in-time").strip() != "True":
        raise Missing("kept", "traffic inside the recording", "it ended first")
    *short, script = read(out, "kept.dmesg").split(SCRIPT_END)[-4:-1]
    seen = [DMA_SHORT.findall(text) for text in short]
    held_open = HELD.findall(script)
    sizes = [int(n) for text in (*short, script)
             for _, n in DMA_OK.findall(text)]
    if ([[way for way, _, _ in found] for found in seen]
            != [["clamped"], ["early"]] or len(held_open) != 1):
        raise Missing("DMA module log", "two short copies, one mapping kept",
                      "%s, %d kept" % (seen, len(held_open)))
    synced = [(way, int(n)) for text in (*short, script)
              for _, way, n in DMA_SYNC.findall(text)]
    last = int(DMA_OK.findall(script)[-1][1])
    # What was asked of the two short ones is not what was copied.
    done = [int(found[0][2]) for found in seen]
    want = {
        "copies to the device": sizes + done + [
            n for way, n in synced[len(short):] if way == TO_DEVICE],
        "mappings": sizes,
        "sync requests": [n for _, n in synced],
        "open mappings": [last]}
    events = [json.loads(line) for line in
              read(out, "kept-events.ndjson").splitlines()]
    slots = {e["data"]["mapping_id"]: int(e["data"]["mapped_bytes"])
             for e in events if e["kind"] == "map_result"
             and e["source"]["hook"] == SLOT_MAP}
    mapped = list(slots.values())
    for event in events:
        if event["kind"] == "unmap":
            slots.pop(event["data"]["mapping_id"], None)
    got = {
        "copies to the device": [
            int(e["data"]["bytes"]) for e in events if e["kind"] == "copy"
            and e["data"]["direction"] == "original_to_bounce"],
        "mappings": mapped,
        "sync requests": [
            int(e["data"]["bytes"]) for e in events
            if event_name(e) == "sync_request events, for device"],
        "open mappings": list(slots.values())}
    fails = [Failure("kept, bytes of " + name, sorted(want[name]),
                     sorted(got[name]))
             for name in want if sorted(want[name]) != sorted(got[name])]
    session = read_json(out, "kept-session.json")
    rows = read_json(out, "kept.json")["metrics"]
    value, text = cell(rows, "copy_original_to_bounce_bytes")
    if value != sum(want["copies to the device"]):
        fails.append(Failure("kept, copy_original_to_bounce_bytes",
                             sum(want["copies to the device"]), text))
    return fails + row_failures(rows, open_rows(events, session), "kept, ")


# Bytes of one slot of the bounce buffer.
SLOT = 2048
POOL_ROW = re.compile(r"^  pool_(used|capacity)_bytes\{pool=swiotlb-default\} = "
                  r"(\d+) bytes ", re.M)


def pool(out):
    """Failures of the numbers of a bounce buffer that is in use.

    The kernel's own count of used slots was read all the time from the end
    of the traffic to the end of the program.
    """
    for step in ("pool.log", "pool.txt"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("pool", "exit 0 of " + step, code)
    report = read(out, "pool.txt")
    fails = []
    hits = read(out, "pool.count").strip()
    if hits == "0" or "bounce_attempts = %s count" % hits not in report:
        fails.append(Failure("pool, bounce_attempts", hits, "another number"))
    slots, least, most = map(int, read(out, "pool.slots").split())
    if not least:
        raise Missing("pool", "a bounce buffer in use", "0 slots")
    rows = {name: int(size) for name, size in POOL_ROW.findall(report)}
    if rows.get("capacity") != slots * SLOT:
        fails.append(Failure("pool, capacity", slots * SLOT,
                             rows.get("capacity", "no number")))
    if not least * SLOT <= rows.get("used", -1) <= most * SLOT:
        fails.append(Failure("pool, use", "%d to %d" % (
            least * SLOT, most * SLOT), rows.get("used", "no number")))
    return fails


def queue_uses(calls):
    """{(device, queue): uses} that a recording must have.

    `virtqueue_kick` is one use, with the two calls that it consists of; some
    kernels make them without the functions. A driver works in one way only.
    """
    rows = {}
    for name, device, queue, hits in calls:
        rows.setdefault((device, queue), {})[name] = hits
    for found in rows.values():
        if "virtqueue_kick" in found:
            found.pop("virtqueue_kick_prepare", None)
            found.pop("virtqueue_notify", None)
        if "virtqueue_get_buf" in found:
            found.pop("virtqueue_get_buf_ctx", None)
    return {queue: sum(found.values()) for queue, found in rows.items()}


def queues(out):
    """Failures of the uses of virtio queues with real devices behind them.

    The guest has swiotlb=force, so each map call for them bounced.
    """
    code = read(out, "queues.log.exit").strip()
    if code != "0":
        raise Missing("queues", "exit 0 of the recording", code)
    facts = read_json(out, "queues.json")
    uses = queue_uses(facts["calls"])
    recorded, maps = [], {}
    pairs = [0, 0, 0]
    for line in read(out, "queues-events.ndjson").splitlines():
        event = json.loads(line)
        data = event["data"]
        if data.get("kind") == "queue-use-window":
            recorded.append(int(data["uses"]))
        elif event["kind"] in ("map_result", "unmap"):
            release = event["kind"] == "unmap"
            pairs[release] += 1
            pairs[2] += release and data["generation"] is not None
        elif data.get("direction", "").startswith("map-"):
            ways = maps.setdefault(event["source"]["hook"], [])
            ways.append(data["direction"].rpartition("-")[2])
    fails = []
    if not maps:
        raise Missing("queues", "map calls", "none")
    report = read(out, "queues-report.txt")
    for hook, ways in maps.items():
        said = "%s %d of %d" % (hook.partition(":")[2], len(ways), len(ways))
        others = len(ways) - ways.count("bounced")
        if others or said not in report:
            fails.append(Failure("queues, calls that bounced", said,
                                 "%d others" % others))
    if facts["dma"] is not None and facts["dma"] != pairs:
        fails.append(Failure("queues, maps, unmaps and pairs of them",
                             facts["dma"], pairs))
    # Nothing else uses these: the network card in both directions, the disk
    # and the console.
    for kind, least in (("net", 2), ("block", 1), ("console", 1)):
        wanted = [n for (device, _), n in sorted(uses.items())
                  if device in facts["devices"][kind]]
        if len(wanted) < least:
            raise Missing("queues", "calls for the queues of " + kind, wanted)
        for want in wanted:
            if want in recorded:
                recorded.remove(want)
            else:
                fails.append(Failure("queues, uses of one of " + kind, want,
                                     sorted(recorded)))
    return fails


# How each recording of measure_cycles must end.
CYCLE_ENDS = {"stop": "0", "kill": "-9", "early": "0", "full": "1"}


def busy(out):
    """Failures of a recording while six programs read a disk.

    What the kernel skipped for both programs of a mapping or a copy is lost;
    the recording must know how many, and have the rest.
    """
    for step in ("busy.log", "busy.json"):
        code = read(out, step + ".exit").strip()
        if code != "0":
            raise Missing("busy", "exit 0 of " + step, code)
    if read(out, "busy.readers").strip() != "0":
        raise Missing("busy", "six readers without an error", "an error")
    each = histogram(out, "busy").values()
    hits, size = sum(n for n, _ in each), sum(n for _, n in each)
    # A read copies its buffer once each way. The kernel's event for copies
    # skips calls under this load, its tracepoint for attempts does not.
    copies = 2 * hits
    session = read_json(out, "busy-session.json")
    noted = {e["source"]: e["interpretation"]
             for e in session["environment"]["evidence"]}
    fails, both = [], {}
    for kind, first in (("mapping-lifecycle", "mv_map_result_misses"),
                        ("copy-actual", "mv_bounce_misses")):
        skipped, again, saved = (int(noted["%s.%s" % (kind, name)])
                                 for name in (first, "deferred", "recovered"))
        both[kind] = skipped + again - saved
        if skipped >= 100 and not saved:
            fails.append(Failure("busy, saved by the second program, " + kind,
                                 "some of %d" % skipped, 0))
    lost = both["mapping-lifecycle"]
    unseen = sum(int(noted["mapping-lifecycle.mv_map_%s_misses" % name])
                 for name in ("enter", "outer"))
    stored = session["capture"]["integrity"]["kinds"]
    for kind, want in (("map_result", hits - lost),
                       ("copy", copies - both["copy-actual"])):
        if stored[kind] != str(want):
            fails.append(Failure("busy, %s events" % kind, want, stored[kind]))
    rows = read_json(out, "busy.json")["metrics"]
    fails += row_failures(rows, {
        "bounce_attempts": hits, "requested_bounce_bytes": size,
        "counter_bounce_attempts": hits,
        "successful_allocations": hits - lost,
        "failed_allocations": None if lost or unseen else 0}, "busy, ")
    if not lost:
        fails += row_failures(rows, {"mapped_bytes_total": size}, "busy, ")
    return fails + callers(read_json(out, "busy.json"), hits, size)


def callers(report, hits, size):
    """Failures of the table of who asked for the bounce buffers."""
    table = report["bounce_callers"]
    if not table or table["missed_calls"] is None:
        raise Missing("busy", "a table of callers with its missed calls",
                      table)
    rows, missed = table["rows"], int(table["missed_calls"])
    fails = []
    total = [sum(int(row[key]) for row in rows) for key in ("attempts", "bytes")]
    if total[0] + missed != hits or (not missed and total[1] != size):
        fails.append(Failure("busy, attempts and bytes of all callers",
                             (hits - missed, size), tuple(total)))
    nameless = sorted({row["reason"] for row in rows} - {"named"})
    if nameless:
        fails.append(Failure("busy, callers without a name", "none", nameless))
    return fails


def cycles(out):
    """Failures of what many started and ended recordings leave."""
    facts = read_json(out, "cycles.json")
    fails = []
    before, after = facts["before"], facts["after"]
    ready = [kind for kind, _, _ in facts["ends"] if kind != "early"]
    if ({kind for kind, _, _ in facts["ends"]} != set(CYCLE_ENDS)
            or len(facts["during"]) != len(ready)
            or min(facts["during"]) <= len(before["programs"])):
        raise Missing("cycles", "programs in the kernel during each",
                      facts["during"])
    for kind, code, said in facts["ends"]:
        if code != CYCLE_ENDS[kind]:
            fails.append(Failure("cycles, exit code after " + kind,
                                 CYCLE_ENDS[kind], "%s: %s" % (code, said)))
    for name in before:
        if after[name] != before[name]:
            fails.append(Failure("cycles, BPF %s left behind" % name,
                                 before[name], after[name]))
    code = read(out, "full-disk.json.exit").strip()
    if code != "0":
        fails.append(Failure("cycles, exit of report after a full disk", "0",
                             code))
    return fails


def ends(out):
    """Failures of the recordings that ended while records arrived."""
    fails = []

    def expect(what, want, got):
        if got != want:
            fails.append(Failure(what, want, got))

    for name, code, whole, partial in (("stopped", "0", "0", "0"),
                                       ("killed", "-9", "2", "4")):
        facts = read_json(out, name + ".json")
        if not facts["traffic"]:
            raise Missing(name, "traffic until the end", "it ended first")
        expect(name + ", exit code", code, facts["exit"])
        expect(name + ", left in bpffs", [], facts["pins"])
        expect(name + ", exit of report", whole,
               read(out, name + "-whole.txt.exit").strip())
        expect(name + ", exit of report --allow-partial", partial,
               read(out, name + "-report.json.exit").strip())
        report = read_json(out, name + "-report.json")
        value, text = cell(report["metrics"], "bounce_attempts")
        said = report["quality"]["detail"]["loss_count"]
        if not value:
            fails.append(Failure(name + ", bounce_attempts", "some", text))
        elif name == "killed":
            # What came after the last save is not known, and it says so.
            expect("killed, lost records", None, said)
            if value > facts["stored"]:
                fails.append(Failure("killed, bounce_attempts", "at most %d"
                                     % facts["stored"], value))
        else:
            expect("stopped, waits for its reader", True, facts["waits"])
            expect("stopped, whole before its last line", True, facts["whole"])
            if not (said and facts["before"] <= value + int(said)
                    <= facts["after"]):
                fails.append(Failure(
                    "stopped, stored and lost", "%d to %d" % (
                        facts["before"], facts["after"]),
                    "%d and %s" % (value, said)))
    return fails


# What `record` says, and the codes of `doctor` for its three sources: the
# tracepoint alone, and the two that need function tracing and types.
REASONS = {
    "not-root": ("tracefs-denied", "tracefs-denied", "tracefs-denied"),
    "no-privilege": ("load-eperm", "load-eperm", "load-eperm"),
    "no-tracefs": ("tracefs-not-mounted",) * 3,
    "no-ftrace": ("ftrace-disabled", "available", "ftrace-disabled"),
    "no-types": ("btf-truncated", "available", "btf-truncated"),
    "lockdown": ("lockdown-confidentiality",) * 3}
# Without a load `doctor` sees the missing right itself.
PASSIVE_CODES = {"load-eperm": "no-bpf-privilege"}
READY = ("ready", "ready-other-user", "ready-rights-only",
         "ready-newer-types")
SOURCES = ("attempt-trace", "mapping-lifecycle", "copy-actual")


# Here `doctor` runs only with --load-check: without it, it says nothing new.
LOAD_ONLY = (*READY[1:], "no-ftrace")


def ways(name):
    """How `doctor` is asked in this case."""
    return ("load",) if name in LOAD_ONLY else ("passive", "load")


def asked(out, name, verdict, code, codes):
    """Failures of `doctor`, with and without --load-check."""
    fails = []
    for way in ways(name):
        doc = read_json(out, "doctor-%s-%s.json" % (name, way))
        found = {c["name"]: c["reason_code"] for c in doc["capabilities"]}
        want = dict(zip(SOURCES, codes))
        said = verdict
        if way == "passive":
            want = {k: PASSIVE_CODES.get(v, v) for k, v in want.items()}
            said = {"ready": "ready-load-unchecked"}.get(verdict, verdict)
        got = (read(out, "doctor-%s-%s.json.exit" % (name, way)).strip(),
               doc["verdict"], found)
        if got != (code, said, want):
            fails.append(Failure("doctor, %s, %s" % (name, way),
                                 (code, said, want), got))
    return fails


def refused(out):
    """Failures of what this kernel must refuse, and of `doctor` there.

    /dev/stderr is another file meanwhile, so each reason came through fd 2.
    """
    fails = []
    for name in READY:
        fails += asked(out, name, "ready", "0", ("available",) * 3)
    for name, (code, first, rest) in REASONS.items():
        said = re.findall(r"^memveil record: code: (.*)$",
                          read(out, "refused-%s.txt.err" % name), re.M)
        got = (read(out, "refused-%s.txt.exit" % name).strip(), said,
               read(out, "refused-%s.left" % name).strip())
        if got != ("3", [code], "False"):
            fails.append(Failure("refused, " + name,
                                 "exit 3, %s, no directory" % code, got))
        fails += asked(out, name, "unavailable", "3", (first, rest, rest))
    return fails


# Loading or unloading the probes changes a few mapped pages.
MAPPED_NEAR = 8
PAGE = 4096
WITNESS = "memveil_shared_witness"
# Pages that numbers_guest.py lets the kernel's DMA pools have.
DMA_POOL_PAGES = 5
LEDGER = re.compile(r"^(share|return) id=(\d+) (?:offset=\d+ )?pages=(\d+) "
                    r"rc=(-?\d+) start_ns=(\d+) end_ns=(\d+)$", re.M)
AGAIN = re.compile(r"^again id=(\d+) pages=\d+ rc=0 ", re.M)
WALK = re.compile(r"^walk .* mapped=(\d+) shared=(\d+) .*$", re.M)
POOL = re.compile(r"^pool pages=(\d+) large=(\d+)$", re.M)
IMAGE = re.compile(r"^image pages=(\d+) shared=\1$", re.M)
KCORE = re.compile(r"^mapped=(\d+) shared=(\d+)(?: kernel=(\d+))?$")
# A block of this many pages has one entry in the page tables.
LARGE = 512
# The functions of the module that share, by the size of the share.
SHARERS = {True: "witness_decrypt_large", False: "witness_decrypt"}


def fact_value(facts, fact, key):
    """One value of a fact, or in words why there is none."""
    found = facts.get(fact)
    if found is None:
        return "no line"
    if found["status"] != "known":
        return "%s: %s" % (found["status"], found["reason"])
    return found["values"].get(key, "no value")


def shared_facts(out):
    """The facts of the screen by id, and those that repeat."""
    for name in ("before.txt", "witnessed.json"):
        code = read(out, name + ".exit").strip()
        if code != "0":
            raise Missing("shared", "exit 0 of " + name, code)
    facts = read_json(out, "witnessed.json")["facts"]
    return (facts, facts["called_from"],
            [change["values"] for change in facts["change"]])


def size_text(pages):
    """A size as the screen writes it, up to 1 GiB."""
    kib = pages * PAGE // 1024
    return "%d KiB" % kib if kib < 1024 else "%.1f MiB" % (kib / 1024)


def calls_of(text):
    return [(kind, *map(int, rest)) for kind, *rest in LEDGER.findall(text)]


def sharing(out):
    """Failures of `memveil shared` against the module that shared.

    The module's ledger has each call. It walked the page tables before all
    of them, after the first recording, whose screen is text, and after the
    second one, whose screen is JSON and compares itself with the first.
    """
    facts, callers, changes = shared_facts(out)
    ledger = read(out, "ledger.txt")
    calls = calls_of(ledger)
    walks = list(WALK.finditer(ledger))
    pool = POOL.search(ledger)
    again = AGAIN.findall(ledger)
    if (len(walks) != 3 or not calls or not pool or not again
            or any(rc for _, _, _, rc, _, _ in calls)):
        raise Missing("sharing module", "every call done, and three walks",
                      "not all")
    image = IMAGE.search(ledger)
    image = int(image[1]) if image else 0
    pool, pool_large = int(pool[1]), int(pool[2])
    code, before, shared = [int(walk[2]) for walk in walks]
    mapped = int(walks[2][1])
    # The second recording sees only returns of these.
    early = calls_of(ledger[:walks[1].start()])
    old = {ident for _, ident, *_ in early}
    ranges = {ident: pages for kind, ident, pages, *_ in calls
              if kind == "share" and ident not in old}
    back = Counter()
    for kind, ident, pages, *_ in calls:
        if kind == "return":
            back[ident] += pages
    kept = {ident: pages - back[ident] for ident, pages in ranges.items()
            if pages > back[ident]}
    fails = []
    # Large entries are the usual ones on a real guest: some of each kind.
    if not pool_large or LARGE not in kept.values() or LARGE not in [
            pages for _, _, pages, *_ in early]:
        fails.append(Failure("sharing module, 2 MiB entries",
                             "in the pool, before and during the recording",
                             "not all"))
    slots = int(read(out, "nslabs.txt"))
    if pool * PAGE != slots * SLOT:
        fails.append(Failure("sharing module, pages of the bounce pool",
                             slots * SLOT // PAGE, pool))
    # Two witnesses of the module: its calls, and its walks. The first walk
    # finds the pages with code, which have no such mark.
    for name, some, walked in (("before", early, before),
                               ("after", calls, shared)):
        every = code + pool + sum(p if kind == "share" else -p
                                  for kind, _, p, *_ in some)
        if walked != every:
            fails.append(Failure("sharing module, pages without the mark "
                                 + name, every, walked))

    def value(fact, key):
        return fact_value(facts, fact, key)

    returned = sum(back[ident] for ident in ranges)
    other = shared - pool - DMA_POOL_PAGES
    for fact, key, want in (
            ("guest", "platform", "AMD SEV-SNP"),
            ("shared_at_end", "shared_pages", shared + image),
            ("shared_at_end", "shared_bytes", (shared + image) * PAGE),
            ("bounce_pool", "pages", pool),
            ("dma_pools", "pages", DMA_POOL_PAGES),
            ("other", "pages", other),
            ("still_shared", "ranges", len(kept)),
            ("still_shared", "pages", sum(kept.values())),
            ("given_back", "pages", returned),
            ("given_back", "pages_returned_without_a_share_seen",
             sum(back[ident] for ident in old)),
            ("failed_returns", "pages", 0),
            ("page_table_check", "pages_more_shared_than_the_calls_say", 0),
            ("given_back_late", "ranges", 1),
            ("given_back_late", "pages_at_most", calls[-1][2]),
            # What was shared before came back while the command ran.
            ("given_back_late", "old_pages_at_most", 0),
            ("command", "exit_status", 0)):
        got = value(fact, key)
        if got != str(want):
            fails.append(Failure("shared, %s %s" % (fact, key), want, got))
    if image:
        got = value("kernel_image", "pages")
        if got != str(image):
            fails.append(Failure("shared, kernel-image pages", image, got))
    got = value("shared_at_end", "mapped_pages")
    if not got.isdigit() or abs(int(got) - mapped) > MAPPED_NEAR:
        fails.append(Failure("shared, mapped pages", "%d, give or take %d"
                             % (mapped, MAPPED_NEAR), got))
    names = {ident: SHARERS[pages == LARGE] for ident, pages in ranges.items()}
    by_name = {}
    for ident, pages in kept.items():
        by_name.setdefault(names[ident], []).append(pages)
    want = sorted((name, WITNESS, "True", str(len(pages)), str(sum(pages)))
                  for name, pages in by_name.items())
    got = sorted(tuple(str(fact["values"].get(key)) for key in (
        "function", "module", "module_loaded_at_end", "ranges", "pages"))
        for fact in callers)
    if got != want:
        fails.append(Failure("shared, called from", want, got))
    fails += changed(changes, before + image, shared + image, other - (
        shared - before))
    fails += screen(out, (
        ("SHARED AT THE END", before + image),
        ("I/O bounce pool", pool), ("DMA pools", DMA_POOL_PAGES),
        ("kernel image", image), ("other", before - pool - DMA_POOL_PAGES)))
    fails += by_kcore(read(out, "kcore.txt"), mapped, shared, None)
    return fails + held(calls, ranges, value)


def by_kcore(line, mapped, shared, kernel):
    """Failures of the script that reads /proc/kcore."""
    found = KCORE.match(line.strip())
    got = [int(n) if n else None for n in found.groups()] if found else line
    if (found and got[1:] == [shared, kernel]
            and abs(got[0] - mapped) <= MAPPED_NEAR):
        return []
    return [Failure("kcore_walk.py", (mapped, shared, kernel), got)]


# The pages that numbers_guest.py shares, by what they are.
OWNED = {"process": 3, "file-cache": 2, "slab": 1, "page-table": 1}
FREED = 1024


def kinds(out):
    """Failures of what `memveil shared` says the pages of `other` are."""
    code = read(out, "kinds.json.exit").strip()
    if code != "0":
        raise Missing("shared", "exit 0 of kinds.json", code)
    ledger = read(out, "kinds-ledger.txt")
    walks, pool = WALK.findall(ledger), POOL.search(ledger)
    if ("kinds slab=1 table=1 free=%d\n" % FREED not in ledger
            or ledger.count("page pages=1\n") != 5 or not pool
            or ledger.rstrip().split("\n")[-1].split()[0] != "walk"):
        raise Missing("sharing module, kinds", "every page shared, and a walk",
                      "not all")
    other = int(walks[-1][1]) - int(pool[1]) - DMA_POOL_PAGES
    got = kind_pages(out)
    fails = []
    for kind, want in OWNED.items():
        if got.get(kind) != want:
            fails.append(Failure("shared, other, " + kind, want, got))
    # The kernel can have taken some of the block for something else.
    if not FREED // 2 <= got.get("free", 0) <= FREED:
        fails.append(Failure("shared, other, free", FREED, got))
    if sum(got.values()) != other or "unread" in got:
        fails.append(Failure("shared, other, all kinds", other, got))
    # The numbers are right by the second way too, which hides a broken probe.
    if "read through /proc/kcore" in read(out, "kinds-session.json"):
        fails.append(Failure("shared, page tables read by", "the probe",
                             "/proc/kcore"))
    # The first of each pair allows one byte less than there is.
    found = [(int(allowed) + (at % 2 == 0)) // PAGE
             for at, (_, allowed) in enumerate(kinds_limits(out))]
    return fails + judged(out, "kinds", list(zip(kinds_limits(out), found)))


def kind_pages(out):
    """Pages of `other` by kind, as `memveil shared` says."""
    return {fact["values"].get("kind", fact["reason"]):
            int(fact["values"].get("pages", 0))
            for fact in read_json(out, "kinds.json")["facts"]["other_kind"]}


def kinds_limits(out):
    """Limits one byte below and at what is shared by mistake, and in all.

    The total is that of the module. The other pair says that the limit and the
    screen agree: kinds() compares each kind with the module, but it takes less
    than all of the free pages too.
    """
    kinds = kind_pages(out)
    stray = sum(kinds.get(kind, 0) for kind in (*OWNED, "free")) * PAGE
    ledger = read(out, "kinds-ledger.txt")
    total = module_total(ledger, WALK.findall(ledger)[-1][1]) * PAGE
    return [(option, str(size - less))
            for option, size in (("--fail-if-stray", stray),
                                 ("--fail-if-over", total))
            for less in (1, 0)]


def module_total(ledger, walked):
    """Pages that a walk found, with those of the kernel image."""
    image = IMAGE.search(ledger)
    return int(walked) + (int(image[1]) if image else 0)


def judged(out, name, wants):
    """Failures of the limits that were asked about one recording.

    For each limit the pages that it must find, or None when it cannot be
    judged. They decide the exit code: 5 is over, 4 is not judged.
    """
    fails = []
    for number, ((option, value), pages) in enumerate(wants):
        file = "%s-limit-%d.json" % (name, number)
        size, _, driver = value.partition(":")
        allowed = int(size[:-1]) * 1024 if size.endswith("K") else int(size)
        found = None if pages is None else str(pages * PAGE)
        code, verdict = (
            ("4", "not-judged") if pages is None else
            ("5", "over") if pages * PAGE > allowed else ("0", "ok"))
        want = (code, [(option, driver or None, str(allowed), found, found,
                        verdict, pages is None)])
        try:
            checks = read_json(out, file)["checks"]
            got = (read(out, file + ".exit").strip(), [(
                check["option"], check["name"], check["allowed_bytes"],
                check["found_bytes"], check["possible_bytes"],
                check["verdict"], check["why"] is not None)
                for check in checks])
        except Missing as exc:
            # The other failures of this recording say more.
            fails.append(exc.failure)
            continue
        if got != want:
            fails.append(Failure("shared, %s, %s %s" % (name, option, value),
                                 want, got))
    return fails


# The two drivers, and what each shares before the cases.
DRIVERS = DRIVER_A, DRIVER_B = "memveil_driver_a", "memveil_driver_b"
DRIVER_START = "share 0 8"
GROWN, KEPT = "--fail-if-grown", "--fail-if-kept"
# The steps of the command, those after it, the change of the total, and for
# each driver that did something the pages that it shared, gave back, gave back
# of those from before, and has more. Then the limits, with the pages that each
# must find: None is not judged. The steps after it begin `pause` seconds after
# its end, and --after is `after`. With `waited`, two times in nanoseconds, the
# recording must end between them after the command.
DriverCase = namedtuple(
    "DriverCase", "steps late total drivers limits pause after waited")


def driver_case(steps, total, drivers, limits, late=(), pause=0.5, after=1,
                waited=None):
    names = {"": "", "a": ":" + DRIVER_A, "b": ":" + DRIVER_B,
             "none": ":no_such_module"}
    return DriverCase(steps, late, total, drivers, {
        (option, size + names[name]): pages
        for (option, size, name), pages in limits.items()},
        pause, after, waited)


DRIVER_CASES = {
    # Eight pages, a smaller size, and eight pages again.
    "healthy": driver_case(
        [(DRIVER_A, "share 1 4"), (DRIVER_A, "return 0 0 8"),
         (DRIVER_A, "share 2 8"), (DRIVER_A, "return 1 0 4")],
        0, {DRIVER_A: (12, 12, 8, 0)},
        {(GROWN, "0", ""): 0, (GROWN, "0", "a"): 0, (GROWN, "0", "b"): None,
         (KEPT, "0", "a"): 8, (KEPT, "0", ""): 8}),
    # The same, but the first eight pages are forgotten.
    "leak": driver_case(
        [(DRIVER_A, "share 1 4"), (DRIVER_A, "share 3 8"),
         (DRIVER_A, "return 1 0 4")],
        8, {DRIVER_A: (12, 4, 0, 8)},
        {(GROWN, "0", ""): 8, (GROWN, "0", "a"): 8, (GROWN, "0", "b"): None,
         (KEPT, "0", "a"): 8, (GROWN, "32K", "a"): 8}),
    # The other driver gives back as much meanwhile: the total hides it.
    "masked": driver_case(
        [(DRIVER_A, "share 1 4"), (DRIVER_A, "share 4 8"),
         (DRIVER_A, "return 1 0 4"), (DRIVER_B, "return 0 0 8")],
        0, {DRIVER_A: (12, 4, 0, 8), DRIVER_B: (0, 8, 8, -8)},
        {(GROWN, "0", ""): 0, (GROWN, "0", "a"): 8, (GROWN, "0", "b"): -8,
         (KEPT, "0", "a"): 8}),
    "nothing": driver_case(
        [], 0, {},
        {(GROWN, "0", ""): 0, (GROWN, "0", "a"): None,
         (GROWN, "0", "b"): None, (KEPT, "0", "a"): None,
         (KEPT, "0", "none"): None, (KEPT, "0", ""): 0}),
    # Memory from before comes back half a second after the command.
    "late": driver_case(
        [], -8, {DRIVER_A: (0, 8, 8, -8)},
        {(GROWN, "0", ""): -8, (GROWN, "0", "a"): -8, (GROWN, "0", "b"): None,
         (KEPT, "0", "a"): 0},
        late=[(DRIVER_A, "return 2 0 8")], after=2),
    # New memory comes back two seconds after the command: the recording then
    # ends, long before the 30 seconds that it may take.
    "ends-early": driver_case(
        [(DRIVER_A, "share 5 8")], 0, {DRIVER_A: (8, 8, 0, 0)},
        {(GROWN, "0", ""): 0, (GROWN, "0", "a"): 0, (GROWN, "0", "b"): None,
         (KEPT, "0", "a"): 0, (KEPT, "0", ""): 0},
        late=[(DRIVER_A, "return 5 0 8")], pause=2, after=30,
        waited=(2_000_000_000, 8_000_000_000)),
}
# Nanoseconds after the end of the command.
LATE_BETWEEN = 200_000_000, 2_000_000_000
WALK_AT = re.compile(r"^walk start_ns=(\d+) .* shared=(\d+) ram_", re.M)


def driver_change(calls, start, end):
    """What a driver did between two times, as in DriverCase.drivers."""
    shared = back = old = 0
    opened = {}
    for kind, ident, pages, _, at, _ in calls:
        if kind == "share":
            opened[ident] = at
        if not start < at < end:
            continue
        if kind == "share":
            shared += pages
        else:
            back += pages
            old += pages if opened[ident] < start else 0
    return shared, back, old, shared - back


def drivers(out):
    """Failures of `memveil shared` while two drivers change what they share.

    Their ledgers and the walks of a third module must show the cases above;
    then the recordings and their limits must.
    """
    ledger = read(out, "drivers-%s.txt" % WITNESS)
    walks = [tuple(map(int, walk)) for walk in WALK_AT.findall(ledger)]
    calls = {name: calls_of(read(out, "drivers-%s.txt" % name))
             for name in DRIVERS}
    # Three walks belong to sharing(), and one to the state before the cases.
    if (len(walks) != 3 + 1 + len(DRIVER_CASES)
            or any(rc for done in calls.values() for _, _, _, rc, _, _ in done)):
        raise Missing("test drivers", "every call done, and a walk after each "
                      "case", "not all")
    fails = []
    for (name, case), before, after in zip(DRIVER_CASES.items(), walks[3:],
                                           walks[4:]):
        label = "drivers-" + name
        did = {driver: driver_change(done, before[0], after[0])
               for driver, done in calls.items()}
        did = {driver: change for driver, change in did.items()
               if any(change)}
        if (did, after[1] - before[1]) != (case.drivers, case.total):
            fails.append(Failure("test drivers, " + name,
                                 (case.drivers, case.total),
                                 (did, after[1] - before[1])))
        code = read(out, label + ".json.exit").strip()
        if code != "0":
            fails.append(Failure("shared", "exit 0 of %s.json" % label, code))
            continue
        fails += driver_facts(read_json(out, label + ".json")["facts"], label,
                              case, module_total(ledger, after[1]))
        fails += judged(out, label, list(case.limits.items()))
    return fails


def driver_facts(facts, label, case, total):
    """Failures of one screen: the total, each driver, what came late."""
    fails = []
    for fact, key, want in (
            ("shared_at_end", "shared_pages", total),
            ("shared_at_start", "shared_pages", total - case.total),
            ("shared_at_start", "change_pages", case.total),
            ("page_table_check", "pages_more_shared_than_the_calls_say", 0),
            ("command", "exit_status", 0)):
        got = fact_value(facts, fact, key)
        if got != str(want):
            fails.append(Failure("shared, %s, %s %s" % (label, fact, key),
                                 want, got))
    want = sorted((driver, *map(str, change), True)
                  for driver, change in case.drivers.items())
    got = sorted(tuple(fact["values"].get(key) for key in (
        "module", "shared_pages", "given_back_pages", "given_back_old_pages",
        "change_pages", "exact")) for fact in facts["by_driver"])
    if got != want:
        fails.append(Failure("shared, %s, by driver" % label, want, got))
    if case.waited:
        waited, most, ranges = (fact_value(facts, *key) for key in (
            ("command", "recorded_after_ns"),
            ("command", "recorded_after_at_most_ns"),
            ("given_back_late", "ranges")))
        least, limit = case.waited
        if ((most, ranges) != (str(case.after * 10**9), "1")
                or not waited.isdigit() or not least <= int(waited) <= limit):
            fails.append(Failure("shared, %s, the end after the command" % label,
                                 "one range, after %d to %d ns" % case.waited,
                                 (ranges, waited, most)))
    if case.waited or not case.late:
        # The last return can fall into the moment in which the command ended:
        # then it is late at most, never for certain.
        late = facts["given_back_late"]
        least = late["values"].get("old_pages_at_least", "0")
        if (late["status"], least) != ("known", "0"):
            fails.append(Failure("shared, %s, given back late" % label,
                                 "nothing for certain", least))
    else:
        want = str(-case.total)
        least, most, low, high = (
            fact_value(facts, "given_back_late", key) for key in (
                "old_pages_at_least", "old_pages_at_most",
                "old_longest_delay_at_least_ns",
                "old_longest_delay_at_most_ns"))
        if ((least, most) != (want, want)
                or not low.isdigit() or not high.isdigit()
                or not LATE_BETWEEN[0] <= int(low) <= int(high)
                <= LATE_BETWEEN[1]):
            fails.append(Failure(
                "shared, %s, given back late" % label,
                "%s pages, after %d to %d ns" % (want, *LATE_BETWEEN),
                (least, most, low, high)))
    return fails


def as_tdx(out):
    """Failures of `memveil shared` as on Intel TDX: there the mark says
    shared, and the total stands only when the kernel counts the same."""
    for name in ("tdx.json", "tdx-miscount.json"):
        code = read(out, name + ".exit").strip()
        if code != "0":
            raise Missing("shared", "exit 0 of " + name, code)
    ledger = read(out, "tdx-ledger.txt")
    walks, pool = WALK.findall(ledger), POOL.search(ledger)
    calls = calls_of(ledger)
    if len(walks) != 2 or not pool or not calls:
        raise Missing("sharing module as TDX", "two walks", "not all")
    pool = int(pool[1])
    mapped, shared = map(int, walks[1])
    fails = []
    if shared != pool + sum(pages for _, _, pages, *_ in calls):
        fails.append(Failure("sharing module as TDX, pages with the mark",
                             "the pool and all shares", shared))
    totals = {}
    for name in ("tdx", "tdx-miscount"):
        facts = read_json(out, name + ".json")["facts"]
        total = facts["shared_at_end"]
        totals[name] = (facts["guest"]["values"].get("platform"),
                        facts["guest"]["values"].get("tested"),
                        total["status"], total["values"].get("shared_pages"),
                        total["reason"] if total["status"] != "known" else "")
    want = {"tdx": ("Intel TDX", False, "known", str(shared), ""),
            "tdx-miscount": ("Intel TDX", False, "unknown", None,
                             "kernel-count-differs")}
    for name in want:
        if totals[name] != want[name]:
            fails.append(Failure("shared, " + name, want[name], totals[name]))
    return (fails + refused_maps(out)
            + by_kcore(read(out, "tdx-kcore.txt"), mapped, shared, shared))


# A mapping that the last load of the DMA module asked for in vain.
REFUSED = re.compile(r"mv-oracle: op=\d+ outcome=failure rc=-EIO")


def refused_maps(out):
    """Failures of the number of requests for a buffer that the kernel refused."""
    code = read(out, "refused-maps.json.exit").strip()
    if code != "0":
        raise Missing("shared", "exit 0 of refused-maps.json", code)
    log = read(out, "refused-maps.dmesg")
    want = len(REFUSED.findall(log[log.rfind("mv-oracle: op=0 attempt"):]))
    if want != 3:
        raise Missing("DMA module", "three mappings refused", want)
    got = {name: read_json(out, name + ".json")["facts"].get(
        "bounce_pool_refused", {"values": {}})["values"].get("requests")
           for name in ("tdx", "refused-maps")}
    right = {"tdx": "0", "refused-maps": str(want)}
    return [] if got == right else [
        Failure("shared, refused requests for a buffer", right, got)]


def changed(changes, before, after, other):
    """Failures of what `--since` says of the total."""
    grown = after - before
    want = [("shared-total", None, before, after),
            ("shared-total", "other", other, other + grown)]
    got = [(change["part"], change.get("place"), change.get("from_bytes"),
            change.get("to_bytes")) for change in changes
           if change["part"] == "shared-total"]
    want = [(part, place, str(a * PAGE), str(b * PAGE))
            for part, place, a, b in want]
    return [] if got == want else [Failure("shared, since", want, got)]


def screen(out, sizes):
    """Failures of the sizes in the text of the first recording."""
    text = read(out, "before.txt")
    fails = []
    for label, pages in sizes:
        if not pages:
            continue
        line = re.search(r"^ *%s +(\S+ [KMG]iB)\b" % re.escape(label), text,
                         re.M)
        got = line[1] if line else "no line"
        if got != size_text(pages):
            fails.append(Failure("shared, text, " + label, size_text(pages),
                                 got))
    return fails


def held(calls, ranges, value):
    """The longest time shared: never too short, and not much too long."""
    opened = {ident: (start, end) for kind, ident, _, _, start, end in calls
              if kind == "share"}
    closed = {ident: (start, end) for kind, ident, _, _, start, end in calls
              if kind == "return" and ident in ranges}
    least = max(closed[i][0] - opened[i][1] for i in closed)
    most = max(closed[i][1] - opened[i][0] for i in closed)
    got = value("given_back", "held_at_most_ns")
    if got.isdigit() and least <= int(got) <= most:
        return []
    return [Failure("shared, held at most ns", "%d to %d" % (least, most),
                    got)]


# All but the first recording, which alone may be worth another run.
PARTS = (overload, sampled, edges, kept, pool, queues, busy, ends, cycles,
         sharing, kinds, drivers, as_tdx, refused)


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
        if (skipped and skipped in counts and not compare(out, skipped)
                and not any(part(out) for part in PARTS)):
            return skipped
    except (Missing, KeyError, TypeError, ValueError, IndexError):
        pass
    return 0


def check(out):
    """All failures of all recordings; a missing input is one."""
    fails = []
    for part in (compare, *PARTS):
        try:
            fails += part(out)
        except Missing as exc:
            fails.append(exc.failure)
        except (KeyError, TypeError, ValueError, AttributeError) as exc:
            fails.append(Failure("guest", "files of the known form for %s"
                                 % part.__name__, repr(exc)))
    return fails
