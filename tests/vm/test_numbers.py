#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/vm-numbers must be able to fail. No guest is booted here.

Each test takes a synthetic guest result that passes, breaks one thing
and expects a failure that names it.
"""

import json
import os
import re
import shutil
import sys
import time
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import numbers_check as nc
import vm_kernels as vk


def _tool():
    loader = SourceFileLoader("vm_numbers", str(ROOT / "tools/vm-numbers"))
    module = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


vn = _tool()

DMESG = """\
[1.0] mv-oracle: op=0 attempt requested=512 forced=0
[1.0] mv-oracle: op=0 outcome=success mapping=0 mapped=512
[1.0] mv-oracle: op=0 mapping=0 sync dir=1 len=512 for=device
[1.0] mv-oracle: mapping=0 release lifetime_ns=9
[1.1] mv-oracle: op=1 attempt requested=1024 forced=0
[1.1] mv-oracle: op=1 outcome=success mapping=1 mapped=1024
[1.1] mv-oracle: op=1 mapping=1 sync dir=2 len=1024 for=device
[1.1] mv-oracle: op=1 mapping=1 sync dir=2 len=1024 for=device
[1.1] mv-oracle: script complete ops=2
[1.1] mv-oracle: mapping=1 release lifetime_ns=9
[1.2] mv-sg-oracle: op=0 sg-list shape=flat nents=2 mapped=2 total=1536
[1.3] mv-sg-oracle: op=1 sg-list shape=allocator nents=2049 mapped=2049 total=1049088
[1.4] mv-sg-oracle: complete rc=0
"""
HIST = """\
{ %s } hitcount: %d  %s: %d
{ %s } hitcount: %d  %s: %d

Totals:
    Hits: 0
    Entries: 2
    Dropped: %d
"""
# Bounce slots: two single mappings, and one for each list entry.
SLOTS = [512, 1024] + [768] * 2 + [512] * 2049
HITS, SIZE = 2053, 1052160
SIZES = ("512", "1024", "1536", None)
WAYS = ("to-device", "from-device", "to-device", "to-device")
TO_BOUNCE, FROM_BOUNCE = (2054, 1052672), (1, 1024)


def _row(name, value, device=None, notes=""):
    return {"name": name, "value": value, "notes": notes,
            "dimensions": {"device_id": device, "pool_id": None}}


def _attempts(dropped=0):
    return HIST % ("dev_name: memveil-oracle   ", 2, "size", 1536,
                   "dev_name: memveil-sg-oracle", 2051, "size", 1050624,
                   dropped)


def _copies(to_bounce=TO_BOUNCE, from_bounce=FROM_BOUNCE):
    return HIST % ("dir:   2", from_bounce[0], "len", from_bounce[1],
                   "dir:   1", to_bounce[0], "len", to_bounce[1], 0)


def _event(kind, hook="", /, **data):
    return {"kind": kind, "source": {"hook": hook}, "data": data}


def _calls(sizes=SIZES, calls=("map", "unmap"), ways=WAYS):
    """What the program records of the dma_map and dma_unmap calls."""
    out = []
    for size, way in zip(sizes, ways):
        why = {} if size else {"bytes_reason": "scatter-list-too-long"}
        out += [_event("exposure_fact", "dma-paths:operations", kind="dma-operation",
                       direction="%s-%s-unknown" % (call, way),
                       bytes=size, **why) for call in calls]
    for size in SIZES:
        why = {} if size else {"mapped_bytes_reason": "scatter-list-too-long"}
        out += [_event("map_result", "fexit:dma_map_page_attrs",
                       mapped_bytes=size, **why),
                _event("unmap", "fentry:dma_unmap_page_attrs")]
    return out


def _timed(events):
    """One event each microsecond."""
    return [{"ts_ns": str(1000 * i), **event}
            for i, event in enumerate(events)]


def _slots():
    """What the program records of the bounce slots."""
    sync = "fentry:__swiotlb_sync_single_for_"
    out = [_event("counter_snapshot", counter_id=name, value=value)
           for name, value in (("swiotlb.bounce_attempts", "0"),
                               ("swiotlb.requested_bytes", "0"),
                               ("swiotlb.bounce_attempts", str(HITS)),
                               ("swiotlb.requested_bytes", str(SIZE)))]
    for i, size in enumerate(map(str, SLOTS)):
        out += [
            _event("bounce_attempt", "swiotlb:swiotlb_bounced",
                   device_id="d1" if i < 2 else "d2", requested_bytes=size),
            _event("map_result", "fexit:swiotlb_tbl_map_single",
                   mapped_bytes=size, mapping_id="gen-%d" % i),
            _event("copy", direction="original_to_bounce", bytes=size),
            _event("sync_request", sync + "cpu", bytes=size),
            _event("unmap", "fentry:__swiotlb_tbl_unmap_single",
                   mapping_id="gen-%d" % i)]
    out += [_event("sync_request", sync + "device", bytes=n)
            for n in ("512", "1024", "1024")]
    out += [_event("copy", direction="original_to_bounce", bytes="512"),
            _event("copy", direction="bounce_to_original", bytes="1024")]
    return _timed(out)


LEDGER = """\
walk start_ns=1 end_ns=2 mapped=1000 shared=2 ram_mapped=990 ram_shared=2
share id=0 pages=8 rc=0 start_ns=10 end_ns=20
share id=6 pages=512 rc=0 start_ns=30 end_ns=40
pool pages=1024 large=512
walk start_ns=50 end_ns=60 mapped=1000 shared=1546 ram_mapped=990 ram_shared=9
share id=1 pages=4 rc=0 start_ns=100 end_ns=110
return id=1 offset=0 pages=2 rc=0 start_ns=200 end_ns=210
share id=2 pages=1 rc=0 start_ns=300 end_ns=310
again id=2 pages=1 rc=0 start_ns=320 end_ns=330
share id=5 pages=512 rc=0 start_ns=340 end_ns=350
return id=0 offset=0 pages=3 rc=0 start_ns=400 end_ns=410
share id=4 pages=5 rc=0 start_ns=500 end_ns=510
return id=4 offset=0 pages=5 rc=0 start_ns=900 end_ns=920
walk start_ns=990 end_ns=999 mapped=1004 shared=2058 ram_mapped=990 ram_shared=9
image pages=5 shared=5
"""
TDX_LEDGER = """\
share id=0 pages=8 rc=0 start_ns=10 end_ns=20
share id=6 pages=512 rc=0 start_ns=30 end_ns=40
pool pages=1024 large=512
walk start_ns=50 end_ns=60 mapped=1000 shared=1544 ram_mapped=990 ram_shared=9
walk start_ns=70 end_ns=80 mapped=1004 shared=1544 ram_mapped=990 ram_shared=9
"""


def _fact(name, /, **values):
    return {"id": name, "status": "known", "reason": "", "values": {
        key: value if isinstance(value, bool) else str(value)
        for key, value in values.items()}}


def _doc(facts):
    """The JSON of the screen: facts by id, and those that repeat as lists."""
    lists = ("called_from", "change", "other_kind", "by_driver")
    doc = {name: [] for name in lists}
    for fact in facts:
        fact = dict(fact)
        name = fact.pop("id")
        if name in lists:
            doc[name].append(fact)
        else:
            doc[name] = fact
    return json.dumps({"facts": doc})


# 1087 pages outside the pool and the DMA pools.
KINDS_LEDGER = ("pool pages=1024 large=512\n"
                "kinds slab=1 table=1 free=1024\n" + "page pages=1\n" * 5
                + "walk start_ns=90 end_ns=95 mapped=1002 shared=2116 "
                "ram_mapped=1002 ram_shared=2116\n")


def _kinds(**change):
    pages = {"free": 1024, "process": 3, "file-cache": 2, "slab": 1,
             "page-table": 1, "unmarked": 56}
    pages.update({k.replace("_", "-"): v for k, v in change.items()})
    return _doc([
        {"id": "other_kind", "status": "known", "reason": "marked-by-the-kernel",
         "values": {"kind": kind, "pages": str(n)}}
        for kind, n in pages.items() if n is not None])


def _limit(files, name, number, option, value, code, pages):
    """The answer about one limit; pages is None when it is not judged."""
    size, _, driver = value.partition(":")
    found = None if pages is None else str(pages * 4096)
    files["%s-limit-%d.json.exit" % (name, number)] = "%d\n" % code
    files["%s-limit-%d.json" % (name, number)] = json.dumps({"checks": [{
        "option": option, "name": driver or None,
        "allowed_bytes": "32768" if size == "32K" else size,
        "found_bytes": found, "possible_bytes": found,
        "verdict": {0: "ok", 4: "not-judged", 5: "over"}[code],
        "why": "it did nothing" if pages is None else None}]})


def _kinds_limits(stray=1031):
    """2116 pages are shared in all, and 1031 of them by mistake."""
    files = {}
    for number, (option, pages, less, code) in enumerate((
            ("--fail-if-stray", stray, 1, 5), ("--fail-if-stray", stray, 0, 0),
            ("--fail-if-over", 2116, 1, 5), ("--fail-if-over", 2116, 0, 0))):
        _limit(files, "kinds", number, option, str(pages * 4096 - less), code,
               pages)
    return files


# Pages without the mark at the start, 8 of each driver among them.
DRIVER_BASE = 2074
# For each case: the change of the total, what the drivers did (shared, given
# back, of that from before, change), and the limits with exit code and pages.
DRIVER_TABLE = {
    "healthy": (0, {"a": (12, 12, 8, 0)}, [
        ("grown", "0", "", 0, 0), ("grown", "0", "a", 0, 0),
        ("grown", "0", "b", 4, None), ("kept", "0", "a", 5, 8),
        ("kept", "0", "", 5, 8)]),
    "leak": (8, {"a": (12, 4, 0, 8)}, [
        ("grown", "0", "", 5, 8), ("grown", "0", "a", 5, 8),
        ("grown", "0", "b", 4, None), ("kept", "0", "a", 5, 8),
        ("grown", "32K", "a", 0, 8)]),
    "masked": (0, {"a": (12, 4, 0, 8), "b": (0, 8, 8, -8)}, [
        ("grown", "0", "", 0, 0), ("grown", "0", "a", 5, 8),
        ("grown", "0", "b", 0, -8), ("kept", "0", "a", 5, 8)]),
    "nothing": (0, {}, [
        ("grown", "0", "", 0, 0), ("grown", "0", "a", 4, None),
        ("grown", "0", "b", 4, None), ("kept", "0", "a", 4, None),
        ("kept", "0", "none", 4, None), ("kept", "0", "", 0, 0)]),
    "late": (-8, {"a": (0, 8, 8, -8)}, [
        ("grown", "0", "", 0, -8), ("grown", "0", "a", 0, -8),
        ("grown", "0", "b", 4, None), ("kept", "0", "a", 0, 0)]),
    "ends-early": (0, {"a": (8, 8, 0, 0)}, [
        ("grown", "0", "", 0, 0), ("grown", "0", "a", 0, 0),
        ("grown", "0", "b", 4, None), ("kept", "0", "a", 0, 0),
        ("kept", "0", "", 0, 0)]),
}
DRIVER_CALLS = {
    "a": [("share", 0, 8, 50), ("share", 1, 4, 110), ("return", 0, 8, 120),
          ("share", 2, 8, 130), ("return", 1, 4, 140),
          ("share", 1, 4, 210), ("share", 3, 8, 220), ("return", 1, 4, 230),
          ("share", 1, 4, 310), ("share", 4, 8, 320), ("return", 1, 4, 330),
          ("return", 2, 8, 510), ("share", 5, 8, 610), ("return", 5, 8, 620)],
    "b": [("share", 0, 8, 60), ("return", 0, 8, 340)],
}


def _driver_facts(name):
    total, did, _ = DRIVER_TABLE[name]
    before = DRIVER_BASE + 5 + sum(
        row[0] for row in list(DRIVER_TABLE.values())[
            :list(DRIVER_TABLE).index(name)])
    late = {"old_pages_at_most": 0}
    if name == "late":
        late = {"old_pages_at_least": 8, "old_pages_at_most": 8,
                "old_longest_delay_at_least_ns": 498000000,
                "old_longest_delay_at_most_ns": 509000000}
    command = {"exit_status": 0}
    if name == "ends-early":
        late["ranges"] = 1
        command.update(recorded_after_ns=2110000000,
                       recorded_after_at_most_ns=30000000000)
    return [
        _fact("shared_at_end", shared_pages=before + total),
        _fact("shared_at_start", shared_pages=before, change_pages=total),
        _fact("page_table_check", pages_more_shared_than_the_calls_say=0),
        _fact("command", **command), _fact("given_back_late", **late),
        *[_fact("by_driver", module="memveil_driver_" + driver,
                shared_pages=shared, given_back_pages=back,
                given_back_old_pages=old, change_pages=change, exact=True)
          for driver, (shared, back, old, change) in did.items()]]


def _drivers():
    """The files of the two drivers when every number is right."""
    walk = ("walk start_ns=%d end_ns=%d mapped=1000 shared=%d "
            "ram_mapped=990 ram_shared=9\n")
    # The first three walks are those of the module's own part.
    text = "".join(walk % (n, n, 9) for n in (1, 2, 3)) + "image pages=5 shared=5\n"
    shared = DRIVER_BASE
    text += walk % (100, 101, shared)
    files = {}
    names = {"": "", "a": ":memveil_driver_a", "b": ":memveil_driver_b",
             "none": ":no_such_module"}
    for at, (name, (total, _, limits)) in enumerate(DRIVER_TABLE.items(), 2):
        shared += total
        text += walk % (at * 100, at * 100 + 1, shared)
        files["drivers-%s.json" % name] = _doc(_driver_facts(name))
        files["drivers-%s.json.exit" % name] = "0\n"
        for number, (option, size, driver, code, pages) in enumerate(limits):
            _limit(files, "drivers-" + name, number, "--fail-if-" + option,
                   size + names[driver], code, pages)
    files["drivers-memveil_shared_witness.txt"] = text
    for driver, calls in DRIVER_CALLS.items():
        files["drivers-memveil_driver_%s.txt" % driver] = "".join(
            "%s id=%d %spages=%d rc=0 start_ns=%d end_ns=%d\n" % (
                kind, ident, "offset=0 " if kind == "return" else "", pages,
                at, at + 1) for kind, ident, pages, at in calls)
    return files


def _tdx(failed=0, **total):
    """The screen that fits TDX_LEDGER, or one with another total."""
    known = _fact("shared_at_end", shared_pages=1544)
    return _doc([
        _fact("guest", platform="Intel TDX", tested=False),
        _fact("bounce_pool_refused", requests=failed),
        {**known, **total}])


REFUSED = "".join("[1.0] mv-oracle: op=%d attempt requested=524288 forced=0\n"
                  "[1.0] mv-oracle: op=%d outcome=failure rc=-EIO\n" % (op, op)
                  for op in range(3))


def _caller(**changes):
    return _fact("called_from", **{
        "function": "witness_decrypt", "module": nc.WITNESS,
        "module_loaded_at_end": True, "ranges": 2, "pages": 3, **changes})


def _shared():
    """The screen that fits LEDGER."""
    return [
        _fact("guest", platform="AMD SEV-SNP"),
        _fact("shared_at_end", shared_pages=2063, shared_bytes=2063 * 4096,
              mapped_pages=1000),
        _fact("bounce_pool", pages=1024), _fact("dma_pools", pages=5),
        _fact("kernel_image", pages=5), _fact("other", pages=1029),
        _fact("still_shared", ranges=3, pages=515), _caller(),
        _caller(function="witness_decrypt_large", ranges=1, pages=512),
        _fact("change", part="shared-total", from_bytes=1551 * 4096,
              to_bytes=2063 * 4096),
        _fact("change", part="shared-total", place="other",
              from_bytes=517 * 4096, to_bytes=1029 * 4096),
        _fact("change", part="sharers", function="witness_decrypt"),
        _fact("given_back", pages=7, pages_returned_without_a_share_seen=3,
              held_at_most_ns=415),
        _fact("failed_returns", pages=0),
        _fact("given_back_late", ranges=1, pages_at_most=5, old_pages_at_most=0),
        _fact("page_table_check", pages_more_shared_than_the_calls_say=0),
        _fact("command", exit_status=0)]


SHARED_SCREEN = """\
SHARED AT THE END     6.1 MiB of 2.00 GiB mapped RAM (3.2%)
  I/O bounce pool     4.0 MiB (0 KiB in use at the last reading)
  DMA pools           20 KiB, kernel reserve for device buffers
  kernel image        20 KiB
  other               2.0 MiB, owner not identified
"""
EDGES = """\
mv-oracle: op=0 attempt requested=512 forced=0
mv-oracle: op=0 outcome=success mapping=0 mapped=512
mv-oracle: op=1 attempt requested=1024 forced=0
%s
%smv-oracle: script complete ops=2
"""
EDGES = "mv-oracle: script complete ops=9\n" + EDGES % (
    "mv-oracle: op=1 outcome=success mapping=1 mapped=1024",
    "mv-oracle: op=1 mapping=1 held-open\n") + EDGES % (
        "mv-oracle: op=1 outcome=failure rc=-EIO", "")


def _edge_events():
    """The end of an old mapping, a mapping, and one that fails."""
    slot, call = "fexit:swiotlb_tbl_map_single", "fexit:dma_map_page_attrs"
    ends = ("fentry:__swiotlb_tbl_unmap_single",
            "fentry:dma_unmap_page_attrs")
    out = [_event("unmap", hook) for hook in ends]
    for size, result in (("512", 0), ("1024", -1)):
        out += [
            _event("bounce_attempt", "swiotlb:swiotlb_bounced",
                   requested_bytes=size),
            _event("map_result", slot, mapped_bytes=size, success=True),
            _event("copy", direction="original_to_bounce", bytes=size),
            _event("map_result", call, success=not result,
                   mapped_bytes=None if result else size),
            _event("exposure_fact", "dma-paths:operations", kind="dma-operation",
                   direction="map-to-device-bounced", native_result=result,
                   bytes=size),
            _event("unmap", ends[0])]
    return out + [_event("unmap", ends[1])]


def _ended(name):
    """The files of a recording that ended in the middle of traffic."""
    killed = name == "killed"
    facts = {"before": 70, "after": 90, "traffic": True, "pins": [],
             "exit": "-9" if killed else "0", "stored": 12,
             "waits": True, "whole": True}
    return {
        name + ".json": json.dumps(facts),
        name + "-whole.txt.exit": "2\n" if killed else "0\n",
        name + "-report.json.exit": "4\n" if killed else "0\n",
        name + "-report.json": json.dumps({
            "quality": {"detail": {"loss_count": None if killed else "65"}},
            "metrics": [_row("bounce_attempts", "10")]})}


def _doctor(name, verdict, codes):
    """What `doctor` says, without and with --load-check."""
    files = {}
    for way in nc.ways(name):
        said = codes
        if way == "passive":
            said = [nc.PASSIVE_CODES.get(code, code) for code in codes]
        ready = verdict == "ready"
        files["doctor-%s-%s.json" % (name, way)] = json.dumps({
            "verdict": "ready-load-unchecked" if ready and way == "passive"
                       else verdict,
            "capabilities": [{"name": source, "reason_code": code}
                             for source, code in zip(nc.SOURCES, said)]})
        files["doctor-%s-%s.json.exit" % (name, way)] = (
            "0\n" if ready else "3\n")
    return files


def _refused():
    files = {}
    for name in nc.READY:
        files.update(_doctor(name, "ready", ["available"] * 3))
    for name, (code, first, rest) in nc.REASONS.items():
        files["refused-%s.txt.err" % name] = (
            "memveil record: why\nmemveil record: code: %s\n" % code)
        files["refused-%s.txt.exit" % name] = "3\n"
        files["refused-%s.left" % name] = "False\n"
        files.update(_doctor(name, "unavailable", [first, rest, rest]))
    return files


KEPT = """\
mv-oracle: script complete ops=9
mv-oracle: op=0 attempt requested=1024 forced=0
mv-oracle: op=0 outcome=success mapping=0 mapped=1024
mv-oracle: op=0 mapping=0 sync dir=1 len=4096 for=device
mv-oracle: op=0 mapping=0 witness copy=clamped copied=4096 verified=1024 pre=1024 post=1024
mv-oracle: script complete ops=1
mv-oracle: op=0 attempt requested=2048 forced=0
mv-oracle: op=0 outcome=success mapping=0 mapped=2048
mv-oracle: op=0 mapping=0 sync dir=1 len=2048 for=device stale=1
mv-oracle: op=0 mapping=0 witness copy=early copied=2048 verified=0 stale=2048
mv-oracle: script complete ops=1
mv-oracle: op=0 attempt requested=512 forced=0
mv-oracle: op=0 outcome=success mapping=0 mapped=512
mv-oracle: op=0 mapping=0 sync dir=1 len=512 for=device
mv-oracle: op=1 attempt requested=4096 forced=0
mv-oracle: op=1 outcome=success mapping=1 mapped=4096
mv-oracle: op=1 mapping=1 sync dir=2 len=4096 for=device
mv-oracle: op=1 mapping=1 held-open
mv-oracle: script complete ops=2
"""


def _kept_session(loss):
    return json.dumps({"quality": {"detail": {"loss_count": loss}},
                       "capture": WINDOW})


def _kept_events():
    """What fits KEPT: the copies in the order of the log."""
    sync = "fentry:__swiotlb_sync_single_for_device"
    out = []
    for i, size in enumerate(("1024", "2048", "512", "4096")):
        out += [_event("map_result", nc.SLOT_MAP, mapped_bytes=size,
                       mapping_id="gen-%d" % i),
                _event("copy", direction="original_to_bounce", bytes=size)]
        if size != "4096":
            out += [_event("unmap", "fentry:__swiotlb_tbl_unmap_single",
                           mapping_id="gen-%d" % i)]
    out += [_event("sync_request", sync, bytes=size)
            for size in ("4096", "2048", "512", "4096")]
    return _timed(out + [
        _event("copy", direction="original_to_bounce", bytes=size)
        for size in ("1024", "0", "512")])


def _cycles():
    empty = {"pins": [], "programs": [3], "maps": [], "links": []}
    ends = [[kind, code, ""] for kind, code in nc.CYCLE_ENDS.items()]
    return json.dumps({"before": empty, "after": empty, "during": [9] * 3,
                       "ends": ends})


POOL_REPORT = """\
summary: attempts 7
  bounce_attempts = 7 count [observed]
  pool_used_bytes{pool=swiotlb-default} = 4096 bytes [observed]
  pool_capacity_bytes{pool=swiotlb-default} = 67108864 bytes [observed]
"""


# The network card, the disk, the console, and the disk of the guest itself.
QUEUE_CALLS = [
    ["virtqueue_add_inbuf_premapped", 9, 0, 33],
    ["virtqueue_get_buf_ctx", 9, 0, 51], ["virtqueue_kick_prepare", 9, 0, 1],
    ["virtqueue_add_outbuf", 9, 1, 51], ["virtqueue_get_buf", 9, 1, 51],
    ["virtqueue_kick_prepare", 9, 1, 51], ["virtqueue_notify", 9, 1, 51],
    ["virtqueue_add_sgs", 8, 1, 500], ["virtqueue_get_buf", 8, 1, 500],
    # On some kernels the one function calls the other.
    ["virtqueue_get_buf_ctx", 8, 1, 500],
    ["virtqueue_kick_prepare", 8, 1, 500], ["virtqueue_notify", 8, 1, 500],
    ["virtqueue_add_outbuf", 3, 5, 1], ["virtqueue_get_buf", 3, 5, 1],
    ["virtqueue_kick", 3, 5, 1], ["virtqueue_kick_prepare", 3, 5, 1],
    ["virtqueue_add_sgs", 0, 1, 40],
    # A folder of the host over 9p, which works all the time.
    ["virtqueue_add_sgs", 1, 0, 38], ["virtqueue_kick", 1, 0, 38],
    ["virtqueue_get_buf", 1, 0, 38],
]


def _mapped(way):
    return _event("exposure_fact", "fexit:dma_map_page_attrs",
                  kind="dma-operation", direction="map-to-device-" + way)


def _lines(events):
    return "".join(json.dumps(event) + "\n" for event in events)


RIGHT = _lines(_slots() + _calls())


def _busy(skipped, again, saved, failed="0", outer=0):
    """Two files of a recording under load that lost some mappings."""
    lost = skipped + again - saved
    noted = {"mapping-lifecycle.mv_map_result_misses": skipped,
             "mapping-lifecycle.deferred": again, "mapping-lifecycle.recovered": saved,
             "mapping-lifecycle.mv_map_enter_misses": 0,
             "mapping-lifecycle.mv_map_outer_misses": outer,
             "copy-actual.mv_bounce_misses": 7, "copy-actual.deferred": 2,
             "copy-actual.recovered": 6}
    kinds = {"map_result": str(HITS - lost),
             "copy": str(2 * HITS - 3)}
    return {
        "busy-session.json": json.dumps({
            "capture": {"integrity": {"kinds": kinds}},
            "environment": {"evidence": [
                {"type": "provenance", "source": name,
                 "interpretation": str(n)} for name, n in noted.items()]}}),
        "busy.json": json.dumps({"metrics": [
            _row("bounce_attempts", str(HITS)),
            _row("requested_bounce_bytes", str(SIZE)),
            _row("counter_bounce_attempts", str(HITS)),
            _row("successful_allocations", str(HITS - lost)),
            _row("failed_allocations", failed),
            _row("mapped_bytes_total", str(SIZE))],
            "bounce_callers": {"missed_calls": "1", "rows": [
                _bouncer("nvme_prep_rq", HITS - 3, SIZE - 1024),
                _bouncer("virtblk_add_req", 2, 512)]}})}


def _bouncer(function, attempts, size, reason="named"):
    return {"device_id": "d1", "function": function, "module": None,
            "reason": reason, "attempts": str(attempts), "bytes": str(size)}


@pytest.mark.parametrize("missed, rows, wrong", [
    ("0", [_bouncer("a", HITS, SIZE)], []),
    ("2", [_bouncer("a", HITS - 2, 7)], []),
    ("0", [_bouncer("a", HITS, SIZE - 1)], ["attempts and bytes"]),
    ("1", [_bouncer("a", HITS, SIZE)], ["attempts and bytes"]),
    ("0", [_bouncer("a", HITS, SIZE, "stack-not-kept")], ["without a name"])])
def test_the_callers_add_up(missed, rows, wrong):
    report = {"bounce_callers": {"missed_calls": missed, "rows": rows}}
    found = nc.callers(report, HITS, SIZE)
    assert len(found) == len(wrong)
    assert all(text in str(f) for f, text in zip(found, wrong))


@pytest.mark.parametrize("table", [None, {"missed_calls": None, "rows": []}])
def test_a_table_of_callers_is_needed(table):
    with pytest.raises(nc.Missing):
        nc.callers({"bounce_callers": table}, HITS, SIZE)


WINDOW = {"window": {"end_ns": "100000"}}


def _open_rows(*values):
    return [_row(name, None if value is None else str(value))
            for name, value in zip(nc.OPEN_ROWS, values)]


# What the guest makes for the sample: 80 maps of 512 bytes, 10 on record.
SAMPLED_HITS, SAMPLED_KEPT = 80, 10


def _sampled_events(kept=SAMPLED_KEPT):
    out = [_event("bounce_attempt", "swiotlb:swiotlb_bounced",
                  requested_bytes="512") for _ in range(SAMPLED_HITS)]
    for i in range(kept):
        name = {"mapping_id": "gen-%d" % (8 * i + 1)}
        out += [_event("map_result", "fexit:swiotlb_tbl_map_single",
                       mapped_bytes="512", **name),
                _event("copy", direction="original_to_bounce", bytes="512",
                       **name),
                _event("unmap", "fentry:__swiotlb_tbl_unmap_single", **name)]
    return out


def _sampled():
    one = "{ %s } hitcount: %d  %s: %d\n\nTotals:\n    Dropped: 0\n"
    left = SAMPLED_HITS - SAMPLED_KEPT
    names = ("maps", "map_bytes", "unmaps", "copies_to_device",
             "copies_to_device_bytes", "copies_from_device",
             "copies_from_device_bytes", "syncs", "copies_private_pool_bytes",
             "copies_past_allocation", "copies_of_unknown_length")
    counts = dict.fromkeys(names, "0")
    counts.update(maps=str(left), map_bytes=str(512 * left), unmaps=str(left),
                  copies_to_device=str(left),
                  copies_to_device_bytes=str(512 * left))
    rows = [_row("bounce_attempts", str(SAMPLED_HITS)),
            _row("successful_allocations", str(SAMPLED_HITS)),
            _row("mapped_bytes_total", str(512 * SAMPLED_HITS)),
            _row("copy_original_to_bounce_bytes", str(512 * SAMPLED_HITS)),
            _row("copy_bounce_to_original_bytes", "0")]
    rows += [_row(name, None, notes="Not known") for name in nc.OPEN_ROWS]
    return {
        "sampled.log.exit": "0\n",
        "sampled.json.exit": "0\n",
        "sampled-attempts.hist": one % (
            "dev_name: memveil-sg-oracle", SAMPLED_HITS, "size",
            512 * SAMPLED_HITS),
        "sampled-copies.hist": one % ("dir:   1", SAMPLED_HITS, "len",
                                      512 * SAMPLED_HITS),
        # The run before it had other lists.
        "sampled.dmesg": "mv-sg-oracle: time nents=9 rounds=100 x\n%s\n"
                         "mv-sg-oracle: time nents=3 rounds=10 x\n"
                         "mv-sg-oracle: time nents=5 rounds=10 x\n%s\n"
                         % (nc.SG_END, nc.SG_END),
        "sampled-session.json": json.dumps({
            "capture": {"sample": {"one_of": "8", "left_out": counts}},
            "quality": {"detail": {"loss_count": "0", "reason": "whole"}}}),
        "sampled-stored.json": json.dumps(nc.stored_calls(_sampled_events())),
        "sampled.json": json.dumps({"metrics": rows})}


@pytest.fixture
def run(tmp_path):
    """The files of one guest run in which every number is right."""
    withheld = "Some calls are not linked to a device in this recording."
    rows = [
        _row("bounce_attempts", str(HITS)),
        _row("bounce_attempts", "2", "d1"),
        _row("bounce_attempts", "2051", "d2"),
        _row("requested_bounce_bytes", str(SIZE)),
        _row("requested_bounce_bytes", "1536", "d1"),
        _row("requested_bounce_bytes", "1050624", "d2"),
        _row("counter_bounce_attempts", str(HITS)),
        _row("counter_requested_bounce_bytes", str(SIZE)),
        _row("successful_allocations", str(HITS)),
        _row("failed_allocations", "0"),
        _row("mapped_bytes_total", str(SIZE)),
        _row("copy_original_to_bounce_bytes", str(TO_BOUNCE[1])),
        _row("copy_bounce_to_original_bytes", str(FROM_BOUNCE[1])),
        _row("sync_requests", str(HITS + 3)),
        _row("completed_lifetime_count", str(HITS)),
        _row("conversion_request_bytes", None),
        # Each slot was open for 3 microseconds, one after the other.
        *_open_rows(0, 0, max(SLOTS), None, SIZE * 3),
    ] + [_row(name, None, "d1", withheld) for name in (
        "successful_allocations", "mapped_bytes_total",
        "copy_original_to_bounce_bytes", "copy_bounce_to_original_bytes")]
    known = {"status": "partial", "loss_count": "0"}
    unstated = {"status": "partial", "loss_count": None}
    files = {
        "done.txt": "done\n",
        "traffic.txt": "inside\n",
        "record.log.exit": "0\n",
        "report.json.exit": "0\n",
        "shared.txt.exit": "0\n",
        "dmesg.txt": DMESG,
        "attempts.hist": _attempts(),
        "copies.hist": _copies(),
        "kprobe_profile.txt": "  bounce      2055       0\n",
        "report.json": json.dumps({"metrics": rows}),
        "shared.txt": "\n".join(nc.SHARED_LINES),
        "capture/session.json": json.dumps({"capture": WINDOW, "quality": {
            "detail": known, "aggregate": known, "terminal": unstated,
            "correlation": dict(unstated, relations={
                "mapping_release": unstated, "copy_attribution": known})}}),
        "capture/events.ndjson": RIGHT,
        "overload.log.exit": "0\n",
        "overload.json.exit": "0\n",
        "overload.txt.exit": "0\n",
        "overload.hist": _attempts(),
        "overload.stored": "2000\n",
        "overload.memory": "52000\n",
        "overload.txt": "  detail: partial loss=53\n",
        "overload.json": json.dumps({
            "quality": {"detail": {"status": "partial", "loss_count": "53"}},
            "metrics": [_row("bounce_attempts", "2000"),
                        _row("counter_bounce_attempts", str(HITS))]}),
        **_sampled(),
        "witnessed.json.exit": "0\n",
        "witnessed.json": _doc(_shared()),
        "ledger.txt": LEDGER,
        "kcore.txt": "mapped=1002 shared=2058\n",
        "kinds.json": _kinds(),
        "kinds.json.exit": "0\n",
        "kinds-ledger.txt": KINDS_LEDGER,
        "kinds-session.json": "{}",
        **_kinds_limits(), **_drivers(),
        "tdx-ledger.txt": TDX_LEDGER,
        "tdx-kcore.txt": "mapped=1002 shared=1544 kernel=1544\n",
        "tdx.json": _tdx(),
        "tdx.json.exit": "0\n",
        "tdx-miscount.json": _tdx(status="unknown", values={},
                                  reason="kernel-count-differs"),
        "tdx-miscount.json.exit": "0\n",
        "refused-maps.json": _tdx(failed=3),
        "refused-maps.json.exit": "0\n",
        # An older load of the module, with one failure of its own.
        "refused-maps.dmesg": REFUSED[:110] + REFUSED,
        "nslabs.txt": "2048\n",
        "before.txt": SHARED_SCREEN,
        "before.txt.exit": "0\n",
        "edges.log.exit": "0\n",
        "edges.in-time": "True\n",
        "edges.dmesg": EDGES,
        "edges.ndjson": _lines(_edge_events()),
        "edges.json": json.dumps({"metrics": [
            _row("completed_lifetime_count", "2"),
            *_open_rows(None, None, None, None, None)]}),
        "pool.log.exit": "0\n",
        "pool.count": "7\n",
        "pool.slots": "32768 2 3\n",
        "pool.txt": POOL_REPORT,
        "pool.txt.exit": "0\n",
        "kept.log.exit": "0\n",
        "kept.json.exit": "0\n",
        "kept.in-time": "True\n",
        "kept.dmesg": KEPT,
        "kept-events.ndjson": _lines(_kept_events()),
        "kept-session.json": _kept_session("0"),
        "kept.json": json.dumps({"metrics": [
            _row("copy_original_to_bounce_bytes", "9216"),
            # The last one from microsecond 9 to 100, the others 2 each.
            *_open_rows(4096, 1, 4096, 91000, 4096 * 91 + 3584 * 2)]}),
        "busy.log.exit": "0\n",
        "busy.json.exit": "0\n",
        "busy.readers": "0\n",
        "busy.hist": _attempts(),
        **_busy(skipped=5, again=1, saved=6),
        "queues.log.exit": "0\n",
        "queues.json": json.dumps({"devices": {"net": [9], "block": [8],
                                               "console": [6, 3]},
                                   "calls": QUEUE_CALLS,
                                   "dma": [2, 2, 1]}),
        "queues-events.ndjson": _lines([
            *({"data": {"kind": "queue-use-window", "uses": str(n)}}
              for n in (85, 204, 77, 2000, 3)),
            *[_mapped("bounced"), _event("map_result")] * 2,
            _event("unmap", generation="7"),
            _event("unmap", generation=None)]),
        "queues-report.txt": "that bounced: dma_map_page_attrs 2 of 2\n",
        "cycles.json": _cycles(),
        "full-disk.json.exit": "0\n",
        **_ended("stopped"), **_ended("killed"), **_refused(),
    }
    (tmp_path / "capture").mkdir()
    for name, text in files.items():
        (tmp_path / name).write_text(text)
    return tmp_path


def _edit(run, name, value, device=None):
    """Give one report row another value; None removes the row."""
    path = run / "report.json"
    doc = json.loads(path.read_text())
    rows = [m for m in doc["metrics"] if (m["name"], m[
        "dimensions"]["device_id"]) != (name, device)]
    if value is not None:
        rows.append(_row(name, value, device))
    doc["metrics"] = rows
    path.write_text(json.dumps(doc))


REASON = ("detail loss %d (submit_fail=(0) malformed=(%d) recursion_missed=(%d) "
          "rejected=(0)); lifecycle loss counts are a lower bound")


def _skip(run, missing=2, declared=None, malformed=0, counts="7 0\n9 2\n"):
    """The kernel skipped the program's probe for the last list entries."""
    events = _slots() + _calls()
    maps = [i for i, e in enumerate(events) if nc.event_name(e)
            == "map_result events, bounce slots"][-missing:]
    (run / "capture/events.ndjson").write_text(
        _lines(e for i, e in enumerate(events) if i not in maps))
    _edit(run, "successful_allocations", str(HITS - missing))
    for name in nc.OPEN_ROWS:
        _edit(run, name, None)
    _edit(run, "mapped_bytes_total", str(SIZE - 512 * missing))
    _edit(run, "completed_lifetime_count", str(HITS - missing))
    report = json.loads((run / "report.json").read_text())
    report["metrics"] += _open_rows(*[None] * 5)
    (run / "report.json").write_text(json.dumps(report))
    declared = missing if declared is None else declared
    path = run / "capture/session.json"
    doc = json.loads(path.read_text())
    doc["quality"]["detail"] = {
        "loss_count": str(declared),
        "reason": REASON % (declared, malformed, declared - malformed)}
    path.write_text(json.dumps(doc))
    (run / "misses.txt").write_text(counts)


def _drop(run, gone):
    """Take events out of the recording."""
    (run / "capture/events.ndjson").write_text(
        _lines(e for e in _slots() + _calls() if not gone(e)))


def _one(run):
    fails = nc.check(run)
    assert len(fails) == 1, fails
    return fails[0]


def test_right_numbers_pass(run):
    assert nc.check(run) == []


@pytest.mark.parametrize("name,right", [
    ("bounce_attempts", HITS),
    ("requested_bounce_bytes", SIZE),
    ("successful_allocations", HITS),
    ("failed_allocations", 0),
    ("mapped_bytes_total", SIZE),
    ("copy_original_to_bounce_bytes", TO_BOUNCE[1]),
    ("copy_bounce_to_original_bytes", FROM_BOUNCE[1]),
    ("counter_bounce_attempts", HITS),
    ("counter_requested_bounce_bytes", SIZE),
    ("sync_requests", HITS + 3),
    ("completed_lifetime_count", HITS),
])
def test_a_wrong_and_a_missing_value_fail(run, name, right):
    _edit(run, name, str(right + 71))
    assert _one(run) == (name, right, str(right + 71))
    _edit(run, name, None)
    assert _one(run) == (name, right, "0 rows")


def test_a_withheld_total_fails(run):
    path = run / "report.json"
    doc = json.loads(path.read_text())
    row = next(m for m in doc["metrics"] if m["name"] == "mapped_bytes_total")
    row.update(value=None, notes="one unknown size")
    path.write_text(json.dumps(doc))
    assert _one(run) == ("mapped_bytes_total", SIZE,
                         "no value: one unknown size")


def test_a_channel_that_was_not_recorded_has_no_number(run):
    _edit(run, "conversion_request_bytes", "0")
    assert _one(run) == ("conversion_request_bytes", "no value", "0")


@pytest.mark.parametrize("counts,failed,wrong", [
    ((9, 0, 0), None, []), ((9, 0, 0), "0", ["busy, failed_allocations"]),
    ((3, 0, 3), None, ["busy, failed_allocations"]),
    ((100, 0, 0), None, ["busy, saved by the second program, mapping-lifecycle"]),
    ((100, 0, 1), None, [])])
def test_a_busy_recording_accounts_for_each_mapping(run, counts, failed, wrong):
    for name, text in _busy(*counts, failed).items():
        (run / name).write_text(text)
    assert [f.channel for f in nc.check(run)] == wrong


@pytest.mark.parametrize("failed,wrong", [
    (None, []), ("0", ["busy, failed_allocations"])])
def test_a_map_call_that_no_program_saw_can_have_failed(run, failed, wrong):
    for name, text in _busy(3, 0, 3, failed, outer=4).items():
        (run / name).write_text(text)
    assert [f.channel for f in nc.check(run)] == wrong


@pytest.mark.parametrize("name", [
    "bounce_attempts", "successful_allocations", "mapped_bytes_total"])
def test_a_wrong_number_of_a_busy_recording_fails(run, name):
    doc = json.loads((run / "busy.json").read_text())
    next(m for m in doc["metrics"] if m["name"] == name)["value"] = "71"
    (run / "busy.json").write_text(json.dumps(doc))
    assert _one(run).channel == "busy, " + name


@pytest.mark.parametrize("kind", ["map_result", "copy"])
def test_a_missing_record_of_a_busy_recording_fails(run, kind):
    doc = json.loads((run / "busy-session.json").read_text())
    doc["capture"]["integrity"]["kinds"][kind] = "71"
    (run / "busy-session.json").write_text(json.dumps(doc))
    assert _one(run).channel == "busy, %s events" % kind


def test_a_wrong_number_of_what_is_open_fails(run):
    rights = 0, 0, max(SLOTS), "no value", SIZE * 3
    for name, right in zip(nc.OPEN_ROWS, rights):
        doc = (run / "report.json").read_text()
        _edit(run, name, "71")
        assert _one(run) == (name, right, "71")
        (run / "report.json").write_text(doc)


@pytest.mark.parametrize("name", nc.OPEN_ROWS)
def test_a_wrong_number_of_the_mapping_that_was_kept_fails(run, name):
    doc = json.loads((run / "kept.json").read_text())
    next(m for m in doc["metrics"] if m["name"] == name)["value"] = "71"
    (run / "kept.json").write_text(json.dumps(doc))
    assert _one(run).channel == "kept, " + name


def test_a_call_past_the_bounce_buffers_fails(run):
    events = _slots() + _calls()
    call = next(e for e in events if e["data"].get("kind") == "dma-operation")
    call["data"]["direction"] = "map-to-device-direct"
    (run / "capture/events.ndjson").write_text(_lines(events))
    assert _one(run) == ("dma-paths map end, single mapping 0", "not direct",
                         "to-device-direct")


def test_a_skipped_probe_is_no_pass_and_worth_another_run(run):
    assert nc.kernel_skips(run) == 0
    _skip(run)
    assert "declared loss, detail" in [f.channel for f in nc.check(run)]
    assert nc.kernel_skips(run) == 2


@pytest.mark.parametrize("change", [
    {"declared": 3},
    {"malformed": 1},
    {"counts": "7 0\n9 1\n"},
    {"counts": "[Errno 2] No such file\n"},
    {"counts": ""},
])
def test_a_loss_that_the_kernel_does_not_explain_fails(run, change):
    _skip(run, **change)
    assert nc.check(run) and nc.kernel_skips(run) == 0


@pytest.mark.parametrize("name", [
    "successful_allocations", "completed_lifetime_count", "sync_requests",
    "bounce_attempts", "copy_original_to_bounce_bytes"])
def test_a_skipped_probe_excuses_no_wrong_number(run, name):
    _skip(run)
    _edit(run, name, "71")
    assert nc.check(run) and nc.kernel_skips(run) == 0


def test_a_wrong_row_of_a_device_fails(run):
    _edit(run, "bounce_attempts", "3", "d1")
    assert _one(run) == ("bounce_attempts and bytes by device",
                         [(2, 1536), (2051, 1050624)],
                         [(3, 1536), (2051, 1050624)])


def test_a_wrong_copy_count_of_the_kernel_fails(run):
    (run / "copies.hist").write_text(_copies(to_bounce=(9999, TO_BOUNCE[1])))
    (run / "kprobe_profile.txt").write_text("  bounce 10000 0\n")
    assert nc.check(run)[0] == (
        "kernel counter copies, original_to_bounce", TO_BOUNCE,
        (9999, TO_BOUNCE[1]))


def test_missing_copy_events_fail(run):
    _drop(run, lambda e: e["kind"] == "copy")
    assert nc.check(run) == [
        ("copy events, original_to_bounce", TO_BOUNCE, "missing"),
        ("copy events, bounce_to_original", FROM_BOUNCE, "missing")]


@pytest.mark.parametrize("way,name,right", [
    ("1", "original_to_bounce", TO_BOUNCE),
    ("2", "bounce_to_original", FROM_BOUNCE)])
def test_a_direction_missing_on_both_sides_fails(run, way, name, right):
    text = (run / "copies.hist").read_text()
    (run / "copies.hist").write_text("".join(
        line for line in text.splitlines(True) if "dir:   " + way not in line))
    _drop(run, lambda e: e["data"].get("direction") == name)
    _edit(run, "copy_%s_bytes" % name, "0")
    assert nc.check(run) == [
        ("kernel counter copies, " + name, right, "missing"),
        ("copy events, " + name, right, "missing"),
        ("copy_%s_bytes" % name, right[1], "0")]


@pytest.mark.parametrize("name", sorted(
    {nc.event_name(e) for e in _slots() + _calls()}
    - {"exposure_fact events"}))
def test_each_kind_of_event_is_needed(run, name):
    _drop(run, lambda e: nc.event_name(e) == name)
    assert nc.check(run)


def test_another_device_adds_copies_and_is_named(run):
    # It copies 4096 bytes to its slot; the program does not record that.
    (run / "attempts.hist").write_text(
        _attempts() + "{ dev_name: 0000:00:1f.2 } hitcount: 1  size: 4096\n")
    (run / "copies.hist").write_text(
        _copies(to_bounce=(TO_BOUNCE[0] + 1, TO_BOUNCE[1] + 4096)))
    (run / "kprobe_profile.txt").write_text("  bounce 2056 0\n")
    fails = nc.check(run)
    assert fails[0] == ("guest", "no other device in use",
                        "active: 0000:00:1f.2")
    assert not [f for f in fails if f.channel.startswith("kernel counter")]
    assert "copy_original_to_bounce_bytes" in [f.channel for f in fails]


@pytest.mark.parametrize("name", ["copy_private_pool_bytes",
                                  "copy_private_pool_events"])
def test_private_pool_rows_fail(run, name):
    _edit(run, name, "7001024")
    assert _one(run) == (name, "no row", "7001024")


def test_an_unknown_device_share_shown_as_zero_fails(run):
    name = "copy_original_to_bounce_bytes"
    _edit(run, name, "0", "d1")
    fail = _one(run)
    assert fail.channel == name + " of device d1" and fail.recorded == "0"
    _edit(run, name, None, "d1")
    assert _one(run).recorded == "no row"


@pytest.mark.parametrize("sizes,want", [
    (("512", "1024", "3146240", None), ("list 0 of 2 entries", 1536,
                                        "3146240")),
    # A short list has no excuse, and a long one must not be wrong.
    (("512", "1024", None, None), ("list 0 of 2 entries", 1536,
                                   "unknown (scatter-list-too-long)")),
    (("512", "1024", "1536", "81920"), ("list 1 of 2049 entries", 1049088,
                                        "81920")),
    (("512", None, "1536", None), ("single mapping 1", 1024,
                                   "unknown (scatter-list-too-long)")),
])
def test_a_wrong_or_unknown_list_size_fails(run, sizes, want):
    (run / "capture/events.ndjson").write_text(
        _lines(_slots() + _calls(sizes)))
    where, size, recorded = want
    assert nc.check(run) == [
        ("dma-paths %s size, %s" % (call, where), size, recorded)
        for call in ("map", "unmap")]


def test_a_wrong_size_or_direction_of_a_call_fails(run):
    events = _slots() + _calls(ways=("to-device",) * 4)
    for event in events:
        if event["data"].get("mapped_bytes") == "1536":
            event["data"]["mapped_bytes"] = "3146240"
    (run / "capture/events.ndjson").write_text(_lines(events))
    assert nc.check(run) == [
        ("dma-paths map direction, single mapping 1", "from-device",
         "to-device-unknown"),
        ("dma-paths unmap direction, single mapping 1", "from-device",
         "to-device-unknown"),
        ("map_result size, list 0 of 2 entries", 1536, "3146240")]


def test_a_missing_unmap_channel_fails(run):
    (run / "capture/events.ndjson").write_text(
        _lines(_slots() + _calls(calls=("map",))))
    assert _one(run) == ("dma-paths unmap calls", 4, 0)


@pytest.mark.parametrize("name,text,channel", [
    ("attempts.hist", "", "kernel counter attempts"),
    ("copies.hist", "", "kernel counter copies"),
    ("attempts.hist", _attempts(dropped=3), "kernel counter attempts"),
    ("kprobe_profile.txt", "", "kernel counter copies"),
    ("kprobe_profile.txt", "  bounce 2055 2\n", "kernel counter copies"),
    ("kprobe_profile.txt", "  bounce 0 0\n", "kernel counter copies"),
    ("dmesg.txt", "", "DMA module log"),
    ("dmesg.txt", DMESG.replace("complete rc=0", "complete rc=-5"),
     "list module log"),
    ("dmesg.txt", DMESG.replace("script complete ops=2", ""),
     "DMA module log"),
    ("dmesg.txt", DMESG.replace("mapping=1 release", ""), "DMA module log"),
])
def test_a_missing_counter_fails(run, name, text, channel):
    (run / name).write_text(text)
    assert _one(run).channel == channel


def test_witnesses_that_disagree_fail(run):
    path = run / "attempts.hist"
    path.write_text(path.read_text().replace("hitcount: 2 ", "hitcount: 3 "))
    assert nc.check(run)[0] == (
        "kernel counter attempts, memveil-oracle", (2, 1536), (3, 1536))


@pytest.mark.parametrize("name", [
    "done.txt", "traffic.txt", "record.log.exit", "report.json",
    "shared.txt", "dmesg.txt", "attempts.hist", "kprobe_profile.txt",
    "capture/session.json", "capture/events.ndjson", "overload.hist",
    "overload.stored", "overload.json", "overload.txt", "witnessed.json",
    "sampled-attempts.hist", "sampled-copies.hist", "sampled.dmesg",
    "sampled-session.json", "sampled-stored.json", "sampled.json",
    "ledger.txt", "before.txt", "nslabs.txt"])
def test_a_missing_file_fails(run, name):
    (run / name).unlink()
    assert _one(run) == ("guest", "file " + name, "missing")


@pytest.mark.parametrize("name,text,recorded", [
    ("record.log.exit", "4\n", "4"),
    ("traffic.txt", "late\n", "the recording ended first"),
    ("report.json", "{", "invalid"),
])
def test_a_broken_run_fails(run, name, text, recorded):
    (run / name).write_text(text)
    fail = _one(run)
    assert fail.channel == "guest" and fail.recorded == recorded


@pytest.mark.parametrize("lost,recorded", [("12", "12"), (None, "unknown")])
def test_a_declared_loss_fails_as_such(run, lost, recorded):
    path = run / "capture/session.json"
    doc = json.loads(path.read_text())
    doc["quality"]["detail"] = {"loss_count": lost}
    path.write_text(json.dumps(doc))
    assert _one(run) == ("declared loss, detail", 0, recorded)


@pytest.mark.parametrize("name", ["correlation", "mapping_release",
                                  "copy_attribution"])
def test_a_declared_correlation_loss_fails(run, name):
    path = run / "capture/session.json"
    doc = json.loads(path.read_text())
    part = doc["quality"]["correlation"]
    (part if name == "correlation"
     else part["relations"][name])["loss_count"] = "12"
    path.write_text(json.dumps(doc))
    assert _one(run) == ("declared loss, " + name, 0, "12")


@pytest.mark.parametrize("said", ["0", "52", "54", None])
def test_a_wrong_number_of_lost_records_fails(run, said):
    doc = json.loads((run / "overload.json").read_text())
    doc["quality"]["detail"]["loss_count"] = said
    (run / "overload.json").write_text(json.dumps(doc))
    assert _one(run) == ("overload, lost records", 53, said)


def test_an_overload_that_hides_its_loss_fails(run):
    (run / "overload.txt").write_text("  detail: complete loss=0\n")
    assert _one(run) == ("overload, text report", "loss=53", "not there")


def test_a_recorder_that_needs_too_much_memory_fails(run):
    for size in ("262145", "0"):
        (run / "overload.memory").write_text(size + "\n")
        assert _one(run).channel.startswith("overload")


def test_an_overload_that_lost_nothing_is_no_overload(run):
    (run / "overload.stored").write_text("%d\n" % HITS)
    assert ("overload", "fewer records than the %d of the kernel" % HITS,
            HITS) in nc.check(run)


def _edit_json(path, change):
    doc = json.loads(path.read_text())
    change(doc)
    path.write_text(json.dumps(doc))


@pytest.mark.parametrize("name,channel", [
    ("maps", nc.BOUNCE_MAPS), ("map_bytes", nc.BOUNCE_MAPS),
    ("unmaps", "unmap events, bounce slots"),
    ("copies_to_device", "copy events, original_to_bounce"),
    ("copies_to_device_bytes", "copy events, original_to_bounce"),
    ("copies_from_device", "copy events, bounce_to_original"),
    ("copies_from_device_bytes", "copy events, bounce_to_original")])
def test_a_wrong_count_of_what_was_left_out_fails(run, name, channel):
    def change(doc):
        left = doc["capture"]["sample"]["left_out"]
        left[name] = str(int(left[name]) + 1)
    _edit_json(run / "sampled-session.json", change)
    assert _one(run).channel == "sampled, %s and left out" % channel


@pytest.mark.parametrize("name", [
    "bounce_attempts", "successful_allocations", "mapped_bytes_total",
    "copy_original_to_bounce_bytes", "copy_bounce_to_original_bytes"])
@pytest.mark.parametrize("value", ["71", None])
def test_a_wrong_total_of_a_sample_fails(run, name, value):
    def change(doc):
        for row in doc["metrics"]:
            if row["name"] == name:
                row["value"] = value
    _edit_json(run / "sampled.json", change)
    assert _one(run).channel == "sampled, report, " + name


def test_a_lower_bound_in_a_whole_sample_fails(run):
    _edit_json(run / "sampled.json",
          lambda doc: doc["metrics"][1].update(at_least=True))
    assert _one(run) == ("sampled, report, lower bounds", [],
                         ["successful_allocations"])


@pytest.mark.parametrize("name", nc.OPEN_ROWS)
def test_what_is_open_in_a_sample_has_no_number(run, name):
    def change(doc):
        for row in doc["metrics"]:
            if row["name"] == name:
                row["value"] = "3"
    _edit_json(run / "sampled.json", change)
    assert _one(run) == ("sampled, report, " + name, None, 3)


def _stored(run, events, kept=SAMPLED_KEPT):
    """Other events, with the counts of what was left out to match."""
    (run / "sampled-stored.json").write_text(
        json.dumps(nc.stored_calls(events)))
    left = str(SAMPLED_HITS - kept)
    size = str(512 * (SAMPLED_HITS - kept))

    def change(doc):
        doc["capture"]["sample"]["left_out"].update(
            maps=left, unmaps=left, copies_to_device=left, map_bytes=size,
            copies_to_device_bytes=size)
    _edit_json(run / "sampled-session.json", change)


@pytest.mark.parametrize("kept", [0, 5, 20, SAMPLED_HITS])
def test_a_share_that_is_not_the_asked_one_fails(run, kept):
    _stored(run, _sampled_events(kept), kept)
    assert _one(run) == ("sampled, mappings on record",
                         "10, or 5 % more or less", kept)


def test_a_mapping_that_is_not_whole_fails(run):
    """Two mappings that share their records, in every kind."""
    kinds = {"map_result": 0, "copy": 1, "unmap": 2}
    for kind, at in kinds.items():
        events = _sampled_events()
        first, second = [event for event in events
                         if event["kind"] == kind][:2]
        second["data"]["mapping_id"] = first["data"]["mapping_id"]
        _stored(run, events)
        fail = _one(run)
        assert fail.channel == ("sampled, mappings without a map, a copy or "
                                "a release"), kind
        # Two copies of one mapping are right, none is not.
        wrong = [0, 2] if kind != "copy" else [0]
        assert [shape[at] for shape in fail.recorded] == wrong


@pytest.mark.parametrize("change", [
    lambda event: event["data"].pop("mapping_id"),
    lambda event: event["source"].update(correlation="unpaired")])
def test_a_release_of_no_known_mapping_fails(run, change):
    """So it is when the probes forget the number of what they leave out."""
    events = _sampled_events()
    change(events[-1])
    _stored(run, events)
    assert ("sampled, events without a mapping", 0, 1) in nc.check(run)


def test_a_sample_that_lost_records_fails(run):
    _edit_json(run / "sampled-session.json",
          lambda doc: doc["quality"]["detail"].update(loss_count="4"))
    assert _one(run) == ("sampled, lost records", "0", "4")
    _edit_json(run / "sampled-session.json",
          lambda doc: doc["quality"]["detail"].update(
              loss_count="0", reason="; hooks silent: map->copy"))
    assert _one(run) == ("sampled, silent hooks", 0, 1)


def test_a_sample_of_another_size_or_without_counts_fails(run):
    path = run / "sampled-session.json"
    right = path.read_text()
    _edit_json(path, lambda doc: doc["capture"]["sample"].update(one_of="9"))
    assert _one(run) == ("sampled, one_of", "8", "9")
    path.write_text(right)
    _edit_json(path, lambda doc: doc["capture"]["sample"]["left_out"].update(
        copies_of_unknown_length="2"))
    assert _one(run).channel == "sampled, copies of unknown length"
    for change in (lambda doc: doc["capture"].pop("sample"),
                   lambda doc: doc["capture"]["sample"].update(left_out=None)):
        path.write_text(right)
        _edit_json(path, change)
        assert ("sampled", "what was left out", "not there") in nc.check(run)


def test_the_module_and_the_kernel_agree_on_the_sample(run):
    path = run / "sampled.dmesg"
    path.write_text(path.read_text().replace("nents=5", "nents=6"))
    assert _one(run) == ("sampled, kernel counter attempts, " + nc.SG_DEV,
                         90, 80)
    path.write_text("")
    assert _one(run) == ("list module log", "the lists of the sample", "none")


def test_attempts_are_no_sample(run):
    events = _sampled_events()
    _stored(run, events[1:])
    assert _one(run) == ("sampled, attempts on record", (80, 40960),
                         (79, 40448))


def test_a_sample_without_the_option_fails(run):
    sample = {"one_of": "8", "left_out": None}
    _edit_json(run / "capture/session.json",
          lambda doc: doc["capture"].update(sample=sample))
    assert _one(run) == ("sample", "none without --one-of", sample)


@pytest.mark.parametrize("name", ["bounce_attempts",
                                  "counter_bounce_attempts"])
def test_a_wrong_number_in_the_overload_report_fails(run, name):
    doc = json.loads((run / "overload.json").read_text())
    for row in doc["metrics"]:
        if row["name"] == name:
            row["value"] = "71"
    (run / "overload.json").write_text(json.dumps(doc))
    assert _one(run).channel == "overload, " + name


@pytest.mark.parametrize("name, queue, more, kind", [
    ("virtqueue_get_buf_ctx", 0, 1, "net"),
    ("virtqueue_notify", 1, 499, "net"),
    ("virtqueue_kick_prepare", 1, 499, "net"),
    ("virtqueue_kick", 5, 2, "console"),
])
def test_a_wrong_number_of_queue_uses_fails(run, name, queue, more, kind):
    facts = json.loads((run / "queues.json").read_text())
    row = next(r for r in facts["calls"] if (r[0], r[2]) == (name, queue))
    row[3] = more
    (run / "queues.json").write_text(json.dumps(facts))
    assert "uses of one of " + kind in _one(run).channel


@pytest.mark.parametrize("name, right, wrong", [
    ("queues-events.ndjson", "-bounced", "-unknown"),
    ("queues-report.txt", "2 of 2", "1 of 2"),
    ("queues-events.ndjson", '"generation": null', '"generation": "8"'),
    ("queues.json", "[2, 2, 1]", "[2, 3, 1]"),
])
def test_a_call_that_is_not_said_to_bounce_fails(run, name, right, wrong):
    text = (run / name).read_text()
    (run / name).write_text(text.replace(right, wrong, 1))
    pairs = "pairs of them" if name == "queues.json" or "null" in right else ""
    assert (pairs or "calls that bounced") in _one(run).channel


def test_a_kernel_without_dma_events_has_no_pairs(run):
    text = (run / "queues.json").read_text()
    (run / "queues.json").write_text(text.replace("[2, 2, 1]", "null"))
    assert nc.check(run) == []


def test_pairs_of_dma_events():
    import numbers_guest as ng
    line = "  dd-7 [001] ..... 1.5: dma_%s: 0000:00:03.0 dir=TO_DEVICE dma_addr=%s size=8"
    text = "\n".join(line % row for row in [
        ("map_phys", "a1"), ("map_phys", "a2"), ("unmap_phys", "a1"),
        # Made before, and the same memory mapped twice.
        ("unmap_phys", "a3"), ("map_page", "a4"), ("map_page", "a4"),
        ("unmap_page", "a4")])
    assert ng.dma_pairs(text) == [4, 3, 1]


def test_devices_that_did_nothing_are_no_test(run):
    facts = json.loads((run / "queues.json").read_text())
    facts["calls"] = [r for r in facts["calls"] if r[1] != 9]
    (run / "queues.json").write_text(json.dumps(facts))
    assert "queues of net" in _one(run).expected


def _change(run, name, **values):
    path = run / name
    path.write_text(json.dumps({**json.loads(path.read_text()), **values}))


@pytest.mark.parametrize("name,change,channel", [
    ("stopped", {"exit": "1"}, "stopped, exit code"),
    ("stopped", {"pins": ["memveil"]}, "stopped, left in bpffs"),
    ("stopped", {"waits": False}, "stopped, waits for its reader"),
    ("stopped", {"whole": False}, "stopped, whole before its last line"),
    ("stopped", {"before": 76}, "stopped, stored and lost"),
    ("stopped", {"after": 74}, "stopped, stored and lost"),
    ("killed", {"stored": 9}, "killed, bounce_attempts"),
    ("killed", {"traffic": False}, "killed")])
def test_a_wrong_end_in_the_middle_of_traffic_fails(
        run, name, change, channel):
    _change(run, name + ".json", **change)
    assert _one(run).channel == channel


@pytest.mark.parametrize("name,lost,channel", [
    ("stopped", "0", "stopped, stored and lost"),
    ("stopped", None, "stopped, stored and lost"),
    ("killed", "0", "killed, lost records")])
def test_an_end_with_a_wrong_loss_fails(run, name, lost, channel):
    _change(run, name + "-report.json",
            quality={"detail": {"loss_count": lost}})
    assert _one(run).channel == channel


@pytest.mark.parametrize("name,code", [
    ("stopped-whole.txt", 4), ("killed-whole.txt", 0),
    ("killed-whole.txt", 4), ("killed-report.json", 0)])
def test_a_wrong_exit_of_report_after_an_early_end_fails(run, name, code):
    (run / (name + ".exit")).write_text("%d\n" % code)
    assert "exit of report" in _one(run).channel


@pytest.mark.parametrize("gone", range(len(_edge_events())))
def test_each_record_of_the_edges_is_needed(run, gone):
    events = _edge_events()
    del events[gone]
    (run / "edges.ndjson").write_text(_lines(events))
    assert all(f.channel.startswith("edges, ") for f in nc.check(run))
    assert nc.check(run)


def test_a_failed_mapping_shown_as_success_fails(run):
    events = _edge_events()
    for event in events:
        if event["data"].get("native_result"):
            event["data"]["native_result"] = 0
    (run / "edges.ndjson").write_text(_lines(events))
    assert _one(run).channel == "edges, success of each call, dma-paths"


@pytest.mark.parametrize("name", ["completed_lifetime_count", *nc.OPEN_ROWS])
def test_a_number_for_an_older_mapping_fails(run, name):
    doc = json.loads((run / "edges.json").read_text())
    for row in doc["metrics"]:
        if row["name"] == name:
            row["value"] = "3"
    (run / "edges.json").write_text(json.dumps(doc))
    assert _one(run).channel == "edges, " + name


@pytest.mark.parametrize("name,text", [
    ("pool.count", "8\n"), ("pool.count", "0\n"), ("pool.log.exit", "1\n"), ("pool.txt.exit", "1\n"),
    ("pool.slots", "32769 2 2\n"), ("pool.slots", "32768 0 2\n"),
    ("pool.slots", "32768 3 4\n"), ("pool.slots", "32768 1 1\n")])
def test_a_wrong_number_of_the_bounce_buffer_fails(run, name, text):
    (run / name).write_text(text)
    assert _one(run).channel.startswith("pool")


def _kept(run, change):
    events = _kept_events()
    change(events)
    (run / "kept-events.ndjson").write_text(_lines(events))
    return [(f.channel, f.expected, f.recorded) for f in nc.check(run)]


@pytest.mark.parametrize("right,asked", [("1024", "4096"), ("0", "2048")])
def test_a_short_copy_shown_with_the_size_asked_for_fails(run, right, asked):
    def change(events):
        copies = [e["data"] for e in events[-3:] if e["data"]["bytes"] == right]
        copies[0]["bytes"] = asked
    fails = _kept(run, change)
    assert [f[0] for f in fails] == ["kept, bytes of copies to the device"]
    assert int(asked) in fails[0][2] and fails[0][1] != fails[0][2]


@pytest.mark.parametrize("gone", range(len(_kept_events())))
def test_each_record_around_the_kept_mapping_is_needed(run, gone):
    fails = _kept(run, lambda events: events.pop(gone))
    assert fails and all(f[0].startswith("kept, ") for f in fails)


def test_a_module_that_made_no_short_copy_is_no_check(run):
    (run / "kept.dmesg").write_text(KEPT.replace("copy=clamped", "copy=map"))
    assert _one(run).channel == "DMA module log"
    (run / "kept.dmesg").write_text(KEPT.replace("held-open", "gone"))
    assert _one(run).channel == "DMA module log"


@pytest.mark.parametrize("name", ["programs", "maps", "links", "pins"])
def test_what_a_recording_leaves_in_the_kernel_fails(run, name):
    facts = json.loads(_cycles())
    facts["after"] = {**facts["after"], name: [3, 71]}
    (run / "cycles.json").write_text(json.dumps(facts))
    assert _one(run).channel == "cycles, BPF %s left behind" % name


def test_cycles_that_loaded_nothing_are_no_check(run):
    _change(run, "cycles.json", during=[9, 1, 9])
    assert _one(run).channel == "cycles"
    _change(run, "cycles.json", during=[9, 9])
    assert _one(run).channel == "cycles"


@pytest.mark.parametrize("kind", nc.CYCLE_ENDS)
def test_a_wrong_exit_code_of_a_cycle_fails(run, kind):
    ends = [[k, "71" if k == kind else code, "why"]
            for k, code in nc.CYCLE_ENDS.items()]
    _change(run, "cycles.json", ends=ends)
    assert _one(run) == ("cycles, exit code after " + kind,
                         nc.CYCLE_ENDS[kind], "71: why")


@pytest.mark.parametrize("name,way", [
    (name, way) for name in (*nc.READY, *nc.REASONS) for way in nc.ways(name)])
def test_a_wrong_answer_of_doctor_fails(run, name, way):
    path = run / ("doctor-%s-%s.json" % (name, way))
    right = json.loads(path.read_text())
    code = Path(str(path) + ".exit")
    code.write_text("0\n" if name in nc.REASONS else "3\n")
    assert _one(run).channel == "doctor, %s, %s" % (name, way)
    code.write_text("3\n" if name in nc.REASONS else "0\n")
    path.write_text(json.dumps({**right, "verdict": "other"}))
    assert _one(run).channel == "doctor, %s, %s" % (name, way)
    right["capabilities"][2]["reason_code"] = "other"
    path.write_text(json.dumps(right))
    assert _one(run).channel == "doctor, %s, %s" % (name, way)


@pytest.mark.parametrize("reason", nc.REASONS)
@pytest.mark.parametrize("file,text", [
    ("refused-%s.txt.exit", "0\n"), ("refused-%s.left", "True\n"),
    ("refused-%s.txt.err", "memveil record: code: other\n")])
def test_a_wrong_refusal_fails(run, reason, file, text):
    (run / (file % reason)).write_text(text)
    assert _one(run).channel == "refused, " + reason


def _write(run, files):
    for name, text in files.items():
        (run / name).write_text(text)


def _answers():
    """Each answer about a limit, and what its failure must name."""
    out = [("kinds-limit-%d.json" % n, "shared, kinds, --fail-if-" + limit)
           for n, limit in enumerate(("stray 4222975", "stray 4222976",
                                      "over 8667135", "over 8667136"))]
    for case, (_, _, limits) in DRIVER_TABLE.items():
        out += [("drivers-%s-limit-%d.json" % (case, n),
                 "shared, drivers-%s, --fail-if-%s %s" % (case, option, size))
                for n, (option, size, *_) in enumerate(limits)]
    return out


@pytest.mark.parametrize("file,channel", _answers())
def test_each_answer_of_a_limit_is_compared(run, file, channel):
    good, code = (run / file).read_text(), (run / (file + ".exit")).read_text()
    for wrong in {"0", "4", "5", "2"} - {code.strip()}:
        (run / (file + ".exit")).write_text(wrong + "\n")
        assert _one(run).channel.startswith(channel)
    (run / (file + ".exit")).write_text(code)
    for key, value in (("option", "--fail-if-other"), ("name", "other"),
                       ("allowed_bytes", "7"), ("found_bytes", "7"),
                       ("possible_bytes", "7"), ("verdict", "other")):
        doc = json.loads(good)
        doc["checks"][0][key] = value
        (run / file).write_text(json.dumps(doc))
        assert _one(run).channel.startswith(channel)
    doc = json.loads(good)
    doc["checks"][0]["why"] = None if doc["checks"][0]["why"] else "a doubt"
    (run / file).write_text(json.dumps(doc))
    assert _one(run).channel.startswith(channel)
    for checks in ([], json.loads(good)["checks"] * 2):
        (run / file).write_text(json.dumps({"checks": checks}))
        assert _one(run).channel.startswith(channel)
    (run / file).unlink()
    assert _one(run).expected == "file " + file


@pytest.mark.parametrize("name", DRIVER_TABLE)
def test_each_number_of_the_drivers_is_compared(run, name):
    file = run / ("drivers-%s.json" % name)
    for at, fact in enumerate(_driver_facts(name)):
        for key in fact["values"]:
            if key == "old_pages_at_most" and name != "late":
                key = "old_pages_at_least"
            facts = _driver_facts(name)
            facts[at]["values"][key] = False if key == "exact" else "71"
            file.write_text(_doc(facts))
            assert _one(run).channel.startswith("shared, drivers-" + name)
        facts = _driver_facts(name)
        del facts[at]
        file.write_text(_doc(facts))
        assert nc.check(run)
        facts = _driver_facts(name)
        facts[at].update(status="unknown", reason="why")
        if fact["id"] != "by_driver":
            file.write_text(_doc(facts))
            assert nc.check(run)
    file.write_text(_doc(_driver_facts(name) + [_fact(
        "by_driver", module="other", shared_pages=1, given_back_pages=0,
        given_back_old_pages=0, change_pages=1, exact=True)]))
    assert _one(run).channel == "shared, drivers-%s, by driver" % name
    file.with_name(file.name + ".exit").write_text("1\n")
    assert _one(run).expected == "exit 0 of drivers-%s.json" % name


@pytest.mark.parametrize("key,value", [
    ("old_longest_delay_at_least_ns", 199999999),
    ("old_longest_delay_at_least_ns", 509000001),
    ("old_longest_delay_at_most_ns", 2000000001)])
def test_a_wrong_delay_of_old_memory_fails(run, key, value):
    facts = _driver_facts("late")
    next(f for f in facts if f["id"] == "given_back_late")["values"][
        key] = str(value)
    (run / "drivers-late.json").write_text(_doc(facts))
    assert _one(run).channel == "shared, drivers-late, given back late"


@pytest.mark.parametrize("waited", [1999999999, 8000000001, 30000000000])
def test_a_recording_that_does_not_end_early_fails(run, waited):
    facts = _driver_facts("ends-early")
    next(f for f in facts if f["id"] == "command")["values"][
        "recorded_after_ns"] = str(waited)
    (run / "drivers-ends-early.json").write_text(_doc(facts))
    assert _one(run).channel == "shared, drivers-ends-early, the end after the command"


@pytest.mark.parametrize("name,old,new,channel", [
    # A call that failed, that did less, and one that is missing.
    ("driver_a", "pages=8 rc=0 start_ns=220", "pages=8 rc=-5 start_ns=220",
     "test drivers"),
    ("driver_a", "pages=8 rc=0 start_ns=220", "pages=7 rc=0 start_ns=220",
     "test drivers, leak"),
    ("driver_b", "return id=0", "gone id=0", "test drivers, masked"),
    ("driver_a", "return id=2", "gone id=2", "test drivers, late"),
    # The command ended before the case did.
    ("shared_witness", "walk start_ns=600", "gone start_ns=600",
     "test drivers")])
def test_the_drivers_must_do_each_step(run, name, old, new, channel):
    file = run / ("drivers-memveil_%s.txt" % name)
    text = file.read_text()
    assert text.count(old) == 1
    file.write_text(text.replace(old, new))
    assert _one(run).channel == channel


def test_pages_that_nobody_counted_fail(run):
    """Something else in the guest shares a page at the end of a case."""
    file = run / "drivers-memveil_shared_witness.txt"
    file.write_text(file.read_text().replace("shared=2082", "shared=2083", 1))
    assert "test drivers, leak" in {f.channel for f in nc.check(run)}


def test_the_cases_of_the_guest_are_those_of_the_table():
    names = {"memveil_driver_a": "a", "memveil_driver_b": "b"}
    assert list(nc.DRIVER_CASES) == list(DRIVER_TABLE)
    for name, case in nc.DRIVER_CASES.items():
        total, did, limits = DRIVER_TABLE[name]
        assert case.total == total
        assert {names[d]: c for d, c in case.drivers.items()} == did
        assert list(case.limits.values()) == [row[4] for row in limits]


def _facts(run, facts):
    (run / "witnessed.json").write_text(_doc(facts))


@pytest.mark.parametrize("name,key", [
    (fact["id"], key) for fact in _shared()
    if fact["id"] not in ("called_from", "change")
    for key in fact["values"]])
def test_each_number_of_shared_is_compared(run, name, key):
    facts = _shared()
    fact = next(f for f in facts if f["id"] == name)
    fact["values"][key] = "71"
    _facts(run, facts)
    assert _one(run).channel.startswith("shared, ")
    fact.update(status="unknown", reason="why")
    _facts(run, facts)
    assert nc.check(run)
    _facts(run, [f for f in facts if f["id"] != name])
    assert nc.check(run)


@pytest.mark.parametrize("change", [
    {"pages": 4}, {"ranges": 1}, {"module": "other"}, {"function": "0x1"},
    {"module_loaded_at_end": False}])
def test_a_wrong_caller_fails(run, change):
    facts = [f for f in _shared()
             if f["values"].get("function") != "witness_decrypt"]
    _facts(run, facts + [_caller(**change)])
    assert _one(run).channel == "shared, called from"
    _facts(run, facts)
    assert _one(run).channel == "shared, called from"
    _facts(run, facts + [_caller(), _caller(**change)])
    assert nc.check(run)


@pytest.mark.parametrize("key,value", [
    ("from_bytes", "0"), ("to_bytes", "4096"), ("place", "dma-pools")])
@pytest.mark.parametrize("which", [0, 1])
def test_a_wrong_difference_fails(run, which, key, value):
    facts = _shared()
    [f for f in facts if f["id"] == "change"][which]["values"][key] = value
    _facts(run, facts)
    assert _one(run).channel == "shared, since"


@pytest.mark.parametrize("line", SHARED_SCREEN.splitlines())
def test_each_size_of_the_text_screen_is_compared(run, line):
    label, size = re.match(r" *(\S.*?) {2,}(\S+)", line).groups()
    for new in (line.replace(size, "71", 1), ""):
        (run / "before.txt").write_text(SHARED_SCREEN.replace(line, new))
        assert _one(run).channel == "shared, text, " + label


def test_large_entries_and_the_whole_pool_must_take_part(run):
    (run / "ledger.txt").write_text(LEDGER.replace("large=512", "large=0"))
    assert _one(run).channel == "sharing module, 2 MiB entries"
    (run / "ledger.txt").write_text(LEDGER)
    (run / "nslabs.txt").write_text("4096\n")
    assert _one(run).channel == "sharing module, pages of the bounce pool"


@pytest.mark.parametrize("old,new", [
    ("share id=2 pages=1 rc=0", "share id=2 pages=1 rc=-5"),
    ("walk start_ns=990", "gone start_ns=990"),
    ("return id=4 offset=0 pages=5", "return id=4 offset=0 pages=4")])
def test_a_module_that_did_not_do_its_part_fails(run, old, new):
    assert old in LEDGER
    (run / "ledger.txt").write_text(LEDGER.replace(old, new))
    assert "sharing module" in nc.check(run)[0].channel


@pytest.mark.parametrize("name,line", [
    ("kcore.txt", "mapped=1002 shared=2057"),
    ("kcore.txt", "mapped=1020 shared=2058"),
    ("kcore.txt", "kcore_walk: a table is not in /proc/kcore"),
    ("tdx-kcore.txt", "mapped=1002 shared=1544 kernel=1545"),
    ("tdx-kcore.txt", "mapped=1002 shared=1544 kernel=changed"),
    ("tdx-kcore.txt", "mapped=1002 shared=1544")])
def test_the_script_without_memveil_must_count_the_same(run, name, line):
    (run / name).write_text(line + "\n")
    assert _one(run).channel == "kcore_walk.py"


@pytest.mark.parametrize("kind,pages", [
    ("process", 2), ("process", None), ("file-cache", 3), ("slab", 0),
    ("page-table", 2), ("free", 400), ("free", None), ("unmarked", 60)])
def test_a_wrong_kind_fails(run, kind, pages):
    (run / "kinds.json").write_text(_kinds(**{kind: pages}))
    right = {"process": 3, "file-cache": 2, "slab": 1, "page-table": 1,
             "free": 1024}
    _write(run, _kinds_limits(1031 + (
        (pages or 0) - right[kind] if kind in right else 0)))
    assert {f.channel for f in nc.check(run)} - {
        "shared, other, all kinds"} <= {"shared, other, " + kind}
    assert nc.check(run)


def test_a_block_that_was_used_again_is_no_failure(run):
    (run / "kinds.json").write_text(_kinds(free=1000, process=3, unmarked=80))
    _write(run, _kinds_limits(1007))
    assert nc.check(run) == []
    (run / "kinds.json").write_text(_doc([
        {"id": "other_kind", "status": "unknown", "values": {},
         "reason": "no-page-marks"}]))
    assert len([f for f in nc.check(run)
                if f.channel.startswith("shared, other")]) == 6


def test_the_second_way_to_the_page_tables_is_a_failure(run):
    (run / "kinds-session.json").write_text(
        '{"interpretation": "census.direct-map: read through /proc/kcore"}')
    assert _one(run).channel == "shared, page tables read by"


@pytest.mark.parametrize("old,new", [
    ("kinds slab=1", "kinds slab=0"), ("walk start_ns=90", "gone start_ns=90"),
    ("page pages=1\npage", "page")])
def test_the_module_must_share_each_kind(run, old, new):
    assert old in KINDS_LEDGER
    (run / "kinds-ledger.txt").write_text(KINDS_LEDGER.replace(old, new, 1))
    assert _one(run).channel == "sharing module, kinds"


def test_as_tdx_the_total_needs_the_count_of_the_kernel(run):
    (run / "tdx-miscount.json").write_text(_tdx())
    assert _one(run).channel == "shared, tdx-miscount"
    (run / "tdx-miscount.json.exit").write_text("3\n")
    assert nc.check(run)


@pytest.mark.parametrize("total", [
    {"values": {"shared-pages": "1545"}}, {"status": "unknown"}])
def test_as_tdx_a_wrong_total_fails(run, total):
    (run / "tdx.json").write_text(_tdx(**total))
    assert _one(run).channel == "shared, tdx"


@pytest.mark.parametrize("old,new", [
    ("walk start_ns=70", "gone start_ns=70"), ("id=6 pages=512", "id=6 pages=9"),
    ("pool pages=1024", "pool pages=1023")])
def test_as_tdx_the_module_must_do_its_part(run, old, new):
    (run / "tdx-ledger.txt").write_text(TDX_LEDGER.replace(old, new))
    assert _one(run).channel.startswith("sharing module as TDX")


def test_refused_requests_are_counted(run):
    for name, failed in (("refused-maps", 2), ("refused-maps", 0), ("tdx", 1)):
        good = (run / (name + ".json")).read_text()
        (run / (name + ".json")).write_text(_tdx(failed=failed))
        assert _one(run).channel == "shared, refused requests for a buffer"
        (run / (name + ".json")).write_text(good)
    (run / "refused-maps.dmesg").write_text(REFUSED[:110])
    assert _one(run).channel == "DMA module"


def test_another_shared_screen_fails(run):
    (run / "shared.txt").write_text("not supported here yet")
    assert [f.channel for f in nc.check(run)] == ["shared", "shared"]


ROW = {"id": "6.12", "release": "6.12.1-generic", "source": {}}


def _main(tmp_path, monkeypatch, capsys, vng):
    """Run the tool with stand-ins for the kernel, modules and vng."""
    launcher = tmp_path / "vng"
    launcher.write_text("#!/bin/sh\n" + vng)
    launcher.chmod(0o755)
    program = tmp_path / "memveil"
    program.write_text("")
    program.chmod(0o755)

    monkeypatch.setattr(vn.vk, "lock_rows",
                        lambda ids: [dict(ROW, id=i) for i in ids])
    monkeypatch.setattr(vn.vk, "ensure_row", lambda _vng, _row: "/no/kernel")
    monkeypatch.setattr(vn, "build_modules", lambda row, work, out: work)
    code = vn.main(["--vng", str(launcher), "--program", str(program),
                    "--log-dir", str(tmp_path / "logs"), "6.12"])
    return code, capsys.readouterr().out


@pytest.mark.parametrize("vng,why", [
    ("exit 0\n", "guest ended early; it did not start the test"),
    ("exit 3\n", "guest exited 3; it did not start the test"),
    ("echo '0.3 counters on' > %s/steps.txt; exit 3\n",
     "guest exited 3; last step: 0.3 counters on"),
    ("echo 'insmod of x: Invalid module format' > %s/failed.txt; exit 1\n",
     "guest exited 1; insmod of x: Invalid module format")])
def test_a_guest_that_did_not_finish_is_not_checked(
        tmp_path, monkeypatch, capsys, vng, why):
    code, out = _main(tmp_path, monkeypatch, capsys,
                      vng.replace("%s", str(tmp_path / "logs/6.12")))
    assert code == 3 and "FAIL" not in out
    assert "NOT CHECKED 6.12: %s\n" % why in out
    assert "1 kernel(s), 0 failed, 1 not checked" in out


def test_a_wrong_number_wins_over_a_bad_end_of_the_guest(
        tmp_path, monkeypatch, capsys):
    code, out = _main(tmp_path, monkeypatch, capsys,
                      "echo done > %s/logs/6.12/done.txt; exit 3\n" % tmp_path)
    assert code == 1
    assert "FAIL 6.12 guest: expected file record.log.exit" in out
    assert "NOT CHECKED 6.12: guest exited 3" in out


@pytest.mark.parametrize("second,code,last", [
    (0, 0, "PASS 6.12: every number is right"),
    (2, 3, "NOT CHECKED 6.12: the kernel skipped map records in both runs, "
           "2 in the second"),
    ("wrong", 1, "FAIL 6.12 bounce_attempts: expected 2053, recorded 71")])
def test_a_skipped_probe_runs_the_kernel_once_more(
        run, tmp_path_factory, monkeypatch, capsys, second, code, last):
    outs = []

    def guest(_row, _args, _program, out):
        outs.append(os.path.basename(out))
        if len(outs) == 1 or second == 2:
            _skip(run)
        else:
            (run / "capture/events.ndjson").write_text(RIGHT)
            (run / "capture/session.json").write_text(good_session)
            (run / "report.json").write_text(good_report)
        if len(outs) == 2 and second == "wrong":
            _edit(run, "bounce_attempts", "71")
        fails = nc.check(run)
        shutil.copytree(run, out, dirs_exist_ok=True)
        return fails, None

    good_session = (run / "capture/session.json").read_text()
    good_report = (run / "report.json").read_text()
    monkeypatch.setattr(vn, "run_row", guest)
    logs = tmp_path_factory.mktemp("tool")
    got, out = _main(logs, monkeypatch, capsys, "exit 0\n")
    assert outs == ["6.12", "6.12-again"]
    assert ("6.12: the kernel skipped 2 map records, all else is right: "
            "one more run\n") in out
    assert got == code and last in out


def test_a_program_that_hangs_fails_before_the_guest_ends(tmp_path):
    import numbers_guest as ng
    for kvm in (True, False):
        assert vn.WINDOW[kvm] < vn.PROGRAM_LIMIT[kvm] < vn.BOOT_TIMEOUT[kvm]
    log = str(tmp_path / "report.json")
    start = time.monotonic()
    ng.run(["sleep", "300"], log, start + 0.2)
    assert time.monotonic() - start < 60
    assert Path(log + ".exit").read_text() == (
        "still running at the time limit\n")


def test_a_guest_that_hangs_is_ended_with_its_children(
        tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(vn, "BOOT_TIMEOUT", {True: 1, False: 1})
    code, out = _main(tmp_path, monkeypatch, capsys,
                      "sleep 300 & echo $! > %s/child\nwait\n" % tmp_path)
    assert code == 3 and "NOT CHECKED 6.12: guest timed out" in out
    child = Path("/proc", (tmp_path / "child").read_text().strip(), "stat")
    # Gone, or dead and not yet collected by init.
    assert not child.exists() or ") Z " in child.read_text()


def test_a_program_that_cannot_run_is_bad_usage(tmp_path):
    (tmp_path / "memveil").write_text("")
    for name in ("memveil", "absent"):
        with pytest.raises(SystemExit) as exc:
            vn.main(["--program", str(tmp_path / name)])
        assert exc.value.code == 2


def test_a_kernel_that_cannot_be_prepared_is_not_checked(
        tmp_path, monkeypatch):
    def refuse(_vng, _row):
        raise vk.HostError("no network")
    monkeypatch.setattr(vn.vk, "ensure_row", refuse)
    args = type("Args", (), {"vng": "vng"})
    assert vn.run_row(ROW, args, "/no/program", str(tmp_path)) == (
        [], "no network")


def test_a_failed_module_load_says_why(tmp_path, monkeypatch):
    import numbers_guest as ng
    tool = tmp_path / "insmod"
    tool.write_text("#!/bin/sh\necho 'Invalid module format' >&2\nexit 1\n")
    tool.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))
    monkeypatch.setattr(
        ng, "measure", lambda argv: ng.load("/x/memveil_dma_oracle.ko"))
    with pytest.raises(RuntimeError):
        ng.main(["", "", str(tmp_path), ""])
    assert (tmp_path / "failed.txt").read_text() == (
        "insmod of memveil_dma_oracle: Invalid module format\n")


def test_the_drivers_are_built_like_the_module(tmp_path):
    vn.copy_modules(tmp_path)
    rules = (tmp_path / "Makefile").read_text()
    source = (tmp_path / "memveil_shared_witness.c").read_bytes()
    flags = re.findall(r"^CFLAGS_memveil_shared_witness\.o (.*)$", rules, re.M)
    assert len(flags) == 2
    for name in nc.DRIVERS:
        assert (tmp_path / (name + ".c")).read_bytes() == source
        assert " %s.o" % name in rules.splitlines()[0]
        assert re.findall(r"^CFLAGS_%s\.o (.*)$" % name, rules, re.M) == flags


def test_the_guest_asks_each_limit_of_each_case(tmp_path, monkeypatch):
    """The guest half with stand-ins for the modules and the program."""
    import numbers_guest as ng
    runs = []
    monkeypatch.setattr(ng, "run", lambda args, log, end: runs.append(
        (args, Path(log).name)))
    monkeypatch.setattr(ng.subprocess, "run", lambda *args, **kwargs: None)
    monkeypatch.setattr(ng, "witness", lambda command: None)
    monkeypatch.setattr(ng, "driver_files", lambda name: tmp_path / name)
    for name in (nc.WITNESS, *nc.DRIVERS):
        (tmp_path / name).mkdir()
        (tmp_path / name / "ledger").write_text(name)
    ng.measure_drivers("memveil", "/modules", tmp_path, 0)
    asked = {log for _, log in runs}
    assert asked == {name[:-5] for name in _drivers()
                     if name.endswith(".json.exit")}
    for driver in nc.DRIVERS:
        assert (tmp_path / driver / "command").read_text() == "share 0 8"
    scripts = {log: args[-1] for args, log in runs if "-c" in args}
    for case, letters in (("healthy", "aaaa"), ("leak", "aaa"),
                          ("masked", "aaab"), ("nothing", ""), ("late", "a"),
                          ("ends-early", "aa")):
        assert re.findall("memveil_driver_(.)", scripts[
            "drivers-%s.json" % case]) == list(letters)
    assert scripts["drivers-late.json"].endswith(" > /dev/null 2>&1 & }")
    waits = {log: args[args.index("--after") + 1] for args, log in runs if "-c" in args}
    assert (waits["drivers-late.json"], waits["drivers-ends-early.json"]) == ("2", "30")
    assert "(sleep 2; " in scripts["drivers-ends-early.json"]


def test_the_checked_rows_have_pinned_headers():
    for row in vk.lock_rows(vn.DEFAULT_ROWS):
        assert len(row["source"]["headers"]) == 2, row["id"]


def test_the_kernels_own_compiler_is_preferred(tmp_path, monkeypatch):
    (tmp_path / ".config").write_text(
        'CONFIG_CC_VERSION_TEXT="x86_64-linux-gnu-gcc-16 (X) 16.2.0"\n')
    monkeypatch.setattr(vn.shutil, "which", lambda name: "/usr/bin/" + name)
    assert vn.kernel_compiler(tmp_path) == "gcc-16"
    monkeypatch.setattr(vn.shutil, "which", lambda name: None)
    assert vn.kernel_compiler(tmp_path) == "gcc"
