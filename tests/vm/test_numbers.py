#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""tools/vm-numbers must be able to fail. No guest is booted here.

Each test takes a synthetic guest result that passes, breaks one thing
and expects a failure that names it.
"""

import json
import os
import sys
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kernel_matrix as km
import numbers_check as nc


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
        why = {} if size else {"length_bytes_reason": "scatter-list-too-long"}
        out += [_event("exposure_fact", "dma:paths", kind="dma-operation",
                       direction="%s-%s-unknown" % (call, way),
                       length_bytes=size, **why) for call in calls]
    for size in SIZES:
        why = {} if size else {"mapped_bytes_reason": "scatter-list-too-long"}
        out += [_event("map_result", "fexit:dma_map_page_attrs",
                       mapped_bytes=size, **why),
                _event("unmap", "fentry:dma_unmap_page_attrs")]
    return out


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
                   mapped_bytes=size),
            _event("copy", direction="original_to_bounce", bytes=size),
            _event("sync_request", sync + "cpu", length=size),
            _event("unmap", "fentry:__swiotlb_tbl_unmap_single")]
    out += [_event("sync_request", sync + "device", length=n)
            for n in ("512", "1024", "1024")]
    out += [_event("copy", direction="original_to_bounce", bytes="512"),
            _event("copy", direction="bounce_to_original", bytes="1024")]
    return out


def _lines(events):
    return "".join(json.dumps(event) + "\n" for event in events)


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
        _row("known_shared_region_bytes", None),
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
        "capture/session.json": json.dumps({"quality": {
            "detail": known, "aggregate": known, "terminal": unstated,
            "correlation": dict(unstated, relations={
                "mapping_release": unstated, "copy_attribution": known})}}),
        "capture/events.ndjson": _lines(_slots() + _calls()),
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
    "capture/session.json", "capture/events.ndjson"])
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

    class Load:
        @staticmethod
        def lock_rows(ids):
            return [dict(ROW, id=i) for i in ids]

        @staticmethod
        def ensure_row(_vng, _row):
            return "/no/kernel"

    monkeypatch.setattr(vn, "tool", lambda name: Load)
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
    def refuse(name):
        raise km.HostError("no network")
    monkeypatch.setattr(vn, "tool", refuse)
    assert vn.run_row(ROW, None, "/no/program", str(tmp_path)) == (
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


def test_the_checked_rows_have_pinned_headers():
    lock = km.parse_lock(str(ROOT / "tests/vm/kernels.lock.json"))
    rows = {row["id"]: row for row in lock["kernels"]}
    for ident in vn.DEFAULT_ROWS:
        assert len(rows[ident]["source"]["headers"]) == 2, ident


def test_the_kernels_own_compiler_is_preferred(tmp_path, monkeypatch):
    (tmp_path / ".config").write_text(
        'CONFIG_CC_VERSION_TEXT="x86_64-linux-gnu-gcc-16 (X) 16.2.0"\n')
    monkeypatch.setattr(vn.shutil, "which", lambda name: "/usr/bin/" + name)
    assert vn.kernel_compiler(tmp_path) == "gcc-16"
    monkeypatch.setattr(vn.shutil, "which", lambda name: None)
    assert vn.kernel_compiler(tmp_path) == "gcc"
