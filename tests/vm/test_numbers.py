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
[1.1] mv-oracle: op=1 attempt requested=1024 forced=0
[1.1] mv-oracle: op=1 outcome=success mapping=1 mapped=1024
[1.2] mv-sg-oracle: op=0 sg-list shape=flat nents=2 mapped=2 total=1536
[1.3] mv-sg-oracle: op=1 sg-list shape=allocator nents=5000 mapped=5000 total=6400000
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
HITS, SIZE = 5004, 6403072
SIZES = ("512", "1024", "1536", None)


def _row(name, value, device=None, notes=""):
    return {"name": name, "value": value, "notes": notes,
            "dimensions": {"device_id": device, "pool_id": None}}


def _attempts(dropped=0):
    return HIST % ("dev_name: memveil-oracle   ", 2, "size", 1536,
                   "dev_name: memveil-sg-oracle", 5002, "size", 6401536,
                   dropped)


def _fact(call, size):
    data = {"kind": "dma-operation", "direction": call + "-to-device-unknown",
            "length_bytes": size}
    if size is None:
        data["length_bytes_reason"] = "scatter-list-too-long"
    return {"kind": "exposure_fact", "data": data}


def _events(sizes=SIZES, calls=("map", "unmap")):
    return "".join(json.dumps(_fact(call, size)) + "\n"
                   for size in sizes for call in calls)


@pytest.fixture
def run(tmp_path):
    """The files of one guest run in which every number is right."""
    withheld = "Some copies are not linked to a device in this recording."
    rows = [
        _row("bounce_attempts", str(HITS)),
        _row("requested_bounce_bytes", str(SIZE)),
        _row("successful_allocations", str(HITS)),
        _row("failed_allocations", "0"),
        _row("mapped_bytes_total", str(SIZE)),
        _row("copy_original_to_bounce_bytes", "7000000"),
        _row("copy_bounce_to_original_bytes", "1024"),
        _row("copy_original_to_bounce_bytes", None, "d1", withheld),
        _row("copy_bounce_to_original_bytes", None, "d1", withheld),
    ]
    known = {"status": "partial", "loss_count": "0"}
    files = {
        "done.txt": "done\n",
        "traffic.txt": "inside\n",
        "record.log.exit": "0\n",
        "report.json.exit": "0\n",
        "shared.txt.exit": "0\n",
        "dmesg.txt": DMESG,
        "attempts.hist": _attempts(),
        "copies.hist": HIST % ("dir:   2", 1, "len", 1024,
                               "dir:   1", 5005, "len", 7000000, 0),
        "kprobe_profile.txt": "  bounce      5006       0\n",
        "report.json": json.dumps({"metrics": rows}),
        "shared.txt": "\n".join(nc.SHARED_LINES),
        "capture/session.json": json.dumps(
            {"quality": {"detail": known, "aggregate": known}}),
        "capture/events.ndjson": _events(),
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
    ("copy_original_to_bounce_bytes", 7000000),
    ("copy_bounce_to_original_bytes", 1024),
])
def test_a_wrong_and_a_missing_value_fail(run, name, right):
    _edit(run, name, str(right + 71))
    assert _one(run) == (name, right, str(right + 71))
    _edit(run, name, None)
    assert _one(run) == (name, right, "0 rows")


def test_a_withheld_total_fails(run):
    path = run / "report.json"
    doc = json.loads(path.read_text())
    doc["metrics"][4].update(value=None, notes="one unknown size")
    path.write_text(json.dumps(doc))
    assert _one(run) == ("mapped_bytes_total", SIZE,
                         "no value: one unknown size")


def test_private_pool_bytes_fail(run):
    _edit(run, "copy_private_pool_bytes", "7001024")
    assert _one(run) == ("copy_private_pool_bytes", "no row", "7001024")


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
    (("512", "1024", "1536", "81920"), ("list 1 of 5000 entries", 6400000,
                                        "81920")),
    (("512", None, "1536", None), ("single mapping 1", 1024,
                                   "unknown (scatter-list-too-long)")),
])
def test_a_wrong_or_unknown_list_size_fails(run, sizes, want):
    (run / "capture/events.ndjson").write_text(_events(sizes))
    where, size, recorded = want
    assert nc.check(run) == [
        ("dma-paths %s size, %s" % (call, where), size, recorded)
        for call in ("map", "unmap")]


def test_a_missing_unmap_channel_fails(run):
    (run / "capture/events.ndjson").write_text(_events(calls=("map",)))
    assert _one(run) == ("dma-paths unmap calls", 4, 0)


@pytest.mark.parametrize("name,text,channel", [
    ("attempts.hist", "", "kernel counter attempts"),
    ("copies.hist", "", "kernel counter copies"),
    ("attempts.hist", _attempts(dropped=3), "kernel counter attempts"),
    ("kprobe_profile.txt", "", "kernel counter copies"),
    ("kprobe_profile.txt", "  bounce 5006 2\n", "kernel counter copies"),
    ("dmesg.txt", "", "DMA module log"),
    ("dmesg.txt", DMESG.replace("complete rc=0", "complete rc=-5"),
     "list module log"),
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


@pytest.mark.parametrize("vng", ["exit 0\n", "exit 3\n"])
def test_a_guest_that_did_not_run_fails(tmp_path, monkeypatch, capsys, vng):
    code, out = _main(tmp_path, monkeypatch, capsys, vng)
    assert code == 1
    assert ("FAIL 6.12 guest: expected file done.txt, recorded missing"
            in out)
    assert ("guest exited 3" in out) == ("3" in vng)
    assert "1 kernel(s), 1 failed" in out


def test_a_guest_that_hangs_fails(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(vn, "BOOT_TIMEOUT", {True: 0.2, False: 0.2})
    code, out = _main(tmp_path, monkeypatch, capsys, "exec sleep 30\n")
    assert code == 1 and "guest timed out" in out


def test_a_program_that_cannot_run_is_bad_usage(tmp_path):
    (tmp_path / "memveil").write_text("")
    for name in ("memveil", "absent"):
        with pytest.raises(SystemExit) as exc:
            vn.main(["--program", str(tmp_path / name)])
        assert exc.value.code == 2


def test_a_kernel_that_cannot_be_prepared_fails(tmp_path, monkeypatch):
    def refuse(name):
        raise km.HostError("no network")
    monkeypatch.setattr(vn, "tool", refuse)
    fails = vn.run_row(ROW, None, "/no/program", str(tmp_path))
    assert [str(f.recorded) for f in fails] == ["no network"]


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
