# SPDX-License-Identifier: GPL-3.0-or-later
"""Exposure-cells freeze checks.

The frozen cells file names what the release claims from measured
runs only. These checks pin its shape: known statuses, evidence on
every PASS row, and product coherence with the Cargo truth so a
stale freeze fails instead of shipping.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CELLS = ROOT / "profiles" / "exposure" / "exposure-cells.json"
STATUSES = ("PASS", "BLOCKED", "NOT RUN")


def load_cells():
    with open(CELLS, encoding="utf-8") as handle:
        return json.load(handle)


def cargo_version():
    text = (ROOT / "Cargo.toml").read_text(encoding="utf-8")
    match = re.search(r'^version = "([^"]+)"$', text, re.MULTILINE)
    assert match, "root manifest carries a version"
    return match.group(1)


def test_cells_shape():
    cells = load_cells()
    assert cells["status"] == "frozen-measured"
    assert cells["product"] == cargo_version(), \
        "cells freeze names the shipped product version"
    assert cells["cells"], "at least one cell claimed"
    for cell in cells["cells"]:
        assert cell["status"] in STATUSES, cell
        assert cell["capability"], cell
        assert cell["platform_cell"], cell
        evidence = cell.get("evidence", {})
        if cell["status"] == "PASS":
            assert evidence.get("exit") in (0, 3), cell
            assert evidence.get("reason") or evidence.get("result"), cell
        else:
            assert evidence.get("reason"), cell


def test_cells_cover_shipped_capabilities():
    cells = load_cells()
    claimed = set()
    for cell in cells["cells"]:
        if cell["status"] not in ("PASS", "BLOCKED"):
            continue
        for cap in cell["capability"].split(","):
            claimed.add(cap)
    catalog = json.loads(
        (ROOT / "profiles" / "exposure" / "catalog.json").read_text(encoding="utf-8"))
    shipped = {cap["id"] for cap in catalog["capabilities"]
               if cap.get("status") == "implemented"}
    assert shipped <= claimed, \
        "every shipped capability has a PASS or BLOCKED cell: %s" % (shipped - claimed,)


def test_cells_name_measured_product():
    cells = load_cells()
    tree = cells["measured_tree"]
    assert tree["engine"] == "memveil-%s" % cargo_version()
    assert re.fullmatch(r"[0-9a-f]{64}", tree["tarball_sha256"]), tree
