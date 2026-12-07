# SPDX-License-Identifier: GPL-3.0-or-later
"""Exposure-cells freeze checks.

The frozen cells file names what the 0.3.0 release claims from
measured runs only. These checks pin its shape and its historical
scope: known statuses, evidence on every PASS row, the exact
frozen triple set, and coherence with the active execution-row
catalog, all from product files only so the product suite never
reads coordination records.
"""
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CELLS = ROOT / "profiles" / "exposure" / "exposure-cells.json"
CATALOG = ROOT / "profiles" / "exposure" / "catalog.json"
STATUSES = ("PASS", "BLOCKED", "NOT RUN")

# The frozen 0.3.0 claim set as (capability, platform cell,
# status) triples. Historical scope: later releases reconcile
# their own receipts against the active catalog instead of
# editing these rows.
HISTORICAL_CELLS = frozenset((
    ("attempt-trace", "ordinary-linux", "PASS"),
    ("mapping-lifecycle", "ordinary-linux", "PASS"),
    ("copy-actual", "ordinary-linux", "BLOCKED"),
    ("census", "ordinary-linux", "PASS"),
    ("mapping-inventory", "ordinary-linux", "PASS"),
    ("exposure-context,dma-paths,shared-buffers,object-lifetimes,"
     "host-interfaces", "ordinary-linux", "PASS"),
    ("all", "tdx-standalone", "BLOCKED"),
    ("all", "sev-snp", "BLOCKED"),
    ("attempt-trace,mapping-lifecycle,copy-actual,census,"
     "mapping-inventory", "ordinary-linux", "NOT RUN"),
))


def load_cells():
    with open(CELLS, encoding="utf-8") as handle:
        return json.load(handle)


def load_catalog():
    with open(CATALOG, encoding="utf-8") as handle:
        return json.load(handle)


def active_rows():
    """Active execution rows: every row not named by a supersedes."""
    rows = load_catalog()["execution_rows"]["rows"]
    retired = {row["supersedes"] for row in rows
               if row.get("supersedes") is not None}
    live = [row for row in rows if row["id"] not in retired]
    keys = [row["key"] for row in live]
    assert len(keys) == len(set(keys)), \
        "exactly one active revision per frozen key"
    return live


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


def test_cells_match_historical_scope():
    cells = load_cells()
    assert cells["status"] == "frozen-measured", cells
    assert cells["product"] == "0.3.0", cells
    assert cells["measured_tree"]["commit"] == "256ffa03", cells
    triples = frozenset((cell["capability"], cell["platform_cell"],
                         cell["status"]) for cell in cells["cells"])
    assert triples == HISTORICAL_CELLS, triples ^ HISTORICAL_CELLS


def test_active_rows_cover_claimed_capabilities():
    claimed = set()
    for cell in load_cells()["cells"]:
        if cell["status"] not in ("PASS", "BLOCKED"):
            continue
        for cap in cell["capability"].split(","):
            if cap != "all":
                claimed.add(cap)
    covered = {row["capability"] for row in active_rows()}
    assert claimed <= covered, \
        "every claimed capability has an active row: %s" % (claimed - covered,)


def test_active_rows_use_known_capabilities():
    catalog = load_catalog()
    known = {cap["id"] for cap in catalog["capabilities"]
             if cap.get("status") in ("implemented", "planned", "reserved")}
    known.add("policy")
    for row in active_rows():
        assert row["capability"] in known, row


def test_active_rows_cover_shipped_capabilities():
    catalog = load_catalog()
    shipped = {cap["id"] for cap in catalog["capabilities"]
               if cap.get("status") == "implemented"}
    covered = {row["capability"] for row in active_rows()}
    assert shipped <= covered, \
        "every shipped capability has an active row: %s" % (shipped - covered,)
