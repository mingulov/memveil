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
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CELLS = ROOT / "profiles" / "exposure" / "exposure-cells.json"
CATALOG = ROOT / "profiles" / "exposure" / "catalog.json"
STATUSES = ("PASS", "BLOCKED", "NOT RUN")

# The frozen 0.3.0 product version. History checks pin this
# literal and never follow the live Cargo version: the freeze
# describes 0.3.0 no matter what the checkout builds next.
HISTORICAL_PRODUCT = "0.3.0"

# The capability set 0.3.0 shipped (catalog `implemented` at
# the freeze). History checks pin this literal and never read
# the live catalog: a newly shipped capability needs an
# active catalog row, not a historical cell.
HISTORICAL_SHIPPED = frozenset((
    "attempt-trace",
    "mapping-lifecycle",
    "copy-actual",
    "census",
    "mapping-inventory",
))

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


def test_cells_shape():
    cells = load_cells()
    assert cells["status"] == "frozen-measured"
    assert cells["product"] == HISTORICAL_PRODUCT, \
        "cells freeze names the frozen product version"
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


def test_cells_cover_historical_shipped():
    cells = load_cells()
    claimed = set()
    for cell in cells["cells"]:
        if cell["status"] not in ("PASS", "BLOCKED"):
            continue
        for cap in cell["capability"].split(","):
            claimed.add(cap)
    assert HISTORICAL_SHIPPED <= claimed, \
        "every 0.3.0-shipped capability has a PASS or BLOCKED " \
        "cell: %s" % (HISTORICAL_SHIPPED - claimed,)


def test_cells_name_measured_product():
    cells = load_cells()
    tree = cells["measured_tree"]
    assert tree["engine"] == "memveil-%s" % HISTORICAL_PRODUCT
    assert re.fullmatch(r"[0-9a-f]{64}", tree["tarball_sha256"]), tree


def test_cells_match_historical_scope():
    cells = load_cells()
    assert cells["status"] == "frozen-measured", cells
    assert cells["product"] == HISTORICAL_PRODUCT, cells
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


def _fake_root_with_tree(tmp_path, cargo_version, catalog_mutator=None):
    """Scratch product root overlaying the frozen history files."""
    fake = tmp_path / "root"
    expo = fake / "profiles" / "exposure"
    expo.mkdir(parents=True)
    (fake / "Cargo.toml").write_text(
        'version = "%s"\n' % cargo_version, encoding="utf-8")
    shutil.copy(CELLS, expo / "exposure-cells.json")
    doc = json.loads(CATALOG.read_text(encoding="utf-8"))
    if catalog_mutator is not None:
        catalog_mutator(doc)
    (expo / "catalog.json").write_text(
        json.dumps(doc), encoding="utf-8")
    return fake


def _point_module_at_fake(monkeypatch, fake):
    module = sys.modules[__name__]
    monkeypatch.setattr(module, "ROOT", fake)
    monkeypatch.setattr(
        module, "CELLS", fake / "profiles" / "exposure"
        / "exposure-cells.json")
    monkeypatch.setattr(
        module, "CATALOG", fake / "profiles" / "exposure"
        / "catalog.json")


def test_history_checks_ignore_live_cargo_version(tmp_path, monkeypatch):
    """The frozen 0.3.0 history pins its version, not Cargo's."""
    fake = _fake_root_with_tree(tmp_path, "9.9.9")
    _point_module_at_fake(monkeypatch, fake)
    test_cells_shape()
    test_cells_name_measured_product()
    test_cells_match_historical_scope()


def test_cover_check_uses_pinned_history(tmp_path, monkeypatch):
    """A newly shipped capability needs an active row, not history."""
    def ship_unclaimed(doc):
        for cap in doc["capabilities"]:
            if cap["id"] == "conversion-observe":
                cap["status"] = "implemented"
    fake = _fake_root_with_tree(tmp_path, "0.3.0", ship_unclaimed)
    _point_module_at_fake(monkeypatch, fake)
    test_cells_cover_historical_shipped()
