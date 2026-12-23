#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Execution-row catalog checks (frozen row skeleton plus reservations).

The exposure catalog carries a frozen execution section naming
every qualification row by a stable public id, its expected
verdict, and its runner route, plus the reservations later
batches implement (direct-map census ids, strict-policy route
keys, the over-budget control, the aggregate memory rule, and
the per-cell maximal source sets). These checks pin that
section's shape: row id format, revision and supersession
rules, closed vocabularies, route-key spelling, and the
no-batch-code public-text rule for shipped rows.
"""

import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
CATALOG = ROOT / "profiles" / "exposure" / "catalog.json"
LOCK = ROOT / "tests" / "vm" / "kernels.lock.json"

sys.path.insert(0, str(ROOT / "tests" / "vm"))
sys.path.insert(0, str(ROOT / "tests" / "vm" / "stress-consumer"))
import battery_core  # noqa: E402

CASE_SUFFIXES = ("pos", "refuse-atomic", "refuse-binding",
                 "refuse-runtime", "inapplicable", "primary",
                 "fallback", "over-budget", "generic-negative",
                 "scan-neutrality")

# Strict-policy route keys, spelled out verbatim. Keys are stable
# logical names and never executable rows; revisions of these keys
# (key + "-r<N>") are the executable rows.
ROUTE_KEYS = (
    "policy-ordinary-mixed-ordinary-linux-7.2-strict-conforms-primary",
    "policy-ordinary-mixed-ordinary-linux-7.2-strict-inconclusive-primary",
    "policy-dma-paths-ordinary-linux-7.2-strict-conforms-fallback",
    "policy-dma-paths-ordinary-linux-7.2-strict-inconclusive-fallback",
)

BATCH_CODE_RE = re.compile(r"(?i)\bb[0-9]\b|batch[-_ ]?own|batch[-_ ]?code")
ROW_ID_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]*-r[1-9][0-9]*$")
REVISION_RE = re.compile(r"^(.*)-r([1-9][0-9]*)$")


def load_catalog():
    with open(CATALOG, encoding="utf-8") as handle:
        return json.load(handle)


def execution():
    catalog = load_catalog()
    assert "execution_rows" in catalog, \
        "catalog carries the frozen execution section"
    return catalog["execution_rows"]


def active_revisions(rows):
    """Map each logical key to its single active revision row."""
    by_id = {row["id"]: row for row in rows}
    retired = set()
    for row in rows:
        target = row.get("supersedes")
        if target is not None:
            retired.add(target)
    active = {}
    for row in rows:
        if row["id"] in retired:
            continue
        assert row["key"] not in active, \
            "at most one active revision per key: %s" % row["key"]
        active[row["key"]] = row
    for row in rows:
        assert row["key"] in active or row["id"] in retired, \
            "every frozen key keeps exactly one active revision"
    assert set(by_id) >= retired, "covered by the dangling test"
    return active


def test_execution_section_shape():
    section = execution()
    assert section["schema_version"] == "0.1.0", section
    assert section["rows"], "at least one frozen row"
    for name in ("kernel_anchors", "reservations", "combined_cells"):
        assert isinstance(section[name], dict), name
    assert isinstance(section["case_suffixes"], list), section
    assert tuple(section["case_suffixes"]) == CASE_SUFFIXES, section


def test_row_ids_and_keys():
    section = execution()
    catalog = load_catalog()
    capabilities = {cap["id"] for cap in catalog["capabilities"]}
    capabilities.add("policy")
    sources = {source["source_id"] for source in catalog["sources"]}
    sources |= capabilities
    sources.add("ordinary-mixed")
    sources.add("direct-map-census")
    platforms = {plat["cell"] for plat in catalog["platforms"]}
    kernels = set(section["kernel_anchors"])
    seen_ids = set()
    for row in section["rows"]:
        assert row["id"] not in seen_ids, "duplicate row id: %s" % row["id"]
        seen_ids.add(row["id"])
        assert ROW_ID_RE.match(row["id"]), row
        match = REVISION_RE.match(row["id"])
        assert match, row
        assert match.group(1) == row["key"], row
        assert int(match.group(2)) == row["revision"], row
        assert row["revision"] >= 1, row
        composed = "-".join((row["capability"], row["source"],
                             row["platform"], row["kernel"],
                             row["case"]))
        assert composed == row["key"], row
        assert row["capability"] in capabilities, row
        assert row["source"] in sources, row
        assert row["platform"] in platforms, row
        assert row["kernel"] in kernels, row
        assert any(row["case"] == suffix
                   or row["case"].endswith("-" + suffix)
                   for suffix in CASE_SUFFIXES), row
        assert "batch" not in row, \
            "batch ownership lives in receipts, never in shipped rows"
        expected = row["expected"]
        assert expected["verdict"] in ("positive", "refusal",
                                       "justified-inapplicable",
                                       "negative"), row
        if expected["verdict"] == "refusal":
            assert expected.get("code") \
                or expected.get("code_any_of") \
                or expected.get("reason_class"), row
        assert isinstance(row["runner"], list) and row["runner"], row


def test_supersession_rules():
    section = execution()
    by_id = {row["id"]: row for row in section["rows"]}
    for row in section["rows"]:
        target = row.get("supersedes")
        if target is None:
            continue
        assert target in by_id, "dangling supersedes: %s" % target
        other = by_id[target]
        assert other["key"] == row["key"], \
            "successors supersede their own key only: %s" % row["id"]
        assert other["revision"] < row["revision"], \
            "successors supersede older revisions only: %s" % row["id"]
    active_revisions(section["rows"])


def check_revision_roots(rows):
    """Every frozen key starts at exactly one -r1 revision."""
    by_key = {}
    for row in rows:
        by_key.setdefault(row["key"], []).append(row["revision"])
    for key in sorted(by_key):
        revisions = sorted(by_key[key])
        assert revisions[0] == 1, \
            "key without an -r1 root: %s starts at -r%d" % (
                key, revisions[0])
        assert revisions.count(1) == 1, \
            "key without a single -r1 root: %s" % key


def test_revision_roots_start_at_r1():
    section = execution()
    check_revision_roots(section["rows"])


def test_revision_roots_reject_r2_origin():
    # Controlled rows, never a live-catalog victim: a
    # legitimate -r2 successor for any catalog key must not
    # fail this invalid-root case.
    rows = [{"key": "controlled-key", "revision": 2,
             "id": "controlled-key-r2"}]
    try:
        check_revision_roots(rows)
    except AssertionError as exc:
        assert "controlled-key" in str(exc), exc
        return
    raise AssertionError("an -r2 first revision passed the root gate")


def test_revision_roots_accept_r1_root():
    check_revision_roots([{"key": "controlled-key",
                           "revision": 1,
                           "id": "controlled-key-r1"}])


def test_runner_routes():
    section = execution()
    lock = json.loads(LOCK.read_text(encoding="utf-8"))
    lock_ids = {row["id"] for row in lock["kernels"]}
    catalog = load_catalog()
    platforms = {plat["cell"] for plat in catalog["platforms"]}
    for row in section["rows"]:
        for route in row["runner"]:
            if route.startswith("battery:"):
                case = route.split(":", 1)[1]
                assert case in battery_core.CASES, row
            elif route.startswith("kernel-matrix:"):
                matrix_id = route.split(":", 1)[1]
                assert matrix_id in lock_ids, row
            elif route.startswith("cvm:"):
                assert route.split(":", 1)[1] in platforms, row
            else:
                assert route in ("p10-host", "offline"), row


def test_route_keys_verbatim():
    section = execution()
    by_key = {}
    for row in section["rows"]:
        by_key.setdefault(row["key"], []).append(row)
    for key in ROUTE_KEYS:
        assert key in by_key, "route key frozen verbatim: %s" % key
        revisions = sorted(row["revision"] for row in by_key[key])
        assert revisions[0] == 1, key
        assert revisions == sorted(set(revisions)), key
        for row in by_key[key]:
            assert row["id"] == "%s-r%d" % (key, row["revision"]), row
    executable = {row["id"] for row in section["rows"]}
    for key in ROUTE_KEYS:
        assert key not in executable, \
            "route keys are never executable rows: %s" % key


def test_direct_map_reservation():
    section = execution()
    reserved = section["reservations"]["census_direct_map"]
    assert reserved["source_id"] == "direct-map-census", reserved
    assert reserved["phase"] == "observed", reserved
    catalog = load_catalog()
    phases = catalog["vocabularies"]["frozen"]["phase"]
    assert reserved["phase"] in phases, reserved


def test_aggregate_memory_rule():
    section = execution()
    rule = section["reservations"]["aggregate_memory"]
    assert rule["ceiling_bytes"] == 1073741824, rule
    assert "possible" in rule["formula"].lower(), rule
    assert rule["current"]["ordinary_maps_rings"] == 76439872, rule
    assert rule["current"]["journal_maps_rings_nonpercpu"] == 8815120, rule
    assert rule["current"]["journal_percpu_bytes_per_cpu"] == 8, rule


def test_journal_charge_counts_array_keys():
    # The frozen formula charges keys and values: the fixed
    # eight-map journal object declares 8,815,120 non-per-CPU
    # bytes plus 8 per possible CPU (control 52 + counts 180
    # + sequence key 4 + tasks 196,608 + ops 229,376 +
    # symbols 280 + ring 8,388,608 + offs 12). The loader's
    # eight-map geometry check verifies the fixed object
    # only, so the guard requires a full-map preflight for
    # alternate objects; the rule text says so.
    section = execution()
    rule = section["reservations"]["aggregate_memory"]
    current = rule["current"]
    assert current["journal_maps_rings_nonpercpu"] == 8815120, rule
    assert current["journal_percpu_bytes_per_cpu"] == 8, rule
    assert "preflight" in rule["rule"].lower(), rule
    assert "alternate" in rule["rule"].lower(), rule


def test_directmap_charge_counts_array_keys():
    # The frozen formula charges keys and values: the fixed
    # two-map traversal object declares 216 non-per-CPU bytes
    # (config 132 + counts 84) plus 0 per possible CPU.
    section = execution()
    rule = section["reservations"]["aggregate_memory"]
    current = rule["current"]
    assert current["directmap_maps_nonpercpu"] == 216, rule
    assert current["directmap_percpu_bytes_per_cpu"] == 0, rule


def test_buffers_charge_counts_array_keys():
    # The frozen formula charges keys and values: the fixed
    # ten-map buffers object declares 9,339,284 non-per-CPU
    # bytes (control 52 + counts 240 + sequence key 4 +
    # tasks 196,608 + ops 294,912 + bufs 196,608 + edges
    # 163,840 + pending 98,304 + ring 8,388,608 + offs 108)
    # plus 8 per possible CPU.
    section = execution()
    rule = section["reservations"]["aggregate_memory"]
    current = rule["current"]
    assert current["buffers_maps_nonpercpu"] == 9339284, rule
    assert current["buffers_percpu_bytes_per_cpu"] == 8, rule


def test_journal_runtime_refusal_row():
    # The ordinary journal surface has two refusal routes:
    # the provisional profile refuses binding, and an
    # explicit otherwise-matching production selection
    # without runtime evidence refuses at the runtime leg
    # with its own code. Both active revisions carry
    # evidence; the binding row's stale no-shipped-profile
    # rationale stands superseded.
    section = execution()
    active = active_revisions(section["rows"])
    bind_key = ("conversion-journal-conversion-requests-"
                "ordinary-linux-7.2-refuse-binding")
    assert bind_key in active, active
    bound = active[bind_key]
    assert bound["revision"] == 2, bound
    assert bound["id"] == bind_key + "-r2", bound
    assert bound["supersedes"] == bind_key + "-r1", bound
    assert bound["expected"]["verdict"] == "refusal", bound
    assert bound["expected"]["code"] == \
        "journal_profile_not_admitted", bound
    assert "no shipped admitted profile" not in \
        bound.get("note", "").lower(), bound
    assert bound.get("evidence"), bound
    retired = [entry for entry in section["rows"]
               if entry["id"] == bound["supersedes"]]
    assert len(retired) == 1, retired
    assert retired[0]["revision"] == 1, retired[0]
    runtime_key = ("conversion-journal-conversion-requests-"
                   "ordinary-linux-7.2-refuse-runtime")
    assert runtime_key in active, active
    runtime = active[runtime_key]
    assert runtime["revision"] == 1, runtime
    assert runtime["id"] == runtime_key + "-r1", runtime
    assert runtime["supersedes"] is None, runtime
    assert runtime["expected"]["verdict"] == "refusal", runtime
    assert runtime["expected"]["code"] == \
        "journal_runtime_technology_not_bound", runtime
    assert runtime.get("evidence"), runtime


def test_directmap_positive_row():
    # The direct-map source carries one ordinary positive
    # row (candidate until the P10 run measures it): the
    # reserved wire ids, the p10-host runner, and an
    # owned-cycle workload against foreign truth.
    section = execution()
    active = active_revisions(section["rows"])
    key = "census-direct-map-census-ordinary-linux-7.2-pos"
    assert key in active, active
    row = active[key]
    assert row["revision"] == 1, row
    assert row["id"] == key + "-r1", row
    assert row["supersedes"] is None, row
    assert row["capability"] == "census", row
    assert row["source"] == "direct-map-census", row
    assert row["platform"] == "ordinary-linux", row
    assert row["expected"]["verdict"] == "positive", row
    assert row["runner"] == ["p10-host"], row
    assert row.get("evidence"), row


def test_directmap_snp_candidate_row():
    # The direct-map source carries its own standalone SNP
    # positive candidate row (the SNP combined-cell listing
    # names no executable row): the cvm runner route, an
    # owned-cycle workload against foreign truth, and its
    # current BLOCKED result. Fails while the row is missing.
    section = execution()
    active = active_revisions(section["rows"])
    key = "census-direct-map-census-sev-snp-7.2-pos"
    assert key in active, "standalone SNP direct-map row missing"
    row = active[key]
    assert row["revision"] == 1, row
    assert row["id"] == key + "-r1", row
    assert row["supersedes"] is None, row
    assert row["capability"] == "census", row
    assert row["source"] == "direct-map-census", row
    assert row["platform"] == "sev-snp", row
    assert row["kernel"] == "7.2", row
    assert row["expected"]["verdict"] == "positive", row
    assert row["runner"] == ["cvm:sev-snp"], row
    evidence = row.get("evidence", {})
    assert evidence.get("workload"), row
    assert evidence.get("oracle"), row
    assert "BLOCKED" in row.get("note", ""), row


def test_combined_cells_maximal():
    section = execution()
    catalog = load_catalog()
    cells = section["combined_cells"]
    assert set(cells) == {plat["cell"] for plat in catalog["platforms"]}, cells
    universe = set()
    for members in cells.values():
        assert members, "every cell names its maximal applicable set"
        universe |= set(members)
    for cell, members in cells.items():
        assert set(members) < universe, \
            "no single cell admits literally every source: %s" % cell
    ordinary = set(cells["ordinary-linux"])
    assert "tdx-conversions" not in ordinary, cells
    assert "tdx-ve-metadata" not in ordinary, cells
    assert "vmbus-channels" not in ordinary, cells
    assert "conversion-requests" not in ordinary, cells
    assert "object-lineage" not in ordinary, cells
    snp = set(cells["sev-snp"])
    assert "ghcb-exceptions" in snp, cells
    assert "tdx-conversions" not in snp, cells
    assert "vmbus-channels" not in snp, cells


def test_no_batch_codes_in_shipped_rows():
    section = execution()
    text = json.dumps(section, sort_keys=True)
    match = BATCH_CODE_RE.search(text)
    assert match is None, "batch code in shipped rows: %s" % match.group(0)


def test_context_refusal_row_names_its_paired_control():
    section = execution()
    key = ("exposure-context-egress-controls-"
           "ordinary-linux-5.15-refuse-binding")
    # Existing rows are immutable: the paired-control
    # correction appends a revision, so the test resolves
    # the active revision and checks the companion there
    # while the retired revision keeps its original note.
    active = active_revisions(section["rows"])
    assert key in active, active
    row = active[key]
    assert row["revision"] == 2, row
    assert row["id"] == key + "-r2", row
    assert row["supersedes"] == key + "-r1", row
    retired = [entry for entry in section["rows"]
               if entry["id"] == row["supersedes"]]
    assert len(retired) == 1, retired
    assert "paired eligible-kernel control" not in retired[0].get(
        "note", ""), retired[0]
    # The refusal routes only to an ineligible kernel, so
    # the row names the eligible-kernel control it pairs
    # with plus the input identities both runs share;
    # otherwise the "beside a positive control" clause is
    # unroutable.
    note = row.get("note", "")
    assert "exposure-context-egress-controls-ordinary-linux-6.0-pos" \
        in note, row
    for token in ("binary", "module", "profile", "manifest"):
        assert token in note, (token, row)
    # The named companion must resolve to an executable
    # positive row through the active-row map: prose alone
    # would still pass if the companion disappeared.
    match = re.search(
        r"exposure-context-egress-controls-ordinary-linux-6\.0-pos",
        note)
    assert match is not None, row
    companion = active.get(match.group(0))
    assert companion is not None, (match.group(0), sorted(active))
    assert companion["expected"].get("verdict") == "positive", companion
    assert companion.get("kernel") == "6.0", companion
    assert companion.get("case") == "pos", companion
    assert companion.get("runner") == ["kernel-matrix:6.0"], companion


def test_lifetimes_refuse_atomic_superseded():
    # The shipped object-lifetimes adapter retires the
    # no-record-channel premise: the refuse-atomic key resolves
    # to a revision-2 justified-inapplicable row superseding
    # the revision-1 refusal, while the retired revision keeps
    # its original code untouched (immutable-row rule).
    section = execution()
    key = ("object-lifetimes-object-lifetimes-"
           "ordinary-linux-7.2-refuse-atomic")
    active = active_revisions(section["rows"])
    assert key in active, active
    row = active[key]
    assert row["revision"] == 2, row
    assert row["id"] == key + "-r2", row
    assert row["supersedes"] == key + "-r1", row
    assert row["expected"]["verdict"] == "justified-inapplicable", row
    assert "code" not in row["expected"], row
    retired = [entry for entry in section["rows"]
               if entry["id"] == row["supersedes"]]
    assert len(retired) == 1, retired
    assert retired[0]["revision"] == 1, retired[0]
    assert retired[0]["expected"]["verdict"] == "refusal", retired[0]
    assert retired[0]["expected"]["code"] == "no-record-channel", retired[0]


def test_dma_refuse_atomic_superseded():
    # The shipped dma-paths adapter retires the
    # no-record-channel premise: the refuse-atomic key resolves
    # to a revision-2 justified-inapplicable row superseding
    # the revision-1 refusal, while the retired revision keeps
    # its original code untouched (immutable-row rule).
    section = execution()
    key = ("dma-paths-dma-paths-"
           "ordinary-linux-7.2-refuse-atomic")
    active = active_revisions(section["rows"])
    assert key in active, active
    row = active[key]
    assert row["revision"] == 2, row
    assert row["id"] == key + "-r2", row
    assert row["supersedes"] == key + "-r1", row
    assert row["expected"]["verdict"] == "justified-inapplicable", row
    assert "code" not in row["expected"], row
    retired = [entry for entry in section["rows"]
               if entry["id"] == row["supersedes"]]
    assert len(retired) == 1, retired
    assert retired[0]["revision"] == 1, retired[0]
    assert retired[0]["expected"]["verdict"] == "refusal", retired[0]
    assert retired[0]["expected"]["code"] == "no-record-channel", retired[0]


def test_active_rows_use_known_capabilities():
    catalog = load_catalog()
    known = {cap["id"] for cap in catalog["capabilities"]
             if cap.get("status") in ("implemented", "planned", "reserved")}
    known.add("policy")
    for row in active_revisions(execution()["rows"]).values():
        assert row["capability"] in known, row


def test_active_rows_cover_shipped_capabilities():
    catalog = load_catalog()
    shipped = {cap["id"] for cap in catalog["capabilities"]
               if cap.get("status") == "implemented"}
    covered = {row["capability"]
               for row in active_revisions(execution()["rows"]).values()}
    assert shipped <= covered, \
        "every shipped capability has an active row: %s" % (shipped - covered,)
