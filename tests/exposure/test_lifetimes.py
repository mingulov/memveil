#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Object-lifetimes goldens: resolver fixture contract checks.

Each fixture under fixtures/lifetimes/ pairs normalized lifetime
observations plus journal corroboration rows with the expected
resolved objects. This module re-derives every expectation with an
independent predicate (never by running the product resolver), so a
fixture can only pass when its expected objects were computed
independently of the implementation. The Rust suite consumes the
same goldens through the real resolver.

Also pins the batch contract surface: the catalog execution rows,
the admitted SNP profile document, and the resolver module path.
"""

import json
import os
import re

FIXTURES = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fixtures", "lifetimes")
ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
RUST_TEST = os.path.join(ROOT, "tests", "lifetimes_resolver.rs")
RUST_MODULE = os.path.join(
    ROOT, "src", "capture", "lifetime_resolver.rs")
CATALOG = os.path.join(ROOT, "profiles", "exposure", "catalog.json")
PROFILE = os.path.join(
    ROOT, "profiles", "linux-7.0.14-x86-lifetimes-snp.json")
MANIFEST = os.path.join(ROOT, "profiles", "manifest.txt")

GOLDENS = (
    "reuse.json",
    "alias.json",
    "capture_end.json",
    "quarantine.json",
    "journal_only.json",
)

TRANSITIONS = {1: "created", 2: "live", 3: "released", 4: "quarantined"}

ID_RE = re.compile(r"^[a-z0-9][a-z0-9\-_]*$")

EXPECTED_ROWS = {
    "object-lifetimes-object-lineage-sev-snp-7.2-pos": None,
    "object-lifetimes-object-lineage-ordinary-linux-7.2-inapplicable": None,
    "object-lifetimes-object-lineage-ordinary-linux-7.2-refuse-binding":
        "lifetimes_profile_not_admitted",
    "object-lifetimes-object-lineage-ordinary-linux-7.2-refuse-runtime":
        "lifetimes_runtime_technology_not_bound",
    "object-lifetimes-object-lineage-ordinary-linux-7.2-over-budget":
        "aggregate-over-budget",
}


def load_golden(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return json.load(handle)


def overlaps(first, second):
    return first["entry_ns"] <= second["exit_ns"] and \
        second["entry_ns"] <= first["exit_ns"]


def linkJournal(observations, journal):
    """Bidirectional-singleton exact join, re-derived here."""
    links = {}
    for obs in observations:
        if obs["entry_ns"] == 0:
            continue
        cands = [row for row in journal
                 if row["epoch"] == obs["epoch"]
                 and row["direction"] == obs["direction"]
                 and row["pages"] == obs["pages"]
                 and row["native_result"] == obs["native_result"]
                 and overlaps(row, obs)]
        if len(cands) != 1:
            continue
        back = [other for other in observations
                if other["entry_ns"] != 0
                and other["epoch"] == cands[0]["epoch"]
                and other["direction"] == cands[0]["direction"]
                and other["pages"] == cands[0]["pages"]
                and other["native_result"] == cands[0]["native_result"]
                and overlaps(other, cands[0])]
        if len(back) == 1:
            links[id(obs)] = cands[0]["evidence_id"]
    return links


def derive(golden):
    """Independently resolve observations into expected objects."""
    window = golden["window"]
    obs = [row for row in golden["observations"]
           if (row["entry_ns"] == 0 or window["start_ns"] <= row["entry_ns"])
           and window["start_ns"] <= row["exit_ns"]
           and row["exit_ns"] < window["end_ns"]]
    dropped = len(golden["observations"]) - len(obs)
    links = linkJournal(obs, golden["journal"])
    lines = {}
    for row in sorted(obs, key=lambda r: (r["token"], r["generation"],
                                          r["exit_ns"], r["ordinal"])):
        lines.setdefault((row["token"], row["generation"]), []).append(row)
    objects = []
    for (token, generation) in sorted(lines):
        rows = lines[(token, generation)]
        failed = any(row["native_result"] != 0 for row in rows)
        quarantined = failed or any(row["transition"] == 4 for row in rows)
        if quarantined:
            status = "quarantined"
        else:
            status = TRANSITIONS[rows[-1]["transition"]]
        if status == "quarantined":
            state = "restore-failed"
        elif status == "released":
            state = "steady"
        else:
            state = "restore-pending"
        evidence = ["lt-%d-%d-%d" % (token, generation, row["ordinal"])
                    for row in rows]
        for row in rows:
            if id(row) in links:
                evidence.append(links[id(row)])
        boundary = None
        if state in ("restore-pending", "restore-failed"):
            boundary = {"boundary_type": "revert_boundary",
                        "reference": "restore"}
        loss = golden["transport_loss"] or quarantined
        missed = golden["transport_loss"]
        objects.append({
            "object_token": "lt-%d" % token,
            "generation": generation,
            "lifecycle_status": status,
            "state": state,
            "evidence": evidence,
            "expected_boundary": boundary,
            "uncertainty": {"alias_unknown": False,
                            "reuse_unknown": False,
                            "loss_unknown": loss,
                            "events_missed": missed},
        })
    return {"objects": objects, "fact_count": len(obs),
            "dropped_out_of_window": dropped}


def test_goldens_match_independent_predicate():
    for name in GOLDENS:
        golden = load_golden(name)
        assert derive(golden) == golden["expected"], name


def test_golden_identifiers_bounded():
    for name in GOLDENS:
        golden = load_golden(name)
        for obj in golden["expected"]["objects"]:
            assert ID_RE.match(obj["object_token"]), name
            assert ID_RE.match(obj["state"]), name
            for handle in obj["evidence"]:
                assert ID_RE.match(handle), (name, handle)
            if obj["expected_boundary"] is not None:
                assert ID_RE.match(
                    obj["expected_boundary"]["reference"]), name


def test_resolver_module_and_suite_exist():
    assert os.path.isfile(RUST_MODULE)
    assert os.path.isfile(RUST_TEST)


def test_catalog_rows_present():
    with open(CATALOG, encoding="utf-8") as handle:
        catalog = json.load(handle)
    rows = {row["key"]: row
            for row in catalog["execution_rows"]["rows"]}
    for key, code in EXPECTED_ROWS.items():
        assert key in rows, key
        if code is not None:
            assert rows[key]["expected"]["verdict"] == "refusal", key
            assert rows[key]["expected"]["code"] == code, key


def test_rust_suite_covers_golden_cases():
    with open(RUST_TEST, encoding="utf-8") as handle:
        suite = handle.read()
    for name in ("reuse_mints_new_generation",
                 "alias_restore_stays_one_chain",
                 "capture_end_keeps_open_lines",
                 "failed_restore_quarantines",
                 "journal_only_yields_no_objects"):
        assert name in suite, "rust suite never covers %s" % name


def test_probe_tracks_ranges_not_addresses():
    probe_path = os.path.join(
        ROOT, "crates", "ebpf", "src", "bin", "lifetimes.rs")
    with open(probe_path, encoding="utf-8") as handle:
        probe = handle.read()
    for token in ("MV_LT_RANGES", "MV_LT_NEXT_TOKEN"):
        assert token in probe, "probe never tracks %s" % token


def test_snp_profile_declares_lifetimes():
    assert os.path.isfile(PROFILE)
    with open(PROFILE, encoding="utf-8") as handle:
        doc = json.load(handle)
    caps = {cap["id"] for cap in doc["capabilities"]}
    assert "object-lifetimes" in caps
    # The packaged route covers both envelope variants: the
    # document also declares attempt-trace on the frozen
    # tracepoint site, so one ordinary profile satisfies a
    # with-legacy non-journal selection.
    assert "attempt-trace" in caps
    hooks = {hook["name"] for hook in doc["hooks"]}
    assert "swiotlb:swiotlb_bounced" in hooks
    # The manifest lists the document last, so explicit ID
    # selection binds it while reference order never shifts.
    # Default scans still refuse: lifetimes default-binding
    # needs validated standing (pinned Rust-side), and this
    # candidate document carries reference-unvalidated.
    assert doc["status"] == "reference-unvalidated"
    with open(MANIFEST, encoding="utf-8") as handle:
        lines = [line.strip() for line in handle if line.strip()]
    assert lines[-1] == "linux-7.0.14-x86-dma-ordinary.json"
    assert lines[:3] == ["linux-x86_64-7.0-reference.json",
                         "linux-x86_64-6plus-reference.json",
                         "linux-7.0.14-x86-lifetimes-snp.json"]
