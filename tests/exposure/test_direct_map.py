#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Direct-map census goldens: owned-delta fixture contract checks.

Each fixture under fixtures/census/direct_map_*.json pairs two
synthetic traversal outcomes with the expected reconcile rows.
This module re-derives every expectation with an independent
predicate (never by running the product reconciler), so a
fixture can only pass when its expected rows were computed
independently of the implementation.
"""

import json
import os

FIXTURES = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "fixtures", "census")
ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
RUST_TEST = os.path.join(ROOT, "tests", "direct_map_census.rs")
RUST_MODULE = os.path.join(
    ROOT, "src", "capture", "direct_map.rs")

GOLDENS = (
    "direct_map_owned_delta.json",
    "direct_map_gapped.json",
)

CLASSES = (
    "direct-4k-slots",
    "direct-2m-leaves",
    "direct-1g-leaves",
    "direct-unmapped-slots",
    "direct-enc-marked-slots",
)

I64_MIN = -(2 ** 63)
I64_MAX = 2 ** 63 - 1


def load_golden(name):
    with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
        return json.load(handle)


def value_of(side, class_id):
    for count in side["counts"]:
        if count["class_id"] == class_id:
            return int(count["value"])
    raise AssertionError("class %s missing" % class_id)


def side_complete(side):
    return bool(side["complete"]) and not side["gaps"]


def gap_reason(side):
    if side["gaps"]:
        return side["gaps"][0]["reason"]
    return "value-unknown"


def oracle_row(side_left, side_right, class_id):
    """Independent reconcile predicate: exact signed deltas for two
    complete sides (overflow-checked), else nulls with the
    specific gap reason (baseline side first)."""
    if side_complete(side_left) and side_complete(side_right):
        wide = value_of(side_right, class_id) - \
            value_of(side_left, class_id)
        if I64_MIN <= wide <= I64_MAX:
            return (wide, None)
        return (None, "delta-overflow")
    if not side_complete(side_left):
        return (None, gap_reason(side_left))
    return (None, gap_reason(side_right))


def test_owned_delta_golden_exists():
    for name in GOLDENS:
        path = os.path.join(FIXTURES, name)
        assert os.path.isfile(path), "missing golden file: %s" % name


def test_golden_names_frozen_classes():
    for name in GOLDENS:
        golden = load_golden(name)
        classes = [row["class_id"] for row in golden["expected"]]
        assert classes == list(CLASSES), (name, classes)


def test_golden_expectations_match_oracle():
    for name in GOLDENS:
        golden = load_golden(name)
        left = golden["left"]
        right = golden["right"]
        for row in golden["expected"]:
            want_delta, want_reason = oracle_row(
                left, right, row["class_id"])
            assert row["compatibility"] == "compatible", (name, row)
            assert row["reason"] == "compatible", (name, row)
            assert row["delta"] == want_delta, (name, row)
            assert row["delta_reason"] == want_reason, (name, row)
            assert row["left_evidence"] == left["evidence_id"], (name, row)
            assert row["right_evidence"] == right["evidence_id"], (name, row)
            assert row["uncertainty"] is None, (name, row)
            assert row["uncertainty_reason"] == "interval-sweep", (name, row)
            assert row["unit"] == "count", (name, row)
            assert row["scope"] == "guest-view", (name, row)
            assert row["quality"] == {
                "detail": "unknown",
                "aggregate": "unknown",
                "identity": "unknown",
                "baseline": "unknown",
                "terminal": "unknown",
            }, (name, row)


def test_rust_module_freezes_wire_ids():
    with open(RUST_MODULE, encoding="utf-8") as handle:
        module = handle.read()
    for token in ("direct-map-census", "observed", "over-budget"):
        assert '"%s"' % token in module, \
            "rust module never mentions %s" % token


def test_rust_suite_covers_golden_case():
    with open(RUST_TEST, encoding="utf-8") as handle:
        suite = handle.read()
    assert "owned_share_then_restore_yields_exact_deltas" in suite, \
        "rust suite never covers the owned-delta case"
    assert "reconcile_never_nets_partial_sides" in suite, \
        "rust suite never covers the gapped case"


def test_probe_counts_enc_marks_in_base_page_slots():
    probe_path = os.path.join(
        ROOT, "crates", "ebpf", "src", "bin", "direct_map.rs")
    with open(probe_path, encoding="utf-8") as handle:
        probe = handle.read()
    # Every encrypted sighting contributes its leaf's base-page
    # slots: no bare single bump of the enc counter remains,
    # and the huge-leaf branches add their per-level slot
    # counts. Fails while a huge leaf counts one mark.
    for token in ("DM_ENC_SLOTS_2M", "DM_ENC_SLOTS_1G"):
        assert token in probe, \
            "probe never adds per-level enc slots: %s" % token
    assert "bump(MV_DM_CNT_ENC" not in probe, \
        "probe still counts a huge leaf as one enc mark"
