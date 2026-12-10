#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Direct-map census goldens: owned-delta fixture contract checks.

B3 Step-1 failing tests: the traversal producer does not exist
yet, so the golden fixtures and the Rust module these checks
require are absent. GREEN adds the synthetic owned-delta
goldens plus an independent reconcile predicate (never by
running the product reconciler), mirroring the census
golden discipline.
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

GOLDEN = "direct_map_owned_delta.json"


def test_owned_delta_golden_exists():
    path = os.path.join(FIXTURES, GOLDEN)
    assert os.path.isfile(path), \
        "missing B3 owned-delta golden: %s" % GOLDEN


def test_golden_names_frozen_classes():
    path = os.path.join(FIXTURES, GOLDEN)
    with open(path, encoding="utf-8") as handle:
        golden = json.load(handle)
    classes = [row["class_id"] for row in golden["expected"]]
    assert classes == [
        "direct-4k-slots",
        "direct-2m-leaves",
        "direct-1g-leaves",
        "direct-unmapped-slots",
        "direct-enc-marked-slots",
    ], classes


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
