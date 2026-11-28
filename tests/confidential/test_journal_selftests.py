#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Journal self-tests: every negative leg must fail, loudly.

Each leg feeds one malformed input to the same validators the
confidential wrappers and the journal gate use, and passes only
when the input is rejected: missing native or manifest cases,
duplicate or foreign tuples, wrong package or profile bindings,
false enabled-mode evidence, failed cleanup, and oracle/ledger
substitution. Positive controls prove the negatives are not
vacuous. No leg provisions, loads, or writes into the checkout;
wrapper legs run the release binary through its refusal paths.
"""

import json
import os
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "cli"))

from owned_qualification import validate  # noqa: E402
from owned_region import (compare_observations, parse_counts,  # noqa: E402
                          parse_ledger)
from memveil_bin import resolve_memveil_bin  # noqa: E402

CONFIDENTIAL = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(CONFIDENTIAL))
CALLER = "owned-selftest"
SHA = "ab" * 32


def _ledger(epoch, pages):
    return ("epoch=%d ordinal=1 direction=shared pages=%d result=0\n"
            "epoch=%d ordinal=2 direction=private pages=%d result=0\n"
            % (epoch, pages, epoch, pages))


def _rows(pages):
    return [{"direction": "shared", "pages": str(pages), "result": 0,
             "caller": CALLER},
            {"direction": "private", "pages": str(pages), "result": 0,
             "caller": CALLER}]


def _identity():
    return {"mode": "sev-snp", "profile": "selftest",
            "kernel_release": "7.0.14",
            "kernel_source_sha256": SHA,
            "kernel_config_sha256": SHA,
            "oracle_source_sha256": SHA, "btf_sha256": SHA,
            "module_sha256": SHA, "product_sha256": SHA,
            "profile_sha256": SHA}


def _docs():
    admission = dict(_identity())
    admission.update({"schema": "memveil-owned-admission/1",
                      "caller": CALLER,
                      "restore_contract": "whole_range_native_success",
                      "safety_review_sha256": SHA,
                      "transport_sha256": SHA})
    native = dict(_identity())
    native.update({"schema": "memveil-owned-native/1", "cases": [
        {"epoch": "1", "pages": "4", "retained_seconds": "0",
         "ledger": _ledger(1, 4), "cleanup": "unloaded"},
        {"epoch": "2", "pages": "4", "retained_seconds": "2",
         "ledger": _ledger(2, 4), "cleanup": "unloaded"}]})
    observed = dict(_identity())
    observed.update({"schema": "memveil-owned-observations/1",
                     "cases": [_rows(4), _rows(4)],
                     "capture_sha256": SHA,
                     "quality": {"lost": "0", "censored": "0",
                                 "ambiguous": "0", "foreign": "0",
                                 "closure": "settled",
                                 "callers": "admitted"}})
    return admission, native, observed


def _binary():
    try:
        binary = resolve_memveil_bin()
    except SystemExit:
        raise AssertionError("binary selector refused MEMVEIL_BIN")
    assert os.path.isfile(binary) and os.access(binary, os.X_OK), \
        "binary under test is missing (run cargo build --release first)"
    return binary


def _manifest(tmp_path, frozen, mutate=None):
    src = os.path.join(REPO, "tests", "fixtures", "journal", frozen)
    dst = str(tmp_path / frozen)
    shutil.copy(src, dst)
    if mutate is not None:
        with open(dst, encoding="utf-8") as stream:
            doc = json.load(stream)
        mutate(doc)
        with open(dst, "w", encoding="utf-8") as stream:
            json.dump(doc, stream, sort_keys=True)
            stream.write("\n")
    return dst


def _run_wrapper(monkeypatch, wrapper, arming, manifest_var, manifest):
    monkeypatch.setenv(arming, "1")
    monkeypatch.setenv(manifest_var, manifest)
    monkeypatch.delenv("MV_CANDIDATE_MANIFEST", raising=False)
    monkeypatch.delenv("MV_BUNDLE_TARBALL", raising=False)
    return subprocess.run(
        [sys.executable, os.path.join(CONFIDENTIAL, wrapper)],
        capture_output=True, text=True, timeout=300)


def test_selftest_missing_native_cases_rejected():
    admission, native, observed = _docs()
    native["cases"] = native["cases"][:1]
    with pytest.raises(ValueError):
        validate(admission, native, observed)
    admission, native, observed = _docs()
    observed["cases"] = observed["cases"][:1]
    with pytest.raises(ValueError):
        validate(admission, native, observed)


def test_selftest_manifest_missing_cases_rejected(tmp_path, monkeypatch):
    _binary()
    manifest = _manifest(
        tmp_path, "range-manifest.json",
        lambda doc: doc.update(required_cases=["owned-success"]))
    proc = _run_wrapper(monkeypatch, "test_range_checks.py",
                        "MEMVEIL_CONFIDENTIAL_RANGES",
                        "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST", manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL confidential-ranges" in proc.stdout


def test_selftest_duplicate_tuples_rejected():
    with pytest.raises(ValueError):
        parse_ledger("epoch=1 ordinal=1 direction=shared pages=4 "
                     "result=0\nepoch=1 ordinal=1 direction=shared "
                     "pages=4 result=0\n", 1, 4)
    native = parse_ledger(_ledger(1, 4), 1, 4)
    rows = _rows(4)
    with pytest.raises(ValueError):
        compare_observations(native, rows + [rows[0]], CALLER)


def test_selftest_foreign_tuples_rejected():
    native = parse_ledger(_ledger(1, 4), 1, 4)
    rows = _rows(4)
    rows[0]["caller"] = "foreign-caller"
    with pytest.raises(ValueError):
        compare_observations(native, rows, CALLER)
    rows = _rows(4)
    rows[1]["result"] = -5
    with pytest.raises(ValueError):
        compare_observations(native, rows, CALLER)


def test_selftest_wrong_package_rejected(tmp_path, monkeypatch):
    _binary()
    manifest = _manifest(
        tmp_path, "range-manifest.json",
        lambda doc: doc.update(synthetic=False))
    proc = _run_wrapper(monkeypatch, "test_range_checks.py",
                        "MEMVEIL_CONFIDENTIAL_RANGES",
                        "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST", manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL confidential-ranges" in proc.stdout


def test_selftest_wrong_profile_rejected(tmp_path, monkeypatch):
    _binary()
    manifest = _manifest(
        tmp_path, "guest-manifest.json",
        lambda doc: doc.update(profile_id="no-such-profile"))
    proc = _run_wrapper(monkeypatch, "test_real_guest.py",
                        "MEMVEIL_CONFIDENTIAL_REAL",
                        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL confidential-real" in proc.stdout


def test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch):
    admission, native, observed = _docs()
    admission["product_sha256"] = "cd" * 32
    with pytest.raises(ValueError):
        validate(admission, native, observed)
    _binary()
    manifest = _manifest(tmp_path, "guest-manifest.json")
    proc = _run_wrapper(monkeypatch, "test_real_guest.py",
                        "MEMVEIL_CONFIDENTIAL_REAL",
                        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest)
    assert proc.returncode == 0, proc.stdout[-500:]
    for line in proc.stdout.splitlines():
        if "enabled-snp" in line:
            assert "ABSENT" in line, line


def test_selftest_failed_cleanup_rejected():
    admission, native, observed = _docs()
    native["cases"][1]["cleanup"] = "quarantined_reboot_required"
    with pytest.raises(ValueError):
        validate(admission, native, observed)
    admission, native, observed = _docs()
    native["cases"][0]["cleanup"] = "unproved_reboot_required"
    with pytest.raises(ValueError):
        validate(admission, native, observed)


def test_selftest_oracle_ledger_substitution_rejected():
    counts_text = ('{"type": "attached_probes", "data": {"probes": 4}}\n'
                   '{"type": "map", "data": {"@shared_entry": 1, '
                   '"@private_entry": 1, "@shared_exit": 1, '
                   '"@private_exit": 1}}\n')
    with pytest.raises(ValueError):
        parse_ledger(counts_text, 1, 4)
    with pytest.raises(ValueError):
        parse_counts(_ledger(1, 4))


def test_selftest_valid_inputs_accepted(tmp_path, monkeypatch):
    admission, native, observed = _docs()
    validate(admission, native, observed)
    _binary()
    cases = (("test_range_checks.py", "MEMVEIL_CONFIDENTIAL_RANGES",
              "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST",
              "range-manifest.json", "confidential-ranges"),
             ("test_real_guest.py", "MEMVEIL_CONFIDENTIAL_REAL",
              "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST",
              "guest-manifest.json", "confidential-real"),
             ("test_late_attach.py", "MEMVEIL_CONFIDENTIAL_LATE_ATTACH",
              "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST",
              "late-manifest.json", "confidential-late-attach"))
    for wrapper, arming, var, frozen, label in cases:
        manifest = _manifest(tmp_path, frozen)
        proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
        assert proc.returncode == 0, proc.stdout[-800:]
        assert "%s: PASS" % label in proc.stdout
