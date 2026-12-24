#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Kernel matrix offline tests: lock, verdicts, oracle bracketing.

No boot, no network, no privileged reads. Every case runs from
controlled fixture bytes.
"""

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import kernel_matrix as km
import kernel_matrix_guest as guest
import kernel_scenarios_guest as scguest


def _lock_entry(verdicts=None, omitted=None, vng="v6.6.160",
                release="6.6.160-0606160-generic", source=None):
    if verdicts is None:
        verdicts = {
            "attempt-trace": {"verdict": "admitted",
                              "reason_class": "live-verified"},
            "mapping-lifecycle": {"verdict": "admitted",
                                  "reason_class": "live-verified"},
            "copy-actual": {"verdict": "admitted",
                            "reason_class": "live-verified"},
        }
    if omitted is None:
        omitted = []
    if source is None:
        source = {
            "kind": "archive",
            "vng_version": vng,
            "archive_date": "2026-10-21 11:32",
            "vmlinuz_sha256": "a" * 64,
            "modules_manifest_sha256": "b" * 64,
        }
    return {
        "id": "6.6",
        "upstream": vng[1:],
        "release": release,
        "expected": verdicts,
        "oracle": {"omitted": omitted},
        "source": source,
    }


def _built_source():
    frags = ["tests/vm/kconfig/base.fragment",
             "tests/vm/kconfig/nobtf.fragment"]
    return {
        "kind": "built",
        "tarball_url": "https://cdn.kernel.org/pub/linux/kernel/"
                       "v6.x/linux-6.12.114.tar.xz",
        "tarball_sha256": "c" * 64,
        "fragments": frags,
        "fragments_sha256": {frag: "d" * 64 for frag in frags},
        "toolchain": {"gcc": "gcc (Ubuntu 15.2.0-16ubuntu1) 15.2.0",
                      "ld": "GNU ld (GNU Binutils for Ubuntu) 2.46",
                      "pahole": "v1.31", "gzip": "gzip 1.14",
                      "vng": "virtme-ng 1.41"},
        "config_sha256": "e" * 64,
        "bzimage_sha256": "f" * 64,
        "modules_manifest_sha256": "1" * 64,
    }


def _built_entry():
    entry = _lock_entry()
    entry["id"] = "6.12.114-btf"
    entry["release"] = "6.12.114-mv-6.12.114-btf"
    entry["upstream"] = "6.12.114"
    entry["source"] = _built_source()
    return entry


def _distro_source():
    return {
        "kind": "distro",
        "packages": [{"url": "https://snapshot.debian.org/debian/"
                             "pool/main/l/linux/linux-image-6.12.57"
                             "-amd64-unsigned_6.12.57-1_amd64.deb",
                      "sha256": "2" * 64}],
        "vmlinuz_member": "./boot/vmlinuz-6.12.57-amd64",
        "vmlinuz_sha256": "3" * 64,
        "modules_manifest_sha256": "4" * 64,
        "config_sha256": "5" * 64,
        "banner": "Linux version 6.12.57-amd64 (debian-kernel@"
                  "lists.debian.org) (gcc-14 14.2.0) #1 SMP "
                  "Debian 6.12.57-1 (2026-01-01)",
    }


def _distro_entry():
    entry = _lock_entry()
    entry["id"] = "debian13"
    entry["release"] = "6.12.57-amd64"
    entry["upstream"] = "6.12.57"
    entry["source"] = _distro_source()
    return entry


def _lock_doc(entries=None):
    if entries is None:
        entries = [_lock_entry()]
    return {
        "schema": "memveil-kernel-matrix/2",
        "recorded_on": "2026-10-22",
        "archive": "https://kernel.ubuntu.com/mainline",
        "archive_queried": "2026-10-22",
        "tools": {"bpftrace": "bpftrace v0.25.0",
                  "bpftool": "bpftool v7.7.0",
                  "bpftrace_nobtf": "bpftrace v0.25.0-18a5ccb"},
        "kernels": entries,
    }


def test_parse_valid_lock(tmp_path):
    doc = _lock_doc()
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(doc))
    got = km.parse_lock(str(path))
    assert len(got["kernels"]) == 1
    assert got["kernels"][0]["id"] == "6.6"


@pytest.mark.parametrize("headers,why", [
    ([], "bad headers"),
    ([{"url": "http://example.org/a.deb", "sha256": "a" * 64}],
     "bad package url"),
    ([{"url": "https://example.org/a.deb"}], "bad package sha256"),
])
def test_archive_headers_are_pinned(tmp_path, headers, why):
    path = tmp_path / "kernels.lock.json"
    entry = _lock_entry()
    entry["source"]["headers"] = [
        {"url": "https://example.org/a.deb", "sha256": "a" * 64}]
    path.write_text(json.dumps(_lock_doc([entry])))
    km.parse_lock(str(path))
    entry["source"]["headers"] = headers
    path.write_text(json.dumps(_lock_doc([entry])))
    with pytest.raises(km.LockError, match=why):
        km.parse_lock(str(path))


@pytest.mark.parametrize("reason", ["", None, 5])
def test_kept_because_needs_a_reason(tmp_path, reason):
    path = tmp_path / "kernels.lock.json"
    entry = _lock_entry()
    entry["source"]["kept_because"] = "last release of a finished series"
    path.write_text(json.dumps(_lock_doc([entry])))
    km.parse_lock(str(path))
    entry["source"]["kept_because"] = reason
    path.write_text(json.dumps(_lock_doc([entry])))
    with pytest.raises(km.LockError, match="bad kept_because"):
        km.parse_lock(str(path))


def test_parse_rejects_bad_schema(tmp_path):
    doc = _lock_doc()
    doc["schema"] = "memveil-kernel-matrix/1"
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_bad_sha(tmp_path):
    entry = _lock_entry()
    entry["source"]["vmlinuz_sha256"] = "xyz"
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([entry])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_bad_verdict(tmp_path):
    verdicts = {
        "attempt-trace": {"verdict": "maybe",
                          "reason_class": "live-verified"},
        "mapping-lifecycle": {"verdict": "admitted",
                              "reason_class": "live-verified"},
        "copy-actual": {"verdict": "admitted",
                        "reason_class": "live-verified"},
    }
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([_lock_entry(verdicts)])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_bad_reason_class(tmp_path):
    verdicts = {
        "attempt-trace": {"verdict": "refused",
                          "reason_class": "no-such-class"},
        "mapping-lifecycle": {"verdict": "admitted",
                              "reason_class": "live-verified"},
        "copy-actual": {"verdict": "admitted",
                        "reason_class": "live-verified"},
    }
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([_lock_entry(verdicts)])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_duplicate_id(tmp_path):
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([_lock_entry(), _lock_entry()])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_bad_omitted_probe(tmp_path):
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([_lock_entry(omitted=["nope"])])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def _verified_reason(cap):
    return "%s: hooks match this kernel (profile unvalidated)" % cap


def _doctor(caps):
    return {"capabilities": [
        {"id": cap, "status": status, "reason_code": code,
         "reason": reason}
        for cap, status, code, reason in caps]}


def test_verdict_admitted_matches_available():
    expected = _lock_entry()["expected"]
    doctor = _doctor([
        ("attempt-trace", "available", "available",
         _verified_reason("attempt-trace")),
        ("mapping-lifecycle", "available", "available",
         _verified_reason("mapping-lifecycle")),
        ("copy-actual", "available", "available",
         _verified_reason("copy-actual")),
    ])
    ok, detail = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert ok, detail


def test_verdict_admitted_rejects_unavailable():
    expected = _lock_entry()["expected"]
    doctor = _doctor([
        ("attempt-trace", "unavailable", "profile",
         "no profile covers this kernel"),
        ("mapping-lifecycle", "available", "available",
         _verified_reason("mapping-lifecycle")),
        ("copy-actual", "available", "available",
         _verified_reason("copy-actual")),
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert not ok


def test_verdict_refused_rejects_available():
    expected = {
        "attempt-trace": {"verdict": "admitted",
                          "reason_class": "live-verified"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "no-cover"},
        "copy-actual": {"verdict": "refused",
                        "reason_class": "no-cover"},
    }
    doctor = _doctor([
        ("attempt-trace", "available", "available",
         _verified_reason("attempt-trace")),
        ("mapping-lifecycle", "available", "available",
         _verified_reason("mapping-lifecycle")),
        ("copy-actual", "available", "available",
         _verified_reason("copy-actual")),
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert not ok


def test_verdict_wrong_reason_class_fails():
    expected = {
        "attempt-trace": {"verdict": "admitted",
                          "reason_class": "live-verified"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "no-cover"},
        "copy-actual": {"verdict": "refused",
                        "reason_class": "no-cover"},
    }
    doctor = _doctor([
        ("attempt-trace", "available", "available",
         _verified_reason("attempt-trace")),
        ("mapping-lifecycle", "unavailable", "layout-missing",
         "live check failed: layout missing"),
        ("copy-actual", "unavailable", "profile",
         "no profile covers this kernel"),
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert not ok


def _refused_expected(cls):
    return {
        cap: {"verdict": "refused", "reason_class": cls}
        for cap in km.CAPS
    }


def test_class_codes_btf_absent():
    expected = _refused_expected("btf-absent")
    doctor = _doctor([
        (cap, "unavailable", "btf-absent-config",
         "BTF absent (kernel built without BTF)")
        for cap in km.CAPS
    ])
    ok, detail = km.compare_doctor(
        expected, doctor, "6.12.114-mv-6.12.114-nobtf")
    assert ok, detail


def test_class_codes_lockdown():
    expected = _refused_expected("lockdown")
    doctor = _doctor([
        (cap, "unavailable", "lockdown-confidentiality",
         "kernel lockdown is confidentiality (cmdline): "
         "tracefs is hidden and bpf_probe_read_kernel is denied")
        for cap in km.CAPS
    ])
    ok, detail = km.compare_doctor(
        expected, doctor, "7.0.14-070014-generic")
    assert ok, detail


def test_class_code_wrong_fails():
    expected = _refused_expected("lockdown")
    doctor = _doctor([
        (cap, "unknown", "tracefs-hidden",
         "tracepoint absent or tracefs hidden by lockdown "
         "(lockdown state unknown)")
        for cap in km.CAPS
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "7.0.14-070014-generic")
    assert not ok


def test_live_verified_needs_load_check_available():
    expected = _lock_entry()["expected"]
    doctor = _doctor([
        ("attempt-trace", "available-load-unchecked",
         "available", _verified_reason("attempt-trace")),
        ("mapping-lifecycle", "available", "available",
         _verified_reason("mapping-lifecycle")),
        ("copy-actual", "available", "available",
         _verified_reason("copy-actual")),
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert not ok


def test_live_verified_partial_reason_fails():
    expected = _lock_entry()["expected"]
    doctor = _doctor([
        ("attempt-trace", "available", "available",
         "partial attempt-trace: no validated profile"),
        ("mapping-lifecycle", "available", "available",
         _verified_reason("mapping-lifecycle")),
        ("copy-actual", "available", "available",
         _verified_reason("copy-actual")),
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert not ok


def test_live_verified_needs_verified_route():
    expected = _lock_entry()["expected"]
    doctor = _doctor([
        ("attempt-trace", "available", "available",
         "live-verified under reference profile x"),
        ("mapping-lifecycle", "available", "available",
         _verified_reason("mapping-lifecycle")),
        ("copy-actual", "available", "available",
         _verified_reason("copy-actual")),
    ])
    ok, _ = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert not ok


def test_live_refused_codes():
    expected = _refused_expected("live-refused")
    doctor = _doctor([
        ("attempt-trace", "unavailable", "layout-missing",
         "live check failed: layout missing for io_tlb_pool"),
        ("mapping-lifecycle", "unavailable", "hook-ambiguous",
         "live check failed: hook matches twice"),
        ("copy-actual", "unavailable", "signature-width",
         "live check failed: signature width differs"),
    ])
    ok, detail = km.compare_doctor(
        expected, doctor, "7.0.14-070014-generic")
    assert ok, detail
    for bad in ("available", "floor", "profile"):
        wrong = _doctor([
            ("attempt-trace", "unavailable", bad,
             "live check failed: layout missing"),
            ("mapping-lifecycle", "unavailable",
             "hook-ambiguous", "live check failed"),
            ("copy-actual", "unavailable", "signature-width",
             "live check failed"),
        ])
        ok, _ = km.compare_doctor(
            expected, wrong, "7.0.14-070014-generic")
        assert not ok


def test_tp_layout_class_matches_every_cap():
    # Mainline 5.15: the attempt tracepoint lacks a field, so every
    # capability refuses with the layout check.
    expected = _refused_expected("tp-layout")
    doctor = _doctor([
        (cap, "unavailable", "profile", "layout: missing field force")
        for cap in km.CAPS
    ])
    ok, detail = km.compare_doctor(
        expected, doctor, "5.15.223-0515223-generic")
    assert ok, detail
    for code, reason in (("layout-missing", "layout: missing field force"),
                         ("profile", "no profile covers this kernel")):
        wrong = _doctor([(cap, "unavailable", code, reason)
                         for cap in km.CAPS])
        ok, _ = km.compare_doctor(
            expected, wrong, "5.15.223-0515223-generic")
        assert not ok
    assert "tp-layout" in km.GLOBAL_REFUSE_CLASSES
    assert km.expected_record_code("tp-layout", "copy-actual", {}) is None
    assert km.expected_record_refusal(
        "5.15.223-0515223-generic", "attempt-trace", "tp-layout") == \
        "layout: "

def test_no_cover_needs_code():
    expected = {
        "attempt-trace": {"verdict": "admitted",
                          "reason_class": "live-verified"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "no-cover"},
        "copy-actual": {"verdict": "refused",
                        "reason_class": "no-cover"},
    }
    doctor = _doctor([
        ("attempt-trace", "available", "available",
         _verified_reason("attempt-trace")),
        ("mapping-lifecycle", "unavailable", "profile",
         "no profile covers this kernel"),
        ("copy-actual", "unavailable", "profile",
         "no profile covers this kernel"),
    ])
    ok, detail = km.compare_doctor(
        expected, doctor, "6.6.160-0606160-generic")
    assert ok, detail
    coded = _doctor([
        ("attempt-trace", "available", "available",
         _verified_reason("attempt-trace")),
        ("mapping-lifecycle", "available", "available",
         "no profile covers this kernel"),
        ("copy-actual", "unavailable", "profile",
         "no profile covers this kernel"),
    ])
    ok, _ = km.compare_doctor(
        expected, coded, "6.6.160-0606160-generic")
    assert not ok


def test_record_code_parse():
    assert km.record_code("memveil record: refused\n") is None
    assert km.record_code(
        "memveil record: kernel lockdown is confidentiality\n"
        "memveil record: code: lockdown-confidentiality\n"
        "memveil record: fix: boot without lockdown\n"
    ) == "lockdown-confidentiality"
    with pytest.raises(ValueError):
        km.record_code(
            "memveil record: code: a\n"
            "memveil record: code: b\n")


def test_refusal_code_mismatch_fails():
    out = "memveil record: kernel lockdown is confidentiality\n" \
        "memveil record: code: tracefs-denied\n"
    ok, _ = km.check_refusal(
        "3", out, "no", "kernel lockdown is confidentiality",
        "lockdown-confidentiality")
    assert not ok


def test_refusal_unexpected_code_line_fails():
    out = "memveil record: no profile covers this kernel\n" \
        "memveil record: code: profile\n"
    ok, _ = km.check_refusal(
        "3", out, "no", "no profile covers this kernel", None)
    assert not ok


def test_record_code_matches_first_refused_cap():
    codes = {"attempt-trace": "available",
             "mapping-lifecycle": "layout-missing",
             "copy-actual": "available"}
    assert km.expected_record_code(
        "live-refused", "mapping-lifecycle", codes) == \
        "layout-missing"
    assert km.expected_record_code(
        "no-cover", "copy-actual", codes) is None
    refused = [("mapping-lifecycle", "live-refused"),
               ("copy-actual", "no-cover")]
    assert km.expected_combined_code(refused, codes) == \
        "layout-missing"


def test_expected_record_refusal_btf_absent_and_lockdown():
    assert km.expected_record_refusal(
        "6.12.114-mv-6.12.114-nobtf", "mapping-lifecycle",
        "btf-absent") == "BTF absent (kernel built without BTF)"
    assert km.expected_record_refusal(
        "7.0.14-070014-generic", "attempt-trace",
        "lockdown") == "kernel lockdown is confidentiality"


def test_oracle_samples_parse():
    lines = [
        "T 100 tp=10 map=9 unmap=8 rel=8 copy=7 syncc=3 syncd=2\n",
        "noise\n",
        "T 200 tp=20 map=19 unmap=18 rel=18 copy=17 syncc=13 syncd=12\n",
    ]
    samples = km.parse_oracle_samples(lines)
    assert len(samples) == 2
    assert samples[0][0] == 100
    assert samples[0][1]["tp"] == 10
    assert samples[1][1]["syncd"] == 12


def test_bracket_requires_coverage():
    samples = [(100, {"tp": 10}), (200, {"tp": 20})]
    with pytest.raises(km.OracleError):
        km.bracket_oracle(samples, 50, 150)
    with pytest.raises(km.OracleError):
        km.bracket_oracle(samples, 100, 300)


def test_bracket_exact_window():
    samples = [(100, {"tp": 10, "map": 9}),
               (200, {"tp": 20, "map": 19}),
               (300, {"tp": 30, "map": 29})]
    lo, hi = km.oracle_interval(samples, 100, 300, "tp")
    assert (lo, hi) == (20, 20)
    lo, hi = km.oracle_interval(samples, 150, 250, "tp")
    assert lo == 0
    assert hi == 20


def test_oracle_program_omits_missing():
    prog = km.build_oracle_program(omitted=["map", "syncd"])
    assert "swiotlb_tbl_map_single" not in prog
    assert "__swiotlb_sync_single_for_device" not in prog
    assert "swiotlb_bounced" in prog
    for key in ("tp", "unmap", "copy", "syncc"):
        assert "@%s = count()" % key in prog
    assert "@map = count()" not in prog
    assert "@syncd = count()" not in prog


def test_oracle_program_dropped_copy_detectable():
    prog = km.build_oracle_program(omitted=["copy"])
    assert "swiotlb_bounced" in prog
    assert "swiotlb_bounce" in prog
    assert "@copy = count()" not in prog
    assert "fentry:vmlinux:swiotlb_bounce" not in prog


def test_oracle_program_counts_bounced_bytes():
    prog = km.build_oracle_program()
    assert "@tpb = sum(args.size)" in prog
    assert "tpb=%llu" in prog


def test_oracle_program_omitted_tp_drops_byte_counter():
    prog = km.build_oracle_program(omitted=["tp"])
    assert "tpb" not in prog


def test_oracle_program_includes_release_probe():
    # F9: the release oracle counts every cleanup for the
    # carry-in-proof relief.
    prog = km.build_oracle_program()
    assert "fentry:vmlinux:swiotlb_release_slots" in prog
    assert "@rel = count()" in prog
    assert "rel=%llu" in prog
    assert "fentry_vmlinux_swiotlb_release_slots" in \
        km.ORACLE_PROGS["rel"]
    dropped = km.build_oracle_program(omitted=["rel"])
    assert "@rel" not in dropped
    assert "rel=%llu" not in dropped


def test_manifest_stable_and_sensitive(tmp_path):
    root = tmp_path / "mods"
    (root / "a").mkdir(parents=True)
    (root / "a" / "x.ko").write_bytes(b"one")
    (root / "b.ko").write_bytes(b"two")
    sha1, n1 = km.modules_manifest_sha(str(root))
    assert n1 == 2
    sha2, n2 = km.modules_manifest_sha(str(root))
    assert sha1 == sha2
    (root / "b.ko").write_bytes(b"changed")
    sha3, _ = km.modules_manifest_sha(str(root))
    assert sha3 != sha1


def test_manifest_ignores_depmod_output(tmp_path):
    root = tmp_path / "mods"
    (root / "kernel").mkdir(parents=True)
    (root / "kernel" / "x.ko").write_bytes(b"one")
    (root / "modules.builtin").write_bytes(b"stable")
    sha1, n1 = km.modules_manifest_sha(str(root))
    assert n1 == 2
    (root / "modules.dep").write_bytes(b"generated")
    (root / "modules.alias.bin").write_bytes(b"generated")
    sha2, n2 = km.modules_manifest_sha(str(root))
    assert sha2 == sha1
    assert n2 == 2


def test_find_modules_root_prefers_lib(tmp_path):
    lib = tmp_path / "c" / "lib" / "modules" / "r"
    usr = tmp_path / "c" / "usr" / "lib" / "modules" / "r"
    lib.mkdir(parents=True)
    usr.mkdir(parents=True)
    got = km.find_modules_root(str(tmp_path / "c"), "r")
    assert got.endswith("lib/modules/r")


def test_find_modules_root_falls_back_to_usr(tmp_path):
    usr = tmp_path / "c" / "usr" / "lib" / "modules" / "r"
    usr.mkdir(parents=True)
    got = km.find_modules_root(str(tmp_path / "c"), "r")
    assert "usr/lib/modules/r" in got


def test_find_modules_root_missing(tmp_path):
    assert km.find_modules_root(str(tmp_path), "nope") is None


def test_misses_sums_matching_programs():
    progs = [
        {"name": "tracepoint_swiotlb_swiotlb_bounced_1",
         "recursion_misses": 3},
        {"name": "tracepoint_swiotlb_swiotlb_bounced_2",
         "recursion_misses": 4},
        {"name": "other_prog", "recursion_misses": 100},
    ]
    assert km.prog_misses(progs, ["tracepoint_swiotlb_swiotlb_bounced"]) == 7
    assert km.prog_misses(progs, ["other_prog"]) == 100
    assert km.prog_misses(progs, ["missing"]) == 0


def test_misses_missing_field_zero():
    assert km.prog_misses([{"name": "x"}], ["x"]) == 0


def test_no_uncalled_compare_channel():
    assert not hasattr(km, "compare_channel")


def test_parse_committed_lock():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "kernels.lock.json")
    doc = km.parse_lock(path)
    assert len(doc["kernels"]) == 23
    assert doc["tools"]["bpftrace"].startswith("bpftrace v")
    assert doc["tools"]["bpftool"].startswith("bpftool v")
    by_id = {e["id"]: e for e in doc["kernels"]}
    # 5.15/6.0/6.1 lack swiotlb_release_slots entirely (verified
    # against the vng System.map files); 6.6/6.10 carry it.
    for ident in ("5.15", "6.0", "6.1"):
        assert by_id[ident]["oracle"]["omitted"] == [
            "unmap", "rel", "syncc", "syncd"]
    for ident in ("6.6", "6.10"):
        assert by_id[ident]["oracle"]["omitted"] == [
            "unmap", "syncc", "syncd"]
    for ident in ("6.11", "6.12", "6.12.114-btf", "6.12.114-nobtf",
                  "6.12.114-rt", "6.12.114-debug", "6.12.0",
                  "6.18", "6.18.0", "7.0", "7.1", "7.2",
                  "7.3.0", "7.3.0-nodyn", "7.3", "7.4",
                  "debian13"):
        assert by_id[ident]["oracle"]["omitted"] == []
    assert sorted(
        by_id["7.0.14-lockdown"]["oracle"]["omitted"]) == [
            "copy", "map", "rel", "syncc", "syncd", "tp",
            "unmap"]


def test_lock_has_every_matrix_row():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "kernels.lock.json")
    doc = km.parse_lock(path)
    ids = {e["id"] for e in doc["kernels"]}
    assert ids == {
        "5.15", "6.0", "6.1", "6.6", "6.10", "6.11", "6.12",
        "6.12.114-btf", "6.12.114-nobtf", "6.12.114-rt",
        "6.12.114-debug", "6.12.0", "6.18", "6.18.0", "7.0",
        "7.0.14-lockdown", "7.1", "7.2", "7.3.0",
        "7.3.0-nodyn", "7.3", "7.4", "debian13",
    }


def _archive_faults(kernels):
    """Archive rows that the archive will delete, and needless reasons.

    It has kept x.y.0, the multiples of 5 and the last ten of a
    series; x.y.0 is tagged vX.Y.
    """
    out = []
    for row in kernels:
        source = row["source"]
        if source["kind"] != "archive":
            continue
        parts = source["vng_version"].split(".")
        drops = "-rc" in parts[-1] or (
            len(parts) == 3 and int(parts[2]) % 5 != 0)
        if drops and "kept_because" not in source:
            out.append("%s: the archive will delete it: take x.y.0 or a "
                       "multiple of 5, or say why in kept_because"
                       % row["id"])
        if not drops and "kept_because" in source:
            out.append("%s: stays without a reason: remove kept_because"
                       % row["id"])
    return out


def test_archive_rows_stay_in_the_archive():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "kernels.lock.json")
    doc = km.parse_lock(path)
    assert _archive_faults(doc["kernels"]) == []
    assert "multiples of 5" in doc["note"]


@pytest.mark.parametrize("tag,drops", [
    ("v6.12", False), ("v6.12.120", False), ("v7.5.5", False),
    ("v6.12.114", True), ("v6.18.58", True), ("v7.5-rc3", True),
])
def test_a_reason_is_there_exactly_when_needed(tag, drops):
    row = {"id": "x", "source": {"kind": "archive", "vng_version": tag}}
    assert bool(_archive_faults([row])) == drops
    row["source"]["kept_because"] = "last release of a finished series"
    assert bool(_archive_faults([row])) != drops


def _load_workflow_reader():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    path = os.path.join(root, "provenance", "test_provenance.py")
    spec = importlib.util.spec_from_file_location("workflow_reader", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _ci_rows(text, defaults):
    """Lock row ids that the VM tools boot in one workflow."""
    reader = _load_workflow_reader()
    ids = set()
    for _, script in reader.workflow_scripts(text):
        for words in reader.shell_commands(script):
            for tool, rows in defaults.items():
                if "tools/" + tool not in words:
                    continue
                named, images = set(), False
                args = iter(words[words.index("tools/" + tool) + 1:])
                for arg in args:
                    if arg in ("$ACCEL", "--no-kvm"):
                        continue
                    if arg.startswith("-"):
                        images |= arg.startswith("--kernel")
                        if "=" not in arg:
                            next(args, None)
                    else:
                        named.add(arg)
                ids |= named or (set() if images else set(rows))
    return ids


def test_ci_rows_are_read_from_a_workflow():
    defaults = {"vm-probe-load": ("6.0", "7.4"), "vm-numbers": ("6.12",)}

    def rows(script):
        return _ci_rows("jobs:\n  x:\n    steps:\n      - run: |\n"
                        "          %s\n" % script, defaults)

    assert rows("tools/vm-probe-load $ACCEL --log-dir 7.1 6.6 7.2") == {
        "6.6", "7.2"}
    assert rows("tools/vm-probe-load --no-kvm --log-dir logs") == {
        "6.0", "7.4"}
    assert rows("sudo tools/vm-numbers --program p # 7.3") == {"6.12"}
    assert rows("tools/vm-probe-load --kernel image") == set()
    assert rows("tools/vm-probe-load \\\n            7.3") == {"7.3"}
    assert rows("tools/vm-probe-load $ROWS") == {"$ROWS"}
    assert rows("# tools/vm-probe-load 7.3") == set()


def test_every_archive_row_says_what_loads_or_why_not():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "kernels.lock.json")
    for row in km.parse_lock(path)["kernels"]:
        if row["source"]["kind"] == "archive":
            assert "probe_load" in row, row["id"]


def test_ci_uses_only_kernels_that_stay():
    """A living series drops its kernels: CI must not need one."""
    root = Path(__file__).resolve().parent.parent.parent
    defaults = {name: _load_tool(name).DEFAULT_ROWS
                for name in ("vm-probe-load", "vm-numbers",
                             "vm-root-tests")}
    ids = set()
    for path in sorted((root / ".github" / "workflows").glob("*.y*ml")):
        ids |= _ci_rows(path.read_text(), defaults)
    assert ids
    lock = km.parse_lock(str(root / "tests" / "vm" / "kernels.lock.json"))
    rows = {row["id"]: row for row in lock["kernels"] + lock["load_only"]}
    for ident in sorted(ids):
        assert ident in rows, "CI names an unknown row %s" % ident
        reason = rows[ident]["source"].get("kept_because")
        assert reason is None or "finished series" in reason, ident


@pytest.mark.parametrize("good_try", [1, 2, 3, None])
def test_a_broken_kernel_download_is_tried_again(
        tmp_path, monkeypatch, good_try):
    """vng skips a file that exists, so a broken one must go first."""
    tool = _load_tool("vm-probe-load")
    row = {"id": "x", "release": "6.12.5-generic",
           "source": {"vng_version": "v6.12.5"}}
    base = Path(km.cache_base(str(tmp_path), "v6.12.5"))
    image = base / "boot" / "vmlinuz-6.12.5-generic"
    calls = []

    def download(*_args, **_kwargs):
        calls.append(1)
        if not image.exists():
            image.parent.mkdir(parents=True, exist_ok=True)
            package = base / "image.deb"
            assert not package.exists()
            good = len(calls) == good_try
            package.write_text("")
            image.write_text("good" if good else "broken")

    def verify(_home, _row):
        good = image.exists() and image.read_text() == "good"
        return good, "vmlinuz sha drift", None

    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(tool.subprocess, "run", download)
    monkeypatch.setattr(tool.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(tool.km, "verify_entry_cache", verify)
    if good_try is None:
        with pytest.raises(RuntimeError, match="sha drift"):
            tool.ensure_row("vng", row)
        assert len(calls) == tool.DOWNLOAD_TRIES
        return
    assert tool.ensure_row("vng", row) == str(image)
    assert len(calls) == good_try
    tool.ensure_row("vng", row)
    assert len(calls) == good_try


def test_released_7_3_and_7_4_are_archive_rows():
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "kernels.lock.json")
    by_id = {e["id"]: e for e in km.parse_lock(path)["kernels"]}
    for ident, tag, release in (
            ("7.3.0", "v7.3", "7.3.0-070300-generic"),
            ("7.3", "v7.3.10", "7.3.10-070310-generic"),
            ("7.4", "v7.4", "7.4.0-070400-generic")):
        row = by_id[ident]
        assert row["source"]["kind"] == "archive"
        assert row["source"]["vng_version"] == tag
        assert row["release"] == release
        assert {cap["verdict"] for cap in
                row["expected"].values()} == {"admitted"}
    # The archive builds set SWIOTLB_DYNAMIC, this one does not.
    assert by_id["7.3.0-nodyn"]["source"]["kind"] == "built"


def test_probe_load_defaults_reach_the_newest_archive_row():
    tool = _load_tool("vm-probe-load")
    rows = tool.lock_rows(tool.DEFAULT_ROWS, load=True)
    assert all("probe_load" in row for row in rows)
    assert [row["id"] for row in rows[-2:]] == ["7.3", "7.4"]
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "kernels.lock.json")

    def version(row):
        return tuple(int(part) for part in
                     row["release"].split("-")[0].split("."))

    newest = max(version(row) for row in
                 km.parse_lock(path)["kernels"]
                 if row["source"]["kind"] == "archive")
    assert version(rows[-1]) == newest


LOADS = {"loaded": 2, "absent": ["dma mv_c"], "differs": ["copy mv_d"]}
LOSS_LINE = "loss-check: exact: this kernel counted it\n"


def _load_log(**changes):
    """What the load test prints on a kernel that fits LOADS."""
    what = {"a": "loaded", "b": "loaded", "c": "absent", "d": "differs",
            **changes}
    kinds = {"c": "dma", "d": "copy"}
    lines = ["probe-load: %s mv_%s fentry/f_%s: %s (why)\n"
             % (kinds.get(name, "dma"), name, name, state)
             for name, state in what.items() if state]
    counts = [list(what.values()).count(state)
              for state in ("loaded", "absent", "differs", "refused")]
    return "".join(lines) + (
        "probe-load: total loaded %d absent %d differs %d refused %d\n"
        % tuple(counts)) + LOSS_LINE


def test_the_names_of_the_programs_decide():
    tool = _load_tool("vm-probe-load")
    row = {"id": "x", "probe_load": LOADS}
    assert tool.judge(row, _load_log()) is None
    # The sums are the same: one program for another.
    text = tool.judge(row, _load_log(a="absent", c="loaded"))
    assert "now absent: dma mv_a; no longer absent or different: dma mv_c" \
        in text
    assert "is a fault, unless this kernel lacks the function" in text
    assert "now differs: dma mv_b" in tool.judge(row, _load_log(b="differs"))
    assert "now refused: dma mv_b" in tool.judge(row, _load_log(b="refused"))
    # One more program that loads.
    text = tool.judge(row, _load_log(e="loaded"))
    assert "expected 2 loaded; all others as before" in text
    assert "--update-lock" in text
    assert "no probe_load" in tool.judge({"id": "x"}, _load_log())
    assert tool.judge({"id": "x", "probe_load": "mostly refused"},
                      _load_log()) == "expected: mostly refused"


@pytest.mark.parametrize("out,code,word", [
    (_load_log(), 0, "PASS x"),
    (_load_log(a="absent", c="loaded"), 1, "now absent: dma mv_a"),
    # A damaged or missing line with the totals, a lost line of a program.
    (_load_log().replace("total loaded", "tot"), 1, "no line with the totals"),
    ("", 1, "no line with the totals"),
    (_load_log().replace("mv_a fentry/f_a: loaded", ""), 1, "do not add up"),
    (_load_log().replace(LOSS_LINE, ""), 1, "loss check missing")])
@pytest.mark.parametrize("kind", ["archive", "rpm"])
def test_the_probe_load_fails_on_another_count(
        monkeypatch, capsys, kind, out, code, word):
    tool = _load_tool("vm-probe-load")
    row = {"id": "x", "release": "6.12.0-generic", "probe_load": LOADS,
           "source": {"kind": kind}}
    monkeypatch.setattr(tool, "build_test", lambda: "/no/test")
    monkeypatch.setattr(tool, "lock_rows", lambda ids, load: [row])
    monkeypatch.setattr(tool, "ensure_row", lambda vng, row: "/no/kernel")
    monkeypatch.setattr(tool, "boot", lambda *a, **k: (True, out))
    monkeypatch.setattr(tool, "boot_small", lambda *a, **k: (True, out))
    assert tool.main(["x"]) == code
    assert word in capsys.readouterr().out


@pytest.mark.parametrize("out,code", [
    (_load_log(a="absent", c="loaded"), 0),
    (_load_log().replace("total loaded", "tot"), 1),
    (_load_log().replace("mv_a fentry/f_a: loaded", ""), 1),
    (_load_log().replace(LOSS_LINE, ""), 1),
    (_load_log().replace("mv_a fentry/f_a: loaded", "").replace(
        LOSS_LINE, ""), 1),
    (_load_log().replace("check: exact", "check: lower bound"), 1),
    (_load_log(a="refused"), 1)])
def test_update_lock_writes_only_an_output_that_passes(
        monkeypatch, tmp_path, out, code):
    tool = _load_tool("vm-probe-load")
    path = tmp_path / "kernels.lock.json"
    before = tool.LOCK.read_text()
    path.write_text(before)
    row = {"id": "7.4", "release": "7.4.0-generic", "probe_load": LOADS,
           "source": {"kind": "archive"}}
    monkeypatch.setattr(tool, "LOCK", path)
    monkeypatch.setattr(tool, "build_test", lambda: "/no/test")
    monkeypatch.setattr(tool, "lock_rows", lambda ids, load: [row])
    monkeypatch.setattr(tool, "ensure_row", lambda vng, row: "/no/kernel")
    monkeypatch.setattr(tool, "boot", lambda *a, **k: (True, out))
    assert tool.main(["--update-lock", "7.4"]) == code
    assert (path.read_text() == before) == (code == 1)


def test_the_root_tests_say_not_checked_without_a_kernel(monkeypatch, capsys):
    tool = _load_tool("vm-root-tests")
    load = _load_tool("vm-probe-load")

    def down(*_args):
        raise km.HostError("package fetch exits 22")

    monkeypatch.setattr(load, "ensure_row", down)
    monkeypatch.setattr(tool, "load_tool", lambda name: load)
    monkeypatch.setattr(tool, "build", lambda targets: {})
    assert tool.main(["7.4"]) == 3
    assert "NOT CHECKED 7.4: package fetch exits 22" in capsys.readouterr().out


def test_a_package_server_that_is_down_is_not_a_failed_load(
        monkeypatch, capsys):
    tool = _load_tool("vm-probe-load")
    row = {"id": "x", "release": "1", "source": {"kind": "rpm"}}
    monkeypatch.setattr(tool, "build_test", lambda: "/no/test")
    monkeypatch.setattr(tool, "lock_rows", lambda ids, load: [row])

    def down(*_args, **_kwargs):
        raise km.HostError("package fetch exits 22")

    monkeypatch.setattr(tool, "boot_small", down)
    assert tool.main(["x"]) == 3
    out = capsys.readouterr().out
    assert "NOT CHECKED x: package fetch exits 22" in out
    assert "0 failed, 1 not checked" in out and "FAIL" not in out


def test_update_lock_writes_what_the_kernel_did(tmp_path):
    tool = _load_tool("vm-probe-load")
    path = tmp_path / "kernels.lock.json"
    path.write_text(tool.LOCK.read_text())
    before = json.loads(path.read_text())
    got = dict(LOADS, refused=[])
    for ident in ("7.4", "el9", "6.12.0", "5.15"):
        tool.update_lock(path, ident, got)
    after = json.loads(path.read_text())
    for old, new in zip(before["kernels"] + before["load_only"],
                        after["kernels"] + after["load_only"]):
        if old["id"] in ("7.4", "el9", "6.12.0", "5.15"):
            assert new.pop("probe_load") == LOADS
            old.pop("probe_load", None)
        assert old == new
    km.parse_lock(str(path))
    with pytest.raises(SystemExit):
        tool.update_lock(path, "7", got)


def test_a_load_only_row_is_no_matrix_row(tmp_path):
    tool = _load_tool("vm-probe-load")
    assert [row["id"] for row in tool.lock_rows(["el9", "el10"], load=True)
            ] == ["el9", "el10"]
    with pytest.raises(SystemExit):
        tool.lock_rows(["el9"])
    good = {"id": "el", "release": "5.14.0-1.el9.x86_64",
            "probe_load": LOADS, "source": {
                "kind": "rpm", "sha256": "0" * 64,
                "url": "https://x/kernel-core-5.14.0-1.el9.x86_64.rpm"}}
    path = tmp_path / "kernels.lock.json"

    def parse(row, kernels=()):
        doc = dict(_lock_doc([_lock_entry(), *kernels]), load_only=[row])
        path.write_text(json.dumps(doc))
        return km.parse_lock(str(path))

    assert parse(good)["load_only"] == [good]
    source = good["source"]
    for bad in (dict(good, extra=1), dict(good, id=_lock_entry()["id"]),
                dict(good, release="5.14.0-2.el9.x86_64"),
                dict(good, probe_load=dict(LOADS, refused=1)),
                dict(good, probe_load=dict(LOADS, absent=2)),
                dict(good, probe_load=dict(LOADS, absent=["b", "a"])),
                dict(good, probe_load=dict(LOADS, loaded=0)),
                dict(good, probe_load={"loaded": 79}),
                dict(good, probe_load=""),
                dict(good, source=dict(source, sha256="0")),
                dict(good, source=dict(source, kind="archive")),
                dict(good, source=dict(source, url="http" + source["url"][5:]))):
        with pytest.raises(km.LockError):
            parse(bad)


def test_the_root_tests_are_found_in_the_sources(tmp_path):
    tool = _load_tool("vm-root-tests")
    tests = tool.root_tests()
    assert set(tests) == {"lib", "bpf_session", "chain"}
    assert sum(map(len, tests.values())) >= 17
    (tmp_path / "src").mkdir()
    (tmp_path / "tests").mkdir()
    (tmp_path / "src/a.rs").write_text(
        'eprintln!("SKIP one: requires root (x)");\n'
        'eprintln!("SKIP two: running as root");\n')
    (tmp_path / "tests/b.rs").write_text(
        'eprintln!(\n    "SKIP three: set MEMVEIL_X=1 and run privileged"\n);\n')
    assert tool.root_tests(tmp_path) == {"lib": ["one"], "b": ["three"]}


def test_a_root_test_that_is_skipped_or_missing_fails():
    tool = _load_tool("vm-root-tests")
    tests = {"chain": ["a"], "lib": ["b", "c"]}
    done = "test result: ok. %d passed; 0 failed; 0 ignored; 0 measured\n"
    good = "== chain\n" + done % 1 + "== lib\n" + done % 2
    assert tool.judge(tests, good) == []
    for bad in (good + "SKIP b: no traffic\n", "", good.replace("2 passed",
                "1 passed"), good.replace("ok. 1", "FAILED. 1"),
                "== chain\n" + done % 1, "== lib\n" + done % 2):
        assert tool.judge(tests, bad), bad


def test_parse_rejects_vng_tag_with_suffix(tmp_path):
    entry = _lock_entry(vng="v6.6.160-amd64",
                        release="6.6.160-0606160-generic")
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([entry])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_release_upstream_mismatch(tmp_path):
    entry = _lock_entry()
    entry["release"] = "6.6.161-0606161-generic"
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([entry])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_rc_release_without_rc(tmp_path):
    entry = _lock_entry(vng="v7.3-rc3",
                        release="7.3.0-070300-generic")
    entry["upstream"] = "7.3-rc3"
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([entry])))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_accepts_rc_release(tmp_path):
    assert km.release_agrees_with_upstream(
        "7.3.0-070300rc3-generic", "7.3-rc3")
    entry = _lock_entry(vng="v7.3-rc3",
                        release="7.3.0-070300rc3-generic")
    entry["upstream"] = "7.3-rc3"
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([entry])))
    got = km.parse_lock(str(path))
    assert got["kernels"][0]["upstream"] == "7.3-rc3"


def test_parse_rejects_missing_tools(tmp_path):
    doc = _lock_doc()
    del doc["tools"]
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def test_parse_rejects_bad_tools(tmp_path):
    doc = _lock_doc()
    doc["tools"] = {"bpftrace": "bpftrace v0.25.0"}
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(doc))
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def _write_lock(tmp_path, doc):
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(doc))
    return str(path)


def test_parse_accepts_missing_nobtf_pin(tmp_path):
    doc = _lock_doc()
    del doc["tools"]["bpftrace_nobtf"]
    got = km.parse_lock(_write_lock(tmp_path, doc))
    assert "bpftrace_nobtf" not in got["tools"]


def test_parse_rejects_selector_without_pin(tmp_path):
    doc = _lock_doc()
    del doc["tools"]["bpftrace_nobtf"]
    doc["kernels"][0]["oracle"]["bpftrace"] = "bpftrace_nobtf"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, doc))


def test_parse_rejects_bad_nobtf_value(tmp_path):
    doc = _lock_doc()
    doc["tools"]["bpftrace_nobtf"] = "bpftool v7.7.0"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, doc))


def test_parse_accepts_oracle_bpftrace_selector(tmp_path):
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_nobtf"
    got = km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    assert got["kernels"][0]["oracle"]["bpftrace"] == \
        "bpftrace_nobtf"


def test_parse_rejects_unknown_oracle_bpftrace(tmp_path):
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_future"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_parse_rejects_non_bpftrace_oracle_key(tmp_path):
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftool"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_parse_rejects_nonstring_oracle_bpftrace(tmp_path):
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = ["bpftrace_nobtf"]
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_release_agrees_with_upstream():
    assert km.release_agrees_with_upstream(
        "6.6.160-0606160-generic", "6.6.160")
    assert km.release_agrees_with_upstream(
        "7.3.0-070300rc3-generic", "7.3-rc3")
    assert not km.release_agrees_with_upstream(
        "6.6.161-0606161-generic", "6.6.160")
    assert not km.release_agrees_with_upstream(
        "7.3.0-070300-generic", "7.3-rc3")
    assert not km.release_agrees_with_upstream("bogus", "6.6.160")


def _write_lock(tmp_path, doc):
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(doc))
    return str(path)


def test_lock_v2_archive_row_roundtrip(tmp_path):
    got = km.parse_lock(_write_lock(tmp_path, _lock_doc()))
    src = got["kernels"][0]["source"]
    assert src["kind"] == "archive"
    assert src["vng_version"] == "v6.6.160"
    assert got["kernels"][0]["release"] == "6.6.160-0606160-generic"


def test_lock_v2_built_row_requires_every_hash(tmp_path):
    km.parse_lock(_write_lock(tmp_path, _lock_doc([_built_entry()])))
    for field in ("tarball_sha256", "config_sha256",
                  "bzimage_sha256", "modules_manifest_sha256"):
        entry = _built_entry()
        del entry["source"][field]
        with pytest.raises(km.LockError):
            km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _built_entry()
    entry["source"]["fragments_sha256"] = {}
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _built_entry()
    frag = entry["source"]["fragments"][0]
    entry["source"]["fragments_sha256"][frag] = "xyz"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_lock_v2_distro_row_requires_banner_and_packages(tmp_path):
    km.parse_lock(_write_lock(tmp_path, _lock_doc([_distro_entry()])))
    entry = _distro_entry()
    del entry["source"]["banner"]
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _distro_entry()
    entry["source"]["banner"] = "not a banner"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _distro_entry()
    entry["source"]["packages"] = []
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _distro_entry()
    entry["source"]["packages"][0]["sha256"] = "xyz"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_lock_v2_unknown_key_fails(tmp_path):
    km.parse_lock(_write_lock(tmp_path, _lock_doc()))
    doc = _lock_doc()
    doc["surprise"] = 1
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, doc))
    entry = _lock_entry()
    entry["surprise"] = 1
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _lock_entry()
    entry["source"]["surprise"] = 1
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_lock_v2_boot_append_allow_list(tmp_path):
    entry = _lock_entry()
    entry["boot_append"] = ["lockdown=confidentiality"]
    km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _lock_entry()
    entry["boot_append"] = ["quiet"]
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry = _lock_entry()
    entry["boot_append"] = "lockdown=confidentiality"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    # Round 5: unhashable entries refuse as LockError (never
    # TypeError from set membership), so the CLI reports a
    # bad lock instead of a traceback.
    for bad in (["lockdown=confidentiality", {}],
                [["lockdown=confidentiality"]],
                [None]):
        entry = _lock_entry()
        entry["boot_append"] = bad
        with pytest.raises(km.LockError):
            km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_release_dot_zero_mapping(tmp_path):
    assert km.release_agrees_with_upstream(
        "6.12.0-061200-generic", "6.12.0")
    assert km.release_agrees_with_upstream(
        "6.12.0-061200-generic", "6.12")
    assert km.release_agrees_with_upstream(
        "6.12-061200-generic", "6.12.0")
    assert not km.release_agrees_with_upstream(
        "6.12.1-061200-generic", "6.12")
    assert not km.release_agrees_with_upstream(
        "6.12-061200-generic", "6.12.1")
    entry = _lock_entry(vng="v6.12",
                        release="6.12.0-061200-generic")
    entry["upstream"] = "6.12.0"
    km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    entry["upstream"] = "6.12.1"
    with pytest.raises(km.LockError):
        km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))


def test_release_agrees_debian_local_suffix():
    assert km.release_agrees_with_upstream(
        "6.12.107+deb13-amd64", "6.12.107")
    assert not km.release_agrees_with_upstream(
        "6.12.108+deb13-amd64", "6.12.107")


def _valid_built_cache(tmp_path, monkeypatch):
    entry = _built_entry()
    monkeypatch.setenv("MV_KCACHE", str(tmp_path / "kcache"))
    rowdir = tmp_path / "kcache" / entry["id"]
    boot = rowdir / "boot"
    mods = rowdir / "lib" / "modules" / entry["release"] / "kernel"
    mods.mkdir(parents=True)
    boot.mkdir(parents=True)
    vmlinuz = boot / ("vmlinuz-" + entry["release"])
    vmlinuz.write_bytes(b"fake-bzimage")
    (mods / "nvme.ko").write_bytes(b"fake-module")
    (rowdir / "config").write_text("CONFIG_X=y\n")
    src = entry["source"]
    src["bzimage_sha256"] = km.sha_file(str(vmlinuz))
    mods_root = rowdir / "lib" / "modules" / entry["release"]
    src["modules_manifest_sha256"], _ = km.modules_manifest_sha(
        str(mods_root))
    src["config_sha256"] = km.sha_file(str(rowdir / "config"))
    return entry, str(vmlinuz)


def test_verify_entry_cache_config_drift_fails(tmp_path, monkeypatch):
    entry, kernel = _valid_built_cache(tmp_path, monkeypatch)
    ok, why, got = km.verify_entry_cache("/nonexistent", entry)
    assert ok, why
    assert got == kernel
    rowdir = os.path.join(os.environ["MV_KCACHE"], entry["id"])
    with open(os.path.join(rowdir, "config"), "w") as handle:
        handle.write("CONFIG_Y=n\n")
    ok, why, got = km.verify_entry_cache("/nonexistent", entry)
    assert not ok
    assert "config" in why
    assert not got


def test_verify_entry_cache_modules_drift_fails(tmp_path, monkeypatch):
    entry, _ = _valid_built_cache(tmp_path, monkeypatch)
    ok, why, _ = km.verify_entry_cache("/nonexistent", entry)
    assert ok, why
    rowdir = os.path.join(os.environ["MV_KCACHE"], entry["id"])
    mod = os.path.join(rowdir, "lib", "modules", entry["release"],
                       "kernel", "nvme.ko")
    with open(mod, "wb") as handle:
        handle.write(b"tampered")
    ok, why, got = km.verify_entry_cache("/nonexistent", entry)
    assert not ok
    assert "modules" in why
    assert not got


def test_verify_entry_cache_missing_says_build(tmp_path, monkeypatch):
    monkeypatch.setenv("MV_KCACHE", str(tmp_path / "kcache"))
    ok, why, got = km.verify_entry_cache(
        "/nonexistent", _built_entry())
    assert not ok
    assert "tools/kernel-build" in why
    assert not got
    ok, why, got = km.verify_entry_cache(
        "/nonexistent", _distro_entry())
    assert not ok
    assert "tools/kernel-fetch" in why
    assert not got


def _valid_distro_cache(tmp_path, monkeypatch):
    entry = _distro_entry()
    monkeypatch.setenv("MV_KCACHE", str(tmp_path / "kcache"))
    rowdir = tmp_path / "kcache" / entry["id"]
    boot = rowdir / "boot"
    mods = rowdir / "usr" / "lib" / "modules" / entry["release"] \
        / "kernel"
    mods.mkdir(parents=True)
    boot.mkdir(parents=True)
    vmlinuz = boot / ("vmlinuz-" + entry["release"])
    vmlinuz.write_bytes(b"fake-distro-vmlinuz")
    (mods / "nvme.ko").write_bytes(b"fake-module")
    (rowdir / "config").write_text("CONFIG_X=y\n")
    src = entry["source"]
    src["vmlinuz_sha256"] = km.sha_file(str(vmlinuz))
    mods_root = rowdir / "usr" / "lib" / "modules" \
        / entry["release"]
    src["modules_manifest_sha256"], _ = km.modules_manifest_sha(
        str(mods_root))
    src["config_sha256"] = km.sha_file(str(rowdir / "config"))
    return entry, str(vmlinuz)


def test_verify_entry_cache_distro_drift_fails(tmp_path,
                                               monkeypatch):
    entry, kernel = _valid_distro_cache(tmp_path, monkeypatch)
    ok, why, got = km.verify_entry_cache("/nonexistent", entry)
    assert ok, why
    assert got == kernel
    entry["source"]["vmlinuz_sha256"] = "7" * 64
    ok, why, got = km.verify_entry_cache("/nonexistent", entry)
    assert not ok
    assert "vmlinuz" in why
    assert not got


def test_verify_entry_cache_archive_checks_hashes(tmp_path, monkeypatch):
    monkeypatch.delenv("MV_KCACHE", raising=False)
    home = tmp_path / "home"
    entry = _lock_entry()
    base = home / ".cache" / "virtme-ng" / "v6.6.160" / "amd64"
    boot = base / "boot"
    mods = base / "lib" / "modules" / entry["release"] / "kernel"
    mods.mkdir(parents=True)
    boot.mkdir(parents=True)
    vmlinuz = boot / ("vmlinuz-" + entry["release"])
    vmlinuz.write_bytes(b"fake-vmlinuz")
    (mods / "nvme.ko").write_bytes(b"fake-module")
    src = entry["source"]
    src["vmlinuz_sha256"] = km.sha_file(str(vmlinuz))
    mods_root = base / "lib" / "modules" / entry["release"]
    src["modules_manifest_sha256"], _ = km.modules_manifest_sha(
        str(mods_root))
    ok, why, target = km.verify_entry_cache(str(home), entry)
    assert ok, why
    assert target == "v6.6.160"
    vmlinuz.write_bytes(b"tampered")
    ok, why, target = km.verify_entry_cache(str(home), entry)
    assert not ok
    assert "vmlinuz" in why
    assert not target


def test_omitted_mismatch_fails():
    fails = km.check_omitted([], ["copy"], ["attempt-trace"])
    assert fails


def test_needed_probe_missing_fails_despite_lock_match():
    fails = km.check_omitted(["copy"], ["copy"], ["copy-actual"])
    assert any("needed" in f for f in fails)


def test_needed_attempt_probe_missing_fails():
    fails = km.check_omitted(["tp"], ["tp"], ["attempt-trace"])
    assert fails


def test_needed_release_probe_missing_fails():
    # F9: a lifecycle row cannot run without the release
    # oracle even when the lock already omits it.
    fails = km.check_omitted(["rel"], ["rel"],
                             ["mapping-lifecycle"])
    assert any("needed" in f for f in fails)


def test_omitted_match_needed_present_passes():
    assert km.check_omitted(
        ["unmap", "syncc", "syncd"], ["unmap", "syncc", "syncd"],
        ["attempt-trace"]) == []
    assert km.check_omitted([], [], [
        "attempt-trace", "mapping-lifecycle", "copy-actual"]) == []


def test_needed_probes_per_capability():
    assert km.needed_probes(["attempt-trace"]) == ["tp"]
    assert km.needed_probes(["mapping-lifecycle"]) == ["map", "unmap", "rel"]
    assert km.needed_probes(["copy-actual"]) == ["copy", "syncc", "syncd"]
    assert km.needed_probes([]) == []


def _workload(first=1100, last=1900):
    lines = ["dd1 start %d" % first, "dd1 end %d rc=0" % (first + 10),
             "dd2 start %d" % (first + 20),
             "dd2 end %d rc=0" % (first + 30)]
    for i in range(4):
        lines.append("par%d start %d" % (i, first + 40 + i))
        lines.append("par%d end %d rc=%d" % (i, last, 0))
    return "\n".join(lines) + "\n"


def _workload_v2(first=1100, last=1900, read_ios=128,
                 write_ios=64, reader_ios=64):
    tags = [("read0", read_ios, 0),
            ("read512", read_ios, 512),
            ("write512", write_ios, 512)]
    tags += [("readers-%d" % i, reader_ios, 0)
             for i in range(km.WORKLOAD_GROUPS)]
    bounds = [first + i * (last - first) // len(tags)
              for i in range(len(tags) + 1)]
    lines = []
    for (tag, ios, mod), start, end in zip(tags, bounds,
                                           bounds[1:]):
        lines.append("phase %s start_ns %d end_ns %d "
                     "bytes %d ios %d"
                     % (tag, start, end, ios * 1048576,
                        ios))
        lines.append("buf %s mod4096=%d" % (tag, mod))
    return "\n".join(lines) + "\n"


def test_workload_inside_window_passes():
    parsed = km.parse_workload(_workload(1100, 1900))
    ok, detail = km.check_workload_window(parsed, 1000, 2000)
    assert ok, detail
    assert parsed["first_start"] == 1100
    assert parsed["last_end"] == 1900


def test_workload_starting_before_window_fails():
    parsed = km.parse_workload(_workload(900, 1900))
    ok, _ = km.check_workload_window(parsed, 1000, 2000)
    assert not ok


def test_workload_ending_after_window_fails():
    parsed = km.parse_workload(_workload(1100, 2100))
    ok, _ = km.check_workload_window(parsed, 1000, 2000)
    assert not ok


def test_workload_missing_parallel_timestamps_fails():
    text = ("dd1 start 1100\ndd1 end 1110 rc=0\n"
            "dd2 start 1120\ndd2 end 1130 rc=0\n"
            "par0 rc=0\npar1 rc=0\npar2 rc=0\npar3 rc=0\n")
    with pytest.raises(ValueError):
        km.parse_workload(text)


def test_workload_nonzero_rc_fails():
    text = _workload().replace("par2 end 1900 rc=0",
                               "par2 end 1900 rc=1")
    with pytest.raises(ValueError):
        km.parse_workload(text)


def test_workload_garbage_fails():
    with pytest.raises(ValueError):
        km.parse_workload("nothing here\n")


def test_parse_workload_v2_phases():
    parsed = km.parse_workload_v2(_workload_v2(1100, 1900))
    assert parsed["first_start"] == 1100
    assert parsed["last_end"] == 1900
    assert parsed["read_bytes"] == _RBYTES
    assert parsed["write_bytes"] == _WBYTES
    assert len(parsed["phases"]) == 3 + km.WORKLOAD_GROUPS
    ok, detail = km.check_workload_window(parsed, 1000, 2000)
    assert ok, detail
    with pytest.raises(ValueError):
        km.parse_workload_v2("phase read0 start_ns 1 "
                             "end_ns 2 bytes 3 ios 4\n")
    with pytest.raises(ValueError):
        km.parse_workload_v2("garbage\n")


def test_buf_offset_checked_per_phase():
    parsed = km.parse_workload_v2(_workload_v2(1100, 1900))
    assert km.check_workload_phases(parsed) == []
    bad = km.parse_workload_v2(
        _workload_v2(1100, 1900).replace(
            "buf read512 mod4096=512",
            "buf read512 mod4096=0"))
    fails = km.check_workload_phases(bad)
    assert len(fails) == 1 and "read512" in fails[0]
    bad = km.parse_workload_v2(
        _workload_v2(1100, 1900).replace(
            "bytes 67108864 ios 64", "bytes 1 ios 64", 1))
    fails = km.check_workload_phases(bad)
    assert len(fails) == 1 and "write512" in fails[0]


def test_zero_traffic_floor_fails():
    bounds = {"attempt": (0, 0)}
    fails = km.check_channel_floors(bounds, ["attempt"],
                                    km.count_floor(_BYTES768))
    assert fails


def test_floor_below_bound_passes():
    bounds = {"attempt": (13000, 13100), "map": (12900, 13100)}
    assert km.check_channel_floors(bounds, ["attempt", "map"],
                                   km.count_floor(_BYTES768)) == []


def test_floor_above_bound_fails_one_channel():
    bounds = {"attempt": (13000, 13100), "map": (100, 200)}
    fails = km.check_channel_floors(bounds, ["attempt", "map"],
                                    km.count_floor(_BYTES768))
    assert len(fails) == 1 and "map" in fails[0]


_BYTES768 = 805306368
_RBYTES = 640 * 1048576
_WBYTES = 64 * 1048576
_TBYTES = _RBYTES + _WBYTES


def test_count_floor_from_block_bytes():
    assert km.count_floor(_BYTES768) == 3072
    assert km.count_floor(1) == 1
    assert km.count_floor(262144) == 1
    assert km.count_floor(262145) == 2


def test_count_ceiling_from_block_bytes():
    assert km.count_ceiling(_BYTES768) == 1572864
    assert km.count_ceiling(511) == 0
    assert km.count_ceiling(512) == 1


def test_ceiling_below_bound_passes():
    bounds = {"attempt": (13000, 13100), "map": (12900, 13100),
              "copy": (25900, 26200)}
    assert km.check_channel_ceiling(
        bounds, ["attempt", "map", "copy"], 1572864) == []


def test_ceiling_above_bound_fails_one_channel():
    bounds = {"attempt": (13000, 13100), "map": (2000000, 2000100)}
    fails = km.check_channel_ceiling(
        bounds, ["attempt", "map"], 1572864)
    assert len(fails) == 1 and "map" in fails[0]


def test_ceiling_doubles_for_copy():
    bounds = {"copy": (3000000, 3100000)}
    assert km.check_channel_ceiling(
        bounds, ["copy"], 1572864) == []
    bounds = {"copy": (3000000, 3200000)}
    assert km.check_channel_ceiling(
        bounds, ["copy"], 1572864)


def _byte_sums(req=_BYTES768, mapped=_BYTES768, sync=_BYTES768,
               cob=_BYTES768, cbo=_BYTES768):
    return {"requested": req, "mapped": mapped, "sync": sync,
            "copy": {"original_to_bounce": cob,
                     "bounce_to_original": cbo}}


def test_memveil_bytes_exact_passes():
    assert km.check_memveil_bytes(
        _byte_sums(), _BYTES768, 0, 0, _CHANNELS5) == []


def test_memveil_bytes_over_fails():
    sums = _byte_sums(req=_BYTES768 + 512)
    fails = km.check_memveil_bytes(
        sums, _BYTES768, 0, 10 * 262144, _CHANNELS5)
    assert len(fails) == 1 and "requested" in fails[0]


def test_memveil_bytes_short_within_allowance_passes():
    sums = _byte_sums(mapped=_BYTES768 - 262144)
    assert km.check_memveil_bytes(
        sums, _BYTES768, 0, 262144, _CHANNELS5) == []


def test_memveil_bytes_short_beyond_allowance_fails():
    sums = _byte_sums(mapped=_BYTES768 - 262144 - 1)
    fails = km.check_memveil_bytes(
        sums, _BYTES768, 0, 262144, _CHANNELS5)
    assert len(fails) == 1 and "mapped" in fails[0]


def test_memveil_bytes_copy_direction_short_fails():
    sums = _byte_sums(cbo=_BYTES768 - 512)
    fails = km.check_memveil_bytes(
        sums, _BYTES768, 0, 0, _CHANNELS5)
    assert len(fails) == 1 and "bounce_to_original" in fails[0]


def test_memveil_bytes_absent_channel_skipped():
    sums = _byte_sums(req=0, mapped=0, sync=0, cob=0, cbo=0)
    assert km.check_memveil_bytes(
        sums, _BYTES768, 0, 0, ["unmap"]) == []


def test_memveil_bytes_open_mapping_shortfall():
    total = 1140850688
    leaked = 82313216
    sums = {"requested": total, "mapped": total,
            "sync": total - leaked,
            "copy": {"original_to_bounce": total,
                     "bounce_to_original": 1073741824
                     - leaked}}
    assert km.check_memveil_bytes(
        sums, 1073741824, total - 1073741824, 0,
        _CHANNELS5, unpaired_bytes=leaked) == []
    assert km.check_memveil_bytes(
        sums, 1073741824, total - 1073741824, 0,
        _CHANNELS5) != []
    wrong = dict(sums)
    wrong["sync"] = total - leaked + 4096
    assert km.check_memveil_bytes(
        wrong, 1073741824, total - 1073741824, 0,
        _CHANNELS5, unpaired_bytes=leaked) != []


def _leak_lines():
    lines = []
    lines.append(json.dumps(
        {"kind": "map_result",
         "data": {"operation_id": "lc-0", "success": True,
                  "mapping_id": "gen-1",
                  "mapped_bytes": "4096"}}))
    lines.append(json.dumps(
        {"kind": "map_result",
         "data": {"operation_id": "lc-1", "success": True,
                  "mapping_id": "gen-2",
                  "mapped_bytes": "8192"}}))
    lines.append(json.dumps(
        {"kind": "map_result",
         "data": {"operation_id": "lc-2", "success": False,
                  "mapping_id": "gen-3",
                  "mapped_bytes": "4096"}}))
    lines.append(json.dumps(
        {"kind": "unmap",
         "data": {"mapping_id": "gen-1"}}))
    lines.append(json.dumps(
        {"kind": "unmap", "data": {"mapping_id": "gen-9"}}))
    lines.append(json.dumps({"kind": "bounce_attempt",
                             "data": {}}))
    return [line + "\n" for line in lines]


def test_unpaired_maps_pairs_by_mapping_id():
    count, nbytes = km.unpaired_maps(_leak_lines())
    assert (count, nbytes) == (1, 8192)
    with pytest.raises(ValueError):
        km.unpaired_maps(["not json\n"])


def test_write_direction_formulas():
    # kernel/dma: every map bounces original to bounce
    # on the map path; reads bounce back on unmap/sync
    # (7.3 swiotlb.c:1625,1729; block writes map
    # TO_DEVICE and reads FROM_DEVICE, blk-mq.h:248).
    read, write = 100 * 1048576, 40 * 1048576
    maps = 140
    sums = {"requested": read + write,
            "mapped": read + write, "sync": read + write,
            "copy": {"original_to_bounce": read + write,
                     "bounce_to_original": read}}
    assert km.check_memveil_bytes(sums, read, write, 0,
                                  _CHANNELS5) == []
    short = dict(sums["copy"])
    short["original_to_bounce"] -= 1048576
    fails = km.check_memveil_bytes(dict(sums, copy=short),
                                   read, write, 0,
                                   _CHANNELS5)
    assert len(fails) == 1
    assert "original_to_bounce" in fails[0]
    over = dict(sums["copy"])
    over["bounce_to_original"] += 1048576
    fails = km.check_memveil_bytes(dict(sums, copy=over),
                                   read, write, 0,
                                   _CHANNELS5)
    assert len(fails) == 1
    assert "bounce_to_original" in fails[0]
    read_maps = 100
    dirs = {"original_to_bounce": maps,
            "bounce_to_original": read_maps}
    assert km.check_copy_direction_counts(
        dirs, maps + read_maps, maps, read_maps,
        read_maps, 0, 0) == []
    under = dict(dirs, original_to_bounce=maps - 1)
    assert km.check_copy_direction_counts(
        under, maps + read_maps - 1, maps, read_maps,
        read_maps, 0, 0)
    over = dict(dirs, original_to_bounce=maps + 1)
    assert km.check_copy_direction_counts(
        over, maps + read_maps + 1, maps, read_maps,
        read_maps, 0, 0)
    under = dict(dirs, bounce_to_original=read_maps - 1)
    assert km.check_copy_direction_counts(
        under, maps + read_maps - 1, maps, read_maps,
        read_maps, 0, 0)
    over = dict(dirs, bounce_to_original=read_maps + 1)
    assert km.check_copy_direction_counts(
        over, maps + read_maps + 1, maps, read_maps,
        read_maps, 0, 0)
    assert km.check_copy_direction_counts(
        dirs, maps + read_maps + 1, maps, read_maps,
        read_maps, 0, 0)


def test_copy_direction_short_within_loss_passes():
    dirs = {"original_to_bounce": 139,
            "bounce_to_original": 97}
    assert km.check_copy_direction_counts(
        dirs, 236, 140, 100, 100, 2, 1) == []
    short = dict(dirs, bounce_to_original=96)
    assert km.check_copy_direction_counts(
        short, 235, 140, 100, 100, 2, 1)


def _dir_lines(o2b, b2o):
    lines = []
    for _ in range(o2b):
        lines.append(_event_line(
            "copy", {"direction": "original_to_bounce",
                     "bytes": "8"}))
    for _ in range(b2o):
        lines.append(_event_line(
            "copy", {"direction": "bounce_to_original",
                     "bytes": "8"}))
    lines.append(_event_line("map_result",
                             {"mapped_bytes": "8"}))
    return lines


def test_persisted_copy_dirs_counts_per_direction():
    dirs = km.persisted_copy_dirs(_dir_lines(3, 2))
    assert dirs == {"original_to_bounce": 3,
                    "bounce_to_original": 2}


def test_persisted_copy_dirs_rejects_bad_direction():
    with pytest.raises(ValueError):
        km.persisted_copy_dirs([_event_line(
            "copy", {"direction": "sideways",
                     "bytes": "8"})])


def _dir_iv(read, write):
    maps = read + write
    mapd = {0: (0, 0), 1: (write, write),
            2: (read, read), 3: (0, 0)}
    copyd = {0: (0, 0), 1: (maps, maps),
             2: (read, read), 3: (0, 0)}
    return (maps, maps), mapd, (maps + read, maps + read), \
        copyd


def test_oracle_direction_formulas():
    args = _dir_iv(10000, 3000)
    assert km.check_oracle_direction_formulas(
        *args, 0, 0) == []
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[1] = (13001, 13001)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], args[2], bad, 0, 0)
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[1] = (12999, 12999)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], args[2], bad, 0, 0)
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[2] = (10001, 10001)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], args[2], bad, 0, 0)
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[2] = (9999, 9999)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], args[2], bad, 0, 0)
    args = _dir_iv(10000, 3000)
    bad = dict(args[1])
    bad[1] = (3001, 3001)
    assert km.check_oracle_direction_formulas(
        args[0], bad, args[2], args[3], 0, 0)
    args = _dir_iv(10000, 3000)
    bad = dict(args[1])
    bad[0] = (0, 1)
    assert km.check_oracle_direction_formulas(
        args[0], bad, args[2], args[3], 0, 0)
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[3] = (0, 1)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], args[2], bad, 0, 0)
    args = _dir_iv(10000, 3000)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], (22999, 22999), args[3],
        0, 0)


def test_oracle_direction_formulas_open_leak():
    # Leaked reads never bounce back: FROM_DEVICE copies
    # may fall short of read maps by the open count.
    args = _dir_iv(10000, 3000)
    short = dict(args[3])
    short[2] = (9360, 9360)
    args = (args[0], args[1],
            (args[2][0] - 640, args[2][1] - 640), short)
    assert km.check_oracle_direction_formulas(
        *args, 0, 0) != []
    assert km.check_oracle_direction_formulas(
        *args, 0, 0, open_leak=640) == []
    assert km.check_oracle_direction_formulas(
        *args, 0, 0, open_leak=639) != []
    # Over still fails with slack.
    args = _dir_iv(10000, 3000)
    over = dict(args[3])
    over[2] = (10001, 10001)
    args = (args[0], args[1], args[2], over)
    assert km.check_oracle_direction_formulas(
        *args, 0, 0, open_leak=640) != []


def test_oracle_direction_miss_slack_exact():
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[1] = (12995, 12995)
    total = (22995, 22995)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], total, bad, 0, 5) == []
    assert km.check_oracle_direction_formulas(
        args[0], args[1], total, bad, 0, 4)


def test_oracle_program_reports_copy_directions():
    prog = km.build_oracle_program()
    assert "@mapd[args.dir] = count()" in prog
    assert "@copyd[args.dir] = count()" in prog
    for key in ("mapd0", "mapd1", "mapd2", "mapd3",
                "copyd0", "copyd1", "copyd2",
                "copyd3"):
        assert "%s=%%llu" % key in prog
    prog = km.build_oracle_program(omitted=["map"])
    assert "@mapd" not in prog
    assert "mapd0" not in prog
    assert "copyd0" in prog
    prog = km.build_oracle_program(omitted=["copy"])
    assert "@copyd" not in prog
    assert "copyd0" not in prog
    assert "mapd0" in prog


def _tpb_samples(final):
    return [(900, {"tpb": 0}), (1000, {"tpb": 0}),
            (2000, {"tpb": final}), (2100, {"tpb": final})]


def _no_miss():
    return km.parse_miss_samples(
        [(500, []), (1200, []), (1800, []), (2200, [])])


def test_oracle_bytes_exact_passes():
    assert km.check_oracle_bytes(
        _tpb_samples(_BYTES768), _no_miss(), 1000, 2000,
        _BYTES768) == []


def test_oracle_bytes_over_fails():
    fails = km.check_oracle_bytes(
        _tpb_samples(_BYTES768 + 512), _no_miss(), 1000, 2000,
        _BYTES768)
    assert fails


def test_oracle_bytes_short_within_miss_allowance_passes():
    miss = km.parse_miss_samples([
        (500, []), (1200, []),
        (1800, [{"name": "tracepoint_swiotlb_swiotlb_bounced_1",
                 "recursion_misses": 2}]),
        (2200, []),
    ])
    assert km.check_oracle_bytes(
        _tpb_samples(_BYTES768 - 2 * 262144), miss, 1000,
        2000, _BYTES768) == []


def test_oracle_bytes_short_beyond_miss_allowance_fails():
    assert km.check_oracle_bytes(
        _tpb_samples(_BYTES768 - 1), _no_miss(), 1000, 2000,
        _BYTES768)


def test_oracle_bytes_missing_key_fails():
    samples = [(900, {"tp": 0}), (1000, {"tp": 0}),
               (2000, {"tp": 100}), (2100, {"tp": 100})]
    assert km.check_oracle_bytes(
        samples, _no_miss(), 1000, 2000, _BYTES768)


def _hist_text(buckets, dropped=0):
    lines = ["# event histogram",
             "Totals:", "    Hits: %d" % sum(
                 count for _, count in buckets),
             "    Entries: %d" % len(buckets),
             "    Dropped: %d" % dropped]
    for size, count in buckets:
        lines.append("{ size: %d } hitcount: %d"
                     % (size, count))
    return "\n".join(lines) + "\n"


def test_parse_hist_totals_sums_buckets():
    assert km.parse_hist_totals(_hist_text([])) == (0, 0)
    assert km.parse_hist_totals(
        _hist_text([(262144, 2816), (4096, 2)])) == (
            2818, 262144 * 2816 + 8192)


def test_parse_hist_totals_rejects_drops_and_garbage():
    with pytest.raises(ValueError):
        km.parse_hist_totals(_hist_text([], dropped=1))
    with pytest.raises(ValueError):
        km.parse_hist_totals("no totals here\n")
    with pytest.raises(ValueError):
        km.parse_hist_totals(
            _hist_text([(262144, 1)]) + "junk {{{ \n")


def test_check_hist_bytes_exact_passes():
    before = _hist_text([])
    after = _hist_text([(262144, 2816)])
    assert km.check_hist_bytes(before, after,
                               262144 * 2816, 2816,
                               2816) == []


def test_check_hist_bytes_mismatch_fails():
    before = _hist_text([])
    after = _hist_text([(262144, 2816)])
    assert km.check_hist_bytes(before, after,
                               262144 * 2816 + 1, 2816,
                               2816)
    assert km.check_hist_bytes(before, after,
                               262144 * 2816 - 1, 2816,
                               2816)
    assert km.check_hist_bytes(before, after,
                               262144 * 2816, 2817,
                               2817)
    assert km.check_hist_bytes(before, before,
                               262144 * 2816, 2816,
                               2816)
    assert km.check_hist_bytes(after, before,
                               262144 * 2816, 2816,
                               2816)


def test_oracle_program_count_only_drops_args():
    prog = km.build_oracle_program(count_only=True)
    assert "@tp = count()" in prog
    assert "sum(args.size)" not in prog
    assert "tpb" not in prog
    prog = km.build_oracle_program(
        omitted=["map", "unmap", "copy", "syncc", "syncd"],
        count_only=True)
    assert "@tp = count()" in prog
    assert "args" not in prog
    prog = km.build_oracle_program(omitted=["tp"],
                                   count_only=True)
    assert "swiotlb_bounced" not in prog
    assert "@tp = count()" not in prog


def test_select_oracle_mode():
    assert guest.select_oracle_mode(True, ["tp"]) == "full"
    assert guest.select_oracle_mode(
        True, ["tp", "map"]) == "full"
    assert guest.select_oracle_mode(
        False, ["tp"]) == "countonly"
    with pytest.raises(ValueError):
        guest.select_oracle_mode(False, ["tp", "map"])


def _fake_tracefs(path):
    event = path / "events" / "swiotlb" / "swiotlb_bounced"
    event.mkdir(parents=True)
    (event / "trigger").write_text("")
    (event / "enable").write_text("0\n")
    (event / "hist").write_text(_hist_text([]))
    return event


def test_guest_hist_install_and_snapshot(tmp_path):
    event = _fake_tracefs(tmp_path)
    guest.hist_install(str(event))
    assert (event / "trigger").read_text() == \
        "hist:key=size\n"
    assert (event / "enable").read_text() == "1\n"
    assert guest.hist_snapshot(str(event)) == \
        (event / "hist").read_text()
    guest.hist_remove(str(event))
    assert (event / "trigger").read_text() == \
        "!hist:key=size\n"
    guest.hist_remove(str(tmp_path / "missing"))


_LOSS7 = ("detail loss 6 (submit_fail=(0) malformed=(0) dropped=(0) "
          "recursion_missed=(6) size_omitted=(0) duration_omitted=(0) "
          "signal_omitted=(0) rejected=(0) write_failed=(0))")

_LOSS_KEYS = ("submit_fail", "malformed", "dropped",
              "recursion_missed", "size_omitted",
              "duration_omitted", "signal_omitted", "rejected",
              "write_failed")


def _loss_text(**over):
    vals = {key: over.get(key, 0) for key in _LOSS_KEYS}
    total = sum(vals.values())
    parts = " ".join("%s=(%d)" % (key, vals[key])
                     for key in _LOSS_KEYS)
    return "detail loss %d (%s)" % (total, parts)


def _lc_admitted(ev):
    return (ev.get("entry", {}).get("expected", {}).get(
        "mapping-lifecycle", {}).get("verdict") == "admitted")


def _set_session_loss(ev, **over):
    session = json.loads(ev["session_text"])
    vals = {key: over.get(key, 0) for key in _LOSS_KEYS}
    base = _loss_text(**over)
    if _lc_admitted(ev):
        session["quality"]["detail"]["reason"] = _honest_lc_reason(
            base)
    else:
        session["quality"]["detail"]["reason"] = base
    session["quality"]["detail"]["loss_count"] = str(
        sum(vals.values()))
    evidence = session["environment"]["evidence"]
    evidence[:] = [item for item in evidence
                   if not (isinstance(item, dict)
                           and item.get("source", "").startswith(
                               "lifecycle.mv_"))]
    if _lc_admitted(ev):
        evidence += _lc_provenance()
    ev["session_text"] = json.dumps(session)


def _add_snap_misses(ev, idx, name, n):
    snaps = list(ev["miss_snaps"])
    stamp, text = snaps[idx]
    progs = json.loads(text)
    for prog in progs:
        if prog.get("name") == name:
            prog["recursion_misses"] = \
                prog.get("recursion_misses", 0) + n
            break
    else:
        progs.append({"name": name, "recursion_misses": n})
    snaps[idx] = (stamp, json.dumps(progs))
    ev["miss_snaps"] = snaps


def test_parse_detail_loss_real_shape():
    parsed = km.parse_detail_loss(_LOSS7)
    assert parsed["recursion_missed"] == 6
    assert parsed["total"] == 6
    assert km.transport_loss(parsed) == 0


def test_parse_detail_loss_transport_sum():
    reason = ("detail loss 9 (submit_fail=(4) malformed=(1) dropped=(2) "
              "recursion_missed=(1) size_omitted=(0) duration_omitted=(0) "
              "signal_omitted=(0) rejected=(1) write_failed=(0))")
    parsed = km.parse_detail_loss(reason)
    assert parsed["total"] == 9
    assert km.transport_loss(parsed) == 8


def test_parse_detail_loss_rejects_total_mismatch():
    reason = _LOSS7.replace("detail loss 6", "detail loss 7")
    with pytest.raises(ValueError):
        km.parse_detail_loss(reason)


def test_parse_detail_loss_rejects_garbage():
    with pytest.raises(ValueError):
        km.parse_detail_loss("loss unknown")


_SUFFIX_FIRST = "; first unknown copy: LAYOUT"
_SUFFIX_SILENT = "; hooks silent: map->copy (100 > 80)"
_SUFFIX_UNVERIFIED = \
    "; map->copy liveness unverified (100 vs 100)"
_SUFFIX_COPY_NLC = \
    "; copy liveness unverified: lifecycle not captured"
_SUFFIX_CHANNELS = ("; channels attempt:(submit_fail=0 malformed=0 "
                    "dropped=0) lifecycle:(submit_fail=1 malformed=0 "
                    "dropped=2) copy:(submit_fail=3 malformed=4 "
                    "dropped=5)")


def test_parse_detail_loss_accepts_first_unknown_copy():
    for name in ("SLOT_READ", "MASK_READ", "BOUNDS",
                 "LAYOUT", "SHIFT"):
        reason = _loss_text() + \
            "; first unknown copy: " + name
        parsed = km.parse_detail_loss(reason)
        assert parsed["total"] == 0
        assert parsed["first_unknown_copy"] == name
        assert parsed["liveness_suffix"] is None


def test_parse_detail_loss_accepts_hooks_silent():
    for equation in ("attempt->map", "map->copy",
                     "copy->map", "unmap->copy",
                     "copy->unmap"):
        reason = _loss_text() + \
            "; hooks silent: %s (100 > 80)" % equation
        parsed = km.parse_detail_loss(reason)
        assert parsed["total"] == 0
        assert parsed["first_unknown_copy"] is None
        assert parsed["liveness_suffix"] == \
            "; hooks silent: %s (100 > 80)" % equation


def test_parse_detail_loss_accepts_liveness_unverified():
    for equation in ("attempt->map", "map->copy",
                     "copy->map", "unmap->copy",
                     "copy->unmap"):
        reason = _loss_text() + \
            "; %s liveness unverified (100 vs 100)" % equation
        parsed = km.parse_detail_loss(reason)
        assert parsed["total"] == 0
        assert parsed["first_unknown_copy"] is None
        assert parsed["liveness_suffix"] == \
            "; %s liveness unverified (100 vs 100)" % equation


def test_parse_detail_loss_accepts_missing_copies():
    note = "; copies missing, loss unknown (map->copy)"
    live = "; attempt->map liveness unverified (10 vs 0)"
    parsed = km.parse_detail_loss(_loss_text() + live + note)
    assert parsed["liveness_suffix"] == live
    with pytest.raises(ValueError):
        km.parse_detail_loss(_loss_text() + note + live)


def test_parse_detail_loss_accepts_copy_needs_lifecycle():
    parsed = km.parse_detail_loss(_loss_text() + _SUFFIX_COPY_NLC)
    assert parsed["total"] == 0
    assert parsed["liveness_suffix"] == _SUFFIX_COPY_NLC


def test_parse_detail_loss_accepts_combined_suffixes():
    reason = _loss_text() + _SUFFIX_FIRST + _SUFFIX_UNVERIFIED
    parsed = km.parse_detail_loss(reason)
    assert parsed["first_unknown_copy"] == "LAYOUT"
    assert parsed["liveness_suffix"] == _SUFFIX_UNVERIFIED
    reason = _loss_text() + _SUFFIX_FIRST + _SUFFIX_SILENT
    parsed = km.parse_detail_loss(reason)
    assert parsed["first_unknown_copy"] == "LAYOUT"
    assert parsed["liveness_suffix"] == _SUFFIX_SILENT


def test_parse_detail_loss_accepts_channels():
    reason = _loss_text() + _SUFFIX_CHANNELS
    parsed = km.parse_detail_loss(reason)
    assert parsed["channels"] == {
        "attempt": {"submit_fail": 0, "malformed": 0,
                    "dropped": 0},
        "lifecycle": {"submit_fail": 1, "malformed": 0,
                      "dropped": 2},
        "copy": {"submit_fail": 3, "malformed": 4,
                 "dropped": 5},
    }
    reason = _loss_text() + _SUFFIX_CHANNELS + _SUFFIX_FIRST
    parsed = km.parse_detail_loss(reason)
    assert parsed["channels"]["copy"]["dropped"] == 5
    assert parsed["first_unknown_copy"] == "LAYOUT"
    reason = _loss_text()
    assert km.parse_detail_loss(reason)["channels"] is None


def _lc_channels(submit=0):
    return ("; channels attempt:(submit_fail=0 malformed=0 dropped=0) "
            "lifecycle:(submit_fail=%d malformed=0 dropped=0)" % submit)


def _prov_session(reason, status, loss, prov):
    return {
        "quality": {"detail": {"status": status, "loss_count": loss,
                               "reason": reason}},
        "environment": {"evidence": [
            {"source": name, "interpretation": str(val)}
            for name, val in prov.items()]},
    }


def _zero_triggers():
    return {"lifecycle.mv_map_result_misses": 0,
            "lifecycle.mv_map_enter_misses": 0,
            "lifecycle.mv_map_outer_misses": 0,
            "lifecycle.mv_unmap_misses": 0,
            "lifecycle.mv_release_misses": 0}


def test_parse_detail_loss_accepts_conceal_label():
    reason = _loss_text() + _lc_channels() + "; " + km.CONCEAL_LABEL
    parsed = km.parse_detail_loss(reason)
    assert parsed["conceal"] is True
    assert parsed["lower_bound"] is False
    assert km.parse_detail_loss(_loss_text())["conceal"] is False


def test_parse_detail_loss_rejects_misordered_conceal_label():
    reason = _loss_text() + "; " + km.CONCEAL_LABEL + _lc_channels()
    with pytest.raises(ValueError):
        km.parse_detail_loss(reason)


def _labeled(reason):
    return reason + "; " + km.CONCEAL_LABEL


def test_check_conceal_label_admitted_requires_label():
    # Always-label: admitted lifecycle without the label
    # fails even at zero triggers.
    reason = _loss_text() + _lc_channels()
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0",
                            _zero_triggers())
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "lacks the lower-bound label" in fails[0]


def test_check_conceal_label_passes_labeled_quiet():
    # Zero triggers with the label is the normal quiet
    # case, not over-voiding.
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0",
                            _zero_triggers())
    assert km.check_conceal_label(session, loss, True) == []


def test_check_conceal_label_passes_labeled_triggers():
    reason = _labeled(_loss_text(recursion_missed=7)
                      + _lc_channels())
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_result_misses"] = 7
    session = _prov_session(reason, "partial", "7", prov)
    assert km.check_conceal_label(session, loss, True) == []


def test_check_conceal_label_rejects_complete_with_label():
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "complete_for_scope", "0",
                            _zero_triggers())
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "without partial status" in fails[0]


def test_check_conceal_label_label_needs_breakdown():
    # Provenance without the breakdown is inconsistent:
    # the collector emits them jointly.
    reason = _labeled(_loss_text())
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_enter_misses"] = 2
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "without lifecycle breakdown" in fails[0]


def test_check_conceal_label_label_needs_provenance():
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    prov = {"lifecycle.mv_map_result_misses": 0,
            "lifecycle.mv_map_enter_misses": 0}
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "without lifecycle provenance" in fails[0]


def test_check_conceal_label_breakdown_needs_label():
    # Partial evidence without the label fails, even with
    # a complete triple.
    reason = _loss_text() + _lc_channels()
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0",
                            _zero_triggers())
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "lacks the lower-bound label" in fails[0]


def test_check_conceal_label_provenance_needs_label():
    # The P1-3 case: admitted lifecycle with provenance
    # but no breakdown and no label fails instead of
    # passing silently.
    reason = _loss_text()
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_outer_misses"] = 3
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "lacks the lower-bound label" in fails[0]


def test_check_conceal_label_fails_fully_dark_admitted():
    # No breakdown, no provenance, no label on an
    # admitted run fails: records can exist without any
    # of it, so there is no fully-dark exception.
    reason = _loss_text()
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0", {})
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "lacks the lower-bound label" in fails[0]


def test_check_conceal_label_submit_unavailable_fails():
    chans = ("; channels attempt:(submit_fail=0 malformed=0 "
             "dropped=0) lifecycle:(submit_fail=unavailable "
             "malformed=0 dropped=0)")
    reason = _labeled(_loss_text() + chans)
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0",
                            _zero_triggers())
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "unverifiable" in fails[0]


def test_check_conceal_label_unparseable_provenance_fails():
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_result_misses"] = "many"
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "unparseable" in fails[0]


def test_canonical_u64_accepts_plain_decimal():
    assert km.canonical_u64("0") == 0
    assert km.canonical_u64("7") == 7
    assert km.canonical_u64("18446744073709551615") == 2 ** 64 - 1


def test_canonical_u64_rejects_noncanonical():
    for raw in ("", " 12", "12 ", "+12", "-1", "007", "0x10",
                "1_000", "18446744073709551616", "99999999999999999999",
                "12.0", "nan", None, 12, 12.0, True, b"12"):
        assert km.canonical_u64(raw) is None, repr(raw)


def test_check_conceal_label_rejects_padded_trigger():
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_enter_misses"] = " 2"
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "unparseable" in fails[0]


def test_check_conceal_label_unmap_only_is_lifecycle_evidence():
    # Unmap provenance alone counts as lifecycle
    # evidence: without admission it fails, and with
    # admission but nothing else it needs the label.
    reason = _loss_text()
    loss = km.parse_detail_loss(reason)
    prov = {"lifecycle.mv_unmap_misses": 0}
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(session, loss, False)
    assert len(fails) == 1
    assert "without admitted lifecycle" in fails[0]
    fails = km.check_conceal_label(session, loss, True)
    assert len(fails) == 1
    assert "lacks the lower-bound label" in fails[0]


def test_check_conceal_label_provenance_covers_bpftool():
    # Provenance at the bpftool high (map 6 over
    # [1000,2000)) passes the cross-check.
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_result_misses"] = 6
    session = _prov_session(reason, "partial", "0", prov)
    assert km.check_conceal_label(
        session, loss, True, _miss_snaps(), 1000, 2000) == []


def test_check_conceal_label_provenance_below_bpftool_fails():
    # Provenance below the bpftool high understates real
    # misses and fails.
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    prov = dict(_zero_triggers())
    prov["lifecycle.mv_map_result_misses"] = 5
    session = _prov_session(reason, "partial", "0", prov)
    fails = km.check_conceal_label(
        session, loss, True, _miss_snaps(), 1000, 2000)
    assert len(fails) == 1
    assert "below bpftool 6" in fails[0]


def test_check_conceal_label_skips_without_miss_samples():
    # Without bpftool samples the cross-check stays out
    # (other checks fail those rows).
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0",
                            _zero_triggers())
    assert km.check_conceal_label(session, loss, True) == []


def test_check_conceal_label_skips_unadmitted():
    reason = _loss_text()
    loss = km.parse_detail_loss(reason)
    session = {"quality": {"detail": {"status": "complete_for_scope",
                                      "loss_count": "0",
                                      "reason": reason}}}
    assert km.check_conceal_label(session, loss, False) == []


def test_check_conceal_label_evidence_without_admission_fails():
    reason = _labeled(_loss_text() + _lc_channels())
    loss = km.parse_detail_loss(reason)
    session = _prov_session(reason, "partial", "0",
                            _zero_triggers())
    fails = km.check_conceal_label(session, loss, False)
    assert len(fails) == 1
    assert "without admitted lifecycle" in fails[0]


def test_check_conceal_label_skips_null_loss():
    session = {"quality": {"detail": {"status": "partial",
                                      "loss_count": None,
                                      "reason": "Detail loss unknown"}}}
    assert km.check_conceal_label(session, None, True) == []


def test_parse_detail_loss_accepts_matrix_shapes():
    numeric = ("detail loss 0 (submit_fail=(0) malformed=(0) "
               "dropped=(0) recursion_missed=(0) "
               "size_omitted=(0) duration_omitted=(0) "
               "signal_omitted=(0) rejected=(0) "
               "write_failed=(0)); map->copy liveness "
               "unverified (22464 vs 22464)")
    parsed = km.parse_detail_loss(numeric)
    assert parsed["total"] == 0
    assert parsed["liveness_suffix"] == \
        "; map->copy liveness unverified (22464 vs 22464)"


def test_parse_detail_loss_rejects_unknown_suffix():
    for tail in ("; something else",
                 "; hooks silent",
                 "; hooks silent: map->copy (100 vs 80)",
                 "; map->copy liveness unverified (100 > 100)",
                 "; map->bogus liveness unverified (1 vs 1)",
                 "; hooks silent: map->bogus (2 > 1)",
                 "; first unknown copy: REASON_7",
                 "; first unknown copy: layout",
                 "; first unknown copy: LAYOUT; "
                 "first unknown copy: SHIFT",
                 _SUFFIX_UNVERIFIED + _SUFFIX_FIRST,
                 _SUFFIX_SILENT + _SUFFIX_UNVERIFIED,
                 _SUFFIX_UNVERIFIED + " ",
                 _SUFFIX_UNVERIFIED + "; map->copy "
                 "liveness unverified (1 vs 1)"):
        with pytest.raises(ValueError):
            km.parse_detail_loss(_loss_text() + tail)


_SUFFIX_LOWER = "; attempt loss counts are a lower bound before 6.7"


def test_parse_detail_loss_accepts_lower_bound_suffix():
    parsed = km.parse_detail_loss(_loss_text() + _SUFFIX_LOWER)
    assert parsed["total"] == 0
    assert parsed["liveness_suffix"] is None
    assert parsed["lower_bound"] is True
    parsed = km.parse_detail_loss(
        _loss_text() + _SUFFIX_FIRST + _SUFFIX_UNVERIFIED
        + _SUFFIX_LOWER)
    assert parsed["first_unknown_copy"] == "LAYOUT"
    assert parsed["liveness_suffix"] == _SUFFIX_UNVERIFIED
    assert parsed["lower_bound"] is True
    parsed = km.parse_detail_loss(_loss_text())
    assert parsed["lower_bound"] is False
    parsed = km.parse_detail_loss_unknown(
        _BUSY_UNKNOWN + _SUFFIX_LOWER)
    assert parsed["lower_bound"] is True


def test_parse_detail_loss_rejects_misplaced_lower_bound():
    for tail in (_SUFFIX_LOWER + _SUFFIX_FIRST,
                 _SUFFIX_LOWER + _SUFFIX_UNVERIFIED,
                 _SUFFIX_LOWER + _SUFFIX_LOWER,
                 "; attempt loss counts are a lower bound",
                 "; Attempt loss counts are a lower bound "
                 "before 6.7"):
        with pytest.raises(ValueError):
            km.parse_detail_loss(_loss_text() + tail)


def test_recovered_from_session():
    session = {"environment": {"evidence": [
        {"type": "provenance", "source": "copy.recovered",
         "interpretation": "12398"}]}}
    assert km.recovered_from_session(session) == 12398


def test_recovered_missing_fails():
    with pytest.raises(ValueError):
        km.recovered_from_session({"environment": {"evidence": []}})


def _miss_snaps():
    return km.parse_miss_samples([
        (500, []),
        (1200, [{"name": "fentry_vmlinux_swiotlb_bounce_4",
                 "recursion_misses": 2},
                {"name": "mv_map_result", "recursion_misses": 1},
                {"name": "mv_bounce", "recursion_misses": 3}]),
        (1800, [{"name": "fentry_vmlinux_swiotlb_bounce_4",
                 "recursion_misses": 8},
                {"name": "mv_map_result", "recursion_misses": 5},
                {"name": "mv_bounce", "recursion_misses": 8}]),
        (2200, [{"name": "fentry_vmlinux_swiotlb_bounce_4",
                 "recursion_misses": 10},
                {"name": "mv_map_result", "recursion_misses": 6},
                {"name": "mv_bounce", "recursion_misses": 10},
                {"name": "mv_bounce_exit", "recursion_misses": 4}]),
    ])


def _count_samples():
    full = {"tp": 13000, "map": 13000, "unmap": 13000, "rel": 13000,
            "copy": 25990, "syncc": 13000, "syncd": 0}
    zero = {key: 0 for key in full}
    return [(900, dict(zero)), (1000, dict(zero)),
            (2000, dict(full)), (2100, dict(full))]


def _loss(**over):
    base = {"submit_fail": 0, "malformed": 0, "dropped": 0,
            "recursion_missed": 0, "size_omitted": 0,
            "duration_omitted": 0, "signal_omitted": 0,
            "rejected": 0, "write_failed": 0}
    base.update(over)
    base["total"] = sum(base[key] for key in km.TRANSPORT_KEYS) \
        + base["recursion_missed"] + sum(base[key] for key in
                                         km.POST_LATCH_KEYS)
    return base


def _persisted7():
    return {"bounce_attempt": 13000, "map_result": 12994,
            "unmap": 13000, "copy": 26000, "sync_request": 13000}


_CHANNELS5 = ["attempt", "map", "unmap", "copy", "sync"]


def test_miss_interval_matches_count_math():
    miss = _miss_snaps()
    assert km.miss_interval(
        miss, 1000, 2000, ["mv_map_result"]) == (4, 6)
    assert km.miss_interval(
        miss, 1000, 2000,
        ["fentry_vmlinux_swiotlb_bounce"]) == (6, 10)


def test_miss_interval_missing_program_is_zero():
    miss = _miss_snaps()
    assert km.miss_interval(miss, 1000, 2000, ["mv_unmap"]) == (0, 0)


def test_miss_interval_survives_unload():
    miss = km.parse_miss_samples([
        (500, []),
        (1200, [{"name": "mv_map_result",
                 "recursion_misses": 1}]),
        (1800, [{"name": "mv_map_result",
                 "recursion_misses": 5}]),
        (2200, []),
    ])
    assert km.miss_interval(miss, 1000, 2000,
                            ["mv_map_result"]) == (4, 5)


def test_miss_interval_backwards_counters_fail():
    miss = km.parse_miss_samples([
        (500, [{"name": "mv_map_result",
                "recursion_misses": 9}]),
        (1200, [{"name": "mv_map_result",
                 "recursion_misses": 1}]),
        (1800, [{"name": "mv_map_result",
                 "recursion_misses": 9}]),
        (2200, []),
    ])
    with pytest.raises(km.OracleError):
        km.miss_interval(miss, 1000, 2000, ["mv_map_result"])


def test_prewindow_misses_excluded():
    miss = km.parse_miss_samples([
        (500, [{"name": "mv_map_result",
                "recursion_misses": 100}]),
        (1200, [{"name": "mv_map_result",
                 "recursion_misses": 100}]),
        (1800, [{"name": "mv_map_result",
                 "recursion_misses": 100}]),
        (2200, [{"name": "mv_map_result",
                 "recursion_misses": 100}]),
    ])
    assert km.miss_interval(miss, 1000, 2000,
                            ["mv_map_result"]) == (0, 0)


def test_channel_bounds_add_bracketed_misses():
    lo, hi = km.channel_bounds(_count_samples(), _miss_snaps(),
                               1000, 2000, "copy")
    assert (lo, hi) == (25996, 26000)
    lo, hi = km.channel_bounds(_count_samples(), _miss_snaps(),
                               1000, 2000, "map")
    assert (lo, hi) == (13000, 13000)


def test_copy_allowance_subtracts_recovered():
    assert km.channel_allowance(_miss_snaps(), 1000, 2000, "copy",
                                0, 10, 0) == 0
    assert km.channel_allowance(_miss_snaps(), 1000, 2000, "copy",
                                0, 4, 0) == 6


def test_copy_allowance_counts_deferrals():
    # bounce_hi 10, recovered 10, deferred 3: the three
    # outstanding deferrals still explain shortfall.
    assert km.channel_allowance(_miss_snaps(), 1000, 2000, "copy",
                                0, 10, 3) == 3


def _copy100_samples():
    zero = {"copy": 0}
    full = {"copy": 100}
    return [(900, dict(zero)), (1000, dict(zero)),
            (2000, dict(full)), (2100, dict(full))]


def _empty_miss():
    return km.parse_miss_samples(
        [(500, []), (1200, []), (1800, []), (2200, [])])


def test_decide_copy_deferral_covers_shortfall():
    # 99 of 100 copies, one unrecovered deferral, zero
    # transport or entry misses: the deferral is a reported
    # miss, so the row covers; without it, it cannot.
    loss = _loss(recursion_missed=1)
    per, overall, failed, _ = km.decide_channels(
        {"copy": 99}, _copy100_samples(), _empty_miss(),
        1000, 2000, ["copy"], loss, 1, 0, 1)
    assert not failed, per
    assert overall == "SHORT-COVERED"
    assert per["copy"].startswith("SHORT-COVERED")
    per, overall, failed, _ = km.decide_channels(
        {"copy": 99}, _copy100_samples(), _empty_miss(),
        1000, 2000, ["copy"], loss, 1, 0, 0)
    assert failed, per
    assert overall == "SHORT-UNCOVERED"


def test_decide_busy_missing_deferred_is_unproven():
    session = _busy2_session()
    session["environment"]["evidence"] = [
        item for item in session["environment"]["evidence"]
        if item.get("source") != "copy.deferred"]
    per, overall, failed, _ = _busy2_decide(session=session)
    assert failed, per
    assert overall == "CLAIM-UNPROVEN"


def _map110_unmap100_samples():
    zero = {"map": 0, "unmap": 0, "rel": 0}
    full = {"map": 110, "unmap": 100, "rel": 110}
    return [(900, dict(zero)), (1000, dict(zero)),
            (2000, dict(full)), (2100, dict(full))]


def test_unmap_synth_relief_bounds_hidden_cleanups():
    assert km.unmap_synth_relief(
        _map110_unmap100_samples(), _empty_miss(),
        1000, 2000) == 10


def test_unmap_synth_relief_covers_carry_in():
    # F9: ten hidden cleanups consuming pre-window inners
    # (map == unmap in-window, releases above both) still
    # relieve: the release count bounds hidden cleanups
    # however old the consumed inner is.
    zero = {"map": 0, "unmap": 0, "rel": 0}
    full = {"map": 100, "unmap": 100, "rel": 110}
    samples = [(900, dict(zero)), (1000, dict(zero)),
               (2000, dict(full)), (2100, dict(full))]
    assert km.unmap_synth_relief(
        samples, _empty_miss(), 1000, 2000) == 10


def test_decide_unmap_synth_within_relief_passes():
    # Ten failed maps released hidden from the hooked unmap:
    # record's 105 cleanups sit above the oracle 100 but
    # inside the map-anchored relief; 111 still over-reports.
    loss = _loss()
    per, overall, failed, info = km.decide_channels(
        {"map_result": 110, "unmap": 105},
        _map110_unmap100_samples(), _empty_miss(),
        1000, 2000, ["map", "unmap"], loss, 0, 0, 0)
    assert not failed, per
    assert overall == "EXACT"
    assert info["reliefs"]["unmap"] == 10
    per, _, failed, _ = km.decide_channels(
        {"map_result": 110, "unmap": 111},
        _map110_unmap100_samples(), _empty_miss(),
        1000, 2000, ["map", "unmap"], loss, 0, 0, 0)
    assert failed, per
    assert per["unmap"].startswith("MORE THAN ORACLE")


def test_decide_busy_unmap_synth_within_relief_passes():
    base = {"tp": 10000, "map": 10000, "unmap": 10000, "rel": 10000,
            "copy": 20000, "syncc": 10000, "syncd": 0}
    end = {"tp": 12500, "map": 12500, "unmap": 12490, "rel": 12500,
           "copy": 25000, "syncc": 12500, "syncd": 0}
    samples = [(4000000000, dict(base)),
               (5000000000, dict(base)),
               (23000000000, dict(end)),
               (24000000000, dict(end))]
    persisted = _busy2_persisted()
    persisted["unmap"] = 2495
    per, overall, failed, _ = _busy2_decide(
        persisted=persisted, samples=samples)
    assert not failed, per
    assert overall == "EXACT"
    assert per["unmap"] == "EXACT (2495 in 2490..2500)"


def test_parse_miss_samples_malformed_counter_fails():
    for bad in ("50", 50.0, True, -1, {"n": 1}, [50]):
        with pytest.raises(km.OracleError):
            km.parse_miss_samples([
                (500, []), (1200, []), (1800, []),
                (2200, [{"name": "mv_unmap",
                         "recursion_misses": bad}]),
            ])


def test_parse_miss_samples_missing_counter_reads_zero():
    miss = km.parse_miss_samples([
        (500, []), (1200, [{"name": "mv_unmap"}]),
        (1800, []), (2200, []),
    ])
    assert miss[1][1] == {"mv_unmap": 0}


def test_parse_miss_samples_null_counter_fails():
    # F9: a present null is corrupt evidence (bpftool
    # emits u64s), never a zero.
    with pytest.raises(km.OracleError):
        km.parse_miss_samples([
            (500, []), (1200, []), (1800, []),
            (2200, [{"name": "mv_unmap",
                     "recursion_misses": None}]),
        ])


def test_parse_miss_samples_nondict_entry_fails():
    # F9: a non-object entry fails instead of raising
    # AttributeError off the guard rails.
    with pytest.raises(km.OracleError):
        km.parse_miss_samples([
            (500, []), (1200, []), (1800, []),
            (2200, ["mv_unmap"]),
        ])


def test_miss_interval_clamped_backward_fails():
    # 50 then 40 while present: the old summed clamp
    # returned (0, 50) and hid the backwards counter.
    miss = km.parse_miss_samples([
        (500, []),
        (1200, [{"name": "mv_unmap",
                 "recursion_misses": 50}]),
        (1800, [{"name": "mv_unmap",
                 "recursion_misses": 40}]),
        (2200, [{"name": "mv_unmap",
                 "recursion_misses": 40}]),
    ])
    with pytest.raises(km.OracleError):
        km.miss_interval(miss, 1000, 2000, ["mv_unmap"])


def test_miss_interval_unload_keeps_proven_misses():
    # A unloads (50, then missing) while B gains 0 -> 30:
    # per-program clamping keeps B's proven 30 instead of
    # letting A's unload eat it through the summed clamp.
    miss = km.parse_miss_samples([
        (500, [{"name": "mv_unmap",
                "recursion_misses": 50}]),
        (1200, [{"name": "mv_unmap",
                 "recursion_misses": 50}]),
        (1800, [{"name": "mv_bounce",
                 "recursion_misses": 30}]),
        (2200, [{"name": "mv_bounce",
                 "recursion_misses": 30}]),
    ])
    assert km.miss_interval(
        miss, 1000, 2000, ["mv_unmap", "mv_bounce"]) == (30, 30)


def test_miss_interval_reload_lower_fails():
    # Present, unloaded, then present lower: the cumulative
    # chain broke, so the evidence is corrupt.
    miss = km.parse_miss_samples([
        (500, [{"name": "mv_unmap",
                "recursion_misses": 50}]),
        (1200, []),
        (1800, [{"name": "mv_unmap",
                 "recursion_misses": 40}]),
        (2200, [{"name": "mv_unmap",
                 "recursion_misses": 40}]),
    ])
    with pytest.raises(km.OracleError):
        km.miss_interval(miss, 1000, 2000, ["mv_unmap"])


def _set_snap_miss(ev, idx, name, value):
    snaps = []
    for stamp, text in ev["miss_snaps"]:
        snaps.append((stamp, json.loads(text)))
    for prog in snaps[idx][1]:
        if prog.get("name") == name:
            prog["recursion_misses"] = value
    ev["miss_snaps"] = [(stamp, json.dumps(progs))
                        for stamp, progs in snaps]


def test_evaluate_malformed_miss_counter_fails_progs():
    ev = _ev_pass()
    _set_snap_miss(ev, 1, "mv_map_result", "xx")
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    check = _check(rec, "progs_complete")
    assert not check["ok"] and "malformed" in check["detail"]


def test_evaluate_backward_miss_counter_fails_row():
    ev = _ev_pass()
    _set_snap_miss(ev, 2, "mv_map_result", 0)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "channels")["ok"]


def test_map_allowance_is_bpftool_plus_transport():
    assert km.channel_allowance(_miss_snaps(), 1000, 2000, "map",
                                0, 0, 0) == 6
    assert km.channel_allowance(_miss_snaps(), 1000, 2000, "map",
                                3, 0, 0) == 9


def test_exit_misses_grant_no_allowance():
    miss = km.parse_miss_samples([
        (500, []), (1200, []), (1800, []),
        (2200, [{"name": "mv_bounce_exit",
                 "recursion_misses": 1687}]),
    ])
    assert km.channel_allowance(miss, 1000, 2000, "copy",
                                0, 0, 0) == 0


def test_outer_misses_grant_no_unmap_allowance():
    miss = km.parse_miss_samples([
        (500, []), (1200, []), (1800, []),
        (2200, [{"name": "mv_map_enter",
                 "recursion_misses": 1687},
                {"name": "mv_map_outer",
                 "recursion_misses": 1687}]),
    ])
    assert km.channel_allowance(miss, 1000, 2000, "unmap",
                                0, 0, 0) == 0


def test_decide_full_row_short_covered():
    loss = _loss(recursion_missed=6)
    per, overall, failed, info = km.decide_channels(
        _persisted7(), _count_samples(), _miss_snaps(), 1000, 2000,
        _CHANNELS5, loss, 6, 10, 0)
    assert not failed, per
    assert overall == "SHORT-COVERED"
    assert per["map"].startswith("SHORT-COVERED")
    assert per["attempt"].startswith("EXACT")
    assert per["copy"].startswith("EXACT")
    assert info["shortfalls"]["map"] == 6


def test_decide_exact_row_passes():
    persisted = {"bounce_attempt": 13000, "map_result": 13000,
                 "unmap": 13000, "copy": 26000,
                 "sync_request": 13000}
    loss = _loss()
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), _miss_snaps(), 1000, 2000,
        _CHANNELS5, loss, 0, 10, 0)
    assert not failed, per
    assert overall == "EXACT"


def test_decide_huge_reported_loss_does_not_cover():
    loss = _loss(recursion_missed=10 ** 9)
    per, overall, failed, _ = km.decide_channels(
        {}, _count_samples(), _miss_snaps(), 1000, 2000,
        ["attempt"], loss, 10 ** 9, 0, 0)
    assert failed
    assert overall == "SHORT-UNCOVERED"


def test_decide_cross_channel_cover_fails():
    persisted = {"unmap": 12994}
    loss = _loss(recursion_missed=6)
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), _miss_snaps(), 1000, 2000,
        ["unmap"], loss, 6, 0, 0)
    assert failed, per
    assert per["unmap"].startswith("SHORT-UNCOVERED")


def test_decide_overreported_loss_fails():
    persisted = {"bounce_attempt": 13000, "map_result": 13000,
                 "unmap": 13000, "copy": 26000,
                 "sync_request": 13000}
    loss = _loss(recursion_missed=12404)
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), _miss_snaps(), 1000, 2000,
        _CHANNELS5, loss, 12404, 10, 0)
    assert failed, per


def test_decide_post_latch_omits_cover_shortfall():
    # Declared in-window omits join the strict lower-bound allowance.
    persisted = {"bounce_attempt": 12994}
    loss = _loss(size_omitted=6)
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), _miss_snaps(), 1000, 2000,
        ["attempt"], loss, 6, 0, 0)
    assert not failed, per
    assert overall == "SHORT-COVERED"
    assert per["attempt"].startswith("SHORT-COVERED")


def test_decide_total_shortfall_bounded_by_raw():
    # F2: the pooled rule reads the raw bpftool recursion
    # identity, not the reported (unmap-netted) sum. A
    # shortfall of 20 with raw misses of 20 passes even
    # though the report claims only 6.
    persisted = {"bounce_attempt": 12990, "map_result": 12990}
    loss = _loss(recursion_missed=6)
    miss = km.parse_miss_samples([
        (500, []), (1200, []), (1800, []),
        (2200, [{"name": "mv_swiotlb_attempt",
                 "recursion_misses": 10},
                {"name": "mv_map_result",
                 "recursion_misses": 10}]),
    ])
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), miss, 1000, 2000,
        ["attempt", "map"], loss, 6, 0, 0)
    assert not failed, per
    assert overall == "SHORT-COVERED"


def test_decide_total_raw_backwards_counter_oracle_fails():
    # F2-R2: corrupt counters in an uncovered program fail
    # the row as ORACLE-FAIL instead of raising out of the
    # pooled raw block. The attempt channel never reads
    # mv_map_result, but the raw identity does.
    persisted = {"bounce_attempt": 13000}
    loss = _loss()
    miss = km.parse_miss_samples([
        (500, []),
        (1200, [{"name": "mv_map_result",
                 "recursion_misses": 50}]),
        (1800, [{"name": "mv_map_result",
                 "recursion_misses": 40}]),
        (2200, []),
    ])
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), miss, 1000, 2000,
        ["attempt"], loss, 0, 0, 0)
    assert failed, per
    assert overall is None
    assert per["attempt"].startswith("ORACLE-FAIL")


def test_decide_total_shortfall_raw_bound_fails():
    # F2 control: per-channel covered (6 <= 5 + 1 transport
    # each) but the pooled shortfall of 12 exceeds raw 10 +
    # transport 1, so the total rule fails.
    persisted = {"bounce_attempt": 12994, "map_result": 12994}
    loss = _loss(submit_fail=1, recursion_missed=50)
    miss = km.parse_miss_samples([
        (500, []), (1200, []), (1800, []),
        (2200, [{"name": "mv_swiotlb_attempt",
                 "recursion_misses": 5},
                {"name": "mv_map_result",
                 "recursion_misses": 5}]),
    ])
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), miss, 1000, 2000,
        ["attempt", "map"], loss, 6, 0, 0)
    assert failed, per
    assert overall == "SHORT-UNCOVERED"


def test_decide_total_shortfall_counts_size_omits():
    # Declared in-window omits join the strict lower-bound allowance.
    samples = [(900, {"copy": 0}), (1000, {"copy": 0}),
               (2000, {"copy": 1000}), (2100, {"copy": 1000})]
    miss = km.parse_miss_samples([
        (500, []), (1200, []),
        (1800, [{"name": "mv_bounce",
                 "recursion_misses": 100}]),
        (2200, []),
    ])
    loss = _loss(size_omitted=100)
    per, overall, failed, _ = km.decide_channels(
        {"copy": 900}, samples, miss, 1000, 2000,
        ["copy"], loss, 100, 0, 0)
    assert not failed, per
    assert overall == "SHORT-COVERED"


def test_decide_total_shortfall_sums_misses_and_omits():
    # Declared in-window omits join the strict lower-bound allowance.
    samples = [(900, {"map": 0, "unmap": 0, "rel": 0}),
               (1000, {"map": 0, "unmap": 0, "rel": 0}),
               (2000, {"map": 100, "unmap": 100, "rel": 100}),
               (2100, {"map": 100, "unmap": 100, "rel": 100})]
    miss = km.parse_miss_samples([
        (500, []), (1200, []),
        (1800, [{"name": "mv_map_result",
                 "recursion_misses": 5},
                {"name": "mv_unmap",
                 "recursion_misses": 5}]),
        (2200, []),
    ])
    loss = _loss(recursion_missed=5, size_omitted=5)
    per, overall, failed, _ = km.decide_channels(
        {"map_result": 95, "unmap": 95}, samples, miss, 1000,
        2000, ["map", "unmap"], loss, 10, 0, 0)
    assert not failed, per
    assert overall == "SHORT-COVERED"


def test_decide_exact_voided_by_liveness_suffix():
    persisted = {"bounce_attempt": 13000, "map_result": 13000,
                 "unmap": 13000, "copy": 26000,
                 "sync_request": 13000}
    for tail in (_SUFFIX_SILENT, _SUFFIX_UNVERIFIED,
                 _SUFFIX_COPY_NLC):
        per, overall, failed, _ = km.decide_channels(
            persisted, _count_samples(), _miss_snaps(),
            1000, 2000, _CHANNELS5, _loss(), 0, 10, 0,
            liveness_suffix=tail)
        assert failed, per
        assert overall == "LIVENESS-UNPROVEN"
        assert per["copy"].startswith("EXACT-UNPROVEN"), per
        assert tail[2:] in per["copy"], per


def test_decide_short_covered_stands_with_liveness_suffix():
    loss = _loss(recursion_missed=6)
    per, overall, failed, _ = km.decide_channels(
        _persisted7(), _count_samples(), _miss_snaps(),
        1000, 2000, _CHANNELS5, loss, 6, 10, 0,
        liveness_suffix=_SUFFIX_UNVERIFIED)
    assert failed, per
    assert overall == "LIVENESS-UNPROVEN"
    assert per["map"].startswith("SHORT-COVERED"), per
    assert per["attempt"].startswith("EXACT-UNPROVEN"), per


def test_decide_first_unknown_copy_keeps_exact():
    persisted = {"bounce_attempt": 13000, "map_result": 13000,
                 "unmap": 13000, "copy": 26000,
                 "sync_request": 13000}
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), _miss_snaps(), 1000, 2000,
        _CHANNELS5, _loss(), 0, 10, 0, liveness_suffix=None)
    assert not failed, per
    assert overall == "EXACT"


def test_decide_more_than_oracle_fails():
    persisted = {"bounce_attempt": 13001}
    loss = _loss()
    per, overall, failed, _ = km.decide_channels(
        persisted, _count_samples(), _miss_snaps(), 1000, 2000,
        ["attempt"], loss, 0, 0, 0)
    assert failed
    assert per["attempt"].startswith("MORE THAN ORACLE")


def test_decide_missing_oracle_key_fails():
    samples = [(900, {"tp": 0}), (1000, {"tp": 0}),
               (2000, {"tp": 100}), (2100, {"tp": 100})]
    loss = _loss()
    per, overall, failed, _ = km.decide_channels(
        {"map_result": 100}, samples, _miss_snaps(), 1000, 2000,
        ["map"], loss, 0, 0, 0)
    assert failed
    assert overall is None


def _split_miss():
    return km.parse_miss_samples([
        (500, []), (1200, []),
        (1800, [{"name": "mv_map_result",
                 "recursion_misses": 5},
                {"name": "mv_unmap",
                 "recursion_misses": 5},
                {"name": "mv_bounce",
                 "recursion_misses": 100}]),
        (2200, []),
    ])


def test_recursion_reported_exact_sum_passes():
    # F2: non-copy 10 net of unmap 5 wants 5 (copy term
    # floors: bounce 100 recovered 100).
    assert km.check_recursion_reported(
        _split_miss(), 1000, 2000, 5, 0, 100) == []


def test_recursion_reported_split_underreport_fails():
    fails = km.check_recursion_reported(
        _split_miss(), 1000, 2000, 4, 0, 100)
    assert len(fails) == 1 and "4" in fails[0] and "5" in fails[0]


def test_recursion_reported_copy_term_counts_unrecovered():
    # F2: 5 net non-copy plus max(0, 100 + 5 - 60) = 50.
    fails = km.check_recursion_reported(
        _split_miss(), 1000, 2000, 49, 5, 60)
    assert fails and "49" in fails[0] and "50" in fails[0]
    assert km.check_recursion_reported(
        _split_miss(), 1000, 2000, 50, 5, 60) == []


def test_recursion_reported_copy_term_floors_at_zero():
    assert km.check_recursion_reported(
        _split_miss(), 1000, 2000, 10, 0, 5000) == []


def test_deferred_from_session():
    session = {"environment": {"evidence": [
        {"type": "provenance", "source": "copy.deferred",
         "interpretation": "7"}]}}
    assert km.deferred_from_session(session) == 7


def test_deferred_missing_fails():
    with pytest.raises(ValueError):
        km.deferred_from_session(
            {"environment": {"evidence": []}})


def test_bracket_gap_at_start_fails():
    samples = [(0, {"tp": 0}), (5 * 10 ** 9, {"tp": 100}),
               (6 * 10 ** 9, {"tp": 100})]
    with pytest.raises(km.OracleError):
        km.bracket_oracle(samples, 3 * 10 ** 9, 6 * 10 ** 9)


def test_bracket_idle_gap_at_end_passes():
    samples = [(0, {"tp": 0}), (10 ** 9, {"tp": 100}),
               (6 * 10 ** 9, {"tp": 100})]
    assert km.oracle_interval(samples, 0, 3 * 10 ** 9, "tp") == (100, 100)


def test_bracket_half_second_gaps_pass():
    assert km.MAX_EDGE_GAP_NS == 10 ** 9
    samples = [(0, {"tp": 0}), (5 * 10 ** 8, {"tp": 10}),
               (15 * 10 ** 8, {"tp": 90}),
               (2 * 10 ** 9, {"tp": 100})]
    before, _, _, _ = km.bracket_oracle(samples, 10 ** 9,
                                         15 * 10 ** 8)
    assert before["tp"] == 10


def test_oracle_interval_clamps_negative_lo():
    samples = [(0, {"tp": 1000}), (10 ** 9, {"tp": 0}),
               (2 * 10 ** 9, {"tp": 0})]
    lo, _ = km.oracle_interval(samples, 0, 2 * 10 ** 9, "tp")
    assert lo == 0


def test_persisted_invariants_nominal_pass():
    attributed = {"attempt": 0, "map": 6, "unmap": 0, "copy": 0,
                  "sync": 0}
    assert km.check_persisted_invariants(_persisted7(),
                                         attributed) == []


def test_persisted_invariants_skew_fails():
    persisted = dict(_persisted7())
    persisted["unmap"] = 12000
    attributed = {"attempt": 0, "map": 6, "unmap": 0, "copy": 0,
                  "sync": 0}
    assert km.check_persisted_invariants(persisted, attributed)


def test_persisted_invariants_unmap_relief_passes():
    # F9: 100 persisted unmaps against 110 maps. The gap
    # of 10 is hidden cleanups record never observed, so
    # the release-oracle relief of 10 covers it; 9 fails.
    # Pairs away from unmap stay strict.
    persisted = {"bounce_attempt": 110, "map_result": 110,
                 "unmap": 100, "sync_request": 110}
    attributed = {"attempt": 0, "map": 0, "unmap": 0,
                  "copy": 0, "sync": 0}
    assert km.check_persisted_invariants(persisted, attributed)
    assert km.check_persisted_invariants(
        persisted, attributed, unmap_relief=10) == []
    assert km.check_persisted_invariants(
        persisted, attributed, unmap_relief=9)
    skewed = dict(persisted)
    skewed["sync_request"] = 100
    assert km.check_persisted_invariants(
        skewed, attributed, unmap_relief=10)


def _leak618_persisted():
    return {"bounce_attempt": 54592, "map_result": 54592,
            "unmap": 53952, "copy": 145792,
            "sync_request": 53952}


def _leak618_attributed():
    return {"attempt": 0, "map": 0, "unmap": 0, "copy": 0,
            "sync": 0}


def test_persisted_invariants_open_mapping_pass():
    assert km.check_persisted_invariants(
        _leak618_persisted(), _leak618_attributed(),
        open_leak=640) == []
    assert km.check_persisted_invariants(
        _leak618_persisted(), _leak618_attributed())
    assert km.check_persisted_invariants(
        _leak618_persisted(), _leak618_attributed(),
        open_leak=639)


def test_oracle_counts_equal_gate():
    bounds = {"attempt": (54592, 54592), "map": (54592, 54592),
              "unmap": (53952, 53952), "sync": (53952, 53952)}
    assert km.oracle_counts_equal(bounds, _leak618_persisted())
    short = dict(bounds)
    short["unmap"] = (53950, 53951)
    assert not km.oracle_counts_equal(short,
                                      _leak618_persisted())
    short = dict(bounds)
    short["sync"] = (53953, 53960)
    assert not km.oracle_counts_equal(short,
                                      _leak618_persisted())
    assert not km.oracle_counts_equal(
        {"attempt": (54592, 54592)}, _leak618_persisted())


def test_oracle_invariants_open_slack():
    bounds = {"attempt": (54592, 54592), "map": (54592, 54592),
              "unmap": (53952, 53952), "sync": (53952, 53952)}
    assert km.check_oracle_invariants(bounds) != []
    assert km.check_oracle_invariants(bounds,
                                      open_leak=640) == []
    assert km.check_oracle_invariants(bounds,
                                      open_leak=639) != []


def test_copy_direction_open_shortfall():
    # 6.18.0 shape: o2b exact, b2o short by the leak.
    assert km.check_copy_direction_counts(
        {"original_to_bounce": 54592,
         "bounce_to_original": 53952},
        108544, 54592, 54592, 54592, 0, 0,
        open_leak=640) == []
    assert km.check_copy_direction_counts(
        {"original_to_bounce": 54592,
         "bounce_to_original": 53951},
        108543, 54592, 54592, 54592, 0, 0,
        open_leak=640) != []
    assert km.check_copy_direction_counts(
        {"original_to_bounce": 54592,
         "bounce_to_original": 53952},
        108544, 54592, 54592, 54592, 0, 0) != []


def test_persisted_copy_ratio_fails():
    # Exact direction split: 12994 read maps need
    # 12994 + 12994 copies (7.3 swiotlb.c:1625,1729).
    maps = 12994
    dirs = {"original_to_bounce": maps,
            "bounce_to_original": maps}
    assert km.check_copy_direction_counts(
        dirs, 2 * maps, maps, maps, maps, 0, 6) == []
    short = {"original_to_bounce": maps,
             "bounce_to_original": 25000 - maps}
    assert km.check_copy_direction_counts(
        short, 25000, maps, maps, maps, 0, 6)


def test_oracle_invariants_overlap_pass():
    bounds = {"attempt": (12800, 13000), "map": (12900, 13100),
              "unmap": (12800, 13000), "copy": (25900, 26100),
              "sync": (12800, 13000)}
    assert km.check_oracle_invariants(bounds) == []


def test_oracle_invariants_disjoint_fails():
    bounds = {"attempt": (12800, 13000), "map": (100, 200),
              "unmap": (12800, 13000), "copy": (25900, 26100),
              "sync": (12800, 13000)}
    assert km.check_oracle_invariants(bounds)


def test_oracle_invariants_unmap_relief_passes():
    # F9: the 110/100 bypass shape. The raw unmap high
    # sits below the map low, but the release-oracle
    # relief of 10 closes the gap; 9 still fails.
    bounds = {"attempt": (110, 110), "map": (110, 110),
              "unmap": (100, 100), "sync": (110, 110)}
    assert km.check_oracle_invariants(bounds) != []
    assert km.check_oracle_invariants(
        bounds, unmap_relief=10) == []
    assert km.check_oracle_invariants(
        bounds, unmap_relief=9) != []


def test_oracle_copy_ratio_fails():
    args = _dir_iv(10000, 3000)
    bad = dict(args[3])
    bad[2] = (100, 200)
    assert km.check_oracle_direction_formulas(
        args[0], args[1], args[2], bad, 0, 0)
    args = _dir_iv(10000, 3000)
    assert km.check_oracle_direction_formulas(
        *args, 0, 0) == []


def test_parse_blockstat_sectors():
    text = "2592 0 20736 120 0 0 0 0 0 0 0 0 0 0 0\n"
    assert km.parse_blockstat(text) == 20736


def test_parse_blockstat_write_sectors():
    text = "2592 0 20736 120 5 0 44032 60 0 0 0 0 0 0 0\n"
    assert km.parse_blockstat_write(text) == 44032
    with pytest.raises(ValueError):
        km.parse_blockstat_write("short")


def test_sectors_nominal_pass():
    ok, detail = km.check_sectors(
        1000000, 1000000 + 640 * 2048,
        2000000, 2000000 + 64 * 2048,
        640 * 1048576, 64 * 1048576)
    assert ok, detail


def test_sectors_no_progress_fails():
    ok, _ = km.check_sectors(1000000, 1000000, 2000000,
                             2000000, 640 * 1048576,
                             64 * 1048576)
    assert not ok


def test_sectors_far_over_expected_fails():
    ok, _ = km.check_sectors(0, 640 * 2048 * 2, 2000000,
                             2000000 + 64 * 2048,
                             640 * 1048576, 64 * 1048576)
    assert not ok


def test_check_sectors_exact_per_device():
    ok, detail = km.check_sectors(0, 640 * 2048, 0,
                                  64 * 2048, 640 * 1048576,
                                  64 * 1048576)
    assert ok, detail
    ok, _ = km.check_sectors(0, 640 * 2048 + 1, 0,
                             64 * 2048, 640 * 1048576,
                             64 * 1048576)
    assert not ok
    ok, _ = km.check_sectors(0, 640 * 2048, 0,
                             64 * 2048 - 1, 640 * 1048576,
                             64 * 1048576)
    assert not ok


def test_check_idle_sides_zeros_pass():
    assert km.check_idle_sides(50, 50, 70, 70) == []


def test_check_idle_sides_activity_fails():
    assert km.check_idle_sides(50, 51, 70, 70)
    assert km.check_idle_sides(50, 50, 70, 71)
    assert km.check_idle_sides(51, 50, 70, 70)


def test_check_idle_sides_unrecorded_fails():
    assert km.check_idle_sides(None, None, None, None)
    assert km.check_idle_sides(50, 50, None, None)


def test_parse_blockstat_v2_idle_sides_optional():
    old = json.dumps(
        {"data": {"dev": "nvme0n1", "read_before": 1,
                  "read_after": 2},
         "scratch": {"dev": "nvme1n1",
                     "write_before": 3,
                     "write_after": 4}})
    assert km.parse_blockstat_v2(old) == (
        "nvme0n1", 1, 2, "nvme1n1", 3, 4,
        None, None, None, None)
    new = json.dumps(
        {"data": {"dev": "nvme0n1", "read_before": 1,
                  "read_after": 2, "write_before": 5,
                  "write_after": 6},
         "scratch": {"dev": "nvme1n1",
                     "write_before": 3,
                     "write_after": 4, "read_before": 7,
                     "read_after": 8}})
    assert km.parse_blockstat_v2(new) == (
        "nvme0n1", 1, 2, "nvme1n1", 3, 4, 5, 6, 7, 8)


_BUSY_UNKNOWN = ("detail loss unknown (drain budget "
                  "exhausted; known: submit_fail=(11478752) "
                  "malformed=(0) dropped=(0) "
                  "recursion_missed=(3218) size_omitted=(0) "
                  "duration_omitted=(0) signal_omitted=(100101) "
                  "rejected=(0) write_failed=(0))")


def _unknown_text(cause="drain budget exhausted", **over):
    vals = {key: over.get(key, 0) for key in _LOSS_KEYS}
    parts = " ".join("%s=(%d)" % (key, vals[key])
                     for key in _LOSS_KEYS)
    return "detail loss unknown (%s; known: %s)" % (
        cause, parts)


def test_parse_detail_loss_unknown_shape():
    parsed = km.parse_detail_loss_unknown(_BUSY_UNKNOWN)
    assert parsed["cause"] == "drain budget exhausted"
    assert parsed["submit_fail"] == 11478752
    assert parsed["recursion_missed"] == 3218
    assert parsed["signal_omitted"] == 100101
    assert parsed["malformed"] == 0


def test_parse_detail_loss_unknown_rejects_garbage():
    with pytest.raises(ValueError):
        km.parse_detail_loss_unknown("loss unknown")
    with pytest.raises(ValueError):
        km.parse_detail_loss_unknown(_LOSS7)
    with pytest.raises(ValueError):
        km.parse_detail_loss_unknown(
            _unknown_text(cause="has; semicolon"))
    with pytest.raises(ValueError):
        km.parse_detail_loss_unknown(
            "Detail loss unknown (drain budget "
            "exhausted; known: submit_fail=(1))")


def test_parse_detail_loss_unknown_accepts_suffixes():
    for tail, first, live in (
            (_SUFFIX_FIRST, "LAYOUT", None),
            (_SUFFIX_SILENT, None, _SUFFIX_SILENT),
            (_SUFFIX_UNVERIFIED, None, _SUFFIX_UNVERIFIED),
            (_SUFFIX_COPY_NLC, None, _SUFFIX_COPY_NLC),
            (_SUFFIX_FIRST + _SUFFIX_UNVERIFIED, "LAYOUT",
             _SUFFIX_UNVERIFIED)):
        parsed = km.parse_detail_loss_unknown(
            _unknown_text() + tail)
        assert parsed["cause"] == "drain budget exhausted"
        assert parsed["first_unknown_copy"] == first
        assert parsed["liveness_suffix"] == live


def test_parse_detail_loss_unknown_accepts_matrix_shape():
    busy = ("detail loss unknown (drain budget exhausted; "
            "known: submit_fail=(37420370) malformed=(0) "
            "dropped=(0) recursion_missed=(3561) "
            "size_omitted=(0) duration_omitted=(0) "
            "signal_omitted=(100101) rejected=(0) "
            "write_failed=(0)); map->copy liveness "
            "unverified (115325 vs 545807)")
    parsed = km.parse_detail_loss_unknown(busy)
    assert parsed["submit_fail"] == 37420370
    assert parsed["signal_omitted"] == 100101
    assert parsed["liveness_suffix"] == \
        "; map->copy liveness unverified (115325 vs 545807)"


def test_parse_detail_loss_unknown_rejects_unknown_suffix():
    for tail in ("; something else",
                 "; map->bogus liveness unverified (1 vs 1)",
                 "; first unknown copy: REASON_7",
                 _SUFFIX_UNVERIFIED + _SUFFIX_FIRST,
                 _SUFFIX_SILENT + _SUFFIX_UNVERIFIED):
        with pytest.raises(ValueError):
            km.parse_detail_loss_unknown(
                _unknown_text() + tail)


def _busy2_samples():
    rows = []
    for stamp, add in ((2000000000, 0), (5000000000, 1000),
                       (23000000000, 3500),
                       (26000000000, 3500)):
        rows.append((stamp, {
            "tp": 13000 + add, "map": 13000 + add,
            "unmap": 13000 + add, "rel": 13000 + add,
            "copy": 25990 + 2 * add,
            "syncc": 13000 + add, "syncd": 0,
            "tpb": _TBYTES + add * 65536}))
    return rows


def _busy2_miss(extra=None):
    snaps = [(4000000000, []), (6000000000, []),
             (24000000000, [])]
    if extra:
        stamp, progs = snaps[1]
        snaps[1] = (stamp, progs + extra)
    return km.parse_miss_samples(snaps)


def _busy2_persisted(scale=2500):
    return {"bounce_attempt": scale, "map_result": scale,
            "unmap": scale, "copy": 2 * scale,
            "sync_request": scale}


def _busy2_session(status="complete_for_scope",
                   loss_count="0", reason=None,
                   agg=("complete_for_scope", "0"),
                   recovered="0"):
    if reason is None:
        reason = _loss_text()
    return {"capture": {"window": {"start_ns": "5000000000",
                                   "end_ns": "23000000000"}},
            "quality": {
                "detail": {"status": status,
                           "loss_count": loss_count,
                           "reason": reason},
                "aggregate": {"status": agg[0],
                              "loss_count": agg[1],
                              "scope": "counter snapshots "
                                       "(attempt channel) "
                                       "attached "
                                       "[5000000000,"
                                       "23000000000)"}},
            "environment": {"evidence": [
                {"type": "provenance",
                 "source": "copy.deferred",
                 "interpretation": "0"},
                {"type": "provenance",
                 "source": "copy.recovered",
                 "interpretation": recovered}]
                + _object_evidence()}}


def _busy2_counters(scale=2500):
    return {"swiotlb.bounce_attempts": scale,
            "swiotlb.requested_bytes": scale * 65536}


def _busy2_lower_bound(session):
    session["quality"]["aggregate"]["reason"] = (
        "counter snapshots present (valid cut, identity "
        "holds, coverage valid); attempt loss counts are "
        "a lower bound before 6.7")
    session["quality"]["detail"]["reason"] += (
        "; attempt loss counts are a lower bound before 6.7")
    return session


def _busy2_samples_countonly():
    return [(stamp, {k: v for k, v in snap.items()
                     if k != "tpb"})
            for stamp, snap in _busy2_samples()]


def _busy2_gap_samples(gap_ns):
    rows = []
    for stamp, add in ((2000000000, 0), (4500000000, 1000),
                       (4500000000 + gap_ns, 1000),
                       (23000000000, 3500),
                       (26000000000, 3500)):
        rows.append((stamp, {
            "tp": 13000 + add, "map": 13000 + add,
            "unmap": 13000 + add, "rel": 13000 + add,
            "copy": 25990 + 2 * add,
            "syncc": 13000 + add, "syncd": 0,
            "tpb": _TBYTES + add * 65536}))
    return rows


def test_decide_busy_edge_gap_over_1s_passes():
    assert km.BUSY_MAX_EDGE_GAP_NS == 2 * 10 ** 9
    per, overall, failed, _ = _busy2_decide(
        samples=_busy2_gap_samples(1000011000))
    assert not failed, per
    assert overall == "EXACT"


def test_decide_busy_idle_edge_gap_over_2s_passes():
    per, overall, failed, _ = _busy2_decide(
        samples=_busy2_gap_samples(2100000000))
    assert not failed, per
    assert overall == "EXACT"


def test_decide_main_idle_edge_gap_over_1s_passes():
    per, overall, failed, _ = km.decide_channels(
        _busy2_persisted(), _busy2_gap_samples(1000011000),
        _busy2_miss(), 5000000000, 23000000000,
        _CHANNELS5, _loss(), 0, 0, 0)
    assert not failed, per
    assert overall == "EXACT"


def _busy2_decide(persisted=None, session=None,
                  counters="dflt", miss=None,
                  samples=None, loss_exact=True):
    if persisted is None:
        persisted = _busy2_persisted()
    if session is None:
        session = _busy2_session()
    if counters == "dflt":
        counters = _busy2_counters()
    if miss is None:
        miss = _busy2_miss()
    if samples is None:
        samples = _busy2_samples()
    return km.decide_busy(persisted, samples,
                          miss, 5000000000, 23000000000,
                          _CHANNELS5, session, counters,
                          loss_exact)


def test_decide_busy_complete_exact_passes():
    per, overall, failed, _ = _busy2_decide()
    assert not failed, per
    assert overall == "EXACT"


def test_decide_busy_exact_voided_by_liveness_suffix():
    for tail in (_SUFFIX_SILENT, _SUFFIX_UNVERIFIED,
                 _SUFFIX_COPY_NLC):
        session = _busy2_session(reason=_loss_text() + tail)
        per, overall, failed, _ = _busy2_decide(
            session=session)
        assert failed, per
        assert overall == "LIVENESS-UNPROVEN", per
        assert per["map"].startswith("EXACT-UNPROVEN"), per


def test_decide_busy_covered_stands_with_liveness_suffix():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2494
    session = _busy2_session(
        loss_count="6",
        reason=_loss_text(submit_fail=6) + _SUFFIX_UNVERIFIED)
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert failed, per
    assert overall == "LIVENESS-UNPROVEN", per
    assert per["map"].startswith("SHORT-COVERED"), per
    assert per["attempt"].startswith("EXACT-UNPROVEN"), per


def test_decide_busy_first_unknown_copy_keeps_exact():
    session = _busy2_session(
        reason=_loss_text() + _SUFFIX_FIRST)
    per, overall, failed, _ = _busy2_decide(session=session)
    assert not failed, per
    assert overall == "EXACT"


def _nobtf_busy_samples():
    return [(4500000000, {"tp": 0}),
            (5500000000, {"tp": 0}),
            (22500000000, {"tp": 6987559}),
            (23500000000, {"tp": 7268735})]


def _nobtf_busy_miss():
    return km.parse_miss_samples([(4000000000, []),
                                  (6000000000, []),
                                  (24000000000, [])])


def _nobtf_busy_session(signal_omitted=0):
    reason = _loss_text(submit_fail=3269715,
                        signal_omitted=signal_omitted)
    session = _busy2_session(
        status="partial",
        loss_count=str(3269715 + signal_omitted),
        reason=reason)
    # Attempt-only capture: no lifecycle/copy objects load.
    session["environment"]["evidence"] = [
        item for item in session["environment"]["evidence"]
        if item.get("source") not in ("lc.object.sha256",
                                      "cp.object.sha256")]
    return session


def _nobtf_busy_decide(session):
    return km.decide_busy(
        {"bounce_attempt": 3707495}, _nobtf_busy_samples(),
        _nobtf_busy_miss(), 5000000000, 23000000000,
        ["attempt"], session,
        {"swiotlb.bounce_attempts": 6987559})


def test_decide_busy_nobtf_omits_cover_shortfall():
    lo, hi = km.channel_bounds(
        _nobtf_busy_samples(), _nobtf_busy_miss(),
        5000000000, 23000000000, "attempt")
    assert (lo, hi) == (6987559, 7268735)
    per, overall, failed, _ = _nobtf_busy_decide(
        _nobtf_busy_session(signal_omitted=74899))
    assert not failed, per
    assert overall == "SHORT-COVERED"
    assert per["attempt"].startswith("SHORT-COVERED"), per


def test_decide_busy_nobtf_without_signal_omit_fails():
    per, overall, failed, _ = _nobtf_busy_decide(
        _nobtf_busy_session())
    assert failed, per
    assert overall == "SHORT-UNCOVERED"
    assert per["attempt"].startswith("SHORT-UNCOVERED")


def test_decide_busy_uses_busy_session_loss():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2494
    session = _busy2_session(
        loss_count="6",
        reason=_loss_text(submit_fail=6))
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert not failed, per
    assert overall == "SHORT-COVERED"
    session = _busy2_session()
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert failed, per
    assert overall == "SHORT-UNCOVERED"


def test_decide_busy_complete_short_beyond_fails():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2493
    session = _busy2_session(
        loss_count="6",
        reason=_loss_text(submit_fail=6))
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert failed, per
    assert per["map"].startswith("SHORT-UNCOVERED")


def test_decide_busy_complete_over_fails():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2501
    per, overall, failed, _ = _busy2_decide(persisted)
    assert failed, per
    assert per["map"].startswith("MORE THAN ORACLE")


def test_decide_busy_complete_empty_fails():
    persisted = _busy2_persisted()
    persisted["sync_request"] = 0
    per, overall, failed, _ = _busy2_decide(persisted)
    assert failed, per
    assert "empty" in per["sync"]


def test_decide_busy_complete_over_reported_fails():
    session = _busy2_session(
        loss_count="100",
        reason=_loss_text(submit_fail=100))
    per, overall, failed, _ = _busy2_decide(
        session=session)
    assert failed, per
    assert overall == "OVER-REPORTED"


def test_decide_busy_unknown_honesty_passes():
    persisted = _busy2_persisted(scale=1000)
    session = _busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(submit_fail=10),
        agg=("partial", None))
    per, overall, failed, _ = _busy2_decide(
        persisted, session, counters=None)
    assert not failed, per
    assert overall == "HONEST"


def test_decide_busy_unknown_empty_fails():
    persisted = _busy2_persisted(scale=1000)
    persisted["sync_request"] = 0
    session = _busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(submit_fail=10),
        agg=("partial", None))
    per, overall, failed, _ = _busy2_decide(
        persisted, session, counters=None)
    assert failed, per
    assert "empty" in per["sync"]


def test_decide_busy_unknown_over_fails():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2501
    session = _busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(submit_fail=10),
        agg=("partial", None))
    per, overall, failed, _ = _busy2_decide(
        persisted, session, counters=None)
    assert failed, per
    assert per["map"].startswith("MORE THAN ORACLE")


def test_decide_busy_unknown_over_reported_fails():
    session = _busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(submit_fail=100),
        agg=("partial", None))
    per, overall, failed, _ = _busy2_decide(
        session=session, counters=None)
    assert failed, per
    assert overall == "OVER-REPORTED"


def test_decide_busy_omits_cover_strict_shortfall():
    # Declared in-window omits join the strict lower-bound allowance.
    persisted = _busy2_persisted()
    persisted["map_result"] = 2495
    session = _busy2_session(
        loss_count="10",
        reason=_loss_text(signal_omitted=10))
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert not failed, per
    assert overall == "SHORT-COVERED"
    assert per["map"].startswith("SHORT-COVERED")


def test_decide_busy_unknown_omits_stay_honest():
    session = _busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(signal_omitted=10),
        agg=("partial", None))
    per, _, failed, _ = _busy2_decide(
        session=session, counters=None)
    assert not failed, per


def test_decide_busy_allowance_pooled():
    # Each channel is 10 below its oracle floor but only
    # 10 submit failures exist: the pooled deficit is 20
    # against an allowance of 10, so the verdict must fail
    # instead of spending the same loss twice.
    persisted = _busy2_persisted()
    persisted["map_result"] = 2490
    persisted["bounce_attempt"] = 2490
    session = _busy2_session(
        loss_count="10",
        reason=_loss_text(submit_fail=10))
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert failed, per
    assert overall == "SHORT-UNCOVERED"


def test_decide_busy_total_shortfall_bounded_by_raw():
    # F2-R1: the busy pooled rule reads the raw bpftool
    # recursion identity, not the reported (unmap-netted)
    # sum. A pooled shortfall of 20 with raw misses of 20
    # passes even though the report claims zero loss.
    persisted = _busy2_persisted()
    persisted["map_result"] = 2490
    persisted["bounce_attempt"] = 2490
    miss = _busy2_miss(extra=[
        {"name": "mv_swiotlb_attempt",
         "recursion_misses": 10},
        {"name": "mv_map_result",
         "recursion_misses": 10}])
    per, overall, failed, _ = _busy2_decide(
        persisted, _busy2_session(), miss=miss)
    assert not failed, per
    assert overall == "SHORT-COVERED"


def test_decide_busy_claim_unproven_fails():
    per, overall, failed, _ = _busy2_decide(
        session=_busy2_session(loss_count=None))
    assert failed
    assert overall == "CLAIM-UNPROVEN"
    per, overall, failed, _ = _busy2_decide(
        session=_busy2_session(
            status="partial", loss_count="5",
            reason=_loss_text()))
    assert failed
    assert overall == "CLAIM-UNPROVEN"
    per, overall, failed, _ = _busy2_decide(
        session=_busy2_session(
            reason=_unknown_text()))
    assert failed
    assert overall == "CLAIM-UNPROVEN"


def test_decide_busy_partial_numeric_inside_passes():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2494
    session = _busy2_session(
        status="partial", loss_count="6",
        reason=_loss_text(submit_fail=6))
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert not failed, per
    assert overall == "SHORT-COVERED"


def test_decide_busy_partial_numeric_outside_fails():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2493
    session = _busy2_session(
        status="partial", loss_count="6",
        reason=_loss_text(submit_fail=6))
    per, overall, failed, _ = _busy2_decide(
        persisted, session)
    assert failed, per
    assert overall == "SHORT-UNCOVERED"
    assert per["map"].startswith("SHORT-UNCOVERED")


def test_decide_busy_lower_bound_honesty_passes():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2493
    session = _busy2_lower_bound(_busy2_session(
        status="partial", loss_count="6",
        reason=_loss_text(submit_fail=6)))
    per, overall, failed, _ = _busy2_decide(
        persisted, session, loss_exact=False)
    assert not failed, per
    assert overall == "HONEST-LOWER-BOUND"


def test_decide_busy_lower_bound_over_fails():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2501
    session = _busy2_lower_bound(_busy2_session(
        status="partial", loss_count="6",
        reason=_loss_text(submit_fail=6)))
    per, overall, failed, _ = _busy2_decide(
        persisted, session, loss_exact=False)
    assert failed, per
    assert per["map"].startswith("MORE THAN ORACLE")


def test_decide_busy_lower_bound_over_reported_fails():
    session = _busy2_lower_bound(_busy2_session(
        status="partial", loss_count="100",
        reason=_loss_text(submit_fail=100)))
    per, overall, failed, _ = _busy2_decide(
        session=session, loss_exact=False)
    assert failed, per
    assert overall == "OVER-REPORTED"


def test_decide_busy_lower_bound_complete_label_fails():
    persisted = _busy2_persisted()
    persisted["map_result"] = 2494
    session = _busy2_lower_bound(_busy2_session(
        loss_count="6", reason=_loss_text(submit_fail=6)))
    per, overall, failed, _ = _busy2_decide(
        persisted, session, loss_exact=False)
    assert failed, per
    assert overall == "CLAIM-UNPROVEN"


def test_decide_busy_below_67_needs_partial_and_labels():
    # Complete with no label on a pre-6.7 kernel: unproven.
    per, overall, failed, _ = _busy2_decide(
        loss_exact=False)
    assert failed, per
    assert overall == "CLAIM-UNPROVEN", per
    # Aggregate label without the detail label: unproven.
    session = _busy2_lower_bound(_busy2_session(
        status="partial", loss_count="6",
        reason=_loss_text(submit_fail=6)))
    session["quality"]["detail"]["reason"] = _loss_text(
        submit_fail=6)
    per, overall, failed, _ = _busy2_decide(
        session=session, loss_exact=False)
    assert failed, per
    assert overall == "CLAIM-UNPROVEN", per


def test_decide_busy_exact_kernel_rejects_lower_bound_label():
    session = _busy2_lower_bound(_busy2_session(
        status="partial", loss_count="6",
        reason=_loss_text(submit_fail=6)))
    per, overall, failed, _ = _busy2_decide(
        session=session, loss_exact=True)
    assert failed, per
    assert overall == "CLAIM-UNPROVEN", per


def test_parse_attached_interval():
    start, end = km.parse_attached_interval(
        "counter snapshots (attempt channel) attached [8,15)")
    assert (start, end) == (8, 15)
    start, end = km.parse_attached_interval(
        "counter snapshots attached [0,1)")
    assert (start, end) == (0, 1)
    for scope in ("counter snapshots (attempt channel)",
                  "counter snapshots",
                  "counter snapshots attached [15,8)",
                  "counter snapshots attached [8,8)",
                  "counter snapshots attached [8,15",
                  "counter snapshots attached [8,15) tail",
                  None, ""):
        with pytest.raises(ValueError):
            km.parse_attached_interval(scope)


def _busy2_dense_samples():
    rows = []
    for stamp, add in ((2000000000, 0), (5000000000, 1000),
                       (10000000000, 1500),
                       (20000000000, 2500),
                       (23000000000, 3500),
                       (26000000000, 3500)):
        rows.append((stamp, {
            "tp": 13000 + add, "map": 13000 + add,
            "unmap": 13000 + add, "rel": 13000 + add,
            "copy": 25990 + 2 * add,
            "syncc": 13000 + add, "syncd": 0,
            "tpb": _TBYTES + add * 65536}))
    return rows


def _busy2_attached_session(start_ns, end_ns):
    session = _busy2_session()
    session["quality"]["aggregate"]["scope"] = (
        "counter snapshots (attempt channel) attached "
        "[%d,%d)" % (start_ns, end_ns))
    return session


def test_decide_busy_aggregate_uses_attached_interval():
    # Attached [10s,20s): oracle 1000..1000 there, while the
    # window [5s,23s] holds 2500. A counter matching the
    # attached interval passes; a window-sized one fails.
    samples = _busy2_dense_samples()
    session = _busy2_attached_session(10000000000,
                                      20000000000)
    counters = {"swiotlb.bounce_attempts": 1000,
                "swiotlb.requested_bytes": 1000 * 65536}
    per, overall, failed, _ = _busy2_decide(
        counters=counters, samples=samples, session=session)
    assert not failed, per
    assert overall == "EXACT", per
    counters = {"swiotlb.bounce_attempts": 2500,
                "swiotlb.requested_bytes": 2500 * 65536}
    per, overall, failed, info = _busy2_decide(
        counters=counters, samples=samples, session=session)
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH", per
    assert "1000..1000" in info["aggregate"], info


def test_decide_busy_aggregate_oracle_error_is_oracle_fail():
    # Attached [10s,20s] with no interior samples: the
    # window brackets but the attached interval does not.
    session = _busy2_attached_session(10000000000,
                                      20000000000)
    per, overall, failed, _ = _busy2_decide(session=session)
    assert failed, per
    assert overall is None, per
    assert per["attempt"].startswith("ORACLE-FAIL"), per
    assert "oracle gap" in per["attempt"], per


def test_decide_busy_aggregate_mismatch_fails():
    counters = {"swiotlb.bounce_attempts": 100,
                "swiotlb.requested_bytes": 100 * 65536}
    per, overall, failed, _ = _busy2_decide(
        counters=counters)
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH"


def test_decide_busy_aggregate_missing_fails():
    per, overall, failed, _ = _busy2_decide(
        counters=None)
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH"


def test_decide_busy_aggregate_bytes_mismatch_fails():
    counters = {"swiotlb.bounce_attempts": 2500,
                "swiotlb.requested_bytes": 1}
    per, overall, failed, _ = _busy2_decide(
        counters=counters)
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH"


def test_decide_busy_aggregate_countonly_skips_bytes():
    # A countonly oracle carries no tpb, so the byte
    # counter stays unproven by design while the attempt
    # counter still binds. The byte value here would fail
    # a full oracle on purpose.
    counters = {"swiotlb.bounce_attempts": 2500,
                "swiotlb.requested_bytes": 1}
    per, overall, failed, _ = _busy2_decide(
        counters=counters,
        samples=_busy2_samples_countonly())
    assert not failed, per
    assert overall == "EXACT"


def test_decide_busy_aggregate_countonly_checks_attempts():
    counters = {"swiotlb.bounce_attempts": 100,
                "swiotlb.requested_bytes": 1}
    per, overall, failed, _ = _busy2_decide(
        counters=counters,
        samples=_busy2_samples_countonly())
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH"


def _busy2_partial_agg_session(loss_count):
    session = _busy2_session(
        status="partial", loss_count="0",
        reason=_loss_text())
    session["quality"]["aggregate"] = {
        "status": "partial", "loss_count": str(loss_count),
        "scope": "counter snapshots (attempt channel) "
                 "attached [5000000000,23000000000)",
        "reason": "counter snapshots present (valid cut, "
                  "identity holds, coverage valid); attempt "
                  "program runs skipped %d (recursion)"
                  % loss_count}
    return session


def test_decide_busy_aggregate_loss_count_checked():
    # Attempts 2400 + loss 100 land inside 2500..2500.
    session = _busy2_partial_agg_session(100)
    counters = {"swiotlb.bounce_attempts": 2400,
                "swiotlb.requested_bytes": 2400 * 65536}
    per, overall, failed, _ = _busy2_decide(
        counters=counters, session=session)
    assert not failed, per
    assert overall == "EXACT", per
    # Attempts 2000 + loss 100 stay short: mismatch.
    counters = {"swiotlb.bounce_attempts": 2000,
                "swiotlb.requested_bytes": 2000 * 65536}
    per, overall, failed, info = _busy2_decide(
        counters=counters, session=session)
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH", per
    assert "2100" in info["aggregate"], info


def test_decide_busy_aggregate_loss_bytes_checked():
    # Attempts bind but bytes over-claim beyond miss slack.
    session = _busy2_partial_agg_session(100)
    counters = {"swiotlb.bounce_attempts": 2400,
                "swiotlb.requested_bytes": 2500 * 65536 + 1}
    per, overall, failed, _ = _busy2_decide(
        counters=counters, session=session)
    assert failed, per
    assert overall == "AGGREGATE-MISMATCH", per


def test_decide_busy_aggregate_loss_below_67_skipped():
    # Below 6.7 the loss count is a lower bound: no
    # aggregate bounds check, honesty verdict stands.
    session = _busy2_partial_agg_session(100)
    session["quality"]["detail"]["reason"] += _SUFFIX_LOWER
    session["quality"]["aggregate"]["reason"] += _SUFFIX_LOWER
    session["quality"]["detail"]["status"] = "partial"
    counters = {"swiotlb.bounce_attempts": 1,
                "swiotlb.requested_bytes": 65536}
    per, overall, failed, _ = _busy2_decide(
        counters=counters, session=session, loss_exact=False)
    assert not failed, per
    assert overall == "HONEST-LOWER-BOUND", per


def _main_agg(loss_count, scope=True):
    agg = {"status": "partial", "loss_count": loss_count,
           "reason": "counter snapshots present"}
    if scope:
        agg["scope"] = (
            "counter snapshots (attempt channel) attached "
            "[5000000000,23000000000)")
    return agg


def test_decide_main_aggregate_binds_loss_count():
    agg = _main_agg("100")
    ok, detail = km.decide_main_aggregate(
        agg, {"swiotlb.bounce_attempts": 2400,
              "swiotlb.requested_bytes": 2400 * 65536},
        _busy2_samples(), _busy2_miss(), True)
    assert ok, detail
    ok, detail = km.decide_main_aggregate(
        agg, {"swiotlb.bounce_attempts": 2000,
              "swiotlb.requested_bytes": 2000 * 65536},
        _busy2_samples(), _busy2_miss(), True)
    assert not ok, detail
    assert "2100" in detail


def test_decide_main_aggregate_complete_zero_checked():
    agg = _main_agg("0")
    agg["status"] = "complete_for_scope"
    ok, detail = km.decide_main_aggregate(
        agg, _busy2_counters(), _busy2_samples(),
        _busy2_miss(), True)
    assert ok, detail
    ok, _ = km.decide_main_aggregate(
        agg, {"swiotlb.bounce_attempts": 100,
              "swiotlb.requested_bytes": 100 * 65536},
        _busy2_samples(), _busy2_miss(), True)
    assert not ok


def test_decide_main_aggregate_below_67_skips():
    agg = _main_agg("100")
    ok, detail = km.decide_main_aggregate(
        agg, {"swiotlb.bounce_attempts": 1,
              "swiotlb.requested_bytes": 65536},
        _busy2_samples(), _busy2_miss(), False)
    assert ok, detail


def test_decide_main_aggregate_unknown_loss_skips():
    agg = _main_agg(None)
    ok, detail = km.decide_main_aggregate(
        agg, {"swiotlb.bounce_attempts": 1,
              "swiotlb.requested_bytes": 65536},
        _busy2_samples(), _busy2_miss(), True)
    assert ok, detail


def test_decide_main_aggregate_scope_missing_fails():
    agg = _main_agg("100", scope=False)
    ok, detail = km.decide_main_aggregate(
        agg, _busy2_counters(), _busy2_samples(),
        _busy2_miss(), True)
    assert not ok, detail
    assert "attached interval" in detail


def test_decide_main_aggregate_idle_gap_passes():
    # Identical complete counters prove the attached edge was idle.
    agg = {"status": "complete_for_scope", "loss_count": "0",
           "scope": "counter snapshots attached "
                    "[5000000000,23000000000)",
           "reason": "counter snapshots present"}
    ok, detail = km.decide_main_aggregate(
        agg, _busy2_counters(), _busy2_gap_samples(1000011000),
        _busy2_miss(), True)
    assert ok, detail
    assert "match the oracle" in detail


def test_parse_busy_span():
    parsed = km.parse_busy_span(
        "phase busy start_ns 100 end_ns 200 bytes 300 "
        "ios 3\nbuf busy mod4096=0\n")
    assert parsed == {"start": 100, "end": 200, "ios": 3}
    with pytest.raises(ValueError):
        km.parse_busy_span("no phase here\n")


def test_check_busy_span():
    span = {"start": 100, "end": 300, "ios": 5}
    assert km.check_busy_span(span, 200, 250) == []
    assert km.check_busy_span(span, 100, 250)
    assert km.check_busy_span(span, 200, 300)
    assert km.check_busy_span(dict(span, ios=0), 200,
                              250)


def test_busy_settle_tied_to_edge_gap():
    assert km.BUSY_SETTLE_NS == 2 * km.MAX_EDGE_GAP_NS


def test_check_toolchain_names_gzip_and_vng_drift():
    want = {"gcc": "g", "ld": "l", "pahole": "p",
            "gzip": "z", "vng": "v"}
    km.check_toolchain(dict(want), dict(want))
    got = dict(want, gzip="other")
    with pytest.raises(km.HostError) as err:
        km.check_toolchain(want, got)
    assert "gzip" in str(err.value)
    got = dict(want, vng="other")
    with pytest.raises(km.HostError) as err:
        km.check_toolchain(want, got)
    assert "vng" in str(err.value)


def test_lock_v2_built_row_requires_toolchain_inputs(
        tmp_path):
    entry = _built_entry()
    entry["source"]["toolchain"]["gzip"] = "gzip 1.14"
    entry["source"]["toolchain"]["vng"] = "virtme-ng 1.41"
    km.parse_lock(_write_lock(tmp_path, _lock_doc([entry])))
    for name in ("gzip", "vng"):
        bad = _built_entry()
        bad["source"]["toolchain"]["gzip"] = "gzip 1.14"
        bad["source"]["toolchain"]["vng"] = "virtme-ng 1.41"
        del bad["source"]["toolchain"][name]
        with pytest.raises(km.LockError):
            km.parse_lock(
                _write_lock(tmp_path, _lock_doc([bad])))


def test_shrink_busy_events_replaces_with_summary(
        tmp_path):
    cap = tmp_path / "busy" / "cap"
    cap.mkdir(parents=True)
    text = '{"kind": "bounce_attempt"}\n{"kind": "copy"}\n'
    events = cap / "events.ndjson"
    events.write_text(text)
    want_sha = km.sha_file(str(events))
    summary, error = km.shrink_busy_events(
        str(tmp_path / "busy"))
    assert error is None
    assert summary["counts"] == {"bounce_attempt": 1,
                                 "copy": 1}
    assert summary["sha256"] == want_sha
    assert summary["bytes"] == len(text.encode())
    assert not events.exists()
    assert (tmp_path / "busy" /
            "events_summary.json").is_file()


def test_shrink_busy_events_keeps_unparseable(tmp_path):
    cap = tmp_path / "busy" / "cap"
    cap.mkdir(parents=True)
    events = cap / "events.ndjson"
    events.write_text("not json\n")
    summary, error = km.shrink_busy_events(
        str(tmp_path / "busy"))
    assert summary is None
    assert error
    assert events.is_file()
    assert not (tmp_path / "busy" /
                "events_summary.json").exists()


def test_shrink_busy_events_missing_file(tmp_path):
    (tmp_path / "busy" / "cap").mkdir(parents=True)
    summary, error = km.shrink_busy_events(
        str(tmp_path / "busy"))
    assert summary is None
    assert error


def test_shrink_busy_events_binds_counters(tmp_path):
    cap = tmp_path / "busy" / "cap"
    cap.mkdir(parents=True)
    text = '{"kind": "bounce_attempt"}\n' \
        '{"kind": "counter_snapshot", "data": ' \
        '{"counter_id": "c", "epoch": 0, "value": 5}}\n' \
        '{"kind": "counter_snapshot", "data": ' \
        '{"counter_id": "c", "epoch": 0, "value": 9}}\n'
    (cap / "events.ndjson").write_text(text)
    summary, error = km.shrink_busy_events(
        str(tmp_path / "busy"))
    assert error is None
    assert summary["counters"] == {"c": 4}
    assert summary["counters_error"] is None


def test_shrink_busy_events_records_counter_error(tmp_path):
    cap = tmp_path / "busy" / "cap"
    cap.mkdir(parents=True)
    text = '{"kind": "counter_snapshot", "data": ' \
        '{"counter_id": "c", "epoch": 0, "value": 9}}\n' \
        '{"kind": "counter_snapshot", "data": ' \
        '{"counter_id": "c", "epoch": 0, "value": 5}}\n'
    (cap / "events.ndjson").write_text(text)
    summary, error = km.shrink_busy_events(
        str(tmp_path / "busy"))
    assert error is None
    assert summary["counters"] is None
    assert "backwards" in summary["counters_error"]


def _counter_lines(pairs):
    lines = []
    for seq, (ident, epoch, value) in enumerate(pairs):
        lines.append(_event_line(
            "counter_snapshot",
            {"counter_id": ident, "epoch": str(epoch),
             "value": str(value), "unit": "count"}))
    lines.append(_event_line("map_result",
                             {"mapped_bytes": "8"}))
    return lines


def test_counter_deltas_sums_epochs():
    lines = _counter_lines(
        [("swiotlb.bounce_attempts", 0, 0),
         ("swiotlb.bounce_attempts", 0, 2500),
         ("swiotlb.bounce_attempts", 1, 10),
         ("swiotlb.bounce_attempts", 1, 20)])
    assert km.counter_deltas(lines) == \
        {"swiotlb.bounce_attempts": 2510}


def test_counter_deltas_rejects_backwards():
    lines = _counter_lines(
        [("swiotlb.bounce_attempts", 0, 100),
         ("swiotlb.bounce_attempts", 0, 50)])
    with pytest.raises(ValueError):
        km.counter_deltas(lines)


def test_counter_deltas_rejects_malformed():
    with pytest.raises(ValueError):
        km.counter_deltas(["not json\n"])
    with pytest.raises(ValueError):
        km.counter_deltas([_event_line(
            "counter_snapshot", {"counter_id": "x"})])


def test_find_nvme_by_serial(tmp_path):
    root = tmp_path / "sys" / "block"
    for dev, serial in (("nvme0n1", "mv1"),
                        ("nvme1n1", "mv0")):
        path = root / dev / "device"
        path.mkdir(parents=True)
        (path / "serial").write_text(serial + "\n")
    strroot = str(root)
    assert guest.find_nvme_by_serial(
        "mv0", strroot) == "/dev/nvme1n1"
    assert guest.find_nvme_by_serial(
        "mv1", strroot) == "/dev/nvme0n1"
    assert guest.find_nvme_by_serial("mv9", strroot) is None


def test_scratch_image_outside_export(tmp_path):
    disk = str(tmp_path / "build" / "vm" / "disk.img")
    export = str(tmp_path / "out" / "7.0")
    scratch = km.scratch_img_path(disk, "7.0")
    assert scratch == str(tmp_path / "build" / "vm" /
                          "scratch-7.0.img")
    assert not scratch.startswith(export + os.sep)


def test_qemu_drive_opt_serial_and_mode():
    opt = km.qemu_drive_opt("/d.img", drive_id="d1",
                            serial="mv1", readonly=False)
    assert "serial=mv1" in opt
    assert "id=d1" in opt
    assert "readonly" not in opt
    assert "cache=none" in opt


def test_expected_record_refusal_per_cap():
    release = "6.6.160-0606160-generic"
    assert km.expected_record_refusal(
        release, "copy-actual", "no-cover") == \
        "no profile covers this kernel"
    assert km.expected_record_refusal(
        release, "copy-actual", "live-refused") == \
        "live check failed"


def test_refusal_probe_caps_pair_with_attempt():
    assert km.refusal_probe_caps("attempt-trace") == "attempt-trace"
    assert km.refusal_probe_caps("mapping-lifecycle") == \
        "attempt-trace,mapping-lifecycle"
    assert km.refusal_probe_caps("copy-actual") == \
        "attempt-trace,copy-actual"


def test_expected_combined_refusal():
    assert km.expected_combined_refusal(
        "6.6.160-0606160-generic",
        [("mapping-lifecycle", "no-cover"),
         ("copy-actual", "live-refused")]) == \
        "no profile covers this kernel"


def test_check_refusal_pass_and_fail_modes():
    out = "memveil record: no profile covers this kernel"
    ok, _ = km.check_refusal("3", out, "no", "no profile covers this kernel",
                             None)
    assert ok
    ok, _ = km.check_refusal("4", out, "no", "no profile covers this kernel",
                             None)
    assert not ok
    ok, _ = km.check_refusal("3", "other reason", "no",
                             "no profile covers this kernel", None)
    assert not ok
    ok, _ = km.check_refusal("3", out, "yes", "no profile covers this kernel",
                             None)
    assert not ok


def test_expected_doctor_exit():
    def entry(*verdicts):
        return {"expected": {
            cap: {"verdict": verdict,
                  "reason_class": "live-verified"
                  if verdict == "admitted" else "no-cover"}
            for cap, verdict in zip(km.CAPS, verdicts)}}
    assert km.expected_doctor_exit(
        entry("admitted", "admitted", "admitted")) == "0"
    assert km.expected_doctor_exit(
        entry("refused", "refused", "refused")) == "3"
    assert km.expected_doctor_exit(
        entry("admitted", "refused", "refused")) == "3"


def test_boot_identity_match_passes():
    ok, detail = km.check_boot_identity(
        _uname7(), _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert ok, detail


def test_boot_identity_uname_mismatch_fails():
    uname = "7.0.13-070013-generic\nquiet swiotlb=131072,force " \
        "virtme_link_mods=%s\n" % _MODS7
    ok, _ = km.check_boot_identity(
        uname, _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert not ok


def test_boot_identity_mods_path_mismatch_fails():
    other = _CACHE7 + "/usr/lib/modules/7.0.13-070013-generic"
    uname = "7.0.14-070014-generic\nquiet swiotlb=131072,force " \
        "virtme_link_mods=%s\n" % other
    mods = "7.0.14-070014-generic\n%s\n" % other
    ok, _ = km.check_boot_identity(
        uname, mods, "7.0.14-070014-generic", _CACHE7)
    assert not ok


def test_boot_identity_missing_swiotlb_fails():
    uname = "7.0.14-070014-generic\nquiet virtme_link_mods=%s\n" \
        % _MODS7
    ok, _ = km.check_boot_identity(
        uname, _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert not ok


_CACHE7 = "/home/u/.cache/virtme-ng/v7.0.14/amd64"
_MODS7 = _CACHE7 + "/usr/lib/modules/7.0.14-070014-generic"


def _uname7(cmdline="quiet swiotlb=131072,force"):
    return "7.0.14-070014-generic\n%s virtme_link_mods=%s\n" % (
        cmdline, _MODS7)


def _mods7(path=None):
    return "7.0.14-070014-generic\n%s\n" % (path or _MODS7)


def test_boot_identity_verified_cache_passes():
    ok, detail = km.check_boot_identity(
        _uname7(), _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert ok, detail


def test_boot_identity_lib_layout_passes():
    lib = _CACHE7 + "/lib/modules/7.0.14-070014-generic"
    uname = "7.0.14-070014-generic\nquiet swiotlb=131072,force " \
        "virtme_link_mods=%s\n" % lib
    ok, detail = km.check_boot_identity(
        uname, _mods7(lib), "7.0.14-070014-generic", _CACHE7)
    assert ok, detail


def test_boot_identity_outside_verified_cache_fails():
    for evil in (_CACHE7.replace("/home/u", "/root"),
                 "/tmp/evil/7.0.14-070014-generic"):
        if evil == "/tmp/evil/7.0.14-070014-generic":
            path = evil
        else:
            path = evil + "/usr/lib/modules/7.0.14-070014-generic"
        uname = "7.0.14-070014-generic\nquiet swiotlb=131072,force " \
            "virtme_link_mods=%s\n" % path
        ok, _ = km.check_boot_identity(
            uname, _mods7(path), "7.0.14-070014-generic", _CACHE7)
        assert not ok, path


def test_boot_identity_cmdline_token_must_match_mods():
    uname = "7.0.14-070014-generic\nquiet swiotlb=131072,force " \
        "virtme_link_mods=/tmp/evil/x\n"
    ok, _ = km.check_boot_identity(
        uname, _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert not ok


def test_boot_identity_missing_link_token_fails():
    uname = "7.0.14-070014-generic\nquiet swiotlb=131072,force\n"
    ok, _ = km.check_boot_identity(
        uname, _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert not ok


def test_boot_identity_missing_cache_dir_fails():
    ok, _ = km.check_boot_identity(
        _uname7(), _mods7(), "7.0.14-070014-generic", None)
    assert not ok


def test_boot_identity_substring_swiotlb_fails():
    uname = _uname7("swiotlb=131072 noforce")
    ok, _ = km.check_boot_identity(
        uname, _mods7(), "7.0.14-070014-generic", _CACHE7)
    assert not ok


def _built_eval_entry():
    entry = _admitted_entry()
    entry["source"] = {"kind": "built",
                       "config_sha256": "c" * 64}
    return entry


def _distro_eval_entry():
    entry = _admitted_entry()
    entry["source"] = {"kind": "distro",
                       "banner": "Linux version test"}
    return entry


def test_boot_identity_built_config_mismatch_fails():
    ev = _ev_pass()
    ev["entry"] = _built_eval_entry()
    ev["configid_text"] = "c" * 64 + "\n"
    rec = km.evaluate_row(ev)
    assert rec["ok"], json.dumps(rec["checks"], indent=1)
    ev["configid_text"] = "0" * 64 + "\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "boot_config")["ok"]


def test_boot_identity_built_no_config_fails():
    ev = _ev_pass()
    ev["entry"] = _built_eval_entry()
    ev["configid_text"] = "absent\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "boot_config")["ok"]
    ev["configid_text"] = None
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "boot_config")["ok"]


def test_boot_identity_distro_banner_mismatch_fails():
    ev = _ev_pass()
    ev["entry"] = _distro_eval_entry()
    ev["version_text"] = "Linux version test\n"
    rec = km.evaluate_row(ev)
    assert rec["ok"], json.dumps(rec["checks"], indent=1)
    ev["version_text"] = "Linux version other\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "boot_banner")["ok"]
    ev["version_text"] = None
    rec = km.evaluate_row(ev)
    assert not _check(rec, "boot_banner")["ok"]


def test_boot_append_not_in_cmdline_fails():
    ev = _ev_pass()
    entry = _admitted_entry()
    entry["boot_append"] = ["lockdown=confidentiality"]
    ev["entry"] = entry
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "boot_append")["ok"]
    ev["uname_text"] = _uname7("quiet swiotlb=131072,force "
                               "lockdown=confidentiality")
    ev["lockdown_text"] = "none integrity [confidentiality]\n"
    rec = km.evaluate_row(ev)
    assert rec["ok"], json.dumps(rec["checks"], indent=1)


def test_lockdown_not_effective_fails():
    ev = _ev_pass()
    entry = _admitted_entry()
    entry["boot_append"] = ["lockdown=confidentiality"]
    ev["entry"] = entry
    ev["uname_text"] = _uname7("quiet swiotlb=131072,force "
                               "lockdown=confidentiality")
    ev["lockdown_text"] = "none [integrity] confidentiality\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "lockdown_effective")["ok"]
    assert _check(rec, "boot_append")["ok"]
    ev["lockdown_text"] = None
    rec = km.evaluate_row(ev)
    assert not _check(rec, "lockdown_effective")["ok"]


def test_lockdown_is_global_class():
    ev = _ev_pass()
    entry = dict(_admitted_entry())
    entry["expected"] = {
        "attempt-trace": {"verdict": "refused",
                          "reason_class": "lockdown"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "lockdown"},
        "copy-actual": {"verdict": "refused",
                        "reason_class": "lockdown"},
    }
    ev["entry"] = entry
    out = "memveil record: kernel lockdown is confidentiality " \
        "(cmdline): tracefs is hidden\n" \
        "memveil record: code: lockdown-confidentiality\n"
    ev["refusals"] = {
        "cap-attempt-trace": {"exit": "3", "out": out,
                              "exists": "no"},
        "cap-mapping-lifecycle": {"exit": "3", "out": out,
                                  "exists": "no"},
        "cap-copy-actual": {"exit": "3", "out": out,
                            "exists": "no"},
        "combined": {"exit": "3", "out": out, "exists": "no"},
    }
    rec = km.evaluate_row(ev)
    check = _check(rec, "refusals")
    assert check["ok"], check["detail"]
    assert "pair cannot attribute" not in check["detail"]


def test_record_finalized_accepts_zero_and_four():
    assert km.check_record_finalized("0")[0]
    assert km.check_record_finalized("4")[0]
    assert not km.check_record_finalized("3")[0]
    assert not km.check_record_finalized("1")[0]
    assert not km.check_record_finalized("")[0]


def test_report_consistent_with_record():
    assert km.check_report_consistent("4", ["4", "4"])[0]
    assert km.check_report_consistent("0", ["0", "0"])[0]
    assert not km.check_report_consistent("0", ["4", "0"])[0]
    assert not km.check_report_consistent("4", ["0", "4"])[0]
    assert not km.check_report_consistent("4", ["4", "1"])[0]
    assert not km.check_report_consistent("", ["", ""])[0]
    assert not km.check_report_consistent("4", ["4", ""])[0]


def test_oracle_stderr_lost_events_fails():
    ok, _ = km.check_oracle_stderr("WARNING: Lost 5 events\n")
    assert not ok
    ok, _ = km.check_oracle_stderr("Lost 12 events\n")
    assert not ok


def test_oracle_stderr_benign_passes():
    ok, _ = km.check_oracle_stderr("Lost 0 events\n")
    assert ok
    ok, _ = km.check_oracle_stderr(
        "stdin:7:101-104: WARNING: Success\n"
        "Additional Info - helper: map_lookup_percpu_elem\n")
    assert ok


def test_oracle_losses_sums_hits():
    present, total = km.parse_oracle_losses(
        "WARNING: Lost 5 events\nLost 3 events\n")
    assert present
    assert total == 8


def test_oracle_losses_zero_when_clean():
    present, total = km.parse_oracle_losses("Lost 0 events\n")
    assert present
    assert total == 0


def test_oracle_losses_missing_is_unknown():
    present, total = km.parse_oracle_losses(None)
    assert not present
    assert total == 0


def test_dmesg_scan_clean_passes():
    text = "[1.0] memveil-matrix-abc\n[2.0] nvme ready\n"
    present, count = km.scan_dmesg(text, "memveil-matrix-abc")
    assert present
    assert count == 0


def test_dmesg_scan_missing_marker_fails_present():
    present, _ = km.scan_dmesg("[1.0] nvme ready\n",
                               "memveil-matrix-abc")
    assert not present


def test_dmesg_scan_suspicious_counted():
    text = ("[1.0] memveil-matrix-abc\n[2.0] BUG: spinlock\n"
            "[3.0] mv-oracle: error flag set\n")
    present, count = km.scan_dmesg(text, "memveil-matrix-abc")
    assert present
    assert count == 1


def test_dmesg_scan_ignores_pre_marker():
    text = "[0.5] BUG: early boot\n[1.0] memveil-matrix-abc\n"
    present, count = km.scan_dmesg(text, "memveil-matrix-abc")
    assert present
    assert count == 0


def test_dmesg_scan_counts_kernel_failure_lines():
    lines = [
        "general protection fault, probably for non-canonical "
        "address 0xdead: 0000 [#1] SMP NOPTI",
        "rcu: INFO: rcu_preempt detected stalls on CPUs/tasks:",
        "INFO: task dd:123 blocked for more than 120 seconds.",
        "BUG: soft lockup - CPU#1 stuck for 22s!",
        "Kernel panic - not syncing: Fatal exception",
        "nvme nvme0: I/O 12 QID 1 timeout, aborting",
        "swiotlb buffer is full (sz: 4096 bytes), total 65536 "
        "(slots), used 65536 (slots)",
    ]
    for line in lines:
        _, count = km.scan_dmesg(
            "[1.0] memveil-matrix-abc\n[2.0] " + line + "\n",
            "memveil-matrix-abc")
        assert count == 1, line


def test_dmesg_scan_ignores_debugfs_notice():
    text = "[1.0] memveil-matrix-abc\n[2.0] debugfs: Directory 'x' " \
        "with parent 'y' already present!\n"
    _, count = km.scan_dmesg(text, "memveil-matrix-abc")
    assert count == 0


def test_dmesg_scan_ignores_trace_automount_notice():
    text = "[1.0] memveil-matrix-abc\n[2.0] NOTICE: Automounting " \
        "of tracing to debugfs is deprecated and will be " \
        "removed in 2030\n"
    _, count = km.scan_dmesg(text, "memveil-matrix-abc")
    assert count == 0


def test_redact_dmesg_strips_addresses():
    text = ("[0.0] e820: [mem 0x00000000-0x0009ffff] usable\n"
            "swiotlb: mapped [mem 0x00000000f8000000-0x00000000fbffffff]\n"
            "BUG: soft lockup detected\n")
    redacted = km.redact_dmesg(text)
    assert "0x00000000" not in redacted
    assert "f8000000" not in redacted
    assert "BUG: soft lockup" in redacted
    km.assert_redacted(redacted)


def test_assert_redacted_rejects_raw_address():
    with pytest.raises(ValueError):
        km.assert_redacted("[mem 0x00000000f8000000-0xfbffffff]")


def test_assert_redacted_needs_hex_letter():
    # A 16-digit decimal integral is not an address.
    km.assert_redacted(
        "allocation_byte_microseconds = 4548589687495168")
    km.assert_redacted("counter 1234567890123456 done")
    with pytest.raises(ValueError):
        km.assert_redacted("leak ffff888123456789 here")
    with pytest.raises(ValueError):
        km.assert_redacted("leak 12345abcdef12345 here")


def test_scan_export_redaction_skips_hash_files(tmp_path):
    export = tmp_path / "export"
    export.mkdir()
    (export / "btf-sha.txt").write_text("ab12" * 16 + "\n")
    (export / "configid.txt").write_text("cd34" * 16 + "\n")
    assert km.scan_export_redaction(str(export)) is None
    (export / "uname.txt").write_text(
        "leak ffff888123456789 here\n")
    assert km.scan_export_redaction(
        str(export)) == "uname.txt: redacted text keeps long hex run"


def test_build_vng_cmd_plain_with_cpus():
    cmd = km.build_vng_cmd(["vng"], "0-7", "/home/u",
                           ["--run", "v7.0.14"])
    assert cmd == ["taskset", "-c", "0-7", "vng",
                   "--run", "v7.0.14"]


def test_build_vng_cmd_plain_without_cpus():
    cmd = km.build_vng_cmd(["vng"], None, "/home/u",
                           ["--run", "v7.0.14"])
    assert cmd == ["vng", "--run", "v7.0.14"]


def test_build_vng_cmd_sudo_carries_home():
    prefix = ["sudo", "-n", "env", "PATH=/x", "vng"]
    cmd = km.build_vng_cmd(prefix, "0-3", "/home/u",
                           ["--run", "v7.0.14"])
    assert cmd == ["sudo", "-n", "taskset", "-c", "0-3", "env",
                   "PATH=/x", "HOME=/home/u", "vng",
                   "--run", "v7.0.14"]


def test_build_vng_cmd_sudo_without_cpus():
    prefix = ["sudo", "-n", "env", "PATH=/x", "vng"]
    cmd = km.build_vng_cmd(prefix, "", "/home/u",
                           ["--run", "v7.0.14"])
    assert cmd == ["sudo", "-n", "env", "PATH=/x",
                   "HOME=/home/u", "vng", "--run", "v7.0.14"]


def test_validate_shell_path_accepts_normal():
    km.validate_shell_path("build/vm/kernels/7.0", "out")
    km.validate_shell_path("/tmp/disk.img", "disk")
    km.validate_shell_path("/work/a-b_c:d,e+f%g", "disk")


def test_validate_shell_path_rejects_metachars():
    for bad in ("a b", "a;b", "a$b", "a`b", "a'b", 'a"b',
                "a\\b", "a\nb", "a*b", "a?b", "a|b", "a&b",
                "a(b", "a)b", "a<b", "a>b", "a#b", "a~b", ""):
        with pytest.raises(ValueError):
            km.validate_shell_path(bad, "out")


def test_qemu_drive_opt_doubles_commas():
    assert km.qemu_drive_opt("/tmp/disk.img") == \
        ("-drive file=/tmp/disk.img,if=none,id=d0,format=raw,"
         "cache=none,readonly=on"
         " -device nvme,serial=mv0,drive=d0")
    assert ",," in km.qemu_drive_opt("/tmp/a,b.img")


def test_qemu_drive_opt_rejects_shell_rewrites():
    for bad in ("/tmp/a b.img", "/tmp/x\"y.img",
                "/tmp/o$(touch x).img", "/tmp/a;b.img",
                "/tmp/a`b.img", "/tmp/a'b.img"):
        with pytest.raises(ValueError):
            km.qemu_drive_opt(bad)
    for bad_id in ("d 0", "d;0", "d$0", 'd"0'):
        with pytest.raises(ValueError):
            km.qemu_drive_opt("/tmp/disk.img", drive_id=bad_id)
    for bad_serial in ("mv 0", "mv;0", "mv$0", "mv`0"):
        with pytest.raises(ValueError):
            km.qemu_drive_opt("/tmp/disk.img", serial=bad_serial)
    # Honest spellings, including the comma QEMU needs
    # doubled, still build the exact same option text.
    assert km.qemu_drive_opt("/tmp/a,b.img") == \
        ("-drive file=/tmp/a,,b.img,if=none,id=d0,format=raw,"
         "cache=none,readonly=on"
         " -device nvme,serial=mv0,drive=d0")


def test_qemu_drive_opt_rejects_joined_scratch_spelling():
    evil = km.scratch_img_path("/tmp/disk.img", "k$(touch x)")
    with pytest.raises(ValueError):
        km.qemu_drive_opt(evil)
    clean = km.scratch_img_path("/tmp/disk.img", "7.0")
    assert "scratch-7.0.img" in km.qemu_drive_opt(clean)


def test_validate_vng_token_accepts_release_tokens():
    for good in ("v7.0.14", "v7.3-rc3", "v6.12", "6.12.114",
                 "7.0.14-070014-generic", "a_b.c-d"):
        km.validate_vng_token(good, "kernel selector")


def test_validate_vng_token_rejects_rewrites():
    for bad in ("", "-evil", "../evil", "v7.0.14 x",
                "v7.0.14;touch x", "v7.0.14$(touch x)",
                "v7.0.14`touch x`", 'v7.0.14"x', "v7.0.14'x",
                "v7.0.14|x", "v7.0.14&x", "v7.0.14*x",
                "v7.0.14?x", "v7.0.14#x", "v7.0.14~x",
                "v7.0.14\\x", "v7.0.14/x"):
        with pytest.raises(ValueError):
            km.validate_vng_token(bad, "kernel selector")


def test_vng_download_cmd_rejects_rewrites():
    assert km.vng_download_cmd("/usr/bin/vng", "v7.0.14") == \
        ["/usr/bin/vng", "--run", "v7.0.14", "--dry-run"]
    for bad in ("v7.0.14 x", "v7.0.14;touch x",
                "v7.0.14$(touch x)", "../evil", ""):
        with pytest.raises(ValueError):
            km.vng_download_cmd("/usr/bin/vng", bad)


def test_persisted_counts_strict():
    lines = ['{"kind": "bounce_attempt"}\n', "\n",
             '{"kind": "map_result"}\n']
    assert km.persisted_counts(lines) == {"bounce_attempt": 1,
                                          "map_result": 1}
    with pytest.raises(ValueError):
        km.persisted_counts(['{"kind": "bounce_attempt"}\n',
                             "not json\n"])
    with pytest.raises(ValueError):
        km.persisted_counts(['{"nkind": 1}\n'])
    # Round 3: valid-JSON scalars refuse as malformed lines,
    # never AttributeError.
    for scalar in ("null\n", "[]\n", '"s"\n', "4\n"):
        with pytest.raises(ValueError):
            km.persisted_counts(
                ['{"kind": "bounce_attempt"}\n', scalar])


def _event_line(kind, data):
    return json.dumps({"kind": kind, "data": data}) + "\n"


def _byte_lines():
    return [
        _event_line("bounce_attempt", {"requested_bytes": "4080"}),
        _event_line("bounce_attempt", {"requested_bytes": "4096"}),
        _event_line("map_result", {"mapped_bytes": "8176"}),
        _event_line("sync_request", {"length": "8176"}),
        _event_line("copy", {"direction": "original_to_bounce",
                             "bytes": "4080"}),
        _event_line("copy", {"direction": "original_to_bounce",
                             "bytes": "4096"}),
        _event_line("copy", {"direction": "bounce_to_original",
                             "bytes": "8176"}),
        _event_line("unmap", {"mapping_id": "gen-1"}),
        _event_line("pool_sample", {"used_bytes": "0"}),
        "\n",
    ]


def test_persisted_bytes_sums_per_kind_and_direction():
    sums = km.persisted_bytes(_byte_lines())
    assert sums["requested"] == 8176
    assert sums["mapped"] == 8176
    assert sums["sync"] == 8176
    assert sums["copy"] == {"original_to_bounce": 8176,
                            "bounce_to_original": 8176}


def test_persisted_bytes_rejects_malformed_line():
    with pytest.raises(ValueError):
        km.persisted_bytes(["not json\n"])


def test_persisted_bytes_rejects_missing_field():
    with pytest.raises(ValueError):
        km.persisted_bytes(
            [_event_line("bounce_attempt", {})])


def test_persisted_bytes_rejects_bad_direction():
    with pytest.raises(ValueError):
        km.persisted_bytes([_event_line(
            "copy", {"direction": "sideways", "bytes": "8"})])


def test_persisted_bytes_rejects_negative():
    with pytest.raises(ValueError):
        km.persisted_bytes([_event_line(
            "map_result", {"mapped_bytes": "-8"})])


def test_resolve_inputs():
    assert km.resolve_inputs("/tmp/m.deb", None) == ("deb",
                                                     "/tmp/m.deb")
    assert km.resolve_inputs(None, "/tmp/b") == ("bundle",
                                                 "/tmp/b")
    with pytest.raises(ValueError):
        km.resolve_inputs("/tmp/m.deb", "/tmp/b")
    with pytest.raises(ValueError):
        km.resolve_inputs(None, None)


def test_merge_summary_keys_by_id():
    old = [{"id": "6.0", "ok": False}, {"id": "7.0", "ok": True}]
    new = [{"id": "6.0", "ok": True}]
    merged = km.merge_summary(old, new)
    assert {r["id"]: r["ok"] for r in merged} == {"6.0": True,
                                                 "7.0": True}


def test_merge_summary_appends_new_ids():
    merged = km.merge_summary([{"id": "6.0", "ok": True}],
                              [{"id": "7.0", "ok": True}])
    assert [r["id"] for r in merged] == ["6.0", "7.0"]


def test_check_out_collisions(tmp_path):
    (tmp_path / "7.0").mkdir()
    assert km.check_out_collisions(str(tmp_path),
                                   ["6.0", "7.0"]) == ["7.0"]
    assert km.check_out_collisions(str(tmp_path), ["6.0"]) == []


def _artifacts():
    return {"mode": "deb", "binary": {"path": "/usr/bin/memveil",
                                      "sha256": "a" * 64},
            "dpkg_version": "0.1.0-1",
            "bpf": {"attempt": "b" * 64, "lifecycle": "c" * 64,
                    "copy": "d" * 64},
            "bpftrace": "bpftrace v0.25.0",
            "bpftool": "bpftool v7.7.0"}


def _tools():
    return {"bpftrace": "bpftrace v0.25.0",
            "bpftool": "bpftool v7.7.0"}


def test_check_artifacts_valid_passes():
    assert km.check_artifacts(_artifacts(), _tools()) == []


def test_check_artifacts_version_drift_fails():
    arts = _artifacts()
    arts["bpftrace"] = "bpftrace v0.24.0"
    assert km.check_artifacts(arts, _tools())


def test_check_artifacts_bad_sha_fails():
    arts = _artifacts()
    arts["bpf"]["copy"] = "xyz"
    assert km.check_artifacts(arts, _tools())


def test_check_artifacts_missing_bpf_fails():
    arts = _artifacts()
    del arts["bpf"]["copy"]
    assert km.check_artifacts(arts, _tools())


def _loaded_session():
    return {"environment": {"evidence": _object_evidence()}}


_OBJECTS3 = ["attempt", "lifecycle", "copy"]


def test_check_loaded_objects_match_passes():
    assert km.check_loaded_objects(
        _artifacts(), _loaded_session(), _OBJECTS3) == []


def test_check_loaded_objects_mismatch_fails():
    session = _loaded_session()
    for item in session["environment"]["evidence"]:
        if item["source"] == "lc.object.sha256":
            item["interpretation"] = "e" * 64
    fails = km.check_loaded_objects(
        _artifacts(), session, _OBJECTS3)
    assert len(fails) == 1 and "lifecycle" in fails[0]


def test_check_loaded_objects_missing_identity_fails():
    session = {"environment": {"evidence": [
        {"type": "provenance", "source": "copy.deferred",
         "interpretation": "0"}]}}
    fails = km.check_loaded_objects(
        _artifacts(), session, _OBJECTS3)
    assert len(fails) == 3
    assert all("missing or malformed" in f for f in fails)


def test_check_loaded_objects_no_evidence_fails():
    fails = km.check_loaded_objects(_artifacts(), {}, _OBJECTS3)
    assert fails and "environment evidence" in fails[0]


def test_check_loaded_objects_none_session_skips():
    assert km.check_loaded_objects(
        _artifacts(), None, _OBJECTS3) == []


def test_check_loaded_objects_skips_malformed_sidecar():
    # Malformed sidecar hashes belong to check_artifacts;
    # the loaded check compares only well-formed ones.
    arts = _artifacts()
    arts["bpf"]["copy"] = "xyz"
    assert km.check_loaded_objects(
        arts, _loaded_session(), _OBJECTS3) == []


def test_check_loaded_objects_partial_channel_set():
    # F8: only evaluated objects are required. A session
    # reporting just the attempt hash passes an
    # attempt-only row but fails a lifecycle row.
    session = {"environment": {"evidence": [
        {"type": "provenance", "source": "object.sha256",
         "interpretation": "b" * 64}]}}
    assert km.check_loaded_objects(
        _artifacts(), session, ["attempt"]) == []
    fails = km.check_loaded_objects(
        _artifacts(), session, ["attempt", "lifecycle"])
    assert len(fails) == 1 and "lifecycle" in fails[0]


def test_check_loaded_objects_malformed_session_hash_fails():
    # F8: a non-hex session hash for an evaluated object
    # fails even when the sidecar matches nothing.
    session = _loaded_session()
    for item in session["environment"]["evidence"]:
        if item["source"] == "cp.object.sha256":
            item["interpretation"] = "xyz"
    fails = km.check_loaded_objects(
        _artifacts(), session, _OBJECTS3)
    assert len(fails) == 1 and "copy" in fails[0]


def test_check_loaded_objects_duplicate_source_fails():
    # F8: two hashes for one object refuse; last-wins
    # would hide which one record loaded.
    session = _loaded_session()
    session["environment"]["evidence"].append(
        {"type": "provenance", "source": "object.sha256",
         "interpretation": "b" * 64})
    fails = km.check_loaded_objects(
        _artifacts(), session, _OBJECTS3)
    assert len(fails) == 1 and "duplicate" in fails[0]


def test_check_loaded_objects_extra_hash_ignored():
    # F8: hashes for unevaluated objects cannot credit
    # the row, but they do not fail it either.
    assert km.check_loaded_objects(
        _artifacts(), _loaded_session(), ["attempt"]) == []


def test_check_loaded_objects_trailing_newline_refused():
    # Round 3: 64 hex digits plus a newline are not a
    # canonical hash, even when session and sidecar match.
    session = _loaded_session()
    for item in session["environment"]["evidence"]:
        if item["source"] == "object.sha256":
            item["interpretation"] = "b" * 64 + "\n"
    arts = _artifacts()
    arts["bpf"]["attempt"] = "b" * 64 + "\n"
    fails = km.check_loaded_objects(
        arts, session, ["attempt"])
    assert len(fails) == 1 and "attempt" in fails[0]


def _rewrite_loaded(ev, key, source, sha):
    session = json.loads(ev[key])
    for item in session["environment"]["evidence"]:
        if item.get("source") == source:
            item["interpretation"] = sha
    ev[key] = json.dumps(session)


def test_evaluate_objects_match_passes():
    rec = km.evaluate_row(_ev_pass())
    assert rec["ok"], json.dumps(rec["checks"], indent=1)
    assert _check(rec, "objects_match")["ok"]
    assert _check(rec, "busy_objects_match")["ok"]


def test_evaluate_loaded_sidecar_mismatch_fails():
    ev = _ev_pass()
    _rewrite_loaded(ev, "session_text", "cp.object.sha256",
                    "e" * 64)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    check = _check(rec, "objects_match")
    assert not check["ok"] and "copy" in check["detail"]


def test_evaluate_busy_loaded_sidecar_mismatch_fails():
    ev = _ev_pass()
    _rewrite_loaded(ev, "busy_session_text", "object.sha256",
                    "e" * 64)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    check = _check(rec, "busy_objects_match")
    assert not check["ok"] and "attempt" in check["detail"]


def test_evaluate_missing_loaded_identity_fails():
    ev = _ev_pass()
    session = json.loads(ev["session_text"])
    session["environment"]["evidence"] = [
        item for item in session["environment"]["evidence"]
        if not item.get("source", "").endswith("object.sha256")]
    ev["session_text"] = json.dumps(session)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "objects_match")["ok"]


def test_evaluate_missing_release_key_fails_invariants():
    # F9: a lifecycle row whose oracle samples lack the
    # release key cannot relieve hidden cleanups, so the
    # invariants fail naming the unreadable relief.
    ev = _ev_pass()
    lines = []
    for line in ev["oracle_text"].splitlines():
        lines.append(re.sub(r" rel=\d+", "", line))
    ev["oracle_text"] = "\n".join(lines) + "\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    check = _check(rec, "invariants")
    assert not check["ok"] and "relief" in check["detail"]


def test_cache_paths_by_name():
    base = km.cache_base("/home/u", "v7.0.14")
    assert base.endswith("virtme-ng/v7.0.14/amd64")
    assert km.vmlinuz_for_release(
        base, "7.0.14-070014-generic").endswith(
            "boot/vmlinuz-7.0.14-070014-generic")


def test_vng_download_cmd_no_hardcoded_home():
    cmd = km.vng_download_cmd("/home/u/.local/bin/vng", "v7.0.14")
    assert cmd == ["/home/u/.local/bin/vng", "--run", "v7.0.14",
                   "--dry-run"]
    assert "/home/owner" not in " ".join(cmd)


def _admitted_entry():
    return {
        "id": "7.0",
        "release": "7.0.14-070014-generic",
        "upstream": "7.0.14",
        "expected": {
            "attempt-trace": {"verdict": "admitted",
                              "reason_class": "live-verified"},
            "mapping-lifecycle": {"verdict": "admitted",
                                  "reason_class": "live-verified"},
            "copy-actual": {"verdict": "admitted",
                            "reason_class": "live-verified"},
        },
        "oracle": {"omitted": []},
        "source": {
            "kind": "archive",
            "vng_version": "v7.0.14",
            "archive_date": "2026-06-27 15:46",
            "vmlinuz_sha256": "a" * 64,
            "modules_manifest_sha256": "b" * 64,
        },
    }


def _doctor_all_available():
    return {
        "mode": "load-check",
        "verdict": "ready",
        "guest": {"tech": "ordinary", "signals": [],
                  "conflict": ""},
        "capabilities": [
            {"id": "attempt-trace", "status": "available",
             "reason_code": "available",
             "reason": _verified_reason("attempt-trace")},
            {"id": "mapping-lifecycle", "status": "available",
             "reason_code": "available",
             "reason": _verified_reason("mapping-lifecycle")},
            {"id": "copy-actual", "status": "available",
             "reason_code": "available",
             "reason": _verified_reason("copy-actual")},
        ],
    }


def _doctor_all_passive():
    return {
        "mode": "passive",
        "verdict": "ready-load-unchecked",
        "guest": {"tech": "ordinary", "signals": [],
                  "conflict": ""},
        "capabilities": [
            {"id": "attempt-trace",
             "status": "available-load-unchecked",
             "reason_code": "available",
             "reason": _verified_reason("attempt-trace")},
            {"id": "mapping-lifecycle",
             "status": "available-load-unchecked",
             "reason_code": "available",
             "reason": _verified_reason("mapping-lifecycle")},
            {"id": "copy-actual",
             "status": "available-load-unchecked",
             "reason_code": "available",
             "reason": _verified_reason("copy-actual")},
        ],
    }


def _oracle_text():
    lines = []
    for t, mult in ((900, 0), (1000, 0), (2000, 1), (2100, 1)):
        lines.append("T %d tp=%d map=%d unmap=%d rel=%d copy=%d syncc=%d "
                     "syncd=%d tpb=%d mapd0=0 mapd1=%d mapd2=%d "
                     "mapd3=0 copyd0=0 copyd1=%d copyd2=%d "
                     "copyd3=0" % (
                         t, 13000 * mult, 13000 * mult,
                         13000 * mult, 13000 * mult, 16000 * mult,
                         13000 * mult, 0, _TBYTES * mult,
                         10000 * mult, 3000 * mult,
                         13000 * mult, 3000 * mult))
    for t, add in ((2000000000, 0), (5000000000, 1000),
                   (23000000000, 3500),
                   (26000000000, 3500)):
        lines.append("T %d tp=%d map=%d unmap=%d rel=%d copy=%d syncc=%d "
                     "syncd=%d tpb=%d mapd0=0 mapd1=10000 "
                     "mapd2=%d mapd3=0 copyd0=0 copyd1=%d "
                     "copyd2=%d copyd3=0" % (
                         t, 13000 + add, 13000 + add,
                         13000 + add, 13000 + add, 25990 + 2 * add,
                         13000 + add, 0,
                         _TBYTES + add * 65536, 3000 + add,
                         13000 + add, 3000 + add))
    return "\n".join(lines) + "\n"


def _busy_times():
    return {"spawn_ns": 3000000000, "ready_ns": 4000000000,
            "stop_ns": 24000000000,
            "exit_ns": 25000000000}


def _busy_persisted():
    return {"bounce_attempt": 2500, "map_result": 2500,
            "unmap": 2500, "copy": 5000,
            "sync_request": 2500}


def _busy_miss_snaps_text():
    oracle = ["tracepoint_swiotlb_swiotlb_bounced_1",
              "fexit_vmlinux_swiotlb_tbl_map_single_2",
              "fentry_vmlinux___swiotlb_tbl_unmap_single_3",
              "fentry_vmlinux_swiotlb_release_slots_4",
              "fentry_vmlinux_swiotlb_bounce_5",
              "fentry_vmlinux___swiotlb_sync_single_for_cpu_6",
              "fentry_vmlinux___swiotlb_sync_single_for_device_7",
              "interval_ms_500_8"]
    mv = ["mv_swiotlb_attempt", "mv_map_result", "mv_unmap",
          "mv_map_outer", "mv_map_enter", "mv_release",
          "mv_bounce", "mv_sync"]

    def progs(names):
        return [{"name": name, "recursion_misses": 0}
                for name in names]

    return [(4000000000, json.dumps(progs(oracle))),
            (6000000000,
             json.dumps(progs(oracle + mv))),
            (24000000000, json.dumps(progs(oracle)))]


def _miss_snaps_text():
    oracle = ["tracepoint_swiotlb_swiotlb_bounced_1",
              "fexit_vmlinux_swiotlb_tbl_map_single_2",
              "fentry_vmlinux___swiotlb_tbl_unmap_single_3",
              "fentry_vmlinux_swiotlb_release_slots_4",
              "fentry_vmlinux_swiotlb_bounce_5",
              "fentry_vmlinux___swiotlb_sync_single_for_cpu_6",
              "fentry_vmlinux___swiotlb_sync_single_for_device_7",
              "interval_ms_500_8"]
    mv = ["mv_swiotlb_attempt", "mv_map_result", "mv_unmap",
          "mv_map_outer", "mv_map_enter", "mv_release",
          "mv_sync_cpu", "mv_sync_device", "mv_bounce",
          "mv_bounce_exit"]

    def progs(names, misses):
        out = []
        for name in names:
            prog = {"name": name}
            if name in misses:
                prog["recursion_misses"] = misses[name]
            out.append(prog)
        return out

    snaps = [
        (500, progs(oracle, {})),
        (1200, progs(oracle + mv, {
            "fentry_vmlinux_swiotlb_bounce_4": 0,
            "mv_map_result": 1,
            "mv_bounce": 3})),
        (1800, progs(oracle + mv, {
            "fentry_vmlinux_swiotlb_bounce_4": 0,
            "mv_map_result": 6,
            "mv_bounce": 6})),
        (2200, progs(oracle, {
            "fentry_vmlinux_swiotlb_bounce_4": 0})),
    ]
    return [(t, json.dumps(p)) for t, p in snaps]


def _object_evidence(attempt_only=False):
    # Loaded-object identity record always emits: attempt
    # always, lifecycle/copy only when admitted. Hashes
    # match the _artifacts sidecars.
    items = [{"type": "provenance", "source": "object.sha256",
              "interpretation": "b" * 64}]
    if attempt_only:
        return items
    return items + [
        {"type": "provenance", "source": "lc.object.sha256",
         "interpretation": "c" * 64},
        {"type": "provenance", "source": "cp.object.sha256",
         "interpretation": "d" * 64},
    ]


def _lc_provenance(map_misses=0, enter_misses=0, outer_misses=0,
                   unmap_misses=0, release_misses=0):
    return [
        {"type": "provenance",
         "source": "lifecycle.mv_map_result_misses",
         "interpretation": str(map_misses)},
        {"type": "provenance",
         "source": "lifecycle.mv_map_enter_misses",
         "interpretation": str(enter_misses)},
        {"type": "provenance",
         "source": "lifecycle.mv_map_outer_misses",
         "interpretation": str(outer_misses)},
        {"type": "provenance",
         "source": "lifecycle.mv_unmap_misses",
         "interpretation": str(unmap_misses)},
        {"type": "provenance",
         "source": "lifecycle.mv_release_misses",
         "interpretation": str(release_misses)},
    ]


def _honest_lc_reason(base):
    # Admitted lifecycle always carries the breakdown and
    # the lower-bound label, in grammar order.
    return base + _lc_channels() + "; " + km.CONCEAL_LABEL


def _session_text(recovered=0):
    return json.dumps({
        "product": {"name": "memveil", "version": "memveil-0.1.1"},
        "capture": {"window": {"start_ns": "1000",
                               "end_ns": "2000"}},
        "quality": {"detail": {"status": "partial",
                               "loss_count": "12",
                               "reason": _honest_lc_reason(
                                   _loss_text(
                                       recursion_missed=12))},
                    "aggregate": {"status": "complete_for_scope",
                                  "loss_count": "0",
                                  "scope": "counter snapshots "
                                           "attached [1000,2000)"}},
        "environment": {"evidence": [
            {"type": "provenance", "source": "copy.deferred",
             "interpretation": "0"},
            {"type": "provenance", "source": "copy.recovered",
             "interpretation": str(recovered)}]
            + _lc_provenance(map_misses=6)
            + _object_evidence()},
    })


def _ev_pass():
    return {
        "entry": _admitted_entry(),
        "tools": _tools(),
        "dd_count": 128,
        "vng_exit": "0",
        "fail_txt": None,
        "doctor_text": json.dumps(_doctor_all_available()),
        "doctor_exit": "0",
        "doctor_passive_text": json.dumps(_doctor_all_passive()),
        "doctor_passive_exit": "0",
        "sev_sysfs_text": "absent",
        "uname_text": _uname7(),
        "mods_text": _mods7(),
        "cache_dir": _CACHE7,
        "hooks_text": json.dumps({
            "present": {"tp": True, "map": True, "unmap": True,
                        "copy": True, "syncc": True,
                        "syncd": True},
            "omitted": []}),
        "artifacts_text": json.dumps(_artifacts()),
        "refusals": {},
        "record_exit": "4",
        "report_exit": "4",
        "report_json_exit": "4",
        "session_text": _session_text(),
        "workload_text": _workload_v2(1100, 1900),
        "oracle_text": _oracle_text(),
        "oracle_stderr": "stdin:7: WARNING: Success\n",
        "miss_snaps": _miss_snaps_text(),
        "persisted": {"bounce_attempt": 13000,
                      "map_result": 12994, "unmap": 13000,
                      "copy": 15994,
                      "sync_request": 13000},
        "persisted_copy_dirs": {"original_to_bounce": 12994,
                                "bounce_to_original": 3000},
        "persisted_bytes": _byte_sums(_TBYTES, _TBYTES,
                                      _TBYTES, _TBYTES,
                                      _RBYTES),
        "events_error": None,
        "counters": {"swiotlb.bounce_attempts": 13000,
                     "swiotlb.requested_bytes": _TBYTES},
        "counters_error": None,
        "blockstat_text": json.dumps(
            {"data": {"dev": "nvme0n1",
                      "read_before": 1000000,
                      "read_after": 1000000 + 640 * 2048,
                      "write_before": 3000000,
                      "write_after": 3000000},
             "scratch": {"dev": "nvme1n1",
                         "write_before": 2000000,
                         "write_after": 2000000 + 64 * 2048,
                         "read_before": 4000000,
                         "read_after": 4000000}}),
        "udev_exit": "0\n",
        "udev_out": "$ udevadm settle --timeout=60\n",
        "busy_record_exit": "0",
        "busy_times_text": json.dumps(_busy_times()),
        "busy_persisted": _busy_persisted(),
        "busy_events_error": None,
        "busy_end_reason": "signal\n",
        "busy_out_text": "phase busy start_ns 2500000000 "
                         "end_ns 25500000000 bytes 104857600 "
                         "ios 100\nbuf busy mod4096=0\n",
        "busy_session_text": json.dumps(_honest_busy_session()),
        "busy_miss_snaps": _busy_miss_snaps_text(),
        "busy_counters": {"swiotlb.bounce_attempts": 2500,
                          "swiotlb.requested_bytes":
                          2500 * 65536},
        "busy_counters_error": None,
        "busy_validate_rc": 0,
        "busy_validate_out": "capture OK: 1 events\n",
        "busy_report_exit": "0",
        "busy_report_json_exit": "0",
        "dmesg_text": "[1.0] memveil-matrix-abc\n[2.0] nvme ready\n",
        "dmesg_scan_text": json.dumps(
            {"marker": "memveil-matrix-abc",
             "marker_present": True, "suspicious": 0}),
        "validate_rc": 0,
        "validate_out": "capture OK: 1 events\n",
    }


def _check(rec, name):
    for check in rec["checks"]:
        if check["name"] == name:
            return check
    raise AssertionError("missing check " + name)


def test_evaluate_full_row_passes():
    rec = km.evaluate_row(_ev_pass())
    assert rec["ok"], json.dumps(rec["checks"], indent=1)
    assert rec["oracle_overall"] == "SHORT-COVERED"
    assert _check(rec, "channels")["ok"]
    assert _check(rec, "recursion_reported")["ok"]
    assert _check(rec, "window")["ok"]
    assert _check(rec, "floors")["ok"]
    assert _check(rec, "invariants")["ok"]
    assert _check(rec, "capture_valid")["ok"]


def _honest_busy_session(**over):
    # _ev_pass busy leg with honest lifecycle evidence:
    # breakdown, provenance and the lower-bound label.
    session = _busy2_session(**over)
    session["quality"]["detail"]["reason"] = _honest_lc_reason(
        session["quality"]["detail"]["reason"])
    session["quality"]["detail"]["status"] = "partial"
    session["environment"]["evidence"] += _lc_provenance()
    return session


def _ev_labeled_triggers(labeled):
    ev = _ev_pass()
    session = json.loads(ev["session_text"])
    reason = _loss_text(recursion_missed=12) + _lc_channels()
    if labeled:
        reason += "; " + km.CONCEAL_LABEL
    session["quality"]["detail"]["reason"] = reason
    session["environment"]["evidence"][:] = [
        item for item in session["environment"]["evidence"]
        if not (isinstance(item, dict)
                and item.get("source", "").startswith("lifecycle.mv_"))]
    session["environment"]["evidence"] += _lc_provenance(
        map_misses=12)
    ev["session_text"] = json.dumps(session)
    return ev


def test_evaluate_labeled_triggers_row_passes():
    rec = km.evaluate_row(_ev_labeled_triggers(True))
    assert rec["ok"], rec["detail"]
    assert _check(rec, "conceal_label")["ok"]


def test_evaluate_unlabeled_triggers_row_fails():
    rec = km.evaluate_row(_ev_labeled_triggers(False))
    assert not rec["ok"]
    assert not _check(rec, "conceal_label")["ok"]
    assert "lacks the lower-bound label" in \
        _check(rec, "conceal_label")["detail"]


def _insert_before_label(reason, suffix):
    # Liveness/first-unknown suffixes precede the
    # concealment label in grammar order.
    tail = "; " + km.CONCEAL_LABEL
    assert reason.endswith(tail), reason[-60:]
    return reason[:len(reason) - len(tail)] + suffix + tail


def test_evaluate_covered_row_stands_with_liveness_suffix():
    ev = _ev_pass()
    session = json.loads(ev["session_text"])
    session["quality"]["detail"]["reason"] = _insert_before_label(
        session["quality"]["detail"]["reason"], _SUFFIX_UNVERIFIED)
    ev["session_text"] = json.dumps(session)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], rec["detail"]
    assert _check(rec, "window")["ok"]
    assert not _check(rec, "channels")["ok"]
    assert "EXACT-UNPROVEN" in _check(rec, "channels")["detail"]
    assert "SHORT-COVERED" in _check(rec, "channels")["detail"]


def test_evaluate_fails_vng_exit():
    ev = _ev_pass()
    ev["vng_exit"] = "1"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "vng_exit")["ok"]


def test_evaluate_fails_on_fail_txt():
    ev = _ev_pass()
    ev["fail_txt"] = "record exited before ready\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "no_fail_txt")["ok"]


def test_evaluate_requires_progs_snapshots():
    ev = _ev_pass()
    ev["miss_snaps"] = [(500, "[]"), (2200, "[]")]
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "progs_complete")["ok"]


def test_evaluate_rejects_unparseable_progs():
    ev = _ev_pass()
    snaps = list(ev["miss_snaps"])
    snaps[2] = (1800, "bogus")
    ev["miss_snaps"] = snaps
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "progs_complete")["ok"]


def test_evaluate_fails_record_exit_three():
    ev = _ev_pass()
    ev["record_exit"] = "3"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "record_finalized")["ok"]
    assert "record.stderr" in rec["detail"]


def test_evaluate_fails_report_mismatch():
    ev = _ev_pass()
    ev["report_exit"] = "0"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "report_consistent")["ok"]


def test_evaluate_fails_lost_oracle_events():
    ev = _ev_pass()
    ev["oracle_stderr"] = "Lost 3 events\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "oracle_health")["ok"]


def test_evaluate_fails_dmesg_suspicious():
    ev = _ev_pass()
    ev["dmesg_scan_text"] = json.dumps(
        {"marker": "memveil-matrix-abc", "marker_present": True,
         "suspicious": 2})
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "dmesg")["ok"]


def test_evaluate_fails_unredacted_dmesg():
    ev = _ev_pass()
    ev["dmesg_text"] = "[mem 0x00000000f8000000-0xfbffffff]\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "dmesg")["ok"]


def test_evaluate_fails_validate_rc():
    ev = _ev_pass()
    ev["validate_rc"] = 1
    ev["validate_out"] = "invalid: bad count\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "capture_valid")["ok"]


def test_evaluate_fails_events_error():
    ev = _ev_pass()
    ev["persisted"] = None
    ev["events_error"] = "malformed events line 3"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "channels")["ok"]


def test_evaluate_fails_doctor_mismatch():
    ev = _ev_pass()
    doctor = _doctor_all_available()
    doctor["capabilities"][2] = {
        "id": "copy-actual", "status": "unavailable",
        "reason": "live layout differs"}
    ev["doctor_text"] = json.dumps(doctor)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "doctor")["ok"]


def test_evaluate_fails_doctor_exit():
    ev = _ev_pass()
    ev["doctor_exit"] = "3"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "doctor_exit")["ok"]


def test_passive_doctor_available_fails():
    loadcheck = _doctor_all_available()
    passive = _doctor_all_passive()
    passive["capabilities"][0]["status"] = "available"
    ok, _ = km.check_passive_doctor(passive, loadcheck)
    assert not ok


def test_passive_doctor_ready_fails():
    loadcheck = _doctor_all_available()
    passive = _doctor_all_passive()
    passive["verdict"] = "ready"
    ok, _ = km.check_passive_doctor(passive, loadcheck)
    assert not ok


def test_passive_doctor_code_drift_fails():
    loadcheck = {
        "mode": "load-check",
        "verdict": "unavailable",
        "capabilities": [
            {"id": "attempt-trace", "status": "available",
             "reason_code": "available",
             "reason": _verified_reason("attempt-trace")},
            {"id": "mapping-lifecycle", "status": "unavailable",
             "reason_code": "profile",
             "reason": "no profile covers this kernel"},
            {"id": "copy-actual", "status": "unavailable",
             "reason_code": "profile",
             "reason": "no profile covers this kernel"},
        ],
    }
    passive = {
        "mode": "passive",
        "verdict": "unavailable",
        "capabilities": [
            {"id": "attempt-trace",
             "status": "available-load-unchecked",
             "reason_code": "available",
             "reason": _verified_reason("attempt-trace")},
            {"id": "mapping-lifecycle", "status": "unavailable",
             "reason_code": "tracefs-denied",
             "reason": "tracefs denied (privilege)"},
            {"id": "copy-actual", "status": "unavailable",
             "reason_code": "profile",
             "reason": "no profile covers this kernel"},
        ],
    }
    ok, _ = km.check_passive_doctor(passive, loadcheck)
    assert not ok
    passive["capabilities"][1]["reason_code"] = "profile"
    passive["capabilities"][1]["reason"] = "no profile covers this kernel"
    ok, detail = km.check_passive_doctor(passive, loadcheck)
    assert ok, detail


def test_sev_sysfs_present_fails():
    loadcheck = _doctor_all_available()
    ok, _ = km.check_guest_ordinary(loadcheck, "vmpl\n")
    assert not ok
    ok, detail = km.check_guest_ordinary(loadcheck, "absent")
    assert ok, detail


def test_guest_not_ordinary_fails():
    loadcheck = _doctor_all_available()
    loadcheck["guest"]["tech"] = "unknown"
    ok, _ = km.check_guest_ordinary(loadcheck, "absent")
    assert not ok
    loadcheck["guest"]["tech"] = "ordinary"
    loadcheck["guest"]["conflict"] = "sev-guest node present " \
        "but cpu flags lack sev"
    ok, _ = km.check_guest_ordinary(loadcheck, "absent")
    assert not ok
    loadcheck["guest"]["conflict"] = ""
    loadcheck["guest"]["signals"] = ["sev-vmpl:0"]
    ok, _ = km.check_guest_ordinary(loadcheck, "absent")
    assert not ok


def _btf_refused_caps(status_available):
    caps = []
    reason = "BTF absent (kernel built without BTF)"
    for cap in km.CAPS:
        if cap == "attempt-trace" and status_available:
            caps.append(
                {"id": cap, "status": "available",
                 "reason_code": "available",
                 "reason": _verified_reason(cap)})
        else:
            caps.append(
                {"id": cap, "status": "unavailable",
                 "reason_code": "btf-absent-config",
                 "reason": reason})
    return caps


def test_evaluate_nobtf_row_passes_with_codes():
    ev = _ev_pass()
    ev["busy_session_text"] = json.dumps(_busy2_session())
    entry = _admitted_entry()
    entry["expected"] = {
        "attempt-trace": {"verdict": "admitted",
                          "reason_class": "live-verified"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "btf-absent"},
        "copy-actual": {"verdict": "refused",
                        "reason_class": "btf-absent"},
    }
    ev["entry"] = entry
    ev["persisted"] = {"bounce_attempt": 13000}
    _set_session_loss(ev)
    snaps = []
    for stamp, text in ev["miss_snaps"]:
        progs = [prog for prog in json.loads(text)
                 if not prog.get("name", "").startswith("mv_")
                 or prog.get("name") == "mv_swiotlb_attempt"]
        snaps.append((stamp, json.dumps(progs)))
    ev["miss_snaps"] = snaps
    ev["doctor_text"] = json.dumps({
        "mode": "load-check",
        "verdict": "unavailable",
        "guest": {"tech": "ordinary", "signals": [],
                  "conflict": ""},
        "capabilities": _btf_refused_caps(True)})
    ev["doctor_exit"] = "3"
    passive = _btf_refused_caps(True)
    passive[0]["status"] = "available-load-unchecked"
    ev["doctor_passive_text"] = json.dumps({
        "mode": "passive",
        "verdict": "unavailable",
        "capabilities": passive})
    ev["doctor_passive_exit"] = "3"
    out = "memveil record: BTF absent (kernel built without " \
        "BTF)\nmemveil record: code: btf-absent-config\n"
    ev["refusals"] = {
        "cap-mapping-lifecycle": {"exit": "3", "out": out,
                                  "exists": "no"},
        "cap-copy-actual": {"exit": "3", "out": out,
                            "exists": "no"},
        "combined": {"exit": "3", "out": out, "exists": "no"},
    }
    rec = km.evaluate_row(ev)
    assert rec["ok"], json.dumps(rec["checks"], indent=1)
    assert _check(rec, "doctor_passive")["ok"]
    assert _check(rec, "doctor_passive_exit")["ok"]
    assert _check(rec, "guest_ordinary")["ok"]
    assert _check(rec, "refusals")["ok"]


def test_evaluate_lockdown_row_passes_with_codes():
    ev = _ev_pass()
    entry = _admitted_entry()
    entry["boot_append"] = ["lockdown=confidentiality"]
    entry["expected"] = {
        cap: {"verdict": "refused",
              "reason_class": "lockdown"}
        for cap in km.CAPS
    }
    ev["entry"] = entry
    ev["uname_text"] = _uname7("quiet swiotlb=131072,force "
                               "lockdown=confidentiality")
    ev["lockdown_text"] = "none integrity [confidentiality]\n"
    reason = "kernel lockdown is confidentiality (cmdline): " \
        "tracefs is hidden and bpf_probe_read_kernel is denied"
    caps = [{"id": cap, "status": "unavailable",
             "reason_code": "lockdown-confidentiality",
             "reason": reason} for cap in km.CAPS]
    ev["doctor_text"] = json.dumps({
        "mode": "load-check",
        "verdict": "unavailable",
        "guest": {"tech": "ordinary", "signals": [],
                  "conflict": ""},
        "capabilities": caps})
    ev["doctor_exit"] = "3"
    ev["doctor_passive_text"] = json.dumps({
        "mode": "passive",
        "verdict": "unavailable",
        "capabilities": caps})
    ev["doctor_passive_exit"] = "3"
    out = "memveil record: %s\n" % reason + \
        "memveil record: code: lockdown-confidentiality\n"
    ev["refusals"] = {
        "cap-attempt-trace": {"exit": "3", "out": out,
                              "exists": "no"},
        "cap-mapping-lifecycle": {"exit": "3", "out": out,
                                  "exists": "no"},
        "cap-copy-actual": {"exit": "3", "out": out,
                            "exists": "no"},
        "combined": {"exit": "3", "out": out, "exists": "no"},
    }
    # Refused captures produce no sessions: drop the
    # admitted-shaped fixtures rather than passing
    # vacuously with them.
    ev["session_text"] = None
    ev["busy_session_text"] = None
    rec = km.evaluate_row(ev)
    assert rec["ok"], json.dumps(rec["checks"], indent=1)
    assert _check(rec, "lockdown_effective")["ok"]
    assert _check(rec, "guest_ordinary")["ok"]
    assert _check(rec, "refusals")["ok"]


def test_evaluate_fails_omitted_drift():
    ev = _ev_pass()
    ev["hooks_text"] = json.dumps(
        {"present": {"tp": True, "map": True, "unmap": False,
                     "copy": True, "syncc": False,
                     "syncd": False},
         "omitted": ["unmap", "syncc", "syncd"]})
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "omitted")["ok"]


def test_evaluate_fails_window_escape():
    ev = _ev_pass()
    ev["workload_text"] = _workload_v2(100, 1900)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "window")["ok"]


def test_evaluate_copy_shortfall_size_omit_padding_fails():
    ev = _ev_pass()
    ev["persisted"] = dict(ev["persisted"])
    ev["persisted"]["copy"] = 25900
    _add_snap_misses(ev, 2, "mv_bounce", 98)
    _set_session_loss(ev, recursion_missed=6, size_omitted=96)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_split_misses_size_omit_padding_fails():
    ev = _ev_pass()
    ev["persisted"] = dict(ev["persisted"])
    ev["persisted"]["unmap"] = 12995
    _add_snap_misses(ev, 2, "mv_unmap", 5)
    _set_session_loss(ev, recursion_missed=6, size_omitted=5)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_three_channel_misses_duration_padding_fails():
    ev = _ev_pass()
    ev["persisted"] = dict(ev["persisted"])
    ev["persisted"]["bounce_attempt"] = 12995
    ev["persisted"]["unmap"] = 12995
    _add_snap_misses(ev, 2, "mv_swiotlb_attempt", 5)
    _add_snap_misses(ev, 2, "mv_unmap", 5)
    _set_session_loss(ev, recursion_missed=6, duration_omitted=10)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_bytes_size_omit_covers_shortfall():
    ev = _ev_pass()
    _set_session_loss(ev, size_omitted=1)
    ev["persisted_bytes"] = _byte_sums(
        _TBYTES, _TBYTES - 200000, _TBYTES, _TBYTES, _RBYTES)
    rec = km.evaluate_row(ev)
    assert _check(rec, "bytes")["ok"], \
        _check(rec, "bytes")["detail"]


_MV_BY_CHANNEL = {
    "attempt": ["mv_swiotlb_attempt"],
    "map": ["mv_map_result"],
    "unmap": ["mv_unmap", "mv_map_outer", "mv_map_enter",
              "mv_release"],
    "sync": ["mv_sync_cpu", "mv_sync_device"],
    "copy": ["mv_bounce", "mv_bounce_exit"],
}

_MV10 = ["mv_swiotlb_attempt", "mv_map_result", "mv_unmap",
        "mv_map_outer", "mv_map_enter", "mv_release",
        "mv_sync_cpu", "mv_sync_device", "mv_bounce",
        "mv_bounce_exit"]

_ORACLE8 = ["tracepoint_swiotlb_swiotlb_bounced_7",
            "fexit_vmlinux_swiotlb_tbl_map_single_7",
            "fentry_vmlinux___swiotlb_tbl_unmap_single_7",
            "fentry_vmlinux_swiotlb_release_slots_7",
            "fentry_vmlinux_swiotlb_bounce_7",
            "fentry_vmlinux___swiotlb_sync_single_for_cpu_7",
            "fentry_vmlinux___swiotlb_sync_single_for_device_7",
            "interval_ms_500_7"]

_KEPT7 = ["tp", "map", "unmap", "rel", "copy", "syncc", "syncd"]


def _raw_snaps(mv_here=(1, 2), oracle_here=(0, 1, 2, 3)):
    snaps = []
    for idx in range(4):
        progs = [{"name": name} for name in _ORACLE8
                 if idx in oracle_here]
        if idx in mv_here:
            progs += [{"name": name} for name in _MV10]
        snaps.append((idx * 100, progs))
    return snaps


def test_memveil_program_table_pins_expected_names():
    assert km.CHAN_MV_PROGS == _MV_BY_CHANNEL
    assert km.BOUNCE_PROG == "mv_bounce"
    # Loss attribution counts only unconditional emitters: the
    # outer programs' nesting-driven misses would inflate the
    # unmap allowance and the bpftool cross-check past real
    # shortfalls.
    assert km.UNMAP_LOSS_PROGS == ["mv_unmap"]
    assert "mv_map_enter" not in km.NONCOPY_PROGS
    assert "mv_map_outer" not in km.NONCOPY_PROGS
    assert "mv_release" not in km.NONCOPY_PROGS


def test_prog_presence_bracketed_passes():
    snaps = _raw_snaps()
    assert km.check_prog_presence(
        snaps, _CHANNELS5,
        _KEPT7) == []


def test_prog_presence_missing_memveil_program_fails():
    snaps = _raw_snaps()
    _, progs = snaps[2]
    progs[:] = [prog for prog in progs
                if prog["name"] != "mv_unmap"]
    fails = km.check_prog_presence(
        snaps, _CHANNELS5,
        _KEPT7)
    assert len(fails) == 1 and "mv_unmap" in fails[0]


def test_prog_presence_memveil_program_before_record_fails():
    snaps = _raw_snaps(mv_here=(0, 1, 2))
    fails = km.check_prog_presence(
        snaps, _CHANNELS5,
        _KEPT7)
    assert any("mv_unmap" in fail for fail in fails)


def test_prog_presence_memveil_program_after_record_fails():
    snaps = _raw_snaps(mv_here=(1, 2, 3))
    fails = km.check_prog_presence(
        snaps, _CHANNELS5,
        _KEPT7)
    assert any("mv_unmap" in fail for fail in fails)


def test_prog_presence_missing_oracle_program_fails():
    snaps = _raw_snaps(oracle_here=(0, 1, 2))
    fails = km.check_prog_presence(
        snaps, _CHANNELS5,
        _KEPT7)
    assert fails and "snapshot 3" in fails[0]


def test_prog_presence_missing_release_oracle_fails():
    # F9-R1: snapshots without the release oracle prog fail
    # a lifecycle row even when every other probe persists.
    snaps = _raw_snaps()
    for _, progs in snaps:
        progs[:] = [prog for prog in progs
                    if "release_slots" not in prog["name"]]
    fails = km.check_prog_presence(
        snaps, _CHANNELS5,
        _KEPT7)
    assert fails and "release_slots" in fails[0]


def test_prog_presence_omitted_probe_not_required():
    snaps = []
    keep = ["tracepoint_swiotlb_swiotlb_bounced_7",
            "interval_ms_500_7"]
    for idx in range(4):
        progs = [{"name": name} for name in keep]
        if idx in (1, 2):
            progs.append({"name": "mv_swiotlb_attempt"})
        snaps.append((idx * 100, progs))
    assert km.check_prog_presence(
        snaps, ["attempt"], ["tp"]) == []


def test_kept_oracle_probes_subtracts_omitted():
    assert km.kept_oracle_probes(
        ["attempt-trace", "mapping-lifecycle", "copy-actual"],
        ["unmap", "syncc", "syncd"]) == ["tp", "map", "rel", "copy"]


def test_evaluate_renamed_memveil_program_fails():
    ev = _ev_pass()
    ev["persisted"] = dict(ev["persisted"])
    ev["persisted"]["unmap"] = 12995
    snaps = list(ev["miss_snaps"])
    stamp, text = snaps[2]
    progs = json.loads(text)
    for prog in progs:
        if prog.get("name") == "mv_unmap":
            prog["name"] = "mv_unmap_v2"
            prog["recursion_misses"] = 5
    snaps[2] = (stamp, json.dumps(progs))
    ev["miss_snaps"] = snaps
    _set_session_loss(ev, recursion_missed=6, dropped=5)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_missing_memveil_programs_fails():
    ev = _ev_pass()
    ev["persisted"] = dict(ev["persisted"])
    ev["persisted"]["map_result"] = 13000
    _set_session_loss(ev)
    snaps = []
    for stamp, text in ev["miss_snaps"]:
        progs = [prog for prog in json.loads(text)
                 if not prog["name"].startswith("mv_")]
        snaps.append((stamp, json.dumps(progs)))
    ev["miss_snaps"] = snaps
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_lingering_memveil_programs_fail():
    ev = _ev_pass()
    snaps = list(ev["miss_snaps"])
    stamp3, text3 = snaps[3]
    progs3 = json.loads(text3)
    have = {prog["name"] for prog in progs3}
    for name in _MV10:
        if name not in have:
            progs3.append({"name": name, "recursion_misses": 0})
    snaps[3] = (stamp3, json.dumps(progs3))
    ev["miss_snaps"] = snaps
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def _zero_snap_misses(ev):
    snaps = []
    for stamp, text in ev["miss_snaps"]:
        progs = json.loads(text)
        for prog in progs:
            prog.pop("recursion_misses", None)
        snaps.append((stamp, json.dumps(progs)))
    ev["miss_snaps"] = snaps


def _scaled_oracle(maps, tpb):
    lines = []
    for stamp, mult in ((900, 0), (1000, 0), (2000, 1),
                        (2100, 1)):
        lines.append("T %d tp=%d map=%d unmap=%d rel=%d copy=%d syncc=%d "
                     "syncd=%d tpb=%d" % (
                         stamp, maps * mult, maps * mult,
                         maps * mult, maps * mult, 2 * maps * mult,
                         maps * mult, 0, tpb * mult))
    return "\n".join(lines) + "\n"


def _scaled_persisted(maps):
    return {"bounce_attempt": maps, "map_result": maps,
            "unmap": maps, "copy": 2 * maps,
            "sync_request": maps}


def test_evaluate_low_traffic_row_fails_byte_checks():
    ev = _ev_pass()
    ev["oracle_text"] = _scaled_oracle(3100, 65022441)
    ev["persisted"] = _scaled_persisted(3100)
    ev["persisted_bytes"] = _byte_sums(
        req=65022441, mapped=65022441, sync=65022441,
        cob=65022441, cbo=65022441)
    _zero_snap_misses(ev)
    ev["session_text"] = _session_text(recovered=0)
    _set_session_loss(ev)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_oracle_bytes_mismatch_fails():
    ev = _ev_pass()
    lines = []
    for stamp, mult in ((900, 0), (1000, 0), (2000, 1),
                        (2100, 1)):
        lines.append("T %d tp=%d map=%d unmap=%d rel=%d copy=%d syncc=%d "
                     "syncd=%d tpb=%d" % (
                         stamp, 13000 * mult, 13000 * mult,
                         13000 * mult, 13000 * mult, 25990 * mult,
                         13000 * mult, 0,
                         (_BYTES768 // 2) * mult))
    ev["oracle_text"] = "\n".join(lines) + "\n"
    ev["persisted_bytes"] = _byte_sums()
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_counts_over_ceiling_fail():
    ev = _ev_pass()
    ev["oracle_text"] = _scaled_oracle(2600000, _BYTES768)
    ev["persisted"] = _scaled_persisted(2600000)
    ev["persisted_bytes"] = _byte_sums()
    _zero_snap_misses(ev)
    ev["session_text"] = _session_text(recovered=0)
    _set_session_loss(ev)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_byte_sums_over_block_fail():
    ev = _ev_pass()
    ev["persisted_bytes"] = _byte_sums(req=_BYTES768 + 512)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_byte_shortfall_within_loss_passes():
    ev = _ev_pass()
    ev["persisted_bytes"] = _byte_sums(
        _TBYTES, _TBYTES - 100000, _TBYTES, _TBYTES,
        _RBYTES)
    rec = km.evaluate_row(ev)
    assert rec["ok"], json.dumps(rec["checks"], indent=1)


def test_evaluate_non_dict_doctor_fails_closed():
    ev = _ev_pass()
    ev["doctor_text"] = "[]"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "doctor")["ok"]


def test_evaluate_non_dict_hooks_fails_closed():
    ev = _ev_pass()
    ev["hooks_text"] = "[]"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "omitted")["ok"]


def test_evaluate_non_dict_dmesg_scan_fails_closed():
    ev = _ev_pass()
    ev["dmesg_scan_text"] = "[]"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "dmesg")["ok"]


def test_evaluate_non_dict_artifacts_fails_closed():
    ev = _ev_pass()
    ev["artifacts_text"] = "[1]"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "artifacts")["ok"]


def test_evaluate_non_dict_detail_quality_fails_closed():
    ev = _ev_pass()
    session = json.loads(ev["session_text"])
    session["quality"]["detail"] = "x"
    ev["session_text"] = json.dumps(session)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "window")["ok"]


def _load_tool(name):
    import importlib.machinery
    import importlib.util
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "..", "..", "tools", name)
    label = name.replace("-", "_") + "_tool"
    loader = importlib.machinery.SourceFileLoader(label, path)
    spec = importlib.util.spec_from_loader(label, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _tool_module():
    return _load_tool("kernel-matrix")


def test_chown_skips_sudo_for_an_owned_tree(tmp_path,
                                            monkeypatch):
    tool = _tool_module()
    (tmp_path / "cap").mkdir()
    (tmp_path / "cap" / "events.ndjson").write_text("")
    os.symlink("/nonexistent", str(tmp_path / "link"))
    calls = []

    def fake_run(argv, **kwargs):
        calls.append(argv)
        return subprocess.CompletedProcess(argv, 1, "", "denied")

    monkeypatch.setattr(tool.subprocess, "run", fake_run)
    assert tool.chown_guest_tree(str(tmp_path)) is None
    assert calls == []
    # Any foreign owner still goes through sudo.
    uid = os.getuid()
    monkeypatch.setattr(tool.os, "getuid", lambda: uid + 1)
    assert tool.chown_guest_tree(str(tmp_path)) == "denied"
    assert calls[0][:3] == ["sudo", "-n", "chown"]


def test_collect_one_crash_fails_row_closed(tmp_path,
                                            monkeypatch):
    tool = _tool_module()
    entry = {
        "id": "5.15",
        "vng_version": "v5.15.223",
        "release": "5.15.223-0515223-generic",
        "expected": {
            "attempt-trace": {"verdict": "refused",
                              "reason_class": "lockdown"},
            "mapping-lifecycle": {"verdict": "refused",
                                  "reason_class": "lockdown"},
            "copy-actual": {"verdict": "refused",
                            "reason_class": "lockdown"},
        },
        "oracle": {"omitted": ["unmap", "syncc", "syncd"]},
    }

    def boom(ev):
        raise RuntimeError("synthetic decision crash")

    monkeypatch.setattr(tool.km, "evaluate_row", boom)
    rec = tool.collect_one(entry, str(tmp_path), _tools(), 128,
                           1.0, "run1", False, "/cache", 60)
    assert not rec["ok"]
    assert "crash" in rec["detail"]


def test_run_validator_transcript_unwritable(tmp_path,
                                              monkeypatch):
    tool = _tool_module()
    export = tmp_path / "row"
    cap = export / "cap"
    cap.mkdir(parents=True)
    (cap / "session.json").write_text("{}")
    (cap / "events.ndjson").write_text("")

    def boom(self, *args, **kwargs):
        raise OSError("synthetic unwritable")

    monkeypatch.setattr(tool.Path, "write_text", boom)
    rc, out = tool.run_validator(str(export))
    assert "transcript unwritten" in out


def test_run_validator_retains_record(tmp_path):
    tool = _tool_module()
    export = tmp_path / "row"
    cap = export / "cap"
    cap.mkdir(parents=True)
    (cap / "session.json").write_text("{}")
    (cap / "events.ndjson").write_text("")
    rc, out = tool.run_validator(str(export))
    record = json.loads(
        (export / "validate.json").read_text())
    assert record == {"rc": rc, "out": out}


def test_run_validator_notes_unretained_record(tmp_path,
                                               monkeypatch):
    tool = _tool_module()
    export = tmp_path / "row"
    cap = export / "cap"
    cap.mkdir(parents=True)
    (cap / "session.json").write_text("{}")
    (cap / "events.ndjson").write_text("")
    real_write_text = tool.Path.write_text

    def selective(self, *args, **kwargs):
        if str(self).endswith("validate.json"):
            raise OSError("synthetic unwritable")
        return real_write_text(self, *args, **kwargs)

    monkeypatch.setattr(tool.Path, "write_text", selective)
    rc, out = tool.run_validator(str(export))
    assert "validate record unwritten" in out
    assert not (export / "validate.json").exists()


def test_release_agrees_rejects_rc_mismatch():
    assert not km.release_agrees_with_upstream(
        "7.3.0-070300rc5-generic", "7.3-rc3")


def test_evaluate_paired_refusal_unattributable_fails():
    ev = _ev_pass()
    entry = dict(_admitted_entry())
    entry["expected"] = {
        "attempt-trace": {"verdict": "refused",
                          "reason_class": "live-refused"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "no-cover"},
        "copy-actual": {"verdict": "admitted",
                        "reason_class": "live-verified"},
    }
    ev["entry"] = entry
    ev["doctor_text"] = json.dumps({
        "mode": "load-check",
        "verdict": "unavailable",
        "guest": {"tech": "ordinary", "signals": [],
                  "conflict": ""},
        "capabilities": [
            {"id": "attempt-trace", "status": "unavailable",
             "reason_code": "layout-missing",
             "reason": "live check failed: layout missing"},
            {"id": "mapping-lifecycle", "status": "unavailable",
             "reason_code": "profile",
             "reason": "no profile covers this kernel"},
            {"id": "copy-actual", "status": "available",
             "reason_code": "available",
             "reason": _verified_reason("copy-actual")},
        ],
    })
    ev["doctor_exit"] = "3"
    ev["persisted"] = dict(ev["persisted"])
    ev["persisted"]["map_result"] = 13000
    ev["refusals"] = {
        "cap-attempt-trace": {"exit": "3",
                              "out": "memveil record: live check "
                                     "failed\n",
                              "exists": "no"},
        "cap-mapping-lifecycle": {
            "exit": "3",
            "out": "memveil record: no profile covers this kernel\n",
            "exists": "no"},
        "combined": {"exit": "3",
                     "out": "memveil record: live check failed\n",
                     "exists": "no"},
    }
    snaps = []
    for stamp, text in ev["miss_snaps"]:
        progs = json.loads(text)
        for prog in progs:
            if prog["name"].startswith("mv_"):
                prog.pop("recursion_misses", None)
        snaps.append((stamp, json.dumps(progs)))
    ev["miss_snaps"] = snaps
    ev["session_text"] = _session_text(recovered=0)
    _set_session_loss(ev)
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"], indent=1)
    assert not _check(rec, "refusals")["ok"]


def _set_session_aggregate(ev, status, loss_count):
    session = json.loads(ev["session_text"])
    session["quality"]["aggregate"] = {
        "status": status, "loss_count": loss_count}
    ev["session_text"] = json.dumps(session)


def test_evaluate_aggregate_partial_fails():
    ev = _ev_pass()
    _set_session_aggregate(ev, "partial", "0")
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "aggregate_quality")["ok"]


def test_evaluate_aggregate_loss_fails():
    ev = _ev_pass()
    _set_session_aggregate(ev, "complete_for_scope", "1")
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "aggregate_quality")["ok"]


def test_evaluate_aggregate_missing_fails():
    ev = _ev_pass()
    session = json.loads(ev["session_text"])
    session["quality"].pop("aggregate", None)
    ev["session_text"] = json.dumps(session)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "aggregate_quality")["ok"]


def test_repo_identity_reports_commit_and_clean(tmp_path):
    import subprocess
    root = tmp_path / "repo"
    root.mkdir()
    subprocess.run(["git", "init", "-q", str(root)], check=True)
    (root / "f.txt").write_text("one\n")
    subprocess.run(["git", "-C", str(root), "add", "f.txt"],
                   check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.name=t",
                    "-c", "user.email=t@t", "commit", "-qm",
                    "one"], check=True)
    commit, dirty = km.repo_identity(str(root))
    assert len(commit) == 40 and not dirty
    (root / "f.txt").write_text("two\n")
    _, dirty = km.repo_identity(str(root))
    assert dirty


def test_evaluate_records_workload_size():
    ev = _ev_pass()
    ev["duration"] = 60
    rec = km.evaluate_row(ev)
    assert rec["dd_count"] == 128
    assert rec["duration"] == 60


def test_scan_export_redaction_clean_passes(tmp_path):
    (tmp_path / "record.stderr").write_text("ready session=x\n")
    (tmp_path / "dmesg.txt").write_text("[0.0] ADDR ok\n")
    assert km.scan_export_redaction(str(tmp_path)) is None


def test_scan_export_redaction_names_leaking_file(tmp_path):
    (tmp_path / "record.stderr").write_text(
        "fault at 0x00000000f8000000\n")
    error = km.scan_export_redaction(str(tmp_path))
    assert error is not None and "record.stderr" in error


def test_scan_export_redaction_skips_digest_files(tmp_path):
    (tmp_path / "artifacts.json").write_text('{"a": "%s"}\n'
                                             % ("b" * 64))
    (tmp_path / "progs0.json").write_text(
        '[{"name": "x", "tag": "0612e9d9bb56f065"}]\n')
    (tmp_path / "report.json").write_text('{"a": "%s"}\n'
                                          % ("c" * 64))
    (tmp_path / "configid.txt").write_text("%s\n" % ("d" * 64))
    assert km.scan_export_redaction(str(tmp_path)) is None


REFERENCE = "linux-x86_64-7.0-reference"


def _profile_row(tmp_path):
    """A bundle with the shipped profiles, and a row that ran it."""
    repo = Path(__file__).resolve().parents[2]
    bundle, row = tmp_path / "bundle", tmp_path / "row"
    shutil.copytree(repo / "profiles", bundle / "profiles")
    (bundle / "bin").mkdir()
    binary = bundle / "bin" / "memveil"
    binary.write_text("program")
    (row / "busy").mkdir(parents=True)
    (row / "artifacts.json").write_text(json.dumps({
        "mode": "bundle",
        "binary": {"path": str(binary),
                   "sha256": km.sha_file(str(binary))},
        "profiles": km.shipped_profiles(str(binary))}))
    for base in (row, row / "busy"):
        (base / "cap").mkdir()
        (base / "cap" / "session.json").write_text(json.dumps({
            "capabilities": {
                "bounce_attempts": {"profile_id": REFERENCE},
                "census": {"profile_id": None}}}))
    good = km.sha_file(str(bundle / "profiles" / (REFERENCE + ".json")))
    return bundle, row, good


def _doctor_text(digest):
    return json.dumps({"profile": {"profile_id": REFERENCE,
                                   "profile_sha256": digest}},
                      indent=2) + "\n"


def _report_text(digest, origin="directory"):
    return ("recorded profile.decision: candidate x: hooks match;"
            " profile %s sha256:%s\n" % (origin, digest))


PROFILE_HASH_FILES = [
    ("doctor.json", _doctor_text), ("doctor-passive.json", _doctor_text),
    ("report.out", _report_text), ("busy/report.out", _report_text)]


@pytest.mark.parametrize("name, text", PROFILE_HASH_FILES)
def test_scan_export_redaction_allows_only_the_used_profile(
        tmp_path, name, text):
    _, row, good = _profile_row(tmp_path)
    path = row / name
    path.write_text(text(good))
    assert km.scan_export_redaction(str(row)) is None
    one_digit = good[:-1] + ("0" if good[-1] != "0" else "1")
    others = [sha for sha in km.shipped_profiles(json.loads(
        (row / "artifacts.json").read_text())["binary"]["path"]
        ).values() if sha != good]
    assert others
    for leak in (text(one_digit), text("0123456789abcdef" * 4),
                 text(others[0]), text("ffff888123456789"),
                 text(good + "a1"), text(good) + good,
                 text(good) + "ffff888123456789"):
        path.write_text(leak)
        assert km.scan_export_redaction(
            str(row)).startswith(name + ":")
    # The hash counts only in the files that name the profile.
    path.unlink()
    (row / "record.out").write_text(text(good))
    assert km.scan_export_redaction(str(row)) is not None


def test_scan_export_redaction_knows_the_origin_words(tmp_path):
    _, row, good = _profile_row(tmp_path)
    path = row / "report.out"
    for origin in ("built-in", "directory", "file"):
        path.write_text(_report_text(good, origin))
        assert km.scan_export_redaction(str(row)) is None
    path.write_text(_report_text(good, "kernel"))
    assert km.scan_export_redaction(str(row)) is not None


@pytest.mark.parametrize("name, text", PROFILE_HASH_FILES)
def test_scan_export_redaction_needs_the_profile_of_the_run(
        tmp_path, name, text):
    bundle, row, good = _profile_row(tmp_path)
    (row / name).write_text(text(good))
    artifacts = row / "artifacts.json"
    doc = json.loads(artifacts.read_text())
    # A row from before the guest recorded them: the bundle tells.
    del doc["profiles"]
    artifacts.write_text(json.dumps(doc))
    assert km.scan_export_redaction(str(row)) is None
    # Another build in the same place says nothing about the run.
    (bundle / "bin" / "memveil").write_text("another program")
    assert km.scan_export_redaction(str(row)) is not None
    (bundle / "bin" / "memveil").write_text("program")
    # A package row never looks at the files of this machine.
    artifacts.write_text(json.dumps(dict(doc, mode="deb")))
    assert km.scan_export_redaction(str(row)) is not None
    artifacts.write_text(json.dumps(doc))
    (bundle / "profiles" / (REFERENCE + ".json")).unlink()
    assert km.scan_export_redaction(str(row)) is not None
    artifacts.unlink()
    assert km.scan_export_redaction(str(row)) is not None


def test_shipped_profiles_finds_the_package_directory():
    assert km.profiles_dir("/usr/bin/memveil") \
        == "/usr/share/memveil/profiles"
    assert km.profiles_dir("/x/bin/memveil") == "/x/bin/../profiles"


def test_scan_export_redaction_skips_capture_dir(tmp_path):
    cap = tmp_path / "cap"
    cap.mkdir()
    (cap / "events.ndjson").write_text("raw 0x00000001\n")
    assert km.scan_export_redaction(str(tmp_path)) is None


def test_scan_export_redaction_skips_nested_capture_dir(tmp_path):
    busy = tmp_path / "busy" / "cap"
    busy.mkdir(parents=True)
    (busy / "session.json").write_text('{"a": "%s"}\n'
                                       % ("e" * 64))
    (tmp_path / "times.json").write_text('{"spawn_ns": 1}\n')
    assert km.scan_export_redaction(str(tmp_path)) is None


def test_scan_export_redaction_scans_other_nested_cap_dirs(
        tmp_path):
    deep = tmp_path / "other" / "cap"
    deep.mkdir(parents=True)
    (deep / "events.ndjson").write_text("raw 0x00000001\n")
    error = km.scan_export_redaction(str(tmp_path))
    assert error is not None and "events.ndjson" in error


def test_scan_export_redaction_rejects_undecodable(tmp_path):
    (tmp_path / "console.txt").write_bytes(b"\xff\xfe\x00bad")
    error = km.scan_export_redaction(str(tmp_path))
    assert error is not None and "console.txt" in error


def test_scan_export_redaction_skips_local_vng_cmd(tmp_path):
    row = _admitted_row(tmp_path, **{
        "vng-cmd.txt":
        "sudo -n vng --run 0xdeadbeef12345678 "
        "--rwdir=/tmp/export=/work/0123456789abcdef\n"})
    # The payload is meaningful: an unskipped scan names the
    # local-only file.
    error = km.scan_export_redaction(str(row))
    assert error is not None and "vng-cmd.txt" in error
    # The pinned local-only skip set ignores it, exactly as
    # the collect-time scan and the redaction replay do.
    assert km.REDACT_SKIP_LOCAL == frozenset({"vng-cmd.txt"})
    assert km.scan_export_redaction(
        str(row), skip=km.REDACT_SKIP_LOCAL) is None


def test_evaluate_export_redact_error_fails():
    ev = _ev_pass()
    ev["export_redact_error"] = "record.stderr: raw address"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "export_redacted")["ok"]


def test_evaluate_export_redacted_passes():
    ev = _ev_pass()
    ev["export_redact_error"] = None
    rec = km.evaluate_row(ev)
    assert _check(rec, "export_redacted")["ok"]


def test_evaluate_attempt_row_wrong_refusal_reason_fails():
    ev = _ev_pass()
    entry = dict(_admitted_entry())
    entry["release"] = "6.6.160-0606160-generic"
    entry["expected"] = {
        "attempt-trace": {"verdict": "admitted",
                          "reason_class": "live-verified"},
        "mapping-lifecycle": {"verdict": "refused",
                              "reason_class": "no-cover"},
        "copy-actual": {"verdict": "refused",
                        "reason_class": "no-cover"},
    }
    entry["oracle"] = {"omitted": ["unmap", "syncc", "syncd"]}
    ev["entry"] = entry
    good = "memveil record: no profile covers this kernel\n"
    ev["refusals"] = {
        "cap-mapping-lifecycle": {"exit": "3", "out": good,
                                  "exists": "no"},
        "cap-copy-actual": {"exit": "3",
                            "out": "memveil record: exploded\n",
                            "exists": "no"},
        "combined": {"exit": "3", "out": good, "exists": "no"},
    }
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "refusals")["ok"]


def test_udev_quiesced_check():
    ok, detail = km.check_udev_quiesced("0\n", "settle ok\n")
    assert ok, detail
    ok, _ = km.check_udev_quiesced("1\n", "timed out\n")
    assert not ok
    ok, _ = km.check_udev_quiesced(None, None)
    assert not ok


def test_busy_stop_reason_check():
    ok, detail = km.check_busy_stop_reason("signal\n")
    assert ok, detail
    ok, _ = km.check_busy_stop_reason("size_limit\n")
    assert not ok
    ok, _ = km.check_busy_stop_reason(None)
    assert not ok


def test_busy_stop_reason_size_limit_needs_bytes_at_cap():
    cap = km.BUSY_MAX_EVENTS_BYTES
    assert km.BUSY_SIZE_SLACK == 131072
    ok, detail = km.check_busy_stop_reason(
        "size_limit\n", cap, cap)
    assert ok, detail
    ok, detail = km.check_busy_stop_reason(
        "size_limit\n", cap - 131072, cap)
    assert ok, detail
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", cap - 131073, cap)
    assert not ok
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", cap // 2, cap)
    assert not ok
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", None, cap)
    assert not ok
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", cap + 1, cap)
    assert not ok
    ok, detail = km.check_busy_stop_reason(
        "signal\n", None, cap)
    assert ok, detail
    ok, _ = km.check_busy_stop_reason(
        "duration\n", cap, cap)
    assert not ok


def test_busy_stop_reason_size_limit_accepts_op_cap():
    cap = km.BUSY_MAX_EVENTS_BYTES
    max_ops = km.product_max_ops()
    assert max_ops == 4194304
    # 6.0 numbers: bytes below the cap, ops exactly at it.
    ok, detail = km.check_busy_stop_reason(
        "size_limit\n", 1597734508, cap, 4194304, max_ops)
    assert ok, detail
    # Cap read from the product by default.
    ok, detail = km.check_busy_stop_reason(
        "size_limit\n", 1597734508, cap, 4194304)
    assert ok, detail
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", 1597734508, cap, 4194303, max_ops)
    assert not ok
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", 1597734508, cap, 4194305, max_ops)
    assert not ok
    ok, _ = km.check_busy_stop_reason(
        "size_limit\n", 1597734508, cap, None, max_ops)
    assert not ok
    # Bytes at the cap still pass without an op count.
    ok, detail = km.check_busy_stop_reason(
        "size_limit\n", cap, cap, 100, max_ops)
    assert ok, detail


def test_detail_op_count_sums_detail_kinds():
    persisted = {"bounce_attempt": 4194304, "map_result": 0,
                 "counter_snapshot": 4, "gap": 1,
                 "pool_sample": 3}
    assert km.detail_op_count(persisted) == 4194304
    assert km.detail_op_count({}) == 0


def test_busy_events_file_bytes(tmp_path):
    path = tmp_path / "events.ndjson"
    path.write_bytes(b'{"kind":"x"}\n')
    assert km.events_file_bytes(str(path)) == 13
    assert km.events_file_bytes(
        str(tmp_path / "missing.ndjson")) is None


def test_session_end_reason():
    text = json.dumps({"capture": {"end_reason": "signal"}})
    assert km.session_end_reason(text) == "signal"
    with pytest.raises(ValueError):
        km.session_end_reason(json.dumps({"capture": {}}))
    with pytest.raises(ValueError):
        km.session_end_reason("not json")


def test_record_argv():
    assert km.BUSY_MAX_EVENTS_BYTES == 4294967296
    argv = km.record_argv("/usr/bin/memveil", "/tmp/cap",
                         60, "attempt-trace", None)
    assert argv == ["/usr/bin/memveil", "record",
                   "--output", "/tmp/cap", "--duration",
                   "60", "--capability", "attempt-trace"]
    argv = km.record_argv("/usr/bin/memveil", "/tmp/cap",
                         300, "attempt-trace",
                         km.BUSY_MAX_EVENTS_BYTES)
    assert argv[-2:] == ["--max-events-bytes",
                        "4294967296"]


def test_guest_quiesce_udev(tmp_path):
    calls = []
    written = {}

    class Proc:
        def __init__(self, code):
            self.returncode = code
            self.stdout = "out\n"
            self.stderr = ""

    def fake_sh(args, **kw):
        calls.append(list(args))
        if args[0] == "pgrep":
            return Proc(1)
        return Proc(0)

    def fake_write(path, data):
        written[path] = data

    guest.quiesce_udev(fake_sh, fake_write,
                       str(tmp_path))
    assert calls[0][:2] == ["udevadm", "settle"]
    assert calls[1] == ["udevadm", "control", "--exit"]
    assert calls[2][:3] == ["pgrep", "-x",
                            "systemd-udevd"]
    assert written[str(tmp_path / "udev.exit")] == "0"
    assert "out\n" in written[str(tmp_path / "udev.out")]


def test_guest_quiesce_udev_settle_failure(tmp_path):
    class Proc:
        returncode = 1
        stdout = ""
        stderr = "timed out\n"

    def fake_sh(args, **kw):
        return Proc()

    written = {}

    def fake_write(path, data):
        written[path] = data

    with pytest.raises(SystemExit):
        guest.quiesce_udev(fake_sh, fake_write,
                           str(tmp_path))
    assert written[str(tmp_path / "udev.exit")] == "1"


def test_guest_quiesce_udev_daemon_lingers(tmp_path):
    class Proc:
        def __init__(self, code):
            self.returncode = code
            self.stdout = ""
            self.stderr = ""

    def fake_sh(args, **kw):
        if args[0] == "pgrep":
            return Proc(0)
        return Proc(0)

    written = {}

    def fake_write(path, data):
        written[path] = data

    with pytest.raises(SystemExit):
        guest.quiesce_udev(fake_sh, fake_write,
                           str(tmp_path), polls=2)
    assert written[str(tmp_path / "udev.exit")] == "1"


def test_guest_quiesce_udev_worker_lingers(tmp_path):
    class Proc:
        def __init__(self, code):
            self.returncode = code
            self.stdout = ""
            self.stderr = ""

    def fake_sh(args, **kw):
        if args[:3] == ["pgrep", "-x", "systemd-udevd"]:
            return Proc(1)
        if args[0] == "pgrep":
            return Proc(0)
        return Proc(0)

    written = {}

    def fake_write(path, data):
        written[path] = data

    with pytest.raises(SystemExit):
        guest.quiesce_udev(fake_sh, fake_write,
                           str(tmp_path), polls=2)
    assert written[str(tmp_path / "udev.exit")] == "1"


def test_udev_quiesced_wired():
    ev = _ev_pass()
    rec = km.evaluate_row(ev)
    assert _check(rec, "udev_quiesced")["ok"], \
        json.dumps(rec["checks"], indent=1)
    ev = _ev_pass()
    ev["udev_exit"] = "1\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "udev_quiesced")["ok"]


def test_busy_stop_reason_wired():
    ev = _ev_pass()
    rec = km.evaluate_row(ev)
    assert _check(rec, "busy_stop_reason")["ok"], \
        json.dumps(rec["checks"], indent=1)
    ev = _ev_pass()
    ev["busy_end_reason"] = "size_limit\n"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "busy_stop_reason")["ok"]


def test_busy_stop_reason_size_limit_wired():
    ev = _ev_pass()
    ev["busy_end_reason"] = "size_limit\n"
    ev["busy_events_bytes"] = km.BUSY_MAX_EVENTS_BYTES
    rec = km.evaluate_row(ev)
    assert _check(rec, "busy_stop_reason")["ok"], \
        json.dumps(rec["checks"], indent=1)
    ev = _ev_pass()
    ev["busy_end_reason"] = "size_limit\n"
    ev["busy_events_bytes"] = km.BUSY_MAX_EVENTS_BYTES // 2
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "busy_stop_reason")["ok"]


def test_evaluate_sectors_idle_wired():
    ev = _ev_pass()
    rec = km.evaluate_row(ev)
    assert _check(rec, "sectors_idle")["ok"], \
        json.dumps(rec["checks"], indent=1)
    doc = json.loads(ev["blockstat_text"])
    doc["scratch"]["read_after"] += 1
    ev["blockstat_text"] = json.dumps(doc)
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "sectors_idle")["ok"]


def _countonly_ev():
    ev = _ev_pass()
    lines = []
    for stamp, mult in ((900, 0), (1000, 0), (2000, 1),
                        (2100, 1)):
        lines.append("T %d tp=%d map=%d unmap=%d rel=%d copy=%d "
                     "syncc=%d syncd=%d" % (
                         stamp, 2816 * mult, 2816 * mult,
                         2816 * mult, 2816 * mult, 2 * 2816 * mult,
                         2816 * mult, 0))
    for line in _oracle_text().splitlines()[4:]:
        lines.append(re.sub(r" tpb=\d+", "", line))
    ev["oracle_text"] = "\n".join(lines) + "\n"
    ev["oracle_mode"] = "countonly"
    ev["hist_status_text"] = "ok\n"
    ev["hist_before_text"] = _hist_text([])
    ev["hist_after_text"] = _hist_text([(262144, 2816)])
    return ev


def test_evaluate_countonly_hist_wired():
    ev = _countonly_ev()
    rec = km.evaluate_row(ev)
    assert _check(rec, "oracle_bytes")["ok"], \
        json.dumps(rec["checks"], indent=1)


def test_evaluate_countonly_hist_mismatch_fails():
    ev = _countonly_ev()
    ev["hist_after_text"] = _hist_text([(262144, 2815)])
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "oracle_bytes")["ok"]


def test_evaluate_countonly_unsupported_skips_bytes():
    ev = _countonly_ev()
    ev["hist_status_text"] = "unsupported: no hist triggers\n"
    ev["hist_before_text"] = None
    ev["hist_after_text"] = None
    rec = km.evaluate_row(ev)
    assert _check(rec, "oracle_bytes")["skipped"]


def test_evaluate_countonly_missing_hist_fails():
    ev = _countonly_ev()
    ev["hist_status_text"] = None
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "oracle_bytes")["ok"]


def test_evaluate_busy_valid_wired():
    ev = _ev_pass()
    ev["busy_validate_rc"] = 0
    ev["busy_validate_out"] = "capture OK\n"
    rec = km.evaluate_row(ev)
    assert _check(rec, "busy_valid")["ok"], \
        json.dumps(rec["checks"], indent=1)
    ev["busy_validate_rc"] = 1
    ev["busy_validate_out"] = "schema mismatch"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "busy_valid")["ok"]


def test_evaluate_busy_report_wired():
    ev = _ev_pass()
    ev["busy_record_exit"] = "0"
    ev["busy_report_exit"] = "0"
    ev["busy_report_json_exit"] = "0"
    rec = km.evaluate_row(ev)
    assert _check(rec, "busy_report")["ok"], \
        json.dumps(rec["checks"], indent=1)
    ev["busy_report_exit"] = "1"
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "busy_report")["ok"]


def test_evaluate_busy_span_wired():
    ev = _ev_pass()
    ev["busy_out_text"] = (
        "phase busy start_ns 2500000000 "
        "end_ns 25500000000 bytes 104857600 ios 100\n")
    rec = km.evaluate_row(ev)
    assert _check(rec, "busy_span")["ok"], \
        json.dumps(rec["checks"], indent=1)
    ev["busy_out_text"] = (
        "phase busy start_ns 2500000000 "
        "end_ns 25500000000 bytes 0 ios 0\n")
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    assert not _check(rec, "busy_span")["ok"]


def test_evaluate_busy_bounds_unknown_overreport_fails():
    ev = _ev_pass()
    ev["busy_session_text"] = json.dumps(_busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(submit_fail=100000),
        agg=("partial", None)))
    ev["busy_counters"] = None
    ev["busy_counters_error"] = None
    rec = km.evaluate_row(ev)
    assert not rec["ok"], json.dumps(rec["checks"],
                                     indent=1)
    assert not _check(rec, "busy_bounds")["ok"]


def test_evaluate_busy_recursion_underreport_fails():
    # Round 3: the busy leg cross-checks its reported
    # recursion sum net of unmap like the main leg. Five
    # attempt misses with zero reported fail.
    ev = _ev_pass()
    snaps = []
    for nsecs, text in ev["busy_miss_snaps"]:
        progs = json.loads(text)
        if nsecs == 6000000000:
            for prog in progs:
                if prog["name"].startswith(
                        "mv_swiotlb_attempt"):
                    prog["recursion_misses"] = 5
        snaps.append((nsecs, json.dumps(progs)))
    ev["busy_miss_snaps"] = snaps
    rec = km.evaluate_row(ev)
    assert not rec["ok"]
    check = _check(rec, "busy_recursion_reported")
    assert not check["ok"] and "5" in check["detail"]


def test_evaluate_busy_recursion_void_skips():
    # Round 3: a void busy loss claims honesty only, so the
    # recursion cross-check skips instead of failing.
    ev = _ev_pass()
    ev["busy_session_text"] = json.dumps(_busy2_session(
        status="partial", loss_count=None,
        reason=_unknown_text(submit_fail=10),
        agg=("partial", None)))
    ev["busy_counters"] = None
    rec = km.evaluate_row(ev)
    check = _check(rec, "busy_recursion_reported")
    assert check["ok"] and check["skipped"]


def _ids_entries():
    return [{"id": "6.0"}, {"id": "7.0"}, {"id": "7.2"}]


def test_ids_selection_unknown_id_fails():
    with pytest.raises(ValueError):
        km.select_kernel_ids(_ids_entries(), "6.0,nope")


def test_ids_selection_order_kept():
    got = km.select_kernel_ids(_ids_entries(), "7.2,6.0")
    assert [entry["id"] for entry in got] == ["7.2", "6.0"]


def test_ids_selection_blank_entry_fails():
    with pytest.raises(ValueError):
        km.select_kernel_ids(_ids_entries(), "6.0,")
    with pytest.raises(ValueError):
        km.select_kernel_ids(_ids_entries(), "  ")


def test_ids_selection_repeats_rejected():
    with pytest.raises(ValueError):
        km.select_kernel_ids(_ids_entries(),
                              "7.0,6.0,7.0")


def _row_tools():
    return {"bpftrace": "bpftrace v0.24.2",
            "bpftool": "bpftool v7.6.0",
            "bpftrace_nobtf": "bpftrace v0.25.0-18a5ccb"}


def test_oracle_bpftrace_key_defaults():
    assert km.oracle_bpftrace_key(_lock_entry()) == "bpftrace"
    assert km.oracle_bpftrace_key({"id": "x"}) == "bpftrace"


def test_oracle_bpftrace_key_selects():
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_nobtf"
    assert km.oracle_bpftrace_key(entry) == "bpftrace_nobtf"


def test_oracle_bpftrace_key_malformed():
    with pytest.raises(ValueError):
        km.oracle_bpftrace_key([])
    with pytest.raises(ValueError):
        km.oracle_bpftrace_key({"oracle": []})
    with pytest.raises(ValueError):
        km.oracle_bpftrace_key({"oracle": {"bpftrace": ""}})


def test_effective_row_tools_default():
    got = km.effective_row_tools(_row_tools(), _lock_entry())
    assert got == {"bpftrace": "bpftrace v0.24.2",
                   "bpftool": "bpftool v7.6.0"}


def test_effective_row_tools_override():
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_nobtf"
    got = km.effective_row_tools(_row_tools(), entry)
    assert got == {"bpftrace": "bpftrace v0.25.0-18a5ccb",
                   "bpftool": "bpftool v7.6.0"}


def test_effective_row_tools_refuses():
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_nobtf"
    with pytest.raises(ValueError):
        km.effective_row_tools({"bpftrace": "bpftrace v0.24.2",
                                "bpftool": "bpftool v7.6.0"},
                               entry)
    with pytest.raises(ValueError):
        km.effective_row_tools([], _lock_entry())
    tools = _row_tools()
    del tools["bpftool"]
    with pytest.raises(ValueError):
        km.effective_row_tools(tools, _lock_entry())


# Cutover: the workflow-subset test retired with the Mojo CI
# workflows (no kernels.yml selects ids anymore); lock parsing
# and kernel selection stay pinned by the fixture tests.


def test_parse_lock_rejects_duplicate_keys(tmp_path):
    raw = json.dumps(_lock_doc())
    dup = raw.replace(
        '"recorded_on"',
        '"schema": "%s", "recorded_on"' % km.SCHEMA, 1)
    path = tmp_path / "kernels.lock.json"
    path.write_text(dup)
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))
    dup = raw.replace('"vng_version"',
                      '"kind": "archive", "vng_version"',
                      1)
    path.write_text(dup)
    with pytest.raises(km.LockError):
        km.parse_lock(str(path))


def _row_ctx(**over):
    ctx = {
        "mode": "matrix",
        "kind": "deb",
        "source_sha256": "d" * 64,
        "kernel_selector": "--kernel 6.6",
        "duration_s": 60,
        "dd_count": 128,
        "timeout_s": 900,
        "cpus": 4,
        "timeout": False,
        "source": {
            "memveil": {"commit": "e" * 40, "dirty": False},
            "locks": {"cargo_lock_sha256": "f" * 64,
                      "ebpf_lock_sha256": "0" * 64},
        },
        "toolchain": {
            "lock_sha256": "a" * 64,
            "ebpf_lock_sha256": "b" * 64,
            "channel": "1.100.0",
            "tools": {"cargo": "1.100.0",
                      "rustc": "1.100.0",
                      "bpf_linker": "0.10.4"},
        },
        "lock_tools": {"bpftrace": "bpftrace v0.25.0",
                       "bpftool": "bpftool v7.7.0"},
        "shipped_profile_id": None,
    }
    ctx.update(over)
    return ctx


def _row_losses():
    return {
        "main": {
            "channels": ["attempt"],
            "overall": "EXACT",
            "bounds": {"attempt": [10, 10]},
            "shortfalls": {"attempt": 0},
            "allowances": {"attempt": 0},
            "attributed": {"attempt": 0},
            "reliefs": {"attempt": 0},
            "sum_got": 10,
            "sum_lo": 10,
            "sum_hi": 10,
            "total_short": 0,
            "allowed_total": 0,
            "over_reported": False,
        },
        "busy": None,
    }


def _row_rec(losses=None, checks=None, ok=True, **over):
    if checks is None:
        checks = [
            {"name": "vng_exit", "ok": True,
             "detail": "vng exit 0", "skipped": False},
            {"name": "channels", "ok": True,
             "detail": "EXACT", "skipped": False},
        ]
    rec = {
        "id": "6.6",
        "vng_version": "v6.6.160",
        "release": "6.6.160-0606160-generic",
        "checks": checks,
        "channels": {"attempt": "EXACT (10 in 10..10)"},
        "losses": _row_losses() if losses is None else losses,
        "ok": ok,
        "elapsed": 1.0,
        "run_id": "20261030T000000Z",
        "timeout": False,
    }
    rec.update(over)
    return rec


def _write_row(tmp_path, files):
    row = tmp_path / "6.6"
    row.mkdir()
    for name, text in files.items():
        path = row / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return row


def _row_job():
    return {
        "id": "6.6",
        "vng_version": "v6.6.160",
        "release": "6.6.160-0606160-generic",
        "admitted": ["attempt-trace", "mapping-lifecycle",
                     "copy-actual"],
        "duration": 60,
        "dd_count": 128,
        "run_id": "20261030T000000Z",
        "data_serial": "mv0",
        "scratch_serial": "mv1",
        "deb": "/work/x/memveil.deb",
        "repo": "/work/memveil",
    }


def _row_artifacts():
    return {
        "mode": "deb",
        "binary": {"path": "/usr/bin/memveil",
                   "sha256": "b" * 64},
        "dpkg_version": "0.1.0-1",
        "bpf": {"attempt": "c" * 64},
        "bpftrace": "bpftrace v0.25.0",
        "bpftool": "bpftool v7.7.0",
    }


def _row_session_text():
    return json.dumps({
        "capture": {"window": {"start_ns": "1000",
                               "end_ns": "2000"}},
        "quality": {"detail": {"status": "complete_for_scope",
                               "loss_count": "0",
                               "reason": _loss_text()}},
    })


def _row_oracle_text():
    return ("T 900 tp=0 map=0 unmap=0 rel=0 copy=0 syncc=0 syncd=0\n"
            "T 2100 tp=10 map=10 unmap=10 rel=10 copy=10 syncc=10 "
            "syncd=0\n")

def _row_oracle_progs():
    # Every oracle probe plus the interval printer, as the
    # guest bpftrace run loads them.
    return [{"name": name, "recursion_misses": 0} for name in (
        "tracepoint_swiotlb_swiotlb_bounced_1",
        "fexit_vmlinux_swiotlb_tbl_map_single_2",
        "fentry_vmlinux___swiotlb_tbl_unmap_single_3",
        "fentry_vmlinux_swiotlb_release_slots_4",
        "fentry_vmlinux_swiotlb_bounce_5",
        "fentry_vmlinux___swiotlb_sync_single_for_cpu_6",
        "fentry_vmlinux___swiotlb_sync_single_for_device_7",
        "interval_ms_500_8")]


def _row_mv_progs():
    # Attempt-channel memveil program, loaded while record
    # runs (snapshots 1 and 2 only).
    return [{"name": "mv_swiotlb_attempt",
             "recursion_misses": 0}]


def _row_events_text(count=10):
    # One bounce_attempt line per captured attempt, matching
    # the receipt sum_got for the attempt-only channel set.
    return "".join(
        json.dumps({"kind": "bounce_attempt", "seq": i}) + "\n"
        for i in range(count))



def _admitted_row(tmp_path, **files):
    base = {
        "job.json": json.dumps(_row_job()),
        "cache.txt": "hit /cache\n",
        "console.txt": "boot\n",
        "vng.exit": "0",
        "vng-cmd.txt": "sudo -n vng --run /secret/path\n",
        "artifacts.json": json.dumps(_row_artifacts()),
        "configid.txt": "1" * 64 + "\n",
        "btf-sha.txt": "2" * 64 + "\n",
        "uname.txt": "Linux guest 6.6.160\n",
        "mods.txt": "6.6.160\nguest\n",
        "version.txt": "#1 SMP\n",
        "lockdown.txt": "none\n",
        "hooks.json": json.dumps({"present": {"tp": True},
                                  "omitted": [],
                                  "btf": True}),
        "oracle.txt": _row_oracle_text(),
        "oracle.stderr": "",
        "oracle.mode": "full\n",
        "workload.txt": _workload_v2(),
        "progs0.json": json.dumps(_row_oracle_progs()),
        "progs1.json": json.dumps(
            _row_oracle_progs() + _row_mv_progs()),
        "progs2.json": json.dumps(
            _row_oracle_progs() + _row_mv_progs()),
        "progs3.json": json.dumps(_row_oracle_progs()),
        "cap/session.json": _row_session_text(),
        "cap/events.ndjson": _row_events_text(),
    }
    base.update(files)
    return _write_row(tmp_path, base)


def test_row_receipt_roundtrip_admitted_pass(tmp_path):
    row = _admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    assert doc["schema"] == "memveil-matrix-row/2"
    assert doc["actual"]["ok"] is True
    assert doc["smoke"] is False
    assert doc["losses"]["present"] is True
    assert doc["oracle"]["lost_events"] == 0
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_evaluate_to_receipt_roundtrip(tmp_path):
    # End to end: an evaluated rec (with reliefs) writes a
    # receipt and re-derives. Catches losses-grammar drift
    # between the evaluator and the receipt writer.
    ev = _ev_pass()
    entry = _lock_entry()
    ev["entry"] = entry
    rec = km.evaluate_row(ev)
    rec["run_id"] = "20261030T000000Z"
    row = _admitted_row(tmp_path)
    doc = km.write_row_receipt(row, rec, entry, _row_ctx())
    km.validate_row_receipt(doc)
    assert doc["losses"]["main"]["reliefs"] == \
        rec["losses"]["main"]["reliefs"]
    ok, detail = km.rederive_row(row, rec)
    assert ok == rec["ok"], detail


def _admitted_pass_row(tmp_path, drop=(), **files):
    row = _admitted_row(tmp_path, **files)
    for name in drop:
        (row / name).unlink()
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    km.validate_row_receipt(doc)
    return row


def test_rederive_pass_needs_parseable_session(tmp_path):
    row = _admitted_pass_row(
        tmp_path,
        **{"cap/session.json": json.dumps({"session": "x"})})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "cap/session.json" in detail


def test_rederive_pass_needs_consistent_session_loss(tmp_path):
    session = {"capture": {"window": {"start_ns": "1000",
                                      "end_ns": "2000"}},
               "quality": {"detail": {"status": "partial",
                                      "loss_count": "5",
                                      "reason": _loss_text()}}}
    row = _admitted_pass_row(
        tmp_path, **{"cap/session.json": json.dumps(session)})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "cap/session.json" in detail


def test_rederive_pass_needs_events(tmp_path):
    row = _admitted_pass_row(tmp_path, drop=("cap/events.ndjson",))
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "cap/events.ndjson" in detail


def test_rederive_pass_rejects_empty_events_with_claims(tmp_path):
    row = _admitted_pass_row(
        tmp_path, **{"cap/events.ndjson": ""})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "kind counts 0 drift from sum_got 10" in detail


def test_rederive_pass_allows_empty_events_without_claims(tmp_path):
    losses = _row_losses()
    losses["main"]["bounds"] = {"attempt": [0, 0]}
    losses["main"]["sum_got"] = 0
    losses["main"]["sum_lo"] = 0
    losses["main"]["sum_hi"] = 0
    row = _admitted_row(tmp_path, **{"cap/events.ndjson": ""})
    doc = km.write_row_receipt(row, _row_rec(losses=losses),
                               _lock_entry(), _row_ctx())
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_rederive_pass_rejects_malformed_events(tmp_path):
    # F10: a non-NDJSON events line fails the re-derivation.
    row = _admitted_pass_row(
        tmp_path, **{"cap/events.ndjson": "not json\n"})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "cap/events.ndjson malformed" in detail


def test_rederive_pass_rejects_kindless_events(tmp_path):
    # F10: an event line without a kind fails.
    row = _admitted_pass_row(
        tmp_path, **{"cap/events.ndjson": '{"seq": 0}\n'})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "cap/events.ndjson malformed" in detail


def test_rederive_pass_rejects_count_drift(tmp_path):
    # F10: nine bounce_attempt lines against sum_got 10
    # fail; the recomputed counts must match exactly.
    row = _admitted_pass_row(
        tmp_path, **{"cap/events.ndjson": _row_events_text(9)})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "kind counts 9 drift from sum_got 10" in detail


def test_rederive_pass_rejects_missing_progs(tmp_path):
    # F10: snapshots without the memveil program fail even
    # though the files parse as lists.
    row = _admitted_pass_row(
        tmp_path,
        **{"progs1.json": json.dumps(_row_oracle_progs())})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "lack programs" in detail
    assert "mv_swiotlb_attempt" in detail


def test_rederive_pass_rejects_missing_oracle_keys(tmp_path):
    # F10: samples carrying timestamps without the attempt
    # channel key fail.
    text = ("T 900\n"
            "T 2100 tp=10 map=10 unmap=10 rel=10 copy=10 "
            "syncc=10 syncd=0\n")
    row = _admitted_pass_row(
        tmp_path, **{"oracle.txt": text})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "lacks channel keys" in detail


def test_rederive_pass_needs_oracle_samples(tmp_path):
    row = _admitted_pass_row(
        tmp_path, **{"oracle.txt": "@count: 10\n"})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "oracle.txt" in detail


def test_rederive_pass_needs_bracketing_oracle(tmp_path):
    text = ("T 5000 tp=0 map=0 unmap=0 rel=0 copy=0 syncc=0 syncd=0\n"
            "T 6000 tp=10 map=10 unmap=10 rel=10 copy=10 syncc=10 "
            "syncd=0\n")
    row = _admitted_pass_row(tmp_path, **{"oracle.txt": text})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "oracle.txt" in detail


def test_rederive_pass_needs_snapshots(tmp_path):
    row = _admitted_pass_row(tmp_path, drop=("progs2.json",))
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "progs2.json" in detail
    (tmp_path / "b").mkdir()
    row = _admitted_pass_row(
        tmp_path / "b", **{"progs1.json": '{"a": 1}'})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "progs1.json" in detail


def test_rederive_pass_needs_workload(tmp_path):
    row = _admitted_pass_row(tmp_path, drop=("workload.txt",))
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "workload.txt" in detail


def _row_busy_losses():
    losses = _row_losses()
    losses["busy"] = {
        "overall": "EXACT",
        "per": {"attempt": "EXACT (10 in 10..10)"},
        "aggregate": None,
    }
    return losses


def test_rederive_pass_needs_busy_evidence(tmp_path):
    row = _admitted_row(tmp_path)
    rec = _row_rec(losses=_row_busy_losses())
    doc = km.write_row_receipt(row, rec, _lock_entry(),
                               _row_ctx())
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "busy/cap/session.json" in detail
    (row / "busy" / "cap").mkdir(parents=True)
    (row / "busy" / "cap" / "session.json").write_text(
        _row_session_text())
    for idx in range(3):
        progs = _row_oracle_progs()
        if idx == 1:
            progs = progs + _row_mv_progs()
        (row / "busy" / ("progs%d.json" % idx)).write_text(
            json.dumps(progs))
    (row / "busy" / "times.json").write_text("{}")
    (row / "receipt.json").unlink()
    doc = km.write_row_receipt(row, rec, _lock_entry(),
                               _row_ctx())
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_reader_refuses_matrix_noguest_pass(
        tmp_path):
    row = _write_row(tmp_path, {
        "job.json": json.dumps(_row_job()),
        "cache-FAIL.txt": "missing vmlinuz\n",
    })
    failed = {"id": "6.6", "ok": False,
              "run_id": "20261030T000000Z", "elapsed": 0.1,
              "checks": [{"name": "cache", "ok": False,
                          "detail": "cache-unverified",
                          "skipped": False}]}
    early = km.write_row_receipt(row, failed, _lock_entry(),
                                 _row_ctx())
    assert early["artifacts"] == {"status": "no-guest"}
    km.validate_row_receipt(early)
    forged = json.loads(json.dumps(early))
    forged["actual"]["ok"] = True
    forged["actual"]["checks"][0]["ok"] = True
    with pytest.raises(ValueError, match="matrix pass"):
        km.validate_row_receipt(forged)
    (row / "receipt.json").write_text(json.dumps(forged))
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "matrix pass" in detail


def test_row_receipt_reader_refuses_tool_drift(tmp_path):
    row = _admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    doc["artifacts"]["bpftrace"] = "bpftrace v0.24.0"
    with pytest.raises(ValueError, match="against expected"):
        km.validate_row_receipt(doc)
    (row / "receipt.json").write_text(json.dumps(doc))
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "against expected" in detail


def test_rederive_sibling_null_losses_fail(tmp_path):
    out = _matrix_out(tmp_path)
    rec = json.loads((out / "6.6.json").read_text())
    rec["losses"] = None
    (out / "6.6.json").write_text(json.dumps(rec))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert "losses drift" in report["rows"][0]["detail"]


def test_verify_matrix_out_summary_verdict_drift(tmp_path):
    out = _matrix_out(tmp_path)
    summary = json.loads((out / "summary.json").read_text())
    summary[0]["ok"] = False
    (out / "summary.json").write_text(json.dumps(summary))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("summary verdict" in problem
               for problem in report["problems"])


def test_verify_matrix_out_summary_null_verdict_drift(
        tmp_path):
    out = _matrix_out(tmp_path)
    summary = json.loads((out / "summary.json").read_text())
    summary[0]["ok"] = None
    (out / "summary.json").write_text(json.dumps(summary))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("summary verdict" in problem
               for problem in report["problems"])


def test_verify_matrix_out_summary_checks_drift(tmp_path):
    out = _matrix_out(tmp_path)
    summary = json.loads((out / "summary.json").read_text())
    summary[0]["checks"] = []
    (out / "summary.json").write_text(json.dumps(summary))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("summary checks" in problem
               for problem in report["problems"])


def test_verify_matrix_out_summary_duplicate_id(tmp_path):
    out = _matrix_out(tmp_path)
    summary = json.loads((out / "summary.json").read_text())
    (out / "summary.json").write_text(
        json.dumps(summary + summary))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("duplicate id" in problem
               for problem in report["problems"])


def test_row_ctx_built_fresh_optional_bool():
    # Legacy receipts without the flag keep verifying;
    # new receipts carry a real bool, nothing else.
    km._check_row_ctx(_row_ctx())
    for fresh in (True, False):
        ctx = km._check_row_ctx(_row_ctx(built_fresh=fresh))
        assert ctx["built_fresh"] is fresh
    with pytest.raises(ValueError, match="context"):
        km._check_row_ctx(_row_ctx(built_fresh="yes"))


def _v1_source_toolchain():
    """Historical /1 sections (Mojo-era identities)."""
    source = {
        "memveil": {"commit": "e" * 40, "dirty": False},
        "libbpf_mojo": {"version": "0.3.0",
                        "tarball_sha256": "f" * 64,
                        "status": "pinned"},
    }
    toolchain = {
        "lock_version": "1",
        "recorded_on": "2026-10-24",
        "lock_sha256": "a" * 64,
        "toolchain": {"mojo": {"version": "1.2.0"},
                      "pixi": {"version": "0.1.0"}},
    }
    return source, toolchain


def test_row_receipt_v1_historical_verifies(tmp_path):
    row = _admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    source, toolchain = _v1_source_toolchain()
    doc["schema"] = "memveil-matrix-row/1"
    doc["source"] = source
    doc["toolchain"] = toolchain
    (row / "receipt.json").write_text(json.dumps(doc))
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


@pytest.mark.parametrize("damage", ["v2-schema-v1-source",
                                    "v2-schema-v1-toolchain",
                                    "v1-schema-v2-source",
                                    "v1-schema-v2-toolchain",
                                    "v1-unpinned",
                                    "v1-bad-tarball",
                                    "v1-missing-pixi"])
def test_row_receipt_cross_shape_refuses(tmp_path, damage):
    row = _admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    source, toolchain = _v1_source_toolchain()
    if damage == "v2-schema-v1-source":
        doc["source"] = source
    elif damage == "v2-schema-v1-toolchain":
        doc["toolchain"] = toolchain
    elif damage == "v1-schema-v2-source":
        doc["schema"] = "memveil-matrix-row/1"
        doc["toolchain"] = toolchain
    elif damage == "v1-schema-v2-toolchain":
        doc["schema"] = "memveil-matrix-row/1"
        doc["source"] = source
    else:
        doc["schema"] = "memveil-matrix-row/1"
        doc["source"] = source
        doc["toolchain"] = toolchain
        if damage == "v1-unpinned":
            doc["source"]["libbpf_mojo"]["status"] = "floating"
        elif damage == "v1-bad-tarball":
            doc["source"]["libbpf_mojo"]["tarball_sha256"] = \
                "zz" * 32
        else:
            del doc["toolchain"]["toolchain"]["pixi"]
    with pytest.raises(ValueError):
        km.validate_row_receipt(doc)


def test_row_receipt_excludes_raw_command(tmp_path):
    row = _admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    names = [entry["name"] for entry in doc["files"]]
    assert "vng-cmd.txt" not in names
    assert "secret" not in json.dumps(doc)
    assert doc["command"]["selector"] == "--kernel 6.6"


def test_row_receipt_refuses_unknown_files(tmp_path):
    row = _admitted_row(tmp_path, **{"mystery.bin": "x"})
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())


def test_row_receipt_refuses_overwrite(tmp_path):
    row = _admitted_row(tmp_path)
    km.write_row_receipt(row, _row_rec(), _lock_entry(),
                         _row_ctx())
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())


def test_row_receipt_detects_tampered_sibling(tmp_path):
    row = _admitted_row(tmp_path)
    km.write_row_receipt(row, _row_rec(), _lock_entry(),
                         _row_ctx())
    (row / "artifacts.json").write_text(json.dumps(
        {"mode": "deb", "binary": {"path": "/usr/bin/memveil",
                                  "sha256": "9" * 64},
         "dpkg_version": "0.1.0-1", "bpf": {},
         "bpftrace": "x", "bpftool": "y"}))
    ok, _ = km.rederive_row(row)
    assert ok is False


def test_row_receipt_detects_added_file(tmp_path):
    row = _admitted_row(tmp_path)
    km.write_row_receipt(row, _row_rec(), _lock_entry(),
                         _row_ctx())
    (row / "late.bin").write_text("x")
    ok, _ = km.rederive_row(row)
    assert ok is False


def test_row_receipt_recomputes_verdict(tmp_path):
    row = _admitted_row(tmp_path)
    km.write_row_receipt(row, _row_rec(), _lock_entry(),
                         _row_ctx())
    doc = json.loads((row / "receipt.json").read_text())
    doc["actual"]["checks"][1]["ok"] = False
    (row / "receipt.json").write_text(json.dumps(doc))
    ok, _ = km.rederive_row(row)
    assert ok is False


def test_row_receipt_refused_row_has_no_oracle(tmp_path):
    verdicts = {
        cap: {"verdict": "refused", "reason_class": "lockdown"}
        for cap in km.CAPS}
    entry = _lock_entry(verdicts=verdicts)
    files = {
        "job.json": json.dumps(dict(
            _row_job(), admitted=[])),
        "cache.txt": "hit /cache\n",
        "vng.exit": "0",
        "artifacts.json": json.dumps(_row_artifacts()),
        "configid.txt": "1" * 64 + "\n",
        "btf-sha.txt": "2" * 64 + "\n",
        "uname.txt": "Linux guest 5.15.0\n",
        "mods.txt": "5.15.0\nguest\n",
        "version.txt": "#1 SMP\n",
        "lockdown.txt": "none\n",
        "hooks.json": json.dumps({"present": {"tp": False},
                                  "omitted": ["tp"],
                                  "btf": True}),
    }
    row = _write_row(tmp_path, files)
    rec = _row_rec(
        losses={"main": None, "busy": None},
        checks=[{"name": "vng_exit", "ok": True,
                 "detail": "vng exit 0", "skipped": False}],
        channels=None)
    doc = km.write_row_receipt(row, rec, entry, _row_ctx())
    assert doc["oracle"] == {"present": False}
    assert doc["losses"] == {"present": False}
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_early_failure(tmp_path):
    row = _write_row(tmp_path, {
        "job.json": json.dumps(_row_job()),
        "cache-FAIL.txt": "missing vmlinuz\n",
    })
    rec = {"id": "6.6", "ok": False, "run_id": "20261030T000000Z",
           "elapsed": 0.1,
           "checks": [{"name": "cache", "ok": False,
                       "detail": "cache-unverified",
                       "skipped": False}]}
    doc = km.write_row_receipt(row, rec, _lock_entry(),
                               _row_ctx())
    assert doc["actual"]["ok"] is False
    assert doc["artifacts"]["status"] == "no-guest"
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert detail


def test_row_receipt_smoke_labels_reduced_workload(tmp_path):
    job = dict(_row_job(), duration=10, dd_count=16)
    row = _admitted_row(tmp_path,
                        **{"job.json": json.dumps(job)})
    ctx = _row_ctx(duration_s=10, dd_count=16)
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               ctx)
    assert doc["smoke"] is True
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_pass_without_artifacts_refused(tmp_path):
    row = _write_row(tmp_path, {
        "job.json": json.dumps(_row_job()),
        "cache.txt": "hit /cache\n",
        "vng.exit": "0",
    })
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())


def test_row_receipt_cleanup_errors_are_tokens(tmp_path):
    row = _admitted_row(tmp_path)
    rec = _row_rec(busy_events={"error":
        "busy events unreadable: [Errno 13] /row/busy/cap/x"},
        busy_chown_error="chown: /row/busy: denied")
    doc = km.write_row_receipt(row, rec, _lock_entry(),
                               _row_ctx())
    assert doc["cleanup"]["busy_events_error"] == \
        "busy-events-unreadable"
    assert doc["cleanup"]["busy_chown_error"] == \
        "busy-chown-failed"
    assert "/row/busy" not in json.dumps(doc)
    km.validate_row_receipt(doc)


def test_row_receipt_oracle_loss_recorded(tmp_path):
    row = _admitted_row(
        tmp_path, **{"oracle.stderr": "lost 3 events\n"})
    checks = [
        {"name": "vng_exit", "ok": True,
         "detail": "vng exit 0", "skipped": False},
        {"name": "oracle_stderr", "ok": False,
         "detail": "oracle lost 3 events", "skipped": False},
    ]
    rec = _row_rec(checks=checks, ok=False)
    doc = km.write_row_receipt(row, rec, _lock_entry(),
                               _row_ctx())
    assert doc["oracle"]["lost_events"] == 3
    km.validate_row_receipt(doc)
    ok, _ = km.rederive_row(row)
    assert ok is False


def test_row_receipt_btf_hook_mismatch_refused(tmp_path):
    row = _admitted_row(
        tmp_path,
        **{"hooks.json": json.dumps({"present": {"tp": True},
                                     "omitted": [],
                                     "btf": False})})
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())


def test_row_receipt_scenarios_roundtrip(tmp_path):
    entry = _lock_entry()
    neg_sha = hashlib.sha256(b"obj").hexdigest()
    row = _write_row(tmp_path, {
        "job.json": json.dumps(dict(
            _row_job(),
            negatives={"renamed_field": neg_sha})),
        "cache.txt": "hit /cache\n",
        "vng.exit": "0",
        "artifacts.json": json.dumps(_row_artifacts()),
        "configid.txt": "1" * 64 + "\n",
        "btf-sha.txt": "2" * 64 + "\n",
        "uname.txt": "Linux guest 6.6.160\n",
        "mods.txt": "6.6.160\nguest\n",
        "version.txt": "#1 SMP\n",
        "lockdown.txt": "none\n",
        "hooks.json": json.dumps({"present": {"tp": True},
                                  "omitted": [],
                                  "btf": True}),
        "neg/swiotlb_copy-renamed_field.bpf.o": "obj",
        "scn-base/precondition.json": json.dumps(
            {"verdict": "ready"}),
        "scn-base/record.stdout": "",
        "scn-base/record.stderr": "",
        "scn-base/att0/doctor-load.json": "{}",
        "scn-base/att0/record.stdout": "",
        "scn-base/att0/cap/session.json": "{}",
    })
    rec = {"id": "6.6", "mode": "scenarios", "ok": True,
           "detail": "all ok", "run_id": "20261030T000000Z",
           "vng_version": "v6.6.160",
           "release": "6.6.160-0606160-generic",
           "elapsed": 1.0, "binary_sha256": "b" * 64,
           "negatives": {"renamed_field": neg_sha},
           "scenarios": [{"name": "base", "status": "ok",
                          "checks": []}]}
    doc = km.write_row_receipt(
        row, rec, entry, _row_ctx(mode="scenarios"))
    assert doc["mode"] == "scenarios"
    assert doc["actual"]["scenarios"][0]["status"] == "ok"
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


# Scenario-rootfs evidence: the runner-written rootfs.json plus
# the single-file ro-deb expose record are allowlisted in
# scenarios mode only, with strict shape checks. Matrix rows keep
# the historical set exactly.

_DEB_BYTES = b"staged-deb-bytes"


def _rootfs_record():
    return {
        "image": "/work/debian-rootfs-v2.img",
        "sha256": "ab" * 32,
        "mount": "/work/scenarios-rerun-rootfs-mnt",
        "privilege": "sudo",
        "runner_commit": "c" * 40,
        "runner_dirty": False,
        "staging": {
            "reference": "fixture",
            "source_commit": "1a" * 20,
            "tree_clean": True,
            "copy_sha256": "ee" * 32,
            "bpf_set": None,
        },
    }


def _scenarios_rootfs_row(tmp_path, rootfs=None,
                          deb_name="memveil-test.deb",
                          deb_bytes=_DEB_BYTES,
                          extra=None):
    neg_sha = hashlib.sha256(b"obj").hexdigest()
    files = {
        "job.json": json.dumps(dict(
            _row_job(),
            negatives={"renamed_field": neg_sha})),
        "cache.txt": "hit /cache\n",
        "vng.exit": "0",
        "artifacts.json": json.dumps(_row_artifacts()),
        "configid.txt": "1" * 64 + "\n",
        "btf-sha.txt": "2" * 64 + "\n",
        "uname.txt": "Linux guest 6.6.160\n",
        "mods.txt": "6.6.160\nguest\n",
        "version.txt": "#1 SMP\n",
        "lockdown.txt": "none\n",
        "hooks.json": json.dumps({"present": {"tp": True},
                                  "omitted": [],
                                  "btf": True}),
        "neg/swiotlb_copy-renamed_field.bpf.o": "obj",
        "scn-base/precondition.json": json.dumps(
            {"verdict": "ready"}),
        "scn-base/record.stdout": "",
        "scn-base/record.stderr": "",
    }
    if rootfs is not None:
        files["rootfs.json"] = rootfs \
            if isinstance(rootfs, str) else json.dumps(rootfs)
    row = _write_row(tmp_path, files)
    if deb_name is not None:
        dest = row / "ro-deb" / deb_name
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(deb_bytes)
    if extra:
        for name, text in extra.items():
            path = row / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
    return row, neg_sha


def _scenarios_rootfs_rec(neg_sha):
    return {"id": "6.6", "mode": "scenarios", "ok": True,
            "detail": "all ok", "run_id": "20261030T000000Z",
            "vng_version": "v6.6.160",
            "release": "6.6.160-0606160-generic",
            "elapsed": 1.0, "binary_sha256": "b" * 64,
            "negatives": {"renamed_field": neg_sha},
            "scenarios": [{"name": "base", "status": "ok",
                           "checks": []}]}


def _scenarios_rootfs_ctx():
    return _row_ctx(
        mode="scenarios",
        source_sha256=hashlib.sha256(_DEB_BYTES).hexdigest())


def test_row_receipt_scenarios_rootfs_roundtrip(tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    doc = km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    names = [entry["name"] for entry in doc["files"]]
    assert "rootfs.json" in names
    assert "ro-deb/memveil-test.deb" in names
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_matrix_refuses_rootfs(tmp_path):
    row = _admitted_row(tmp_path,
                        **{"rootfs.json": json.dumps(
                            _rootfs_record())})
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())


def test_row_receipt_matrix_refuses_staged_deb(tmp_path):
    row = _admitted_row(tmp_path)
    dest = row / "ro-deb" / "memveil-test.deb"
    dest.parent.mkdir(parents=True)
    dest.write_bytes(_DEB_BYTES)
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())


def _inventory_names(row, mode):
    return [entry["name"]
            for entry in km.row_receipt_files(row, mode)]


def test_row_receipt_files_scenarios_only(tmp_path):
    row = _write_row(tmp_path, {
        "job.json": "{}",
        "rootfs.json": "{}",
        "ro-deb/m.deb": "deb",
    })
    names = _inventory_names(row, "scenarios")
    assert "rootfs.json" in names
    assert "ro-deb/m.deb" in names
    with pytest.raises(ValueError):
        km.row_receipt_files(row, "matrix")
    with pytest.raises(ValueError):
        km.row_receipt_files(row)


@pytest.mark.parametrize("bad", [
    "ro-deb/sub/m.deb", "ro-deb/m.txt", "ro-deb/m .deb",
    "ro-deb/.deb", "xrootfs.json", "rootfs.json2",
    "rootfs.json/x"])
def test_row_receipt_files_scenarios_name_shape(tmp_path,
                                               bad):
    row = _write_row(tmp_path, {"job.json": "{}",
                                bad: "x"})
    with pytest.raises(ValueError):
        km.row_receipt_files(row, "scenarios")


def _damaged_rootfs(kind):
    doc = _rootfs_record()
    if kind == "extra-key":
        doc["umount"] = "ok"
    elif kind == "missing-key":
        del doc["mount"]
    elif kind == "bad-digest":
        doc["sha256"] = "zz" * 32
    elif kind == "short-digest":
        doc["sha256"] = "ab" * 31
    elif kind == "relative-image":
        doc["image"] = "rel/r.img"
    elif kind == "empty-mount":
        doc["mount"] = ""
    elif kind == "bad-privilege":
        doc["privilege"] = "user"
    elif kind == "bad-commit":
        doc["runner_commit"] = "zz" * 20
    elif kind == "short-commit":
        doc["runner_commit"] = "c" * 39
    elif kind == "dirty-string":
        doc["runner_dirty"] = "no"
    elif kind == "staging-extra":
        doc["staging"]["extra"] = 1
    elif kind == "staging-reference":
        doc["staging"]["reference"] = "tarball"
    elif kind == "staging-digest":
        doc["staging"]["copy_sha256"] = "00" * 31
    elif kind == "staging-commit":
        doc["staging"]["source_commit"] = "1a" * 19
    elif kind == "staging-bpf-set":
        doc["staging"]["bpf_set"] = "rel/bpf"
    elif kind == "staging-dirty":
        doc["staging"]["tree_clean"] = "yes"
    elif kind == "staging-list":
        doc["staging"] = []
    elif kind == "not-a-dict":
        return ["rootfs.json"]
    elif kind == "garbage":
        return "{nope"
    else:
        raise AssertionError(kind)
    return doc


@pytest.mark.parametrize("kind", [
    "extra-key", "missing-key", "bad-digest",
    "short-digest", "relative-image", "empty-mount",
    "bad-privilege", "bad-commit", "short-commit",
    "dirty-string", "staging-extra", "staging-reference",
    "staging-digest", "staging-commit", "staging-bpf-set",
    "staging-dirty",
    "staging-list", "not-a-dict", "garbage"])
def test_row_receipt_rootfs_damage_refuses(tmp_path, kind):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _damaged_rootfs(kind))
    with pytest.raises(ValueError):
        km.write_row_receipt(
            row, _scenarios_rootfs_rec(neg_sha),
            _lock_entry(), _scenarios_rootfs_ctx())


def test_row_receipt_staged_deb_without_rootfs(tmp_path):
    row, neg_sha = _scenarios_rootfs_row(tmp_path, None)
    doc = km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    assert "rootfs.json" not in [
        entry["name"] for entry in doc["files"]]
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_rootfs_unknown_commit_roundtrip(
        tmp_path):
    record = _rootfs_record()
    record["runner_commit"] = "unknown"
    row, neg_sha = _scenarios_rootfs_row(tmp_path, record)
    doc = km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_staged_deb_bytes_must_match(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record(), deb_bytes=b"other")
    with pytest.raises(ValueError):
        km.write_row_receipt(
            row, _scenarios_rootfs_rec(neg_sha),
            _lock_entry(), _scenarios_rootfs_ctx())


def test_row_receipt_rootfs_tamper_breaks_rederive(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    record = _rootfs_record()
    record["sha256"] = "00" * 32
    (row / "rootfs.json").write_text(json.dumps(record))
    ok, _ = km.rederive_row(row)
    assert ok is False


def test_row_receipt_staged_deb_tamper_breaks_rederive(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    (row / "ro-deb" / "memveil-test.deb").write_bytes(
        b"tampered")
    ok, _ = km.rederive_row(row)
    assert ok is False


# Scenario guest tool versions: the guest records every
# artifacts.json key with real --version first lines when the
# tools resolve and the explicit unresolved marker when they do
# not. The receipt admits the marker in scenarios mode only;
# matrix rows keep the measured-only rule exactly.


def _scenario_guest_bundle(tmp_path):
    bindir = tmp_path / "guestbin"
    bindir.mkdir(exist_ok=True)
    mv = bindir / "memveil"
    mv.write_bytes(b"memveil-binary")
    for _, leaf in scguest.BPF_OBJECTS:
        (bindir / leaf).write_bytes(b"obj-" + leaf.encode())
    return str(mv)


def _scenario_guest_artifacts(tmp_path, monkeypatch,
                              path_dir):
    out = tmp_path / "guestout"
    out.mkdir(exist_ok=True)
    monkeypatch.setenv("PATH", str(path_dir))
    monkeypatch.setattr(scguest, "_OUT", str(tmp_path))
    scguest.record_artifacts(
        km, str(out), _scenario_guest_bundle(tmp_path),
        "bundle")
    return json.loads((out / "artifacts.json").read_text())


def _fake_tool(tool_dir, name, first_line=None, rc=0):
    script = tool_dir / name
    text = "#!/bin/sh\n"
    if first_line is not None:
        text += "echo '%s'\n" % first_line
    text += "exit %d\n" % rc
    script.write_text(text)
    script.chmod(0o755)


def test_scenario_guest_marks_unresolvable_tools(
        tmp_path, monkeypatch):
    empty = tmp_path / "emptybin"
    empty.mkdir()
    arts = _scenario_guest_artifacts(tmp_path, monkeypatch,
                                     empty)
    assert set(arts) == {"mode", "binary", "dpkg_version",
                         "bpf", "profiles", "bpftrace",
                         "bpftool"}
    assert arts["bpftrace"] == km.ARTIFACTS_TOOL_UNRESOLVED
    assert arts["bpftool"] == km.ARTIFACTS_TOOL_UNRESOLVED


def test_scenario_guest_measures_resolvable_tools(
        tmp_path, monkeypatch):
    tools = tmp_path / "toolbin"
    tools.mkdir()
    _fake_tool(tools, "bpftrace", "bpftrace v0.25.0")
    _fake_tool(tools, "bpftool", "bpftool v7.7.0")
    arts = _scenario_guest_artifacts(tmp_path, monkeypatch,
                                     tools)
    assert arts["bpftrace"] == "bpftrace v0.25.0"
    assert arts["bpftool"] == "bpftool v7.7.0"


def test_scenario_guest_unreadable_tool_version_marks(
        tmp_path, monkeypatch):
    tools = tmp_path / "toolbin"
    tools.mkdir()
    _fake_tool(tools, "bpftrace", "bpftrace v0.25.0")
    _fake_tool(tools, "bpftool", rc=1)
    arts = _scenario_guest_artifacts(tmp_path, monkeypatch,
                                     tools)
    assert arts["bpftrace"] == "bpftrace v0.25.0"
    assert arts["bpftool"] == km.ARTIFACTS_TOOL_UNRESOLVED


def test_row_receipt_scenarios_guest_markers_roundtrip(
        tmp_path, monkeypatch):
    empty = tmp_path / "emptybin"
    empty.mkdir()
    arts = _scenario_guest_artifacts(tmp_path, monkeypatch,
                                     empty)
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    (row / "artifacts.json").write_text(json.dumps(arts))
    rec = _scenarios_rootfs_rec(neg_sha)
    rec["binary_sha256"] = arts["binary"]["sha256"]
    doc = km.write_row_receipt(
        row, rec, _lock_entry(), _scenarios_rootfs_ctx())
    assert doc["artifacts"]["status"] == "measured"
    assert doc["artifacts"]["bpftrace"] == \
        km.ARTIFACTS_TOOL_UNRESOLVED
    assert doc["artifacts"]["bpftool"] == \
        km.ARTIFACTS_TOOL_UNRESOLVED
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_scenarios_pass_without_hooks_refused(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    (row / "hooks.json").unlink()
    with pytest.raises(ValueError, match="guest identity"):
        km.write_row_receipt(
            row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
            _scenarios_rootfs_ctx())


def _guest_identity_row(monkeypatch, tmp_path):
    """Synthetic scenario row carrying real guest emission."""
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    sysfs = tmp_path / "sysfs"
    hook = sysfs / "swiotlb_bounced"
    hook.mkdir(parents=True)
    (sysfs / "available_filter_functions").write_text(
        "swiotlb_tbl_map_single\n"
        "__swiotlb_tbl_unmap_single\n"
        "swiotlb_bounce\n"
        "__swiotlb_sync_single_for_cpu\n"
        "__swiotlb_sync_single_for_device\n")
    mods = tmp_path / "modules" / "6.6.160-test"
    mods.mkdir(parents=True)
    (tmp_path / "cmdline").write_text("virtme chance\n")
    (tmp_path / "version").write_text("Linux version test\n")
    (tmp_path / "lockdown").write_text("[none] test\n")
    (tmp_path / "vmlinux").write_bytes(b"btf-bytes")
    monkeypatch.setattr(os, "uname",
                        lambda: SimpleNamespace(
                            release="6.6.160-test"))
    monkeypatch.setattr(scguest, "HOOK_EVT", str(hook))
    monkeypatch.setattr(scguest, "HOOK_FILTER_FUNCS",
                        str(sysfs / "available_filter_functions"))
    monkeypatch.setattr(scguest, "CMDLINE_PATH",
                        str(tmp_path / "cmdline"))
    monkeypatch.setattr(scguest, "CONFIG_GZ_PATH",
                        str(tmp_path / "no-config"))
    monkeypatch.setattr(scguest, "VERSION_PATH",
                        str(tmp_path / "version"))
    monkeypatch.setattr(scguest, "LOCKDOWN_PATH",
                        str(tmp_path / "lockdown"))
    monkeypatch.setattr(scguest, "MODULES_ROOT",
                        str(tmp_path / "modules"))
    monkeypatch.setattr(scguest, "BTF_PATH",
                        str(tmp_path / "vmlinux"))
    scguest.record_guest_identity(str(row))
    return row, neg_sha


def test_row_receipt_scenarios_guest_identity_roundtrip(
        tmp_path, monkeypatch):
    row, neg_sha = _guest_identity_row(monkeypatch, tmp_path)
    doc = km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    assert doc["kernel"]["hooks"]["btf"] is True
    assert doc["kernel"]["uname"].startswith("6.6.160-test")
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_scenarios_mixed_tool_marker_roundtrip(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    arts = _row_artifacts()
    arts["bpftool"] = km.ARTIFACTS_TOOL_UNRESOLVED
    (row / "artifacts.json").write_text(json.dumps(arts))
    doc = km.write_row_receipt(
        row, _scenarios_rootfs_rec(neg_sha), _lock_entry(),
        _scenarios_rootfs_ctx())
    assert doc["artifacts"]["bpftrace"] == \
        "bpftrace v0.25.0"
    assert doc["artifacts"]["bpftool"] == \
        km.ARTIFACTS_TOOL_UNRESOLVED
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def test_row_receipt_scenarios_refuses_silent_tool_absence(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    arts = _row_artifacts()
    del arts["bpftrace"]
    del arts["bpftool"]
    (row / "artifacts.json").write_text(json.dumps(arts))
    with pytest.raises(ValueError):
        km.write_row_receipt(
            row, _scenarios_rootfs_rec(neg_sha),
            _lock_entry(), _scenarios_rootfs_ctx())
    arts["bpftrace"] = "bpftrace v0.25.0"
    (row / "artifacts.json").write_text(json.dumps(arts))
    with pytest.raises(ValueError):
        km.write_row_receipt(
            row, _scenarios_rootfs_rec(neg_sha),
            _lock_entry(), _scenarios_rootfs_ctx())


def test_row_receipt_scenarios_refuses_blank_tool_version(
        tmp_path):
    row, neg_sha = _scenarios_rootfs_row(
        tmp_path, _rootfs_record())
    arts = _row_artifacts()
    arts["bpftrace"] = ""
    (row / "artifacts.json").write_text(json.dumps(arts))
    with pytest.raises(ValueError):
        km.write_row_receipt(
            row, _scenarios_rootfs_rec(neg_sha),
            _lock_entry(), _scenarios_rootfs_ctx())


def test_row_receipt_matrix_refuses_unresolved_tool_markers(
        tmp_path):
    arts = _row_artifacts()
    arts["bpftrace"] = km.ARTIFACTS_TOOL_UNRESOLVED
    arts["bpftool"] = km.ARTIFACTS_TOOL_UNRESOLVED
    row = _admitted_row(
        tmp_path, **{"artifacts.json": json.dumps(arts)})
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())
    arts["bpftrace"] = "bpftrace v0.25.0"
    (row / "artifacts.json").write_text(json.dumps(arts))
    with pytest.raises(ValueError):
        km.write_row_receipt(row, _row_rec(), _lock_entry(),
                             _row_ctx())
    arts["bpftool"] = "bpftool v7.7.0"
    (row / "artifacts.json").write_text(json.dumps(arts))
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    doc["artifacts"]["bpftrace"] = \
        km.ARTIFACTS_TOOL_UNRESOLVED
    with pytest.raises(ValueError):
        km.validate_row_receipt(doc)


def test_row_receipt_scenarios_failure_without_guest(
        tmp_path):
    neg_sha = hashlib.sha256(b"obj").hexdigest()
    row = _write_row(tmp_path, {
        "job.json": json.dumps(dict(
            _row_job(),
            negatives={"renamed_field": neg_sha})),
        "cache.txt": "hit /cache\n",
        "vng.exit": "42",
        "console.txt": "9p mounts\nscenario mounts "
                       "missing: /tmp/mv-repo\n",
        "FAIL.txt": "scenario mounts missing: "
                    "/tmp/mv-repo\n",
    })
    rec = {"id": "6.6", "mode": "scenarios", "ok": False,
           "detail": "0 ok; guest FAIL: scenario mounts "
                     "missing: /tmp/mv-repo",
           "run_id": "20261030T000000Z",
           "vng_version": "v6.6.160",
           "release": "6.6.160-0606160-generic",
           "elapsed": 1.0, "binary_sha256": None,
           "negatives": {},
           "scenarios": [{"name": "base", "status": "fail",
                          "checks": [{"name": "precondition",
                                      "ok": False,
                                      "detail": "no guest "
                                                "evidence",
                                      "skipped": False}]}]}
    doc = km.write_row_receipt(
        row, rec, _lock_entry(), _row_ctx(mode="scenarios"))
    assert doc["actual"]["ok"] is False
    assert doc["negatives"] == {}
    assert doc["artifacts"] == {"status": "no-guest"}
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "FAIL" in detail


# Row source/toolchain identity reads the Rust tree: the git
# revision, both Cargo lock digests, the rust-toolchain
# channel, and probed cargo/rustc/bpf-linker versions.


def _rust_identity_root(tmp_path):
    root = tmp_path / "repo"
    (root / "crates" / "ebpf").mkdir(parents=True)
    (root / "Cargo.lock").write_text("cargo-lock-bytes\n")
    (root / "crates" / "ebpf" / "Cargo.lock").write_text(
        "ebpf-lock-bytes\n")
    (root / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "1.100.0"\n')
    return root


def _git_commit_all(root):
    import subprocess
    subprocess.run(["git", "-C", str(root), "init", "-q"],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "add", "."],
                   check=True, capture_output=True)
    subprocess.run(["git", "-C", str(root), "-c",
                    "user.name=t", "-c", "user.email=t@t",
                    "commit", "-qm", "identity"],
                   check=True, capture_output=True)
    proc = subprocess.run(
        ["git", "-C", str(root), "rev-parse", "HEAD"],
        check=True, capture_output=True, text=True)
    return proc.stdout.strip()


def test_row_source_identity_rust_locks(tmp_path):
    root = _rust_identity_root(tmp_path)
    identity = km.row_source_identity(root)
    assert identity["memveil"] == {"commit": "unknown",
                                   "dirty": True}
    assert identity["locks"] == {
        "cargo_lock_sha256": hashlib.sha256(
            b"cargo-lock-bytes\n").hexdigest(),
        "ebpf_lock_sha256": hashlib.sha256(
            b"ebpf-lock-bytes\n").hexdigest()}


def test_row_source_identity_git_revision(tmp_path):
    root = _rust_identity_root(tmp_path)
    head = _git_commit_all(root)
    assert km.row_source_identity(root)["memveil"] == {
        "commit": head, "dirty": False}
    (root / "dirty.txt").write_text("uncommitted\n")
    assert km.row_source_identity(root)["memveil"] == {
        "commit": head, "dirty": True}


def test_row_source_identity_refuses_missing_lock(tmp_path):
    root = _rust_identity_root(tmp_path)
    (root / "Cargo.lock").unlink()
    with pytest.raises(ValueError, match="[Ll]ock"):
        km.row_source_identity(root)
    root = _rust_identity_root(tmp_path / "second")
    (root / "crates" / "ebpf" / "Cargo.lock").unlink()
    with pytest.raises(ValueError, match="[Ll]ock"):
        km.row_source_identity(root)


def test_read_toolchain_lock_rust(tmp_path):
    root = _rust_identity_root(tmp_path)
    toolchain = km.read_toolchain_lock(root)
    assert toolchain["lock_sha256"] == hashlib.sha256(
        b"cargo-lock-bytes\n").hexdigest()
    assert toolchain["ebpf_lock_sha256"] == hashlib.sha256(
        b"ebpf-lock-bytes\n").hexdigest()
    assert toolchain["channel"] == "1.100.0"
    assert set(toolchain["tools"]) == {"cargo", "rustc",
                                       "bpf_linker"}
    for value in toolchain["tools"].values():
        assert re.fullmatch(
            r"[0-9]+\.[0-9]+\.[0-9]+"
            r"(?:[-+][0-9A-Za-z.+-]+)?", value), value


def test_read_toolchain_lock_strips_rustup_override(
        tmp_path, monkeypatch):
    root = _rust_identity_root(tmp_path)
    monkeypatch.setenv("RUSTUP_TOOLCHAIN",
                       "bogus-nonexistent-toolchain")
    assert km.read_toolchain_lock(root)["tools"]["cargo"]


def test_read_toolchain_lock_refuses_missing_channel(
        tmp_path):
    root = _rust_identity_root(tmp_path)
    (root / "rust-toolchain.toml").unlink()
    with pytest.raises(ValueError, match="rust-toolchain"):
        km.read_toolchain_lock(root)


def test_read_toolchain_lock_refuses_missing_lock(tmp_path):
    root = _rust_identity_root(tmp_path)
    (root / "crates" / "ebpf" / "Cargo.lock").unlink()
    with pytest.raises(ValueError, match="[Ll]ock"):
        km.read_toolchain_lock(root)


def test_read_toolchain_lock_refuses_unprobable_tools(
        tmp_path, monkeypatch):
    root = _rust_identity_root(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    with pytest.raises(ValueError, match="cannot probe"):
        km.read_toolchain_lock(root)


def test_guest_write_btf_sha(tmp_path):
    src = tmp_path / "vmlinux"
    src.write_bytes(b"btf-bytes")
    out = tmp_path / "out"
    out.mkdir()
    guest.write_btf_sha(str(out), str(src))
    assert (out / "btf-sha.txt").read_text() == \
        hashlib.sha256(b"btf-bytes").hexdigest() + "\n"
    guest.write_btf_sha(str(out),
                        str(tmp_path / "missing"))
    assert (out / "btf-sha.txt").read_text() == "absent\n"


def _row_args(tmp_path):
    return SimpleNamespace(out=str(tmp_path), duration=60,
                           dd_count=128, timeout=900, cpus=4)


def test_run_one_cache_failure_writes_receipt(tmp_path,
                                              monkeypatch):
    tool = _tool_module()
    entry = _lock_entry()
    monkeypatch.setattr(
        tool, "verify_cache",
        lambda entry: (False, "vmlinuz sha drift", None,
                        None))
    rec = tool.run_one(
        entry, _row_args(tmp_path), "deb", "dummy.deb",
        str(tmp_path / "disk.img"),
        {"bpftrace": "bpftrace v0.25.0",
         "bpftool": "bpftool v7.7.0"},
        "20261030T000000Z", ["vng"], _row_ctx())
    assert rec["ok"] is False
    assert rec["checks"][0]["name"] == "cache"
    row = tmp_path / "6.6"
    doc = json.loads((row / "receipt.json").read_text())
    km.validate_row_receipt(doc)
    assert doc["artifacts"]["status"] == "no-guest"
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert detail


def _nobtf_entry():
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_nobtf"
    return entry


def test_run_one_nobtf_row_stages_override_binary(tmp_path,
                                                  monkeypatch):
    tool = _tool_module()
    monkeypatch.setattr(
        tool, "verify_cache",
        lambda entry: (False, "vmlinuz sha drift", None,
                        None))
    rec = tool.run_one(
        _nobtf_entry(), _row_args(tmp_path), "deb",
        "dummy.deb", str(tmp_path / "disk.img"),
        _row_tools(), "20261030T000000Z", ["vng"],
        _row_ctx(), nobtf_bpftrace="/opt/bpftrace-0.25")
    assert rec["ok"] is False
    assert rec["checks"][0]["name"] == "cache"
    job = json.loads((tmp_path / "6.6" / "job.json").read_text())
    assert job["bpftrace"] == "/opt/bpftrace-0.25"


def test_run_one_default_row_ignores_override_binary(tmp_path,
                                                     monkeypatch):
    import shutil
    tool = _tool_module()
    monkeypatch.setattr(
        tool, "verify_cache",
        lambda entry: (False, "vmlinuz sha drift", None,
                        None))
    rec = tool.run_one(
        _lock_entry(), _row_args(tmp_path), "deb",
        "dummy.deb", str(tmp_path / "disk.img"),
        _row_tools(), "20261030T000000Z", ["vng"],
        _row_ctx(), nobtf_bpftrace="/opt/bpftrace-0.25")
    assert rec["ok"] is False
    job = json.loads((tmp_path / "6.6" / "job.json").read_text())
    assert job["bpftrace"] == shutil.which("bpftrace")


def test_run_one_nobtf_row_without_binary_refuses(tmp_path,
                                                  monkeypatch):
    tool = _tool_module()
    rec = tool.run_one(
        _nobtf_entry(), _row_args(tmp_path), "deb",
        "dummy.deb", str(tmp_path / "disk.img"),
        _row_tools(), "20261030T000000Z", ["vng"],
        _row_ctx())
    assert rec["ok"] is False
    assert not (tmp_path / "6.6" / "job.json").exists()


def test_run_one_unknown_oracle_key_refuses(tmp_path,
                                            monkeypatch):
    tool = _tool_module()
    entry = _lock_entry()
    entry["oracle"]["bpftrace"] = "bpftrace_x"
    tools = _row_tools()
    tools["bpftrace_x"] = "bpftrace v9.9.9"
    rec = tool.run_one(
        entry, _row_args(tmp_path), "deb", "dummy.deb",
        str(tmp_path / "disk.img"), tools,
        "20261030T000000Z", ["vng"], _row_ctx(),
        nobtf_bpftrace="/opt/bpftrace-0.25")
    assert rec["ok"] is False
    assert not (tmp_path / "6.6" / "job.json").exists()


def test_run_one_collect_path_writes_receipt(tmp_path,
                                             monkeypatch):
    tool = _tool_module()
    verdicts = {
        cap: {"verdict": "refused", "reason_class": "lockdown"}
        for cap in km.CAPS}
    entry = _lock_entry(verdicts=verdicts)
    monkeypatch.setattr(
        tool, "verify_cache",
        lambda entry: (True, "cache holds", "/cache",
                        "tgt"))
    proc = SimpleNamespace(returncode=0, stdout="",
                           stderr="")
    monkeypatch.setitem(sys.modules, "vm_process",
                        SimpleNamespace(
                            run_owned_guest=lambda *a,
                            **k: proc))

    def fake_collect(entry, export, tools, elapsed, run_id,
                     timeout, cache_dir):
        files = {
            "artifacts.json": json.dumps(_row_artifacts()),
            "configid.txt": "1" * 64 + "\n",
            "btf-sha.txt": "2" * 64 + "\n",
            "uname.txt": "Linux guest 5.15.0\n",
            "mods.txt": "5.15.0\nguest\n",
            "version.txt": "#1 SMP\n",
            "lockdown.txt": "none\n",
            "hooks.json": json.dumps({"present": {"tp": False},
                                      "omitted": ["tp"],
                                      "btf": True}),
        }
        for name, text in files.items():
            (tmp_path / "6.6" / name).write_text(text)
        return _row_rec(
            losses={"main": None, "busy": None},
            checks=[{"name": "vng_exit", "ok": True,
                     "detail": "vng exit 0",
                     "skipped": False}],
            channels=None)

    monkeypatch.setattr(tool.km, "build_vng_cmd",
                        lambda *a, **k: ["true"])
    rec = tool.run_one(
        entry, _row_args(tmp_path), "deb", "dummy.deb",
        str(tmp_path / "disk.img"),
        {"bpftrace": "bpftrace v0.25.0",
         "bpftool": "bpftool v7.7.0"},
        "20261030T000000Z", ["vng"], _row_ctx(),
        collect=fake_collect)
    assert rec["ok"] is True
    row = tmp_path / "6.6"
    # The collector keeps the host command line beside the
    # row evidence for local debugging; it never ships.
    assert (row / "vng-cmd.txt").read_text() == "true\n"
    km.validate_row_receipt(
        json.loads((row / "receipt.json").read_text()))
    ok, detail = km.rederive_row(row, rec)
    assert ok, detail


def test_run_one_receipt_binds_row_oracle_version(tmp_path,
                                                  monkeypatch):
    tool = _tool_module()
    verdicts = {
        cap: {"verdict": "refused", "reason_class": "lockdown"}
        for cap in km.CAPS}
    entry = _lock_entry(verdicts=verdicts)
    entry["oracle"]["bpftrace"] = "bpftrace_nobtf"
    monkeypatch.setattr(
        tool, "verify_cache",
        lambda entry: (True, "cache holds", "/cache",
                        "tgt"))
    proc = SimpleNamespace(returncode=0, stdout="",
                           stderr="")
    monkeypatch.setitem(sys.modules, "vm_process",
                        SimpleNamespace(
                            run_owned_guest=lambda *a,
                            **k: proc))

    def fake_collect(entry, export, tools, elapsed, run_id,
                     timeout, cache_dir):
        assert tools == {"bpftrace": "bpftrace v0.25.0-18a5ccb",
                         "bpftool": "bpftool v7.6.0"}
        artifacts = _row_artifacts()
        artifacts["bpftrace"] = tools["bpftrace"]
        artifacts["bpftool"] = tools["bpftool"]
        files = {
            "artifacts.json": json.dumps(artifacts),
            "configid.txt": "1" * 64 + "\n",
            "btf-sha.txt": "2" * 64 + "\n",
            "uname.txt": "Linux guest 6.6.160\n",
            "mods.txt": "6.6.160\nguest\n",
            "version.txt": "#1 SMP\n",
            "lockdown.txt": "none\n",
            "hooks.json": json.dumps({"present": {"tp": False},
                                      "omitted": ["tp"],
                                      "btf": True}),
        }
        for name, text in files.items():
            (tmp_path / "6.6" / name).write_text(text)
        return _row_rec(
            losses={"main": None, "busy": None},
            checks=[{"name": "vng_exit", "ok": True,
                     "detail": "vng exit 0",
                     "skipped": False}],
            channels=None)

    monkeypatch.setattr(tool.km, "build_vng_cmd",
                        lambda *a, **k: ["true"])
    rec = tool.run_one(
        entry, _row_args(tmp_path), "deb", "dummy.deb",
        str(tmp_path / "disk.img"), _row_tools(),
        "20261030T000000Z", ["vng"], _row_ctx(),
        collect=fake_collect,
        nobtf_bpftrace="/opt/bpftrace-0.25")
    assert rec["ok"] is True
    doc = json.loads((tmp_path / "6.6" / "receipt.json")
                     .read_text())
    km.validate_row_receipt(doc)
    assert doc["kernel"]["tools_expected"] == {
        "bpftrace": "bpftrace v0.25.0-18a5ccb",
        "bpftool": "bpftool v7.6.0"}


def _matrix_out(tmp_path, rec=None, entry=None, ctx=None,
                job=None):
    out = tmp_path / "out"
    out.mkdir()
    extra = {} if job is None else {"job.json": json.dumps(job)}
    row = _admitted_row(out, **extra)
    rec = _row_rec() if rec is None else rec
    entry = _lock_entry() if entry is None else entry
    ctx = _row_ctx() if ctx is None else ctx
    km.write_row_receipt(row, rec, entry, ctx)
    (out / "6.6.json").write_text(json.dumps(rec))
    (out / "summary.json").write_text(json.dumps([rec]))
    return out


def test_row_receipt_allows_record_streams(tmp_path):
    row = _admitted_row(tmp_path, **{
        "record.out": "", "record.stderr": "",
        "busy/busy.stderr": "", "busy/record.out": "",
        "busy/record.stderr": "",
        "busy/report.json": "{}", "busy/report.out": "",
        "busy/report.stderr": "",
        "busy/report-json.stderr": "",
        "busy/cap/events.ndjson": ""})
    doc = km.write_row_receipt(row, _row_rec(), _lock_entry(),
                               _row_ctx())
    names = [entry["name"] for entry in doc["files"]]
    for name in ("record.out", "record.stderr",
                 "busy/busy.stderr", "busy/record.out",
                 "busy/record.stderr", "busy/report.json",
                 "busy/report.out", "busy/report.stderr",
                 "busy/report-json.stderr",
                 "busy/cap/events.ndjson"):
        assert name in names
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok, detail


def _distro_row_job():
    job = _row_job()
    job.update({"id": "debian13", "vng_version": "debian13",
                "release": "6.12.57-amd64"})
    return job


def _distro_row_rec(**over):
    rec = _row_rec(id="debian13", vng_version="debian13",
                   release="6.12.57-amd64")
    rec.update(over)
    return rec


def _distro_row_ctx(**over):
    return _row_ctx(kernel_selector="--kernel debian13", **over)


def _distro_admitted_row(tmp_path, **files):
    base = {
        "job.json": json.dumps(_distro_row_job()),
        "configid.txt": "absent\n",
        "uname.txt": "6.12.57-amd64\nswiotlb=131072,force "
                     "virtme_link_mods=/cache/usr/lib/modules/"
                     "6.12.57-amd64\n",
        "mods.txt": "6.12.57-amd64\n/cache/usr/lib/modules/"
                    "6.12.57-amd64\n",
        "version.txt": _distro_source()["banner"] + "\n",
    }
    base.update(files)
    return _admitted_row(tmp_path, **base)


def test_row_receipt_distro_roundtrip(tmp_path):
    entry = _distro_entry()
    row = _distro_admitted_row(tmp_path)
    rec = _distro_row_rec()
    doc = km.write_row_receipt(row, rec, entry,
                               _distro_row_ctx())
    assert doc["actual"]["ok"] is True
    assert doc["kernel"]["lock_source"] == entry["source"]
    assert doc["kernel"]["boot_label"] == "debian13"
    assert doc["kernel"]["config_status"] == "absent"
    assert doc["kernel"]["config_sha256"] is None
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row, rec)
    assert ok, detail


def _tamper_distro_source(source, name):
    if name == "package-sha":
        source["packages"][0]["sha256"] = "x" * 64
    elif name == "vmlinuz-sha":
        source["vmlinuz_sha256"] = "0" * 63
    elif name == "banner":
        source["banner"] = "custom build 6.12.57"
    elif name == "kind":
        source["kind"] = "snapshot"
    elif name == "member":
        del source["vmlinuz_member"]
    else:
        raise AssertionError("unknown tamper " + name)


_DISTRO_TAMPERS = ("package-sha", "vmlinuz-sha", "banner",
                   "kind", "member")


@pytest.mark.parametrize("tamper", _DISTRO_TAMPERS)
def test_row_receipt_distro_writer_refuses_tampered_source(
        tmp_path, tamper):
    entry = _distro_entry()
    _tamper_distro_source(entry["source"], tamper)
    row = _distro_admitted_row(tmp_path)
    with pytest.raises(ValueError, match="lock source"):
        km.write_row_receipt(row, _distro_row_rec(), entry,
                             _distro_row_ctx())


@pytest.mark.parametrize("tamper", _DISTRO_TAMPERS)
def test_row_receipt_distro_reader_refuses_tampered_source(
        tmp_path, tamper):
    row = _distro_admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _distro_row_rec(),
                               _distro_entry(),
                               _distro_row_ctx())
    _tamper_distro_source(doc["kernel"]["lock_source"], tamper)
    with pytest.raises(ValueError, match="its kernel"):
        km.validate_row_receipt(doc)


def test_row_receipt_distro_writer_refuses_guest_config(
        tmp_path):
    row = _distro_admitted_row(
        tmp_path, **{"configid.txt": "6" * 64 + "\n"})
    with pytest.raises(ValueError, match="distro config"):
        km.write_row_receipt(row, _distro_row_rec(),
                             _distro_entry(),
                             _distro_row_ctx())


def test_row_receipt_distro_reader_refuses_guest_config(
        tmp_path):
    row = _distro_admitted_row(tmp_path)
    doc = km.write_row_receipt(row, _distro_row_rec(),
                               _distro_entry(),
                               _distro_row_ctx())
    doc["kernel"]["config_sha256"] = "6" * 64
    doc["kernel"]["config_status"] = "measured"
    with pytest.raises(ValueError, match="its kernel"):
        km.validate_row_receipt(doc)


def test_row_receipt_distro_early_failure(tmp_path):
    row = _write_row(tmp_path, {
        "job.json": json.dumps(_distro_row_job()),
        "cache-FAIL.txt": "cache missing vmlinuz; "
                          "run tools/kernel-fetch\n",
    })
    rec = {"id": "debian13", "ok": False,
           "run_id": "20261030T000000Z", "elapsed": 0.1,
           "checks": [{"name": "cache", "ok": False,
                       "detail": "cache-unverified",
                       "skipped": False}]}
    doc = km.write_row_receipt(row, rec, _distro_entry(),
                               _distro_row_ctx())
    assert doc["actual"]["ok"] is False
    assert doc["artifacts"]["status"] == "no-guest"
    assert doc["kernel"]["config_status"] == "missing"
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert detail


def _swap_distro_source_valid(source, name):
    if name == "package-sha":
        assert source["packages"][0]["sha256"] != "0" * 64
        source["packages"][0]["sha256"] = "0" * 64
    elif name == "banner":
        source["banner"] += " (different build)"
    elif name == "kind":
        source["kind"] = "built"
    else:
        raise AssertionError("unknown swap " + name)


_DISTRO_SOURCE_SWAPS = ("package-sha", "banner", "kind")


@pytest.mark.parametrize("swap", _DISTRO_SOURCE_SWAPS)
def test_row_receipt_distro_bound_readback_refuses_swap(
        tmp_path, swap):
    entry = _distro_entry()
    # The row evaluates the attempt channel only; the bound
    # entry admits exactly it (source still pinned).
    pinned = _attempt_only_entry()
    pinned["id"] = entry["id"]
    pinned["release"] = entry["release"]
    pinned["upstream"] = entry["upstream"]
    pinned["source"] = json.loads(json.dumps(entry["source"]))
    job = _distro_row_job()
    job["admitted"] = ["attempt-trace"]
    row = _distro_admitted_row(
        tmp_path, **{"job.json": json.dumps(job)})
    rec = _distro_row_rec()
    doc = km.write_row_receipt(
        row, rec, json.loads(json.dumps(pinned)),
        _distro_row_ctx())
    km.validate_row_receipt(doc, pinned)
    ok, detail = km.rederive_row(row, rec, pinned)
    assert ok, detail
    _swap_distro_source_valid(
        doc["kernel"]["lock_source"], swap)
    assert doc["kernel"]["lock_source"] != pinned["source"]
    with pytest.raises(ValueError, match="lock entry"):
        km.validate_row_receipt(doc, pinned)
    (row / "receipt.json").write_text(json.dumps(doc))
    ok, detail = km.rederive_row(row, rec, pinned)
    assert ok is False
    assert "lock entry" in detail


def test_row_receipt_distro_reader_refuses_noguest_pass(
        tmp_path):
    out = tmp_path / "out"
    row = out / "debian13"
    row.mkdir(parents=True)
    (row / "job.json").write_text(
        json.dumps(_distro_row_job()))
    (row / "cache-FAIL.txt").write_text(
        "cache missing vmlinuz; run tools/kernel-fetch\n")
    failed = {"id": "debian13", "ok": False,
              "run_id": "20261030T000000Z", "elapsed": 0.1,
              "checks": [{"name": "cache", "ok": False,
                          "detail": "cache-unverified",
                          "skipped": False}]}
    early = km.write_row_receipt(row, failed, _distro_entry(),
                                 _distro_row_ctx())
    assert early["artifacts"] == {"status": "no-guest"}
    assert early["kernel"]["config_status"] == "missing"
    km.validate_row_receipt(early)
    assert km.rederive_row(row) == (
        False, "row re-derived FAIL from the receipt")
    forged = json.loads(json.dumps(early))
    forged["actual"]["ok"] = True
    forged["actual"]["checks"][0]["ok"] = True
    with pytest.raises(ValueError, match="distro pass"):
        km.validate_row_receipt(forged)
    (row / "receipt.json").write_text(json.dumps(forged))
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "distro pass" in detail
    passed = json.loads(json.dumps(failed))
    passed["ok"] = True
    passed["checks"][0]["ok"] = True
    ok, detail = km.rederive_row(row, passed)
    assert ok is False
    assert "distro pass" in detail
    (out / "debian13.json").write_text(json.dumps(passed))
    (out / "summary.json").write_text(json.dumps([passed]))
    report = km.verify_matrix_out(out)
    assert report["ok"] is False
    assert "distro pass" in report["rows"][0]["detail"]


def test_verify_matrix_out_pass(tmp_path):
    report = km.verify_matrix_out(
        str(_matrix_out(tmp_path)))
    assert report["ok"] is True
    assert report["problems"] == []
    assert report["rows"] == [
        {"id": "6.6", "ok": True,
         "detail": "row re-derived PASS from the receipt"}]


def test_verify_matrix_out_refuses_tampered_row(tmp_path):
    out = _matrix_out(tmp_path)
    (out / "6.6" / "uname.txt").write_text("forged\n")
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert report["rows"][0]["ok"] is False


def test_verify_matrix_out_refuses_stale_summary(tmp_path):
    out = _matrix_out(tmp_path)
    rows = json.loads((out / "summary.json").read_text())
    ghost = dict(rows[0], id="9.9")
    (out / "summary.json").write_text(
        json.dumps(rows + [ghost]))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("9.9" in problem
               for problem in report["problems"])


def test_verify_matrix_out_refuses_unmerged_row(tmp_path):
    out = _matrix_out(tmp_path)
    extra = out / "7.0"
    extra.mkdir()
    (extra / "job.json").write_text(json.dumps(
        dict(_row_job(), id="7.0")))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("7.0" in problem
               for problem in report["problems"])


def test_verify_matrix_out_needs_summary(tmp_path):
    out = _matrix_out(tmp_path)
    (out / "summary.json").unlink()
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False


def test_verify_matrix_out_needs_rec(tmp_path):
    out = _matrix_out(tmp_path)
    (out / "6.6.json").unlink()
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False


def test_verify_matrix_out_rejects_empty(tmp_path):
    out = tmp_path / "out"
    out.mkdir()
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False


def test_verify_matrix_out_rec_drift(tmp_path):
    out = _matrix_out(tmp_path)
    rec = json.loads((out / "6.6.json").read_text())
    rec["checks"][1]["detail"] = "EDITED"
    (out / "6.6.json").write_text(json.dumps(rec))
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False


def test_verify_matrix_out_null_rec_refuses(tmp_path):
    # F10: a whole-sibling null is a refusal, never a
    # skipped rec comparison.
    out = _matrix_out(tmp_path)
    (out / "6.6.json").write_text("null")
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("not an object" in problem
               for problem in report["problems"])


def test_verify_matrix_out_list_rec_refuses(tmp_path):
    # F10: any non-object sibling refuses, not just null.
    out = _matrix_out(tmp_path)
    (out / "6.6.json").write_text("[]")
    report = km.verify_matrix_out(str(out))
    assert report["ok"] is False
    assert any("not an object" in problem
               for problem in report["problems"])


def _attempt_only_entry():
    verdicts = {
        cap: {"verdict": "admitted" if cap == "attempt-trace"
              else "refused",
              "reason_class": "live-verified"
              if cap == "attempt-trace" else "live-refused"}
        for cap in km.CAPS}
    return _lock_entry(verdicts=verdicts)


def test_verify_matrix_out_resolves_lock_entries(tmp_path):
    # F10: supplied lock entries bind each row id; an
    # unknown row id refuses. The row evaluates the attempt
    # channel only, so the binding entry admits exactly it.
    entry = _attempt_only_entry()
    job = dict(_row_job(), admitted=["attempt-trace"])
    out = _matrix_out(tmp_path, entry=entry, job=job)
    report = km.verify_matrix_out(str(out), [entry])
    assert report["ok"] is True, report
    other = _lock_entry()
    other["id"] = "9.9"
    report = km.verify_matrix_out(str(out), [other])
    assert report["ok"] is False
    assert any("not in the lock" in problem
               for problem in report["problems"])


def test_verify_matrix_out_refuses_channel_drift(tmp_path):
    # Round 3: required channels derive from the lock's
    # admitted capabilities, never from the receipt alone.
    # The row evaluates attempt only; an entry admitting
    # all three refuses.
    out = _matrix_out(tmp_path)
    report = km.verify_matrix_out(str(out), [_lock_entry()])
    assert report["ok"] is False
    assert any("drift from lock admissions" in row["detail"]
               for row in report["rows"])


def _refused_entry():
    verdicts = {
        cap: {"verdict": "refused",
              "reason_class": "live-refused"}
        for cap in km.CAPS}
    return _lock_entry(verdicts=verdicts)


def test_rederive_refuses_receipt_admission_drift(tmp_path):
    # Round 4: an all-refused receipt with a matching job
    # cannot skip the evidence check when the bound lock
    # admits work.
    refused = _refused_entry()
    job = dict(_row_job(), admitted=[])
    row = _admitted_row(
        tmp_path, **{"job.json": json.dumps(job)})
    rec = _row_rec()
    doc = km.write_row_receipt(row, rec, refused,
                               _row_ctx())
    km.validate_row_receipt(doc)
    ok, detail = km.rederive_row(row, rec, _lock_entry())
    assert ok is False
    assert "receipt admissions drift from the lock" in detail


def test_rederive_refuses_busy_files_without_leg(tmp_path):
    # Round 4: busy evidence files without a receipt busy
    # leg refuse; the leg cannot be dropped to dodge the
    # busy checks.
    row = _admitted_pass_row(
        tmp_path,
        **{"busy/cap/session.json": _row_session_text()})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "busy evidence without a receipt leg" in detail


def test_rederive_refuses_hooks_omission_drift(tmp_path):
    # Round 4: hook omissions bind to the lock; a receipt
    # waiving the release oracle against a lock that
    # requires it refuses.
    hooks = {"present": {"tp": True, "map": True,
                         "unmap": True, "rel": False,
                         "copy": True, "syncc": True,
                         "syncd": True},
             "omitted": ["rel"], "btf": True}
    job = dict(_row_job(), admitted=["attempt-trace"])
    row = _admitted_row(
        tmp_path, **{"hooks.json": json.dumps(hooks),
                     "job.json": json.dumps(job)})
    rec = _row_rec()
    entry = _attempt_only_entry()
    doc = km.write_row_receipt(row, rec, entry,
                               _row_ctx())
    km.validate_row_receipt(doc, entry)
    ok, detail = km.rederive_row(row, rec, entry)
    assert ok is False
    assert "hooks omissions drift from the lock" in detail


def test_rederive_refuses_busy_progs_without_leg(tmp_path):
    # Round 5: the busy anchor covers every busy evidence
    # file, not just the session: dropping the leg plus the
    # session while keeping progs/times still refuses.
    row = _admitted_pass_row(
        tmp_path,
        **{"busy/progs0.json": json.dumps(
            _row_oracle_progs()),
            "busy/times.json": json.dumps(
                {"spawn_ns": 1, "exit_ns": 2})})
    ok, detail = km.rederive_row(row)
    assert ok is False
    assert "busy evidence without a receipt leg" in detail


def test_rederive_refuses_omission_drift_unadmitted(tmp_path):
    # Round 5: omission equality binds every bound row, not
    # only admitted passes: an all-refused row with
    # lock-drifted omissions refuses, matching live
    # check_omitted (which runs before any admission
    # branch).
    refused = _refused_entry()
    job = dict(_row_job(), admitted=[])
    row = _admitted_row(
        tmp_path, **{"job.json": json.dumps(job)})
    rec = _row_rec()
    doc = km.write_row_receipt(row, rec, refused,
                               _row_ctx())
    km.validate_row_receipt(doc)
    drifted = _refused_entry()
    drifted["oracle"]["omitted"] = ["rel"]
    ok, detail = km.rederive_row(row, rec, drifted)
    assert ok is False
    assert "hooks omissions drift from the lock" in detail


def _verify_lock(tmp_path):
    # The verify rows evaluate the attempt channel only, so
    # the binding lock admits exactly it.
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([_attempt_only_entry()])))
    return str(path)


def _verify_out(tmp_path):
    entry = _attempt_only_entry()
    job = dict(_row_job(), admitted=["attempt-trace"])
    return _matrix_out(tmp_path, entry=entry, job=job)


def test_verify_out_main_pass(tmp_path, capsys):
    tool = _tool_module()
    out = _verify_out(tmp_path)
    assert tool.main(["--out", str(out),
                      "--verify-out",
                      "--lock", _verify_lock(tmp_path)]) == 0
    assert "6.6" in capsys.readouterr().out


def test_verify_out_main_fail(tmp_path):
    tool = _tool_module()
    out = _verify_out(tmp_path)
    (out / "6.6" / "uname.txt").write_text("forged\n")
    assert tool.main(["--out", str(out),
                      "--verify-out",
                      "--lock", _verify_lock(tmp_path)]) == 1


def test_verify_out_main_bad_lock(tmp_path):
    # F10: --verify-out reads --lock before verifying; a
    # malformed lock refuses with exit 2.
    tool = _tool_module()
    out = _matrix_out(tmp_path)
    bad = tmp_path / "bad.lock.json"
    bad.write_text("not json")
    assert tool.main(["--out", str(out),
                      "--verify-out",
                      "--lock", str(bad)]) == 2


def test_verify_out_main_lock_source_mismatch(tmp_path):
    # F10: the lock entry binds the receipt's kernel
    # source; a row from another source fails.
    tool = _tool_module()
    out = _verify_out(tmp_path)
    other = _attempt_only_entry()
    other["source"] = dict(
        other["source"], vmlinuz_sha256="f" * 64)
    path = tmp_path / "kernels.lock.json"
    path.write_text(json.dumps(_lock_doc([other])))
    assert tool.main(["--out", str(out),
                      "--verify-out",
                      "--lock", str(path)]) == 1


def test_load_old_summary_refuses_stale(tmp_path):
    tool = _tool_module()
    out = _matrix_out(tmp_path)
    rows = json.loads((out / "summary.json").read_text())
    ghost = dict(rows[0], id="9.9")
    (out / "summary.json").write_text(
        json.dumps(rows + [ghost]))
    old, error = tool.load_old_summary(str(out))
    assert old is None
    assert "9.9" in error
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    assert tool.load_old_summary(str(fresh)) == ([], None)
    (fresh / "summary.json").write_text("not json")
    old, error = tool.load_old_summary(str(fresh))
    assert old is None
    assert error


@pytest.mark.parametrize("edge", ["start", "end"])
def test_complete_idle_edge_gap_has_exact_bounds(edge):
    counts = {"tp": 21632, "tpb": 1140850688, "map": 21632,
              "unmap": 21632, "rel": 21632, "copy": 43264,
              "syncc": 0, "syncd": 0}
    samples = [(0, dict(counts)), (10 ** 9, dict(counts)),
               (10 ** 12, dict(counts))]
    start, end = (5 * 10 ** 11, 10 ** 12) if edge == "start" else (0, 5 * 10 ** 11)
    for key in counts:
        assert km.oracle_interval(samples, start, end, key) == (0, 0)


@pytest.mark.parametrize("changed", ["tp", "tpb", "map", "unmap", "copy", "syncc", "syncd", "mapd0", "copyd3"])
def test_idle_edge_requires_every_counter_unchanged(changed):
    counts = {key: 7 for key in ("tp", "tpb", "map", "unmap", "copy", "syncc", "syncd", "mapd0", "copyd3")}
    later = dict(counts)
    later[changed] += 1
    with pytest.raises(km.OracleError, match="gap"):
        km.bracket_oracle([(0, counts), (10 ** 12, later)], 1, 10 ** 12)


@pytest.mark.parametrize("missing", ["empty", "edge", "both"])
def test_idle_gap_does_not_bless_missing_counter_sources(missing):
    first = {"tp": 0, "tpb": 0}
    before = dict(first)
    after = dict(first)
    if missing == "empty":
        first, before, after = {}, {}, {}
    elif missing == "edge":
        del after["tpb"]
    else:
        del before["tpb"]
        del after["tpb"]
    samples = [(0, first), (1, before), (10 ** 12, after)]
    with pytest.raises(km.OracleError):
        km.bracket_oracle(samples, 2, 10 ** 12)


def test_idle_countonly_source_does_not_supply_missing_bytes():
    samples = [(0, {"tp": 0}), (10 ** 12, {"tp": 0})]
    assert km.oracle_interval(samples, 1, 10 ** 12, "tp") == (0, 0)
    with pytest.raises(km.OracleError, match="key tpb missing"):
        km.oracle_interval(samples, 1, 10 ** 12, "tpb")


@pytest.mark.parametrize("busy,gap", [(False, 1000011000), (True, 2100000000)])
def test_active_edge_gaps_keep_main_and_busy_limits(busy, gap):
    samples = _busy2_gap_samples(gap)
    samples[2][1]["tp"] += 1
    if busy:
        per, _, failed, _ = _busy2_decide(samples=samples)
    else:
        per, _, failed, _ = km.decide_channels(
            _busy2_persisted(), samples, _busy2_miss(),
            5000000000, 23000000000, _CHANNELS5, _loss(), 0, 0, 0)
    assert failed
    assert per["attempt"].startswith("ORACLE-FAIL"), per


@pytest.mark.parametrize("value", [-1, None, True])
def test_idle_edge_rejects_unknown_or_invalid_counts(value):
    samples = [(0, {"tp": value}), (10 ** 12, {"tp": value})]
    with pytest.raises(km.OracleError):
        km.bracket_oracle(samples, 1, 10 ** 12)


@pytest.mark.parametrize("half", [guest, scguest])
def test_an_unreadable_profile_ends_the_guest_with_its_reason(
        tmp_path, monkeypatch, half):
    (tmp_path / "bin").mkdir()
    (tmp_path / "profiles").mkdir()
    (tmp_path / "profiles" / "one.json").write_text("{}")
    out = tmp_path / "out"
    out.mkdir()
    monkeypatch.setattr(half, "_OUT", str(out))
    monkeypatch.setattr(half, "copy_out", lambda: None)
    with pytest.raises(SystemExit) as end:
        half.shipped_profiles(km, str(tmp_path / "bin" / "memveil"))
    assert end.value.code == 1
    assert "shipped profiles unreadable" in (out / "FAIL.txt").read_text()
