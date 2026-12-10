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

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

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
sys.path.insert(0, os.path.join(REPO, "tools"))

from manifest import canonical as candidate_canonical  # noqa: E402
from manifest import load_manifest as candidate_load_manifest  # noqa: E402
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


def run_child_python(argv, *, timeout, overrides=None, remove=(),
                     cwd=None, stdin=subprocess.DEVNULL):
    """Run a child Python with UTF-8 stdio pinned by construction.

    The ONLY `sys.executable` spawn in this module
    (the confidential wrappers behind `_run_wrapper`
    and `_run_wrapper_with_candidate`): every caller
    routes through here, so there is no caller-side
    env to rebind, hoist, or mutate — the
    use-before-binding, branch-order, and
    method-mutation bypass shapes are inexpressible.
    The env builds from `os.environ`, applies caller
    `overrides`, drops `remove` names, and pins
    `PYTHONIOENCODING=utf-8` LAST, so no override or
    removal can unset it; the parent decodes
    `encoding="utf-8"` to match (a UTF-8 pair —
    Python tracebacks render UTF-8 regardless of the
    ambient locale, so the same-locale exception for
    LOCALE-encoded tool diagnostics never applies to
    Python-child stdio). There is deliberately NO raw
    `env` parameter: an `env` passthrough would
    reintroduce the bypass. Fresh dict per call;
    callers set their arming and manifest variables
    first (via `monkeypatch`, which lands in
    `os.environ`) so this helper carries them into
    the child.
    """
    env = dict(os.environ)
    env.update(overrides or {})
    for var in remove:
        env.pop(var, None)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, *argv],
        stdin=stdin, capture_output=True, text=True,
        encoding="utf-8", timeout=timeout, cwd=cwd, env=env)


def _run_wrapper(monkeypatch, wrapper, arming, manifest_var, manifest):
    monkeypatch.setenv(arming, "1")
    monkeypatch.setenv(manifest_var, manifest)
    monkeypatch.delenv("MV_CANDIDATE_MANIFEST", raising=False)
    monkeypatch.delenv("MV_BUNDLE_TARBALL", raising=False)
    return run_child_python([os.path.join(CONFIDENTIAL, wrapper)],
                            timeout=300, stdin=None)


WRAPPER_CASES = (("test_range_checks.py", "MEMVEIL_CONFIDENTIAL_RANGES",
                  "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST",
                  "range-manifest.json", "confidential-ranges"),
                 ("test_real_guest.py", "MEMVEIL_CONFIDENTIAL_REAL",
                  "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST",
                  "guest-manifest.json", "confidential-real"),
                 ("test_late_attach.py", "MEMVEIL_CONFIDENTIAL_LATE_ATTACH",
                  "MEMVEIL_CONFIDENTIAL_RANGE_MANIFEST",
                  "late-manifest.json", "confidential-late-attach"))


def _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                manifest_var, manifest, candidate):
    monkeypatch.setenv(arming, "1")
    monkeypatch.setenv(manifest_var, manifest)
    monkeypatch.setenv("MV_CANDIDATE_MANIFEST", candidate)
    monkeypatch.delenv("MV_BUNDLE_TARBALL", raising=False)
    return run_child_python([os.path.join(CONFIDENTIAL, wrapper)],
                            timeout=300, stdin=None)


def _signed_manifest(tmp_path, frozen, candidate_bytes, name):
    """Manifest copy re-signed to test-controlled candidate bytes."""
    candidate_path = tmp_path / name
    candidate_path.write_bytes(candidate_bytes)
    digest = hashlib.sha256(candidate_bytes).hexdigest()
    commit = "1" * 40
    manifest = _manifest(
        tmp_path, frozen,
        lambda doc: doc.update(candidate_manifest_sha256=digest,
                               source_commit=commit))
    return manifest, str(candidate_path), commit


def _loader_candidate_bytes(source_commit, files):
    """Full memveil-candidate/2 bytes the existing loader accepts.

    The wrappers validate bound candidates through the
    existing candidate loader, so constructed controls that
    must BIND carry the full sealed shape (schema, source
    inventory, toolchain, receipts, whole-closure files map,
    six-role artifact set) serialized with the loader's own
    canonical form. Pinned digests (binary, profile, object)
    come from the caller; every other digest is a fixed
    non-placeholder stand-in (the loader checks shapes, not
    real-file agreement — the wrapper's own closure checks
    bind the real bytes).
    """
    doc = {
        "schema": "memveil-candidate/2",
        "origin": "local-build",
        "source": {"commit": source_commit,
                   "tree": "ab" * 20,
                   "inventory_sha256": "cd" * 32},
        "toolchain": {
            "cargo_lock_sha256": "cd" * 32,
            "ebpf_lock_sha256": "cd" * 32,
            "tools": {"cargo": "1.100.0", "rustc": "1.100.0",
                      "bpf_linker": "0.9.12"},
        },
        "build_receipt_sha256": "cd" * 32,
        "bundle_manifest_sha256": "cd" * 32,
        "policy_sha256": "cd" * 32,
        "files": files,
        "artifacts": [
            {"role": role, "name": "%s-artifact.bin" % role,
             "size": "1", "sha256": "cd" * 32}
            for role in ("bundle", "deb", "rpm", "source", "sbom",
                         "provenance")],
    }
    return candidate_canonical(doc)


def test_selftest_child_python_spawns_pin_utf8_stdio(monkeypatch):
    """Every child-Python spawn pins UTF-8 stdio via one helper.

    Each `sys.executable` child (the confidential
    wrappers behind `_run_wrapper` and
    `_run_wrapper_with_candidate`) must run through
    `run_child_python`, which builds the env itself
    and pins `PYTHONIOENCODING=utf-8` LAST, after
    caller overrides, with the parent decoding
    `encoding="utf-8"`: without the pin a hostile
    ambient `PYTHONIOENCODING` makes the child emit
    UTF-16 and the positive `FAIL`-line assertions
    collapse. Five deterministic pins (no hostile
    ambient needed): a marker probe through the
    helper still decodes exactly under a hostile
    ambient value; the ambient env flows through
    the helper; caller overrides apply; a hostile
    pin override still loses to the helper's last
    pin; and an AST census requires the module's
    single `sys.executable` reference to sit inside
    the helper's own `run()` call, with the pin
    stored after every override/removal merge (the
    tripwire count guards a silently empty scan).
    """
    import ast

    monkeypatch.setenv("PYTHONIOENCODING", "utf-16")
    monkeypatch.setenv("MV_CHILD_SENTINEL", "flows-through")
    probe = run_child_python(
        ["-c", "print('CHILD-STDIO-MARKER')"], timeout=60)
    assert probe.returncode == 0, probe.stderr[-500:]
    assert probe.stdout.splitlines() == ["CHILD-STDIO-MARKER"], \
        probe.stdout[:200]
    flow = run_child_python(
        ["-c", "import os; print(os.environ.get('MV_CHILD_SENTINEL'))"],
        timeout=60)
    assert flow.returncode == 0, flow.stderr[-500:]
    assert flow.stdout.splitlines() == ["flows-through"], \
        flow.stdout[:200]
    pinned = run_child_python(
        ["-c", "import os; print(os.environ.get('MV_CHILD_SENTINEL')); "
               "print(os.environ.get('PYTHONIOENCODING'))"],
        timeout=60,
        overrides={"MV_CHILD_SENTINEL": "override-wins",
                   "PYTHONIOENCODING": "utf-16"})
    assert pinned.returncode == 0, pinned.stderr[-500:]
    assert pinned.stdout.splitlines() == ["override-wins", "utf-8"], \
        pinned.stdout[:200]
    with open(os.path.abspath(__file__), encoding="utf-8") as stream:
        tree = ast.parse(stream.read())
    # Structural invariant: exactly one helper owns
    # child-Python spawning, so there is no
    # caller-side env to attack — the
    # use-before-binding, branch-order, and
    # method-mutation bypass shapes are inexpressible
    # (no `env=` to rebind, hoist, or mutate). The
    # census pins the structure: the helper takes no
    # raw `env` parameter (an `env` passthrough would
    # reintroduce the bypass); the module's single
    # `sys.executable` reference sits inside the
    # helper's own `run()` call (text + UTF-8 decode,
    # env built in-helper); every override/removal
    # merge precedes the stdio pin; the pin precedes
    # the `run()` call. The floor is exact: adding OR
    # removing a spawn without updating the helper
    # fails.
    parents = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            parents[child] = node
    helpers = [node for node in ast.walk(tree)
               if isinstance(node, ast.FunctionDef)
               and node.name == "run_child_python"]
    assert len(helpers) == 1, \
        "want exactly one run_child_python helper, found %d" \
        % len(helpers)
    helper = helpers[0]
    given = list(helper.args.args) \
        + list(helper.args.posonlyargs) \
        + list(helper.args.kwonlyargs)
    params = [arg.arg for arg in given]
    for extra in (helper.args.vararg, helper.args.kwarg):
        if extra is not None:
            params.append(extra.arg)
    assert "env" not in params, \
        "run_child_python must take no raw env parameter"
    runs = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_run = (isinstance(func, ast.Attribute)
                  and func.attr == "run") \
            or (isinstance(func, ast.Name)
                and func.id == "run")
        if not is_run:
            continue
        has_child = any(
            isinstance(child, ast.Attribute)
            and child.attr == "executable"
            and isinstance(child.value, ast.Name)
            and child.value.id == "sys"
            for child in ast.walk(node))
        if has_child:
            runs.append(node)
    assert len(runs) == 1, \
        "want exactly one child-Python run() call, found %d" \
        % len(runs)
    spawn = runs[0]
    scope = spawn
    while scope is not helper and scope is not tree:
        scope = parents[scope]
    assert scope is helper, \
        "child-Python run() outside run_child_python " \
        "at line %d" % spawn.lineno
    keywords = {key.arg: key.value for key in spawn.keywords
                if key.arg is not None}
    text = keywords.get("text")
    assert isinstance(text, ast.Constant) \
        and text.value is True, \
        "child-Python spawn without text=True " \
        "at line %d" % spawn.lineno
    codec = keywords.get("encoding")
    assert isinstance(codec, ast.Constant) \
        and codec.value == "utf-8", \
        "child-Python spawn without encoding=utf-8 " \
        "at line %d" % spawn.lineno
    holder = keywords.get("env")
    assert isinstance(holder, ast.Name), \
        "child-Python spawn without an in-helper env name " \
        "at line %d" % spawn.lineno
    target = holder.id
    bound = [node for node in ast.walk(helper)
             if isinstance(node, ast.Name)
             and node.id == target
             and isinstance(node.ctx, ast.Store)]
    assert bound, \
        "child-Python env name never bound in run_child_python"

    def pin_key(node):
        key = node.slice
        if type(key).__name__ == "Index":
            key = key.value
        if isinstance(key, ast.Constant):
            return key.value
        return None

    pins = []
    merges = []
    for node in ast.walk(helper):
        if isinstance(node, ast.Subscript) \
                and isinstance(node.ctx, ast.Store) \
                and isinstance(node.value, ast.Name) \
                and node.value.id == target \
                and pin_key(node) == "PYTHONIOENCODING":
            pins.append(node)
        elif isinstance(node, ast.Call) \
                and isinstance(node.func, ast.Attribute) \
                and node.func.attr in ("update", "pop") \
                and isinstance(node.func.value, ast.Name) \
                and node.func.value.id == target:
            merges.append(node)
    assert len(pins) == 1, \
        "want exactly one stdio pin store, found %d" % len(pins)
    pin = pins[0]
    stored = parents[pin]
    assert isinstance(stored, ast.Assign) \
        and isinstance(stored.value, ast.Constant) \
        and stored.value.value == "utf-8", \
        "stdio pin must store utf-8 at line %d" % pin.lineno
    assert merges, \
        "no override/removal merge in run_child_python"
    pin_pos = (pin.lineno, pin.col_offset)
    for merge in merges:
        assert (merge.lineno, merge.col_offset) < pin_pos, \
            "env merge after the stdio pin at line %d" % merge.lineno
    assert pin_pos < (spawn.lineno, spawn.col_offset), \
        "stdio pin after the run() call at line %d" % spawn.lineno
    # Reference-count rule: EVERY `sys.executable`
    # reference in the module must sit inside the
    # helper's own `run()` call — a direct spawn
    # outside the helper fails even though the
    # helper itself may look fine. The floor is
    # exact: adding OR removing a spawn without
    # updating the helper fails.
    refs = [child for child in ast.walk(tree)
            if isinstance(child, ast.Attribute)
            and child.attr == "executable"
            and isinstance(child.value, ast.Name)
            and child.value.id == "sys"]
    for ref in refs:
        scope = ref
        while scope is not spawn and scope is not tree:
            scope = parents[scope]
        assert scope is spawn, \
            "sys.executable reference outside the helper " \
            "run() at line %d" % ref.lineno
    assert len(refs) == len(runs) == 1, \
        "child-Python census drift: %d references vs %d " \
        "checked (want 1 == 1)" % (len(refs), len(runs))


def test_selftest_missing_native_cases_rejected():
    admission, native, observed = _docs()
    native["cases"] = native["cases"][:1]
    with pytest.raises(ValueError, match="cases required"):
        validate(admission, native, observed)
    admission, native, observed = _docs()
    observed["cases"] = observed["cases"][:1]
    with pytest.raises(ValueError, match="cases required"):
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
    assert "lacks required cases" in proc.stdout


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_unknown_required_cases_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # An unrunnable required case is a
    # manifest/implementation mismatch, never a silent skip:
    # frozen ⊆ manifest ⊆ known.
    _binary()

    def add_foreign(doc):
        doc["required_cases"] = \
            doc["required_cases"] + ["foreign-case"]

    manifest = _manifest(tmp_path, frozen, add_foreign)
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL %s" % label in proc.stdout
    assert "outside the implemented set" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_exact_known_cases_accepted(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # The exact implemented case set passes: the unknown-case
    # rule refuses only cases outside it.
    _binary()
    with open(os.path.join(REPO, "tests", "fixtures", "journal",
                           frozen),
              encoding="utf-8") as stream:
        frozen_cases = json.load(stream)["required_cases"]
    manifest = _manifest(
        tmp_path, frozen,
        lambda doc: doc.update(required_cases=list(frozen_cases)))
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 0, proc.stdout[-800:]
    assert "%s: PASS" % label in proc.stdout


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_unhashable_required_case_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # Element validation runs before set hashing: an
    # unhashable required-case element refuses with the
    # NAMED reason instead of a raw `TypeError`.
    _binary()

    def add_unhashable(doc):
        doc["required_cases"] = doc["required_cases"] + [["x"]]

    manifest = _manifest(tmp_path, frozen, add_unhashable)
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL %s" % label in proc.stdout
    assert "manifest required cases invalid" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
@pytest.mark.parametrize("evil", (123, None, True))
def test_selftest_nonstr_required_case_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label, evil):
    # A non-string scalar element refuses with the same
    # NAMED reason (never a bare `TypeError`).
    _binary()

    def add_nonstr(doc):
        doc["required_cases"] = doc["required_cases"] + [evil]

    manifest = _manifest(tmp_path, frozen, add_nonstr)
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL %s" % label in proc.stdout
    assert "manifest required cases invalid" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


def test_selftest_duplicate_tuples_rejected():
    with pytest.raises(ValueError, match="identity/order mismatch"):
        parse_ledger("epoch=1 ordinal=1 direction=shared pages=4 "
                     "result=0\nepoch=1 ordinal=1 direction=shared "
                     "pages=4 result=0\n", 1, 4)
    native = parse_ledger(_ledger(1, 4), 1, 4)
    rows = _rows(4)
    with pytest.raises(ValueError, match="count mismatch"):
        compare_observations(native, rows + [rows[0]], CALLER)


def test_selftest_foreign_tuples_rejected():
    native = parse_ledger(_ledger(1, 4), 1, 4)
    rows = _rows(4)
    rows[0]["caller"] = "foreign-caller"
    with pytest.raises(ValueError, match="mismatched observation"):
        compare_observations(native, rows, CALLER)
    rows = _rows(4)
    rows[1]["result"] = -5
    with pytest.raises(ValueError, match="mismatched observation"):
        compare_observations(native, rows, CALLER)


def _witness():
    from owned_region import check_conversion_witness  # noqa: E402

    return check_conversion_witness


def _witness_worker_bytes(window="1", pages=4, start_ns="1000",
                          end_ns="2000", retained="1",
                          status="PASS", cleanup="unloaded"):
    # Retained worker receipt bytes: the epoch the worker drove,
    # the driven pages, the worker-measured start/end monotonic
    # nanoseconds on the capture clock, and the successful
    # rows/cleanup. Same shape the guest worker retains.
    return json.dumps({"epoch": window, "pages": str(pages),
                       "rows": [["shared", str(pages), 0],
                                ["private", str(pages), 0]],
                       "cleanup": cleanup,
                       "retained_seconds": retained,
                       "status": status,
                       "start_ns": start_ns, "end_ns": end_ns},
                      sort_keys=True).encode("utf-8")


def _witness_session(window="1", session_id="journal-witness",
                     start_ns="500", end_ns="2500",
                     admission_start_ns="500",
                     admission_end_ns="2500",
                     observation_end_ns="2500",
                     finalized=True):
    # Retained shipping session (session.json 0.2.0 shape): the
    # capture window, finalization, the journal epoch, the
    # admission/observation interval, the terminal counters with
    # their reasons, the closure fact, the stop quiescence fact,
    # and the detail/terminal quality. The checker derives the
    # window, interval, and quality from these bytes, never from
    # caller dicts. Returned as a dict so mutation legs can
    # adjust one field; serialize with _witness_session_bytes.
    counters = {"entries": "2", "exits": "2",
                "matched_results": "2",
                "unmatched_exits": "0", "censored": "0",
                "operation_exhaustion": "0",
                "nesting_exhaustion": "0",
                "token_exhaustion": "0", "ring_drops": "0",
                "invalid_records": "0",
                "missed_callbacks": None}
    reasons = {name: None for name in counters}
    reasons["missed_callbacks"] = "not_observable"
    return {"schema_version": "0.2.0", "session_id": session_id,
            "capture": {"window": {"start_ns": start_ns,
                                  "end_ns": end_ns},
                        "finalized": finalized},
            "journal": {"epoch": window,
                        "admission_start_ns": admission_start_ns,
                        "admission_end_ns": admission_end_ns,
                        "admission_start_reason": None,
                        "admission_end_reason": None,
                        "observation_end_ns": observation_end_ns,
                        "counters": counters,
                        "counter_reasons": reasons,
                        "closure": "unproved",
                        "closure_evidence": None},
            "stop": {"quiescence_observed": False},
            "quality": {"detail": {"status": "complete_for_scope",
                                   "loss_count": "0"},
                        "terminal": {"status": "unavailable",
                                     "loss_count": None}}}


def _witness_session_bytes(doc=None, **kwargs):
    if doc is None:
        doc = _witness_session(**kwargs)
    return json.dumps(doc, sort_keys=True).encode("utf-8")


def _witness_event(seq, direction, requested_state, pages,
                   result, token, ts_ns, entry_ns, epoch,
                   session_id, caller="disabled"):
    # One shipping event (events.ndjson 0.2.0 shape): a matched
    # transition result with exit/entry timestamps.
    return {"schema_version": "0.2.0", "session_id": session_id,
            "seq": seq, "ts_ns": ts_ns,
            "kind": "transition_result",
            "source": {"hook": "set_memory_decrypted"
                       if direction == "decrypt"
                       else "set_memory_encrypted",
                       "backend": "tracing",
                       "profile_id": "linux-snp-journal",
                       "measurement": "observed",
                       "correlation": "direct"},
            "data": {"direction": direction,
                     "requested_state": requested_state,
                     "requested_native_pages": pages,
                     "requested_pages": str(pages),
                     "requested_bytes": str(pages * 4096),
                     "size_reason": None, "page_size": "4096",
                     "native_result": result,
                     "operation_token": token,
                     "entry_ns": entry_ns, "epoch": epoch,
                     "membership": "admitted", "region": None,
                     "region_reason": "request_only_source",
                     "effect": "request_only",
                     "caller": {"status": caller, "class": None,
                                "label": None}}}


def _witness_events_bytes_from(events):
    return ("\n".join(json.dumps(event, sort_keys=True)
                      for event in events) + "\n").encode("utf-8")


def _witness_events_bytes(window="1",
                          session_id="journal-witness", pages=4,
                          stamps=(("1200", "1100"),
                                  ("1800", "1700"))):
    # Retained shipping event bytes (events.ndjson 0.2.0 shape):
    # the matched transition results in seq order. stamps are
    # (exit, entry) timestamp pairs. The checker derives the
    # tuples from these bytes, never from caller dicts.
    (first_exit, first_entry), (second_exit, second_entry) = stamps
    return _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", pages, 0, "1",
                        first_exit, first_entry, window,
                        session_id),
         _witness_event("1", "encrypt", "private", pages, 0, "2",
                        second_exit, second_entry, window,
                        session_id)])


def _witness_ledger_text(window="1", pages=4):
    # Native ledger text for the driven window: the epoch
    # the ledger proves, parsed by the checker itself.
    return _ledger(int(window), pages)


def _witness_tracer_output(counts=None):
    # Independent tracer output measured while running the
    # worker: four counters each exactly 1, parsed by the
    # checker itself.
    if counts is None:
        counts = {"shared_entry": 1, "private_entry": 1,
                  "shared_exit": 1, "private_exit": 1}
    return ('{"type": "attached_probes", "data": {"probes": 4}}\n'
            '{"type": "map", "data": %s}\n'
            % json.dumps({("@" + name): value
                          for name, value in sorted(counts.items())},
                         sort_keys=True))


def _witness_tracer_bytes(start_ns="500", end_ns="2500",
                          output=None):
    # Retained tracer artifact: the runner-measured tracer
    # start/end monotonic nanoseconds on the capture clock plus
    # the raw tracer output measured across them. The checker
    # requires this interval to span the worker interval,
    # binding the counters to this execution.
    if output is None:
        output = _witness_tracer_output()
    return json.dumps({"start_ns": start_ns, "end_ns": end_ns,
                       "output": output},
                      sort_keys=True).encode("utf-8")


def test_witness_accepts_shipping_capture_spanning_worker():
    check = _witness()
    # The retained shipping capture spans the independently
    # recorded worker interval, its events fall inside that
    # interval, and its tuples match the ledger with exact
    # counts and retained unknowns: the checker derives
    # everything from the retained bytes, never from caller
    # labels. Unresolved callers verify too (driven tuples
    # carry no owned label either way).
    assert check(_witness_worker_bytes(),
                 _witness_session_bytes(),
                 _witness_events_bytes(),
                 _witness_ledger_text(),
                 _witness_tracer_bytes()) is None
    unresolved = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness",
                        caller="unresolved"),
         _witness_event("1", "encrypt", "private", 4, 0, "2",
                        "1800", "1700", "1", "journal-witness",
                        caller="unresolved")])
    assert check(_witness_worker_bytes(),
                 _witness_session_bytes(), unresolved,
                 _witness_ledger_text(),
                 _witness_tracer_bytes()) is None


def test_witness_rejects_second_capture_with_identical_tuples():
    check = _witness()
    # Two complete retained shipping captures with identical
    # tuples, pages, and results but different windows,
    # sessions, epochs, and intervals: substituting the second
    # capture for the first refuses, in both directions, even
    # though the tuples agree exactly.
    worker1 = _witness_worker_bytes(window="1")
    session1 = _witness_session_bytes(window="1",
                                      session_id="journal-one")
    events1 = _witness_events_bytes(window="1",
                                    session_id="journal-one")
    ledger1 = _witness_ledger_text(window="1")
    tracer1 = _witness_tracer_bytes()
    worker2 = _witness_worker_bytes(window="2", start_ns="5000",
                                    end_ns="6000")
    session2 = _witness_session_bytes(
        window="2", session_id="journal-two", start_ns="4500",
        end_ns="6500", admission_start_ns="4500",
        admission_end_ns="6500", observation_end_ns="6500")
    events2 = _witness_events_bytes(
        window="2", session_id="journal-two",
        stamps=(("5200", "5100"), ("5800", "5700")))
    ledger2 = _witness_ledger_text(window="2")
    tracer2 = _witness_tracer_bytes(start_ns="4500",
                                    end_ns="6500")
    assert check(worker1, session1, events1, ledger1,
                 tracer1) is None
    assert check(worker2, session2, events2, ledger2,
                 tracer2) is None
    with pytest.raises(ValueError, match="another window"):
        check(worker1, session2, events2, ledger1, tracer1)
    with pytest.raises(ValueError, match="another window"):
        check(worker2, session1, events1, ledger2, tracer2)


def test_witness_rejects_capture_not_spanning_worker():
    check = _witness()
    # Identical tuples, but the retained session window ends
    # before the worker does: the capture cannot have observed
    # the whole execution, so the checker refuses.
    worker = _witness_worker_bytes(start_ns="1000",
                                   end_ns="2000")
    short = _witness_session_bytes(start_ns="500", end_ns="1500",
                                   admission_start_ns="500",
                                   admission_end_ns="1500",
                                   observation_end_ns="1500")
    events = _witness_events_bytes(
        stamps=(("1200", "1100"), ("1400", "1300")))
    with pytest.raises(ValueError, match="does not span"):
        check(worker, short, events,
              _witness_ledger_text(),
              _witness_tracer_bytes())


def test_witness_rejects_event_outside_worker_interval():
    check = _witness()
    # The capture spans the worker, but one event exits after
    # the worker ended: the event cannot belong to this
    # execution, so the checker refuses.
    worker = _witness_worker_bytes(start_ns="1000",
                                   end_ns="2000")
    late = _witness_events_bytes(
        stamps=(("1200", "1100"), ("2100", "1700")))
    with pytest.raises(ValueError, match="outside worker"):
        check(worker, _witness_session_bytes(), late,
              _witness_ledger_text(),
              _witness_tracer_bytes())


def test_witness_rejects_tracer_not_spanning_worker():
    check = _witness()
    # The tracer interval must span the worker interval on the
    # same clock: counters measured across a shorter span are
    # not bound to this execution, so the checker refuses.
    worker = _witness_worker_bytes(start_ns="1000",
                                   end_ns="2000")
    session = _witness_session_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    late = _witness_tracer_bytes(start_ns="1500",
                                 end_ns="2500")
    with pytest.raises(ValueError, match="tracer does not span"):
        check(worker, session, events, ledger, late)
    early = _witness_tracer_bytes(start_ns="500",
                                  end_ns="1500")
    with pytest.raises(ValueError, match="tracer does not span"):
        check(worker, session, events, ledger, early)


def test_witness_rejects_order_swap():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    swapped = _witness_events_bytes_from(
        [_witness_event("0", "encrypt", "private", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness"),
         _witness_event("1", "decrypt", "shared", 4, 0, "2",
                        "1800", "1700", "1", "journal-witness")])
    with pytest.raises(ValueError, match="tuple sequence differs"):
        check(worker, session, swapped, ledger, tracer)


def test_witness_rejects_missing_tuple():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    short = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness")])
    with pytest.raises(ValueError, match="tuple count differs"):
        check(worker, session, short, ledger, tracer)


def test_witness_rejects_stray_tuple():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    long = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1100", "1050", "1", "journal-witness"),
         _witness_event("1", "encrypt", "private", 4, 0, "2",
                        "1500", "1450", "1", "journal-witness"),
         _witness_event("2", "decrypt", "shared", 4, 0, "3",
                        "1800", "1750", "1", "journal-witness")])
    with pytest.raises(ValueError, match="tuple count differs"):
        check(worker, session, long, ledger, tracer)


def test_witness_rejects_duplicate_collapse():
    check = _witness()
    # Same length, collapsed direction: cardinality is
    # significant, so a duplicated row never verifies.
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    collapsed = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness"),
         _witness_event("1", "decrypt", "shared", 4, 0, "2",
                        "1800", "1700", "1", "journal-witness")])
    with pytest.raises(ValueError, match="tuple sequence differs"):
        check(worker, session, collapsed, ledger, tracer)


def test_witness_rejects_pages_or_result_mismatch():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    skewed = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 5, 0, "1",
                        "1200", "1100", "1", "journal-witness"),
         _witness_event("1", "encrypt", "private", 4, 0, "2",
                        "1800", "1700", "1", "journal-witness")])
    with pytest.raises(ValueError, match="tuple sequence differs"):
        check(worker, session, skewed, ledger, tracer)
    failed = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness"),
         _witness_event("1", "encrypt", "private", 4, -5, "2",
                        "1800", "1700", "1", "journal-witness")])
    with pytest.raises(ValueError, match="tuple sequence differs"):
        check(worker, session, failed, ledger, tracer)


def test_witness_rejects_foreign_event_kind():
    check = _witness()
    # The witness stream must be exactly the matched
    # transition results: any other event kind is foreign
    # evidence, so the checker refuses.
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    foreign = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness"),
         {"schema_version": "0.2.0",
          "session_id": "journal-witness", "seq": "1",
          "ts_ns": "1800", "kind": "gap",
          "source": {"hook": "collector", "backend": "tracing",
                     "profile_id": "linux-snp-journal",
                     "measurement": "observed",
                     "correlation": "direct"},
          "data": {}}])
    with pytest.raises(ValueError, match="foreign event kind"):
        check(worker, session, foreign, ledger, tracer)


def test_witness_rejects_owned_caller_label():
    check = _witness()
    # Driven tuples carry unresolved callers, never an owned
    # label: a resolved owned caller refuses.
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    owned = _witness_event("1", "encrypt", "private", 4, 0, "2",
                           "1800", "1700", "1", "journal-witness")
    owned["data"]["caller"] = {
        "status": "resolved", "class": "owned",
        "label": "mv_restore [memveil_region_oracle]"}
    events = _witness_events_bytes_from(
        [_witness_event("0", "decrypt", "shared", 4, 0, "1",
                        "1200", "1100", "1", "journal-witness"),
         owned])
    with pytest.raises(ValueError, match="owned caller"):
        check(worker, session, events, ledger, tracer)


def test_witness_rejects_dirty_capture():
    check = _witness()
    worker = _witness_worker_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # The quality derives from the retained session: a dirty
    # capture refuses, and there is no separate quality input
    # to substitute a clean one.
    dirty = _witness_session()
    dirty["journal"]["counters"]["invalid_records"] = "1"
    with pytest.raises(ValueError, match="invalid wire records"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)
    dirty = _witness_session()
    dirty["journal"]["counters"]["ring_drops"] = "1"
    with pytest.raises(ValueError, match="counters disagree"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)
    dirty = _witness_session()
    dirty["journal"]["counters"]["matched_results"] = "3"
    with pytest.raises(ValueError, match="counters disagree"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)
    dirty = _witness_session()
    dirty["quality"]["detail"]["loss_count"] = "1"
    with pytest.raises(ValueError, match="detail loss present"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)


def test_witness_rejects_unreadable_counters():
    check = _witness()
    worker = _witness_worker_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # A counter the witness needs measured but the session
    # left unreadable refuses: unknown is not zero.
    dirty = _witness_session()
    dirty["journal"]["counters"]["exits"] = None
    dirty["journal"]["counter_reasons"]["exits"] = "read_failed"
    with pytest.raises(ValueError, match="counters unreadable"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)


def test_witness_rejects_claimed_unknowns():
    check = _witness()
    worker = _witness_worker_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # Unknown is not zero: a terminal-loss claim the producer
    # cannot supply never verifies, even a zero one. The same
    # holds for quiescence, missed callbacks, and closure.
    dirty = _witness_session()
    dirty["quality"]["terminal"]["loss_count"] = "0"
    with pytest.raises(ValueError, match="terminal loss claimed"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)
    dirty = _witness_session()
    dirty["stop"]["quiescence_observed"] = True
    with pytest.raises(ValueError, match="quiescence claimed"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)
    dirty = _witness_session()
    dirty["journal"]["counters"]["missed_callbacks"] = "0"
    dirty["journal"]["counter_reasons"]["missed_callbacks"] = None
    with pytest.raises(ValueError, match="missed callbacks claimed"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)
    dirty = _witness_session()
    dirty["journal"]["closure"] = "proved"
    dirty["journal"]["closure_evidence"] = "authored-text"
    with pytest.raises(ValueError, match="closure claimed"):
        check(worker, _witness_session_bytes(dirty), events,
              ledger, tracer)


def test_witness_rejects_ledger_from_another_window():
    check = _witness()
    # The foreign ledger carries its own epoch with matching
    # values; the epoch still refuses against this worker.
    worker = _witness_worker_bytes(window="1")
    session = _witness_session_bytes(window="1")
    events = _witness_events_bytes(window="1")
    with pytest.raises(ValueError, match="another window"):
        check(worker, session, events,
              _witness_ledger_text(window="2"),
              _witness_tracer_bytes())


def test_witness_rejects_malformed_worker_receipt():
    check = _witness()
    session = _witness_session_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    good = json.loads(_witness_worker_bytes().decode("utf-8"))
    bads = [b"not json", b"[]", b"{}"]
    for key in ("epoch", "pages", "rows", "cleanup",
                "retained_seconds", "status",
                "start_ns", "end_ns"):
        dropped = dict(good)
        del dropped[key]
        bads.append(json.dumps(dropped,
                               sort_keys=True).encode("utf-8"))
    extra = dict(good)
    extra["window"] = "1"
    bads.append(json.dumps(extra, sort_keys=True).encode("utf-8"))
    for bad_epoch in ("", "0", "00", "01",
                      "18446744073709551616", "epoch-1", 1):
        mutated = dict(good)
        mutated["epoch"] = bad_epoch
        bads.append(json.dumps(mutated,
                               sort_keys=True).encode("utf-8"))
    for bad_pages in ("0", "257", "04", 4, 4.0, None):
        mutated = dict(good)
        mutated["pages"] = bad_pages
        bads.append(json.dumps(mutated,
                               sort_keys=True).encode("utf-8"))
    for bad_rows in (None, [], [["shared", "4"]],
                     [["shared", "4", 0]],
                     [["shared", "4", 0],
                      ["private", "4", 1]],
                     [["private", "4", 0],
                      ["shared", "4", 0]]):
        mutated = dict(good)
        mutated["rows"] = bad_rows
        bads.append(json.dumps(mutated,
                               sort_keys=True).encode("utf-8"))
    for bad_retained in ("4", "-1", "01", 1, None):
        mutated = dict(good)
        mutated["retained_seconds"] = bad_retained
        bads.append(json.dumps(mutated,
                               sort_keys=True).encode("utf-8"))
    for bad_ns in ("x", "01", "18446744073709551616",
                   1000, None):
        for key in ("start_ns", "end_ns"):
            mutated = dict(good)
            mutated[key] = bad_ns
            bads.append(json.dumps(mutated,
                                   sort_keys=True).encode("utf-8"))
    swapped = dict(good)
    swapped["start_ns"], swapped["end_ns"] = "2000", "1000"
    bads.append(json.dumps(swapped,
                           sort_keys=True).encode("utf-8"))
    for bad in bads:
        with pytest.raises(ValueError,
                            match="worker receipt malformed"):
            check(bad, session, events, ledger, tracer)


def test_witness_rejects_worker_run_not_passed():
    check = _witness()
    session = _witness_session_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # A well-formed receipt for a failed run never verifies:
    # the witness joins a successful drive only.
    failed = _witness_worker_bytes(status="FAIL")
    with pytest.raises(ValueError, match="did not pass"):
        check(failed, session, events, ledger, tracer)
    quarantined = _witness_worker_bytes(
        cleanup="quarantined_reboot_required")
    with pytest.raises(ValueError, match="did not pass"):
        check(quarantined, session, events, ledger, tracer)


def test_witness_rejects_malformed_session():
    check = _witness()
    worker = _witness_worker_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    good = _witness_session()
    bads = [b"not json", b"[]", b"{}"]
    for key in ("schema_version", "session_id", "capture",
                "journal", "stop", "quality"):
        dropped = dict(good)
        del dropped[key]
        bads.append(json.dumps(dropped,
                               sort_keys=True).encode("utf-8"))
    for doc in ({"schema_version": "0.1.5"},
                {"session_id": ""}, {"session_id": 7}):
        mutated = json.loads(json.dumps(good))
        mutated.update(doc)
        bads.append(json.dumps(mutated,
                               sort_keys=True).encode("utf-8"))
    broken = json.loads(json.dumps(good))
    broken["capture"]["window"]["start_ns"] = "2500"
    broken["capture"]["window"]["end_ns"] = "500"
    bads.append(json.dumps(broken, sort_keys=True).encode("utf-8"))
    for bad_ns in ("x", "01", "-1",
                   "18446744073709551616", 500, None):
        broken = json.loads(json.dumps(good))
        broken["capture"]["window"]["start_ns"] = bad_ns
        bads.append(json.dumps(broken,
                               sort_keys=True).encode("utf-8"))
    for bad_epoch in ("0", "01", 1, None):
        broken = json.loads(json.dumps(good))
        broken["journal"]["epoch"] = bad_epoch
        bads.append(json.dumps(broken,
                               sort_keys=True).encode("utf-8"))
    # A known admission timestamp carries a null reason and
    # conversely: a violated pairing is malformed.
    broken = json.loads(json.dumps(good))
    broken["journal"]["admission_start_reason"] = "not_opened"
    bads.append(json.dumps(broken, sort_keys=True).encode("utf-8"))
    # A measured counter carries a null reason and conversely.
    broken = json.loads(json.dumps(good))
    broken["journal"]["counter_reasons"]["exits"] = "read_failed"
    bads.append(json.dumps(broken, sort_keys=True).encode("utf-8"))
    broken = json.loads(json.dumps(good))
    broken["journal"]["counters"]["exits"] = None
    bads.append(json.dumps(broken, sort_keys=True).encode("utf-8"))
    for bad in bads:
        with pytest.raises(ValueError,
                            match="session bytes malformed"):
            check(worker, bad, events, ledger, tracer)


def test_witness_rejects_unfinalized_or_unknown_capture():
    check = _witness()
    worker = _witness_worker_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # A prefix cut is not a terminal observation: the witness
    # joins a finalized capture only.
    open_capture = _witness_session()
    open_capture["capture"]["finalized"] = False
    with pytest.raises(ValueError, match="not finalized"):
        check(worker, _witness_session_bytes(open_capture),
              events, ledger, tracer)
    # Unknown entry admission cannot witness matched results.
    unknown = _witness_session()
    unknown["journal"]["admission_start_ns"] = None
    unknown["journal"]["admission_start_reason"] = \
        "readiness_unproved"
    with pytest.raises(ValueError, match="admission window unknown"):
        check(worker, _witness_session_bytes(unknown),
              events, ledger, tracer)
    # The session window ends at observation end: a stitched
    # session with a foreign window refuses.
    stitched = _witness_session()
    stitched["journal"]["observation_end_ns"] = "2600"
    with pytest.raises(ValueError, match="window inconsistent"):
        check(worker, _witness_session_bytes(stitched),
              events, ledger, tracer)


def _witness_events_mutated(mutate):
    first = _witness_event("0", "decrypt", "shared", 4, 0, "1",
                           "1200", "1100", "1", "journal-witness")
    second = _witness_event("1", "encrypt", "private", 4, 0, "2",
                            "1800", "1700", "1", "journal-witness")
    mutate(first, second)
    return _witness_events_bytes_from([first, second])


def test_witness_rejects_malformed_events():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    bads = [b"not json\n",
            b'{"schema_version": "0.2.0"}\n',
            b"\n",
            _witness_events_bytes().replace(b'"seq": "1"',
                                            b'"seq": "2"'),
            _witness_events_mutated(
                lambda first, second: second.update(seq="0")),
            _witness_events_mutated(
                lambda first, second: first["data"].update(
                    operation_token="0")),
            _witness_events_mutated(
                lambda first, second: second["data"].update(
                    operation_token="1")),
            _witness_events_mutated(
                lambda first, second: first["data"].update(
                    entry_ns="1300")),
            _witness_events_mutated(
                lambda first, second: first["data"].update(
                    requested_pages="5")),
            _witness_events_mutated(
                lambda first, second: first["data"].update(
                    requested_bytes="8192")),
            _witness_events_mutated(
                lambda first, second: first["data"].update(
                    requested_state="private")),
            _witness_events_mutated(
                lambda first, second: first["source"].update(
                    measurement="derived")),
            _witness_events_mutated(
                lambda first, second: first["data"].update(
                    membership="unmatched_exit",
                    operation_token=None, entry_ns=None)),
            _witness_events_mutated(
                lambda first, second: first["data"]["caller"]
                .update(status="ambiguous")),
            ]
    for bad in bads:
        with pytest.raises(ValueError,
                            match="events bytes malformed"):
            check(worker, session, bad, ledger, tracer)


def test_witness_rejects_events_from_another_session():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # An event naming a foreign session is stitched evidence,
    # even when every other field matches.
    foreign = _witness_events_mutated(
        lambda first, second: second.update(
            session_id="journal-other"))
    with pytest.raises(ValueError, match="another session"):
        check(worker, session, foreign, ledger, tracer)


def test_witness_rejects_event_outside_capture_window():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # Outside the session window: the event cannot belong to
    # this capture, so the checker refuses before testing
    # worker-interval containment.
    outside = _witness_events_mutated(
        lambda first, second: first.update(ts_ns="2600"))
    with pytest.raises(ValueError,
                        match="outside capture window"):
        check(worker, session, outside, ledger, tracer)


def test_witness_rejects_event_entry_outside_admission():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    # A matched entry outside the half-open admission window
    # never verifies, even when the exit falls inside it.
    early = _witness_events_mutated(
        lambda first, second: first["data"].update(
            entry_ns="100"))
    with pytest.raises(ValueError,
                        match="entry outside admission"):
        check(worker, session, early, ledger, tracer)


def test_witness_rejects_malformed_tracer():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    good = json.loads(_witness_tracer_bytes().decode("utf-8"))
    bads = [b"not json", b"[]", b"{}"]
    for key in ("start_ns", "end_ns", "output"):
        dropped = dict(good)
        del dropped[key]
        bads.append(json.dumps(dropped,
                               sort_keys=True).encode("utf-8"))
    extra = dict(good)
    extra["counts"] = {"shared_entry": 1}
    bads.append(json.dumps(extra, sort_keys=True).encode("utf-8"))
    for bad_ns in ("x", "01", "18446744073709551616",
                   500, None):
        for key in ("start_ns", "end_ns"):
            mutated = dict(good)
            mutated[key] = bad_ns
            bads.append(json.dumps(mutated,
                                   sort_keys=True).encode("utf-8"))
    swapped = dict(good)
    swapped["start_ns"], swapped["end_ns"] = "2500", "500"
    bads.append(json.dumps(swapped,
                           sort_keys=True).encode("utf-8"))
    bads.append(json.dumps({"start_ns": "500", "end_ns": "2500",
                            "output": ["not", "text"]},
                           sort_keys=True).encode("utf-8"))
    for bad in bads:
        with pytest.raises(ValueError,
                            match="tracer document malformed"):
            check(worker, session, events, ledger, bad)


def test_witness_rejects_counter_not_one():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    base = {"shared_entry": 1, "private_entry": 1,
            "shared_exit": 1, "private_exit": 1}
    wrong = dict(base)
    wrong["shared_entry"] = 2
    with pytest.raises(ValueError, match="tracer counters"):
        check(worker, session, events, ledger,
              _witness_tracer_bytes(
                  output=_witness_tracer_output(wrong)))
    missing = dict(base)
    del missing["private_exit"]
    with pytest.raises(ValueError, match="tracer counters"):
        check(worker, session, events, ledger,
              _witness_tracer_bytes(
                  output=_witness_tracer_output(missing)))
    foreign = dict(base)
    foreign["shared_probe"] = 1
    with pytest.raises(ValueError, match="tracer counters"):
        check(worker, session, events, ledger,
              _witness_tracer_bytes(
                  output=_witness_tracer_output(foreign)))


def test_witness_rejects_malformed_artifacts():
    check = _witness()
    worker = _witness_worker_bytes()
    session = _witness_session_bytes()
    events = _witness_events_bytes()
    ledger = _witness_ledger_text()
    tracer = _witness_tracer_bytes()
    with pytest.raises(ValueError, match="worker receipt"):
        check(["not", "bytes"], session, events, ledger, tracer)
    with pytest.raises(ValueError, match="session bytes"):
        check(worker, ["not", "bytes"], events, ledger, tracer)
    with pytest.raises(ValueError, match="events bytes"):
        check(worker, session, ["not", "bytes"], ledger, tracer)
    with pytest.raises(ValueError, match="ledger text malformed"):
        check(worker, session, events, ["not", "text"], tracer)
    with pytest.raises(ValueError, match="tracer document"):
        check(worker, session, events, ledger, ["not", "bytes"])


def _tracer_stable():
    from owned_region import verify_tracer_stable  # noqa: E402

    return verify_tracer_stable


def test_tracer_stable_accepts_unchanged_bytes(tmp_path):
    verify = _tracer_stable()
    tracer = tmp_path / "bpftrace"
    tracer.write_bytes(b"tracer-bytes")
    from owned_region import digest  # noqa: E402

    assert verify(str(tracer), digest(tracer)) == digest(tracer)


def test_tracer_stable_rejects_changed_bytes(tmp_path):
    verify = _tracer_stable()
    tracer = tmp_path / "bpftrace"
    tracer.write_bytes(b"tracer-bytes")
    from owned_region import digest  # noqa: E402

    before = digest(tracer)
    tracer.write_bytes(b"tracer-bytes-changed")
    with pytest.raises(ValueError, match="tracer bytes changed"):
        verify(str(tracer), before)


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
    assert "needs candidate inputs" in proc.stdout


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
    assert "outside bounds" in proc.stdout


def _cell_receipt(line):
    """Parse one anchored receipt line into (label, cell, status).

    FULLMATCHES the exact receipt shape the wrappers
    emit (`test_real_guest.py`: `"%s: cell %s: ABSENT:
    ..." % (LABEL, cell)`, read as the oracle —
    never guessed) anchored at line start. Anything
    unshaped returns None (never a triple): a `cell
    <name>` field ANYWHERE later in the line — a PASS
    line that merely mentions one — parses nothing,
    and only an exact status-token parse judges the
    receipt (`PRESENT: ABSENT contradicts this
    verdict` carries status PRESENT).
    """
    match = re.fullmatch(r"([^:]+): cell ([^:]+): ([^:]+): (.*)",
                         line)
    if not match:
        return None
    label, cell, status, _ = match.groups()
    return (label, cell, status)


def _cell_receipt_label(line):
    """Parse the wrapper LABEL from one receipt line.

    The anchored parse above: unshaped lines label ""
    (never a real wrapper). Only an exact label
    parse selects the receipt — another wrapper's
    line never satisfies this wrapper's scan.
    """
    parsed = _cell_receipt(line)
    return parsed[0] if parsed is not None else ""


def _cell_receipt_status(line):
    """Parse the STATUS token from one receipt line.

    The anchored parse above: unshaped lines return
    "" (never ABSENT). Only an exact status-token
    parse judges the receipt.
    """
    parsed = _cell_receipt(line)
    return parsed[2] if parsed is not None else ""


def _cell_receipt_name(line):
    """Parse the CELL name from one receipt line.

    The anchored parse above: unshaped lines name ""
    (never a real cell). Only an exact cell-name
    parse selects the receipt.
    """
    parsed = _cell_receipt(line)
    return parsed[1] if parsed is not None else ""


def test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch):
    admission, native, observed = _docs()
    admission["product_sha256"] = "cd" * 32
    with pytest.raises(ValueError, match="identity mismatch"):
        validate(admission, native, observed)
    _binary()
    manifest = _manifest(tmp_path, "guest-manifest.json")
    proc = _run_wrapper(monkeypatch, "test_real_guest.py",
                        "MEMVEIL_CONFIDENTIAL_REAL",
                        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest)
    assert proc.returncode == 0, proc.stdout[-500:]
    # Exact-label, exact-cell match: the
    # `confidential-real` wrapper's own `enabled-snp`
    # receipt must exist (a PASS line or another
    # wrapper's line that merely mentions the cell
    # selects nothing) and its own status must be
    # exactly ABSENT.
    matches = [line for line in proc.stdout.splitlines()
               if _cell_receipt_label(line) == "confidential-real"
               and _cell_receipt_name(line) == "enabled-snp"]
    assert matches, \
        "real-guest wrapper emitted no enabled-snp receipt to scan"
    for line in matches:
        # Fixed status-rejection reason (not the bare
        # receipt line): the PRESENT-rejection legs
        # below match on this reason, so a
        # wrong-reason failure — e.g. the parser
        # hiding PRESENT and tripping the
        # no-receipt assert above — cannot pass
        # them.
        status = _cell_receipt_status(line)
        assert status == "ABSENT", \
            "enabled-snp receipt status is not ABSENT: %s" % line


def test_selftest_false_enabled_mode_requires_receipt(
        tmp_path, monkeypatch):
    """The output scan is existential: a missing receipt fails.

    When the wrapper reply carries no `enabled-snp`
    line at all, the false-enabled-mode self-test must
    FAIL (a scan that passes over zero matching lines
    checks nothing). The real-wrapper leg above proves
    the ABSENT receipt passes.
    """
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    reply = CompletedProcess([], 0, "confidential-real: PASS\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    with pytest.raises(AssertionError, match="no enabled-snp receipt"):
        test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)


def test_selftest_false_enabled_mode_rejects_present_claim(
        tmp_path, monkeypatch):
    """A non-ABSENT enabled-snp receipt fails the self-test.

    An `enabled-snp` line WITHOUT the ABSENT marker (a
    forged or confused present-claim) fails — only the
    ABSENT receipt the real wrapper emits passes.
    """
    from subprocess import CompletedProcess

    module = sys.modules[__name__]
    reply = CompletedProcess(
        [], 0,
        "confidential-real: cell enabled-snp: PRESENT: forged evidence\n"
        "confidential-real: PASS\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    with pytest.raises(AssertionError, match="status is not ABSENT"):
        test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)


def test_selftest_false_enabled_mode_rejects_hidden_present(
        tmp_path, monkeypatch):
    """A PRESENT-hiding parser regression fails the self-test.

    If `_cell_receipt` ever discards PRESENT receipts,
    the PRESENT-claim leg above must FAIL (its
    `match=` pins the status-rejection reason, so the
    no-receipt error the hidden PRESENT trips cannot
    satisfy it) — an unqualified `pytest.raises` would
    wrongly pass. The expected failure is pytest's own
    pattern-mismatch error naming the pinned reason.
    """
    module = sys.modules[__name__]
    real_parse = module._cell_receipt

    def discard_present(line):
        parsed = real_parse(line)
        return None \
            if parsed is not None and parsed[2] == "PRESENT" \
            else parsed

    monkeypatch.setattr(module, "_cell_receipt", discard_present)
    with pytest.raises(AssertionError, match="status is not ABSENT"):
        test_selftest_false_enabled_mode_rejects_present_claim(
            tmp_path, monkeypatch)


def test_selftest_false_enabled_mode_rejects_contradictory_receipt(
        tmp_path, monkeypatch):
    """A PRESENT status smuggling ABSENT in its text still fails.

    The status token parses EXACTLY: `PRESENT: ABSENT
    contradicts this verdict` carries the ABSENT marker
    as a substring but its status is PRESENT, so the
    self-test fails. An exact `ABSENT` status passes
    (the parser pins the real wrapper's receipt shape).
    """
    from subprocess import CompletedProcess

    assert _cell_receipt_status(
        "confidential-real: cell enabled-snp: ABSENT: no admitted "
        "confidential target provided; unattempted") == "ABSENT"
    assert _cell_receipt_status(
        "confidential-real: cell enabled-snp: PRESENT: ABSENT "
        "contradicts this verdict") == "PRESENT"
    assert _cell_receipt_status("enabled-snp without fields") == ""
    module = sys.modules[__name__]
    reply = CompletedProcess(
        [], 0,
        "confidential-real: cell enabled-snp: PRESENT: ABSENT "
        "contradicts this verdict\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    with pytest.raises(AssertionError, match="status is not ABSENT"):
        test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)
    reply = CompletedProcess(
        [], 0,
        "confidential-real: cell enabled-snp: ABSENT: no admitted "
        "confidential target provided; unattempted\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)


def test_selftest_false_enabled_mode_rejects_cross_cell_mention(
        tmp_path, monkeypatch):
    """Another cell's receipt cannot satisfy the enabled-snp scan.

    The cell name parses EXACTLY: `cell irrelevant:
    ABSENT: mentions enabled-snp` names the `irrelevant`
    cell, so the `enabled-snp` scan selects nothing and
    fails on the missing receipt — the mention in the
    explanation text does not count. An exact-cell
    `ABSENT` passes (the parser pins the real wrapper's
    receipt shape); unshaped lines name no cell.
    """
    from subprocess import CompletedProcess

    assert _cell_receipt_name(
        "confidential-real: cell enabled-snp: ABSENT: no admitted "
        "confidential target provided; unattempted") == "enabled-snp"
    assert _cell_receipt_name(
        "confidential-real: cell irrelevant: ABSENT: mentions "
        "enabled-snp") == "irrelevant"
    assert _cell_receipt_name("enabled-snp without fields") == ""
    assert _cell_receipt_name(
        "confidential-real: PASS: mentions enabled-snp") == ""
    module = sys.modules[__name__]
    reply = CompletedProcess(
        [], 0,
        "confidential-real: cell irrelevant: ABSENT: mentions "
        "enabled-snp\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    with pytest.raises(AssertionError, match="no enabled-snp receipt"):
        test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)
    reply = CompletedProcess(
        [], 0,
        "confidential-real: cell irrelevant: ABSENT: mentions "
        "enabled-snp\n"
        "confidential-real: cell enabled-snp: ABSENT: no admitted "
        "confidential target provided; unattempted\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)


def test_selftest_false_enabled_mode_rejects_misleading_pass_line(
        tmp_path, monkeypatch):
    """A PASS line smuggling a cell field satisfies nothing.

    The receipt parse anchors at line start: the
    reported `confidential-real: PASS: cell
    enabled-snp: ABSENT: ...` line parses NO label,
    cell, or status (a `cell <name>` field anywhere
    past the label position selects nothing), so the
    self-test fails on the missing receipt. A
    same-cell line from ANOTHER wrapper's label
    selects nothing either; the exact
    `confidential-real` receipt still parses (label,
    cell, status) and passes.
    """
    from subprocess import CompletedProcess

    misleading = ("confidential-real: PASS: cell enabled-snp: "
                  "ABSENT: misleading prose")
    assert _cell_receipt(misleading) is None
    assert _cell_receipt_label(misleading) == ""
    assert _cell_receipt_name(misleading) == ""
    assert _cell_receipt_status(misleading) == ""
    foreign = ("confidential-ranges: cell enabled-snp: ABSENT: "
               "no admitted confidential target provided; "
               "unattempted")
    assert _cell_receipt(foreign) == ("confidential-ranges",
                                      "enabled-snp", "ABSENT")
    exact = ("confidential-real: cell enabled-snp: ABSENT: "
             "no admitted confidential target provided; "
             "unattempted")
    assert _cell_receipt(exact) == ("confidential-real",
                                    "enabled-snp", "ABSENT")
    module = sys.modules[__name__]
    reply = CompletedProcess([], 0, misleading + "\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    with pytest.raises(AssertionError, match="no enabled-snp receipt"):
        test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)
    reply = CompletedProcess([], 0, foreign + "\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    with pytest.raises(AssertionError, match="no enabled-snp receipt"):
        test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)
    reply = CompletedProcess(
        [], 0, misleading + "\n" + exact + "\n", "")
    monkeypatch.setattr(module, "_run_wrapper",
                        lambda *args: reply)
    test_selftest_false_enabled_mode_rejected(tmp_path, monkeypatch)


def test_selftest_real_guest_retained_restored_cells_absent(
        tmp_path, monkeypatch):
    """The real-guest shared-slice cells print ABSENT receipts.

    `owned-retained` and `owned-restored` sit in the
    real-guest known set (shared ordinary-slice cases),
    so the wrapper's output must evidence them — with
    explicit ABSENT receipts matching the ranges
    wrapper's treatment of the same two cases
    (unattempted-with-reason, never attempted). Each
    receipt parses with the exact cell+status
    discipline: the `confidential-real` label, the
    exact cell name, and exactly ABSENT.
    """
    _binary()
    manifest = _manifest(tmp_path, "guest-manifest.json")
    proc = _run_wrapper(monkeypatch, "test_real_guest.py",
                        "MEMVEIL_CONFIDENTIAL_REAL",
                        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest)
    assert proc.returncode == 0, proc.stdout[-500:]
    for cell in ("owned-retained", "owned-restored"):
        matches = [line for line in proc.stdout.splitlines()
                   if _cell_receipt_label(line) == "confidential-real"
                   and _cell_receipt_name(line) == cell]
        assert matches, \
            "real-guest wrapper emitted no %s receipt to scan" % cell
        for line in matches:
            status = _cell_receipt_status(line)
            assert status == "ABSENT", \
                "%s receipt status is not ABSENT: %s" % (cell, line)


def _load_wrapper_module(wrapper, label):
    """Import one wrapper script as a module (read-only)."""
    name = "coverage_%s" % label.replace("-", "_")
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(CONFIDENTIAL, wrapper))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_wrapper_output_covers_every_known_case(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    """Every known case is evidenced in the wrapper's output.

    Coverage meta-leg (pins the silent-case hole
    closed): the wrapper's own case-to-evidence mapping
    must name EXACTLY its known set (no unmapped case,
    no stale entry), and a positive run's output must
    carry every mapped leg PASS line and every mapped
    cell ABSENT receipt (exact label+cell+status
    parse). A required case with no leg and no receipt
    can never pass silently again.
    """
    _binary()
    module = _load_wrapper_module(wrapper, label)
    assert set(module.CASE_COVERAGE) == set(module.KNOWN_CASES), \
        "coverage mapping drifts from the known case set"
    manifest = _manifest(tmp_path, frozen)
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 0, proc.stdout[-800:]
    lines = proc.stdout.splitlines()
    for case in sorted(module.CASE_COVERAGE):
        kind, want = module.CASE_COVERAGE[case]
        if kind == "leg":
            assert want in lines, \
                "no output line evidences known case %s" % case
        else:
            matches = [line for line in lines
                       if _cell_receipt_label(line) == module.LABEL
                       and _cell_receipt_name(line) == want]
            assert matches, \
                "no receipt evidences known case %s" % case
            for line in matches:
                assert _cell_receipt_status(line) == "ABSENT", \
                    "%s receipt status is not ABSENT: %s" % (case, line)


def test_selftest_failed_cleanup_rejected():
    admission, native, observed = _docs()
    native["cases"][1]["cleanup"] = "quarantined_reboot_required"
    with pytest.raises(ValueError, match="sequence/cleanup mismatch"):
        validate(admission, native, observed)
    admission, native, observed = _docs()
    native["cases"][0]["cleanup"] = "unproved_reboot_required"
    with pytest.raises(ValueError, match="sequence/cleanup mismatch"):
        validate(admission, native, observed)


def test_selftest_oracle_ledger_substitution_rejected():
    counts_text = ('{"type": "attached_probes", "data": {"probes": 4}}\n'
                   '{"type": "map", "data": {"@shared_entry": 1, '
                   '"@private_entry": 1, "@shared_exit": 1, '
                   '"@private_exit": 1}}\n')
    with pytest.raises(ValueError, match="metadata"):
        parse_ledger(counts_text, 1, 4)
    with pytest.raises(ValueError, match="Expecting value"):
        parse_counts(_ledger(1, 4))


def test_selftest_valid_inputs_accepted(tmp_path, monkeypatch):
    admission, native, observed = _docs()
    validate(admission, native, observed)
    _binary()
    for wrapper, arming, var, frozen, label in WRAPPER_CASES:
        manifest = _manifest(tmp_path, frozen)
        proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
        assert proc.returncode == 0, proc.stdout[-800:]
        assert "%s: PASS" % label in proc.stdout


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
@pytest.mark.parametrize("evil", ("/tmp/f1/evil", "../evil-profile",
                                  "..\\evil-profile", "doubledot..inside",
                                  "/abs"))
def test_selftest_profile_id_escapes_refused(tmp_path, monkeypatch,
                                             wrapper, arming, var,
                                             frozen, label, evil):
    _binary()
    manifest = _manifest(
        tmp_path, frozen, lambda doc: doc.update(profile_id=evil))
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL %s" % label in proc.stdout
    assert "escapes the packaged profile dir" in proc.stdout


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_profile_id_mismatch_refused(monkeypatch, wrapper,
                                              arming, var, frozen,
                                              label):
    name = "mismatch_%s" % label.replace("-", "_")
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(CONFIDENTIAL, wrapper))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # Single-read seam: the profile parse consumes the
    # shared bytes helper, while the frozen read keeps the
    # shared evidence reader.
    monkeypatch.setattr(
        module, "parse_json_bytes",
        lambda data: {"profile_id": "another-profile-id"})
    with pytest.raises(ValueError, match="does not match"):
        module.bind_profile_and_cases(
            {"profile_id": "linux-7.0.14-x86-journal-provisional"},
            _binary(), None)


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_alternate_profile_id_pinned(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # The ordinary slice exercises THE packaged provisional
    # profile: an alternate id whose file validates (staged
    # bundle copy, the review-alternate repro shape) still
    # refuses at the packaged-candidate pin — the admission
    # legs probe the binary default, not the manifest file.
    # Synthetic mode (no candidate closure): the pin is
    # independent of closure binding.
    binary = _binary()
    profile_id = _profile_id_for(frozen)
    root = _stage_bundle(tmp_path, binary, profile_id,
                         name="bundle-pin-%s" % label)
    staged = json.loads((root / "profiles" / "journal-candidates"
                         / (profile_id + ".json")).read_text(
                             encoding="utf-8"))
    staged["profile_id"] = "review-alternate"
    (root / "profiles" / "journal-candidates"
     / "review-alternate.json").write_text(
         json.dumps(staged, sort_keys=True) + "\n", encoding="utf-8")
    manifest = _manifest(
        tmp_path, frozen, lambda doc: doc.update(
            profile_id="review-alternate"))
    monkeypatch.setenv("MEMVEIL_BIN",
                       str(root / "bin" / "memveil"))
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "ordinary-slice pin" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_out_of_tree_binary_matches(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # Shape test (no new live legs): with MEMVEIL_BIN
    # pointing at a byte-identical binary copy outside
    # the checkout (no bundle beside it), the wrapper
    # still passes — the admission legs probe the
    # RESOLVED packaged profiles dir explicitly, so
    # discovery can no longer follow the binary
    # location onto the discovery branch.
    binary = _binary()
    copied = tmp_path / ("memveil-copy-%s" % label)
    shutil.copy(binary, copied)
    os.chmod(copied, 0o755)
    monkeypatch.setenv("MEMVEIL_BIN", str(copied))
    manifest = _manifest(tmp_path, frozen)
    proc = _run_wrapper(monkeypatch, wrapper, arming, var, manifest)
    assert proc.returncode == 0, proc.stdout[-800:]
    assert "%s: PASS" % label in proc.stdout


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
@pytest.mark.parametrize(
    "candidate_bytes",
    (b"[]",
     b'{"source": []}',
     json.dumps({"source": {"commit": "0" * 40}}).encode(
         "utf-8")))
def test_selftest_malformed_candidate_refused_cleanly(
        tmp_path, monkeypatch, wrapper, arming, var, frozen, label,
        candidate_bytes):
    # Single-parse validation: malformed bytes refuse at the
    # candidate loader (which parses the wrapper's bound
    # bytes), loudly and without a traceback.
    _binary()
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-%s.json" % label)
    proc = _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                       var, manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL %s" % label in proc.stdout
    assert "candidate loader" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_loader_valid_wrong_source_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # Loader-valid bytes for a DIFFERENT source commit refuse
    # at the wrapper's own source binding: the loader's
    # returned document still feeds every binding check.
    files = {
        "bin/memveil": "cd" * 32,
        "profiles/journal-candidates/decoy.json": "ab" * 32,
        "bpf/conversion_journal.bpf.o": "ab" * 32,
        "bpf/swiotlb_attempt.bpf.o": "ab" * 32,
        "bpf/swiotlb_lifecycle.bpf.o": "ab" * 32,
        "bpf/swiotlb_copy.bpf.o": "ab" * 32,
        "lib/memveil/libmemveil.so": "ab" * 32,
    }
    candidate_bytes = _loader_candidate_bytes("2" * 40, files)
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-wrong-source-%s.json" % label)
    candidate_load_manifest(candidate)
    proc = _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                       var, manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-500:]
    assert "FAIL %s" % label in proc.stdout
    assert "does not bind candidate source" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_loader_rejected_candidate_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # An incomplete candidate (source + files only: no schema,
    # source inventory, or artifact set) passes the wrapper's
    # own sha/source/binary checks, but the existing loader
    # rejects it — and so must the wrapper. (The
    # loader-accepted positive control is the unmutated bundle
    # copy below, which binds `candidate-bound` and PASSes.)
    binary = _binary()
    with open(binary, "rb") as stream:
        binary_digest = hashlib.sha256(stream.read()).hexdigest()
    candidate_bytes = candidate_canonical(
        {"source": {"commit": "1" * 40},
         "files": {"bin/memveil": binary_digest}})
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-incomplete-%s.json" % label)
    with pytest.raises(ValueError, match="invalid fields"):
        candidate_load_manifest(candidate)
    proc = _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                       var, manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "candidate loader" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize("environment", (
    {"mode": "sev_snp", "detection": "kernel_reported",
     "attestation": "external_verified"},
    {"mode": "sev-snp", "detection": "verified",
     "attestation": "attested"},
))
def test_selftest_tampered_enabled_candidate_refused(
        tmp_path, monkeypatch, environment):
    _binary()
    # The enabled-mode check itself still refuses
    # verified/attested claims (direct unit leg). The sealed
    # loader shape admits no environment section, so
    # wrapper-level tampered bytes now refuse at the
    # candidate loader first (proven below).
    name = "tampered_enabled_real_guest"
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(CONFIDENTIAL, "test_real_guest.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    with pytest.raises(ValueError, match="SNP enabled-mode"):
        module.refuse_candidate_enabled_mode_claim(
            {"source": {"commit": "1" * 40},
             "environment": environment})
    module.refuse_candidate_enabled_mode_claim(
        {"source": {"commit": "1" * 40}})
    module.refuse_candidate_enabled_mode_claim(
        {"source": {"commit": "1" * 40},
         "environment": {"mode": "unknown",
                         "detection": "unverified",
                         "attestation": "not_performed"}})
    candidate_bytes = json.dumps(
        {"source": {"commit": "1" * 40},
         "environment": environment}, sort_keys=True).encode("utf-8")
    manifest, candidate, _ = _signed_manifest(
        tmp_path, "guest-manifest.json", candidate_bytes,
        "candidate-tampered.json")
    with pytest.raises(ValueError, match="not canonical"):
        candidate_load_manifest(candidate)
    proc = _run_wrapper_with_candidate(
        monkeypatch, "test_real_guest.py",
        "MEMVEIL_CONFIDENTIAL_REAL",
        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL confidential-real" in proc.stdout
    assert "candidate loader" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize("candidate_doc,reason,loader_ok", (
    ({"source": {"commit": "1" * 40}},
     "packaged BPF object is missing", True),
    # The unknown-environment shape still passes the wrapper's
    # own enabled-mode check, but the loader takes only the
    # exact sealed field set: the extra top-level key refuses
    # at the candidate loader before object binding runs.
    ({"source": {"commit": "1" * 40},
      "environment": {"mode": "unknown", "detection": "unverified",
                      "attestation": "not_performed"}},
     "candidate loader", False),
))
def test_selftest_checkout_candidate_bound_refuses_missing_object(
        tmp_path, monkeypatch, candidate_doc, reason, loader_ok):
    # Checkout candidate-bound runs refuse at the object half of
    # the closure even with a fully pinned closure: checkout
    # trees carry no packaged object file, and no mode may skip
    # the object binding. (The candidate-bound positive control
    # is the unmutated bundle copy below.)
    binary = _binary()
    with open(binary, "rb") as stream:
        closure = {"bin/memveil": hashlib.sha256(
            stream.read()).hexdigest()}
    profile_id = _profile_id_for("guest-manifest.json")
    with open(os.path.join(REPO, "profiles", "journal-candidates",
                           profile_id + ".json"), "rb") as stream:
        closure["profiles/journal-candidates/%s.json"
                % profile_id] = hashlib.sha256(stream.read()).hexdigest()
    closure["bpf/conversion_journal.bpf.o"] = "ab" * 32
    closure["bpf/swiotlb_attempt.bpf.o"] = "ab" * 32
    closure["bpf/swiotlb_lifecycle.bpf.o"] = "ab" * 32
    closure["bpf/swiotlb_copy.bpf.o"] = "ab" * 32
    closure["lib/memveil/libmemveil.so"] = "ab" * 32
    if loader_ok:
        candidate_bytes = _loader_candidate_bytes(
            "1" * 40, dict(closure))
    else:
        candidate_bytes = candidate_canonical(
            dict(candidate_doc, files=dict(closure)))
    manifest, candidate, _ = _signed_manifest(
        tmp_path, "guest-manifest.json", candidate_bytes,
        "candidate-clean.json")
    if loader_ok:
        candidate_load_manifest(candidate)
    else:
        with pytest.raises(ValueError, match="invalid fields"):
            candidate_load_manifest(candidate)
    proc = _run_wrapper_with_candidate(
        monkeypatch, "test_real_guest.py",
        "MEMVEIL_CONFIDENTIAL_REAL",
        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL confidential-real" in proc.stdout
    assert reason in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


def test_selftest_tampered_enabled_evidence_hash_refused(
        tmp_path, monkeypatch):
    _binary()
    manifest = _manifest(
        tmp_path, "guest-manifest.json",
        lambda doc: doc.update(
            enabled_snp_evidence_sha256="ef" * 32))
    proc = _run_wrapper(monkeypatch, "test_real_guest.py",
                        "MEMVEIL_CONFIDENTIAL_REAL",
                        "MEMVEIL_CONFIDENTIAL_GUEST_MANIFEST", manifest)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL confidential-real" in proc.stdout
    assert "enabled-snp evidence" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_binary_outside_closure_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # Loader-valid bytes pinning a binary digest that is NOT
    # the lane binary's: the wrapper's own closure check
    # refuses (the loader accepts, so the refusal is the
    # wrapper's binding, never setup drift).
    binary = _binary()
    outside = "cd" * 32
    with open(binary, "rb") as stream:
        lane_digest = hashlib.sha256(stream.read()).hexdigest()
    assert lane_digest != outside, \
        "outside-closure control needs a foreign binary digest"
    files = {
        "bin/memveil": outside,
        "profiles/journal-candidates/decoy.json": "ab" * 32,
        "bpf/conversion_journal.bpf.o": "ab" * 32,
        "bpf/swiotlb_attempt.bpf.o": "ab" * 32,
        "bpf/swiotlb_lifecycle.bpf.o": "ab" * 32,
        "bpf/swiotlb_copy.bpf.o": "ab" * 32,
        "lib/memveil/libmemveil.so": "ab" * 32,
    }
    candidate_bytes = _loader_candidate_bytes("1" * 40, files)
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-outside-%s.json" % label)
    candidate_load_manifest(candidate)
    monkeypatch.setenv("MEMVEIL_BIN", binary)
    proc = _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                       var, manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "outside the candidate closure" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


def _profile_id_for(frozen):
    with open(os.path.join(REPO, "tests", "fixtures", "journal",
                           frozen),
              encoding="utf-8") as stream:
        return json.load(stream)["profile_id"]


_BUNDLE_OBJECT_BYTES = b"synthetic bundle BPF-object fixture bytes"


def _stage_bundle(tmp_path, binary, profile_id, name):
    """Hermetic minimal bundle: copied binary + profile + object.

    The BPF object carries synthetic fixture bytes: these legs
    prove the WRAPPER's bundle-first resolution and closure
    binding, not the object format (packaged bundles are build
    artifacts, not test inputs).
    """
    root = tmp_path / name
    (root / "bin").mkdir(parents=True)
    shutil.copy(binary, root / "bin" / "memveil")
    os.chmod(root / "bin" / "memveil", 0o755)
    profile_dir = root / "profiles" / "journal-candidates"
    profile_dir.mkdir(parents=True)
    shutil.copy(os.path.join(REPO, "profiles", "journal-candidates",
                             profile_id + ".json"),
                profile_dir / (profile_id + ".json"))
    object_dir = root / "bpf"
    object_dir.mkdir(parents=True)
    (object_dir / "conversion_journal.bpf.o").write_bytes(
        _BUNDLE_OBJECT_BYTES)
    return root


def _bundle_case(tmp_path, monkeypatch, wrapper, arming, var,
                 frozen, label, mutate=None, drop=(),
                 remove_object=False, symlink_profile=False,
                 remove_profile=False):
    """Run one wrapper against a staged bundle + bound candidate.

    The candidate closure pins the PRISTINE bytes (checkout
    profile, staged binary, fixture object); `mutate` appends
    bytes to the staged bundle profile, `drop` removes
    closure keys, `remove_object` deletes the staged bundle
    object, `symlink_profile` replaces the staged bundle
    profile with a symlink to the checkout profile bytes, and
    `remove_profile` deletes the staged bundle profile.
    """
    binary = _binary()
    profile_id = _profile_id_for(frozen)
    root = _stage_bundle(tmp_path, binary, profile_id,
                         name="bundle-%s" % label)
    profile_target = (root / "profiles" / "journal-candidates"
                      / (profile_id + ".json"))
    if mutate is not None:
        profile_target.write_bytes(
            profile_target.read_bytes() + mutate)
    if symlink_profile:
        profile_target.unlink()
        profile_target.symlink_to(os.path.join(
            REPO, "profiles", "journal-candidates",
            profile_id + ".json"))
    if remove_profile:
        profile_target.unlink()
    if remove_object:
        (root / "bpf" / "conversion_journal.bpf.o").unlink()
    with open(binary, "rb") as stream:
        binary_digest = hashlib.sha256(stream.read()).hexdigest()
    with open(os.path.join(REPO, "profiles", "journal-candidates",
                           profile_id + ".json"), "rb") as stream:
        profile_digest = hashlib.sha256(stream.read()).hexdigest()
    files = {
        "bin/memveil": binary_digest,
        "profiles/journal-candidates/%s.json"
        % profile_id: profile_digest,
        "bpf/conversion_journal.bpf.o": hashlib.sha256(
            _BUNDLE_OBJECT_BYTES).hexdigest(),
        "bpf/swiotlb_attempt.bpf.o": "ab" * 32,
        "bpf/swiotlb_lifecycle.bpf.o": "ab" * 32,
        "bpf/swiotlb_copy.bpf.o": "ab" * 32,
        "lib/memveil/libmemveil.so": "ab" * 32,
    }
    for key in drop:
        del files[key]
        if key.startswith("profiles/"):
            # A decoy profiles entry keeps the closure
            # loader-shaped (the loader needs SOME profiles
            # member) while the wrapper's binding for the
            # manifest's OWN profile id still refuses.
            files["profiles/journal-candidates/decoy.json"] = \
                "ab" * 32
    candidate_bytes = _loader_candidate_bytes("1" * 40, files)
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-bundle-%s.json" % label)
    if "bpf/conversion_journal.bpf.o" in files:
        # Must bind: the loader accepts, so any refusal is
        # the wrapper's own path, never setup drift.
        candidate_load_manifest(candidate)
    else:
        # The dropped object is loader-unshaped by design:
        # the wrapper must refuse at the loader.
        with pytest.raises(ValueError, match="unverified BPF object"):
            candidate_load_manifest(candidate)
    monkeypatch.setenv("MEMVEIL_BIN",
                       str(root / "bin" / "memveil"))
    return _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                       var, manifest, candidate)


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_mutated_bundle_profile_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # Appended-newline mutation: the bundle bytes no longer
    # match the closure pin, so the wrapper refuses — checkout
    # fallback would have passed, so refusal proves
    # bundle-first resolution.
    proc = _bundle_case(tmp_path, monkeypatch, wrapper, arming,
                        var, frozen, label, mutate=b"\n")
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "differ from the candidate closure" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
@pytest.mark.parametrize("missing,reason", (
    ("profile", "does not bind the packaged profile"),
    # The dropped object is loader-unshaped (the loader
    # demands the exact four-object BPF set), so the wrapper
    # refuses at the candidate loader before its own
    # object-binding path runs.
    ("object", "candidate loader")))
def test_selftest_bundle_missing_closure_entry_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label, missing, reason):
    profile_id = _profile_id_for(frozen)
    if missing == "profile":
        key = "profiles/journal-candidates/%s.json" % profile_id
    else:
        key = "bpf/conversion_journal.bpf.o"
    proc = _bundle_case(tmp_path, monkeypatch, wrapper, arming,
                        var, frozen, label, drop=(key,))
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert reason in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_removed_bundle_object_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    proc = _bundle_case(tmp_path, monkeypatch, wrapper, arming,
                        var, frozen, label, remove_object=True)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "packaged BPF object is missing" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
@pytest.mark.parametrize("remove_object", (False, True))
def test_selftest_symlinked_bundle_profile_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label, remove_object):
    # A bundle profile symlinked at the checkout bytes is an
    # escape, not a checkout run: the wrapper refuses loudly
    # whether or not the bundle object is still present (the
    # removed-object shape is the reported bypass repro).
    proc = _bundle_case(tmp_path, monkeypatch, wrapper, arming,
                        var, frozen, label, symlink_profile=True,
                        remove_object=remove_object)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "escapes its bundle root" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_removed_bundle_profile_refuses_without_fallback(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    # A bundle with its profile deleted falls back to the
    # checkout bytes, but the object half of the closure still
    # binds: the missing checkout object refuses, so deleting
    # bundle files cannot dodge the closure binding either.
    proc = _bundle_case(tmp_path, monkeypatch, wrapper, arming,
                        var, frozen, label, remove_profile=True)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "packaged BPF object is missing" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_swapped_candidate_bytes_refused(
        tmp_path, monkeypatch, capsys, wrapper, arming, var,
        frozen, label):
    # The reported wrapper/loader race: the shared manifest
    # file carries binding-consistent but loader-INVALID
    # bytes at the wrapper's read and is swapped to
    # loader-valid bytes just before the loader opens its
    # path. The loader parses the wrapper's private bound
    # copy, so both the direct binding call and the full
    # wrapper entry point refuse — while the loader-valid
    # bytes bind when they are what the wrapper read
    # (positive control).
    binary = _binary()
    with open(binary, "rb") as stream:
        binary_digest = hashlib.sha256(stream.read()).hexdigest()
    profile_id = _profile_id_for(frozen)
    with open(os.path.join(REPO, "profiles", "journal-candidates",
                           profile_id + ".json"), "rb") as stream:
        profile_digest = hashlib.sha256(stream.read()).hexdigest()
    files = {
        "bin/memveil": binary_digest,
        "profiles/journal-candidates/%s.json"
        % profile_id: profile_digest,
        "bpf/conversion_journal.bpf.o": hashlib.sha256(
            _BUNDLE_OBJECT_BYTES).hexdigest(),
        "bpf/swiotlb_attempt.bpf.o": "ab" * 32,
        "bpf/swiotlb_lifecycle.bpf.o": "ab" * 32,
        "bpf/swiotlb_copy.bpf.o": "ab" * 32,
        "lib/memveil/libmemveil.so": "ab" * 32,
    }
    commit = "1" * 40
    stale = candidate_canonical({"source": {"commit": commit},
                                 "files": files})
    fresh = _loader_candidate_bytes(commit, files)
    stale_path = tmp_path / ("candidate-stale-%s.json" % label)
    stale_path.write_bytes(stale)
    with pytest.raises(ValueError, match="invalid fields"):
        candidate_load_manifest(stale_path)
    fresh_path = tmp_path / ("candidate-fresh-%s.json" % label)
    fresh_path.write_bytes(fresh)
    candidate_load_manifest(fresh_path)
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, stale,
        "candidate-shared-%s.json" % label)
    name = "swapped_%s" % label.replace("-", "_")
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(CONFIDENTIAL, wrapper))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    swapped = {"done": False}

    def interleave(path, *args, **kwargs):
        Path(candidate).write_bytes(fresh)
        swapped["done"] = True
        return candidate_load_manifest(path, *args, **kwargs)

    monkeypatch.setattr(module, "load_manifest", interleave)
    monkeypatch.setenv("MV_CANDIDATE_MANIFEST", candidate)
    stale_doc = {"synthetic": False, "source_commit": commit,
                 "candidate_manifest_sha256": hashlib.sha256(
                     stale).hexdigest()}

    def private_tmps():
        return {entry for entry in os.listdir(
            tempfile.gettempdir())
            if entry.startswith("mv-candidate-")}

    # Direct binding call under the interleaving: refuses,
    # and the private tmp file is removed.
    before = private_tmps()
    with pytest.raises(ValueError, match="candidate loader"):
        module.bind_candidate_or_synthetic(stale_doc, binary)
    assert swapped["done"], "the shared file must have swapped"
    assert Path(candidate).read_bytes() == fresh
    assert private_tmps() == before, \
        "private tmp files must be removed"
    # Full wrapper entry point under the same interleaving:
    # exit 1 naming the loader.
    Path(candidate).write_bytes(stale)
    swapped["done"] = False
    monkeypatch.setenv(arming, "1")
    monkeypatch.setenv(var, manifest)
    monkeypatch.setenv("MEMVEIL_BIN", binary)
    monkeypatch.delenv("MV_BUNDLE_TARBALL", raising=False)
    assert module.main() == 1
    assert swapped["done"], "the shared file must have swapped"
    out = capsys.readouterr().out
    assert "FAIL %s" % label in out
    assert "candidate loader" in out
    # Positive control: the loader-valid bytes bind when they
    # are what the wrapper read.
    Path(candidate).write_bytes(fresh)
    fresh_doc = {"synthetic": False, "source_commit": commit,
                 "candidate_manifest_sha256": hashlib.sha256(
                     fresh).hexdigest()}
    mode, bound = module.bind_candidate_or_synthetic(
        fresh_doc, binary)
    assert mode == "candidate-bound"
    assert bound["bin/memveil"] == binary_digest
    assert private_tmps() == before, \
        "private tmp files must be removed"


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_tampered_profile_between_reads_refused(
        tmp_path, monkeypatch, capsys, wrapper, arming, var,
        frozen, label):
    # The reported profile parse/digest race: the staged
    # bundle profile carries tampered bytes (an added owned
    # label) at the wrapper's single read and is restored
    # to the pristine bytes immediately after. The digest
    # and the parse consume the same read, so both the
    # direct binding call and the full wrapper entry point
    # refuse — while the pristine bytes bind (positive
    # control).
    binary = _binary()
    profile_id = _profile_id_for(frozen)
    root = _stage_bundle(tmp_path, binary, profile_id,
                         name="bundle-interleave-%s" % label)
    staged = str(root / "bin" / "memveil")
    target = (root / "profiles" / "journal-candidates"
              / (profile_id + ".json"))
    original = target.read_bytes()
    doc = json.loads(original)
    doc["caller_labels"]["a-review-marker"] = "owned"
    alternate = json.dumps(doc).encode("utf-8")
    assert alternate != original, \
        "the tampered bytes must differ from the pristine bytes"
    with open(binary, "rb") as stream:
        binary_digest = hashlib.sha256(stream.read()).hexdigest()
    files = {
        "bin/memveil": binary_digest,
        "profiles/journal-candidates/%s.json"
        % profile_id: hashlib.sha256(original).hexdigest(),
        "bpf/conversion_journal.bpf.o": hashlib.sha256(
            _BUNDLE_OBJECT_BYTES).hexdigest(),
        "bpf/swiotlb_attempt.bpf.o": "ab" * 32,
        "bpf/swiotlb_lifecycle.bpf.o": "ab" * 32,
        "bpf/swiotlb_copy.bpf.o": "ab" * 32,
        "lib/memveil/libmemveil.so": "ab" * 32,
    }
    commit = "1" * 40
    candidate_bytes = _loader_candidate_bytes(commit, files)
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-interleave-%s.json" % label)
    candidate_load_manifest(candidate)
    name = "interleave_%s" % label.replace("-", "_")
    spec = importlib.util.spec_from_file_location(
        name, os.path.join(CONFIDENTIAL, wrapper))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    real_read = module._read_profile_bytes
    want = os.path.realpath(target)
    swapped = {"done": False}

    def interleave(path):
        data = real_read(path)
        if os.path.realpath(path) == want:
            target.write_bytes(original)
            swapped["done"] = True
        return data

    monkeypatch.setattr(module, "_read_profile_bytes", interleave)
    manifest_doc = json.loads(Path(manifest).read_bytes())
    # Direct binding call under the interleaving: refuses.
    target.write_bytes(alternate)
    with pytest.raises(ValueError,
                       match="differ from the candidate"):
        module.bind_profile_and_cases(manifest_doc, staged, files)
    assert swapped["done"], "the profile must have swapped back"
    assert target.read_bytes() == original
    # Full wrapper entry point under the same interleaving:
    # exit 1 naming the closure.
    target.write_bytes(alternate)
    swapped["done"] = False
    monkeypatch.setenv(arming, "1")
    monkeypatch.setenv(var, manifest)
    monkeypatch.setenv("MV_CANDIDATE_MANIFEST", candidate)
    monkeypatch.setenv("MEMVEIL_BIN", staged)
    monkeypatch.delenv("MV_BUNDLE_TARBALL", raising=False)
    assert module.main() == 1
    assert swapped["done"], "the profile must have swapped back"
    out = capsys.readouterr().out
    assert "FAIL %s" % label in out
    assert "differ from the candidate closure" in out
    # Positive control: the pristine bytes bind.
    assert target.read_bytes() == original
    profile, caller, bundle_mode = module.bind_profile_and_cases(
        manifest_doc, staged, files)
    assert bundle_mode is True
    assert profile["profile_id"] == profile_id
    assert caller != "a-review-marker"


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
def test_selftest_unmutated_bundle_copy_accepted(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label):
    proc = _bundle_case(tmp_path, monkeypatch, wrapper, arming,
                        var, frozen, label)
    assert proc.returncode == 0, proc.stdout[-800:]
    assert "candidate-bound" in proc.stdout
    assert "bundle-bound" in proc.stdout
    assert "%s: PASS" % label in proc.stdout


@pytest.mark.parametrize(
    "wrapper,arming,var,frozen,label", WRAPPER_CASES)
@pytest.mark.parametrize("shape", ("digest", "nested", "top"))
def test_selftest_duplicate_candidate_keys_refused(
        tmp_path, monkeypatch, wrapper, arming, var, frozen,
        label, shape):
    # A candidate with a repeated key refuses loudly instead
    # of collapsing to the last value: the conflicting
    # `bin/memveil` digest shape is the reported bypass, and
    # nested (`source.commit`) plus top-level (`files`)
    # repeats refuse the same way. Single-parse validation
    # routes through the loader, which names the repeated key.
    binary = _binary()
    profile_id = _profile_id_for(frozen)
    with open(binary, "rb") as stream:
        binary_digest = hashlib.sha256(stream.read()).hexdigest()
    with open(os.path.join(REPO, "profiles", "journal-candidates",
                           profile_id + ".json"), "rb") as stream:
        profile_digest = hashlib.sha256(stream.read()).hexdigest()
    files = {
        "bin/memveil": binary_digest,
        "profiles/journal-candidates/%s.json"
        % profile_id: profile_digest,
        "bpf/conversion_journal.bpf.o": hashlib.sha256(
            _BUNDLE_OBJECT_BYTES).hexdigest(),
    }
    raw = json.dumps({"source": {"commit": "1" * 40}, "files": files},
                     sort_keys=True)
    if shape == "digest":
        raw = raw.replace(
            '"bin/memveil": ',
            '"bin/memveil": "%s", "bin/memveil": ' % ("0" * 64), 1)
    elif shape == "nested":
        raw = raw.replace(
            '"commit": "%s"' % ("1" * 40),
            '"commit": "%s", "commit": "%s"'
            % ("2" * 40, "1" * 40), 1)
    else:
        raw = raw.replace('{"files": {', '{"files": {}, "files": {', 1)
    candidate_bytes = raw.encode("utf-8")
    manifest, candidate, _ = _signed_manifest(
        tmp_path, frozen, candidate_bytes,
        "candidate-dupkey-%s-%s.json" % (label, shape))
    monkeypatch.setenv("MEMVEIL_BIN", binary)
    proc = _run_wrapper_with_candidate(monkeypatch, wrapper, arming,
                                       var, manifest, candidate)
    assert proc.returncode == 1, proc.stdout[-800:]
    assert "FAIL %s" % label in proc.stdout
    assert "duplicate JSON key" in proc.stdout
    assert "Traceback" not in proc.stdout
    assert "Traceback" not in proc.stderr
