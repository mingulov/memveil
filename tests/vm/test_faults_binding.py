#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Unarmed proofs for the faults gate.

No boot, no privileges: pin cross-checks against committed
sources, the consumer/bridge removal proof from the guest
flow, dev-input measurement, oracle digest/vermagic
gates, kernel-lock gates, identity rechecks, the f3a/f3b
judge on synthetic logs, and the full host flow against a
mocked guest export tree. The shipped-binary proof needs
the CI-built bundle tarball and fails closed without it;
every other proof runs anywhere.
"""

import ast
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "stress-consumer"))

from consume import parse_oracle_log  # noqa: E402
import guest_lifecycle  # noqa: E402
import guest_oracle  # noqa: E402
import test_battery as battery_tests  # noqa: E402
import test_faults as faults  # noqa: E402
from test_record3 import _events  # noqa: E402

REPO = faults.REPO


def dist_tarball():
    """Bundle tarball under test: CI-built, else dist/.

    The CI pytest job builds the tarball via
    `cargo test --test package_tarball` before running;
    a dist/ tarball from a local package run works too.
    Fails closed when neither exists.
    """
    haystack = os.path.join(
        REPO, "target", "package-test", "tarball")
    found = sorted(
        Path(haystack).glob("memveil-*.tar.gz"),
        key=lambda path: (path.stat().st_mtime, path.name)) \
        if os.path.isdir(haystack) else []
    if found:
        return str(found[-1])
    fallback = os.path.join(
        REPO, "dist",
        "memveil-%s.tar.gz" % guest_lifecycle.BUNDLE_VERSION)
    assert os.path.isfile(fallback), \
        "no bundle tarball: run cargo test --locked " \
        "--test package_tarball first"
    return fallback


def sha_bytes(data):
    return hashlib.sha256(data).hexdigest()


# -- Pins vs committed sources ------------------------------

def test_profile_pin_matches_checkout_doc():
    doc_path = os.path.join(REPO, faults.PROFILE_REL)
    with open(doc_path) as handle:
        doc = json.load(handle)
    assert doc["profile_id"] == faults.PROFILE_ID
    assert faults.sha_file(doc_path) == faults.PROFILE_SHA256


def test_verify_profile_accepts_reviewed_doc():
    binding = faults.verify_profile(REPO)
    assert binding == {"sha256": faults.PROFILE_SHA256,
                       "profile_id": faults.PROFILE_ID}


def _profile_repo(tmp, tag, doc_bytes):
    root = os.path.join(tmp, "repo-%s" % tag)
    path = os.path.join(root, faults.PROFILE_REL)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(doc_bytes)
    return root


def test_verify_profile_refuses_doc_flaws(tmp_path):
    tmp = str(tmp_path)
    with open(os.path.join(REPO, faults.PROFILE_REL),
              "rb") as handle:
        good = handle.read()
    with pytest.raises(ValueError, match="unreadable"):
        faults.verify_profile(os.path.join(tmp, "absent"))
    with pytest.raises(ValueError, match="unreadable"):
        faults.verify_profile(_profile_repo(tmp, "raw", b"{nope"))
    other = json.loads(good.decode("utf-8"))
    other["profile_id"] = "bogus"
    with pytest.raises(ValueError, match="id drift"):
        faults.verify_profile(_profile_repo(
            tmp, "id", json.dumps(other).encode()))
    tampered = good + b" "
    with pytest.raises(ValueError, match="digest drift"):
        faults.verify_profile(_profile_repo(
            tmp, "digest", tampered))


def test_measure_dev_inputs_honest_and_absent(tmp_path):
    repo = str(tmp_path / "repo")
    os.makedirs(os.path.join(repo, "build", "bpf"))
    binary = os.path.join(repo, "build", "memveil")
    with open(binary, "wb") as handle:
        handle.write(b"dev-binary")
    objects = {}
    for name in ("swiotlb_lifecycle.bpf.o",
                 "swiotlb_copy.bpf.o",
                 "swiotlb_attempt.bpf.o"):
        path = os.path.join(repo, "build", "bpf", name)
        with open(path, "wb") as handle:
            handle.write(name.encode())
        objects[name] = path
    measured = faults.measure_dev_inputs(repo)
    assert measured["binary"]["sha256"] == \
        faults.sha_file(binary)
    assert measured["lc"]["sha256"] == faults.sha_file(
        objects["swiotlb_lifecycle.bpf.o"])
    os.unlink(objects["swiotlb_copy.bpf.o"])
    with pytest.raises(ValueError, match="input missing"):
        faults.measure_dev_inputs(repo)


def test_kernel_lock_pins_match():
    lock = json.loads(Path(
        REPO, "tests", "vm", "kernels.lock.json").read_text())
    rows = [k for k in lock["kernels"] if k.get("id") == "7.0"]
    assert len(rows) == 1
    row = rows[0]
    assert row["release"] == faults.EXPECT_RELEASE
    assert row["source"]["vng_version"] == faults.VNG_TAG
    assert row["source"]["vmlinuz_sha256"] == faults.VMLINUZ_SHA256
    assert row["source"]["modules_manifest_sha256"] == \
        faults.MODULES_MANIFEST_SHA256
    binding = faults.verify_kernel_lock(REPO)
    assert binding["release"] == faults.EXPECT_RELEASE
    assert binding["vng_tag"] == faults.VNG_TAG


def test_guest_pins_match_host_pins():
    assert guest_lifecycle.FAULTS_RELEASE == faults.EXPECT_RELEASE
    assert guest_lifecycle.FAULTS_KO_SHA256 == \
        guest_oracle.KO_SHA256
    assert guest_lifecycle.FAULTS_BTF_SHA256 == \
        guest_oracle.GUEST_BTF_SHA256
    assert guest_lifecycle.FAULTS_PROFILE_MEMBER == faults.PROFILE_REL
    assert Path(faults.PROFILE_REL).parts == (
        "tests", "vm", "fixtures", "v0.3.0", "linux-x86_64-7.0-reference.json")
    fixture = os.path.join(
        REPO, *guest_lifecycle.FAULTS_KO_FIXTURE)
    assert fixture == guest_oracle.FIXTURE_KO
    assert os.path.isfile(fixture)


def test_release_single_sourced_across_runners():
    assert faults.EXPECT_RELEASE == guest_oracle.GUEST_RELEASE
    assert faults.EXPECT_RELEASE == \
        battery_tests.core.EXPECT_RELEASE
    assert faults.PROFILE_ID == battery_tests.core.PROFILE_ID
    # The runners share the ordinary measurement contract, not bytes
    # from different revisions of the same named profile.
    historical_path = Path(REPO) / faults.PROFILE_REL
    current_path = Path(REPO) / battery_tests.core.PROFILE_REL
    assert historical_path != current_path
    assert faults.sha_file(historical_path) == faults.PROFILE_SHA256
    assert faults.sha_file(current_path) == battery_tests.core.PROFILE_SHA256
    historical = json.loads(historical_path.read_bytes())
    current = json.loads(current_path.read_bytes())
    current["capabilities"] = [
        cap for cap in current["capabilities"] if cap["id"] != "exposure-context"]
    assert historical == current
    assert faults.PROFILE_DECISION == \
        battery_tests.core.PROFILE_DECISION
    assert faults.VNG_TAG == battery_tests.core.VNG_TAG
    assert faults.VMLINUZ_SHA256 == \
        battery_tests.core.VMLINUZ_SHA256
    assert faults.MODULES_MANIFEST_SHA256 == \
        battery_tests.core.MODULES_MANIFEST_SHA256


def test_decision_shape_matches_product():
    assert faults.PROFILE_DECISION == \
        "candidate %s: live interfaces verified " \
        "(profile unvalidated)" % faults.PROFILE_ID
    run_rs = Path(REPO, "src", "capture", "run.rs").read_text()
    assert "candidate {}: live interfaces verified " \
        "(profile unvalidated)" in run_rs


def test_static_loader_phrase_in_record_source():
    record_rs = Path(REPO, "src", "cli", "record.rs").read_text()
    assert "Without --bridge, the statically linked loader runs" \
        in record_rs


# -- Consumer/bridge removal proof --------------------------

def _guest_function(name):
    source = Path(guest_lifecycle.__file__).read_text()
    tree = ast.parse(source)
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return node, source
    raise AssertionError("guest lacks %s" % name)


def test_faults_flow_invokes_record_directly():
    """The faults guest never touches consumer or bridge.

    run_faults drives the record binary through Popen/sh
    plus the shared oracle/BPF helpers; it reaches no
    consumer entry point, and no bridge path or flag
    survives on its record command lines.
    """
    node, source = _guest_function("run_faults")
    attrs, calls, consts = set(), set(), []
    for child in ast.walk(node):
        if isinstance(child, ast.Attribute):
            attrs.add(child.attr)
        if isinstance(child, ast.Call) and isinstance(
                child.func, ast.Attribute):
            calls.add(child.func.attr)
        if isinstance(child, ast.Constant) and isinstance(
                child.value, str):
            consts.append(child.value)
    assert "start_consumer" not in calls
    assert "consume" not in attrs
    assert "bridge" not in attrs
    assert "--bridge" not in consts
    assert "--force" not in consts
    assert "record" in consts
    init, _ = _guest_function("__init__")
    setup = ast.get_source_segment(source, init)
    assert 'sub in ("bundle", "faults")' in setup
    assert 'None if sub == "faults"' in setup
    insmod, _ = _guest_function("insmod")
    assert "--force" not in ast.get_source_segment(source, insmod)


def test_shipped_binary_needs_no_bridge_lib(tmp_path):
    """The shipped binary loads with no bridge library.

    Its bytes never name one (a dynamic dependency would
    embed the name verbatim), and its own record help
    declares the statically linked loader for bridgeless
    runs.
    """
    root = tmp_path / "bundle"
    with tarfile.open(dist_tarball(), "r:gz") as archive:
        tops = {entry.name.split("/")[0]
                for entry in archive.getmembers()
                if "/" in entry.name}
        assert len(tops) == 1, tops
        top = next(iter(tops))
        for member in (top + "/bin/memveil",
                       top + "/lib/memveil/libgcc_s.so.1"):
            archive.extract(member, path=root)
    binary = root / top / "bin" / "memveil"
    assert b"libbpf_mojo" not in binary.read_bytes()
    proc = subprocess.run(
        [str(binary), "record", "--help"],
        capture_output=True, text=True, timeout=30)
    assert proc.returncode == 0, proc.stderr[-500:]
    assert "Without --bridge, the statically linked loader runs" \
        in proc.stdout


def test_oracle_fixture_accepts():
    binding = faults.verify_oracle()
    assert binding["ko_sha256"] == guest_oracle.KO_SHA256
    assert binding["ko_vermagic"] == guest_oracle.GUEST_VERMAGIC
    assert binding["btf_sha256"] == guest_oracle.GUEST_BTF_SHA256
    assert binding["guest_release"] == guest_oracle.GUEST_RELEASE
    assert len(binding["ko_provenance_sha256"]) == 64


def test_oracle_refuses_tampered_bytes(tmp_path):
    tmp = str(tmp_path)
    ko_copy = os.path.join(tmp, "oracle.ko")
    prov_copy = os.path.join(tmp, "oracle.ko.provenance.json")
    shutil.copyfile(guest_oracle.FIXTURE_KO, ko_copy)
    shutil.copyfile(guest_oracle.FIXTURE_PROVENANCE, prov_copy)
    with open(ko_copy, "r+b") as handle:
        handle.seek(100)
        byte = handle.read(1)
        handle.seek(100)
        handle.write(bytes([byte[0] ^ 0xff]))
    with pytest.raises(ValueError, match="digest drift"):
        faults.verify_oracle(ko_copy, prov_copy)
    with open(prov_copy) as handle:
        receipt = json.load(handle)
    receipt["ko_sha256"] = "0" * 64
    with open(prov_copy, "w") as handle:
        json.dump(receipt, handle)
    shutil.copyfile(guest_oracle.FIXTURE_KO, ko_copy)
    with pytest.raises(ValueError, match="receipt digest drift"):
        faults.verify_oracle(ko_copy, prov_copy)
    receipt["ko_sha256"] = guest_oracle.KO_SHA256
    receipt["target_release"] = "bogus"
    with open(prov_copy, "w") as handle:
        json.dump(receipt, handle)
    with pytest.raises(ValueError, match="receipt release drift"):
        faults.verify_oracle(ko_copy, prov_copy)
    with pytest.raises(ValueError, match="provenance missing"):
        faults.verify_oracle(
            ko_copy, os.path.join(tmp, "absent.json"))
    with pytest.raises(ValueError, match="fixture missing"):
        faults.verify_oracle(
            os.path.join(tmp, "absent.ko"), prov_copy)


def test_oracle_vermagic_parsed_from_bytes(tmp_path):
    tmp = str(tmp_path)
    assert guest_oracle.vermagic_from_bytes(
        guest_oracle.FIXTURE_KO) == guest_oracle.GUEST_VERMAGIC
    blob = Path(guest_oracle.FIXTURE_KO).read_bytes()
    needle = b"7.0.14-070014-generic"
    assert blob.count(needle) >= 1
    forged = os.path.join(tmp, "forged.ko")
    with open(forged, "wb") as handle:
        handle.write(blob.replace(needle, b"7.0.14-070014-generiX"))
    assert guest_oracle.vermagic_from_bytes(forged) != \
        guest_oracle.GUEST_VERMAGIC
    bad_elf = os.path.join(tmp, "bad.ko")
    with open(bad_elf, "wb") as handle:
        handle.write(b"not an elf object")
    with pytest.raises(ValueError, match="ELF"):
        guest_oracle.vermagic_from_bytes(bad_elf)
    trunc = os.path.join(tmp, "trunc.ko")
    with open(trunc, "wb") as handle:
        handle.write(blob[:100])
    with pytest.raises(ValueError):
        guest_oracle.vermagic_from_bytes(trunc)


# -- Locked guest kernel --------------------------------------

def _fake_repo(tmp, tag, mut=None, raw=None):
    root = os.path.join(tmp, "repo-%s" % tag)
    os.makedirs(os.path.join(root, "tests", "vm"))
    with open(os.path.join(
            REPO, "tests", "vm", "kernels.lock.json")) as handle:
        lock = json.load(handle)
    if mut is not None:
        for entry in lock["kernels"]:
            if entry.get("id") == "7.0":
                mut(entry)
    if raw == "norow":
        lock["kernels"] = [entry for entry in lock["kernels"]
                           if entry.get("id") != "7.0"]
    path = os.path.join(root, "tests", "vm", "kernels.lock.json")
    with open(path, "w") as handle:
        json.dump(lock, handle)
    return root


def test_kernel_lock_refuses_per_field(tmp_path):
    tmp = str(tmp_path)

    def release(entry):
        entry["release"] = "bogus"

    def vng(entry):
        entry["source"]["vng_version"] = "bogus"

    def vmlinuz(entry):
        entry["source"]["vmlinuz_sha256"] = "0" * 64

    def modules(entry):
        entry["source"]["modules_manifest_sha256"] = "0" * 64

    for nth, (mut, reason) in enumerate(
            ((release, "release drift"), (vng, "vng tag drift"),
             (vmlinuz, "vmlinuz pin drift"),
             (modules, "modules pin drift"))):
        with pytest.raises(ValueError, match=reason):
            faults.verify_kernel_lock(_fake_repo(tmp, "k%d" % nth,
                                                 mut))
    with pytest.raises(ValueError, match="lacks row"):
        faults.verify_kernel_lock(_fake_repo(tmp, "norow",
                                             raw="norow"))
    with pytest.raises(ValueError, match="unreadable"):
        faults.verify_kernel_lock(os.path.join(tmp, "absent"))


# -- Guest identity recheck -----------------------------------

def fixture_object_sha(name):
    """Committed-fixture digest for one channel object."""
    return faults.sha_file(os.path.join(
        REPO, "tests", "vm", "fixtures", "aya", name))


def real_binding():
    """Self-consistent binding, without a boot.

    Objects hash the committed fixtures; the binary is a
    synthetic digest (the dev binary is measured at boot).
    """
    return {
        "objects": {
            "lc": {"sha256": fixture_object_sha(
                "swiotlb_lifecycle.bpf.o")},
            "cp": {"sha256": fixture_object_sha(
                "swiotlb_copy.bpf.o")},
            "attempt": {"sha256": fixture_object_sha(
                "swiotlb_attempt.bpf.o")},
        },
        "binary": {"sha256": "ab" * 32},
        "profile": {"sha256": faults.PROFILE_SHA256,
                    "profile_id": faults.PROFILE_ID},
        "oracle": {"ko_sha256": guest_oracle.KO_SHA256,
                   "btf_sha256": guest_oracle.GUEST_BTF_SHA256},
        "guest": {"release": faults.EXPECT_RELEASE},
    }


def matching_identity(binding):
    return {
        "release": binding["guest"]["release"],
        "btf_sha256": binding["oracle"]["btf_sha256"],
        "digests": {
            "ko": binding["oracle"]["ko_sha256"],
            "lc": binding["objects"]["lc"]["sha256"],
            "cp": binding["objects"]["cp"]["sha256"],
            "attempt": binding["objects"]["attempt"]["sha256"],
            "binary": binding["binary"]["sha256"],
            "profile": binding["profile"]["sha256"],
        },
    }


def test_identity_accepts_bound_measurements(tmp_path):
    binding = real_binding()
    profile_path = tmp_path / "profile.json"
    shutil.copyfile(os.path.join(REPO, faults.PROFILE_REL),
                    profile_path)
    assert faults.check_faults_identity(
        matching_identity(binding), binding,
        {"profile.json": profile_path}) == []


def test_identity_refuses_per_field(tmp_path):
    binding = real_binding()
    profile_path = tmp_path / "profile.json"
    shutil.copyfile(os.path.join(REPO, faults.PROFILE_REL),
                    profile_path)
    files = {"profile.json": profile_path}
    ident = matching_identity(binding)
    ident["release"] = "bogus"
    assert any("release" in reason for reason in
               faults.check_faults_identity(ident, binding, files))
    ident = matching_identity(binding)
    ident["btf_sha256"] = "0" * 64
    assert any("BTF" in reason for reason in
               faults.check_faults_identity(ident, binding, files))
    for channel in ("ko", "lc", "cp", "attempt", "binary",
                    "profile"):
        ident = matching_identity(binding)
        ident["digests"][channel] = "0" * 64
        assert faults.check_faults_identity(
            ident, binding, files) != [], channel
    profile_path.write_text(json.dumps({"profile_id": "bogus"}))
    assert any("profile id" in reason for reason in
               faults.check_faults_identity(
                   matching_identity(binding), binding, files))
    profile_path.write_text(json.dumps(
        {"profile_id": faults.PROFILE_ID}))
    assert any("profile bytes" in reason for reason in
               faults.check_faults_identity(
                   matching_identity(binding), binding, files))
    assert any("unreadable" in reason for reason in
               faults.check_faults_identity(
                   matching_identity(binding), binding, {}))


# -- f3a/f3b judge on synthetic logs --------------------------

def synth_files(tmp):
    dest = os.path.join(tmp, "synth")
    os.makedirs(dest, exist_ok=True)
    return battery_tests.synth_faults_files(dest)


def rewrite_json(path, mut):
    with open(path) as handle:
        doc = json.load(handle)
    mut(doc)
    with open(path, "w") as handle:
        handle.write(json.dumps(doc, sort_keys=True))


def test_judge_accepts_synthetic_faults(tmp_path):
    files = synth_files(str(tmp_path))
    assert faults.judge_faults_capture(
        files, expect_decision=faults.PROFILE_DECISION) == []


def test_judge_catches_f3_signal_regressions(tmp_path):
    tmp = str(tmp_path)
    files = synth_files(tmp)
    rewrite_json(str(files["f3a-session.json"]),
                 lambda doc: doc["capture"].update(
                     end_reason="duration"))
    bad = faults.judge_faults_capture(
        files, expect_decision=faults.PROFILE_DECISION)
    assert any("end_reason" in reason for reason in bad), bad
    files = synth_files(tmp)
    rewrite_json(str(files["f3b-record.json"]),
                 lambda doc: doc.update(exit=1))
    bad = faults.judge_faults_capture(
        files, expect_decision=faults.PROFILE_DECISION)
    assert any("record exit" in reason for reason in bad), bad
    files = synth_files(tmp)

    def stretch(doc):
        window = doc["capture"]["window"]
        window["end_ns"] = str(int(window["start_ns"])
                               + 1000000000000)
    rewrite_json(str(files["f3a-session.json"]), stretch)
    bad = faults.judge_faults_capture(
        files, expect_decision=faults.PROFILE_DECISION)
    assert any("window span" in reason for reason in bad), bad
    files = synth_files(tmp)

    def drift(doc):
        doc["environment"]["evidence"][0][
            "interpretation"] = "bogus"
    rewrite_json(str(files["f3b-session.json"]), drift)
    bad = faults.judge_faults_capture(
        files, expect_decision=faults.PROFILE_DECISION)
    assert any("profile decision" in reason
               for reason in bad), bad
    files = synth_files(tmp)
    ledger = {row["scenario"]: row for row in json.loads(
        files["faults.json"].read_text())}
    window = ledger["f3a"]["window"]
    events = _events(str(files["f3a-events.ndjson"]))
    cut, _, _ = parse_oracle_log(str(files["f3a-cut-oracle.log"]))
    windowed = [event for event in events
                if event["kind"] == "bounce_attempt"
                and window[0] <= int(event["ts_ns"]) <= window[1]]
    assert 0 < len(windowed) <= len(cut)
    first = windowed[0]
    seq = max(event["seq"] for event in events) + 1
    for _ in range(len(cut) - len(windowed) + 1):
        extra = dict(first)
        extra["seq"] = seq
        seq += 1
        extra["ts_ns"] = window[0] + 1
        events.append(extra)
    battery_tests.write_events(
        str(files["f3a-events.ndjson"]), events)
    bad = faults.judge_faults_capture(
        files, expect_decision=faults.PROFILE_DECISION)
    assert any("attempts" in reason and "logged" in reason
               for reason in bad), bad


def test_judge_rejects_bad_f3_cuts(tmp_path):
    tmp = str(tmp_path)
    files = synth_files(tmp)
    with open(files["f3a-cut-oracle.log"], "w") as handle:
        handle.write("[0.0] mv-oracle: script complete ops=0\n")
    with pytest.raises(AssertionError):
        faults.judge_faults_capture(
            files, expect_decision=faults.PROFILE_DECISION)
    files = synth_files(tmp)
    with open(files["f3b-cut-oracle.log"], "w") as handle:
        handle.write(battery_tests.oracle_script_log(ops=300))
    with pytest.raises(AssertionError):
        faults.judge_faults_capture(
            files, expect_decision=faults.PROFILE_DECISION)
    files = synth_files(tmp)
    with open(files["f3a-oracle.log"], "w") as handle:
        handle.write(battery_tests.oracle_script_log(ops=150))
    with pytest.raises(AssertionError):
        faults.judge_faults_capture(
            files, expect_decision=faults.PROFILE_DECISION)


# -- Full host flow against a mocked guest -------------------

def stage_mock_guest(work, files, corrupt=None):
    """Stage a mocked guest export tree with sidecars."""
    export = Path(work) / "export"
    export.mkdir(parents=True)
    for name in sorted(files):
        data = Path(files[name]).read_bytes()
        if name == corrupt:
            data += b"GARBAGE LINE\n"
        dest = export / ("faults-%s" % name)
        dest.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        (export / ("faults-%s.sha256" % name)).write_text(
            "%s  faults-%s\n" % (digest, name))
    return work


def synth_binding():
    """Binding matching the synthetic guest measurements."""
    manifest = battery_tests.synth_manifest()
    return {
        "guest": {"release": faults.EXPECT_RELEASE},
        "oracle": {"ko_sha256": manifest["oracle"]["ko_sha256"],
                   "btf_sha256": guest_oracle.GUEST_BTF_SHA256},
        "objects": manifest["objects"],
        "binary": manifest["binary"],
        "profile": manifest["profile"],
    }


def test_verifier_wiring_with_mocked_guest(tmp_path):
    """Snapshot, identity, and judge agree on one staged boot."""
    work = str(tmp_path / "mock")
    files = synth_files(work)
    names = sorted(files)
    stage_mock_guest(work, files)
    got, verified = faults.snapshot_faults_exports(work, names)
    assert len(verified) == len(names)
    binding = synth_binding()
    ident = json.loads(got["identity.json"].read_text())
    assert faults.check_faults_identity(
        ident, binding, got) == []
    assert faults.judge_faults_capture(
        got, expect_decision=faults.PROFILE_DECISION) == []


def test_verifier_inventory_gates(tmp_path):
    work = str(tmp_path / "mock")
    files = synth_files(work)
    names = sorted(files)
    stage_mock_guest(work, files)
    with pytest.raises(AssertionError, match="inventory drift"):
        faults.snapshot_faults_exports(work, names[:-1])
    extra = Path(work) / "export" / "faults-stowaway"
    extra.write_text("x")
    with pytest.raises(AssertionError, match="inventory drift"):
        faults.snapshot_faults_exports(work, names)
    extra.unlink()
    victim = Path(work) / "export" / "faults-faults.json"
    with open(victim, "ab") as handle:
        handle.write(b"x")
    with pytest.raises(AssertionError, match="hash mismatch"):
        faults.snapshot_faults_exports(work, names)


def test_verifier_schema_gate_wired(tmp_path):
    work = str(tmp_path / "mock")
    files = synth_files(work)
    names = ["identity.json", "profile.json", "f4-oracle.log"]
    stage_mock_guest(
        work, {name: files[name] for name in names},
        corrupt="f4-oracle.log")
    with pytest.raises(ValueError,
                       match="unexpected oracle export line"):
        faults.verify_faults_exports(work, names, synth_binding())


# -- Lifecycle f4 staging pins -------------------------------
#
# f4 is mid-capture fullness, not pre-readiness refusal: its
# output filesystem must admit the writer's pre-readiness
# finalization reserve, the filler may grow only after the
# ready line, and the honest error session (exit 1,
# finalized, outcome error) must reach the host export with
# the drained run verdict on the ledger.

def _f4_calls_in_order(node):
    """Call nodes under node in execution order (post-order walk)."""
    found = []
    for child in ast.iter_child_nodes(node):
        found.extend(_f4_calls_in_order(child))
    if isinstance(node, ast.Call):
        found.append(node)
    return found


class _LifecycleFakeRec:
    """Minimal Popen stand-in for readiness tests."""
    def __init__(self, stdout_fh, exits):
        self.stdout = stdout_fh
        self._exits = list(exits)
        self.returncode = None
        self.killed = False

    def poll(self):
        if self._exits:
            self.returncode = self._exits.pop(0)
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class _LifecycleBoundedFile:
    """Fake bounded-filesystem file: N writes, then err."""
    def __init__(self, budget, err=None):
        import errno as errno_mod
        self.left = budget
        self.writes = 0
        self.errno = err if err is not None \
            else errno_mod.ENOSPC

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, chunk):
        if self.left <= 0:
            raise OSError(self.errno, "injected")
        self.left -= 1
        self.writes += 1
        return len(chunk)


class _LifecycleZeroFile:
    """Fake file whose writes report zero without error."""
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def write(self, chunk):
        return 0


def _lifecycle_pipe_with(text):
    """Pipe read end serving text, write end closed (EOF)."""
    rd, wr = os.pipe()
    if text:
        os.write(wr, text.encode())
    os.close(wr)
    return os.fdopen(rd, "r", buffering=1)


def test_lifecycle_f4_staging_admits_reserve():
    """The f4 filesystem admits the reserve plus headroom."""
    writer = Path(REPO, "src", "capture",
                  "writer.rs").read_text()
    assert "FINALIZE_RESERVE_BYTES: u64 = " \
        "17 * 1024 * 1024" in writer
    assert guest_lifecycle.FINALIZE_RESERVE_BYTES == \
        17 * 1024 * 1024
    collector = Path(REPO, "src", "capture",
                     "collector.rs").read_text()
    assert "pub const EXIT_REFUSAL: i64 = 3;" in collector
    assert guest_lifecycle.EXIT_REFUSAL == 3
    reserve = guest_lifecycle.FINALIZE_RESERVE_BYTES
    headroom = guest_lifecycle.F4_HEADROOM_BYTES
    size = guest_lifecycle.f4_fs_bytes()
    assert size == reserve + headroom
    assert size % 1024 == 0
    assert headroom >= 4096 + 64 * 1024
    assert guest_lifecycle.f4_admits_start(size)
    for starved in (65536, 8192, reserve - 1, reserve):
        assert not guest_lifecycle.f4_admits_start(starved), \
            starved


def test_lifecycle_f4_no_starved_staging():
    """No 64k pre-filled staging survives on the faults path."""
    node, _ = _guest_function("run_faults")
    dump = ast.dump(node)
    assert "size=64k" not in dump
    assert "57344" not in dump


def test_lifecycle_f4_fill_after_ready():
    """Mount, readiness, then fill; verdict and session wired."""
    node, source = _guest_function("run_faults")

    def kind(call):
        func = call.func
        if isinstance(func, ast.Name):
            if func.id == "sh" and call.args \
                    and isinstance(call.args[0], ast.List) \
                    and call.args[0].elts \
                    and isinstance(call.args[0].elts[0],
                                   ast.Constant) \
                    and call.args[0].elts[0].value == "mount":
                return "mount"
            if func.id == "await_record_ready":
                for arg in call.args:
                    if isinstance(arg, ast.Constant) \
                            and arg.value == "f4-record.stderr":
                        return "await-f4"
                return "await"
            if func.id == "fill_to_full":
                return "fill"
            if func.id == "drain_done_line":
                return "done"
        return ""
    calls = _f4_calls_in_order(node)
    kinds = [kind(call) for call in calls]

    def pos(want):
        return [i for i, got in enumerate(kinds)
                if got == want]
    mounts, awaits, fills, dones = \
        pos("mount"), pos("await-f4"), pos("fill"), pos("done")
    assert len(mounts) == 1, kinds
    assert len(awaits) == 1, kinds
    assert len(fills) == 1, kinds
    assert mounts[0] < awaits[0] < fills[0], kinds
    denied = False
    for word in calls[awaits[0]].keywords:
        if word.arg == "allow_refusal" \
                and isinstance(word.value, ast.Constant):
            denied = word.value.value is False
    assert denied, "f4 must stage readiness explicitly"
    assert len(dones) == 1, kinds
    # No caller anywhere in the guest silently ledgers a
    # refusal: allow_refusal=True must not appear.
    whole = ast.parse(Path(
        guest_lifecycle.__file__).read_text())
    for child in ast.walk(whole):
        if isinstance(child, ast.keyword) \
                and child.arg == "allow_refusal":
            assert isinstance(child.value, ast.Constant) \
                and child.value.value is False, \
                ast.dump(child)
    consts = [child.value for child in ast.walk(node)
              if isinstance(child, ast.Constant)
              and isinstance(child.value, str)]
    assert "done" in consts
    assert "f4-session.json" in consts
    assert "f4-events.ndjson" in consts
    segment = ast.get_source_segment(source, node)
    assert "f4_fs_bytes()" in segment


def test_lifecycle_f4_await_branches(tmp_path):
    """Every pre-readiness death shape reports distinctly."""
    from unittest import mock
    work = str(tmp_path / "f4-await")
    os.makedirs(work)
    errname = "t-record.stderr"
    with open(os.path.join(work, errname), "wb") as handle:
        handle.write(b"tail-bytes")

    def fails_quietly(fn):
        with mock.patch.object(sys, "stderr",
                               io.StringIO()) as err:
            try:
                fn()
            except SystemExit:
                return err.getvalue()
        return None
    stdout = _lifecycle_pipe_with(
        "noise\nready session=t start_ns=1\n")
    try:
        ready, tail = guest_lifecycle.await_record_ready(
            _LifecycleFakeRec(stdout, []), work, errname)
    finally:
        stdout.close()
    assert ready == "ready session=t start_ns=1"
    assert tail() == "tail-bytes"
    stdout = _lifecycle_pipe_with("")
    try:
        state = guest_lifecycle.await_record_ready(
            _LifecycleFakeRec(stdout, [3]), work, errname,
            allow_refusal=True)
    finally:
        stdout.close()
    assert state[0] is None
    assert state[1]() == "tail-bytes"
    for tag, exits, allow, want in (
            ("denied", [3], False,
             "refused pre-readiness"),
            ("died", [1], False,
             "died pre-readiness (exit 1)"),
            ("signal", [-15], False,
             "died pre-readiness (signal 15)")):
        stdout = _lifecycle_pipe_with("")
        try:
            text = fails_quietly(
                lambda: guest_lifecycle.await_record_ready(
                    _LifecycleFakeRec(stdout, exits), work,
                    errname, allow_refusal=allow))
        finally:
            stdout.close()
        assert text is not None and want in text, (tag, text)
    stdout = _lifecycle_pipe_with("")
    rec = _LifecycleFakeRec(stdout, [])
    try:
        with mock.patch("time.monotonic",
                        side_effect=[100.0, 161.0]):
            text = fails_quietly(
                lambda: guest_lifecycle.await_record_ready(
                    rec, work, errname))
    finally:
        stdout.close()
    assert text is not None \
        and "never reached readiness" in text, text
    assert rec.killed


def test_lifecycle_f4_fill_growth():
    """The filler stops quietly at full, loudly otherwise."""
    from unittest import mock
    import errno as errno_mod
    seen = {}
    fake_file = []

    def fake_open(path, mode="r", buffering=-1, **kw):
        seen["mode"] = mode
        seen["buffering"] = buffering
        return fake_file[0]

    def fails_quietly(fn):
        with mock.patch.object(sys, "stderr",
                               io.StringIO()) as err:
            try:
                fn()
            except SystemExit:
                return err.getvalue()
        return None
    fake_file.append(_LifecycleBoundedFile(3))
    with mock.patch("builtins.open", fake_open):
        guest_lifecycle.fill_to_full("filler")
    assert fake_file[0].writes == 3
    assert seen.get("buffering") == 0
    assert seen.get("mode") == "ab"
    fake_file[0] = _LifecycleBoundedFile(0)
    with mock.patch("builtins.open", fake_open):
        guest_lifecycle.fill_to_full("filler")
    assert fake_file[0].writes == 0
    fake_file[0] = _LifecycleBoundedFile(3, errno_mod.EIO)
    with mock.patch("builtins.open", fake_open):
        text = fails_quietly(
            lambda: guest_lifecycle.fill_to_full("filler"))
    assert text is not None and "filler failed" in text, text
    fake_file[0] = _LifecycleZeroFile()
    with mock.patch("builtins.open", fake_open):
        text = fails_quietly(
            lambda: guest_lifecycle.fill_to_full("filler"))
    assert text is not None and "zero bytes" in text, text

    def raise_open(path, mode="r", buffering=-1, **kw):
        raise OSError(open_errno[0], "injected")
    open_errno = [errno_mod.ENOSPC]
    with mock.patch("builtins.open", raise_open):
        text = fails_quietly(
            lambda: guest_lifecycle.fill_to_full("filler"))
    assert text is None, text
    open_errno[0] = errno_mod.EACCES
    with mock.patch("builtins.open", raise_open):
        text = fails_quietly(
            lambda: guest_lifecycle.fill_to_full("filler"))
    assert text is not None and "filler failed" in text, text


def test_lifecycle_f4_names_inventory():
    """Host and guest agree the error session is exported."""
    tree = ast.parse(Path(faults.__file__).read_text())
    entry = None
    for node in ast.walk(tree):
        if isinstance(node, ast.FunctionDef) \
                and node.name == "test_faults_multi_channel":
            entry = node
            break
    assert entry is not None
    consts = [child.value for child in ast.walk(entry)
              if isinstance(child, ast.Constant)
              and isinstance(child.value, str)]
    assert "f4-session.json" in consts, consts
    assert "f4-events.ndjson" in consts, consts
