#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared core for the L6 held-open port.

Ports the blocked L6 live held-open leg onto the reviewed
test-only Rust consumer (tests/vm/stress-consumer/) and the
guest-targeted oracle fixture, on the battery shape:
the guest flow drives the consumer with measured
dev-tree objects, and the report step runs the dev-tree
executable staged from the same build.

The pinned guest row is derived from the battery runner
(battery_core), never re-pinned here. This module
materializes the dev-tree bytes, writes and re-verifies the
held-open input manifest, and refuses any drift.
"""

import hashlib
import json
import os
import re
import shutil
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "stress-consumer"))

import battery_core as battery  # noqa: E402
import guest_oracle  # noqa: E402
import heldopen_guest  # noqa: E402
import stress_core as score  # noqa: E402

SCHEMA = "memveil-heldopen-inputs/2"

# Staged current objects: the committed Aya fixtures,
# digest-pinned here for the synthetic judgments. The
# live leg measures the dev-tree build instead; the
# fixtures only ever feed offline self-tests.
FIXTURE_LC_SHA256 = "a92821e800ad1904b9094ff4d866cb64" \
    "10056e0e803e9cab984e82d5c33b6d9e"
FIXTURE_CP_SHA256 = "21a91a9b16f2140c9b2365c6deedf43e4b47aec8" \
    "6132ab8229fa23ef7c443a83"
FIXTURE_ATTEMPT_SHA256 = "1e9752c88cd2da6b3c75413d05dd3048d531fe27" \
    "f1f9119f9f5ec2c07ad24391"

# Guest-inputs delivery, same shape as the battery: the
# host stages the complete inputs doc in the already-shared
# export dir and the guest command line carries only this
# stable pointer filename (a fixed token: never a digest,
# never a host path).
GUEST_INPUTS_FILE = "heldopen-inputs.json"
GUEST_INPUTS_SCHEMA = heldopen_guest.GUEST_INPUTS_SCHEMA

# The only guest release this leg admits, single-sourced
# from the guest flow.
EXPECT_RELEASE = heldopen_guest.EXPECT_RELEASE

# Pinned guest kernel, derived from the battery runner
# (battery_core owns these constants): the vng version tag
# boots it, the vmlinuz sha and the modules manifest sha
# verify its cache before any boot.
VNG_TAG = battery.VNG_TAG
VMLINUZ_SHA256 = battery.VMLINUZ_SHA256
MODULES_MANIFEST_SHA256 = battery.MODULES_MANIFEST_SHA256

# Attach grammar shared with the battery guest flow.
LC_SITES = heldopen_guest.LC_SITES
CP_SITES = heldopen_guest.CP_SITES

CASE = heldopen_guest.CASE
CASE_TIMEOUT = 900
# The held-open window needs no pcnet NIC: microvm boot.
CASE_NETWORK = False


def sha_file(path):
    """SHA-256 of a file, streamed."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1048576), b""):
            digest.update(chunk)
    return digest.hexdigest()


def git_head(repo):
    """Full commit of the checkout, or refusal text."""
    return battery.git_head(repo)


def pinned_guest_entry(repo):
    """The frozen kernels.lock.json row this leg boots."""
    return battery.pinned_guest_entry(repo)


def guest_binding(repo):
    """Guest-kernel binding cross-checked against the lock."""
    return battery.guest_binding(repo)


def materialize(repo, work):
    """Stage the dev-tree run inputs under work, measured.

    Copies the dev record binary, the lifecycle/copy
    channel objects, and the bound reference profile into
    the run work dir, hashing every byte. The binary and
    objects are measured, not pinned: they are the bytes
    under test. Returns the input dict the manifest
    carries. Any absence refuses.
    """
    os.makedirs(work, exist_ok=True)
    staged = {
        "memveil": os.path.join(repo, "build", "memveil"),
        "lifecycle.bpf.o": os.path.join(
            repo, "build", "bpf", "swiotlb_lifecycle.bpf.o"),
        "copy.bpf.o": os.path.join(
            repo, "build", "bpf", "swiotlb_copy.bpf.o"),
    }
    out = {}
    for name, src in sorted(staged.items()):
        if not os.path.isfile(src):
            raise ValueError("dev held-open input missing: %s"
                             % src)
        dst = os.path.join(work, name)
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o755 if name == "memveil" else 0o644)
        out[name] = {"path": dst, "sha256": sha_file(dst)}
    prof = battery.profile_pins(repo)
    prof_dst = os.path.join(work, "profile.json")
    shutil.copyfile(prof["path"], prof_dst)
    guest_oracle.verify_fixture()
    return {
        "binary": out["memveil"],
        "lc": out["lifecycle.bpf.o"],
        "cp": out["copy.bpf.o"],
        "profile": {"path": prof_dst,
                    "sha256": prof["sha256"],
                    "profile_id": prof["profile_id"]},
        "build": score.launch_build(repo),
        "oracle": {
            "ko": guest_oracle.FIXTURE_KO,
            "ko_sha256": guest_oracle.KO_SHA256,
            "ko_vermagic": guest_oracle.GUEST_VERMAGIC,
            "btf_sha256": guest_oracle.GUEST_BTF_SHA256,
            "guest_release": guest_oracle.GUEST_RELEASE,
        },
        "guest": guest_binding(repo),
    }


def write_input_manifest(path, inputs, consumer, argv,
                         runner_commit, guest_inputs=None):
    """Write the held-open input manifest binding every byte.

    guest_inputs maps the held-open case to its staged
    guest-inputs doc path; the doc bytes are re-hashed at
    write time, so the manifest always stamps the exact
    bytes the guest must see. Bound bytes are re-hashed at
    write time, so the manifest always stamps measured
    bytes.
    """
    staged = {}
    for case, doc_path in sorted((guest_inputs or {}).items()):
        staged[case] = {
            "file": GUEST_INPUTS_FILE,
            "path": doc_path,
            "sha256": sha_file(doc_path),
        }
    manifest = {
        "schema": SCHEMA,
        "runner_commit": runner_commit,
        "runner_argv": list(argv),
        "cases": [CASE],
        "consumer": {
            "binary_sha256": consumer["sha256"],
            "build": consumer["build"],
        },
        "binary": {"path": inputs["binary"]["path"],
                   "sha256": inputs["binary"]["sha256"]},
        "objects": {
            "lc": {"path": inputs["lc"]["path"],
                   "sha256": inputs["lc"]["sha256"]},
            "cp": {"path": inputs["cp"]["path"],
                   "sha256": inputs["cp"]["sha256"]},
        },
        "guest_inputs": staged,
        "profile": {"path": inputs["profile"]["path"],
                    "sha256": inputs["profile"]["sha256"],
                    "profile_id":
                        inputs["profile"]["profile_id"]},
        "build": inputs["build"],
        "oracle": dict(inputs["oracle"],
                       ko_provenance_sha256=sha_file(
                           guest_oracle.FIXTURE_PROVENANCE)),
        "guest": inputs["guest"],
    }
    with open(path, "w") as handle:
        handle.write(json.dumps(manifest, indent=2,
                                sort_keys=True) + "\n")
    return manifest


def verify_input_manifest(manifest, consumer_path=None):
    """Re-hash every bound byte; returns a reason list (empty ok).

    The host runs this before booting and the guest re-runs
    its own input verification before attaching: both ends
    verify the bytes they use.
    """
    bad = []
    if manifest.get("schema") != SCHEMA:
        return ["manifest schema %r" % (manifest.get("schema"),)]
    for field in ("runner_commit", "runner_argv", "cases",
                  "consumer", "binary", "objects",
                  "guest_inputs", "profile",
                  "build", "oracle", "guest"):
        if field not in manifest:
            bad.append("manifest lacks %s" % field)
    if bad:
        return sorted(bad)
    for field in ("consumer", "binary", "objects",
                  "guest_inputs", "profile",
                  "build", "oracle", "guest"):
        if not isinstance(manifest.get(field), dict):
            bad.append("manifest %s is not a mapping" % field)
    if not isinstance(manifest.get("cases"), list):
        bad.append("manifest cases is not a list")
    if bad:
        return sorted(bad)
    cases = manifest.get("cases", [])
    if cases != [CASE]:
        bad.append("manifest cases %r" % (cases,))
    if consumer_path is not None:
        try:
            got = sha_file(consumer_path)
        except OSError as exc:
            return ["consumer unreadable: %s" % exc]
        if got != manifest["consumer"].get("binary_sha256"):
            bad.append("consumer digest mismatch")
    blobs = [("binary", manifest["binary"])]
    for channel in ("lc", "cp"):
        blobs.append(("%s object" % channel,
                      manifest["objects"].get(channel, {})))
    blobs.append(("profile", manifest["profile"]))
    for label, entry in blobs:
        path = entry.get("path", "")
        try:
            got = sha_file(path)
        except OSError:
            bad.append("%s unreadable: %s" % (label, path))
            continue
        if got != entry.get("sha256"):
            bad.append("%s bytes differ from manifest" % label)
    build = manifest.get("build", {})
    if not re.fullmatch("[0-9a-f]{40}",
                        build.get("source_commit") or ""):
        bad.append("build commit differs")
    if build.get("tree_clean") not in (True, False):
        bad.append("build cleanliness differs")
    if not manifest["profile"].get("profile_id") \
            or not isinstance(
                manifest["profile"].get("profile_id"), str):
        bad.append("profile id missing")
    oracle = manifest.get("oracle", {})
    if oracle.get("ko_sha256") != guest_oracle.KO_SHA256:
        bad.append("oracle ko digest drift")
    if oracle.get("ko_vermagic") != guest_oracle.GUEST_VERMAGIC:
        bad.append("oracle ko vermagic drift")
    if oracle.get("btf_sha256") != guest_oracle.GUEST_BTF_SHA256:
        bad.append("oracle btf pin drift")
    if oracle.get("guest_release") != guest_oracle.GUEST_RELEASE:
        bad.append("oracle guest release drift")
    guest = manifest.get("guest", {})
    if guest.get("vng_tag") != VNG_TAG:
        bad.append("guest vng tag drift")
    if guest.get("release") != EXPECT_RELEASE:
        bad.append("guest release drift")
    if guest.get("vmlinuz_sha256") != VMLINUZ_SHA256:
        bad.append("guest vmlinuz drift")
    if guest.get("modules_manifest_sha256") \
            != MODULES_MANIFEST_SHA256:
        bad.append("guest modules drift")
    staged = manifest.get("guest_inputs", {})
    entry = staged.get(CASE, {})
    if not isinstance(entry, dict) \
            or entry.get("file") != GUEST_INPUTS_FILE:
        bad.append("guest inputs lack a staged doc "
                   "for %s" % CASE)
    else:
        path = entry.get("path", "")
        try:
            got = sha_file(path)
        except OSError:
            bad.append("guest inputs doc unreadable for "
                       "%s: %s" % (CASE, path))
        else:
            if got != entry.get("sha256"):
                bad.append("guest inputs doc bytes differ "
                           "from manifest for %s" % CASE)
    for case in sorted(staged):
        if case != CASE:
            bad.append("guest inputs stage unknown case "
                       "%r" % (case,))
    return sorted(bad)
