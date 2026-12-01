#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Seal pins for the L6 held-open port.

The held-open leg executes the sealed candidate's
lifecycle/copy objects, the sealed executable for its
report step, and the seal-bound 7.0 reference profile.
This file is the ONLY place that names which seal those
bytes come from.

Today it names the retained seal (see CANDIDATE_SHA256
below): offline proof runs against the retained bytes.
At the next seal these values are replaced with the new
seal's values — a pin-file change, no logic edits.
Re-pin procedure: swap the constants below, refresh the
Aya fixture via its README procedure, and re-run the
probe-seal check.

Seal-independent pins live with their owners and are NOT
re-pinned at seal: the pinned guest row (battery_core:
VNG_TAG, VMLINUZ_SHA256, MODULES_MANIFEST_SHA256,
EXPECT_RELEASE), the oracle fixture (guest_oracle),
and the attach grammar (heldopen_guest LC_SITES/CP_SITES,
AST-equal to the battery's).
"""

# Retained seal roots (dist/retained-b2ff1361.../).
CANDIDATE_SHA256 = "b2ff1361d62ba0513ff02100ee809a9287d7e6aa" \
    "e819b43d1367f44a99b625dd"
CANDIDATE_SCHEMA = "memveil-candidate/2"
SOURCE_COMMIT = "b4d6e75e38c12d67721959468064a81ca211abe7"
SOURCE_TREE = "b5ad79d16085409f5b024bcc85f4da53cf84300d"
BUNDLE_MANIFEST_SHA256 = "f4d8740b5d9d4c1d863a9d377e7294dcfdde07e3" \
    "07c1ea506ff91ef2bf4c0564"
BUNDLE_SHA256 = "b467f6527979401cad174e7141591b32c1f72bdd" \
    "6efee1648aaa794da5df8f0c"
BUNDLE_SIZE = 2143220

# Human label for receipts and probe output: the retained
# seal's candidate ID, single-sourced with the manifest
# digest above (a re-seal rebinds it with no edit here).
# The logic never branches on it: only the digests bind bytes.
SEAL_LABEL = CANDIDATE_SHA256

# Sealed BPF members. Seal verification covers all three;
# the leg loads the lifecycle/copy pair only (the attempt
# object is seal-verified, never extracted).
LC_SHA256 = "a92821e800ad1904b9094ff4d866cb64" \
    "10056e0e803e9cab984e82d5c33b6d9e"
CP_SHA256 = "21a91a9b16f2140c9b2365c6deedf43e4b47aec8" \
    "6132ab8229fa23ef7c443a83"
ATTEMPT_SHA256 = "1e9752c88cd2da6b3c75413d05dd3048d531fe27" \
    "f1f9119f9f5ec2c07ad24391"

# Seal bundle members the leg extracts. Their digests are
# read from the verified seal (inner manifest), never
# pinned here: the manifest digest above already binds
# them, so a re-seal rebinds them with no edit here.
BINARY_MEMBER = "bin/memveil"
PROFILE_MEMBER = "profiles/linux-x86_64-7.0-reference.json"


def candidate_pins():
    """Pin dict for stress_core.verify_candidate_binding."""
    return {
        "candidate_sha256": CANDIDATE_SHA256,
        "schema": CANDIDATE_SCHEMA,
        "source_commit": SOURCE_COMMIT,
        "source_tree": SOURCE_TREE,
        "bundle_manifest_sha256": BUNDLE_MANIFEST_SHA256,
        "files": {
            "bpf/swiotlb_lifecycle.bpf.o": LC_SHA256,
            "bpf/swiotlb_copy.bpf.o": CP_SHA256,
            "bpf/swiotlb_attempt.bpf.o": ATTEMPT_SHA256,
        },
        "bundle_sha256": BUNDLE_SHA256,
        "bundle_size": BUNDLE_SIZE,
    }
