#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Canonical JSON documents plus the memveil-candidate/2 manifest format.

Strict document helpers (canonical bytes, duplicate-key refusal,
bounded regular reads, hex identities) shared by the
confidential wrappers, plus the candidate-manifest schema the
wrappers consume. Sealing, custody, and release qualification
are retired; this module only reads and validates the format.
Standard library only.
"""

import hashlib
import json
import os
import re
import stat


SCHEMA = "memveil-candidate/2"
ORIGIN = "local-build"
ROLES = frozenset({"bundle", "deb", "rpm", "source", "sbom", "provenance"})
BPF_OBJECTS = ("swiotlb_attempt.bpf.o", "swiotlb_lifecycle.bpf.o",
               "swiotlb_copy.bpf.o", "conversion_journal.bpf.o",
               "direct_map.bpf.o", "lifetimes.bpf.o", "dma.bpf.o",
               "shared_buffers.bpf.o", "host_ghcb.bpf.o",
               "host_tdx.bpf.o", "host_vmbus.bpf.o",
               "loss_check.bpf.o")
DOCUMENT_LIMIT = 16 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise ValueError(message)

def exact(value, keys, label):
    require(isinstance(value, dict) and set(value) == set(keys),
            label + " has invalid fields")

def hexid(value, width=64):
    require(isinstance(value, str)
            and re.fullmatch("[0-9a-f]{%d}" % width, value)
            and value != "0" * width, "invalid or placeholder identity")
    return value

def relative(value):
    require(isinstance(value, str) and value and "\\" not in value
            and all(part not in ("", ".", "..")
                    for part in value.split("/"))
            and not any(ord(char) < 33 or ord(char) > 126
                        for char in value), "invalid relative path")
    return value

def version(value):
    require(isinstance(value, str)
            and re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+"
                             r"(?:[-+][0-9A-Za-z.+-]+)?", value)
            and len(value) <= 64, "invalid tool version")
    return value

def parse_size(value):
    require(isinstance(value, str) and len(value) <= 20
            and re.fullmatch(r"0|[1-9][0-9]*", value),
            "size must be a canonical unsigned decimal string")
    size = int(value)
    require(size <= 18446744073709551615,
            "size exceeds unsigned 64-bit range")
    return size

def canonical(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":"),
                       ensure_ascii=True) + "\n").encode()

def digest_bytes(value):
    return hashlib.sha256(value).hexdigest()

def unique(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, "duplicate JSON key: " + key)
        result[key] = value
    return result

def read_regular(path, limit=DOCUMENT_LIMIT):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size <= limit,
                "invalid or oversized regular file")
        value = stream.read(limit + 1)
    require(len(value) <= limit, "oversized document")
    return value

def _parse_json(data):
    """Strict-parse document bytes; duplicate keys fail closed."""
    try:
        value = json.loads(
            data, object_pairs_hook=unique,
            parse_constant=lambda x: (_ for _ in ()).throw(
                ValueError(x)))
    except (RecursionError, UnicodeError) as error:
        raise ValueError("invalid JSON document") from error

    def depth(item, level=0):
        require(level <= 64, "document nesting exceeds limit")
        if isinstance(item, dict):
            for child in item.values():
                depth(child, level + 1)
        elif isinstance(item, list):
            for child in item:
                depth(child, level + 1)
    depth(value)
    return value

def read_json(path, sealed=False):
    data = read_regular(path)
    value = _parse_json(data)
    if sealed:
        require(data == canonical(value),
                "document bytes are not canonical")
    return value

def digest(path):
    found = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            found.update(chunk)
    return found.hexdigest()

def has_runtime_so(files):
    """True when files{} carries a lib/memveil/*.so* member.

    A bare prefix match would let a README satisfy the runtime
    closure requirement; only a direct lib entry whose name
    carries `.so` counts.
    """
    for name in files:
        if not name.startswith("lib/memveil/"):
            continue
        rest = name[len("lib/memveil/"):]
        if rest and "/" not in rest and ".so" in rest:
            return True
    return False

def installed_file_path(name):
    """Installed destination of one bundle member in .deb/.rpm.

    Mirrors the deb packager mapping (and the reverse of the rpm
    spec check): binary, closure lib, BPF inspection copies,
    profiles, docs plus worked examples, and every license/notice
    text each have exactly one FHS destination. Anything else
    fails closed.
    """
    if not isinstance(name, str) or not name \
            or name.startswith("/"):
        raise ValueError("invalid bundle file path: %r" % (name,))
    if any(part in ("", ".", "..") for part in name.split("/")):
        raise ValueError("invalid bundle file path: " + name)
    if name.startswith(("docs/", "profiles/")):
        return "usr/share/memveil/" + name
    if name.startswith("examples/"):
        return "usr/share/memveil/docs/" + name
    if name in ("LICENSE", "THIRD-PARTY-NOTICES.md") \
            or name.startswith(("LICENSES/", "licenses/")):
        return "usr/share/doc/memveil/" + name
    if name == "bin/memveil" or name.startswith("lib/memveil/"):
        return "usr/" + name
    if name.startswith("bpf/"):
        return "usr/lib/memveil/" + name[4:]
    raise ValueError("unknown bundle path: " + name)

def validate_manifest(doc):
    """Validate a memveil-candidate/2 manifest; return it or ValueError.

    /1 manifests (and any other schema) fail closed here and are
    never evaluated.
    """
    exact(doc, {"schema", "origin", "source", "toolchain",
                "build_receipt_sha256", "bundle_manifest_sha256",
                "policy_sha256", "files", "artifacts"}, "candidate")
    require(doc["schema"] == SCHEMA,
            "unsupported candidate schema %r: /1 inputs fail closed"
            % (doc.get("schema"),))
    require(doc["origin"] == ORIGIN,
            "candidate requires truthful local build origin")
    exact(doc["source"], {"commit", "tree", "inventory_sha256"},
          "source")
    for key in ("commit", "tree"):
        hexid(doc["source"][key], 40)
    hexid(doc["source"]["inventory_sha256"])
    exact(doc["toolchain"],
          {"cargo_lock_sha256", "ebpf_lock_sha256", "tools"},
          "toolchain")
    hexid(doc["toolchain"]["cargo_lock_sha256"])
    hexid(doc["toolchain"]["ebpf_lock_sha256"])
    exact(doc["toolchain"]["tools"], {"cargo", "rustc", "bpf_linker"},
          "toolchain tools")
    for tool in ("cargo", "rustc", "bpf_linker"):
        version(doc["toolchain"]["tools"][tool])
    for key in ("build_receipt_sha256", "bundle_manifest_sha256",
                "policy_sha256"):
        hexid(doc[key])
    require(isinstance(doc["files"], dict) and doc["files"],
            "empty full file closure")
    for name, value in doc["files"].items():
        relative(name)
        require(name != "MANIFEST.json", "invalid copied file")
        hexid(value)
        installed_file_path(name)
    require("bin/memveil" in doc["files"],
            "missing required runtime component")
    require(has_runtime_so(doc["files"]),
            "missing required runtime component")
    require({name for name in doc["files"]
             if name.startswith("bpf/")}
            == {"bpf/" + name for name in BPF_OBJECTS},
            "unverified BPF object in the file closure")
    require(any(name.startswith("profiles/")
                for name in doc["files"]),
            "missing required runtime component")
    require(isinstance(doc["artifacts"], list), "invalid artifacts")
    roles, names = [], []
    for entry in doc["artifacts"]:
        exact(entry, {"role", "name", "size", "sha256"}, "artifact")
        require(entry["role"] in ROLES, "unknown artifact role")
        require("/" not in relative(entry["name"]),
                "artifact name must be a basename")
        parse_size(entry["size"])
        hexid(entry["sha256"])
        roles.append(entry["role"])
        names.append(entry["name"])
    require(set(roles) == ROLES and len(roles) == len(ROLES)
            and len(set(names)) == len(names),
            "missing or duplicate artifact")
    return doc

def load_manifest(path, expected_digest=None):
    data = read_regular(path)
    if expected_digest is not None:
        require(digest_bytes(data) == hexid(expected_digest),
                "candidate digest mismatch")
    doc = read_json(path, sealed=True)
    require(data == canonical(doc), "candidate changed during reading")
    return validate_manifest(doc)
