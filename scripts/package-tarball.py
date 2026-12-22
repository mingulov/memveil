#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Assemble the MemVeil Rust owner bundle from pinned inputs.

The bundle is the internal input of the .deb, the .rpm, the
archive and the single program: all four carry its
``bin/memveil``, one static Linux x86-64 executable. It ships
the Aya BPF objects as inspection copies and records every
payload hash in MANIFEST.json. The tree must be clean (the git
revision stays descriptive next to the input hashes) or the
run refuses; a git-free source export records revision
"export" instead. Every staged file is verified against the
exact source bytes it was copied from before the manifest is
written, and the tarball hashes before publication and again
after the rename, so bytes changed after verification fail
the package.

Layout of ``dist/memveil-<version>/``::

    bin/memveil            static executable, no shared libraries
    bpf/*.bpf.o            Aya BPF objects (attempt, lifecycle,
                           copy) as inspection copies of the
                           bytes embedded in the binary
    profiles/              manifest plus shipped semantic profiles
    docs/                  the full manuals tree (every manual
                           quickstart/support reference ships)
    examples/real-capture/ sanitized real capture (worked example)
    examples/lifecycle-copy/ recorded three-channel capture
                           (worked example with oracle logs)
    examples/policies/     authored policy files (worked examples
                           for the offline policy evaluator)
    examples/exposure/     operator walkthroughs (index plus
                           per-case policy/answer/receipt files)
    LICENSE, LICENSES/   MemVeil's own license texts
    licenses/              GCC texts for the Rust target's startup
                           objects
    licenses/toolchain/    musl, libunwind and Rust library texts
    licenses/crates/       per-crate notice files staged from
                           the locked crates.io sources
    THIRD-PARTY-NOTICES.md generated attribution (Cargo closure
                           plus the static runtime; no vendored deps)
    MANIFEST.json          file hashes, versions, source revisions,
                           and the build receipt bound at build time

Usage: scripts/package-tarball.py [--out DIR] [--tag NAME]
    [--root DIR] [--binary PATH] [--bpf-dir DIR] [--build]
  --out DIR    stage directory (default: dist/)
  --tag NAME   bundle directory name (default: memveil-<version>)
  --root DIR   input tree (default: auto-detected checkout root)
  --binary PATH  release binary (default: <root>/target/
               x86_64-unknown-linux-musl/release/memveil,
               honoring $CARGO_TARGET_DIR;
               forbidden with --build, which consumes
               cargo's own reported artifact paths)
  --bpf-dir DIR  build-script OUT_DIR holding memveil-ebpf-*
               (default: auto-detected under the target dir)
  --build      run `cargo build --release --locked --offline`
               for the static target first,
               in a fresh per-build target dir (explicit
               --target-dir plus a pinned build.build-dir,
               scrubbed redirect environment, JSON artifact
               paths, dir removed after packaging), so only
               this invocation's bytes can be packaged

Requires a release binary (use --build or build it first)
and readelf. Fails closed when the program needs a loader, a
shared library or a CPU above the x86-64 baseline, when a BPF
inspection input differs from the binary's dumped embedded
digest, carries another channel's marker, or stages bytes that
differ from the dumped digest, and when the staged executable
differs from the validated --binary bytes or dumps a different
embedded manifest than validated.
Every cargo invocation strips RUSTUP_TOOLCHAIN so the
repository pin wins.
"""

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
import tomllib

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_ROOT_DIR = os.path.dirname(HERE)

# The one shipped userspace target.
TARGET = "x86_64-unknown-linux-musl"

# The Rust version whose runtime texts packaging/portable holds.
RUST_WITH_RUNTIME_NOTICES = "1.100.0"

# What the target links into the program besides the crates;
# packaging/portable/README.md records the sources.
STATIC_RUNTIME = (
    {"name": "rust-std", "version": RUST_WITH_RUNTIME_NOTICES,
     "license": "MIT OR Apache-2.0"},
    {"name": "musl", "version": "1.2.5", "license": "MIT"},
    {"name": "llvm-libunwind",
     "version": "0a5579eb649d3634a9c30ac873300cc2944fa070",
     "license": "Apache-2.0 WITH LLVM-exception"},
    {"name": "gcc-startup-objects", "version": "9.4.0",
     "license": "GPL-3.0-or-later WITH GCC-exception-3.1"},
)

# (OUT_DIR channel, shipped BPF file name).
CHANNELS = (
    ("attempt", "swiotlb_attempt.bpf.o"),
    ("lifecycle", "swiotlb_lifecycle.bpf.o"),
    ("copy", "swiotlb_copy.bpf.o"),
    ("journal", "conversion_journal.bpf.o"),
    ("direct-map", "direct_map.bpf.o"),
    ("lifetimes", "lifetimes.bpf.o"),
    ("dma", "dma.bpf.o"),
    ("buffers", "shared_buffers.bpf.o"),
    ("host-ghcb", "host_ghcb.bpf.o"),
    ("host-tdx", "host_tdx.bpf.o"),
    ("host-vmbus", "host_vmbus.bpf.o"),
    ("loss-check", "loss_check.bpf.o"),
)

# Channel identity marker: each Aya channel object carries a
# `memveil_channel` section holding `memveil-channel:<name>\0`
# (the MEMVEIL_CHANNEL statics in crates/ebpf/src/bin/).
# The packager requires marker == expected channel per
# --bpf-dir path after the occurrence check, so a renamed
# (swapped) input refuses instead of staging under the wrong
# channel; the expectation is identity (no frozen tables).
BPF_MARKER_SECTION = "memveil_channel"
BPF_MARKER_PREFIX = b"memveil-channel:"

# Channels the `--embedded-manifest` probe must report, in
# dump order.
MANIFEST_CHANNELS = ("attempt", "lifecycle", "copy", "journal", "direct-map", "lifetimes", "dma", "buffers", "host-ghcb", "host-tdx", "host-vmbus", "loss-check")

# GCC texts for the target's startup objects, as (staged rel,
# repo-root rel, sha256): pinned bytes, verified before staging.
VENDORED_LICENSES = (
    ("licenses/GPL-3.0.txt",
     os.path.join("packaging", "GPL-3.0.txt"),
     "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"),
    ("licenses/RUNTIME.LIBRARY.EXCEPTION",
     os.path.join("packaging", "RUNTIME.LIBRARY.EXCEPTION"),
     "9d6b43ce4d8de0c878bf16b54d8e7a10d9bd42b75178153e3af6a815bdc90f74"),
)

# The other runtime texts ship as one tracked directory.
TOOLCHAIN_LICENSES = ("packaging/portable", "licenses/toolchain")


def validate_tag(tag):
    """Bundle directory name: a single safe path segment.

    Leading dots refuse: finals (<tag>, <tag>.tar.gz) never
    start with a dot while every scratch name (.stage-<tag>,
    .tmp-<tag>.tar.gz, .trash-<tag>, .trash-<tag>.tar.gz,
    .swap-<tag>) does, so
    the two namespaces stay disjoint and a tag can never
    name another tag's scratch. The `.tar.gz` suffix refuses
    too: `alpha.tar.gz` would otherwise collide as a
    directory tag with `alpha`'s archive name. Predictable
    per-tag names (not mkdtemp) keep the swap tests
    deterministic.
    """
    if not tag or tag in (".", ".."):
        raise ValueError("bad bundle tag %r" % tag)
    if "/" in tag or "\\" in tag or "\x00" in tag:
        raise ValueError("bad bundle tag %r" % tag)
    if tag.startswith("-"):
        raise ValueError("bad bundle tag %r" % tag)
    if tag.startswith("."):
        raise ValueError("bad bundle tag %r" % tag)
    if tag.endswith(".tar.gz"):
        raise ValueError("bad bundle tag %r" % tag)
    return tag


def contained(path, directory):
    """True when path stays inside directory after normalization."""
    base = os.path.realpath(directory)
    full = os.path.realpath(path)
    return full == base or full.startswith(base + os.sep)


def read_elf_section(path, section):
    """Raw bytes of `section` in the ELF file at path, or None.

    Minimal 64-bit little-endian section reader: validates the
    ELF magic, class, and data encoding, then walks the section
    headers through the section-name table. Truncation or
    inconsistency fails closed; a well-formed file without the
    section (or without section names) returns None.
    """
    try:
        with open(path, "rb") as handle:
            data = handle.read()
    except OSError as exc:
        fail("cannot read %s: %s" % (path, exc))
    if len(data) < 64 or data[:4] != b"\x7fELF":
        fail("not an ELF file: %s" % path)
    if data[4] != 2 or data[5] != 1:
        fail("want 64-bit little-endian ELF: %s" % path)
    (e_shoff,) = struct.unpack_from("<Q", data, 0x28)
    (e_shentsize, e_shnum, e_shstrndx) = struct.unpack_from(
        "<HHH", data, 0x3A)
    if e_shentsize < 64 or e_shnum == 0:
        fail("no section headers in %s" % path)
    if e_shoff + e_shentsize * e_shnum > len(data):
        fail("section headers overrun %s" % path)
    if e_shstrndx == 0:
        return None
    if e_shstrndx >= e_shnum:
        fail("no section-name table in %s" % path)
    base = e_shoff + e_shstrndx * e_shentsize
    (str_off, str_size) = struct.unpack_from("<QQ", data, base + 24)
    if str_off + str_size > len(data):
        fail("section names overrun %s" % path)
    names = data[str_off:str_off + str_size]
    for index in range(e_shnum):
        base = e_shoff + index * e_shentsize
        (sh_name,) = struct.unpack_from("<I", data, base)
        if sh_name >= len(names):
            fail("section name overruns %s" % path)
        name = names[sh_name:].split(b"\0", 1)[0] \
            .decode("ascii", "replace")
        if name != section:
            continue
        (sh_offset, sh_size) = struct.unpack_from(
            "<QQ", data, base + 24)
        if sh_offset + sh_size > len(data):
            fail("section %s overruns %s" % (section, path))
        return data[sh_offset:sh_offset + sh_size]
    return None


def check_bpf_markers(bpf_inputs):
    """Refuse --bpf-dir inputs whose channel marker mismatches.

    `bpf_inputs` maps shipped names to (source path, digest) as
    built in main(); the expected marker comes from the CHANNELS
    table (marker == channel name per path). A missing section or
    mistitled bytes refuses naming the file, so a renamed input
    can never stage under the wrong channel.
    """
    expect = dict((shipped, channel)
                  for channel, shipped in CHANNELS)
    for shipped, (source, _digest) in sorted(bpf_inputs.items()):
        channel = expect[shipped]
        want = BPF_MARKER_PREFIX + channel.encode("ascii") + b"\0"
        found = read_elf_section(source, BPF_MARKER_SECTION)
        if found is None:
            fail("BPF input %s lacks the %s section: --bpf-dir "
                 "is stale or mixed" % (source, BPF_MARKER_SECTION))
        if found != want:
            fail("BPF input %s carries channel %r, want %r: "
                 "--bpf-dir inputs are swapped or mixed"
                 % (source, found, want))


def parse_embedded_manifest(text, binary):
    """{channel: sha256} from `--embedded-manifest` output.

    Strict shape: exactly one `channel digest` line per known
    channel, in dump order, with a 64-character lowercase hex
    digest each. Anything else fails closed: a truncated or
    hand-edited dump must never bind inspection copies.
    """
    rows = text.splitlines()
    if len(rows) != len(MANIFEST_CHANNELS):
        fail("binary %s dumps %d manifest rows, want %d"
             % (binary, len(rows), len(MANIFEST_CHANNELS)))
    found = {}
    for row, channel in zip(rows, MANIFEST_CHANNELS):
        fields = row.split(" ")
        if len(fields) != 2 or fields[0] != channel:
            fail("binary %s dumps a bad manifest row %r, want "
                 "'%s <sha256>'" % (binary, row, channel))
        digest = fields[1]
        if len(digest) != 64 or any(
                byte not in "0123456789abcdef" for byte in digest):
            fail("binary %s dumps a bad %s digest %r: want 64 "
                 "lowercase hex" % (binary, channel, digest))
        found[channel] = digest
    return found


def embedded_manifest(binary):
    """{channel: sha256} the binary reports for its embedded objects.

    Runs the hidden `--embedded-manifest` probe, which prints
    the build-baked digest of the exact bytes `embedded_object`
    serves per channel. A binary that predates the flag (or
    otherwise fails the probe) refuses with a rebuild pointer
    instead of falling back to an occurrence search, which
    cannot tell planted bytes apart from the runtime bytes.
    """
    try:
        proc = subprocess.run(
            [binary, "--embedded-manifest"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=60,
        )
    except OSError as exc:
        fail("cannot run %s --embedded-manifest: %s" % (binary, exc))
    except subprocess.TimeoutExpired:
        fail("binary %s hangs on --embedded-manifest" % binary)
    if proc.returncode != 0:
        hint = ""
        for line in proc.stderr.splitlines():
            if line.strip():
                hint = ": %s" % line.strip()[:160]
                break
        fail("binary %s refuses --embedded-manifest (exit %d%s): "
             "it predates the embedded-digest binding; rebuild the "
             "release binary from this source before packaging"
             % (binary, proc.returncode, hint))
    return parse_embedded_manifest(proc.stdout, binary)


def verify_static_elf(path):
    """Refuse a program that needs more than Linux on x86-64.

    Reads the exact bytes that ship, rather than ldd or the
    target label. Raises ValueError.
    """
    result = subprocess.run(
        ["readelf", "-hW", "-lW", "-dW", "-VW", "-nW", path],
        env={**os.environ, "LC_ALL": "C"}, text=True, capture_output=True, check=False,
    )
    elf = result.stdout
    fields = dict(re.findall(r"^\s*([^:\n]+):\s*([^\n]+)", elf, re.MULTILINE))
    entry = fields.get("Entry point address", "0x0")
    if (result.returncode
            or fields.get("Class") != "ELF64"
            or "little endian" not in fields.get("Data", "")
            or fields.get("Machine") != "Advanced Micro Devices X86-64"
            or fields.get("Type", "").split()[:1] not in (["EXEC"], ["DYN"])
            or not int(entry, 16)):
        raise ValueError(f"{path}: not a Linux x86-64 executable")
    checks = (
        (r"^\s*INTERP\s", "PT_INTERP would require a host loader"),
        (r"\(NEEDED\)", "DT_NEEDED would require a host shared library"),
        (r"\bGLIBC_\w+", "GLIBC symbol version requirement"),
        (r"x86 ISA needed:.*?(x86-64-v[2-9])", "CPU above baseline"),
    )
    for pattern, reason in checks:
        if match := re.search(pattern, elf, re.MULTILINE):
            level = f": {match.group(1)}" if match.groups() else ""
            raise ValueError(f"{path}: {reason}{level}")
    # Report specific disqualifiers first, including on distributions
    # where readelf also warns about gaps in compiler build notes.
    if result.stderr:
        raise ValueError(f"{path}: readelf reported diagnostics")


def manifest_source(root, source):
    """Stable manifest display for a license source path.

    Sources inside the input tree record repo-relative (stable
    across clones); host paths record verbatim.
    """
    base = os.path.realpath(root)
    if source == base or source.startswith(base + os.sep):
        return os.path.relpath(source, base)
    return source


def tar_member_mode(full, is_dir):
    """Portable tar member mode: dirs 0755, files 0644, +x kept."""
    if is_dir:
        return 0o755
    if os.stat(full).st_mode & 0o111:
        return 0o755
    return 0o644


def fail(message):
    print("package-tarball: %s" % message, file=sys.stderr)
    sys.exit(1)


def run(argv, **kwargs):
    proc = subprocess.run(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, **kwargs,
    )
    return proc


def sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class _HashingWriter:
    """Fileobj wrapper hashing every byte written through it."""

    def __init__(self, raw):
        self._raw = raw
        self._digest = hashlib.sha256()

    def write(self, data):
        self._digest.update(data)
        return self._raw.write(data)

    def flush(self):
        self._raw.flush()

    def hexdigest(self):
        return self._digest.hexdigest()


def run_cargo(argv, cwd):
    """Run cargo with RUSTUP_TOOLCHAIN stripped (repo pin wins)."""
    env = dict(os.environ)
    env.pop("RUSTUP_TOOLCHAIN", None)
    proc = subprocess.run(
        ["cargo"] + argv, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, cwd=cwd, env=env,
    )
    return proc


def cargo_tool_versions(rust_dir):
    """(cargo version, rustc version) under the repository pin."""
    cargo = run_cargo(["--version"], rust_dir)
    if cargo.returncode != 0 or not cargo.stdout.split():
        fail("cargo --version failed")
    # rustc honors the same ambient override, so strip it too.
    env = dict(os.environ)
    env.pop("RUSTUP_TOOLCHAIN", None)
    rustc_proc = subprocess.run(
        ["rustc", "--version"], stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, env=env,
    )
    if rustc_proc.returncode != 0 or not rustc_proc.stdout.split():
        fail("rustc --version failed")
    return (cargo.stdout.split()[1], rustc_proc.stdout.split()[1])


def bpf_linker_version(rust_dir):
    """bpf-linker version under the repository pin.

    Toolchain probe: RUSTUP_TOOLCHAIN stripped
    so the checkout pin wins, parsed as the second `--version`
    token with a leading `v` dropped, refused unless it looks like
    a dotted version. Recorded in the build receipt, never guessed.
    """
    env = dict(os.environ)
    env.pop("RUSTUP_TOOLCHAIN", None)
    try:
        proc = subprocess.run(
            ["bpf-linker", "--version"], stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True, cwd=rust_dir, env=env,
        )
    except OSError as exc:
        fail("cannot probe bpf-linker: %s" % exc)
    if proc.returncode != 0 or len(proc.stdout.split()) < 2:
        fail("bpf-linker --version failed")
    token = proc.stdout.split()[1]
    if token.startswith("v"):
        token = token[1:]
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+"
                        r"(?:[-+][0-9A-Za-z.+-]+)?", token) \
            or len(token) > 64:
        fail("bpf-linker reports a bad version %r" % token)
    return token


def git_tree_inventory(root, commit):
    """(entries, digest) for the git tree at commit.

    Same construction as a reproducible source inventory:
    entries come from `git ls-tree` plus batched blob reads, so the
    digest is purely commit-derived and immune to worktree strays.
    Files carry path/kind/mode/size/sha256, symlinks path/kind/mode/
    target, directories path/kind/mode, with raw git modes. The
    digest hashes one sorted-keys JSON line per path-sorted entry.
    Anything unexpected fails the package instead of recording a
    digest no rerun can reproduce.
    """
    if not re.fullmatch(r"[0-9a-f]{40}", commit or ""):
        fail("build receipt needs a commit identity, want 40 hex")
    env = dict(os.environ)
    for key in [key for key in env if key.startswith("GIT_")]:
        env.pop(key)
    try:
        proc = subprocess.run(
            ["git", "-C", root, "ls-tree", "-r", "-t", "-z", commit],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
    except OSError as exc:
        fail("cannot read the source tree: %s" % exc)
    if proc.returncode != 0:
        fail("unknown source commit %s" % commit)
    blobs, entries = [], []
    for record in proc.stdout.split(b"\0"):
        if not record:
            continue
        try:
            metadata, raw = record.split(b"\t", 1)
            mode, kind, oid = metadata.decode("ascii").split()
            path = raw.decode("utf-8")
        except (ValueError, UnicodeError):
            fail("invalid git tree entry")
        if not path or "\\" in path \
                or any(part in ("", ".", "..")
                       for part in path.split("/")) \
                or any(ord(char) < 33 or ord(char) > 126
                       for char in path):
            fail("invalid source tree path")
        if kind == "tree":
            if mode != "040000":
                fail("unsupported tree mode")
            entries.append({"path": path, "kind": "dir",
                            "mode": mode})
        elif kind == "blob" and mode in ("100644", "100755"):
            entries.append({"path": path, "kind": "file",
                            "mode": mode, "oid": oid})
            blobs.append(oid)
        elif kind == "blob" and mode == "120000":
            entries.append({"path": path, "kind": "symlink",
                            "mode": mode, "oid": oid})
            blobs.append(oid)
        else:
            fail("unsupported source archive entry: " + path)
    content = _git_tree_blobs(root, blobs, env)
    resolved = []
    for entry in entries:
        oid = entry.pop("oid", None)
        if entry["kind"] == "dir":
            resolved.append(entry)
        elif entry["kind"] == "symlink":
            try:
                target = content[oid].decode("utf-8")
            except UnicodeError:
                fail("invalid symlink target")
            if not target:
                fail("empty symlink target")
            entry["target"] = target
            resolved.append(entry)
        else:
            entry["size"] = len(content[oid])
            entry["sha256"] = hashlib.sha256(content[oid]).hexdigest()
            resolved.append(entry)
    resolved.sort(key=lambda entry: entry["path"])
    found = hashlib.sha256()
    for entry in resolved:
        found.update(json.dumps(
            entry, sort_keys=True,
            separators=(",", ":")).encode("utf-8"))
        found.update(b"\n")
    return resolved, found.hexdigest()


def _git_tree_blobs(root, oids, env):
    """{oid: bytes} for every oid via one `git cat-file --batch`."""
    try:
        proc = subprocess.run(
            ["git", "-C", root, "cat-file", "--batch"],
            input=("".join(oid + "\n" for oid in oids)).encode(
                "ascii"),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        )
    except OSError as exc:
        fail("cannot read source blobs: %s" % exc)
    if proc.returncode != 0:
        fail("cannot read source blobs")
    content, rest = {}, proc.stdout
    for oid in oids:
        try:
            header, rest = rest.split(b"\n", 1)
            found, kind, size = header.decode("ascii").split()
            size = int(size)
            data = rest[:size]
            rest = rest[size:]
            if rest[:1] != b"\n":
                fail("cannot read source blobs")
            rest = rest[1:]
        except (ValueError, IndexError):
            fail("cannot read source blobs")
        if found != oid or kind != "blob" or len(data) != size:
            fail("cannot read source blobs")
        content[oid] = data
    return content


def stage_tracked_tree(root, commit, source, destination, *, include=None):
    """Stage commit blobs and return their path-to-digest roster."""
    env = {key: value for key, value in os.environ.items()
           if not key.startswith("GIT_")}
    listing = subprocess.check_output(
        ["git", "-C", root, "ls-tree", "-r", "-z", commit, "--", source],
        env=env,
    )
    prefix = source + "/"
    selected = []
    for record in listing.split(b"\0"):
        if not record:
            continue
        metadata, raw = record.split(b"\t", 1)
        mode, kind, oid = metadata.decode("ascii").split()
        path = raw.decode("utf-8")
        rel = path.removeprefix(prefix)
        if rel == path or "\\" in rel or any(
                part in ("", ".", "..") for part in rel.split("/")):
            raise ValueError(f"invalid staged Git path in {source}")
        if include is not None and not include(rel):
            continue
        if kind != "blob" or mode not in ("100644", "100755"):
            raise ValueError(f"{path} is not a regular Git blob")
        selected.append((rel, oid, int(mode[-3:], 8)))
    if not selected:
        raise ValueError(f"no tracked package files under {source}")
    content = _git_tree_blobs(
        root, dict.fromkeys(oid for _rel, oid, _mode in selected), env,
    )
    for rel, oid, mode in selected:
        dest = os.path.join(destination, rel)
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as handle:
            handle.write(content[oid])
        os.chmod(dest, mode)
    return {rel: hashlib.sha256(content[oid]).hexdigest()
            for rel, oid, _mode in selected}


GNU_SCHEMAS = ("report-v0.4.0.schema.json", "policy-v0.3.0.schema.json")


def include_profile(rel):
    return os.path.basename(rel) == "manifest.txt" or rel.endswith(".json")


def stage_gnu_schema(root, revision, staged, name):
    # Only current, top-level contracts belong in the installed documentation.
    if name not in GNU_SCHEMAS:
        fail("unexpected schema: " + name)
    dest = os.path.join(staged, "docs", "schemas")
    if revision != "export":
        digest = stage_tracked_tree(root, revision, "schemas", dest,
                                    include=lambda rel: rel == name)[name]
    else:
        source = os.path.join(root, "schemas", name)
        if not os.path.isfile(source) or os.path.islink(source):
            fail("missing or aliased current schema: " + name)
        digest = sha256_file(source)
        os.makedirs(dest, exist_ok=True)
        shutil.copy2(source, os.path.join(dest, name))
    return "docs/schemas/" + name, digest


def root_markers_present(root):
    return (
        os.path.isfile(os.path.join(root, "profiles", "manifest.txt"))
        and os.path.isfile(os.path.join(root, "Cargo.lock"))
        and os.path.isfile(os.path.join(root, "LICENSE"))
    )


def resolve_root(explicit):
    """Input tree: explicit --root or the auto-detected checkout."""
    if explicit is not None:
        root = os.path.abspath(explicit)
        if not root_markers_present(root):
            fail("input root lacks profiles/, Cargo.lock, "
                 "LICENSE: %s" % explicit)
        return root
    if root_markers_present(RUN_ROOT_DIR):
        return os.path.abspath(RUN_ROOT_DIR)
    fail("cannot detect the input root from %s" % RUN_ROOT_DIR)


def resolve_target_dir(root):
    """Development lookup dir, honoring the ambient override.

    In-flow builds never use this: they build in a fresh
    per-build dir that beats every redirect mechanism.
    """
    override = os.environ.get("CARGO_TARGET_DIR")
    if override:
        return os.path.abspath(override)
    return os.path.join(root, "target")


# Environment redirects that steer cargo outputs away from the
# source root. Verified on cargo 1.100.0 (`cargo build --help`
# plus share/doc/rust/html/cargo/reference/config.html, and
# live precedence probes): the --target-dir CLI flag beats
# CARGO_TARGET_DIR/CARGO_BUILD_TARGET_DIR, which beat the
# build.target-dir config file; intermediates follow
# build.build-dir (CARGO_BUILD_BUILD_DIR or config) unless a
# CLI --config override pins them; CARGO_BUILD_TARGET selects
# a target-triple output subdir. In-flow builds pin the CLI
# side and scrub all four, so only this invocation's bytes
# can be packaged.
BUILD_REDIRECT_ENV = (
    "CARGO_TARGET_DIR",
    "CARGO_BUILD_TARGET_DIR",
    "CARGO_BUILD_BUILD_DIR",
    "CARGO_BUILD_TARGET",
)


def fresh_target_dir():
    """Fresh per-build cargo target dir, immune to redirects.

    A new mkdtemp dir per in-flow build: no reusable dir
    means no cached-artifact staleness versus the probed
    linker, by construction. The caller removes it after
    packaging via drop_target_dir.
    """
    try:
        return tempfile.mkdtemp(prefix="memveil-cargo-target-")
    except OSError as exc:
        fail("cannot create a fresh target dir: %s" % exc)


def drop_target_dir(target_dir):
    """Remove a fresh target dir; never fail the packaging."""
    if target_dir is None:
        return
    try:
        if os.path.islink(target_dir):
            os.unlink(target_dir)
        else:
            shutil.rmtree(target_dir, ignore_errors=True)
    except OSError:
        pass


def select_built_binary(stdout, bin_name, target_dir):
    """Cargo's own release binary path from JSON build output.

    Requires exactly one built executable for the named bin
    target, an existing regular file under the pinned target
    dir. Anything else (no artifact, ambiguity, a path
    outside the pin) fails closed.
    """
    target_dir = os.path.abspath(target_dir)
    found = []
    for line in stdout.splitlines():
        try:
            message = json.loads(line)
        except ValueError:
            continue
        if not isinstance(message, dict) \
                or message.get("reason") != "compiler-artifact":
            continue
        target = message.get("target") or {}
        if target.get("name") != bin_name \
                or "bin" not in (target.get("kind") or []):
            continue
        executable = message.get("executable")
        if not executable or not isinstance(executable, str):
            continue
        found.append(executable)
    if len(set(found)) != 1:
        fail("cargo reported %d %s binaries, want exactly one"
             % (len(set(found)), bin_name))
    binary = os.path.abspath(found[0])
    if os.path.commonpath([target_dir, binary]) != target_dir:
        fail("cargo reported a binary outside the pinned "
             "target dir: %s" % found[0])
    if not os.path.isfile(binary) or os.path.islink(binary):
        fail("cargo-reported binary is not a regular file: %s"
             % found[0])
    return binary


def config_file_rustflags(path):
    """build.rustflags from one Cargo config file, else None.

    Returns the raw string or array: merging across files
    needs the type, since a nearer string replaces while
    arrays join. Fails closed on anything this reader cannot
    reproduce exactly: an include list, target-specific
    rustflags (those shadow build.rustflags), or a mistyped
    value.
    """
    try:
        with open(path, "rb") as handle:
            doc = tomllib.load(handle)
    except OSError as exc:
        fail("cannot read cargo config %s: %s" % (path, exc))
    except tomllib.TOMLDecodeError as exc:
        fail("cannot parse cargo config %s: %s" % (path, exc))
    if "include" in doc:
        fail("cargo config %s uses include: pass its flags "
             "through RUSTFLAGS instead" % path)
    target = doc.get("target")
    if target is not None:
        if not isinstance(target, dict):
            fail("cargo config %s has a non-table target"
                 % path)
        for table in target.values():
            if isinstance(table, dict) and "rustflags" in table:
                fail("cargo config %s sets target rustflags: "
                     "pass its flags through RUSTFLAGS instead"
                     % path)
    build = doc.get("build")
    if build is None:
        return None
    if not isinstance(build, dict):
        fail("cargo config %s has a non-table build" % path)
    if "rustflags" not in build:
        return None
    value = build["rustflags"]
    if isinstance(value, str):
        return value
    if isinstance(value, list) \
            and all(isinstance(item, str) for item in value):
        return list(value)
    fail("cargo config %s has a non-string build.rustflags"
         % path)


def config_layer_rustflags(build_dir, env):
    """Config-layer flags for a build with no channel set.

    Only consulted when neither CARGO_ENCODED_RUSTFLAGS nor
    RUSTFLAGS is set: Cargo checks the encoded spelling,
    then RUSTFLAGS, then the config layer, and a set-but-
    empty channel still shadows everything below it. Merges
    the home config first, then each ancestor config down
    to the build directory: a nearer string replaces,
    arrays join, and a string meeting an array across files
    refuses like Cargo does. The dotted environment
    spelling appends after the merged file flags, and an
    empty one leaves them standing. A home directory that
    overlaps an ancestor loads once at the ancestor; at one
    directory the extensionless config wins over config.toml
    wholesale. Fails closed rather than shadowing flags it
    cannot see.
    """
    for name in env:
        if name.startswith("CARGO_TARGET_") \
                and name.endswith("_RUSTFLAGS") \
                and len(name) > len("CARGO_TARGET__RUSTFLAGS"):
            fail("%s sets target rustflags: pass its flags "
                 "through RUSTFLAGS instead" % name)
    home = env.get("CARGO_HOME")
    if home is None:
        parent = env.get("HOME", "")
        home = os.path.join(parent, ".cargo") if parent else ""
    build_dir = os.path.abspath(build_dir)
    if home and not os.path.isabs(home):
        home = os.path.join(build_dir, home)
    chain = [build_dir]
    while True:
        parent = os.path.dirname(chain[-1])
        if parent == chain[-1]:
            break
        chain.append(parent)
    flag_dirs = [os.path.join(ancestor, ".cargo")
                 for ancestor in reversed(chain)]
    if home and os.path.realpath(home) not in set(
            os.path.realpath(flag) for flag in flag_dirs):
        flag_dirs.insert(0, home)
    merged = None
    for flag_dir in flag_dirs:
        plain = os.path.join(flag_dir, "config")
        dotted = os.path.join(flag_dir, "config.toml")
        if os.path.exists(plain):
            path = plain
        elif os.path.exists(dotted):
            path = dotted
        else:
            continue
        value = config_file_rustflags(path)
        if value is None:
            continue
        if merged is None:
            merged = value
        elif isinstance(merged, str) and isinstance(value, str):
            merged = value
        elif isinstance(merged, list) and isinstance(value, list):
            merged = merged + value
        else:
            fail("cargo config %s mixes string and array "
                 "build.rustflags across files: pass its flags "
                 "through RUSTFLAGS instead" % path)
    dotted = env.get("CARGO_BUILD_RUSTFLAGS")
    if dotted is not None:
        extra = dotted.split()
        if extra:
            if merged is None:
                merged = extra
            elif isinstance(merged, str):
                merged = merged.split() + extra
            else:
                merged = merged + extra
    if merged is None:
        return []
    if isinstance(merged, str):
        return merged.split()
    return merged


def split_rustflags(text):
    """Split a flag string the way Cargo splits RUSTFLAGS.

    Words break on the space character alone; every other
    byte stays literal, so quotes and backslashes reach the
    compiler untouched. Empty words never form: leading,
    trailing, and repeated spaces vanish.
    """
    return [word for word in text.split(" ") if word]


def remap_build_paths(env, rust_dir):
    """Append path remaps so shipped bytes name no build machine.

    Home directory first, then the checkout root last, so
    checkout paths land under /build-root (the BPF build
    script applies the same pair to the objects it compiles).
    Starts from the flag set Cargo itself would use: the
    encoded spelling when set, else RUSTFLAGS when set (a
    set-but-empty channel still shadows the rest), else the
    config layer carried forward so this export shadows
    nothing. The remap pair lands exactly once at the end
    and leaves through the encoded channel alone. A missing
    or empty HOME contributes no remap.
    """
    if "CARGO_ENCODED_RUSTFLAGS" in env:
        encoded = env["CARGO_ENCODED_RUSTFLAGS"]
        flags = encoded.split("\x1f") if encoded else []
    elif "RUSTFLAGS" in env:
        flags = split_rustflags(env["RUSTFLAGS"])
    else:
        flags = config_layer_rustflags(rust_dir, env)
    home = env.get("HOME", "")
    if home:
        flags.append("--remap-path-prefix=%s=/build-prefix" % home)
    flags.append("--remap-path-prefix=%s=/build-root"
                 % os.path.abspath(rust_dir))
    env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(flags)
    env.pop("RUSTFLAGS", None)


def portable_toolchain_remaps(env, rust_dir):
    """Remap explicitly relocated Cargo/Rustup dirs for portable builds."""
    covered = {os.path.abspath(rust_dir), os.path.realpath(rust_dir)}
    if home := env.get("HOME"):
        covered.update((os.path.abspath(home), os.path.realpath(home)))
    candidates = {}
    for key, mapped in (("CARGO_HOME", "/build-cargo"),
                        ("RUSTUP_HOME", "/build-rustup")):
        if configured := env.get(key):
            path = os.path.abspath(os.path.join(rust_dir, configured))
            for prefix in (path, os.path.realpath(path)):
                if not any(os.path.commonpath((root, prefix)) == root
                           for root in covered):
                    candidates[prefix] = mapped
    return [f"--remap-path-prefix={prefix}={candidates[prefix]}"
            for prefix in sorted(candidates, key=lambda p: (len(p), p))]


def build_release_binary(rust_dir, target_dir,
                         bin_name="memveil", *, target=TARGET):
    """Build release in-flow, return cargo's own binary path.

    The caller passes a fresh per-build target dir; the
    build pins --target-dir plus a CLI build.build-dir
    override (both beat environment and config files),
    scrubs every redirect variable, remaps build-machine
    paths out of the shipped bytes, and consumes only the
    JSON artifact paths, so exactly this invocation's bytes
    are packaged. Fails closed on any build error or path
    surprise.
    """
    target_dir = os.path.abspath(target_dir)
    if any(char in target_dir for char in "\"\\\n"):
        fail("refusing a target dir that needs config "
             "escaping: %s" % target_dir)
    env = dict(os.environ)
    env.pop("RUSTUP_TOOLCHAIN", None)
    for name in BUILD_REDIRECT_ENV:
        env.pop(name, None)
    # The shipped program uses the pinned target defaults, not ambient
    # target-cpu=native, custom linker flags, or the GNU target config.
    env["CARGO_ENCODED_RUSTFLAGS"] = ""
    remap_build_paths(env, rust_dir)
    # The nested pinned eBPF build receives these same encoded flags.
    extra_remaps = portable_toolchain_remaps(env, rust_dir)
    if extra_remaps:
        env["CARGO_ENCODED_RUSTFLAGS"] += "\x1f" + "\x1f".join(extra_remaps)
    try:
        proc = subprocess.run(
            ["cargo",
             "--config",
             'build.build-dir="%s"' % target_dir,
             "build", "--release", "--locked", "--offline",
             "--target-dir", target_dir,
             "--message-format=json",
             "--target", target, "--bin", bin_name],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, cwd=rust_dir, env=env)
    except OSError as exc:
        fail("cannot run cargo build: %s" % exc)
    if proc.returncode != 0:
        print(proc.stdout)
        print(proc.stderr, file=sys.stderr)
        fail("cargo build --release failed")
    print("package-tarball: in-flow cargo build pinned to %s "
          "(redirect environment scrubbed)" % target_dir)
    return select_built_binary(proc.stdout, bin_name,
                               target_dir)


def resolve_binary(root, explicit, build, fresh_target=None,
                   bin_name="memveil"):
    """Release binary: the in-flow build's own path, else lookup."""
    rust_dir = root
    if build:
        if explicit is not None:
            fail("--build forbids --binary: the fresh in-flow "
                 "binary is packaged")
        if fresh_target is None:
            fail("in-flow build needs a fresh target dir")
        return build_release_binary(rust_dir, fresh_target,
                                    bin_name=bin_name)
    if explicit is not None:
        binary = os.path.abspath(explicit)
    else:
        binary = os.path.join(
            resolve_target_dir(root), TARGET, "release", "memveil")
    if not os.path.isfile(binary):
        fail("release binary missing: %s (run cargo build "
             "--release --target %s in %s, or pass --build)"
             % (binary, TARGET, rust_dir))
    return binary


def bpf_candidates(release_dir):
    """Complete OUT_DIR sets holding all three channel artifacts.

    Rooted at the release dir cargo actually used (derived
    from the packaged binary's own path under --build), so a
    target-triple output subdir cannot desynchronize the
    search from the build.
    """
    base = os.path.join(release_dir, "build", "memveil")
    found = []
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return []
    for name in names:
        out = os.path.join(base, name, "out")
        if all(os.path.isfile(os.path.join(
                out, "memveil-ebpf-" + channel))
               for channel, _ in CHANNELS):
            found.append(out)
    return found


def resolve_bpf_dir(release_dir, explicit):
    """OUT_DIR for the BPF inspection copies.

    Several build-script output dirs can hold copies; every
    complete set must agree byte-for-byte, and the newest
    wins. Divergent sets fail closed.
    """
    if explicit is not None:
        out = os.path.abspath(explicit)
        missing = [channel for channel, _ in CHANNELS
                   if not os.path.isfile(os.path.join(
                       out, "memveil-ebpf-" + channel))]
        if missing:
            fail("--bpf-dir lacks channel artifacts: %s"
                 % ", ".join(missing))
        return out
    sets = bpf_candidates(release_dir)
    if not sets:
        fail("no BPF artifacts under %s (run cargo build "
             "--release, or pass --bpf-dir)" % release_dir)
    first = {channel: sha256_file(os.path.join(
        sets[0], "memveil-ebpf-" + channel))
        for channel, _ in CHANNELS}
    for other in sets[1:]:
        for channel, _ in CHANNELS:
            digest = sha256_file(os.path.join(
                other, "memveil-ebpf-" + channel))
            if digest != first[channel]:
                fail("divergent BPF sets: %s vs %s"
                     % (sets[0], other))
    return max(sets, key=lambda out: os.path.getmtime(
        os.path.join(out, "memveil-ebpf-attempt")))


def cargo_tree_closure(rust_dir, manifest, package):
    """(name, version) normal-edge closure from `cargo tree`.

    Offline and locked: resolution reads the lockfile and the
    local cargo cache only, never the network.
    """
    proc = run_cargo(
        ["tree", "--offline", "--locked", "--manifest-path",
         manifest, "-p", package, "--edges", "normal",
         "--prefix", "none"],
        rust_dir)
    if proc.returncode != 0:
        fail("cargo tree failed for %s:\n%s" % (package, proc.stderr))
    closure = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        tokens = line.split()
        if len(tokens) < 2 or not tokens[1].startswith("v"):
            fail("cannot parse cargo tree line: %r" % line)
        closure.append((tokens[0], tokens[1][1:]))
    if not closure:
        fail("cargo tree listed nothing for %s" % package)
    return closure


def cargo_metadata_map(rust_dir, manifest):
    """({(name, version): (license, source, root)}, {workspace names}).

    Offline and locked, like the tree query above. `root` is
    the crate source directory holding the manifest: the
    locked bytes license texts stage from.
    """
    proc = run_cargo(
        ["metadata", "--offline", "--locked", "--format-version",
         "1", "--manifest-path", manifest],
        rust_dir)
    if proc.returncode != 0:
        fail("cargo metadata failed for %s:\n%s"
             % (manifest, proc.stderr))
    try:
        data = json.loads(proc.stdout)
    except ValueError as exc:
        fail("cargo metadata is not JSON: %s" % exc)
    members = set()
    for ident in data.get("workspace_members", []):
        if "#" in ident:
            # Opaque `path+file:///...#name@version` form.
            members.add(ident.split("#", 1)[1].split("@")[0])
        else:
            # Legacy `name version (source)` form.
            members.add(ident.split(" ")[0])
    packages = {}
    for entry in data.get("packages", []):
        try:
            root = os.path.dirname(entry["manifest_path"])
        except KeyError:
            fail("cargo metadata lacks manifest_path for %s %s"
                 % (entry.get("name"), entry.get("version")))
        packages[(entry.get("name"), entry.get("version"))] = (
            entry.get("license") or "NOASSERTION",
            entry.get("source") or "",
            root,
        )
    return packages, members


# First-party crates: path dependencies owned by this tree. Any
# other path-sourced closure member is a vendored dependency
# and fails the build until the notices handle it.
FIRST_PARTY_CRATES = frozenset((
    "memveil",
    "memveil-ebpf",
    "memveil-ebpf-common",
))


def third_party_crates(rust_dir, manifest, package):
    """(sorted third-party records, {(name, version): crate root}).

    Records carry (name, version, license, source); the roots
    map carries the locked source directory of each record
    for license-text staging. Membership is source-based,
    not workspace-based: the eBPF workspace consumes
    memveil-ebpf-common as a path dependency without
    listing it as a member, and it is still first-party.
    Unknown path-sourced members fail closed (vendored
    dependencies need explicit notices handling).
    """
    closure = cargo_tree_closure(rust_dir, manifest, package)
    packages, members = cargo_metadata_map(rust_dir, manifest)
    records = {}
    roots = {}
    for name, version in closure:
        key = (name, version)
        if key not in packages:
            fail("cargo metadata lacks %s %s" % (name, version))
        license_text, source, root = packages[key]
        if not source or name in members:
            if name not in FIRST_PARTY_CRATES:
                fail("vendored path dependency needs notices "
                     "handling: %s %s" % (name, version))
            continue
        if not source.startswith("registry+"):
            fail("non-registry dependency needs notices "
                 "handling: %s %s (%s)" % (name, version, source))
        records[key] = {"name": name, "version": version,
                        "license": license_text, "source": source}
        roots[key] = root
    ordered = [records[key] for key in sorted(records)]
    return ordered, roots


# Crate source files that count as copyright/permission texts:
# the leading token of the upper-cased basename must be one of
# these (so LICENSE, LICENSE-MIT, LICENSE-MIT.txt, COPYING,
# and UNLICENSE all qualify; LICENSING-notes.md does not).
CRATE_TEXT_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "NOTICE",
                       "COPYRIGHT", "UNLICENSE")

# Largest acceptable license text: the Apache-2.0 grant is ~11
# KiB, so anything past 256 KiB is not a notice file.
CRATE_TEXT_MAX_BYTES = 262144


def crate_text_files(root):
    """Sorted notice-file basenames in a locked crate directory."""
    try:
        names = sorted(os.listdir(root))
    except OSError as exc:
        fail("cannot list crate sources at %s: %s" % (root, exc))
    found = []
    for name in names:
        if not name.upper().startswith(CRATE_TEXT_PREFIXES):
            continue
        full = os.path.join(root, name)
        if os.path.islink(full):
            fail("crate notice is a symlink, refusing to follow: %s"
                 % full)
        if not os.path.isfile(full):
            continue
        found.append(name)
    return found


def apache_alternative(expr):
    """True when the SPDX expression offers Apache-2.0 as an option.

    Dual `A OR B` / `A/B` grants and a bare `Apache-2.0` qualify;
    `WITH`-exception grants do not (the plain grant text alone
    cannot satisfy them), and neither does an AND-only chain.
    """
    tokens = re.split(r"[()\s/]+", expr or "")
    if "WITH" in tokens:
        return False
    if "Apache-2.0" not in tokens:
        return False
    return "OR" in tokens or "/" in (expr or "") \
        or (expr or "").strip() == "Apache-2.0"


def stage_crate_texts(staged, crates, ebpf_crates, roots):
    """Stage locked crate texts under licenses/crates/.

    Fills each record's "texts" with its staged bundle rels
    (plus "fallback": True when the shared grant below
    applied) and returns {staged rel: crate source path} for
    byte verification. Every record must yield at least one
    text: crates whose locked sources carry notice files
    stage those bytes; a text-less crate with Apache-2.0 as
    a grant alternative stages the shared standard text
    (the most common locked LICENSE-APACHE bytes, with no
    unique winner failing the package); anything else fails
    the package.
    """
    dest_root = os.path.join(staged, "licenses", "crates")
    try:
        os.makedirs(dest_root)
    except OSError as exc:
        fail("crate text staging setup failed: %s" % exc)
    # Shared-grant donor pool: one LICENSE-APACHE per linked
    # crate that carries it. Copies differ across projects
    # (appendix trimming, whitespace, filled-in copyright
    # lines), so the shared text is the most common bytes --
    # the verbatim standard grant the ecosystem repeats --
    # and anything without a unique winner fails closed for
    # a human to resolve. The tarball suite pins the
    # winning hash, so a lock bump that moves the majority
    # cannot silently swap the staged grant.
    donors = []
    for record in crates + ebpf_crates:
        root = roots[(record["name"], record["version"])]
        if "LICENSE-APACHE" in crate_text_files(root):
            with open(os.path.join(root, "LICENSE-APACHE"),
                      "rb") as handle:
                donors.append(handle.read())
    shared = None
    if donors:
        by_hash = {}
        for data in donors:
            by_hash.setdefault(hashlib.sha256(data).hexdigest(),
                               []).append(data)
        winners = sorted(by_hash.values(), key=len, reverse=True)
        if len(winners) > 1 and len(winners[0]) == len(winners[1]):
            fail("no unique majority LICENSE-APACHE among %d "
                 "locked copies; refusing to pick a shared grant "
                 "text" % len(donors))
        shared = winners[0][0]
        if b"Apache License" not in shared \
                or b"Version 2.0" not in shared:
            fail("shared LICENSE-APACHE is not the Apache-2.0 "
                 "grant text")
        print("package-tarball: shared grant text wins %d of %d "
              "locked LICENSE-APACHE copies"
              % (len(winners[0]), len(donors)))
    sources = {}
    for record in crates + ebpf_crates:
        name, version = record["name"], record["version"]
        for field in (name, version):
            if not re.fullmatch(r"[A-Za-z0-9_.\-]+", field or ""):
                fail("unsafe crate identity for staging: %r %r"
                     % (name, version))
        root = roots[(name, version)]
        leaf = "%s-%s" % (name, version)
        dest_dir = os.path.join(dest_root, leaf)
        if not contained(dest_dir, dest_root):
            fail("crate text staging escapes: %s" % leaf)
        # Both closures can hold the same crate (same locked
        # root, verified at the merge): re-staging writes the
        # identical bytes the byte check below re-verifies.
        try:
            os.makedirs(dest_dir, exist_ok=True)
        except OSError as exc:
            fail("crate text staging setup failed: %s" % exc)
        texts = []
        for text in crate_text_files(root):
            if "/" in text or text in (".", ".."):
                fail("unsafe crate text name: %s" % text)
            source = os.path.join(root, text)
            try:
                with open(source, "rb") as handle:
                    data = handle.read()
            except OSError as exc:
                fail("cannot read crate text %s: %s" % (source, exc))
            if not data:
                fail("empty crate text: %s" % source)
            if len(data) > CRATE_TEXT_MAX_BYTES:
                fail("oversize crate text: %s" % source)
            staged_rel = "licenses/crates/%s/%s" % (leaf, text)
            dest = os.path.join(dest_dir, text)
            if not contained(dest, dest_root):
                fail("crate text staging escapes: %s" % staged_rel)
            with open(dest, "wb") as handle:
                handle.write(data)
            texts.append(staged_rel)
            sources[staged_rel] = os.path.realpath(source)
        record["fallback"] = False
        if not texts:
            if shared is None or not apache_alternative(
                    record["license"]):
                fail("crate %s %s ships no license text and "
                     "offers no Apache-2.0 alternative "
                     "(locked sources at %s)"
                     % (name, version, root))
            staged_rel = "licenses/crates/%s/LICENSE-APACHE" % leaf
            dest = os.path.join(dest_dir, "LICENSE-APACHE")
            if not contained(dest, dest_root):
                fail("crate text staging escapes: %s" % staged_rel)
            with open(dest, "wb") as handle:
                handle.write(shared)
            # No single source file to re-verify later: the
            # shared bytes are pinned here, and the staged-tree
            # walk plus archive-time re-read cover them after.
            if sha256_file(dest) != hashlib.sha256(shared) \
                    .hexdigest():
                fail("shared grant text mis-staged: %s" % staged_rel)
            texts.append(staged_rel)
            record["fallback"] = True
            print("package-tarball: %s %s has no locked notice "
                  "file; staged the shared Apache-2.0 grant "
                  "under its %s alternative"
                  % (name, version, record["license"]))
        record["texts"] = texts
    return sources


def notices_text(version, lock_sha, ebpf_lock_sha, crates,
                 ebpf_crates):
    """Generated THIRD-PARTY-NOTICES.md for the Rust bundle."""
    lines = [
        "<!-- SPDX-License-Identifier: GPL-3.0-or-later -->",
        "# Third-party notices (memveil %s, Rust userspace)" % version,
        "",
        "This bundle redistributes the following third-party",
        "components alongside MemVeil's own files (whose texts",
        "are `LICENSE` and `LICENSES/`). All paths below are",
        "bundle-relative.",
        "",
        "No vendored or patched Rust dependencies: every Rust",
        "crate below comes from the crates.io registry pinned by",
        "`Cargo.lock` (sha256 %s) and" % lock_sha,
        "`crates/ebpf/Cargo.lock` (sha256 %s)." % ebpf_lock_sha,
        "`bin/memveil` is one static executable; no shared",
        "library ships.",
        "",
        "Rust target runtime (linked into `bin/memveil`):",
        "",
    ]
    for record in STATIC_RUNTIME:
        lines.append("- %s %s (%s)" % (
            record["name"], record["version"], record["license"]))
    lines += [
        "",
        "Their texts and sources are in `licenses/toolchain/`; the",
        "GCC objects also use `licenses/GPL-3.0.txt` and",
        "`licenses/RUNTIME.LIBRARY.EXCEPTION`.",
        "",
        "Statically linked Rust crates (compiled into `bin/memveil`):",
        "",
    ]
    for record in crates:
        lines.append("- %s %s (%s)" % (
            record["name"], record["version"], record["license"]))
        lines.append("  source: %s" % (record["source"] or "NOASSERTION"))
        for text in record["texts"]:
            lines.append("  text: `%s`" % text)
        if record.get("fallback"):
            lines.append("  no notice file in the locked sources; "
                         "redistributed under the Apache-2.0 "
                         "alternative (shared standard grant text, "
                         "the most common locked LICENSE-APACHE "
                         "bytes, verified at package time)")
    lines += [
        "",
        "Statically linked eBPF crates (compiled into `bpf/*.bpf.o`):",
        "",
    ]
    for record in ebpf_crates:
        lines.append("- %s %s (%s)" % (
            record["name"], record["version"], record["license"]))
        lines.append("  source: %s" % (record["source"] or "NOASSERTION"))
        for text in record["texts"]:
            lines.append("  text: `%s`" % text)
        if record.get("fallback"):
            lines.append("  no notice file in the locked sources; "
                         "redistributed under the Apache-2.0 "
                         "alternative (shared standard grant text, "
                         "the most common locked LICENSE-APACHE "
                         "bytes, verified at package time)")
    lines += [
        "",
        "License texts: `LICENSE`, `LICENSES/` (MemVeil);",
        "`licenses/GPL-3.0.txt`, `licenses/toolchain/` and",
        "`licenses/RUNTIME.LIBRARY.EXCEPTION` (target runtime);",
        "`licenses/crates/<name>-<version>/` holds each linked",
        "crate's notice files staged from the locked crates.io",
        "sources above (byte-verified at package time). The",
        "manifest's `cargo.crates` / `cargo.ebpf_crates` records",
        "bind each crate to its staged texts.",
        "",
    ]
    return "\n".join(lines)


def _drop_path(path):
    """Best-effort removal of one scratch path, file or dir."""
    try:
        if os.path.islink(path):
            os.unlink(path)
        elif os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
        elif os.path.lexists(path):
            os.remove(path)
    except OSError:
        pass


class _RestoreFailed(OSError):
    """A rollback restore failed; recovery state is preserved."""


def _restore_or_raise(live, trash):
    """Restore moved-aside finals; raise _RestoreFailed."""
    if os.path.lexists(trash) and not os.path.lexists(live):
        try:
            os.rename(trash, live)
        except OSError as exc:
            raise _RestoreFailed(
                "restore %s failed: %s" % (live, exc))


def _drop_path_checked(path):
    """Drop one scratch path; True when it is gone."""
    _drop_path(path)
    return not os.path.lexists(path)


def _drop_temps_unless_preserved(preserve, staged, tmptar):
    """Drop publish scratch unless recovery preserved state.

    Staged and the temp archive are disambiguating evidence
    for the swap branch, not just scratch: dropping them
    after a failed recovery would let a retry misread a
    `swap` marker with restored finals as a staged-absent
    NEW state and delete the only OLD copies. A preserved
    run keeps them for the operator (and the retry); the
    next staging setup wipes them after its own recovery.
    """
    if preserve:
        return
    for path in (staged, tmptar):
        if path is not None:
            _drop_path(path)


def _publish_swap(staged, tmptar, final, tarball, trash,
                  trashtar, marker):
    """Validated staging becomes the live tag outputs.

    The intent marker goes first so crash recovery can
    distinguish an in-flight swap from stale temps. Then
    the directory swap with the old finals moved aside,
    the old tarball moved aside, and the atomic tarball
    replace. Any failure rolls back to priors (or to no
    finals on first publish) and raises; a failed restore
    raises _RestoreFailed with all recovery state kept.
    The caller removes the marker after post-verification.
    """
    try:
        with open(marker, "wb") as handle:
            handle.write(b"swap\n")
    except OSError:
        _drop_path(marker)
        raise
    if os.path.lexists(final):
        try:
            os.rename(final, trash)
        except OSError:
            _drop_path(marker)
            raise
    try:
        os.rename(staged, final)
    except OSError:
        _restore_or_raise(final, trash)
        _drop_path(marker)
        raise
    if os.path.lexists(tarball):
        try:
            os.rename(tarball, trashtar)
        except OSError:
            _rollback_dir_only(final, trash, marker)
            raise
    try:
        os.replace(tmptar, tarball)
    except OSError:
        # A hand-rolled drop/restore here cannot fail safe: a
        # stuck dir drop would skip the dir restore, restore
        # the tarball side, clear the marker, and leave a
        # mixed live pair while recovery deletes the moved-aside
        # old dir as stale; a stuck marker drop would leave an
        # ambiguous `swap` marker that recovery misreads. The
        # full rollback records phase bits first and checks
        # every drop, so either failure raises _RestoreFailed
        # with recovery state kept instead.
        _rollback_publish(final, tarball, trash, trashtar,
                          marker)
        raise


def _write_marker(marker, content):
    """Marker write; True on success, False on failure."""
    try:
        with open(marker, "wb") as handle:
            handle.write(content)
    except OSError:
        return False
    return True


def _read_marker(marker):
    """Marker content, or None when missing/unreadable/unknown."""
    try:
        with open(marker, "rb") as handle:
            content = handle.read()
    except OSError:
        return None
    if content in (b"swap\n", b"kept\n", b"restoring\n") \
            or (content.startswith(b"rollback:")
                and content[9:10] in (b"0", b"1")
                and content[10:11] in (b"0", b"1")
                and content[11:] == b"\n") \
            or (content.startswith(b"rollback-dir:")
                and content[13:14] in (b"0", b"1")
                and content[14:] == b"\n"):
        return content
    return None


def _rollback_publish(final, tarball, trash, trashtar,
                      marker):
    """Undo a swapped-but-unverified publish.

    Records entry trash presence in the marker, then drops
    the new pair and restores both moved-aside finals;
    raises _RestoreFailed with recovery state kept when a
    restore fails. First-publish failures simply leave no
    finals. A failed marker rewrite aborts loudly before
    touching anything: the pre-rollback state still
    resolves under the old marker.
    """
    have_trash = os.path.lexists(trash)
    have_trashtar = os.path.lexists(trashtar)
    if not _write_marker(
            marker,
            ("rollback:%d%d\n" % (have_trash,
                                 have_trashtar)).encode()):
        raise _RestoreFailed("cannot record rollback phase")
    if not _drop_path_checked(final) \
            or not _drop_path_checked(tarball):
        raise _RestoreFailed("cannot drop swapped finals")
    _restore_or_raise(final, trash)
    _restore_or_raise(tarball, trashtar)
    _drop_path(marker)


def _rollback_dir_only(final, trash, marker):
    """Undo a failed tarball backup: dir side only.

    The tarball was never touched (its backup rename is
    what failed), so it always stays. Records its own
    marker content for the same reason as the full
    rollback. Raises _RestoreFailed with state kept when
    the restore fails.
    """
    t0 = os.path.lexists(trash)
    if not _write_marker(
            marker, ("rollback-dir:%d\n" % t0).encode()):
        raise _RestoreFailed("cannot record rollback phase")
    if not _drop_path_checked(final):
        raise _RestoreFailed("cannot drop swapped dir")
    if t0:
        _restore_or_raise(final, trash)
    _drop_path(marker)


def _rollback_or_preserve(final, tarball, trash, trashtar,
                          marker):
    """Roll back, preserving loudly when unrestorable.

    Returns True when the caller must keep trash, tarball
    trash, and the marker instead of cleaning them.
    """
    try:
        _rollback_publish(final, tarball, trash, trashtar,
                          marker)
    except _RestoreFailed as exc:
        _write_marker(marker, b"kept\n")
        print("package-tarball: %s; recovery state kept"
              % exc, file=sys.stderr)
        return True
    return False


def _recover_crashed_swap(staged, tmptar, final, tarball,
                          trash, trashtar, marker):
    """Roll back a crashed swap; clean stale temps otherwise.

    Marker states drive the decision. No marker: only stale
    temps exist (a trash without a marker is
    verified-publish leftovers, since every swap writes the
    marker first). `kept`: a previous restore failed;
    refuse loudly touching nothing. `rollback:T0H0`: a full
    rollback was mid-flight; each side drops only when its
    entry trash bit is set and the trash is still present
    (pre-drop means NEW), keeps when the bit is set but the
    trash is consumed (already restored means OLD), and
    drops unconditionally when the bit is clear (no priors
    ever existed), then restores and cleans.
    `rollback-dir:T0`: same for the directory side only;
    the tarball always stays (its backup is what failed).
    `restoring`: drops already ran; restores only, so a
    retry can never delete a restored final. `swap` with
    staged present: the directory rename never ran (restore
    a moved-aside trash, drop the marker first, then the
    rest). `swap` with staged absent: it ran; drop the new
    dir unconditionally (a live final here is always NEW —
    no restore runs under `swap` with staged absent), drop
    the tarball unless tarball-present without trashtar and
    with tmptar proves it is still OLD, record `restoring`,
    then restore.
    Unknown marker content with staged present takes the
    staged path (finals untouched); without staged it
    refuses like `kept`. Every drop that gates a state
    transition is checked; a stuck drop refuses loudly
    instead of continuing into an inconsistent state.
    """
    if not os.path.lexists(marker):
        _drop_path(tmptar)
        _drop_path(trash)
        _drop_path(trashtar)
        return
    content = _read_marker(marker)
    if content == b"kept\n" or (
            content is None and not os.path.lexists(staged)):
        fail("previous run left unrestorable state; inspect "
             "trash in %s" % os.path.dirname(marker))
    if content is not None \
            and content.startswith(b"rollback-dir:"):
        t0 = content[13:14] == b"1"
        if (t0 and os.path.lexists(trash)) or not t0:
            if not _drop_path_checked(final):
                fail("crashed-swap rollback failed: "
                     "cannot drop swapped dir")
        if t0:
            _restore_single(final, trash)
        _drop_path(tmptar)
        _drop_path(marker)
        return
    if content is not None and content.startswith(b"rollback:"):
        entry_trash = content[9:10] == b"1"
        entry_trashtar = content[10:11] == b"1"
        if ((entry_trash and os.path.lexists(trash))
                or not entry_trash) \
                and not _drop_path_checked(final):
            fail("crashed-swap rollback failed: "
                 "cannot drop swapped dir")
        if ((entry_trashtar and os.path.lexists(trashtar))
                or not entry_trashtar) \
                and not _drop_path_checked(tarball):
            fail("crashed-swap rollback failed: "
                 "cannot drop swapped tarball")
        _restore_pair(final, trash, tarball, trashtar)
        _drop_path(tmptar)
        _drop_path(marker)
        return
    if content == b"restoring\n":
        # Restores only: the drops that selected them already
        # ran, so repeating any drop could delete a restored
        # final. Conditional renames make retries idempotent.
        _restore_pair(final, trash, tarball, trashtar)
        _drop_path(tmptar)
        _drop_path(marker)
        return
    if os.path.lexists(staged):
        if os.path.lexists(trash) \
                and not os.path.lexists(final):
            try:
                os.rename(trash, final)
            except OSError as exc:
                fail("crashed-swap rollback failed: %s" % exc)
        # Marker first: a crash hereafter retries the
        # idempotent stale-clean (which keeps finals) instead
        # of re-entering this branch with consumed evidence.
        # Refuse without touching anything when it sticks.
        if not _drop_path_checked(marker):
            fail("crashed-swap rollback failed: "
                 "cannot clear swap marker")
        _drop_path(staged)
        _drop_path(tmptar)
        return
    # No keep rule for the dir: only the swap writes `swap`,
    # staged-absent proves the dir rename ran, and no restore
    # runs under `swap` with staged absent (the staged-rename
    # failure restores with staged present; the rollback
    # helpers overwrite the marker first) — so a live final
    # here is always NEW. A trash-absent plus trashtar-present
    # keep would misread an archive-only crash (no prior dir,
    # tarball backed up) and leave a mixed NEW-dir/OLD-tarball
    # pair.
    have_trashtar = os.path.lexists(trashtar)
    have_tmptar = os.path.lexists(tmptar)
    if not _drop_path_checked(final):
        fail("crashed-swap rollback failed: "
             "cannot drop swapped dir")
    if have_trashtar or not have_tmptar:
        if not _drop_path_checked(tarball):
            fail("crashed-swap rollback failed: "
                 "cannot drop swapped tarball")
    if not _write_marker(marker, b"restoring\n"):
        fail("crashed-swap rollback failed: "
             "cannot record restore phase")
    _restore_pair(final, trash, tarball, trashtar)
    _drop_path(tmptar)
    _drop_path(marker)


def _restore_single(live, saved):
    """Restore one moved-aside final; fail loudly on error."""
    if os.path.lexists(saved) and not os.path.lexists(live):
        try:
            os.rename(saved, live)
        except OSError as exc:
            fail("crashed-swap rollback failed: %s" % exc)


def _restore_pair(final, trash, tarball, trashtar):
    """Restore moved-aside finals; fail loudly on error."""
    for live, saved in ((final, trash),
                        (tarball, trashtar)):
        if os.path.lexists(saved) \
                and not os.path.lexists(live):
            try:
                os.rename(saved, live)
            except OSError as exc:
                fail("crashed-swap rollback failed: %s" % exc)


def owns_git_root(path):
    """Require the source root to equal Git's top-level."""
    try:
        proc = run(["git", "-C", path, "rev-parse",
                    "--show-toplevel"])
    except FileNotFoundError:
        return False
    return (proc.returncode == 0 and bool(proc.stdout.strip())
            and os.path.realpath(proc.stdout.strip())
            == os.path.realpath(path))


def git_rev_or_none(path):
    if not owns_git_root(path):
        return None
    proc = run(["git", "-C", path, "rev-parse", "HEAD"])
    if proc.returncode != 0:
        return None
    return proc.stdout.strip()


def git_clean(path):
    if not owns_git_root(path):
        fail("cannot inspect owning Git tree at %s" % path)
    proc = run(["git", "-C", path, "status", "--porcelain"])
    if proc.returncode != 0:
        fail("cannot inspect %s" % path)
    return proc.stdout.strip() == ""


def main(argv):
    out_dir = None
    tag = None
    root_opt = None
    binary_opt = None
    bpf_opt = None
    build = False
    args = list(argv)
    while args:
        opt = args.pop(0)
        if opt in ("--help", "-h"):
            print(__doc__)
            return 0
        if opt == "--out" and args:
            out_dir = args.pop(0)
            continue
        if opt == "--tag" and args:
            tag = args.pop(0)
            continue
        if opt == "--root" and args:
            root_opt = args.pop(0)
            continue
        if opt == "--binary" and args:
            binary_opt = args.pop(0)
            continue
        if opt == "--bpf-dir" and args:
            bpf_opt = args.pop(0)
            continue
        if opt == "--build":
            build = True
            continue
        fail("unknown option: %s" % opt)
    # Only --build from the input root with no prebuilt
    # overrides builds the engine and BPF objects in-flow;
    # development --binary runs record built_from_source False.
    built_from_source = build and binary_opt is None \
        and bpf_opt is None
    if tag is not None:
        try:
            validate_tag(tag)
        except ValueError as err:
            fail(str(err))
    root = resolve_root(root_opt)
    if out_dir is None:
        out_dir = os.path.join(root, "dist")
    packaging_tools = {}
    for name in ("readelf",):
        tool = shutil.which(name)
        if tool is None:
            fail("required packaging tool missing: " + name)
        result = run([tool, "--version"])
        if result.returncode != 0:
            fail("packaging tool version failed: " + name)
        packaging_tools[name] = {
            "version": result.stdout.splitlines()[0],
            "sha256": sha256_file(tool)}
    staged = None
    fresh_target = None
    tmptar = None
    trash = None
    trashtar = None
    marker = None
    preserve_trash = False
    final = None
    tarball = None
    # Deferred replacement with a swap-intent marker. Crash
    # recovery runs before staging setup and rolls back iff
    # the marker is present; pre-swap failures clean temps
    # and leave previous finals untouched, so a failed
    # rebuild never deletes a valid bundle. Post-swap
    # verification failures roll back to priors loudly. A
    # failed restore preserves all recovery state and fails
    # loudly instead of deleting the only old directory.
    try:
        memveil_rev = git_rev_or_none(root)
        if memveil_rev is not None:
            if not git_clean(root):
                fail("worktree has uncommitted changes; commit first")
            clean_tree = True
        else:
            # Git-free source export: no commit identity to record
            # and no worktree state to enforce. The manifest says
            # "export" so nobody mistakes this for a commit-anchored
            # build, and tarball mtimes fall back to the youngest
            # staged file instead of the commit clock.
            memveil_rev = "export"
            # No receipt is recorded below, so no clean_tree
            # claim is made: the export cleanliness value
            # stays false by absence.
            clean_tree = False
            print("package-tarball: git-free export; "
                  "revision recorded as export")
        rust_dir = root
        cargo_version, rustc_version = cargo_tool_versions(rust_dir)
        print("package-tarball: cargo %s rustc %s (RUSTUP_TOOLCHAIN "
              "stripped)" % (cargo_version, rustc_version))
        if rustc_version != RUST_WITH_RUNTIME_NOTICES:
            fail("update packaging/portable for rustc %s"
                 % rustc_version)
        if build:
            fresh_target = fresh_target_dir()
        binary_input = resolve_binary(root, binary_opt, build,
                                      fresh_target)
        binary_input_sha = sha256_file(binary_input)
        if build:
            release_dir = os.path.dirname(binary_input)
        else:
            release_dir = os.path.join(
                resolve_target_dir(root), TARGET, "release")
        bpf_dir = resolve_bpf_dir(release_dir, bpf_opt)
        bpf_inputs = {}
        for channel, shipped in CHANNELS:
            source = os.path.join(
                bpf_dir, "memveil-ebpf-" + channel)
            bpf_inputs[shipped] = (source, sha256_file(source))

        # The bpf/ inspection copies must be the exact bytes the
        # binary runs: --binary and --bpf-dir resolve
        # independently, so a stale or mixed pair would
        # otherwise ship a consistent manifest for probes
        # zero-config `record` never executes. Identity first:
        # each path must carry its own channel marker, so a
        # renamed same-build input refuses naming the
        # mistitled channel. The marker travels with the
        # bytes, so requiring marker == expected channel per
        # path closes the swap.
        check_bpf_markers(bpf_inputs)
        print("package-tarball: BPF inputs carry their channel markers")

        # Then the binding: each inspection input's digest must
        # equal the build-baked digest the binary dumps for its
        # channel — the hash of the exact bytes `embedded_object`
        # serves. An occurrence search cannot make this
        # distinction: correctly marked bytes planted in an
        # unused loadable section occur inside the mapped
        # ranges while the executable keeps running its
        # original copy. Anything else refuses here, before
        # staging.
        embedded = embedded_manifest(binary_input)
        expect = dict((shipped, channel)
                      for channel, shipped in CHANNELS)
        for shipped, (source, digest) in sorted(bpf_inputs.items()):
            if digest != embedded[expect[shipped]]:
                fail("binary %s does not embed the %s input "
                     "(%s sha256 %s): --binary and --bpf-dir "
                     "come from different builds"
                     % (binary_input, shipped, source, digest))
        print("package-tarball: BPF inspection digests match "
              "the embedded manifest")

        # The tag is fixed before any staging directory exists so
        # staging is tag-scoped: parallel runs for separate tags
        # never share a staging directory. A derived tag comes
        # from the validated input binary here; the staged copy
        # must report the same version below, or the run refuses.
        tag_derived = tag is None
        input_version = None
        if tag_derived:
            proc = run([binary_input, "version"])
            if proc.returncode != 0 \
                    or not proc.stdout.startswith("memveil-"):
                fail("bundle binary version check failed: %r"
                     % proc.stdout)
            input_version = proc.stdout.strip().split("-", 1)[1]
            tag = "memveil-" + input_version
            try:
                validate_tag(tag)
            except ValueError as err:
                fail(str(err))

        # Deferred replacement: previous finals stay live until
        # the new bundle validates and swaps. Crash recovery
        # runs here, before staging setup wipes its evidence.
        final = os.path.join(out_dir, tag)
        tarball = os.path.join(out_dir, tag + ".tar.gz")
        tmptar = os.path.join(out_dir, ".tmp-" + tag + ".tar.gz")
        trash = os.path.join(out_dir, ".trash-" + tag)
        trashtar = os.path.join(
            out_dir, ".trash-" + tag + ".tar.gz")
        marker = os.path.join(out_dir, ".swap-" + tag)
        staged = os.path.join(out_dir, ".stage-" + tag)
        if not contained(final, out_dir) \
                or os.path.realpath(final) == os.path.realpath(out_dir):
            fail("bundle target escapes output dir: %s" % tag)
        _recover_crashed_swap(staged, tmptar, final, tarball,
                              trash, trashtar, marker)
        # Cargo closure facts (offline, locked): the manifest and
        # the generated notices bind exactly these crates.
        lock_path = os.path.join(rust_dir, "Cargo.lock")
        ebpf_lock_path = os.path.join(
            rust_dir, "crates", "ebpf", "Cargo.lock")
        lock_sha = sha256_file(lock_path)
        ebpf_lock_sha = sha256_file(ebpf_lock_path)
        crates, crate_roots = third_party_crates(
            rust_dir, os.path.join(rust_dir, "Cargo.toml"),
            "memveil")
        ebpf_crates, ebpf_roots = third_party_crates(
            rust_dir,
            os.path.join(rust_dir, "crates", "ebpf", "Cargo.toml"),
            "memveil-ebpf")
        if not crates or not ebpf_crates:
            fail("empty Cargo closure; refusing a notice-less bundle")
        roots = dict(crate_roots)
        for key, ebpf_root in ebpf_roots.items():
            if key in roots and roots[key] != ebpf_root:
                fail("crate %s %s resolves to two source trees: "
                     "%s vs %s"
                     % (key[0], key[1], roots[key], ebpf_root))
            roots[key] = ebpf_root

        bindir = os.path.join(staged, "bin")
        shutil.rmtree(staged, ignore_errors=True)
        try:
            os.makedirs(bindir)
        except OSError as exc:
            fail("staging setup failed: %s" % exc)
        binary = os.path.join(bindir, "memveil")
        shutil.copy2(binary_input, binary)
        if sha256_file(binary) != binary_input_sha:
            fail("staged executable differs from its input")

        # One static program: checked on the bytes that ship.
        try:
            verify_static_elf(binary)
        except ValueError as err:
            fail(str(err))

        # Bundle version comes from the engine itself, never from
        # a duplicated string here. A derived tag came from the
        # input binary above, so the staged copy must agree.
        proc = run([binary, "version"])
        if proc.returncode != 0 or not proc.stdout.startswith("memveil-"):
            fail("bundle binary version check failed: %r" % proc.stdout)
        version = proc.stdout.strip().split("-", 1)[1]
        if tag_derived and version != input_version:
            fail("staged binary version %r differs from the input "
                 "version %r that named the tag"
                 % (version, input_version))

        for sub in ("bpf", "profiles", "docs", "examples"):
            os.makedirs(os.path.join(staged, sub))
        for shipped, (source, _digest) in sorted(bpf_inputs.items()):
            shutil.copy2(source, os.path.join(staged, "bpf", shipped))
        # Keep the same payload selection. A Git build stages
        # commit blobs, rather than copying whatever sits in the checkout.
        # A Git-free source export still has only its supplied file tree.
        expected_data = {}
        for source, target, include in (
                ("profiles", "profiles", include_profile),
                ("docs", "docs", lambda rel: rel.endswith(".md")),
                ("examples", "examples", None),
                ("LICENSES", "LICENSES", None),
                TOOLCHAIN_LICENSES + (None,)):
            dest = os.path.join(staged, *target.split("/"))
            if memveil_rev != "export":
                try:
                    roster = stage_tracked_tree(root, memveil_rev, source, dest, include=include)
                    expected_data.update((target + "/" + rel, digest)
                                         for rel, digest in roster.items())
                except (ValueError, subprocess.CalledProcessError) as err:
                    fail(str(err))
                continue
            origin = os.path.join(root, source)
            if include is None:
                shutil.copytree(origin, dest, dirs_exist_ok=True,
                                symlinks=(source == "examples"))
                continue
            for base, dirs, files in os.walk(origin):
                dirs.sort()
                for name in sorted(files):
                    src = os.path.join(base, name)
                    rel = os.path.relpath(src, origin)
                    if include(rel):
                        entry = os.path.join(dest, rel)
                        os.makedirs(os.path.dirname(entry), exist_ok=True)
                        shutil.copy2(src, entry)
        for name in ("quickstart.md", "support.md", "privacy.md"):
            if not os.path.isfile(os.path.join(staged, "docs", name)):
                fail("missing docs/%s" % name)
        try:
            for name in GNU_SCHEMAS:
                path, digest = stage_gnu_schema(root, memveil_rev, staged, name)
                expected_data[path] = digest
        except (ValueError, subprocess.CalledProcessError) as err:
            fail(str(err))
        for leaf in ("real-capture", "lifecycle-copy"):
            example = os.path.join(staged, "examples", leaf)
            for name in ("events.ndjson", "session.json"):
                src = os.path.join(example, name)
                if not os.path.isfile(src):
                    fail("missing %s" % src)
        policies = os.path.join(staged, "examples", "policies")
        if not os.path.isfile(os.path.join(policies, "README.md")):
            fail("missing %s" % os.path.join(policies, "README.md"))
        if not [name for name in sorted(os.listdir(policies))
                if name.endswith(".json")]:
            fail("no policy files under %s" % policies)
        # Exposure walkthroughs: the index plus one directory per
        # case, each carrying its worked policy. Cases ship no
        # captures by design, so the gate mirrors the policies
        # branch (index README plus README + policy.json per
        # case), never the capture branch; the whole tree ships
        # with its .md artifacts.
        exposure = os.path.join(staged, "examples", "exposure")
        if not os.path.isfile(os.path.join(exposure, "README.md")):
            fail("missing %s" % os.path.join(exposure, "README.md"))
        cases = sorted(name for name in os.listdir(exposure)
                       if os.path.isdir(os.path.join(exposure, name)))
        if not cases:
            fail("no exposure cases under %s" % exposure)
        for case in cases:
            case_dir = os.path.join(exposure, case)
            for name in ("README.md", "policy.json"):
                if not os.path.isfile(os.path.join(case_dir, name)):
                    fail("missing %s" % os.path.join(case_dir, name))
        # License texts: MemVeil's own plus the static runtime's.
        # A missing text fails the package.
        src = os.path.join(root, "LICENSE")
        if not os.path.isfile(src):
            fail("missing %s" % src)
        shutil.copy2(src, os.path.join(staged, "LICENSE"))
        own_licenses = os.path.join(staged, "LICENSES")
        for name in ("GPL-2.0-only.txt", "GPL-2.0-or-later.txt",
                     "GPL-2.0.txt"):
            if not os.path.isfile(os.path.join(own_licenses, name)):
                fail("missing LICENSES/%s" % name)
        license_sources = {}
        source_root, staged_root = TOOLCHAIN_LICENSES
        for name in sorted(os.listdir(os.path.join(
                staged, *staged_root.split("/")))):
            license_sources[staged_root + "/" + name] = os.path.join(
                os.path.realpath(root), *source_root.split("/"), name)
        for staged_rel, root_rel, want_sha in VENDORED_LICENSES:
            source = os.path.join(root, root_rel)
            if not os.path.isfile(source) or os.path.islink(source):
                fail("vendored license text missing: %s" % root_rel)
            if sha256_file(source) != want_sha:
                fail("vendored license text differs from its pin: %s"
                     % root_rel)
            shutil.copy2(source, os.path.join(staged, staged_rel))
            license_sources[staged_rel] = os.path.realpath(source)
        # Linked-crate notice files from the locked sources (MIT
        # `bytes` et al.): every Cargo closure record stages its
        # texts here, before the staged-tree walk below binds
        # them into the manifest.
        crate_text_sources = stage_crate_texts(
            staged, crates, ebpf_crates, roots)
        print("package-tarball: license texts staged")

        # Every staged copy must match the exact source bytes it
        # was copied from; a torn copy or a source changed under
        # staging fails here, before the manifest is written.
        # Maps staged rels to the source paths they must equal.
        expect = {}
        for shipped, (source, _digest) in bpf_inputs.items():
            expect["bpf/" + shipped] = source
        problems = []
        observed = {}
        for base, _dirs, files in os.walk(staged):
            for name in sorted(files):
                full = os.path.join(base, name)
                rel = os.path.relpath(full, staged).replace(os.sep, "/")
                if os.path.islink(full):
                    problems.append("staged path is a symlink: %s" % rel)
                    continue
                digest = sha256_file(full)
                observed[rel] = digest
        for rel, source in sorted(expect.items()):
            full = os.path.join(staged, *rel.split("/"))
            if not os.path.isfile(full) or os.path.islink(full):
                problems.append("staged copy missing: %s" % rel)
            elif sha256_file(full) != sha256_file(source):
                problems.append("staged copy differs from source: %s"
                                % rel)
        # The staged executable must equal the exact --binary bytes
        # validated above: compare the STAGED digest against the
        # PINNED validation-time digest, never against a fresh
        # read of the mutable --binary path. A staged-vs-source
        # re-read passes a source swapped between validation and
        # staging (both sides read the replacement) while the
        # pinned digest records the validated original: the
        # pinned digest is the single source of truth, so a
        # staged copy that differs from it refuses here.
        staged_binary_ok = True
        if not os.path.isfile(binary) or os.path.islink(binary):
            problems.append("staged copy missing: bin/memveil")
            staged_binary_ok = False
        elif observed.get("bin/memveil") != binary_input_sha:
            problems.append("staged executable differs from the "
                            "validated binary: bin/memveil")
            staged_binary_ok = False
        # The staged BPF inspection copies must equal the exact
        # bytes the binary embeds: compare the STAGED digests
        # against the executable's dumped manifest, never against
        # a fresh read of the mutable --bpf-dir path. The
        # staged-vs-source check above passes a source swapped
        # between validation and staging (both sides read the
        # replacement) while `embedded_bpf` below would record
        # the validated original: the executable is the single
        # source of truth, so a staged copy that differs from
        # its dumped digest refuses here, before finalizing.
        staged_channels = dict(
            (shipped, channel) for channel, shipped in CHANNELS)
        for shipped in sorted(staged_channels):
            rel = "bpf/" + shipped
            if observed.get(rel) != \
                    embedded[staged_channels[shipped]]:
                problems.append(
                    "staged BPF copy differs from the binary's "
                    "embedded manifest: %s" % rel)
        # The dumped manifest must describe the STAGED executable:
        # re-dump `--embedded-manifest` from the staged copy and
        # require the validation-time rows. The validation probe
        # executes the mutable --binary path while every other
        # validation read opens it, so a --binary replaced between
        # the validation hash and the probe (and restored before
        # staging) validates one binary's bytes against another's
        # manifest; only the staged executable re-dumping the same
        # rows proves the bundle binds a single binary. Anything
        # else refuses here, before finalizing. The re-dump runs
        # only a digest-verified staged binary: a mismatch or a
        # symlink recorded above already refuses below, and
        # probing it would execute bytes already deemed invalid.
        if staged_binary_ok:
            staged_embedded = embedded_manifest(binary)
            if staged_embedded != embedded:
                problems.append(
                    "staged executable dumps a different embedded "
                    "manifest than validated: bin/memveil")
        for rel, source in sorted(license_sources.items()):
            full = os.path.join(staged, *rel.split("/"))
            if sha256_file(full) != sha256_file(source):
                problems.append("staged license differs: %s" % rel)
        for rel, source in sorted(crate_text_sources.items()):
            full = os.path.join(staged, *rel.split("/"))
            if not os.path.isfile(full) or os.path.islink(full):
                problems.append("staged crate text missing: %s" % rel)
            elif sha256_file(full) != sha256_file(source):
                problems.append("staged crate text differs: %s" % rel)
        # Verify the same exact Git selection we staged; ignored local
        # material must not become required (or be read) on this pass.
        for rel, digest in expected_data.items():
            full = os.path.join(staged, *rel.split("/"))
            if not os.path.isfile(full) or os.path.islink(full):
                problems.append("expected data copy missing: %s" % rel)
            elif sha256_file(full) != digest:
                problems.append("staged data copy differs from source: %s" % rel)
        if memveil_rev == "export":
            # Git-free exports only have the supplied tree.
            for prefix in ("docs", "profiles", "examples", "LICENSES"):
                base = os.path.join(root, prefix)
                for current, _dirs, files in os.walk(base):
                    for name in sorted(files):
                        if prefix == "docs" and not name.endswith(".md"):
                            continue
                        if prefix == "profiles" and not (
                                name == "manifest.txt"
                                or name.endswith(".json")):
                            continue
                        src = os.path.join(current, name)
                        rel = prefix + "/" + os.path.relpath(
                            src, base).replace(os.sep, "/")
                        full = os.path.join(staged, *rel.split("/"))
                        if not os.path.isfile(full) or os.path.islink(full):
                            problems.append(
                                "expected tree copy missing: %s" % rel)
                        elif sha256_file(full) != sha256_file(src):
                            problems.append(
                                "staged copy differs from tree: %s" % rel)
        if sha256_file(os.path.join(staged, "LICENSE")) != \
                sha256_file(os.path.join(root, "LICENSE")):
            problems.append("staged LICENSE differs from tree")
        if problems:
            for problem in problems[:10]:
                print("package-tarball: %s" % problem, file=sys.stderr)
            fail("staged tree differs from its sources")
        print("package-tarball: staged tree matches its sources")

        # Refuse path substitutions before the manifest is written.
        if os.path.islink(staged):
            fail("staged root broke before the manifest")
        for base, dirs, files in os.walk(staged):
            for name in dirs + files:
                path = os.path.join(base, name)
                mode = os.lstat(path).st_mode
                if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                    fail("staged path broke before the manifest: " +
                         os.path.relpath(path, staged))
        for relative, digest in observed.items():
            path = os.path.join(staged, relative)
            if not os.path.isfile(path) or sha256_file(path) != digest:
                fail("staged file broke before the manifest: "
                     + relative)

        notices = notices_text(
            version, lock_sha, ebpf_lock_sha, crates, ebpf_crates)
        with open(os.path.join(staged, "THIRD-PARTY-NOTICES.md"),
                  "w", encoding="utf-8") as handle:
            handle.write(notices)
        observed["THIRD-PARTY-NOTICES.md"] = sha256_file(
            os.path.join(staged, "THIRD-PARTY-NOTICES.md"))

        # Build-time receipt: source C plus the tree inventory, the
        # probed tool versions, the engine/BPF output digests, the
        # build-time worktree cleanliness, and whether this run
        # built the engine and BPF objects from the input root
        # in-flow, recorded from the verified staging reads above
        # (never re-walked). Only --build from the input root
        # with no prebuilt overrides records built_from_source,
        # so stale prebuilt bytes repackaged with a fresh
        # receipt stay distinguishable. Git-free exports carry
        # no commit identity, so they record no receipt.
        build_receipt = None
        if memveil_rev != "export":
            _tree_entries, tree_digest = git_tree_inventory(
                root, memveil_rev)
            build_receipt = {
                "source_commit": memveil_rev,
                "inventory_sha256": tree_digest,
                "tools": {"cargo": cargo_version,
                          "rustc": rustc_version,
                          "bpf_linker": bpf_linker_version(rust_dir)},
                "outputs": {
                    "engine_sha256": observed["bin/memveil"],
                    "bpf": {shipped: observed["bpf/" + shipped]
                            for _channel, shipped in CHANNELS},
                },
                "clean_tree": clean_tree,
                "built_from_source": built_from_source,
            }

        # No `source_inventory` entry: the port-vs-retire record
        # for sources lives in the parity notes instead.
        manifest = {
            "bundle": tag,
            "qualification": "unqualified-local-build",
            "userspace_target": TARGET,
            "packaging_tools": packaging_tools,
            "engine_version": version,
            "memveil_revision": memveil_rev,
            "toolchain": {
                "cargo": {"version": cargo_version},
                "rustc": {"version": rustc_version},
            },
            "cargo": {
                "lock_sha256": lock_sha,
                "crates": crates,
                "ebpf_lock_sha256": ebpf_lock_sha,
                "ebpf_crates": ebpf_crates,
                "rustup_toolchain_env": "stripped",
            },
            "static_runtime": list(STATIC_RUNTIME),
            "runtime_licenses": {
                rel: {"sha256": sha256_file(os.path.join(staged, rel)),
                      "source": manifest_source(root, source)}
                for rel, source in sorted(license_sources.items())
            },
            "first_party": {
                "license_default": "GPL-3.0-or-later",
                "licenses": {
                    "GPL-2.0-only": "LICENSES/GPL-2.0-only.txt",
                    "GPL-2.0-or-later": "LICENSES/GPL-2.0-or-later.txt",
                    "GPL-3.0-or-later": "LICENSE",
                },
                "paths": {
                    "bpf/swiotlb_attempt.bpf.o": "GPL-2.0-only",
                    "bpf/swiotlb_lifecycle.bpf.o": "GPL-2.0-only",
                    "bpf/swiotlb_copy.bpf.o": "GPL-2.0-only",
                    "bpf/conversion_journal.bpf.o": "GPL-2.0-only",
                    "bpf/direct_map.bpf.o": "GPL-2.0-only",
                    "bpf/lifetimes.bpf.o": "GPL-2.0-only",
                    "bpf/dma.bpf.o": "GPL-2.0-only",
                    "bpf/shared_buffers.bpf.o": "GPL-2.0-only",
                    "bpf/host_ghcb.bpf.o": "GPL-2.0-only",
                    "bpf/host_tdx.bpf.o": "GPL-2.0-only",
                    "bpf/host_vmbus.bpf.o": "GPL-2.0-only",
                    "bpf/loss_check.bpf.o": "GPL-2.0-only",
                },
            },
            # Inspection-copy digests the binary itself dumps
            # for the bytes it embeds: `bpf/<name>` in files[]
            # must equal this entry (proven against the staged
            # bytes just above), so a manifest for the wrong
            # probes cannot validate. The executable is the
            # single source of truth — never a re-read of the
            # mutable --bpf-dir path.
            "embedded_bpf": {
                shipped: embedded[channel]
                for channel, shipped in CHANNELS
            },
            "files": {},
        }
        # Payload hashes come from the verification reads, never
        # from a live re-walk: bytes changed after verification
        # fail at archive time instead of shipping self-consistent.
        manifest["files"] = dict(observed)
        if build_receipt is not None:
            manifest["build_receipt"] = build_receipt
        manifest_text = json.dumps(
            manifest, indent=2, sort_keys=True) + "\n"
        manifest_bytes = manifest_text.encode("utf-8")
        with open(os.path.join(staged, "MANIFEST.json"), "w") as handle:
            handle.write(manifest_text)

        # The archive publishes the bundle: write it from the
        # staging directory first, then rename into place only
        # after the bytes hash. An archive-write failure leaves
        # neither a final bundle nor a partial tarball.
        if memveil_rev == "export":
            mtime = 0
            for base, _, files in os.walk(staged):
                for name in files:
                    stamp = int(os.path.getmtime(
                        os.path.join(base, name)))
                    if stamp > mtime:
                        mtime = stamp
        else:
            mtime = int(run(["git", "-C", root, "log", "-1",
                             "--format=%ct"]).stdout.strip())
        # Zero-mtime gzip header: "w:gz" stamps the current time,
        # which would make identical revisions hash differently.
        # Explicit directory members plus normalized modes keep
        # extraction identical on any umask (dirs 0755, files
        # 0644, executable bit kept). Every archived file binds to
        # its verified bytes as consumed: a change after
        # verification fails here instead of shipping.
        archived = set()
        written_digest = None
        try:
            with open(tmptar, "wb") as raw:
                wrapped = _HashingWriter(raw)
                gz = gzip.GzipFile(filename="", mode="wb",
                                   fileobj=wrapped, compresslevel=9,
                                   mtime=0)
                try:
                    with tarfile.open(fileobj=gz, mode="w") as tar:
                        for base, dirs, files in os.walk(staged):
                            dirs.sort()
                            rel = os.path.relpath(base, staged)
                            arcbase = tag if rel == "." else \
                                tag + "/" + rel.replace(os.sep, "/")
                            info = tar.gettarinfo(base, arcbase)
                            if not info.isdir():
                                fail("staged directory changed "
                                     "under archiving: %s" % arcbase)
                            info.mtime = mtime
                            info.uid = info.gid = 0
                            info.uname = info.gname = ""
                            info.mode = tar_member_mode(base, True)
                            tar.addfile(info)
                            for name in sorted(files):
                                full = os.path.join(base, name)
                                rel = os.path.relpath(
                                    full, staged).replace(
                                        os.sep, "/")
                                if os.path.islink(full):
                                    fail("staged file changed under "
                                         "archiving: %s" % rel)
                                try:
                                    with open(full, "rb") as handle:
                                        data = handle.read()
                                except OSError:
                                    fail("staged file vanished under "
                                         "archiving: %s" % rel)
                                if rel == "MANIFEST.json":
                                    match = data == manifest_bytes
                                else:
                                    want = observed.get(rel)
                                    match = want is not None and \
                                        hashlib.sha256(data) \
                                        .hexdigest() == want
                                if not match:
                                    fail("staged file changed under "
                                         "archiving: %s" % rel)
                                info = tar.gettarinfo(
                                    full, tag + "/" + rel)
                                if not info.isfile():
                                    fail("staged file changed under "
                                         "archiving: %s" % rel)
                                info.mtime = mtime
                                info.uid = info.gid = 0
                                info.uname = info.gname = ""
                                info.mode = tar_member_mode(
                                    full, False)
                                info.size = len(data)
                                tar.addfile(info, io.BytesIO(data))
                                archived.add(rel)
                finally:
                    gz.close()
                written_digest = wrapped.hexdigest()
        except OSError as exc:
            _drop_path(tmptar)
            fail("bundle archive failed: %s" % exc)
        expected = set(observed) | {"MANIFEST.json"}
        if archived != expected:
            fail("archived payload differs from verified "
                 "staging: missing=%s extra=%s"
                 % (sorted(expected - archived),
                    sorted(archived - expected)))
        # Hash before publication, swap, then re-hash, each
        # bound to the digest computed while writing the
        # verified archive: a swap at any point fails instead
        # of shipping. Pre-swap failures leave previous
        # finals untouched; post-swap verification failures
        # roll back to priors loudly.
        try:
            digest = sha256_file(tmptar)
        except OSError as exc:
            fail("bundle archive unreadable before publication: %s"
                 % exc)
        if digest != written_digest:
            fail("tarball changed after archiving")
        try:
            _publish_swap(staged, tmptar, final, tarball,
                          trash, trashtar, marker)
        except _RestoreFailed as exc:
            preserve_trash = True
            _write_marker(marker, b"kept\n")
            fail("bundle publication failed, recovery state "
                 "kept: %s" % exc)
        except OSError as exc:
            fail("bundle publication failed: %s" % exc)
        try:
            published = sha256_file(tarball)
        except OSError as exc:
            if _rollback_or_preserve(
                    final, tarball, trash, trashtar, marker):
                preserve_trash = True
            fail("published tarball unreadable: %s" % exc)
        if published != written_digest:
            if _rollback_or_preserve(
                    final, tarball, trash, trashtar, marker):
                preserve_trash = True
            fail("published tarball changed during publication")
        # Marker first, checked: a crash here rolls back
        # to priors (safe direction) instead of cementing or
        # erasing a verified publish. Refuse without touching
        # the backups when it sticks.
        if not _drop_path_checked(marker):
            fail("cannot clear swap marker; rolling back to "
                 "priors")
        _drop_path(trashtar)
        _drop_path(trash)
        print("package-tarball: %s" % tarball)
        print("package-tarball: sha256 %s" % digest)
        print("package-tarball: %d files, MANIFEST.json recorded" %
              len(manifest["files"]))
        return 0
    except BaseException:
        # A marker left behind means the swap never completed
        # verification: run the staged-aware recovery (rolls
        # back to priors, preserves loudly when
        # unrestorable). Verified publishes already removed
        # it. Preserve-first: a second fault mid-recovery
        # must not clean what the first left behind — that
        # includes staged/tmptar, which the swap branch
        # reads as evidence.
        if marker is not None:
            preserve_trash = True
            try:
                _recover_crashed_swap(
                    staged, tmptar, final, tarball, trash,
                    trashtar, marker)
            except SystemExit:
                _write_marker(marker, b"kept\n")
                raise
            preserve_trash = False
        raise
    finally:
        _drop_temps_unless_preserved(
            preserve_trash, staged, tmptar)
        if not preserve_trash:
            if trash is not None:
                _drop_path(trash)
            if trashtar is not None:
                _drop_path(trashtar)
            if marker is not None:
                _drop_path(marker)
        drop_target_dir(fresh_target)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
