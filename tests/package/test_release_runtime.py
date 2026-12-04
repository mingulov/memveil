# SPDX-License-Identifier: GPL-3.0-or-later

"""Release-runtime gate: the extracted bundle behaves.

Gap cases beyond the clean-room replay lane, all against the
extracted owner bundle: an absent BPF object and an unknown
--profile each refuse with exit 3 and no capture directory;
top replays offline; and the bundle's loader layout,
provenance, licenses, permissions, and tarball modes match the
manifest plus the packager's system allowlist.

Installed mapping: the built .deb/.rpm pair install exactly
the bundle files closure (extra/missing/tampered members
refuse), every re-homed packaging leg consumes the installed
paths and never rebuilds.

Environment: MV_VALID_EMPTY (optional, defaults to the
in-repo fixture). The behavioral tests use the newest tarball
the packaging suites built (run the cargo package_tarball
suite first); a missing tarball fails closed with the remedy.

Dropped from the Mojo-era file, with reasons: the replaced
bridge refusal (the Rust package has no dlopen bridge), the
runpath_abspaths unit (tools/package is gone; the Rust
loader_closure suite owns the guard), and the pixi-lock
provenance cross-check (no pixi lock on Rust main).
"""

import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

sys.path.insert(0, str(Path(__file__).resolve().parents[2]
                       / "tools"))

from sealed_fixture import dev_tarball

ROOT = Path(__file__).resolve().parents[2]
VALID_EMPTY = os.environ.get(
    "MV_VALID_EMPTY",
    str(ROOT / "tests" / "package" / "valid-empty"))

BPF_OBJECTS = ("swiotlb_attempt.bpf.o", "swiotlb_lifecycle.bpf.o",
               "swiotlb_copy.bpf.o", "conversion_journal.bpf.o")

REQUIRED_MEMBERS = ("bin/memveil",
                    "lib/memveil/libgcc_s.so.1",
                    "bpf/swiotlb_attempt.bpf.o",
                    "MANIFEST.json")


def load_tarball_tool():
    path = ROOT / "scripts" / "package-tarball.py"
    loader = importlib.util.spec_from_file_location(
        "mvpacktarball", path)
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


def load_deb_tool():
    path = ROOT / "scripts" / "package-deb.py"
    loader = importlib.util.spec_from_file_location(
        "mvpackdeb", path)
    module = importlib.util.module_from_spec(loader)
    loader.loader.exec_module(module)
    return module


PKG = load_tarball_tool()
DEBPKG = load_deb_tool()


@pytest.fixture(scope="module")
def bundle(tmp_path_factory):
    tarball = dev_tarball()
    dest = tmp_path_factory.mktemp("release")
    with tarfile.open(tarball, "r:gz") as tar:
        members = tar.getnames()
        assert len(members) > 10, "tarball looks empty"
        top = members[0].split("/")[0]
        assert all(m == top or m.startswith(top + "/")
                   for m in members), \
            "tarball must hold one top dir"
        tar.extractall(dest)
    root = dest / top
    for rel in REQUIRED_MEMBERS:
        assert (root / rel).exists(), "bundle lacks %s" % rel
    manifest = json.loads((root / "MANIFEST.json").read_text())
    return root, manifest


def run(*argv, **kwargs):
    kwargs.setdefault("timeout", 120)
    return subprocess.run(
        argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, **kwargs,
    )


def sha_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def test_absent_bpf_object_refused(bundle, tmp_path):
    root, _ = bundle
    trial = tmp_path / "noobj"
    shutil.copytree(root, trial)
    missing = trial / "bpf" / "swiotlb_attempt.bpf.o"
    missing.unlink()
    cap = tmp_path / "cap"
    proc = run(str(trial / "bin" / "memveil"), "record",
               "--output", str(cap),
               "--object", str(missing),
               "--duration", "1", cwd=str(tmp_path))
    assert proc.returncode == 3, proc.stderr
    assert "object unreadable" in proc.stderr, proc.stderr
    assert not cap.exists(), "refused record left a capture dir"


def test_unknown_profile_refused(bundle, tmp_path):
    root, _ = bundle
    cap = tmp_path / "cap"
    proc = run(str(root / "bin" / "memveil"), "record",
               "--output", str(cap),
               "--object",
               str(root / "bpf" / "swiotlb_attempt.bpf.o"),
               "--profile", "release-runtime-bogus-0",
               "--duration", "1", cwd=str(tmp_path))
    assert proc.returncode == 3, proc.stderr
    assert "unknown --profile" in proc.stderr, proc.stderr
    assert not cap.exists(), "refused record left a capture dir"


def test_top_replays_valid_empty(bundle):
    root, _ = bundle
    proc = run(str(root / "bin" / "memveil"), "top",
               "--interval", "1s", VALID_EMPTY)
    assert proc.returncode == 0, proc.stderr
    assert "--- refresh" in proc.stdout
    assert "bounce_attempts = 0" in proc.stdout


def needed(path):
    proc = run("readelf", "-d", str(path))
    assert proc.returncode == 0, proc.stderr
    names = []
    for line in proc.stdout.splitlines():
        if "(NEEDED)" in line and "[" in line:
            names.append(line.split("[")[1].split("]")[0])
    return names


def dynamic_strings(path):
    proc = run("readelf", "-d", str(path))
    assert proc.returncode == 0, proc.stderr
    return proc.stdout


def test_loader_layout(bundle):
    root, manifest = bundle
    binary = root / "bin" / "memveil"
    dyn = dynamic_strings(binary)
    assert "$ORIGIN/../lib/memveil" in dyn, dyn
    assert "Library runpath:" in dyn or \
        "Library rpath:" not in dyn, dyn
    for line in dyn.splitlines():
        if "Library runpath:" in line or \
                "Library rpath:" in line:
            segment = line.split("[", 1)[1].split("]", 1)[0]
            assert all(not entry or
                       entry.startswith("$ORIGIN")
                       for entry in segment.split(":")), dyn
    proc = run("readelf", "-h", str(binary))
    assert proc.returncode == 0
    assert "X86-64" in proc.stdout, proc.stdout
    shipped = {path.split("/")[-1]
               for path in manifest["files"]
               if path.startswith("lib/")}
    allow = set(PKG.SYSTEM_ALLOW)
    targets = [binary] + sorted(
        (root / "lib" / "memveil").glob("*.so*"))
    assert len(targets) > 1, "bundle ships no closure lib"
    for target in targets:
        for name in needed(target):
            assert name in shipped or name in allow, \
                "%s needs %s: outside closure" % (
                    target.name, name)


def test_runtime_provenance_pinned(bundle):
    root, manifest = bundle
    prov = manifest["runtime_provenance"]
    libs = sorted(
        "lib/memveil/%s" % path.name
        for path in (root / "lib" / "memveil").glob("*.so*"))
    assert libs, "bundle lib/ holds no closure library"
    assert sorted(prov) == libs, prov
    for rel in libs:
        record = prov[rel]
        digest = sha_file(root / rel)
        assert digest == record["staged_sha256"], rel
        assert digest == record["member_sha256"], rel
        assert digest == \
            record["pre_normalization_sha256"], rel
        assert digest == manifest["files"][rel], rel
        assert record["member"].startswith("usr/lib/"), rel
        assert record["provider"], rel
        assert record["provider_version"], rel
        assert record["license"], rel


def test_runtime_licenses_match(bundle):
    root, manifest = bundle
    texts = manifest["runtime_licenses"]
    assert sorted(texts) == [
        "licenses/GPL-3.0.txt",
        "licenses/RUNTIME.LIBRARY.EXCEPTION",
    ], texts
    for rel, record in texts.items():
        digest = sha_file(root / rel)
        assert digest == record["sha256"], rel
        assert digest == manifest["files"][rel], rel


def test_permissions(bundle):
    root, _ = bundle
    binary = root / "bin" / "memveil"
    mode = os.stat(binary).st_mode
    assert mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH), \
        "bin/memveil is not executable"
    bad = []
    for base, _, files in os.walk(root):
        for name in files:
            full = os.path.join(base, name)
            mode = os.stat(full).st_mode
            if mode & stat.S_IWOTH or mode & (
                    stat.S_ISUID | stat.S_ISGID):
                bad.append(os.path.relpath(full, root))
    assert not bad, "; ".join(bad[:5])


def test_tar_members_normalized_modes():
    # The tarball carries explicit directory members (0755) and
    # normalized file modes (0644, executable bit kept), never
    # raw build-tree modes. Read the members themselves: the
    # extracted tree may mask modes through the umask.
    with tarfile.open(dev_tarball(), "r:gz") as tar:
        members = tar.getmembers()
    assert members, "tarball has no members"
    top = members[0].name.split("/")[0]
    dirs = [m for m in members if m.isdir()]
    assert dirs, "tarball must carry explicit directory members"
    assert any(m.name == top for m in dirs), \
        "tarball lacks top dir member %s" % top
    for member in dirs:
        assert stat.S_IMODE(member.mode) == 0o755, \
            "%s mode %o, want 755" % (member.name, member.mode)
    files = [m for m in members if m.isfile()]
    assert files, "tarball has no file members"
    binary = top + "/bin/memveil"
    assert any(m.name == binary for m in files), \
        "tarball lacks %s" % binary
    for member in files:
        mode = stat.S_IMODE(member.mode)
        if member.name == binary:
            assert mode == 0o755, \
                "%s mode %o, want 755" % (member.name, mode)
        else:
            assert mode in (0o644, 0o755), \
                "%s mode %o, want 644 or 755" % (
                    member.name, mode)


def test_bare_env_record_fails_past_discovery(bundle, tmp_path):
    # Zero-config: bundled record with an empty environment and
    # no --object must resolve the bundled objects. It then
    # refuses at a later gate (this host lacks readable
    # tracefs) or, on a qualified host, captures; it must never
    # fail discovery itself. Exit/capture accounting matches the
    # install-journey record probe exactly.
    root, _ = bundle
    cap = tmp_path / "cap"
    proc = run(str(root / "bin" / "memveil"), "record",
               "--output", str(cap),
               "--duration", "1", cwd=str(tmp_path), env={})
    for missing in ("no bridge", "no object", "missing --object",
                    "cannot load profiles",
                    "cannot resolve profiles"):
        assert missing not in proc.stderr, proc.stderr
    assert proc.returncode in (0, 3, 4), proc.stderr
    if proc.returncode == 3:
        assert proc.stderr.strip(), \
            "refusal needs a diagnostic"
        assert not cap.exists(), \
            "refused record left a capture dir"
    else:
        assert cap.exists(), \
            "exit %d left no capture dir" % proc.returncode


def _extract_deb(deb, dest):
    assert shutil.which("dpkg-deb"), \
        "installed mapping requires dpkg-deb on PATH"
    proc = run("dpkg-deb", "-x", str(deb), str(dest))
    assert proc.returncode == 0, proc.stderr
    return dest


def _extract_rpm(rpm, dest):
    assert shutil.which("rpm2cpio"), \
        "installed mapping requires rpm2cpio on PATH"
    assert shutil.which("cpio"), \
        "installed mapping requires cpio on PATH"
    dump = subprocess.run(
        ["rpm2cpio", str(rpm)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert dump.returncode == 0, dump.stderr.decode()
    proc = subprocess.run(
        ["cpio", "-idm", "--quiet"], input=dump.stdout,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=str(dest))
    assert proc.returncode == 0, proc.stderr.decode()
    return dest


def _installed_set(root):
    # Symlinks enumerate first-class as "path -> target"
    # (never skipped): any alias outside the expected set
    # shows up in the set difference.
    found = set()
    for base, dirs, files in os.walk(root):
        for name in files:
            full = os.path.join(base, name)
            rel = os.path.relpath(full, root).replace(
                os.sep, "/")
            if os.path.islink(full):
                found.add(rel + " -> " + os.readlink(full))
            else:
                found.add(rel)
        for name in dirs:
            full = os.path.join(base, name)
            if os.path.islink(full):
                found.add(os.path.relpath(
                    full, root).replace(os.sep, "/")
                    + " -> " + os.readlink(full))
    return found
    # live scoping, while added files and aliases under
    # owned paths refuse. Staging keeps refusing the
    # unrelated binary, proving the flag.
    members = {
        "bin/memveil": b"live binary\n",
        "lib/memveil/libx.so.1": b"live lib\n",
        "bpf/o.bpf.o": b"live object\n",
        "profiles/p.json": b"{}\n",
        "docs/d.md": b"# live\n",
    }
    manifest = {"files": {
        name: hashlib.sha256(data).hexdigest()
        for name, data in members.items()}}
    root = tmp_path / "live-root"
    for name, data in members.items():
        dest = root / DEBPKG.installed_file_path(name)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    (root / "usr/bin/unrelated-system-binary").write_bytes(
        b"not ours\n")
    DEBPKG.verify_installed(str(root), manifest, live=True)
    alias = root / "usr/lib/memveil/alias.so"
    alias.symlink_to("nowhere-live-target")
    with pytest.raises(ValueError, match="alias.so"):
        DEBPKG.verify_installed(str(root), manifest, live=True)
    with pytest.raises(ValueError,
                       match="nowhere-live-target"):
        DEBPKG.verify_installed(str(root), manifest, live=True)
    alias.unlink()
    DEBPKG.verify_installed(str(root), manifest, live=True)
    smuggled = root / "usr/share/memveil/profiles/smuggled.json"
    smuggled.write_text("{}\n")
    with pytest.raises(ValueError, match="smuggled"):
        DEBPKG.verify_installed(str(root), manifest, live=True)
    smuggled.unlink()
    with pytest.raises(
            ValueError, match="unrelated-system-binary"):
        DEBPKG.verify_installed(str(root), manifest)


def test_installed_closure_refuses_symlink_at_sweep_root(tmp_path):
    # A symlink AT an owned root (not under it) redirects
    # the whole subtree the sweep walks while every mapped
    # leaf still resolves through it: the roots themselves
    # must lstat as non-links, in both scopings.
    members = {
        "bin/memveil": b"live binary\n",
        "lib/memveil/libx.so.1": b"live lib\n",
        "bpf/o.bpf.o": b"live object\n",
        "profiles/p.json": b"{}\n",
        "docs/d.md": b"# live\n",
    }
    manifest = {"files": {
        name: hashlib.sha256(data).hexdigest()
        for name, data in members.items()}}
    root = tmp_path / "live-root"
    for name, data in members.items():
        dest = root / DEBPKG.installed_file_path(name)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
    DEBPKG.verify_installed(str(root), manifest, live=True)
    DEBPKG.verify_installed(str(root), manifest)
    shadow = tmp_path / "shadow"
    shutil.move(str(root / "usr/lib/memveil"), str(shadow))
    (root / "usr/lib/memveil").symlink_to(
        shadow, target_is_directory=True)
    with pytest.raises(ValueError, match="alias"):
        DEBPKG.verify_installed(str(root), manifest, live=True)
    with pytest.raises(ValueError, match="usr/lib/memveil"):
        DEBPKG.verify_installed(str(root), manifest)
    (root / "usr/lib/memveil").unlink()
    shutil.move(str(shadow), str(root / "usr/lib/memveil"))
    DEBPKG.verify_installed(str(root), manifest, live=True)
    DEBPKG.verify_installed(str(root), manifest)
    # A link above the owned root redirects the same way.
    ancestor_shadow = tmp_path / "ancestor-shadow"
    shutil.move(str(root / "usr/lib"), str(ancestor_shadow))
    (root / "usr/lib").symlink_to(
        ancestor_shadow, target_is_directory=True)
    with pytest.raises(ValueError, match="usr/lib"):
        DEBPKG.verify_installed(str(root), manifest, live=True)
    (root / "usr/lib").unlink()
    shutil.move(str(ancestor_shadow), str(root / "usr/lib"))
    DEBPKG.verify_installed(str(root), manifest, live=True)


