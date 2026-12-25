# SPDX-License-Identifier: GPL-3.0-or-later
"""What scripts/package.py writes: the same static program in every file.

install_matrix.sh installs the files; here they are only opened. Needs
MEMVEIL_BIN with a static program that names no path of this machine, as
`scripts/package.py --build` leaves it, and dpkg-deb, rpmbuild, rpm2cpio.
"""

import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

import pytest

from support import links
from support.program import PROGRAM

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/package.py"
VERSION = tomllib.loads(
    (ROOT / "Cargo.toml").read_text())["package"]["version"]
STATIC = "memveil-%s-linux-x86_64-musl" % VERSION

spec = importlib.util.spec_from_file_location("package", SCRIPT)
tools = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tools)


def run(*args, **kwargs):
    return subprocess.run([str(arg) for arg in args], check=True,
                          stdout=subprocess.PIPE, **kwargs).stdout


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def tree(root):
    """Path to (mode, hash) of every file below a directory."""
    return {str(path.relative_to(root)): (path.stat().st_mode & 0o7777,
                                          sha(path))
            for path in sorted(root.rglob("*")) if path.is_file()}


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    """The release files, and what is in the archive, the DEB and the RPM."""
    top = tmp_path_factory.mktemp("package")
    out = top / "out"
    run(sys.executable, SCRIPT, "--out", out, "--program", PROGRAM)
    [deb], [rpm] = out.glob("*.deb"), out.glob("*.rpm")
    with tarfile.open(out / (STATIC + ".tar.gz")) as tar:
        tar.extractall(top, filter="fully_trusted")
    run("dpkg-deb", "-x", deb, top / "deb")
    (top / "rpm").mkdir()
    with open(rpm, "rb") as package:
        cpio = run("rpm2cpio", stdin=package)
    # The package does not name the folders above its own, such as /usr.
    run("cpio", "-idm", "--quiet", cwd=top / "rpm", input=cpio, umask=0o022)
    return out, top / STATIC, top / "deb", top / "rpm"


def test_the_same_input_gives_the_same_files(made, tmp_path):
    old = os.umask(0o077)
    try:
        run(sys.executable, SCRIPT, "--out", tmp_path / "again",
            "--program", PROGRAM)
    finally:
        os.umask(old)
    assert {path.name: sha(path) for path in made[0].iterdir()} \
        == {path.name: sha(path) for path in (tmp_path / "again").iterdir()}


def test_the_release_rules_take_the_files(made):
    run(sys.executable, ROOT / "scripts/release-rules.py", "check-assets",
        VERSION, made[0])


def test_every_file_holds_the_one_program(made):
    out, archive, deb, rpm = made
    want = sha(PROGRAM)
    for path in (out / STATIC, archive / "bin/memveil",
                 deb / "usr/bin/memveil", rpm / "usr/bin/memveil"):
        assert sha(path) == want, path
        assert path.stat().st_mode & 0o7777 == 0o755, path
    for place in (archive, deb / tools.DOC, rpm / tools.DOC):
        build = json.loads((place / "BUILD.json").read_text())
        assert build["memveil_sha256"] == want
        assert build["version"] == VERSION


def test_nothing_has_a_special_mode_or_an_owner(made):
    out, archive, deb, rpm = made
    for root in (archive, deb, rpm):
        for path in root.rglob("*"):
            assert not path.is_symlink(), path
            want = (0o755,) if path.is_dir() else (0o644, 0o755)
            assert path.stat().st_mode & 0o7777 in want, path
    with tarfile.open(out / (STATIC + ".tar.gz")) as tar:
        for entry in tar:
            assert (entry.uid, entry.gid, entry.uname) == (0, 0, ""), entry
    [package] = out.glob("*.deb")
    for line in run("dpkg-deb", "-c", package, text=True).splitlines():
        assert " root/root " in line, line
    [package] = out.glob("*.rpm")
    owners = run("rpm", "-qp", "--qf", "[%{FILEUSERNAME}:%{FILEGROUPNAME}\n]",
                 package, text=True)
    assert set(owners.split()) == {"root:root"}


def test_the_archive_and_both_packages_hold_the_same(made):
    _, archive, deb, rpm = made
    deb, rpm, archive = tree(deb), tree(rpm), tree(archive)

    def plain(files):
        return {name: value for name, value in files.items()
                if not re.search(r"/man1/|/zsh/|changelog\.Debian", name)}

    assert plain(deb) == plain(rpm)
    for name, value in archive.items():
        if name.split("/")[0] in ("docs", "examples", "schemas"):
            assert rpm[tools.SHARE + "/" + name] == value, name
    repository = {str(path.relative_to(ROOT)): sha(path)
                  for part in ("docs", "examples", "schemas")
                  for path in tools.tracked(part)
                  if not str(path.relative_to(ROOT)).startswith("docs/dev/")}
    assert {name: value[1] for name, value in archive.items()
            if name.split("/")[0] in ("docs", "examples", "schemas")} \
        == repository
    assert sorted(name.rpartition("/")[2] for name in rpm if "/man1/" in name) \
        == sorted(name[4:] for name in archive if name.startswith("man/"))


def test_nothing_that_belongs_in_a_release_is_missing(made):
    _, archive, deb, rpm = made
    licences = {"LICENSE", "THIRD-PARTY-LICENSES.txt",
                "LICENSES/GPL-2.0-only.txt", "LICENSES/GPL-2.0-or-later.txt"}
    deb, rpm, archive = set(tree(deb)), set(tree(rpm)), set(tree(archive))
    assert archive >= licences | {
        "BUILD.json", "QUICKSTART.md", "man/memveil.1", "docs/install.md",
        "completions/memveil", "completions/_memveil"}
    shared = {tools.DOC + "/" + name
              for name in licences | {"BUILD.json", "copyright"}} | {
        tools.SHARE + "/docs/install.md",
        "usr/share/bash-completion/completions/memveil"}
    assert deb >= shared | {"usr/share/man/man1/memveil.1.gz",
                            "usr/share/zsh/vendor-completions/_memveil"}
    assert rpm >= shared | {"usr/share/man/man1/memveil.1",
                            "usr/share/zsh/site-functions/_memveil"}


def test_every_link_leads_somewhere(made):
    _, archive, deb, rpm = made
    pages = 0
    for root in (archive, deb / tools.SHARE, rpm / tools.SHARE):
        for page in root.rglob("*.md"):
            pages += 1
            assert not links.dead_links(str(page), str(root)), page
    assert pages > 30
    for link, want in (("install.md", "docs/install.md"),
                       ("a.md#b-c", "docs/a.md#b-c"),
                       ("../examples/a/README.md", "examples/a/README.md"),
                       ("#one-file", "#one-file"),
                       ("https://example.org/a.md",
                        "https://example.org/a.md")):
        assert tools.guide("[a\nb](%s)" % link) == "[a\nb](%s)" % want


def test_the_packages_need_nothing_and_run_nothing(made):
    out = made[0]
    [deb], [rpm] = out.glob("*.deb"), out.glob("*.rpm")
    control = run("dpkg-deb", "-f", deb, text=True)
    assert not re.search(r"^(Pre-)?Depends:", control, re.M)
    assert "Version: %s-1\n" % VERSION.replace("-", "~", 1) in control
    inside = run("dpkg-deb", "--ctrl-tarfile", deb)
    names = subprocess.run(["tar", "-t"], input=inside, check=True,
                           stdout=subprocess.PIPE).stdout.split()
    assert sorted(names) == [b"./", b"./control", b"./md5sums"]
    needs = run("rpm", "-qp", "--requires", rpm, text=True).splitlines()
    assert all(line.startswith("rpmlib(") for line in needs), needs
    assert not run("rpm", "-qp", "--scripts", rpm).strip()
    done = subprocess.run(["lintian", "--fail-on", "error,warning",
                           "--suppress-tags", ",".join((
                               # Not a package of the Debian archive.
                               "initial-upload-closes-no-bugs",
                               # A static program.
                               "statically-linked-binary",
                               "shared-library-lacks-prerequisites")), deb],
                          text=True, stdout=subprocess.PIPE)
    assert done.returncode == 0, done.stdout


def test_the_program_is_static_and_names_no_build_machine(tmp_path):
    assert tools.not_static(PROGRAM) is None
    assert "loader" in tools.not_static("/bin/true")
    data = Path(PROGRAM).read_bytes()
    for name, place in (("HOME", ""), ("CARGO_HOME", ".cargo"),
                        ("RUSTUP_HOME", ".rustup")):
        path = os.environ.get(name) or os.path.join(
            os.environ["HOME"], place)
        assert os.fsencode(path.rstrip("/")) + b"/" not in data, name
    assert os.fsencode(ROOT) not in data
    assert not re.search(rb"/(home|Users)/\w+/", data)


def locked():
    """Name and version of each crate from outside in both lock files."""
    found = set()
    for rel in ("Cargo.lock", "crates/ebpf/Cargo.lock"):
        for entry in tomllib.loads((ROOT / rel).read_text())["package"]:
            if "source" in entry:
                found.add((entry["name"], entry["version"]))
    return found


def test_the_sbom_names_every_part_and_file(made):
    out, archive, _, _ = made
    sbom = json.loads((out / "memveil.spdx.json").read_text())
    packages = {entry["SPDXID"]: entry for entry in sbom["packages"]}
    assert len(packages) == len(sbom["packages"])
    addresses = {ref["referenceLocator"] for entry in sbom["packages"]
                 for ref in entry.get("externalRefs", [])}
    # The lock files also hold crates for tests and other systems.
    crates = {"pkg:cargo/%s@%s" % crate for crate in locked()}
    assert addresses <= crates and len(addresses) > 20
    # What only ran in the compiler is not in the program.
    assert not any("/syn@" in one for one in addresses)
    for name in ("aya", "aya-obj", "aya-ebpf", "libc", "crc32fast"):
        assert any(one.startswith("pkg:cargo/%s@" % name)
                   for one in addresses), name
    tools_ = {packages[link["spdxElementId"]]["name"]
              for link in sbom["relationships"]
              if link["relationshipType"] == "BUILD_TOOL_OF"}
    assert tools_ == {"rustc", "rustc-ebpf", "bpf-linker"}
    for entry in sbom["files"]:
        sums = {one["algorithm"]: one["checksumValue"]
                for one in entry["checksums"]}
        assert sums["SHA256"] == sha(out / entry["fileName"])
    assert len(sbom["files"]) == 4
    known = {"SPDXRef-DOCUMENT", *packages,
             *(entry["SPDXID"] for entry in sbom["files"])}
    for link in sbom["relationships"]:
        assert {link["spdxElementId"], link["relatedSpdxElement"]} <= known
    # The licences name the same crates.
    text = (archive / "THIRD-PARTY-LICENSES.txt").read_text()
    for address in addresses:
        assert "  %s (" % address[len("pkg:cargo/"):].replace("@", " ") \
            in text, address


def test_a_wrong_program_or_an_old_directory_is_refused(tmp_path):
    def refused(*args):
        done = subprocess.run([sys.executable, str(SCRIPT), *args],
                              text=True, stderr=subprocess.PIPE)
        assert done.returncode == 1
        return done.stderr

    assert "exists" in refused("--out", str(tmp_path), "--program", PROGRAM)
    other = tmp_path / "other"
    other.write_text("#!/bin/sh\necho memveil-0.0.1\n")
    other.chmod(0o755)
    assert "is memveil-0.0.1, not" in refused(
        "--out", str(tmp_path / "new"), "--program", str(other))
    assert not (tmp_path / "new").exists()
