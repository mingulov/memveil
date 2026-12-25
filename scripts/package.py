#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Put one static program into every file of a release.

Usage: scripts/package.py --out DIR [--program FILE]
       scripts/package.py --build

Builds the program, or takes FILE, and writes into the new directory DIR: the
program, the archive, the DEB, the RPM, the SBOM and SHA256SUMS. TREES below
is the one list of what they hold. Needs dpkg-deb, rpmbuild and readelf. The
same commit and program give the same files on the same system.

--build only leaves the program in target/, with the helper of the tests.
"""

import argparse
import gzip
import hashlib
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TARGET = "x86_64-unknown-linux-musl"
PAGE = "https://github.com/mingulov/memveil"

# Files of the repository: where they are in the archive and in the packages.
# Both keep docs, examples and schemas side by side, so links between pages
# work in both. None: not there. docs/dev is for who changes MemVeil: not there.
SHARE, DOC = "usr/share/memveil", "usr/share/doc/memveil"
TREES = (
    ("docs", "docs", SHARE + "/docs"),
    ("examples", "examples", SHARE + "/examples"),
    ("schemas", "schemas", SHARE + "/schemas"),
    ("LICENSE", "LICENSE", DOC + "/LICENSE"),
    ("LICENSES", "LICENSES", DOC + "/LICENSES"),
    ("packaging/copyright", None, DOC + "/copyright"),
)

# The Rust version that the next list and packaging/runtime are about. All
# are written by tools/set-toolchain.
RUST_WITH_RUNTIME_NOTICES = "1.101.0"
# What the target links into the program besides the crates.
STATIC_RUNTIME = (
    {"name": "rust-std", "version": RUST_WITH_RUNTIME_NOTICES,
     "license": "MIT OR Apache-2.0"},
    {"name": "musl", "version": "1.2.5", "license": "MIT"},
    {"name": "llvm-libunwind",
     "version": "92e03afdfa564c44fe05fac9cc43180df9a9859d",
     "license": "Apache-2.0 WITH LLVM-exception"},
    {"name": "gcc-startup-objects", "version": "9.4.0",
     "license": "GPL-3.0-or-later WITH GCC-exception-3.1"},
)
LICENCE_FILE = re.compile(r"(LICEN[SC]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE)",
                          re.I)


def run(*args, **kwargs):
    kwargs = {"check": True, "text": True, "stdout": subprocess.PIPE,
              "cwd": ROOT, **kwargs}
    return subprocess.run([str(arg) for arg in args], **kwargs).stdout


def sha(path, name="sha256"):
    with open(path, "rb") as handle:
        return hashlib.file_digest(handle, name).hexdigest()


# --- the program

def cargo_env():
    """The pinned compiler, no flags of this person, no path of this machine."""
    env = {key: value for key, value in os.environ.items()
           if key not in ("RUSTUP_TOOLCHAIN", "RUSTFLAGS")}
    home = env.get("HOME", "")
    # The last flag that fits wins. build.rs does the same.
    flags = ["--remap-path-prefix=%s=%s" % pair for pair in (
        (home, "/build-prefix"),
        (env.get("CARGO_HOME") or home + "/.cargo", "/build-cargo"),
        (env.get("RUSTUP_HOME") or home + "/.rustup", "/build-rustup"),
        (ROOT, "/build-root")) if pair[0]]
    return {**env, "CARGO_ENCODED_RUSTFLAGS": "\x1f".join(flags)}


def build_program(*names):
    """Build the static program and say where it is."""
    bins = [word for name in ("memveil", *names) for word in ("--bin", name)]
    run("cargo", "build", "--release", "--locked", "--target", TARGET,
        "--target-dir", ROOT / "target", *bins, env=cargo_env(), stdout=None)
    return ROOT / "target" / TARGET / "release/memveil"


def not_static(program):
    """Why this program needs more than Linux on any x86-64, or None."""
    elf = run("readelf", "-hW", "-lW", "-dW", "-VW", "-nW", program,
              env={**os.environ, "LC_ALL": "C"})
    if not re.search(r"Machine: +Advanced Micro Devices X86-64", elf):
        return "it is not for x86-64"
    for pattern, reason in ((r"^\s*INTERP\s", "it asks for a loader"),
                            (r"\(NEEDED\)", "it asks for a shared library"),
                            (r"\bGLIBC_\w+", "it asks for glibc"),
                            (r"ISA needed:.*x86-64-v[2-9]",
                             "it asks for a newer processor")):
        if re.search(pattern, elf, re.M):
            return reason
    return None


def linked_runtime(sysroot):
    """(musl, GCC) versions of what the target links into the program."""
    parts = Path(sysroot, "lib/rustlib", TARGET, "lib/self-contained")
    found = []
    for name, pattern in (("libc.a", rb"\0(1\.\d+\.\d+)\0"),
                          ("crtbegin.o", rb"GCC: \(GNU\) (\d+\.\d+\.\d+)")):
        versions = set(re.findall(pattern, (parts / name).read_bytes()))
        if len(versions) != 1:
            raise SystemExit("package: %s names %d versions"
                             % (name, len(versions)))
        found.append(versions.pop().decode())
    return tuple(found)


def check_runtime_notices(rust):
    """The licence list must name what this toolchain links."""
    listed = {part["name"]: part["version"] for part in STATIC_RUNTIME}
    linked = linked_runtime(run("rustc", "--print", "sysroot",
                                env=cargo_env()).strip())
    if (rust, *linked) != (RUST_WITH_RUNTIME_NOTICES, listed["musl"],
                           listed["gcc-startup-objects"]):
        raise SystemExit("package: the licence list is not for Rust %s: run "
                         "tools/set-toolchain --rust %s" % (rust, rust))


# --- the crates and their licences

def crates(manifest, package):
    """Every crate inside the program: name, version, licence, directory."""
    where = ("--locked", "--manifest-path", ROOT / manifest)
    tree = run("cargo", "tree", *where, "-p", package,
               "--edges", "normal,no-proc-macro", "--prefix", "none",
               "--format", "{p}", env=cargo_env())
    used = {tuple(line.split()[:2]) for line in tree.splitlines() if line}
    data = json.loads(run("cargo", "metadata", "--format-version", "1",
                          *where, env=cargo_env()))
    found = []
    for entry in data["packages"]:
        if (entry["name"], "v" + entry["version"]) not in used:
            continue
        if entry["source"] is None and entry["name"].startswith("memveil"):
            continue
        if not (entry["source"] or "").startswith("registry+"):
            raise SystemExit("package: %s is not from crates.io"
                             % entry["name"])
        found.append({"name": entry["name"], "version": entry["version"],
                      "license": entry["license"] or "NOASSERTION",
                      "dir": Path(entry["manifest_path"]).parent})
    return found


def licence_texts(found):
    """THIRD-PARTY-LICENSES.txt: each text once, with those that use it."""
    texts, aya = {}, []
    for path in sorted((ROOT / "packaging/runtime").iterdir()):
        texts[path.read_text("utf-8")] = ["the static runtime: " + path.name]
    for crate in found:
        name = "%(name)s %(version)s" % crate
        files = sorted(path for path in crate["dir"].iterdir()
                       if path.is_file() and LICENCE_FILE.match(path.name))
        if crate["name"] == "aya":
            aya = [path for path in files if "APACHE" in path.name]
        # The eBPF crates of aya come without the text of their project.
        if not files and crate["name"].startswith("aya-"):
            files = aya
        if not files:
            raise SystemExit("package: %s has no licence text" % name)
        for path in files:
            text = path.read_text("utf-8", "replace")
            texts.setdefault(text, []).append(name)
    lines = ["Licences of the parts inside the program memveil.", "",
             "MemVeil itself: LICENSE, and LICENSES for its eBPF programs.",
             "", "The static runtime, from the Rust target %s:" % TARGET]
    lines += ["  %(name)s %(version)s (%(license)s)" % part
              for part in STATIC_RUNTIME]
    lines += ["", "Crates:"]
    lines += ["  %(name)s %(version)s (%(license)s)" % crate
              for crate in found]
    for text, users in texts.items():
        lines += ["", "=" * 72, "For " + ", ".join(dict.fromkeys(users)),
                  "=" * 72, "", text.strip("\n")]
    return "\n".join(lines) + "\n"


# --- the files

def tracked(source):
    """The files of the repository under a path, or of a source archive."""
    if (ROOT / ".git").exists():
        names = run("git", "ls-files", "-z", "--", source).split("\0")
        return sorted(ROOT / name for name in names if name)
    path = ROOT / source
    return [path] if path.is_file() else sorted(
        item for item in path.rglob("*") if item.is_file())


def packaged(source):
    """The files of a tree that users get."""
    return [path for path in tracked(source)
            if not path.is_relative_to(ROOT / "docs/dev")]


def guide(text):
    """The page docs/first-run.md, moved to the top directory."""
    def moved(match):
        path, mark, anchor = match[1].partition("#")
        return "](%s%s%s)" % (posixpath.normpath("docs/" + path), mark, anchor)

    return re.sub(r"\]\((?![a-z][a-z0-9+.-]*:|#)([^)\s]+)\)", moved, text)


def stage(archive, system, program, made):
    """Fill the tree of the archive and the one of the packages."""
    for source, in_archive, in_system in TREES:
        for path in packaged(source):
            rel = path.relative_to(ROOT / source)
            for tree, place in ((archive, in_archive), (system, in_system)):
                if place:
                    install(path, tree / place / rel)
    install(program, archive / "bin/memveil")
    install(program, system / "usr/bin/memveil")
    install(made / "licences", archive / "THIRD-PARTY-LICENSES.txt")
    install(made / "licences", system / DOC / "THIRD-PARTY-LICENSES.txt")
    install(made / "build", archive / "BUILD.json")
    install(made / "build", system / DOC / "BUILD.json")
    text = (ROOT / "docs/first-run.md").read_text()
    (archive / "QUICKSTART.md").write_text(guide(text))
    for page in sorted((made / "man").iterdir()):
        install(page, archive / "man" / page.name)
        install(page, system / "usr/share/man/man1" / page.name)
    for name, place in (
            ("memveil", "usr/share/bash-completion/completions/memveil"),
            ("_memveil", "usr/share/zsh/vendor-completions/_memveil")):
        install(made / "completions" / name, archive / "completions" / name)
        install(made / "completions" / name, system / place)


def install(source, target):
    target.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(source, target)


def settle(tree, epoch):
    """The same modes whatever the umask is, and one time for all."""
    for path in [tree, *tree.rglob("*")]:
        path.chmod(0o755 if os.access(path, os.X_OK) else 0o644)
        os.utime(path, (epoch, epoch))


def write_archive(tree, target, epoch):
    def owner(entry):
        entry.uid = entry.gid = 0
        entry.uname = entry.gname = ""
        return entry

    with target.open("wb") as raw, gzip.GzipFile(
            filename="", fileobj=raw, mode="wb", mtime=epoch) as packed, \
            tarfile.open(fileobj=packed, mode="w") as tar:
        for path in [tree, *sorted(tree.rglob("*"))]:
            tar.add(path, path.relative_to(tree.parent), recursive=False,
                    filter=owner)


def write_deb(tree, target, version, epoch):
    """The tree with what Debian wants beside it."""
    log = "memveil (%s-1) unstable; urgency=medium\n\n  * See %s/releases\n\n" \
          " -- Denis Mingulov <denis@mingulov.com>  %s\n" % (
              version, PAGE,
              time.strftime("%a, %d %b %Y %H:%M:%S +0000", time.gmtime(epoch)))
    (tree / DOC / "changelog.Debian.gz").write_bytes(
        gzip.compress(log.encode(), 9, mtime=0))
    for page in (tree / "usr/share/man/man1").iterdir():
        page.with_suffix(".1.gz").write_bytes(
            gzip.compress(page.read_bytes(), 9, mtime=0))
        page.unlink()
    files = sorted(path for path in tree.rglob("*") if path.is_file())
    size = sum((path.stat().st_size + 1023) // 1024 for path in files)
    control = (ROOT / "packaging/deb/control").read_text()
    (tree / "DEBIAN").mkdir()
    (tree / "DEBIAN/control").write_text(
        control.replace("@VERSION@", version).replace("@SIZE@", str(size)))
    (tree / "DEBIAN/md5sums").write_text("".join(
        "%s  %s\n" % (sha(path, "md5"), path.relative_to(tree))
        for path in files))
    settle(tree, epoch)
    run("dpkg-deb", "--root-owner-group", "-Zxz", "--build", tree, target,
        env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)})


def write_rpm(tree, target, version, epoch, scratch):
    # Debian and Fedora look for zsh completions in different directories.
    zsh = tree / "usr/share/zsh"
    (zsh / "vendor-completions").rename(zsh / "site-functions")
    settle(tree, epoch)
    listing = []
    for path in sorted(tree.rglob("*")):
        rel = path.relative_to(tree)
        if path.is_file():
            listing.append("%%attr(%04o, root, root) /%s"
                           % (path.stat().st_mode & 0o777, rel))
        elif {SHARE, DOC} & {str(rel), *map(str, rel.parents)}:
            listing.append("%%dir %%attr(0755, root, root) /%s" % rel)
    (scratch / "files").write_text("\n".join(listing) + "\n")
    defines = {
        "_topdir": scratch / "rpm", "memveil_tree": tree,
        "memveil_files": scratch / "files", "memveil_version": version,
        # Nothing of this machine: neither its name nor the time of day.
        "_buildhost": "build.invalid",
        "use_source_date_epoch_as_buildtime": 1,
        "clamp_mtime_to_source_date_epoch": 1,
        # What the rpm of every supported system can read.
        "_rpmformat": 4, "_binary_payload": "w9.gzdio"}
    args = [word for name, value in defines.items()
            for word in ("--define", "%s %s" % (name, value))]
    run("rpmbuild", "-bb", "--quiet", *args, ROOT / "packaging/memveil.spec",
        env={**os.environ, "SOURCE_DATE_EPOCH": str(epoch)})
    [made] = (scratch / "rpm/RPMS").rglob("*.rpm")
    shutil.copyfile(made, target)


def sbom(version, build, found, files, epoch):
    """The program, its parts and its tools as SPDX 2.3."""
    packages, links = [], []

    def package(ident, name, number, licence, relation, **more):
        ident = "SPDXRef-" + re.sub(r"[^A-Za-z0-9.-]", "-", ident)
        packages.append({
            "SPDXID": ident, "name": name, "versionInfo": number,
            "licenseConcluded": licence, "licenseDeclared": licence,
            "copyrightText": "NOASSERTION", "filesAnalyzed": False,
            "downloadLocation": "NOASSERTION", **more})
        links.append(relation(ident))

    def part(ident):
        return ("SPDXRef-memveil", "STATIC_LINK", ident)

    def tool(ident):
        return (ident, "BUILD_TOOL_OF", "SPDXRef-memveil")

    package("memveil", "memveil", version,
            "GPL-3.0-or-later AND GPL-2.0-only",
            lambda ident: ("SPDXRef-DOCUMENT", "DESCRIBES", ident),
            downloadLocation="git+%s@%s" % (PAGE, build["source_commit"])
            if re.fullmatch("[0-9a-f]{40}", build["source_commit"])
            else "NOASSERTION")
    for crate in found:
        name, number = crate["name"], crate["version"]
        package("crate-%s-%s" % (name, number), name, number,
                crate["license"].replace("/", " OR "), part,
                downloadLocation="https://crates.io/api/v1/crates/%s/%s/"
                                 "download" % (name, number),
                externalRefs=[{
                    "referenceCategory": "PACKAGE-MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:cargo/%s@%s" % (name, number)}])
    for runtime in STATIC_RUNTIME:
        package("runtime-" + runtime["name"], runtime["name"],
                runtime["version"], runtime["license"], part)
    for name in ("rustc", "rustc-ebpf", "bpf-linker"):
        package("tool-" + name, name, build[name.replace("-", "_")],
                "NOASSERTION", tool)
    listed = []
    for index, path in enumerate(files):
        ident = "SPDXRef-file-%d" % index
        listed.append({
            "SPDXID": ident, "fileName": "./" + path.name,
            "checksums": [{"algorithm": name.upper(),
                           "checksumValue": sha(path, name)}
                          for name in ("sha1", "sha256")],
            "licenseConcluded": "NOASSERTION",
            "copyrightText": "NOASSERTION"})
        links.append((ident, "CONTAINS", "SPDXRef-memveil"))
    return {
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT", "name": "memveil-" + version,
        "documentNamespace": "%s/spdx/%s/%s" % (
            PAGE, version, build["memveil_sha256"]),
        "creationInfo": {
            "created": time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                     time.gmtime(epoch)),
            "creators": ["Tool: memveil scripts/package.py"]},
        "packages": packages, "files": listed,
        "relationships": [
            {"spdxElementId": one, "relationshipType": kind,
             "relatedSpdxElement": other} for one, kind, other in links]}


def source_state():
    """(commit, time) of the sources; the commit of a changed tree says so."""
    if not (ROOT / ".git").exists():
        return "export", int((ROOT / "Cargo.toml").stat().st_mtime)
    commit = run("git", "rev-parse", "HEAD").strip()
    changed = run("git", "status", "--porcelain")
    return (commit + ("-changed" if changed else ""),
            int(run("git", "log", "-1", "--format=%ct")))


def package(out, program):
    version = tomllib.loads(
        (ROOT / "Cargo.toml").read_text())["package"]["version"]
    rust = run("rustc", "--version", env=cargo_env()).split()[1]
    check_runtime_notices(rust)
    said = run(program, "version").strip()
    if said != "memveil-" + version:
        raise SystemExit("package: the program is %s, not %s"
                         % (said, version))
    if why := not_static(program):
        raise SystemExit("package: %s: %s" % (program, why))
    commit, epoch = source_state()
    build = {
        "version": version, "source_commit": commit, "target": TARGET,
        "memveil_sha256": sha(program), "rustc": rust,
        "rustc_ebpf": tomllib.loads((ROOT / "crates/ebpf/rust-toolchain.toml")
                                    .read_text())["toolchain"]["channel"],
        "bpf_linker": re.search(r'BPF_LINKER_VERSION.*"(.*)"',
                                (ROOT / "build.rs").read_text())[1]}
    found = {(crate["name"], crate["version"]): crate for crate in
             crates("Cargo.toml", "memveil")
             + crates("crates/ebpf/Cargo.toml", "memveil-ebpf")}
    found = [found[key] for key in sorted(found)]
    # GitHub turns "~" in the name of a file into ".".
    distro, dotted = version.replace("-", "~", 1), version.replace("-", ".", 1)
    static = "memveil-%s-linux-x86_64-musl" % version
    out.mkdir(parents=True)
    files = [out / static, out / (static + ".tar.gz"),
             out / ("memveil_%s-1_amd64.deb" % dotted),
             out / ("memveil-%s-1.x86_64.rpm" % dotted)]
    with tempfile.TemporaryDirectory(prefix="memveil-package-") as tmp:
        tmp = Path(tmp)
        made, archive, system = tmp / "made", tmp / static, tmp / "system"
        made.mkdir()
        (made / "licences").write_text(licence_texts(found))
        (made / "build").write_text(json.dumps(build, indent=2) + "\n")
        run(sys.executable, ROOT / "scripts/gen-man.py", "--binary", program,
            "--out", made / "man")
        run(sys.executable, ROOT / "scripts/gen-completions.py", "--binary",
            program, "--out", made / "completions")
        stage(archive, system, program, made)
        settle(archive, epoch)
        shutil.copytree(system, tmp / "deb")
        install(program, files[0])
        write_archive(archive, files[1], epoch)
        write_deb(tmp / "deb", files[2], distro, epoch)
        write_rpm(system, files[3], distro, epoch, tmp)
    listing = out / "memveil.spdx.json"
    listing.write_text(json.dumps(
        sbom(version, build, found, files, epoch), indent=1) + "\n")
    (out / "SHA256SUMS").write_text("".join(
        "%s  %s\n" % (sha(path), path.name) for path in [*files, listing]))


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    what = parser.add_mutually_exclusive_group(required=True)
    what.add_argument("--out", type=Path, help="a new directory")
    what.add_argument("--build", action="store_true",
                      help="only build the program")
    parser.add_argument("--program", type=Path,
                        help="a finished static program, else it is built")
    args = parser.parse_args()
    if args.build:
        print(build_program("memveil-seal"))
        return
    if args.out.exists():
        raise SystemExit("package: %s exists" % args.out)
    package(args.out.absolute(), (args.program or build_program()).absolute())
    print("\n".join(str(path) for path in sorted(args.out.iterdir())))


if __name__ == "__main__":
    main()
