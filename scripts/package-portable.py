#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build MemVeil's Linux x86-64 static-musl distribution from a clean Git tree.

With --bundle, take the program and the BPF objects from a finished
package-tarball.py bundle of the same commit instead of building them,
so every release file carries the same bytes.
"""

import argparse
import gzip
import importlib.util
import json
import pathlib
import posixpath
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib


ROOT = pathlib.Path(__file__).resolve().parents[1]
# The tracked directories in the archive, pages included.
PAGE_TREES = ("LICENSES", "profiles", "schemas", "examples", "docs")
# A relative link to another file.
LINK = re.compile(r"\]\((?![a-z][a-z0-9+.-]*:|#)([^)\s]+)\)")


def root_guide(text):
    """The page docs/portable-quickstart.md, moved to the bundle root."""
    def moved(match):
        path, mark, anchor = match.group(1).partition("#")
        return f"]({posixpath.normpath('docs/' + path)}{mark}{anchor})"

    return LINK.sub(moved, text)


def bundle_tools():
    # The build, the static check and the notice rules are shared with the
    # bundle the DEB and the RPM are made from.
    script = pathlib.Path(__file__).resolve().with_name("package-tarball.py")
    spec = importlib.util.spec_from_file_location("package_tarball", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(root, *args):
    return subprocess.check_output(["git", "-C", root, *args], text=True).strip()


def bundle_inputs(tools, source, commit):
    """The checked program of a finished bundle of this commit."""
    manifest = json.loads((source / "MANIFEST.json").read_text(encoding="utf-8"))
    if manifest.get("memveil_revision") != commit:
        raise ValueError(f"bundle is not built from {commit}")
    if manifest.get("userspace_target") != tools.TARGET:
        raise ValueError("bundle has another userspace target")
    names = ["bin/memveil", *("bpf/" + filename for _, filename in tools.CHANNELS)]
    for name in names:
        path = source / name
        if path.is_symlink() or tools.sha256_file(path) != manifest["files"].get(name):
            raise ValueError(f"bundle file differs from its manifest: {name}")
    return source / "bin/memveil"


def stage_notices(tools, root, bundle, commit):
    bpf = root / "crates/ebpf"
    crates, rust_roots = tools.third_party_crates(str(root), str(root / "Cargo.toml"), "memveil")
    ebpf_crates, ebpf_roots = tools.third_party_crates(str(root), str(bpf / "Cargo.toml"), "memveil-ebpf")
    if not crates or not ebpf_crates:
        raise ValueError("empty locked crate notices")
    sources = tools.stage_crate_texts(str(bundle), crates, ebpf_crates, {**rust_roots, **ebpf_roots})
    for rel, source in sources.items():
        if tools.sha256_file(bundle / rel) != tools.sha256_file(source):
            raise ValueError(f"staged license text differs: {rel}")
    tools.stage_tracked_tree(root, commit, "packaging/portable",
                             bundle / "licenses/toolchain")
    shutil.copy2(root / "packaging/GPL-3.0.txt", bundle / "licenses/toolchain")
    shutil.copy2(root / "packaging/RUNTIME.LIBRARY.EXCEPTION", bundle / "licenses/toolchain")
    notices = [
        "# Third-party notices (Linux x86-64 portable build)", "",
        "The executable includes the Rust standard library, musl libc, LLVM libunwind,",
        "and compiler runtime/startup objects from the pinned Rust target. The original",
        "license and copyright texts and their source locations are in `licenses/toolchain/`.",
        "MemVeil and its embedded BPF objects carry the licenses in `LICENSE` and `LICENSES/`.",
        "This binary ships no host libc, loader, or other shared library.", "",
        f"Rust lockfile SHA-256: `{tools.sha256_file(root / 'Cargo.lock')}`.",
        f"eBPF lockfile SHA-256: `{tools.sha256_file(bpf / 'Cargo.lock')}`.", "",
    ]
    for label, records in (("Rust userspace", crates), ("eBPF", ebpf_crates)):
        notices.extend([f"## {label}", ""])
        for record in records:
            texts = ", ".join(f"`{path}`" for path in record["texts"])
            notices.append(f"- {record['name']} {record['version']} ({record['license']}): {texts}")
        notices.append("")
    (bundle / "THIRD-PARTY-NOTICES.md").write_text("\n".join(notices), encoding="utf-8")


def archive(bundle, target, epoch):
    """Use deterministic identities, modes and timestamps in the archive."""
    with target.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as zipped:
        with tarfile.open(fileobj=zipped, mode="w") as tar:
            for path in [bundle, *sorted(bundle.rglob("*"))]:
                entry = tar.gettarinfo(path, arcname=str(path.relative_to(bundle.parent)))
                entry.uid = entry.gid = 0
                entry.uname = entry.gname = ""
                entry.mtime = epoch
                if entry.isdir():
                    entry.mode = 0o755
                    tar.addfile(entry)
                elif entry.isfile():
                    entry.mode = 0o755 if entry.mode & 0o111 else 0o644
                    with path.open("rb") as source:
                        tar.addfile(entry, source)
                else:
                    raise ValueError(f"not a regular member: {path}")


def build(output, root, source=None):
    if git(root, "status", "--porcelain", "--untracked-files=all"):
        raise ValueError("worktree has uncommitted changes; commit first")
    if output.exists() or output.is_symlink():
        raise ValueError(f"output already exists: {output}")
    tools = bundle_tools()
    pin = tomllib.loads((root / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if pin != tools.RUST_WITH_RUNTIME_NOTICES:
        raise ValueError("update the bundled static runtime notices for this Rust toolchain")
    version = tomllib.loads((root / "Cargo.toml").read_text())["package"]["version"]
    commit = git(root, "rev-parse", "HEAD^{commit}")
    epoch = int(git(root, "log", "-1", "--format=%ct", commit))
    name = f"memveil-{version}-linux-x86_64-musl"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="portable-", dir=output.parent) as tmp:
        scratch = pathlib.Path(tmp)
        if source is None:
            executable = pathlib.Path(tools.build_release_binary(str(root), scratch / "target"))
            bpf_dir = pathlib.Path(tools.resolve_bpf_dir(str(executable.parent), None))
        else:
            executable = bundle_inputs(tools, source, commit)
        bundle = scratch / name
        (bundle / "bin").mkdir(parents=True)
        (bundle / "bpf").mkdir()
        copied = bundle / "bin/memveil"
        shutil.copy2(executable, copied)
        tools.verify_static_elf(copied)
        out = subprocess.check_output([copied, "version"], text=True, timeout=30).strip()
        if out != f"memveil-{version}":
            raise ValueError(f"built version {out!r} does not match Cargo.toml")
        embedded = tools.embedded_manifest(str(copied))
        inputs = {}
        for channel, filename in tools.CHANNELS:
            dest = bundle / "bpf" / filename
            shutil.copyfile(bpf_dir / f"memveil-ebpf-{channel}" if source is None
                            else source / "bpf" / filename, dest)
            digest = tools.sha256_file(dest)
            if embedded[channel] != digest:
                raise ValueError(f"BPF copy {filename} differs from embedded {channel}")
            inputs[filename] = (dest, digest)
        tools.check_bpf_markers(inputs)
        for directory in PAGE_TREES:
            tools.stage_tracked_tree(root, commit, directory, bundle / directory)
        shutil.copyfile(root / "LICENSE", bundle / "LICENSE")
        guide = (bundle / "docs/portable-quickstart.md").read_text(encoding="utf-8")
        (bundle / "QUICKSTART.md").write_text(root_guide(guide), encoding="utf-8")
        stage_notices(tools, root, bundle, commit)
        (bundle / "BUILD.json").write_text(json.dumps({
            "version": version, "source_commit": commit, "userspace_target": tools.TARGET,
            "rust_toolchain": pin, "bpf_sha256": embedded,
            "memveil_sha256": tools.sha256_file(copied),
        }, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        artifacts = scratch / "artifacts"
        artifacts.mkdir()
        bare = artifacts / name
        tarball = artifacts / f"{name}.tar.gz"
        shutil.copy2(copied, bare)
        archive(bundle, tarball, epoch)
        (artifacts / "SHA256SUMS").write_text("".join(
            f"{tools.sha256_file(path)}  {path.name}\n" for path in (bare, tarball)
        ), encoding="utf-8")
        artifacts.rename(output)
    print(f"package-portable: {output} ({commit}; {len(embedded)} embedded objects)")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=pathlib.Path, help="default: ROOT/dist/portable")
    parser.add_argument("--root", type=pathlib.Path, default=ROOT, help="clean checkout to package")
    parser.add_argument("--bundle", type=pathlib.Path, help="reuse the program of this finished bundle")
    parser.add_argument("--check-elf", type=pathlib.Path, help="validate an existing executable, without building")
    args = parser.parse_args()
    try:
        if args.check_elf is not None:
            bundle_tools().verify_static_elf(args.check_elf.resolve())
        else:
            root = args.root.resolve()
            build((args.out or root / "dist/portable").absolute(), root, args.bundle)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"package-portable: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
