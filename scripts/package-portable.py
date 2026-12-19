#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Build MemVeil's Linux x86-64 static-musl distribution from a clean Git tree."""

import argparse
import gzip
import importlib.util
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib


ROOT = pathlib.Path(__file__).resolve().parents[1]
TARGET = "x86_64-unknown-linux-musl"
RUST_WITH_RUNTIME_NOTICES = "1.100.0"


def root_guide(text):
    """Relocate the two sibling guides when staging at the bundle root."""
    for name in ("first-run.md", "observations-quick-tour.md"):
        text = text.replace(f"]({name})", f"](docs/{name})")
    return text


def verify_portable_elf(path):
    """Check the exact bytes that ship, rather than ldd or the target label."""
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


def bundle_tools():
    # Share the established embedded-object and locked notice verifiers with
    # the GNU packages; do not make those packages use the portable rules.
    spec = importlib.util.spec_from_file_location("package_tarball", ROOT / "scripts/package-tarball.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def git(*args):
    return subprocess.check_output(["git", "-C", ROOT, *args], text=True).strip()


def stage_notices(tools, bundle, commit):
    root = str(ROOT)
    bpf = ROOT / "crates/ebpf"
    crates, rust_roots = tools.third_party_crates(root, str(ROOT / "Cargo.toml"), "memveil")
    ebpf_crates, ebpf_roots = tools.third_party_crates(root, str(bpf / "Cargo.toml"), "memveil-ebpf")
    if not crates or not ebpf_crates:
        raise ValueError("empty locked crate notices")
    sources = tools.stage_crate_texts(str(bundle), crates, ebpf_crates, {**rust_roots, **ebpf_roots})
    for rel, source in sources.items():
        if tools.sha256_file(bundle / rel) != tools.sha256_file(source):
            raise ValueError(f"staged license text differs: {rel}")
    tools.stage_tracked_tree(ROOT, commit, "packaging/portable",
                             bundle / "licenses/toolchain")
    shutil.copy2(ROOT / "packaging/libgcc/GPL-3.txt", bundle / "licenses/toolchain/GPL-3.0.txt")
    shutil.copy2(ROOT / "packaging/RUNTIME.LIBRARY.EXCEPTION", bundle / "licenses/toolchain")
    notices = [
        "# Third-party notices (Linux x86-64 portable build)", "",
        "The executable includes the Rust standard library, musl libc, LLVM libunwind,",
        "and compiler runtime/startup objects from the pinned Rust target. The original",
        "license and copyright texts and their source locations are in `licenses/toolchain/`.",
        "MemVeil and its embedded BPF objects carry the licenses in `LICENSE` and `LICENSES/`.",
        "This binary ships no host libc, loader, or other shared library.", "",
        f"Rust lockfile SHA-256: `{tools.sha256_file(ROOT / 'Cargo.lock')}`.",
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


def build(output):
    if git("status", "--porcelain", "--untracked-files=all"):
        raise ValueError("worktree has uncommitted changes; commit first")
    if output.exists() or output.is_symlink():
        raise ValueError(f"output already exists: {output}")
    pin = tomllib.loads((ROOT / "rust-toolchain.toml").read_text())["toolchain"]["channel"]
    if pin != RUST_WITH_RUNTIME_NOTICES:
        raise ValueError("update the bundled static runtime notices for this Rust toolchain")
    version = tomllib.loads((ROOT / "Cargo.toml").read_text())["package"]["version"]
    commit = git("rev-parse", "HEAD^{commit}")
    epoch = int(git("log", "-1", "--format=%ct", commit))
    tools = bundle_tools()
    name = f"memveil-{version}-linux-x86_64-musl"
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="portable-", dir=output.parent) as tmp:
        scratch = pathlib.Path(tmp)
        executable = pathlib.Path(tools.build_release_binary(str(ROOT), scratch / "target", target=TARGET))
        bundle = scratch / name
        (bundle / "bin").mkdir(parents=True)
        (bundle / "bpf").mkdir()
        copied = bundle / "bin/memveil"
        shutil.copy2(executable, copied)
        verify_portable_elf(copied)
        out = subprocess.check_output([copied, "version"], text=True, timeout=30).strip()
        if out != f"memveil-{version}":
            raise ValueError(f"built version {out!r} does not match Cargo.toml")
        bpf_dir = pathlib.Path(tools.resolve_bpf_dir(str(executable.parent), None))
        embedded = tools.embedded_manifest(str(copied))
        inputs = {}
        for channel, filename in tools.CHANNELS:
            dest = bundle / "bpf" / filename
            shutil.copyfile(bpf_dir / f"memveil-ebpf-{channel}", dest)
            digest = tools.sha256_file(dest)
            if embedded[channel] != digest:
                raise ValueError(f"BPF copy {filename} differs from embedded {channel}")
            inputs[filename] = (dest, digest)
        tools.check_bpf_markers(inputs)
        for directory in ("LICENSES", "profiles", "schemas", "examples", "docs"):
            tools.stage_tracked_tree(ROOT, commit, directory, bundle / directory)
        shutil.copyfile(ROOT / "LICENSE", bundle / "LICENSE")
        guide = (bundle / "docs/portable-quickstart.md").read_text(encoding="utf-8")
        (bundle / "QUICKSTART.md").write_text(root_guide(guide), encoding="utf-8")
        stage_notices(tools, bundle, commit)
        (bundle / "BUILD.json").write_text(json.dumps({
            "version": version, "source_commit": commit, "userspace_target": TARGET,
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
    parser.add_argument("--out", type=pathlib.Path, default=ROOT / "dist/portable")
    parser.add_argument("--check-elf", type=pathlib.Path, help="validate an existing executable, without building")
    args = parser.parse_args()
    try:
        if args.check_elf is not None:
            verify_portable_elf(args.check_elf.resolve())
        else:
            build(args.out.absolute())
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(f"package-portable: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
