#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the exact extracted CLI from an unrelated working directory."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import tempfile


def require(condition, context):
    if not condition:
        raise ValueError(context)


def verify(bundle, image):
    stamp = json.loads((bundle / "BUILD.json").read_text(encoding="utf-8"))
    executable = bundle / "bin/memveil"
    digest = hashlib.file_digest(executable.open("rb"), "sha256").hexdigest()
    require(digest == stamp["memveil_sha256"], "extracted executable differs from BUILD.json")
    for path in ("QUICKSTART.md", "LICENSE", "LICENSES/GPL-2.0-only.txt", "THIRD-PARTY-NOTICES.md",
                 "profiles/manifest.txt", "licenses/toolchain/musl-COPYRIGHT",
                 "licenses/toolchain/libunwind-LICENSE.TXT", "licenses/toolchain/Rust-LICENSE-APACHE"):
        require((bundle / path).stat().st_size > 0, f"empty or absent portable component: {path}")
    files = sorted((bundle / "bpf").glob("*.bpf.o"))
    require(bool(files), "portable bundle has no BPF inspection copies")
    hashes = []
    for file in files:
        with file.open("rb") as handle:
            hashes.append(hashlib.file_digest(handle, "sha256").hexdigest())
    require(sorted(hashes) == sorted(stamp["bpf_sha256"].values()), "BPF inspection copies differ from BUILD.json")
    if image:
        root = Path("/opt/moved")
        runner = ["docker", "run", "--rm", "--network=none", "--read-only", "--cap-drop=ALL",
                  "--security-opt=no-new-privileges", "--user=65534:65534", "--workdir=/",
                  "-v", f"{bundle}:{root}:ro", "--entrypoint", str(root / "bin/memveil"), image]
    else:
        root = bundle
        runner = [executable]
    with tempfile.TemporaryDirectory(prefix="memveil-outside-") as cwd:
        def cli(*args, expected=(0,)):
            result = subprocess.run([*runner, *args], cwd=cwd, capture_output=True, text=True, timeout=45)
            require(result.returncode in expected,
                    f"{image or 'local'}: {args}: rc={result.returncode} wanted={expected}: {result.stderr}")
            return result

        require(cli("version").stdout.strip() == f"memveil-{stamp['version']}", "version mismatch")
        embedded = dict(line.split() for line in cli("--embedded-manifest").stdout.splitlines())
        require(embedded == stamp["bpf_sha256"], "compiled and archived BPF rosters differ")
        doctor = json.loads(cli("doctor", "--json", "--capability", "attempt-trace", expected=(0, 3)).stdout)
        require(doctor["mode"] == "passive" and doctor["requested"] == ["attempt-trace"] and not doctor["load"],
                "doctor did not resolve the packaged profile and report passive evidence")
        capture = root / "examples/real-capture"
        report = json.loads(cli("report", "--format", "json", capture).stdout)
        require(report["verdict"]["delivered"] == "30" and report["integrity"]["status"] == "legacy_unverified",
                "historical report lost its known attempt total or integrity status")
        cli("report", "--strict", capture, expected=(4,))
        top = cli("top", "--interval", "3m", root / "examples/lifecycle-copy").stdout
        require("bounce_attempts = 208 count" in top and "copy_original_to_bounce_bytes = 35002 bytes" in top,
                "top replay lost its known attempt/copy totals")
        # A known historical capture cannot supply bound evidence for either
        # interpreter. Verify refusal; never present this as a positive run.
        compare = cli("compare", capture, capture, "--left-role", "original", "--right-role", "replay",
                      "--left-workload", "historical", "--right-workload", "historical", "--left-epoch", "0",
                      "--right-epoch", "0", "--format", "json", expected=(2,))
        require(not compare.stdout and "snapshot unverified" in compare.stderr, "compare accepted unbound evidence")
        policy = cli("report", "--policy", root / "examples/policies/closed-scope.json", capture, expected=(2,))
        require(not policy.stdout and "snapshot unverified" in policy.stderr, "policy accepted unbound evidence")
    print(f"{image or 'local'}: {digest}; {len(files)} embedded objects; doctor={doctor['verdict']}; "
          "report=30 attempts; top=208 attempts and 35002 copy bytes; compare/policy refuse unbound input")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--image", help="optional container userspace under the current kernel")
    args = parser.parse_args()
    verify(args.bundle.resolve(), args.image)


if __name__ == "__main__":
    main()
