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
    with executable.open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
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


def verify_hookless(bundle):
    """An optional ordinary runner witness, not a BPF or hardware claim."""
    binary = bundle / "bin/memveil"
    with tempfile.TemporaryDirectory(prefix="memveil-hookless-") as temp:
        capture = Path(temp) / "capture"

        def run(*args):
            # Keep all platform evidence and logs inside the job, not in
            # public CI output, including in the event of CLI failure.
            return subprocess.run([binary, *args], cwd=temp, capture_output=True, timeout=30)

        recorded = run("record", "--output", capture, "--capability", "mapping-inventory,exposure-context",
                       "--duration", "1", "--max-events-bytes", "8388608")
        if recorded.returncode == 3:
            time_guard = b"time namespace unverifiable" in recorded.stderr or b"time namespace unverifiable" in recorded.stdout
            print(f"hookless record: admission refused (exit 3; time-namespace guard={time_guard}); no live claim")
            return
        require(recorded.returncode == 0, f"hookless record: unexpected exit {recorded.returncode}")
        report = run("report", "--format", "json", capture)
        require(report.returncode == 0, f"hookless report: unexpected exit {report.returncode}")
        doc = json.loads(report.stdout)
        require(doc["integrity"]["status"] == "verified", "hookless report did not verify event integrity")
        session = json.loads((capture / "session.json").read_bytes())
        require(session["capture"]["finalized"], "hookless capture did not finalize")
        exposure = session["exposure"]
        sources = exposure["sources"]
        require({"mapping-inventory", "exposure-context"} <= {row["capability"] for row in sources},
                "hookless capture lacks either of its requested source rows")
        events = int(doc["integrity"]["verified_events"])
        samples = len(exposure.get("baseline_samples", []))
        require(events > 0 or samples > 0, "hookless capture retained no events or baseline samples")
        authored = bundle / "examples/exposure/incomplete-observation/policy.json"
        policy = run("report", "--format", "json", "--policy", authored, capture)
        policy_scope = json.loads(authored.read_bytes())["applies_to"]
        result = ""
        if policy.returncode == 2:
            # This example explicitly asks an author to pin a real profile.
            # Its placeholder is not a wildcard; real runner data must not
            # be repinned to make the policy pass. Classify just this refusal.
            if (policy_scope.get("profile") == "pinned-at-execution" and not policy.stdout
                    and b"cannot evaluate policy: profile mismatch:" in policy.stderr
                    and b"'pinned-at-execution'" in policy.stderr):
                result = "refused: authored profile was not bound to this run (exit 2)"
            else:
                category = next((name for needle, name in (
                    (b"snapshot unverified:", "snapshot-unverified"),
                    (b"snapshot exposure:", "snapshot-exposure"),
                    (b"invalid policy:", "invalid-policy"),
                    (b"platform mismatch:", "platform-mismatch"),
                ) if needle in policy.stderr), "other")
                raise ValueError(f"hookless policy: unexpected refusal category {category}")
        else:
            require(policy.returncode == 0, f"hookless policy: unexpected exit {policy.returncode}")
            outcomes = {r["result"] for r in json.loads(policy.stdout)["policy_results"]}
            require(bool(outcomes) and outcomes <= {"unavailable", "inconclusive"},
                    "the intentionally missing policy sources must not become a positive finding")
            result = ",".join(sorted(outcomes))
        print(f"hookless record: finalized, integrity verified; {len(sources)} source rows, "
              f"{events} events, {samples} baseline samples; policy={result}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("--image", help="optional container userspace under the current kernel")
    parser.add_argument("--hookless-only", action="store_true", help="exercise only live inventory/context on the local runner")
    args = parser.parse_args()
    if args.hookless_only:
        if args.image:
            parser.error("--hookless-only uses the local runner, not a container")
        verify_hookless(args.bundle.resolve())
    else:
        verify(args.bundle.resolve(), args.image)


if __name__ == "__main__":
    main()
