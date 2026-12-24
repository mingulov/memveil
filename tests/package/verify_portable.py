#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise the exact extracted CLI from an unrelated working directory."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from support import links


def require(condition, context):
    if not condition:
        raise ValueError(context)


def dead_links(bundle):
    """Run the link check of the docs suite on every page of the archive."""
    pages = sorted(bundle.rglob("*.md"))
    require(bundle / "QUICKSTART.md" in pages, "the archive has no QUICKSTART.md")
    return [link for page in pages for link in links.dead_links(str(page), str(bundle))]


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
    dead = dead_links(bundle)
    require(not dead, f"dead links in the archive: {'; '.join(dead[:5])}")
    schema = json.loads((bundle / "schemas/report-v0.4.0.schema.json").read_bytes())
    version = schema["properties"]["schema_version"]["const"]
    require(version == "0.4.0", "packaged report schema does not declare 0.4.0")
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
            result = subprocess.run([*runner, *args], cwd=cwd, capture_output=True, text=True, timeout=120)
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
        require(report["verdict"]["delivered"] == "30" and report["integrity"]["status"] == "verified",
                "example report lost its known attempt total or integrity status")
        cli("report", "--strict", capture)
        cli("report", "--strict", root / "examples/lifecycle-copy", expected=(4,))
        top = cli("top", "--interval", "3m", root / "examples/lifecycle-copy").stdout
        require("bounce_attempts = 168 count" in top and "copy_original_to_bounce_bytes = 688128 bytes" in top,
                "top replay lost its known attempt/copy totals")
    print(f"{image or 'local'}: {digest}; {len(files)} embedded objects; doctor={doctor['verdict']}; "
          "report=30 attempts; top=168 attempts and 688128 copy bytes")


def verify_hookless(bundle):
    """An optional ordinary runner witness, not a BPF or hardware claim."""
    binary = bundle / "bin/memveil"
    with tempfile.TemporaryDirectory(prefix="memveil-hookless-") as temp:
        capture = Path(temp) / "capture"

        def run(*args):
            # Keep all platform evidence and logs inside the job, not in
            # public CI output, including in the event of CLI failure.
            return subprocess.run([binary, *args], cwd=temp, capture_output=True, timeout=120)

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
        require(doc["schema_version"] == "0.4.0", "hookless report is not of the packaged 0.4.0 schema")
        session = json.loads((capture / "session.json").read_bytes())
        require(session["capture"]["finalized"], "hookless capture did not finalize")
        exposure = session["exposure"]
        sources = exposure["sources"]
        require({"mapping-inventory", "exposure-context"} <= {row["capability"] for row in sources},
                "hookless capture lacks either of its requested source rows")
        events = int(doc["integrity"]["verified_events"])
        samples = len(exposure.get("baseline_samples", []))
        require(events > 0 or samples > 0, "hookless capture retained no events or baseline samples")
        # Reuse the same already-authorized capture. A hosted kernel can
        # expose different or fewer sources. Never require a particular
        # ambient value and never print host configuration or raw output.
        assessed = run("report", "--assessment", "--format", "json", capture)
        require(assessed.returncode == 0, "hookless single-run assessment failed")
        first = json.loads(assessed.stdout)
        questions = {q["question"]: q for q in first["questions"]}
        require(first["capture"]["integrity"] == "verified"
                and not first["capture"]["attestation_used"]
                and questions["host-access"]["outcome"] == "unknown"
                and questions["cpu-copy-original-to-bounce"]["outcome"] == "unknown",
                "a first-use report claimed host access, attestation or unrecorded copy")
        eligible = sum(q["outcome"] in ("observed", "measured-zero") for q in questions.values())
        print(f"hookless first use: {eligible}/{len(questions)} descriptive questions witnessed; "
              "no reference or attestation, unrecorded copy and host access remain unknown")
        print(f"hookless record: finalized, integrity verified; {len(sources)} source rows, "
              f"{events} events, {samples} baseline samples")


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
