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


def verify_synthetic_replays(cli, root, schema_version):
    """Check sealed operator examples with the installed binary, not a source build."""
    examples = root / "examples"

    def report(name, strict_rc, events, groups):
        capture = examples / name
        document = json.loads(cli("report", "--format", "json", "--strict", capture,
                                  expected=(strict_rc,)).stdout)
        integrity = document["integrity"]
        require(document["schema_version"] == schema_version and document["synthetic"] is True,
                f"{name}: wrong report schema or missing synthetic provenance")
        require(integrity["status"] == "verified" and integrity["commitment"] == "verified"
                and integrity["verified_events"] == str(events),
                f"{name}: unexpected event integrity or seal")
        rows = document["observations"]["fact_counts"]
        actual = {(row["source_id"], row["semantics"]): row["retained"] for row in rows}
        require(len(rows) == len(groups) and actual == groups, f"{name}: unexpected fact groups: {actual}")
        available = {row["source_id"] for row in document["observations"]["sources"]
                     if row["status"] == "available"}
        require({source for source, _ in groups} <= available, f"{name}: a fixture source is unavailable")
        return document

    def bounce_scope(document, known_count):
        metric, = [metric for metric in document["metrics"] if metric["name"] == "bounce_attempts"
                   and metric["dimensions"]["device_id"] is None]
        if known_count is None:
            require(document["capabilities"]["bounce_attempts"]["status"] == "unavailable"
                    and metric["value"] is None and metric["measurement"] == "unavailable",
                    "absent attempt source was rendered as a measured value")
        else:
            require(metric["value"] == str(known_count) and metric["measurement"] == "observed",
                    "scripted SWIOTLB attempt disappeared")

    dma = "ordinary-dma-synthetic"
    bounce_scope(report(dma, 0, 17, {
        ("dma-virtio-paths", "lifecycle"): "3",
        ("dma-virtio-paths", "result"): "5",
        ("dma-virtio-paths", "state"): "1",
    }), 1)
    dma_text = cli("report", "--format", "text", examples / dma).stdout
    require("1 linked bounce, 2 no matched bounce with coverage" in dma_text
            and "2 retained generations, 1 use window, 3 observed use-hook calls" in dma_text,
            "DMA/virtio summary lost the bounce link or queue-use distinction")
    policy = json.loads(cli("report", "--format", "json", "--strict", "--policy",
                            examples / "policies/dma-queue-demo.json", examples / dma,
                            expected=(5,)).stdout)
    outcomes = policy["policy_results"]
    require(len(outcomes) == 2 and {row["rule_id"]: row["result"] for row in outcomes} == {
        "no-queue-use": "violates",
        "device-peer-permitted": "inconclusive",
    } and all("dmq-1-1-use" in row["evidence_ids"] for row in outcomes),
            "sealed DMA policy lost the proved violation or overstated the inconclusive rule")

    first = json.loads(cli("report", "--assessment", "--format", "json", "--strict",
                           "--policy", examples / "policies/dma-queue-demo.json", examples / dma,
                           expected=(5,)).stdout)
    require(first["kind"] == "first-run-assessment" and not first["capture"]["attestation_used"]
            and {r["rule_id"]: r["result"] for r in first["policy"]["rules"]} ==
                {r["rule_id"]: r["result"] for r in outcomes},
            "first-run view changed existing scoped policy decisions")
    copies = examples / "copy-profile-050"
    cap = json.loads(cli("report", copies / "changed", "--assessment", "--policy",
                         copies / "policy.json", "--format", "json", "--strict",
                         expected=(5,)).stdout)["policy"]
    require(cap["overall"] == "violates"
            and all(n in cap["rules"][0]["reason"] for n in ("8192", "4096")),
            "shipped byte cap did not identify retained overage")
    for case, p95 in (("fast", "10000000"), ("slow", "58000000")):
        evidence = json.loads(cli("profile", "residence", examples / "cleanup-050" / case,
                                  "--format", "json").stdout)
        require(evidence["synthetic"] is True and evidence["policy_decision"] is None
                and evidence["episode_history"]["completed_p95_ns"] == p95,
                f"{case}: packaged residence changed duration or invented a policy")

    buffers = "ordinary-buffers-synthetic"
    bounce_scope(report(buffers, 4, 12, {("heap-dmabuf-objects", "result"): "12"}), None)
    buffers_text = cli("report", "--format", "markdown", examples / buffers).stdout
    require("1 confirmed allocation, 1 unresolved FD association, 2 successful mmaps, "
            "1 importer map, 1 final release" in buffers_text,
            "DMA-BUF summary lost distinct lifecycle observations")

    tdx = "tdx-interfaces"
    bounce_scope(report(tdx, 4, 5, {
        ("tdx-conversions", "request"): "2",
        ("tdx-conversions", "result"): "1",
        ("tdx-conversions", "native_rejection"): "1",
        ("tdx-ve-metadata", "native_rejection"): "1",
    }), None)
    tdx_text = cli("report", "--format", "text", examples / tdx).stdout
    require(all(any(cue in line and "tdx-conversions" in line for line in tdx_text.splitlines())
                for cue in ("requested=share", "requested=restore"))
            and any("tdx-ve-metadata" in line and "result=-1" in line for line in tdx_text.splitlines()),
            "TDX replay lost the requested directions or separate VE")

    comparison = examples / "observations-compare"
    for case, rc, compatibility, reason, delta in (
        ("changed", 0, "compatible", "compatible", 4096),
        ("reference", 0, "compatible", "compatible", 0),
        ("missing", 4, "unavailable", "metric-missing", None),
    ):
        result = json.loads(cli("compare", comparison / "reference", comparison / case,
                                "--left-role", "baseline", "--right-role", "candidate",
                                "--left-workload", "synthetic-demo", "--right-workload", "synthetic-demo",
                                "--left-epoch", "1", "--right-epoch", "1", "--metric", "pool-used-bytes",
                                "--format", "json", expected=(rc,)).stdout)
        row, = result["rows"]
        require(result["workload_provenance"] == "caller-asserted"
                and (row["source"], row["metric"], row["scope"]) == ("sharing-census", "pool-used-bytes", "guest-view")
                and (row["compatibility"], row["reason"], row["delta"]) == (compatibility, reason, delta),
                f"{case}: comparison confused changed, quiet, and missing observations")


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
    for guide in (bundle / "QUICKSTART.md", bundle / "docs/portable-quickstart.md"):
        for name in ("first-run.md", "observations-quick-tour.md"):
            target = (bundle / "docs" / name).relative_to(guide.parent)
            require(f"]({target})" in guide.read_text(encoding="utf-8")
                    and (guide.parent / target).is_file(), f"broken {guide.name} link to {target}")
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
        require(report["verdict"]["delivered"] == "30" and report["integrity"]["status"] == "verified",
                "example report lost its known attempt total or integrity status")
        cli("report", "--strict", capture)
        cli("report", "--strict", root / "examples/lifecycle-copy", expected=(4,))
        top = cli("top", "--interval", "20s", root / "examples/lifecycle-copy").stdout
        require("bounce_attempts = 168 count" in top and "copy_original_to_bounce_bytes = 688128 bytes" in top,
                "top replay lost its known attempt/copy totals")
        # An attempt-only capture holds no evidence for either interpreter.
        # Verify refusal; never present this as a positive run.
        compare = cli("compare", capture, capture, "--left-role", "original", "--right-role", "replay",
                      "--left-workload", "example", "--right-workload", "example", "--left-epoch", "0",
                      "--right-epoch", "0", "--format", "json", expected=(2,))
        require(not compare.stdout and "no-requested-metrics" in compare.stderr, "compare accepted a capture without its metrics")
        policy = cli("report", "--policy", root / "examples/policies/closed-scope.json", capture, expected=(2,))
        require(not policy.stdout and "snapshot exposure" in policy.stderr, "policy accepted a capture without exposure evidence")
        verify_synthetic_replays(cli, root, version)
    print(f"{image or 'local'}: {digest}; {len(files)} embedded objects; doctor={doctor['verdict']}; "
          "report=30 attempts; top=168 attempts and 688128 copy bytes; compare/policy refuse input without evidence; "
          "sealed DMA, DMA-BUF, TDX, native policy and changed/quiet/missing controls verified")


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
        # Reuse the same already-authorized capture. A hosted kernel can
        # expose different or fewer sources. Never require a particular
        # ambient value and never print host configuration or raw output.
        assessed = run("report", "--assessment", "--format", "json", capture)
        require(assessed.returncode == 0, "hookless single-run assessment failed")
        first = json.loads(assessed.stdout)
        questions = {q["question"]: q for q in first["questions"]}
        require(first["capture"]["integrity"] == "verified" and first["policy"] is None
                and not first["capture"]["attestation_used"]
                and questions["host-access"]["outcome"] == "unknown"
                and questions["cpu-copy-original-to-bounce"]["outcome"] == "unknown",
                "a first-use report claimed a policy, host access, attestation or unrecorded copy")
        eligible = sum(q["outcome"] in ("observed", "measured-zero") for q in questions.values())
        print(f"hookless first use: {eligible}/{len(questions)} descriptive questions witnessed; "
              "no reference or attestation, unrecorded copy and host access remain unknown")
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
