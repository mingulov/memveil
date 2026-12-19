#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Journal-gate guest side: owned N-page stimuli plus native ledger exports.

Runs on a leased ordinary harness only, as root, with the
controller-supplied owned oracle module. One --collect run drives
bounded N-page request/result/revert cycles through the owned
oracle (module load, wrapper requests, native ledger, unload),
then one per-CPU bpftrace second-count pass over a fresh cycle,
and exports the native rows, entry/exit counts, per-CPU counts,
and cleanup states as JSON for the host gate to judge. The host
re-verifies every export and never trusts guest verdicts.

This script never provisions anything (no installs, no VM or
network operations) and never loads the oracle module outside a
leased harness: --collect refuses unless MEMVEIL_JOURNAL_GUEST=1
is set in the guest environment, and refuses on confidential CPU
capabilities, on a missing or drifting tracer, or on any
out-of-bounds parameter. --self-check runs anywhere without
privileges and performs no privileged operation.
"""

import argparse
import hashlib
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path

GUEST_ENV = "MEMVEIL_JOURNAL_GUEST"
OWNED_GUEST_ENV = "MEMVEIL_OWNED_REGION_GUEST"
PER_CPU_MAPS = ("@journal_req", "@journal_res")


def guest_root():
    """Repository root above this file (host or shipped guest tree).

    The gate ships the guest files FLAT (journal_guest.py,
    owned_region.py, kernels.lock.json side by side), so beside
    the script the root is the script's own directory; in the
    host repo tree (tests/vm/journal_guest.py) it is the third
    parent as before.
    """
    here = Path(__file__).resolve().parent
    if ((here / "kernels.lock.json").is_file()
            and (here / "owned_region.py").is_file()):
        return here
    return here.parent.parent


def owned_region_dir():
    """Directory holding the shipped owned-oracle runner.

    Flat guest tree: the root itself; host repo tree:
    root/tests/confidential. Refuses when the runner is in
    neither layout instead of running a partial collection.
    """
    root = guest_root()
    if (root / "owned_region.py").is_file():
        return root
    nested = root / "tests" / "confidential"
    if (nested / "owned_region.py").is_file():
        return nested
    raise ValueError("owned oracle runner is not shipped with this guest")


def shipped_lock_path():
    """Path of the shipped kernels lock in either layout.

    Flat guest tree: beside the root; host repo tree:
    root/tests/vm. Refuses when the lock is in neither layout.
    """
    root = guest_root()
    flat = root / "kernels.lock.json"
    if flat.is_file():
        return flat
    nested = root / "tests" / "vm" / "kernels.lock.json"
    if nested.is_file():
        return nested
    raise ValueError("shipped kernels lock is missing")


def load_owned_region():
    """Import the owned-oracle runner from the shipped tree.

    The guest tree ships the exact tree bytes; a missing import
    refuses instead of running a partial collection.
    """
    sys.path.insert(0, str(owned_region_dir()))
    try:
        import owned_region
    except ImportError:
        raise ValueError("owned oracle runner is not shipped with this guest")
    return owned_region


def enter_owned_guest():
    """Assert the owned-disposable-guest environment for the runner.

    The owned-oracle runner's contract requires the CALLER to set
    MEMVEIL_OWNED_REGION_GUEST=1 before invoking it (precedent:
    tests/confidential/spikes/journal_spike.py sets it in-process;
    tests/kernel/README.md sets it on the command line).
    collect() calls this only after every gate check passes
    (guest env knob, root, BTF, explicit oracle module, bounds,
    ordinary CPU, locked tracer) — exactly the owned disposable
    guest the knob asserts.
    """
    os.environ[OWNED_GUEST_ENV] = "1"


def digest(path):
    found = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1048576), b""):
            found.update(chunk)
    return found.hexdigest()


def per_cpu_program(pages):
    return (
        "kprobe:set_memory_decrypted /pid == cpid && arg1 == %d/ "
        "{ @journal_req[cpu] = count(); }\n"
        "kprobe:set_memory_encrypted /pid == cpid && arg1 == %d/ "
        "{ @journal_req[cpu] = count(); }\n"
        "kretprobe:set_memory_decrypted /pid == cpid && retval == 0/ "
        "{ @journal_res[cpu] = count(); }\n"
        "kretprobe:set_memory_encrypted /pid == cpid && retval == 0/ "
        "{ @journal_res[cpu] = count(); }\n"
    ) % (pages, pages)


def parse_per_cpu(text):
    """Strict per-CPU second-count parse of `bpftrace -f json` output.

    Accepts exactly the two journal maps keyed by canonical
    decimal CPU id (ASCII digits, no leading zeros: "0" and
    "00" are different spellings of one bucket and refuse);
    anything else (foreign maps, scalar shapes, bad keys,
    non-canonical or aliased buckets, duplicate literal keys,
    loss markers) refuses. Repeated keys refuse during the
    JSON parse itself, before any bucket check could see a
    collapsed map. Returns {map: {cpu: count}}.

    Shared by the guest collector and the host verdict, so
    both sides refuse identically: a non-text input (None,
    a number) refuses NAMED here — never a bare TypeError
    off `len()` — a malformed JSON line refuses NAMED
    (never a bare JSONDecodeError subtype), and an
    over-deep line refuses NAMED (never a bare
    RecursionError). Sanitize-on-raise: every failure
    rebinds the guest-holding locals and re-raises the
    same message with `from None`, so host `-l --tb=long`
    frames stay clean.
    """
    try:
        if not isinstance(text, str):
            raise ValueError("per-CPU tracer output is not text")
        if len(text) > 65536:
            raise ValueError("tracer output exceeded bound")

        def unique(pairs):
            result = {}
            for key, value in pairs:
                if key in result:
                    raise ValueError(
                        "duplicate JSON key in tracer output")
                result[key] = value
            return result

        counts = {}
        for line in text.splitlines():
            try:
                item = json.loads(line, object_pairs_hook=unique)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    "invalid tracer document: %s" % exc)
            if not isinstance(item, dict):
                raise ValueError("invalid tracer document")
            if item.get("type") == "attached_probes":
                # The probes row carries a data object:
                # a null (or otherwise unshaped) `data`
                # refuses NAMED — never a bare
                # `AttributeError` off `.get`. A probe
                # count other than four falls through to
                # the map check below and refuses there,
                # as before.
                data = item.get("data")
                if not isinstance(data, dict):
                    raise ValueError(
                        "attached_probes row data is not an object")
                if data.get("probes") == 4:
                    continue
            if item.get("type") != "map" or not isinstance(
                    item.get("data"), dict):
                raise ValueError("unexpected tracer output or loss")
            for name, buckets in item["data"].items():
                if name not in PER_CPU_MAPS or name in counts:
                    raise ValueError(
                        "missing, duplicate or foreign count map")
                if not isinstance(buckets, dict) or not buckets:
                    raise ValueError(
                        "per-CPU buckets are not a keyed map")
                parsed = {}
                for cpu, value in buckets.items():
                    # The length bound runs before int() so
                    # a megabyte of digits refuses NAMED
                    # instead of escaping as a stdlib
                    # ValueError from the digit limit.
                    if (not isinstance(cpu, str)
                            or not cpu.isascii()
                            or not cpu.isdigit()
                            or len(cpu) > 20
                            or type(value) is not int
                            or value < 0):
                        raise ValueError("invalid per-CPU bucket")
                    number = int(cpu)
                    if str(number) != cpu or number in parsed:
                        raise ValueError(
                            "non-canonical or aliased per-CPU bucket")
                    parsed[number] = value
                counts[name] = parsed
        if set(counts) != set(PER_CPU_MAPS):
            raise ValueError("incomplete per-CPU counts")
        return counts
    except ValueError as exc:
        message = str(exc)
        text = ""
        line = ""
        item = {}
        data = {}
        name = ""
        buckets = {}
        parsed = {}
        cpu = ""
        value = 0
        counts = {}
        raise ValueError(message) from None
    except RecursionError:
        # Belt-and-braces: an over-deep tracer line (or any
        # over-deep structure below this shared parse)
        # collapses here into a NAMED malformed-evidence
        # refusal — never a bare RecursionError naming no
        # section — so host and guest refuse identically.
        # Catching is safe: the failing descent already
        # unwound to this frame, and this handler neither
        # recurses nor allocates beyond small constants
        # and one static message (no guest interpolation).
        text = ""
        line = ""
        item = {}
        data = {}
        name = ""
        buckets = {}
        parsed = {}
        cpu = ""
        value = 0
        counts = {}
        raise ValueError(
            "per-CPU tracer output is malformed: nesting exceeds bounds"
        ) from None


def collect(args):
    if os.environ.get(GUEST_ENV) != "1":
        raise ValueError(
            "refuses off-harness: needs %s=1 on a leased harness"
            % GUEST_ENV)
    if os.geteuid() != 0:
        raise ValueError("guest root required")
    if not Path("/sys/kernel/btf/vmlinux").is_file():
        raise ValueError("readable kernel BTF required")
    module = Path(args.module)
    if module.is_symlink() or not module.is_file():
        raise ValueError("oracle module is not a regular file")
    if module.stat().st_size > 16 * 1024 * 1024:
        raise ValueError("oracle module exceeds size bound")
    if not 1 <= args.pages <= 256:
        raise ValueError("pages outside bounded test limits")
    if not 3 <= args.cycles <= 10:
        raise ValueError("cycles outside bounded test limits")
    if not 1 <= args.retain_seconds <= 3:
        raise ValueError("retention outside bounded test limits")
    flags = Path("/proc/cpuinfo").read_text(encoding="utf-8").split()
    if any(flag in flags for flag in ("sev", "sev_snp", "tdx_guest")):
        raise ValueError("ordinary guest runner refuses confidential "
                         "CPU capabilities")
    owned_region = load_owned_region()
    # The tracer arrives as a controller-resolved absolute
    # path (never a bare command name): the same canonical
    # executable feeds the version probe, the transport
    # cycles, and the per-CPU pass, and the runner binds
    # its digest before and after collection.
    tracer = str(owned_region.resolve_tracer(args.tracer))
    version = subprocess.run([tracer, "--version"], capture_output=True,
                             text=True, encoding="utf-8", check=True,
                             timeout=60).stdout.strip()
    lock = json.loads(shipped_lock_path().read_text(encoding="utf-8"))
    if version != lock["tools"]["bpftrace"]:
        raise ValueError("tracer version differs from the shipped lock")
    # The controller-resolved tracer identity binds before
    # collection: the transport re-verifies it after its own
    # cycles, and the per-CPU pass re-verifies it again after
    # itself (it runs after the transport's check), so the
    # export never carries a stale digest over swapped bytes.
    bound = owned_region.digest(tracer)
    output = Path(args.output)
    if output.exists():
        raise ValueError("output directory already exists")
    transport_args = argparse.Namespace(
        module=module, output=output, pages=args.pages,
        cycles=args.cycles, retain_seconds=args.retain_seconds,
        tracer=tracer)
    enter_owned_guest()
    if owned_region.transport(transport_args) != 0:
        raise ValueError("owned transport cycles did not pass")
    transport = json.loads(
        (output / "transport.json").read_text(encoding="utf-8"))
    second = run_per_cpu_pass(owned_region, module, output, args.pages,
                              tracer, bound)
    export = {
        "schema": "memveil-journal-gate-export/1",
        "test_only": True,
        "kernel_release": os.uname().release,
        "pages": str(args.pages),
        "transport_sha256": digest(output / "transport.json"),
        "transport": transport,
        "per_cpu": second,
        "state_claim": "unavailable",
    }
    owned_region.save_new(output / "journal-gate.json", export)
    print("journal-guest: collect complete: %d transport cycles plus "
          "one per-CPU second-count pass" % args.cycles)
    return 0


def run_per_cpu_pass(owned_region, module, output, pages, tracer,
                     bound):
    """One fresh worker cycle under the per-CPU second-count program.

    bound is the pre-collection tracer digest: the pass runs
    after the transport's own digest check, so it re-verifies
    the tracer identity before interpreting any output and
    records the re-measured digest for the controller.
    """
    import secrets

    epoch = secrets.randbelow(2**64 - 1) + 1
    target = output / "percpu-cycle.json"
    child = [sys.executable, str(owned_region_dir() / "owned_region.py"),
             "--worker", "--module", str(module.resolve()),
             "--output", str(target.resolve()), "--epoch", str(epoch),
             "--pages", str(pages), "--retain-seconds", "0"]
    proc = subprocess.run(
        [tracer, "-f", "json", "-e", per_cpu_program(pages),
         "-c", shlex.join(child)],
        capture_output=True, text=True, encoding="utf-8", timeout=180)
    if proc.returncode or proc.stderr.strip():
        raise ValueError("per-CPU tracer or worker failed")
    if len(proc.stdout) > 65536:
        raise ValueError("per-CPU tracer output exceeded bound")
    after = owned_region.verify_tracer_stable(tracer, bound)
    counts = parse_per_cpu(proc.stdout)
    receipt = json.loads(target.read_text(encoding="utf-8"))
    if receipt["status"] != "PASS" or receipt["cleanup"] != "unloaded":
        raise ValueError("per-CPU worker or cleanup did not pass")
    if receipt["rows"] != [["shared", str(pages), 0],
                           ["private", str(pages), 0]]:
        raise ValueError("per-CPU native rows did not succeed")
    sums = {name: sum(buckets.values())
            for name, buckets in counts.items()}
    if sums != {"@journal_req": 2, "@journal_res": 2}:
        raise ValueError("per-CPU sums disagree with the native cycle")
    return {"epoch": str(epoch), "pages": str(pages),
            "counts": {name: {str(cpu): value
                              for cpu, value in buckets.items()}
                       for name, buckets in counts.items()},
            "sums": {name: str(value) for name, value in sums.items()},
            "tracer_stdout": proc.stdout,
            "tracer_sha256": after,
            "receipt_sha256": digest(target),
            "receipt": target.name,
            "cleanup": receipt["cleanup"],
            "native_rows": len(receipt["rows"])}


def self_check():
    """Offline checks: parsing round-trips plus refusal probes.

    Performs no privileged operation and loads nothing.
    """
    owned_region = load_owned_region()
    ledger = ("epoch=5 ordinal=1 direction=shared pages=16 result=0\n"
              "epoch=5 ordinal=2 direction=private pages=16 result=0\n")
    rows = owned_region.parse_ledger(ledger, 5, 16)
    if rows != [("shared", "16", 0), ("private", "16", 0)]:
        raise ValueError("self-check ledger round-trip mismatch")
    sample = (
        '{"type": "attached_probes", "data": {"probes": 4}}\n'
        '{"type": "map", "data": {"@journal_req": {"0": 1, "3": 1}}}\n'
        '{"type": "map", "data": {"@journal_res": {"0": 2}}}\n')
    counts = parse_per_cpu(sample)
    if counts != {"@journal_req": {0: 1, 3: 1},
                  "@journal_res": {0: 2}}:
        raise ValueError("self-check per-CPU parse mismatch")
    for bad in (
            None,
            7,
            '{"type": "map", "data": {"@journal_req": {"0": 1}}}\n',
            '{"type": "map", "data": {"@foreign": {"0": 1}}}\n'
            '{"type": "map", "data": {"@journal_res": {"0": 1}}}\n',
            '{"type": "map", "data": {"@journal_req": {"cpu0": 1}}}\n'
            '{"type": "map", "data": {"@journal_res": {"0": 1}}}\n',
            '{"type": "map", "data": {"@journal_req": {"0": 1, "00": 1}}}\n'
            '{"type": "map", "data": {"@journal_res": {"0": 1}}}\n',
            '{"type": "map", "data": {"@journal_req": {"0": 99, "0": 2}}}\n'
            '{"type": "map", "data": {"@journal_res": {"0": 1}}}\n',
            '{"type": "map", "data": {"@journal_req": {"01": 1}}}\n'
            '{"type": "map", "data": {"@journal_res": {"0": 1}}}\n',
            '{"type": "map", "data": {"@journal_req": 2}}\n'
            '{"type": "map", "data": {"@journal_res": {"0": 1}}}\n'):
        try:
            parse_per_cpu(bad)
        except (ValueError, KeyError, TypeError):
            continue
        raise ValueError("self-check accepted a malformed count map")
    env = dict(os.environ)
    env.pop(GUEST_ENV, None)
    # Lane contract: child stdio is UTF-8 even under a
    # hostile ambient PYTHONIOENCODING.
    env["PYTHONIOENCODING"] = "utf-8"
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve()), "--collect",
         "--module", "absent.ko", "--output", "absent",
         "--pages", "4", "--cycles", "3", "--retain-seconds", "1"],
        capture_output=True, text=True, encoding="utf-8",
        timeout=60, env=env)
    if proc.returncode == 0 or GUEST_ENV not in proc.stderr:
        raise ValueError("self-check off-harness refusal missing")
    print("journal-guest: self-check passed")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--collect", action="store_true",
                        help="run the leased-harness collection")
    parser.add_argument("--self-check", action="store_true",
                        help="run offline checks without privileges")
    parser.add_argument("--module", default=None,
                        help="controller-supplied oracle module (.ko)")
    parser.add_argument("--output", default=None,
                        help="new export directory to create")
    parser.add_argument("--pages", type=int, default=4)
    parser.add_argument("--cycles", type=int, default=3)
    parser.add_argument("--retain-seconds", type=int, default=1)
    parser.add_argument("--tracer", default=None,
                        help="absolute path to the tracer executable")
    args = parser.parse_args(argv)
    try:
        if args.self_check and not args.collect:
            return self_check()
        if args.collect and not args.self_check:
            if args.module is None or args.output is None:
                parser.error("--collect needs --module and --output")
            return collect(args)
        parser.error("choose exactly one of --collect or --self-check")
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print("journal-guest: FAIL: %s" % exc, file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
