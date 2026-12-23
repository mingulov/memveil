# SPDX-License-Identifier: GPL-3.0-or-later
"""Bracket an owned direct read or a balanced series of local guest controls."""

import argparse
import json
import os
from pathlib import Path
import random
import re
import signal
import stat
import subprocess
import sys
import time

NS = 1_000_000_000
READINESS_LIMIT = 16 * 1024
JSON_LIMIT = 16 * 1024 * 1024
MIN_EVENTS_BYTES = 128 * 1024
MAX_EVENTS_BYTES = 32 * 1024 * 1024
SERIES_MAX_DURATION_S = 15
IDLE_NS = 200_000_000
READ_BYTES = 64 * 1024 * 1024
MEMORY_PATTERN = b"\x05" * (64 * 1024)
CONTROL_PHASES = {
    "idle": ("monotonic_idle_ns", IDLE_NS),
    "memory-1mib": ("logical_memory_bytes", 1024 * 1024),
    "memory-8mib": ("logical_memory_bytes", 8 * 1024 * 1024),
    "direct-read-64mib": ("logical_read_bytes", READ_BYTES),
}
# Ordinary DMA close may first spend 5 s settling DMA and then
# 30 s draining attempt-trace, before resolving and sealing. These
# are separate phases, not the native 5 s stop-quality threshold.
RECORD_CLOSE_ALLOWANCE_S = 45
RECORD_TERM_GRACE_S = 8
RECORD_KILL_REAP_S = 2
HOOKLESS = "mapping-inventory,exposure-context"
COPY = "attempt-trace,copy-actual"
CAPABILITIES = ("dma-paths", "attempt-trace,dma-paths", HOOKLESS, COPY)
READY = re.compile(rb"ready session=([A-Za-z0-9._:-]{1,128}) start_ns=([0-9]{1,20})\n")


def now():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC)


def ns(value):
    if not isinstance(value, str) or not re.fullmatch(r"0|[1-9][0-9]{0,19}", value):
        raise ValueError("invalid native time")
    number = int(value)
    if number >= 2**64:
        raise ValueError("native time overflow")
    return number


def read_limited(path, limit):
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    if len(raw) > limit:
        raise ValueError("input exceeds limit")
    return raw


def ready_from(path):
    raw = read_limited(path, READINESS_LIMIT)
    rows = [line for line in raw.splitlines(keepends=True) if line.startswith(b"ready ")]
    if not rows or len(rows) == 1 and not rows[0].endswith(b"\n"):
        return None
    match = READY.fullmatch(rows[0]) if len(rows) == 1 else None
    if not match:
        raise ValueError("no unique recorder readiness")
    return match[1].decode("ascii"), ns(match[2].decode("ascii"))


def wait_ready(record, path):
    """The ready line, and a clock value from before the recorder wrote it (0 if unknown)."""
    # A first sweep of the guest's memory comes before ready.
    stop = now() + 120 * NS
    listening = 0
    while record.poll() is None and now() < stop:
        try:
            read_at = now()
            if ready := ready_from(path):
                return ready, listening
            listening = read_at
        except ValueError:
            break
        time.sleep(0.01)
    return None


def kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def wait(process, timeout):
    """Stop our workload/helper process on timeout or interruption."""
    try:
        return process.wait(timeout=timeout)
    except BaseException:
        if process.poll() is None:
            kill_group(process)
            process.wait()
        raise


def wait_record(record, readiness_ns, duration):
    # Anchor one outer deadline at observed readiness. Time already
    # spent running the owned workload cannot restart this budget.
    deadline = readiness_ns + (duration + RECORD_CLOSE_ALLOWANCE_S) * NS
    remaining = deadline - now()
    if remaining <= 0:
        raise subprocess.TimeoutExpired("record", 0)
    status = record.wait(timeout=remaining / NS)
    if now() >= deadline:
        raise subprocess.TimeoutExpired("record", remaining / NS)
    return status


def stop_record(record):
    if record.poll() is not None:
        return True
    record.terminate()
    try:
        record.wait(timeout=RECORD_TERM_GRACE_S)
    except subprocess.TimeoutExpired:
        kill_group(record)
        try:
            record.wait(timeout=RECORD_KILL_REAP_S)
        except subprocess.TimeoutExpired:
            return False
    return True


def bounded(argv, stdout, stderr, timeout):
    with (stdout.open("xb") if stdout else open(os.devnull, "wb")) as out, (
        stderr.open("xb") if stderr else open(os.devnull, "wb")
    ) as err:
        with subprocess.Popen(argv, stdout=out, stderr=err, start_new_session=True) as process:
            return wait(process, timeout)


def prove(session, report, ready, before, after, duration, listening=0):
    capture = session["capture"]
    integrity = report["integrity"]
    window = capture["window"]
    start, end = ns(window["start_ns"]), ns(window["end_ns"])
    session_id, ready_start = ready
    if (capture["mode"] != "live" or capture["finalized"] is not True
            or session["synthetic"] is not False or report["synthetic"] is not False
            or session["session_id"] != session_id or report["session_id"] != session_id
            or integrity["status"] != "verified" or integrity["commitment"] != "verified"
            # The ready line reports recorder startup; the committed floor is attach.
            or not 0 < ready_start <= start):
        return "unverified-active-window", {}
    if capture["end_reason"] != "duration":
        return "unexpected-end-reason", {}
    if not 0 < start <= before < after < end:
        return "outside-capture-window", {}
    # The recorder counts duration from its ready line, no earlier than either value.
    if after >= max(start, listening) + duration * NS:
        return "outside-requested-window", {}
    return None, {
        "workload_bytes": READ_BYTES,
        "start_offset_ns": str(before - start),
        "end_offset_ns": str(after - start),
        "recorded_window_ns": str(end - start),
        "planned_active_ns": str(duration * NS),
    }


def prove_follow_up(session, report, before, after, requested_ms):
    capture = session["capture"]
    integrity = report["integrity"]
    boundary = session.get("workload_boundary")
    if (session.get("schema_version") != "0.3.4"
            or capture.get("commitment", {}).get("version") != "4"
            or integrity.get("status") != "verified"
            or integrity.get("commitment") != "verified"
            or not isinstance(boundary, dict)
            or boundary.get("version") != "1"
            or boundary.get("clock") != "guest_monotonic_active"
            or boundary.get("supplier") != "local-controller"):
        return "workload-receipt-unverified", {}
    body = boundary.get("receipt")
    requested = requested_ms * 1_000_000
    if (boundary.get("rejected") is not False or not isinstance(body, dict)
            or ns(body.get("completion_earliest_ns")) != before
            or ns(body.get("completion_latest_ns")) != after
            or ns(boundary.get("requested_follow_up_ns")) != requested):
        return "workload-receipt-mismatch", {}
    horizon = ns(boundary.get("active_end_ns"))
    if not ns(boundary.get("readiness_ns")) <= before < after <= ns(body.get("received_ns")) <= horizon:
        return "workload-receipt-mismatch", {}
    observed = horizon - after
    return (None if observed >= requested else "incomplete-follow-up"), {
        "readiness_ns": boundary["readiness_ns"],
        "completion_earliest_ns": str(before),
        "completion_latest_ns": str(after),
        "active_end_ns": str(horizon),
        "post_workload_observed_ns": str(observed),
        "post_workload_requested_ns": str(requested),
    }


def copy_source(session, profile_id):
    """Describe only the native descriptor and retained rows after verified readback."""
    capture = session["capture"]
    descriptor = session.get("capabilities", {}).get("copy_bytes", {})
    if (capture.get("copy_capability_binding") != "1"
            or descriptor.get("status") not in ("partial", "verified")
            or not profile_id or descriptor.get("profile_id") != profile_id
            or descriptor.get("hooks") != ["fentry:swiotlb_bounce", "fexit:swiotlb_bounce"]):
        return None
    count = ns(capture["integrity"]["kinds"]["copy"])
    return {"status": descriptor["status"], "profile_id": descriptor["profile_id"],
            "scope": "guest-wide", "retained_records": str(count),
            "workload_exercised": None}


def recording_status(started=False, exit_code=None):
    return {
        "started": started,
        "exit_code": exit_code,
        "verified_finalized": False,
        "reported_end_reason": None,
        "verified_event_bytes": None,
        "verified_events": None,
        "terminal_status": None,
    }


def observe_final_recording(recording, session, report):
    capture = session["capture"]
    integrity = report["integrity"]
    # Independent from workload timing and ready-line success. These
    # are native readback fields from this invocation's private output,
    # not a claim that the requested duration elapsed.
    if (capture["mode"] == "live" and capture["finalized"] is True
            and session["synthetic"] is False and report["synthetic"] is False
            and isinstance(session["session_id"], str) and session["session_id"]
            and session["session_id"] == report["session_id"]
            and integrity["status"] == integrity["commitment"] == "verified"):
        ns(integrity["verified_bytes"])
        ns(integrity["verified_events"])
        recording.update(
            verified_finalized=True,
            reported_end_reason=capture["end_reason"],
            verified_event_bytes=integrity["verified_bytes"],
            verified_events=integrity["verified_events"],
            terminal_status=report.get("quality", {}).get("terminal", {}).get("status"),
        )


def passive_readiness(path, requested):
    """Project a separate native doctor result; never promote it to a capture witness."""
    data = json.loads(read_limited(path, JSON_LIMIT))
    if (data.get("schema_version") != "0.1.1" or data["mode"] != "passive"
            or data["provenance"]["origin"] != "live" or data["requested"] != requested):
        raise ValueError("unexpected passive doctor scope")
    capabilities = data["capabilities"]
    ids = [row["id"] for row in capabilities]
    if len(set(ids)) != len(ids) or set(ids) - set(requested):
        raise ValueError("unexpected passive capabilities")
    by_id = {row["id"]: row for row in capabilities}
    return {
        "mode": "passive", "origin": "live", "path_exercised": None,
        "profile_id": data["profile"]["profile_id"],
        "profile_matched": data["profile"]["matched"],
        "profile_status": data["profile"].get("status"),
        "capabilities": [{"id": cap, "status": by_id[cap]["status"],
                          "reason_code": by_id[cap]["reason_code"]}
                         if cap in by_id else {"id": cap, "status": "not-reported", "reason_code": None}
                         for cap in requested],
    }


def control_state(phase):
    unit, amount = CONTROL_PHASES[phase]
    return {"status": "not-run", "unit": unit, "planned_units": str(amount),
            "completed_units": None, "path_status": "unconfirmed", "path_witness": None}


def run_control(phase, args, output, storage):
    if phase == "idle":
        start = now()
        # No intended workload I/O. Scheduler delays are retained in the actual span.
        time.sleep(IDLE_NS / NS)
        elapsed = now() - start
        return elapsed if elapsed >= IDLE_NS else None
    if phase == "direct-read-64mib":
        return READ_BYTES if bounded([*storage, "read", args.prepared], output / "read.stdout",
                                     output / "read.stderr", args.duration) == 0 else None
    # Allocate, write and digest-check only our own generated bytes. Python and the
    # pattern are already loaded; paging and guest background I/O remain possible.
    size = CONTROL_PHASES[phase][1]
    payload = bytearray(size)
    for offset in range(0, size, len(MEMORY_PATTERN)):
        payload[offset:offset + len(MEMORY_PATTERN)] = MEMORY_PATTERN
    return size if sum(payload) == MEMORY_PATTERN[0] * size else None


def experiment(args, output, storage, phase=None):
    common = ["--capability", args.capability]
    if args.profiles_dir:
        common += ["--profiles-dir", args.profiles_dir]
    if args.profile:
        common += ["--profile", args.profile]
    details = {} if phase is None else {"control": control_state(phase), "passive_readiness": None}
    doctor_path = output / "doctor.stdout"
    check_profile = phase is not None or args.capability == COPY
    doctor_status = bounded([args.memveil, "doctor", *(["--json"] if check_profile else []), *common],
                            doctor_path, output / "doctor.stderr", 30)
    if check_profile:
        try:
            details["passive_readiness"] = passive_readiness(doctor_path, args.capability.split(","))
        except (OSError, KeyError, TypeError, ValueError, RecursionError):
            return ("passive-readiness-unavailable" if doctor_status == 0 else "doctor-refused"), details
    if doctor_status != 0:
        return "doctor-refused", details

    if args.capability == COPY:
        selected = details["passive_readiness"]["profile_id"]
        # Paths select a document. The resolved profile ID must still agree
        # between passive admission and the bound recorder descriptor.
        if not selected or ("/" not in args.profile and not args.profile.endswith(".json")
                            and selected != args.profile):
            return "passive-readiness-unavailable", details

    capture = output / "capture"
    stdout = output / "record.stdout"
    read_status = "not-run"
    with stdout.open("xb") as out, (output / "record.stderr").open("xb") as err:
        # A Popen context manager would wait again without a timeout on exit.
        follow_up = (
            ["--observe-after-ms", str(args.observe_after_ms)]
            if args.observe_after_ms is not None else []
        )
        record = subprocess.Popen(
            [args.memveil, "record", *common, "--duration", str(args.duration),
             "--max-events-bytes", str(args.max_events_bytes), "--output", str(capture), *follow_up],
            stdin=subprocess.PIPE if follow_up else None,
            stdout=out, stderr=err, start_new_session=True,
        )
        try:
            ready, listening = wait_ready(record, stdout) or (None, 0)
            reason = None
            if ready is None:
                reason = "no-unique-readiness"
                stop_record(record)
            else:
                before = now()
                if not 0 < ready[1] <= before or record.poll() is not None:
                    reason = "no-active-budget"
                else:
                    completed = None
                    try:
                        completed = run_control(phase or "direct-read-64mib", args, output, storage)
                        status = "completed" if completed is not None else "failed"
                    except subprocess.TimeoutExpired:
                        status = "timeout"
                    except MemoryError:
                        status = "failed"
                    after = now()
                    if phase in (None, "direct-read-64mib"):
                        read_status = status
                    if phase is not None:
                        details["control"].update(status=status, completed_units=(
                            str(completed) if completed is not None else None))
                        if completed is not None:
                            details["control"]["path_status"] = "control-completed-path-unconfirmed"
                    if completed is None:
                        reason = ("direct-read-" if phase in (None, "direct-read-64mib") else "control-") + status
                    if record.stdin is not None:
                        try:
                            if completed is not None:
                                record.stdin.write(f"complete {ready[0]} {before} {after}\n".encode("ascii"))
                        except BrokenPipeError:
                            reason = reason or "workload-receipt-not-delivered"
                        finally:
                            try:
                                record.stdin.close()
                            except BrokenPipeError:
                                reason = reason or "workload-receipt-not-delivered"
                try:
                    wait_record(record, before, args.duration)
                except subprocess.TimeoutExpired:
                    reason = "record-finalization-timeout"
                    stop_record(record)
        except KeyboardInterrupt:
            stopped = stop_record(record)
            details.update(recording=recording_status(True, record.returncode), read_status=read_status)
            if not stopped:
                details["recorder_exit_observed"] = False
            return "interrupted", details
        except BaseException:
            stop_record(record)
            raise

    recording = recording_status(True, record.returncode)
    details.update(recording=recording, read_status=read_status)
    if record.returncode is None:
        return reason or "record-exit-unobserved", {**details, "recorder_exit_observed": False}
    if record.returncode != 0 and reason is None:
        reason = "record-failed"
    session_path = capture / "session.json"
    if not session_path.is_file():
        return reason or "record-failed", details
    rendered = output / "capture.report.json"
    try:
        session_bytes = read_limited(session_path, JSON_LIMIT)
        report_status = bounded([args.memveil, "report", "--format", "json", str(capture)],
                                rendered, output / "report.stderr", 30)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return reason or "report-refused", details
    if report_status != 0:
        return reason or "report-refused", details
    try:
        if session_bytes != read_limited(session_path, JSON_LIMIT):
            return reason or "timing-metadata-changed", details
        session = json.loads(session_bytes)
        report = json.loads(read_limited(rendered, JSON_LIMIT))
        observe_final_recording(recording, session, report)
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        return reason or "timing-metadata-unavailable", details
    if reason is not None:
        return reason, details
    if (recording["verified_finalized"]
            and ns(recording["verified_event_bytes"]) > args.max_events_bytes):
        return "capture-over-event-budget", details
    try:
        if ready_from(stdout) != ready:
            return "no-unique-readiness", details
    except ValueError:
        return "no-unique-readiness", details
    reason, proof = prove(session, report, ready, before, after, args.duration, listening)
    if phase is not None:
        proof.pop("workload_bytes", None)
    if reason is None and args.observe_after_ms is not None:
        reason, horizon = prove_follow_up(session, report, before, after, args.observe_after_ms)
        proof.update(horizon)
        if args.capability == COPY and horizon:
            proof["copy_source"] = copy_source(session, details["passive_readiness"]["profile_id"])
            if proof["copy_source"] is None:
                reason = reason or "copy-descriptor-unavailable"
    return reason, {**details, **proof}


def run_trial(args, output, storage, phase=None):
    try:
        reason, details = experiment(args, output, storage, phase)
    except (OSError, KeyError, TypeError, ValueError, RecursionError, subprocess.TimeoutExpired):
        reason, details = "timing-metadata-unavailable", {}
    except KeyboardInterrupt:
        reason, details = "interrupted", {}
    receipt = {
        "schema": "memveil-direct-read-window-v1",
        "status": "contained",
        "requested_duration_s": args.duration,
        "max_events_bytes": args.max_events_bytes,
        "recording": recording_status(),
        "read_status": "not-run",
        **details,
    }
    if phase is not None:
        receipt["schema"] = "memveil-local-control-window-v1"
        receipt.setdefault("control", control_state(phase))
        receipt.setdefault("passive_readiness", None)
    if reason:
        receipt.update(status="unproven", reason=reason)
    with (output / "workload-window.json").open("x") as stream:
        print(json.dumps(receipt, sort_keys=True), file=stream)
    return receipt


def save_summary(output, filename, summary):
    scratch = output / (filename + ".tmp")
    created = False
    try:
        with scratch.open("x") as stream:
            created = True
            print(json.dumps(summary, sort_keys=True), file=stream)
        scratch.replace(output / filename)
    finally:
        if created:
            scratch.unlink(missing_ok=True)


def run_sweep(args, output, storage):
    budgets = {"a": args.max_events_bytes, "b": args.compare_max_events_bytes}
    rows = [{"trial": f"{number:02d}-{label}", "max_events_bytes": budgets[label],
             "status": "not-run", "reason": "not-attempted"}
            for number, label in enumerate("abba", 1)]
    summary = {
        "schema": "memveil-ordinary-budget-sweep-v1",
        "requested_duration_s": args.duration,
        "capability": args.capability,
        "sequence": "ABBA",
        "trials": rows,
        "status": "running",
    }
    filename = "budget-sweep.json"
    contained, complete = run_series(args, output, storage, filename, summary)
    print(f"{contained}/{len(rows)} reads contained; see {output / filename}")
    return 0 if complete else 3


def run_local_controls(args, output, storage):
    order = list(CONTROL_PHASES)
    random.Random(args.local_controls).shuffle(order)
    rows = [
        {"trial": f"{i:02d}-{phase}", "phase": phase,
         "block": "initial" if i <= len(order) else "held-out",
         "status": "not-run", "reason": "not-attempted"}
        for i, phase in enumerate(order + order[::-1], 1)
    ]
    summary = {
        "schema": "memveil-local-controls-v1", "seed": args.local_controls,
        "capability": args.capability, "profile_selector": args.profile,
        "requested_duration_s": args.duration, "max_events_bytes_per_trial": args.max_events_bytes,
        "requested_follow_up_ns": str(args.observe_after_ms * 1_000_000),
        "trials": rows, "status": "running", "path_witness": "unavailable",
        "limitations": ["Trial labels and completed units come from this local controller, not the capture commitment.",
                        "Memory and idle phases intend no device I/O; paging, ambient work and recording overhead may remain.",
                        "Neither a completed read nor passive compatibility proves SWIOTLB, DMA or another device path."],
    }
    filename = "local-controls.json"
    contained, complete = run_series(args, output, storage, filename, summary)
    print(f"{contained}/{len(rows)} local control timings contained; see {output / filename}")
    print("Control completion is logical work only; device paths are unconfirmed.")
    return 0 if complete else 3


def run_series(args, output, storage, filename, summary):
    rows = summary["trials"]
    active = None
    try:
        save_summary(output, filename, summary)
        for row in rows:
            path = output / row["trial"]
            path.mkdir(mode=0o700)
            active = row
            row.update(status="running")
            row.pop("reason", None)
            save_summary(output, filename, summary)
            case = argparse.Namespace(**{**vars(args), "max_events_bytes": row.get("max_events_bytes", args.max_events_bytes)})
            receipt = run_trial(case, path, storage, row.get("phase"))
            row.update({key: value for key, value in receipt.items() if key != "schema"})
            active = None
            save_summary(output, filename, summary)
            if receipt.get("reason") in ("interrupted", "doctor-refused", "passive-readiness-unavailable") or (
                    receipt.get("recorder_exit_observed") is False):
                summary["stop_reason"] = receipt["reason"]
                break
    except KeyboardInterrupt:
        if active is not None and active["status"] == "running":
            active.update(status="unproven", reason="interrupted")
        summary["stop_reason"] = "interrupted"
    contained = sum(row["status"] == "contained" for row in rows)
    complete = contained == len(rows) and "stop_reason" not in summary
    summary["status"] = "contained" if complete else "unproven"
    save_summary(output, filename, summary)
    return contained, complete


def control_seed(value):
    try:
        seed = ns(value)
        if seed < 2**32:
            return seed
    except ValueError:
        pass
    raise argparse.ArgumentTypeError("expected a decimal seed from 0 to 4294967295")


def event_budget(value):
    try:
        budget = ns(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expected an unsigned decimal event-byte budget") from exc
    if not MIN_EVENTS_BYTES <= budget <= MAX_EVENTS_BYTES:
        raise argparse.ArgumentTypeError("use an event-byte budget from 131072 to 33554432")
    return budget


def interrupted(_signum, _frame):
    raise KeyboardInterrupt


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--memveil", default="memveil")
    parser.add_argument("--profiles-dir")
    parser.add_argument("--profile", help="explicit profile for DMA and copy selections")
    parser.add_argument("--capability", required=True, choices=CAPABILITIES)
    parser.add_argument("--duration", required=True, type=int, help="active seconds, 4–300")
    parser.add_argument("--observe-after-ms", type=int,
                        help="require a committed post-workload observation horizon in milliseconds")
    parser.add_argument("--max-events-bytes", type=event_budget, default=MAX_EVENTS_BYTES,
                        help="requested native event-byte budget, default 33554432")
    series = parser.add_mutually_exclusive_group()
    series.add_argument("--compare-max-events-bytes", type=event_budget,
                        help="run a four-window ABBA series with this second budget (duration at most 15)")
    series.add_argument("--local-controls", type=control_seed, metavar="SEED",
                        help="run eight local idle/memory/read controls with a held-out order (requires a follow-up)")
    parser.add_argument("prepared", help="owned workload directory printed by prepare")
    parser.add_argument("output", type=Path, help="new directory under an owned capture parent")
    args = parser.parse_args()
    if not 4 <= args.duration <= 300:
        parser.error("--duration must be from 4 to 300")
    if args.observe_after_ms is not None and not 1 <= args.observe_after_ms <= min(300_000, args.duration * 1000):
        parser.error("--observe-after-ms must be positive and within the recording duration")
    if args.compare_max_events_bytes is not None:
        if args.duration > SERIES_MAX_DURATION_S:
            parser.error("budget series duration must not exceed 15 seconds per window")
        if args.compare_max_events_bytes == args.max_events_bytes:
            parser.error("budget series requires two distinct event-byte budgets")
    if args.local_controls is not None:
        if args.duration > SERIES_MAX_DURATION_S:
            parser.error("local control duration must not exceed 15 seconds per window")
        if args.observe_after_ms is None:
            parser.error("--local-controls requires --observe-after-ms")
    if args.capability == COPY and args.observe_after_ms is None:
        parser.error("copy collection requires --observe-after-ms")
    if args.capability != HOOKLESS and not args.profile:
        parser.error("DMA and copy selections require an explicit --profile")

    os.umask(0o077)
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        parser.error("output already exists")
    storage = ["bash", str(Path(__file__).resolve().with_name("run.sh"))]
    try:
        if args.local_controls is not None:
            # Pin the spelling to an owned private parent before the existence check at mkdir.
            parent = output.parent.resolve(strict=True)
            info = parent.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
                print("Local controls require a privately writable capture parent owned by this user.", file=sys.stderr)
                return 3
            output = parent / output.name
        preflight = subprocess.run(
            [*storage, "preflight", args.prepared, str(output.parent)], timeout=15, check=False,
        )
        if preflight.returncode != 0:
            return 3
        output.mkdir(mode=0o700)
    except (OSError, subprocess.TimeoutExpired):
        print("Storage preflight or private output creation failed.", file=sys.stderr)
        return 3

    signal.signal(signal.SIGTERM, interrupted)
    if args.compare_max_events_bytes is not None:
        return run_sweep(args, output, storage)
    if args.local_controls is not None:
        return run_local_controls(args, output, storage)
    receipt = run_trial(args, output, storage)
    if reason := receipt.get("reason"):
        print(f"Active read timing unproven ({reason}); retained output: {output}", file=sys.stderr)
        return 3
    print(f"64 MiB direct read contained in the active capture: {output / 'workload-window.json'}")
    print("Timing only; no DMA, sustained observation, or device attribution is established.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
