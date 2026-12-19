# SPDX-License-Identifier: GPL-3.0-or-later
"""Run the owned 64 MiB direct-read control in one admitted active window."""

import argparse
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import sys
import time

NS = 1_000_000_000
READINESS_LIMIT = 16 * 1024
JSON_LIMIT = 16 * 1024 * 1024
MIN_EVENTS_BYTES = 128 * 1024
MAX_EVENTS_BYTES = 32 * 1024 * 1024
SERIES_MAX_DURATION_S = 15
# Ordinary DMA close may first spend 5 s settling DMA and then
# 30 s draining attempt-trace, before resolving and sealing. These
# are separate phases, not the native 5 s stop-quality threshold.
RECORD_CLOSE_ALLOWANCE_S = 45
RECORD_TERM_GRACE_S = 8
RECORD_KILL_REAP_S = 2
CAPABILITIES = ("dma-paths", "attempt-trace,dma-paths", "mapping-inventory,exposure-context")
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
    stop = now() + 30 * NS
    while record.poll() is None and now() < stop:
        try:
            if ready := ready_from(path):
                return ready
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


def prove(session, report, ready, before, after, duration):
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
    # The collector's runtime deadline is attach + duration, not its final scan/seal.
    if after >= start + duration * NS:
        return "outside-requested-window", {}
    return None, {
        "workload_bytes": 64 * 1024 * 1024,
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
        "post_workload_observed_ns": str(observed),
        "post_workload_requested_ns": str(requested),
    }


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


def experiment(args, output, storage):
    common = ["--capability", args.capability]
    if args.profiles_dir:
        common += ["--profiles-dir", args.profiles_dir]
    if args.profile:
        common += ["--profile", args.profile]
    if bounded([args.memveil, "doctor", *common], output / "doctor.stdout",
               output / "doctor.stderr", 30) != 0:
        return "doctor-refused", {}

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
            ready = wait_ready(record, stdout)
            reason = None
            if ready is None:
                reason = "no-unique-readiness"
                stop_record(record)
            else:
                before = now()
                if not 0 < ready[1] <= before or record.poll() is not None:
                    reason = "no-active-budget"
                else:
                    try:
                        result = bounded(
                            [*storage, "read", args.prepared], output / "read.stdout",
                            output / "read.stderr", args.duration,
                        )
                        read_status = "completed" if result == 0 else "failed"
                        if result != 0:
                            reason = "direct-read-failed"
                    except subprocess.TimeoutExpired:
                        read_status = "timeout"
                        reason = "direct-read-timeout"
                    after = now()
                    if record.stdin is not None:
                        try:
                            if read_status == "completed":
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
            details = {"recording": recording_status(True, record.returncode),
                       "read_status": read_status}
            if not stopped:
                details["recorder_exit_observed"] = False
            return "interrupted", details
        except BaseException:
            stop_record(record)
            raise

    recording = recording_status(True, record.returncode)
    details = {"recording": recording, "read_status": read_status}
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
    reason, proof = prove(session, report, ready, before, after, args.duration)
    if reason is None and args.observe_after_ms is not None:
        reason, horizon = prove_follow_up(session, report, before, after, args.observe_after_ms)
        proof.update(horizon)
    return reason, {**details, **proof}


def run_trial(args, output, storage):
    try:
        reason, details = experiment(args, output, storage)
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
    if reason:
        receipt.update(status="unproven", reason=reason)
    with (output / "workload-window.json").open("x") as stream:
        print(json.dumps(receipt, sort_keys=True), file=stream)
    return receipt


def save_sweep(output, summary):
    scratch = output / "budget-sweep.json.tmp"
    created = False
    try:
        with scratch.open("x") as stream:
            created = True
            print(json.dumps(summary, sort_keys=True), file=stream)
        scratch.replace(output / "budget-sweep.json")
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
    active = None
    try:
        save_sweep(output, summary)
        for row in rows:
            path = output / row["trial"]
            path.mkdir(mode=0o700)
            active = row
            row.update(status="running")
            row.pop("reason", None)
            save_sweep(output, summary)
            case = argparse.Namespace(**{**vars(args), "max_events_bytes": row["max_events_bytes"]})
            receipt = run_trial(case, path, storage)
            row.update({key: value for key, value in receipt.items() if key != "schema"})
            active = None
            save_sweep(output, summary)
            if receipt.get("reason") in ("interrupted", "doctor-refused") or (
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
    save_sweep(output, summary)
    print(f"{contained}/{len(rows)} reads contained; see {output / 'budget-sweep.json'}")
    return 0 if complete else 3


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
    parser.add_argument("--profile", help="explicit profile for the two DMA selections")
    parser.add_argument("--capability", required=True, choices=CAPABILITIES)
    parser.add_argument("--duration", required=True, type=int, help="active seconds, 4–300")
    parser.add_argument("--observe-after-ms", type=int,
                        help="require a committed post-read observation horizon in milliseconds")
    parser.add_argument("--max-events-bytes", type=event_budget, default=MAX_EVENTS_BYTES,
                        help="requested native event-byte budget, default 33554432")
    parser.add_argument("--compare-max-events-bytes", type=event_budget,
                        help="run a four-window ABBA series with this second budget (duration at most 15)")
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
    if args.capability != CAPABILITIES[-1] and not args.profile:
        parser.error("DMA selections require an explicit --profile")

    os.umask(0o077)
    output = args.output.absolute()
    if output.exists() or output.is_symlink():
        parser.error("output already exists")
    storage = ["bash", str(Path(__file__).resolve().with_name("run.sh"))]
    try:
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
    receipt = run_trial(args, output, storage)
    if reason := receipt.get("reason"):
        print(f"Active read timing unproven ({reason}); retained output: {output}", file=sys.stderr)
        return 3
    print(f"64 MiB direct read contained in the active capture: {output / 'workload-window.json'}")
    print("Timing only; no DMA, sustained observation, or device attribution is established.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
