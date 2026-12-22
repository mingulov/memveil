# SPDX-License-Identifier: GPL-3.0-or-later
"""Check timing only for the helper's own write and finalized native capture."""

import json
import sys
from pathlib import Path

MAX_NATIVE_JSON_BYTES = 16 * 1024 * 1024
RECEIPT_SCHEMA = "memveil-owned-write-window-v1"


def read_json(path):
    with path.open("rb") as source:
        raw = source.read(MAX_NATIVE_JSON_BYTES + 1)
    if len(raw) > MAX_NATIVE_JSON_BYTES:
        raise ValueError("native JSON limit")
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError("expected a native JSON object")
    return value


def ns(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 20 or not (
        value.isascii() and value.isdecimal() and (not value.startswith("0") or value == "0")
    ):
        raise ValueError("expected canonical native decimal")
    number = int(value)
    if number > 2**64 - 1:
        raise ValueError("native time limit")
    return number


def check(output, before, after, duration):
    session = read_json(output / "io" / "session.json")
    report = read_json(output / "io.report.json")
    capture = session["capture"]
    integrity = report["integrity"]
    session_id = session["session_id"]
    if (capture["mode"] != "live" or capture["finalized"] is not True
            or session["synthetic"] is not False or report["synthetic"] is not False
            or not isinstance(session_id, str) or not session_id or report["session_id"] != session_id
            or integrity["status"] != "verified" or integrity["commitment"] != "verified"):
        return "unverified-active-window", {}
    if capture["end_reason"] != "duration":
        return "unexpected-end-reason", {}

    floor = ns(capture["window"]["start_ns"])
    end = ns(capture["window"]["end_ns"])
    planned = duration * 1_000_000_000
    if not (floor < end and 0 < before < after and 4 <= duration <= 300):
        return "invalid-timing", {}
    if not floor <= before < after < end:
        return "outside-capture-window", {}
    # Stricter than the recorder, which counts duration from its ready line,
    # at or after this floor: after a slow start this can refuse a covered write.
    if after >= floor + planned:
        return "outside-requested-window", {}
    return None, {
        "workload_bytes": 32 * 1024 * 1024,
        "start_offset_ns": str(before - floor),
        "end_offset_ns": str(after - floor),
        "recorded_window_ns": str(end - floor),
        "planned_active_ns": str(planned),
    }


def main(args):
    try:
        output, before, after, duration = args
        reason, details = check(Path(output), ns(before), ns(after), ns(duration))
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        reason, details = "timing-metadata-unavailable", {}
    if reason is None:
        receipt = {"schema": RECEIPT_SCHEMA, "status": "contained", **details}
    else:
        receipt = {"schema": RECEIPT_SCHEMA, "status": "unproven", "reason": reason}
    print(json.dumps(receipt, sort_keys=True))
    return 0 if reason is None else 3


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
