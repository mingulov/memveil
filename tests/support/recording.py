# SPDX-License-Identifier: GPL-3.0-or-later
"""Check recordings and reports without the program.

The shipped schemas say which form is right. The rest is counted again
from events.ndjson: the seal over the events, attempts and bytes.
"""

from collections import Counter
import hashlib
import json
from pathlib import Path

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

SCHEMAS = {path.name: json.loads(path.read_text()) for path in (
    Path(__file__).resolve().parents[2] / "schemas").glob("*.schema.json")}
REGISTRY = Registry().with_resources(
    (name, Resource.from_contents(doc)) for name, doc in SCHEMAS.items())
VALIDATORS = {name: Draft202012Validator(doc, registry=REGISTRY)
              for name, doc in SCHEMAS.items()}
MAX_LINE, MAX_FILE, MAX_DEPTH = 65536, 16777216, 64
# A report names at most this many devices; a note counts the others.
MAX_DEVICES = 2041
# Without one of these events a row has no value.
SOURCES = {
    "successful_allocations": {"map_result"},
    "copy_original_to_bounce_bytes": {"copy"},
    "copy_bounce_to_original_bytes": {"copy"},
    "live_observed_allocation_bytes": {"map_result", "unmap"},
    "pool_used_bytes": {"pool_sample"},
    "pool_capacity_bytes": {"pool_sample"},
}


def require(ok, why):
    if not ok:
        raise ValueError(why)


def _once(pairs):
    require(len({key for key, _ in pairs}) == len(pairs), "a key twice")
    return dict(pairs)


def _no_number(text):
    raise ValueError("a number that is not JSON: " + text)


def _depth(value):
    level, depth = [value], 0
    while level:
        depth += 1
        level = [item for node in level if isinstance(node, (dict, list))
                 for item in (node.values() if isinstance(node, dict)
                              else node)]
    return depth


def parse(data):
    """JSON without a repeated key, a NaN or a deep nesting."""
    doc = json.loads(data.decode("utf-8"), object_pairs_hook=_once,
                     parse_constant=_no_number)
    require(_depth(doc) <= MAX_DEPTH, "nested too deep")
    return doc


def valid(family, doc):
    """The shipped schema of this version accepts the document."""
    name = "%s-v%s.schema.json" % (family, doc.get("schema_version"))
    require(name in VALIDATORS, "no schema " + name)
    fault = next(VALIDATORS[name].iter_errors(doc), None)
    require(fault is None, fault and "%s: %s: %s" % (
        name, fault.json_path, fault.message[:300]))


def without_old_keys(doc):
    """No recording has these keys now. Goes when the examples are recorded again."""
    if isinstance(doc, list):
        return [without_old_keys(one) for one in doc]
    if not isinstance(doc, dict):
        return doc
    return {key: without_old_keys(value) for key, value in doc.items()
            if key not in ("profile_id", "grade")}


def recount(session, raw, old=False):
    """Check the events against their schema and seal, and count them."""
    lines = raw.splitlines(keepends=True) if b"\r" not in raw else [raw]
    require(not raw or raw.endswith(b"\n"), "the last line has no end")
    out = {"attempts": Counter(), "bytes": Counter(), "kinds": Counter()}
    for number, line in enumerate(lines):
        require(len(line) <= MAX_LINE + 1, "a line is too long")
        event = parse(line)
        valid("event", without_old_keys(event) if old else event)
        require(event["session_id"] == session["session_id"],
                "an event of another recording")
        require(event["seq"] == str(number), "the sequence has a hole")
        out["kinds"][event["kind"]] += 1
        if event["kind"] == "bounce_attempt":
            device = event["data"]["device_id"]
            out["attempts"][device] += 1
            out["bytes"][device] += int(event["data"]["requested_bytes"])
    seal = session["capture"].get("integrity")
    require(seal is not None, "the recording has no seal")
    require((seal["events_bytes"], seal["line_count"], seal["events_sha256"])
            == (str(len(raw)), str(len(lines)),
                hashlib.sha256(raw).hexdigest()), "integrity mismatch")
    require({kind: int(n) for kind, n in seal["kinds"].items() if n != "0"}
            == out["kinds"], "integrity mismatch of the kinds")
    return out


def read_capture(path, old=False):
    """(session, counts) of a finished recording that is right."""
    data = Path(path, "session.json").read_bytes()
    require(len(data) <= MAX_FILE, "session.json is too large")
    session = parse(data)
    valid("session", without_old_keys(session) if old else session)
    require("commitment" in session["capture"]
            or session["schema_version"] == "0.2.0", "no commitment")
    return session, recount(session, Path(path, "events.ndjson").read_bytes(), old)


def compare(report, session, counts):
    """The report says what the recording says."""
    valid("report", report)
    for key in ("session_id", "synthetic", "environment", "device_catalog"):
        require(report[key] == session[key], key + " differs")
    require(report.get("end_reason") == session["capture"].get("end_reason"),
            "end_reason differs")
    seal = session["capture"]["integrity"]
    require(report["integrity"] == {
        "status": "verified", "verified_bytes": seal["events_bytes"],
        "verified_events": seal["line_count"], "commitment":
        "verified" if "commitment" in session["capture"] else "absent"},
        "the integrity is not that of the recording")
    require(report["quality"]["terminal"]["status"] != "complete_for_scope"
            or session["quality"]["terminal"]["status"]
            == "complete_for_scope", "the end is complete only in the report")
    if report["verdict"]["name"] == "complete":
        detail = report["quality"]["detail"]
        require(session["stop"]["outcome"] == "complete"
                and detail["loss_count"] == "0"
                and {detail["status"], report["quality"]["terminal"][
                    "status"]} == {"complete_for_scope"}, "false complete")
    verdict, lost = report["verdict"], report["quality"]["detail"]["loss_count"]
    if verdict["name"] == "partial_known_loss":
        require(lost is not None, "a known loss without a number")
        require(verdict["loss_ratio_bps"] != "0" or lost == "0",
                "a loss of 0 percent with lost records")
    else:
        require(verdict["loss_ratio_bps"] is not None
                or verdict["name"] == "partial_unknown_loss",
                "a complete report without a loss ratio")
    rows = {}
    for row in report["metrics"]:
        key = (row["name"], *row["dimensions"].values())
        require(key not in rows, "a row twice: %s" % (key,))
        rows[key] = row
        require((row["value"] is None) == (row["measurement"]
                                           == "unavailable"),
                "%s: value and measurement differ" % row["name"])
    want = {("bounce_attempts", None): counts["attempts"].total(),
            ("requested_bounce_bytes", None): counts["bytes"].total()}
    devices = sorted(counts["attempts"])
    for device in devices[:MAX_DEVICES]:
        want["bounce_attempts", device] = counts["attempts"][device]
        want["requested_bounce_bytes", device] = counts["bytes"][device]
    names = {name for name, _ in want}
    got = {(name, device): row["value"]
           for (name, device, *_), row in rows.items() if name in names}
    # Unknown is not 0: without an event a row may have no value.
    require(set(got) <= set(want) and all(
        got.get(key) == str(value) or got.get(key) is None and not value
        for key, value in want.items()),
        "attempts or bytes differ from the events")
    more = len(devices) - MAX_DEVICES
    require(sum("detail rows" in note for note in report["limitations"])
            == (more > 0), "the note about more devices")
    require(more <= 0 or any(note.startswith("%d device" % more)
                             for note in report["limitations"]),
            "the number of the other devices")
    for name, kinds in SOURCES.items():
        if not kinds & set(counts["kinds"]):
            row = rows.get((name, None, None))
            require(row is None or row["value"] is None,
                    name + " without an event")
