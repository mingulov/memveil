#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Examples gate: the worked example reproduces its README.

Runs the built binary over examples/real-capture in all three
formats and asserts the numbers the example README promises
(exit 0, 30 bounce attempts, zero detail loss, lifecycle/copy/
conversion/region rows unavailable). Fails when the example or
its documentation drifts from the product.
"""

import json
import os
import shlex
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(
    os.path.dirname(os.path.abspath(__file__))))
from support.program import PROGRAM

BIN = PROGRAM
EXAMPLE = os.path.join(ROOT, "examples", "real-capture")
EXAMPLE3 = os.path.join(ROOT, "examples", "lifecycle-copy")


def check(name, cond, detail=""):
    if not cond:
        print("FAIL %s %s" % (name, detail))
        sys.exit(1)
    print("ok %s" % name)


def report(fmt, cap=None):
    proc = subprocess.run(
        [BIN, "report", "--format", fmt, cap or EXAMPLE],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    return proc


def check_three_channel():
    check("3ch-readme-exists",
          os.path.isfile(os.path.join(EXAMPLE3, "README.md")))
    readme = open(os.path.join(EXAMPLE3, "README.md")).read()
    check("3ch-readme-exit", "exit 0" in readme)
    for token in ("bounce_attempts = 168",
                  "copy_original_to_bounce_bytes = 688128",
                  "copy_bounce_to_original_bytes = 409600",
                  "completed_lifetime_count = 168"):
        check("3ch-readme-%s" % token.split(" ")[0], token in readme)
    proc = report("text", EXAMPLE3)
    check("3ch-text-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    for row in ("bounce_attempts = 168",
                "copy_original_to_bounce_bytes = 688128",
                "copy_bounce_to_original_bytes = 409600",
                "completed_lifetime_count = 168",
                "detail: partial",
                "terminal: partial",
                "correlation: complete_for_scope"):
        check("3ch-text-%s" % row.split(" ")[0].replace(":", ""),
              row in proc.stdout)

    proc = report("json", EXAMPLE3)
    check("3ch-json-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    try:
        doc = json.loads(proc.stdout)
    except ValueError as err:
        print("FAIL 3ch-json-parses %s" % err)
        sys.exit(1)
    check("3ch-json-parses", True)
    want = {"bounce_attempts": "168",
            "copy_original_to_bounce_bytes": "688128",
            "copy_bounce_to_original_bytes": "409600",
            "completed_lifetime_count": "168"}
    for name, value in sorted(want.items()):
        got = [m for m in doc["metrics"]
               if m["name"] == name
               and (m.get("dimensions") or {}).get("device_id") is None]
        check("3ch-json-%s" % name, len(got) == 1
              and got[0]["value"] == value,
              json.dumps(got)[:160])
    check("3ch-json-terminal-partial",
          doc["quality"]["terminal"]["status"] == "partial")
    incomplete = [f for f in doc["findings"]
                  if f["code"] == "CAPTURE_INCOMPLETE"]
    check("3ch-json-incomplete-finding", len(incomplete) == 1
          and bool(incomplete[0]["evidence_refs"]))

    proc = report("markdown", EXAMPLE3)
    check("3ch-markdown-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    check("3ch-markdown-count", "bounce\\_attempts" in proc.stdout
          and "| 168 |" in proc.stdout)
    check("3ch-markdown-copy", "copy\\_original\\_to\\_bounce\\_bytes"
          in proc.stdout and "| 688128 |" in proc.stdout)

    proc = subprocess.run(
        [BIN, "top", "--no-wait", "--interval", "60s", EXAMPLE3],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    check("3ch-top-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    check("3ch-top-count", "bounce_attempts = 168" in proc.stdout)


def jq_lines():
    with open(os.path.join(ROOT, "docs", "observations-quick-tour.md")) as page:
        return [line.strip() for line in page if "| jq -e '" in line]


def check_jq_limits():
    """The two limit lines of the page, run as written but for the paths."""
    lines = jq_lines()
    check("jq-two-lines", len(lines) == 2, repr(lines))
    if not shutil.which("jq"):
        print("skip jq-limits: no jq")
        return
    copy, count = lines
    synthetic = os.path.join(ROOT, "tests", "fixtures", "ordinary-dma-synthetic")
    # (name, line, recording, limit on the page, limit, exit)
    for name, line, capture, shown, limit, expected in (
            ("copy-within", copy, EXAMPLE3, "1048576", "688128", 0),
            ("copy-over", copy, EXAMPLE3, "1048576", "688127", 1),
            ("copy-unrecorded", copy, EXAMPLE, "1048576", "1048576", 1),
            ("count-within", count, synthetic, "<= 9'", "<= 9'", 0),
            ("count-over", count, synthetic, "<= 9'", "<= 8'", 1),
            ("count-cut", count, synthetic, "| jq -e",
             "| jq '.observations.withheld_facts = \"1\"' | jq -e", 1),
            ("count-unrecorded", count, EXAMPLE3, "<= 9'", "<= 9'", 1)):
        command = line.replace("./bin/memveil", shlex.quote(BIN)).replace(
            "DIR", shlex.quote(capture)).replace(shown, limit)
        proc = subprocess.run(["sh", "-c", command], stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True)
        check("jq-" + name, proc.returncode == expected,
              "exit %d: %s" % (proc.returncode, proc.stderr.strip()))


def main():
    readme = open(os.path.join(EXAMPLE, "README.md")).read()
    check("readme-states-exit", "exit 0" in readme)
    check("readme-states-count", "bounce_attempts = 30" in readme)

    proc = report("text")
    check("text-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    check("text-count", "bounce_attempts = 30" in proc.stdout)
    check("text-detail-loss",
          "detail: complete_for_scope loss=0" in proc.stdout)
    for row in ("successful_allocations = unavailable",
                "copy_original_to_bounce_bytes = unavailable",
                "conversion_request_bytes = unavailable"):
        check("text-%s" % row.split(" ")[0], row in proc.stdout)
    check("text-verdict", "verdict: complete" in proc.stdout)

    proc = report("json")
    check("json-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    try:
        doc = json.loads(proc.stdout)
    except ValueError as err:
        print("FAIL json-parses %s" % err)
        sys.exit(1)
    check("json-parses", True)
    attempts = [m for m in doc["metrics"]
                if m["name"] == "bounce_attempts"
                and (m.get("dimensions") or {}).get("device_id") is None]
    check("json-count", len(attempts) == 1
          and attempts[0]["value"] == "30",
          json.dumps(attempts)[:160])
    check("json-verdict", doc["verdict"]["name"] == "complete")
    check("json-no-incomplete-finding",
          all(f["code"] != "CAPTURE_INCOMPLETE" for f in doc["findings"]))

    proc = report("markdown")
    check("markdown-exit", proc.returncode == 0,
          "exit %d: %s" % (proc.returncode, proc.stderr.strip()))
    check("markdown-count", "bounce\\_attempts" in proc.stdout
          and "| 30 |" in proc.stdout)

    check_three_channel()
    check_jq_limits()

    print("examples: all checks passed")
    return 0


def test_the_examples():
    assert not main()
