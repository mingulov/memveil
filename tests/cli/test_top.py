#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Top CLI harness: replay summaries over fixture captures.

Drives the built memveil binary: usage errors, refresh blocks,
device display filtering, the long-lived policy, replay-prefix
equivalence with report, hostile-name escaping, SIGINT
handling, and live-mode failure behavior.
"""

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REPO = os.path.dirname(ROOT)
from support.program import PROGRAM
BIN = PROGRAM
NESTED = os.path.join(REPO, "tests", "fixtures", "lifecycle",
                      "lifecycle-nested")
LONG = os.path.join(REPO, "tests", "fixtures", "lifecycle",
                    "long-window")
OPEN = os.path.join(REPO, "tests", "fixtures", "lifecycle",
                    "open-at-end")
ESCAPE = os.path.join(REPO, "tests", "fixtures", "reader", "escape")


def run(args, **kw):
    return subprocess.run([BIN] + args, capture_output=True, text=True,
                          **kw)


def check(name, cond, detail=""):
    assert cond, "%s %s" % (name, detail)


def stop_asleep(proc, sign):
    """Send a signal while the program waits for its next refresh."""
    deadline = time.monotonic() + 120
    while "nanosleep" not in open("/proc/%d/wchan" % proc.pid).read():
        assert proc.poll() is None, "top ended before the signal"
        assert time.monotonic() < deadline, "top does not wait"
        time.sleep(0.01)
    proc.send_signal(sign)
    try:
        return proc.communicate(timeout=120)
    finally:
        proc.kill()


def replay_navigation_checks():
    def bodies(result):
        check("navigation-command", result.returncode == 0, result.stderr)
        return [part.split("\n", 1) for part in result.stdout.split("--- refresh ")[1:]]

    paced = run(["top", "--interval", "1s", "--full", NESTED], timeout=120)
    fast = run(["top", "--no-wait", "--interval", "1s", "--full", NESTED], timeout=120)
    check("unpaced-same-output", paced.returncode == fast.returncode == 0
          and (paced.stdout, paced.stderr) == (fast.stdout, fast.stderr), fast.stderr)

    grid = ["top", "--no-wait", "--interval=500ms", "--full"]
    all_frames = bodies(run(grid + [NESTED], timeout=120))
    focus = bodies(run(grid + ["--refresh-range=750ms:1250ms", NESTED], timeout=120))
    check("subsecond-grid", [frame[0].split(" @ ")[1].split(" ns")[0] for frame in all_frames]
          == ["1500000000", "2000000000", "2500000000"])
    check("focus-retains-carry-in", len(focus) == 2
          and "@ 2000000000 ns" in focus[0][0]
          and "open_mappings = 1" in focus[0][1]
          and focus[0][1] == all_frames[1][1])
    check("focus-final-equivalence", focus[-1][1] == all_frames[-1][1]
          == run(["report", NESTED]).stdout)
    first = bodies(run(grid + ["--refresh-range", "0ms:1s", NESTED], timeout=120))
    check("focus-half-open", len(first) == 2 and first[0][1] == all_frames[0][1])
    empty = bodies(run(grid + ["--refresh-range", "3s:4s", NESTED], timeout=120))
    check("focus-empty-keeps-summary", len(empty) == 1 and empty[0][1] == all_frames[-1][1])
    strict = run(grid + ["--strict", "--refresh-range=750ms:1250ms", NESTED], timeout=120)
    check("focus-strict-unchanged", strict.returncode == 4 and
          strict.stdout.split("--- refresh ")[-1].split("\n", 1)[1] == focus[-1][1])

    # Before the first orphan release the mapping relationship is
    # uncertain. A prefix must withhold it without poisoning a later
    # frame in which the pre-window release has explained the class.
    pre_window = os.path.join(REPO, "tests", "fixtures", "lifecycle", "pre-window-releases")
    latch_grid = ["top", "--no-wait", "--interval=50ms", "--full"]
    # A short interval needs a range; without waits, only what a record changed.
    check("short-interval-needs-a-range", run(latch_grid + [pre_window]).returncode == 2)
    latch_all = bodies(run(latch_grid + ["--refresh-range=0s:1h", pre_window], timeout=120))
    check("no-refresh-twice", [frame[0].split(" @ ")[1].split(" ns")[0] for frame in latch_all]
          == ["1050000000", "1150000000", "1250000000", "1350000000", "4000000000"])
    latch_focus = bodies(run(latch_grid + ["--refresh-range=350ms:450ms", pre_window], timeout=120))
    check("focus-mapping-coverage-independent-of-hidden-rows", len(latch_focus) == 2
          and latch_focus[0][1] == latch_all[3][1]
          and latch_focus[-1][1] == latch_all[-1][1])
    check("mapping-view-early-prefix-still-unknown", "@ 1250000000 ns" in latch_all[2][0]
          and "live_observed_allocation_bytes = unavailable" in latch_all[2][1])
    independent_report = run(["report", pre_window], timeout=120)
    check("mapping-view-recovers-when-observed-evidence-explains-loss",
          independent_report.returncode == 0
          and "live_observed_allocation_bytes = 4096" in independent_report.stdout
          and latch_focus[-1][1] == independent_report.stdout)

    detail_gap = os.path.join(REPO, "tests", "fixtures", "lifecycle", "quality-gap-open")
    gap_replay = bodies(run(latch_grid + ["--refresh-range=300ms:500ms", detail_gap], timeout=120))
    gap_report = run(["report", detail_gap], timeout=120)
    check("mapping-view-does-not-recover-across-observed-gap", gap_report.returncode == 0
          and gap_replay[-1][1] == gap_report.stdout
          and "live_observed_allocation_bytes = unavailable" in gap_report.stdout)

    sealed = os.path.join(REPO, "tests", "fixtures", "ordinary-dma-synthetic")
    sealed_grid = ["top", "--no-wait", "--interval=1ms", "--full"]
    sealed_all = bodies(run(sealed_grid + ["--refresh-range=0s:1h", sealed], timeout=120))
    sealed_focus = bodies(run(sealed_grid + ["--refresh-range=498ms:675ms", sealed], timeout=120))
    check("focus-sealed-prefixes", len(sealed_focus) == 4
          and [frame[1] for frame in sealed_focus[:-1]]
          == [frame[1] for frame in sealed_all[1:4]])
    check("focus-sealed-final", sealed_focus[-1][1] == sealed_all[-1][1]
          and "integrity: verified" in sealed_focus[-1][1])

    for bad in ("", "1s", "1s:1s", "2s:1s", ":1s", "0s:", "0s:99999999999999999999ms"):
        refused = run(["top", "--refresh-range=" + bad, NESTED], timeout=120)
        check("focus-refuses-bad-range", refused.returncode == 2 and not refused.stdout)


def lifetime_bounds_checks():
    def cohort(path, threshold):
        proc = run(["report", "--format", "json", "--long-lived-after", threshold, path], timeout=120)
        check("lifetime-bound-report", proc.returncode == 0, proc.stderr)
        metrics = {row["name"]: row for row in json.loads(proc.stdout)["metrics"]
                   if not row.get("device_id") and row["name"].startswith("mapping_lifetime_")}
        suffixes = ("threshold_ns", "observed_births", "at_least_lower_count",
                    "at_least_upper_count", "unresolved_count")
        keys = ["mapping_lifetime_" + suffix for suffix in suffixes]
        check("lifetime-bound-present", all(key in metrics for key in keys), str(sorted(metrics)))
        check("lifetime-bound-upper-is-a-gauge", metrics[keys[3]]["aggregation"] == "gauge")
        return tuple(int(metrics[key]["value"]) for key in keys)

    recorded = os.path.join(REPO, "examples", "lifecycle-copy")
    check("lifetime-bound-recorded-no-second-tail", cohort(recorded, "1s") == (1_000_000_000, 168, 0, 0, 0))
    # 123 of the recorded mappings lived between 1.0 and 14.9 ms.
    check("lifetime-bound-recorded-millisecond-tail", cohort(recorded, "1ms") == (1_000_000, 168, 123, 123, 0))
    check("lifetime-bound-includes-exact-threshold", cohort(NESTED, "1s") == (1_000_000_000, 1, 1, 1, 0))
    check("lifetime-bound-below-threshold", cohort(NESTED, "1001ms") == (1_001_000_000, 1, 0, 0, 0))
    check("lifetime-bound-no-assumed-open-age", cohort(OPEN, "100ms") == (100_000_000, 1, 0, 1, 1))
    open_report = run(["report", "--format", "json", "--long-lived-after=100ms", OPEN], timeout=120)
    hints = [f for f in json.loads(open_report.stdout)["findings"]
             if f["code"] == "LONG_LIVED_ALLOCATION"]
    check("lifetime-hint-does-not-claim-continued-occupancy", len(hints) == 1
          and "before the report horizon" in hints[0]["explanation"]
          and "not a leak or proof" in hints[0]["limitations"])
    pre_window = os.path.join(REPO, "tests", "fixtures", "lifecycle", "pre-window-releases")
    check("lifetime-bound-no-assumed-pre-window-births", cohort(pre_window, "100ms") == (100_000_000, 1, 0, 1, 1))
    detail_gap = os.path.join(REPO, "tests", "fixtures", "lifecycle", "quality-gap-open")
    check("lifetime-bound-gap-does-not-prove-a-duration", cohort(detail_gap, "100ms") == (100_000_000, 1, 0, 1, 1))

    attempts_only = os.path.join(REPO, "examples", "real-capture")
    empty = run(["report", "--format", "json", "--long-lived-after=1ms", attempts_only], timeout=120)
    empty_metrics = {row["name"]: row for row in json.loads(empty.stdout)["metrics"]}
    check("lifetime-bound-no-birth-data-is-unavailable", empty.returncode == 0
          and empty_metrics["mapping_lifetime_observed_births"]["value"] is None
          and empty_metrics["mapping_lifetime_at_least_upper_count"]["value"] is None)
    at_risk = run(["top", "--no-wait", "--interval=500ms", "--refresh-range=1s:1250ms",
                   "--long-lived-after=1001ms", "--full", NESTED], timeout=120)
    interim, final = at_risk.stdout.split("--- refresh ")[1:]
    check("lifetime-bound-upper-can-shrink-with-observed-close", at_risk.returncode == 0
          and "mapping_lifetime_at_least_upper_count = 1" in interim
          and "mapping_lifetime_at_least_upper_count = 0" in final)

    a = run(["report", "--long-lived-after=1ms", recorded], timeout=120)
    t = run(["top", "--no-wait", "--interval=25ms", "--refresh-range=26600ms:26725ms",
             "--long-lived-after=1ms", recorded], timeout=120)
    check("lifetime-bound-replay-keeps-exact-final-report", a.returncode == t.returncode == 0
          and t.stdout.split("--- refresh ")[-1].split("\n", 1)[1] == a.stdout)


def test_top():
    replay_navigation_checks()
    lifetime_bounds_checks()

    p = run(["top", "--help"])
    check("help-exit", p.returncode == 0, "exit %d" % p.returncode)
    check("help-text", "memveil top" in p.stdout)

    p = run(["top"])
    check("no-dir", p.returncode == 2, "exit %d" % p.returncode)
    p = run(["top", "--interval", "nope", NESTED])
    check("bad-interval", p.returncode == 2, "exit %d" % p.returncode)
    p = run(["top", "--nope", NESTED])
    check("unknown-flag", p.returncode == 2, "exit %d" % p.returncode)
    p = run(["top", "--long-lived-after", "0s", NESTED])
    check("zero-long-lived", p.returncode == 2, "exit %d" % p.returncode)
    p = run(["top", "--compact", NESTED])
    check("compact-is-unknown", p.returncode == 2 and p.stdout == "",
          "exit %d" % p.returncode)
    # Headlines stay global, the final block honors the filter.
    p = run(["top", "--device", "dev-1", NESTED])
    check("device-accepted", p.returncode == 0,
          "exit %d: %s" % (p.returncode, p.stderr))
    check("device-filter", "[device: dev-1]" in p.stdout)
    p = run(["top", "--full", "--device", "dev-1", NESTED])
    check("full-device-accepted", p.returncode == 0,
          "exit %d: %s" % (p.returncode, p.stderr))

    p = run(["top", "--interval", "1s", NESTED])
    check("nested-exit", p.returncode == 0, "exit %d: %s"
          % (p.returncode, p.stderr))
    blocks = [b for b in p.stdout.split("--- refresh ") if b.strip()]
    # Window [1e9, 2.5e9) with 1s interval: boundary 2e9 + final.
    check("nested-blocks", len(blocks) == 2, "%d blocks" % len(blocks))
    check("nested-final", "successful_allocations = 1" in blocks[-1])
    check("prefix-integrity-pending", "integrity: unverified replay prefix" in blocks[0])
    check("final-integrity", "integrity: verified" in blocks[-1])
    # Interim refreshes are headlines now; the full per-refresh
    # rows moved behind --full.
    check("nested-interim-compact", "attempts: " in blocks[0]
          and "memveil report " not in blocks[0])
    check("nested-interim-elapsed", "(+1.0s)" in blocks[0].split("\n")[0])
    f = run(["top", "--full", "--interval", "1s", NESTED])
    check("full-exit", f.returncode == 0, "exit %d" % f.returncode)
    fblocks = [b for b in f.stdout.split("--- refresh ") if b.strip()]
    check("full-blocks", len(fblocks) == 2, "%d blocks" % len(fblocks))
    # The 2.0s refresh must exclude the unmap at 2.3s: the mapping
    # is still open at the first boundary.
    check("nested-interim-open", "open_mappings = 1" in fblocks[0])
    check("nested-interim-live",
          "live_observed_allocation_bytes = 4096" in fblocks[0])
    check("nested-interim-no-close",
          "completed_lifetime_count = 1" not in fblocks[0])

    rep = run(["report", NESTED])
    check("report-exit", rep.returncode == 0)
    final_body = blocks[-1].split("\n", 1)[1]
    check("replay-equivalence", final_body == rep.stdout,
          "final top block differs from report output")

    check("headline-rows", "verdict: " in blocks[-1]
          and "detail: " in blocks[0]
          and "terminal: " in blocks[0]
          and "findings: " in blocks[0]
          and "metrics (" not in blocks[0])
    check("final-full", "memveil report " in blocks[-1]
          and "metrics (" in blocks[-1])

    # Compact-by-default oracle: the shipped ~20 s example stays
    # small at 1 s refreshes (the old full default measured 1859
    # lines here), refreshes are headlines, the final block is
    # the full report. A sub-200 bound miscounts the full final
    # (20 six-line refreshes plus the ~98-line final), so the
    # pin is <300 with the 6x magnitude gap explicit.
    REAL = os.path.join(REPO, "examples", "real-capture")
    p = run(["top", "--interval", "1", REAL])
    check("default-oracle-exit", p.returncode == 0,
          "exit %d: %s" % (p.returncode, p.stderr))
    total = len(p.stdout.split("\n")) - 1
    check("default-oracle-small", total < 300, "%d lines" % total)
    check("default-oracle-magnitude", total * 6 < 1859,
          "%d lines" % total)
    dblocks = [b for b in p.stdout.split("--- refresh ") if b.strip()]
    check("default-oracle-final-full",
          "memveil report " in dblocks[-1]
          and "metrics (" in dblocks[-1])
    check("default-oracle-refresh-compact",
          all("memveil report " not in b and "attempts: " in b
              for b in dblocks[:-1]),
          "%d blocks" % len(dblocks))
    check("default-oracle-elapsed", "(+1.0s)" in dblocks[0])

    p = run(["top", "--interval", "1s", "--device", "dev-1", NESTED])
    check("device-exit", p.returncode == 0)
    check("device-shown", "{device=dev-1}" in p.stdout)
    p = run(["top", "--interval", "1s", "--device", "testdev0", NESTED])
    check("device-name-exit", p.returncode == 0)
    check("device-name-shown", "{device=dev-1}" in p.stdout)
    p = run(["top", "--interval", "1s", "--device", "nope", NESTED])
    check("device-none", "{device=" not in p.stdout)
    check("device-global", "bounce_attempts = 1" in p.stdout)
    check("device-filter-shown", "[device: nope]" in p.stdout)
    check("device-warn-once",
          p.stderr.count("matches no known device") == 1,
          repr(p.stderr))
    check("device-warn-text",
          "memveil top: --device 'nope' matches no known device\n"
          in p.stderr, repr(p.stderr))
    check("device-no-refusal", p.returncode == 0,
          "exit %d" % p.returncode)

    p = run(["top", "--interval", "1s", "--device", "dev-1", NESTED])
    check("device-id-quiet", "matches no known device" not in p.stderr,
          repr(p.stderr))
    check("device-id-shown", "[device: dev-1]" in p.stdout)
    p = run(["top", "--interval", "1s", "--device", "testdev0", NESTED])
    check("device-name-quiet", "matches no known device" not in p.stderr,
          repr(p.stderr))
    check("device-name-filter-shown", "[device: testdev0]" in p.stdout)

    # Replay over a capture recorded under a device selection:
    # the recorded filter stays in the metric scopes, global
    # rows survive, and the display filter composes with it.
    SEL = os.path.join(REPO, "tests", "fixtures", "reader",
                       "selection-retained")
    p = run(["top", "--interval", "1s", SEL])
    check("sel-replay-exit", p.returncode == 0,
          "exit %d: %s" % (p.returncode, p.stderr))
    check("sel-replay-filter",
          "(filter: testdev0)" in p.stdout)
    check("sel-replay-global",
          "counter_bounce_attempts = 8" in p.stdout)
    p = run(["top", "--interval", "1s", "--device", "nope", SEL])
    check("sel-display-exit", p.returncode == 0)
    check("sel-display-none", "{device=" not in p.stdout)
    check("sel-display-global",
          "counter_bounce_attempts = 8" in p.stdout)
    check("sel-display-warn-once",
          p.stderr.count("matches no known device") == 1,
          repr(p.stderr))

    # Replay over an unmatched selection: the scope names no
    # literal (none persisted) and the run still succeeds.
    SUN = os.path.join(REPO, "tests", "fixtures", "reader",
                       "selection-unmatched")
    p = run(["top", "--interval", "1s", SUN])
    check("sel-unmatched-exit", p.returncode == 0,
          "exit %d: %s" % (p.returncode, p.stderr))
    check("sel-unmatched-scope",
          "(filter matched no devices)" in p.stdout,
          repr(p.stdout))
    check("sel-unmatched-no-literal",
          "never-seen" not in p.stdout + p.stderr)

    # Hostile filter bytes: the header stays one line with no
    # terminal escape, and the warning echoes the same escape.
    hostile = "a\x1b[2J\nb\tc\rd\x07e\x7ff"
    esc = "a\ufffd[2J\\nb\\tc\\rd\ufffde\ufffdf"
    p = run(["top", "--interval", "1s", "--device", hostile, NESTED])
    check("device-hostile-exit", p.returncode == 0,
          "exit %d" % p.returncode)
    check("device-hostile-warn",
          p.stderr.count("matches no known device") == 1,
          repr(p.stderr))
    check("device-hostile-clean",
          "\x1b" not in p.stdout and "\x1b" not in p.stderr)
    check("device-hostile-del",
          "\x7f" not in p.stdout and "\x7f" not in p.stderr)
    check("device-hostile-h1",
          "--- refresh 1 @ 2000000000 ns (+1.0s) --- [device: %s]" % esc
          in p.stdout)
    check("device-hostile-h2",
          "--- refresh 2 @ 2500000000 ns (+1.5s) --- [device: %s]" % esc
          in p.stdout)

    # Global findings survive a filter that matches nothing.
    p = run(["top", "--interval", "1s", "--device", "nope",
             "--long-lived-after", "1s", OPEN])
    check("device-findings-exit", p.returncode == 0,
          "exit %d" % p.returncode)
    check("device-findings-kept", "LONG_LIVED_ALLOCATION" in p.stdout)
    check("device-findings-warn",
          p.stderr.count("matches no known device") == 1,
          repr(p.stderr))

    p = run(["top", "--interval", "1s", OPEN])
    check("open-exit", p.returncode == 0)
    check("open-no-long-lived", "LONG_LIVED_ALLOCATION" not in p.stdout)
    p = run(["top", "--interval", "1s", "--long-lived-after", "1s",
             OPEN])
    check("long-lived-exit", p.returncode == 0, "exit %d" % p.returncode)
    check("long-lived-found", "LONG_LIVED_ALLOCATION" in p.stdout)
    check("long-lived-note", "not a leak" in p.stdout)

    # No opens at the horizon: the configured check must explain
    # itself instead of vanishing.
    p = run(["top", "--interval", "1s", "--long-lived-after", "1s",
             NESTED])
    check("long-lived-unknown-exit", p.returncode == 0,
          "exit %d" % p.returncode)
    check("long-lived-unknown-found",
          "LONG_LIVED_NOT_EVALUATED" in p.stdout, p.stdout[-500:])
    check("long-lived-unknown-cause",
          "No open mappings at the horizon" in p.stdout)

    p = run(["top", "--interval", "1s", ESCAPE])
    check("escape-exit", p.returncode == 0, "exit %d: %s"
          % (p.returncode, p.stderr))
    check("escape-clean", "\x1b" not in p.stdout)

    # One boundary refresh sleeps a full interval before the final.
    proc = subprocess.Popen(
        [BIN, "top", "--interval", "1s", NESTED],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = stop_asleep(proc, signal.SIGINT)
    check("sigint-exit", proc.returncode == 0,
          "exit %s: %s" % (proc.returncode, err))
    check("sigint-final", "successful_allocations = 1" in out)

    # A stop during a long refresh sleep lands promptly: the
    # wait polls first and sleeps in slices, so an hour-long
    # interval still exits within seconds of SIGTERM.
    proc = subprocess.Popen(
        [BIN, "top", "--interval", "1h", LONG],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    out, err = stop_asleep(proc, signal.SIGTERM)
    check("sigterm-long-exit", proc.returncode == 0,
          "exit %s: %s" % (proc.returncode, err))
    check("sigterm-long-final", "successful_allocations = 1" in out)

    # Live-mode failures: no collection starts.
    live_env = dict(os.environ)
    live_out = os.path.join(
        tempfile.mkdtemp(prefix="mvtoplive"), "cap")

    p = run(["top", NESTED, "--output", live_out],
            env=live_env)
    check("live-mode-conflict", p.returncode == 2,
          "exit %d" % p.returncode)
    check("live-mode-conflict-msg",
          "replay" in p.stderr and "live" in p.stderr,
          repr(p.stderr[:160]))

    p = run(["top", "--output", live_out],
            env=live_env)
    check("live-unavailable", p.returncode == 3,
          "exit %d" % p.returncode)
    check("live-unavailable-msg", "memveil top:" in p.stderr,
          repr(p.stderr[:160]))
    check("live-unavailable-clean",
          not os.path.exists(live_out), live_out)
    check("live-unavailable-tty",
          "\x1b" not in p.stdout and "\x1b" not in p.stderr)

    p = run(["top", "--output", live_out, "--duration", "nope"],
            env=live_env)
    check("live-bad-duration", p.returncode == 2,
          "exit %d" % p.returncode)
    check("live-bad-duration-msg",
          "--duration: nope is no duration" in p.stderr,
          repr(p.stderr[:160]))

    p = run(["top", NESTED, "--capability", "census"])
    check("replay-live-option-refused", p.returncode == 2,
          "exit %d" % p.returncode)
    check("replay-live-option-refused-msg",
          "live options need --output" in p.stderr,
          repr(p.stderr[:160]))

    # Both verbs ask the same judge: this user is refused by both alike.
    said = []
    for verb in ("record", "top"):
        out = os.path.join(tempfile.mkdtemp(prefix="mvalike"), "cap")
        p = run([verb, "--output", out, "--capability",
                 "attempt-trace,mapping-lifecycle"], env=live_env)
        check("live-alike-%s-exit" % verb, p.returncode == 3,
              "exit %d" % p.returncode)
        check("live-alike-%s-clean" % verb, not os.path.exists(out), out)
        said.append(p.stderr.replace("memveil %s: " % verb, ""))
    check("live-alike-same-refusal", said[0] == said[1], repr(said)[:320])

    # Refusal precedes any write: an occupied dir stays
    # untouched when admission refuses first. The exact
    # exists-refusal needs an admitted kernel, so the VM walkthrough
    # pins exit 3 naming the clash there.
    busy = tempfile.mkdtemp(prefix="mvtopbusy")
    with open(os.path.join(busy, "session.json"), "w") as fh:
        fh.write("{}")
    before = sorted(os.listdir(busy))
    p = run(["top", "--output", busy],
            env=live_env)
    check("live-refusal-no-write", p.returncode == 3,
          "exit %d" % p.returncode)
    check("live-refusal-untouched",
          sorted(os.listdir(busy)) == before, busy)

    print("top: CLI harness passed")
